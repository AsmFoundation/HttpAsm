; =============================================================================
; quic/quic_resume.asm - Careful Resume (M4 step 5d; RFC 9959): a server's connection to a returning client
; starts near the rate an earlier connection to that client observed, safely.
;
; The carrier is the NEW_TOKEN token (quic_conn.asm): with HTTPASM_QUIC_CF_RESUME the server observes, while it
; sends, what one round trip of its packets delivers (Observing, 3.1), and each NEW_TOKEN token it makes carries
; the observation - saved_cwnd, saved_rtt (the least RTT then), the server's own address, the token's time its
; age - sealed under the token key and bound to the client's address like any NEW_TOKEN token. The server keeps
; no set (3.1-3.3.1#1: it retains none for any client); the client keeps the newest token (RFC 9000 8.1.3), so a
; later observation replaces the set it holds (3.1-3.3.1#2) - a token goes whenever the observation moves by a
; quarter; one under four initial windows is not saved (3.1: a plain token replaces the set). The Remote
; Endpoint (2.1) is the client's address (the token's associated data: it opens nowhere else) and the server's
; (inside: compared at accept). A connection that resumes sends a plain token once confirmed, as every
; connection's first: the set it used is replaced at the client at once.
;
; The phases (3), .cr_phase:
;   - Reconnaissance (3.2; armed at accept by ha_quic_cr_arm): normal congestion control from the initial window.
;     The initial data - every Application packet sent before the first Application acknowledgment - confirms
;     the path once acknowledged (3.2-9.1.1#1); the jump then waits for congestion control to hold data back -
;     the window or the pacer, whose rate is the window's (3.2-9.1.1#2: deferred to when more is due than normal CC
;     allows - a sender with little to send stays here; a paced sender in slow start is held by its pacer, never
;     by its window, which doubles each round trip while 1.25 windows go). CR ends, the controller's own reaction standing (3.2-6.1.1), on a congestion event, persistent
;     congestion, a move to another address (RFC 9000 9.4's reset: ha_quic_cc_start), or HyStart++ seeing the
;     round trip rise (4.2.1 asks designs to consider it: a rising RTT is the queue building); and at the jump
;     itself when the observation passed its Lifetime (3.2-6.4.1), the least RTT is half saved_rtt or less
;     (3.2-6.5.1) or more than ten times it (4.2.1: another path), or the jump is no larger than the window.
;   - Unvalidated (3.3): the window jump_cwnd = min(saved_cwnd / 2, max_jump) (3.3-3.2.1), PipeSize the flight
;     (3.3); the pacer at the window per smoothed RTT (quic_cc.asm's qc_gain: the RFC's ITT, 4.3.2 - not 1.25
;     of it) (3.3-5.1.1); acknowledgments grow nothing and add to PipeSize. Congestion (3.3-7.2.1) or a sample
;     that puts the least RTT at half saved_rtt or less (3.3-7.1.1) retreats. Otherwise it ends - the window's
;     room under a datagram after a packet, an acknowledgment of the first unvalidated packet, or a smoothed RTT
;     past its start (judged at each send call and acknowledgment: nothing waits on it between) - with a flight
;     under the initial window or no more than PipeSize making the window PipeSize, the initial window at least,
;     and CR over; else the window the flight, and Validating (3.3-10).
;   - Validating (3.4): normal growth; PipeSize grows; congestion retreats; the acknowledgment of the last
;     unvalidated packet ends CR.
;   - Safe Retreat (3.5): entered after the controller's cut - the window no more than PipeSize / 2 (3.5-3.2.1;
;     two datagrams at least: the RFC's own note, QUIC's minimum), never raised, never grown (3.5-5.2.1);
;     PipeSize grows; the acknowledgment of the last packet sent in Unvalidated or Validating ends it - the
;     threshold PipeSize x Beta (3.5-6: NewReno's 0.5, CUBIC's beta_cubic 0.7) and, for CUBIC, W_max and
;     cwnd_prior PipeSize (the jump proved too large: the plateau is what it delivered).
;   - Persistent congestion (3.6) and a move end it wherever it stands; the observation starts again with it.
; A move to another client address (RFC 9000 9.4) starts the controller over at the initial window on the new
; path - the old path, whose bottleneck the jump may have filled, gets nothing new: more than a retreat would
; give it (3.3-7.1.1's MUST). The port alone keeps the controller, and the Remote Endpoint with it.
;
; Packet numbers are the Application space's: the phases begin after the handshake's keys are gone (a server
; confirms on the client's Finished, before any of its 1-RTT acknowledgments). Octets are 5a's in flight.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern ha_quic_cc_mds
extern ha_quic_cc_initial
extern ha_quic_cc_srtt
extern httpasm_tls13_replay_check                ; (httpasm_sha256: httpasm_core.inc's)

QR_WINDOW_MAX       equ 1 << 48         ; the window's ceiling (quic_cc.asm's QC_WINDOW_MAX): no jump, PipeSize or
                                        ; window passes it, so CUBIC's products stay within their registers
QR_RTT_FAR          equ 10              ; a least RTT more than ten times saved_rtt: another path (4.2.1)
QR_OBSERVED_MIN     equ 2               ; log2 of the initial windows an observation needs to be saved: four (3.1)
QR_CLAIM_INPUT      equ 16 + 18 + 18    ; a claim's key: the domain label, the server's address, the client's
QR_CLAIM_FRAME      equ 96              ; ha_quic_cr_arm's frame: the key's input at 0, its digest at 64

%define QR_APP rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size

section .rodata
; The claims' domain: a filter that also serves 0-RTT never mistakes a claim for a hello.
qr_label:
    db  "HttpAsm CR claim"

section .text

; -----------------------------------------------------------------------------
; ha_quic_cr_start - Careful Resume off and the observation from the start: normal congestion control, a round
; beginning at the Application packet sent next, nothing acknowledged in it, nothing observed, no flag. Also
; qr_normal, where every phase ends (3: "returns to use normal CC"; 4.4: "permitted to start observing"). At the
; connection's start (ha_quic_cc_start, before accept arms Careful Resume) and whenever a move starts the
; controller again (the new path's capacity is not the old one's). .obs_told stays: the token the client holds is
; what it is until the next one is made - a move owes one at once (RFC 9000 9.3-7), plain after this.
;   In: rbx the connection. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_quic_cr_start:function hidden (ha_quic_cr_start.end - ha_quic_cr_start)
align 16
ha_quic_cr_start:
qr_normal:
    mov     byte [rbx + ha_quic_conn.cr_phase], CR_NONE
    mov     byte [rbx + ha_quic_conn.cr_flags], 0
    xor     eax, eax
    mov     [rbx + ha_quic_conn.obs_acked], rax
    mov     [rbx + ha_quic_conn.obs_cwnd], rax
    mov     rax, [QR_APP + ha_quic_space.next_pn]
    mov     [rbx + ha_quic_conn.obs_end], rax
    ret
ha_quic_cr_start.end:                       ; (spelled out: .end would be qr_normal's)

; -----------------------------------------------------------------------------
; ha_quic_cr_arm - a NEW_TOKEN token that carries an observation, opened by accept (quic_conn.asm's
; ha_quic_token_in: ours, for this client address, this version, within the token's lifetime, the address
; validated already): Careful Resume's Reconnaissance Phase when the configuration resumes
; (HTTPASM_QUIC_CF_RESUME) and the set holds - within config.resume_lifetime of the token's time (3.2-6.4.1: an
; older set is not used; the plain token this connection sends replaces it at the client, which is its
; deletion), both values non-zero (a server makes no other: one built otherwise is not ours to trust), made from
; this server address (2.1, 3.2-6.3.1: the Remote Endpoint's other half - the client's bound the token) - and
; no other connection holds the Remote Endpoint's claim (3.2-6.2.1: config.resume_claims, the filter
; httpasm_tls13_replay_check runs, keyed by SHA-256 of a label and both addresses - each claim held two to four
; of the filter's tolerances, thread-safe across a process's workers). The claim is asked last, so a token that
; fails another test takes none. Otherwise nothing changes: the connection runs as one without the set.
;   In: rbx the connection (accept's: its path set, the controller started), r8 the token's content (QT_RESUME
;   octets: kind, version, time at 5, saved_cwnd at 13, saved_rtt at 21, the server's address at 29 - family,
;   then octets). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_cr_arm:function hidden (ha_quic_cr_arm.end - ha_quic_cr_arm)
align 16
ha_quic_cr_arm:
    push    r12
    sub     rsp, QR_CLAIM_FRAME             ; 16-aligned at the calls: the return address and r12 above
    mov     r12, r8
    mov     rcx, [rbx + ha_quic_conn.config]
    test    dword [rcx + httpasm_quic_config.flags], HTTPASM_QUIC_CF_RESUME
    jz      .out
    ; The Lifetime, from the observation's time (token_in held it to now already: no borrow here).
    mov     rax, [rbx + ha_quic_conn.now]
    sub     rax, [r12 + 5]
    cmp     rax, [rcx + httpasm_quic_config.resume_lifetime]
    ja      .out
    cmp     qword [r12 + 13], 0
    je      .out
    cmp     qword [r12 + 21], 0
    je      .out
    ; The server's own address: the one the observation was made from.
    QPATH   rdx
    movzx   eax, word [rdx + ha_quic_pth.addr + httpasm_quic_path.local + httpasm_quic_address.family]
    cmp     ax, [r12 + 29]
    jne     .out
    movdqu  xmm0, [rdx + ha_quic_pth.addr + httpasm_quic_path.local + httpasm_quic_address.address]
    movdqu  xmm1, [r12 + 31]
    pcmpeqb xmm0, xmm1
    pmovmskb eax, xmm0
    cmp     eax, 0xFFFF
    jne     .out
    ; The claim's key: SHA-256 over the label, the server's address and the client's (family, then octets).
    movdqu  xmm0, [qr_label]
    movdqu  [rsp], xmm0
    movzx   eax, word [rdx + ha_quic_pth.addr + httpasm_quic_path.local + httpasm_quic_address.family]
    mov     [rsp + 16], ax
    movdqu  xmm0, [rdx + ha_quic_pth.addr + httpasm_quic_path.local + httpasm_quic_address.address]
    movdqu  [rsp + 18], xmm0
    movzx   eax, word [rdx + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.family]
    mov     [rsp + 34], ax
    movdqu  xmm0, [rdx + ha_quic_pth.addr + httpasm_quic_path.remote + httpasm_quic_address.address]
    movdqu  [rsp + 36], xmm0
    mov     rdi, rsp
    mov     esi, QR_CLAIM_INPUT
    lea     rdx, [rsp + 64]
    call    httpasm_sha256
    ; The claim, on the filter's clock (milliseconds: the connections' now / 1,000) - fresh by construction (its
    ; expected arrival now), refused when recorded already (another connection resumes for these addresses), in
    ; the filter's first generation, or on a full line: each a reason not to resume, never to refuse the client.
    mov     rax, [rbx + ha_quic_conn.now]
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     rcx, rax                        ; expected
    mov     r8, rax                         ; now
    mov     rdx, [rbx + ha_quic_conn.config]
    mov     rdi, [rdx + httpasm_quic_config.resume_claims]
    lea     rsi, [rsp + 64]
    mov     edx, 32
    call    httpasm_tls13_replay_check
    test    eax, eax
    jnz     .out
    ; Reconnaissance: the set kept, the initial data's end not fixed yet (.cr_flags 0 since ha_quic_cr_start).
    mov     rax, [r12 + 13]
    mov     [rbx + ha_quic_conn.cr_saved_cwnd], rax
    mov     rax, [r12 + 21]
    mov     [rbx + ha_quic_conn.cr_saved_rtt], rax
    mov     rax, [r12 + 5]
    mov     [rbx + ha_quic_conn.cr_saved_at], rax
    mov     byte [rbx + ha_quic_conn.cr_phase], CR_RECON
.out:
    add     rsp, QR_CLAIM_FRAME             ; (the addresses and their digest: nothing secret to wipe)
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cr_token - the observation a NEW_TOKEN token carries (quic_conn.asm's ha_quic_token_make, after its
; plain content): when what one round delivered (.obs_cwnd: 0 unless the configuration observes) is four initial
; windows or more (3.1: a smaller one is not worth resuming), saved_cwnd, saved_rtt (min_rtt: 3.1's "the minimum
; RTT at the time of observation") and the server's own address, 34 octets; else nothing - a plain token, whose
; arrival replaces the set the client held. What the token carries becomes .obs_told, the base of the next
; token's quarter.
;   In: rbx the connection, rdi where the observation goes (34 octets of room). Out: rax the octets written (0 or
;   34). Clobbers rcx, rdx, rsi, xmm0.
; -----------------------------------------------------------------------------
global ha_quic_cr_token:function hidden (ha_quic_cr_token.end - ha_quic_cr_token)
align 16
ha_quic_cr_token:
    mov     rsi, rdi
    call    ha_quic_cc_initial              ; (rcx, rdx)
    shl     rax, QR_OBSERVED_MIN
    mov     rcx, [rbx + ha_quic_conn.obs_cwnd]
    cmp     rcx, rax
    jae     .carried
    mov     qword [rbx + ha_quic_conn.obs_told], 0
    xor     eax, eax
    ret
.carried:
    mov     [rbx + ha_quic_conn.obs_told], rcx
    mov     [rsi], rcx
    mov     rax, [rbx + ha_quic_conn.min_rtt]
    mov     [rsi + 8], rax
    QPATH   rdx
    movzx   eax, word [rdx + ha_quic_pth.addr + httpasm_quic_path.local + httpasm_quic_address.family]
    mov     [rsi + 16], ax
    movdqu  xmm0, [rdx + ha_quic_pth.addr + httpasm_quic_path.local + httpasm_quic_address.address]
    movdqu  [rsi + 18], xmm0
    mov     eax, QT_RESUME - QT_PLAIN
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cr_sent - an Application packet put in flight (quic_loss.asm's ha_quic_loss_sent; RFC 9002 A.5's
; OnPacketSent): Reconnaissance moves the initial data's end to it until the first acknowledgment fixes it
; (CR_FIXED); the Unvalidated Phase makes it the last unvalidated packet - and the phase ends once the window's
; room is under a datagram (3.3: "the flight_size equals the CWND ... or the remaining unused CWND is less than
; one maximum-sized packet"; past the window too: a probe or the one datagram a recovery start allows);
; Validating makes it the last packet Safe Retreat would wait for.
;   In: rbx the connection, esi the packet's space, r8 its record. Clobbers rax, rcx, rdx (rsi and r8 kept).
; -----------------------------------------------------------------------------
global ha_quic_cr_sent:function hidden (ha_quic_cr_sent.end - ha_quic_cr_sent)
align 16
ha_quic_cr_sent:
    ; (Only the Application space's packets are initial data. No Initial or Handshake packet goes in flight after
    ; an Application one while Reconnaissance stands - every call sends its spaces in order, a probe timeout's
    ; datagram carries every space's probe with the Application space's last (each earlier packet leaves the later
    ; ones room), and a lost Initial or Handshake packet, the one other way one goes again, is a congestion event
    ; that ends Reconnaissance first - so dropping this test changes no outcome: mutation testing's N1,
    ; equivalent. It keeps the other spaces' numbers out of the Application space's marks by rule.)
    cmp     esi, QS_APPLICATION
    jne     .done
    movzx   eax, byte [rbx + ha_quic_conn.cr_phase]
    cmp     eax, CR_RECON
    je      .recon
    cmp     eax, CR_UNVALIDATED
    je      .unvalidated
    cmp     eax, CR_VALIDATING
    jne     .done
    mov     rax, [r8 + ha_quic_record.pn]
    mov     [rbx + ha_quic_conn.cr_end_pn], rax
.done:
    ret
.recon:
    test    byte [rbx + ha_quic_conn.cr_flags], CR_FIXED
    jnz     .done
    mov     rax, [r8 + ha_quic_record.pn]
    mov     [rbx + ha_quic_conn.cr_recon_pn], rax
    ret
.unvalidated:
    mov     rax, [r8 + ha_quic_record.pn]
    mov     [rbx + ha_quic_conn.cr_last_pn], rax
    mov     [rbx + ha_quic_conn.cr_end_pn], rax
    call    ha_quic_cc_mds
    add     rax, [rbx + ha_quic_conn.bytes_in_flight]
    cmp     rax, [rbx + ha_quic_conn.cwnd]
    jbe     .done                           ; a datagram's room left
    jmp     qr_evaluate                     ; (it returns to our caller)
.end:

; -----------------------------------------------------------------------------
; ha_quic_cr_acked - an ACK frame that newly acknowledged something, after its losses (quic_ack.asm: a
; congestion event they make has acted on the phases already), before the window's growth. Initial and
; Handshake frames: nothing (the phases watch the Application space; none of those frames comes once a jump is
; possible). Application frames, by phase:
;   - none: the observation (with HTTPASM_QUIC_CF_RESUME) - the octets join the round's; once the largest
;     acknowledged reaches the round's end, a round the window or the pacer held (CR_FULL) gives what it
;     delivered as the observation, one the application left short only raises it (4.1: rate-limited
;     observations are discounted - slow start's rounds deliver about half the window, 4.1's mitigation by
;     itself); the next round starts; and when the value a token would carry (four initial windows or more, else
;     none) moved a quarter or more from what the last token carried, a NEW_TOKEN is owed (QF_TOKEN_OWED: it goes
;     once confirmed; 3.1-3.3.1#2);
;   - Reconnaissance: the first acknowledgment fixes the initial data's end; one that reaches it confirms the
;     path (3.2-9.1.1#1) - the handshake's acknowledgments sampled the RTT by then (a server confirms on the
;     client's Finished, which follows them), and the jump reads min_rtt;
;   - Unvalidated, Validating, Safe Retreat: PipeSize grows by every octet acknowledged (held to the window's
;     ceiling); then Unvalidated retreats on a sample that put the least RTT at half saved_rtt or less (3.3-7.1.1)
;     and ends (qr_evaluate) at the first unvalidated packet acknowledged or a smoothed RTT past its start;
;     Validating ends CR at the last unvalidated packet acknowledged (3.4); Safe Retreat at the last packet of
;     Unvalidated or Validating acknowledged (3.5) - the threshold PipeSize x Beta (3.5-6), CUBIC's W_max and
;     cwnd_prior PipeSize.
; A frame the Unvalidated or Safe Retreat Phase took grows nothing, whatever it ends (3.3: the window is the
; jump's; 3.5-5.2.1: never increased).
;   In: rbx the connection, esi the frame's space, rax the octets it newly acknowledged in flight (the active
;   path's), edx 1 when it took an RTT sample. Out: eax 1 when the frame grows nothing. Clobbers rax, rcx, rdx,
;   rsi.
; -----------------------------------------------------------------------------
global ha_quic_cr_acked:function hidden (ha_quic_cr_acked.end - ha_quic_cr_acked)
align 16
ha_quic_cr_acked:
    cmp     esi, QS_APPLICATION
    jne     .grow
    movzx   ecx, byte [rbx + ha_quic_conn.cr_phase]
    test    ecx, ecx
    jz      .observe
    cmp     ecx, CR_RECON
    je      .recon
    ; PipeSize: every octet acknowledged (3.3, 3.4, 3.5), held to the window's ceiling.
    add     rax, [rbx + ha_quic_conn.cr_pipe]
    mov     rsi, QR_WINDOW_MAX
    cmp     rax, rsi
    cmova   rax, rsi
    mov     [rbx + ha_quic_conn.cr_pipe], rax
    cmp     ecx, CR_VALIDATING
    je      .validating
    cmp     ecx, CR_RETREAT
    je      .retreat
    ; Unvalidated: a sample that shows another path (3.3-7.1.1: "a change in the RTT"). (Only a sample can:
    ; min_rtt moves with samples alone while CR runs - persistent congestion's reset to the newest sample ends CR
    ; first - and the jump left it above half saved_rtt, so a frame without one would find the least RTT every
    ; earlier check passed: the test spares the look, it changes no outcome - mutation testing's K7, equivalent.)
    test    edx, edx
    jz      .unvalidated
    mov     rax, [rbx + ha_quic_conn.cr_saved_rtt]
    shr     rax, 1
    cmp     [rbx + ha_quic_conn.min_rtt], rax
    ja      .unvalidated
    call    qr_retreat
    jmp     .held
.unvalidated:
    mov     rax, [QR_APP + ha_quic_space.largest_acked]
    cmp     rax, [rbx + ha_quic_conn.cr_first_pn]
    jge     .ends                           ; the first unvalidated packet acknowledged
    call    qr_overdue
    test    eax, eax
    jz      .held
.ends:
    call    qr_evaluate
.held:
    mov     eax, 1
    ret
.validating:
    mov     rax, [QR_APP + ha_quic_space.largest_acked]
    cmp     rax, [rbx + ha_quic_conn.cr_last_pn]
    jl      .grow
    call    qr_normal                       ; the jump validated
.grow:
    xor     eax, eax
    ret
.retreat:
    mov     rax, [QR_APP + ha_quic_space.largest_acked]
    cmp     rax, [rbx + ha_quic_conn.cr_end_pn]
    jl      .held
    ; The retreat over (3.5-6): ssthresh no larger than PipeSize x Beta.
    mov     rax, [rbx + ha_quic_conn.cr_pipe]
    cmp     byte [rbx + ha_quic_conn.cc_algorithm], HTTPASM_QUIC_CC_CUBIC
    je      .cubic
    shr     rax, 1                          ; NewReno: the RFC's default Beta, 0.5
    jmp     .threshold
.cubic:
    mov     [rbx + ha_quic_conn.cubic_wmax], rax
    mov     [rbx + ha_quic_conn.cubic_prior], rax
    imul    rax, rax, 7                     ; beta_cubic, 0.7 (PipeSize below 2^48: no overflow)
    xor     edx, edx
    mov     ecx, 10
    div     rcx
.threshold:
    mov     [rbx + ha_quic_conn.ssthresh], rax
    call    qr_normal
    jmp     .held
.recon:
    or      byte [rbx + ha_quic_conn.cr_flags], CR_FIXED
    mov     rax, [QR_APP + ha_quic_space.largest_acked]
    cmp     rax, [rbx + ha_quic_conn.cr_recon_pn]
    jl      .grow
    or      byte [rbx + ha_quic_conn.cr_flags], CR_CONFIRMED
    jmp     .grow
.observe:
    mov     rcx, [rbx + ha_quic_conn.config]
    test    dword [rcx + httpasm_quic_config.flags], HTTPASM_QUIC_CF_RESUME
    jz      .grow
    add     [rbx + ha_quic_conn.obs_acked], rax
    mov     rax, [QR_APP + ha_quic_space.largest_acked]
    cmp     rax, [rbx + ha_quic_conn.obs_end]
    jl      .grow
    ; The round's end: what it delivered.
    mov     rax, [rbx + ha_quic_conn.obs_acked]
    test    byte [rbx + ha_quic_conn.cr_flags], CR_FULL
    jnz     .measured
    cmp     rax, [rbx + ha_quic_conn.obs_cwnd]
    jbe     .round                          ; the application's limit: it only raises the observation
.measured:
    mov     [rbx + ha_quic_conn.obs_cwnd], rax
.round:
    mov     qword [rbx + ha_quic_conn.obs_acked], 0
    and     byte [rbx + ha_quic_conn.cr_flags], ~CR_FULL
    mov     rax, [QR_APP + ha_quic_space.next_pn]
    mov     [rbx + ha_quic_conn.obs_end], rax
    ; A token when the value it would carry moved a quarter or more.
    call    ha_quic_cc_initial              ; (rcx, rdx)
    shl     rax, QR_OBSERVED_MIN
    mov     rcx, [rbx + ha_quic_conn.obs_cwnd]
    cmp     rcx, rax
    jae     .worth
    xor     ecx, ecx                        ; (under four initial windows: a plain token's none)
.worth:
    mov     rax, [rbx + ha_quic_conn.obs_told]
    mov     rdx, rcx
    sub     rdx, rax
    jae     .moved
    neg     rdx                             ; |carried - told|
.moved:
    test    rdx, rdx
    jz      .grow                           ; the same: no token
    shr     rax, 2
    cmp     rdx, rax
    jb      .grow                           ; less than a quarter of what the client holds
    or      dword [rbx + ha_quic_conn.flags], QF_TOKEN_OWED
    jmp     .grow
.end:

; -----------------------------------------------------------------------------
; ha_quic_cr_held - a send call ended with data held back by the gate (quic_send.asm's SE_HELD: the window, the pacer
; or CUBIC's ECN hold): while observing, the round used what it was allowed (CR_FULL: its delivery measures the path); a
; Reconnaissance whose path is confirmed jumps there (3.2-9.1.1#2: the transition deferred to the moment more is
; due than normal CC allows) - the window's hold or the pacer's alike: the pacer's rate is the window's, and a paced
; slow start is held by its pacer alone (1.25 windows a round trip against a window that doubles). (No ECN hold
; can hold in Reconnaissance: CUBIC's follows an ECN-CE event, which ends it.) Every call is after a hold of the
; gate's: quic_send.asm's SE_HELD comes from DM_HELD alone, which ha_quic_datagram_out sets only under DM_ACKS - the
; gate's verdict - so which hold it was asks no test.
;   In: rbx the connection. Out: eax 1 when the jump opened the window (the send goes on). Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_cr_held:function hidden (ha_quic_cr_held.end - ha_quic_cr_held)
align 16
ha_quic_cr_held:
    movzx   eax, byte [rbx + ha_quic_conn.cr_phase]
    test    eax, eax
    jnz     .resuming
    or      byte [rbx + ha_quic_conn.cr_flags], CR_FULL
    ret                                     ; (eax 0: CR_NONE)
.resuming:
    cmp     eax, CR_RECON
    jne     .no
    test    byte [rbx + ha_quic_conn.cr_flags], CR_CONFIRMED
    jnz     qr_jump                         ; (it returns to our caller)
.no:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cr_tick - a send call's first look (quic_send.asm, before the active path's datagrams): the Unvalidated
; Phase past a smoothed RTT ends before the window is asked (3.3: "more than one RTT has elapsed") - an
; application that left the jump unused keeps no window it never validated.
;   In: rbx the connection. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_cr_tick:function hidden (ha_quic_cr_tick.end - ha_quic_cr_tick)
align 16
ha_quic_cr_tick:
    cmp     byte [rbx + ha_quic_conn.cr_phase], CR_UNVALIDATED
    jne     .done
    call    qr_overdue
    test    eax, eax
    jnz     qr_evaluate                     ; (it returns to our caller)
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cr_congestion - a congestion event that began a recovery period, after the controller's cut
; (quic_cc.asm's ha_quic_cc_congestion): Reconnaissance ends CR - the cut stands, normal CC reacts (3.2-6.1.1);
; Unvalidated (3.3-7.2.1) and Validating (3.4) retreat. (No recovery period can be running in those phases: an
; event in Reconnaissance ends CR, so every event they see is a new one.)
;   In: rbx the connection. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_cr_congestion:function hidden (ha_quic_cr_congestion.end - ha_quic_cr_congestion)
align 16
ha_quic_cr_congestion:
    movzx   eax, byte [rbx + ha_quic_conn.cr_phase]
    cmp     eax, CR_RECON
    je      qr_normal
    cmp     eax, CR_UNVALIDATED
    je      qr_retreat
    cmp     eax, CR_VALIDATING
    je      qr_retreat
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cr_stop - HyStart++ saw the round trip rise (quic_cc.asm's qc_hystart, entering CSS): in
; Reconnaissance, CR ends - the queue is building before any jump (4.2.1: a design considers whether an RTT
; increase stops Careful Resume; here it does). In Validating the signal is normal CC's, as the phase's growth is.
;   In: rbx the connection. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_quic_cr_stop:function hidden (ha_quic_cr_stop.end - ha_quic_cr_stop)
align 16
ha_quic_cr_stop:
    cmp     byte [rbx + ha_quic_conn.cr_phase], CR_RECON
    je      qr_normal
    ret
.end:

; -----------------------------------------------------------------------------
; qr_overdue - the Unvalidated Phase more than one smoothed RTT old (3.3; the smoothed RTT the pacer spreads the
; jump over, so a sender the window limits meets its end there too). A clock that went back is not late.
;   In: rbx the connection. Out: eax 1 when overdue. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qr_overdue:
    mov     rdx, [rbx + ha_quic_conn.now]
    sub     rdx, [rbx + ha_quic_conn.cr_start]
    jb      .not
    call    ha_quic_cc_srtt                 ; (rcx)
    cmp     rdx, rax
    jbe     .not
    mov     eax, 1
    ret
.not:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; qr_evaluate - the Unvalidated Phase's end, whatever ended it, after the acknowledgments that came are counted
; (3.3's "check flight_size"): a flight under the initial window, or no more than PipeSize, means the jump went
; unused - the window PipeSize, never under the initial window (no congestion came), and CR over; else the window
; the flight (3.3-10: held to the ceiling - a probe can carry it a datagram past the jump) and Validating.
;   In: rbx the connection. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qr_evaluate:
    call    ha_quic_cc_initial              ; (rcx, rdx)
    mov     rcx, [rbx + ha_quic_conn.bytes_in_flight]
    cmp     rcx, rax
    jb      .unused
    cmp     rcx, [rbx + ha_quic_conn.cr_pipe]
    jbe     .unused
    ; (No flight comes near the ceiling today - the Application ring holds 256 records, each a datagram of at
    ; most 65,535 octets (its 16-bit size): under 2^24 in flight - so the hold changes no outcome: mutation
    ; testing's E4, equivalent. It keeps the window's bound airtight whatever the ring's size, as every
    ; controller's window is held.)
    mov     rax, QR_WINDOW_MAX
    cmp     rcx, rax
    cmova   rcx, rax
    mov     [rbx + ha_quic_conn.cwnd], rcx
    mov     byte [rbx + ha_quic_conn.cr_phase], CR_VALIDATING
    ret
.unused:
    mov     rcx, [rbx + ha_quic_conn.cr_pipe]
    cmp     rcx, rax
    cmovb   rcx, rax
    mov     [rbx + ha_quic_conn.cwnd], rcx
    jmp     qr_normal

; -----------------------------------------------------------------------------
; qr_retreat - Safe Retreat's entry (3.5), after the controller's own cut when congestion brought it: the window
; no more than PipeSize / 2 (3.5-3.2.1), two datagrams at least (the RFC's note: QUIC's minimum window), never
; raised ("reduced to"). The set the jump used is gone already: the client's token was replaced when this
; connection was confirmed (3.5's "removing saved information").
;   In: rbx the connection. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
qr_retreat:
    mov     rcx, [rbx + ha_quic_conn.cr_pipe]
    shr     rcx, 1
    call    ha_quic_cc_mds
    add     rax, rax
    cmp     rcx, rax
    cmovb   rcx, rax
    cmp     rcx, [rbx + ha_quic_conn.cwnd]
    jae     .kept
    mov     [rbx + ha_quic_conn.cwnd], rcx
.kept:
    mov     byte [rbx + ha_quic_conn.cr_phase], CR_RETREAT
    ret

; -----------------------------------------------------------------------------
; qr_jump - a confirmed Reconnaissance that congestion control held back (ha_quic_cr_held): the set judged once more
; at the moment it would be used - its Lifetime (3.2-6.4.1: a sender that stayed rate-limited may jump long after
; accept), the least RTT of the phase above half saved_rtt (3.2-6.5.1) and no more than ten times it (4.2.1) - and
; jump_cwnd = min(saved_cwnd / 2, max_jump, the ceiling) (3.3-3.2.1) larger than the window; else CR ends without
; touching the window (3.2: "Careful Resume does not modify the CWND before it exits"). The jump: PipeSize the
; flight (3.3), the window jump_cwnd, the first unvalidated packet the one sent next (none sent yet: the last
; ones before it), the phase's start now; the Unvalidated Phase.
;   In: rbx the connection. Out: eax 1 jumped, 0 not. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qr_jump:
    mov     rcx, [rbx + ha_quic_conn.config]
    mov     rax, [rbx + ha_quic_conn.now]
    sub     rax, [rbx + ha_quic_conn.cr_saved_at]
    cmp     rax, [rcx + httpasm_quic_config.resume_lifetime]
    ja      .stop                           ; (a clock gone back before the set: an age past any lifetime)
    mov     rax, [rbx + ha_quic_conn.cr_saved_rtt]
    shr     rax, 1
    cmp     [rbx + ha_quic_conn.min_rtt], rax
    jbe     .stop                           ; half saved_rtt or less: MUST stop
    mov     rax, [rbx + ha_quic_conn.cr_saved_rtt]
    mov     edx, QR_RTT_FAR
    mul     rdx
    jc      .near                           ; (past 64 bits: no RTT is that far)
    cmp     [rbx + ha_quic_conn.min_rtt], rax
    ja      .stop
.near:
    mov     rax, [rbx + ha_quic_conn.cr_saved_cwnd]
    shr     rax, 1
    mov     rdx, [rcx + httpasm_quic_config.resume_max_jump]
    test    rdx, rdx
    jz      .bounded                        ; (0: no max_jump)
    cmp     rax, rdx
    cmova   rax, rdx
.bounded:
    mov     rdx, QR_WINDOW_MAX
    cmp     rax, rdx
    cmova   rax, rdx
    cmp     rax, [rbx + ha_quic_conn.cwnd]
    jbe     .stop
    mov     [rbx + ha_quic_conn.cwnd], rax
    mov     rax, [rbx + ha_quic_conn.bytes_in_flight]
    mov     [rbx + ha_quic_conn.cr_pipe], rax
    mov     rax, [QR_APP + ha_quic_space.next_pn]
    mov     [rbx + ha_quic_conn.cr_first_pn], rax
    dec     rax
    mov     [rbx + ha_quic_conn.cr_last_pn], rax
    mov     [rbx + ha_quic_conn.cr_end_pn], rax
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.cr_start], rax
    mov     byte [rbx + ha_quic_conn.cr_phase], CR_UNVALIDATED
    mov     eax, 1
    ret
.stop:
    call    qr_normal
    xor     eax, eax
    ret
