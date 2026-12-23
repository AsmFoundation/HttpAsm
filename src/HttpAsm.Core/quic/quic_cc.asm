; =============================================================================
; quic/quic_cc.asm - the QUIC connection's congestion control (M4 steps 5b, 5c and 5d; RFC 9002 7 and
; its appendix B, RFC 9438, RFC 9406, RFC 9000 13.4 and 9.4): the controllers, the slow starts, the
; pacer, and ECN - and the hooks of Careful Resume (RFC 9959), which quic/quic_resume.asm holds.
;
; Two controllers answer to one interface, chosen by config.cc (.cc_algorithm): RFC 9002 appendix
; B's NewReno, routine by routine over conn.inc's 5b tail, and (5c) RFC 9438's CUBIC over its 5c
; tail. The entry points:
;   - ha_quic_cc_start (B.3): the initial values - at the connection's start, and again when a move
;     starts the RTT estimate again (RFC 9000 9.4-2#1: quic_path.asm);
;   - ha_quic_cc_acked (B.5): octets newly acknowledged that may grow the window - quic_ack.asm's walk
;     makes B.5's per-packet checks (in flight; sent under the active path's generation, RFC 9000
;     9.4-1; not another path's probing packet; sent after the recovery period's start) and calls it
;     once per ACK frame, after the frame's losses (A.7's order: a loss the frame declares starts a
;     recovery period its own acknowledgments then do not grow);
;   - ha_quic_cc_congestion (B.6): a loss or an ECN-CE increase - a new recovery period unless the
;     packet was sent in the current one, the window cut by the controller's own rule;
;   - ha_quic_cc_persistent (B.8): persistent congestion - the window at its minimum;
;   - (5c) ha_quic_cc_limited: the application-limited state's changes (7.8), which CUBIC's curve
;     leaves out of its time (RFC 9438 4.2-12).
; The window is in octets (B.2); max_datagram_size is the active path's PLPMTU (4c's DPLPMTUD), which
; sizes the initial window (7.2: ten datagrams, at most max(14,720, two)) and the minimum (two) each
; time either is used - but never raises a live window when the PLPMTU grows (RFC 8899 3-3.7#5's MUST
; NOT outranks RFC 9002 7.2-2#1's SHOULD). (5c) No controller grows the window past 2^48 octets
; (QC_WINDOW_MAX: no path has that bandwidth-delay product), which keeps every product CUBIC makes
; within 64 bits, or 128 where a cube needs them.
;
; (5c) CUBIC (RFC 9438): a congestion event keeps 0.7 of the window (beta_cubic, 4.6) - two datagrams
; at least for a loss, one for an ECN-CE count (4.6-7#1), the threshold two at least -, the window
; before it W_max, lowered to 0.85 of it when it had not regained the last W_max (fast convergence,
; 4.7). Congestion avoidance then follows W_cubic(t) = C (t - K)^3 + W_max (C 0.4, K the time back to
; W_max: 4.2) from the first acknowledgment that may grow the window (t_epoch: outside the recovery
; period, as Linux's epoch starts), each acknowledgment of N octets moving the window N x (target -
; cwnd) / cwnd toward W_cubic(t + RTT) held to [cwnd, 1.5 cwnd] (4.4, 4.5), or to Reno's estimate
; W_est when the curve lies below it (the Reno-friendly region, 4.3: alpha_cubic 9/17, then 1 once
; W_est reaches cwnd_prior). After persistent congestion (4.8, the timeout's analog: RFC 9002 7.6.2)
; and after HyStart++ leaves slow start without a loss (4.10-3), the next stage starts with K 0 and
; W_max the window (CB_RESTART). At one datagram, ECN-CE persisting lowers the rate further (4.6-7#2):
; nothing new goes until a probe timeout's time passes, doubled for each such event in a row
; (.ecn_hold - RFC 3168 6.1.2's timer, held in the gate as the pacer holds). NewReno keeps RFC 9002's
; minimum of two datagrams for every event (7.2-4).
;
; (5d) Careful Resume (quic/quic_resume.asm) rides on either controller: ha_quic_cc_start ends it and starts
; its observation, a congestion event that began a recovery period hands it the cut window (it ends
; Reconnaissance, or retreats a jump), persistent congestion ends it, HyStart++'s rise in the round trip ends
; Reconnaissance, and the pacer goes at one window per smoothed RTT - not 1.25 - while a jump is unvalidated
; (qc_gain). Its own routines judge the phases at each packet sent, acknowledgment frame and send call.
;
; (5c) The slow start (config.slow_start, both controllers): RFC 9002 7.3.1's - every octet
; acknowledged - or HyStart++ (RFC 9406) for the initial one, while the threshold is still infinite
; (4.3-11#1): rounds of the Application space's packet numbers (one ends when the packet number sent
; next at its start is acknowledged), the least RTT of each kept; eight samples or more and a least
; RTT 4-16 ms (an eighth of the last round's) above the last round's begin Conservative Slow Start (a
; quarter the growth), a least RTT below CSS's baseline goes back to slow start, five CSS rounds end
; slow start (the threshold the window). L is infinite: we pace (4.3-9). A loss or a CE ends it
; through the controller's reduction (the threshold then finite).
;
; quic_send.asm asks ha_quic_cc_gate before each datagram of the active path: the window (7-7: the
; octets in flight and the datagram within it - the burst's size, or the window's room when that is less,
; 1,200 octets at least: a PLPMTU that grew past the window, which RFC 8899 3-3.7#5 forbids raising then,
; must not hold every datagram for good) and the pacer (7.7); one that may not go becomes a datagram of
; ACK frames alone (7.7-4; such packets are not congestion controlled: RFC 9002 7). PTO probes (7.5-1#1)
; and a close pass both; the one datagram a recovery period's start allows (B.6's MaybeSendOnePacket)
; passes the window once, at the burst's size - spent when it goes (the pacer may hold it for its time),
; and given up by a send that ends with nothing more due (httpasm_quic_send: B.6 sends it as the period
; starts, not whenever the application next fills the window). A reduction - a recovery period,
; persistent congestion - never raises the window: the two-datagram minimum of a PLPMTU that grew could
; exceed it.
;
; The pacer (7.7): a bucket of tokens - octets - filled at 1.25 windows per smoothed RTT (kInitialRtt
; before a sample; (5d) 1.0 while a Careful Resume jump is unvalidated: qc_gain), up to the initial window (7.7-2#2: bursts no larger)
; - or, (M4 step 10, the owner's pick of 2026-12-09) on a path under 1 ms - (M5's client, C4g) by its least RTT -, up to
; 1 ms of the rate, a GSO train at most (qc_bucket: 7.7-2#3's MAY, the measured RTT the path's knowledge) -, filled lazily as each send
; asks. A datagram in flight takes its octets; ACK-only datagrams none. One held back names the time
; the bucket holds the datagram, or 1 ms of the rate if that is more (the quantum - at most the
; bucket: a fast connection wakes about a thousand times a second, not once a packet; to be measured
; in step 5e), in .pace_next, which httpasm_quic_deadline names while CC_PACED says something waits.
;
; ECN (RFC 9000 13.4, the algorithm of its appendix A.4): each path's first ten packets go marked
; ECT(0) (EC_TESTING), then unmarked (EC_UNKNOWN) until an ACK frame's counts validate a marked packet
; newly acknowledged (EC_CAPABLE: every packet marked again); a validation that fails, or every
; marked packet of the test lost, ends marking on the path (EC_FAILED, 13.4.2.2-1; no revalidation).
; Validation runs for an ACK frame that moves the largest acknowledged alone (13.4.2.1-5); one that
; passes and shows the CE count grown is a congestion event at the largest acknowledged packet's send
; time (B.7). The marks that come are counted per space whatever our own state (13.4.1-2:
; quic_ack.asm's ha_quic_received and ha_quic_ack_write).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern ha_quic_cr_start
extern ha_quic_cr_stop
extern ha_quic_cr_congestion

QC_INITIAL_PACKETS  equ 10                  ; kInitialWindow: ten datagrams (7.2-1) ...
QC_INITIAL_FLOOR    equ 14720               ; ... held to max(14,720 octets, two datagrams)
QC_INITIAL_RTT      equ 333000              ; kInitialRtt, microseconds (6.2.2), the pacer's RTT before a sample
QC_PACE_QUANTUM     equ 1000                ; the pacer's quantum: 1 ms of its rate (see the header)
QC_LEAST_ROOM       equ 256                 ; a window's room worth a packet of its own where no acknowledgment is
                                            ; coming to widen it (ha_quic_cc_gate): its headers take some 50
QC_RTT_MAX          equ 1 << 40             ; the pacer's RTT at most (12 days): 4 x it and products of it
                                            ; with an elapsed time below it stay within 64 bits
; (5c) The window's ceiling, any controller's: 2^48 octets (281 TB in flight - a round trip of 37
; minutes at 1 Tb/s). Below it N (the octets one ACK frame acknowledges: at most what was in flight)
; stays under 2^49, and CUBIC's products within their registers.
QC_WINDOW_MAX       equ 1 << 48
; (5c) CUBIC's constants (RFC 9438), as fractions.
QC_BETA_NUM         equ 7                   ; beta_cubic 0.7 (4.6-1#2) = 7 / 10
QC_BETA_DEN         equ 10
QC_FC_NUM           equ 17                  ; fast convergence's (1 + beta_cubic) / 2 = 0.85 = 17 / 20 (4.7)
QC_FC_DEN           equ 20
QC_ALPHA_NUM        equ 9                   ; alpha_cubic = 3 (1 - beta) / (1 + beta) = 0.9 / 1.7 = 9 / 17
QC_ALPHA_SCALE      equ 17                  ; (4.3) - and 17 / 17 once W_est reaches cwnd_prior (4.3-11)
QC_CUBE_DEN         equ 5000000000000000000 ; C = 0.4 datagrams / s^3 (5.1-10#2) over microseconds and
                                            ; octets: C x mds x d^3 / 10^18 = 2 x mds x d^3 / (5 x 10^18)
QC_T_MAX            equ 1 << 40             ; the curve's t at most, us (12 days)
QC_D_MAX            equ 0xFFFFFFFF          ; |t - K| and |K| at most, us (71 minutes): the curve's term is
                                            ; then past the window's ceiling whatever max_datagram_size
QC_PTO_HOLD_MAX     equ 1 << 32             ; the ECN hold's period before its doubling, us at most (71
                                            ; minutes; doubled 30 times at most: below 2^62)
QC_ECN_BACKOFF_MAX  equ 30                  ; the ECN hold's doublings at most (12 days at a 1 ms period)
; (5c) HyStart++'s constants (RFC 9406 4.3-1: the RECOMMENDED values).
HS_MIN_RTT_THRESH   equ 4000                ; MIN_RTT_THRESH, us
HS_MAX_RTT_THRESH   equ 16000               ; MAX_RTT_THRESH, us
HS_MIN_RTT_SHIFT    equ 3                   ; MIN_RTT_DIVISOR 8
HS_N_RTT_SAMPLE     equ 8                   ; N_RTT_SAMPLE
HS_CSS_GROWTH_SHIFT equ 2                   ; CSS_GROWTH_DIVISOR 4 (4.3-7: at least 2)
HS_CSS_ROUNDS       equ 5                   ; CSS_ROUNDS

section .rodata
; The counts' slot (ECT(0) 0, ECT(1) 1, CE 2: the ACK_ECN frame's order) of an IP ECN mark (Not-ECT
; counts nothing: -1).
qc_ecn_slot:
    db  -1, 1, 0, 2

section .text

; -----------------------------------------------------------------------------
; qc_mds - max_datagram_size (RFC 9002 B.2): the active path's PLPMTU (4c's DPLPMTUD; 1,200 octets at
; least). (5d) ha_quic_cc_mds: the same, for quic_resume.asm.
;   In: rbx the connection. Out: rax the octets. Clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_quic_cc_mds:function hidden (ha_quic_cc_mds.end - ha_quic_cc_mds)
align 16
qc_mds:
ha_quic_cc_mds:
    movzx   eax, byte [rbx + ha_quic_conn.active]
    imul    eax, eax, HA_QUIC_PATH_SIZE
    mov     eax, [rbx + ha_quic_conn.paths + rax + ha_quic_pth.mtu]
    ret
.end:

; -----------------------------------------------------------------------------
; qc_initial - kInitialWindow for the active path's datagram size (RFC 9002 7.2-1): ten datagrams, held
; to the larger of 14,720 octets and two datagrams. Also the pacer's bucket (7.7-2#2) - on a path of 1 ms or
; more, and the least it is anywhere (qc_bucket). qc_initial_of:
; the same for a datagram size given in eax (a path that is not active yet). (5d) ha_quic_cc_initial:
; qc_initial, for quic_resume.asm (RFC 9959's IW).
;   In: rbx the connection (qc_initial_of: eax the datagram's size). Out: rax the octets. Clobbers rcx,
;   rdx.
; -----------------------------------------------------------------------------
global ha_quic_cc_initial:function hidden (ha_quic_cc_initial.end - ha_quic_cc_initial)
align 16
qc_initial:
ha_quic_cc_initial:
    call    qc_mds
qc_initial_of:
    mov     eax, eax
    lea     rcx, [rax + rax]                ; two datagrams
    mov     edx, QC_INITIAL_FLOOR
    cmp     rcx, rdx
    cmovb   rcx, rdx                        ; the larger of the two floors
    imul    rax, rax, QC_INITIAL_PACKETS
    cmp     rax, rcx
    cmova   rax, rcx
    ret
ha_quic_cc_initial.end:

; -----------------------------------------------------------------------------
; qc_srtt - the RTT the pacer divides by: smoothed_rtt, kInitialRtt before any sample (RFC 9002 7.7's
; rate, as the PTO's 6.2.2), at least 1 us (a sample can be 0: an ACK in the microsecond its packet
; left) and at most QC_RTT_MAX (an RTT a hostile clock made huge must not overflow the pacer's
; products). (5d) ha_quic_cc_srtt: the same, for quic_resume.asm (the Unvalidated Phase's round trip).
;   In: rbx the connection. Out: rax microseconds. Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_cc_srtt:function hidden (ha_quic_cc_srtt.end - ha_quic_cc_srtt)
align 16
qc_srtt:
ha_quic_cc_srtt:
    mov     eax, QC_INITIAL_RTT
    cmp     qword [rbx + ha_quic_conn.rtt_flags], 0
    je      .done
    mov     rax, [rbx + ha_quic_conn.smoothed_rtt]
    mov     ecx, 1
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     rcx, QC_RTT_MAX
    cmp     rax, rcx
    cmova   rax, rcx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_start - the controller's initial values (RFC 9002 B.3): the window kInitialWindow, the
; threshold infinite, no recovery period, nothing in flight (B.3's bytes_in_flight = 0: a move's old path
; keeps packets in flight, which leave without touching the count - ha_quic_record_release passes over
; an older path generation's -, RFC 9000 9.4-1: they do not count for the new path), nothing counted
; toward congestion avoidance, no RTT sample for persistent congestion (7.6.2-4), the pacer's bucket full
; (the initial window may go at once), nothing held; and ECN tests the path again (RFC 9000 13.4.2: each
; new path), the counts so far its baseline (A.4). At the connection's start (ha_quic_setup), and again
; whenever a move starts the RTT estimate again (quic_path.asm: RFC 9000 9.4-2#1 - the new path's
; capacity is unknown); the window is sized for the path given, which a switch may not have made active
; yet. (Mutation testing: three of these stores are for the reading - equivalent mutants drop each. The
; bucket's stamp: the bucket is full, and the first fill after it caps at full whatever the stamp says,
; then stamps. The recovery period's start: a move's old start lies before every packet the new path
; sends, so none of them is in it. Congestion avoidance's count: the threshold is infinite until a
; congestion event, which zeroes the count first - avoidance never reads what a move leaves.)
; (5c) CUBIC's and HyStart++'s state starts too: no congestion avoidance stage and no W_max (the first
; congestion event's window sets it - an old path's W_max would read as a saturation point to converge
; from), no ECN hold and its doublings none (RFC 9438); HyStart++'s first round ending with the
; acknowledgment of the Application packet number sent next, both rounds' least RTTs infinite, its
; samples none, slow start (RFC 9406 4.2) - the next path's initial slow start is HyStart++'s again
; (4.3-11#1: the threshold infinite again). The rest of the 5c tail is written before it is read: a
; stage's start sets t_epoch, K, W_est and its counts; a congestion event or HyStart++'s exit sets
; cwnd_prior before any stage reads it; CSS's entry sets its baseline and round count; the
; application-limited state's entry its start. (5d) Careful Resume off and its observation from the start
; (ha_quic_cr_start): a move ends a resume wherever it stood (RFC 9000 9.4's reset - the new path at the
; initial window, the old one sent nothing more), and accept arms one only after this.
;   In: rbx the connection, rdi the path (ha_quic_pth) the window is for. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_cc_start:function hidden (ha_quic_cc_start.end - ha_quic_cc_start)
align 16
ha_quic_cc_start:
    mov     eax, [rdi + ha_quic_pth.mtu]
    call    qc_initial_of
    mov     [rbx + ha_quic_conn.cwnd], rax
    mov     [rbx + ha_quic_conn.pace_tokens], rax
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.pace_time], rax
    mov     qword [rbx + ha_quic_conn.ssthresh], -1
    xor     eax, eax
    mov     [rbx + ha_quic_conn.bytes_in_flight], rax
    mov     [rbx + ha_quic_conn.recovery_start], rax
    mov     [rbx + ha_quic_conn.ca_acked], rax
    mov     [rbx + ha_quic_conn.first_sample], rax
    mov     [rbx + ha_quic_conn.pace_next], rax
    mov     [rbx + ha_quic_conn.ecn_marked], eax
    mov     [rbx + ha_quic_conn.ecn_lost], eax
    mov     byte [rbx + ha_quic_conn.ecn_state], EC_TESTING
    mov     byte [rbx + ha_quic_conn.cc_flags], 0
    ; (5c) CUBIC's and HyStart++'s (see the header).
    mov     [rbx + ha_quic_conn.cubic_wmax], rax
    mov     [rbx + ha_quic_conn.ecn_hold], rax
    mov     [rbx + ha_quic_conn.hs_samples], eax
    mov     byte [rbx + ha_quic_conn.cubic_flags], 0
    mov     byte [rbx + ha_quic_conn.ecn_backoff], 0
    mov     byte [rbx + ha_quic_conn.hs_state], HS_SLOW_START
    mov     rax, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.next_pn]
    mov     [rbx + ha_quic_conn.hs_window_end], rax
    mov     rax, -1
    mov     [rbx + ha_quic_conn.hs_last_min], rax
    mov     [rbx + ha_quic_conn.hs_cur_min], rax
    jmp     ha_quic_cr_start                ; (5d; rax alone - it returns to our caller)
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_acked - octets newly acknowledged that may grow the window (RFC 9002 B.5's OnPacketAcked
; past the per-packet checks quic_ack.asm's walk made): nothing while the application leaves the
; window unused (7.8-1: CC_APP_LIMITED, which httpasm_quic_send judges); else slow start adds them up
; to the threshold (7.3.1), and congestion avoidance whatever is left - NewReno's one datagram's size
; for each window acknowledged (7.3.3-2), by Appropriate Byte Counting (RFC 3465 2.1, B.5's integer
; alternative: .ca_acked keeps what has not yet made a window), or (5c) CUBIC's curve (qc_cubic_acked).
; (5c) While the initial slow start runs HyStart++ (config.slow_start, the threshold still infinite:
; RFC 9406 4.3-11#1) the frame goes to qc_hystart, which grows the window by its own rule and watches
; the round - the application-limited state included (its samples count even then). No growth passes
; QC_WINDOW_MAX. (Mutation testing: the test of 0 octets first is a shortcut for the controllers - 0
; octets grow nothing; for HyStart++ it keeps frames that acknowledged nothing in flight out of the
; rounds: such a frame's largest acknowledged elicited nothing, so it took no sample either.)
;   In: rbx the connection, rax the octets, (5c) esi the frame's space, edx 1 when the frame took an
;   RTT sample (latest_rtt: RFC 9002 5.1) - HyStart++'s inputs. Clobbers rax, rcx, rdx, rsi, rdi,
;   r8-r11.
; -----------------------------------------------------------------------------
global ha_quic_cc_acked:function hidden (ha_quic_cc_acked.end - ha_quic_cc_acked)
align 16
ha_quic_cc_acked:
    test    rax, rax
    jz      .done
    ; (5c) HyStart++ while the initial slow start lasts (the threshold infinite until a congestion event
    ; or HyStart++'s own exit sets it).
    cmp     qword [rbx + ha_quic_conn.ssthresh], -1
    jne     .controller
    cmp     byte [rbx + ha_quic_conn.cc_slow_start], HTTPASM_QUIC_SLOW_START_HYSTART
    je      qc_hystart                      ; (it returns to our caller)
.controller:
    test    byte [rbx + ha_quic_conn.cc_flags], CC_APP_LIMITED
    jnz     .done
    mov     rcx, [rbx + ha_quic_conn.cwnd]
    mov     rdx, [rbx + ha_quic_conn.ssthresh]
    sub     rdx, rcx                        ; the room below the threshold
    jbe     .avoidance                      ; at or above it: congestion avoidance
    cmp     rax, rdx
    ja      .crossed
    jmp     qc_grow                         ; slow start: every octet acknowledged (it returns to our caller)
.done:
    ret
.crossed:
    ; The threshold reached within these octets: slow start up to it, the rest toward avoidance (as
    ; Linux's slow start hands its leftover on) - B.5's per-packet test would let the packet that
    ; crosses add all of its octets. (The window then the threshold, below QC_WINDOW_MAX as every
    ; threshold is: set from a window, or by HyStart++ to one.)
    add     [rbx + ha_quic_conn.cwnd], rdx
    sub     rax, rdx
.avoidance:
    cmp     byte [rbx + ha_quic_conn.cc_algorithm], HTTPASM_QUIC_CC_CUBIC
    je      qc_cubic_acked                  ; (5c; it returns to our caller)
    add     rax, [rbx + ha_quic_conn.ca_acked]
    push    rax
    call    qc_mds
    mov     rdx, rax                        ; a datagram's size: the window's step
    pop     rax
.window:
    mov     rcx, [rbx + ha_quic_conn.cwnd]
    cmp     rax, rcx
    jb      .kept
    sub     rax, rcx                        ; a whole window acknowledged: one more datagram
    push    rax
    mov     rax, rdx
    call    qc_grow                         ; (5c: held to the ceiling; rax and rcx alone)
    pop     rax
    jmp     .window
.kept:
    mov     [rbx + ha_quic_conn.ca_acked], rax
    ret
.end:

; -----------------------------------------------------------------------------
; qc_grow - (5c) the window grown by rax octets, held to QC_WINDOW_MAX: no controller grows it past the
; ceiling (a window there stays there - the ABC loop still spends its octets, a window at a time).
;   In: rbx the connection, rax the octets. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
qc_grow:
    mov     rcx, QC_WINDOW_MAX
    add     rax, [rbx + ha_quic_conn.cwnd]
    cmovc   rax, rcx                        ; (a sum past 2^64: past the ceiling too)
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [rbx + ha_quic_conn.cwnd], rax
    ret

; -----------------------------------------------------------------------------
; qc_hystart - (5c) an ACK frame in HyStart++'s initial slow start (RFC 9406 4.2), past ha_quic_cc_acked's
; tests (octets acknowledged in flight; the threshold infinite; config.slow_start HyStart++). First the
; growth, by the state the frame found: every octet in slow start, a quarter in CSS (CSS_GROWTH_DIVISOR,
; rounded down) - min(N, L x SMSS) with L infinite: we pace (4.3-9) -, none while the window goes unused
; (RFC 9002 7.8). Then, for a frame of the Application space - its packet numbers count the rounds -, the
; watch: a sample taken by the frame (latest_rtt, currRTT) lowers the round's least RTT and counts; with
; eight samples or more (N_RTT_SAMPLE: 4.3-6#2), slow start leaves for CSS when the round's least RTT
; reached the last round's plus RttThresh (an eighth of the last round's, held to 4-16 ms) - the last
; round's must be known: the first round has none -, and CSS goes back to slow start when it fell below
; the baseline CSS began at (the exit was spurious). The round ends when the Application space's largest
; acknowledged reaches windowEnd: in CSS that counts a CSS round (the round CSS began in among them), and
; the fifth ends slow start - the threshold the window (congestion avoidance from here: 4.2's "enter
; congestion avoidance"), CUBIC's cwnd_prior the window and its first stage K 0, W_max the window (RFC
; 9438 4.10-3); otherwise the next round starts - its windowEnd the packet number sent next, the least
; RTT moved to the last round's, the samples none. Only samples count toward N_RTT_SAMPLE (4.3-6: "take
; at least N_RTT_SAMPLE RTT samples"), not every frame: a frame without one leaves the RTTs as they were,
; so the checks would answer as at the last sample. (Initial and Handshake frames grow the window and
; take no part in the rounds.) (5d) CSS's entry ends a Careful Resume still in Reconnaissance
; (ha_quic_cr_stop: RFC 9959 4.2.1 - the round trip rising before any jump is the queue building).
;   In: rbx the connection, rax the octets (not 0), esi the space, edx 1 when the frame took an RTT
;   sample. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qc_hystart:
    test    byte [rbx + ha_quic_conn.cc_flags], CC_APP_LIMITED
    jnz     .watch                          ; (no growth: the window goes unused)
    cmp     byte [rbx + ha_quic_conn.hs_state], HS_CSS
    jne     .grow
    shr     rax, HS_CSS_GROWTH_SHIFT        ; CSS: a quarter
.grow:
    call    qc_grow                         ; (rax, rcx: edx kept)
.watch:
    cmp     esi, QS_APPLICATION
    jne     .done
    test    edx, edx
    jz      .round                          ; no sample in this frame
    mov     rax, [rbx + ha_quic_conn.latest_rtt]
    cmp     rax, [rbx + ha_quic_conn.hs_cur_min]
    jae     .counted
    mov     [rbx + ha_quic_conn.hs_cur_min], rax
.counted:
    inc     dword [rbx + ha_quic_conn.hs_samples]
    cmp     dword [rbx + ha_quic_conn.hs_samples], HS_N_RTT_SAMPLE
    jb      .round
    mov     rax, [rbx + ha_quic_conn.hs_cur_min]    ; (finite: a sample just counted)
    cmp     byte [rbx + ha_quic_conn.hs_state], HS_CSS
    je      .css
    ; Slow start: the delay increase, against the last round's least RTT - none in the first round (infinite:
    ; the sum below carries, so no least RTT reaches it).
    mov     rcx, [rbx + ha_quic_conn.hs_last_min]
    mov     rdx, rcx
    shr     rdx, HS_MIN_RTT_SHIFT           ; lastRoundMinRTT / MIN_RTT_DIVISOR ...
    cmp     rdx, HS_MAX_RTT_THRESH
    jbe     .below_max
    mov     edx, HS_MAX_RTT_THRESH          ; ... at most MAX_RTT_THRESH ...
.below_max:
    cmp     rdx, HS_MIN_RTT_THRESH
    jae     .thresh
    mov     edx, HS_MIN_RTT_THRESH          ; ... and at least MIN_RTT_THRESH: RttThresh
.thresh:
    add     rdx, rcx
    jc      .round                          ; (the first round's infinity, or past the clock's range)
    cmp     rax, rdx
    jb      .round
    mov     [rbx + ha_quic_conn.hs_baseline], rax   ; cssBaselineMinRtt: CSS begins
    mov     byte [rbx + ha_quic_conn.hs_state], HS_CSS
    mov     byte [rbx + ha_quic_conn.hs_css_rounds], 0
    call    ha_quic_cr_stop                 ; (5d) the rise ends a Careful Resume's Reconnaissance (rax alone)
    jmp     .round
.css:
    cmp     rax, [rbx + ha_quic_conn.hs_baseline]
    jae     .round
    mov     qword [rbx + ha_quic_conn.hs_baseline], -1  ; spurious: slow start again, HyStart++ with it
    mov     byte [rbx + ha_quic_conn.hs_state], HS_SLOW_START
.round:
    ; (Mutation testing: an unsigned comparison below is an equivalent mutant - the round is judged only for an
    ; Application frame that newly acknowledged something, so the space's largest acknowledged is never -1 here;
    ; signed for the reading.)
    mov     rax, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.largest_acked]
    cmp     rax, [rbx + ha_quic_conn.hs_window_end]
    jl      .done                           ; (signed: -1, nothing acknowledged yet)
    cmp     byte [rbx + ha_quic_conn.hs_state], HS_CSS
    jne     .next
    inc     byte [rbx + ha_quic_conn.hs_css_rounds]
    cmp     byte [rbx + ha_quic_conn.hs_css_rounds], HS_CSS_ROUNDS
    jb      .next
    ; CSS_ROUNDS rounds of CSS: congestion avoidance from the window as it stands.
    mov     rax, [rbx + ha_quic_conn.cwnd]
    mov     [rbx + ha_quic_conn.ssthresh], rax
    mov     [rbx + ha_quic_conn.cubic_prior], rax
    or      byte [rbx + ha_quic_conn.cubic_flags], CB_RESTART
    ret
.next:
    mov     rax, [rbx + ha_quic_conn.hs_cur_min]
    mov     [rbx + ha_quic_conn.hs_last_min], rax
    mov     qword [rbx + ha_quic_conn.hs_cur_min], -1
    mov     dword [rbx + ha_quic_conn.hs_samples], 0
    mov     rax, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size + ha_quic_space.next_pn]
    mov     [rbx + ha_quic_conn.hs_window_end], rax
.done:
    ret

; -----------------------------------------------------------------------------
; qc_cubic_acked - (5c) CUBIC's congestion avoidance (RFC 9438 4.2-4.5) for octets newly acknowledged
; (N, past ha_quic_cc_acked's tests: not application-limited, at or past the threshold). The stage
; starts with the first such acknowledgment (qc_cubic_epoch). t is the stage's time so far - the
; application-limited stretches left out (ha_quic_cc_limited moved t_epoch: 4.2-12) - and 0 for a clock
; that went back. W_est grows first (4.3, Figure 4: alpha_cubic x N / cwnd datagrams; whole datagrams,
; the octets kept x 9 - alpha 9/17 - or x 17 - alpha 1, once W_est reached cwnd_prior: 4.3-11 - against
; 17 windows a datagram; held to the window's ceiling). Then the region: W_cubic(t) below W_est is the
; Reno-friendly region - the window W_est, never lowered (an acknowledgment shrinks nothing; 4.3-8);
; else concave or convex alike (4.4-1, 4.5-3) - the window moves N x (target - cwnd) / cwnd octets
; toward the target, W_cubic(t + RTT) (RTT: smoothed_rtt, kInitialRtt before a sample - qc_srtt) held
; below 1.5 windows and the ceiling and then to the window at least (4.2: the increase never faster than
; slow start's nor slower than none), the division's remainder kept for the next acknowledgment (1/cwnd
; octets: a slow climb near W_max still adds up), never past the target.
;   In: rbx the connection, rax N (not 0; below 2^49 - at most what was in flight). Clobbers rax, rcx,
;   rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
align 16
qc_cubic_acked:
    mov     r8, rax                         ; N
    test    byte [rbx + ha_quic_conn.cubic_flags], CB_EPOCH
    jnz     .staged
    call    qc_cubic_epoch                  ; (r8 kept)
.staged:
    mov     rax, [rbx + ha_quic_conn.now]
    sub     rax, [rbx + ha_quic_conn.cubic_epoch]
    jae     .t
    xor     eax, eax                        ; (the clock went back)
.t:
    mov     r9, rax                         ; t
    ; W_est.
    mov     ecx, QC_ALPHA_NUM
    mov     rax, [rbx + ha_quic_conn.cubic_west]
    cmp     rax, [rbx + ha_quic_conn.cubic_prior]
    jb      .alpha
    mov     ecx, QC_ALPHA_SCALE             ; alpha_cubic 1
.alpha:
    mov     rax, r8
    imul    rax, rcx                        ; N x 9 or 17 (below 2^54)
    add     rax, [rbx + ha_quic_conn.cubic_west_acked]
    mov     rcx, [rbx + ha_quic_conn.cwnd]
    imul    rcx, rcx, QC_ALPHA_SCALE        ; 17 windows (below 2^53)
    xor     edx, edx
    div     rcx                             ; whole datagrams, the rest kept
    mov     [rbx + ha_quic_conn.cubic_west_acked], rdx
    mov     rsi, rax
    call    qc_mds
    imul    rax, rsi                        ; their octets (below 2^56)
    add     rax, [rbx + ha_quic_conn.cubic_west]
    mov     rcx, QC_WINDOW_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    mov     [rbx + ha_quic_conn.cubic_west], rax
    ; The region.
    mov     rax, r9
    call    qc_cubic_w                      ; W_cubic(t) (rcx, rdx, r10, r11)
    mov     rcx, [rbx + ha_quic_conn.cubic_west]
    cmp     rax, rcx
    jae     .curve
    cmp     rcx, [rbx + ha_quic_conn.cwnd]
    jbe     .done                           ; (W_est below the window: kept)
    mov     [rbx + ha_quic_conn.cwnd], rcx  ; Reno-friendly: the window W_est
.done:
    ret
.curve:
    ; Concave or convex: toward the target. (Mutation testing: the saturation of t + RTT is rare to need - t within
    ; 2^40 of 2^64: a clock near 2^64.)
    call    qc_srtt                         ; (rcx)
    add     rax, r9                         ; t + RTT ...
    sbb     rcx, rcx
    or      rax, rcx                        ; ... past 2^64 the clock's end (the curve holds t to 2^40 anyway)
    call    qc_cubic_w                      ; W_cubic(t + RTT)
    mov     rcx, [rbx + ha_quic_conn.cwnd]
    mov     rdx, rcx
    shr     rdx, 1
    add     rdx, rcx                        ; 1.5 windows
    cmp     rax, rdx
    cmova   rax, rdx
    mov     rdx, QC_WINDOW_MAX
    cmp     rax, rdx
    cmova   rax, rdx
    cmp     rax, rcx
    cmovb   rax, rcx                        ; the target, the window at least (last: no difference below 0)
    mov     rdi, rax
    sub     rax, rcx                        ; target - cwnd
    mul     r8                              ; x N (below 2^96)
    add     rax, [rbx + ha_quic_conn.cubic_rem]
    adc     rdx, 0
    div     rcx                             ; / cwnd (a quotient of N / 2 + 1 at most: within 64 bits)
    mov     [rbx + ha_quic_conn.cubic_rem], rdx
    add     rax, rcx
    cmp     rax, rdi
    cmova   rax, rdi                        ; never past the target
    mov     [rbx + ha_quic_conn.cwnd], rax
    ret

; -----------------------------------------------------------------------------
; qc_cubic_epoch - (5c) a congestion avoidance stage begins (RFC 9438 4.2): t_epoch now, cwnd_epoch the
; window; W_est cwnd_epoch (4.3; after a timeout 4.8-2's SHOULD, the same) and its count none, the
; growth's remainder none; K by Figure 2 - cbrt((W_max - cwnd_epoch) / C), the cube root of a negative
; difference negative (a stage that begins above W_max: the curve's convex side from its start, as
; Figure 2 reads literally) -, or, after persistent congestion or HyStart++'s exit without a loss
; (CB_RESTART: 4.8, 4.10-3), K 0 and W_max the window. CB_EPOCH set, CB_RESTART spent.
;   In: rbx the connection. Clobbers rax, rcx, rdx, rsi, rdi, r9-r11 (r8 kept).
; -----------------------------------------------------------------------------
align 16
qc_cubic_epoch:
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.cubic_epoch], rax
    mov     rcx, [rbx + ha_quic_conn.cwnd]  ; cwnd_epoch
    mov     [rbx + ha_quic_conn.cubic_west], rcx
    xor     eax, eax
    mov     [rbx + ha_quic_conn.cubic_west_acked], rax
    mov     [rbx + ha_quic_conn.cubic_rem], rax
    mov     [rbx + ha_quic_conn.cubic_k], rax
    test    byte [rbx + ha_quic_conn.cubic_flags], CB_RESTART
    jz      .k
    mov     [rbx + ha_quic_conn.cubic_wmax], rcx    ; K 0, W_max the window
    jmp     .begun
.k:
    mov     rax, [rbx + ha_quic_conn.cubic_wmax]
    sub     rax, rcx                        ; W_max - cwnd_epoch (both below 2^63: signed; 0 makes K 0)
    mov     rsi, rax                        ; its sign
    jnc     .magnitude
    neg     rax
.magnitude:
    call    qc_cubic_k                      ; |K| (rcx, rdx, rdi, r9-r11; rsi kept)
    test    rsi, rsi
    jns     .positive
    neg     rax
.positive:
    mov     [rbx + ha_quic_conn.cubic_k], rax
.begun:
    and     byte [rbx + ha_quic_conn.cubic_flags], ~CB_RESTART
    or      byte [rbx + ha_quic_conn.cubic_flags], CB_EPOCH
    ret

; -----------------------------------------------------------------------------
; qc_cubic_k - (5c) |K| for a difference |W_max - cwnd_epoch| (RFC 9438 Figure 2, C 0.4 datagrams / s^3):
; the largest K below 2^32 us with 2 x mds x K^3 <= 5 x 10^18 x |difference| - K = cbrt(|difference| /
; (C x mds)) seconds, floored to the microsecond, found bit by bit (32 steps, once a stage); held below
; 2^32 us (71 minutes). Floored, the curve starts at cwnd_epoch or just above it (the cube at K never
; exceeds the difference).
;   In: rbx the connection, rax the difference's magnitude, octets. Out: rax |K|, us. Clobbers rcx, rdx,
;   rdi, r9, r10, r11 (rsi and r8 kept).
; -----------------------------------------------------------------------------
align 16
qc_cubic_k:
    mov     rcx, QC_CUBE_DEN
    mul     rcx
    mov     r9, rax
    mov     r10, rdx                        ; r10:r9, 5 x 10^18 x the difference (below 2^127)
    call    qc_mds
    lea     r11, [rax + rax]                ; 2 x mds
    xor     edi, edi                        ; K so far
    push    rsi
    mov     esi, 1 << 31                    ; the bit tried
.bit:
    lea     rax, [rdi + rsi]
    call    qc_cube                         ; (rcx)
    cmp     rdx, r10
    ja      .over
    jb      .under
    cmp     rax, r9
    ja      .over
.under:
    add     rdi, rsi                        ; within: the bit kept
.over:
    shr     esi, 1
    jnz     .bit
    pop     rsi
    mov     rax, rdi
    ret

; -----------------------------------------------------------------------------
; qc_cube - (5c) 2 x mds x d^3, the cubic term's numerator (C x mds x d^3 / 10^18 for d in microseconds =
; it / (5 x 10^18)).
;   In: rax d (below 2^32), r11 2 x mds (below 2^17). Out: rdx:rax the product (below 2^113). Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
qc_cube:
    mov     rcx, rax
    mul     rcx                             ; d^2 (below 2^64: rdx 0)
    mul     rcx                             ; d^3 (below 2^96)
    mov     rcx, rdx
    imul    rcx, r11                        ; its high part x 2 mds (below 2^49)
    mul     r11                             ; its low part x 2 mds
    add     rdx, rcx
    ret

; -----------------------------------------------------------------------------
; qc_cubic_w - (5c) W_cubic(t) = C (t - K)^3 + W_max (RFC 9438 Figure 1), octets: t held to 2^40 us,
; |t - K| below 2^32 us (the term then past any window), the term 2 x mds x |t - K|^3 / (5 x 10^18)
; floored, added past K and taken away before it (none below 0).
; (Mutation testing: the hold of t to 2^40 matters only for a t past 2^63, whose difference from K would read
; as negative - below that |t - K|'s own hold gives the same term: a clock past 2^63 microseconds, rare.)
;   In: rbx the connection, rax t (us since t_epoch). Out: rax the window, octets. Clobbers rcx, rdx,
;   r10, r11.
; -----------------------------------------------------------------------------
align 16
qc_cubic_w:
    mov     rcx, QC_T_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    sub     rax, [rbx + ha_quic_conn.cubic_k]   ; t - K (|K| below 2^32: no overflow)
    mov     r10, rax                        ; (its sign)
    jns     .magnitude
    neg     rax
.magnitude:
    mov     ecx, QC_D_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    push    rax
    call    qc_mds
    lea     r11, [rax + rax]
    pop     rax
    call    qc_cube                         ; (rcx)
    mov     rcx, QC_CUBE_DEN
    div     rcx                             ; the term (below 2^51: the high part below the divisor)
    mov     rcx, [rbx + ha_quic_conn.cubic_wmax]
    test    r10, r10
    js      .concave
    add     rax, rcx                        ; past K: W_max + the term (below 2^52)
    ret
.concave:
    sub     rcx, rax                        ; before K: W_max - the term ...
    jae     .w
    xor     ecx, ecx                        ; ... none below 0
.w:
    mov     rax, rcx
    ret

; -----------------------------------------------------------------------------
; ha_quic_cc_congestion - a congestion event (RFC 9002 B.6's OnCongestionEvent): a loss, or the peer's
; ECN-CE count grown (B.7). None for a packet sent at or before the current recovery period's start
; (one reduction a period: 7.3.2); else a period starts now, the threshold half the window (7.3.2-2#1,
; kLossReductionFactor), the window the threshold - or the minimum, two datagrams (7.2-4), unless the
; window was below that already (a PLPMTU that grew: a reduction never raises it) -, at once (7.3.2-3
; MAY: no Proportional Rate Reduction), with the one datagram B.6's MaybeSendOnePacket lets past it
; (CC_ONE_MORE: it speeds the lost data's resend). That is NewReno's cut; (5c) CUBIC's is
; qc_cubic_event's (RFC 9438 4.6, 4.7), the period and the one datagram the same. Either way the
; threshold is finite after it: HyStart++, if it ran, is over (RFC 9406 4.2: a loss or an ECN mark ends
; slow start - its "ssthresh = cwnd" taken over by the controller's own, lower threshold). (5d) Then
; Careful Resume, the cut made (ha_quic_cr_congestion): Reconnaissance ends - the cut is normal CC's
; reaction, which stands (RFC 9959 3.2-6.1.1) -, a jump unvalidated or validating retreats.
;   In: rbx the connection, rax the send time of the packet whose loss or mark is the event, (5c) edx
;   the event's kind (CC_EVENT_LOSS, CC_EVENT_ECN: CUBIC's floor differs). Clobbers rax, rcx, rdx, rsi,
;   rdi, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_cc_congestion:function hidden (ha_quic_cc_congestion.end - ha_quic_cc_congestion)
align 16
ha_quic_cc_congestion:
    cmp     rax, [rbx + ha_quic_conn.recovery_start]
    jbe     .done                           ; of the current period (B.5's InCongestionRecovery)
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.recovery_start], rax
    cmp     byte [rbx + ha_quic_conn.cc_algorithm], HTTPASM_QUIC_CC_CUBIC
    jne     .newreno
    call    qc_cubic_event                  ; (5c)
    jmp     ha_quic_cr_congestion           ; (5d; rax, rcx - it returns to our caller)
.newreno:
    mov     rax, [rbx + ha_quic_conn.cwnd]
    mov     rcx, rax                        ; the window before
    shr     rax, 1
    mov     [rbx + ha_quic_conn.ssthresh], rax
    mov     rdx, rax
    call    qc_mds
    add     rax, rax                        ; kMinimumWindow
    cmp     rax, rcx
    cmova   rax, rcx                        ; (no higher than the window was)
    cmp     rdx, rax
    cmovae  rax, rdx                        ; the larger of the threshold and the minimum
    mov     [rbx + ha_quic_conn.cwnd], rax
    mov     qword [rbx + ha_quic_conn.ca_acked], 0
    or      byte [rbx + ha_quic_conn.cc_flags], CC_ONE_MORE
    jmp     ha_quic_cr_congestion           ; (5d; rax, rcx - it returns to our caller)
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; qc_cubic_event - (5c) CUBIC's congestion event (RFC 9438 4.6, Figure 5; 4.7), past
; ha_quic_cc_congestion's recovery period test (which began the period): cwnd_prior the window; W_max
; the window - or, when the window had not regained the last W_max, (1 + beta_cubic) / 2 of it (fast
; convergence, 4.7-1: kept on - a connection cannot tell that it is the only flow, which is when 4.7-5
; would turn it off); the threshold beta_cubic (0.7) x the window, two datagrams at least - the window,
; not flight_size: RFC 9002 7.8's application-limited rule is the "other measures" 4.6-3 and 4.6-4 ask
; for (a window the application left unused never grew) -; the window that same product at once
; (4.6-1#1), at least two datagrams for a loss and one for an ECN-CE count (4.6-7#1: the reductions go
; on down to one datagram), never raised (a PLPMTU that grew: the minimum could pass it). An ECN-CE
; count grown while the window was one datagram already (4.6-7#2: the window can go no lower) holds
; everything new back for a probe timeout's time, doubled for each such event in a row (qc_ecn_hold);
; any other event ends the run. The stage ends (the next begins at the next acknowledgment that may grow
; the window: t_epoch outside the recovery period), a restart pending from persistent congestion with it
; (the stage after this one follows a congestion event: W_max is defined again); the one datagram past
; the window B.6 allows.
;   In: rbx the connection, edx the event's kind. Clobbers rax, rcx, rdx, rsi, rdi, r8, r9.
; -----------------------------------------------------------------------------
align 16
qc_cubic_event:
    mov     esi, edx                        ; the kind
    mov     rcx, [rbx + ha_quic_conn.cwnd]  ; the window before
    mov     [rbx + ha_quic_conn.cubic_prior], rcx
    mov     rax, rcx
    cmp     rcx, [rbx + ha_quic_conn.cubic_wmax]
    jae     .wmax
    imul    rax, rcx, QC_FC_NUM             ; fast convergence (the window below 2^48: below 2^53)
    xor     edx, edx
    mov     edi, QC_FC_DEN
    div     rdi
.wmax:
    mov     [rbx + ha_quic_conn.cubic_wmax], rax
    imul    rax, rcx, QC_BETA_NUM
    xor     edx, edx
    mov     edi, QC_BETA_DEN
    div     rdi
    mov     r8, rax                         ; beta_cubic x the window
    call    qc_mds
    mov     r9, rax                         ; one datagram
    lea     rdi, [rax + rax]                ; two
    mov     rdx, rdi                        ; the window's floor: two for a loss ...
    cmp     esi, CC_EVENT_ECN
    jne     .floor
    mov     rdx, r9                         ; ... one for an ECN-CE count
.floor:
    cmp     rdx, r8
    cmovb   rdx, r8                         ; the product, the floor at least
    cmp     rdx, rcx
    cmova   rdx, rcx                        ; never raised
    mov     [rbx + ha_quic_conn.cwnd], rdx
    cmp     rdi, r8
    cmovb   rdi, r8                         ; the threshold: the product, two datagrams at least
    mov     [rbx + ha_quic_conn.ssthresh], rdi
    cmp     esi, CC_EVENT_ECN
    jne     .run_ends
    cmp     rcx, r9
    ja      .run_ends                       ; (the window was above one datagram)
    call    qc_ecn_hold                     ; (rax, rcx, rdx)
    jmp     .ended
.run_ends:
    mov     byte [rbx + ha_quic_conn.ecn_backoff], 0
.ended:
    and     byte [rbx + ha_quic_conn.cubic_flags], ~(CB_EPOCH | CB_RESTART)
    or      byte [rbx + ha_quic_conn.cc_flags], CC_ONE_MORE
    ret

; -----------------------------------------------------------------------------
; qc_ecn_hold - (5c) CUBIC at one datagram with ECN-CE persisting (RFC 9438 4.6-7#2: the rate "even
; further" down, "by using a retransmission timer with exponential backoff" - RFC 3168 6.1.2: a new
; packet only when the timer expires): nothing ack-eliciting goes until now + a probe timeout's period
; (qc_pto: the RTT parts as they stand - kGranularity and max_ack_delay alone before any sample) held to
; 2^32 us, doubled once for each hold before it in the run (.ecn_backoff, counted up to 30: below 2^62
; in all); a time past the clock's range is the clock's end. The gate holds as the pacer does (the
; deadline names it); PTO probes and a close still pass, and acknowledgments go alone. (Mutation testing:
; the end's saturation is rare to need - now within 2^62 of 2^64.)
;   In: rbx the connection. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qc_ecn_hold:
    call    qc_pto                          ; (rcx, rdx)
    mov     rcx, QC_PTO_HOLD_MAX
    cmp     rax, rcx
    cmova   rax, rcx
    movzx   ecx, byte [rbx + ha_quic_conn.ecn_backoff]
    shl     rax, cl                         ; (30 doublings at most: below 2^62)
    add     rax, [rbx + ha_quic_conn.now]
    sbb     rcx, rcx
    or      rax, rcx                        ; (a carry: the clock's end)
    mov     [rbx + ha_quic_conn.ecn_hold], rax
    cmp     byte [rbx + ha_quic_conn.ecn_backoff], QC_ECN_BACKOFF_MAX
    adc     byte [rbx + ha_quic_conn.ecn_backoff], 0    ; (one more, below the most)
    ret

; -----------------------------------------------------------------------------
; ha_quic_cc_limited - (5c) the application-limited state (RFC 9002 7.8, CC_APP_LIMITED) as
; httpasm_quic_send judged it at a call's end: set when nothing more was due and the window kept a
; datagram's room, cleared when the window or the pacer held something back (quic_send.asm decides; a
; call that stopped for room leaves it). Entering it stamps when; leaving it moves CUBIC's t_epoch later
; by the stretch's length, never past now - the curve's t leaves out the time the window went unused
; (RFC 9438 4.2-12 MUST NOT, 5.8: W_cubic(t) would leap after an idle stretch). The stretch is the
; flag's: acknowledgments grow nothing under it (ha_quic_cc_acked), so it is exactly the time "cwnd has
; not been updated due to application-limited behavior". A stage that began inside it cannot be: a stage
; begins only at an acknowledgment that may grow the window. With no stage running (or under NewReno)
; t_epoch is moved all the same, unread: the next stage's start sets it afresh. (Mutation testing: the
; sum's carry is rare to meet - t_epoch and the stretch each below now: a clock past 2^63.)
;   In: rbx the connection, eax CC_APP_LIMITED (the window went unused) or 0. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_cc_limited:function hidden (ha_quic_cc_limited.end - ha_quic_cc_limited)
align 16
ha_quic_cc_limited:
    movzx   ecx, byte [rbx + ha_quic_conn.cc_flags]
    and     ecx, CC_APP_LIMITED
    cmp     ecx, eax
    je      .done                           ; unchanged
    xor     byte [rbx + ha_quic_conn.cc_flags], CC_APP_LIMITED
    mov     rcx, [rbx + ha_quic_conn.now]
    test    eax, eax
    jz      .ends
    mov     [rbx + ha_quic_conn.cc_limited_at], rcx
    ret
.ends:
    mov     rax, rcx
    sub     rax, [rbx + ha_quic_conn.cc_limited_at]
    jbe     .done                           ; (none elapsed, or the clock went back)
    add     rax, [rbx + ha_quic_conn.cubic_epoch]
    cmovc   rax, rcx
    cmp     rax, rcx
    cmova   rax, rcx                        ; never past now
    mov     [rbx + ha_quic_conn.cubic_epoch], rax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_persistent - persistent congestion declared (RFC 9002 B.8's tail, 7.6.2-6): the window
; reduced to its minimum (two datagrams; one below that already - a PLPMTU that grew - stays: "reduced"),
; no recovery period - slow start again, up to the threshold the losses set -, nothing toward
; avoidance; and min_rtt the newest sample (5.2-5: the path the minimum came from may be gone).
; (Mutation testing: avoidance's count is zeroed by the pass's congestion event already, which runs
; first - only a pass whose every lost packet was sent in the current recovery period (no event) after
; congestion avoidance counted octets reads the zero stored here: rare.) (5c) CUBIC (RFC 9438 4.8,
; "follows Reno to reduce cwnd" - RFC 9002 7.6.2's minimum, as a timeout's loss window in TCP): the
; stage ends, and the first after this one starts with K 0 and W_max and W_est the window it starts at
; (CB_RESTART: 4.8-2) - the threshold is the losses' event's, beta_cubic's. NewReno never reads either
; flag. (Mutation testing: the pass's congestion event ends a running stage first - only a pass whose every
; lost packet was sent in the current recovery period, so no event, while a stage that began after the
; period's start runs reads the stage's end here: rare.) (5d) Careful Resume ends wherever it stood (RFC 9959
; 3.6), and the observation starts again (ha_quic_cr_start): the path persistent congestion came on is not the
; one the rounds so far measured (min_rtt is reset for the same reason, RFC 9002 5.2-5).
;   In: rbx the connection. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_quic_cc_persistent:function hidden (ha_quic_cc_persistent.end - ha_quic_cc_persistent)
align 16
ha_quic_cc_persistent:
    call    qc_mds
    add     rax, rax
    cmp     rax, [rbx + ha_quic_conn.cwnd]
    jae     .kept                           ; (a window at or below the minimum: not raised)
    mov     [rbx + ha_quic_conn.cwnd], rax
.kept:
    xor     eax, eax
    mov     [rbx + ha_quic_conn.recovery_start], rax
    mov     [rbx + ha_quic_conn.ca_acked], rax
    mov     rax, [rbx + ha_quic_conn.latest_rtt]
    mov     [rbx + ha_quic_conn.min_rtt], rax
    and     byte [rbx + ha_quic_conn.cubic_flags], ~CB_EPOCH  ; (5c)
    or      byte [rbx + ha_quic_conn.cubic_flags], CB_RESTART
    jmp     ha_quic_cr_start                ; (5d; rax alone - it returns to our caller)
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_pc_period - the persistent congestion duration (RFC 9002 7.6.1): (smoothed_rtt +
; max(4 rttvar, kGranularity) + max_ack_delay) x kPersistentCongestionThreshold (3: 7.6.1-6) - the
; peer's max_ack_delay whatever the space (unlike the PTO's). Meaningful once a sample was taken
; (quic_loss.asm asks only then: 7.6.2-4). The RTT and its variance are each held to 2^59 first - a
; hostile clock can make them anything - so the sum stays under 2^62 and three times it within 64
; bits; the period itself is held to 2^62 (a time past it reads as never). (5c: the sum is qc_pto's,
; which CUBIC's ECN hold shares.)
;   In: rbx the connection. Out: rax microseconds. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_cc_pc_period:function hidden (ha_quic_cc_pc_period.end - ha_quic_cc_pc_period)
align 16
ha_quic_cc_pc_period:
    call    qc_pto                          ; (rcx, rdx)
    lea     rax, [rax + rax * 2]            ; x kPersistentCongestionThreshold
    mov     rdx, 1 << 62
    cmp     rax, rdx
    cmova   rax, rdx
    ret
.end:

; -----------------------------------------------------------------------------
; qc_pto - the probe timeout's period without its backoff (RFC 9002 6.2.1): smoothed_rtt + max(4 rttvar,
; kGranularity) + the peer's max_ack_delay, whatever the space - the RTT and its variance each held to
; 2^59 first (a hostile clock can make them anything), so the sum stays below 2^62. ha_quic_cc_pc_period's
; base (7.6.1), and (5c) CUBIC's ECN hold's.
;   In: rbx the connection. Out: rax microseconds. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
align 16
qc_pto:
    mov     rdx, 1 << 59
    mov     rax, [rbx + ha_quic_conn.rttvar]
    cmp     rax, rdx
    cmova   rax, rdx
    shl     rax, 2
    mov     ecx, 1000                       ; kGranularity
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     rcx, [rbx + ha_quic_conn.smoothed_rtt]
    cmp     rcx, rdx
    cmova   rcx, rdx
    add     rax, rcx
    imul    rcx, [rbx + ha_quic_conn.peer + httpasm_quic_params.max_ack_delay], 1000   ; (2^14 ms at
    add     rax, rcx                        ; most: httpasm_quic_params_read refused more)
    ret

; -----------------------------------------------------------------------------
; ha_quic_cc_gate - how large the active path's next datagram may be (quic_send.asm asks before each): a
; close passes at the burst's size, and so do PTO probes (RFC 9002 7.5-1#1: never blocked; counted in
; flight all the same, 7.5-1#2); else the window must hold the octets in flight and the datagram (7-7)
; - the burst's size, or the window's room when that is less but 1,200 octets or more (smaller would be
; a silly window: wait for acknowledgments), or past the window the one datagram a recovery period's
; start lets go (CC_ONE_MORE, spent here once the pacer lets it go too: held, it stays owed); or a smaller
; room too, QC_LEAST_ROOM at least, when no acknowledgment is coming (2026-12-23): nothing ack-eliciting is
; in recovery's count, so what fills the window is a DPLPMTUD probe (or another path's packet), which frees
; nothing by itself once it was lost - a tail of data beside it waited for the idle timeout -, and the
; pacer must hold tokens for the datagram (7.7; filled to now first). One held back by the pacer names
; when it may go (.pace_next, CC_PACED). (5c) Before the window, CUBIC's ECN hold (RFC 9438 4.6-7#2,
; qc_ecn_hold): until its time nothing but probes and a close goes - held as the pacer holds, its time
; named the same way (the hold is the controller's rate, not the application's: 7.8-2).
;   In: rbx the connection, rax the datagram's octets at most (the burst's segment size). Out: rax the
;   octets it may take (0: held back - edx then 1 the window holds it, 2 the pacer or the ECN hold
;   does). Clobbers rcx, rdx, rsi, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_cc_gate:function hidden (ha_quic_cc_gate.end - ha_quic_cc_gate)
align 16
ha_quic_cc_gate:
    mov     rsi, rax                        ; the size asked for
    ; (Mutation testing: either of the two close checks alone suffices - QF_CLOSE_OWED and QC_CLOSING are
    ; set together (ha_quic_fail, httpasm_quic_close), and a closing connection sends nothing but its
    ; close; dropping one is an equivalent mutant, dropping both QuicCongestionTests.
    ; ClosesPastTheWindowAndThePacer catches.)
    test    dword [rbx + ha_quic_conn.flags], QF_CLOSE_OWED
    jnz     .go
    cmp     dword [rbx + ha_quic_conn.state], QC_CLOSING
    jae     .go
    movzx   ecx, word [rbx + ha_quic_conn.probes]
    or      cl, [rbx + ha_quic_conn.probes + 2]
    test    ecx, ecx
    jnz     .go                             ; a PTO owes probes: never blocked
    mov     rcx, [rbx + ha_quic_conn.ecn_hold]
    cmp     rcx, [rbx + ha_quic_conn.now]
    ja      .ecn_held                       ; (5c: 0, none, is never past now)
    mov     rcx, [rbx + ha_quic_conn.cwnd]
    sub     rcx, [rbx + ha_quic_conn.bytes_in_flight]
    jbe     .short                          ; nothing left in the window (or past it already)
    ; (Mutation testing: a room equal to the datagram is taken whole either way - by the next test as the
    ; window's room, the same size: "ja" for "jae" below is an equivalent mutant.)
    cmp     rcx, rsi
    jae     .paced                          ; the whole datagram fits
    cmp     rcx, HTTPASM_QUIC_MIN_DATAGRAM
    jb      .short
    mov     rsi, rcx                        ; a smaller datagram, the window's room
    jmp     .paced
.short:
    test    byte [rbx + ha_quic_conn.cc_flags], CC_ONE_MORE
    jz      .window
    ; The one datagram past the window (B.6): paced like any other, and spent only when it goes - the
    ; pacer holding it, the send its time allows takes it.
    call    qc_fill
    cmp     [rbx + ha_quic_conn.pace_tokens], rsi
    jb      .wait
    and     byte [rbx + ha_quic_conn.cc_flags], ~CC_ONE_MORE
    jmp     .go
.paced:
    call    qc_fill
    cmp     [rbx + ha_quic_conn.pace_tokens], rsi
    jae     .go
.wait:
    mov     rax, rsi
    call    qc_wait
    xor     eax, eax
    mov     edx, 2
    ret
.window:
    cmp     rcx, QC_LEAST_ROOM              ; (signed: the window may be past already)
    jl      .full
    mov     eax, [rbx + ha_quic_conn.eliciting_count + QS_INITIAL * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_HANDSHAKE * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_APPLICATION * 4]
    jnz     .full                           ; an acknowledgment, or a probe timeout, opens it
    mov     rsi, rcx
    jmp     .paced
.full:
    xor     eax, eax
    mov     edx, 1
    ret
.ecn_held:
    mov     [rbx + ha_quic_conn.pace_next], rcx
    or      byte [rbx + ha_quic_conn.cc_flags], CC_PACED
    xor     eax, eax
    mov     edx, 2
    ret
.go:
    mov     rax, rsi
    ret
.end:

; -----------------------------------------------------------------------------
; qc_gain - (5d) the pacer's rate in quarters of the window per smoothed RTT: 5 (RFC 9002 7.7's N = 1.25),
; or 4 while a Careful Resume jump is unvalidated (RFC 9959 3.3-5.1.1 and 4.3.2's inter-packet time, RTT x
; MPS / jump_cwnd: the window per RTT and no faster - with the jump half the observation and the least RTT
; above half saved_rtt, never past the rate the observation saw). Branchless: one rule, no path to miss.
;   In: rbx the connection. Out: edx 5 or 4. Clobbers nothing else.
; -----------------------------------------------------------------------------
align 16
qc_gain:
    xor     edx, edx
    cmp     byte [rbx + ha_quic_conn.cr_phase], CR_UNVALIDATED
    setne   dl
    add     edx, 4
    ret

; -----------------------------------------------------------------------------
; qc_bucket - (M4 step 10) the pacer's bucket: the initial window (RFC 9002 7.7-2#2: bursts no larger) - but on a
; path whose least RTT is under QC_BURST_RTT, 1 ms of the pacing rate when that is more, a GSO train at most
; (QC_BURST_MAX): 7.7-2#3's MAY ("A sender with knowledge that the network path to the receiver can absorb larger
; bursts MAY use a higher limit"), the measured RTT standing for that knowledge. The owner's pick of 2026-12-09, of four
; measured options (DESIGN.md's decision log): on loopback the burst of 10 datagrams made every GSO train 10 datagrams,
; and the kernel's cost a train made HTTP/3 cost 1.636 ns an octet of server CPU against 0.861 with this rule (paired
; A/B, 3,486 MB/s against 1,625); the simulator's grid (QuicNetGrid's burst set) found such bursts harmless at 0.2 ms
; and 2 ms, but at 20 ms over a 1 Gbit/s link with a 16-datagram queue they took one flow's goodput from 891 Mbit/s to
; 231 - so they go only where the path is local (the host, the rack, a LAN). 1 ms of the rate is Linux TCP's own burst
; size (tcp_tso_autosize's pacing shift of 10); a connection's first round trips use kInitialRtt (333 ms: no sample yet),
; so its first bursts are the initial window whatever the path.
; (M5's client, C4g) The least RTT says how far the path goes; the smoothed one, which the gate read until then, says how long
; its queues are too. A receiver with room for more than its thread has taken yet holds milliseconds of octets, and a sender on
; its own host was cut to bursts of 10 datagrams for it: 1 MiB uploads cost 19% less CPU by the least, and a fifth more of them went
; a second (worker1, 2026-12-23; answers as before or a little more). Linux TCP sizes its trains by the least RTT too, since 5.18
; (tcp_tso_rtt_log). It remembers the least for five minutes; ours stands until a migration or persistent congestion, so
; a path that grew long under the same addresses - a tunnel that moved - is told by QC_BURST_SRTT, where the grid's harm begins.
;   In: rbx the connection, r9 the RTT qc_srtt answers (1 .. QC_RTT_MAX). Out: rax the bucket's size in octets.
;   Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
QC_BURST_RTT        equ 1000                    ; the least RTT under which bursts pass the initial window, us
QC_BURST_SRTT       equ 20000                   ; and the smoothed one from which they do not, whatever the least, us
QC_BURST_MAX        equ 65535                   ; a burst's octets at most there: a GSO train (UDP's 64 KB datagram)
align 16
qc_bucket:
    call    qc_initial                      ; rax: the initial window (rcx, rdx)
    cmp     r9, QC_BURST_SRTT
    jae     .done                           ; no sample yet (kInitialRtt), or a path no longer near
    cmp     qword [rbx + ha_quic_conn.min_rtt], QC_BURST_RTT
    jae     .done                           ; 1 ms or more: the initial window alone
    push    rax
    call    qc_gain                         ; edx: g quarters of the window an RTT
    imul    ecx, edx, QC_PACE_QUANTUM / 4   ; 1 ms x g / 4 windows an RTT = 250 g windows / RTT
    mov     rax, [rbx + ha_quic_conn.cwnd]
    mul     rcx                             ; (the window below 2^48 and 250 g below 2^11: under 2^59)
    div     r9                              ; 1 ms of the rate, octets (the RTT at least 1)
    mov     ecx, QC_BURST_MAX
    cmp     rax, rcx
    cmova   rax, rcx                        ; a GSO train at most
    pop     rcx
    cmp     rax, rcx
    cmovb   rax, rcx                        ; never below the initial window
.done:
    ret

; -----------------------------------------------------------------------------
; qc_fill - the pacer's bucket filled to now: 1.25 windows per smoothed RTT of elapsed time (RFC 9002
; 7.7's rate, N = 1.25; (5d) 1.0 while a jump is unvalidated - qc_gain), up to the bucket's size (qc_bucket). Four
; RTTs or more fill it whatever the window (at its minimum, two datagrams, they bring ten: the initial
; window at most; a jump's window is past the initial one, so its four windows fill it too), which also
; keeps the 128-bit product's quotient within 64 bits. (M4 step 10) A sub-millisecond path's larger bucket can pass
; what four RTTs bring at a small window (1 ms of the rate is 12.5 windows at a 100 us RTT); four RTTs fill it all the
; same - harmless: the window, not the pacer, holds such a connection to what it may send, and the shortcut is what
; keeps the quotient within 64 bits. A clock that went back only moves the stamp.
;   In: rbx the connection. Clobbers rax, rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
align 16
qc_fill:
    mov     r8, [rbx + ha_quic_conn.now]
    mov     rax, r8
    sub     rax, [rbx + ha_quic_conn.pace_time]
    mov     [rbx + ha_quic_conn.pace_time], r8
    jbe     .done                           ; none elapsed (or the clock went back)
    mov     r8, rax                         ; elapsed
    call    qc_srtt
    mov     r9, rax                         ; the RTT (1 .. 2^40)
    call    qc_bucket                       ; (rcx, rdx) the bucket's size (M4 step 10: was the initial window)
    xchg    rax, r8                         ; r8 the size, rax elapsed
    ; (Mutation testing: the "four RTTs fill it" test is the arithmetic's guard - past four RTTs the
    ; product gives five windows or more, which the bucket's cap takes to full all the same, until
    ; elapsed x 5 windows / 4 RTTs passes 64 bits and the division faults - days of quiet at a
    ; microsecond's RTT with a window of petabytes: rare.)
    lea     rcx, [r9 * 4]
    cmp     rax, rcx
    jae     .full
    call    qc_gain                         ; (5d) edx: g quarters - 5 windows (x 1.25 = x 5 / 4), or 4
    imul    rdx, [rbx + ha_quic_conn.cwnd]  ; g windows (the window at most 2^48: below 2^51)
    mul     rdx                             ; rdx:rax elapsed x g windows
    div     rcx                             ; / 4 RTTs (elapsed < 4 RTTs: below g windows)
    add     rax, [rbx + ha_quic_conn.pace_tokens]
    cmp     rax, r8
    jbe     .tokens
.full:
    mov     rax, r8
.tokens:
    mov     [rbx + ha_quic_conn.pace_tokens], rax
.done:
    ret

; -----------------------------------------------------------------------------
; qc_wait - when the pacer lets a datagram of rax octets go (the bucket short of it): when the bucket
; holds the datagram, or the quantum - 1 ms of the rate, the bucket's size at most - if that is more;
; into .pace_next, CC_PACED set (httpasm_quic_deadline names it). At least 1 us after now (the time is
; rounded up: the bucket holds enough then). (5d) The rate is qc_gain's: 1.25 windows per RTT, or 1.0
; while a jump is unvalidated - qc_fill's, so the time named is when the bucket holds it. (M4 step 10) The bucket is
; qc_bucket's: on a sub-millisecond path the quantum it holds is 1 ms of the rate itself, a GSO train at most - the
; pacer then lets a whole train go about a thousand times a second.
;   In: rbx the connection, rax the octets. Clobbers rax, rcx, rdx, rsi, r8, r9.
; -----------------------------------------------------------------------------
align 16
qc_wait:
    mov     rsi, rax                        ; the datagram
    call    qc_srtt
    mov     r9, rax                         ; the RTT
    call    qc_bucket                       ; (M4 step 10: was the initial window)
    mov     r8, rax                         ; the bucket's size
    ; The quantum: 1,000 us x g / 4 windows / RTT = 250 g windows / RTT (1,250; (5d) 1,000 while a jump is
    ; unvalidated), held to the bucket.
    call    qc_gain                         ; (5d) edx: g
    imul    ecx, edx, QC_PACE_QUANTUM / 4
    mov     rax, [rbx + ha_quic_conn.cwnd]
    mul     rcx
    cmp     rdx, r9
    jae     .bucket                         ; (a quotient past 64 bits: past the bucket anyway)
    div     r9
    cmp     rax, r8
    jbe     .quantum
.bucket:
    mov     rax, r8
.quantum:
    cmp     rax, rsi
    cmovb   rax, rsi                        ; the target: the larger
    sub     rax, [rbx + ha_quic_conn.pace_tokens]   ; the octets still to come (the bucket is short of
                                            ; the datagram, so of the target too)
    call    qc_gain                         ; (5d) edx: g (rax kept)
    mov     esi, edx
    imul    rsi, [rbx + ha_quic_conn.cwnd]  ; g windows: the rate's octets per 4 RTTs (the datagram's size,
                                            ; which rsi held, is in the target already)
    ; Their time: octets x 4 RTTs / g windows, rounded up.
    lea     rcx, [r9 * 4]
    mul     rcx
    mov     rcx, rsi
    add     rax, rcx
    adc     rdx, 0
    sub     rax, 1
    sbb     rdx, 0                          ; + g windows - 1: the division rounds up
    div     rcx                             ; (octets <= the bucket and 4 RTTs <= 2^42: no overflow)
    add     rax, [rbx + ha_quic_conn.now]
    jnc     .timed
    mov     rax, -1                         ; (past the clock's range)
.timed:
    mov     [rbx + ha_quic_conn.pace_next], rax
    or      byte [rbx + ha_quic_conn.cc_flags], CC_PACED
    ret

; -----------------------------------------------------------------------------
; ha_quic_cc_paced - a datagram's octets taken from the pacer's bucket: one that put a packet in flight
; (quic_send.asm asks for those alone - CC_FLIGHT -; ACK frames alone pay nothing, RFC 9002 7.7-4); a PTO
; probe that went past an empty bucket leaves it empty, not owing.
;   In: rbx the connection, rax the octets. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_quic_cc_paced:function hidden (ha_quic_cc_paced.end - ha_quic_cc_paced)
align 16
ha_quic_cc_paced:
    neg     rax
    add     rax, [rbx + ha_quic_conn.pace_tokens]
    jnc     .empty                          ; (more taken than held: the bucket empty)
    mov     [rbx + ha_quic_conn.pace_tokens], rax
    ret
.empty:
    mov     qword [rbx + ha_quic_conn.pace_tokens], 0
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ecn_mark - the ECN mark the active path's next burst carries (RFC 9000 13.4.2, A.4): ECT(0)
; while the path's test runs (its first ten packets: quic_send.asm counts them) or once ECN proved
; capable; else Not-ECT.
;   In: rbx the connection. Out: eax HTTPASM_QUIC_ECN_ECT0 or HTTPASM_QUIC_ECN_NOT_ECT. Clobbers
;   nothing else.
; -----------------------------------------------------------------------------
global ha_quic_ecn_mark:function hidden (ha_quic_ecn_mark.end - ha_quic_ecn_mark)
align 16
ha_quic_ecn_mark:
    mov     eax, HTTPASM_QUIC_ECN_ECT0
    cmp     byte [rbx + ha_quic_conn.ecn_state], EC_TESTING
    je      .done
    cmp     byte [rbx + ha_quic_conn.ecn_state], EC_CAPABLE
    je      .done
    xor     eax, eax                        ; HTTPASM_QUIC_ECN_NOT_ECT
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ecn_sent - a packet that went marked ECT(0) (its record QR_ECT0): counted in its space (no
; ECT(0) count of the peer's may pass it: 13.4.2.1) and, while the path's test runs, toward its ten -
; the tenth ends the test (EC_UNKNOWN: unmarked until an ACK validates). The burst under way when the
; tenth went keeps its mark (its datagrams share one IP header), and its tail counts toward the test
; too: "every marked packet lost" (ha_quic_ecn_lost) must mean every one, not ten of more.
;   In: rbx the connection, esi the space (rsi zero-extended). Clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_quic_ecn_sent:function hidden (ha_quic_ecn_sent.end - ha_quic_ecn_sent)
align 16
ha_quic_ecn_sent:
    inc     qword [rbx + ha_quic_conn.ect0_sent + rsi * 8]
    cmp     byte [rbx + ha_quic_conn.ecn_state], EC_UNKNOWN
    ja      .done                           ; capable (failed marks nothing): not the test's
    inc     dword [rbx + ha_quic_conn.ecn_marked]   ; (EC_UNKNOWN: the tail of the burst the tenth ended)
    cmp     dword [rbx + ha_quic_conn.ecn_marked], EC_TEST_PACKETS
    jb      .done
    mov     byte [rbx + ha_quic_conn.ecn_state], EC_UNKNOWN
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ecn_lost - a packet of the path's test (marked, under the active path's generation) declared
; lost: when every packet the test marked is lost and the test is over, the marks are taken for what
; lost them (RFC 9000 13.4.2: "If all packets marked with non-zero ECN codepoints are subsequently
; lost, it can disable marking"; A.4) - EC_FAILED. Losses once ECN proved capable are congestion's.
;   In: rbx the connection. Clobbers nothing else.
; -----------------------------------------------------------------------------
global ha_quic_ecn_lost:function hidden (ha_quic_ecn_lost.end - ha_quic_ecn_lost)
align 16
ha_quic_ecn_lost:
    ; (Mutation testing: the first test is a shortcut - a count no state but testing and unknown reads,
    ; and the second test ends a capable or failed path's pass all the same: an equivalent mutant.)
    cmp     byte [rbx + ha_quic_conn.ecn_state], EC_UNKNOWN
    ja      .done                           ; capable, or failed already
    inc     dword [rbx + ha_quic_conn.ecn_lost]
    cmp     byte [rbx + ha_quic_conn.ecn_state], EC_UNKNOWN
    jne     .done                           ; the test still marking: not every mark is out yet
    push    rax
    mov     eax, [rbx + ha_quic_conn.ecn_lost]
    cmp     eax, [rbx + ha_quic_conn.ecn_marked]
    pop     rax
    jb      .done
    mov     byte [rbx + ha_quic_conn.ecn_state], EC_FAILED
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ecn_count - a packet taken counts its datagram's ECN mark (.rx_ecn) in its space (RFC 9000
; 13.4.1: once for each coalesced packet; duplicates and packets that did not open never reach here).
;   In: rbx the connection, r11d the space (as ha_quic_received holds it). Out: eax 1 when the mark is
;   CE (an ack-eliciting packet so marked is acknowledged at once: 13.2.1), else 0. Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_quic_ecn_count:function hidden (ha_quic_ecn_count.end - ha_quic_ecn_count)
align 16
ha_quic_ecn_count:
    movzx   eax, byte [rbx + ha_quic_conn.rx_ecn]
    lea     rcx, [rel qc_ecn_slot]
    movsx   ecx, byte [rcx + rax]
    test    ecx, ecx
    js      .none                           ; Not-ECT: nothing to count
    lea     eax, [r11 + r11 * 2]
    add     ecx, eax                        ; the space's three counts, this mark's
    inc     qword [rbx + ha_quic_conn.ecn_recv + rcx * 8]
    xor     eax, eax
    cmp     byte [rbx + ha_quic_conn.rx_ecn], HTTPASM_QUIC_ECN_CE
    sete    al
    ret
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ecn_acked - an ACK frame that moved a space's largest acknowledged, its ECN counts judged
; (RFC 9000 13.4.2.1; never for one that did not move it: 13.4.2.1-5). Nothing once ECN failed on the
; path. Validation fails - EC_FAILED, marking ends (13.4.2.2-1, -3#2) - for an ACK frame without counts
; that newly acknowledges a marked packet; a count below the last that validated (they only grow); an
; ECT(0) count past the packets we marked in the space, an ECT(1) count at all (we never mark it);
; or ECT(0) and CE grown by less than the marked packets newly acknowledged. Passed: the counts kept;
; a marked packet newly acknowledged proves the path (EC_CAPABLE: marking goes on, 13.4.2.2-3#1); and
; a CE count grown is a congestion event at the largest acknowledged packet's send time (RFC 9002 B.7).
;   In: rbx the connection, esi the space, rdi the frame (its type, ecn[3]), ecx the marked packets it
;   newly acknowledged, rdx the largest newly acknowledged packet's send time. Clobbers rax, rcx, rdx,
;   rsi, rdi, r8-r10.
; -----------------------------------------------------------------------------
global ha_quic_ecn_acked:function hidden (ha_quic_ecn_acked.end - ha_quic_ecn_acked)
align 16
ha_quic_ecn_acked:
    cmp     byte [rbx + ha_quic_conn.ecn_state], EC_FAILED
    je      .done
    lea     r8d, [rsi + rsi * 2]
    lea     r8, [rbx + ha_quic_conn.ecn_peer + r8 * 8]  ; the space's counts that validated last
    cmp     qword [rdi + httpasm_quic_frame.type], HTTPASM_QUIC_FRAME_ACK_ECN
    je      .counts
    test    ecx, ecx
    jnz     .failed                         ; marked packets acknowledged, and no counts
    ret
.counts:
    mov     rax, [rdi + httpasm_quic_frame.ecn]         ; ECT(0)
    mov     r9, [rdi + httpasm_quic_frame.ecn + 16]     ; CE
    cmp     rax, [r8]
    jb      .failed
    cmp     qword [rdi + httpasm_quic_frame.ecn + 8], 0
    jne     .failed                         ; ECT(1): never ours (and a count below the last one, 0,
                                            ; cannot be: the peer's ECT(1) kept is always 0)
    cmp     r9, [r8 + 16]
    jb      .failed
    cmp     rax, [rbx + ha_quic_conn.ect0_sent + rsi * 8]
    ja      .failed
    mov     r10, rax
    sub     r10, [r8]                       ; ECT(0)'s growth
    mov     rsi, r9
    sub     rsi, [r8 + 16]                  ; CE's
    add     r10, rsi
    mov     ecx, ecx
    cmp     r10, rcx
    jb      .failed
    ; Validated: the counts kept; a marked packet newly acknowledged proves the path.
    mov     [r8], rax
    mov     [r8 + 16], r9
    test    ecx, ecx
    jz      .ce
    mov     byte [rbx + ha_quic_conn.ecn_state], EC_CAPABLE
.ce:
    test    rsi, rsi
    jz      .done
    mov     rax, rdx
    mov     edx, CC_EVENT_ECN               ; (5c: CUBIC's floor is one datagram for it)
    jmp     ha_quic_cc_congestion           ; (B.7: the largest acknowledged's send time)
.failed:
    mov     byte [rbx + ha_quic_conn.ecn_state], EC_FAILED
.done:
    ret
.end:
