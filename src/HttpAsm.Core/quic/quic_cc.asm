; =============================================================================
; quic/quic_cc.asm - the QUIC connection's congestion control (M4 step 5b; RFC 9002 7 and its
; appendix B, RFC 9000 13.4 and 9.4): the controller, the pacer, and ECN.
;
; The controller is RFC 9002 appendix B's NewReno, routine by routine, over conn.inc's 5b tail; its
; entry points are the interface every controller answers to (CUBIC joins with step 5c, chosen by
; config.cc - .cc_algorithm):
;   - ha_quic_cc_start (B.3): the initial values - at the connection's start, and again when a move
;     starts the RTT estimate again (RFC 9000 9.4-2#1: quic_path.asm);
;   - ha_quic_cc_acked (B.5): octets newly acknowledged that may grow the window - quic_ack.asm's walk
;     makes B.5's per-packet checks (in flight; sent under the active path's generation, RFC 9000
;     9.4-1; not another path's probing packet; sent after the recovery period's start) and calls it
;     once per ACK frame, after the frame's losses (A.7's order: a loss the frame declares starts a
;     recovery period its own acknowledgments then do not grow);
;   - ha_quic_cc_congestion (B.6): a loss or an ECN-CE increase - a new recovery period unless the
;     packet was sent in the current one;
;   - ha_quic_cc_persistent (B.8): persistent congestion - the window at its minimum.
; The window is in octets (B.2); max_datagram_size is the active path's PLPMTU (4c's DPLPMTUD), which
; sizes the initial window (7.2: ten datagrams, at most max(14,720, two)) and the minimum (two) each
; time either is used - but never raises a live window when the PLPMTU grows (RFC 8899 3-3.7#5's MUST
; NOT outranks RFC 9002 7.2-2#1's SHOULD).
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
; before a sample), up to the initial window (7.7-2#2: bursts no larger), filled lazily as each send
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

QC_INITIAL_PACKETS  equ 10                  ; kInitialWindow: ten datagrams (7.2-1) ...
QC_INITIAL_FLOOR    equ 14720               ; ... held to max(14,720 octets, two datagrams)
QC_INITIAL_RTT      equ 333000              ; kInitialRtt, microseconds (6.2.2), the pacer's RTT before a sample
QC_PACE_QUANTUM     equ 1000                ; the pacer's quantum: 1 ms of its rate (see the header)
QC_RTT_MAX          equ 1 << 40             ; the pacer's RTT at most (12 days): 4 x it and products of it
                                            ; with an elapsed time below it stay within 64 bits

section .rodata
; The counts' slot (ECT(0) 0, ECT(1) 1, CE 2: the ACK_ECN frame's order) of an IP ECN mark (Not-ECT
; counts nothing: -1).
qc_ecn_slot:
    db  -1, 1, 0, 2

section .text

; -----------------------------------------------------------------------------
; qc_mds - max_datagram_size (RFC 9002 B.2): the active path's PLPMTU (4c's DPLPMTUD; 1,200 octets at
; least).
;   In: rbx the connection. Out: rax the octets. Clobbers nothing else.
; -----------------------------------------------------------------------------
align 16
qc_mds:
    movzx   eax, byte [rbx + ha_quic_conn.active]
    imul    eax, eax, HA_QUIC_PATH_SIZE
    mov     eax, [rbx + ha_quic_conn.paths + rax + ha_quic_pth.mtu]
    ret

; -----------------------------------------------------------------------------
; qc_initial - kInitialWindow for the active path's datagram size (RFC 9002 7.2-1): ten datagrams, held
; to the larger of 14,720 octets and two datagrams. Also the pacer's bucket (7.7-2#2). qc_initial_of:
; the same for a datagram size given in eax (a path that is not active yet).
;   In: rbx the connection (qc_initial_of: eax the datagram's size). Out: rax the octets. Clobbers rcx,
;   rdx.
; -----------------------------------------------------------------------------
align 16
qc_initial:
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

; -----------------------------------------------------------------------------
; qc_srtt - the RTT the pacer divides by: smoothed_rtt, kInitialRtt before any sample (RFC 9002 7.7's
; rate, as the PTO's 6.2.2), at least 1 us (a sample can be 0: an ACK in the microsecond its packet
; left) and at most QC_RTT_MAX (an RTT a hostile clock made huge must not overflow the pacer's
; products).
;   In: rbx the connection. Out: rax microseconds. Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
qc_srtt:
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
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_acked - octets newly acknowledged that may grow the window (RFC 9002 B.5's OnPacketAcked
; past the per-packet checks quic_ack.asm's walk made): nothing while the application leaves the
; window unused (7.8-1: CC_APP_LIMITED, which httpasm_quic_send judges); else slow start adds them up
; to the threshold (7.3.1), and congestion avoidance whatever is left - one datagram's size for each
; window acknowledged (7.3.3-2), by Appropriate Byte Counting (RFC 3465 2.1, B.5's integer
; alternative: .ca_acked keeps what has not yet made a window). (Mutation testing: the test of 0 octets
; first is a shortcut - 0 octets change nothing either way: an equivalent mutant drops it.)
;   In: rbx the connection, rax the octets. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_cc_acked:function hidden (ha_quic_cc_acked.end - ha_quic_cc_acked)
align 16
ha_quic_cc_acked:
    test    rax, rax
    jz      .done
    test    byte [rbx + ha_quic_conn.cc_flags], CC_APP_LIMITED
    jnz     .done
    mov     rcx, [rbx + ha_quic_conn.cwnd]
    mov     rdx, [rbx + ha_quic_conn.ssthresh]
    sub     rdx, rcx                        ; the room below the threshold
    jbe     .avoidance                      ; at or above it: congestion avoidance
    cmp     rax, rdx
    ja      .crossed
    add     [rbx + ha_quic_conn.cwnd], rax  ; slow start: every octet acknowledged
.done:
    ret
.crossed:
    ; The threshold reached within these octets: slow start up to it, the rest toward avoidance (as
    ; Linux's slow start hands its leftover on) - B.5's per-packet test would let the packet that
    ; crosses add all of its octets.
    add     [rbx + ha_quic_conn.cwnd], rdx
    sub     rax, rdx
.avoidance:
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
    add     [rbx + ha_quic_conn.cwnd], rdx
    jmp     .window
.kept:
    mov     [rbx + ha_quic_conn.ca_acked], rax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_congestion - a congestion event (RFC 9002 B.6's OnCongestionEvent): a loss, or the peer's
; ECN-CE count grown (B.7). None for a packet sent at or before the current recovery period's start
; (one reduction a period: 7.3.2); else a period starts now, the threshold half the window (7.3.2-2#1,
; kLossReductionFactor), the window the threshold - or the minimum, two datagrams (7.2-4), unless the
; window was below that already (a PLPMTU that grew: a reduction never raises it) -, at once (7.3.2-3
; MAY: no Proportional Rate Reduction), with the one datagram B.6's MaybeSendOnePacket lets past it
; (CC_ONE_MORE: it speeds the lost data's resend).
;   In: rbx the connection, rax the send time of the packet whose loss or mark is the event. Clobbers
;   rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_cc_congestion:function hidden (ha_quic_cc_congestion.end - ha_quic_cc_congestion)
align 16
ha_quic_cc_congestion:
    cmp     rax, [rbx + ha_quic_conn.recovery_start]
    jbe     .done                           ; of the current period (B.5's InCongestionRecovery)
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.recovery_start], rax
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
; congestion avoidance counted octets reads the zero stored here: rare.)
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
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_pc_period - the persistent congestion duration (RFC 9002 7.6.1): (smoothed_rtt +
; max(4 rttvar, kGranularity) + max_ack_delay) x kPersistentCongestionThreshold (3: 7.6.1-6) - the
; peer's max_ack_delay whatever the space (unlike the PTO's). Meaningful once a sample was taken
; (quic_loss.asm asks only then: 7.6.2-4). The RTT and its variance are each held to 2^59 first - a
; hostile clock can make them anything - so the sum stays under 2^62 and three times it within 64
; bits; the period itself is held to 2^62 (a time past it reads as never).
;   In: rbx the connection. Out: rax microseconds. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_cc_pc_period:function hidden (ha_quic_cc_pc_period.end - ha_quic_cc_pc_period)
align 16
ha_quic_cc_pc_period:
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
    lea     rax, [rax + rax * 2]            ; x kPersistentCongestionThreshold
    mov     rdx, 1 << 62
    cmp     rax, rdx
    cmova   rax, rdx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_cc_gate - how large the active path's next datagram may be (quic_send.asm asks before each): a
; close passes at the burst's size, and so do PTO probes (RFC 9002 7.5-1#1: never blocked; counted in
; flight all the same, 7.5-1#2); else the window must hold the octets in flight and the datagram (7-7)
; - the burst's size, or the window's room when that is less but 1,200 octets or more (smaller would be
; a silly window: wait for acknowledgments), or past the window the one datagram a recovery period's
; start lets go (CC_ONE_MORE, spent here once the pacer lets it go too: held, it stays owed) -, and the
; pacer must hold tokens for the datagram (7.7; filled to now first). One held back by the pacer names
; when it may go (.pace_next, CC_PACED).
;   In: rbx the connection, rax the datagram's octets at most (the burst's segment size). Out: rax the
;   octets it may take (0: held back - edx then 1 the window holds it, 2 the pacer does). Clobbers rcx,
;   rdx, rsi, r8, r9.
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
    xor     eax, eax
    mov     edx, 1
    ret
.go:
    mov     rax, rsi
    ret
.end:

; -----------------------------------------------------------------------------
; qc_fill - the pacer's bucket filled to now: 1.25 windows per smoothed RTT of elapsed time (RFC 9002
; 7.7's rate, N = 1.25), up to the initial window. Four RTTs or more fill it whatever the window (at
; its minimum, two datagrams, they bring ten: the initial window at most), which also keeps the 128-bit
; product's quotient within 64 bits. A clock that went back only moves the stamp.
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
    call    qc_initial                      ; (rcx, rdx) the bucket's size
    xchg    rax, r8                         ; r8 the size, rax elapsed
    ; (Mutation testing: the "four RTTs fill it" test is the arithmetic's guard - past four RTTs the
    ; product gives five windows or more, which the bucket's cap takes to full all the same, until
    ; elapsed x 5 windows / 4 RTTs passes 64 bits and the division faults - days of quiet at a
    ; microsecond's RTT with a window of petabytes: rare.)
    lea     rcx, [r9 * 4]
    cmp     rax, rcx
    jae     .full
    mov     rdx, [rbx + ha_quic_conn.cwnd]
    lea     rdx, [rdx + rdx * 4]            ; 5 windows (x 1.25 = x 5 / 4)
    mul     rdx                             ; rdx:rax elapsed x 5 windows
    div     rcx                             ; / 4 RTTs (elapsed < 4 RTTs: below 5 windows)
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
; rounded up: the bucket holds enough then).
;   In: rbx the connection, rax the octets. Clobbers rax, rcx, rdx, rsi, r8, r9.
; -----------------------------------------------------------------------------
align 16
qc_wait:
    mov     rsi, rax                        ; the datagram
    call    qc_srtt
    mov     r9, rax                         ; the RTT
    call    qc_initial
    mov     r8, rax                         ; the bucket's size
    ; The quantum: 1,000 us x 1.25 windows / RTT = 1,250 windows / RTT, held to the bucket.
    mov     rax, [rbx + ha_quic_conn.cwnd]
    mov     ecx, QC_PACE_QUANTUM * 5 / 4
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
    ; Their time: octets x 4 RTTs / 5 windows, rounded up.
    lea     rcx, [r9 * 4]
    mul     rcx
    mov     rcx, [rbx + ha_quic_conn.cwnd]
    lea     rcx, [rcx + rcx * 4]
    add     rax, rcx
    adc     rdx, 0
    sub     rax, 1
    sbb     rdx, 0                          ; + 5 windows - 1: the division rounds up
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
    jmp     ha_quic_cc_congestion           ; (B.7: the largest acknowledged's send time)
.failed:
    mov     byte [rbx + ha_quic_conn.ecn_state], EC_FAILED
.done:
    ret
.end:
