; =============================================================================
; quic/quic_loss.asm - the QUIC connection's loss recovery (M4 step 5a; RFC 9002 5-6 and its
; appendix A, RFC 9000 13.3): which of our packets are lost, the probe timeout, and what a lost or
; probed packet carried sent again.
;
; The model is RFC 9002 appendix A's, routine by routine, over the records 4a-2 keeps of every packet
; sent (quic_ack.asm's rings, one per packet number space, in sending order) and the per-space state
; conn.inc's 5a tail holds beside them:
;   - sent (A.5): an in-flight record counts in .bytes_in_flight, an ack-eliciting one in its space's
;     .eliciting_count, its send time the space's PTO base (.eliciting_time);
;   - released (acknowledged, declared lost, or forgotten with its space): every way a record leaves
;     flight goes through ha_quic_record_release, which marks it QR_ACKED and takes it out of both
;     counts once - so they stay exact whatever order acknowledgments, losses and discards come in;
;   - lost (6.1, A.10): after an ACK frame that newly acknowledged something, each record not released
;     at or below the largest acknowledged is lost when three later numbers were acknowledged
;     (kPacketThreshold) or it was sent 9/8 of an RTT ago (kTimeThreshold, at least kGranularity);
;     the others leave the space's .loss_time at the earliest moment one would be;
;   - the timer (A.8): one per connection, .loss_timer - the earliest loss time, else the probe
;     timeout over the spaces with ack-eliciting packets in flight (the Application space once the
;     handshake is confirmed), none for a server at its amplification limit, and a client's
;     anti-deadlock PTO with nothing in flight while it is unsure the server validated its address.
;     It is armed where A.8 arms it - a packet in flight sent, an ACK that newly acknowledged, the
;     timer's own run, a space discarded, a datagram that may lift a server's limit - and kept, rather
;     than recomputed at each deadline, because the anti-deadlock PTO counts from the moment it was
;     armed (A.8: now + the period).
;     (M5 step C4a) Two cases A.8's pseudocode leaves without a timer have one here, each a connection that
;     would otherwise stand still until its idle timeout, its peer waiting as it does: CRYPTO octets of a
;     handshake space due with nothing of the space in flight - a client's Finished, declared lost or never
;     sent, that the congestion window holds behind 0-RTT or 1-RTT data no peer can acknowledge before it has
;     that Finished (RFC 9002 7-7 lets a packet past the window on a PTO alone) -; and a client's
;     anti-deadlock PTO with nothing but 0-RTT packets in flight (6.2.2.1-3#1 asks for it until a Handshake
;     packet is acknowledged, "even if there are no packets in flight"; A.8 looks for a space in flight
;     first, finds the Application space, and stops there);
;   - the timer's run (A.9): a loss time due declares that space's losses; else the PTO ran out: the
;     backoff doubles, and probes are owed - two in the space whose PTO ran out, one in each other
;     space with ack-eliciting packets in flight (or CRYPTO octets held) - each carrying what the space's
;     oldest unreleased packets carried, queued again without declaring them lost (6.2-3); quic_send.asm
;     turns a probe owed with nothing to carry into a PING - but for a client's Initial space (the owner's "Repeat the
;     hello", after M4): when its PTO's first probe takes the whole recovery window - a one-datagram
;     ClientHello - the second repeats it (conn.inc's .hello_again), so either datagram brings the whole
;     hello (6.2.4-4#2) and no server meets an Initial of ours without it.
;
; Retransmission is by frame (RFC 9000 13.3), never by packet: a lost or reclaimed record's CRYPTO
; octets join its space's recovery window (conn.inc's .crypto_rec_next/_end, sent before new CRYPTO
; octets), HANDSHAKE_DONE and NEW_TOKEN are owed again, and its frame records go to quic_flow.asm's
; ha_quic_frames_lost, which owes each kind again by its own rule (13.3's list: stream data into the
; stream's recovery window; the newest MAX_* value; a BLOCKED frame while still blocked at that
; limit; RESET_STREAM and STOP_SENDING while they matter; connection IDs through quic_cid.asm) - and
; never ACK, PADDING, PING, PATH_CHALLENGE or PATH_RESPONSE (their own timers), DATAGRAM (RFC 9221 5.2)
; or CONNECTION_CLOSE.
;
; (5b) Each loss pass tells the congestion controller (quic_cc.asm) what B.8's OnPacketsLost does: a
; congestion event at the latest send time among the lost packets that count - in flight, sent under
; the active path's generation (RFC 9000 9.4-1), neither a DPLPMTUD probe (14.4-2: its size lost it) nor
; another path's (RFC 9002 7: the controller is the active path's) - and persistent congestion (7.6)
; when a run of lost ack-eliciting packets sent after the first RTT sample (7.6.2-3, -4), nothing
; acknowledged between them in any space (7.6.2-5#1: this space by its ring; the others by theirs, as
; far as they hold records - beyond that 7.6.2-5#2's MAY), spans more than the persistent congestion
; period (7.6.1). A packet of the path's ECN test declared lost counts toward the test's end (RFC 9000
; 13.4.2). The losses a full Initial or Handshake ring forces (quic_ack.asm's ha_quic_sent) tell the
; controller nothing: no network said anything.
;
; (5e) The second probe timeout in a row - nothing acknowledged for twice the backed-off period - is
; DPLPMTUD's black hole when the active path's datagrams are larger than BASE_PLPMTU (RFC 8899 4.3's
; third indicator): quic_path.asm's ha_quic_pmtu_black_hole returns the PLPMTU to 1,200 octets before
; the probes the timeout owes are built, so they get through a path that lost its larger MTU.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern ha_quic_path_room
extern ha_quic_frames_lost
extern ha_quic_cc_congestion
extern ha_quic_cc_persistent
extern ha_quic_cc_pc_period
extern ha_quic_ecn_lost
extern ha_quic_cr_sent
extern ha_quic_pmtu_black_hole
extern ha_quic_flow_heads

QL_PACKET_THRESHOLD equ 3                   ; kPacketThreshold (RFC 9002 6.1.1-1#1: never less than 3)
QL_GRANULARITY      equ 1000                ; kGranularity, microseconds (6.1.2-6#2: 1 ms)
QL_INITIAL_RTT      equ 333000              ; kInitialRtt, microseconds (6.2.2-1#2: 333 ms)
QL_PTO_PROBES       equ 2                   ; probes in the space whose PTO ran out (6.2.4-1#2: up to two
                                            ; datagrams, so one loss cannot make the next PTO expire too)
QL_PERIOD_MAX       equ 1 << 62             ; a backed-off period saturates here rather than wrap
QL_BLACK_HOLE       equ 2                   ; (5e) the probe timeouts in a row that read as a black hole when
                                            ; the PLPMTU is above BASE_PLPMTU (the first is often a lost
                                            ; tail alone; the second, nothing acknowledged for three periods)

section .text

; -----------------------------------------------------------------------------
; ha_quic_loss_sent - a packet just recorded (RFC 9002 A.5's OnPacketSent): an in-flight one counts in
; the bytes in flight (the active path's: its record carries the current path generation); an
; ack-eliciting one in its space's count, its send time the space's PTO base
; (6.2.1); then the timer is armed again - an in-flight packet moves it (the PTO's base, or a client's
; anti-deadlock timer, which nothing in flight armed). A packet not in flight (an ACK alone, unpadded)
; moves nothing: A.5 arms the timer for in-flight packets alone.
;   A DPLPMTUD probe (QR_PROBE) is in flight - it takes the path's capacity like any packet (RFC 9000
;   14.4) - but does not count toward the PTO, as ngtcp2 keeps its probes from PTO's count: RFC 8899's
;   PROBE_TIMER decides a probe's fate (4c's quic_path.asm), its loss says only "too large", and a
;   probe that its size lost on an idle connection would otherwise bring PTO probes the connection never
;   needed (an idle connection probes nothing: RFC8899-4.3-6#1) - but data the window holds behind it alone has
;   one (ha_quic_held_timer). Another path's probing packet
;   (QR_ALTERNATE) neither: path validation times its own challenges (RFC 9000 8.2.1-3, 8.2.4), and a
;   PTO probe on the active path could answer for nothing lost on another. ha_quic_record_release counts
;   alike. (5d) Careful Resume's packet numbers follow every in-flight Application packet
;   (quic/quic_resume.asm's ha_quic_cr_sent: the initial data's end, the jump's last packets), counted in
;   flight first - a jump's window spent ends the Unvalidated Phase there.
;   In: rbx the connection, esi its space (rsi zero-extended: a 32-bit write made it), r8 its record.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_loss_sent:function hidden (ha_quic_loss_sent.end - ha_quic_loss_sent)
align 16
ha_quic_loss_sent:
    movzx   eax, word [r8 + ha_quic_record.flags]
    test    eax, QR_IN_FLIGHT
    jz      .done
    movzx   ecx, word [r8 + ha_quic_record.size]
    add     [rbx + ha_quic_conn.bytes_in_flight], rcx
    or      byte [rbx + ha_quic_conn.cc_flags], CC_FLIGHT   ; (5b) the pacer's: its datagram pays
    call    ha_quic_cr_sent                 ; (5d; rax, rcx, rdx - rsi and r8 kept)
    movzx   eax, word [r8 + ha_quic_record.flags]
    ; (Every ack-eliciting packet is in flight - RFC 9002 2 - and quic_send.asm sets both flags together,
    ; so the count is taken inside the in-flight branch.)
    and     eax, QR_ACK_ELICITING | QR_PROBE | QR_ALTERNATE
    cmp     eax, QR_ACK_ELICITING
    jne     .armed                          ; not ack-eliciting, a DPLPMTUD probe, or another path's
    inc     dword [rbx + ha_quic_conn.eliciting_count + rsi * 4]
    mov     rcx, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.eliciting_time + rsi * 8], rcx
.armed:
    jmp     ha_quic_loss_timer
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_record_release - a record released: acknowledged (quic_ack.asm), declared lost
; (ha_quic_record_lost), or forgotten with its space (ha_quic_loss_forget). Marked QR_ACKED and taken out
; of the bytes in flight and its space's ack-eliciting count (a DPLPMTUD probe was never in that count:
; ha_quic_loss_sent) - every way a record leaves flight comes through here, once (one released already
; is left as it is), which is what keeps both counts exact whatever order acknowledgments, losses and
; discards come in. (5b) The bytes in flight are the active path's controller's, started at 0 with it
; when a move starts it again (ha_quic_cc_start; RFC 9002 B.3): a record sent under an older path
; generation left them then (RFC 9000 9.4-1), and its release leaves them as they are; the ack-eliciting
; count is recovery's, whatever the path, and counts it out.
;   In: rbx the connection, esi its space (rsi zero-extended), r8 the record. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_quic_record_release:function hidden (ha_quic_record_release.end - ha_quic_record_release)
align 16
ha_quic_record_release:
    movzx   eax, word [r8 + ha_quic_record.flags]
    test    eax, QR_ACKED
    jnz     .done
    or      word [r8 + ha_quic_record.flags], QR_ACKED
    test    eax, QR_IN_FLIGHT
    jz      .done
    mov     ecx, [rbx + ha_quic_conn.path_gen]
    cmp     cx, [r8 + ha_quic_record.gen]
    jne     .other_path                     ; (5b) an older path's: out of the count since the move
    movzx   ecx, word [r8 + ha_quic_record.size]
    sub     [rbx + ha_quic_conn.bytes_in_flight], rcx
.other_path:
    and     eax, QR_ACK_ELICITING | QR_PROBE | QR_ALTERNATE
    cmp     eax, QR_ACK_ELICITING
    jne     .done
    dec     dword [rbx + ha_quic_conn.eliciting_count + rsi * 4]
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_record_lost - a record declared lost: by ha_quic_loss_detect (RFC 9002 6.1), or (quic_ack.asm's
; ha_quic_sent) pushed out of a full Initial or Handshake ring before anything released it - a record
; no ring holds could be neither acknowledged nor lost later, so it is taken for lost then. Released
; (QR_LOST beside QR_ACKED: a late ACK naming it finds it released and changes nothing); its STREAM frames
; leave their streams' in-flight counts (FL_COUNT); and - unless a PTO reclaimed it already
; (QR_RECLAIMED: the probe that carried its content has a record of its own, whose loss sends it again)
; - what it carried is queued again (FL_QUEUE). One released already is left as it is.
;   In: rbx the connection, esi its space (rsi zero-extended), r8 the record. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_quic_record_lost:function hidden (ha_quic_record_lost.end - ha_quic_record_lost)
align 16
ha_quic_record_lost:
    test    word [r8 + ha_quic_record.flags], QR_ACKED
    jnz     .done
    call    ha_quic_record_release          ; (rax and rcx alone: esi and r8 kept)
    or      word [r8 + ha_quic_record.flags], QR_LOST
    mov     edx, FL_COUNT | FL_QUEUE
    test    word [r8 + ha_quic_record.flags], QR_RECLAIMED
    jz      .mode
    mov     edx, FL_COUNT                   ; (its content went in a probe already)
.mode:
    jmp     ql_requeue
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ql_requeue - a record's packet's content by the mode (conn.inc's FL_*), the record itself untouched
; (released by the loss that called, or left in flight by a PTO's reclaim). FL_QUEUE: what it carried owed
; again (RFC 9000 13.3) - its CRYPTO octets into its space's recovery window, widened to take them (so one
; loss sends exactly its range again, two far apart what lies between); HANDSHAKE_DONE owed again unless a
; copy was acknowledged (13.3-3.16); NEW_TOKEN owed again (a fresh token is made). Either mode: its frame
; records to quic_flow.asm's ha_quic_frames_lost (FL_COUNT moves the streams' in-flight counts there). A
; record of a space whose keys went holds nothing to send: ha_quic_loss_forget emptied its ring.
;   In: rbx the connection, esi its space (rsi zero-extended), r8 the record, edx the mode. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ql_requeue:
    push    r12
    push    r13
    push    r14
    mov     r12, r8
    mov     r13d, esi
    mov     r14d, edx
    test    r14d, FL_QUEUE
    jz      .frames
    test    word [r12 + ha_quic_record.flags], QR_CRYPTO
    jz      .done_frame
    mov     rdx, [r12 + ha_quic_record.crypto_offset]
    movzx   ecx, word [r12 + ha_quic_record.crypto_length]
    add     rcx, rdx                        ; the range's end
    mov     rax, [rbx + ha_quic_conn.crypto_rec_next + r13 * 8]
    cmp     rax, [rbx + ha_quic_conn.crypto_rec_end + r13 * 8]
    jb      .widen
    ; An empty window becomes the range.
    mov     [rbx + ha_quic_conn.crypto_rec_next + r13 * 8], rdx
    mov     [rbx + ha_quic_conn.crypto_rec_end + r13 * 8], rcx
    jmp     .done_frame
.widen:
    cmp     rdx, rax
    jae     .widen_end
    mov     [rbx + ha_quic_conn.crypto_rec_next + r13 * 8], rdx
.widen_end:
    cmp     rcx, [rbx + ha_quic_conn.crypto_rec_end + r13 * 8]
    jbe     .done_frame
    mov     [rbx + ha_quic_conn.crypto_rec_end + r13 * 8], rcx
.done_frame:
    test    word [r12 + ha_quic_record.flags], QR_DONE
    jz      .token
    test    dword [rbx + ha_quic_conn.flags], QF_DONE_ACKED
    jnz     .token                          ; acknowledged in another packet: no more of it
    or      dword [rbx + ha_quic_conn.flags], QF_DONE_OWED
.token:
    test    word [r12 + ha_quic_record.flags], QR_TOKEN
    jz      .frames
    or      dword [rbx + ha_quic_conn.flags], QF_TOKEN_OWED
.frames:
    mov     r8, r12
    mov     r9d, r14d
    call    ha_quic_frames_lost             ; (nothing unless QR_FRAMES)
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_loss_acked - the end of RFC 9002 A.7's OnAckReceived, after an ACK frame that newly
; acknowledged packets of a space (quic_ack.asm calls it then alone: A.7 returns early when nothing was
; newly acknowledged): the space's losses detected (A.10), the PTO's backoff reset - unless a client is
; not yet sure the server validated its address (A.7: an acknowledgment of its Initial alone keeps the
; backoff, so a server its amplification limit holds is still probed at the growing period) -, and the
; timer armed again.
;   In: rbx the connection, esi the space. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_loss_acked:function hidden (ha_quic_loss_acked.end - ha_quic_loss_acked)
align 16
ha_quic_loss_acked:
    sub     rsp, 8
    call    ha_quic_loss_detect
    call    ha_quic_peer_validated
    test    eax, eax
    jz      .kept
    mov     dword [rbx + ha_quic_conn.pto_count], 0
.kept:
    add     rsp, 8
    jmp     ha_quic_loss_timer
.end:

; -----------------------------------------------------------------------------
; ha_quic_peer_validated - RFC 9002 A.8's PeerCompletedAddressValidation: a server, always (a client
; validates the server's address implicitly); a client once an ACK of one of its Handshake packets came
; (the server opened it, so it validated the client's address: RFC 9000 8.1) or the handshake is
; confirmed. Until then a client arms its PTO with nothing in flight (6.2.2.1-3#1) and keeps its backoff
; when an acknowledgment comes (A.7).
;   In: rbx the connection. Out: eax 1 or 0. Clobbers nothing else.
; -----------------------------------------------------------------------------
align 16
ha_quic_peer_validated:
    mov     eax, 1
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER | QF_CONFIRMED
    jnz     .done
    cmp     qword [rbx + ha_quic_conn.spaces + QS_HANDSHAKE * ha_quic_space_size + ha_quic_space.largest_acked], 0
    jge     .done                           ; (-1: none acknowledged)
    xor     eax, eax
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_loss_detect - RFC 9002 6.1 / A.10's DetectAndRemoveLostPackets for a space: every record not
; released, numbered at or below the space's largest acknowledged, is lost when the largest is three
; numbers or more past it (kPacketThreshold, 6.1.1) or it was sent a loss delay ago or more - 9/8 of the
; larger of the latest and the smoothed RTT (kInitialRtt as the smoothed RTT before any sample, the
; latest 0: A.4), never under kGranularity (6.1.2) -; each other one sets the space's loss time to when it
; would be (6.1.2-3: the earliest such). Records above the largest acknowledged are the PTO's (6.2-3:
; it declares nothing lost). The space's loss time is cleared first: what is left short of its loss sets
; it again. (5b) Then the controller hears of the pass's losses (the file's header: B.8's congestion
; event, then persistent congestion) - the runs of lost packets judged as the walk meets an acknowledged
; record (it breaks a run: 7.6.2's "none of the packets sent between ... are acknowledged") and at its end.
;   In: rbx the connection, esi the space. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_loss_detect:function hidden (ha_quic_loss_detect.end - ha_quic_loss_detect)
align 16
ha_quic_loss_detect:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 48                         ; [rsp] the loss delay; (5b) [rsp+8] the congestion event's
                                            ; send time (0: none); [rsp+16] the current run's first lost
                                            ; packet's send time (0: no run), [rsp+24] its last's;
                                            ; [rsp+32] 1 once a run spans persistent congestion's
                                            ; period; [rsp+40] a run's span (.judge's)
    xor     eax, eax
    mov     [rsp + 8], rax
    mov     [rsp + 16], rax
    mov     [rsp + 32], rax
    mov     ebp, esi
    imul    eax, esi, ha_quic_space_size
    lea     r12, [rbx + ha_quic_conn.spaces + rax]
    mov     qword [rbx + ha_quic_conn.loss_time + rbp * 8], 0
    mov     r13, [r12 + ha_quic_space.largest_acked]
    test    r13, r13
    js      .done                           ; nothing acknowledged in the space yet (-1)
    ; The loss delay.
    mov     rax, QL_INITIAL_RTT
    cmp     qword [rbx + ha_quic_conn.rtt_flags], 0
    je      .delay
    mov     rax, [rbx + ha_quic_conn.smoothed_rtt]
    mov     rcx, [rbx + ha_quic_conn.latest_rtt]
    cmp     rcx, rax
    cmova   rax, rcx
.delay:
    mov     rcx, rax
    shr     rcx, 3
    add     rax, rcx                        ; x 9/8 (kTimeThreshold)
    mov     ecx, QL_GRANULARITY
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     [rsp], rax
    xor     r15d, r15d                      ; the next record's position from the oldest
.record:
    cmp     r15d, [r12 + ha_quic_space.sent_count]
    jae     .done
    mov     eax, [r12 + ha_quic_space.sent_head]
    add     eax, r15d
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     r14, rdx
    shl     r14, HA_QUIC_RECORD_SHIFT
    add     r14, [r12 + ha_quic_space.sent]
    inc     r15d
    test    word [r14 + ha_quic_record.flags], QR_ACKED
    jz      .unreleased
    ; Released already: (5b) an acknowledged one - not declared lost - between lost packets ends the run
    ; persistent congestion is judged over (7.6.2: none sent between them acknowledged).
    test    word [r14 + ha_quic_record.flags], QR_LOST
    jnz     .record
    call    .judge
    jmp     .record
.unreleased:
    mov     rax, [r14 + ha_quic_record.pn]
    cmp     rax, r13
    ja      .done                           ; past the largest acknowledged: so is every later record
                                            ; (the ring is in sending order, numbers ascending)
    mov     rcx, r13
    sub     rcx, rax
    cmp     rcx, QL_PACKET_THRESHOLD
    jae     .lost                           ; three numbers or more past it acknowledged
    mov     rax, [r14 + ha_quic_record.time]
    add     rax, [rsp]                      ; when time declares it lost
    cmp     rax, [rbx + ha_quic_conn.now]
    jbe     .lost
    mov     rcx, [rbx + ha_quic_conn.loss_time + rbp * 8]
    test    rcx, rcx
    jz      .loss_time
    cmp     rax, rcx
    jae     .record
.loss_time:
    mov     [rbx + ha_quic_conn.loss_time + rbp * 8], rax
    jmp     .record
.lost:
    ; (5b) What the loss tells the controller (B.8), for a packet of the active path's generation alone
    ; (RFC 9000 9.4-1: the old path's losses say nothing of the new one): a marked packet counts toward
    ; the ECN test's losses; one in flight - neither a DPLPMTUD probe (14.4-2) nor another path's - moves
    ; the congestion event's send time up; an ack-eliciting one sent after the first RTT sample (7.6.2-3,
    ; -4) extends the run of losses persistent congestion is judged over.
    movzx   eax, word [r14 + ha_quic_record.flags]
    mov     ecx, [rbx + ha_quic_conn.path_gen]
    cmp     cx, [r14 + ha_quic_record.gen]
    jne     .released
    ; (Mutation testing: while a path's test runs or waits every marked packet precedes every unmarked one,
    ; so a pass that loses an unmarked packet loses every marked one before it, or one was acknowledged -
    ; which a frame that moves the largest validates first: counting unmarked losses too differs only for a
    ; marked packet acknowledged by a frame that did not move the largest, rare.)
    test    eax, QR_ECT0
    jz      .unmarked
    call    ha_quic_ecn_lost                ; (clobbers nothing)
.unmarked:
    mov     ecx, eax
    and     ecx, QR_IN_FLIGHT | QR_PROBE | QR_ALTERNATE
    cmp     ecx, QR_IN_FLIGHT
    jne     .released
    ; (Mutation testing: the walk runs in sending order, so each lost record is the latest so far - the
    ; "latest" test is for the reading: an equivalent mutant drops it.)
    mov     rcx, [r14 + ha_quic_record.time]
    cmp     rcx, [rsp + 8]
    jbe     .event_kept
    mov     [rsp + 8], rcx
.event_kept:
    ; (Mutation testing: a packet in flight that elicits nothing is a padded Initial of ACK frames alone -
    ; lost after the first sample within a run only in the handshake's last moments: rare.)
    test    eax, QR_ACK_ELICITING
    jz      .released
    mov     rdx, [rbx + ha_quic_conn.first_sample]
    ; (Mutation testing: losses before any sample come from a frame that gave none - its largest
    ; acknowledged packet elicited nothing - before any frame did: rare.)
    test    rdx, rdx
    jz      .released                       ; no RTT sample yet (7.6.2-4)
    cmp     rcx, rdx
    jbe     .released                       ; sent before it (B.8: lost.time_sent > first_rtt_sample)
    cmp     qword [rsp + 16], 0
    jne     .run_on
    mov     [rsp + 16], rcx                 ; a run starts
.run_on:
    mov     [rsp + 24], rcx                 ; its latest packet so far
.released:
    mov     esi, ebp
    mov     r8, r14
    call    ha_quic_record_lost
    jmp     .record
.done:
    ; (5b) B.8: the congestion event first, then persistent congestion (the last run judged too). (Mutation
    ; testing: the walk ends past the largest acknowledged, whose record - released, not lost - closed the
    ; run already, unless a loss declared that packet before: rare.)
    call    .judge
    mov     rax, [rsp + 8]
    test    rax, rax
    jz      .eventless
    mov     edx, CC_EVENT_LOSS              ; (5c)
    call    ha_quic_cc_congestion
.eventless:
    cmp     qword [rsp + 32], 0
    je      .out
    call    ha_quic_cc_persistent
.out:
    add     rsp, 48
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; .judge (called: the frame's slots lie 8 further) - (5b) the current run of lost packets closed and judged
; (RFC 9002 7.6.2): persistent congestion when its span - its first packet's send time to its last's -
; exceeds the period (7.6.1) and no other space acknowledged a packet sent within it (ql_acked_between;
; this space's acknowledged records ended the run as the walk met them). Clobbers rax, rcx, rdx, rdi,
; rsi, r8-r11.
.judge:
    mov     rdi, [rsp + 8 + 16]             ; the run's first (0: none)
    test    rdi, rdi
    jz      .judged
    mov     qword [rsp + 8 + 16], 0         ; closed, whatever the verdict
    mov     rsi, [rsp + 8 + 24]             ; its last
    mov     rax, rsi
    sub     rax, rdi
    mov     [rsp + 8 + 40], rax             ; the span
    call    ha_quic_cc_pc_period            ; (rcx, rdx alone: rdi, rsi kept)
    cmp     [rsp + 8 + 40], rax
    jbe     .judged                         ; (it must exceed the period: 7.6.2)
    mov     edx, ebp
    call    ql_acked_between
    test    eax, eax
    jnz     .judged
    mov     qword [rsp + 8 + 32], 1
.judged:
    ret
.end:

; -----------------------------------------------------------------------------
; ql_acked_between - (5b) whether a space other than the one given acknowledged a packet sent strictly
; within a run of losses (RFC 9002 7.6.2-5#1: persistent congestion considers every space): a record its
; ring still holds, released and not declared lost, its send time inside. Records a ring already dropped
; (released, at its head) cannot be told apart - acknowledged or lost - and count as neither: 7.6.2-5#2's
; MAY (state for the acknowledged space alone) for them.
;   In: rbx the connection, rdi the run's first send time, rsi its last, edx the space to pass over. Out:
;   eax 1 when such a packet exists, else 0. Clobbers rcx, r8, r9.
; -----------------------------------------------------------------------------
align 16
ql_acked_between:
    push    r12
    push    r13
    push    r14
    xor     r12d, r12d                      ; the space
.space:
    ; (Mutation testing: the run's own space holds no acknowledged record inside it - the walk closed the
    ; run at each - so passing over it is for the time: an equivalent mutant scans it too.)
    cmp     r12d, edx
    je      .space_next
    imul    eax, r12d, ha_quic_space_size
    lea     r13, [rbx + ha_quic_conn.spaces + rax]
    xor     r14d, r14d                      ; the next record's position from the oldest
.record:
    cmp     r14d, [r13 + ha_quic_space.sent_count]
    jae     .space_next
    mov     eax, [r13 + ha_quic_space.sent_head]
    add     eax, r14d
    mov     r9d, edx                        ; (div takes rdx)
    xor     edx, edx
    div     dword [r13 + ha_quic_space.sent_capacity]
    mov     r8, rdx
    mov     edx, r9d
    shl     r8, HA_QUIC_RECORD_SHIFT
    add     r8, [r13 + ha_quic_space.sent]
    inc     r14d
    movzx   ecx, word [r8 + ha_quic_record.flags]
    ; (Mutation testing: another space's record declared lost within the run, still in its ring behind an
    ; older record in flight there: rare.)
    and     ecx, QR_ACKED | QR_LOST
    cmp     ecx, QR_ACKED
    jne     .record                         ; in flight, or lost: not acknowledged
    mov     rcx, [r8 + ha_quic_record.time]
    cmp     rcx, rdi
    jbe     .record
    cmp     rcx, rsi
    jae     .record
    mov     eax, 1
    jmp     .out
.space_next:
    inc     r12d
    cmp     r12d, QS_COUNT
    jb      .space
    xor     eax, eax
.out:
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ql_earliest_loss - RFC 9002 A.8's GetLossTimeAndSpace: the earliest of the spaces' loss times that are
; set. (A.8's pseudo-code would take a later space's unset time - 0 - for an earlier one: the time it
; means is the earliest set one.)
;   In: rbx the connection. Out: rax the time (0: none), edx its space. Clobbers rcx, r8.
; -----------------------------------------------------------------------------
align 16
ql_earliest_loss:
    xor     eax, eax
    xor     edx, edx
    xor     ecx, ecx
.space:
    mov     r8, [rbx + ha_quic_conn.loss_time + rcx * 8]
    test    r8, r8
    jz      .next
    test    rax, rax
    jz      .take
    cmp     r8, rax
    jae     .next
.take:
    mov     rax, r8
    mov     edx, ecx
.next:
    inc     ecx
    cmp     ecx, QS_COUNT
    jb      .space
    ret

; -----------------------------------------------------------------------------
; ql_period - a space's probe timeout period with its backoff (RFC 9002 6.2.1, A.8): (smoothed_rtt +
; max(4 rttvar, kGranularity)) x 2^pto_count - from kInitialRtt and half that as its variance before any
; sample (6.2.2, A.4) -, with the peer's max_ack_delay x 2^pto_count added in the Application space alone
; (6.2.1: Initial and Handshake packets are acknowledged at once, never delayed on purpose). Held at
; 2^62 microseconds: with no idle timeout to end a connection whose peer went, the backoff keeps
; doubling, and the period must not wrap (a time past it reads as none: ha_quic_pto_time).
;   In: rbx the connection, esi the space. Out: rax microseconds. Clobbers rcx, rdx, r9.
; -----------------------------------------------------------------------------
align 16
ql_period:
    mov     rax, QL_INITIAL_RTT
    mov     ecx, QL_INITIAL_RTT / 2
    cmp     qword [rbx + ha_quic_conn.rtt_flags], 0
    je      .variance
    mov     rax, [rbx + ha_quic_conn.smoothed_rtt]
    mov     rcx, [rbx + ha_quic_conn.rttvar]
.variance:
    shl     rcx, 2
    cmp     rcx, QL_GRANULARITY
    jae     .sum
    mov     ecx, QL_GRANULARITY
.sum:
    add     rax, rcx
    cmp     esi, QS_APPLICATION
    jne     .backoff
    imul    rcx, [rbx + ha_quic_conn.peer + httpasm_quic_params.max_ack_delay], 1000   ; (2^14 ms at
    add     rax, rcx                        ; most: httpasm_quic_params_read refused more)
.backoff:
    ; The period doubled pto_count times: shifted, and the shift undone to see that nothing fell off
    ; the top (x86's shift flags tell nothing of a shift by more than one).
    mov     ecx, [rbx + ha_quic_conn.pto_count]
    cmp     ecx, 62
    jae     .saturated
    mov     rdx, rax
    shl     rax, cl
    mov     r9, rax
    shr     r9, cl
    cmp     r9, rdx
    jne     .saturated
    mov     rdx, QL_PERIOD_MAX
    cmp     rax, rdx
    ja      .saturated
    ret
.saturated:
    mov     rax, QL_PERIOD_MAX
    ret

; -----------------------------------------------------------------------------
; ql_crypto_due - (M5 step C4a) whether a handshake space has CRYPTO octets to send: declared lost (its
; recovery window) or never sent. Asked of a space with nothing ack-eliciting in flight, where they are held
; - by the congestion window, else they would have gone with the last send call -, and where RFC 9002 A.8
; sees nothing to time. The Application space's CRYPTO data (a server's tickets) never holds a handshake up,
; and its PTO needs none of this: a full window is its own packets in flight. A space whose keys were
; discarded sends nothing, whatever its buffer kept.
;   In: rbx the connection, esi the space (rsi zero-extended). Out: the carry flag set when it has.
;   Clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
ql_crypto_due:
    cmp     esi, QS_APPLICATION
    je      .done                           ; (equal: the carry flag clear)
    imul    eax, esi, ha_quic_space_size
    test    dword [rbx + ha_quic_conn.spaces + rax + ha_quic_space.flags], SF_DISCARDED
    jnz     .done                           ; (test clears the carry flag)
    mov     rax, [rbx + ha_quic_conn.crypto_rec_next + rsi * 8]
    cmp     rax, [rbx + ha_quic_conn.crypto_rec_end + rsi * 8]
    jb      .done
    imul    ecx, esi, ha_quic_crypto_size
    mov     rax, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_next]
    cmp     rax, [rbx + ha_quic_conn.crypto + rcx + ha_quic_crypto.send_length]
.done:
    ret

; -----------------------------------------------------------------------------
; ha_quic_pto_time - RFC 9002 A.8's GetPtoTimeAndSpace: with nothing ack-eliciting in flight (a client's
; anti-deadlock PTO: ha_quic_loss_timer asks then alone), now + the period, in the Handshake space when
; the Handshake write key is there and else the Initial (6.2.2.1-3#2/#3); else the earliest of each
; space's last ack-eliciting send time + its period, over the spaces with ack-eliciting packets in flight
; - the Application space only once the handshake is confirmed (6.2.1-7: before that the peer may not
; have the keys to acknowledge it, and A.8 stops at it then, so the earlier spaces' time stands).
;   (M5 step C4a) A handshake space with nothing in flight but CRYPTO octets due (ql_crypto_due: the window
;   holds them) is timed like one in flight: from its last ack-eliciting packet - the timeout the lost packet
;   would have had - or, none ever sent in it, from now (the moment the send call held them: the timer is
;   kept). And with no handshake space timed, a client whose address the server may not have validated keeps
;   its anti-deadlock PTO though 0-RTT packets are in flight (6.2.2.1-3#1).
;   In: rbx the connection. Out: rax the time (UINT64_MAX: none), edx the space. Clobbers rcx, rsi,
;   rdi, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_pto_time:function hidden (ha_quic_pto_time.end - ha_quic_pto_time)
align 16
ha_quic_pto_time:
    mov     eax, [rbx + ha_quic_conn.eliciting_count + QS_INITIAL * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_HANDSHAKE * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_APPLICATION * 4]
    jnz     .spaces
.unsure:
    mov     esi, QS_HANDSHAKE
    cmp     qword [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_HANDSHAKE * 8], 0
    jne     .deadlock
    mov     esi, QS_INITIAL
.deadlock:
    push    rsi
    call    ql_period
    pop     rdx
    add     rax, [rbx + ha_quic_conn.now]
    jnc     .done
    mov     rax, -1                         ; (past the clock's range: none)
.done:
    ret
.spaces:
    mov     rdi, -1                         ; the earliest so far
    xor     r8d, r8d                        ; its space
    xor     esi, esi
.space:
    cmp     dword [rbx + ha_quic_conn.eliciting_count + rsi * 4], 0
    je      .none_flying
    cmp     esi, QS_APPLICATION
    jne     .timed
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .found                          ; (the Application space is the last: stop there)
.timed:
    call    ql_period                       ; (rsi, rdi, r8 kept)
    mov     rcx, [rbx + ha_quic_conn.eliciting_time + rsi * 8]
.based:
    add     rax, rcx
    jnc     .compare
    mov     rax, -1
.compare:
    cmp     rax, rdi
    jae     .next
    mov     rdi, rax
    mov     r8d, esi
.next:
    inc     esi
    cmp     esi, QS_COUNT
    jb      .space
.found:
    mov     rax, rdi
    mov     edx, r8d
    cmp     rax, -1
    jne     .timed_out
    ; (M5 step C4a) No handshake space timed, and the Application space not to be: a client whose address the
    ; server may not have validated keeps the anti-deadlock PTO, whatever 0-RTT packets it has in flight.
    ; (A confirmed connection's time past the clock's range is none too: it counts as validated.)
    call    ha_quic_peer_validated          ; (eax alone)
    test    eax, eax
    jz      .unsure
    mov     rax, -1
.timed_out:
    ret
.none_flying:
    call    ql_crypto_due                   ; (rax, rcx)
    jnc     .next
    call    ql_period
    mov     rcx, [rbx + ha_quic_conn.eliciting_time + rsi * 8]
    test    rcx, rcx
    jnz     .based
    mov     rcx, [rbx + ha_quic_conn.now]   ; nothing ack-eliciting ever sent in it: from now
    jmp     .based
.end:

; -----------------------------------------------------------------------------
; ha_quic_held_timer - (2026-12-23) a send call ended with something held back and no loss detection timer set
; (quic_send.asm). Judged again, for what was queued since the timer last was: CRYPTO octets the window holds
; (M5 step C4a; ha_quic_pto_time). And when that sets none, the window holds the data, and the connection is
; confirmed: a probe timeout from now, in the Application space. Nothing ack-eliciting is in recovery's count
; then: the window is filled by a DPLPMTUD probe, or another path's packet - ack-eliciting packets both, which
; RFC 9002 6.2.1 would time, and which this library leaves to timers of their own (ha_quic_loss_sent says why)
; that free no window. Lost, they would hold the data until the idle timeout; the probe that goes past the
; window instead (7.5-1#1) carries it, and its acknowledgment finds them lost.
;   In: rbx the connection, edx why the last datagram was held (ha_quic_cc_gate's: 1 the window). Clobbers rax,
;   rcx, rdx, rsi, rdi, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_held_timer:function hidden (ha_quic_held_timer.end - ha_quic_held_timer)
align 16
ha_quic_held_timer:
    push    rdx                             ; one push: aligned for the calls
    call    ha_quic_loss_timer
    pop     rdx
    cmp     qword [rbx + ha_quic_conn.loss_timer], 0
    jne     .out
    cmp     edx, 1
    jne     .out                            ; the pacer's hold ends by itself
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .out                            ; (6.2.1-7: no Application probe timeout before)
    mov     esi, QS_APPLICATION
    call    ql_period
    xor     ecx, ecx
    add     rax, [rbx + ha_quic_conn.now]
    cmovc   rax, rcx                        ; past the clock's range: none, as ha_quic_pto_time says
    mov     [rbx + ha_quic_conn.loss_timer], rax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_loss_timer - RFC 9002 A.8's SetLossDetectionTimer, into .loss_timer (httpasm_quic_deadline's):
; the earliest loss time when one is set (6.2.1-12: no PTO then); else none for a server at its
; amplification limit - it could send no probe (6.2.2.1-1); a datagram from the client sets the timer
; again (httpasm_quic_receive) -; none with nothing ack-eliciting in flight unless a client is unsure the
; server validated its address (6.2.2.1-3#1: the server may be the one its limit blocks, waiting for the
; client); else the PTO's time (none when it lies past the clock's range). A send call that ends with something
; held and no timer set asks for more (ha_quic_held_timer).
;   In: rbx the connection. Clobbers rax, rcx, rdx, rsi, rdi, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_loss_timer:function hidden (ha_quic_loss_timer.end - ha_quic_loss_timer)
align 16
ha_quic_loss_timer:
    call    ql_earliest_loss
    test    rax, rax
    jnz     .armed
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    jz      .flight
    movzx   edi, byte [rbx + ha_quic_conn.active]
    call    ha_quic_path_room               ; (rcx alone)
    test    rax, rax
    jz      .none                           ; the limit reached: nothing could be sent
.flight:
    mov     eax, [rbx + ha_quic_conn.eliciting_count + QS_INITIAL * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_HANDSHAKE * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_APPLICATION * 4]
    jnz     .pto
    call    ha_quic_peer_validated
    test    eax, eax
    jnz     .none                           ; nothing to detect lost, and no deadlock to break
.pto:
    call    ha_quic_pto_time
    cmp     rax, -1
    je      .none
.armed:
    mov     [rbx + ha_quic_conn.loss_timer], rax
    ret
.none:
    mov     qword [rbx + ha_quic_conn.loss_timer], 0
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_loss_expire - RFC 9002 A.9's OnLossDetectionTimeout, the timer due (httpasm_quic_expire): a loss
; time due declares that space's losses (6.1.2), the backoff as it was; else the PTO ran out (6.2): with
; nothing ack-eliciting in flight, a client's anti-deadlock probe - one ack-eliciting packet, a Handshake
; one when it holds the Handshake write key, else an Initial, which its datagrams always pad to 1,200
; octets (6.2.2.1-3#2, #3) -; else two probes in the space whose PTO ran out and one in every other space
; with ack-eliciting packets in flight (6.2.4-1, 6.2.4-2) or, (M5 step C4a) none in flight, with CRYPTO
; octets the window holds (ql_crypto_due: already queued, they need no reclaim) - and one, a PING, in the
; space of a client's anti-deadlock PTO that ran out with 0-RTT packets alone in flight -, each space's
; oldest unreleased packets' content queued again to fill them (ql_reclaim: they stay in flight - a PTO
; declares nothing lost, 6.2-3) - and (M4 step 9d) from the second PTO in a row, in the Application space, each stream's head of
; line too, its first octets not acknowledged (quic_flow.asm's ha_quic_flow_heads: what a receiver with a
; full reassembly pool still takes) -; a probe left with nothing to carry is a PING (quic_send.asm:
; 6.2.4-5) - but (the owner's "Repeat the hello", after M4) a client's Initial space whose own PTO ran
; out owes its ClientHello once more where the first probe empties the recovery window (a one-datagram
; hello) and the second would carry nothing: .hello_again and .hello_len, the window's length as the
; reclaims left it, for quic_send.asm's .initial_hello (6.2.4-4#2); the anti-deadlock probe keeps its
; PING. Then the backoff
; doubles (6.2.1-9) and the timer is armed again. Probes are owed as counts (.probes): quic_send.asm
; sends them before anything else of their space and counts each ack-eliciting packet off.
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_loss_expire:function hidden (ha_quic_loss_expire.end - ha_quic_loss_expire)
align 16
ha_quic_loss_expire:
    push    r12
    push    r13
    push    r14
    call    ql_earliest_loss
    test    rax, rax
    jz      .pto
    mov     esi, edx
    call    ha_quic_loss_detect
    jmp     .armed
.pto:
    mov     eax, [rbx + ha_quic_conn.eliciting_count + QS_INITIAL * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_HANDSHAKE * 4]
    or      eax, [rbx + ha_quic_conn.eliciting_count + QS_APPLICATION * 4]
    jnz     .probes
    ; Nothing counted in flight: a confirmed connection's timer is ha_quic_held_timer's, its one probe the
    ; Application space's, for the data the window holds; else it is a client's anti-deadlock PTO.
    mov     r12d, QS_APPLICATION
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jnz     .each
    mov     esi, QS_HANDSHAKE
    cmp     qword [rbx + ha_quic_conn.keys_tx + HTTPASM_QUIC_HANDSHAKE * 8], 0
    jne     .deadlock
    mov     esi, QS_INITIAL
.deadlock:
    mov     byte [rbx + ha_quic_conn.probes + rsi], 1
    ; (The owner's "Repeat the hello") The anti-deadlock probe stays a PING - padded, in an Initial
    ; (6.2.2.1-3#2, #3) - whatever an earlier timeout left: the hello was acknowledged, nothing is in flight.
    mov     byte [rbx + ha_quic_conn.hello_again], 0
    jmp     .backoff
.probes:
    call    ha_quic_pto_time
    mov     r12d, edx                       ; the space whose PTO ran out
.each:
    xor     r13d, r13d                      ; each space in turn
.space:
    mov     r14d, 1
    cmp     dword [rbx + ha_quic_conn.eliciting_count + r13 * 4], 0
    jne     .due
    ; (M5 step C4a) Nothing of the space in flight: its CRYPTO octets, when the window holds some, go on the
    ; probes; else it has a probe only as the anti-deadlock PTO's own space.
    mov     esi, r13d
    call    ql_crypto_due                   ; (rax, rcx)
    jc      .due
    cmp     r13d, r12d
    je      .owed
    jmp     .space_next
.due:
    cmp     r13d, r12d
    jne     .owed
    mov     r14d, QL_PTO_PROBES
.owed:
    cmp     [rbx + ha_quic_conn.probes + r13], r14b
    jae     .reclaim                        ; (as many owed already, from a PTO not yet answered)
    mov     [rbx + ha_quic_conn.probes + r13], r14b
.reclaim:
    mov     esi, r13d
    mov     ecx, r14d
    call    ql_reclaim
    ; (M4 step 9d, the HTTP/3 upload stall) From the second PTO in a row, the Application space's probes also
    ; carry each stream's head of line (quic_flow.asm's ha_quic_flow_heads says why): the oldest packets the
    ; first PTO reclaimed went unanswered, and they may all carry octets past a gap that a receiver with a full
    ; reassembly pool drops, unacknowledged, every time. (.pto_count is this expiry's backoff before its own
    ; increment below: 0 at the first PTO, whose probes stay the oldest packets' - msquic's way, the likeliest
    ; lost.)
    cmp     r13d, QS_APPLICATION
    jne     .space_next
    cmp     dword [rbx + ha_quic_conn.pto_count], 0
    je      .space_next
    call    ha_quic_flow_heads              ; (caller-saved alone: r12-r14 kept)
.space_next:
    inc     r13d
    cmp     r13d, QS_COUNT
    jb      .space
    ; (The owner's "Repeat the hello", after M4) Once every space's probes are owed and their content
    ; reclaimed: a client whose Initial space's own PTO ran out (two probes there) owes its ClientHello once
    ; more when the first probe empties the Initial recovery window and the second would carry nothing - a
    ; one-datagram hello (X25519 alone), whose records hold one range however many copies went before. So
    ; .hello_again is 1 for a client, the Initial PTO and a window that holds octets (seta: an empty one - the
    ; records a PING's - owes nothing, and no CRYPTO frame of no octets may follow); .hello_len is the window's
    ; length, which quic_send.asm's .initial_hello arms again below the window's end. A window too long for the
    ; first probe - the hybrid share's two-datagram hello - is taken by the pair as its two halves and never
    ; reaches that repeat. Written at every PTO, without a branch (every case one path: none to cover, all of
    ; it judged by its tests' mutants); a server keeps 6.2.4-5's PING, its amplification limit paying for any
    ; second copy of its flight, and another space's PTO leaves the Initial probes as they were. (Mutation
    ; testing's L2 - the PTO's space not tested - is equivalent, the test stated for the rule: a client's PTO
    ; runs out in another space only once its Initial space is gone - its Handshake packets go only after it
    ; discarded its Initial keys (RFC 9001 4.9.1), and the Application space has no PTO before confirmation
    ; (RFC 9002 6.2.1-7) - and ha_quic_loss_forget left that window empty.)
    mov     rcx, [rbx + ha_quic_conn.crypto_rec_end + QS_INITIAL * 8]
    sub     rcx, [rbx + ha_quic_conn.crypto_rec_next + QS_INITIAL * 8]
    seta    al                              ; the Initial window holds octets
    mov     [rbx + ha_quic_conn.hello_len], ecx
    test    r12d, r12d
    setz    dl                              ; the Initial space's own PTO (QS_INITIAL 0)
    and     al, dl
    test    dword [rbx + ha_quic_conn.flags], QF_SERVER
    setz    dl                              ; a client's
    and     al, dl
    mov     [rbx + ha_quic_conn.hello_again], al
.backoff:
    inc     dword [rbx + ha_quic_conn.pto_count]
    ; (5e) The second timeout in a row on a path above BASE_PLPMTU: a black hole - the PLPMTU falls to
    ; 1,200 octets before quic_send.asm builds the probes owed (a client's anti-deadlock timeout comes
    ; before any search: its path is at BASE_PLPMTU, and the call changes nothing).
    cmp     dword [rbx + ha_quic_conn.pto_count], QL_BLACK_HOLE
    jb      .armed
    call    ha_quic_pmtu_black_hole         ; (rcx, rdx)
.armed:
    pop     r14
    pop     r13
    pop     r12
    jmp     ha_quic_loss_timer
.end:

; -----------------------------------------------------------------------------
; ql_reclaim - a PTO's probes carry data sent before (RFC 9002 6.2.4-4#2, as msquic sends the oldest
; packets' frames again): what the space's oldest ecx unreleased ack-eliciting records carried, queued
; again (ql_requeue), each marked QR_RECLAIMED - never reclaimed twice, and its later loss queues nothing
; more (the probe that carried it holds it now). The records stay in flight: a PTO declares nothing lost
; (6.2-3). DPLPMTUD probes and another path's probing packets are passed over: a PING and PADDING, or
; path frames that go again on their own timers - nothing to carry again.
;   In: rbx the connection, esi the space, ecx how many. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ql_reclaim:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    mov     ebp, esi
    mov     r13d, ecx                       ; left to reclaim
    imul    eax, esi, ha_quic_space_size
    lea     r12, [rbx + ha_quic_conn.spaces + rax]
    xor     r15d, r15d                      ; the next record's position from the oldest
.record:
    test    r13d, r13d
    jz      .done
    cmp     r15d, [r12 + ha_quic_space.sent_count]
    jae     .done
    mov     eax, [r12 + ha_quic_space.sent_head]
    add     eax, r15d
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     r14, rdx
    shl     r14, HA_QUIC_RECORD_SHIFT
    add     r14, [r12 + ha_quic_space.sent]
    inc     r15d
    movzx   eax, word [r14 + ha_quic_record.flags]
    test    eax, QR_ACKED | QR_RECLAIMED | QR_PROBE | QR_ALTERNATE
    jnz     .record
    test    eax, QR_ACK_ELICITING
    jz      .record
    or      word [r14 + ha_quic_record.flags], QR_RECLAIMED
    mov     esi, ebp
    mov     r8, r14
    mov     edx, FL_QUEUE                   ; (still in flight: no count moves)
    call    ql_requeue
    dec     r13d
    jmp     .record
.done:
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret

; -----------------------------------------------------------------------------
; ha_quic_loss_requeue - (M4 step 12a) the Application space's packets, which will never be acknowledged,
; their content owed again: a client's 0-RTT packets that went before a Retry - the server that sent it
; kept nothing of them (RFC 9000 8.1.2), and the client SHOULD send that data again in 0-RTT packets after
; its new Initial (17.2.3-5#1: quic_recv.asm's ha_quic_retry_in). Each record not released is declared
; lost (ha_quic_record_lost: released, its frames owed again - stream data back to its recovery window, a
; DATAGRAM never) with no signal to the controller; then the space's recovery state is forgotten
; (ha_quic_loss_forget: the ring emptied, its timers and probes gone, the timer armed again - RFC 9002 6.3:
; a Retry starts recovery over) and the frame records' ring with it: every frame record is an Application
; packet's, and every one of those just left (as ha_quic_early_rejected empties it).
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_loss_requeue:function hidden (ha_quic_loss_requeue.end - ha_quic_loss_requeue)
align 16
ha_quic_loss_requeue:
    push    r12
    push    r15
    sub     rsp, 8
    lea     r12, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size]
    xor     r15d, r15d                      ; the next record's position from the oldest
.record:
    cmp     r15d, [r12 + ha_quic_space.sent_count]
    jae     .requeued
    mov     eax, [r12 + ha_quic_space.sent_head]
    add     eax, r15d
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     r8, rdx
    shl     r8, HA_QUIC_RECORD_SHIFT
    add     r8, [r12 + ha_quic_space.sent]
    inc     r15d
    mov     esi, QS_APPLICATION
    call    ha_quic_record_lost             ; (one released already: nothing)
    jmp     .record
.requeued:
    mov     esi, QS_APPLICATION
    call    ha_quic_loss_forget
    xor     eax, eax
    mov     [rbx + ha_quic_conn.sframe_head], eax
    mov     [rbx + ha_quic_conn.sframe_count], eax
    add     rsp, 8
    pop     r15
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_loss_forget - a space's recovery state discarded (RFC 9002 6.4, A.11's
; OnPacketNumberSpaceDiscarded): each record not released taken out of the bytes in flight and the
; counts, the ring emptied, the space's loss time, PTO base, probes and CRYPTO window gone, the backoff
; reset (6.2.2-3: discarded keys are progress), the timer armed again. Its callers: Initial and
; Handshake keys discarded (quic_crypto.asm); a client's Initial space when a Retry or a Version
; Negotiation starts its first flight again (6.3: those packets will never be acknowledged, and recovery
; starts over); the Application space when the server refused 0-RTT (6.4-1#2: the 0-RTT packets leave
; the bytes in flight), and (M4 step 12a) when a Retry came after them, their content owed again first
; (ha_quic_loss_requeue). The Application ring's frame records are its caller's to drop
; (ha_quic_early_rejected and ha_quic_loss_requeue empty their ring right after).
;   In: rbx the connection, esi the space. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_loss_forget:function hidden (ha_quic_loss_forget.end - ha_quic_loss_forget)
align 16
ha_quic_loss_forget:
    push    r12
    push    r13
    push    r15
    mov     r13d, esi
    imul    eax, esi, ha_quic_space_size
    lea     r12, [rbx + ha_quic_conn.spaces + rax]
    xor     r15d, r15d                      ; the next record's position from the oldest
.record:
    cmp     r15d, [r12 + ha_quic_space.sent_count]
    jae     .emptied
    mov     eax, [r12 + ha_quic_space.sent_head]
    add     eax, r15d
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     r8, rdx
    shl     r8, HA_QUIC_RECORD_SHIFT
    add     r8, [r12 + ha_quic_space.sent]
    inc     r15d
    mov     esi, r13d
    call    ha_quic_record_release          ; (one released already: nothing)
    jmp     .record
.emptied:
    xor     eax, eax
    mov     [r12 + ha_quic_space.sent_head], eax
    mov     [r12 + ha_quic_space.sent_count], eax
    mov     [rbx + ha_quic_conn.loss_time + r13 * 8], rax
    mov     [rbx + ha_quic_conn.eliciting_time + r13 * 8], rax
    mov     [rbx + ha_quic_conn.crypto_rec_next + r13 * 8], rax
    mov     [rbx + ha_quic_conn.crypto_rec_end + r13 * 8], rax
    mov     [rbx + ha_quic_conn.probes + r13], al
    ; (.hello_again, the owner's "Repeat the hello", needs no clearing here: only a PTO owes probes, and
    ; ha_quic_loss_expire writes it on both of its paths whenever it does; nothing reads it without one owed.)
    mov     [rbx + ha_quic_conn.pto_count], eax
    pop     r15
    pop     r13
    pop     r12
    jmp     ha_quic_loss_timer
.end:
