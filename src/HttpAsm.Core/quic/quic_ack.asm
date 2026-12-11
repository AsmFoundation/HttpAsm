; =============================================================================
; quic/quic_ack.asm - the QUIC connection's acknowledgments (M4 step 4a-2; RFC 9000 13.2, 12.3,
; 19.3; RFC 9002 5): what we received, kept as ranges per packet number space, and written as ACK
; frames; what the peer acknowledged of ours, checked against what we sent and turned into RTT
; samples; the sent packets' records, which (5a) quic/quic_loss.asm walks for loss after each ACK frame
; that newly acknowledged something - and (4b) the Application packets' frame records (quic_flow.asm),
; released with their packet: what each carried of the streams acknowledged when it is, and the ring's
; head moved on when its record leaves.
;
; Received ranges: [smallest, largest] pairs, the highest first, at most HA_QUIC_RANGES a space.
; A packet number already in a range - or below the space's floor, where ranges dropped for room
; took what was known (RFC9000-12.3-11#1: discard unless certain it is new) - is a duplicate,
; judged only after the packet opened (12.3-11#2). The largest number opened is kept apart and
; always (13.2.3-6: packet numbers are recovered from it).
;
; When an ACK is owed (13.2.1): at once for an ack-eliciting Initial or Handshake packet
; (13.2.1-2), for a second ack-eliciting 1-RTT one (13.2.2-4), and for one that arrives out of order
; or after a gap (13.2.1-7); else within our max_ack_delay (13.2.1-2, the space's .ack_deadline).
; ACK Delay reports the time since the largest one arrived, in units of 2 to our
; ack_delay_exponent (13.2.5).
;
; (5b) Each packet taken counts its datagram's ECN mark in its space (quic_cc.asm's ha_quic_ecn_count,
; RFC 9000 13.4.1), and a CE mark on an ack-eliciting one asks for an ACK at once (13.2.1-9); once any
; count is non-zero the space's ACK frames are ACK_ECN (0x03), the three counts after the ranges
; (13.4.1-2). An ACK frame received feeds the controller in RFC 9002 A.7's order: its ECN counts
; judged (B.7, when it moved the largest acknowledged: 13.4.2.1-5), its losses (quic_loss.asm), then
; the window's growth by what it newly acknowledged (B.5) - the walk sums the octets that may grow it.
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern ha_quic_varint_put
extern ha_quic_frames_acked
extern ha_quic_sframes_release
extern ha_quic_pmtu_acked
extern ha_quic_ku_acked
extern ha_quic_record_release
extern ha_quic_record_lost
extern ha_quic_loss_acked
extern ha_quic_loss_sent
extern ha_quic_cc_acked
extern ha_quic_cr_acked
extern ha_quic_ecn_acked
extern ha_quic_ecn_count


section .rodata
; A sent record is 64 octets (the ring's shifts by HA_QUIC_RECORD_SHIFT below count on it): either
; difference negative stops the build ("TIMES value is negative"), equal emits nothing.
    times ha_quic_record_size - (1 << HA_QUIC_RECORD_SHIFT) db 0
    times (1 << HA_QUIC_RECORD_SHIFT) - ha_quic_record_size db 0

section .text

; -----------------------------------------------------------------------------
; ha_quic_seen - whether a packet number was opened before in a space (12.3-11).
;   In: rbx the connection, esi the space, rdx the packet number. Out: eax 1 seen (or below the
;   floor: not certain it is new), 0 new. Clobbers rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_seen:function hidden (ha_quic_seen.end - ha_quic_seen)
align 16
ha_quic_seen:
    imul    eax, esi, ha_quic_space_size
    lea     r8, [rbx + ha_quic_conn.spaces + rax]
    mov     eax, 1
    cmp     rdx, [r8 + ha_quic_space.floor]
    jb      .done
    mov     r9, [r8 + ha_quic_space.ranges]
    mov     ecx, [r8 + ha_quic_space.range_count]
.range:
    test    ecx, ecx
    jz      .new
    cmp     rdx, [r9 + 8]                   ; past this range's largest: past every lower one too
    ja      .new
    cmp     rdx, [r9]
    jae     .done                           ; inside it
    add     r9, 16
    dec     ecx
    jmp     .range
.new:
    xor     eax, eax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_received - a packet opened and taken: its number into the space's ranges, the largest
; and its time kept - (M4 step 12a) the time it came: a packet held for its keys has the time it waited
; (.rx_held) taken off, so the ACK Delay of its acknowledgment counts that wait (RFC 9000 13.2.5-2#2:
; a delay of keys not there yet is large and unlikely to repeat, and the peer takes it out of its RTT
; sample) - and the ACK it owes scheduled (13.2.1).
;   In: rbx the connection, esi the space, rdx the packet number (new: ha_quic_seen answered 0),
;   ecx 1 when it was ack-eliciting. The ranges merge where they touch; when full, the lowest range
;   is dropped and the floor raised past it. (5b) Its datagram's ECN mark (.rx_ecn) is counted in the
;   space. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_received:function hidden (ha_quic_received.end - ha_quic_received)
align 16
ha_quic_received:
    push    r12
    push    r13
    push    r14
    imul    eax, esi, ha_quic_space_size
    lea     r12, [rbx + ha_quic_conn.spaces + rax]
    mov     r13, rdx                        ; the number
    mov     r14d, ecx                       ; ack-eliciting
    mov     r11d, esi                       ; the space
    or      dword [r12 + ha_quic_space.flags], SF_NEW
    ; (5b) Its datagram's ECN mark counted in the space (RFC 9000 13.4.1); a CE mark on an ack-eliciting
    ; packet asks for an ACK at once (13.2.1-9: the peer's response to congestion waits on it).
    call    ha_quic_ecn_count               ; (rax, rcx alone: r11 kept)
    test    eax, eax
    jz      .marked
    test    r14d, r14d
    jz      .marked
    or      dword [r12 + ha_quic_space.flags], SF_ACK_NOW
.marked:
    ; Out of order, or after a gap: an ACK at once (13.2.1-7) when it is ack-eliciting.
    mov     rax, [r12 + ha_quic_space.largest_received]
    test    r14d, r14d
    jz      .largest
    test    rax, rax
    js      .largest                        ; the first one
    lea     rcx, [rax + 1]
    cmp     r13, rcx
    je      .largest
    or      dword [r12 + ha_quic_space.flags], SF_ACK_NOW
.largest:
    cmp     r13, rax
    jle     .ranges                         ; (signed: -1 is "none")
    mov     [r12 + ha_quic_space.largest_received], r13
    mov     rax, [rbx + ha_quic_conn.now]
    mov     ecx, [rbx + ha_quic_conn.rx_held]   ; (0 for a packet taken as it came; never more than
    sub     rax, rcx                            ; now - its arrival: ha_quic_release's cap)
    mov     [r12 + ha_quic_space.received_time], rax
.ranges:
    mov     r8, [r12 + ha_quic_space.ranges]
    mov     ecx, [r12 + ha_quic_space.range_count]
    xor     edx, edx                        ; the index
.find:
    cmp     edx, ecx
    jae     .append
    mov     r9, rdx
    shl     r9, 4
    add     r9, r8                          ; this range
    mov     rax, [r9 + 8]                   ; its largest
    inc     rax
    cmp     r13, rax
    ja      .insert                         ; above it, not touching: a new range before it
    je      .grow_up                        ; just above: it grows up
    mov     rax, [r9]                       ; its smallest
    dec     rax
    cmp     r13, rax
    je      .grow_down                      ; just below: it grows down
    jb      .next                           ; further below
    jmp     .schedule                       ; inside (a duplicate the caller should not send)
.next:
    inc     edx
    jmp     .find
.grow_up:
    mov     [r9 + 8], r13
    ; It may now touch the range above (index - 1).
    test    edx, edx
    jz      .schedule
    mov     rax, [r9 - 16]                  ; the range above's smallest
    dec     rax
    cmp     rax, r13
    jne     .schedule
    mov     rax, [r9]
    mov     [r9 - 16], rax                  ; merged: the one above takes this one's smallest
    jmp     .remove
.grow_down:
    mov     [r9], r13
    ; It may now touch the range below (index + 1).
    lea     eax, [edx + 1]
    cmp     eax, ecx
    jae     .schedule
    mov     rax, [r9 + 16 + 8]              ; the range below's largest
    inc     rax
    cmp     rax, r13
    jne     .schedule
    mov     rax, [r9 + 16]
    mov     [r9], rax                       ; merged: this one takes the lower one's smallest
    add     r9, 16                          ; (the lower one goes)
    inc     edx
.remove:
    ; The range at index edx (r9) goes: those below it move up one.
    mov     rdi, r9
    lea     rsi, [r9 + 16]
    mov     eax, ecx
    sub     eax, edx
    dec     eax
    shl     eax, 4
    mov     ecx, eax
    rep     movsb
    dec     dword [r12 + ha_quic_space.range_count]
    jmp     .schedule
.insert:
    ; A new range at index edx: those from it down move down one (the lowest dropped when full).
    cmp     ecx, [r12 + ha_quic_space.range_capacity]
    jb      .room
    call    .drop_lowest
    mov     ecx, [r12 + ha_quic_space.range_count]
    cmp     edx, ecx
    ja      .schedule                       ; (the new one was the lowest: dropped with them)
.room:
    mov     eax, ecx
    sub     eax, edx                        ; ranges to move
    shl     eax, 4                          ; their octets
    mov     rsi, rcx
    shl     rsi, 4
    add     rsi, r8                         ; the end of the used ranges
    lea     rdi, [rsi + 16 - 1]             ; (copied from the last octet down: they overlap)
    dec     rsi
    mov     ecx, eax
    std
    rep     movsb
    cld
    mov     r9, rdx
    shl     r9, 4
    add     r9, r8
    mov     [r9], r13
    mov     [r9 + 8], r13
    inc     dword [r12 + ha_quic_space.range_count]
    jmp     .schedule
.append:
    ; Below every range: a new lowest one (none to make when full: it would be dropped first).
    cmp     ecx, [r12 + ha_quic_space.range_capacity]
    jae     .full_low
    mov     r9, rcx
    shl     r9, 4
    add     r9, r8
    mov     [r9], r13
    mov     [r9 + 8], r13
    inc     dword [r12 + ha_quic_space.range_count]
    jmp     .schedule
.full_low:
    lea     rax, [r13 + 1]                  ; nothing kept of it: the floor rises past it
    cmp     rax, [r12 + ha_quic_space.floor]
    jbe     .schedule
    mov     [r12 + ha_quic_space.floor], rax
.schedule:
    test    r14d, r14d
    jz      .done
    inc     dword [r12 + ha_quic_space.ack_eliciting]
    cmp     r11d, QS_APPLICATION
    jne     .now                            ; Initial and Handshake: at once (13.2.1-2)
    cmp     dword [r12 + ha_quic_space.ack_eliciting], 2
    jae     .now                            ; a second one (13.2.2-4)
    cmp     qword [r12 + ha_quic_space.ack_deadline], 0
    jne     .done
    ; Within our max_ack_delay (milliseconds, our parameters): the deadline in microseconds.
    mov     rax, [rbx + ha_quic_conn.config]
    imul    rax, [rax + httpasm_quic_config.params + httpasm_quic_params.max_ack_delay], 1000
    add     rax, [rbx + ha_quic_conn.now]
    mov     [r12 + ha_quic_space.ack_deadline], rax
    jmp     .done
.now:
    or      dword [r12 + ha_quic_space.flags], SF_ACK_NOW
.done:
    pop     r14
    pop     r13
    pop     r12
    ret

; .drop_lowest: the lowest range dropped (the floor raised past it). Keeps rdx, r8, r13.
.drop_lowest:
    mov     eax, [r12 + ha_quic_space.range_count]
    dec     eax
    mov     [r12 + ha_quic_space.range_count], eax
    shl     rax, 4
    mov     rax, [r8 + rax + 8]             ; its largest
    inc     rax
    cmp     rax, [r12 + ha_quic_space.floor]
    jbe     .dropped
    mov     [r12 + ha_quic_space.floor], rax
.dropped:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ack_trim - (M4 step 12a) an ACK frame of ours was acknowledged: the space stops naming what it
; named (RFC 9000 13.2.3-3: "After receiving acknowledgments for an ACK frame, the receiver SHOULD stop
; tracking those acknowledged ACK Ranges"; 13.2.4's way: every packet at or below its Largest
; Acknowledged). The ranges wholly at or below it are dropped - those it carried the peer holds, and the
; few it may not have carried (a packet's room cut the frame short, or they came after it was written)
; the peer has taken for lost by now, its newer packets acknowledged - and the one it cuts keeps what
; lies above; the floor rises past it, so a packet at or below it that comes late is taken for a
; duplicate (13.2.3-5: a range goes only when such packets are refused). The largest received stays
; (13.2.3-6: kept apart from the ranges). An older frame's largest, below the floor already, changes
; nothing.
;   In: r12 the space, rdx the largest it named. Clobbers rax, rcx, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_ack_trim:function hidden (ha_quic_ack_trim.end - ha_quic_ack_trim)
align 16
ha_quic_ack_trim:
    mov     r8, [r12 + ha_quic_space.ranges]
    mov     ecx, [r12 + ha_quic_space.range_count]
.lowest:
    ; The ranges are the highest first: the lowest is the last.
    test    ecx, ecx
    jz      .counted
    lea     eax, [rcx - 1]
    shl     rax, 4                          ; (its offset)
    cmp     [r8 + rax + 8], rdx
    ja      .cut                            ; its largest above: it stays, perhaps cut
    dec     ecx                             ; wholly at or below: dropped
    jmp     .lowest
.cut:
    ; Its smallest past the largest named, when it reached that low.
    lea     r9, [rdx + 1]
    cmp     [r8 + rax], r9
    jae     .counted
    mov     [r8 + rax], r9
.counted:
    mov     [r12 + ha_quic_space.range_count], ecx
    lea     rax, [rdx + 1]
    cmp     rax, [r12 + ha_quic_space.floor]
    jbe     .done
    mov     [r12 + ha_quic_space.floor], rax
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ack_write - an ACK frame (0x02) for a space at the cursor: Largest Acknowledged the
; highest range's largest, ACK Delay the time since it came in units of 2^ack_delay_exponent
; microseconds (ours; 0 in Initial and Handshake packets, whose delay the peer ignores: RFC 9002
; 5.3), as many ranges as fit (the highest first: 13.2.3-7's "containing the largest received
; packet number" always) - (5b) an ACK_ECN frame (0x03) once any of the space's ECN counts is non-zero,
; the three after the ranges (RFC 9000 13.4.1-2, 19.3.2), their octets kept out of the ranges' room.
; Clears what was owed: SF_ACK_NOW, SF_NEW, the count and the deadline.
;   In: rbx the connection, esi the space, rdi the cursor, r13 the room's end. Out: rdi past the
;   frame and CF clear; CF set (nothing written) when the space has no range or not even the first
;   fits. Clobbers rax, rcx, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
global ha_quic_ack_write:function hidden (ha_quic_ack_write.end - ha_quic_ack_write)
align 16
ha_quic_ack_write:
    push    r12
    push    r14
    push    r15
    imul    eax, esi, ha_quic_space_size
    lea     r12, [rbx + ha_quic_conn.spaces + rax]
    mov     r14, rdi                        ; the frame's start (to undo)
    mov     r15d, esi
    mov     ecx, [r12 + ha_quic_space.range_count]
    test    ecx, ecx
    jz      .none
    cmp     rdi, r13
    jae     .none
    call    .ecn_octets                     ; r11 the ECN counts' octets (0: a plain ACK)
    mov     byte [rdi], HTTPASM_QUIC_FRAME_ACK
    test    r11, r11
    jz      .typed
    mov     byte [rdi], HTTPASM_QUIC_FRAME_ACK_ECN
.typed:
    inc     rdi
    mov     r8, [r12 + ha_quic_space.ranges]
    mov     rax, [r8 + 8]                   ; Largest Acknowledged
    call    ha_quic_varint_put
    jc      .none
    xor     eax, eax                        ; ACK Delay
    cmp     r15d, QS_APPLICATION
    jne     .delay
    mov     rax, [rbx + ha_quic_conn.now]
    sub     rax, [r12 + ha_quic_space.received_time]
    jae     .scaled
    xor     eax, eax                        ; (a clock that went back: no delay)
.scaled:
    mov     rcx, [rbx + ha_quic_conn.config]
    mov     rcx, [rcx + httpasm_quic_config.params + httpasm_quic_params.ack_delay_exponent]
    shr     rax, cl
.delay:
    call    ha_quic_varint_put
    jc      .none
    ; The ranges that fit: their count first, so how many fit is settled before it is written:
    ; each range after the first takes its Gap and its Length, at most 16 octets; with fewer
    ; octets left, fewer ranges.
    mov     r9d, [r12 + ha_quic_space.range_count]
    dec     r9d                             ; ranges after the first
    mov     rax, r13
    sub     rax, rdi
    ; (Mutation testing: the counts' octets kept out of the ranges' room matter only when the ranges would
    ; fill it - 32 ranges at most, 16 octets each, so only a packet whose room after its header and tag is
    ; a few hundred octets: a datagram the amplification limit cut, or a packet coalesced after others -
    ; rare: without it the counts find no room and the frame is left out of the packet.)
    sub     rax, r11                        ; (5b) the ECN counts' octets, written last
    jb      .first_only
    sub     rax, 9 + 8                      ; the count's and the first range's octets at most
    jbe     .first_only
    shr     rax, 4
    cmp     r9, rax
    jbe     .count
    mov     r9, rax
    jmp     .count
.first_only:
    xor     r9d, r9d
.count:
    mov     rax, r9
    call    ha_quic_varint_put
    jc      .none
    mov     r8, [r12 + ha_quic_space.ranges]
    mov     rax, [r8 + 8]
    sub     rax, [r8]                       ; First ACK Range
    call    ha_quic_varint_put
    jc      .none
    mov     r10, [r8]                       ; the smallest so far
.range:
    test    r9, r9
    jz      .written
    add     r8, 16
    mov     rax, r10
    sub     rax, [r8 + 8]
    sub     rax, 2                          ; Gap: smallest - next largest - 2
    call    ha_quic_varint_put
    jc      .none
    mov     rax, [r8 + 8]
    sub     rax, [r8]                       ; ACK Range Length
    call    ha_quic_varint_put
    jc      .none
    mov     r10, [r8]
    dec     r9
    jmp     .range
.written:
    ; (5b) The ECN counts: ECT(0), ECT(1), CE.
    test    r11, r11
    jz      .counted
    lea     eax, [r15 + r15 * 2]
    lea     r10, [rbx + ha_quic_conn.ecn_recv + rax * 8]
    mov     rax, [r10]
    call    ha_quic_varint_put
    jc      .none
    mov     rax, [r10 + 8]
    call    ha_quic_varint_put
    jc      .none
    mov     rax, [r10 + 16]
    call    ha_quic_varint_put
    jc      .none
.counted:
    and     dword [r12 + ha_quic_space.flags], ~(SF_ACK_NOW | SF_NEW)
    mov     dword [r12 + ha_quic_space.ack_eliciting], 0
    mov     qword [r12 + ha_quic_space.ack_deadline], 0
    ; (4d) The largest 1-RTT number an ACK of ours named: a peer's key update before one named its
    ; current generation is the consecutive kind (RFC 9001 6.2-3; quic/quic_rekey.asm). The ranges
    ; are the space's highest first, so the first range's largest is the frame's. (Mutation testing:
    ; the Application space alone is the rule's meaning - Handshake numbers are not the 1-RTT ones
    ; 6.2-3 compares - and it differs only for a peer updating twice on its first few 1-RTT packets,
    ; numbered under the largest Handshake one we acknowledged (rare). And the "only upward" test
    ; below decides nothing: the ranges keep the largest number received, so a frame's largest never
    ; goes down - an equivalent mutant.)
    cmp     r15d, QS_APPLICATION
    jne     .acked_told
    mov     r8, [r12 + ha_quic_space.ranges]
    mov     rax, [r8 + 8]
    inc     rax
    cmp     rax, [rbx + ha_quic_conn.ack_sent_next]
    jbe     .acked_told
    mov     [rbx + ha_quic_conn.ack_sent_next], rax
.acked_told:
    clc
.out:
    pop     r15
    pop     r14
    pop     r12
    ret
.none:
    mov     rdi, r14
    stc
    jmp     .out

; .ecn_octets: r11 = the octets the space's (r15d) three ECN counts take as variable-length integers;
; 0 when all three are 0 (nothing came marked: a plain ACK). Clobbers rax, rcx, rdx.
.ecn_octets:
    lea     eax, [r15 + r15 * 2]
    lea     rdx, [rbx + ha_quic_conn.ecn_recv + rax * 8]
    xor     r11d, r11d
    mov     rax, [rdx]
    or      rax, [rdx + 8]
    or      rax, [rdx + 16]
    jz      .ecn_none
    xor     ecx, ecx
.ecn_count:
    mov     rax, [rdx + rcx * 8]
    inc     r11
    ; (Mutation testing: the sizes past one octet matter only where the room is cut by them - as the
    ; reservation's entry above says, rare.)
    cmp     rax, 63
    jbe     .ecn_next
    inc     r11
    cmp     rax, 16383
    jbe     .ecn_next
    add     r11, 2
    cmp     rax, 0x3FFFFFFF
    jbe     .ecn_next
    add     r11, 4                          ; (a count never reaches 2^62: one a packet taken)
.ecn_next:
    inc     ecx
    cmp     ecx, 3
    jb      .ecn_count
.ecn_none:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_ack_in - an ACK frame received in a space: each of our packets it names is released, the
; space's largest acknowledged moves up to the frame's when that is larger, and when the frame's
; Largest Acknowledged is newly acknowledged and was ack-eliciting, an RTT sample is taken (RFC 9002
; 5.1, 5.3, A.7) - an ACK of an older number arriving after a newer one's included. (4b) A released
; Application packet's frames are acknowledged on their streams (ha_quic_frames_acked), and its frame
; records leave their ring when its record leaves the head of its own. (5a) A released record leaves the
; bytes in flight (ha_quic_record_release); a frame that newly acknowledged anything then runs the rest
; of A.7's OnAckReceived (ha_quic_loss_acked: the space's losses detected, the PTO's backoff reset, the
; timer armed) - before the ring is compacted, so the records it declares lost leave with the rest.
; (5b) The walk sums what may grow the congestion window and counts the marked packets newly
; acknowledged; after it, in A.7's order: the ECN counts judged when the frame moved the largest
; acknowledged (quic_cc.asm's ha_quic_ecn_acked: B.7, RFC 9000 13.4.2.1-5), the losses (B.8's
; congestion events: quic_loss.asm), then the window's growth (B.5) by the recovery period those left -
; (5c) told the frame's space and whether the frame took an RTT sample (HyStart++'s rounds and samples:
; RFC 9406 4.2). (M4 step 7c) A frame that moved the Application space's largest acknowledged to a
; packet with no record - one the full ring let go unrecorded, a PTO's PING above all - newly
; acknowledged that packet as surely as a recorded one, and runs the same rest of A.7: with nothing
; else to count it, the probe that proves every packet before it lost would leave those packets in
; flight forever (the hang below .recovery tells).
;   In: rbx the connection, esi the space, rdx the frame (v1 Largest Acknowledged, v2 ACK Delay, v3
;   the count, v4 First ACK Range, data/length the ranges - httpasm_quic_frame_read checked them).
;   Out: eax 0, or -HTTPASM_QUIC_PROTOCOL_VIOLATION for an acknowledgment of a packet number we
;   never sent (RFC9000-13.1-3: above the largest we sent) or - a client whose 0-RTT the server
;   refused - of one of its 0-RTT packets (RFC9001-4.6.2-2#2: they were never processed, so no
;   honest server acknowledges them). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_ack_in:function hidden (ha_quic_ack_in.end - ha_quic_ack_in)
align 16
ha_quic_ack_in:
    push    r12
    push    r13
    push    r14
    push    r15
    push    rbp
    sub     rsp, 80                         ; [rsp] (5a) 1 once a record was newly acknowledged; (5b)
                                            ; [rsp+8] the octets newly acknowledged that may grow the
                                            ; window, sent after the recovery period's start; [rsp+16]
                                            ; the same whatever their send time; [rsp+24] the marked
                                            ; (ECT(0)) packets newly acknowledged; [rsp+32] the latest
                                            ; send time of those newly acknowledged; [rsp+40] 1 when
                                            ; the frame moved the largest acknowledged; [rsp+48] the
                                            ; recovery period's start before the frame's losses; (5c)
                                            ; [rsp+56] 1 when the frame took an RTT sample (HyStart++'s);
                                            ; (M4 step 12a) [rsp+64] the largest .ack_named of the
                                            ; records it newly acknowledged (0: none)
    xor     eax, eax
    mov     [rsp], rax
    mov     [rsp + 64], rax
    mov     [rsp + 8], rax
    mov     [rsp + 16], rax
    mov     [rsp + 24], rax
    mov     [rsp + 32], rax
    mov     [rsp + 40], rax
    mov     [rsp + 56], rax
    mov     ebp, esi                        ; the space
    imul    eax, esi, ha_quic_space_size
    lea     r12, [rbx + ha_quic_conn.spaces + rax]
    mov     r13, rdx                        ; the frame
    mov     r14, [r13 + httpasm_quic_frame.v1]      ; Largest Acknowledged
    mov     rax, [r12 + ha_quic_space.largest_sent]
    test    rax, rax
    js      .violation                      ; nothing sent in this space
    cmp     r14, rax
    ja      .violation                      ; above anything we sent
    ; Refused 0-RTT: the Application numbers below .early_end were 0-RTT packets; the frame's lowest
    ; acknowledged number tells whether it names one.
    cmp     ebp, QS_APPLICATION
    jne     .newly_check
    mov     rax, [rbx + ha_quic_conn.early_end]
    test    rax, rax
    jz      .newly_check
    call    .smallest
    cmp     rdx, [rbx + ha_quic_conn.early_end]
    jb      .violation
.newly_check:
    mov     rax, [r12 + ha_quic_space.largest_acked]
    test    rax, rax
    js      .newly
    cmp     r14, rax
    jbe     .release
.newly:
    mov     [r12 + ha_quic_space.largest_acked], r14
    mov     qword [rsp + 40], 1             ; (5b) moved: ECN's counts are judged (13.4.2.1-5)
.release:
    ; Each record whose number lies in a range of the frame is released; the largest's, when
    ; ack-eliciting and newly acknowledged, gives the sample. Records are in sending order (the
    ; ring), ranges the highest first: each record is checked against the ranges (few of each).
    mov     ecx, [r12 + ha_quic_space.sent_count]
    xor     r15d, r15d                      ; the record's position from the oldest
.record:
    cmp     r15d, [r12 + ha_quic_space.sent_count]
    jae     .recovery
    mov     eax, [r12 + ha_quic_space.sent_head]
    add     eax, r15d
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     rax, rdx
    shl     rax, HA_QUIC_RECORD_SHIFT
    add     rax, [r12 + ha_quic_space.sent]
    mov     r8, rax                         ; the record
    test    word [r8 + ha_quic_record.flags], QR_ACKED
    jnz     .next_record                    ; released already
    mov     rdx, [r8 + ha_quic_record.pn]
    call    .acked                          ; CF set: in a range
    jnc     .next_record
    ; The sample: this frame's Largest Acknowledged newly acknowledged (its record not released
    ; before - QR_ACKED skipped it above) and ack-eliciting (RFC 9002 5.1, A.7's OnAckReceived) -
    ; whether or not the space's largest moved: an ACK of an older number that comes after one of a
    ; newer number samples that older packet (it was asked to wait for the reordering only). Until
    ; M4 step 4a-2's mutation testing this also asked .largest_acked to move up (ebp), which skipped
    ; such samples.
    cmp     rdx, r14
    jne     .released
    test    word [r8 + ha_quic_record.flags], QR_ACK_ELICITING
    jz      .released
    ; (4c) Only a packet sent under the active path's generation samples its RTT: one sent before a
    ; move that reset the estimate measured the old path (RFC9000-9.4-1).
    mov     eax, [rbx + ha_quic_conn.path_gen]
    cmp     ax, [r8 + ha_quic_record.gen]
    jne     .released
    ; (M4 step 12a) From when the packet that carries this frame came: now, unless it waited in a held
    ; slot for its keys - that time a delay of ours, not the path's, left out (RFC 9002 5.3-8: a client
    ; takes the 1-RTT packet that acknowledges its 0-RTT ones only once its handshake completes).
    mov     rax, [rbx + ha_quic_conn.now]
    mov     ecx, [rbx + ha_quic_conn.rx_held]
    sub     rax, rcx                        ; (never below 0: ha_quic_release set .rx_held to now less the
                                            ; arrival, or less, in this same call)
    sub     rax, [r8 + ha_quic_record.time]
    jae     .sample
    xor     eax, eax                        ; (a clock that went back: a sample of 0)
.sample:
    mov     rdx, [r13 + httpasm_quic_frame.v2]     ; the peer's ACK Delay (its units)
    push    r8
    call    ha_quic_rtt
    pop     r8
    mov     qword [rsp + 56], 1             ; (5c) the frame's sample, for HyStart++ (RFC 9406 4.2)
.released:
    ; (5b) What the controller and ECN make of it: a marked packet counted (RFC 9000 13.4.2.1); its send
    ; time the latest so far (the ring is in sending order: the largest acknowledged's, B.7); and its
    ; octets toward the window's growth when it was in flight, sent under the active path's generation
    ; (RFC 9000 9.4-1: the old path's tell nothing of the new one's) and not another path's probing packet
    ; - in every case for persistent congestion's reset, and when sent after the recovery period's start
    ; otherwise (B.5's InCongestionRecovery).
    movzx   eax, word [r8 + ha_quic_record.flags]
    test    eax, QR_ECT0
    jz      .unmarked
    inc     qword [rsp + 24]
.unmarked:
    ; (Mutation testing: the ring is in sending order, so the last record released is the latest - the
    ; "latest so far" test is for the reading: an equivalent mutant drops it.)
    mov     rcx, [r8 + ha_quic_record.time]
    cmp     rcx, [rsp + 32]
    jbe     .timed
    mov     [rsp + 32], rcx
.timed:
    and     eax, QR_IN_FLIGHT | QR_ALTERNATE
    cmp     eax, QR_IN_FLIGHT
    jne     .counted
    mov     eax, [rbx + ha_quic_conn.path_gen]
    cmp     ax, [r8 + ha_quic_record.gen]
    jne     .counted
    movzx   eax, word [r8 + ha_quic_record.size]
    add     [rsp + 16], rax
    cmp     rcx, [rbx + ha_quic_conn.recovery_start]
    jbe     .counted
    add     [rsp + 8], rax
.counted:
    ; (M4 step 12a) The newest of our ACK frames it shows the peer holds (the largest named: ranges
    ; only grow upward, so it names the most) - the max, not the last record's: a packet that carried
    ; no ACK frame names 0, and one may come after a carrier in the same acknowledgment.
    mov     rax, [r8 + ha_quic_record.ack_named]
    mov     rcx, [rsp + 64]
    cmp     rax, rcx
    cmovb   rax, rcx
    mov     [rsp + 64], rax
    ; (5a) Released: out of the bytes in flight and its space's ack-eliciting count; the frame newly
    ; acknowledged something, so recovery runs after the walk. A HANDSHAKE_DONE acknowledged is owed
    ; no more, whatever copy of it a loss or a PTO queued meanwhile (RFC 9000 13.3-3.16).
    mov     esi, ebp
    call    ha_quic_record_release          ; (rax and rcx alone: r8 kept)
    mov     qword [rsp], 1
    test    word [r8 + ha_quic_record.flags], QR_DONE
    jz      .done_kept
    or      dword [rbx + ha_quic_conn.flags], QF_DONE_ACKED
    and     dword [rbx + ha_quic_conn.flags], ~QF_DONE_OWED
.done_kept:
    cmp     ebp, QS_APPLICATION
    jne     .next_record
    ; (4d) The key update's bookkeeping (quic/quic_rekey.asm): an acknowledgment of the current
    ; write generation lets our next update go (RFC 9001 6.1-5#2, 6.5-6); one an ACK carried under
    ; the previous read generation names is KEY_UPDATE_ERROR (6.2-4). 0-RTT packets went under no
    ; 1-RTT generation: left out - for the meaning; letting them in would change nothing (they are
    ; acknowledged before any update, or numbered below .tx_first_pn after one: an equivalent mutant).
    test    word [r8 + ha_quic_record.flags], QR_EARLY
    jnz     .probe
    mov     rdx, [r8 + ha_quic_record.pn]
    call    ha_quic_ku_acked                ; (r8 kept: it clobbers rax and rcx alone)
    test    eax, eax
    jnz     .out
.probe:
    ; (4c) A DPLPMTUD probe acknowledged: its path carries its size (RFC 8899 5.2).
    test    word [r8 + ha_quic_record.flags], QR_PROBE
    jz      .frames
    call    ha_quic_pmtu_acked              ; (r8 kept: it clobbers rax, rcx, rdx alone)
.frames:
    call    ha_quic_frames_acked            ; (its streams' octets acknowledged; r8 the record)
.next_record:
    inc     r15d
    jmp     .record
.recovery:
    ; (M4 step 12a) What our acknowledged ACK frames named need not be named again (RFC 9000 13.2.3-3).
    mov     rdx, [rsp + 64]
    test    rdx, rdx
    jz      .untrimmed
    dec     rdx
    call    ha_quic_ack_trim
.untrimmed:
    ; (5a) The rest of RFC 9002 A.7's OnAckReceived, when something was newly acknowledged (A.7 returns
    ; early otherwise): (5b) the ECN counts when the frame moved the largest acknowledged (B.7), then
    ; losses, the backoff, the timer (quic/quic_loss.asm, its congestion events B.8's), then (5b) the
    ; window's growth (B.5) by the recovery start those left: unchanged, what was sent after it; started
    ; by this frame, none - its period began now, after every packet the frame acknowledges was sent;
    ; reset by persistent congestion (to none), all of it.
    cmp     qword [rsp], 0
    jne     .newly_acked
    ; (M4 step 7c) Nothing recorded newly acknowledged, yet the frame moved the Application space's largest
    ; acknowledged: that packet has no record. Its record, had it one, is still in the ring unreleased - every way
    ; out of this ring releases a record first (acknowledged, or lost: always below the largest acknowledged
    ; then), and a refused 0-RTT's dropped records were refused above (.early_end) - so the walk would have
    ; released it. It went while the ring was full (ha_quic_sent's .unrecorded): when every record is a packet the
    ; peer never got, the only ack-eliciting packets left to send are the PTO's PINGs, unrecorded. A.7 counts
    ; such a packet newly acknowledged like any other (largest_acked moved with it above), so recovery runs:
    ; the losses against the new largest acknowledged - the whole ring's, the records freed and their frames
    ; queued again -, the PTO's backoff reset, the timer armed. Without this the sender sent nothing but PINGs
    ; at a doubling interval while the peer acknowledged each one, forever: OpenSSL 3.5.9's QUIC client in
    ; tests/interop/hqossl.c's key update case, its second update soon after its first, dropped one PTO of our
    ; packets (256: the whole ring) under keys it was not yet taking - CI run 48102622921 hung there 600 s.
    ; (M4 step 12c) Since ha_quic_sent records a packet that elicits nothing only while the ring is less than half
    ; full, such a packet - an ACK alone - may be the unrecorded one too: a peer that acknowledges our ACK-only packets
    ; (quinn, picoquic, msquic do) can name those alone. The same run is right for it: the losses are judged by the
    ; numbers as for any newly acknowledged packet, so the records below it lost by A.10's rules go as they would.
    ; What the packet cannot give stays untaken: no RTT sample (no send time), no octets for the window, no
    ; marked packet for ECN's count (its counts are judged by what is known: a CE grown at send time 0 is
    ; inside any recovery period, no event). The Initial and Handshake rings drop their oldest record when
    ; full (taken for lost even above the largest acknowledged), so there a record missing may be one dropped -
    ; A.7 ignores a late acknowledgment of a packet declared lost, and so does this, by the space.
    cmp     ebp, QS_APPLICATION
    jne     .compact
    cmp     qword [rsp + 40], 0
    je      .compact
.newly_acked:
    mov     rax, [rbx + ha_quic_conn.recovery_start]
    mov     [rsp + 48], rax
    cmp     qword [rsp + 40], 0
    je      .losses
    mov     esi, ebp
    mov     rdi, r13
    mov     ecx, [rsp + 24]
    mov     rdx, [rsp + 32]
    call    ha_quic_ecn_acked
.losses:
    mov     esi, ebp
    call    ha_quic_loss_acked
    ; (5d) Careful Resume's view of the frame (quic/quic_resume.asm), its losses' events acted on already:
    ; every octet it newly acknowledged in flight on the active path - PipeSize, the observation's round - and
    ; the phases' ends; in the Unvalidated and Safe Retreat Phases nothing grows (RFC 9959 3.3, 3.5-5.2.1).
    mov     esi, ebp
    mov     rax, [rsp + 16]
    mov     edx, [rsp + 56]
    call    ha_quic_cr_acked
    test    eax, eax
    jnz     .compact
    mov     rax, [rbx + ha_quic_conn.recovery_start]
    cmp     rax, [rsp + 48]
    ja      .compact                        ; a recovery period began with this frame: nothing grows
    mov     rax, [rsp + 8]
    je      .grow
    mov     rax, [rsp + 16]                 ; persistent congestion reset it: every packet counts
.grow:
    mov     esi, ebp                        ; (5c) the space and the sample: HyStart++'s rounds
    mov     edx, [rsp + 56]
    call    ha_quic_cc_acked
.compact:
    ; Released records at the head leave the ring (5a: a lost one is released, so a hole behind a lost
    ; packet goes once loss detection declares it) - and so does a packet that elicited nothing once a
    ; later one is acknowledged: its peer owes it no acknowledgment of its own (RFC 9000 13.2.1), may
    ; never send one, and it carries nothing to release or resend - released on its way out (a padded
    ; one is in flight: 5a's count of the bytes in flight lets it go then). (Until M4 step 4b's frame
    ; records such a record could only age out of a ring that drops its oldest; the Application ring
    ; keeps every record, and an ACK-only packet of the handshake left at its head held every later
    ; record - and the frame records - forever.)
    mov     ecx, [r12 + ha_quic_space.sent_count]
    test    ecx, ecx
    jz      .ok
    mov     eax, [r12 + ha_quic_space.sent_head]
    shl     rax, HA_QUIC_RECORD_SHIFT
    add     rax, [r12 + ha_quic_space.sent]
    test    word [rax + ha_quic_record.flags], QR_ACKED
    jnz     .released_head
    test    word [rax + ha_quic_record.flags], QR_ACK_ELICITING
    jnz     .ok
    mov     rcx, [rax + ha_quic_record.pn]
    cmp     rcx, [r12 + ha_quic_space.largest_acked]
    jae     .ok                             ; nothing after it acknowledged yet
    mov     r8, rax
    mov     esi, ebp
    call    ha_quic_record_release          ; (rax and rcx alone: r8 kept)
    mov     rax, r8
.released_head:
    test    word [rax + ha_quic_record.flags], QR_FRAMES
    jz      .leave
    mov     ecx, [rax + ha_quic_record.frame_count]
    call    ha_quic_sframes_release         ; (its frames were the ring's oldest: in sending order)
.leave:
    mov     eax, [r12 + ha_quic_space.sent_head]
    inc     eax
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     [r12 + ha_quic_space.sent_head], edx
    dec     dword [r12 + ha_quic_space.sent_count]
    jmp     .compact
.ok:
    xor     eax, eax
.out:
    add     rsp, 80
    pop     rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.violation:
    mov     eax, -HTTPASM_QUIC_PROTOCOL_VIOLATION
    jmp     .out

; .smallest: rdx = the frame's (r13) lowest acknowledged packet number: the last range's smallest.
; Clobbers rax, rcx, r9, r10, r11.
.smallest:
    mov     r10, [r13 + httpasm_quic_frame.v1]
    sub     r10, [r13 + httpasm_quic_frame.v4]         ; the first range's smallest
    mov     r11, [r13 + httpasm_quic_frame.data]
    mov     r9, [r13 + httpasm_quic_frame.v3]
.smallest_range:
    test    r9, r9
    jz      .smallest_done
    call    .take                           ; Gap
    sub     r10, rax
    sub     r10, 2                          ; the next range's largest
    call    .take                           ; ACK Range Length
    sub     r10, rax
    dec     r9
    jmp     .smallest_range
.smallest_done:
    mov     rdx, r10
    ret

; .acked: CF set when packet number rdx lies in a range of the frame (r13). Keeps rdx, r8, r13,
; r14; clobbers rax, rcx, r9, r10, r11.
.acked:
    mov     r9, [r13 + httpasm_quic_frame.v1]          ; this range's largest
    mov     r10, r9
    sub     r10, [r13 + httpasm_quic_frame.v4]         ; its smallest
    mov     r11, [r13 + httpasm_quic_frame.data]       ; the further ranges' cursor
    mov     rcx, [r13 + httpasm_quic_frame.v3]         ; how many
.acked_range:
    cmp     rdx, r9
    ja      .not_acked                      ; above this range (the ranges only go down)
    cmp     rdx, r10
    jae     .yes
    test    rcx, rcx
    jz      .not_acked
    push    rdx
    push    rcx
    call    .take                           ; Gap
    mov     r9, r10
    sub     r9, rax
    sub     r9, 2                           ; the next range's largest
    call    .take                           ; ACK Range Length
    mov     r10, r9
    sub     r10, rax
    pop     rcx
    pop     rdx
    dec     rcx
    jmp     .acked_range
.yes:
    stc
    ret
.not_acked:
    clc
    ret

; .take: rax = the varint at r11 (read without a bound: httpasm_quic_frame_read checked every one
; of the frame's ranges), r11 past it. Clobbers rcx, rdx.
.take:
    movzx   eax, byte [r11]
    mov     ecx, eax
    shr     ecx, 6
    mov     edx, 1
    shl     edx, cl
    cmp     ecx, 1
    jb      .take1
    je      .take2
    cmp     ecx, 2
    je      .take4
    mov     rax, [r11]
    bswap   rax
    shl     rax, 2
    shr     rax, 2
    jmp     .taken
.take4:
    mov     eax, [r11]
    bswap   eax
    and     eax, 0x3FFFFFFF
    jmp     .taken
.take2:
    movzx   eax, word [r11]
    rol     ax, 8
    and     eax, 0x3FFF
    jmp     .taken
.take1:
    and     eax, 0x3F
.taken:
    add     r11, rdx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_rtt - an RTT sample (RFC 9002 5.1-5.3): latest_rtt the time since the newly acknowledged
; largest was sent, to when the ACK's packet came ((M4 step 12a) the caller's figure: a packet held for
; its keys counts from its arrival, RFC 9002 5.3-8); min_rtt its least; smoothed_rtt and rttvar from
; it - the first sample sets
; them (5.3: smoothed = latest, rttvar = latest / 2), later ones blend in the latest less the
; peer's ACK Delay when that leaves at least min_rtt (the delay capped at its max_ack_delay once
; the handshake is confirmed), 7/8 and 3/4 weights. (5b) The first sample's time is kept (persistent
; congestion's: RFC 9002 7.6.2-4).
;   In: rbx the connection, rax the latest RTT (us), rdx the peer's ACK Delay field (scaled by its
;   ack_delay_exponent here). Clobbers rax, rcx, rdx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_quic_rtt:function hidden (ha_quic_rtt.end - ha_quic_rtt)
align 16
ha_quic_rtt:
    mov     [rbx + ha_quic_conn.latest_rtt], rax
    mov     rsi, rax                        ; latest
    cmp     qword [rbx + ha_quic_conn.rtt_flags], 0
    jne     .later
    mov     [rbx + ha_quic_conn.min_rtt], rsi
    mov     [rbx + ha_quic_conn.smoothed_rtt], rsi
    shr     rax, 1
    mov     [rbx + ha_quic_conn.rttvar], rax
    mov     qword [rbx + ha_quic_conn.rtt_flags], 1
    ; (5b) The first sample's time (B.8's first_rtt_sample): persistent congestion counts only packets
    ; sent after it (RFC 9002 7.6.2-4).
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [rbx + ha_quic_conn.first_sample], rax
    ret
.later:
    cmp     rsi, [rbx + ha_quic_conn.min_rtt]
    jae     .delay
    mov     [rbx + ha_quic_conn.min_rtt], rsi
.delay:
    ; ack_delay = the field << the peer's exponent - its default, 3, until the peer's parameters
    ; are read (18.2: an absent ack_delay_exponent is 3; .peer is zero before) - capped at its
    ; max_ack_delay once confirmed. The field is held to 2^40 first (12 days: any delay that long
    ; leaves less than min_rtt, so it is never subtracted) so the shift by 20 at most cannot wrap.
    mov     ecx, HTTPASM_QUIC_TP_DEFAULT_ACK_EXPONENT
    test    dword [rbx + ha_quic_conn.flags], QF_PEER_PARAMS
    jz      .exponent
    mov     rcx, [rbx + ha_quic_conn.peer + httpasm_quic_params.ack_delay_exponent] ; (20 at most:
                                            ; httpasm_quic_params_read refused more)
.exponent:
    mov     rax, 1 << 40
    cmp     rdx, rax
    cmova   rdx, rax
    shl     rdx, cl
    test    dword [rbx + ha_quic_conn.flags], QF_CONFIRMED
    jz      .adjust
    imul    rax, [rbx + ha_quic_conn.peer + httpasm_quic_params.max_ack_delay], 1000
    cmp     rdx, rax
    jbe     .adjust
    mov     rdx, rax
.adjust:
    mov     rax, rsi                        ; adjusted = latest - ack_delay, if >= min_rtt
    sub     rax, rdx
    jb      .unadjusted
    cmp     rax, [rbx + ha_quic_conn.min_rtt]
    jae     .blend
.unadjusted:
    mov     rax, rsi
.blend:
    ; rttvar = 3/4 rttvar + 1/4 |smoothed - adjusted|; smoothed = 7/8 smoothed + 1/8 adjusted
    mov     rdi, [rbx + ha_quic_conn.smoothed_rtt]
    mov     rcx, rdi
    sub     rcx, rax
    jae     .abs
    neg     rcx
.abs:
    mov     rdx, [rbx + ha_quic_conn.rttvar]
    lea     rdx, [rdx + rdx * 2]
    add     rdx, rcx
    shr     rdx, 2
    mov     [rbx + ha_quic_conn.rttvar], rdx
    lea     rdx, [rdi * 8]
    sub     rdx, rdi
    add     rdx, rax
    shr     rdx, 3
    mov     [rbx + ha_quic_conn.smoothed_rtt], rdx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_sent - a packet we sent recorded in its space's ring. Initial and Handshake rings drop
; their oldest when full - (5a) declared lost first when nothing released it yet (ha_quic_record_lost:
; what it carried goes again and it leaves the bytes in flight - a record no ring holds could be
; neither acknowledged nor lost later); the Application ring never does - its records point at frame
; records whose acknowledgment releases the caller's buffers - so ha_quic_flow_wants sends nothing
; ack-eliciting there while it is full, and an ACK-only packet (nothing to release, nothing to resend)
; goes unrecorded then, outside recovery's counts. (M4 step 12c) A packet that elicits nothing takes an
; Application record only while fewer than half the ring's records are held, so such packets alone can
; never fill it: their records leave only when a later packet is acknowledged (ha_quic_ack_in's
; compaction), the peer owes them no acknowledgment (RFC 9000 13.2.1), and a receiver whose packets are
; ACKs alone - a client downloading, a server taking an upload - sends nothing that elicits one until it
; owes credit; with the ring full of them that credit could never go (MAX_STREAM_DATA, MAX_DATA, a
; NEW_CONNECTION_ID: ha_quic_flow_wants), and nothing would ever release them - the QUIC interop runner's
; transfer case stalled so at 4 MiB against eleven servers that acknowledge none of a client's ACK-only
; packets. Half the ring stays for packets that elicit an acknowledgment, whose ACK then releases the
; rest. (5a) A recorded packet enters recovery's counts and may arm the loss detection timer
; (quic_loss.asm's ha_quic_loss_sent: RFC 9002 A.5).
;   In: rbx the connection, esi the space, rdx the packet number, ecx its octets, r8d its QR_*
;   flags in the low 16 bits and (4c) its path slot in bits 16-23, r9 its CRYPTO octets' offset
;   (QR_CRYPTO), r10d their count, r11 (4b, QR_FRAMES) its first frame record's index in the low
;   half and their count in the high half, (M4 step 12a) rdi its ACK frame's Largest Acknowledged + 1
;   (0: none - kept as .ack_named). Also moves .largest_sent up; (4c) the record keeps the
;   path generation it went under. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_sent:function hidden (ha_quic_sent.end - ha_quic_sent)
align 16
ha_quic_sent:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 40                         ; the inputs a loss in the full ring would clobber: [rsp]
                                            ; the frame records, [rsp+8] the CRYPTO octets' offset,
                                            ; [rsp+16] their count, [rsp+24] the flags and slot, (M4
                                            ; step 12a) [rsp+32] what its ACK frame named
    mov     [rsp], r11
    mov     [rsp + 8], r9
    mov     [rsp + 16], r10
    mov     [rsp + 24], r8
    mov     [rsp + 32], rdi
    mov     r15d, esi                       ; the space
    imul    eax, esi, ha_quic_space_size
    lea     r12, [rbx + ha_quic_conn.spaces + rax]
    mov     [r12 + ha_quic_space.largest_sent], rdx
    mov     r13, rdx                        ; the packet number
    mov     r14d, ecx                       ; its octets
    mov     eax, [r12 + ha_quic_space.sent_count]
    cmp     r15d, QS_APPLICATION
    jne     .ring
    ; The Application ring keeps every record it has: the room a packet may take is the whole ring for one that
    ; elicits an acknowledgment, (M4 step 12c) half of it for one that elicits none (the header says why).
    ; (Mutation testing's H4 - QR_IN_FLIGHT tested in place of QR_ACK_ELICITING - differs only for an Application
    ; packet in flight that elicits nothing: a 1-RTT ACK padded behind a client's Initial (RFC 9000 14.1), which goes
    ; before the handshake completes, when nothing but 0-RTT packets could hold the ring - more than half of it
    ; unacknowledged at that moment would be needed to tell them apart, and the padded ACK then only recorded or not.)
    mov     ecx, [r12 + ha_quic_space.sent_capacity]
    test    dword [rsp + 24], QR_ACK_ELICITING
    jnz     .application_room
    shr     ecx, 1                          ; (config.flight is 16 at least: 8 records at least)
.application_room:
    cmp     eax, ecx
    jb      .room
    jmp     .unrecorded
.ring:
    cmp     eax, [r12 + ha_quic_space.sent_capacity]
    jb      .room
    ; Full: the oldest goes - (5a) taken for lost unless released already.
    mov     r8d, [r12 + ha_quic_space.sent_head]
    shl     r8, HA_QUIC_RECORD_SHIFT
    add     r8, [r12 + ha_quic_space.sent]
    mov     esi, r15d
    call    ha_quic_record_lost
    mov     eax, [r12 + ha_quic_space.sent_head]
    inc     eax
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     [r12 + ha_quic_space.sent_head], edx
    dec     dword [r12 + ha_quic_space.sent_count]
.room:
    mov     eax, [r12 + ha_quic_space.sent_head]
    add     eax, [r12 + ha_quic_space.sent_count]
    xor     edx, edx
    div     dword [r12 + ha_quic_space.sent_capacity]
    mov     r11, rdx
    shl     r11, HA_QUIC_RECORD_SHIFT
    add     r11, [r12 + ha_quic_space.sent]
    mov     [r11 + ha_quic_record.pn], r13
    mov     rax, [rbx + ha_quic_conn.now]
    mov     [r11 + ha_quic_record.time], rax
    mov     rax, [rsp + 8]
    mov     [r11 + ha_quic_record.crypto_offset], rax
    mov     rax, [rsp + 16]
    mov     [r11 + ha_quic_record.crypto_length], ax
    mov     [r11 + ha_quic_record.size], r14w
    mov     rax, [rsp + 24]
    mov     [r11 + ha_quic_record.flags], ax
    mov     eax, [rbx + ha_quic_conn.path_gen]
    mov     [r11 + ha_quic_record.gen], ax
    mov     rax, [rsp]                      ; the frame records: index low, count high
    mov     [r11 + ha_quic_record.frames], eax
    shr     rax, 32
    mov     [r11 + ha_quic_record.frame_count], eax
    xor     eax, eax
    mov     [r11 + ha_quic_record.slot], rax    ; (.slot and .pad's seven octets)
    mov     [r11 + ha_quic_record.reserved2], rax
    mov     rax, [rsp + 32]
    mov     [r11 + ha_quic_record.ack_named], rax
    mov     rax, [rsp + 24]
    shr     eax, 16
    mov     [r11 + ha_quic_record.slot], al
    inc     dword [r12 + ha_quic_space.sent_count]
    ; (5a) Recovery's counts, and the timer an in-flight packet moves (RFC 9002 A.5).
    mov     esi, r15d
    mov     r8, r11
    call    ha_quic_loss_sent
.unrecorded:
    add     rsp, 40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:
