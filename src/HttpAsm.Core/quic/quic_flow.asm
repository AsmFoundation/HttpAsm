; =============================================================================
; quic/quic_flow.asm - the QUIC connection's streams going out (M4 step 4b; RFC 9000 2.2, 3, 4,
; 7.4.1, 19.4-19.14; RFC 9001 4.6; RFC 9221 5): the frames a 0-RTT or 1-RTT packet carries after its
; ACK and handshake frames, the records that say what each such packet carried, what an
; acknowledgment of them releases, and the peer's limits as they become known.
;
; One packet's application frames (ha_quic_flow_out), in this order: the connection's owed control
; frames (MAX_DATA, MAX_STREAMS, DATA_BLOCKED, STREAMS_BLOCKED), the streams' (the control list,
; oldest first: RESET_STREAM, STOP_SENDING, MAX_STREAM_DATA, STREAM_DATA_BLOCKED), then by urgency
; from 0 to 7 the queued DATAGRAM frames at their urgency and the streams with data at each, round
; robin: a frame for the stream at a list's head, then that stream to the list's end while it has
; more. A frame is written whole or not at all (its octets measured, or the cursor rolled back), and
; each gets a frame record (ha_quic_sframe) in a ring the packet's own record points into: what the
; peer's acknowledgment of the packet releases (ha_quic_frames_acked) and (5a) what its loss - or a PTO
; that reclaims it - owes again (ha_quic_frames_lost, by RFC 9000 13.3's rule for each kind). A full ring
; stops the packet's frames (its records leave as packets are acknowledged or lost).
;
; Stream data is copied from the caller's buffers - the stream's segment ring, referenced since the
; write - into the packet, which the AEAD then seals in place (an out-of-place seal straight from the
; segments is step 10's measurement). What a stream may send: its octets below the peer's limit for
; it, within the connection's (RFC 9000 4.1-3, 2.2-6); a FIN once every octet went (4.5-4). Blocked
; by either, it owes STREAM_DATA_BLOCKED or DATA_BLOCKED once per limit (4.1-10#1, 19.12-1, 19.13-1);
; a stream blocked by its own limit leaves its list until MAX_STREAM_DATA brings it back. A BLOCKED
; frame of any of the three kinds - STREAMS_BLOCKED too - whose limit rose between its owing and its
; packet is dropped there, never written at the new limit: each names a limit its sender is blocked at.
;
; (M5's client) A send list holds streams that may have something to send, and none whose sending is over: one that ends
; while it stands in its list leaves it at once (ha_quic_unlist), from any place. That happens in two ways: the acknowledgment of
; octets that waited to go again comes after all, or a reset's comes while more urgent streams took every packet. The pass over the lists
; would have come to it at its turn; but only what tells a stream's end frees its slot, and that had been and gone by then, the stream
; kept by its list alone.
;
; Acknowledgment (ha_quic_stream_acked): a STREAM frame's range joins the stream's acknowledged
; prefix or its small set of ranges above it; the stream's frames in flight are counted, and when none
; is left and nothing waits to be sent again every octet sent is acknowledged - so a full range set
; never stalls a stream, it only waits to release. The caller's segments wholly below the prefix are
; released and ACKED told; the FIN and every octet acknowledged end the sending part.
;
; (5a) Loss (ha_quic_stream_lost): a lost STREAM frame's octets not acknowledged since join the stream's
; recovery window (conn.inc's .rec_next/.rec_end, msquic's way: two offsets, so one loss sends exactly
; its range again and two far apart what lies between); a lost FIN not acknowledged is owed again. The
; window goes before any new octet (RFC 9000 13.3-4), skipping what the prefix and the range set say
; arrived meanwhile, and asks no flow control credit: only octets past .send_next are new (4.1).
;
; 0-RTT (a client's, RFC 9000 7.4.1, RFC 9001 4.6): the limits it sends under are the remembered
; parameters (ha_quic_early_limits) until the server's arrive; accepted, the server's new ones must
; not be smaller (RFC9221-3-6#3, and 7.4.1-6's limits: PROTOCOL_VIOLATION) and raise every stream's;
; refused, every stream is reset (RFC9001-4.6.2-3), the 0-RTT packets' records discarded (RFC 9002
; 6.4), and an acknowledgment of one of them is a PROTOCOL_VIOLATION (4.6.2-2#2: ha_quic_ack_in).
; =============================================================================
default rel
%include "httpasm_core.inc"
%include "quic/conn.inc"

extern ha_quic_varint_put
extern ha_quic_owe
extern ha_quic_news
extern ha_quic_settle
extern ha_quic_stream_find
extern ha_quic_streams_setup
extern httpasm_quic_params_read
extern ha_quic_ids_wants
extern ha_quic_ids_out
extern ha_quic_ids_acked
extern ha_quic_ids_lost
extern ha_quic_loss_forget
extern ha_quic_window_next                  ; quic_stream.asm (C4h)
extern ha_quic_window_told

HF_SHIFT_STREAM     equ HA_QUIC_STREAM_SHIFT ; (512 octets a stream since M4 step 5a: conn.inc, quic_stream.asm's check)

; The ring's records are 24 octets: an index i's record at sframes + i * 24.
%macro SFRAME 2                             ; %1 = the record of index %2 (a 64-bit register whose
    lea     %1, [%2 + %2 * 2]               ; upper half is zero: a 32-bit write made it)
    shl     %1, 3
    add     %1, [rbx + ha_quic_conn.sframes]
%endmacro

section .text

; -----------------------------------------------------------------------------
; ha_quic_sendable - the stream into its urgency's send list when it has something it may send now:
; (5a) octets to send again, octets below the peer's limit, or its FIN after its last octet. One with
; octets waiting at its limit owes STREAM_DATA_BLOCKED instead (once per limit value) and stays out
; until MAX_STREAM_DATA.
;   In: rbx the connection, r12 the stream. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_sendable:function hidden (ha_quic_sendable.end - ha_quic_sendable)
align 16
ha_quic_sendable:
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_SEND_DONE | SS_RESET_OUT | SS_LISTED_SEND
    jnz     .done
    ; (5a) Octets to send again (its recovery window): they ask neither its limit nor the connection's
    ; credit - they were counted when first sent.
    mov     rcx, [r12 + ha_quic_stream.rec_next]
    cmp     rcx, [r12 + ha_quic_stream.rec_end]
    jb      .list
    mov     rcx, [r12 + ha_quic_stream.send_next]
    cmp     rcx, [r12 + ha_quic_stream.send_end]
    jb      .octets
    and     eax, SS_FIN_OUT | SS_FIN_SENT
    cmp     eax, SS_FIN_OUT
    jne     .done                           ; nothing at all
    jmp     .list
.octets:
    cmp     rcx, [r12 + ha_quic_stream.send_limit]
    jb      .list
    mov     rax, [r12 + ha_quic_stream.send_limit]
    inc     rax
    cmp     rax, [r12 + ha_quic_stream.blocked_at]
    je      .done                           ; told at this limit already
    mov     al, SO_BLOCKED
    jmp     ha_quic_owe
.list:
    or      dword [r12 + ha_quic_stream.state], SS_LISTED_SEND
    mov     dword [r12 + ha_quic_stream.next_send], 0
    mov     rcx, r12
    sub     rcx, [rbx + ha_quic_conn.streams]
    shr     rcx, HF_SHIFT_STREAM
    inc     ecx
    movzx   eax, byte [r12 + ha_quic_stream.urgency]
    mov     edx, [rbx + ha_quic_conn.send_tail + rax * 4]
    mov     [r12 + ha_quic_stream.prev_send], edx
    test    edx, edx
    jz      .first
    dec     edx
    shl     rdx, HF_SHIFT_STREAM
    add     rdx, [rbx + ha_quic_conn.streams]
    mov     [rdx + ha_quic_stream.next_send], ecx
    jmp     .tail
.first:
    mov     [rbx + ha_quic_conn.send_head + rax * 4], ecx
.tail:
    mov     [rbx + ha_quic_conn.send_tail + rax * 4], ecx
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_unlist - (M5's client) the stream out of its urgency's send list, from any place in it and without a walk (the links go
; both ways); one in no list is left as it is. For a stream with nothing left that it may send, for one about to change its urgency
; (.urgency still the old one's), and as a stream's sending ends (the file's header): called before ha_quic_settle, which frees no
; slot that a list still names. Until M5's client such a stream stayed for the pass to come upon, which settled nothing: its slot was
; lost for the connection's life, and with a peer's stream a stream of the peer's credit - a connection that allowed one request at a time
; stood still after the first, and any other after as many as it allowed.
;   In: rbx the connection, r12 the stream. Clobbers rax, rcx, rdx, r8.
; -----------------------------------------------------------------------------
global ha_quic_unlist:function hidden (ha_quic_unlist.end - ha_quic_unlist)
align 16
ha_quic_unlist:
    test    dword [r12 + ha_quic_stream.state], SS_LISTED_SEND
    jz      .done
    and     dword [r12 + ha_quic_stream.state], ~SS_LISTED_SEND
    mov     rax, r12
    sub     rax, [rbx + ha_quic_conn.streams]
    shr     rax, HF_SHIFT_STREAM
    inc     eax                             ; the stream as the links name it: its slot + 1
    movzx   ecx, byte [r12 + ha_quic_stream.urgency]
    mov     edx, [r12 + ha_quic_stream.next_send]
    xor     r8d, r8d                        ; the one before it: none, when it is the first
    cmp     [rbx + ha_quic_conn.send_head + rcx * 4], eax
    je      .first
    mov     r8d, [r12 + ha_quic_stream.prev_send]
    lea     eax, [r8 - 1]
    shl     rax, HF_SHIFT_STREAM
    add     rax, [rbx + ha_quic_conn.streams]
    mov     [rax + ha_quic_stream.next_send], edx
    jmp     .behind
.first:
    mov     [rbx + ha_quic_conn.send_head + rcx * 4], edx
.behind:
    test    edx, edx
    jz      .last
    dec     edx
    shl     rdx, HF_SHIFT_STREAM
    add     rdx, [rbx + ha_quic_conn.streams]
    mov     [rdx + ha_quic_stream.prev_send], r8d
    ret
.last:
    mov     [rbx + ha_quic_conn.send_tail + rcx * 4], r8d
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_flow_wants - whether an Application packet has frames of ours to carry now (control frames
; owed, a datagram queued, a stream with something it may send), each of which is ack-eliciting -
; and room to record them: the frame ring and the Application space's packet records (a packet whose
; frames could not be recorded could never release them). With the connection's credit spent, a
; listed stream sends only its FIN alone; one with octets waiting makes DATA_BLOCKED owed here, once
; per limit (RFC 9000 4.1-10#1, 19.12-1) - a packet then goes to carry it. (Until M4 step 4b's
; coverage run this asked only for a FIN alone, so a sender blocked by the connection with no such
; stream never said so: nothing woke the send path that owes it.)
;   In: rbx the connection. Out: eax 1 or 0. Clobbers rcx, rdx, r8, r9.
; -----------------------------------------------------------------------------
global ha_quic_flow_wants:function hidden (ha_quic_flow_wants.end - ha_quic_flow_wants)
align 16
ha_quic_flow_wants:
    xor     eax, eax
    mov     ecx, [rbx + ha_quic_conn.sframe_mask]
    cmp     [rbx + ha_quic_conn.sframe_count], ecx
    ja      .done                           ; (5e) count > mask: the ring full
    lea     rcx, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size]
    mov     edx, [rcx + ha_quic_space.sent_count]
    cmp     edx, [rcx + ha_quic_space.sent_capacity]
    jae     .done
    cmp     dword [rbx + ha_quic_conn.conn_owed], 0
    jne     .yes
    cmp     dword [rbx + ha_quic_conn.control_head], 0
    jne     .yes
    cmp     dword [rbx + ha_quic_conn.dgram_queued], 0
    jne     .yes
    push    rdx
    call    ha_quic_ids_wants               ; (4c) NEW_ / RETIRE_CONNECTION_ID owed
    pop     rdx
    test    eax, eax
    jnz     .yes
    ; A stream: with the connection's credit any listed one can send; without it, only one whose
    ; FIN alone is left (no octet asks credit), and one whose octets wait on the credit says so.
    mov     rdx, [rbx + ha_quic_conn.send_limit]
    sub     rdx, [rbx + ha_quic_conn.send_total]
    xor     ecx, ecx
.urgency:
    cmp     ecx, HA_QUIC_URGENCIES
    jae     .done
    mov     r8d, [rbx + ha_quic_conn.send_head + rcx * 4]
    test    r8d, r8d
    jz      .next_urgency
    test    rdx, rdx
    jnz     .yes                            ; (the credit is never negative: sends stop at 0)
.no_credit:
    dec     r8d
    shl     r8, HF_SHIFT_STREAM
    add     r8, [rbx + ha_quic_conn.streams]
    ; (5a) Octets to send again ask no credit.
    mov     r9, [r8 + ha_quic_stream.rec_next]
    cmp     r9, [r8 + ha_quic_stream.rec_end]
    jb      .yes
    mov     r9, [r8 + ha_quic_stream.send_next]
    cmp     r9, [r8 + ha_quic_stream.send_end]
    je      .yes                            ; (listed with no octet left: its FIN)
    ; Octets wait, and a listed stream is under its own limit: the connection's credit stops them.
    mov     r9, [rbx + ha_quic_conn.send_limit]
    inc     r9
    cmp     r9, [rbx + ha_quic_conn.data_blocked_at]
    je      .next_stream                    ; told at this limit already
    or      dword [rbx + ha_quic_conn.conn_owed], CO_DATA_BLOCKED
    jmp     .yes
.next_stream:
    mov     r8d, [r8 + ha_quic_stream.next_send]
    test    r8d, r8d
    jnz     .no_credit
.next_urgency:
    inc     ecx
    jmp     .urgency
.yes:
    mov     eax, 1
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_sframe_add - a frame record at the ring's end (the caller checked its room); (4c)
; quic_cid.asm's NEW_ / RETIRE_CONNECTION_ID records too.
;   In: rbx the connection, rsi the ID (or kind index), rdx the value, ecx the length, r8d the kind,
;   r9d the flags. Clobbers rax, r10.
; -----------------------------------------------------------------------------
global ha_quic_sframe_add:function hidden (ha_quic_sframe_add.end - ha_quic_sframe_add)
align 16
ha_quic_sframe_add:
    mov     eax, [rbx + ha_quic_conn.sframe_head]
    add     eax, [rbx + ha_quic_conn.sframe_count]
    and     eax, [rbx + ha_quic_conn.sframe_mask]
    SFRAME  rax, rax
    mov     [rax + ha_quic_sframe.id], rsi
    mov     [rax + ha_quic_sframe.value], rdx
    mov     [rax + ha_quic_sframe.length], ecx
    mov     [rax + ha_quic_sframe.kind], r8b
    mov     [rax + ha_quic_sframe.flags], r9b
    mov     word [rax + ha_quic_sframe.pad], 0
    inc     dword [rbx + ha_quic_conn.sframe_count]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_flow_out - a 0-RTT or 1-RTT packet's frames of ours (the file's header), from the cursor to
; the end at most, each recorded.
;   In: rbx the connection, rdi the cursor, r13 the end. Out: rdi past what was written; eax the
;   frame records made (0: nothing written), edx the first one's index. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
global ha_quic_flow_out:function hidden (ha_quic_flow_out.end - ha_quic_flow_out)
align 16
ha_quic_flow_out:
    push    r12
    push    r14
    push    r15
    push    rbp
    sub     rsp, 40                         ; [rsp] the first record's index, [rsp+8] records made,
                                            ; [rsp+16] a frame's start (the rollback), [rsp+24] the
                                            ; urgency, [rsp+32] the stream that went to a list's end
                                            ; first this pass (slot + 1)
    mov     eax, [rbx + ha_quic_conn.sframe_head]
    add     eax, [rbx + ha_quic_conn.sframe_count]
    and     eax, [rbx + ha_quic_conn.sframe_mask]
    mov     [rsp], rax
    mov     qword [rsp + 8], 0
    ; A packet that may go unrecorded - the Application space's records full, as when it carries only
    ; tickets - takes none of ours: frame records nobody points at would never leave the ring.
    lea     rcx, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size]
    mov     eax, [rcx + ha_quic_space.sent_count]
    cmp     eax, [rcx + ha_quic_space.sent_capacity]
    jae     .done
    ; ---- (4c) The connection IDs' frames owed: NEW_CONNECTION_ID, RETIRE_CONNECTION_ID (their
    ; records first in the packet's run).
    call    ha_quic_ids_out
    add     [rsp + 8], rax
    ; ---- The connection's control frames. (M4 step 10) None owed - every packet of a bulk transfer - skips the
    ; six kinds' tests at once: each of them below acts only on its own CO_* bit, and these are all the bits there
    ; are, so the skip changes no packet (about 30 instructions a packet in the flagship's profile).
    cmp     dword [rbx + ha_quic_conn.conn_owed], 0
    je      .control
    test    dword [rbx + ha_quic_conn.conn_owed], CO_MAX_DATA
    jz      .max_streams
    call    .ring
    jc      .done
    mov     rax, [rbx + ha_quic_conn.consumed]
    add     rax, [rbx + ha_quic_conn.recv_window]
    mov     rbp, rax
    mov     ecx, HTTPASM_QUIC_FRAME_MAX_DATA
    call    .single
    jc      .done
    mov     [rbx + ha_quic_conn.recv_limit], rbp
    and     dword [rbx + ha_quic_conn.conn_owed], ~CO_MAX_DATA
    xor     esi, esi
    mov     rdx, rbp
    mov     r8d, SK_MAX_DATA
    call    .record
.max_streams:
    xor     r12d, r12d                      ; the kind: 0 bidi, 1 uni
.max_streams_kind:
    mov     eax, CO_MAX_STREAMS_BIDI
    test    r12d, r12d
    jz      .max_streams_bit
    mov     eax, CO_MAX_STREAMS_UNI
.max_streams_bit:
    test    [rbx + ha_quic_conn.conn_owed], eax
    jz      .max_streams_next
    mov     r15d, eax
    call    .ring
    jc      .done
    mov     rax, [rbx + ha_quic_conn.retired + r12 * 8]
    add     rax, [rbx + ha_quic_conn.peer_slots + r12 * 8]
    mov     rbp, rax
    lea     ecx, [r12 + HTTPASM_QUIC_FRAME_MAX_STREAMS_BIDI]
    call    .single
    jc      .done
    mov     [rbx + ha_quic_conn.peer_limit + r12 * 8], rbp
    not     r15d
    and     [rbx + ha_quic_conn.conn_owed], r15d
    mov     rsi, r12
    mov     rdx, rbp
    mov     r8d, SK_MAX_STREAMS
    call    .record
.max_streams_next:
    inc     r12d
    cmp     r12d, 2
    jb      .max_streams_kind
    ; DATA_BLOCKED at the connection's limit (19.12) - unless the limit rose since it was owed: the frame
    ; names the limit as this packet is written, and a MAX_DATA read between the send that found no credit
    ; and this one (a full frame ring, a full window or a burst's end delays the frame to a later call) would
    ; have it name a limit the connection is not blocked at (19.12-1: sent "when it wishes to send data but
    ; is unable to do so due to connection-level flow control"; 13.3: "only while the sender is blocked").
    ; The moot frame is dropped as STREAM_DATA_BLOCKED's is (.stream_blocked_moot), .data_blocked_at left
    ; as it was: a block at the new limit owes the frame again. ha_quic_frames_lost's own check of a lost
    ; one leans on this: a recorded DATA_BLOCKED always went with send_total at its value.
    test    dword [rbx + ha_quic_conn.conn_owed], CO_DATA_BLOCKED
    jz      .streams_blocked
    mov     rax, [rbx + ha_quic_conn.send_total]
    cmp     rax, [rbx + ha_quic_conn.send_limit]
    jb      .data_blocked_moot
    call    .ring
    jc      .done
    mov     rbp, [rbx + ha_quic_conn.send_limit]
    mov     rax, rbp
    mov     ecx, HTTPASM_QUIC_FRAME_DATA_BLOCKED
    call    .single
    jc      .done
    lea     rax, [rbp + 1]
    mov     [rbx + ha_quic_conn.data_blocked_at], rax
    and     dword [rbx + ha_quic_conn.conn_owed], ~CO_DATA_BLOCKED
    or      dword [rbx + ha_quic_conn.flags], QF_BLOCKED_TOLD    ; (M4 step 12a: said again while it waits)
    xor     esi, esi
    mov     rdx, rbp
    mov     r8d, SK_DATA_BLOCKED
    call    .record
    jmp     .streams_blocked
.data_blocked_moot:
    and     dword [rbx + ha_quic_conn.conn_owed], ~CO_DATA_BLOCKED
.streams_blocked:
    xor     r12d, r12d
.streams_blocked_kind:
    mov     eax, CO_BLOCKED_BIDI
    test    r12d, r12d
    jz      .streams_blocked_bit
    mov     eax, CO_BLOCKED_UNI
.streams_blocked_bit:
    test    [rbx + ha_quic_conn.conn_owed], eax
    jz      .streams_blocked_next
    mov     r15d, eax
    ; Moot when the peer's limit rose since httpasm_quic_stream_open refused a stream at it (a MAX_STREAMS
    ; read between that call and this packet): the frame would name the new limit, which no open was
    ; refused at (19.14-1; 13.3: "only while the sender is blocked"). Dropped, .blocked_at left as it was:
    ; an open refused at the new limit owes the frame again. ha_quic_frames_lost's check of a lost one
    ; leans on this: a recorded STREAMS_BLOCKED always went with local_opened at its value.
    mov     rax, [rbx + ha_quic_conn.local_opened + r12 * 8]
    cmp     rax, [rbx + ha_quic_conn.local_limit + r12 * 8]
    jb      .streams_blocked_moot
    call    .ring
    jc      .done
    mov     rbp, [rbx + ha_quic_conn.local_limit + r12 * 8]
    mov     rax, rbp
    lea     ecx, [r12 + HTTPASM_QUIC_FRAME_STREAMS_BLOCKED_BIDI]
    call    .single
    jc      .done
    lea     rax, [rbp + 1]
    mov     [rbx + ha_quic_conn.blocked_at + r12 * 8], rax
    not     r15d
    and     [rbx + ha_quic_conn.conn_owed], r15d
    mov     rsi, r12
    mov     rdx, rbp
    mov     r8d, SK_STREAMS_BLOCKED
    call    .record
    jmp     .streams_blocked_next
.streams_blocked_moot:
    not     r15d
    and     [rbx + ha_quic_conn.conn_owed], r15d
.streams_blocked_next:
    inc     r12d
    cmp     r12d, 2
    jb      .streams_blocked_kind

    ; ---- The streams' control frames, oldest owed first.
.control:
    mov     eax, [rbx + ha_quic_conn.control_head]
    test    eax, eax
    jz      .data
    dec     eax
    shl     rax, HF_SHIFT_STREAM
    mov     r12, [rbx + ha_quic_conn.streams]
    add     r12, rax
    ; RESET_STREAM (19.4): the stream, our error, the final size (what was sent).
    test    byte [r12 + ha_quic_stream.owed], SO_RESET
    jz      .stop
    call    .ring
    jc      .done
    mov     [rsp + 16], rdi
    cmp     rdi, r13
    jae     .done                           ; (not even its type fits)
    mov     byte [rdi], HTTPASM_QUIC_FRAME_RESET_STREAM
    inc     rdi
    mov     rax, [r12 + ha_quic_stream.id]
    call    ha_quic_varint_put
    jc      .rollback
    mov     rax, [r12 + ha_quic_stream.reset_code]
    call    ha_quic_varint_put
    jc      .rollback
    mov     rax, [r12 + ha_quic_stream.send_next]
    call    ha_quic_varint_put
    jc      .rollback
    and     byte [r12 + ha_quic_stream.owed], ~SO_RESET
    mov     rsi, [r12 + ha_quic_stream.id]
    mov     rdx, [r12 + ha_quic_stream.send_next]
    mov     r8d, SK_RESET
    call    .record
.stop:
    ; STOP_SENDING (19.5): the stream, our error.
    test    byte [r12 + ha_quic_stream.owed], SO_STOP
    jz      .max_stream_data
    call    .ring
    jc      .done
    mov     [rsp + 16], rdi
    cmp     rdi, r13
    jae     .done
    mov     byte [rdi], HTTPASM_QUIC_FRAME_STOP_SENDING
    inc     rdi
    mov     rax, [r12 + ha_quic_stream.id]
    call    ha_quic_varint_put
    jc      .rollback
    mov     rax, [r12 + ha_quic_stream.stop_code]
    call    ha_quic_varint_put
    jc      .rollback
    and     byte [r12 + ha_quic_stream.owed], ~SO_STOP
    mov     rsi, [r12 + ha_quic_stream.id]
    xor     edx, edx
    mov     r8d, SK_STOP
    call    .record
.max_stream_data:
    ; MAX_STREAM_DATA (19.10): consumed + window, (C4h) which may grow here - unless the final size came meanwhile, or the
    ; caller stopped the stream, which make it moot.
    test    byte [r12 + ha_quic_stream.owed], SO_MAX_DATA
    jz      .stream_blocked
    test    dword [r12 + ha_quic_stream.state], SS_FINAL | SS_STOPPED | SS_RESET_IN
    jnz     .max_stream_data_moot
    call    .ring
    jc      .done
    call    ha_quic_window_next             ; (keeps rdi, the cursor)
    mov     rbp, [r12 + ha_quic_stream.consumed]
    add     rbp, rax
    mov     ecx, HTTPASM_QUIC_FRAME_MAX_STREAM_DATA
    call    .pair
    jc      .done
    call    ha_quic_window_told
    mov     rsi, [r12 + ha_quic_stream.id]
    mov     rdx, rbp
    mov     r8d, SK_MAX_STREAM_DATA
    call    .record
.max_stream_data_moot:
    and     byte [r12 + ha_quic_stream.owed], ~SO_MAX_DATA
.stream_blocked:
    ; STREAM_DATA_BLOCKED (19.13) at the stream's limit - unless it was raised meanwhile, or the
    ; stream was reset (3.3-2#2: none from "Reset Sent").
    test    byte [r12 + ha_quic_stream.owed], SO_BLOCKED
    jz      .controlled
    test    dword [r12 + ha_quic_stream.state], SS_RESET_OUT
    jnz     .stream_blocked_moot
    mov     rax, [r12 + ha_quic_stream.send_next]
    cmp     rax, [r12 + ha_quic_stream.send_limit]
    jb      .stream_blocked_moot
    call    .ring
    jc      .done
    mov     rbp, [r12 + ha_quic_stream.send_limit]
    mov     ecx, HTTPASM_QUIC_FRAME_STREAM_DATA_BLOCKED
    call    .pair
    jc      .done
    lea     rax, [rbp + 1]
    mov     [r12 + ha_quic_stream.blocked_at], rax
    or      dword [rbx + ha_quic_conn.flags], QF_BLOCKED_TOLD    ; (M4 step 12a: said again while it waits)
    mov     rsi, [r12 + ha_quic_stream.id]
    mov     rdx, rbp
    mov     r8d, SK_STREAM_BLOCKED
    call    .record
.stream_blocked_moot:
    and     byte [r12 + ha_quic_stream.owed], ~SO_BLOCKED
.controlled:
    ; Every frame it owed went: off the control list (and perhaps out of its slot).
    mov     eax, [r12 + ha_quic_stream.next_control]
    mov     [rbx + ha_quic_conn.control_head], eax
    test    eax, eax
    jnz     .control_unlisted
    mov     [rbx + ha_quic_conn.control_tail], eax
.control_unlisted:
    and     dword [r12 + ha_quic_stream.state], ~SS_LISTED_CONTROL
    push    rdi
    sub     rsp, 8
    call    ha_quic_settle
    add     rsp, 8
    pop     rdi
    jmp     .control

    ; ---- By urgency: the datagrams at theirs, then the streams at each.
.data:
    mov     qword [rsp + 24], 0
.urgency:
    mov     rax, [rsp + 24]
    cmp     eax, HA_QUIC_URGENCIES
    jae     .done
    cmp     eax, [rbx + ha_quic_conn.dgram_urgency]
    jne     .streams
.datagram:
    ; DATAGRAM with a Length (19 of RFC 9221: 0x31), oldest first; one that does not fit the rest
    ; of this packet waits for the next (the queue keeps its order).
    cmp     dword [rbx + ha_quic_conn.dgram_queued], 0
    je      .streams
    call    .ring
    jc      .done
    mov     eax, [rbx + ha_quic_conn.dgram_head]
    call    .get_octet
    mov     ebp, ecx
    call    .get_octet
    shl     ecx, 8
    or      ebp, ecx                        ; its length
    mov     r15d, eax                       ; its payload's ring offset
    mov     rax, r13
    sub     rax, rdi
    mov     ecx, 2
    cmp     ebp, 63
    ja      .datagram_sized
    mov     ecx, 1
.datagram_sized:
    lea     rcx, [rcx + rbp + 1]
    ; (4c) Larger than a 1-RTT packet of the active path holds at its longest packet number - queued
    ; for a larger PLPMTU, which a migration left behind: dropped (RFC 9221 5: a DATAGRAM is never sent
    ; in parts, and the sender may drop one it cannot send), so the queue behind it moves on. The bound
    ; holds in every packet whatever its number's length: one kept past it would fit some packets and
    ; wait forever for others, holding the queue up behind it.
    QPATH   r8
    mov     r8d, [r8 + ha_quic_pth.mtu]
    movzx   r9d, byte [rbx + ha_quic_conn.dcid_length]
    sub     r8, r9
    sub     r8, 1 + 4 + HTTPASM_QUIC_TAG    ; a short header's first octet, its longest number, the tag
    cmp     rcx, r8
    ja      .datagram_drop
    cmp     rcx, rax
    ja      .streams                        ; not in this packet
    mov     byte [rdi], HTTPASM_QUIC_FRAME_DATAGRAM_LEN
    inc     rdi
    mov     eax, ebp
    call    ha_quic_varint_put              ; (measured above: it fits)
    mov     eax, r15d
    xor     edx, edx
.datagram_octet:
    cmp     edx, ebp
    jae     .datagram_copied
    call    .get_octet
    mov     [rdi + rdx], cl
    inc     edx
    jmp     .datagram_octet
.datagram_copied:
    add     rdi, rbp
    lea     eax, [rbp + 2]
    mov     ecx, [rbx + ha_quic_conn.dgram_head]
    add     ecx, eax
    cmp     ecx, [rbx + ha_quic_conn.dgram_room]
    jb      .datagram_head
    sub     ecx, [rbx + ha_quic_conn.dgram_room]
.datagram_head:
    mov     [rbx + ha_quic_conn.dgram_head], ecx
    sub     [rbx + ha_quic_conn.dgram_used], eax
    mov     rdx, [rbx + ha_quic_conn.dgram_next]
    mov     eax, [rbx + ha_quic_conn.dgram_queued]
    sub     rdx, rax                        ; its number
    dec     dword [rbx + ha_quic_conn.dgram_queued]
    xor     esi, esi
    mov     ecx, ebp
    mov     r8d, SK_DATAGRAM
    call    .record_length
    jmp     .datagram
.datagram_drop:
    lea     eax, [rbp + 2]                  ; its length field and payload leave the queue
    mov     ecx, [rbx + ha_quic_conn.dgram_head]
    add     ecx, eax
    cmp     ecx, [rbx + ha_quic_conn.dgram_room]
    jb      .dropped_head
    sub     ecx, [rbx + ha_quic_conn.dgram_room]
.dropped_head:
    mov     [rbx + ha_quic_conn.dgram_head], ecx
    sub     [rbx + ha_quic_conn.dgram_used], eax
    dec     dword [rbx + ha_quic_conn.dgram_queued]
    jmp     .datagram

.streams:
    mov     qword [rsp + 32], 0
.stream:
    mov     rax, [rsp + 24]
    mov     eax, [rbx + ha_quic_conn.send_head + rax * 4]
    test    eax, eax
    jz      .next_urgency
    cmp     rax, [rsp + 32]
    je      .next_urgency                   ; round the list once: every stream had its turn
    mov     r14d, eax                       ; its slot + 1
    dec     eax
    shl     rax, HF_SHIFT_STREAM
    mov     r12, [rbx + ha_quic_conn.streams]
    add     r12, rax
    call    .stream_frame                   ; eax: 0 more to send, 1 nothing left, 2 the packet
                                            ; is full, 3 waiting (blocked or no credit)
    cmp     eax, 2
    je      .done
    cmp     eax, 1
    je      .unlist
    ; More to send, or waiting on the connection's credit: to the list's end.
    cmp     qword [rsp + 32], 0
    jne     .rotate
    mov     [rsp + 32], r14                 ; (the first sent round)
.rotate:
    mov     rax, [rsp + 24]
    mov     ecx, [rbx + ha_quic_conn.send_tail + rax * 4]
    cmp     ecx, r14d
    je      .stream                         ; alone in its list: it stays (the pass ends there)
    mov     edx, [r12 + ha_quic_stream.next_send]
    mov     [rbx + ha_quic_conn.send_head + rax * 4], edx
    mov     dword [r12 + ha_quic_stream.next_send], 0
    mov     [r12 + ha_quic_stream.prev_send], ecx   ; (the new first one's says nothing now: conn.inc)
    dec     ecx
    shl     rcx, HF_SHIFT_STREAM
    add     rcx, [rbx + ha_quic_conn.streams]
    mov     [rcx + ha_quic_stream.next_send], r14d
    mov     [rbx + ha_quic_conn.send_tail + rax * 4], r14d
    jmp     .stream
.unlist:
    call    ha_quic_unlist                  ; (keeps rdi, the cursor; one that .stream_frame found acknowledged to its end left already)
    jmp     .stream
.next_urgency:
    inc     qword [rsp + 24]
    jmp     .urgency

.done:
    mov     rax, [rsp + 8]
    mov     rdx, [rsp]
    add     rsp, 40
    pop     rbp
    pop     r15
    pop     r14
    pop     r12
    ret
.rollback:
    ; A frame written inline that did not fit: the cursor back to its start (what it wrote past it
    ; lies beyond the payload's end, or under the padding that follows).
    mov     rdi, [rsp + 16]
    jmp     .done

; .ring: CF set when the frame ring is full (the packet's frames stop). Keeps everything.
.ring:
    push    rax
    mov     eax, [rbx + ha_quic_conn.sframe_mask]
    cmp     eax, [rbx + ha_quic_conn.sframe_count]  ; (CF set: mask < count - (5e) the ring full)
    pop     rax                             ; (pop keeps the flags)
    ret

; .single: a frame of type cl and one integer, rax, written whole or not at all (CF set, rdi kept).
; Clobbers rcx, rdx.
.single:
    mov     [rsp + 16 + 8], rdi
    mov     rdx, r13
    sub     rdx, rdi
    jbe     .no_room
    mov     [rdi], cl
    inc     rdi
    call    ha_quic_varint_put
    jc      .undo
    ret
; .pair: a frame of type cl, the stream's ID, then rbp, written whole or not at all.
.pair:
    mov     [rsp + 16 + 8], rdi
    mov     rdx, r13
    sub     rdx, rdi
    jbe     .no_room
    mov     [rdi], cl
    inc     rdi
    mov     rax, [r12 + ha_quic_stream.id]
    call    ha_quic_varint_put
    jc      .undo
    mov     rax, rbp
    call    ha_quic_varint_put
    jc      .undo
    ret
.undo:
    mov     rdi, [rsp + 16 + 8]
.no_room:
    stc
    ret

; .record: the frame record (rsi, rdx, r8d; no length, no flags) and its count; .record_length with
; ecx the length. Clobbers rax, rcx, r9, r10.
.record:
    xor     ecx, ecx
.record_length:
    xor     r9d, r9d
.record_flags:
    call    ha_quic_sframe_add
    inc     qword [rsp + 8 + 8]
    ret

; .get_octet: ecx = the datagram ring's octet at eax (wrapped), eax past it. Clobbers r8, r9.
.get_octet:
    mov     r9d, [rbx + ha_quic_conn.dgram_room]
    cmp     eax, r9d
    jb      .got
    sub     eax, r9d
.got:
    mov     r8, [rbx + ha_quic_conn.dgram]
    movzx   ecx, byte [r8 + rax]
    inc     eax
    ret

; .stream_frame: one STREAM frame for r12 (19.8): (5a) octets of its recovery window first - sent
; again before anything new (RFC 9000 13.3-4), as many as the packet allows, asking no credit -; else as
; many new octets as its limit, the connection's credit and the packet allow, from its next offset; the
; FIN with them when they are its last; its Length always present (two octets: a frame is at most
; 16,383 octets of data), its Offset when not 0.
; Out: eax 0 sent, more left; 1 nothing left to send (FIN sent, or reset); 2 the packet is full; 3
; waiting (its limit: STREAM_DATA_BLOCKED owed and the stream out of the list as 1; the connection's:
; DATA_BLOCKED owed). Clobbers the caller-saved registers, rbp, r15.
.stream_frame:
    test    dword [r12 + ha_quic_stream.state], SS_RESET_OUT | SS_SEND_DONE
    jnz     .nothing_left
    call    .window
    jnc     .resend
    ; A window that held only octets acknowledged meanwhile, emptied by that: with none of the stream's
    ; frames left in flight either, every octet sent is acknowledged, though a full range set may have
    ; kept some of those acknowledgments from the prefix - settled as an acknowledgment settles it
    ; (ha_quic_stream_acked, an empty range at the prefix), then the stream judged again (it may be done).
    test    eax, eax
    jz      .new_octets
    cmp     dword [r12 + ha_quic_stream.inflight], 0
    jne     .new_octets
    push    rdi
    mov     rdx, [r12 + ha_quic_stream.send_acked]
    xor     ecx, ecx
    xor     r8d, r8d
    call    ha_quic_stream_acked
    pop     rdi
    jmp     .stream_frame
.new_octets:
    mov     rbp, [r12 + ha_quic_stream.send_end]
    mov     rax, [r12 + ha_quic_stream.send_limit]
    cmp     rbp, rax
    jbe     .stream_limited
    mov     rbp, rax                        ; the stream's limit first
.stream_limited:
    sub     rbp, [r12 + ha_quic_stream.send_next]
    jae     .stream_avail
    xor     ebp, ebp
.stream_avail:
    mov     rax, [rbx + ha_quic_conn.send_limit]
    sub     rax, [rbx + ha_quic_conn.send_total]
    jae     .credit
    xor     eax, eax
.credit:
    mov     r15, rax                        ; the connection's credit
    cmp     rbp, rax
    jbe     .avail
    mov     rbp, rax
.avail:
    test    rbp, rbp
    jnz     .header
    ; Nothing it may send now: its FIN alone, or why it waits.
    mov     rax, [r12 + ha_quic_stream.send_next]
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jne     .waiting
    mov     ecx, [r12 + ha_quic_stream.state]
    and     ecx, SS_FIN_OUT | SS_FIN_SENT
    cmp     ecx, SS_FIN_OUT
    jne     .nothing_left
    jmp     .header
.waiting:
    cmp     rax, [r12 + ha_quic_stream.send_limit]
    jb      .connection_waits
    ; Its own limit: STREAM_DATA_BLOCKED (once at it), out of the list until MAX_STREAM_DATA.
    mov     rax, [r12 + ha_quic_stream.send_limit]
    inc     rax
    cmp     rax, [r12 + ha_quic_stream.blocked_at]
    je      .nothing_left
    push    rdi
    mov     al, SO_BLOCKED
    call    ha_quic_owe
    pop     rdi
    jmp     .nothing_left
.connection_waits:
    mov     rax, [rbx + ha_quic_conn.send_limit]
    inc     rax
    cmp     rax, [rbx + ha_quic_conn.data_blocked_at]
    je      .wait
    or      dword [rbx + ha_quic_conn.conn_owed], CO_DATA_BLOCKED
.wait:
    mov     eax, 3
    ret
.header:
    ; The frame's header: type, the ID, the Offset when not 0, the Length (2).
    call    .ring
    jc      .full
    mov     r8, [r12 + ha_quic_stream.id]
    mov     rax, r8
    call    .size
    mov     r9d, eax
    mov     rax, [r12 + ha_quic_stream.send_next]
    test    rax, rax
    jz      .sized
    call    .size
    add     r9d, eax
.sized:
    add     r9d, 1 + 2
    mov     rax, r13
    sub     rax, rdi
    sub     rax, r9
    jl      .full                           ; not even the header fits
    cmp     rbp, rax
    jbe     .fits
    mov     rbp, rax
.fits:
    cmp     rbp, 16383
    jbe     .length_fits
    mov     ebp, 16383
.length_fits:
    ; FIN with these octets when they are the last ones written and a FIN was.
    xor     r10d, r10d
    mov     eax, [r12 + ha_quic_stream.state]
    and     eax, SS_FIN_OUT | SS_FIN_SENT
    cmp     eax, SS_FIN_OUT
    jne     .fin_known
    mov     rax, [r12 + ha_quic_stream.send_next]
    add     rax, rbp
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jne     .fin_known
    mov     r10d, 1
.fin_known:
    test    rbp, rbp
    jnz     .write
    test    r10d, r10d
    jz      .full                           ; no octet fits and no FIN to carry
.write:
    mov     eax, HTTPASM_QUIC_FRAME_STREAM | 0x02   ; LEN always
    cmp     qword [r12 + ha_quic_stream.send_next], 0
    je      .typed
    or      eax, 0x04                       ; OFF
.typed:
    or      eax, r10d                       ; FIN
    mov     [rdi], al
    inc     rdi
    mov     rax, r8
    push    r10
    call    ha_quic_varint_put
    mov     rax, [r12 + ha_quic_stream.send_next]
    test    rax, rax
    jz      .offset_written
    call    ha_quic_varint_put
.offset_written:
    pop     r10
    mov     eax, ebp
    or      eax, 0x4000
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    push    r10
    call    .copy
    pop     r10
    ; Recorded; the stream and the connection move on.
    mov     rsi, [r12 + ha_quic_stream.id]
    mov     rdx, [r12 + ha_quic_stream.send_next]
    mov     ecx, ebp
    mov     r8d, SK_STREAM
    mov     r9d, r10d                       ; (SKF_FIN is 1)
    push    r10
    call    ha_quic_sframe_add
    pop     r10
    inc     qword [rsp + 8 + 8]
    add     [r12 + ha_quic_stream.send_next], rbp
    add     [rbx + ha_quic_conn.send_total], rbp
    inc     dword [r12 + ha_quic_stream.inflight]
    test    r10d, r10d
    jz      .more
    or      dword [r12 + ha_quic_stream.state], SS_FIN_SENT
    jmp     .nothing_left
.more:
    ; Left: octets below its limit (credit or room may still stop them), or its FIN.
    mov     rax, [r12 + ha_quic_stream.send_next]
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jb      .more_octets
    mov     ecx, [r12 + ha_quic_stream.state]
    and     ecx, SS_FIN_OUT | SS_FIN_SENT
    cmp     ecx, SS_FIN_OUT
    jne     .nothing_left
    xor     eax, eax
    ret
.more_octets:
    cmp     rax, [r12 + ha_quic_stream.send_limit]
    jb      .sent_more
    jmp     .waiting                        ; at its limit now: told once, out of the list
.sent_more:
    xor     eax, eax
    ret
.nothing_left:
    mov     eax, 1
    ret
.full:
    mov     eax, 2
    ret

; .resend: (5a) a STREAM frame of the recovery window's next octets - rdx their offset, rax where they end
; (.window's) - as many as the packet allows, with the FIN when they reach the last octet written and the
; FIN is owed (written, not sent: a FIN lost with the stream's last octets goes with them again). No credit
; is asked: these octets were counted when first sent. Recorded as any STREAM frame (its loss sends it
; again in turn); the window's start moves past them. Out (as .stream_frame): 0 more left, 1 nothing
; left, 2 the packet is full, 3 waiting.
.resend:
    mov     r15, rdx                        ; the octets' offset
    mov     rbp, rax
    sub     rbp, rdx                        ; their count (at least one: .window's)
    call    .ring
    jc      .full
    ; The header's octets: type, ID, Offset (when not 0), Length (2).
    mov     r8, [r12 + ha_quic_stream.id]
    mov     rax, r8
    call    .size
    mov     r9d, eax
    test    r15, r15
    jz      .resend_sized
    mov     rax, r15
    call    .size
    add     r9d, eax
.resend_sized:
    add     r9d, 1 + 2
    mov     rax, r13
    sub     rax, rdi
    sub     rax, r9
    jle     .full                           ; not one octet fits after the header
    cmp     rbp, rax
    jbe     .resend_fits
    mov     rbp, rax
.resend_fits:
    cmp     rbp, 16383
    jbe     .resend_length
    mov     ebp, 16383
.resend_length:
    xor     r10d, r10d
    mov     eax, [r12 + ha_quic_stream.state]
    and     eax, SS_FIN_OUT | SS_FIN_SENT
    cmp     eax, SS_FIN_OUT
    jne     .resend_write
    lea     rax, [r15 + rbp]
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jne     .resend_write
    mov     r10d, 1
.resend_write:
    mov     eax, HTTPASM_QUIC_FRAME_STREAM | 0x02   ; LEN always
    test    r15, r15
    jz      .resend_typed
    or      eax, 0x04                       ; OFF
.resend_typed:
    or      eax, r10d                       ; FIN
    mov     [rdi], al
    inc     rdi
    mov     rax, r8
    push    r10
    call    ha_quic_varint_put              ; (measured above: it fits)
    test    r15, r15
    jz      .resend_offset
    mov     rax, r15
    call    ha_quic_varint_put
.resend_offset:
    pop     r10
    mov     eax, ebp
    or      eax, 0x4000
    xchg    al, ah
    mov     [rdi], ax
    add     rdi, 2
    push    r10
    mov     rdx, r15
    call    .copy_at
    pop     r10
    mov     rsi, [r12 + ha_quic_stream.id]
    mov     rdx, r15
    mov     ecx, ebp
    mov     r8d, SK_STREAM
    mov     r9d, r10d                       ; (SKF_FIN is 1)
    push    r10
    call    ha_quic_sframe_add
    pop     r10
    inc     qword [rsp + 8 + 8]
    lea     rax, [r15 + rbp]
    mov     [r12 + ha_quic_stream.rec_next], rax
    inc     dword [r12 + ha_quic_stream.inflight]
    test    r10d, r10d
    jz      .resent
    or      dword [r12 + ha_quic_stream.state], SS_FIN_SENT
.resent:
    ; More of the window, or what .more finds (new octets, a FIN, a limit reached).
    mov     rax, [r12 + ha_quic_stream.rec_next]
    cmp     rax, [r12 + ha_quic_stream.rec_end]
    jae     .more
    xor     eax, eax
    ret

; .window: (5a) the recovery window's next octets not acknowledged: rdx their offset - the window's
; start moved past the prefix and past any acknowledged range above it that holds it - and rax their end:
; the window's, or where the next acknowledged range above them starts; .rec_next moved to rdx; CF clear.
; CF set when the window has nothing left to send: eax 1 when it held something on entry (all of it
; acknowledged meanwhile: the window is emptied, .rec_next at .rec_end), 0 when it was empty already.
; Clobbers rcx, rsi.
.window:
    mov     rdx, [r12 + ha_quic_stream.rec_next]
    mov     rax, [r12 + ha_quic_stream.rec_end]
    cmp     rdx, rax
    jae     .window_none
    cmp     rdx, [r12 + ha_quic_stream.send_acked]
    jae     .window_pairs
    mov     rdx, [r12 + ha_quic_stream.send_acked]
.window_pairs:
    ; The acknowledged pairs above the prefix, ascending and none touching another: one that holds rdx
    ; moves it to the pair's end; the first that starts past it bounds the octets.
    lea     rsi, [r12 + ha_quic_stream.acks]
    mov     ecx, [r12 + ha_quic_stream.ack_count]
.window_pair:
    test    ecx, ecx
    jz      .window_bounded
    cmp     rdx, [rsi]
    jb      .window_after
    cmp     rdx, [rsi + 8]
    jae     .window_next
    mov     rdx, [rsi + 8]
.window_next:
    add     rsi, 16
    dec     ecx
    jmp     .window_pair
.window_after:
    cmp     rax, [rsi]
    jbe     .window_bounded
    mov     rax, [rsi]
.window_bounded:
    cmp     rdx, [r12 + ha_quic_stream.rec_end]
    jae     .window_emptied
    mov     [r12 + ha_quic_stream.rec_next], rdx
    clc
    ret
.window_emptied:
    mov     rax, [r12 + ha_quic_stream.rec_end]
    mov     [r12 + ha_quic_stream.rec_next], rax
    mov     eax, 1
    stc
    ret
.window_none:
    xor     eax, eax
    stc
    ret

; .size: eax = rax's varint octets (1, 2, 4, 8). Clobbers nothing else.
.size:
    cmp     rax, 63
    jbe     .size1
    cmp     rax, 16383
    jbe     .size2
    cmp     rax, 0x3FFFFFFF
    jbe     .size4
    mov     eax, 8
    ret
.size4:
    mov     eax, 4
    ret
.size2:
    mov     eax, 2
    ret
.size1:
    mov     eax, 1
    ret

; .copy: rbp octets of r12's segments from its .send_next to rdi, rdi past them; (5a) .copy_at from the
; stream offset rdx instead (the recovery window's octets: below .send_next, at or above the prefix, so
; still in the kept segments). Clobbers rax, rcx, rdx, rsi, r8-r11.
.copy:
    mov     rdx, [r12 + ha_quic_stream.send_next]
.copy_at:
    mov     r8, rbp                         ; left to copy
    test    r8, r8
    jz      .copied
    mov     r9, rdx
    sub     r9, [r12 + ha_quic_stream.send_base]    ; the offset into the kept segments
    mov     r10d, [r12 + ha_quic_stream.seg_head]
    mov     r11d, [rbx + ha_quic_conn.segment_slots]
.segment:
    mov     eax, r10d
    shl     rax, 4
    add     rax, [r12 + ha_quic_stream.segments]
    mov     rcx, [rax + 8]                  ; its length
    cmp     r9, rcx
    jb      .in_segment
    sub     r9, rcx
    inc     r10d
    cmp     r10d, r11d
    jb      .segment
    xor     r10d, r10d
    jmp     .segment
.in_segment:
    mov     rsi, [rax]
    add     rsi, r9
    sub     rcx, r9                         ; what is left of it
    xor     r9d, r9d
    cmp     rcx, r8
    jbe     .take
    mov     rcx, r8
.take:
    sub     r8, rcx
    rep     movsb
    test    r8, r8
    jz      .copied
    inc     r10d
    cmp     r10d, r11d
    jb      .segment
    xor     r10d, r10d
    jmp     .segment
.copied:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_sframes_release - the oldest ecx frame records leave the ring (their packet's record left
; the head of the Application space's ring).
;   In: rbx the connection, ecx the count. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_quic_sframes_release:function hidden (ha_quic_sframes_release.end - ha_quic_sframes_release)
align 16
ha_quic_sframes_release:
    mov     eax, [rbx + ha_quic_conn.sframe_head]
    add     eax, ecx
    ; (Kept an index. Unmasked it would change nothing: the head is read only as (head + count) masked, and
    ; the ring's size, a power of two below 2^32, divides the dword's wrap - mutation testing's W5, equivalent.)
    and     eax, [rbx + ha_quic_conn.sframe_mask]
    mov     [rbx + ha_quic_conn.sframe_head], eax
    sub     [rbx + ha_quic_conn.sframe_count], ecx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_frames_acked - a released Application packet's frames (its record's QR_FRAMES): a STREAM
; frame's range acknowledged on its stream (if the stream still is); our RESET_STREAM acknowledged
; ends the stream's sending part (3.1: "Reset Recvd"); (4c) our RETIRE_CONNECTION_ID acknowledged
; lets the peer's ID be forgotten. The rest acknowledged asks nothing: an acknowledged frame need not
; be sent again, and (5a) a lost one is owed again by ha_quic_frames_lost.
;   In: rbx the connection, r8 the packet's record. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_frames_acked:function hidden (ha_quic_frames_acked.end - ha_quic_frames_acked)
align 16
ha_quic_frames_acked:
    test    word [r8 + ha_quic_record.flags], QR_FRAMES
    jz      .none
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     r13d, [r8 + ha_quic_record.frames]
    mov     r14d, [r8 + ha_quic_record.frame_count]
.frame:
    test    r14d, r14d
    jz      .done
    SFRAME  r15, r13
    movzx   eax, byte [r15 + ha_quic_sframe.kind]
    cmp     eax, SK_STREAM
    je      .stream
    cmp     eax, SK_RETIRE_ID
    je      .retired
    cmp     eax, SK_RESET
    jne     .next
    mov     rsi, [r15 + ha_quic_sframe.id]
    call    ha_quic_stream_find
    test    rax, rax
    jz      .next
    mov     r12, rax
    test    dword [r12 + ha_quic_stream.state], SS_RESET_OUT
    jz      .next
    or      dword [r12 + ha_quic_stream.state], SS_SEND_DONE
    call    ha_quic_unlist                  ; (more urgent streams may have kept it waiting in its list since before the reset)
    call    ha_quic_settle
    jmp     .next
.stream:
    mov     rsi, [r15 + ha_quic_sframe.id]
    call    ha_quic_stream_find
    test    rax, rax
    jz      .next                           ; (the stream ended: nothing to release)
    mov     r12, rax
    mov     rdx, [r15 + ha_quic_sframe.value]
    mov     ecx, [r15 + ha_quic_sframe.length]
    movzx   r8d, byte [r15 + ha_quic_sframe.flags]
    call    ha_quic_stream_acked
    jmp     .next
.retired:
    ; (4c) Our RETIRE_CONNECTION_ID acknowledged: the peer's ID is forgotten.
    mov     rsi, [r15 + ha_quic_sframe.id]
    call    ha_quic_ids_acked
.next:
    inc     r13d
    and     r13d, [rbx + ha_quic_conn.sframe_mask]
    dec     r14d
    jmp     .frame
.done:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
.none:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_stream_acked - a STREAM frame of the stream acknowledged (the file's header): its range
; into the acknowledged prefix or the set above it, the prefix moved on over the set, the caller's
; segments below it released and ACKED made news; its FIN with every octet ends the sending part.
;   In: rbx the connection, r12 the stream, rdx the frame's offset, ecx its octets, r8d SKF_FIN.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_stream_acked:function hidden (ha_quic_stream_acked.end - ha_quic_stream_acked)
align 16
ha_quic_stream_acked:
    push    r8                              ; the FIN (read again for the news)
    cmp     dword [r12 + ha_quic_stream.inflight], 0
    je      .counted
    dec     dword [r12 + ha_quic_stream.inflight]
.counted:
    test    dword [r12 + ha_quic_stream.state], SS_RESET_OUT
    jnz     .done                           ; reset: its buffers are the caller's already
    mov     r10, rdx                        ; the range's start
    lea     r11, [rdx + rcx]                ; and end
    test    r8d, r8d
    jz      .range
    or      dword [r12 + ha_quic_stream.state], SS_FIN_ACKED
.range:
    mov     rax, [r12 + ha_quic_stream.send_acked]
    cmp     r10, rax
    ja      .above
    cmp     r11, rax
    jbe     .merge
    mov     [r12 + ha_quic_stream.send_acked], r11
    jmp     .merge
.above:
    ; Above the prefix: into the set of [start, end) pairs, ascending, none touching another - the
    ; first pair that ends at or past the range's start either comes wholly after it (the range goes
    ; before it) or touches it (widened, then taking in the pairs its new end reaches). A full set
    ; keeps what it has: the in-flight count settles every octet once nothing is in flight.
    lea     rsi, [r12 + ha_quic_stream.acks]
    mov     ecx, [r12 + ha_quic_stream.ack_count]
    xor     edx, edx                        ; the pair looked at
.find:
    cmp     edx, ecx
    jae     .insert
    mov     rax, rdx
    shl     rax, 4
    cmp     [rsi + rax + 8], r10
    jb      .find_next                      ; it ends before the range starts
    cmp     [rsi + rax], r11
    ja      .insert                         ; it starts after the range ends: the range goes here
    cmp     [rsi + rax], r10
    jbe     .start_kept
    mov     [rsi + rax], r10
.start_kept:
    cmp     [rsi + rax + 8], r11
    jae     .absorb
    mov     [rsi + rax + 8], r11
.absorb:
    lea     r8d, [rdx + 1]
    cmp     r8d, ecx
    jae     .merge
    mov     r9, r8
    shl     r9, 4
    mov     rdi, [rsi + rax + 8]
    cmp     [rsi + r9], rdi
    ja      .merge                          ; the next pair is past its end: the set is whole
    mov     rdi, [rsi + r9 + 8]
    cmp     rdi, [rsi + rax + 8]
    jbe     .absorbed
    mov     [rsi + rax + 8], rdi
.absorbed:
    ; Pair r8 is inside pair rdx now: the pairs after it move down one.
    lea     r9d, [r8 + 1]
.close_up:
    cmp     r9d, ecx
    jae     .closed_up
    mov     rdi, r9
    shl     rdi, 4
    mov     r10, [rsi + rdi]
    mov     [rsi + rdi - 16], r10
    mov     r10, [rsi + rdi + 8]
    mov     [rsi + rdi - 8], r10
    inc     r9d
    jmp     .close_up
.closed_up:
    dec     ecx
    mov     [r12 + ha_quic_stream.ack_count], ecx
    jmp     .absorb
.find_next:
    inc     edx
    jmp     .find
.insert:
    cmp     ecx, HA_QUIC_ACK_RANGES
    jae     .merge                          ; full: kept as it was
    mov     eax, ecx
.open_up:
    ; The pairs from rdx on move up one.
    cmp     eax, edx
    jbe     .placed
    mov     r8, rax
    shl     r8, 4
    mov     r9, [rsi + r8 - 16]
    mov     [rsi + r8], r9
    mov     r9, [rsi + r8 - 8]
    mov     [rsi + r8 + 8], r9
    dec     eax
    jmp     .open_up
.placed:
    mov     r8, rdx
    shl     r8, 4
    mov     [rsi + r8], r10
    mov     [rsi + r8 + 8], r11
    inc     ecx
    mov     [r12 + ha_quic_stream.ack_count], ecx
.merge:
    ; The prefix over every pair it now reaches (the first pair, while it starts at or below it).
    mov     ecx, [r12 + ha_quic_stream.ack_count]
    test    ecx, ecx
    jz      .settled
    lea     rsi, [r12 + ha_quic_stream.acks]
    mov     rax, [r12 + ha_quic_stream.send_acked]
    cmp     [rsi], rax
    ja      .settled
    mov     rdx, [rsi + 8]
    cmp     rdx, rax
    jbe     .first_gone
    mov     [r12 + ha_quic_stream.send_acked], rdx
.first_gone:
    dec     ecx
    mov     [r12 + ha_quic_stream.ack_count], ecx
    xor     edx, edx
.move_down:
    cmp     edx, ecx
    jae     .merge
    mov     rdi, rdx
    shl     rdi, 4
    mov     r10, [rsi + rdi + 16]
    mov     [rsi + rdi], r10
    mov     r10, [rsi + rdi + 24]
    mov     [rsi + rdi + 8], r10
    inc     edx
    jmp     .move_down
.settled:
    ; Nothing in flight and nothing waiting to be sent again: every octet sent was acknowledged (a frame
    ; declared lost left the count, its octets in the recovery window until sent again - 5a).
    cmp     dword [r12 + ha_quic_stream.inflight], 0
    jne     .release
    mov     rax, [r12 + ha_quic_stream.rec_next]
    cmp     rax, [r12 + ha_quic_stream.rec_end]
    jb      .release
    mov     rax, [r12 + ha_quic_stream.send_next]
    mov     [r12 + ha_quic_stream.send_acked], rax
    mov     dword [r12 + ha_quic_stream.ack_count], 0
.release:
    ; The caller's segments wholly below the prefix are its own again.
    cmp     dword [r12 + ha_quic_stream.seg_count], 0
    je      .news
    mov     eax, [r12 + ha_quic_stream.seg_head]
    shl     rax, 4
    add     rax, [r12 + ha_quic_stream.segments]
    mov     rdx, [r12 + ha_quic_stream.send_base]
    add     rdx, [rax + 8]
    cmp     rdx, [r12 + ha_quic_stream.send_acked]
    ja      .news
    mov     [r12 + ha_quic_stream.send_base], rdx
    dec     dword [r12 + ha_quic_stream.seg_count]
    mov     eax, [r12 + ha_quic_stream.seg_head]
    inc     eax
    cmp     eax, [rbx + ha_quic_conn.segment_slots]
    jb      .head
    xor     eax, eax
.head:
    mov     [r12 + ha_quic_stream.seg_head], eax
    jmp     .release
.news:
    ; ACKED when the count moved - or, the count where it was, when the FIN came acknowledged with
    ; every octet before it (a stream of no octets, or a FIN written after its data was acknowledged):
    ; the side is done then. A FIN acknowledged ahead of octets still in flight tells nothing yet:
    ; their acknowledgment moves the count and tells both. (Until M4 step 4b's coverage tests the
    ; FIN's acknowledgment alone told an ACKED of the old count without EF_FIN - nothing new.)
    mov     rax, [r12 + ha_quic_stream.send_acked]
    cmp     rax, [r12 + ha_quic_stream.told_acked]
    ja      .tell
    cmp     dword [rsp], 0
    je      .done
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jne     .done
.tell:
    mov     al, SN_ACKED
    call    ha_quic_news
    test    dword [r12 + ha_quic_stream.state], SS_FIN_ACKED
    jz      .done
    mov     rax, [r12 + ha_quic_stream.send_acked]
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jne     .done
    or      dword [r12 + ha_quic_stream.state], SS_SEND_DONE
    call    ha_quic_unlist                  ; (it may wait there to go again: the report pass, telling its end, frees its slot)
.done:
    pop     r8
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_frames_lost - (5a) a lost or PTO-reclaimed Application packet's frames (its record's QR_FRAMES),
; by the mode quic_loss.asm gives: FL_COUNT - the packet left flight (declared lost), so its STREAM frames
; leave their streams' in-flight counts; FL_QUEUE - what it carried is owed again (a loss the packet was
; not reclaimed before, or a PTO's reclaim, which leaves the packet in flight and the counts as they are).
; Each frame owed again by RFC 9000 13.3's rule for its kind - never the frame as it was, always what it
; should say now:
;   STREAM - its octets not acknowledged into the stream's recovery window, its FIN owed again
;     (ha_quic_stream_lost);
;   RESET_STREAM - owed again while the reset is not acknowledged (13.3-3.4: its content never changes:
;     the error and the final size are the stream's, fixed by the reset);
;   STOP_SENDING - owed again while the stream is stopped and its receiving part has not ended: no final
;     size yet (the peer has neither finished nor reset it - 3.5) and no RESET_STREAM came;
;   MAX_STREAM_DATA, MAX_DATA, MAX_STREAMS - owed again when the lost value is still the latest sent
;     (13.3-3.7, 3.10: a later frame carries a newer one), not once the stream's size is known or it was
;     stopped or reset (13.3-3.8); the frame sent is the value as it stands then;
;   STREAM_DATA_BLOCKED, DATA_BLOCKED, STREAMS_BLOCKED - owed again only while still blocked at the lost
;     frame's limit (13.3-3.13: "only while the sender is blocked");
;   NEW_CONNECTION_ID, RETIRE_CONNECTION_ID - quic_cid.asm's ha_quic_ids_lost;
;   DATAGRAM - nothing (RFC 9221 5.2: never sent again).
; A frame of a stream that ended is moot (its ID no longer found).
;   In: rbx the connection, r8 the packet's record, r9d the mode (FL_COUNT, FL_QUEUE or both). Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_frames_lost:function hidden (ha_quic_frames_lost.end - ha_quic_frames_lost)
align 16
ha_quic_frames_lost:
    test    word [r8 + ha_quic_record.flags], QR_FRAMES
    jz      .none
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     [rsp], r9d                      ; the mode
    mov     r13d, [r8 + ha_quic_record.frames]
    mov     r14d, [r8 + ha_quic_record.frame_count]
.frame:
    test    r14d, r14d
    jz      .done
    SFRAME  r15, r13
    movzx   eax, byte [r15 + ha_quic_sframe.kind]
    cmp     eax, SK_STREAM
    je      .stream_kind
    test    dword [rsp], FL_QUEUE
    jz      .next                           ; nothing owed again: only STREAM frames' counts move
    cmp     eax, SK_MAX_DATA
    je      .max_data
    cmp     eax, SK_MAX_STREAMS
    je      .max_streams
    cmp     eax, SK_DATA_BLOCKED
    je      .data_blocked
    cmp     eax, SK_STREAMS_BLOCKED
    je      .streams_blocked
    cmp     eax, SK_NEW_ID
    je      .ids
    cmp     eax, SK_RETIRE_ID
    je      .ids
    cmp     eax, SK_DATAGRAM
    je      .next
    ; The other stream kinds: RESET_STREAM, STOP_SENDING, MAX_STREAM_DATA, STREAM_DATA_BLOCKED.
    mov     rsi, [r15 + ha_quic_sframe.id]
    call    ha_quic_stream_find
    test    rax, rax
    jz      .next                           ; the stream ended: the frame is moot
    mov     r12, rax
    movzx   eax, byte [r15 + ha_quic_sframe.kind]
    cmp     eax, SK_RESET
    je      .reset
    cmp     eax, SK_STOP
    je      .stop
    cmp     eax, SK_MAX_STREAM_DATA
    je      .max_stream_data
    ; STREAM_DATA_BLOCKED: while the stream still waits at that limit (not raised, not reset).
    test    dword [r12 + ha_quic_stream.state], SS_RESET_OUT
    jnz     .next
    mov     rax, [r15 + ha_quic_sframe.value]
    cmp     rax, [r12 + ha_quic_stream.send_limit]
    jne     .next                           ; raised since: not blocked at it
    cmp     [r12 + ha_quic_stream.send_next], rax
    jb      .next
    mov     al, SO_BLOCKED
    call    ha_quic_owe
    jmp     .next
.stream_kind:
    mov     rsi, [r15 + ha_quic_sframe.id]
    call    ha_quic_stream_find
    test    rax, rax
    jz      .next                           ; the stream ended: nothing in flight to count, nothing owed
    mov     r12, rax
    mov     rdx, [r15 + ha_quic_sframe.value]
    mov     ecx, [r15 + ha_quic_sframe.length]
    movzx   r8d, byte [r15 + ha_quic_sframe.flags]
    mov     r9d, [rsp]
    call    ha_quic_stream_lost
    jmp     .next
.reset:
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_RESET_OUT
    jz      .next
    test    eax, SS_SEND_DONE
    jnz     .next                           ; acknowledged in another packet
    mov     al, SO_RESET
    call    ha_quic_owe
    jmp     .next
.stop:
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_STOPPED
    jz      .next
    test    eax, SS_RECV_DONE | SS_RESET_IN | SS_FINAL
    jnz     .next                           ; the peer's sending is over: nothing to stop
    mov     al, SO_STOP
    call    ha_quic_owe
    jmp     .next
.max_stream_data:
    ; (The writer judges this again - flow_out's .max_stream_data drops an owed MAX_STREAM_DATA its stream's
    ; state made moot - so mutation testing's FL21, owing it regardless, sends nothing more: kept here so a
    ; moot frame is not owed at all.)
    test    dword [r12 + ha_quic_stream.state], SS_FINAL | SS_STOPPED | SS_RESET_IN
    jnz     .next                           ; moot (13.3-3.8)
    mov     rax, [r15 + ha_quic_sframe.value]
    cmp     rax, [r12 + ha_quic_stream.recv_limit]
    jne     .next                           ; a newer one went since
    mov     al, SO_MAX_DATA
    call    ha_quic_owe
    jmp     .next
.max_data:
    mov     rax, [r15 + ha_quic_sframe.value]
    cmp     rax, [rbx + ha_quic_conn.recv_limit]
    jne     .next
    or      dword [rbx + ha_quic_conn.conn_owed], CO_MAX_DATA
    jmp     .next
.max_streams:
    mov     rcx, [r15 + ha_quic_sframe.id]          ; the kind: 0 bidi, 1 uni
    mov     rax, [r15 + ha_quic_sframe.value]
    cmp     rax, [rbx + ha_quic_conn.peer_limit + rcx * 8]
    jne     .next
    mov     eax, CO_MAX_STREAMS_BIDI
    shl     eax, cl                         ; (CO_MAX_STREAMS_UNI is the next bit)
    or      [rbx + ha_quic_conn.conn_owed], eax
    jmp     .next
.data_blocked:
    mov     rax, [r15 + ha_quic_sframe.value]
    cmp     rax, [rbx + ha_quic_conn.send_limit]
    jne     .next                           ; raised since
    cmp     [rbx + ha_quic_conn.send_total], rax
    jb      .next
    or      dword [rbx + ha_quic_conn.conn_owed], CO_DATA_BLOCKED
    jmp     .next
.streams_blocked:
    mov     rcx, [r15 + ha_quic_sframe.id]
    mov     rax, [r15 + ha_quic_sframe.value]
    cmp     rax, [rbx + ha_quic_conn.local_limit + rcx * 8]
    jne     .next                           ; raised since
    cmp     [rbx + ha_quic_conn.local_opened + rcx * 8], rax
    jb      .next
    mov     eax, CO_BLOCKED_BIDI
    shl     eax, cl                         ; (CO_BLOCKED_UNI is the next bit)
    or      [rbx + ha_quic_conn.conn_owed], eax
    jmp     .next
.ids:
    mov     rsi, [r15 + ha_quic_sframe.id]
    mov     r8d, eax
    call    ha_quic_ids_lost
.next:
    inc     r13d
    and     r13d, [rbx + ha_quic_conn.sframe_mask]
    dec     r14d
    jmp     .frame
.done:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
.none:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_stream_lost - (5a) a STREAM frame of the stream, by the mode (ha_quic_frames_lost's): FL_COUNT -
; its packet left flight, so the frame leaves the stream's in-flight count (which then counts exactly the
; frames in packets neither acknowledged nor lost: settling, in ha_quic_stream_acked and .stream_frame,
; leans on that - a PTO's reclaim must not count a frame off, or a stream would settle while the reclaimed
; packet's own frames, and others, were still unacknowledged); FL_QUEUE - unless the sending part is reset
; or finished, its FIN, not acknowledged, owed again, its octets not acknowledged since into the recovery
; window (widened to take them), and the stream back in its send list.
;   In: rbx the connection, r12 the stream, rdx the frame's offset, ecx its octets, r8d SKF_FIN, r9d the
;   mode. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_quic_stream_lost:function hidden (ha_quic_stream_lost.end - ha_quic_stream_lost)
align 16
ha_quic_stream_lost:
    test    r9d, FL_COUNT
    jz      .counted
    cmp     dword [r12 + ha_quic_stream.inflight], 0
    je      .counted
    dec     dword [r12 + ha_quic_stream.inflight]
.counted:
    test    r9d, FL_QUEUE
    jz      .done
    test    dword [r12 + ha_quic_stream.state], SS_RESET_OUT | SS_SEND_DONE
    jnz     .done
    test    r8d, r8d
    jz      .octets
    test    dword [r12 + ha_quic_stream.state], SS_FIN_ACKED
    jnz     .octets
    and     dword [r12 + ha_quic_stream.state], ~SS_FIN_SENT
.octets:
    lea     rax, [rdx + rcx]                ; the range's end
    ; (Mutation testing's FL31 - the start not moved up to the prefix - and FL32 - a range all below it
    ; taken into the window anyway - send nothing more: .window moves the window's start past the prefix
    ; before any octet goes, and a window of acknowledged octets alone is emptied at the stream's next turn,
    ; settling it as an acknowledgment would. Kept so the window holds what is owed alone.)
    cmp     rdx, [r12 + ha_quic_stream.send_acked]
    jae     .start
    mov     rdx, [r12 + ha_quic_stream.send_acked]
.start:
    cmp     rdx, rax
    jae     .listed                         ; nothing of it unacknowledged (or a FIN alone)
    mov     rcx, [r12 + ha_quic_stream.rec_next]
    cmp     rcx, [r12 + ha_quic_stream.rec_end]
    jb      .widen
    mov     [r12 + ha_quic_stream.rec_next], rdx
    mov     [r12 + ha_quic_stream.rec_end], rax
    jmp     .listed
.widen:
    cmp     rdx, rcx
    jae     .widen_end
    mov     [r12 + ha_quic_stream.rec_next], rdx
.widen_end:
    cmp     rax, [r12 + ha_quic_stream.rec_end]
    jbe     .listed
    mov     [r12 + ha_quic_stream.rec_end], rax
.listed:
    jmp     ha_quic_sendable                ; (back in its send list for the window or the FIN)
.done:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_flow_heads - (M4 step 9d, the HTTP/3 upload stall) a PTO's probes carry each stream's head of line
; again: its first octets sent and not acknowledged - from the acknowledged prefix (.send_acked) up to the first
; acknowledged range above it, or to .send_next with none - QF_HEAD_OCTETS at most a stream, into its recovery
; window as a loss puts them there (ha_quic_stream_lost, FL_QUEUE: the window widened to take them, the stream
; back in its send list; a sending part reset or over takes nothing). quic_loss.asm's ha_quic_loss_expire calls
; it from the second Application PTO in a row on, beside ql_reclaim's oldest packets (the first PTO's probes
; carry those alone: the likeliest lost, msquic's way).
; Why: a receiver whose reassembly pool is full drops every packet whose data lies past its gap, unacknowledged
; (quic_stream.asm's design: the peer sends its frames again), and ql_reclaim's probes carry the oldest packets in
; flight. When the gap's own retransmission was lost too - a burst that overflowed the receiver's socket -, the
; oldest packets in flight were originals sent above the gap: each probe carried them and was dropped, no
; acknowledgment came that could declare the retransmission lost, every reclaimed packet was passed over at the
; next expiry, and the transfer stalled for good (CI runs 48148525124 and 48320160478; reproduced by
; scratch upload-stress-par.sh: the receiver's pool full, its delivered offset the sender's prefix, the sender's
; window empty, twenty-three times of twenty-three). The head never needs the receiver's pool - its octets lie
; at or below the receiver's delivered offset, the rest of them told at once - so the packet that carries it is
; taken and acknowledged, and the acknowledgment clock runs again: loss detection then finds the rest (RFC 9002
; 6.2.4-4#3: "Implementations MAY use alternative strategies for determining the content of probe packets,
; including sending new or retransmitted data based on the application's priorities").
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
QF_HEAD_OCTETS      equ 1200        ; a stream's head of line a PTO queues again, at most: a minimal datagram's
                                    ; worth (HTTPASM_QUIC_MIN_DATAGRAM) - one packet of it restarts the
                                    ; acknowledgment clock, the rest of the gap follows by loss detection once its
                                    ; acknowledgment comes, and two probes reach two streams' heads

global ha_quic_flow_heads:function hidden (ha_quic_flow_heads.end - ha_quic_flow_heads)
align 16
ha_quic_flow_heads:
    push    r12
    push    r13
    sub     rsp, 8                          ; (two pushes and 8: aligned for the calls)
    mov     r12, [rbx + ha_quic_conn.streams]
    mov     r13d, [rbx + ha_quic_conn.slot_count]
.stream:
    test    r13d, r13d
    jz      .done
    mov     rax, [r12 + ha_quic_stream.send_next]
    cmp     rax, [r12 + ha_quic_stream.send_acked]
    jbe     .next                           ; nothing sent past the prefix (a never-used slot's are both 0)
    ; A slot in use: the index finds it under its ID. A freed slot keeps its counters - ha_quic_stream_free
    ; zeroes its state alone - and one our reset ended may have had octets unacknowledged: taken here, its
    ; state 0 passing every test of ha_quic_stream_lost, it would go into a send list as no stream (the first
    ; build of this did, and the suite crashed). (rcx, rdx, r8, r9 and rax clobbered: reloaded below.)
    mov     rsi, [r12 + ha_quic_stream.id]
    call    ha_quic_stream_find
    cmp     rax, r12
    jne     .next
    mov     rdx, [r12 + ha_quic_stream.send_acked]
    mov     rax, [r12 + ha_quic_stream.send_next]
    ; The head's end: the first acknowledged range above the prefix starts it, when there is one (the ranges
    ; are ascending, each above the prefix and of octets sent: its start below .send_next, so the head is
    ; never empty).
    cmp     dword [r12 + ha_quic_stream.ack_count], 0
    je      .sized
    mov     rax, [r12 + ha_quic_stream.acks]
.sized:
    sub     rax, rdx                        ; the head's octets (positive: a range starts above the prefix)
    mov     ecx, QF_HEAD_OCTETS
    cmp     rax, rcx
    cmovb   ecx, eax
    xor     r8d, r8d                        ; octets alone: a FIN lost is its own record's to owe again
    mov     r9d, FL_QUEUE
    call    ha_quic_stream_lost             ; (rax, rcx, rdx; r12 the stream, kept)
.next:
    add     r12, ha_quic_stream_size
    dec     r13d
    jmp     .stream
.done:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_peer_limits - the peer's parameters (.peer, checked) as our sending limits: the
; connection's credit, the initial limit for each kind of stream we send on (its bidi_local for its
; streams, its bidi_remote and uni for ours: RFC 9000 18.2), how many streams we may open, its
; DATAGRAM size. Limits only grow: a client that sent in 0-RTT under remembered values keeps them
; when larger (they are checked not to be: ha_quic_early_check), and its streams' limits rise to the
; new initial ones (7.4.1: "updates the flow control limits on all sending streams").
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_peer_limits:function hidden (ha_quic_peer_limits.end - ha_quic_peer_limits)
align 16
ha_quic_peer_limits:
    push    r12
    push    r13
    sub     rsp, 8
    lea     r13, [rbx + ha_quic_conn.peer]
    mov     rax, [r13 + httpasm_quic_params.initial_max_data]
    cmp     rax, [rbx + ha_quic_conn.send_limit]
    jbe     .data_kept
    mov     [rbx + ha_quic_conn.send_limit], rax
.data_kept:
    mov     rax, [r13 + httpasm_quic_params.initial_max_stream_data_bidi_local]
    mov     [rbx + ha_quic_conn.stream_limits], rax
    mov     rax, [r13 + httpasm_quic_params.initial_max_stream_data_bidi_remote]
    mov     [rbx + ha_quic_conn.stream_limits + 8], rax
    mov     rax, [r13 + httpasm_quic_params.initial_max_stream_data_uni]
    mov     [rbx + ha_quic_conn.stream_limits + 16], rax
    mov     rax, [r13 + httpasm_quic_params.initial_max_streams_bidi]
    cmp     rax, [rbx + ha_quic_conn.local_limit]
    jbe     .bidi_kept
    mov     [rbx + ha_quic_conn.local_limit], rax
.bidi_kept:
    mov     rax, [r13 + httpasm_quic_params.initial_max_streams_uni]
    cmp     rax, [rbx + ha_quic_conn.local_limit + 8]
    jbe     .uni_kept
    mov     [rbx + ha_quic_conn.local_limit + 8], rax
.uni_kept:
    mov     rax, [r13 + httpasm_quic_params.max_datagram_frame_size]
    mov     [rbx + ha_quic_conn.datagram_max], rax
    ; Every live stream with a sending part: its limit up to its kind's new initial one.
    mov     r12, [rbx + ha_quic_conn.streams]
    mov     ecx, [rbx + ha_quic_conn.slot_count]
.stream:
    test    ecx, ecx
    jz      .done
    mov     eax, [r12 + ha_quic_stream.state]
    test    eax, SS_LOCAL
    jz      .next                           ; (only ours can exist before the peer's limits)
    test    eax, SS_SEND_DONE | SS_RESET_OUT
    jnz     .next
    mov     rdx, [rbx + ha_quic_conn.stream_limits + 8]
    test    eax, SS_UNI
    jz      .kind_limit
    mov     rdx, [rbx + ha_quic_conn.stream_limits + 16]
.kind_limit:
    cmp     rdx, [r12 + ha_quic_stream.send_limit]
    jbe     .next
    mov     [r12 + ha_quic_stream.send_limit], rdx
    push    rcx
    sub     rsp, 8
    call    ha_quic_sendable
    add     rsp, 8
    pop     rcx
.next:
    add     r12, ha_quic_stream_size
    dec     ecx
    jmp     .stream
.done:
    add     rsp, 8
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_remembered - a client's remembered server parameters (its session's, .remembered) read
; into the caller's struct.
;   In: rbx the connection, rdi the struct (httpasm_quic_params). Out: eax 0, or -1 when there are
;   none or they do not read. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
ha_quic_remembered:
    mov     rcx, rdi
    mov     rdi, [rbx + ha_quic_conn.remembered]
    mov     rsi, [rbx + ha_quic_conn.remembered_length]
    test    rsi, rsi
    jz      .none
    mov     edx, 1                          ; a server's
    sub     rsp, 8
    call    httpasm_quic_params_read
    add     rsp, 8
    test    eax, eax
    jnz     .none
    ret
.none:
    mov     eax, -1
    ret

; -----------------------------------------------------------------------------
; ha_quic_blocked_again - (M4 step 12a) a sender blocked by flow control says so again (RFC 9000 4.1-10#2:
; "periodically ... when it has no ack-eliciting packets in flight", so the connection does not end at
; its idle timeout while the peer gives no credit): quic_conn.asm's ha_quic_blocked_at came due. Each
; stream still waiting at its limit - octets written past what it sent (a reset stream has none: its
; end is what it sent), its next octet at that limit - owes STREAM_DATA_BLOCKED again, its once-per-limit
; mark (.blocked_at) as it was; the connection at its limit, with octets waiting on any stream, owes
; DATA_BLOCKED again. Whether a frame was told at that very limit is not asked: one not told yet is owed
; already - a stream's from the write that found it at its limit - or by the next send - the connection's,
; when that send finds its credit gone (the sendable checks' once-per-limit rule) - so owing it here too
; changes nothing: its writer judges it at that send, the same frame either way. The frames go with the
; next send - their writers judge them again - and the packet restarts both sides' idle timers (10.1-2).
; QF_BLOCKED_TOLD goes first, whatever is owed: each frame owed again sets it once more as its writer
; tells it (the writers' own rule), and one its writer finds moot - credit came meanwhile - leaves no
; timer behind, nothing being blocked. A free slot never has octets waiting (a stream leaves its slot
; with every octet sent and acknowledged, or reset).
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_blocked_again:function hidden (ha_quic_blocked_again.end - ha_quic_blocked_again)
align 16
ha_quic_blocked_again:
    push    r12
    push    r14
    push    r15                             ; (three pushes: rsp 16-aligned for the calls)
    and     dword [rbx + ha_quic_conn.flags], ~QF_BLOCKED_TOLD
    xor     r14d, r14d                      ; 1 once any stream has octets waiting
    mov     r12, [rbx + ha_quic_conn.streams]
    mov     r15d, [rbx + ha_quic_conn.slot_count]
.slot:
    test    r15d, r15d
    jz      .connection
    mov     rax, [r12 + ha_quic_stream.send_next]
    cmp     rax, [r12 + ha_quic_stream.send_end]
    jae     .next                           ; nothing waits (a reset stream neither: ha_quic_reset_out
                                            ; ends it at what was sent)
    mov     r14d, 1
    ; (Mutation testing: the two limit checks below are equivalent mutants - a frame owed under its limit is found
    ; moot by its writer and dropped, nothing sent; they spare the send that pass.)
    cmp     rax, [r12 + ha_quic_stream.send_limit]
    jb      .next                           ; its own limit leaves room: not blocked by it
    mov     al, SO_BLOCKED
    call    ha_quic_owe                     ; (rcx, rdx)
.next:
    add     r12, 1 << HF_SHIFT_STREAM
    dec     r15d
    jmp     .slot
.connection:
    test    r14d, r14d
    jz      .out
    mov     rax, [rbx + ha_quic_conn.send_total]
    cmp     rax, [rbx + ha_quic_conn.send_limit]
    jb      .out                            ; its limit leaves room: the streams' own limits hold them
    or      dword [rbx + ha_quic_conn.conn_owed], CO_DATA_BLOCKED
.out:
    pop     r15
    pop     r14
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_early_limits - a client offering 0-RTT: the remembered parameters as its limits until
; the server's own arrive (RFC 9000 7.4.1-5, 7.4.1-12; RFC9221-3-6#1). Nothing without them.
;   In: rbx the connection. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_early_limits:function hidden (ha_quic_early_limits.end - ha_quic_early_limits)
align 16
ha_quic_early_limits:
    push    r12
    sub     rsp, httpasm_quic_params_size
    mov     rdi, rsp
    call    ha_quic_remembered
    test    eax, eax
    jnz     .done
    mov     rax, [rsp + httpasm_quic_params.initial_max_data]
    mov     [rbx + ha_quic_conn.send_limit], rax
    mov     rax, [rsp + httpasm_quic_params.initial_max_stream_data_bidi_local]
    mov     [rbx + ha_quic_conn.stream_limits], rax
    mov     rax, [rsp + httpasm_quic_params.initial_max_stream_data_bidi_remote]
    mov     [rbx + ha_quic_conn.stream_limits + 8], rax
    mov     rax, [rsp + httpasm_quic_params.initial_max_stream_data_uni]
    mov     [rbx + ha_quic_conn.stream_limits + 16], rax
    mov     rax, [rsp + httpasm_quic_params.initial_max_streams_bidi]
    mov     [rbx + ha_quic_conn.local_limit], rax
    mov     rax, [rsp + httpasm_quic_params.initial_max_streams_uni]
    mov     [rbx + ha_quic_conn.local_limit + 8], rax
    mov     rax, [rsp + httpasm_quic_params.max_datagram_frame_size]
    mov     [rbx + ha_quic_conn.datagram_max], rax
.done:
    add     rsp, httpasm_quic_params_size
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_quic_early_check - a client whose 0-RTT the server accepted: none of the server's new limits may
; be below the remembered ones its 0-RTT data may have used (RFC 9000 7.4.1-6; RFC9221-3-6#3 for
; max_datagram_frame_size): PROTOCOL_VIOLATION.
;   In: rbx the connection (.peer read). Out: eax 0 or -HTTPASM_QUIC_PROTOCOL_VIOLATION. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_early_check:function hidden (ha_quic_early_check.end - ha_quic_early_check)
align 16
ha_quic_early_check:
    sub     rsp, httpasm_quic_params_size + 8
    mov     rdi, rsp
    call    ha_quic_remembered
    test    eax, eax
    jnz     .ok                             ; (nothing remembered: nothing was sent under it)
    lea     rdx, [rbx + ha_quic_conn.peer]
%macro HQ_NOT_BELOW 1
    mov     rax, [rsp + httpasm_quic_params.%1]
    cmp     [rdx + httpasm_quic_params.%1], rax
    jb      .violation
%endmacro
    HQ_NOT_BELOW initial_max_data
    HQ_NOT_BELOW initial_max_stream_data_bidi_local
    HQ_NOT_BELOW initial_max_stream_data_bidi_remote
    HQ_NOT_BELOW initial_max_stream_data_uni
    HQ_NOT_BELOW initial_max_streams_bidi
    HQ_NOT_BELOW initial_max_streams_uni
    HQ_NOT_BELOW max_datagram_frame_size
.ok:
    xor     eax, eax
.out:
    add     rsp, httpasm_quic_params_size + 8
    ret
.violation:
    mov     eax, -HTTPASM_QUIC_PROTOCOL_VIOLATION
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; ha_quic_early_rejected - a client whose 0-RTT the server refused (RFC 9001 4.6.2): every stream
; reset - the table, the pool, the lists, the counters and the DATAGRAM queue as at the start, the
; caller's buffers released with them (CONNECTED's EF_REJECTED tells it) -, the 0-RTT packets'
; records discarded (RFC 9002 6.4: 5a's ha_quic_loss_forget takes them out of the bytes in flight and
; the Application space's recovery state) with their frames, and the Application packet numbers sent so
; far marked 0-RTT (.early_end: an acknowledgment of one is a PROTOCOL_VIOLATION, RFC 9001 4.6.2-2#2);
; then the server's limits.
;   In: rbx the connection (.peer read). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_quic_early_rejected:function hidden (ha_quic_early_rejected.end - ha_quic_early_rejected)
align 16
ha_quic_early_rejected:
    sub     rsp, 8
    mov     esi, QS_APPLICATION
    call    ha_quic_loss_forget             ; (5a; it empties the ring too: the zeroing below repeats it)
    lea     rcx, [rbx + ha_quic_conn.spaces + QS_APPLICATION * ha_quic_space_size]
    mov     rax, [rcx + ha_quic_space.next_pn]
    mov     [rbx + ha_quic_conn.early_end], rax
    mov     dword [rcx + ha_quic_space.sent_head], 0
    mov     dword [rcx + ha_quic_space.sent_count], 0
    xor     eax, eax
    mov     [rbx + ha_quic_conn.sframe_head], eax
    mov     [rbx + ha_quic_conn.sframe_count], eax
    mov     [rbx + ha_quic_conn.free_slots], eax
    mov     [rbx + ha_quic_conn.free_slots + 4], eax
    mov     [rbx + ha_quic_conn.free_slots + 8], eax
    mov     [rbx + ha_quic_conn.news_head], eax
    mov     [rbx + ha_quic_conn.news_tail], eax
    mov     [rbx + ha_quic_conn.control_head], eax
    mov     [rbx + ha_quic_conn.control_tail], eax
    lea     rdi, [rbx + ha_quic_conn.send_head]
    mov     ecx, 2 * HA_QUIC_URGENCIES
    rep     stosd
    mov     [rbx + ha_quic_conn.conn_owed], eax
    mov     [rbx + ha_quic_conn.conn_news], eax
    mov     [rbx + ha_quic_conn.send_total], rax
    mov     [rbx + ha_quic_conn.send_limit], rax
    mov     [rbx + ha_quic_conn.data_blocked_at], rax
    mov     [rbx + ha_quic_conn.local_opened], rax
    mov     [rbx + ha_quic_conn.local_opened + 8], rax
    mov     [rbx + ha_quic_conn.local_limit], rax
    mov     [rbx + ha_quic_conn.local_limit + 8], rax
    mov     [rbx + ha_quic_conn.blocked_at], rax
    mov     [rbx + ha_quic_conn.blocked_at + 8], rax
    mov     [rbx + ha_quic_conn.peer_opened], rax
    mov     [rbx + ha_quic_conn.peer_opened + 8], rax
    mov     [rbx + ha_quic_conn.retired], rax
    mov     [rbx + ha_quic_conn.retired + 8], rax
    mov     [rbx + ha_quic_conn.recv_total], rax
    mov     [rbx + ha_quic_conn.consumed], rax
    mov     [rbx + ha_quic_conn.dgram_head], eax
    mov     [rbx + ha_quic_conn.dgram_used], eax
    mov     [rbx + ha_quic_conn.dgram_queued], eax
    ; The setup that made them at the start makes them again; the datagrams' urgency is the
    ; caller's setting for the connection, not a stream's, and survives it.
    mov     eax, [rbx + ha_quic_conn.dgram_urgency]
    mov     [rsp], eax
    call    ha_quic_streams_setup
    mov     eax, [rsp]
    mov     [rbx + ha_quic_conn.dgram_urgency], eax
    call    ha_quic_peer_limits
    add     rsp, 8
    ret
.end:
