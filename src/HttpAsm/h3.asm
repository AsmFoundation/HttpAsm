; =============================================================================
; h3.asm - HTTP/3 (RFC 9114) over the driver's QUIC connections (M4 step 7c; docs/DESIGN.md, M4): the engine beside
; HTTP/2's (h2.asm) and hq-interop's (hq.asm), opened when ALPN chooses "h3" (quic_driver.asm's qd_open_application).
; A request reaches the same handler and exchange as HTTP/1.1's and HTTP/2's (httpasm_request.version 30), through
; HTTP/2's request rules (the core's httpasm_h3_request: one text with HTTP/2's, M4 step 7b), and its answer is checked
; by the same field rules (ha_check_fields) - one set of rules for every version.
;
; The connection (ha_h3_open). Our control stream opens first with SETTINGS (RFC9114-6.2.1-2#1): QPACK's table of
; H3_QPACK_CAPACITY octets and no blocked stream (RFC 9204 5), the server's max_head as the field section's limit (as
; HTTP/2's MAX_HEADER_LIST_SIZE), and one reserved setting of random identifier and value (RFC9114-7.2.4.1-3#1); then
; our QPACK decoder stream (RFC 9204 4.2) - which carries our section acknowledgments, stream cancellations and insert
; count increments, kept until acknowledged (h3chunk). Our encoder uses the static table alone, so it opens no encoder
; stream (RFC9204-4.2-5's MAY): every answer's section stands by itself, never blocks, and costs no table memory.
;
; The peer's unidirectional streams (h3uni) are read from their first octet by the core's reader (httpasm_h3_read: its
; type, then frames): the control stream's SETTINGS (the field section limit our answers keep, our encoder's settings),
; GOAWAY (its IDs never rising), MAX_PUSH_ID (never falling), CANCEL_PUSH (no push was promised: an error until M4 step
; 8 pushes); the QPACK encoder stream fed to our decoder (an instruction not whole waits in .tail), the decoder stream to
; our encoder (one not whole waits in .hold). A second control or QPACK stream is a connection error, a critical stream's
; end or reset too (H3_CLOSED_CRITICAL_STREAM), as is a STOP_SENDING on ours; a stream of an unknown or reserved type is
; stopped (H3_STREAM_CREATION_ERROR) and forgotten.
;
; A request stream (h3stream) is read whole before the handler runs, as HTTP/2's is: its HEADERS' field section is
; gathered (malloc'd at its frame's length - one past twice max_head is refused unread with 431: QPACK's state lives in
; the encoder stream, so unlike HPACK nothing falls out of step), decoded into the worker's scratch (shared with HTTP/2:
; one connection at a time runs on a worker) and kept in the stream (internal/keep.inc: one text with HTTP/2's, cookies
; joined); DATA frames are gathered within max_body (413 past it) and the declared content-length (malformed past or
; short of it); trailers likewise (httpasm_h3_trailers); then, at the FIN, the handler (or, under ring delivery, the
; turn's batch). Frames out of HTTP/3's order (DATA before the head, anything after the trailers) are a connection error
; (H3_FRAME_UNEXPECTED, RFC9114-4.1-7). Every octet a STREAM event brings is consumed at once: flow control never waits
; on the engine, and memory stays within max_head and max_body per stream and the streams QUIC lets the peer open.
;
; The answer (h3_answer) is one block written at once with the FIN: HEADERS with :status, date (unless given),
; content-length (but for 204 and 304) and the caller's fields lower-cased (RFC9114-4.2-2#1), QPACK-encoded, then DATA
; with the body (none for HEAD, 204, 304, or an empty body); the core reads it again until the FIN is acknowledged
; (.answer), as it never copies. An answer whose field section passes the peer's SETTINGS_MAX_FIELD_SECTION_SIZE is
; refused to the caller (RFC9114-4.2.2-2). Interim answers: 100 (Continue) alone, for Expect: 100-continue before the
; body begins (h3_continue: a constant frame). From another thread an answer is posted (ha_h3_post: checked there,
; fields and body copied) and written by the worker (ha_h3_completion).
;
; Refusals. The server's own early answers (413, 417, 431) stop the request's reading with H3_NO_ERROR once the answer
; is complete (RFC9114-4.1-15); a malformed head (httpasm_h3_request refused it) gets 400 and its reading stopped with
; H3_MESSAGE_ERROR (RFC9114-4.1.2-4#2, 4.1.2-5#1: a response before closing); a malformed body or trailers - and a
; value QPACK cannot decode (RFC9204-7.4-3) - reset the stream and stop its reading with the stream error's code; a
; stream that ends before a whole head is reset with H3_REQUEST_INCOMPLETE (RFC9114-4.1-14#2). A client's reset of a
; request still being read gets ours with H3_REQUEST_REJECTED (nothing was processed: RFC9114-4.1.1-5#2); its
; STOP_SENDING abandons the request's reading too (H3_REQUEST_CANCELLED). A reading abandoned or reset always cancels
; the stream for the peer's encoder (RFC 9204 4.4.2). httpasm_exchange_refuse resets our side with
; H3_REQUEST_REJECTED (RFC9114-4.1.1-3). Connection errors close the connection with the HTTP/3 code (h3_fail).
;
; Lifetimes. A request stream lives until both sides are over - its request read (FIN, reset, or its reading stopped)
; and our side done (the answer's FIN acknowledged, or our side reset) - and while an answer is owed by another thread
; (deferred: detached, H3Q_CANCELLED, when the stream ends first; freed when the answer comes). The connection's end
; (ha_h3_end) frees the rest.
;
; Registers: the driver's convention (hq.asm's) - rbx the worker in the event path, r13 the connection (qconn); inside,
; r12 the HTTP/3 state (h3conn) and r14 the stream. A function that needs the worker takes it from qconn.worker: an
; answer comes through httpasm_exchange_respond, whose rbx is the exchange.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"
%include "internal/keep.inc"

extern ha_qd_pend                           ; quic_driver.asm: (rdi = qconn) to the turn's send list
extern ha_qd_release                        ; quic_driver.asm: (rdi = qconn) a zombie's memory, freed
extern ha_notify_worker                     ; server.asm: (rdi = worker) a posted answer's wake

H3_HEAD_ROOM        equ 16      ; the answer block's room before its field section: HEADERS' head (its type's octet and
                                ; a length of up to 8) is written just before the section, whose length it carries
H3_QPACK_DECOMPRESSION_FAILED equ 0x200     ; RFC 9204 6's error codes, on the wire as they are
H3_QPACK_ENCODER_STREAM_ERROR equ 0x201
H3_QPACK_DECODER_STREAM_ERROR equ 0x202

section .rodata
h3_decoder_type:    db HTTPASM_H3_STREAM_QPACK_DECODER  ; our decoder stream's first octet (the core keeps reading it
                                                        ; until acknowledged: a constant never changes)
; 100 (Continue) as one HEADERS frame (RFC 9110 10.1.1): its field section is the prefix (Required Insert Count 0, Base
; 0) and the static table's entry 63, ":status: 100" (Indexed Field Line, T = 1: 0xC0 | 63 fills the 6-bit prefix, so
; a continuation octet of 0 follows) - a constant, so it needs no memory of the stream's and cannot fail to encode.
h3_continue:        db HTTPASM_H3_FRAME_HEADERS, 4, 0x00, 0x00, 0xFF, 0x00
H3_CONTINUE_LENGTH  equ $ - h3_continue
h3_status:          db ":status"
h3_date:            db "date"
h3_content_length:  db "content-length"
h3_content_type:    db "content-type"   ; the server's own answers explain themselves in plain text
h3_text_plain:      db "text/plain"
align 8
h3_empty:           dq 0                ; an empty body's or trailer list's valid pointer

section .text

; =============================================================================
; The connection's state
; =============================================================================

; -----------------------------------------------------------------------------
; ha_h3_open: a connection's HTTP/3 state, once ALPN chose "h3": the worker's decoding scratch (made at its first HTTP/2
; or HTTP/3 connection), the state with its QPACK decoder and encoder, our control stream with our SETTINGS, and our
; QPACK decoder stream - opened before anything else (RFC9114-6.2-6), as the transport is ready (RFC9114-7.2.4.2-3#1).
; The peer must allow us the two unidirectional streams (RFC9114-6.2-5#1 asks it for three): when it does not, or the
; connection is closing already, the connection closes with H3_GENERAL_PROTOCOL_ERROR - the state stays (qconn.app),
; and the connection's end frees it.
;   In: rbx = the worker, r13 = the connection (qconn.app 0). Out: eax 0 (open, or closing as said), or -ENOMEM
;   (qconn.app still 0: the driver closes the connection). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
OP_SETTINGS equ 0       ; httpasm_h3_setting[4]
OP_RANDOM   equ 64      ; the reserved setting's random octets (8)
OP_DSIZE    equ 72      ; the QPACK decoder's octets
OP_ESIZE    equ 80      ; the QPACK encoder's octets
OP_FRAME    equ 88      ; two pushes and 88: rsp aligned for the calls

global ha_h3_open:function hidden (ha_h3_open.end - ha_h3_open)
align 16
ha_h3_open:
    push    r12
    push    r14
    sub     rsp, OP_FRAME
    mov     r14, [rbx + worker.server]
    ; The worker's decoding scratch, as HTTP/2's (ha_h2_start says why both buffers or neither: the space, allocated
    ; last, alone says it is whole).
    cmp     qword [rbx + worker.h2_space], 0
    jne     .scratch_ready
    mov     eax, [r14 + server.limits + httpasm_h1_limits.max_fields]
    mov     ecx, HA_H1_DEFAULT_MAX_FIELDS
    test    eax, eax
    cmovz   eax, ecx
    shl     eax, 5
    mov     edi, eax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + worker.h2_fields], rax
    mov     edi, [r14 + server.limits + httpasm_h1_limits.max_head]
    mov     eax, HA_H1_DEFAULT_MAX_HEAD
    test    edi, edi
    cmovz   edi, eax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_scratch_space
    mov     [rbx + worker.h2_space], rax
.scratch_ready:
    ; One block: the state, then the QPACK decoder's and encoder's memory, each 64-aligned (calloc: every count 0).
    mov     edi, H3_QPACK_CAPACITY
    mov     esi, H3_QPACK_BLOCKED
    call    httpasm_qpack_decoder_size
    mov     [rsp + OP_DSIZE], rax
    xor     edi, edi                        ; the static table alone
    xor     esi, esi                        ; no section tracked: none references a dynamic table
    call    httpasm_qpack_encoder_size
    mov     [rsp + OP_ESIZE], rax
    add     rax, [rsp + OP_DSIZE]
    lea     rsi, [rax + h3conn_size + 128]  ; both, the state, and two alignments' slack
    mov     edi, 1
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r12, rax
    mov     [r13 + qconn.app], r12          ; the connection's from now: its end frees it, whatever follows
    lea     rdi, [r12 + h3conn_size + 63]
    and     rdi, -64
    mov     [r12 + h3conn.decoder], rdi
    mov     rax, [rsp + OP_DSIZE]
    lea     rax, [rdi + rax + 63]
    and     rax, -64
    mov     [r12 + h3conn.encoder], rax
    mov     rsi, [rsp + OP_DSIZE]
    mov     edx, H3_QPACK_CAPACITY
    mov     ecx, H3_QPACK_BLOCKED
    call    httpasm_qpack_decoder_init      ; (its own size and limits: it cannot refuse)
    mov     rdi, [r12 + h3conn.encoder]
    mov     rsi, [rsp + OP_ESIZE]
    xor     edx, edx
    xor     ecx, ecx
    mov     r8d, HTTPASM_QPACK_HUFFMAN      ; strings Huffman-coded where that is shorter
    call    httpasm_qpack_encoder_init      ; (likewise)
    mov     rax, -1
    mov     [r12 + h3conn.peer_control], rax
    mov     [r12 + h3conn.peer_encoder], rax
    mov     [r12 + h3conn.peer_decoder], rax
    mov     [r12 + h3conn.peer_field_limit], rax    ; unlimited until the peer's SETTINGS say (RFC 9114 7.2.4.1)
    mov     [r12 + h3conn.peer_goaway], rax
    mov     [r12 + h3conn.goaway], rax
    mov     [r12 + h3conn.goaway_end], rax

    ; Our SETTINGS: the three that shape what a client sends (h3_settings: the same records the server's early-data
    ; context holds, ha_h3_context), then a reserved one. Its identifier is 0x1f * N + 0x21 for a random 32-bit N (far
    ; below 2^62), its value random too, from the QUIC configuration's random source: a peer must ignore what it does
    ; not know (RFC9114-7.2.4-9), and a fixed one would let it learn to skip only that. A draw that fails leaves the
    ; zeros - 0x21 = 0, still reserved: the setting has no meaning to protect, so a failure needs no path of its own.
    lea     rdi, [rsp + OP_SETTINGS]
    mov     rsi, r14
    call    h3_settings
    mov     qword [rsp + OP_RANDOM], 0
    mov     rax, [rbx + worker.quic]
    mov     rdi, [rax + quicw.config + httpasm_quic_config.random_context]
    lea     rsi, [rsp + OP_RANDOM]
    mov     edx, 8
    call    [rax + quicw.config + httpasm_quic_config.random]
    mov     eax, [rsp + OP_RANDOM]
    imul    rax, rax, 0x1f
    add     rax, 0x21
    mov     [rsp + OP_SETTINGS + 48], rax
    mov     eax, [rsp + OP_RANDOM + 4]
    mov     [rsp + OP_SETTINGS + 56], rax
    mov     byte [r12 + h3conn.opening], HTTPASM_H3_STREAM_CONTROL
    lea     rdi, [r12 + h3conn.opening + 1]
    mov     esi, H3_OPENING - 1
    lea     rdx, [rsp + OP_SETTINGS]
    mov     ecx, 4
    call    httpasm_h3_write_settings       ; (34 octets at most, valid identifiers: it cannot refuse)
    inc     eax                             ; and the stream's type before it
    mov     [r12 + h3conn.opening_length], eax

    ; The control stream, then the QPACK decoder stream. A fresh stream takes its first write: only a stream_open can
    ; fail here. (The first refusal is judged for its own sake: the decoder stream's open below fails whenever this one
    ; did - the same limit, no input between - and takes the same .refused, so skipping this check would only write to
    ; no stream first, which the core refuses: mutation testing's O11 of step 7c, equivalent.)
    mov     rdi, [r13 + qconn.quic]
    mov     esi, 1
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .refused
    mov     [r12 + h3conn.control], rax
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, rax
    lea     rdx, [r12 + h3conn.opening]
    mov     ecx, [r12 + h3conn.opening_length]
    xor     r8d, r8d                        ; never a FIN: the control stream lasts as long as the connection
    call    httpasm_quic_stream_write
    mov     rdi, [r13 + qconn.quic]
    mov     esi, 1
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .refused
    mov     [r12 + h3conn.qpack_decoder], rax
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, rax
    lea     rdx, [rel h3_decoder_type]
    mov     ecx, 1
    xor     r8d, r8d
    call    httpasm_quic_stream_write
    ; The type's octet counts: every chunk's end (h3_flush) is an offset on the stream, and h3_acked frees a chunk once
    ; the peer has every octet below its end. (Counted one short - mutation testing's O10 of step 7c, rare - each chunk
    ; would be freed when the peer had all but its last octet: different only when a packet ends exactly one octet
    ; before a chunk's end and that octet is then lost, so the core sends it again from freed memory - a boundary the
    ; core places, which no test can.)
    mov     qword [r12 + h3conn.decoder_sent], 1
    xor     eax, eax
    jmp     .out
.refused:
    mov     edi, HTTPASM_H3_GENERAL_PROTOCOL_ERROR
    call    h3_fail
    xor     eax, eax
    jmp     .out
.no_scratch_space:
    mov     rdi, [rbx + worker.h2_fields]
    call    free wrt ..plt
    mov     qword [rbx + worker.h2_fields], 0
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, OP_FRAME
    pop     r14
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; h3_settings: the settings that say what this server's HTTP/3 takes - QPACK's table (H3_QPACK_CAPACITY octets), the
; field section's limit (the server's max_head, as HTTP/2's MAX_HEADER_LIST_SIZE), QPACK's blocked streams
; (H3_QPACK_BLOCKED: the default, sent anyway - the engine's promise stated) - as three httpasm_h3_setting records in
; that order: what every connection's SETTINGS opens with (ha_h3_open) and what the server's early-data context holds
; (ha_h3_context). One source, so a 0-RTT a ticket of these settings allowed always meets the same ones.
;   In: rdi = the records (48 octets), rsi = the server. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
h3_settings:
    mov     qword [rdi + 0], HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY
    mov     qword [rdi + 8], H3_QPACK_CAPACITY
    mov     qword [rdi + 16], HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE
    mov     eax, [rsi + server.limits + httpasm_h1_limits.max_head]
    mov     ecx, HA_H1_DEFAULT_MAX_HEAD
    test    eax, eax
    cmovz   eax, ecx
    mov     [rdi + 24], rax
    mov     qword [rdi + 32], HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS
    mov     qword [rdi + 40], H3_QPACK_BLOCKED
    ret

; -----------------------------------------------------------------------------
; ha_h3_context: (at create, for a server that offers "h3") HTTP/3's part of the server's early-data context: a
; SETTINGS frame of the three settings that shape what a client sends (h3_settings; the reserved setting, random each
; connection, left out), which every worker's QUIC configuration carries as config.context - each ticket remembers its
; hash, and 0-RTT is accepted only under the same: a server whose settings changed (its max_head, say, across a restart
; under the same ticket keys) refuses the early data its clients' remembered settings shaped (RFC9114-7.2.4.2-7; 8#2:
; an accepted 0-RTT's SETTINGS reduce no limit). Deterministic for a server's options, so every worker's is the same.
;   In: rdi = the server, rsi = out (H3_CONTEXT_ROOM octets). Out: eax = the octets written (16 at most). Keeps rbx,
;   rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
CX_SETTINGS equ 0       ; httpasm_h3_setting[3]
CX_FRAME    equ 48      ; one push and 48: rsp aligned for the call

global ha_h3_context:function hidden (ha_h3_context.end - ha_h3_context)
align 16
ha_h3_context:
    push    rbx
    sub     rsp, CX_FRAME
    mov     rbx, rsi                        ; out
    mov     rsi, rdi
    lea     rdi, [rsp + CX_SETTINGS]
    call    h3_settings
    mov     rdi, rbx
    mov     esi, H3_CONTEXT_ROOM
    lea     rdx, [rsp + CX_SETTINGS]
    mov     ecx, 3
    call    httpasm_h3_write_settings       ; (three valid identifiers, values under 2^32: it cannot refuse)
    add     rsp, CX_FRAME
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; h3_fail: a connection error (RFC 9114 8): the connection closes with the code as its application error (CONNECTION_
; CLOSE 0x1d) and nothing more is read or written on it (H3C_FAILED: every event after it is ignored, the connection's
; end frees what is left). A second error changes nothing: the core refuses a second close.
;   In: r12 = the state, r13 = the connection, edi = the code. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_fail:
    sub     rsp, 8
    or      dword [r12 + h3conn.flags], H3C_FAILED
    mov     esi, edi
    mov     rdi, [r13 + qconn.quic]
    mov     edx, 1                          ; an application's error
    xor     ecx, ecx                        ; no reason phrase
    xor     r8d, r8d
    ; The pend after the close is for a caller outside the driver's event path. Every caller today is inside it (a
    ; datagram's or a timer's events, after which the driver pends the connection) or under h3_answer (which pends at
    ; its end), so leaving it out changes nothing yet: mutation testing's F3 of step 7c, equivalent.
    call    httpasm_quic_close              ; (-1 when closing already: the first close stands)
    mov     rdi, r13
    call    ha_qd_pend
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_flush: what our QPACK decoder has to tell the peer's encoder - section acknowledgments, stream cancellations, an
; insert count increment (RFC 9204 4.4) - drained into the pending chunk and written on our decoder stream. A stream
; keeps config.segments writes unacknowledged at most: a write it refuses waits in the chunk (more drained into it,
; grown as it needs) until an acknowledgment frees a segment (h3_acked). Call it after every decode, feed and cancel:
; the decoder's queue is then empty before the next, so none of them ever finds it full.
;   In: r12 = the state, r13 = the connection. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
;   No memory for a chunk fails the connection (H3_INTERNAL_ERROR): the peer's encoder would wait for the
;   instructions for good.
; -----------------------------------------------------------------------------
align 16
h3_flush:
    push    r14
    push    r15
    sub     rsp, 8
    mov     r14, [r12 + h3conn.pending]
    test    r14, r14
    jnz     .room
    mov     edi, h3chunk_size + H3_CHUNK_ROOM
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r14, rax
    mov     [r12 + h3conn.pending], r14
    mov     dword [r14 + h3chunk.length], 0
    mov     dword [r14 + h3chunk.capacity], H3_CHUNK_ROOM
.room:
    mov     eax, [r14 + h3chunk.capacity]
    sub     eax, [r14 + h3chunk.length]
    cmp     eax, HTTPASM_QPACK_DRAIN_MIN
    jae     .drain
    ; Too little room for a drain: the chunk (not written yet) grows by H3_CHUNK_ROOM.
    mov     r15d, [r14 + h3chunk.capacity]
    add     r15d, H3_CHUNK_ROOM
    mov     rdi, r14
    lea     rsi, [r15 + h3chunk_size]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory                      ; (the old chunk stays the pending one: the end frees it)
    mov     r14, rax
    mov     [r12 + h3conn.pending], r14
    mov     [r14 + h3chunk.capacity], r15d
.drain:
    mov     rdi, [r12 + h3conn.decoder]
    mov     eax, [r14 + h3chunk.length]
    lea     rsi, [r14 + h3chunk_size + rax]
    mov     edx, [r14 + h3chunk.capacity]
    sub     edx, eax
    call    httpasm_qpack_decoder_drain
    add     [r14 + h3chunk.length], eax
    cmp     dword [r14 + h3chunk.length], 0
    je      .out                            ; nothing to say: the chunk waits, empty, for the next flush
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + h3conn.qpack_decoder]
    lea     rdx, [r14 + h3chunk_size]
    mov     ecx, [r14 + h3chunk.length]
    xor     r8d, r8d
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .out                            ; every segment in use (or the connection closing): it waits
    mov     eax, [r14 + h3chunk.length]
    add     rax, [r12 + h3conn.decoder_sent]
    mov     [r12 + h3conn.decoder_sent], rax
    ; The end times the chunk's free alone (h3_acked). Without loss every octet of it went before any acknowledgment
    ; came, so a wrong end - mutation testing's L5 of step 7c, rare - shows only under loss: one too small frees the
    ; chunk before the core sends its lost octets again, one too large holds it until the connection's end.
    mov     [r14 + h3chunk.end], rax
    mov     qword [r14 + h3chunk.next], 0
    mov     qword [r12 + h3conn.pending], 0
    mov     rax, [r12 + h3conn.chunks_last]
    test    rax, rax
    jz      .first
    mov     [rax + h3chunk.next], r14
    jmp     .linked
.first:
    mov     [r12 + h3conn.chunks], r14
.linked:
    ; (The pend: as h3_fail's - every caller of h3_flush runs in the driver's event path or under h3_answer, which
    ; pend the connection themselves: mutation testing's L7 of step 7c, equivalent.)
    mov     [r12 + h3conn.chunks_last], r14
    mov     rdi, r13
    call    ha_qd_pend
    jmp     .out
.no_memory:
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    h3_fail
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_acked: the peer acknowledged our decoder stream's first octets: every write wholly below them is freed (the core
; reads them no more), and a chunk that waited for a segment is written now.
;   In: r12 = the state, r13 = the connection, rdi = the octets acknowledged. Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_acked:
    push    r14
    push    r15
    sub     rsp, 8
    mov     r15, rdi
.chunk:
    mov     r14, [r12 + h3conn.chunks]
    test    r14, r14
    jz      .retry
    cmp     [r14 + h3chunk.end], r15
    ja      .retry                          ; its last octets are not acknowledged yet (nor any after them)
    mov     rax, [r14 + h3chunk.next]
    mov     [r12 + h3conn.chunks], rax
    test    rax, rax
    jnz     .freed
    mov     qword [r12 + h3conn.chunks_last], 0
.freed:
    mov     rdi, r14
    call    free wrt ..plt
    jmp     .chunk
.retry:
    mov     rax, [r12 + h3conn.pending]
    test    rax, rax
    jz      .out
    cmp     dword [rax + h3chunk.length], 0
    je      .out
    call    h3_flush
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; =============================================================================
; The streams' events
; =============================================================================

; -----------------------------------------------------------------------------
; ha_h3_event: one of a connection's stream events (quic_driver.asm hands STREAM, STREAM_RESET, STOP_SENDING and ACKED
; over), sorted by the stream's kind: a request stream's (a client's bidirectional one, 0 mod 4), the peer's
; unidirectional streams' (2 mod 4), ours (3 mod 4: the control and decoder streams, written only). A STREAM event's
; octets are consumed at once, whatever becomes of them.
;   In: rbx = the worker, r13 = the connection (its HTTP/3 state open), rdi = the event (httpasm_quic_event). Keeps
;   rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_event:function hidden (ha_h3_event.end - ha_h3_event)
align 16
ha_h3_event:
    push    r12
    push    r14
    push    r15
    mov     r15, rdi                        ; the event
    mov     r12, [r13 + qconn.app]
    cmp     dword [r15 + httpasm_quic_event.kind], HTTPASM_QUIC_EVENT_STREAM
    jne     .not_data
    mov     rdx, [r15 + httpasm_quic_event.length]
    test    rdx, rdx
    jz      .consumed                       ; a FIN alone
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r15 + httpasm_quic_event.a]
    call    httpasm_quic_stream_consumed
.consumed:
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .out
    ; (The data after a failure is dropped here, though the request path would stop it anyway: h3_request_input judges
    ; the failure after each frame and h3_request_data after the input, so no request ends or reaches a handler - only
    ; its stream's state and first frame's room would be made for nothing: mutation testing's E2 of step 7c,
    ; equivalent; those later checks are D3's test.)
    ; A server gets octets on the client's streams alone - 0 mod 4 a request, 2 mod 4 one of its unidirectional
    ; streams: a STREAM frame on one of ours is the peer's STREAM_STATE_ERROR, which the core refuses (RFC 9000 19.8).
    ; So bit 1 alone tells them apart.
    test    dword [r15 + httpasm_quic_event.a], 2
    jz      .request
    call    h3_uni_data
    jmp     .out
.request:
    call    h3_request_data
    jmp     .out
.not_data:
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .out
    ; (After a failure every event below would only reset, stop, free or fail again - a request's reset or
    ; STOP_SENDING writes the closing core refuses and frees now what the end would; an ACKED frees a block or chunks
    ; early; a STOP_SENDING on ours fails again, the first close standing - nothing a peer or a handler sees. The check
    ; spares the work: mutation testing's E4 of step 7c, equivalent, as the STREAM event's above is (E2).)
    mov     rdi, [r15 + httpasm_quic_event.a]
    mov     eax, edi
    and     eax, 3
    jz      .request_event
    cmp     eax, 2
    je      .uni_event
    ; Ours: STOP_SENDING or ACKED (they have no receiving part). A STOP_SENDING asks us to close a critical stream,
    ; which RFC9114-6.2.1-2#5 and RFC9204-4.2-4#2 forbid the peer, and closed it (the core reset our side): the
    ; connection cannot go on (H3_CLOSED_CRITICAL_STREAM, RFC9114-6.2.1-2#6).
    cmp     dword [r15 + httpasm_quic_event.kind], HTTPASM_QUIC_EVENT_STOP_SENDING
    je      .critical
    cmp     rdi, [r12 + h3conn.qpack_decoder]
    jne     .control_acked
    mov     rdi, [r15 + httpasm_quic_event.b]
    call    h3_acked
    jmp     .out
.control_acked:
    ; The control stream's octets live as long as the connection; only its GOAWAY's acknowledgment means something:
    ; the client knows it, and a stopping server may close once the exchanges end (ha_h3_busy).
    mov     rax, [r15 + httpasm_quic_event.b]
    cmp     rax, [r12 + h3conn.goaway_end]
    jb      .out
    or      dword [r12 + h3conn.flags], H3C_GOAWAY_ACKED
    jmp     .out
.critical:
    mov     edi, HTTPASM_H3_CLOSED_CRITICAL_STREAM
    call    h3_fail
    jmp     .out
.uni_event:
    call    h3_uni_reset                    ; (a receive-only stream's only event: STREAM_RESET)
    jmp     .out
.request_event:
    call    h3_find
    test    rax, rax
    jz      .out                            ; a stream this side holds nothing of
    mov     r14, rax
    mov     eax, [r15 + httpasm_quic_event.kind]
    cmp     eax, HTTPASM_QUIC_EVENT_ACKED
    je      .acked
    cmp     eax, HTTPASM_QUIC_EVENT_STOP_SENDING
    je      .stopped
    call    h3_request_reset                ; STREAM_RESET
    jmp     .out
.stopped:
    call    h3_request_stopped
    jmp     .out
.acked:
    ; The peer has the answer's first b octets; with the FIN, all of it: the block goes, our side is over.
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    or      dword [r14 + h3stream.flags], H3Q_DONE_SENDING
    mov     rdi, [r14 + h3stream.answer]
    mov     qword [r14 + h3stream.answer], 0
    call    free wrt ..plt
    mov     rdi, r14
    call    h3_settle
.out:
    pop     r15
    pop     r14
    pop     r12
    ret
.end:

; =============================================================================
; The request streams
; =============================================================================

; -----------------------------------------------------------------------------
; h3_find: the request stream of an ID, or 0.
;   In: r12 = the state, rdi = the stream ID. Out: rax. A leaf: clobbers nothing else.
; -----------------------------------------------------------------------------
align 16
h3_find:
    mov     rax, [r12 + h3conn.streams]
.next:
    test    rax, rax
    jz      .out
    cmp     [rax + h3stream.id], rdi
    je      .out
    mov     rax, [rax + h3stream.next]
    jmp     .next
.out:
    ret

; -----------------------------------------------------------------------------
; h3_unlink: a request stream leaves the connection's list (its memory stays).
;   In: r12 = the state, rdi = the stream. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
h3_unlink:
    mov     rax, [rdi + h3stream.next]
    mov     rcx, [rdi + h3stream.prev]
    test    rcx, rcx
    jz      .head
    mov     [rcx + h3stream.next], rax
    jmp     .linked
.head:
    mov     [r12 + h3conn.streams], rax
.linked:
    test    rax, rax
    jz      .counted
    mov     [rax + h3stream.prev], rcx
.counted:
    dec     dword [r12 + h3conn.count]
    mov     qword [rdi + h3stream.next], 0
    mov     qword [rdi + h3stream.prev], 0
    ret

; -----------------------------------------------------------------------------
; h3_free: a request stream's memory - its section, body, kept head and trailers, its answer's block - and the stream.
; Only once the core reads none of it: the answer's FIN acknowledged or our side reset, or the connection gone.
;   In: rdi = the stream (on no list). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_free:
    push    rbx
    mov     rbx, rdi
    mov     rdi, [rbx + h3stream.section]
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    mov     rdi, [rbx + h3stream.body]
    call    free wrt ..plt
    mov     rdi, [rbx + h3stream.fields]
    call    free wrt ..plt
    mov     rdi, [rbx + h3stream.trailers]
    call    free wrt ..plt
    mov     rdi, [rbx + h3stream.answer]
    call    free wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; h3_settle: a request stream whose both sides are over - its request read (or its reading stopped, or reset) and our
; side done (the answer's FIN acknowledged, or reset) - and that owes no answer leaves the list and is freed.
;   In: r12 = the state, rdi = the stream. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_settle:
    mov     eax, [rdi + h3stream.flags]
    ; The rule where a stream is freed: never while another thread owes its answer. No path breaks it today - our
    ; side is done only once the answer was written or reset, which happens after ha_h3_completion cleared DEFERRED,
    ; and h3_request_stopped detaches a deferred stream instead of settling it - so the test below would never match
    ; one without this check either: mutation testing's T1 of step 7c, equivalent.
    test    eax, H3Q_DEFERRED
    jnz     .out                            ; an answer is still to come from another thread
    and     eax, H3Q_FIN_RECEIVED | H3Q_DONE_SENDING
    cmp     eax, H3Q_FIN_RECEIVED | H3Q_DONE_SENDING
    jne     .out
    push    rdi
    call    h3_unlink
    pop     rdi
    jmp     h3_free                         ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; h3_request_data: octets on a request stream (a STREAM event): a new stream is opened by its first event (the core
; reports a stream's first octets first, and the engine forgets a stream only once nothing more can come on it), its
; octets read up to the first refusal, its FIN taken; then 100 (Continue) if it is owed, and the stream settled.
;   In: r12 = the state, r13 = the connection, r15 = the event. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_request_data:
    push    r14
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    h3_find
    test    rax, rax
    jnz     .known
    call    h3_open_stream
    test    rax, rax
    jz      .out                            ; refused unread (no memory for it)
.known:
    mov     r14, rax
    ; Octets of the head that came in 0-RTT make the request replayable (RFC 8470): the handler is told.
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_EARLY
    jz      .input
    ; (Only the head's octets count. H3Q_EARLY's one reader is h3_section_done's head path, which has run once
    ; H3Q_HEADERS is set, so a mark after it would change nothing: mutation testing's D2 of step 7c, equivalent - the
    ; check keeps the flag meaning what it says.)
    test    dword [r14 + h3stream.flags], H3Q_HEADERS
    jnz     .input
    or      dword [r14 + h3stream.flags], H3Q_EARLY
.input:
    mov     rsi, [r15 + httpasm_quic_event.data]
    mov     rdx, [r15 + httpasm_quic_event.length]
    call    h3_request_input
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .out                            ; a connection error: the connection's end frees the stream
    test    dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    jnz     .settle                         ; its reading stopped in these octets (a refusal)
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jnz     .end
    call    h3_continue_owed
    jmp     .settle
.end:
    call    h3_request_end
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .out
    ; (h3_request_end fails the connection only when the reader refuses the FIN - FIN_RECEIVED still unset, so the
    ; settle below would keep the stream - or, after the dispatch, through an answer's flush out of memory - the stream
    ; then settling only once both sides are over, freed now instead of by the end. Settling anyway changes nothing:
    ; mutation testing's D6 of step 7c, equivalent; the check above, after h3_request_input, is not - D3's test.)
.settle:
    mov     rdi, r14
    call    h3_settle
.out:
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_open_stream: a new request stream's state, on the connection's list, its reader at the stream's first octet, and
; the connection's next request ID past it (what a stop's GOAWAY names). Refused unread - both sides of the stream reset
; and stopped with H3_REQUEST_REJECTED (nothing was processed: the client may send it again, RFC9114-4.1.1-3), its
; section cancelled for the peer's encoder (RFC 9204 4.4.2), by its ID alone - when the stream is at or past a GOAWAY
; the server sent (RFC9114-5.2-2#1, #2: it keeps cancelling the requests that come), or when there is no memory for it.
;   In: r12 = the state, r13 = the connection, r15 = the event (its stream's first). Out: rax = the stream, or 0.
;   Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_open_stream:
    push    r14
    mov     rcx, [r15 + httpasm_quic_event.a]
    cmp     rcx, [r12 + h3conn.goaway]
    jae     .refused                        ; (.goaway is UINT64_MAX until a GOAWAY went)
    lea     rax, [rcx + 4]
    cmp     rax, [r12 + h3conn.next_request]
    jbe     .counted                        ; a lower stream than one seen (QUIC opens streams in any order)
    mov     [r12 + h3conn.next_request], rax
.counted:
    mov     edi, 1
    mov     esi, h3stream_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .refused
    mov     r14, rax
    mov     [r14 + h3stream.conn], r13
    mov     rcx, [r15 + httpasm_quic_event.a]
    mov     [r14 + h3stream.id], rcx
    lea     rdi, [r14 + h3stream.reader]
    mov     esi, HTTPASM_H3_READ_REQUEST
    call    httpasm_h3_reader_init
    mov     rcx, [r12 + h3conn.streams]
    mov     [r14 + h3stream.next], rcx
    test    rcx, rcx
    jz      .first
    mov     [rcx + h3stream.prev], r14
.first:
    mov     [r12 + h3conn.streams], r14
    inc     dword [r12 + h3conn.count]
    mov     rax, r14
    jmp     .out
.refused:
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r15 + httpasm_quic_event.a]
    mov     edx, HTTPASM_H3_REQUEST_REJECTED
    call    httpasm_quic_stream_reset
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r15 + httpasm_quic_event.a]
    mov     edx, HTTPASM_H3_REQUEST_REJECTED
    call    httpasm_quic_stream_stop
    mov     rdi, [r12 + h3conn.decoder]
    mov     rsi, [r15 + httpasm_quic_event.a]
    call    httpasm_qpack_decoder_cancel
    call    h3_flush
    xor     eax, eax
.out:
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_request_input: a request stream's octets through its reader (the core's httpasm_h3_read), one event a call, until
; all are taken - or its reading stopped (a refusal: what follows is dropped), or the connection failed. A reader's error
; is a connection error (the reader's negated HTTP/3 code).
;   In: r12 = the state, r13 = the connection, r14 = the stream, rsi = the octets, rdx = their count. Keeps rbx, rbp,
;   r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
RI_EVENT    equ 0       ; httpasm_h3_event (48)
RI_DATA     equ 48      ; the octets not taken yet
RI_LENGTH   equ 56      ; how many
RI_FRAME    equ 72      ; no push and 72: rsp aligned for the calls

align 16
h3_request_input:
    sub     rsp, RI_FRAME
    mov     [rsp + RI_DATA], rsi
    mov     [rsp + RI_LENGTH], rdx
.read:
    test    dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    jnz     .out                            ; its reading stopped: the rest is dropped (the core sends no more)
    lea     rdi, [r14 + h3stream.reader]
    mov     rsi, [rsp + RI_DATA]
    mov     rdx, [rsp + RI_LENGTH]
    lea     rcx, [rsp + RI_EVENT]
    call    httpasm_h3_read
    test    rax, rax
    js      .error
    add     [rsp + RI_DATA], rax
    sub     [rsp + RI_LENGTH], rax
    mov     eax, [rsp + RI_EVENT + httpasm_h3_event.event]
    cmp     eax, HTTPASM_H3_EVENT_FRAME
    je      .frame
    cmp     eax, HTTPASM_H3_EVENT_PAYLOAD
    je      .payload
    cmp     eax, HTTPASM_H3_EVENT_END
    jne     .out                            ; NONE: every octet taken (a request stream's reader reports nothing else)
    cmp     qword [rsp + RI_EVENT + httpasm_h3_event.type], HTTPASM_H3_FRAME_HEADERS
    jne     .read                           ; DATA's end: nothing to do
    call    h3_section_done
    jmp     .judged
.frame:
    mov     rdi, [rsp + RI_EVENT + httpasm_h3_event.type]
    mov     rsi, [rsp + RI_EVENT + httpasm_h3_event.value]
    call    h3_request_frame
.judged:
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jz      .read
    jmp     .out
.payload:
    ; A HEADERS frame's section octets, or DATA's: the room was made at the frame's start (the reader's payloads add up
    ; to the frame's length exactly).
    mov     rsi, [rsp + RI_EVENT + httpasm_h3_event.data]
    mov     rcx, [rsp + RI_EVENT + httpasm_h3_event.size]
    test    dword [r14 + h3stream.flags], H3Q_SECTION
    jz      .body
    mov     rdi, [r14 + h3stream.section]
    add     rdi, [r14 + h3stream.section_length]
    add     [r14 + h3stream.section_length], rcx
    rep     movsb                           ; (a payload is never empty)
    jmp     .read
.body:
    mov     rdi, [r14 + h3stream.body]
    add     rdi, [r14 + h3stream.body_length]
    add     [r14 + h3stream.body_length], rcx
    rep     movsb
    jmp     .read
.error:
    neg     eax
    mov     edi, eax
    call    h3_fail
.out:
    add     rsp, RI_FRAME
    ret

; -----------------------------------------------------------------------------
; h3_request_frame: a frame begins on a request stream - HEADERS (the head, or the trailers after it) or DATA, the only
; frames the reader lets a server see there. HTTP/3's order (RFC 9114 4.1): HEADERS, DATA any number of times, HEADERS
; once more at most, nothing after; any other order is a connection error (H3_FRAME_UNEXPECTED, RFC9114-4.1-7). A
; field section past twice max_head is refused unread (431), a body past max_body too (413), DATA past the declared
; content-length is malformed (H3_MESSAGE_ERROR, RFC9114-4.1.2-4#2).
;   In: r12 = the state, r13 = the connection, r14 = the stream, rdi = the frame's type, rsi = its payload's length.
;   Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_request_frame:
    push    r15
    push    rbp
    sub     rsp, 8
    mov     r15, rsi                        ; the payload's length
    mov     rbp, [r13 + qconn.worker]
    mov     rbp, [rbp + worker.server]
    cmp     rdi, HTTPASM_H3_FRAME_HEADERS
    je      .headers
    ; DATA.
    mov     eax, [r14 + h3stream.flags]
    test    eax, H3Q_HEADERS
    jz      .unexpected                     ; before the head
    test    eax, H3Q_TRAILERS
    jnz     .unexpected                     ; after the trailers
    or      dword [r14 + h3stream.flags], H3Q_DATA
    ; Within max_body (the room left under it: the body never passes it) and the declared length (likewise).
    mov     rax, [rbp + server.max_body]
    sub     rax, [r14 + h3stream.body_length]
    cmp     r15, rax
    ja      .too_large
    test    dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .length_ok
    mov     rax, [r14 + h3stream.request + httpasm_request.content_length]
    sub     rax, [r14 + h3stream.body_length]
    cmp     r15, rax
    ja      .malformed
.length_ok:
    mov     rsi, [r14 + h3stream.body_length]
    add     rsi, r15                        ; the body with this frame
    cmp     rsi, [r14 + h3stream.body_capacity]
    jbe     .out
    ; Grow to twice the room, or what this frame needs, or the declared length (one allocation for a body that keeps
    ; its promise) - never past max_body, which both of the latter keep within.
    mov     rax, [r14 + h3stream.body_capacity]
    shl     rax, 1
    cmp     rax, rsi
    cmovb   rax, rsi
    test    dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .bounded
    mov     rcx, [r14 + h3stream.request + httpasm_request.content_length]
    cmp     rax, rcx
    cmovb   rax, rcx
.bounded:
    mov     rcx, [rbp + server.max_body]
    cmp     rax, rcx
    cmova   rax, rcx
    mov     r15, rax                        ; the new room
    mov     rdi, [r14 + h3stream.body]
    mov     rsi, rax
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r14 + h3stream.body], rax
    mov     [r14 + h3stream.body_capacity], r15
    jmp     .out
.headers:
    mov     eax, [r14 + h3stream.flags]
    test    eax, H3Q_TRAILERS
    jnz     .unexpected                     ; a third HEADERS
    test    eax, H3Q_HEADERS
    jz      .section
    or      dword [r14 + h3stream.flags], H3Q_TRAILERS
.section:
    mov     eax, [rbp + server.limits + httpasm_h1_limits.max_head]
    mov     ecx, HA_H1_DEFAULT_MAX_HEAD
    test    eax, eax
    cmovz   eax, ecx
    shl     rax, 1
    cmp     r15, rax
    ja      .section_too_large
    lea     rdi, [r15 + 1]                  ; (one octet more: an empty section still gets a block to refuse)
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r14 + h3stream.section], rax
    mov     qword [r14 + h3stream.section_length], 0
    or      dword [r14 + h3stream.flags], H3Q_SECTION
    jmp     .out
.section_too_large:
    mov     esi, 431
    call    h3_refusal
    jmp     .out
.too_large:
    mov     esi, 413
    call    h3_refusal
    jmp     .out
.malformed:
    mov     edi, HTTPASM_H3_MESSAGE_ERROR
    call    h3_stream_fail
    jmp     .out
.no_memory:
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    h3_stream_fail
    jmp     .out
.unexpected:
    mov     edi, HTTPASM_H3_FRAME_UNEXPECTED
    call    h3_fail
.out:
    add     rsp, 8
    pop     rbp
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_section_done: a HEADERS frame's section gathered whole: decoded against the connection's QPACK decoder into the
; worker's scratch (the section freed: the records point into the scratch), acknowledged to the peer's encoder when it
; referenced the dynamic table (h3_flush), then judged - the head by httpasm_h3_request (HTTP/2's rules and HTTP/3's
; own, RFC 9114 4.2-4.3) and kept in the stream, the trailers by httpasm_h3_trailers. A section QPACK cannot decode is a
; connection error (QPACK_DECOMPRESSION_FAILED: the table no longer matches the encoder's), one holding a value too
; large to decode the stream's error alone (RFC9204-7.4-3); one past max_head or max_fields gets 431, an expectation
; other than 100-continue 417, any other refusal of the head 400 (h3_bad_request), of the trailers H3_MESSAGE_ERROR.
; A declared body past max_body gets 413 at once.
;   In: r12 = the state, r13 = the connection, r14 = the stream. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
SD_OUTPUT   equ 0       ; httpasm_hpack_output (48)
SD_FRAME    equ 48      ; one push and 48: rsp aligned for the calls

align 16
h3_section_done:
    push    r15
    sub     rsp, SD_FRAME
    and     dword [r14 + h3stream.flags], ~H3Q_SECTION
    mov     rax, [r13 + qconn.worker]
    mov     rdx, [rax + worker.h2_fields]
    mov     [rsp + SD_OUTPUT + httpasm_hpack_output.fields], rdx
    mov     rdx, [rax + worker.h2_space]
    mov     [rsp + SD_OUTPUT + httpasm_hpack_output.space], rdx
    mov     rax, [rax + worker.server]
    mov     edx, [rax + server.limits + httpasm_h1_limits.max_head]
    mov     ecx, HA_H1_DEFAULT_MAX_HEAD
    test    edx, edx
    cmovz   edx, ecx
    mov     [rsp + SD_OUTPUT + httpasm_hpack_output.space_size], rdx
    mov     edx, [rax + server.limits + httpasm_h1_limits.max_fields]
    mov     ecx, HA_H1_DEFAULT_MAX_FIELDS
    test    edx, edx
    cmovz   edx, ecx
    mov     [rsp + SD_OUTPUT + httpasm_hpack_output.max_fields], edx
    mov     rdi, [r12 + h3conn.decoder]
    mov     rsi, [r14 + h3stream.id]
    mov     rdx, [r14 + h3stream.section]
    mov     rcx, [r14 + h3stream.section_length]
    lea     r8, [rsp + SD_OUTPUT]
    call    httpasm_qpack_decode            ; (the decoder's queue is empty: every operation is flushed after)
    mov     r15, rax
    mov     rdi, [r14 + h3stream.section]
    mov     qword [r14 + h3stream.section], 0
    call    free wrt ..plt
    test    r15, r15
    js      .refused_section
    call    h3_flush                        ; its acknowledgment (RFC9204-2.2.2.1-1), when it referenced the table
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .out
    test    r15, r15
    jnz     .too_large                      ; 1: past max_fields or max_head (as HTTP/2's)
    test    dword [r14 + h3stream.flags], H3Q_TRAILERS
    jnz     .trailers
    ; The head.
    mov     rdi, [rsp + SD_OUTPUT + httpasm_hpack_output.fields]
    mov     esi, [rsp + SD_OUTPUT + httpasm_hpack_output.count]
    lea     rdx, [r14 + h3stream.request]
    call    httpasm_h3_request
    cmp     eax, -HTTPASM_ERROR_EXPECT
    je      .expectation_failed
    test    eax, eax
    jnz     .bad_request
    test    dword [r14 + h3stream.flags], H3Q_EARLY
    jz      .not_early
    or      dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_EARLY_DATA
.not_early:
    ; (No memory for the copy resets the stream: the records still point into the worker's scratch, which its next
    ; decode overwrites - a deferred handler reading its fields after that would read another request's. Dispatching
    ; anyway answers right in every scenario of the fault program, which judges that each failed allocation is
    ; survived, not what it answers: mutation testing's SD13 of step 7c, rare - SD14 likewise for the trailers.)
    lea     rdi, [rsp + SD_OUTPUT]
    mov     rsi, r14
    call    h3_keep_head                    ; into the stream's own memory, cookies joined
    test    eax, eax
    jnz     .no_memory
    or      dword [r14 + h3stream.flags], H3Q_HEADERS
    test    dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .out
    mov     rax, [r13 + qconn.worker]
    mov     rax, [rax + worker.server]
    mov     rax, [rax + server.max_body]
    cmp     [r14 + h3stream.request + httpasm_request.content_length], rax
    jbe     .out
    mov     esi, 413                        ; a declared body past max_body: refused now (RFC 9110 15.5.14)
    call    h3_refusal
    jmp     .out
.trailers:
    mov     rdi, [rsp + SD_OUTPUT + httpasm_hpack_output.fields]
    mov     esi, [rsp + SD_OUTPUT + httpasm_hpack_output.count]
    call    httpasm_h3_trailers
    test    eax, eax
    jnz     .malformed
    lea     rdi, [rsp + SD_OUTPUT]
    mov     rsi, r14
    call    h3_keep_tail
    test    eax, eax
    jnz     .no_memory
    jmp     .out
.too_large:
    mov     esi, 431
    call    h3_refusal
    jmp     .out
.expectation_failed:
    mov     esi, 417
    call    h3_refusal
    jmp     .out
.bad_request:
    call    h3_bad_request
    jmp     .out
.malformed:
    mov     edi, HTTPASM_H3_MESSAGE_ERROR
    call    h3_stream_fail
    jmp     .out
.no_memory:
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    h3_stream_fail
    jmp     .out
.refused_section:
    cmp     r15, -HTTPASM_ERROR_QPACK_TOO_LARGE
    jne     .decompression
    mov     edi, H3_QPACK_DECOMPRESSION_FAILED  ; the stream's error alone: the decoder goes on
    call    h3_stream_fail
    jmp     .out
.decompression:
    mov     edi, H3_QPACK_DECOMPRESSION_FAILED
    call    h3_fail
.out:
    add     rsp, SD_FRAME
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_continue_owed: after a request stream's octets that did not end it: 100 (Continue) once its head asked for it
; (Expect: 100-continue) and before its body began (RFC 9110 10.1.1) - the constant frame h3_continue, no FIN.
;   In: r12 = the state, r13 = the connection, r14 = the stream (its reading not stopped). Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_continue_owed:
    mov     eax, [r14 + h3stream.flags]
    and     eax, H3Q_HEADERS | H3Q_DATA | H3Q_TRAILERS | H3Q_CONTINUE_SENT
    cmp     eax, H3Q_HEADERS
    jne     .out                            ; no head yet, a body begun, or 100 went already
    test    dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_EXPECT_CONTINUE
    jz      .out
    or      dword [r14 + h3stream.flags], H3Q_CONTINUE_SENT
    sub     rsp, 8
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    lea     rdx, [rel h3_continue]
    mov     ecx, H3_CONTINUE_LENGTH
    xor     r8d, r8d
    call    httpasm_quic_stream_write       ; (a fresh side takes it; a closing connection's refusal loses nothing)
    mov     rdi, r13
    call    ha_qd_pend
    add     rsp, 8
.out:
    ret

; -----------------------------------------------------------------------------
; h3_request_end: a request stream's FIN, after every octet before it was read. Inside a frame it is a connection error
; (H3_FRAME_ERROR, RFC9114-7.1-6); before a whole head the stream is reset with H3_REQUEST_INCOMPLETE
; (RFC9114-4.1-14#2); a body short of its declared content-length is malformed (RFC 9114 4.1.2); a whole request goes
; to the handler.
;   In: r12 = the state, r13 = the connection, r14 = the stream. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_request_end:
    sub     rsp, 8
    lea     rdi, [r14 + h3stream.reader]
    call    httpasm_h3_reader_end
    test    eax, eax
    jnz     .error
    or      dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    test    dword [r14 + h3stream.flags], H3Q_HEADERS
    jz      .incomplete
    test    dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .dispatch
    mov     rax, [r14 + h3stream.body_length]
    cmp     rax, [r14 + h3stream.request + httpasm_request.content_length]
    jne     .malformed
.dispatch:
    call    h3_dispatch
    jmp     .out
.incomplete:
    mov     edi, HTTPASM_H3_REQUEST_INCOMPLETE
    call    h3_stream_fail
    jmp     .out
.malformed:
    mov     edi, HTTPASM_H3_MESSAGE_ERROR
    call    h3_stream_fail
    jmp     .out
.error:
    neg     eax
    mov     edi, eax
    call    h3_fail
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_stop_reading: a request stream's reading is abandoned - the peer asked to stop sending (STOP_SENDING with the
; code; refused quietly by the core when all its data came already) - and the stream cancelled for the peer's encoder
; (RFC 9204 4.4.2: references of its sections released), the cancellation written.
;   In: r12 = the state, r13 = the connection, r14 = the stream, edx = the code. Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_stop_reading:
    sub     rsp, 8
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    call    httpasm_quic_stream_stop
    mov     rdi, [r12 + h3conn.decoder]
    mov     rsi, [r14 + h3stream.id]
    call    httpasm_qpack_decoder_cancel    ; (the queue was flushed: it has room)
    call    h3_flush
    or      dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_stream_fail: a stream error before the handler had the request (RFC 9114 8): our side reset and - while the
; request is still being read - its reading stopped, both with the code; nothing is dispatched.
;   In: r12 = the state, r13 = the connection, r14 = the stream (not answered), edi = the code. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_stream_fail:
    push    r15
    mov     r15d, edi
    or      dword [r14 + h3stream.flags], H3Q_REFUSED | H3Q_DONE_SENDING
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     edx, r15d
    call    httpasm_quic_stream_reset
    test    dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    jnz     .pend                           ; all of it came: nothing to stop
    mov     edx, r15d
    call    h3_stop_reading
.pend:
    mov     rdi, r13
    call    ha_qd_pend
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_refusal: the server's own answer before the request ended - 413, 417 or 431 - and nothing dispatched; the answer
; stops the request's reading (h3_answer). h3_bad_request: a head that broke HTTP/3's rules, answered 400, its reading
; stopped with H3_MESSAGE_ERROR.
;   In: r12 = the state, r13 = the connection, r14 = the stream; h3_refusal: esi = the status. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_bad_request:
    or      dword [r14 + h3stream.flags], H3Q_MALFORMED
    mov     esi, 400
h3_refusal:
    or      dword [r14 + h3stream.flags], H3Q_REFUSED
    ; (falls into h3_error_response)

; -----------------------------------------------------------------------------
; h3_error_response: the server's own answer (400, 413, 417, 431, 500), explaining itself in one line of text/plain:
; the status's reason phrase (RFC9110-15.5-1#1, 15.6-1#1; every status the engine answers with has one). One that
; cannot go (no memory) resets the stream instead (H3_INTERNAL_ERROR).
;   In: r12 = the state, r13 = the connection, r14 = the stream, esi = the status. Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
HE_LENGTH   equ 0       ; the body's length: h3_answer's 7th argument, at [rsp] when called
HE_FIELD    equ 8       ; httpasm_field: content-type: text/plain (32)
HE_STATUS   equ 40
HE_FRAME    equ 56      ; no push and 56: rsp aligned for the calls

h3_error_response:
    sub     rsp, HE_FRAME
    mov     [rsp + HE_STATUS], esi
    mov     edi, esi
    call    ha_status_reason                ; rax = the phrase, edx = its length
    mov     r9, rax                         ; the body
    mov     [rsp + HE_LENGTH], rdx          ; (edx's write zero-extended rdx)
    lea     rax, [rel h3_content_type]
    mov     [rsp + HE_FIELD + httpasm_field.name], rax
    lea     rax, [rel h3_text_plain]
    mov     [rsp + HE_FIELD + httpasm_field.value], rax
    mov     dword [rsp + HE_FIELD + httpasm_field.name_length], 12
    mov     dword [rsp + HE_FIELD + httpasm_field.value_length], 10
    mov     dword [rsp + HE_FIELD + httpasm_field.id], 0    ; id and flags: none
    mov     dword [rsp + HE_FIELD + httpasm_field.reserved], 0
    mov     edx, [rsp + HE_STATUS]
    lea     rcx, [rsp + HE_FIELD]
    mov     r8d, 1
    call    h3_answer
    test    eax, eax
    jz      .out
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    h3_stream_fail
.out:
    add     rsp, HE_FRAME
    ret

; -----------------------------------------------------------------------------
; h3_dispatch: a whole request goes to the handler - its exchange (EK_H3: .conn the connection, .stream the stream)
; with the request, body and trailers (under ring delivery deferred at once and collected instead, as HTTP/2's). A
; deferral counts on the connection (it stays allocated while any is owed); a handler that returns without an answer
; gets 500 for its stream.
;   In: r12 = the state, r13 = the connection, r14 = the stream. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_dispatch:
    push    r15
    push    rbp
    sub     rsp, 8
    or      dword [r14 + h3stream.flags], H3Q_DISPATCHED
    lea     r15, [r14 + h3stream.exchange]
    mov     [r15 + exchange.conn], r13
    mov     [r15 + exchange.stream], r14
    mov     dword [r15 + exchange.kind], EK_H3
    lea     rax, [r14 + h3stream.request]
    mov     [r15 + exchange.request], rax
    mov     rax, [r14 + h3stream.body]
    test    rax, rax
    jnz     .body
    lea     rax, [rel h3_empty]             ; an empty body is still a valid pointer
.body:
    mov     [r15 + exchange.body], rax
    mov     rax, [r14 + h3stream.body_length]
    mov     [r15 + exchange.body_length], rax
    mov     rax, [r14 + h3stream.trailers]
    test    rax, rax
    jnz     .trailers
    lea     rax, [rel h3_empty]             ; no trailers: a valid pointer, count 0
.trailers:
    mov     [r15 + exchange.trailers], rax
    mov     eax, [r14 + h3stream.trailer_count]
    mov     [r15 + exchange.trailer_count], eax
    mov     rbp, [r13 + qconn.worker]
    mov     rax, [rbp + worker.server]
    cmp     dword [rax + server.delivery], HA_DELIVER_HANDLER
    jne     .collect
    mov     dword [r15 + exchange.state], X_IN_HANDLER
    mov     rdi, [rax + server.context]
    mov     rsi, r15
    call    [rax + server.handler]
    mov     eax, [r15 + exchange.state]
    cmp     eax, X_DEFERRED
    je      .deferred
    cmp     eax, X_POSTED                   ; answered from another thread before the handler returned
    je      .deferred
    cmp     eax, X_RESPONDED
    je      .out
    mov     dword [r15 + exchange.state], X_RESPONDED
    mov     esi, 500                        ; no answer: 500
    call    h3_error_response
    jmp     .out
.deferred:
    or      dword [r14 + h3stream.flags], H3Q_DEFERRED
    inc     dword [r13 + qconn.deferred]
    jmp     .out
.collect:
    ; Ring delivery: deferred by the worker itself and published with the turn's others (ha_collect). (Counted as the
    ; handler's deferral is: uncounted, a connection ending while the taker owes the answer would be freed at its end
    ; instead of kept as a zombie, and the answer's completion would then decrement a counter in the freed block and
    ; read its flags - a write after free the suite's judges cannot see (the checked allocator checks a block's edges,
    ; MALLOC_PERTURB_'s flags only take another exit): mutation testing's DS9 of step 7c; DESIGN.md's open items say
    ; how a memcheck judge would.)
    mov     dword [r15 + exchange.state], X_DEFERRED
    or      dword [r14 + h3stream.flags], H3Q_DEFERRED
    inc     dword [r13 + qconn.deferred]
    mov     rdi, rbp
    mov     rsi, r15
    call    ha_collect
.out:
    add     rsp, 8
    pop     rbp
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_request_reset: the client reset its side of a request stream (STREAM_RESET) while it was being read - the core
; reports no reset after the FIN, nor after our stop. Its section is cancelled for the peer's encoder (RFC 9204 4.4.2),
; and our side reset with H3_REQUEST_REJECTED: nothing was processed (RFC9114-4.1.1-5#2).
;   In: r12 = the state, r13 = the connection, r14 = the stream. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_request_reset:
    sub     rsp, 8
    or      dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED | H3Q_DONE_SENDING | H3Q_REFUSED
    mov     rdi, [r12 + h3conn.decoder]
    mov     rsi, [r14 + h3stream.id]
    call    httpasm_qpack_decoder_cancel
    call    h3_flush
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     edx, HTTPASM_H3_REQUEST_REJECTED
    call    httpasm_quic_stream_reset
    mov     rdi, r13
    call    ha_qd_pend
    mov     rdi, r14
    call    h3_settle
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_request_stopped: the client asked our side to stop (STOP_SENDING): the core reset it already, and the answer's
; block is ours again. A request still being read is abandoned too (its reading stopped with H3_REQUEST_CANCELLED, its
; section cancelled): its answer could go nowhere. An answer another thread owes is detached (H3Q_CANCELLED: dropped
; when it comes, the stream freed then).
;   In: r12 = the state, r13 = the connection, r14 = the stream. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_request_stopped:
    sub     rsp, 8
    or      dword [r14 + h3stream.flags], H3Q_DONE_SENDING
    mov     rdi, [r14 + h3stream.answer]
    mov     qword [r14 + h3stream.answer], 0
    call    free wrt ..plt
    test    dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    jnz     .read
    or      dword [r14 + h3stream.flags], H3Q_REFUSED
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    h3_stop_reading
    mov     rdi, r13
    call    ha_qd_pend
.read:
    test    dword [r14 + h3stream.flags], H3Q_DEFERRED
    jz      .settle
    or      dword [r14 + h3stream.flags], H3Q_CANCELLED
    mov     rdi, r14
    call    h3_unlink                       ; off the list: the connection's end will not free it
    jmp     .out
.settle:
    mov     rdi, r14
    call    h3_settle
.out:
    add     rsp, 8
    ret

; =============================================================================
; The answer
; =============================================================================

; -----------------------------------------------------------------------------
; h3_answer: an answer on a request stream, written whole with the FIN (RFC9114-4.1-13#3): HEADERS - :status, date
; (unless the caller gave one), content-length (but for 204 and 304; HEAD keeps it: what GET would send), the caller's
; fields lower-cased (RFC9114-4.2-2#1, their flags kept: a NEVER_INDEXED field keeps QPACK's 'N' bit), QPACK-encoded
; against the static table - then, unless HEAD, 204, 304 or an empty body, DATA with the body: one block (.answer),
; which the core reads until the FIN is acknowledged. A request still being read (the server's early answer) has its
; reading stopped: H3_NO_ERROR (RFC9114-4.1-15#2), or H3_MESSAGE_ERROR after a malformed head. A connection closing
; takes no write: the block goes, and our side counts as over.
;   In: r12 = the state, r13 = the connection, r14 = the stream, edx = the status, rcx = the fields, r8d = their count,
;   r9 = the body, [rsp + 8] = its length. On the worker's thread (its date, its scratch h2_out).
;   Out: eax = 0; or nothing sent and the stream untouched: -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS) for a status
;   outside 200-599 or a 205 with a body (RFC9110-15.3.6-3), -(RULE + a field's rule) (ha_check_fields, as HTTP/1.1's
;   writer refuses it), -(RULE + HTTPASM_ERROR_HEAD_TOO_LARGE) for a field section past the peer's
;   SETTINGS_MAX_FIELD_SECTION_SIZE (RFC9114-4.2.2-2: the peer would refuse it), -ENOMEM.
;   Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
A_STATUS    equ 0       ; the status
A_COUNT     equ 4       ; the caller's fields
A_FIELDS    equ 8
A_BODY      equ 16
A_LENGTH    equ 24
A_LIST      equ 32      ; the field list (the worker's h2_out)
A_ITEMS     equ 40      ; its records
A_NOBODY    equ 44      ; 1: no DATA (HEAD, 204, 304)
A_DIGITS    equ 48      ; :status's digits, then content-length's (written backwards from A_DIGITS + 24)
A_HEAD      equ 72      ; HEADERS' head, made here first (16)
A_SIZE      equ 88      ; the field section's size as RFC 9114 4.2.2 counts it: name + value + 32 a field
A_BLOCK     equ 96      ; the block (malloc'd)
A_SECTION   equ 104     ; the section's room, then its length
A_DATED     equ 112     ; 1: the caller gave a Date
A_LEFT      equ 116     ; the caller's fields not listed yet
A_FRAME     equ 120     ; two pushes and 120: rsp aligned for the calls

align 16
h3_answer:
    push    rbp
    push    r15
    sub     rsp, A_FRAME
    mov     [rsp + A_STATUS], edx
    mov     [rsp + A_FIELDS], rcx
    mov     [rsp + A_COUNT], r8d
    mov     [rsp + A_BODY], r9
    mov     rax, [rsp + A_FRAME + 2 * 8 + 8]
    mov     [rsp + A_LENGTH], rax
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    lea     ecx, [rdx - 200]
    cmp     ecx, 400
    jae     .out                            ; outside 200-599: interim answers are not the caller's to give
    cmp     edx, 205
    jne     .status_ok
    cmp     qword [rsp + A_LENGTH], 0
    jne     .out
.status_ok:
    mov     rdi, [rsp + A_FIELDS]
    mov     esi, [rsp + A_COUNT]
    mov     edx, HA_CHECK_H2_RESPONSE
    call    ha_check_fields
    test    eax, eax
    jz      .fields_ok
    add     eax, HTTPASM_ERROR_RULE         ; the rule's code, -(HTTPASM_ERROR_RULE + rule)
    neg     eax
    jmp     .out
.fields_ok:
    mov     [rsp + A_DATED], ecx
    ; Room in the worker's h2_out: the list (count + 3 records) and the lower-cased names after it.
    mov     eax, [rsp + A_COUNT]
    add     eax, 3
    shl     rax, 5
    mov     r15, rax                        ; the list's octets
    mov     ecx, [rsp + A_COUNT]
    mov     rdx, [rsp + A_FIELDS]
.name_room:
    test    ecx, ecx
    jz      .room_known
    mov     eax, [rdx + httpasm_field.name_length]
    add     r15, rax
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .name_room
.room_known:
    mov     rbp, [r13 + qconn.worker]
    cmp     r15, [rbp + worker.h2_out_cap]
    jbe     .out_ready
    mov     rdi, [rbp + worker.h2_out]
    mov     rsi, r15
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory                      ; (the old room stays the worker's, as large as it was)
    mov     [rbp + worker.h2_out], rax
    mov     [rbp + worker.h2_out_cap], r15
.out_ready:
    mov     rax, [rbp + worker.h2_out]
    mov     [rsp + A_LIST], rax
    xor     eax, eax
    mov     [rsp + A_ITEMS], eax
    mov     [rsp + A_NOBODY], eax
    mov     [rsp + A_SIZE], rax
    ; :status, three digits.
    mov     eax, [rsp + A_STATUS]
    xor     edx, edx
    mov     ecx, 100
    div     ecx
    add     al, '0'
    mov     [rsp + A_DIGITS], al
    mov     eax, edx
    xor     edx, edx
    mov     ecx, 10
    div     ecx
    add     al, '0'
    mov     [rsp + A_DIGITS + 1], al
    add     dl, '0'
    mov     [rsp + A_DIGITS + 2], dl
    lea     rsi, [rel h3_status]
    mov     ecx, 7
    lea     rdx, [rsp + A_DIGITS]
    mov     r8d, 3
    xor     r9d, r9d
    call    .item
    ; date, the worker's (refreshed every second by its loop), unless the caller gave one.
    cmp     dword [rsp + A_DATED], 0
    jne     .dated
    lea     rsi, [rel h3_date]
    mov     ecx, 4
    lea     rdx, [rbp + worker.date]
    mov     r8d, 29
    xor     r9d, r9d
    call    .item
.dated:
    mov     eax, [rsp + A_STATUS]
    cmp     eax, 204
    je      .bodiless
    cmp     eax, 304
    je      .bodiless
    cmp     word [r14 + h3stream.request + httpasm_request.method_id], HTTPASM_METHOD_HEAD
    jne     .length
    mov     dword [rsp + A_NOBODY], 1
.length:
    ; content-length: the body's decimal digits.
    mov     rax, [rsp + A_LENGTH]
    lea     rdi, [rsp + A_DIGITS + 24]
    mov     ecx, 10
.digit:
    xor     edx, edx
    div     rcx
    add     dl, '0'
    dec     rdi
    mov     [rdi], dl
    test    rax, rax
    jnz     .digit
    lea     r8, [rsp + A_DIGITS + 24]
    sub     r8, rdi
    mov     rdx, rdi
    lea     rsi, [rel h3_content_length]
    mov     ecx, 14
    xor     r9d, r9d
    call    .item
    jmp     .caller_fields
.bodiless:
    mov     dword [rsp + A_NOBODY], 1
.caller_fields:
    ; The caller's fields, names lower-cased (ha_check_fields found them tokens), after the list.
    mov     eax, [rsp + A_COUNT]
    mov     [rsp + A_LEFT], eax
    add     eax, 3
    shl     rax, 5
    mov     rbp, [rsp + A_LIST]
    add     rbp, rax                        ; where the next name's copy goes
    mov     r15, [rsp + A_FIELDS]
.caller_field:
    cmp     dword [rsp + A_LEFT], 0
    je      .listed
    mov     rsi, [r15 + httpasm_field.name]
    mov     ecx, [r15 + httpasm_field.name_length]
    mov     rdi, rbp
.lower:
    test    ecx, ecx
    jz      .lowered
    movzx   eax, byte [rsi]
    lea     edx, [rax - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .as_is
    or      eax, 0x20
.as_is:
    mov     [rdi], al
    inc     rsi
    inc     rdi
    dec     ecx
    jmp     .lower
.lowered:
    mov     rsi, rbp                        ; the copy
    mov     ecx, [r15 + httpasm_field.name_length]
    add     rbp, rcx
    mov     rdx, [r15 + httpasm_field.value]
    mov     r8d, [r15 + httpasm_field.value_length]
    movzx   r9d, word [r15 + httpasm_field.flags]
    call    .item
    add     r15, httpasm_field_size
    dec     dword [rsp + A_LEFT]
    jmp     .caller_field
.listed:
    mov     rax, [rsp + A_SIZE]
    cmp     rax, [r12 + h3conn.peer_field_limit]
    ja      .too_large
    ; The block: HEADERS' head room, the section (its bound), DATA's head (16 at most), the body. (The 16 keep the
    ; block's size true by itself: the bound counts 20 for the section's prefix, which the static-table encoder writes in
    ; 2, so DATA's head - 9 octets at most - would fit in the bound's slack anyway: mutation testing's AN17 of step 7c,
    ; equivalent.)
    mov     rdi, [rsp + A_LIST]
    mov     esi, [rsp + A_ITEMS]
    call    httpasm_qpack_encode_bound
    mov     [rsp + A_SECTION], rax
    lea     rdi, [rax + H3_HEAD_ROOM + 16]
    cmp     dword [rsp + A_NOBODY], 0
    jne     .sized
    add     rdi, [rsp + A_LENGTH]
.sized:
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rsp + A_BLOCK], rax
    mov     rdi, [r12 + h3conn.encoder]
    mov     rsi, [r14 + h3stream.id]
    mov     rdx, [rsp + A_LIST]
    mov     ecx, [rsp + A_ITEMS]
    lea     r8, [rax + H3_HEAD_ROOM]
    mov     r9, [rsp + A_SECTION]
    call    httpasm_qpack_encode            ; (the bound's room, the static table: it neither falls short nor refuses)
    mov     [rsp + A_SECTION], rax
    lea     rdi, [rsp + A_HEAD]
    mov     esi, 16
    mov     edx, HTTPASM_H3_FRAME_HEADERS
    mov     rcx, rax
    call    httpasm_h3_write_head           ; (2 to 9 octets)
    mov     r15, [rsp + A_BLOCK]
    add     r15, H3_HEAD_ROOM
    sub     r15, rax                        ; the write's start: the head just before the section
    mov     rdi, r15
    lea     rsi, [rsp + A_HEAD]
    mov     rcx, rax
    mov     rbp, rax
    rep     movsb
    add     rbp, [rsp + A_SECTION]          ; the octets to write so far
    cmp     dword [rsp + A_NOBODY], 0
    jne     .write
    cmp     qword [rsp + A_LENGTH], 0
    je      .write                          ; an empty body: no DATA (content-length: 0 says so)
    lea     rdi, [r15 + rbp]
    mov     esi, 16
    xor     edx, edx                        ; HTTPASM_H3_FRAME_DATA
    mov     rcx, [rsp + A_LENGTH]
    call    httpasm_h3_write_head
    add     rbp, rax
    lea     rdi, [r15 + rbp]
    mov     rsi, [rsp + A_BODY]
    mov     rcx, [rsp + A_LENGTH]
    add     rbp, rcx
    rep     movsb
.write:
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     rdx, r15
    mov     rcx, rbp
    mov     r8d, 1                          ; the FIN
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .refused
    mov     rax, [rsp + A_BLOCK]
    mov     [r14 + h3stream.answer], rax
    jmp     .written
.refused:
    ; (The core refuses an answer's write only on a connection already closing - a side the peer stopped was marked
    ; done by h3_request_stopped first, and detached when its answer was owed - and a closing connection's stop skips
    ; it, its end freeing the stream either way: leaving our side unmarked here changes nothing, mutation testing's AN20
    ; of step 7c, equivalent.)
    mov     rdi, [rsp + A_BLOCK]
    call    free wrt ..plt
    or      dword [r14 + h3stream.flags], H3Q_DONE_SENDING
.written:
    or      dword [r14 + h3stream.flags], H3Q_ANSWERED
    test    dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    jnz     .pend
    mov     edx, HTTPASM_H3_NO_ERROR
    test    dword [r14 + h3stream.flags], H3Q_MALFORMED
    jz      .stop
    mov     edx, HTTPASM_H3_MESSAGE_ERROR
.stop:
    call    h3_stop_reading
.pend:
    mov     rdi, r13
    call    ha_qd_pend
    xor     eax, eax
    jmp     .out
.too_large:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, A_FRAME
    pop     r15
    pop     rbp
    ret
; .item: one more record in the list - rsi = the name, ecx = its length, rdx = the value, r8d = its length, r9d = its
; flags - and its size counted (a local routine of h3_answer: rsp is 8 below its frame). Clobbers rax, rdi.
.item:
    mov     eax, [rsp + 8 + A_ITEMS]
    mov     rdi, rax
    shl     rdi, 5
    add     rdi, [rsp + 8 + A_LIST]
    mov     [rdi + httpasm_field.name], rsi
    mov     [rdi + httpasm_field.value], rdx
    mov     [rdi + httpasm_field.name_length], ecx
    mov     [rdi + httpasm_field.value_length], r8d
    mov     word [rdi + httpasm_field.id], 0
    mov     [rdi + httpasm_field.flags], r9w
    mov     dword [rdi + httpasm_field.reserved], 0
    inc     dword [rsp + 8 + A_ITEMS]
    mov     eax, ecx
    add     rax, r8                         ; (r8 holds the length zero-extended: every caller wrote r8d, or a
    add     rax, 32                         ; small difference into r8)
    add     [rsp + 8 + A_SIZE], rax
    ret

; -----------------------------------------------------------------------------
; ha_h3_respond: an HTTP/3 exchange answered on the worker's thread (inside its handler: httpasm_exchange_respond's
; EK_H3, which refused a 2xx to CONNECT before) - h3_answer on the exchange's stream.
;   In: rdi = the exchange (EK_H3), esi = the status, rdx = the fields, ecx = their count, r8 = the body, r9 = its
;   length. Out: eax as h3_answer's (nothing sent unless 0: the caller may answer again). Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_respond:function hidden (ha_h3_respond.end - ha_h3_respond)
align 16
ha_h3_respond:
    push    r12
    push    r13
    push    r14
    sub     rsp, 16
    mov     r14, [rdi + exchange.stream]
    mov     r13, [rdi + exchange.conn]
    mov     r12, [r13 + qconn.app]
    mov     [rsp], r9                       ; the body's length: h3_answer's 7th argument
    mov     r9, r8
    mov     r8d, ecx
    mov     rcx, rdx
    mov     edx, esi
    call    h3_answer
    add     rsp, 16
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h3_post: an HTTP/3 exchange answered from another thread (after httpasm_exchange_defer, or ring delivery's taker;
; the exchange claimed: X_POSTED). The answer is checked here, as h3_answer would, so its errors come back to the
; caller synchronously (all but the peer's field section limit, which is the worker's state: the worker answers 500
; instead when it is passed); then the status and copies of the fields and body are posted to the connection's worker
; as a completion (kind EK_H3), the worker woken when it sleeps; it writes the answer (ha_h3_completion) - the QPACK
; encoder is the connection's, the worker's alone.
;   In: rdi = the exchange, esi = the status, rdx = the fields, ecx = their count, r8 = the body, r9 = its length.
;   Out: eax = 0, or -(HTTPASM_ERROR_RULE + ...) or -ENOMEM (nothing posted). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PO_EXCHANGE equ 0
PO_STATUS   equ 8
PO_FIELDS   equ 16
PO_COUNT    equ 24
PO_BODY     equ 32
PO_LENGTH   equ 40
PO_FRAME    equ 48      ; one push and 48: rsp aligned for the calls

global ha_h3_post:function hidden (ha_h3_post.end - ha_h3_post)
align 16
ha_h3_post:
    push    rbx
    sub     rsp, PO_FRAME
    mov     [rsp + PO_EXCHANGE], rdi
    mov     [rsp + PO_STATUS], esi
    mov     [rsp + PO_FIELDS], rdx
    mov     [rsp + PO_COUNT], ecx
    mov     [rsp + PO_BODY], r8
    mov     [rsp + PO_LENGTH], r9
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    lea     ecx, [rsi - 200]
    cmp     ecx, 400
    jae     .out
    cmp     esi, 205
    jne     .status_ok
    test    r9, r9
    jnz     .out
.status_ok:
    mov     rdi, rdx
    mov     esi, [rsp + PO_COUNT]
    mov     edx, HA_CHECK_H2_RESPONSE
    call    ha_check_fields
    test    eax, eax
    jz      .checked
    add     eax, HTTPASM_ERROR_RULE
    neg     eax
    jmp     .out
.checked:
    ; One block: the completion, the records, their strings, the body.
    mov     eax, [rsp + PO_COUNT]
    shl     rax, 5
    mov     rdi, [rsp + PO_LENGTH]
    lea     rdi, [rax + rdi + completion_size]
    mov     ecx, [rsp + PO_COUNT]
    mov     rdx, [rsp + PO_FIELDS]
.strings:
    test    ecx, ecx
    jz      .sized
    mov     eax, [rdx + httpasm_field.name_length]
    add     rdi, rax
    mov     eax, [rdx + httpasm_field.value_length]
    add     rdi, rax
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .strings
.sized:
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbx, rax                        ; the completion
    mov     rdi, [rsp + PO_EXCHANGE]
    mov     rax, [rdi + exchange.conn]
    mov     [rbx + completion.conn], rax
    mov     rax, [rdi + exchange.stream]
    mov     [rbx + completion.stream], rax
    mov     dword [rbx + completion.kind], EK_H3
    xor     eax, eax
    mov     [rbx + completion.length], rax
    mov     [rbx + completion.close], eax
    mov     eax, [rsp + PO_STATUS]
    mov     [rbx + completion.status], eax
    mov     eax, [rsp + PO_COUNT]
    mov     [rbx + completion.field_count], eax
    lea     rdi, [rbx + completion_size]    ; the records
    mov     [rbx + completion.fields], rdi
    shl     rax, 5
    lea     r8, [rdi + rax]                 ; the strings, after them
    mov     ecx, [rsp + PO_COUNT]
    mov     rsi, [rsp + PO_FIELDS]
.copy:
    ; The record, then its strings, the copy's pointers set to them (no call in this loop: r9-r11 hold the caller's
    ; record, the copy and the records left).
    test    ecx, ecx
    jz      .body
    movdqu  xmm0, [rsi]
    movdqu  xmm1, [rsi + 16]
    movdqu  [rdi], xmm0
    movdqu  [rdi + 16], xmm1
    mov     r9, rsi
    mov     r10, rdi
    mov     r11d, ecx
    mov     [r10 + httpasm_field.name], r8
    mov     rdi, r8
    mov     rsi, [r9 + httpasm_field.name]
    mov     ecx, [r9 + httpasm_field.name_length]
    rep     movsb
    mov     [r10 + httpasm_field.value], rdi
    mov     rsi, [r9 + httpasm_field.value]
    mov     ecx, [r9 + httpasm_field.value_length]
    rep     movsb
    mov     r8, rdi
    lea     rdi, [r10 + httpasm_field_size]
    lea     rsi, [r9 + httpasm_field_size]
    mov     ecx, r11d
    dec     ecx
    jmp     .copy
.body:
    mov     [rbx + completion.body], r8
    mov     rcx, [rsp + PO_LENGTH]
    mov     [rbx + completion.body_length], rcx
    mov     rdi, r8
    mov     rsi, [rsp + PO_BODY]
    COPY_OCTETS
    ; Posted as every answer is (exchange.asm says why no wake is lost).
    mov     rax, [rbx + completion.conn]
    mov     rdi, [rax + qconn.worker]
.push:
    mov     rax, [rdi + worker.queue]
    mov     [rbx + completion.next], rax
    lock cmpxchg [rdi + worker.queue], rbx
    jnz     .push
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, PO_FRAME
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h3_completion: an answer another thread owed came to the connection's worker (handle_completions): written to its
; stream (h3_answer) - or, status 0, httpasm_exchange_refuse's refusal: our side reset with H3_REQUEST_REJECTED - unless
; the stream was detached meanwhile (reset, stopped, the connection gone): then the answer is dropped and the stream
; freed. An answer that cannot go (no memory, a field section past the peer's limit) is replaced by 500, and that,
; failing too, by the stream's reset (h3_error_response). A zombie connection whose last owed answer this was is freed.
;   In: rbx = the worker, rdi = the completion (EK_H3; the caller frees it). Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_completion:function hidden (ha_h3_completion.end - ha_h3_completion)
align 16
ha_h3_completion:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     r15, rdi
    mov     r13, [r15 + completion.conn]
    mov     r14, [r15 + completion.stream]
    dec     dword [r13 + qconn.deferred]
    and     dword [r14 + h3stream.flags], ~H3Q_DEFERRED
    test    dword [r14 + h3stream.flags], H3Q_CANCELLED
    jnz     .drop
    ; A connection the core ended in this very turn (a CLOSED event of the turn's timers, before the turn's output
    ; ends it) still lists the stream: its end frees it now that no answer is owed (hq.asm's ha_hq_completion says
    ; why the race is a turn wide). (A zombie's streams were all detached by ha_h3_end, so only that same-turn case
    ; gets here; its state still whole, writing the answer instead would be refused by the ended core and settle the
    ; stream now rather than at the end - nothing differs: mutation testing's CM4 of step 7c, equivalent.)
    test    dword [r13 + qconn.flags], QF_ZOMBIE | QF_ENDED
    jnz     .zombie
    mov     r12, [r13 + qconn.app]
    mov     dword [r14 + h3stream.exchange + exchange.state], X_RESPONDED
    cmp     dword [r15 + completion.status], 0
    je      .refuse
    mov     rax, [r15 + completion.body_length]
    mov     [rsp], rax                      ; h3_answer's 7th argument
    mov     edx, [r15 + completion.status]
    mov     rcx, [r15 + completion.fields]
    mov     r8d, [r15 + completion.field_count]
    mov     r9, [r15 + completion.body]
    call    h3_answer
    test    eax, eax
    jz      .settle
    mov     esi, 500
    call    h3_error_response
    jmp     .settle
.refuse:
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     edx, HTTPASM_H3_REQUEST_REJECTED
    call    httpasm_quic_stream_reset
    or      dword [r14 + h3stream.flags], H3Q_ANSWERED | H3Q_DONE_SENDING
    mov     rdi, r13
    call    ha_qd_pend
.settle:
    mov     rdi, r14
    call    h3_settle
    jmp     .out
.drop:
    mov     rdi, r14                        ; detached: on no list
    call    h3_free
.zombie:
    test    dword [r13 + qconn.flags], QF_ZOMBIE
    jz      .out
    cmp     dword [r13 + qconn.deferred], 0
    jne     .out
    mov     rdi, r13
    call    ha_qd_release
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; =============================================================================
; The peer's unidirectional streams
; =============================================================================

; -----------------------------------------------------------------------------
; h3_uni_find: the peer's unidirectional stream of an ID, or 0.
;   In: r12 = the state, rdi = the stream ID. Out: rax. A leaf.
; -----------------------------------------------------------------------------
align 16
h3_uni_find:
    mov     rax, [r12 + h3conn.unis]
.next:
    test    rax, rax
    jz      .out
    cmp     [rax + h3uni.id], rdi
    je      .out
    mov     rax, [rax + h3uni.next]
    jmp     .next
.out:
    ret

; -----------------------------------------------------------------------------
; h3_uni_free: one of the peer's unidirectional streams leaves the list and is freed. The list is singly linked
; (h3uni.next is a stream's first qword, as h3conn.unis is the list's): the link that points at the stream is found and
; made to point past it.
;   In: r12 = the state, rdi = the stream (on the list). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_uni_free:
    lea     rax, [r12 + h3conn.unis]
.find:
    cmp     [rax], rdi
    je      .found
    mov     rax, [rax]                      ; the next stream, whose first qword is its link
    jmp     .find
.found:
    mov     rcx, [rdi + h3uni.next]
    mov     [rax], rcx
    jmp     free wrt ..plt                  ; (a tail call: rdi the stream)

; -----------------------------------------------------------------------------
; h3_uni_data: octets on one of the peer's unidirectional streams (a STREAM event): a new stream is opened by its first
; event (as h3_request_data's), its octets read through its reader - the type first (RFC 9114 6.2), then the control
; stream's frames and settings, or a QPACK stream's instructions - and its FIN taken: a critical stream's is a
; connection error (H3_CLOSED_CRITICAL_STREAM), any other's frees it (one that ended before its type too,
; RFC9114-6.2-10). A reader's error is a connection error, as no memory for the stream is (its type unknown, it may be
; the control stream).
;   In: r12 = the state, r13 = the connection, r15 = the event. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
UD_EVENT    equ 0       ; httpasm_h3_event (48)
UD_DATA     equ 48
UD_LENGTH   equ 56
UD_FRAME    equ 64      ; one push and 64: rsp aligned for the calls

align 16
h3_uni_data:
    push    r14
    sub     rsp, UD_FRAME
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    h3_uni_find
    test    rax, rax
    jnz     .known
    mov     edi, 1
    mov     esi, h3uni_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r14, rax
    mov     rcx, [r15 + httpasm_quic_event.a]
    mov     [r14 + h3uni.id], rcx
    mov     qword [r14 + h3uni.type], -1
    lea     rdi, [r14 + h3uni.reader]
    mov     esi, HTTPASM_H3_READ_UNI
    call    httpasm_h3_reader_init
    mov     rax, [r12 + h3conn.unis]
    mov     [r14 + h3uni.next], rax
    mov     [r12 + h3conn.unis], r14
    jmp     .input
.known:
    mov     r14, rax
.input:
    mov     rax, [r15 + httpasm_quic_event.data]
    mov     [rsp + UD_DATA], rax
    mov     rax, [r15 + httpasm_quic_event.length]
    mov     [rsp + UD_LENGTH], rax
.read:
    lea     rdi, [r14 + h3uni.reader]
    mov     rsi, [rsp + UD_DATA]
    mov     rdx, [rsp + UD_LENGTH]
    lea     rcx, [rsp + UD_EVENT]
    call    httpasm_h3_read
    test    rax, rax
    js      .error
    add     [rsp + UD_DATA], rax
    sub     [rsp + UD_LENGTH], rax
    mov     eax, [rsp + UD_EVENT + httpasm_h3_event.event]
    cmp     eax, HTTPASM_H3_EVENT_NONE
    je      .taken
    cmp     eax, HTTPASM_H3_EVENT_STREAM
    je      .type
    cmp     eax, HTTPASM_H3_EVENT_PAYLOAD
    je      .payload
    cmp     eax, HTTPASM_H3_EVENT_SETTING
    je      .setting
    cmp     eax, HTTPASM_H3_EVENT_FRAME
    je      .frame
    call    h3_settings_done                ; END: the control stream's SETTINGS whole (its one frame with an end)
    jmp     .read
.type:
    mov     rsi, [rsp + UD_EVENT + httpasm_h3_event.type]
    call    h3_uni_type
    test    eax, eax
    jnz     .out                            ; stopped and freed (an unknown type): the rest is dropped
    jmp     .judged
.payload:
    ; A QPACK stream's instructions (the control stream's frames carry no payload a server reads).
    mov     rsi, [rsp + UD_EVENT + httpasm_h3_event.data]
    mov     rdx, [rsp + UD_EVENT + httpasm_h3_event.size]
    cmp     qword [r14 + h3uni.type], HTTPASM_H3_STREAM_QPACK_ENCODER
    jne     .decoder_stream
    call    h3_encoder_input
    jmp     .judged
.decoder_stream:
    call    h3_decoder_input
    jmp     .judged
.setting:
    mov     rdi, [rsp + UD_EVENT + httpasm_h3_event.id]
    mov     rsi, [rsp + UD_EVENT + httpasm_h3_event.value]
    call    h3_setting
    jmp     .read
.frame:
    mov     rdi, [rsp + UD_EVENT + httpasm_h3_event.type]
    mov     rsi, [rsp + UD_EVENT + httpasm_h3_event.value]
    call    h3_control_frame
.judged:
    ; (After a connection error, what a peer's control or QPACK stream carries on would only change state the closing
    ; connection never uses again - its settings, IDs, the QPACK tables - or fail it again, a broken reader reporting
    ; its error each call and the first close standing; no request comes from these streams. So reading on would
    ; change nothing: mutation testing's UD8 of step 7c, equivalent.)
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jz      .read
    jmp     .out
.taken:
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    lea     rdi, [r14 + h3uni.reader]
    call    httpasm_h3_reader_end
    test    eax, eax
    jnz     .error
    mov     rdi, r14
    call    h3_uni_free
    jmp     .out
.no_memory:
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    h3_fail
    jmp     .out
.error:
    neg     eax
    mov     edi, eax
    call    h3_fail
.out:
    add     rsp, UD_FRAME
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_uni_type: one of the peer's unidirectional streams said its type. The control stream and each QPACK stream may
; come once (RFC9114-6.2.1-2#3, RFC9204-4.2-3#2: a second is a connection error, H3_STREAM_CREATION_ERROR); any other
; type - unknown, or reserved (RFC 9114 6.2.3) - is no error (6.2-7#3): its reading is aborted with
; H3_STREAM_CREATION_ERROR (6.2-7#1, #2) and the stream forgotten. (A client's push stream never comes here: the
; reader refuses it.)
;   In: r12 = the state, r13 = the connection, r14 = the stream, rsi = its type. Out: eax 1 when the stream was stopped
;   and freed, else 0. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_uni_type:
    sub     rsp, 8
    mov     [r14 + h3uni.type], rsi
    lea     rax, [r12 + h3conn.peer_control]
    cmp     rsi, HTTPASM_H3_STREAM_CONTROL
    je      .critical
    lea     rax, [r12 + h3conn.peer_encoder]
    cmp     rsi, HTTPASM_H3_STREAM_QPACK_ENCODER
    je      .critical
    lea     rax, [r12 + h3conn.peer_decoder]
    cmp     rsi, HTTPASM_H3_STREAM_QPACK_DECODER
    je      .critical
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3uni.id]
    mov     edx, HTTPASM_H3_STREAM_CREATION_ERROR
    call    httpasm_quic_stream_stop
    mov     rdi, r14
    call    h3_uni_free
    mov     rdi, r13
    call    ha_qd_pend
    mov     eax, 1
    ; (The pend, as h3_fail's: h3_uni_type runs in the driver's event path, after which the driver pends the
    ; connection anyway - mutation testing's UT7 of step 7c, equivalent.)
    jmp     .out
.critical:
    cmp     qword [rax], -1
    jne     .second
    mov     rcx, [r14 + h3uni.id]
    mov     [rax], rcx
    xor     eax, eax
    jmp     .out
.second:
    mov     edi, HTTPASM_H3_STREAM_CREATION_ERROR
    call    h3_fail
    xor     eax, eax
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_uni_reset: the peer reset one of its unidirectional streams. A critical stream's is a connection error
; (RFC9114-6.2.1-2#6, RFC9204-4.2-4#3); any other's - one whose type did not come yet included (RFC9114-6.2-10) - frees
; it; one this side never saw an octet of holds nothing.
;   In: r12 = the state, r13 = the connection, r15 = the event. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_uni_reset:
    mov     rdi, [r15 + httpasm_quic_event.a]
    call    h3_uni_find
    test    rax, rax
    jz      .out
    cmp     qword [rax + h3uni.type], HTTPASM_H3_STREAM_QPACK_DECODER
    ja      .free                           ; no type yet (-1, unsigned: past every type): no critical stream
    mov     edi, HTTPASM_H3_CLOSED_CRITICAL_STREAM
    jmp     h3_fail                         ; (a tail call)
.free:
    mov     rdi, rax
    jmp     h3_uni_free                     ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; h3_control_frame: a frame on the peer's control stream that is whole in its header - GOAWAY, MAX_PUSH_ID,
; CANCEL_PUSH: one varint - or SETTINGS beginning (its settings follow as SETTING events). A client's GOAWAY names a
; push ID, never larger than its last (RFC9114-5.2-7#3); MAX_PUSH_ID never falls (RFC9114-7.2.7-6); no push was ever
; promised (push is M4 step 8's), so every CANCEL_PUSH names one no PUSH_PROMISE mentioned (RFC9114-7.2.3-8): each
; breach is H3_ID_ERROR.
;   In: r12 = the state, r13 = the connection, rdi = the frame's type, rsi = its value. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_control_frame:
    cmp     rdi, HTTPASM_H3_FRAME_GOAWAY
    je      .goaway
    cmp     rdi, HTTPASM_H3_FRAME_MAX_PUSH_ID
    je      .max_push
    cmp     rdi, HTTPASM_H3_FRAME_SETTINGS
    je      .out
    jmp     .id_error                       ; CANCEL_PUSH
.goaway:
    cmp     rsi, [r12 + h3conn.peer_goaway]
    ja      .id_error
    mov     [r12 + h3conn.peer_goaway], rsi
    ret
.max_push:
    test    dword [r12 + h3conn.flags], H3C_MAX_PUSH
    jz      .first_push
    cmp     rsi, [r12 + h3conn.max_push]
    jb      .id_error
.first_push:
    mov     [r12 + h3conn.max_push], rsi
    or      dword [r12 + h3conn.flags], H3C_MAX_PUSH
    ret
.id_error:
    mov     edi, HTTPASM_H3_ID_ERROR
    jmp     h3_fail                         ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; h3_setting: one setting of the peer's SETTINGS that this side knows (the reader reports those three alone), kept:
; the field section limit our answers keep, the QPACK table and blocked streams our encoder is told at the frame's end.
;   In: r12 = the state, rdi = the identifier, rsi = the value. A leaf.
; -----------------------------------------------------------------------------
align 16
h3_setting:
    cmp     rdi, HTTPASM_H3_SETTING_QPACK_MAX_TABLE_CAPACITY
    je      .table
    cmp     rdi, HTTPASM_H3_SETTING_MAX_FIELD_SECTION_SIZE
    je      .limit
    mov     [r12 + h3conn.peer_blocked], rsi    ; HTTPASM_H3_SETTING_QPACK_BLOCKED_STREAMS
    ret
.table:
    mov     [r12 + h3conn.peer_table], rsi
    ret
.limit:
    mov     [r12 + h3conn.peer_field_limit], rsi
    ret

; -----------------------------------------------------------------------------
; h3_settings_done: the peer's SETTINGS whole: our encoder takes the peer's QPACK settings (it uses the static table
; alone, so they bound nothing it does; they are kept for the record - the reader refuses a second SETTINGS, so the
; encoder's once-only call never refuses).
;   In: r12 = the state. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_settings_done:
    sub     rsp, 8
    mov     rdi, [r12 + h3conn.encoder]
    mov     rsi, [r12 + h3conn.peer_table]
    mov     rdx, [r12 + h3conn.peer_blocked]
    call    httpasm_qpack_encoder_settings
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_encoder_input: the peer's QPACK encoder stream, to our decoder (RFC 9204 4.3). Its whole instructions are applied;
; the rest - one not whole yet - waits in .tail for the octets that complete it (given again with them). The tail stays
; small: the decoder refuses an instruction that could never fit the table before its strings arrive (about 4 x the
; capacity, httpasm_qpack_decoder_feed). A refused instruction is a connection error (QPACK_ENCODER_STREAM_ERROR); the
; insertions are acknowledged (an insert count increment, RFC 9204 4.4.3) through h3_flush.
;   In: r12 = the state, r13 = the connection, rsi = the octets, rdx = their count (above 0). Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_encoder_input:
    push    r14
    push    r15
    sub     rsp, 8
    mov     r14, rsi
    mov     r15, rdx
    cmp     dword [r12 + h3conn.tail_length], 0
    jne     .append
    ; Nothing waits: the octets go to the decoder as they are.
    mov     rdi, [r12 + h3conn.decoder]
    call    httpasm_qpack_decoder_feed      ; (rsi, rdx as given)
    test    rax, rax
    js      .error
    add     r14, rax
    sub     r15, rax
    jz      .flush
    call    .keep
    test    eax, eax
    jnz     .no_memory
    jmp     .flush
.append:
    call    .keep
    test    eax, eax
    jnz     .no_memory
    mov     rdi, [r12 + h3conn.decoder]
    mov     rsi, [r12 + h3conn.tail]
    mov     edx, [r12 + h3conn.tail_length]
    call    httpasm_qpack_decoder_feed
    test    rax, rax
    js      .error
    ; The octets taken leave the tail; the rest moves to its start (a forward copy down: safe over the overlap).
    mov     ecx, [r12 + h3conn.tail_length]
    sub     ecx, eax
    mov     [r12 + h3conn.tail_length], ecx
    mov     rdi, [r12 + h3conn.tail]
    lea     rsi, [rdi + rax]
    COPY_OCTETS
.flush:
    call    h3_flush
    jmp     .out
.error:
    mov     edi, H3_QPACK_ENCODER_STREAM_ERROR
    call    h3_fail
    jmp     .out
.no_memory:
    mov     edi, HTTPASM_H3_INTERNAL_ERROR
    call    h3_fail
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret
; .keep: r15 octets at r14 appended to the tail (grown to fit). Out: eax 0, or -1 (no memory: the tail as it was). A
; local routine (rsp 8 below h3_encoder_input's frame on entry: 8 more aligns it for realloc). Clobbers the
; caller-saved registers.
.keep:
    sub     rsp, 8
    mov     eax, [r12 + h3conn.tail_length]
    lea     rsi, [rax + r15]                ; the tail's octets with these
    cmp     esi, [r12 + h3conn.tail_capacity]
    jbe     .room
    mov     [rsp], rsi
    mov     rdi, [r12 + h3conn.tail]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .keep_failed
    mov     [r12 + h3conn.tail], rax
    mov     rsi, [rsp]
    mov     [r12 + h3conn.tail_capacity], esi
.room:
    mov     rdi, [r12 + h3conn.tail]
    mov     eax, [r12 + h3conn.tail_length]
    add     rdi, rax
    mov     rsi, r14
    mov     rcx, r15
    rep     movsb                           ; (r15 is above 0: the event's octets, or the rest of them)
    add     [r12 + h3conn.tail_length], r15d
    xor     eax, eax
    add     rsp, 8
    ret
.keep_failed:
    mov     eax, -1
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_decoder_input: the peer's QPACK decoder stream, to our encoder (RFC 9204 4.4). Our encoder uses the static table
; alone, so the only instruction it takes is a Stream Cancellation (a Section Acknowledgment names a section that
; referenced nothing dynamic, an Insert Count Increment insertions never sent: each a connection error,
; QPACK_DECODER_STREAM_ERROR - RFC9204-4.4.1-4, 4.4.3-3). An instruction not whole yet waits in .hold: an instruction
; is at most 10 octets (its prefix octet and nine continuation octets; a tenth is refused), so the hold's 16 always
; take it and the octets that complete it. With octets held, the next ones join them until the instruction is whole,
; then the rest of the event is read from where the instruction ended in it.
;   In: r12 = the state, r13 = the connection, rsi = the octets, rdx = their count (above 0). Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_decoder_input:
    push    r14
    push    r15
    push    rbp
    mov     r14, rsi
    mov     r15, rdx
    mov     ecx, [r12 + h3conn.held]
    test    ecx, ecx
    jz      .direct
    mov     ebp, H3_HOLD
    sub     ebp, ecx                        ; the hold's room
    cmp     rbp, r15
    cmova   rbp, r15                        ; the octets that join the held ones
    lea     rdi, [r12 + h3conn.hold + rcx]
    mov     rsi, r14
    mov     rcx, rbp
    rep     movsb
    ; (A refusal of the held instruction is judged here for its own sake. The encoder keeps a refusal - QD_BROKEN:
    ; every later feed refused unread - so taking it for a length, the direct feed below would be refused the same
    ; and close the connection with the same code: mutation testing's DI7 of step 7c, equivalent.)
    mov     rdi, [r12 + h3conn.encoder]
    lea     rsi, [r12 + h3conn.hold]
    mov     edx, [r12 + h3conn.held]
    add     edx, ebp
    call    httpasm_qpack_encoder_feed
    test    rax, rax
    js      .error
    cmp     eax, [r12 + h3conn.held]
    jae     .completed
    ; (Counted short, the octets just joined would be lost from the middle of one instruction - which still ends
    ; where it ends, its last octet coming later, only its value changed. The one instruction the static-table
    ; encoder takes is a Stream Cancellation, whose stream ID it ignores (it keeps no reference to cancel), and the
    ; other two are errors whatever their value: no difference yet - mutation testing's DI3 of step 7c, equivalent
    ; while our encoder uses the static table alone; a dynamic one would read the ID, and this would need a test.)
    add     [r12 + h3conn.held], ebp        ; still not whole: every octet joined the hold (all the event's)
    jmp     .out
.completed:
    sub     eax, [r12 + h3conn.held]        ; where the instruction (and any after it) ended in the event
    mov     dword [r12 + h3conn.held], 0
    add     r14, rax
    sub     r15, rax
    jz      .out
.direct:
    mov     rdi, [r12 + h3conn.encoder]
    mov     rsi, r14
    mov     rdx, r15
    call    httpasm_qpack_encoder_feed
    test    rax, rax
    js      .error
    add     r14, rax
    sub     r15, rax
    jz      .out
    lea     rdi, [r12 + h3conn.hold]
    mov     rsi, r14
    mov     rcx, r15
    mov     [r12 + h3conn.held], r15d
    rep     movsb
    jmp     .out
.error:
    mov     edi, H3_QPACK_DECODER_STREAM_ERROR
    call    h3_fail
.out:
    pop     rbp
    pop     r15
    pop     r14
    ret

; =============================================================================
; The connection's end, the stop, and answers after the stop
; =============================================================================

; -----------------------------------------------------------------------------
; ha_h3_end: the connection ended: every request stream is freed but those whose answers other threads still owe,
; which are detached (H3Q_CANCELLED: freed when their answers come); the peer's unidirectional streams, our decoder
; stream's chunks and the encoder stream's tail go; then the state.
;   In: rbx = the worker, r13 = the connection. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_end:function hidden (ha_h3_end.end - ha_h3_end)
align 16
ha_h3_end:
    push    r12
    push    r14
    push    r15
    mov     r12, [r13 + qconn.app]
    mov     r14, [r12 + h3conn.streams]
.stream:
    test    r14, r14
    jz      .unis
    mov     r15, [r14 + h3stream.next]
    mov     qword [r14 + h3stream.next], 0
    mov     qword [r14 + h3stream.prev], 0
    test    dword [r14 + h3stream.flags], H3Q_DEFERRED
    jz      .free_stream
    ; (Unmarked, its answer would find a zombie and skip the drop: the stream's memory never freed. A leak, which no
    ; judge of the suite observes - the checked allocator sees double frees and bad pointers, not memory kept:
    ; mutation testing's EN2 of step 7c; DESIGN.md's open items say how a leak judge would see it.)
    or      dword [r14 + h3stream.flags], H3Q_CANCELLED
    jmp     .next_stream
.free_stream:
    mov     rdi, r14
    call    h3_free
.next_stream:
    mov     r14, r15
    jmp     .stream
.unis:
    mov     r14, [r12 + h3conn.unis]
.uni:
    test    r14, r14
    jz      .chunks
    mov     r15, [r14 + h3uni.next]
    mov     rdi, r14
    call    free wrt ..plt
    mov     r14, r15
    jmp     .uni
.chunks:
    mov     r14, [r12 + h3conn.chunks]
.chunk:
    test    r14, r14
    jz      .rest
    mov     r15, [r14 + h3chunk.next]
    mov     rdi, r14
    call    free wrt ..plt
    mov     r14, r15
    jmp     .chunk
.rest:
    mov     rdi, [r12 + h3conn.pending]
    call    free wrt ..plt
    mov     rdi, [r12 + h3conn.tail]
    call    free wrt ..plt
    mov     rdi, r12
    ; (Nothing reads qconn.app once the end ran - a zombie's late answers are judged by the stream's CANCELLED and the
    ; connection's flags first, and the driver calls no hook on an ended connection - so the store only keeps a stale
    ; pointer from being there: mutation testing's EN3 of step 7c, equivalent.)
    mov     qword [r13 + qconn.app], 0
    call    free wrt ..plt
    pop     r15
    pop     r14
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h3_goaway: the stop begins for a connection (ha_qd_settle, on every turn of the stop: once is enough) - GOAWAY on
; our control stream naming the first request stream not processed (RFC9114-5.2-6: sent though the notice is short;
; 5.2-1), every request at or past it rejected from now on (h3_open_stream: RFC9114-5.2-2#1, #2). The frame sits in
; the control stream's own room after the opening (the core reads it until acknowledged); its acknowledgment tells the
; stop the client knows which requests were processed (RFC 9114 5.2), before the connection closes. A connection that
; cannot send it (failed, closing) has nothing to wait for.
;   In: r13 = the connection (its HTTP/3 state open). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_goaway:function hidden (ha_h3_goaway.end - ha_h3_goaway)
align 16
ha_h3_goaway:
    push    r12
    mov     r12, [r13 + qconn.app]
    test    dword [r12 + h3conn.flags], H3C_STOPPING
    jnz     .out                            ; sent at the stop's first turn
    or      dword [r12 + h3conn.flags], H3C_STOPPING
    mov     rax, [r12 + h3conn.next_request]
    mov     [r12 + h3conn.goaway], rax
    mov     ecx, [r12 + h3conn.opening_length]
    lea     rdi, [r12 + h3conn.opening + rcx]
    mov     esi, H3_OPENING
    sub     esi, ecx                        ; the room after the opening: 29 octets at least, GOAWAY 10 at most
    mov     edx, HTTPASM_H3_FRAME_GOAWAY
    mov     rcx, rax
    call    httpasm_h3_write_value
    mov     ecx, [r12 + h3conn.opening_length]
    lea     rdx, [r12 + h3conn.opening + rcx]
    ; (The GOAWAY's own octets count. Without them an acknowledgment of the opening that came after the stop began
    ; would pass for the GOAWAY's, and the stop could close before the client had it - which matters only when that
    ; GOAWAY is lost too and the close beats its retransmission: an order no test can make the client produce,
    ; mutation testing's GW3 of step 7c, rare.)
    add     rcx, rax
    mov     [r12 + h3conn.goaway_end], rcx  ; the stream's octets with it: its acknowledgment reaches here
    mov     rcx, rax
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + h3conn.control]
    xor     r8d, r8d
    call    httpasm_quic_stream_write
    test    eax, eax
    jz      .sent
    ; (A connection already closing - a connection error's close - is the only one whose GOAWAY the core refuses; its
    ; closing period ends it by itself, and the stop waits for every connection's end either way, so leaving it
    ; "busy" here changes nothing but a second close the stop would not send: mutation testing's GW4 of step 7c,
    ; equivalent.)
    or      dword [r12 + h3conn.flags], H3C_GOAWAY_ACKED    ; it cannot go (failed, closing): nothing to wait for
    jmp     .out
.sent:
    mov     rdi, r13
    call    ha_qd_pend
.out:
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h3_busy: whether a stopping connection must stay open - its GOAWAY not acknowledged yet (ha_h3_goaway), or an
; exchange in progress: a request arriving, with the handler or owed by another thread, or an answer not acknowledged
; yet - which a stop lets finish (within its grace) before it closes the connection. A request stream on the list is
; always in progress: a stream whose answer is done leaves the list (h3_settle), or is detached (H3Q_CANCELLED).
;   In: r13 = the connection (its state open, its GOAWAY sent). Out: eax 1 busy, 0 idle. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_h3_busy:function hidden (ha_h3_busy.end - ha_h3_busy)
align 16
ha_h3_busy:
    mov     rcx, [r13 + qconn.app]
    mov     eax, 1
    test    dword [rcx + h3conn.flags], H3C_GOAWAY_ACKED
    jz      .out                            ; the client may not know yet which requests were processed
    cmp     dword [rcx + h3conn.count], 0
    jne     .out                            ; an exchange in progress
    xor     eax, eax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h3_drop: an answer another thread owed that came after its worker stopped (drain_queues at destroy): nothing is
; written; the stream is freed (the connection's end detached it), and the connection too when it is a zombie this was
; the last answer of.
;   In: rdi = the completion (EK_H3; the caller frees it). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_drop:function hidden (ha_h3_drop.end - ha_h3_drop)
align 16
ha_h3_drop:
    push    r13
    push    r14
    sub     rsp, 8
    mov     r13, [rdi + completion.conn]
    mov     r14, [rdi + completion.stream]
    dec     dword [r13 + qconn.deferred]
    mov     rdi, r14
    call    h3_free
    test    dword [r13 + qconn.flags], QF_ZOMBIE
    jz      .out
    cmp     dword [r13 + qconn.deferred], 0
    jne     .out
    mov     rdi, r13
    call    free wrt ..plt                  ; (the worker is gone: its zombie count is no one's now)
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    ret
.end:

; =============================================================================
; The kept field sections: internal/keep.inc's one text with HTTP/2's
; =============================================================================

; -----------------------------------------------------------------------------
; h3_keep_head: a decoded request head into the stream's own block (h3stream.fields), cookies joined
; (RFC9114-4.2.1-2#2); h3_keep_tail: decoded trailers into h3stream.trailers, their count in h3stream.trailer_count.
; internal/keep.inc's macros state the functions' contract: In rdi = the httpasm_hpack_output, rsi = the stream; Out
; eax = 0 or -ENOMEM.
; -----------------------------------------------------------------------------
HA_KEEP_HEAD h3_keep_head, h3stream.request, h3stream.fields
HA_KEEP_TAIL h3_keep_tail, h3stream.trailer_count, h3stream.trailers
