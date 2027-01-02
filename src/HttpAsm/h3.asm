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
; (2027-01-02) An answer may come in parts (httpasm_exchange_part, parts.asm): its HEADERS go first, without the FIN, and then each part is a DATA frame, written from the block that it came in, or from where the
; program has lent it; the last one brings the FIN, or the trailers with it (ha_h3_part, h3_parts_go). The core takes a few writes a stream until they are acknowledged. What it takes no more of waits with the
; exchange, and small parts share a block (struc h3small).
;
; Refusals. The server's own early answers (413, 417, 431) stop the request's reading with H3_NO_ERROR once the answer
; is complete (RFC9114-4.1-15); a malformed head (httpasm_h3_request refused it), body or trailers - and a value QPACK
; cannot decode (RFC9204-7.4-3) - reset the stream and stop its reading with the stream error's code, H3_MESSAGE_ERROR
; for a malformed message (RFC9114-4.1.2-4#2: a stream error is a reset). (M4 step 12b) A head is not answered 400
; first: RFC9114-4.1.2-5#1's MAY, a response before closing or resetting, not taken - one that ends the stream carries no
; error at all once the request ended with its head (h3spec found it so: a stream error must reach the client), and one
; followed by the reset could be dropped unsent with it (httpasm_quic_stream_reset gives the octets not sent back); a
; stream that ends before a whole head is reset with H3_REQUEST_INCOMPLETE (RFC9114-4.1-14#2). A client's reset of a
; request still being read gets ours with H3_REQUEST_REJECTED (nothing was processed: RFC9114-4.1.1-5#2); its
; STOP_SENDING abandons the request's reading too (H3_REQUEST_CANCELLED). A reading abandoned or reset always cancels
; the stream for the peer's encoder (RFC 9204 4.4.2). httpasm_exchange_refuse resets our side with
; H3_REQUEST_REJECTED (RFC9114-4.1.1-3). Connection errors close the connection with the HTTP/3 code (h3_fail).
;
; Server push (M4 step 8b; RFC 9114 4.6, 6.2.2, 7.2.3, 7.2.5, 7.2.7): httpasm_exchange_push on a request's exchange
; (ha_h3_push), in its handler or from any thread after a defer, as HTTP/2's. The promised request is built by the
; text both versions share (exchange.asm's ha_push_block), held to HTTP/3's request rules and push's own (h3_push_stream);
; the promise (h3_promise) takes the next push ID (0, 1, 2 ...) within the client's MAX_PUSH_ID and opens its push
; stream then - refused, nothing sent, before any MAX_PUSH_ID or past it, after the client's GOAWAY or our stop, on a
; request stream answered, reset or stopped, past HA_H3_PUSHES or the unidirectional streams the client and
; config.streams allow, or past the client's SETTINGS_MAX_FIELD_SECTION_SIZE. Its PUSH_PROMISE waits in the request
; stream's .promising: the answer carries the frames before its HEADERS (RFC9114-4.6-12), or they go as one write when
; the handler returns deferred, or when posted - one such write in flight at a time, so a request stream keeps three
; writes at most. The promised exchange is answered on its push stream (h3_answer: the stream's type and push ID, then
; HEADERS and DATA, one write with the FIN). A promise the server will not keep (left unanswered by its handler,
; refused, or its request stream's side ended before its answer was acknowledged whole, so the PUSH_PROMISE may never
; have arrived) gets CANCEL_PUSH on our control stream (RFC9114-7.2.3-3;
; .cancelling, .cancels: one write in flight, as the promises') and its push stream reset with H3_REQUEST_CANCELLED;
; the client's CANCEL_PUSH (an ID no PUSH_PROMISE named, or past MAX_PUSH_ID: H3_ID_ERROR), its STOP_SENDING on a push
; stream, and its GOAWAY (every push at or past its ID rejected) end the push stream likewise, its answer dropped.
;
; How long a client is waited for (2027-01-01; clock.asm has the rules, quic_driver.asm's qd_judge looks at the connections; the time is the clients', quicw.clients). Each stream has a time of its own, as over HTTP/2, and one thing
; at a time that its client owes: the rest of the head, the content, and that it takes the answer (h3stream.since). Nothing is done for a request that comes whole, and for an answer a few
; stores. ha_h3_expire, which comes by while a connection has a request, and once its client has asked for nothing for too long, has the rules.
;
; Lifetimes. A request stream lives until both sides are over - its request read (FIN, reset, or its reading stopped)
; and our side done (the answer's FIN acknowledged, or our side reset) - and while an answer is owed by another thread
; (deferred: detached, H3Q_CANCELLED, when the stream ends first; freed when the answer comes). (8b) A push stream lives
; as a request stream whose request was read whole from the start, on the same list; while the handler that promised it
; runs it is never freed (H3Q_IN_HANDLER). The connection's end (ha_h3_end) frees the rest.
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

H3_HEAD_ROOM        equ 24      ; the answer block's room before its field section: HEADERS' head (its type's octet and
                                ; a length of up to 8) is written just before the section, whose length it carries -
                                ; (M4 step 8b) and, on a push stream, the stream's type and push ID (9 octets at most)
                                ; just before that: 18 at most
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
    ; (M4 step 8b) The control stream's octets so far: the opening, written below. A CANCEL_PUSH chunk's end and the
    ; GOAWAY's are offsets past it, which the stream's acknowledgments are judged against.
    mov     [r12 + h3conn.control_sent], rax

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
; field section's limit (the server's max_section or max_head, as HTTP/2's MAX_HEADER_LIST_SIZE), QPACK's blocked streams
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
    mov     eax, [rsi + server.limits + httpasm_h1_limits.max_section]
    test    eax, eax
    jnz     .size
    mov     eax, [rsi + server.limits + httpasm_h1_limits.max_head]
    mov     ecx, HA_H1_DEFAULT_MAX_HEAD
    test    eax, eax
    cmovz   eax, ecx
.size:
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
    ; Ours: STOP_SENDING or ACKED (they have no receiving part). (M4 step 8b) A push stream's first, once any push was
    ; promised (none before: ours are then the control and decoder streams alone, and no lookup is paid): its ACKED is
    ; a request stream's answer side's, its STOP_SENDING the client's refusal of the push (RFC9114-7.2.3-4#2: the core
    ; reset our side; its answer is dropped as a stopped request stream's).
    cmp     qword [r12 + h3conn.next_push], 0
    je      .not_a_push
    call    h3_find                         ; (rdi = the stream ID, kept)
    test    rax, rax
    jz      .not_a_push
    mov     r14, rax
    cmp     dword [r15 + httpasm_quic_event.kind], HTTPASM_QUIC_EVENT_ACKED
    je      .acked
    jmp     .stopped
.not_a_push:
    ; (M4 step 8b) The decoder stream's or the control stream's, told by ID - not by elimination: an event of ours that
    ; is neither belongs to a push stream this side holds nothing of any more, freed or detached by an earlier event of
    ; the same batch (the core queued the batch's events before the engine read any: an acknowledgment of a push
    ; stream's answer may come behind the CANCEL_PUSH that ended it). Taken for the control stream's, its count would
    ; free CANCEL_PUSH chunks, or take the GOAWAY for acknowledged, against another stream's offsets.
    cmp     rdi, [r12 + h3conn.qpack_decoder]
    je      .critical_stream
    cmp     rdi, [r12 + h3conn.control]
    jne     .out
.critical_stream:
    ; A STOP_SENDING asks us to close a critical stream, which RFC9114-6.2.1-2#5 and RFC9204-4.2-4#2 forbid the peer,
    ; and closed it (the core reset our side): the connection cannot go on (H3_CLOSED_CRITICAL_STREAM,
    ; RFC9114-6.2.1-2#6).
    cmp     dword [r15 + httpasm_quic_event.kind], HTTPASM_QUIC_EVENT_STOP_SENDING
    je      .critical
    cmp     rdi, [r12 + h3conn.qpack_decoder]
    jne     .control_acked
    mov     rdi, [r15 + httpasm_quic_event.b]
    call    h3_acked
    jmp     .out
.control_acked:
    ; (M4 step 8b) A CANCEL_PUSH chunk acknowledged whole is freed, and the frames that waited for it written (one
    ; such write at a time: h3_control_flush). (Only an acknowledgment that ends inside the chunk keeps it - the
    ; coverage gate lists that branch rare: a chunk of a few hundred octets at most goes in one packet, and no test
    ; places it at a packet's edge - so dropping the test below changes no run: mutation testing's E4 of step 8c, rare;
    ; the PUSH_PROMISE chunk's twin is run whole by H3PushTests.WritesALargePostedPromiseInParts.)
    mov     rdi, [r12 + h3conn.cancels]
    test    rdi, rdi
    jz      .cancels_done
    mov     rax, [r15 + httpasm_quic_event.b]
    cmp     [rdi + h3chunk.end], rax
    ja      .cancels_done                   ; not all of it acknowledged yet
    mov     qword [r12 + h3conn.cancels], 0
    call    free wrt ..plt
.cancels_done:
    ; (M4 step 8c) The stop's GOAWAY waiting for a segment (H3C_GOAWAY_WAITING) goes first - this acknowledgment may
    ; have freed one - before the CANCEL_PUSH frames gathered meanwhile.
    test    dword [r12 + h3conn.flags], H3C_GOAWAY_WAITING
    jz      .cancelling
    call    h3_goaway_flush
.cancelling:
    cmp     qword [r12 + h3conn.cancelling], 0
    je      .goaway_acked
    call    h3_control_flush
.goaway_acked:
    ; The control stream's opening lives as long as the connection; its GOAWAY's acknowledgment means something: the
    ; client knows it, and a stopping server may close once the exchanges end (ha_h3_busy).
    mov     rax, [r15 + httpasm_quic_event.b]
    cmp     rax, [r12 + h3conn.goaway_end]
    jb      .out
    or      dword [r12 + h3conn.flags], H3C_GOAWAY_ACKED
    mov     qword [r13 + qconn.look], 0     ; an idle client knows that it has to go: its connection need not wait for more (ha_h3_expire; a stop comes by in every turn)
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
    ; What its client took, which every answer under way on the connection is judged by (ha_h3_expire).
    mov     rax, [r15 + httpasm_quic_event.b]
    mov     rcx, rax
    sub     rcx, [r14 + h3stream.acked]
    mov     [r14 + h3stream.acked], rax
    add     [r12 + h3conn.taken], rcx
    ; (M4 step 8b) A request stream's PUSH_PROMISE chunk acknowledged whole is freed, and the frames that waited for it
    ; written (one such write at a time: h3_promise_flush) - or, when it was refused (no segment free, the 100 Continue
    ; holding one), tried again.
    mov     rdi, [r14 + h3stream.promise_out]
    test    rdi, rdi
    jz      .promises_done
    mov     rax, [r15 + httpasm_quic_event.b]
    cmp     [rdi + h3chunk.end], rax
    ja      .promises_done                  ; not all of it acknowledged yet
    mov     qword [r14 + h3stream.promise_out], 0
    call    free wrt ..plt
.promises_done:
    cmp     qword [r14 + h3stream.promising], 0
    je      .answer_acked
    call    h3_promise_flush
.answer_acked:
    test    dword [r14 + h3stream.flags], H3Q_PARTS
    jz      .answer_whole
    call    h3_parts_acked
    jmp     .answer_written
.answer_whole:
    ; (M4 step 8c) An answer that waits for a segment (H3Q_ANSWER_WAITING): this acknowledgment may have freed one - it
    ; is written now (h3_answer_flush; refused again, it waits for the next). This acknowledgment cannot carry its FIN:
    ; nothing of the answer went yet.
    test    dword [r14 + h3stream.flags], H3Q_ANSWER_WAITING
    jz      .answer_written
    call    h3_answer_flush
    jmp     .out
.answer_written:
    ; The peer has the answer's first b octets; with the FIN, all of it: the block goes, our side is over.
    test    dword [r15 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    or      dword [r14 + h3stream.flags], H3Q_DONE_SENDING
    mov     rdi, [r14 + h3stream.answer]
    mov     qword [r14 + h3stream.answer], 0
    call    free wrt ..plt
    mov     rdi, r14
    call    h3_settle                       ; (the stream goes, and what was lent to its answer with it: such an answer is given once its request was read whole)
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
; h3_unlink: a request stream - (M4 step 8b) or a push stream - leaves the connection's list (its memory stays); a push
; stream's slot among HA_H3_PUSHES is free from then on, detached or freed. Behind the last one the client's next request is waited for.
;   In: r12 = the state, rdi = the stream (on the list: a second unlink would take the list's head with it). A leaf:
;   clobbers rax, rcx.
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
    test    dword [rdi + h3stream.flags], H3Q_PUSHED
    jz      .uncounted
    dec     dword [r12 + h3conn.pushes]
.uncounted:
    test    dword [rdi + h3stream.flags], H3Q_PARTS
    jz      .no_parts
    dec     dword [r12 + h3conn.parts]
.no_parts:
    mov     rax, [rdi + h3stream.conn]
    mov     rax, [rax + qconn.worker]
    mov     rax, [rax + worker.quic]
    mov     rax, [rax + quicw.clients]
    mov     [r12 + h3conn.idle_since], rax
    mov     qword [rdi + h3stream.next], 0
    mov     qword [rdi + h3stream.prev], 0
    ret

; -----------------------------------------------------------------------------
; h3_free: a request stream's memory - its section, body, kept head and trailers, its answer's block, (M4 step 8b) its
; PUSH_PROMISE chunks, written or not; a push stream's promised request is its .fields - and the stream. Only once the
; core reads none of it: the answer's FIN acknowledged (every octet before it too: a written promise chunk's) or our side
; reset, or the connection gone.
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
    mov     rdi, [rbx + h3stream.promising]
    call    free wrt ..plt
    mov     rdi, [rbx + h3stream.promise_out]
    call    free wrt ..plt
    mov     rdi, [rbx + h3stream.loan]
    mov     rsi, [rbx + h3stream.conn]
    mov     rsi, [rsi + qconn.worker]
    call    ha_loan_over                    ; what was lent to its answer (0: nothing), which the core reads no more: the FIN is acknowledged, our side reset, or the connection gone
    mov     rdi, rbx
    call    h3_parts_over
    mov     rdi, [rbx + h3stream.exchange + exchange.flow]
    call    ha_flow_over
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; h3_parts_over: what an answer in parts has on its stream goes: the blocks that the core read from, which it does no more (h3_free says when), and the parts that wait.
;   In: rdi = the stream. Nothing where its answer did not come in parts. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_parts_over:
    test    dword [rdi + h3stream.flags], H3Q_PARTS
    jz      .none
    push    rbx
    push    r14
    push    r15                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     rax, [rbx + h3stream.conn]
    mov     r15, [rax + qconn.worker]
    mov     r14, [rbx + h3stream.written]
    xor     eax, eax
    mov     [rbx + h3stream.written], rax
    mov     [rbx + h3stream.written_last], rax
.block:
    test    r14, r14
    jz      .waiting
    mov     rdi, r14
    mov     r14, [r14 + completion.next]
    mov     rsi, r15
    call    ha_part_dropped
    jmp     .block
.waiting:
    mov     rdi, [rbx + h3stream.small]
    mov     qword [rbx + h3stream.small], 0
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    lea     rdi, [rbx + h3stream.exchange]
    mov     rsi, r15
    call    ha_parts_drop
    pop     r15
    pop     r14
    pop     rbx
.none:
    ret

; -----------------------------------------------------------------------------
; h3_settle: a request stream whose both sides are over - its request read (or its reading stopped, or reset) and our
; side done (the answer's FIN acknowledged, or reset) - and that owes no answer leaves the list and is freed. (M4 step
; 8b) A push stream likewise (its request read from the start), but never while the handler that promised it runs.
;   In: r12 = the state, rdi = the stream. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_settle:
    mov     eax, [rdi + h3stream.flags]
    ; The rule where a stream is freed: never while another thread owes its answer. No path breaks it today - our
    ; side is done only once the answer was written or reset, which happens after ha_h3_completion cleared DEFERRED,
    ; and h3_request_stopped detaches a deferred stream instead of settling it - so the test below would never match
    ; one without this check either: mutation testing's T1 of step 7c, equivalent. (M4 step 8b) Nor while a running
    ; handler holds it (H3Q_IN_HANDLER): a push stream reset during its handler - its PUSH_PROMISE dropped with the
    ; request stream's answer - stays on h3conn.promises, which h3_settle_promises walks when the handler returns.
    ; (Since 8c only a connection closing inside the handler resets one there - an answer refused for want of a
    ; segment waits - so no test meets it: mutation testing's T1 of step 8c, rare.)
    test    eax, H3Q_DEFERRED | H3Q_IN_HANDLER
    jnz     .out                            ; an answer is still to come, or the handler still holds it
    mov     ecx, eax
    and     eax, H3Q_FIN_RECEIVED | H3Q_DONE_SENDING
    cmp     eax, H3Q_FIN_RECEIVED | H3Q_DONE_SENDING
    jne     .out
    ; (M4 step 8b) Pushes promised on it are tied to it no more (its side is done: acknowledged whole, or reset - which
    ; cancelled them first, clearing H3Q_PROMISED).
    test    ecx, H3Q_PROMISED
    jz      .unlink
    call    h3_promises_released            ; (rdi kept: a leaf of rax)
.unlink:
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
;   In: rbx = the worker, r12 = the state, r13 = the connection, r15 = the event. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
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
    call    h3_awaited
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
; h3_awaited: a request stream's octets were taken, and it is not over: its client is waited for the rest, of the head, or once there is one of the content. The first time that it is so the
; time of either begins. (Only then is there anything to keep: a request that comes whole never gets here.)
;   In: rbx = the worker, r14 = the stream. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
h3_awaited:
    mov     eax, [r14 + h3stream.flags]
    test    eax, H3Q_HEADERS
    jz      .head
    test    eax, H3Q_CONTENT
    jnz     .out
    or      dword [r14 + h3stream.flags], H3Q_CONTENT
    jmp     .begins
.head:
    cmp     qword [r14 + h3stream.since], 0
    jne     .out
.begins:
    mov     rcx, [rbx + worker.quic]
    mov     rax, [rcx + quicw.clients]
    mov     [r14 + h3stream.since], rax
.out:
    ret

; -----------------------------------------------------------------------------
; h3_looked_at: the connection is looked at from now on as one is that has a request: each time that the shortest of a request's times may have run out (server.quic_look_ms; ha_h3_expire says so
; itself from then on).
;   In: rbx = the worker, r13 = the connection. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
align 16
h3_looked_at:
    mov     rcx, [rbx + worker.server]
    mov     eax, [rcx + server.quic_look_ms]
    imul    rax, rax, 1000
    mov     rcx, [rbx + worker.quic]
    add     rax, [rcx + quicw.now]
    cmp     rax, [r13 + qconn.look]
    jae     .out                            ; (it has a request already, nearly always)
    mov     [r13 + qconn.look], rax
.out:
    ret

; -----------------------------------------------------------------------------
; h3_open_stream: a new request stream's state, on the connection's list, its reader at the stream's first octet, and
; the connection's next request ID past it (what a stop's GOAWAY names). Refused unread - both sides of the stream reset
; and stopped with H3_REQUEST_REJECTED (nothing was processed: the client may send it again, RFC9114-4.1.1-3), its
; section cancelled for the peer's encoder (RFC 9204 4.4.2), by its ID alone - when the stream is at or past a GOAWAY
; the server sent (RFC9114-5.2-2#1, #2: it keeps cancelling the requests that come), or when there is no memory for it.
;   In: rbx = the worker, r12 = the state, r13 = the connection, r15 = the event (its stream's first). Out: rax = the stream, or 0.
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
    call    h3_looked_at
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
; own, RFC 9114 4.2-4.3) and kept in the stream, the trailers by httpasm_h3_trailers, both by ha_head_judge. A section QPACK cannot decode is a
; connection error (QPACK_DECOMPRESSION_FAILED: the table no longer matches the encoder's), one holding a value too
; large to decode the stream's error alone (RFC9204-7.4-3); one past max_head or max_fields gets 431, an expectation
; other than 100-continue 417, any other refusal of the head or the trailers the stream error H3_MESSAGE_ERROR ((M4
; step 12b) the head's no longer a 400 first: the file's header says why).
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
    mov     rax, [r13 + qconn.worker]
    mov     rax, [rax + worker.server]
    mov     ecx, [rax + server.limits + httpasm_h1_limits.flags]
    call    httpasm_h3_request
    cmp     eax, -HTTPASM_ERROR_EXPECT
    je      .expectation_failed
    test    eax, eax
    jnz     .bad_request
    lea     rdi, [rsp + SD_OUTPUT]
    lea     rsi, [r14 + h3stream.request]
    mov     rdx, [r13 + qconn.worker]
    mov     rdx, [rdx + worker.server]
    mov     r9d, [rdx + server.limits + httpasm_h1_limits.max_h3_field]
    call    ha_head_judge
    test    eax, eax
    jnz     .over_limit                     ; 414, 431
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
    lea     rsi, [r14 + h3stream.request]
    mov     rdx, [r13 + qconn.worker]
    mov     rdx, [rdx + worker.server]
    mov     r9d, [rdx + server.limits + httpasm_h1_limits.max_h3_field]
    call    ha_head_judge
    test    eax, eax
    jnz     .too_large                      ; 431, whatever it says: the line was judged with the head
    lea     rdi, [rsp + SD_OUTPUT]
    mov     rsi, r14
    call    h3_keep_tail
    test    eax, eax
    jnz     .no_memory
    jmp     .out
.too_large:
    mov     eax, 431
.over_limit:
    mov     esi, eax
    call    h3_refusal
    jmp     .out
.expectation_failed:
    mov     esi, 417
    call    h3_refusal
    jmp     .out
.bad_request:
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
    ; (M4 step 8b) Its octets come before any PUSH_PROMISE chunk on the stream: a chunk's end, the offset its
    ; acknowledgment is judged against, counts them. (Counted even when a closing connection refused the write: such a
    ; stream writes nothing more, and its end frees whatever it holds. Left out, a chunk's end comes 4 octets early,
    ; which only an acknowledgment ending in the chunk's last 4 octets meets - a packet's edge there; a chunk of a few
    ; dozen octets goes in one packet, a large one's last packet carries far more: mutation testing's CO1 of step 8c,
    ; rare.)
    add     qword [r14 + h3stream.sent], H3_CONTINUE_LENGTH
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
; h3_stream_fail: a stream error before the handler had the request (RFC 9114 8) - or after it, when even the server's
; own 500 could not go (h3_error_response) -: our side reset and - while the request is still being read - its reading
; stopped, both with the code; nothing is dispatched. (M4 step 8b) A push stream's promise will not be kept: CANCEL_PUSH
; says so first (RFC9114-7.2.3-3: its stream carried nothing yet, so the reset alone names no push to the client); a
; request stream's PUSH_PROMISE frames not written yet are lost with its side, their pushes cancelled.
;   In: r12 = the state, r13 = the connection, r14 = the stream (not answered), edi = the code. Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_stream_fail:
    push    r15
    mov     r15d, edi
    test    dword [r14 + h3stream.flags], H3Q_PUSHED
    jz      .reset
    mov     rsi, [r14 + h3stream.push_id]
    call    h3_cancel_push
.reset:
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
    test    dword [r14 + h3stream.flags], H3Q_PROMISED
    jz      .pended
    call    h3_promises_dropped
.pended:
    mov     rdi, r13
    call    ha_qd_pend
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_refusal: the server's own answer before the request ended - 413, 417 or 431 - and nothing dispatched; the answer
; stops the request's reading (h3_answer).
;   In: r12 = the state, r13 = the connection, r14 = the stream, esi = the status. Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_refusal:
    or      dword [r14 + h3stream.flags], H3Q_REFUSED
    ; (falls into h3_error_response)

; -----------------------------------------------------------------------------
; h3_error_response: the server's own answer (413, 417, 431, 500), explaining itself in one line of text/plain:
; the status's reason phrase (RFC9110-15.5-1#1, 15.6-1#1; every status the engine answers with has one). One that
; cannot go (no memory) resets the stream instead (H3_INTERNAL_ERROR).
;   In: r12 = the state, r13 = the connection, r14 = the stream, esi = the status. Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
HE_LENGTH   equ 0       ; the body's length: h3_answer's 7th argument, at [rsp] when called
HE_LOAN     equ 8       ; its loan, the 8th: none
HE_FIELD    equ 16      ; httpasm_field: content-type: text/plain (32)
HE_STATUS   equ 48
HE_FRAME    equ 56      ; no push and 56: rsp aligned for the calls

h3_error_response:
    sub     rsp, HE_FRAME
    mov     [rsp + HE_STATUS], esi
    mov     edi, esi
    call    ha_status_reason                ; rax = the phrase, edx = its length
    mov     r9, rax                         ; the body
    mov     [rsp + HE_LENGTH], rdx          ; (edx's write zero-extended rdx)
    mov     qword [rsp + HE_LOAN], 0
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
; gets 500 for its stream. (2026-12-31) On a connection whose client the program is still judging it waits instead (H3Q_HELD), for ha_h3_let_in: whole, and
; on the list as one that is being read, so whatever ends its stream or the connection meanwhile frees it. So it does, for good, on a connection that the driver closed
; (QF_CLOSING), its client refused or the server stopping: nothing new goes to the handler there. (That is a second look: no application opens for a refused client,
; qd_open_application, and a connection that was closed has no more events.)
;   In: r12 = the state, r13 = the connection, r14 = the stream. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_dispatch:
    test    dword [r13 + qconn.flags], QF_HELD | QF_CLOSING
    jz      .let_in
    or      dword [r14 + h3stream.flags], H3Q_HELD
    ret
.let_in:
    push    r15
    push    rbp
    sub     rsp, 8
    or      dword [r14 + h3stream.flags], H3Q_DISPATCHED
    mov     rdi, [r13 + qconn.quic]
    lea     rsi, [r14 + h3stream.path]
    call    ha_quic_path_now                ; where its client is now, for as long as the program asks (httpasm_exchange_peer)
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
    ; (M4 step 8b) The push streams the handler promised (httpasm_exchange_push in the handler), each settled as this
    ; exchange is below: answered, deferred, or - left neither - cancelled.
    cmp     qword [r12 + h3conn.promises], 0
    je      .settled
    call    h3_settle_promises
.settled:
    mov     eax, [r15 + exchange.state]
    cmp     eax, X_DEFERRED
    je      .deferred
    cmp     eax, X_POSTED                   ; answered from another thread before the handler returned
    je      .deferred
    cmp     eax, X_PUSHING                  ; (M4 step 8b) deferred, and another thread is pushing on it as the
    je      .deferred                       ; handler returns (a race: X_PUSHING's own)
    cmp     eax, X_ANSWERING                ; (2027-01-02) deferred, and its answer begun in parts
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
    ; (M4 step 8b) PUSH_PROMISE frames the handler made and no answer carried: written now, as one write (an answer
    ; given in the handler carries them before its HEADERS instead, h3_answer).
    cmp     qword [r14 + h3stream.promising], 0
    je      .out
    call    h3_promise_flush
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
; ha_h3_let_in: the program let the client in (ha_qd_judged): the requests that waited for that go to the handler, in the order in which their streams came.
;   In: rbx = the worker, r13 = the connection, not held any more, its HTTP/3 state open. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_let_in:function hidden (ha_h3_let_in.end - ha_h3_let_in)
align 16
ha_h3_let_in:
    push    r12
    push    r14
    push    r15
    mov     r12, [r13 + qconn.app]
    mov     r14, [r12 + h3conn.streams]
    test    r14, r14
    jz      .out
.last:                                      ; a stream joins the list at its head: the first to come is the last there
    mov     rax, [r14 + h3stream.next]
    test    rax, rax
    jz      .stream
    mov     r14, rax
    jmp     .last
.stream:
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .out                            ; (failed meanwhile, or by an answer below: its end frees them)
    mov     r15, [r14 + h3stream.prev]      ; (a dispatch frees no stream but its own, which the settling below may)
    test    dword [r14 + h3stream.flags], H3Q_HELD
    jz      .next
    and     dword [r14 + h3stream.flags], ~H3Q_HELD     ; (nobody looks at it again, for a client is let in once: the flag means what it says)
    call    h3_dispatch
    mov     rdi, r14
    call    h3_settle                       ; an answer that was given at once and is gone ends the stream now, and not with its connection (rare: memory alone tells of it)
.next:
    mov     r14, r15
    test    r14, r14
    jnz     .stream
.out:
    pop     r15
    pop     r14
    pop     r12
    ret
.end:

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
; when it comes, the stream freed then). (M4 step 8b) PUSH_PROMISE frames not written yet go with the side: their
; pushes are cancelled (h3_promises_dropped). A push stream's side ends here too - the client's STOP_SENDING, or our own
; reset of it (h3_push_end) - its request read from the start. (M4 step 8c) An answer waiting for a segment goes with
; the block, never written (H3Q_ANSWER_WAITING cleared: no acknowledgment comes after the core's reset to write it), and
; what was lent to it with the stream (h3_free). (2027-01-02) The parts of an answer go, those that wait and those that were written, and the program that has still to end it hears that nobody is there any more.
; (Left set, nothing differs: an answer is only given once the request was read whole, so such a stream settles
; here at once and no later event finds it - mutation testing's W6 of step 8c, equivalent; cleared for the flags'
; truth.)
;   In: r12 = the state, r13 = the connection, r14 = the stream (on the list). Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_request_stopped:
    sub     rsp, 8
    or      dword [r14 + h3stream.flags], H3Q_DONE_SENDING
    and     dword [r14 + h3stream.flags], ~(H3Q_ANSWER_WAITING | H3Q_LOAN_BEHIND | H3Q_HEAD_WAITS)
    mov     rdi, [r14 + h3stream.answer]
    mov     qword [r14 + h3stream.answer], 0
    call    free wrt ..plt
    mov     rdi, r14
    call    h3_parts_over
    test    dword [r14 + h3stream.flags], H3Q_PROMISED
    jz      .promised
    call    h3_promises_dropped
.promised:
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
    mov     rdi, [r13 + qconn.worker]
    lea     rsi, [r14 + h3stream.exchange]
    call    ha_exchange_gone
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
; takes no write: the block goes, and our side counts as over. (M4 step 8b) The block begins with a push stream's type
; and push ID on a push stream (RFC 9114 6.2.2: the stream's first octets), or with the request stream's PUSH_PROMISE
; frames not written yet (.promising: each before the HEADERS that may name its resource, RFC9114-4.6-12) - their
; pushes no longer wait once it is written, and are cancelled when it is refused.
;   Lent content (loan.asm) is no part of the block, which ends with DATA's head and has no FIN: it is a write of its own behind that, with the FIN, for the core
; to read where it lies (.loan).
;   (2027-01-02) With H3A_HEAD beside the status: the head alone of an answer that comes in parts, without the FIN. Its block begins with a completion, for it becomes the first of h3stream.written. Its content-length is
; what the program said that all parts have together, or is not there. With H3A_TRAILERS and no status: the fields behind such an answer's content, and the FIN.
;   In: r12 = the state, r13 = the connection, r14 = the stream, edx = the status, rcx = the fields, r8d = their count,
;   r9 = the body, [rsp + 8] = its length, [rsp + 16] = its loan, or 0. On the worker's thread (its date, its scratch h2_out).
;   Out: eax = 0, and the loan is this function's; or nothing sent and the stream untouched: -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS) for a status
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
A_PENDING   equ 120     ; (M4 step 8b) the request stream's PUSH_PROMISE octets not written yet, which the block
                        ; carries first (0: none, and always 0 on a push stream)
A_MODE      equ 128     ; H3A_HEAD, H3A_TRAILERS, or 0: a whole answer
A_FRONT     equ 132     ; the block's room before all that: a completion's (H3A_HEAD), or 0
A_FRAME     equ 136     ; two pushes and 136: rsp aligned for the calls
A_LOAN      equ A_FRAME + 2 * 8 + 16    ; the caller's 8th argument, past the pushes and the return address
H3A_HEAD        equ 0x10000     ; beside the status
H3A_TRAILERS    equ 0x20000     ; in its place

align 16
h3_answer:
    push    rbp
    push    r15
    sub     rsp, A_FRAME
    mov     eax, edx
    and     eax, H3A_HEAD | H3A_TRAILERS
    mov     [rsp + A_MODE], eax
    shr     eax, 16                         ; (H3A_HEAD is the lowest bit of these)
    and     eax, 1
    times -(H3A_HEAD != 0x10000) db 0
    imul    eax, eax, completion_size
    mov     [rsp + A_FRONT], eax
    movzx   edx, dx
    mov     [rsp + A_STATUS], edx
    mov     [rsp + A_FIELDS], rcx
    mov     [rsp + A_COUNT], r8d
    mov     [rsp + A_BODY], r9
    mov     rax, [rsp + A_FRAME + 2 * 8 + 8]
    mov     [rsp + A_LENGTH], rax
    test    dword [rsp + A_MODE], H3A_TRAILERS
    jnz     .status_ok                      ; (they have none)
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
    test    dword [rsp + A_MODE], H3A_TRAILERS
    jnz     .bodiless                       ; the program's fields alone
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
    ; content-length: the body's decimal digits, or nothing where a HEAD's GET is not known.
    mov     rax, [rsp + A_LENGTH]
    cmp     rax, HTTPASM_LENGTH_UNKNOWN
    je      .caller_fields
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
    test    dword [rsp + A_MODE], H3A_HEAD
    jz      .content_known
    mov     dword [rsp + A_NOBODY], 1       ; its content comes behind it, part by part
.content_known:
    mov     rax, [rsp + A_SIZE]
    cmp     rax, [r12 + h3conn.peer_field_limit]
    ja      .too_large
    ; (M4 step 8b) The PUSH_PROMISE octets the block carries first (a push stream never has any).
    xor     eax, eax
    mov     rcx, [r14 + h3stream.promising]
    test    rcx, rcx
    jz      .no_promises
    mov     eax, [rcx + h3chunk.length]
.no_promises:
    mov     [rsp + A_PENDING], rax
    ; The block: those promises, HEADERS' head room, the section (its bound), DATA's head (16 at most), the body. (The
    ; 16 keep the block's size true by itself: the bound counts 20 for the section's prefix, which the static-table
    ; encoder writes in 2, so DATA's head - 9 octets at most - would fit in the bound's slack anyway: mutation
    ; testing's AN17 of step 7c, equivalent.)
    mov     rdi, [rsp + A_LIST]
    mov     esi, [rsp + A_ITEMS]
    call    httpasm_qpack_encode_bound
    mov     [rsp + A_SECTION], rax
    lea     rdi, [rax + H3_HEAD_ROOM + 16]
    add     rdi, [rsp + A_PENDING]
    mov     eax, [rsp + A_FRONT]
    add     rdi, rax
    cmp     dword [rsp + A_NOBODY], 0
    jne     .sized
    cmp     qword [rsp + A_LOAN], 0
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
    mov     r8d, [rsp + A_FRONT]
    add     r8, rax
    add     r8, [rsp + A_PENDING]
    add     r8, H3_HEAD_ROOM                ; the section's place: after the promises' room and the heads'
    mov     r9, [rsp + A_SECTION]
    call    httpasm_qpack_encode            ; (the bound's room, the static table: it neither falls short nor refuses)
    mov     [rsp + A_SECTION], rax
    lea     rdi, [rsp + A_HEAD]
    mov     esi, 16
    mov     edx, HTTPASM_H3_FRAME_HEADERS
    mov     rcx, rax
    call    httpasm_h3_write_head           ; (2 to 9 octets)
    mov     r15d, [rsp + A_FRONT]
    add     r15, [rsp + A_BLOCK]
    add     r15, [rsp + A_PENDING]
    add     r15, H3_HEAD_ROOM
    sub     r15, rax                        ; the write's start: the head just before the section
    mov     rdi, r15
    lea     rsi, [rsp + A_HEAD]
    mov     rcx, rax
    mov     rbp, rax
    rep     movsb
    add     rbp, [rsp + A_SECTION]          ; the octets to write so far
    ; (M4 step 8b) Before the HEADERS: a push stream's type and push ID (RFC 9114 6.2.2: the stream's first octets),
    ; or the request stream's PUSH_PROMISE frames not written yet - the write's start moving back over them.
    test    dword [rsp + A_MODE], H3A_TRAILERS
    jnz     .write                          ; (the stream's first octets went with the head, and no promise comes behind that)
    test    dword [r14 + h3stream.flags], H3Q_PUSHED
    jnz     .push_head
    mov     rcx, [rsp + A_PENDING]
    test    rcx, rcx
    jz      .heads_done
    sub     r15, rcx
    add     rbp, rcx
    mov     rdi, r15
    mov     rsi, [r14 + h3stream.promising]
    add     rsi, h3chunk_size
    rep     movsb
    jmp     .heads_done
.push_head:
    mov     rdi, [r14 + h3stream.push_id]
    call    httpasm_quic_varint_size        ; (1, 2, 4 or 8: push IDs stay far below 2^62)
    lea     rcx, [rax + 1]
    sub     r15, rcx
    add     rbp, rcx
    mov     byte [r15], HTTPASM_H3_STREAM_PUSH
    lea     rdi, [r15 + 1]
    mov     esi, 8
    mov     rdx, [r14 + h3stream.push_id]
    call    httpasm_quic_varint_write       ; (room for any varint: it cannot refuse)
.heads_done:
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
    cmp     qword [rsp + A_LOAN], 0
    jne     .write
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
    xor     r8d, r8d
    test    dword [rsp + A_MODE], H3A_HEAD
    jnz     .goes_on
    cmp     qword [rsp + A_LOAN], 0         ; (a loan has content: such an answer always has DATA)
    sete    r8b                             ; the FIN
.goes_on:
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .refused
    mov     rax, [rsp + A_LOAN]
    test    rax, rax
    jnz     .lent
.block_written:
    mov     rax, [rsp + A_BLOCK]
    mov     [r14 + h3stream.answer], rax
    ; (M4 step 8b) The PUSH_PROMISE frames it carried are in the block now: their chunk goes (the pushes stay tied to
    ; the stream until the block is acknowledged whole, h3_settle).
    mov     rdi, [r14 + h3stream.promising]
    mov     qword [r14 + h3stream.promising], 0
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    jmp     .written
.lent:
    ; The content behind it, from where it lies.
    mov     [r14 + h3stream.loan], rax
    call    h3_loan_write
    jmp     .block_written
.refused:
    ; (M4 step 8c) The core refuses a write on a connection closing or closed - and, the connection open, when every
    ; segment of the stream is in use (config.segments: writes not acknowledged yet, the 100 Continue's or a
    ; PUSH_PROMISE chunk's; a request stream makes three writes at most, so only under three segments. A lent answer's
    ; content is one more, which h3_loan_write has wait in the same way). Until 8c both
    ; were read as the closing connection's: the answer was lost, its side marked done, the client never answered.
    ; Now an open connection's answer waits whole for the stream's next acknowledgment, which writes it
    ; (h3_answer_flush) - as the PUSH_PROMISE and CANCEL_PUSH chunks wait - the PUSH_PROMISE frames it carries with it.
    mov     rdi, [r13 + qconn.quic]
    call    httpasm_quic_state              ; (rbp and r15, the write's length and start, kept: callee-saved)
    cmp     eax, HTTPASM_QUIC_STATE_CLOSING
    jae     .closing
    mov     rax, [rsp + A_BLOCK]
    mov     [r14 + h3stream.answer], rax
    mov     [r14 + h3stream.answer_start], r15
    mov     [r14 + h3stream.answer_length], rbp
    or      dword [r14 + h3stream.flags], H3Q_ANSWER_WAITING
    mov     rax, [rsp + A_LOAN]
    test    rax, rax
    jz      .waits_whole
    mov     [r14 + h3stream.loan], rax
    or      dword [r14 + h3stream.flags], H3Q_LOAN_BEHIND
.waits_whole:
    mov     rdi, [r14 + h3stream.promising]
    mov     qword [r14 + h3stream.promising], 0
    call    free wrt ..plt                  ; (its frames are in the block now; free(NULL) does nothing)
    jmp     .written
.closing:
    ; (A closing connection's - a side the peer stopped was marked done by h3_request_stopped first, and detached when
    ; its answer was owed - and a closing connection's stop skips it, its end freeing the stream either way: leaving our
    ; side unmarked here changes nothing, mutation testing's AN20 of step 7c, equivalent. Kept waiting instead, as a
    ; full stream's answer, it would change nothing either: no acknowledgment comes on a closing connection, and its end
    ; frees the stream and the block - mutation testing's W2 of step 8c, equivalent.)
    mov     rdi, [rsp + A_BLOCK]
    call    free wrt ..plt
    mov     rdi, [rsp + A_LOAN]
    mov     rsi, [r13 + qconn.worker]
    call    ha_loan_over                    ; what was lent is read by nobody (0: nothing was)
    or      dword [r14 + h3stream.flags], H3Q_DONE_SENDING
    ; (M4 step 8b) The pushes promised on it go with it, cancelled (each push stream's .parent cleared too, so none names
    ; this stream once it is freed).
    test    dword [r14 + h3stream.flags], H3Q_PROMISED
    jz      .written
    call    h3_promises_dropped
.written:
    test    dword [rsp + A_MODE], H3A_TRAILERS
    jnz     .more
    or      dword [r14 + h3stream.flags], H3Q_ANSWERED
    ; From here on its client is waited for to take it: so many octets, in the time that what it takes on the whole connection from now on is worth (ha_h3_expire).
    mov     rcx, [r13 + qconn.worker]
    mov     rcx, [rcx + worker.quic]
    mov     rax, [rcx + quicw.clients]
    mov     [r14 + h3stream.since], rax
    mov     rdx, [rcx + quicw.now]
    sub     rdx, rax
    mov     [r14 + h3stream.shut_held], rdx
    mov     rax, [r12 + h3conn.taken]
    mov     [r14 + h3stream.counted], rax
    xor     eax, eax
    cmp     qword [rsp + A_LOAN], 0
    cmovne  rax, [rsp + A_LENGTH]           ; (what was lent goes behind the block; of a copy the block has all)
    add     rax, rbp
    add     rax, [r14 + h3stream.sent]
    mov     [r14 + h3stream.length], rax
    test    dword [r14 + h3stream.flags], H3Q_FIN_RECEIVED
    jnz     .pend
    mov     edx, HTTPASM_H3_NO_ERROR
    call    h3_stop_reading
    jmp     .pend
.more:
    mov     rsi, rbp
    call    h3_owes
.pend:
    test    dword [rsp + A_MODE], H3A_HEAD
    jz      .pended
    or      dword [r14 + h3stream.flags], H3Q_PARTS
    inc     dword [r12 + h3conn.parts]
    cmp     qword [r14 + h3stream.answer], 0
    je      .pended                         ; (the connection closes: nothing was written)
    test    dword [r14 + h3stream.flags], H3Q_ANSWER_WAITING
    jnz     .head_waits
    mov     rsi, rbp
    call    h3_head_written
    jmp     .pended
.head_waits:
    or      dword [r14 + h3stream.flags], H3Q_HEAD_WAITS
.pended:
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
; h3_answer_flush: (M4 step 8c) an answer that waits for a segment (H3Q_ANSWER_WAITING: h3_answer found every segment of
; the stream in use - the 100 Continue's and a PUSH_PROMISE chunk's writes not acknowledged, config.segments under
; three) written now, with the FIN: the stream's acknowledgments call it, one of which freed a segment. Its block stays
; .answer, freed when its FIN is acknowledged as any answer's. Refused again, it waits for the next acknowledgment: a
; closing connection sends nothing more and none comes - its end frees the stream and the block (as h3_answer leaves
; a closing connection's answer to it: mutation testing's AN20 of step 7c).
;   Lent content is a write behind the block's (H3Q_LOAN_BEHIND), which has no FIN then, and waits for a segment in the same way (h3_loan_write). Nor has the head of an answer in parts one (H3Q_HEAD_WAITS).
;   In: r12 = the state, r13 = the connection, r14 = the stream (H3Q_ANSWER_WAITING). Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_answer_flush:
    sub     rsp, 8
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     rdx, [r14 + h3stream.answer_start]
    mov     rcx, [r14 + h3stream.answer_length]
    xor     r8d, r8d
    test    dword [r14 + h3stream.flags], H3Q_LOAN_BEHIND | H3Q_HEAD_WAITS
    setz    r8b                             ; the FIN
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .out                            ; still no segment free: the next acknowledgment tries again
    and     dword [r14 + h3stream.flags], ~H3Q_ANSWER_WAITING
    mov     rdi, r13
    call    ha_qd_pend
    test    dword [r14 + h3stream.flags], H3Q_LOAN_BEHIND
    jnz     .loan
    test    dword [r14 + h3stream.flags], H3Q_HEAD_WAITS
    jz      .out
    and     dword [r14 + h3stream.flags], ~H3Q_HEAD_WAITS
    mov     rsi, [r14 + h3stream.answer_length]
    call    h3_head_written
    jmp     .out
.loan:
    call    h3_loan_write
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; h3_loan_write: an answer's block is written, and its lent content goes behind it, with the FIN: now, or once an acknowledgment frees a segment for it
; (h3_answer_flush).
;   In: r12 = the state, r13 = the connection, r14 = the stream (.loan set). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_loan_write:
    mov     rax, [r14 + h3stream.loan]
    mov     rcx, [rax + loan.body]
    mov     rdx, [rax + loan.left]
    mov     [r14 + h3stream.answer_start], rcx
    mov     [r14 + h3stream.answer_length], rdx
    and     dword [r14 + h3stream.flags], ~H3Q_LOAN_BEHIND
    or      dword [r14 + h3stream.flags], H3Q_ANSWER_WAITING
    jmp     h3_answer_flush                 ; (a tail call)

; -----------------------------------------------------------------------------
; ha_h3_respond: an HTTP/3 exchange answered on the worker's thread (inside its handler: httpasm_exchange_respond's
; EK_H3, which refused a 2xx to CONNECT before) - h3_answer on the exchange's stream.
;   In: rdi = the exchange (EK_H3), esi = the status, rdx = the fields, ecx = their count, r8 = the body, r9 = its
;   length, r10 = its loan, or 0. Out: eax as h3_answer's (nothing sent unless 0: the caller may answer again). Keeps rbx, rbp, r12-r15.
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
    mov     [rsp + 8], r10                  ; its loan: the 8th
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
;   In: rdi = the exchange, esi = the status, rdx = the fields, ecx = their count, r8 = the body, r9 = its length, r10 = its loan, or 0: then it
;   is copied. Out: eax = 0, or -(HTTPASM_ERROR_RULE + ...) or -ENOMEM (nothing posted). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
PO_EXCHANGE equ 0
PO_STATUS   equ 8
PO_FIELDS   equ 16
PO_COUNT    equ 24
PO_BODY     equ 32
PO_LENGTH   equ 40
PO_COPIED   equ 48      ; how much of the body is copied: all of it, or nothing where it is not sent, or lent
PO_LOAN     equ 56      ; its loan, or 0
PO_FRAME    equ 64      ; one push and 64: rsp aligned for the calls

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
    mov     [rsp + PO_LOAN], r10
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
    ; A HEAD's answer, a 204 and a 304 send no body, and it may be NULL, or shorter than its length (httpasm.h; exchange.asm's
    ; RESPOND_BODY for the other versions). Until 2026-12-28 it was copied here all the same: a HEAD answered with GET's
    ; length and no octets, from another thread or a ring, ended the process.
    mov     rax, [rsp + PO_EXCHANGE]
    mov     rax, [rax + exchange.request]
    mov     rdi, [rsp + PO_LENGTH]
    xor     ecx, ecx
    cmp     word [rax + httpasm_request.method_id], HTTPASM_METHOD_HEAD
    cmove   rdi, rcx
    cmp     dword [rsp + PO_STATUS], 204
    cmove   rdi, rcx
    cmp     dword [rsp + PO_STATUS], 304
    cmove   rdi, rcx
    cmp     [rsp + PO_LOAN], rcx
    cmovne  rdi, rcx
    mov     [rsp + PO_COPIED], rdi
    ; One block: the completion, the records, their strings, the body (when it is sent).
    mov     eax, [rsp + PO_COUNT]
    shl     rax, 5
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
    mov     [rbx + completion.lent], rax
    mov     rax, [rsp + PO_LOAN]
    mov     [rbx + completion.loan], rax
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
    mov     [rbx + completion.body_length], rcx     ; declared: HEAD's content-length too
    mov     rcx, [rsp + PO_COPIED]
    mov     rdi, r8
    mov     rsi, [rsp + PO_BODY]
    COPY_OCTETS
    ; Posted as every answer is (exchange.asm says why no wake is lost).
    mov     rcx, [rsp + PO_EXCHANGE]
    NO_MORE_EVENTS rcx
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
; stream (h3_answer) - or, status 0, httpasm_exchange_refuse's refusal: our side reset with H3_REQUEST_REJECTED, (M4
; step 8b) or a promised exchange's push cancelled (h3_push_cancel) - unless the stream was detached meanwhile (reset,
; stopped, the push cancelled, the connection gone): then the answer is dropped and the stream freed. An answer that
; cannot go (no memory, a field section past the peer's limit) is replaced by 500, and that, failing too, by the
; stream's reset (h3_error_response). What was lent to an answer that does not go is over. A zombie connection whose last owed answer this was is freed.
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
    sub     rsp, 24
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
    ; (2027-01-01) The program had the request for as long as it liked, and the core may have heard no time since it came. If the answer finds its stream's window shut, it waits from now on.
    mov     rdi, [r13 + qconn.quic]
    mov     rax, [rbx + worker.quic]
    mov     rsi, [rax + quicw.now]
    call    ha_quic_clock
    mov     r12, [r13 + qconn.app]
    mov     dword [r14 + h3stream.exchange + exchange.state], X_RESPONDED
    cmp     dword [r15 + completion.status], 0
    je      .refuse
    mov     rax, [r15 + completion.body_length]
    mov     [rsp], rax                      ; h3_answer's 7th argument
    mov     rax, [r15 + completion.loan]
    mov     [rsp + 8], rax                  ; the 8th
    mov     edx, [r15 + completion.status]
    mov     rcx, [r15 + completion.fields]
    mov     r8d, [r15 + completion.field_count]
    mov     r9, [r15 + completion.body]
    call    h3_answer
    test    eax, eax
    jz      .settle
    call    .loan_over
    mov     esi, 500
    call    h3_error_response
    jmp     .settle
.refuse:
    test    dword [r14 + h3stream.flags], H3Q_PUSHED
    jnz     .cancel_push
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     edx, HTTPASM_H3_REQUEST_REJECTED
    call    httpasm_quic_stream_reset
    or      dword [r14 + h3stream.flags], H3Q_ANSWERED | H3Q_DONE_SENDING
    mov     rdi, r13
    call    ha_qd_pend
    ; (M4 step 8b) The pushes promised on it go with the reset side, cancelled.
    test    dword [r14 + h3stream.flags], H3Q_PROMISED
    jz      .settle
    call    h3_promises_dropped
    jmp     .settle
.cancel_push:
    ; (M4 step 8b) A promised exchange refused: the promise will not be kept - CANCEL_PUSH, our side of its push stream
    ; reset with H3_REQUEST_CANCELLED (REQUEST_REJECTED's "send it again" means nothing for a request the client never
    ; sent). h3_push_cancel settles it: freed, as its answer is owed no more.
    or      dword [r14 + h3stream.flags], H3Q_ANSWERED
    mov     rdi, r14
    call    h3_push_cancel
    jmp     .out
.settle:
    mov     rdi, r14
    call    h3_settle
    jmp     .out
.drop:
    mov     rdi, r14                        ; detached: on no list
    call    h3_free
.zombie:
    call    .loan_over
    test    dword [r13 + qconn.flags], QF_ZOMBIE
    jz      .out
    cmp     dword [r13 + qconn.deferred], 0
    jne     .out
    mov     rdi, r13
    call    ha_qd_release
.out:
    add     rsp, 24
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    ret
.loan_over:                                 ; (a local routine: what was lent to the answer, which does not go)
    mov     rdi, [r15 + completion.loan]
    mov     rsi, rbx
    jmp     ha_loan_over                    ; (a tail call; 0: nothing)
.end:

; =============================================================================
; (2027-01-02) An answer in parts (httpasm_exchange_part; parts.asm has the program's side)
; =============================================================================

; -----------------------------------------------------------------------------
; ha_h3_part: a part of a deferred stream's answer (httpasm_exchange_part, _abort), posted by another thread, came to the connection's worker: ha_h3_completion's for parts. The first one brings the head, which is written by
; itself, unless it is the last as well and has no trailers: that is an answer like any other. Every other one, and what the first has beside its head, goes behind what waits already (h3_parts_go).
;   A head that cannot go (no memory, a field section past the peer's limit) is replaced by 500 where the answer ends with it. Else the program still makes the rest: the stream is reset, and it hears that nobody is there.
;   In: rbx = the worker, rdi = the part (EK_H3, .part not 0), which is this function's. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
HP3_LENGTH  equ 0       ; h3_answer's 7th argument, the content's length,
HP3_LOAN    equ 8       ; and its 8th
HP3_FRAME   equ 16      ; five pushes and 16: rsp aligned for the calls
global ha_h3_part:function hidden (ha_h3_part.end - ha_h3_part)
align 16
ha_h3_part:
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, HP3_FRAME
    mov     r15, rdi
    mov     r13, [r15 + completion.conn]
    mov     r14, [r15 + completion.stream]
    mov     ebp, [r15 + completion.part]
    test    ebp, HTTPASM_PART_END
    jz      .goes_on
    dec     dword [r13 + qconn.deferred]    ; the program's last word on it
    and     dword [r14 + h3stream.flags], ~H3Q_DEFERRED
    mov     dword [r14 + h3stream.exchange + exchange.state], X_RESPONDED
.goes_on:
    test    dword [r14 + h3stream.flags], H3Q_CANCELLED
    jnz     .nobody
    test    dword [r13 + qconn.flags], QF_ZOMBIE | QF_ENDED
    jnz     .ended                          ; (ha_h3_completion says when)
    mov     rdi, [r13 + qconn.quic]         ; (and why the core has to hear the time)
    mov     rax, [rbx + worker.quic]
    mov     rsi, [rax + quicw.now]
    call    ha_quic_clock
    mov     r12, [r13 + qconn.app]
    bt      ebp, HP_ABORT_BIT
    jc      .breaks_off
    test    ebp, HTTPASM_PART_BEGIN
    jz      .behind
    mov     rax, [r15 + xpart.declared]
    mov     [rsp + HP3_LENGTH], rax
    mov     edx, [r15 + completion.status]
    mov     rcx, [r15 + completion.fields]
    mov     r8d, [r15 + completion.field_count]
    mov     rax, [r14 + h3stream.exchange + exchange.flow]
    test    dword [rax + xflow.flags], XF_NO_CONTENT
    jnz     .whole                          ; its client has all of it with the head, whatever its program still gives
    test    ebp, HTTPASM_PART_END
    jz      .head
    cmp     dword [r15 + xpart.trailer_count], 0
    jne     .head
.whole:
    ; All of it in one. (Its length is its content's, or what a HEAD's GET would have.)
    mov     rax, [r15 + completion.loan]
    mov     [rsp + HP3_LOAN], rax
    mov     r9, [r15 + completion.body]
    call    h3_answer
    test    eax, eax
    jnz     .no_head
    mov     rdi, r15
    call    free wrt ..plt
.settle:
    mov     rdi, r14
    call    h3_settle
    jmp     .out
.head:
    or      edx, H3A_HEAD
    mov     qword [rsp + HP3_LOAN], 0
    call    h3_answer
    test    eax, eax
    jnz     .no_head
    mov     rax, [r15 + completion.body_length]
    or      rax, [r15 + completion.loan]
    jnz     .waits
    test    ebp, HTTPASM_PART_END
    jnz     .waits
    mov     rdi, r15                        ; it brought nothing else
    call    free wrt ..plt
    jmp     .out
.behind:
    test    dword [r14 + h3stream.flags], H3Q_PARTS
    jnz     .waits
    ; (Its client has had all of it with the head. Now that the program has ended it as well the stream may go.)
    mov     rdi, r15
    mov     rsi, rbx
    call    ha_part_dropped
    jmp     .settle
.waits:
    mov     rcx, [r14 + h3stream.exchange + exchange.flow]
    mov     qword [r15 + completion.next], 0
    mov     rdx, [rcx + xflow.last]
    mov     [rcx + xflow.last], r15
    test    rdx, rdx
    jz      .the_first
    mov     [rdx + completion.next], r15
    jmp     .go
.the_first:
    mov     [rcx + xflow.first], r15
.go:
    call    h3_parts_go
.out:
    add     rsp, HP3_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    ret
.no_head:
    mov     rdi, r15
    mov     rsi, rbx
    call    ha_part_dropped
    mov     esi, HTTPASM_H3_INTERNAL_ERROR
    test    ebp, HTTPASM_PART_END
    jz      .reset
    mov     esi, 500
    call    h3_error_response
    jmp     .settle
.breaks_off:
    ; What waits does not leave any more. (The word itself lies in the flow, and goes with the stream.)
    mov     rsi, [r15 + completion.body_length]
    test    dword [r14 + h3stream.flags], H3Q_PUSHED
    jz      .reset
    test    dword [r14 + h3stream.flags], H3Q_ANSWERED
    jnz     .reset
    ; (RFC9114-7.2.3-3) A push stream that carried nothing yet names no push to the client: CANCEL_PUSH does.
    or      dword [r14 + h3stream.flags], H3Q_ANSWERED
    mov     rdi, r14
    call    h3_push_cancel
    jmp     .out
.reset:                                     ; rsi = the code
    or      dword [r14 + h3stream.flags], H3Q_ANSWERED
    mov     rdx, rsi
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    call    httpasm_quic_stream_reset
    mov     rdi, r13
    call    ha_qd_pend
    call    h3_request_stopped              ; (it is freed, or detached until the program's last word)
    jmp     .out
.nobody:
    ; Detached: what the part brings goes nowhere, and with the last one the stream goes as well.
    mov     rdi, r15
    mov     rsi, rbx
    call    ha_part_dropped
    test    ebp, HTTPASM_PART_END
    jz      .out
    mov     rdi, r14
    call    h3_free
    test    dword [r13 + qconn.flags], QF_ZOMBIE
    jz      .out
    cmp     dword [r13 + qconn.deferred], 0
    jne     .out
    mov     rdi, r13
    call    ha_qd_release
    jmp     .out
.ended:
    ; The core ended the connection in this very turn, and its end, which is still to come in it, finds the stream on the list (ha_h3_end).
    mov     rdi, r15
    mov     rsi, rbx
    call    ha_part_dropped
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; h3_parts_go: the parts that wait of a stream's answer are written to it, as far as the core takes them: each one a DATA frame, and behind the last one the FIN, or the trailers with it.
;   A part's content stays in the block that it came in, whose room in front of it has the frame's head: one write. Lent content is a write of its own behind that head. Small ones share a block, where there is no room for a
; write each, or soon will not be (struc h3small). What is written stays until the client has it (h3_parts_acked); then there is room for the next ones, too.
;   In: rbx = the worker, r12 = the state, r13 = the connection, r14 = the stream (H3Q_PARTS). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers. The stream stays, whatever happens, but for trailers that cannot go:
; those reset it, and it may be gone then.
; -----------------------------------------------------------------------------
PG_HEAD     equ 0       ; a DATA frame's head, made here first (16)
PG_SIZE     equ 16      ; the octets of the part's content, or 0
PG_OWN      equ 24      ; 1: the core reads them from the part's own block, or from where they were lent
PG_FRAME    equ 40      ; two pushes and 40: rsp aligned for the calls
align 16
h3_parts_go:
    push    rbp
    push    r15
    sub     rsp, PG_FRAME
.part:
    test    dword [r14 + h3stream.flags], H3Q_ANSWER_WAITING
    jnz     .out                            ; its head waits for a segment, and all that is behind it
    mov     rax, [r14 + h3stream.exchange + exchange.flow]
    mov     r15, [rax + xflow.first]
    test    r15, r15
    jz      .out
    ; ebp: 1 where the stream ends with this part's content.
    xor     ebp, ebp
    mov     [rsp + PG_OWN], rbp
    mov     [rsp + PG_SIZE], rbp
    test    dword [r15 + completion.part], HTTPASM_PART_END
    jz      .end_known
    cmp     dword [r15 + completion.lent], 0
    jne     .ends_alone                     ; the last word itself, in the flow: nothing comes with it
    cmp     dword [r15 + xpart.trailer_count], ebp
    sete    bpl
.end_known:
    mov     rax, [r15 + completion.loan]
    mov     rcx, [r15 + completion.body_length]
    test    rax, rax
    jz      .sized
    mov     rcx, [rax + loan.left]
.sized:
    test    rcx, rcx
    jz      .ends                           ; (trailers alone)
    mov     [rsp + PG_SIZE], rcx
    cmp     dword [r15 + completion.close], P3_LENT
    je      .lent
    lea     rdi, [rsp + PG_HEAD]
    mov     esi, 16
    xor     edx, edx                        ; HTTPASM_H3_FRAME_DATA
    call    httpasm_h3_write_head           ; (2 to 9 octets)
    cmp     qword [r15 + completion.loan], 0
    jne     .own
    call    .shared                         ; rdi = the block that it shares, or 0
    test    rdi, rdi
    jz      .own

    ; Behind what is in there. (Where its last octets are the last that were written to the stream this is no write more, and always taken.)
    mov     rcx, [rdi + h3small.posted + completion.length]
    cmp     rcx, [r14 + h3stream.sent]
    je      .room
    push    rax
    push    rdi                             ; (two pushes: aligned still)
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    call    ha_quic_unsent
    pop     rdi
    pop     rax
    test    edx, edx
    jz      .out                            ; (looked at before anything is copied for nothing)
.room:
    mov     rdx, [rdi + h3small.at]
    movdqu  xmm0, [rsp + PG_HEAD]           ; (the block has 16 octets more than it says)
    movdqu  [rdx], xmm0
    lea     r8, [rdx + rax]
    add     rax, [rsp + PG_SIZE]            ; the octets to write
    mov     r9, rdi
    mov     rdi, r8
    mov     rsi, [r15 + completion.body]
    mov     rcx, [rsp + PG_SIZE]
    rep     movsb
    mov     rcx, rax
    push    r9
    push    rax
    call    .write                          ; rdx = where, rcx = how many
    pop     rcx
    pop     rdi
    test    eax, eax
    jnz     .out                            ; (the connection closes: its end frees them all)
    add     [rdi + h3small.at], rcx
    mov     rax, [r14 + h3stream.sent]
    mov     [rdi + h3small.posted + completion.length], rax
    jmp     .given

.own:
    mov     qword [rsp + PG_OWN], 1
    mov     rdi, [r15 + completion.body]
    sub     rdi, rax                        ; (PT_DATA octets of room are there)
    mov     rdx, rdi
    lea     rsi, [rsp + PG_HEAD]
    mov     rcx, rax
    rep     movsb
    mov     rcx, rax
    cmp     qword [r15 + completion.loan], 0
    jne     .head_alone
    add     rcx, [rsp + PG_SIZE]
    call    .write
    test    eax, eax
    jnz     .out                            ; no segment is free: the next acknowledgment goes on
    jmp     .given
.head_alone:
    push    rbp
    push    rbp
    xor     ebp, ebp                        ; (no FIN with it)
    call    .write
    pop     rbp
    pop     rbp
    test    eax, eax
    jnz     .out
    mov     dword [r15 + completion.close], P3_LENT
.lent:
    mov     qword [rsp + PG_OWN], 1
    mov     rax, [r15 + completion.loan]
    mov     rdx, [rax + loan.body]
    mov     rcx, [rax + loan.left]
    call    .write
    test    eax, eax
    jnz     .out
.given:
    mov     rax, [r14 + h3stream.exchange + exchange.flow]
    mov     rcx, [rsp + PG_SIZE]
    add     [rax + xflow.applied], rcx
.ends:
    ; The part leaves the queue; its block stays while the core reads from it.
    mov     rcx, [r14 + h3stream.exchange + exchange.flow]
    mov     rax, [r15 + completion.next]
    mov     [rcx + xflow.first], rax
    test    rax, rax
    jnz     .unlisted
    mov     [rcx + xflow.last], rax
.unlisted:
    test    ebp, ebp
    jnz     .kept                           ; the FIN went with it
    test    dword [r15 + completion.part], HTTPASM_PART_END
    jz      .kept
    mov     edx, H3A_TRAILERS
    mov     rcx, [r15 + xpart.trailers]
    mov     r8d, [r15 + xpart.trailer_count]
    sub     rsp, 16                         ; two arguments: aligned still
    xor     eax, eax
    mov     [rsp], rax
    mov     [rsp + 8], rax
    call    h3_answer
    add     rsp, 16
    mov     ebp, eax
.kept:
    mov     rdi, r15
    cmp     qword [rsp + PG_OWN], 0
    je      .dropped
    call    h3_keep
    jmp     .block_over
.dropped:
    mov     rsi, rbx
    call    ha_part_dropped
.block_over:
    test    ebp, ebp
    jns     .part                           ; (behind the last one there is none)
    ; No memory for the trailers, or more of them than this client takes: it must not take what it has for the whole answer.
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     edx, HTTPASM_H3_INTERNAL_ERROR
    call    httpasm_quic_stream_reset
    mov     rdi, r13
    call    ha_qd_pend
    call    h3_request_stopped
    jmp     .out
.ends_alone:
    ; The FIN by itself: that is no write that the core would have to keep, so only a connection that closes refuses it, and its end frees them all.
    mov     ebp, 1
    xor     edx, edx
    xor     ecx, ecx
    call    .write
    test    eax, eax
    jz      .ends
.out:
    add     rsp, PG_FRAME
    pop     r15
    pop     rbp
    ret

; .write: octets to the stream, and its end behind them where ebp says so. A local call. In: rdx = where they are, rcx = how many. Out: eax = 0, and they count as sent and owed for; or the core did not take them. Clobbers the
; caller-saved registers.
.write:
    push    rcx                             ; (the call's return address and this: aligned)
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     r8d, ebp
    call    httpasm_quic_stream_write
    pop     rcx
    test    eax, eax
    jnz     .refused
    add     [r14 + h3stream.sent], rcx
    push    rcx
    mov     rsi, rcx
    call    h3_owes
    mov     rdi, r13
    call    ha_qd_pend
    pop     rcx
    xor     eax, eax
.refused:
    ret

; .shared: the block in which a copied part goes, where it is small and there is a reason to share one. A local call.
;   In: r15 = the part, [PG_SIZE] = its octets, rax = those of its frame's head. Out: rdi = the block, with room for both, or 0: it stays in its own. Keeps rax.
.shared:
    mov     rcx, [rsp + 8 + PG_SIZE]
    mov     rdi, [r14 + h3stream.small]
    test    rdi, rdi
    jz      .none_yet
    mov     r8, [rdi + h3small.end]
    sub     r8, [rdi + h3small.at]
    lea     rdx, [rcx + rax]
    cmp     rdx, r8
    jbe     .shares
.none_yet:
    cmp     qword [r15 + completion.next], 0
    je      .alone
    cmp     rcx, H3_SMALL_CROWDED
    ja      .by_itself
    jmp     .make
.alone:
    cmp     rcx, H3_SMALL_PART
    ja      .by_itself
    mov     rdi, [r14 + h3stream.written]
    mov     edx, H3_SMALL_BEHIND
.behind:
    test    rdi, rdi
    jz      .shares                         ; (0: few are on their way)
    mov     rdi, [rdi + completion.next]
    dec     edx
    jnz     .behind
.make:
    mov     rdx, [r14 + h3stream.exchange + exchange.flow]
    mov     rdi, [rdx + xflow.posted]       ; (the program may add to it meanwhile)
    sub     rdi, [rdx + xflow.applied]
    add     rdi, H3_SMALL_HEADS
    mov     ecx, H3_SMALL_LEAST
    cmp     rdi, rcx
    cmovb   rdi, rcx
    mov     ecx, H3_SMALL_MOST
    cmp     rdi, rcx
    cmova   rdi, rcx
    times -(H3_SMALL_CROWDED + H3_SMALL_HEADS > H3_SMALL_MOST) db 0     ; (so this part has room in it)
    times -(H3_SMALL_PART + H3_SMALL_HEADS > H3_SMALL_LEAST) db 0
    push    rax
    push    rdi
    sub     rsp, 8                          ; (the return address and these: aligned)
    add     rdi, h3small_size + 16
    call    malloc wrt ..plt
    add     rsp, 8
    pop     rcx
    mov     rdi, rax
    pop     rax
    test    rdi, rdi
    jz      .shares                         ; (0: without memory it stays in its own)
    lea     rdx, [rdi + h3small_size]
    mov     [rdi + h3small.at], rdx
    add     rdx, rcx
    mov     [rdi + h3small.end], rdx
    xor     edx, edx
    mov     [rdi + h3small.posted + completion.length], rdx
    mov     [rdi + h3small.posted + completion.loan], rdx
    mov     [rdi + h3small.posted + completion.lent], rdx
    ; The one before it is full: it stays until the client has all that is in it.
    mov     rdx, [r14 + h3stream.small]
    mov     [r14 + h3stream.small], rdi
    test    rdx, rdx
    jz      .shares
    push    rax
    push    rdi
    mov     rdi, rdx
    call    h3_keep.listed                  ; (a leaf)
    pop     rdi
    pop     rax
.shares:
    ret
.by_itself:
    xor     edi, edi
    ret

; -----------------------------------------------------------------------------
; h3_head_written: the head of an answer in parts was written. Its block is the first of those that stay until the client has what is in them.
;   In: r14 = the stream (.answer the block), rsi = the octets written. A leaf: clobbers rax, rdi, rsi.
; h3_keep: a block was written to the stream, to its last octet so far, and stays until the client has all of that (h3_parts_acked).
;   In: r14 = the stream, rdi = the block (struct completion: .loan, .lent). A leaf: clobbers rax. Keeps rdx, rdi.
; -----------------------------------------------------------------------------
align 16
h3_head_written:
    mov     rdi, [r14 + h3stream.answer]
    xor     eax, eax
    mov     [r14 + h3stream.answer], rax
    mov     [rdi + completion.loan], rax
    mov     [rdi + completion.lent], rax
    add     [r14 + h3stream.sent], rsi
h3_keep:
    mov     rax, [r14 + h3stream.sent]
    mov     [rdi + completion.length], rax
.listed:
    mov     qword [rdi + completion.next], 0
    mov     rax, [r14 + h3stream.written_last]
    mov     [r14 + h3stream.written_last], rdi
    test    rax, rax
    jz      .the_first
    mov     [rax + completion.next], rdi
    ret
.the_first:
    mov     [r14 + h3stream.written], rdi
    ret

; -----------------------------------------------------------------------------
; h3_parts_acked: the client has more of an answer in parts: the blocks that it has all of go, what was lent to them is the program's again, and there is room for more writes.
;   In: rbx = the worker, r12 = the state, r13 = the connection, r14 = the stream (H3Q_PARTS; .acked as it is now). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_parts_acked:
    sub     rsp, 8
.block:
    mov     rdi, [r14 + h3stream.written]
    test    rdi, rdi
    jz      .small
    mov     rax, [r14 + h3stream.acked]
    cmp     [rdi + completion.length], rax
    ja      .small
    mov     rax, [rdi + completion.next]
    mov     [r14 + h3stream.written], rax
    test    rax, rax
    jnz     .unlisted
    mov     [r14 + h3stream.written_last], rax
.unlisted:
    mov     rsi, rbx
    call    ha_part_dropped
    jmp     .block
.small:
    ; The block that small parts share is filled from its front again once the client has all that was in it: so parts that come no faster than the client takes them need one, however many there are.
    mov     rdi, [r14 + h3stream.small]
    test    rdi, rdi
    jz      .go
    mov     rax, [r14 + h3stream.acked]
    cmp     [rdi + h3small.posted + completion.length], rax
    ja      .go
    lea     rax, [rdi + h3small_size]
    mov     [rdi + h3small.at], rax
.go:
    test    dword [r14 + h3stream.flags], H3Q_ANSWER_WAITING
    jz      .parts
    call    h3_answer_flush
.parts:
    add     rsp, 8
    jmp     h3_parts_go                     ; (a tail call)

; -----------------------------------------------------------------------------
; h3_owes: so many octets more of an answer in parts are its client's to take (ha_h3_expire). Where it had all that there was, its time begins now.
;   In: r12 = the state, r13 = the connection, r14 = the stream, rsi = the octets. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_owes:
    mov     rax, [r14 + h3stream.length]
    add     rsi, rax
    mov     [r14 + h3stream.length], rsi
    mov     rcx, [r14 + h3stream.acked]
    cmp     rax, rcx
    jne     .out
    push    rbx                             ; (aligned for the call)
    mov     [r14 + h3stream.shut_acked], rcx
    mov     rax, [r12 + h3conn.taken]
    mov     [r14 + h3stream.counted], rax
    mov     rcx, [r13 + qconn.worker]
    mov     rcx, [rcx + worker.quic]
    mov     rax, [rcx + quicw.clients]
    mov     [r14 + h3stream.since], rax
    mov     rdx, [rcx + quicw.now]
    mov     rbx, rdx
    sub     rbx, rax
    mov     [r14 + h3stream.shut_held], rbx
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    call    ha_quic_shut
    mov     [r14 + h3stream.shut_before], rax
    pop     rbx
.out:
    ret

; -----------------------------------------------------------------------------
; ha_h3_sent: the connection has sent what it may for now (quic_driver.asm, qd_send): how much of each answer in parts has left, for whoever makes it (httpasm_exchange_part's answer, HTTPASM_EVENT_ROOM). What the core has and
; has not sent counts with the heads of its frames: a few octets more wait than do.
;   In: rbx = the worker, r13 = the connection (its HTTP/3 state open). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_h3_sent:function hidden (ha_h3_sent.end - ha_h3_sent)
align 16
ha_h3_sent:
    push    r14
    push    r15
    sub     rsp, 8                          ; two pushes and 8: aligned for the calls
    mov     rax, [r13 + qconn.app]
    mov     r14, [rax + h3conn.streams]
.stream:
    test    r14, r14
    jz      .out
    test    dword [r14 + h3stream.flags], H3Q_PARTS
    jz      .next
    mov     r15, [r14 + h3stream.exchange + exchange.flow]
    mov     rax, [r15 + xflow.applied]
    cmp     rax, [r15 + xflow.left]
    je      .next                           ; all that the core was given has left already
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    call    ha_quic_unsent
    mov     rcx, [r15 + xflow.applied]
    sub     rcx, rax
    mov     rdi, rbx
    mov     rsi, r15
    call    ha_flow_left
.next:
    mov     r14, [r14 + h3stream.next]
    jmp     .stream
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret
.end:

; =============================================================================
; (M4 step 8b) Server push (RFC 9114 4.6): httpasm_exchange_push's HTTP/3 side. A push stream is made on the calling
; thread (h3_push_stream: the promised request built by ha_push_block, held to HTTP/3's request rules), then promised on
; the worker (h3_promise: the next push ID, its push stream opened, its PUSH_PROMISE added to the request stream's
; .promising) - at once in the handler (ha_h3_push), or through a posted completion after a defer (ha_h3_promised). A
; push stream is answered as a request stream is (h3_answer: its type and push ID first). A promise the server will not
; keep is cancelled (h3_push_cancel: CANCEL_PUSH, our side reset); the client ends one with CANCEL_PUSH
; (h3_push_withdrawn), STOP_SENDING (h3_request_stopped) or its GOAWAY (h3_pushes_rejected).
; =============================================================================

; -----------------------------------------------------------------------------
; h3_push_stream: a push stream, made on the calling thread (any: of the worker's it reads only the exchange's request,
; which its caller holds). Its promised request is ha_push_block's block (exchange.asm: HTTP/2's push builds its own
; with the same text), kept as the stream's .fields (.head_count records) and held to HTTP/3's request rules
; (httpasm_h3_request: a promise is a request a client could have sent - RFC 9114 4.6, RFC9114-4.6-9#1's authority
; among them), then push's own: GET or HEAD (safe and cacheable, RFC9114-4.6-7), no Content-Length and no Expect:
; 100-continue (each announces content, and a promised request has none, RFC 9114 4.6). One calloc'd h3stream; its
; exchange set up as h3_dispatch's (no body, no trailers: valid empty pointers); flags H3Q_PUSHED | H3Q_FIN_RECEIVED
; (there is nothing to read: the stream is ours, one-way) | H3Q_DISPATCHED. It has no stream, no push ID and no place on
; the connection's list until h3_promise.
;   In: rdi = the exchange pushed on (its connection; its request's authority and scheme, when the promised request
;   names none), rsi = the promised httpasm_request. Out: rax = the stream, or 0 (refused, or no memory: nothing kept).
;   Clobbers every caller-saved register; keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
h3_push_stream:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     rbx, rdi                        ; the exchange pushed on
    call    ha_push_block                   ; (rdi, rsi as given)
    test    rax, rax
    jz      .out                            ; refused, or no memory: rax = 0, nothing kept
    mov     r12, rax                        ; the block
    mov     r13d, edx                       ; its records
    mov     edi, 1
    mov     esi, h3stream_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_stream
    mov     r14, rax
    ; The rules: the copied records held to a client's request's (httpasm_h3_request writes the view into the stream:
    ; method, target, authority and scheme pointing into the block, the regular fields after the pseudo-fields), a
    ; target's octets by this server's own word on them.
    mov     rdi, r12
    mov     esi, r13d
    lea     rdx, [r14 + h3stream.request]
    mov     rax, [rbx + exchange.conn]      ; (a qconn's)
    mov     rax, [rax + qconn.worker]
    mov     rax, [rax + worker.server]
    mov     ecx, [rax + server.limits + httpasm_h1_limits.flags]
    call    httpasm_h3_request
    test    eax, eax
    jnz     .not_a_request
    movzx   ecx, word [r14 + h3stream.request + httpasm_request.method_id]
    cmp     ecx, HTTPASM_METHOD_GET
    je      .safe
    cmp     ecx, HTTPASM_METHOD_HEAD
    jne     .not_a_request                  ; not safe and cacheable (RFC9114-4.6-7)
.safe:
    ; Content announced - a Content-Length (even 0), or Expect: 100-continue, which waits to send it - is no promise:
    ; a promised request has none (RFC 9114 4.6).
    test    dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH | HTTPASM_REQUEST_EXPECT_CONTINUE
    jnz     .not_a_request
    or      dword [r14 + h3stream.request + httpasm_request.flags], HTTPASM_REQUEST_PUSHED
    mov     [r14 + h3stream.fields], r12    ; (h3_free frees it with the stream)
    mov     [r14 + h3stream.head_count], r13d
    mov     rcx, [rbx + exchange.conn]
    mov     [r14 + h3stream.conn], rcx
    mov     dword [r14 + h3stream.flags], H3Q_PUSHED | H3Q_FIN_RECEIVED | H3Q_DISPATCHED
    ; The addresses of the request that it is promised on: this may be any thread, and only the worker reads the connection's own.
    mov     rax, [rbx + exchange.stream]
    movdqu  xmm0, [rax + h3stream.path]
    movdqu  [r14 + h3stream.path], xmm0
    movdqu  xmm0, [rax + h3stream.path + 16]
    movdqu  [r14 + h3stream.path + 16], xmm0
    movdqu  xmm0, [rax + h3stream.path + 32]
    movdqu  [r14 + h3stream.path + 32], xmm0
    ; Its exchange, as h3_dispatch sets one up (lengths and counts 0: calloc's).
    lea     rdx, [r14 + h3stream.exchange]
    mov     [rdx + exchange.conn], rcx
    mov     [rdx + exchange.stream], r14
    mov     dword [rdx + exchange.kind], EK_H3
    lea     rax, [r14 + h3stream.request]
    mov     [rdx + exchange.request], rax
    lea     rax, [rel h3_empty]             ; no body, no trailers: valid pointers
    mov     [rdx + exchange.body], rax
    mov     [rdx + exchange.trailers], rax
    mov     rax, r14
    jmp     .out
.not_a_request:
    mov     rdi, r14
    call    free wrt ..plt
.no_stream:
    mov     rdi, r12
    call    free wrt ..plt
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; h3_promise: on the worker, promises push stream rsi on request stream rdi: the next push ID (RFC9114-4.6-3#1: 0, 1,
; 2 ...), its push stream opened (httpasm_quic_stream_open: a stream of ours, one-way), its PUSH_PROMISE - the push ID,
; then the promised request's field section from the connection's QPACK encoder (static table alone: the section stands
; by itself, so encoding it changes no state the client must share) - added to the request stream's .promising, which
; its answer carries or a write of its own sends (h3_promise_flush); the push stream joins the connection's list,
; tied to the request stream (.parent, H3Q_PROMISED). Refused - nothing written, no ID taken, no stream opened - when the
; connection failed or stops (our GOAWAY sent: nothing new begins), after the client's GOAWAY (RFC9114-5.2-3#1), before
; the client's MAX_PUSH_ID or past it (RFC9114-7.2.5-5#1: the push ID may not pass it), when the stream promised on is
; a push stream, answered or reset (a PUSH_PROMISE goes before the stream's FIN), stopped by the client or detached,
; when HA_H3_PUSHES push streams are in progress, when the promised request's field section passes the client's
; SETTINGS_MAX_FIELD_SECTION_SIZE (RFC9114-4.2.2-2's SHOULD NOT: counted as an answer's is, each field's name, value and
; 32), when no stream can open (the client's unidirectional streams, or config.streams, all in use), or without memory.
;   In: r12 = the state, r13 = the connection, rdi = the request stream promised on, rsi = the push stream (from
;   h3_push_stream). Out: eax = 0 when promised, else 1 (refused: the push stream untouched - the request stream's
;   .promising may have grown, its frames as they were). Clobbers every caller-saved register; keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
PR_BOUND    equ 0       ; the section's bound
PR_SIZE     equ 8       ; the chunk's new room, then the section's octets
PR_HEAD     equ 16      ; the PUSH_PROMISE's head, made here first (24)
PR_FRAME    equ 48      ; three pushes and 48 (8 spare): rsp aligned for the calls

align 16
h3_promise:
    push    r14
    push    r15
    push    rbp
    sub     rsp, PR_FRAME
    mov     r14, rdi                        ; the request stream
    mov     r15, rsi                        ; the push stream
    test    dword [r12 + h3conn.flags], H3C_FAILED | H3C_STOPPING
    jnz     .refused
    cmp     qword [r12 + h3conn.peer_goaway], -1
    jne     .refused                        ; the client's GOAWAY came: no new push (RFC9114-5.2-3#1)
    test    dword [r12 + h3conn.flags], H3C_MAX_PUSH
    jz      .refused                        ; no MAX_PUSH_ID yet: the server cannot push (RFC 9114 4.6)
    mov     rax, [r12 + h3conn.next_push]
    cmp     rax, [r12 + h3conn.max_push]
    ja      .refused                        ; past MAX_PUSH_ID (RFC9114-7.2.5-5#1)
    test    dword [r14 + h3stream.flags], H3Q_PUSHED | H3Q_ANSWERED | H3Q_DONE_SENDING | H3Q_CANCELLED
    jnz     .refused
    cmp     dword [r12 + h3conn.pushes], HA_H3_PUSHES
    jae     .refused
    ; The promised request's field section, as RFC 9114 4.2.2 counts it, within the client's limit.
    mov     rsi, [r15 + h3stream.fields]
    mov     ecx, [r15 + h3stream.head_count]
    xor     eax, eax
.size:
    test    ecx, ecx
    jz      .sized
    mov     edx, [rsi + httpasm_field.name_length]
    add     rax, rdx
    mov     edx, [rsi + httpasm_field.value_length]
    add     rax, rdx
    add     rax, 32
    add     rsi, httpasm_field_size
    dec     ecx
    jmp     .size
.sized:
    cmp     rax, [r12 + h3conn.peer_field_limit]
    ja      .refused
    ; The frame's room in .promising: its head (H3_PROMISE_ROOM at most) and the section's bound - a new chunk, or the
    ; chunk grown (H3_CHUNK_ROOM more, so the next promise seldom grows it again). The room is a chunk's dword: a
    ; section past 2 GiB is refused here (no request of that size is anything but a mistake).
    mov     rdi, [r15 + h3stream.fields]
    mov     esi, [r15 + h3stream.head_count]
    call    httpasm_qpack_encode_bound
    mov     [rsp + PR_BOUND], rax
    add     rax, H3_PROMISE_ROOM            ; what the frame needs at most
    cmp     rax, 0x7FFFFFFF - H3_CHUNK_ROOM
    ja      .refused
    mov     rbp, [r14 + h3stream.promising]
    test    rbp, rbp
    jz      .new_chunk
    mov     ecx, [rbp + h3chunk.capacity]
    sub     ecx, [rbp + h3chunk.length]
    cmp     rax, rcx
    jbe     .room
    mov     ecx, [rbp + h3chunk.length]
    lea     rsi, [rcx + rax + H3_CHUNK_ROOM]
    mov     [rsp + PR_SIZE], rsi
    mov     rdi, rbp
    add     rsi, h3chunk_size
    call    realloc wrt ..plt
    test    rax, rax
    jz      .refused                        ; (the old chunk stays, its frames whole)
    mov     rbp, rax
    mov     [r14 + h3stream.promising], rbp
    mov     rax, [rsp + PR_SIZE]
    mov     [rbp + h3chunk.capacity], eax
    jmp     .room
.new_chunk:
    lea     rsi, [rax + H3_CHUNK_ROOM]
    mov     [rsp + PR_SIZE], rsi
    lea     rdi, [rsi + h3chunk_size]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .refused
    mov     rbp, rax
    mov     [r14 + h3stream.promising], rbp
    mov     qword [rbp + h3chunk.next], 0   ; (a request stream's promise chunks are one at a time: never listed)
    mov     dword [rbp + h3chunk.length], 0
    mov     rax, [rsp + PR_SIZE]
    mov     [rbp + h3chunk.capacity], eax
.room:
    ; The push stream: opened last, once nothing else can fail - so a refusal never leaves a stream opened.
    mov     rdi, [r13 + qconn.quic]
    mov     esi, 1
    call    httpasm_quic_stream_open
    test    rax, rax
    js      .refused                        ; the client's unidirectional streams, or config.streams, all in use
    mov     [r15 + h3stream.id], rax
    ; The section after the head's room; the head made apart (its Length counts the push ID and the section), then
    ; copied to the frame's start and the section moved down to just after it.
    mov     eax, [rbp + h3chunk.length]
    lea     r8, [rbp + h3chunk_size + rax + H3_PROMISE_ROOM]
    mov     rdi, [r12 + h3conn.encoder]
    mov     rsi, [r14 + h3stream.id]
    mov     rdx, [r15 + h3stream.fields]
    mov     ecx, [r15 + h3stream.head_count]
    mov     r9, [rsp + PR_BOUND]
    call    httpasm_qpack_encode            ; (the bound's room, the static table: it neither falls short nor refuses)
    mov     [rsp + PR_SIZE], rax            ; the section's octets
    lea     rdi, [rsp + PR_HEAD]
    mov     esi, 24
    mov     rdx, [r12 + h3conn.next_push]
    mov     rcx, rax
    call    httpasm_h3_write_promise        ; (3 to 17 octets, values below 2^62: it cannot refuse)
    mov     ecx, [rbp + h3chunk.length]
    lea     rdi, [rbp + h3chunk_size + rcx] ; the frame's start
    lea     rsi, [rsp + PR_HEAD]
    mov     rcx, rax
    rep     movsb                           ; the head (rdi now just after it)
    mov     ecx, [rbp + h3chunk.length]
    lea     rsi, [rbp + h3chunk_size + rcx + H3_PROMISE_ROOM]
    mov     rcx, [rsp + PR_SIZE]
    rep     movsb                           ; (forward: the head is at most H3_PROMISE_ROOM, so the copy moves down)
    add     rax, [rsp + PR_SIZE]
    add     [rbp + h3chunk.length], eax
    ; The push stream: its push ID, tied to the request stream (until it settles, or its side ends unfinished), on the
    ; connection's list.
    mov     rax, [r12 + h3conn.next_push]
    mov     [r15 + h3stream.push_id], rax
    inc     rax
    mov     [r12 + h3conn.next_push], rax
    mov     [r15 + h3stream.parent], r14
    or      dword [r14 + h3stream.flags], H3Q_PROMISED
    ; The list is never empty here: the request stream promised on is on it (a detached one - H3Q_CANCELLED - was
    ; refused above), so its first stream always gets a predecessor.
    mov     rcx, [r12 + h3conn.streams]
    mov     [r15 + h3stream.next], rcx
    mov     qword [r15 + h3stream.prev], 0
    mov     [rcx + h3stream.prev], r15
    mov     [r12 + h3conn.streams], r15
    inc     dword [r12 + h3conn.count]
    inc     dword [r12 + h3conn.pushes]
    xor     eax, eax
    jmp     .out
.refused:
    mov     eax, 1
.out:
    add     rsp, PR_FRAME
    pop     rbp
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_promise_flush: a request stream's PUSH_PROMISE frames not written yet (.promising), written as one write - unless
; a chunk written before is not acknowledged yet (.promise_out: one at a time, its acknowledgment writes the next, so
; a request stream keeps three writes at most: 100 Continue, promises, the answer), or the core refuses it (a closing
; connection, or no segment free - config.segments under three, the 100 Continue holding one: an acknowledgment tries
; again). The pushes stay tied to the stream (.parent) until it settles: a written frame is not a delivered one.
;   In: r12 = the state, r13 = the connection, r14 = the request stream (its answer not written: an answer carries the
;   frames itself; .promising set - every caller sees to it: ha_h3_promised after h3_promise added a frame, h3_dispatch
;   and an acknowledgment after testing it). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_promise_flush:
    push    r15
    mov     r15, [r14 + h3stream.promising]
    cmp     qword [r14 + h3stream.promise_out], 0
    jne     .out                            ; one chunk at a time: the next goes when it is acknowledged
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    lea     rdx, [r15 + h3chunk_size]
    mov     ecx, [r15 + h3chunk.length]
    xor     r8d, r8d
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .out                            ; closing, or no segment free: it waits
    ; Its end is an offset on the stream: what was written before it (100 Continue, earlier chunks) and its octets.
    mov     eax, [r15 + h3chunk.length]
    add     rax, [r14 + h3stream.sent]
    mov     [r14 + h3stream.sent], rax
    mov     [r15 + h3chunk.end], rax
    mov     [r14 + h3stream.promise_out], r15
    mov     qword [r14 + h3stream.promising], 0
    mov     rdi, r13
    call    ha_qd_pend
.out:
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_promises_released: a request stream pushes were promised on settles - its answer acknowledged whole, so every
; PUSH_PROMISE on it reached the client -: its push streams are tied to it no more (.parent cleared - nothing names the
; request stream once it is freed, so a later stream at the same address is never taken for it).
;   In: r12 = the state, rdi = the request stream. A leaf: clobbers rax.
; -----------------------------------------------------------------------------
align 16
h3_promises_released:
    mov     rax, [r12 + h3conn.streams]
.next:
    test    rax, rax
    jz      .out
    cmp     [rax + h3stream.parent], rdi
    jne     .skip
    mov     qword [rax + h3stream.parent], 0
.skip:
    mov     rax, [rax + h3stream.next]
    jmp     .next
.out:
    ret

; -----------------------------------------------------------------------------
; h3_promises_dropped: a request stream pushes were promised on ends unfinished - its side reset (a refusal, a failed
; answer), stopped by the client, or its answer refused on a closing connection - before its answer was acknowledged
; whole: a PUSH_PROMISE on it may never reach the client (one not written yet, one written and lost with the reset, one
; in the abandoned answer), and a client that stopped the request wants its pushes no more. The frames not written yet
; are freed, and every push tied to the stream is cancelled (h3_push_cancel: the client may learn its push ID only from
; the CANCEL_PUSH - RFC9114-7.2.3-3 - and tolerates one for an ID no PUSH_PROMISE named, which reordering brings anyway).
;   In: r12 = the state, r13 = the connection, r14 = the request stream (H3Q_PROMISED). Keeps rbx, rbp, r12-r15.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_promises_dropped:
    push    r15
    push    rbx
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    ; (Cleared, the flag spares its later readers a second walk - which would find no frames left and no push tied to
    ; the stream, each .parent cleared as it is cancelled below, and no new push can be tied to a stream whose side
    ; ended: mutation testing's QD3 of step 8c, equivalent.)
    and     dword [r14 + h3stream.flags], ~H3Q_PROMISED     ; (once: every push tied to it is cancelled below)
    mov     rdi, [r14 + h3stream.promising]
    mov     qword [r14 + h3stream.promising], 0
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    mov     r15, [r12 + h3conn.streams]
.next:
    test    r15, r15
    jz      .out
    mov     rbx, [r15 + h3stream.next]      ; read first: the cancel may free the stream (never another)
    cmp     [r15 + h3stream.parent], r14
    jne     .skip
    mov     qword [r15 + h3stream.parent], 0
    mov     rdi, r15
    call    h3_push_cancel
.skip:
    mov     r15, rbx
    jmp     .next
.out:
    add     rsp, 8
    pop     rbx
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_settle_promises: the push streams the handler just run promised (h3conn.promises), each settled as h3_dispatch
; settles the exchange it ran: one the handler answered (X_RESPONDED) needs nothing more - freed now if its side ended
; while the handler held it (h3_settle: a refused write, or its push cancelled); one it deferred, or deferred and had
; answered at once from another thread (X_DEFERRED, X_POSTED), is owed an answer (H3Q_DEFERRED; qconn.deferred, which
; the connection waits on); one left neither is cancelled - the promise will not be kept: CANCEL_PUSH and its stream
; reset (h3_push_cancel, RFC9114-7.2.3-3), its exchange answered for good (X_RESPONDED: a late httpasm_exchange_respond
; on it is refused, as on any exchange whose handler returned).
;   In: r12 = the state, r13 = the connection (h3conn.promises not empty). Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_settle_promises:
    push    r14
    push    r15
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r14, [r12 + h3conn.promises]
    mov     qword [r12 + h3conn.promises], 0    ; taken whole: nothing is added while settling
.next:
    test    r14, r14
    jz      .out
    mov     r15, [r14 + h3stream.promised]  ; the next, read before this one may be freed
    mov     qword [r14 + h3stream.promised], 0
    and     dword [r14 + h3stream.flags], ~H3Q_IN_HANDLER
    mov     eax, [r14 + h3stream.exchange + exchange.state]
    cmp     eax, X_RESPONDED
    je      .answered
    cmp     eax, X_IN_HANDLER
    je      .cancel
    ; X_DEFERRED or X_POSTED (a promised exchange is never pushed on: never X_PUSHING).
    or      dword [r14 + h3stream.flags], H3Q_DEFERRED
    inc     dword [r13 + qconn.deferred]
    jmp     .advance
.cancel:
    ; (h3_push_cancel frees the stream at once - H3Q_IN_HANDLER cleared above, its request read from the start, its
    ; side done by the reset - so nothing reads this state after the store: mutation testing's QT6 of step 8c,
    ; equivalent; kept for the meaning, as h2_settle's.)
    mov     dword [r14 + h3stream.exchange + exchange.state], X_RESPONDED
    mov     rdi, r14
    call    h3_push_cancel
    jmp     .advance
    ; .answered: (a push its handler answered is still sending - the settle frees nothing then, its acknowledgment's
    ; does - unless its side ended inside the handler, which since 8c only a connection closing there brings:
    ; mutation testing's QT5 of step 8c, rare.)
.answered:
    mov     rdi, r14
    call    h3_settle
.advance:
    mov     r14, r15
    jmp     .next
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_push_cancel: the server will not keep a promise (its handler left it unanswered, httpasm_exchange_refuse on it, or
; its request stream's side ended unfinished, h3_promises_dropped): CANCEL_PUSH says so on our control stream
; (RFC9114-7.2.3-3:
; whether or not its push stream carried anything - it carries nothing before the answer, so its reset alone names no
; push) - unless the push stream's side is over already (its answer acknowledged whole; or reset, by an earlier cancel,
; which said so, or by the client's own STOP_SENDING) - then its side ends (h3_push_end).
;   In: r12 = the state, r13 = the connection, rdi = the push stream (on the list). Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers. The push stream may be freed (or detached, its answer owed) when this returns.
; -----------------------------------------------------------------------------
align 16
h3_push_cancel:
    push    r14                             ; one push: rsp aligned for the calls
    mov     r14, rdi
    ; (A push whose side is over is freed or detached at once, so only a handler's list can still hold one - its side
    ; ended inside the handler, which only a connection closing then brings - where the CANCEL_PUSH's write is refused
    ; anyway: dropping this skip changes no run, mutation testing's QC1 of step 8c, equivalent.)
    test    dword [r14 + h3stream.flags], H3Q_DONE_SENDING
    jnz     .ended
    mov     rsi, [r14 + h3stream.push_id]
    call    h3_cancel_push
.ended:
    call    h3_push_end
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_answer_end: a request's answer is given up, for its client does not take it (ha_h3_expire): "When a server abandons a response after partial processing, it SHOULD abort its response stream
; with the error code H3_REQUEST_CANCELLED" (RFC9114-4.1.1-4#2). The same as a push stream's, one body with two names. The stream is freed when this returns: its request was read whole, or its
; reading stopped, before it could be answered.
; h3_push_end: a push stream's side ends unfinished: reset with H3_REQUEST_CANCELLED unless it is over already (the core
; refuses a side reset or acknowledged whole) - the abort RFC9114-7.2.3-2#2 asks of a server for a push the client
; cancelled, and 7.2.3-3's for one the server cancels; it also gives the stream's slot back, the push stream having
; been opened at its promise (a stream that carried nothing yet is reset untyped, which the client tolerates:
; RFC9114-6.2-10) - then as h3_request_stopped: its answer's block freed, detached when another thread owes its answer
; (dropped when it comes), else settled.
;   In: r12 = the state, r13 = the connection, r14 = the stream (on the list). Keeps rbx, rbp, r12-r15. Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_answer_end:
h3_push_end:
    sub     rsp, 8
    test    dword [r14 + h3stream.flags], H3Q_DONE_SENDING
    jnz     .stopped
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     edx, HTTPASM_H3_REQUEST_CANCELLED
    call    httpasm_quic_stream_reset       ; (a closing connection refuses it: nothing more goes anyway)
    mov     rdi, r13
    call    ha_qd_pend
.stopped:
    add     rsp, 8
    jmp     h3_request_stopped              ; (a tail call)

; -----------------------------------------------------------------------------
; h3_push_withdrawn: the client's CANCEL_PUSH for a push ID promised already (h3_control_frame judged it): the push it
; names ends (h3_push_end: our side reset unless over - RFC9114-7.2.3-2#2, #3's choice to abort even a push stream that
; ended, when its answer is not acknowledged whole yet - its answer dropped, or detached when owed). A push no longer on
; the list (done, or detached) needs nothing.
;   In: r12 = the state, r13 = the connection, rsi = the push ID. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_push_withdrawn:
    push    r14                             ; one push: rsp aligned for the calls
    mov     r14, [r12 + h3conn.streams]
.find:
    test    r14, r14
    jz      .out
    test    dword [r14 + h3stream.flags], H3Q_PUSHED
    jz      .next
    cmp     [r14 + h3stream.push_id], rsi
    je      .found
.next:
    mov     r14, [r14 + h3stream.next]
    jmp     .find
.found:
    call    h3_push_end
.out:
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_pushes_rejected: the client's GOAWAY named push ID rsi: every push at or past it is rejected - the client will not
; process it (RFC 9114 5.2) - so each still on the list ends here (h3_push_end; no CANCEL_PUSH: the client said it
; first). Pushes below it go on.
;   In: r12 = the state, r13 = the connection, rsi = the push ID. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_pushes_rejected:
    push    r14
    push    r15
    push    rbx                             ; three pushes: rsp aligned for the calls
    mov     rbx, rsi
    mov     r14, [r12 + h3conn.streams]
.next:
    test    r14, r14
    jz      .out
    mov     r15, [r14 + h3stream.next]      ; read first: the end may free the stream (never another)
    test    dword [r14 + h3stream.flags], H3Q_PUSHED
    jz      .skip
    cmp     [r14 + h3stream.push_id], rbx
    jb      .skip
    call    h3_push_end
.skip:
    mov     r14, r15
    jmp     .next
.out:
    pop     rbx
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; h3_cancel_push: a CANCEL_PUSH for push ID rsi joins our control stream's frames not written yet (.cancelling: a chunk
; made at H3_CANCEL_ROOM, grown by as much), written now unless one written before is not acknowledged yet
; (h3_control_flush: one at a time, so the control stream keeps three writes at most - its opening, CANCEL_PUSH frames,
; the GOAWAY - and the stop's GOAWAY always finds a segment). Without memory the frame is not sent: the client then
; waits for the push until it fetches the resource itself (7.2.3-3 is a SHOULD; the connection goes on).
;   In: r12 = the state, r13 = the connection, rsi = the push ID. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_cancel_push:
    push    r15
    push    rbx
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rsi                        ; the push ID
    mov     r15, [r12 + h3conn.cancelling]
    test    r15, r15
    jnz     .room
    mov     edi, h3chunk_size + H3_CANCEL_ROOM
    call    malloc wrt ..plt
    test    rax, rax
    jz      .out
    mov     r15, rax
    mov     [r12 + h3conn.cancelling], r15
    mov     qword [r15 + h3chunk.next], 0
    mov     dword [r15 + h3chunk.length], 0
    mov     dword [r15 + h3chunk.capacity], H3_CANCEL_ROOM
.room:
    mov     eax, [r15 + h3chunk.capacity]
    sub     eax, [r15 + h3chunk.length]
    cmp     eax, 10
    jae     .write                          ; a CANCEL_PUSH is 10 octets at most
    mov     esi, [r15 + h3chunk.capacity]
    add     esi, H3_CANCEL_ROOM
    mov     [rsp], esi
    mov     rdi, r15
    add     rsi, h3chunk_size
    call    realloc wrt ..plt
    test    rax, rax
    jz      .out                            ; (the old chunk stays, its frames whole)
    mov     r15, rax
    mov     [r12 + h3conn.cancelling], r15
    mov     eax, [rsp]
    mov     [r15 + h3chunk.capacity], eax
.write:
    mov     eax, [r15 + h3chunk.length]
    lea     rdi, [r15 + h3chunk_size + rax]
    mov     esi, 10
    mov     edx, HTTPASM_H3_FRAME_CANCEL_PUSH
    mov     rcx, rbx
    call    httpasm_h3_write_value          ; (3 to 10 octets, a push ID below 2^62: it cannot refuse)
    add     [r15 + h3chunk.length], eax
    call    h3_control_flush
.out:
    add     rsp, 8
    pop     rbx
    pop     r15
    ret

; -----------------------------------------------------------------------------
; h3_control_flush: our control stream's CANCEL_PUSH frames not written yet (.cancelling), written as one write -
; unless a chunk written before is not acknowledged yet (.cancels: one at a time; its acknowledgment writes the next),
; or the core refuses it (a closing connection; or no segment free - config.segments under three - which an
; acknowledgment tries again).
;   In: r12 = the state, r13 = the connection (.cancelling set - every caller sees to it: h3_cancel_push after adding a
;   frame, an acknowledgment after testing it). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_control_flush:
    push    r15                             ; one push: rsp aligned for the calls
    mov     r15, [r12 + h3conn.cancelling]
    cmp     qword [r12 + h3conn.cancels], 0
    jne     .out                            ; one chunk at a time: the next goes when it is acknowledged
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + h3conn.control]
    lea     rdx, [r15 + h3chunk_size]
    mov     ecx, [r15 + h3chunk.length]
    xor     r8d, r8d
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .out                            ; closing, or no segment free: it waits
    ; Its end is an offset on the stream: everything written there before it (the opening, earlier chunks, a GOAWAY)
    ; and its octets.
    mov     eax, [r15 + h3chunk.length]
    add     rax, [r12 + h3conn.control_sent]
    mov     [r12 + h3conn.control_sent], rax
    mov     [r15 + h3chunk.end], rax
    mov     [r12 + h3conn.cancels], r15
    mov     qword [r12 + h3conn.cancelling], 0
    mov     rdi, r13
    call    ha_qd_pend
.out:
    pop     r15
    ret

; -----------------------------------------------------------------------------
; ha_h3_push: httpasm_exchange_push for an HTTP/3 exchange (httpasm.h). The push stream is made on the calling thread
; (h3_push_stream). In the handler (the exchange X_IN_HANDLER: the worker's thread) it is promised at once (h3_promise)
; and joins the handler's promises (h3conn.promises, settled when the handler returns: h3_settle_promises), its
; exchange in the handler too (H3Q_IN_HANDLER: never freed meanwhile). After a defer (X_DEFERRED: any thread) the
; promise is posted as a completion (EK_H3_PROMISE) while the exchange pushed on is held X_PUSHING - an answer or a push
; racing it from another thread fails rather than slip in first (the worker takes completions in posting order: the
; promise goes before any answer posted after it, its stream's own included, so the request stream it names is alive
; when it is taken) - and the promised exchange comes back deferred; the worker then promises it, or detaches it
; (ha_h3_promised). Nothing of the worker's is read off the worker.
;   In: rdi = the exchange (an HTTP/3 stream's; X_IN_HANDLER or X_DEFERRED when called), rsi = the promised
;   httpasm_request. Out: rax = the promised exchange, or 0. Clobbers every caller-saved register; keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
global ha_h3_push:function hidden (ha_h3_push.end - ha_h3_push)
align 16
ha_h3_push:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: rsp aligned for the calls
    mov     r14, rdi                        ; the exchange pushed on
    mov     r15, rsi                        ; the promised request
    mov     rax, [r14 + exchange.stream]
    test    dword [rax + h3stream.flags], H3Q_PUSHED
    jnz     .none                           ; only a client's request pushes (a PUSH_PROMISE goes on a request stream)
    cmp     dword [r14 + exchange.state], X_IN_HANDLER
    je      .now
    ; Any thread: the exchange held while its promise posts.
    mov     eax, X_DEFERRED
    mov     ecx, X_PUSHING
    lock cmpxchg [r14 + exchange.state], ecx
    jnz     .none                           ; answered, or another push posting: nothing
    mov     rdi, r14
    mov     rsi, r15
    call    h3_push_stream
    test    rax, rax
    jz      .release
    mov     rbx, rax                        ; the push stream
    mov     edi, completion_size
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_completion
    mov     r12, rax                        ; the completion
    mov     rcx, [r14 + exchange.stream]
    mov     [rbx + h3stream.parent], rcx    ; its request stream: alive behind the post until the worker takes it
    or      dword [rbx + h3stream.flags], H3Q_DEFERRED
    mov     dword [rbx + h3stream.exchange + exchange.state], X_DEFERRED
    mov     rdx, [r14 + exchange.conn]
    mov     [r12 + completion.conn], rdx
    mov     [r12 + completion.stream], rbx
    mov     dword [r12 + completion.kind], EK_H3_PROMISE
    xor     ecx, ecx                        ; the rest says nothing for a promise
    mov     [r12 + completion.length], rcx
    mov     [r12 + completion.fields], rcx
    mov     [r12 + completion.body], rcx
    mov     [r12 + completion.body_length], rcx
    mov     [r12 + completion.close], ecx
    mov     [r12 + completion.status], ecx
    mov     [r12 + completion.field_count], ecx
    mov     [r12 + completion.lent], ecx
    mov     rdi, [rdx + qconn.worker]
.post:
    mov     rax, [rdi + worker.queue]
    mov     [r12 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r12
    jnz     .post
    call    ha_notify_worker                ; rings only a sleeping worker (rdi = the worker)
    mov     dword [r14 + exchange.state], X_DEFERRED    ; posted: answerable again
    lea     rax, [rbx + h3stream.exchange]
    jmp     .out
.no_completion:
    mov     rdi, rbx
    call    h3_free                         ; (on no list: its promised request goes with it)
.release:
    mov     dword [r14 + exchange.state], X_DEFERRED
.none:
    xor     eax, eax
    jmp     .out
.now:
    ; The worker's thread, in the handler: promised now.
    mov     rdi, r14
    mov     rsi, r15
    call    h3_push_stream
    test    rax, rax
    jz      .none
    mov     rbx, rax
    mov     r13, [r14 + exchange.conn]
    mov     r12, [r13 + qconn.app]
    mov     rdi, [r14 + exchange.stream]
    mov     rsi, rbx
    call    h3_promise
    test    eax, eax
    jnz     .refused
    ; (Held by the handler until it returns: h3_settle frees no stream so marked. It matters only when the push's
    ; side ends inside the handler, which since 8c only a connection closing there brings - mutation testing's QH7
    ; of step 8c, rare; PU7, HTTP/2's twin, whose streams end inside a handler more ways, is caught.)
    or      dword [rbx + h3stream.flags], H3Q_IN_HANDLER
    mov     dword [rbx + h3stream.exchange + exchange.state], X_IN_HANDLER
    mov     rax, [r12 + h3conn.promises]
    mov     [rbx + h3stream.promised], rax
    mov     [r12 + h3conn.promises], rbx
    lea     rax, [rbx + h3stream.exchange]
    jmp     .out
.refused:
    mov     rdi, rbx
    call    h3_free
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_h3_promised: a promise posted from another thread (EK_H3_PROMISE), taken in posting order: before any answer posted
; after it, the promised exchange's own included. That answer is owed from now on (qconn.deferred, which its completion
; counts down, as any deferred answer's: the connection waits for it). The promise is made (h3_promise, then written at
; once unless a promise chunk is in flight: h3_promise_flush) unless the connection is gone or ending - a zombie (its
; HTTP/3 state freed by its end; the stream promised on, owed its own answer, which comes after this promise, detached
; then) or ended this very turn - or h3_promise refuses (the stream promised on stopped or answered meanwhile among its
; reasons); then the push stream is detached (H3Q_CANCELLED): its answer, when it comes, is dropped and frees it
; (ha_h3_completion). At destroy (drain_queues) the connection is always a zombie, so nothing of the worker's is read.
;   In: rdi = the completion (the caller frees it); on the worker, rbx = the worker (unused here). Clobbers the
;   caller-saved registers; keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_h3_promised:function hidden (ha_h3_promised.end - ha_h3_promised)
align 16
ha_h3_promised:
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     r13, [rdi + completion.conn]
    mov     r15, [rdi + completion.stream]  ; the push stream
    inc     dword [r13 + qconn.deferred]    ; its answer is owed from now on
    mov     r14, [r15 + h3stream.parent]    ; the request stream promised on (alive: its answer comes after)
    test    dword [r13 + qconn.flags], QF_ZOMBIE | QF_ENDED
    jnz     .detach
    mov     r12, [r13 + qconn.app]
    mov     rdi, r14
    mov     rsi, r15
    call    h3_promise
    test    eax, eax
    jnz     .detach
    call    h3_promise_flush                ; (r14 the request stream: written now unless a chunk is in flight)
    jmp     .out
.detach:
    mov     qword [r15 + h3stream.parent], 0
    or      dword [r15 + h3stream.flags], H3Q_CANCELLED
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
;   In: rbx = the worker, r12 = the state, r13 = the connection, r15 = the event. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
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
    ; Its type has the time of a request's head to come, whether the connection has a request or not.
    mov     rax, [rbx + worker.quic]
    mov     rax, [rax + quicw.clients]
    mov     [r14 + h3uni.since], rax
    call    h3_looked_at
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
; h3_uni_refuse: one of the peer's unidirectional streams is of no use here, for its type is none of ours, or does not come (ha_h3_expire): its reading is aborted with
; H3_STREAM_CREATION_ERROR (RFC9114-6.2-7#1, #2), and the stream forgotten.
;   In: r12 = the state, r13 = the connection, r14 = the stream, freed when this returns. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
h3_uni_refuse:
    sub     rsp, 8
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3uni.id]
    mov     edx, HTTPASM_H3_STREAM_CREATION_ERROR
    call    httpasm_quic_stream_stop
    mov     rdi, r14
    call    h3_uni_free
    ; (The pend, as h3_fail's: both callers run where the driver pends the connection anyway, in its event path - mutation testing's UT7 of step 7c, equivalent - and under its judge.)
    mov     rdi, r13
    call    ha_qd_pend
    add     rsp, 8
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
    call    h3_uni_refuse
    mov     eax, 1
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
; push ID, never larger than its last (RFC9114-5.2-7#3); MAX_PUSH_ID never falls (RFC9114-7.2.7-6); (M4 step 8b) a
; CANCEL_PUSH names a push ID promised already - at or past the next one it names an ID past MAX_PUSH_ID
; (RFC9114-7.2.3-7) or one no PUSH_PROMISE mentioned (7.2.3-8) -: each breach is H3_ID_ERROR. A GOAWAY rejects every
; push at or past its ID (RFC 9114 5.2: the client will not process them), and no push is promised after it (5.2-3#1,
; h3_promise); a CANCEL_PUSH ends its push (h3_push_withdrawn).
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
    ; CANCEL_PUSH (the reader reports no other frame whole in its header here). A push ID at or past the next one was
    ; never promised: past MAX_PUSH_ID, or not yet (no push ID is promised past MAX_PUSH_ID, so one test judges both).
    cmp     rsi, [r12 + h3conn.next_push]
    jae     .id_error
    jmp     h3_push_withdrawn               ; (a tail call)
.goaway:
    cmp     rsi, [r12 + h3conn.peer_goaway]
    ja      .id_error
    mov     [r12 + h3conn.peer_goaway], rsi
    cmp     rsi, [r12 + h3conn.next_push]
    jb      h3_pushes_rejected              ; (a tail call: pushes at or past it were promised)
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
; ha_h3_end: the connection ended: every request stream - (M4 step 8b) and push stream - is freed but those whose
; answers other threads still owe, which are detached (H3Q_CANCELLED: freed when their answers come); the peer's
; unidirectional streams, our decoder stream's chunks, the encoder stream's tail and (8b) our control stream's CANCEL_PUSH
; chunks go; then the state. (No handler runs at the end, so h3conn.promises is empty.)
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
    mov     rdi, r14
    call    h3_parts_over                   ; what came of its answer goes nowhere,
    mov     rdi, rbx
    lea     rsi, [r14 + h3stream.exchange]
    call    ha_exchange_gone                ; and whoever makes the rest hears of it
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
    mov     rdi, [r12 + h3conn.cancels]     ; (M4 step 8b) the control stream's CANCEL_PUSH chunks
    call    free wrt ..plt
    mov     rdi, [r12 + h3conn.cancelling]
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
; cannot send it (failed, closing) has nothing to wait for. (M4 step 8c) One whose control stream has no segment free
; (config.segments under three) keeps it made and writes it at the stream's next acknowledgment (h3_goaway_flush).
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
    mov     [r12 + h3conn.goaway_length], eax   ; (M4 step 8c) kept for a write that must wait (h3_goaway_flush)
    mov     ecx, [r12 + h3conn.opening_length]
    lea     rdx, [r12 + h3conn.opening + rcx]
    ; (The GOAWAY's own octets count. Without them an acknowledgment of the opening that came after the stop began
    ; would pass for the GOAWAY's, and the stop could close before the client had it - which matters only when that
    ; GOAWAY is lost too and the close beats its retransmission: an order no test can make the client produce,
    ; mutation testing's GW3 of step 7c, rare.) (M4 step 8b) Its offset on the stream is past everything written
    ; there before it - the opening and any CANCEL_PUSH chunks - though its octets sit right after the opening's.
    mov     rcx, [r12 + h3conn.control_sent]
    add     rcx, rax
    mov     [r12 + h3conn.goaway_end], rcx  ; the stream's octets with it: its acknowledgment reaches here
    mov     [r12 + h3conn.control_sent], rcx
    mov     rcx, rax
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + h3conn.control]
    xor     r8d, r8d
    call    httpasm_quic_stream_write
    test    eax, eax
    jz      .sent
    ; (M4 step 8c) Refused with the connection open: every segment of our control stream is in use (config.segments
    ; under three: the opening not acknowledged yet, a CANCEL_PUSH chunk in flight) - until 8c this was taken for the
    ; closing connection's refusal below and the GOAWAY never went (RFC 9114 5.2's notice lost). It waits for the
    ; control stream's next acknowledgment (H3C_GOAWAY_WAITING: h3_goaway_flush), its offsets taken back until it goes -
    ; .goaway_end none meanwhile, so no acknowledgment passes for the GOAWAY's. (An end left in place would be reached by
    ; none either: nothing passes the GOAWAY on the stream while it waits, so an acknowledgment reaches only octets
    ; written before it - mutation testing's G7 of step 8c, equivalent; none says so plainly.)
    mov     rdi, [r13 + qconn.quic]
    call    httpasm_quic_state
    cmp     eax, HTTPASM_QUIC_STATE_CLOSING
    jae     .cannot_go
    mov     eax, [r12 + h3conn.goaway_length]
    sub     [r12 + h3conn.control_sent], rax
    mov     qword [r12 + h3conn.goaway_end], -1
    or      dword [r12 + h3conn.flags], H3C_GOAWAY_WAITING
    jmp     .out
.cannot_go:
    ; (A connection already closing - a connection error's close - has its closing period end it by itself, and the stop
    ; waits for every connection's end either way, so leaving it "busy" here changes nothing but a second close the stop
    ; would not send: mutation testing's GW4 of step 7c, equivalent. Kept waiting as a full stream's GOAWAY would
    ; change nothing either - no acknowledgment comes on a closing connection to write it, and its end ends the wait:
    ; mutation testing's G3 of step 8c, equivalent.)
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
; h3_goaway_flush: (M4 step 8c) the stop's GOAWAY that waits for a segment of our control stream (H3C_GOAWAY_WAITING:
; ha_h3_goaway found every one in use) written now - its octets still after the opening's in .opening - with its end on
; the stream counted from everything written there before it (CANCEL_PUSH chunks that went first included), which its
; acknowledgment is judged against. Refused again, it waits for the next acknowledgment: a closing connection sends
; nothing more and none comes - its end frees it, and the stop waits for every connection's end either way (as
; ha_h3_goaway's own refusal there, mutation testing's GW4 of step 7c). Its octets counted on the stream (.control_sent)
; place the CANCEL_PUSH chunks written after it: left out, their ends come the GOAWAY's few octets early, which only an
; acknowledgment ending within a chunk's last octets meets - mutation testing's G5 of step 8c, rare (CO1's twin).
;   In: r12 = the state, r13 = the connection (H3C_GOAWAY_WAITING). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
align 16
h3_goaway_flush:
    sub     rsp, 8
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + h3conn.control]
    mov     eax, [r12 + h3conn.opening_length]
    lea     rdx, [r12 + h3conn.opening + rax]
    mov     ecx, [r12 + h3conn.goaway_length]
    xor     r8d, r8d
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .out                            ; still no segment free: the next acknowledgment tries again
    and     dword [r12 + h3conn.flags], ~H3C_GOAWAY_WAITING
    mov     eax, [r12 + h3conn.goaway_length]
    add     rax, [r12 + h3conn.control_sent]
    mov     [r12 + h3conn.goaway_end], rax  ; the stream's octets with it: its acknowledgment reaches here
    mov     [r12 + h3conn.control_sent], rax
    mov     rdi, r13
    call    ha_qd_pend
.out:
    add     rsp, 8
    ret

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
; ha_h3_expire: what the judge of a connection's time (qd_judge) asks of HTTP/3, where each request has a stream of its own and so a time of its own. Who is too slow with one loses that one:
;   - A request's head has the time of a head, from its stream's first octets on; its content, from the head's end on, has to keep a pace, as over TCP. Who is too slow with either is answered
;     408 (RFC 9110 15.5.9), and the rest of it is not read.
;   - An answer has to be taken at a pace, too, or its stream is reset (h3_answer_end). What a client takes it acknowledges, and the acknowledgments come to us, so nobody has to ask a kernel;
;     but nobody holds back a second request because the first one's answer is still under way, either. So an answer is judged by what its client took of all answers since this one was given:
;     who asks for a hundred things at once over a slow line has the last one late, and is not slow for that. (Not by a clock that all of them share: a client that asks for small things without a
;     pause, over a long way, has something on its way all the time and never much of it, and would be slow in the end.)
;   - An answer that waits at its own stream's limit is held back by that stream's reader alone, whatever else the client takes meanwhile. So for the time that it waits there it is judged by its
;     own octets as well, or a client could keep a hundred answers in our memory and read one. (That time is the core's, by the machine's clock. So what the worker was held up since the answer was
;     given goes off it, wherever in it that was: a client may have that much more, and never less.)
;   - Streams that the program holds are the program's to finish. So is an answer in parts for as long as its client has all that came of it: what it owes begins with the next part (h3_owes).
;   - A unidirectional stream says its type in the time of a head, or is not read.
;   - Where no stream is left the client has the time for its next request (ha_qd_idles). Behind that it is told (GOAWAY: RFC 9114 5.2, so that it knows that a request which crosses this was
;     not taken, and may send it again), and the connection closes once it knows, or HA_LINGER_MS later. The handshake's time is over first, and a stop has its own rules (ha_qd_settle).
;   In: rbx = the worker, r13 = the connection (its HTTP/3 state open). Out: rax = the ms until it has to be looked at again, at least 1; edx = 1 where it has to close, else 0. Keeps rbx, rbp,
;   r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
EX_SHUT     equ 0       ; what ha_quic_shut said
EX_NEXT     equ 0       ; the next unidirectional stream, while one is freed
EX_HELD     equ 8       ; for how long the worker was held up until now, all in all, us
EX_FRAME    equ 24      ; four pushes and 24: rsp aligned for the calls

global ha_h3_expire:function hidden (ha_h3_expire.end - ha_h3_expire)
align 16
ha_h3_expire:
    push    rbp
    push    r12
    push    r14
    push    r15
    sub     rsp, EX_FRAME
    mov     r12, [r13 + qconn.app]
    mov     r15d, HTTPASM_NO_LIMIT          ; nobody has asked for another look yet
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .said                           ; it closes: nobody is waited for any more
    mov     rax, [rbx + worker.quic]
    mov     rbp, [rax + quicw.clients]
    mov     rax, [rax + quicw.now]
    sub     rax, rbp
    mov     [rsp + EX_HELD], rax
.streams:
    mov     r14, [r12 + h3conn.streams]
.stream:
    test    r14, r14
    jz      .unis
    mov     rdi, [rbx + worker.server]
    mov     rax, rbp
    sub     rax, [r14 + h3stream.since]
    call    .ms                             ; r9 = how long its client has been waited for
    mov     eax, [r14 + h3stream.flags]
    test    eax, H3Q_FIN_RECEIVED
    jnz     .whole
    test    eax, H3Q_HEADERS
    jnz     .content
    mov     eax, [rdi + server.clock_ms + CK_HEAD * 4]
    cmp     eax, HTTPASM_NO_LIMIT
    je      .next
    sub     rax, r9
    jg      .later
.late:
    mov     esi, 408
    call    h3_refusal
    test    dword [r12 + h3conn.flags], H3C_FAILED
    jnz     .said                           ; (no memory to tell the client's encoder that its section is not read)
    mov     rdi, r14
    call    h3_settle                       ; (over already where the 408 could not go, for want of memory: reset)
    jmp     .streams                        ; whatever that changed, the list is there from its front
.content:
    cmp     dword [rdi + server.body_rate], HTTPASM_NO_LIMIT
    je      .next
    mov     rdx, [r14 + h3stream.body_length]
    sub     rdx, [r14 + h3stream.counted]
    mov     esi, CK_BODY
    call    ha_pace
    test    rax, rax
    jz      .late
    test    edx, edx
    jz      .later
    mov     [r14 + h3stream.since], rbp     ; the next window
    mov     rcx, [r14 + h3stream.body_length]
    mov     [r14 + h3stream.counted], rcx
.later:
    cmp     rax, r15
    cmovb   r15, rax
.next:
    mov     r14, [r14 + h3stream.next]
    jmp     .stream
.whole:
    test    eax, H3Q_ANSWERED
    jz      .next                           ; the program has it, or its client is not let in yet
    test    eax, H3Q_DEFERRED
    jz      .owes
    mov     rcx, [r14 + h3stream.length]
    cmp     rcx, [r14 + h3stream.acked]
    je      .next                           ; its client has all that there is, and the program makes the rest
.owes:
    cmp     dword [rdi + server.answer_rate], HTTPASM_NO_LIMIT
    je      .next
    mov     rdx, [r12 + h3conn.taken]
    sub     rdx, [r14 + h3stream.counted]
    call    .taken
    test    rax, rax
    jz      .untaken
    test    edx, edx
    jz      .by_itself
    mov     [r14 + h3stream.since], rbp     ; the next window
    mov     rcx, [r12 + h3conn.taken]
    mov     [r14 + h3stream.counted], rcx
.by_itself:
    cmp     rax, r15
    cmovb   r15, rax
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + h3stream.id]
    mov     rdx, [rsp + EX_HELD]
    add     rdx, rbp                        ; (the machine's now)
    call    ha_quic_shut
    mov     [rsp + EX_SHUT], rax
    sub     rax, [r14 + h3stream.shut_before]
    add     rax, [r14 + h3stream.shut_held]
    xor     edx, edx
    sub     rax, [rsp + EX_HELD]
    cmovs   rax, rdx                        ; (it was not shut for all of that time)
    call    .ms
    mov     rdi, [rbx + worker.server]
    mov     rdx, [r14 + h3stream.acked]
    sub     rdx, [r14 + h3stream.shut_acked]
    call    .taken
    test    rax, rax
    jz      .untaken
    test    edx, edx
    jz      .later
    mov     rcx, [rsp + EX_SHUT]            ; the next window of this time
    mov     [r14 + h3stream.shut_before], rcx
    mov     rcx, [rsp + EX_HELD]
    mov     [r14 + h3stream.shut_held], rcx
    mov     rcx, [r14 + h3stream.acked]
    mov     [r14 + h3stream.shut_acked], rcx
    jmp     .later
.untaken:
    test    dword [r14 + h3stream.flags], H3Q_PUSHED
    jnz     .push
    call    h3_answer_end
    jmp     .streams
.push:
    mov     rdi, r14
    call    h3_push_cancel
    jmp     .streams

.unis:
    mov     r14, [r12 + h3conn.unis]
.uni:
    test    r14, r14
    jz      .idle
    cmp     qword [r14 + h3uni.type], -1
    jne     .next_uni
    mov     rax, rbp
    sub     rax, [r14 + h3uni.since]
    call    .ms
    mov     rdi, [rbx + worker.server]
    mov     eax, [rdi + server.clock_ms + CK_HEAD * 4]
    cmp     eax, HTTPASM_NO_LIMIT
    je      .next_uni
    sub     rax, r9
    jle     .untyped
    cmp     rax, r15
    cmovb   r15, rax
.next_uni:
    mov     r14, [r14 + h3uni.next]
    jmp     .uni
.untyped:
    mov     rax, [r14 + h3uni.next]
    mov     [rsp + EX_NEXT], rax
    call    h3_uni_refuse
    mov     r14, [rsp + EX_NEXT]
    jmp     .uni

.idle:
    mov     rdi, [rbx + worker.server]
    mov     eax, [rdi + server.quic_look_ms]
    cmp     dword [r12 + h3conn.count], 0
    jne     .sooner                         ; whatever a client is waited for next, it is looked at in time
    test    dword [r13 + qconn.flags], QF_HANDSHAKE | QF_HELD
    jnz     .said
    cmp     dword [rbx + worker.stopping], 0
    jne     .said
    mov     rax, [r12 + h3conn.idle_since]
    test    dword [r12 + h3conn.flags], H3C_STOPPING
    jnz     .leaves
    call    ha_qd_idles
    test    rax, rax
    jnz     .sooner
    call    ha_h3_goaway
    mov     rax, rbp
    mov     [r12 + h3conn.idle_since], rax  ; from here on the time that the GOAWAY has
.leaves:
    test    dword [r12 + h3conn.flags], H3C_GOAWAY_ACKED
    jnz     .close
    neg     rax
    add     rax, rbp
    call    .ms
    mov     eax, HA_LINGER_MS
    sub     rax, r9
    jle     .close
.sooner:
    cmp     rax, r15
    cmovb   r15, rax
.said:
    xor     edx, edx
.out:
    mov     rax, r15
    add     rsp, EX_FRAME
    pop     r15
    pop     r14
    pop     r12
    pop     rbp
    ret
.close:
    mov     edx, 1
    jmp     .out

; .ms: in: rax = us. Out: r9 = the ms that are over by then. A local call. Clobbers rax, rcx, rdx and the flags.
; .taken: ha_pace for the stream's answer. In: rdi, r9 and rdx as its. Out: as its. Clobbers the same.
.ms:
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     r9, rax
    ret
.taken:
    mov     rax, [r14 + h3stream.length]
    sub     rax, [r14 + h3stream.acked]
    mov     esi, CK_ANSWER
    jmp     ha_pace                         ; (a tail call)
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
    mov     rdi, [rdi + completion.loan]
    mov     rsi, [r13 + qconn.worker]
    call    ha_loan_over                    ; (told by drain_queues)
    mov     rdi, r14
    call    h3_free
    test    dword [r13 + qconn.flags], QF_ZOMBIE
    jz      .out
    cmp     dword [r13 + qconn.deferred], 0
    jne     .out
    mov     rdi, r13
    call    ha_qd_gone                      ; (the worker is gone: its zombie count is no one's now)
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
