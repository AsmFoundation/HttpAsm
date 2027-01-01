; =============================================================================
; hq.asm - hq-interop, the first application the server runs over QUIC (M4 step 6b; docs/DESIGN.md, M4): HTTP/0.9's
; requests and answers on QUIC streams, as the QUIC interop runner's transport cases speak it (ALPN "hq-interop").
;
; Why it exists: it proves the datapath end to end before HTTP/3 (step 7) - a request reaches the same handler and
; exchange as HTTP/1.1's and HTTP/2's, and its answer leaves through the same bursts, pacing and recovery HTTP/3's will
; - and the interop runner (step 12) speaks it in every transport case (handshake, transfer, retry, resumption,
; zerortt, multiplexing, chacha20, keyupdate, v2, ecn, rebind-port, rebind-addr, connectionmigration, ipv6, blackhole,
; amplificationlimit, handshakeloss, transferloss, handshakecorruption, transfercorruption): only its "http3" case
; speaks h3. The server runs it only when its QUIC TLS configuration's ALPN offers "hq-interop" (quic_driver.asm opens
; the application ALPN chose).
;
; The protocol: a client opens a bidirectional stream per request, writes "GET /path\r\n" and ends its side (FIN); the
; server writes the answer's body and ends its side. No status, no fields, no request body (HTTP/0.9). Here:
;   - the request line is gathered across STREAM events (an event's octets live only until the connection's next call:
;     they are copied into the stream's own room, grown past HQ_INLINE up to HQ_LINE_MAX) and ends at LF (CR LF or LF
;     alone) or at the FIN;
;   - "GET", one space, a target of visible ASCII beginning with "/", nothing else: anything else resets the stream and
;     asks the peer to stop sending (HQ_ERROR: there is no answer to give), as does a line past HQ_LINE_MAX;
;   - octets after the line until the FIN are consumed and ignored (HTTP/0.9 has no request body); every octet a
;     STREAM event brings is reported consumed at once, so flow control never waits on a request;
;   - the request reaches the handler as httpasm_request version 9 (HTTP/0.9), method GET, the target, no fields, no
;     authority or scheme - (M4 step 12c) marked HTTPASM_REQUEST_EARLY_DATA when octets of its line came in 0-RTT
;     (replayable, RFC 8470: a handler answers 425 unless acting twice is harmless), as HTTP/3's; under ring delivery it
;     is deferred and published as every request is (ha_collect);
;   - the answer: a 2xx's body, copied, written to the stream with its FIN (the copy freed once the FIN is
;     acknowledged, or the stream reset); any other status resets the stream with the status as its error code - HTTP/0.9
;     has no status line to carry it; fields are never sent;
;   - a client that resets its request (RESET_STREAM) gets our side reset too (HQ_CANCELLED) unless it ended: no
;     answer goes, the stream ends for the core (the client's stream credit back), and the answer's copy is freed only
;     once the reset gave the buffers back; one that stops our side (STOP_SENDING) had the core reset it already;
;   - a client stream reset or stopped while its answer is owed by another thread is detached (HQS_CANCELLED): the
;     answer, when it comes, is dropped, and the stream's memory goes with it.
; A stream's memory lives until both sides ended: the request read (FIN, or a reset) and the answer's FIN acknowledged
; (or our side reset); the connection's end frees every stream but those whose answers other threads still owe.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_qd_pend                           ; quic_driver.asm: (rdi = qconn) to the turn's send list
extern ha_qd_release                        ; quic_driver.asm: (rdi = qconn) a zombie's memory, freed
extern ha_notify_worker                     ; server.asm: (rdi = worker) a posted answer's wake
                                            ; (ha_collect, ring delivery's: driver.inc declares it)

HQ_LINE_MAX         equ 8192 + 8    ; a request line's octets at most: "GET " and HTTP/1.1's default target limit
HQ_ERROR            equ 0x100       ; the code a malformed request's stream is reset and stopped with (H3_GENERAL_
                                    ; PROTOCOL_ERROR's value: hq-interop defines none of its own)
HQ_CANCELLED        equ 0x10c       ; the code our side of a stream is reset with when the client reset its request
                                    ; (H3_REQUEST_CANCELLED's value, for the same reason)

section .rodata
hq_get:             db "GET"
hq_empty:           dq 0            ; an empty body's or field list's valid pointer

section .text

; -----------------------------------------------------------------------------
; ha_hq_open: a connection's hq-interop state (its stream list), once ALPN chose hq-interop.
;   In: rbx = the worker, r13 = the connection. Out: eax 0, or -ENOMEM. Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_hq_open:function hidden (ha_hq_open.end - ha_hq_open)
align 16
ha_hq_open:
    sub     rsp, 8                          ; aligned for the call
    mov     edi, 1
    mov     esi, hqconn_size
    call    calloc wrt ..plt
    add     rsp, 8
    test    rax, rax
    jz      .no_memory
    mov     [r13 + qconn.app], rax
    xor     eax, eax
    ret
.no_memory:
    mov     eax, -ENOMEM
    ret
.end:

; -----------------------------------------------------------------------------
; hq_find: the stream of an ID in the connection's list, or 0.
;   In: r13 = the connection, rdi = the stream ID. Out: rax. A leaf: clobbers rcx.
; -----------------------------------------------------------------------------
align 16
hq_find:
    mov     rcx, [r13 + qconn.app]
    mov     rax, [rcx + hqconn.streams]
.next:
    test    rax, rax
    jz      .out
    cmp     [rax + hqstream.id], rdi
    je      .out
    mov     rax, [rax + hqstream.next]
    jmp     .next
.out:
    ret

; -----------------------------------------------------------------------------
; hq_unlink: a stream leaves the connection's list (its memory stays). Behind the last one the next request is waited for.
;   In: r13 = the connection, rdi = the stream. A leaf: clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
align 16
hq_unlink:
    mov     rdx, [r13 + qconn.app]
    mov     rax, [rdi + hqstream.next]
    mov     rcx, [rdi + hqstream.prev]
    test    rcx, rcx
    jz      .head
    mov     [rcx + hqstream.next], rax
    jmp     .linked
.head:
    mov     [rdx + hqconn.streams], rax
.linked:
    test    rax, rax
    jz      .counted
    mov     [rax + hqstream.prev], rcx
.counted:
    dec     dword [rdx + hqconn.count]
    mov     rax, [r13 + qconn.worker]
    mov     rax, [rax + worker.quic]
    mov     rax, [rax + quicw.clients]
    mov     [rdx + hqconn.idle_since], rax
    mov     qword [rdi + hqstream.next], 0
    mov     qword [rdi + hqstream.prev], 0
    ret

; -----------------------------------------------------------------------------
; hq_free: a stream's memory: its answer's copy, its grown line buffer, the stream.
;   In: rdi = the stream (on no list). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hq_free:
    push    rbx
    mov     rbx, rdi
    mov     rdi, [rbx + hqstream.body]
    call    free wrt ..plt                  ; (free(NULL) does nothing)
    mov     rdi, [rbx + hqstream.line]
    lea     rax, [rbx + hqstream.inline]
    cmp     rdi, rax
    je      .own
    call    free wrt ..plt
.own:
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; hq_settle: a stream whose both sides ended - the request read whole and the answer's FIN acknowledged (or either
; side reset) - and that owes no answer leaves the list and is freed.
;   In: r13 = the connection, rdi = the stream. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hq_settle:
    mov     eax, [rdi + hqstream.flags]
    test    eax, HQS_IN_HANDLER | HQS_DEFERRED
    jnz     .out                            ; an answer is still to come
    and     eax, HQS_FIN_RECEIVED | HQS_DONE_SENDING
    cmp     eax, HQS_FIN_RECEIVED | HQS_DONE_SENDING
    jne     .out
    push    rdi
    call    hq_unlink
    pop     rdi
    jmp     hq_free                         ; (a tail call)
.out:
    ret

; -----------------------------------------------------------------------------
; ha_hq_event: one of a connection's stream events (quic_driver.asm hands STREAM, STREAM_RESET, STOP_SENDING and ACKED
; over): a request line gathered and dispatched, a reset or a stop taken, an answer's acknowledgment.
;   In: rbx = the worker, r13 = the connection (its app open), rdi = the event (httpasm_quic_event). Keeps rbx, rbp,
;   r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_hq_event:function hidden (ha_hq_event.end - ha_hq_event)
align 16
ha_hq_event:
    push    r12
    push    r14
    push    r15
    mov     r12, rdi                        ; the event
    mov     eax, [r12 + httpasm_quic_event.kind]
    cmp     eax, HTTPASM_QUIC_EVENT_STREAM
    je      .stream
    mov     rdi, [r12 + httpasm_quic_event.a]
    call    hq_find
    test    rax, rax
    jz      .out                            ; a stream this side holds nothing of
    mov     r14, rax
    mov     eax, [r12 + httpasm_quic_event.kind]
    cmp     eax, HTTPASM_QUIC_EVENT_ACKED
    je      .acked
    cmp     eax, HTTPASM_QUIC_EVENT_STREAM_RESET
    jne     .stopped
    ; STREAM_RESET: the peer abandoned its request. Our side, unless it ended already, is reset too (HQ_CANCELLED):
    ; the answer is pointless now; the core's stream would otherwise keep its sending part - and the client's stream
    ; credit, given back only as a stream ends - for good; and the answer's copy, which the core reads again until its
    ; FIN is acknowledged, may be freed only once the core gives the buffers back, which the reset does. (A refusal -
    ; the connection closing - leaves nothing to send it on: the copy is unused then too.)
    test    dword [r14 + hqstream.flags], HQS_DONE_SENDING
    jnz     .stopped
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + hqstream.id]
    mov     edx, HQ_CANCELLED
    call    httpasm_quic_stream_reset
.stopped:
    ; STOP_SENDING (the peer wants no answer: the core reset our side with its code, the buffers ours again), or the
    ; reset above: the stream is done both ways; an answer still owed by another thread is detached and dropped when
    ; it comes, anything else freed now.
    or      dword [r14 + hqstream.flags], HQS_FIN_RECEIVED | HQS_DONE_SENDING
    test    dword [r14 + hqstream.flags], HQS_DEFERRED
    jz      .settle
    or      dword [r14 + hqstream.flags], HQS_CANCELLED
    mov     rdi, r14
    call    hq_unlink                       ; off the list: the connection's end will not free it
    jmp     .out
.acked:
    ; The peer has the answer's first b octets; with the FIN, all of it: the copy goes.
    test    dword [r12 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .out
    or      dword [r14 + hqstream.flags], HQS_DONE_SENDING
    mov     rdi, [r14 + hqstream.body]
    mov     qword [r14 + hqstream.body], 0
    call    free wrt ..plt
.settle:
    mov     rdi, r14
    call    hq_settle
    jmp     .out

.stream:
    ; Octets on a stream: reported consumed at once (flow control opens with them), then read by its kind. Only a
    ; client's bidirectional stream (ID 0 mod 4) carries a request; anything on another is consumed and ignored.
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + httpasm_quic_event.a]
    mov     rdx, [r12 + httpasm_quic_event.length]
    test    rdx, rdx
    jz      .consumed
    call    httpasm_quic_stream_consumed
.consumed:
    test    qword [r12 + httpasm_quic_event.a], 3
    jnz     .out
    mov     rdi, [r12 + httpasm_quic_event.a]
    call    hq_find
    test    rax, rax
    jnz     .known
    ; A new stream: its first event opens it (an event of a stream already freed - its octets after a refusal - is
    ; consumed above and dropped).
    test    dword [r12 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_OPENED
    jz      .out
    mov     edi, 1
    mov     esi, hqstream_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r14, rax
    mov     [r14 + hqstream.conn], r13
    mov     rcx, [r12 + httpasm_quic_event.a]
    mov     [r14 + hqstream.id], rcx
    lea     rcx, [r14 + hqstream.inline]
    mov     [r14 + hqstream.line], rcx
    mov     dword [r14 + hqstream.line_capacity], HQ_INLINE
    mov     rcx, [r13 + qconn.app]
    mov     rdx, [rcx + hqconn.streams]
    mov     [r14 + hqstream.next], rdx
    test    rdx, rdx
    jz      .first
    mov     [rdx + hqstream.prev], r14
.first:
    mov     [rcx + hqconn.streams], r14
    inc     dword [rcx + hqconn.count]
    jmp     .gather
.known:
    mov     r14, rax
.gather:
    test    dword [r12 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_FIN
    jz      .no_fin
    or      dword [r14 + hqstream.flags], HQS_FIN_RECEIVED
.no_fin:
    test    dword [r14 + hqstream.flags], HQS_DISPATCHED | HQS_REFUSED
    jnz     .after_line                     ; the line was read: what follows is ignored
    ; (M4 step 12c) Octets of the line that came in 0-RTT make the request replayable (RFC 8470): the handler is told
    ; (hq_dispatch), as HTTP/3's handler is of a head that came so. Only the line's octets count: past it the test
    ; above has left already.
    test    dword [r12 + httpasm_quic_event.flags], HTTPASM_QUIC_EF_EARLY
    jz      .gather_line
    or      dword [r14 + hqstream.flags], HQS_EARLY
.gather_line:
    ; Append the octets to the line, growing its room when needed (up to HQ_LINE_MAX: a longer line is refused).
    mov     rcx, [r12 + httpasm_quic_event.length]
    mov     eax, [r14 + hqstream.line_length]
    add     rcx, rax
    cmp     rcx, HQ_LINE_MAX
    ja      .refuse
    cmp     ecx, [r14 + hqstream.line_capacity]
    jbe     .room
    mov     r15d, ecx                       ; the length needed: a buffer of HQ_LINE_MAX at once
    mov     edi, HQ_LINE_MAX
    call    malloc wrt ..plt
    test    rax, rax
    jz      .refuse                         ; no memory for it: refused as too long
    mov     rdi, rax
    mov     rsi, [r14 + hqstream.line]
    mov     ecx, [r14 + hqstream.line_length]
    mov     r15, rax
    COPY_OCTETS
    mov     [r14 + hqstream.line], r15
    mov     dword [r14 + hqstream.line_capacity], HQ_LINE_MAX   ; (the inline room is left, unused)
.room:
    mov     rdi, [r14 + hqstream.line]
    mov     eax, [r14 + hqstream.line_length]
    add     rdi, rax
    mov     rsi, [r12 + httpasm_quic_event.data]
    mov     rcx, [r12 + httpasm_quic_event.length]
    add     [r14 + hqstream.line_length], ecx
    COPY_OCTETS
    ; A whole line: up to its LF, or all of it at the FIN.
    mov     rdi, [r14 + hqstream.line]
    mov     ecx, [r14 + hqstream.line_length]
    xor     eax, eax
.find_lf:
    cmp     eax, ecx
    jae     .no_lf
    cmp     byte [rdi + rax], 10
    je      .line
    inc     eax
    jmp     .find_lf
.no_lf:
    test    dword [r14 + hqstream.flags], HQS_FIN_RECEIVED
    jz      .out                            ; more octets to come
.line:
    ; eax = the line's end (its LF's offset, or its length); a CR before the LF is not part of it.
    test    eax, eax
    jz      .refuse
    cmp     byte [rdi + rax - 1], 13
    jne     .parse
    dec     eax
.parse:
    ; "GET " then a target of visible ASCII (0x21-0x7E) beginning with "/".
    cmp     eax, 5
    jb      .refuse
    cmp     word [rdi], 'GE'
    jne     .refuse
    cmp     word [rdi + 2], 'T '
    jne     .refuse
    cmp     byte [rdi + 4], '/'
    jne     .refuse
    mov     ecx, 4
.visible:
    cmp     ecx, eax
    jae     .valid
    movzx   edx, byte [rdi + rcx]
    sub     edx, 0x21
    cmp     edx, 0x7E - 0x21
    ja      .refuse
    inc     ecx
    jmp     .visible
.valid:
    lea     rcx, [rdi + 4]
    sub     eax, 4                          ; the target's octets
    mov     rdi, r14
    mov     rsi, rcx
    mov     edx, eax
    call    hq_dispatch
    jmp     .out
.after_line:
    mov     rdi, r14
    call    hq_settle
    jmp     .out
.refuse:
    ; A malformed request (or one too long, or no memory for it): its stream reset and stopped - nothing to answer.
    or      dword [r14 + hqstream.flags], HQS_REFUSED | HQS_DONE_SENDING
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + hqstream.id]
    mov     edx, HQ_ERROR
    call    httpasm_quic_stream_reset
    test    dword [r14 + hqstream.flags], HQS_FIN_RECEIVED
    jnz     .refused_read                   ; all of it came: nothing to stop
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + hqstream.id]
    mov     edx, HQ_ERROR
    call    httpasm_quic_stream_stop
.refused_read:
    or      dword [r14 + hqstream.flags], HQS_FIN_RECEIVED  ; (the stop ends its reading side: what comes is dropped)
    mov     rdi, r14
    call    hq_settle
    jmp     .out
.no_memory:
    ; No memory for a new stream: its request is refused, the stream reset and stopped by its ID alone.
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + httpasm_quic_event.a]
    mov     edx, HQ_ERROR
    call    httpasm_quic_stream_reset
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r12 + httpasm_quic_event.a]
    mov     edx, HQ_ERROR
    call    httpasm_quic_stream_stop
.out:
    pop     r15
    pop     r14
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; hq_dispatch: a whole request line goes to the handler - its exchange (EK_QUIC: .conn the connection, .stream the
; stream) with the request: version 9, GET, the target, no fields, no body (as h2.asm's h2_dispatch does for a stream;
; under ring delivery deferred at once and collected instead). A handler that returns without an answer gets its
; stream reset with 500.
;   In: rbx = the worker, r13 = the connection, rdi = the stream, rsi = the target (inside the stream's line), edx =
;   its octets. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
hq_dispatch:
    push    r14
    push    r15
    sub     rsp, 8
    mov     r14, rdi
    or      dword [r14 + hqstream.flags], HQS_DISPATCHED
    lea     rax, [rel hq_get]
    mov     [r14 + hqstream.request + httpasm_request.method], rax
    mov     dword [r14 + hqstream.request + httpasm_request.method_length], 3
    mov     word [r14 + hqstream.request + httpasm_request.method_id], HTTPASM_METHOD_GET
    mov     [r14 + hqstream.request + httpasm_request.target], rsi
    mov     [r14 + hqstream.request + httpasm_request.target_length], edx
    mov     byte [r14 + hqstream.request + httpasm_request.target_form], HTTPASM_TARGET_ORIGIN
    mov     byte [r14 + hqstream.request + httpasm_request.version], 9
    test    dword [r14 + hqstream.flags], HQS_EARLY
    jz      .not_early
    or      dword [r14 + hqstream.request + httpasm_request.flags], HTTPASM_REQUEST_EARLY_DATA   ; (12c)
.not_early:
    lea     rax, [rel hq_empty]
    mov     [r14 + hqstream.request + httpasm_request.fields], rax
    mov     rdi, [r13 + qconn.quic]
    lea     rsi, [r14 + hqstream.path]
    call    ha_quic_path_now                ; (as h3_dispatch)
    lea     r15, [r14 + hqstream.exchange]
    mov     [r15 + exchange.conn], r13
    mov     [r15 + exchange.stream], r14
    mov     dword [r15 + exchange.kind], EK_QUIC
    lea     rax, [r14 + hqstream.request]
    mov     [r15 + exchange.request], rax
    lea     rax, [rel hq_empty]
    mov     [r15 + exchange.body], rax
    mov     [r15 + exchange.trailers], rax
    mov     rax, [rbx + worker.server]
    cmp     dword [rax + server.delivery], HA_DELIVER_HANDLER
    jne     .collect
    mov     dword [r15 + exchange.state], X_IN_HANDLER
    or      dword [r14 + hqstream.flags], HQS_IN_HANDLER
    mov     rdi, [rax + server.context]
    mov     rsi, r15
    call    [rax + server.handler]
    and     dword [r14 + hqstream.flags], ~HQS_IN_HANDLER
    mov     eax, [r15 + exchange.state]
    cmp     eax, X_DEFERRED
    je      .deferred
    cmp     eax, X_POSTED                   ; answered from another thread before the handler returned
    je      .deferred
    cmp     eax, X_RESPONDED
    je      .answered
    ; No answer: the stream reset with 500.
    mov     dword [r15 + exchange.state], X_RESPONDED
    mov     rdi, r15
    mov     esi, 500
    xor     edx, edx
    xor     ecx, ecx
    call    ha_hq_respond
.answered:
    mov     rdi, r14
    call    hq_settle
    jmp     .out
.deferred:
    or      dword [r14 + hqstream.flags], HQS_DEFERRED
    inc     dword [r13 + qconn.deferred]
    jmp     .out
.collect:
    ; Ring delivery: deferred by the worker itself and published at the turn's end with the turn's others.
    mov     dword [r15 + exchange.state], X_DEFERRED
    or      dword [r14 + hqstream.flags], HQS_DEFERRED
    inc     dword [r13 + qconn.deferred]
    mov     rdi, rbx
    mov     rsi, r15
    call    ha_collect
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; ha_hq_respond: an hq-interop exchange answered on the worker's thread (inside its handler, or a deferred answer that
; came: ha_hq_completion) - a 2xx's body copied and written to the stream with its FIN; any other status resets the
; stream with the status as its code. The connection sends at the turn's end.
;   In: rdi = the exchange (EK_QUIC), esi = the status, rdx = the body, rcx = its octets. Out: eax 0, or -ENOMEM
;   (nothing written: the caller may answer again). Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
HR_STATUS   equ 0
HR_BODY     equ 8
HR_LENGTH   equ 16
HR_COPY     equ 24
HR_FRAME    equ 32      ; three pushes and 32: rsp aligned

global ha_hq_respond:function hidden (ha_hq_respond.end - ha_hq_respond)
align 16
ha_hq_respond:
    push    r12
    push    r13
    push    r14
    sub     rsp, HR_FRAME
    mov     r14, [rdi + exchange.stream]
    mov     r13, [rdi + exchange.conn]
    mov     [rsp + HR_STATUS], esi
    mov     [rsp + HR_BODY], rdx
    mov     [rsp + HR_LENGTH], rcx
    or      dword [r14 + hqstream.flags], HQS_ANSWERED
    test    dword [r14 + hqstream.flags], HQS_DONE_SENDING
    jnz     .done                           ; our side ended already (a stop, a reset): nothing goes
    lea     eax, [rsi - 200]
    cmp     eax, 100
    jae     .reset                          ; not 2xx: HTTP/0.9 cannot say it but by the reset's code
    mov     qword [rsp + HR_COPY], 0
    test    rcx, rcx
    jz      .write                          ; an empty body: the FIN alone
    mov     rdi, rcx
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rsp + HR_COPY], rax
    mov     rdi, rax
    mov     rsi, [rsp + HR_BODY]
    mov     rcx, [rsp + HR_LENGTH]
    rep     movsb
.write:
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + hqstream.id]
    mov     rdx, [rsp + HR_COPY]
    mov     rcx, [rsp + HR_LENGTH]
    mov     r8d, 1                          ; the FIN
    call    httpasm_quic_stream_write
    test    eax, eax
    jnz     .refused
    mov     rax, [rsp + HR_COPY]
    mov     [r14 + hqstream.body], rax      ; ours until the FIN is acknowledged
    jmp     .pend
.refused:
    ; The stream takes no more (the peer stopped it as the answer was made, the connection closing): the copy goes,
    ; and the stream counts as done sending.
    mov     rdi, [rsp + HR_COPY]
    call    free wrt ..plt
    or      dword [r14 + hqstream.flags], HQS_DONE_SENDING
    jmp     .done
.reset:
    mov     rdi, [r13 + qconn.quic]
    mov     rsi, [r14 + hqstream.id]
    mov     edx, [rsp + HR_STATUS]
    call    httpasm_quic_stream_reset
    or      dword [r14 + hqstream.flags], HQS_DONE_SENDING
.pend:
    mov     rdi, r13
    call    ha_qd_pend
.done:
    xor     eax, eax
    jmp     .out
.no_memory:
    and     dword [r14 + hqstream.flags], ~HQS_ANSWERED
    mov     eax, -ENOMEM
.out:
    add     rsp, HR_FRAME
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_hq_post: an hq-interop exchange answered from another thread (after httpasm_exchange_defer, or ring delivery's
; taker): the status and a copy of the body posted to the connection's worker as a completion (kind EK_QUIC), the
; worker woken when it sleeps; it writes the answer (ha_hq_completion).
;   In: rdi = the exchange (claimed: X_POSTED), esi = the status, rdx = the body, rcx = its octets. Out: eax 0, or
;   -ENOMEM (nothing posted). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
HP_EXCHANGE equ 0
HP_STATUS   equ 8
HP_BODY     equ 16
HP_LENGTH   equ 24
HP_FRAME    equ 32      ; one push and 32: rsp aligned

global ha_hq_post:function hidden (ha_hq_post.end - ha_hq_post)
align 16
ha_hq_post:
    push    rbx
    sub     rsp, HP_FRAME
    mov     [rsp + HP_EXCHANGE], rdi
    mov     [rsp + HP_STATUS], esi
    mov     [rsp + HP_BODY], rdx
    mov     [rsp + HP_LENGTH], rcx
    lea     rdi, [rcx + completion_size]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbx, rax
    mov     rdi, [rsp + HP_EXCHANGE]
    mov     rax, [rdi + exchange.conn]
    mov     [rbx + completion.conn], rax
    mov     rax, [rdi + exchange.stream]
    mov     [rbx + completion.stream], rax
    mov     dword [rbx + completion.kind], EK_QUIC
    xor     eax, eax
    mov     [rbx + completion.lent], eax
    mov     [rbx + completion.loan], rax    ; (content over hq-interop is always copied)
    mov     eax, [rsp + HP_STATUS]
    mov     [rbx + completion.status], eax
    lea     rdi, [rbx + completion_size]
    mov     [rbx + completion.body], rdi
    mov     rcx, [rsp + HP_LENGTH]
    mov     [rbx + completion.body_length], rcx
    mov     rsi, [rsp + HP_BODY]
    COPY_OCTETS
    ; Post it as every answer is posted (exchange.asm says why no wake is lost).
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
    add     rsp, HP_FRAME
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_hq_completion: a deferred hq-interop answer came to the connection's worker (handle_completions): written to its
; stream as ha_hq_respond writes - unless the stream was detached meanwhile (reset, stopped, or the connection gone):
; then the answer is dropped and the stream freed. A zombie connection whose last owed answer this was is freed.
;   In: rbx = the worker, rdi = the completion (EK_QUIC; the caller frees it). Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_hq_completion:function hidden (ha_hq_completion.end - ha_hq_completion)
align 16
ha_hq_completion:
    push    r12
    push    r13
    push    r14
    mov     r12, rdi
    mov     r13, [r12 + completion.conn]
    mov     r14, [r12 + completion.stream]
    dec     dword [r13 + qconn.deferred]
    and     dword [r14 + hqstream.flags], ~HQS_DEFERRED
    test    dword [r14 + hqstream.flags], HQS_CANCELLED
    jnz     .drop
    ; A connection that ended had every stream still owed an answer marked HQS_CANCELLED (ha_hq_end), so the test
    ; below meets only one the core ended in this very turn - a CLOSED event of the turn's timers (its idle timeout,
    ; its closing period's end), before the turn's output ends it (qd_end) - whose owed answer came in the same turn:
    ; a race a turn wide. The answer would go nowhere without it either (the core refuses a stream write on a
    ; connection closing or closed: ha_hq_respond's .refused frees the copy); the test spares that work and keeps the
    ; rule apart from the core's (mutation testing's Q16 of step 6b: a race, equivalent in outcome).
    test    dword [r13 + qconn.flags], QF_ZOMBIE | QF_ENDED
    jnz     .drop
    mov     dword [r14 + hqstream.exchange + exchange.state], X_RESPONDED
    lea     rdi, [r14 + hqstream.exchange]
    mov     esi, [r12 + completion.status]
    mov     rdx, [r12 + completion.body]
    mov     rcx, [r12 + completion.body_length]
    call    ha_hq_respond                   ; (-ENOMEM: no memory for the copy - the stream is reset instead)
    test    eax, eax
    jz      .settle
    lea     rdi, [r14 + hqstream.exchange]
    mov     esi, 503
    xor     edx, edx
    xor     ecx, ecx
    call    ha_hq_respond
.settle:
    mov     rdi, r14
    call    hq_settle
    jmp     .out
.drop:
    ; Detached: the answer goes nowhere; the stream (on no list now) is freed.
    test    dword [r14 + hqstream.flags], HQS_CANCELLED
    jz      .zombie
    mov     rdi, r14
    call    hq_free
.zombie:
    test    dword [r13 + qconn.flags], QF_ZOMBIE
    jz      .out
    cmp     dword [r13 + qconn.deferred], 0
    jne     .out
    mov     rdi, r13
    call    ha_qd_release
.out:
    pop     r14
    pop     r13
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; ha_hq_end: the connection ended: every stream is freed but those whose answers other threads still owe, which are
; detached (HQS_CANCELLED: freed when their answers come); the connection's hq state goes.
;   In: rbx = the worker, r13 = the connection. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_hq_end:function hidden (ha_hq_end.end - ha_hq_end)
align 16
ha_hq_end:
    push    r14
    push    r15
    sub     rsp, 8
    mov     rax, [r13 + qconn.app]
    mov     r14, [rax + hqconn.streams]
.stream:
    test    r14, r14
    jz      .streams_done
    mov     r15, [r14 + hqstream.next]
    mov     qword [r14 + hqstream.next], 0
    mov     qword [r14 + hqstream.prev], 0
    test    dword [r14 + hqstream.flags], HQS_DEFERRED
    jz      .free
    or      dword [r14 + hqstream.flags], HQS_CANCELLED
    jmp     .next
.free:
    mov     rdi, r14
    call    hq_free
.next:
    mov     r14, r15
    jmp     .stream
.streams_done:
    mov     rdi, [r13 + qconn.app]
    mov     qword [r13 + qconn.app], 0
    call    free wrt ..plt
    add     rsp, 8
    pop     r15
    pop     r14
    ret
.end:

; -----------------------------------------------------------------------------
; ha_hq_busy: whether the connection has an exchange in progress - a request line arriving, a request with the
; handler or owed by another thread, or an answer not acknowledged yet - which a stop lets finish (within its grace)
; before it closes the connection.
;   In: r13 = the connection (its app open). Out: eax 1 busy, 0 idle. A leaf: clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_hq_busy:function hidden (ha_hq_busy.end - ha_hq_busy)
align 16
ha_hq_busy:
    mov     rax, [r13 + qconn.app]
    mov     rax, [rax + hqconn.streams]
.stream:
    test    rax, rax
    jz      .idle
    mov     ecx, [rax + hqstream.flags]
    test    ecx, HQS_DONE_SENDING
    jz      .busy                           ; its answer is still to come or to be acknowledged
    mov     rax, [rax + hqstream.next]
    jmp     .stream
.busy:
    mov     eax, 1
    ret
.idle:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_hq_expire: what the judge of a connection's time (qd_judge) asks of hq-interop: only an idle client is late here. This protocol is there for the QUIC interop runner's tests, where the
; client and the server are both the tester's own, so a request that stays half-told, and an answer that nobody takes, last as long as their connection.
;   In: rbx = the worker, r13 = the connection (its app open). Out: rax = the ms until it has to be looked at again, edx = 1 where it has to close. Clobbers rcx.
; -----------------------------------------------------------------------------
global ha_hq_expire:function hidden (ha_hq_expire.end - ha_hq_expire)
align 16
ha_hq_expire:
    mov     rcx, [r13 + qconn.app]
    cmp     dword [rcx + hqconn.count], 0
    jne     .busy
    mov     rax, [rcx + hqconn.idle_since]
    call    ha_qd_idles
    xor     edx, edx
    cmp     rax, 1
    adc     edx, 0                          ; 1 where nothing is left
    ret
.busy:
    mov     rax, [rbx + worker.server]
    mov     eax, [rax + server.clock_ms + CK_IDLE * 4]  ; (whenever the last of them leaves, its client has so long from there)
    xor     edx, edx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_hq_drop: a deferred hq-interop answer that came after its worker stopped (drain_queues at destroy): nothing is
; written; the stream is freed, and the connection too when it is a zombie this was the last answer of.
;   In: rdi = the completion (EK_QUIC; the caller frees it). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_hq_drop:function hidden (ha_hq_drop.end - ha_hq_drop)
align 16
ha_hq_drop:
    push    r13
    push    r14
    sub     rsp, 8
    mov     r13, [rdi + completion.conn]
    mov     r14, [rdi + completion.stream]
    dec     dword [r13 + qconn.deferred]
    mov     rdi, r14                        ; detached (the worker's end ended the connection: ha_hq_end)
    call    hq_free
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
