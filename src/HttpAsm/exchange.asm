; =============================================================================
; exchange.asm - the C ABI a handler uses: the request, its body and trailers, and the answer,
; either at once (inside the handler) or later from any thread (after httpasm_exchange_defer).
; (M4 step 6b) A third kind of exchange, EK_QUIC (exchange.kind): an application's over QUIC
; (hq-interop's), whose answers hq.asm writes on the worker's thread or posts to it from another.
; (M4 step 7c) A fourth, EK_H3: HTTP/3's, answered as HTTP/2's are - checked by the same rules, written by
; h3.asm on the worker's thread, or posted to it with copies of the fields and body (its QPACK encoder is
; the connection's, the worker's alone).
;
; At once: the response is written straight into the connection's output buffer, on the
; worker's thread. Later: the caller's thread serializes the response itself (the writer is
; pure: no worker state is touched), posts it to the connection's worker on a lock-free stack,
; and rings the worker's eventfd if the worker sleeps (ha_notify_worker; a busy worker takes its
; stack at the end of its turn). The worker appends the octets and resumes the connection.
; Pipelined requests behind a deferred one wait for it: responses leave in request order.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_notify_worker
extern ha_hq_respond                        ; hq.asm (M4 step 6b): an hq-interop answer on the worker's thread
extern ha_hq_post                           ; hq.asm: one from another thread, posted to the worker
extern ha_h3_respond                        ; h3.asm (M4 step 7c): an HTTP/3 answer on the worker's thread
extern ha_h3_post                           ; h3.asm: one from another thread, checked, then posted to the worker

section .text

; -----------------------------------------------------------------------------
; const httpasm_request *httpasm_exchange_request(const httpasm_exchange *exchange)
;   The request: its pointers stay valid until the exchange is answered (they point into the
;   connection's input buffer).
; -----------------------------------------------------------------------------
global httpasm_exchange_request:function (httpasm_exchange_request.end - httpasm_exchange_request)
align 16
httpasm_exchange_request:
    mov     rax, [rdi + exchange.request]   ; the connection's (HTTP/1.1) or the stream's (HTTP/2)
    ret
.end:

; -----------------------------------------------------------------------------
; const httpasm_tls13_connection *httpasm_exchange_tls(const httpasm_exchange *exchange)
;   HTTPS (M2 step 5): the TLS state of the exchange's connection (the engine's connection, at
;   the start of its TLS layer: tls.asm's struc tlsc), or NULL on a cleartext connection. The
;   connection outlives its exchanges (a closed one with a deferred exchange is a zombie: its
;   memory, the TLS layer's included, stays until the answer), so the pointer is valid while the
;   exchange is. Read only (httpasm.h says why).
; -----------------------------------------------------------------------------
global httpasm_exchange_tls:function (httpasm_exchange_tls.end - httpasm_exchange_tls)
align 16
httpasm_exchange_tls:
    mov     rax, [rdi + exchange.conn]      ; the HTTP/1.1 connection's, or an HTTP/2 stream's
    cmp     dword [rdi + exchange.kind], EK_QUIC
    jae     .quic                           ; (EK_QUIC and EK_H3: both over QUIC)
    mov     rax, [rax + conn.tls]
    ret
.quic:
    ; (M4 step 6b) Over QUIC the TLS state is the QUIC connection's own: its first member. A deferred
    ; exchange whose connection ended reads a wiped one (zeros) - the connection's secrets went with it.
    mov     rax, [rax + qconn.quic]
    ret
.end:

; -----------------------------------------------------------------------------
; const uint8_t *httpasm_exchange_body(const httpasm_exchange *exchange, size_t *length)
;   The request's body, decoded (chunked framing removed), and its length in *length; valid
;   until the exchange is answered. An empty body is a valid pointer with length 0.
; -----------------------------------------------------------------------------
global httpasm_exchange_body:function (httpasm_exchange_body.end - httpasm_exchange_body)
align 16
httpasm_exchange_body:
    mov     rax, [rdi + exchange.body_length]
    test    rsi, rsi
    jz      .no_length
    mov     [rsi], rax
.no_length:
    mov     rax, [rdi + exchange.body]
    ret
.end:

; -----------------------------------------------------------------------------
; const httpasm_field *httpasm_exchange_trailers(const httpasm_exchange *exchange,
;                                                uint32_t *count)
;   The trailer fields of a chunked request (HTTPASM_FIELD_FLAG_TRAILER), *count of them; 0
;   when there were none. Kept apart from the header fields (RFC 9110 6.5.1).
; -----------------------------------------------------------------------------
global httpasm_exchange_trailers:function (httpasm_exchange_trailers.end - httpasm_exchange_trailers)
align 16
httpasm_exchange_trailers:
    mov     eax, [rdi + exchange.trailer_count]
    test    rsi, rsi
    jz      .no_count
    mov     [rsi], eax
.no_count:
    mov     rax, [rdi + exchange.trailers]
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_exchange_defer(httpasm_exchange *exchange)
;   Called inside the handler: the handler returns without answering, and answers later with
;   httpasm_exchange_respond from any thread. The connection waits (later requests on it
;   included). Returns 0, or -EINVAL outside the handler.
; -----------------------------------------------------------------------------
global httpasm_exchange_defer:function (httpasm_exchange_defer.end - httpasm_exchange_defer)
align 16
httpasm_exchange_defer:
    mov     eax, -EINVAL
    cmp     dword [rdi + exchange.state], X_IN_HANDLER
    jne     .out
    mov     dword [rdi + exchange.state], X_DEFERRED
    xor     eax, eax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_exchange_respond(httpasm_exchange *exchange, uint16_t status,
;                              const httpasm_field *fields, uint32_t count,
;                              const uint8_t *body, size_t length)
;   Answers the exchange: the status, the caller's fields (the library adds Date, the framing
;   and Connection), and the body (none for HEAD, 1xx, 204, 304). Inside the handler, or after
;   httpasm_exchange_defer from any thread; once.
;   Returns 0; -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*) when the writer refused the
;   status or a field (nothing is sent, and the exchange may be answered again), STATUS's also
;   for a 2xx to CONNECT (a tunnel, not carried before M6); -EINVAL when it was already
;   answered, or never deferred outside its handler; -ENOMEM. The rules alone (1 to 37) were
;   errno's numbers too until M3 step 7d: -12 was FIELD_VALUE and ENOMEM, -22 TE_UNKNOWN and
;   EINVAL.
;   The fields and body are copied before this returns: the caller may free them.
; -----------------------------------------------------------------------------
global httpasm_exchange_respond:function (httpasm_exchange_respond.end - httpasm_exchange_respond)
align 16
httpasm_exchange_respond:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, httpasm_response_size + 40 ; response (48) + date (32) + 8: rsp aligned
    mov     rbx, rdi                        ; the exchange
    mov     r12d, esi                       ; status
    mov     r13, rdx                        ; fields
    mov     r14d, ecx                       ; count
    mov     r15, r8                         ; body
    mov     rbp, r9                         ; length
    mov     eax, [rbx + exchange.state]
    cmp     eax, X_IN_HANDLER
    je      .answerable
    cmp     eax, X_DEFERRED
    je      .answerable
    mov     eax, -EINVAL
    jmp     .out

.answerable:
    cmp     dword [rbx + exchange.kind], EK_QUIC
    je      .quic
    ; A 2xx to CONNECT would make the connection (HTTP/1.1) or the stream (HTTP/2) a tunnel,
    ; which this driver cannot carry until tunnels come (DESIGN.md, M6): its next octets would
    ; be parsed as requests. Refused like an invalid status, before anything is written, so the
    ; handler can still answer otherwise (501, 405, ...) and the exchange stays answerable.
    mov     rax, [rbx + exchange.request]
    cmp     word [rax + httpasm_request.method_id], HTTPASM_METHOD_CONNECT
    jne     .dispatch
    lea     eax, [r12 - 200]                ; r12d = the status
    cmp     eax, 100
    jae     .dispatch                       ; not 2xx: an ordinary answer
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    jmp     .out
.dispatch:
    cmp     dword [rbx + exchange.kind], EK_H3
    je      .h3                             ; (M4 step 7c: past the CONNECT rule, which HTTP/3 shares)
    cmp     dword [rbx + exchange.state], X_IN_HANDLER
    jne     .later

.now:
    ; Inside the handler, on the worker's thread: straight into the output.
    cmp     qword [rbx + exchange.stream], 0
    jne     .now_h2
    mov     rdi, [rbx + exchange.conn]
    movzx   esi, r12w
    mov     rdx, r13
    mov     ecx, r14d
    mov     r8, r15
    mov     r9, rbp
    sub     rsp, 16
    mov     qword [rsp], 0                  ; close: only as the request decides
    call    ha_conn_respond
    add     rsp, 16
    test    eax, eax
    jnz     .out
    mov     dword [rbx + exchange.state], X_RESPONDED
    jmp     .out
.now_h2:
    ; HTTP/2: HEADERS and as much DATA as the windows allow, on the stream.
    mov     rdi, [rbx + exchange.conn]
    mov     rsi, [rbx + exchange.stream]
    movzx   edx, r12w
    mov     rcx, r13
    mov     r8d, r14d
    mov     r9, r15
    sub     rsp, 16
    mov     [rsp], rbp                      ; the body's length
    call    ha_h2_respond
    add     rsp, 16
    test    eax, eax
    jnz     .out
    mov     dword [rbx + exchange.state], X_RESPONDED
    jmp     .out

.later:
    ; Any thread. Claim the exchange first, so two calls cannot both post.
    mov     eax, X_DEFERRED
    mov     ecx, X_POSTED
    lock cmpxchg [rbx + exchange.state], ecx
    jz      .claimed
    mov     eax, -EINVAL
    jmp     .out
.claimed:
    cmp     qword [rbx + exchange.stream], 0
    jne     .later_h2
    ; The response record. The Date is formatted on this thread: the worker's cached value
    ; belongs to the worker.
    lea     rdi, [rsp + httpasm_response_size]
    call    ha_date_format
    lea     rax, [rsp + httpasm_response_size]
    mov     [rsp + httpasm_response.date], rax
    mov     [rsp + httpasm_response.fields], r13
    mov     [rsp + httpasm_response.field_count], r14d
    mov     [rsp + httpasm_response.status], r12w
    mov     [rsp + httpasm_response.content_length], rbp
    mov     rcx, [rbx + exchange.conn]
    mov     al, [rcx + conn.request + httpasm_request.version]
    mov     [rsp + httpasm_response.request_version], al
    mov     ax, [rcx + conn.request + httpasm_request.method_id]
    mov     [rsp + httpasm_response.request_method], al
    mov     eax, HTTPASM_RESPONSE_LENGTH
    test    dword [rcx + conn.request + httpasm_request.flags], HTTPASM_REQUEST_KEEP_ALIVE
    jnz     .persists
    or      eax, HTTPASM_RESPONSE_CLOSE
.persists:
    mov     [rsp + httpasm_response.flags], eax
    ; (M4 step 7d) The server's HTTP/3 advertisement on an HTTPS connection's first final answer, as ha_conn_respond
    ; gives it (read on this thread: the start wrote it before any worker ran, and nothing writes it while the server
    ; runs). conn.advertised is read here, off the worker: an HTTP/1.1 connection has one deferred answer at most, so
    ; the worker writes no answer of its own meanwhile, and a stale 0 would only advertise once more.
    xor     eax, eax
    mov     [rsp + httpasm_response.alt_svc_length], eax
    mov     [rsp + httpasm_response.alt_svc], rax
    cmp     qword [rcx + conn.tls], 0
    je      .advertised
    cmp     dword [rcx + conn.advertised], 0
    jne     .advertised
    mov     rax, [rcx + conn.worker]
    mov     rax, [rax + worker.server]
    mov     edx, [rax + server.alt_svc_length]
    mov     [rsp + httpasm_response.alt_svc_length], edx
    lea     rax, [rax + server.alt_svc]
    mov     [rsp + httpasm_response.alt_svc], rax
.advertised:

    ; Serialize into a completion: its header, the response head, the body. The head's size is
    ; not known before writing it: start with 1 KiB and double until it fits.
    mov     r12d, 1024                      ; the room for the head (the status is in the record now)
.allocate:
    lea     rdi, [r12 + rbp + completion_size]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r13, rax                        ; the completion (the fields are in the record)
    lea     rdi, [r13 + completion_size]
    mov     rsi, r12
    mov     rdx, rsp
    call    httpasm_h1_write_response
    test    rax, rax
    jnz     .written
    mov     rdi, r13                        ; too small: twice the room
    call    free wrt ..plt
    shl     r12, 1
    jmp     .allocate
.written:
    js      .refused
    mov     r14, rax                        ; the head's length
    ; (M4 step 7d) The advertisement went with this answer (the server's, or the handler's own in its place): the
    ; connection's next answers go without it - a store of 1 to its own dword, which the worker only ever stores 1 to.
    ; Not after a 1xx (a handler may answer with one here): the writer left the value out of the interim answer.
    cmp     dword [rsp + httpasm_response.alt_svc_length], 0
    je      .marked
    cmp     word [rsp + httpasm_response.status], 200
    jb      .marked
    mov     rax, [rbx + exchange.conn]
    mov     dword [rax + conn.advertised], 1
.marked:
    test    dword [rsp + httpasm_response.flags], HTTPASM_RESPONSE_NO_BODY
    jnz     .no_body
    lea     rdi, [r13 + completion_size + r14]
    mov     rsi, r15
    mov     rcx, rbp
    rep     movsb
    add     r14, rbp
.no_body:
    mov     [r13 + completion.length], r14
    mov     dword [r13 + completion.kind], EK_TCP   ; (6b: its kind, beside .stream)
    mov     qword [r13 + completion.stream], 0  ; HTTP/1.1 (malloc'd: every field the worker
    mov     rax, [rbx + exchange.conn]          ; reads is set, this one decides the path)
    mov     [r13 + completion.conn], rax
    xor     ecx, ecx
    test    dword [rsp + httpasm_response.flags], HTTPASM_RESPONSE_CLOSE
    setnz   cl
    mov     [r13 + completion.close], ecx
    ; Post it: push onto the worker's lock-free stack, then ring the worker if it sleeps (the
    ; locked push orders the flag's load after it: ha_notify_worker says why that loses no wake).
    mov     rdi, [rax + conn.worker]
.push:
    mov     rax, [rdi + worker.queue]
    mov     [r13 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r13
    jnz     .push
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out
.refused:
    sub     rax, HTTPASM_ERROR_RULE         ; the writer's -rule as the rule's code, apart from errno's
    mov     r12, rax
    mov     rdi, r13
    call    free wrt ..plt
    mov     dword [rbx + exchange.state], X_DEFERRED   ; the caller may answer again, correctly
    mov     rax, r12
    jmp     .out

.later_h2:
    ; HTTP/2: the connection's HPACK encoder is the worker's alone, so this thread checks the
    ; answer (errors come back here, synchronously, as with HTTP/1.1) and posts copies of its
    ; fields and body; the worker encodes them (ha_h2_completion).
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    cmp     r12d, 200
    jb      .h2_refused
    cmp     r12d, 599
    ja      .h2_refused
    mov     rdi, r13
    mov     esi, r14d
    mov     edx, HA_CHECK_H2_RESPONSE
    call    ha_check_fields
    test    eax, eax
    jz      .h2_checked
    add     eax, HTTPASM_ERROR_RULE         ; the rule's code, -(HTTPASM_ERROR_RULE + rule)
    neg     eax
    jmp     .h2_refused
.h2_checked:
    ; One block: the completion, the records, their strings, the body.
    mov     eax, r14d
    shl     rax, 5
    lea     rdi, [rax + rbp + completion_size]
    mov     ecx, r14d
    mov     rdx, r13
.h2_strings:
    test    ecx, ecx
    jz      .h2_sized
    mov     eax, [rdx + httpasm_field.name_length]
    add     rdi, rax
    mov     eax, [rdx + httpasm_field.value_length]
    add     rdi, rax
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .h2_strings
.h2_sized:
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rsp + httpasm_response_size], rax      ; the completion (the date slot is unused here)
    mov     rdx, rax
    mov     rax, [rbx + exchange.conn]
    mov     [rdx + completion.conn], rax
    mov     rax, [rbx + exchange.stream]
    mov     [rdx + completion.stream], rax
    mov     dword [rdx + completion.kind], EK_TCP   ; (6b: its kind, beside .stream)
    mov     qword [rdx + completion.length], 0
    mov     dword [rdx + completion.close], 0
    mov     [rdx + completion.status], r12d
    mov     [rdx + completion.field_count], r14d
    lea     rdi, [rdx + completion_size]    ; the records
    mov     [rdx + completion.fields], rdi
    mov     eax, r14d
    shl     rax, 5
    lea     r8, [rdi + rax]                 ; the strings, after them
    mov     ecx, r14d
    mov     rsi, r13
.h2_copy:
    ; The record, then its strings into the block, the copy's pointers set to them. (No call in
    ; this loop: r9-r11 hold the caller's record, the copy and the records left.)
    test    ecx, ecx
    jz      .h2_body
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
    mov     r8, rdi                         ; the next strings go here
    lea     rdi, [r10 + httpasm_field_size]
    lea     rsi, [r9 + httpasm_field_size]
    mov     ecx, r11d
    dec     ecx
    jmp     .h2_copy
.h2_body:
    mov     rdx, [rsp + httpasm_response_size]
    mov     [rdx + completion.body], r8
    mov     [rdx + completion.body_length], rbp
    mov     rdi, r8
    mov     rsi, r15
    mov     rcx, rbp
    rep     movsb
    mov     r13, rdx                        ; post it, as HTTP/1.1's completions are
    mov     rax, [rbx + exchange.conn]
    mov     rdi, [rax + conn.worker]
.h2_push:
    mov     rax, [rdi + worker.queue]
    mov     [r13 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r13
    jnz     .h2_push
    call    ha_notify_worker                ; rings only a sleeping worker, as HTTP/1.1's push
    xor     eax, eax
    jmp     .out
.h2_refused:
    mov     dword [rbx + exchange.state], X_DEFERRED   ; the caller may answer again, correctly
    jmp     .out

.quic:
    ; (M4 step 6b) An exchange over QUIC (hq-interop: HTTP/0.9 has no status line, no fields): a
    ; 2xx's body goes on the stream with its FIN, any other status resets the stream with the status
    ; as its code (hq.asm); 200-599 alone - no interim answers, as HTTP/2's later path refuses them.
    ; Inside the handler it is written now; after a deferral it is posted, claimed as every answer.
    lea     eax, [r12 - 200]
    cmp     eax, 400
    jae     .quic_status
    cmp     dword [rbx + exchange.state], X_IN_HANDLER
    jne     .quic_later
    mov     rdi, rbx
    mov     esi, r12d
    mov     rdx, r15
    mov     rcx, rbp
    call    ha_hq_respond
    test    eax, eax
    jnz     .out                            ; -ENOMEM: nothing written, answerable again
    mov     dword [rbx + exchange.state], X_RESPONDED
    jmp     .out
.quic_later:
    mov     eax, X_DEFERRED
    mov     ecx, X_POSTED
    lock cmpxchg [rbx + exchange.state], ecx
    jz      .quic_claimed
    mov     eax, -EINVAL                    ; answered already, or never deferred
    jmp     .out
.quic_claimed:
    mov     rdi, rbx
    mov     esi, r12d
    mov     rdx, r15
    mov     rcx, rbp
    call    ha_hq_post
    test    eax, eax
    jz      .out
    mov     dword [rbx + exchange.state], X_DEFERRED   ; nothing posted: it may be answered again
    jmp     .out
.quic_status:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    jmp     .out

.h3:
    ; (M4 step 7c) HTTP/3: inside the handler the answer is written now (h3.asm's ha_h3_respond: HTTP/2's rules, its
    ; errors the caller's to fix), else claimed as every answer is and posted (ha_h3_post checks it on this thread
    ; first, so its errors come back here too, and the exchange may be answered again).
    cmp     dword [rbx + exchange.state], X_IN_HANDLER
    jne     .h3_later
    mov     rdi, rbx
    movzx   esi, r12w
    mov     rdx, r13
    mov     ecx, r14d
    mov     r8, r15
    mov     r9, rbp
    call    ha_h3_respond
    test    eax, eax
    jnz     .out                            ; nothing written: answerable again
    mov     dword [rbx + exchange.state], X_RESPONDED
    jmp     .out
.h3_later:
    mov     eax, X_DEFERRED
    mov     ecx, X_POSTED
    lock cmpxchg [rbx + exchange.state], ecx
    jz      .h3_claimed
    mov     eax, -EINVAL                    ; answered already, or never deferred
    jmp     .out
.h3_claimed:
    mov     rdi, rbx
    movzx   esi, r12w
    mov     rdx, r13
    mov     ecx, r14d
    mov     r8, r15
    mov     r9, rbp
    call    ha_h3_post
    test    eax, eax
    jz      .out
    mov     dword [rbx + exchange.state], X_DEFERRED   ; nothing posted: it may be answered again
    jmp     .out

.no_memory:
    mov     dword [rbx + exchange.state], X_DEFERRED
    mov     eax, -ENOMEM
.out:
    add     rsp, httpasm_response_size + 40
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_exchange_refuse(httpasm_exchange *exchange, uint16_t status, uint32_t retry_after)
;   Refuses the request unprocessed, the way its version refuses (the owner's pick for overload,
;   docs/DESIGN.md section 7): HTTP/1.1 answers status (400-599: 503 for an overloaded server, RFC
;   9110 15.6.4; 429 for a client asking too much, RFC 6585 4), explained as the server's own
;   refusals are - its reason phrase as text/plain (RFC9110-15.5-1#1, 15.6-1#1, RFC6585-4-p2#1)
;   - and, when retry_after is not 0, Retry-After: retry_after seconds (RFC 9110 10.2.3); HTTP/2
;   resets the stream with REFUSED_STREAM (RFC 9113 8.7: not processed, so the client may retry
;   it, a POST included), whatever the status - a status would tell the client it was handled;
;   (M4 step 7c) HTTP/3 likewise resets our side of the stream with H3_REQUEST_REJECTED
;   (RFC9114-4.1.1-3), posted as HTTP/2's is.
;   Inside the handler or after httpasm_exchange_defer, from any thread; once, as an answer is.
;   HTTP/2's reset is posted, inside the handler too (the stream's state is the worker's: it
;   resets the stream at its turn's end, ha_h2_completion reading status 0 as the refusal), so a
;   handler that refuses returns as one that deferred and was answered.
;   Returns 0; -EINVAL when the status is not 400-599, or the exchange was answered already or
;   never deferred outside its handler; -ENOMEM (nothing sent: it may be refused or answered again).
;   The caller vouches that nothing acted on the request: RFC 9113 8.7-5 lets a server say a
;   stream was not processed only when it can guarantee it (the client may send it again), and
;   only the caller knows (httpasm.h's footgun). The library's own caller - a full ring
;   (server.asm's deliver_refuse) - refuses before anything saw the request.
; -----------------------------------------------------------------------------
XR_FIELDS   equ 0       ; httpasm_field[2] (64): Content-Type when the status has a phrase, Retry-After
XR_DIGITS   equ 64      ; Retry-After's value: up to 10 digits (a uint32_t), ending at XR_DIGITS + 10
XR_STATE    equ 76      ; HTTP/2: the state the claim found, restored if no memory is left
XR_KIND     equ 80      ; (M4 step 7c) the posted refusal's completion.kind: EK_TCP (HTTP/2) or EK_H3
XR_WORKER   equ 88      ; (7c) the worker it is posted to: its connection's, by the connection's kind
XR_FRAME    equ 96      ; entered at 8 past 16, one push: 96 more leaves rsp aligned for the calls

global httpasm_exchange_refuse:function (httpasm_exchange_refuse.end - httpasm_exchange_refuse)
align 16
httpasm_exchange_refuse:
    push    rbx
    sub     rsp, XR_FRAME
    mov     rbx, rdi                        ; the exchange
    movzx   esi, si                         ; a uint16_t: the register's upper bits are not the caller's promise
    lea     eax, [rsi - 400]
    cmp     eax, 200
    jae     .invalid                        ; not a client or server error: no refusal
    cmp     dword [rbx + exchange.kind], EK_QUIC
    je      .quic
    cmp     dword [rbx + exchange.kind], EK_H3
    je      .h3
    cmp     qword [rbx + exchange.stream], 0
    jne     .h2
    ; HTTP/1.1: an ordinary answer, so httpasm_exchange_respond decides the rest (now or posted,
    ; the states, HEAD's missing body, the framing). The registers carry it across the leaf
    ; ha_status_reason (rax, rcx, rdx only): esi the status, r8 and r9 the phrase, r11d the delay.
    mov     r11d, edx                       ; retry_after
    mov     edi, esi
    call    ha_status_reason                ; rax = the phrase (valid even when empty), edx = its length
    mov     r8, rax                         ; the body: the phrase
    mov     r9d, edx
    xor     ecx, ecx                        ; the fields so far
    test    r9d, r9d
    jz      .no_reason                      ; a status with no registered phrase: nothing to explain
    lea     rax, [rel s_content_type]
    mov     [rsp + XR_FIELDS + httpasm_field.name], rax
    lea     rax, [rel s_text_plain]
    mov     [rsp + XR_FIELDS + httpasm_field.value], rax
    mov     dword [rsp + XR_FIELDS + httpasm_field.name_length], 12
    mov     dword [rsp + XR_FIELDS + httpasm_field.value_length], 10
    mov     dword [rsp + XR_FIELDS + httpasm_field.id], 0       ; id and flags: none
    mov     dword [rsp + XR_FIELDS + httpasm_field.reserved], 0
    mov     ecx, 1
.no_reason:
    test    r11d, r11d
    jz      .answer
    ; The seconds in decimal, written backwards from the digits' end (div uses eax and edx).
    mov     eax, r11d
    lea     r10, [rsp + XR_DIGITS + 10]
    mov     r11d, 10
.digit:
    xor     edx, edx
    div     r11d
    add     dl, '0'
    dec     r10
    mov     [r10], dl
    test    eax, eax
    jnz     .digit
    mov     eax, ecx
    shl     eax, 5                          ; its record: after the Content-Type's, if there is one
    lea     rdi, [rsp + XR_FIELDS + rax]
    lea     rax, [rel s_retry_after]
    mov     [rdi + httpasm_field.name], rax
    mov     [rdi + httpasm_field.value], r10
    mov     dword [rdi + httpasm_field.name_length], 11
    lea     rax, [rsp + XR_DIGITS + 10]
    sub     rax, r10
    mov     [rdi + httpasm_field.value_length], eax
    mov     dword [rdi + httpasm_field.id], 0
    mov     dword [rdi + httpasm_field.reserved], 0
    inc     ecx
.answer:
    mov     rdi, rbx
    lea     rdx, [rsp + XR_FIELDS]          ; the fields (read up to ecx)
    call    httpasm_exchange_respond        ; esi, ecx, r8, r9 as set; its answer is this function's
    jmp     .out

.h3:
    ; (M4 step 7c) HTTP/3 refuses as HTTP/2 does, its completion of its own kind: the worker resets
    ; our side of the stream with H3_REQUEST_REJECTED (h3.asm's ha_h3_completion: RFC 9114 4.1.1's
    ; code for a request nothing processed, which the client may send again). Its .conn is a QUIC
    ; connection (qconn), whose worker sits where a TCP connection's does not: each kind names its
    ; worker here, and the post below takes it from the frame.
    mov     dword [rsp + XR_KIND], EK_H3
    mov     rax, [rbx + exchange.conn]
    mov     rax, [rax + qconn.worker]
    mov     [rsp + XR_WORKER], rax
    jmp     .claim
.h2:
    mov     dword [rsp + XR_KIND], EK_TCP
    mov     rax, [rbx + exchange.conn]
    mov     rax, [rax + conn.worker]
    mov     [rsp + XR_WORKER], rax
.claim:
    ; Claimed first, as an answer is, so a refusal cannot race another thread's answer: from
    ; X_DEFERRED (any thread) or X_IN_HANDLER (only the handler's own thread holds that state).
    mov     eax, X_DEFERRED
    mov     ecx, X_POSTED
    lock cmpxchg [rbx + exchange.state], ecx
    jz      .claimed                        ; eax = X_DEFERRED, the state found
    cmp     eax, X_IN_HANDLER
    jne     .invalid                        ; answered already, or not deferred outside its handler
    mov     dword [rbx + exchange.state], X_POSTED
.claimed:
    mov     [rsp + XR_STATE], eax
    mov     edi, completion_size
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    ; The refusal's completion: status 0 (no answer has it), nothing else to carry.
    mov     ecx, [rsp + XR_KIND]
    mov     [rax + completion.kind], ecx    ; (6b: its kind, beside .stream; 7c: HTTP/3's own)
    mov     rcx, [rbx + exchange.conn]
    mov     [rax + completion.conn], rcx
    mov     rcx, [rbx + exchange.stream]
    mov     [rax + completion.stream], rcx
    xor     ecx, ecx
    mov     [rax + completion.length], rcx
    mov     [rax + completion.fields], rcx
    mov     [rax + completion.body], rcx
    mov     [rax + completion.body_length], rcx
    mov     [rax + completion.close], ecx
    mov     [rax + completion.status], ecx
    mov     [rax + completion.field_count], ecx
    mov     rdx, rax
    mov     rdi, [rsp + XR_WORKER]
.push:
    ; Posted as every answer is: onto the worker's lock-free stack, ringing it only if it sleeps.
    mov     rax, [rdi + worker.queue]
    mov     [rdx + completion.next], rax
    lock cmpxchg [rdi + worker.queue], rdx
    jnz     .push
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out
.no_memory:
    ; Nothing was posted: the exchange goes back to the state the claim found (the handler can
    ; still answer it, or refuse it again).
    mov     eax, [rsp + XR_STATE]
    mov     [rbx + exchange.state], eax
    mov     eax, -ENOMEM
    jmp     .out
.quic:
    ; (M4 step 6b) Over QUIC (hq-interop) a refusal is an answer of its status: the stream reset with
    ; it as the code (hq.asm) - HTTP/0.9 has nothing else to say it with. httpasm_exchange_respond
    ; decides now or posted, and the states. (esi: the status still.)
    mov     rdi, rbx
    xor     edx, edx                        ; no fields
    xor     ecx, ecx
    xor     r8d, r8d                        ; no body
    xor     r9d, r9d
    call    httpasm_exchange_respond
    jmp     .out
.invalid:
    mov     eax, -EINVAL
.out:
    add     rsp, XR_FRAME
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; httpasm_exchange *httpasm_exchange_push(httpasm_exchange *exchange, const httpasm_request *promised)
;   (M4 step 8) Server push (httpasm.h): the promise goes out on the exchange's stream, and the
;   promised exchange comes back to be answered. HTTP/2's side is h2.asm's (ha_h2_push: in the
;   handler at once, after a defer posted to the worker). NULL for no promised request, for an
;   exchange neither in its handler nor deferred (answered, or its answer posted: its stream may
;   be ending), and where the version has no push: HTTP/1.1, hq-interop.
;   Called from the exchange's own thread: its state is the caller's to read here (ha_h2_push
;   claims a deferred one before posting).
; -----------------------------------------------------------------------------
global httpasm_exchange_push:function (httpasm_exchange_push.end - httpasm_exchange_push)
align 16
httpasm_exchange_push:
    test    rsi, rsi
    jz      .none
    mov     eax, [rdi + exchange.state]
    cmp     eax, X_IN_HANDLER
    je      .answerable
    cmp     eax, X_DEFERRED
    jne     .none
.answerable:
    cmp     dword [rdi + exchange.kind], EK_TCP
    jne     .none                           ; hq-interop (EK_QUIC) has no push; HTTP/3's is 8b's
    cmp     qword [rdi + exchange.stream], 0
    je      .none                           ; HTTP/1.1 has no push
    jmp     ha_h2_push                      ; (a tail call: its answer is ours)
.none:
    xor     eax, eax
    ret
.end:

section .rodata
; An HTTP/1.1 refusal's fields (httpasm_exchange_refuse), spelled as connection.asm's own refusals.
s_content_type: db "Content-Type"
s_text_plain:   db "text/plain"
s_retry_after:  db "Retry-After"
