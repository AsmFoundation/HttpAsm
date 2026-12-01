; =============================================================================
; exchange.asm - the C ABI a handler uses: the request, its body and trailers, and the answer,
; either at once (inside the handler) or later from any thread (after httpasm_exchange_defer).
;
; At once: the response is written straight into the connection's output buffer, on the
; worker's thread. Later: the caller's thread serializes the response itself (the writer is
; pure: no worker state is touched), posts it to the connection's worker on a lock-free stack,
; and rings the worker's eventfd. The worker appends the octets and resumes the connection.
; Pipelined requests behind a deferred one wait for it: responses leave in request order.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

extern ha_wake_worker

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
    mov     rax, [rax + conn.tls]
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_exchange_peer(const httpasm_exchange *exchange, uint32_t *address, uint16_t *port)
;   (Phase G) The client the exchange's connection came from, as accept4 reported it when the
;   connection was accepted (accept_all keeps it in conn.peer_*): the same for every request of
;   the connection, HTTP/2's streams included, and valid while the exchange is (a zombie
;   connection's memory stays until its answer).
;   In: rdi = exchange, rsi = address out (or NULL), rdx = port out (or NULL).
;   Out: eax = 0, or -EINVAL for a NULL exchange (nothing written).
; -----------------------------------------------------------------------------
global httpasm_exchange_peer:function (httpasm_exchange_peer.end - httpasm_exchange_peer)
align 16
httpasm_exchange_peer:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    mov     rcx, [rdi + exchange.conn]
    test    rsi, rsi
    jz      .port
    mov     eax, [rcx + conn.peer_address]
    mov     [rsi], eax
.port:
    test    rdx, rdx
    jz      .done
    mov     eax, [rcx + conn.peer_port]
    mov     [rdx], ax
.done:
    xor     eax, eax
.out:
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
;   and Connection), and the body (none for HEAD, 1xx, 204, 304: such a body is never read, and
;   may be NULL; HEAD's length is its Content-Length, what GET would send - phase G, so a proxy
;   relays an upstream's HEAD answer without octets it never had). Inside the handler, or after
;   httpasm_exchange_defer from any thread; once. Inside an upstream done() (phase G: the
;   exchange is X_CALLBACK, on its own worker) the answer is built as a deferred one is and
;   applied at once (ha_completion_apply), not posted; the caller of done() drives it out.
;   Returns 0; -HTTPASM_ERROR_* when the writer refused the status or a field (nothing is sent,
;   and the exchange may be answered again), -HTTPASM_ERROR_STATUS also for a 2xx to CONNECT
;   (a tunnel, not carried before M6); -EINVAL when it was already answered, never deferred
;   outside its handler, or sent to an upstream and not in its done() (X_UPSTREAM); -ENOMEM.
;   The fields and body are copied before this returns: the caller may free them.
; -----------------------------------------------------------------------------
; The frame's last 8 octets (after the response record and the Date): 1 when the answer is applied
; on the worker inside an upstream done() rather than posted (phase G, upstream.asm); then 1 when
; the answer sends its body, 0 when it sends none (HEAD, 1xx, 204, 304): the deferred paths then
; neither copy the body nor make room for it.
RESPOND_APPLY       equ httpasm_response_size + 32
RESPOND_BODY        equ httpasm_response_size + 36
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
    cmp     eax, X_CALLBACK                 ; inside an upstream done(), on its own worker
    je      .answerable
    mov     eax, -EINVAL                    ; (X_UPSTREAM too: only its done() may answer it)
    jmp     .out

.answerable:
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
    mov     eax, -HTTPASM_ERROR_STATUS
    jmp     .out
.dispatch:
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
    ; Inside an upstream done() (X_CALLBACK): the exchange's own worker, alone with it, claims it
    ; without a race and applies the answer itself instead of posting it (RESPOND_APPLY: the
    ; post sites below, and the refusals, which give the exchange back to done()).
    mov     dword [rsp + RESPOND_APPLY], 0
    cmp     dword [rbx + exchange.state], X_CALLBACK
    jne     .claim
    mov     dword [rbx + exchange.state], X_POSTED
    mov     dword [rsp + RESPOND_APPLY], 1
    jmp     .claimed
.claim:
    ; Any thread. Claim the exchange first, so two calls cannot both post.
    mov     eax, X_DEFERRED
    mov     ecx, X_POSTED
    lock cmpxchg [rbx + exchange.state], ecx
    jz      .claimed
    mov     eax, -EINVAL
    jmp     .out
.claimed:
    ; (Phase G) Whether the answer sends its body: not for HEAD (its length is the Content-Length,
    ; what GET would send), 1xx, 204 or 304 (RFC 9110 6.4.1, 9.3.2). Such a body is neither copied
    ; nor given room below, so it may be NULL, or shorter than length: a proxy answers an
    ; upstream's HEAD with its declared length and no octets. (The writers leave the body out in
    ; these cases and more - a 2xx to CONNECT, refused above - so nothing they send is missing.)
    mov     dword [rsp + RESPOND_BODY], 0
    mov     rax, [rbx + exchange.request]
    cmp     word [rax + httpasm_request.method_id], HTTPASM_METHOD_HEAD
    je      .body_decided
    cmp     r12d, 200
    jb      .body_decided
    cmp     r12d, 204
    je      .body_decided
    cmp     r12d, 304
    je      .body_decided
    mov     dword [rsp + RESPOND_BODY], 1
.body_decided:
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
    xor     eax, eax
    mov     [rsp + httpasm_response.reserved], eax
    mov     [rsp + httpasm_response.reserved2], rax

    ; Serialize into a completion: its header, the response head, the body. The head's size is
    ; not known before writing it: start with 1 KiB and double until it fits.
    mov     r12d, 1024                      ; the room for the head (the status is in the record now)
.allocate:
    xor     eax, eax
    cmp     dword [rsp + RESPOND_BODY], 0
    cmovne  rax, rbp                        ; the body's room: none when it is not sent
    lea     rdi, [r12 + rax + completion_size]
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
    test    dword [rsp + httpasm_response.flags], HTTPASM_RESPONSE_NO_BODY
    jnz     .no_body
    lea     rdi, [r13 + completion_size + r14]
    mov     rsi, r15
    mov     rcx, rbp
    rep     movsb
    add     r14, rbp
.no_body:
    mov     [r13 + completion.length], r14
    mov     qword [r13 + completion.stream], 0  ; HTTP/1.1 (malloc'd: every field the worker
    mov     rax, [rbx + exchange.conn]          ; reads is set, this one decides the path)
    mov     [r13 + completion.conn], rax
    xor     ecx, ecx
    test    dword [rsp + httpasm_response.flags], HTTPASM_RESPONSE_CLOSE
    setnz   cl
    mov     [r13 + completion.close], ecx
    cmp     dword [rsp + RESPOND_APPLY], 0
    jne     .apply
    ; Post it: push onto the worker's lock-free stack, then ring the worker.
    mov     rdi, [rax + conn.worker]
.push:
    mov     rax, [rdi + worker.queue]
    mov     [r13 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r13
    jnz     .push
    call    ha_wake_worker
    xor     eax, eax
    jmp     .out
.apply:
    ; Inside an upstream done(), on the exchange's own worker: applied now, with no post and no
    ; eventfd (ha_completion_apply), and not driven: the caller of done() drives the connection
    ; once done() returned (upstream.asm). worker.cb_answered tells it so; the exchange is not
    ; read again after this, since an HTTP/2 stream's answer may free its stream.
    mov     rax, [rbx + exchange.conn]
    mov     rax, [rax + conn.worker]
    mov     dword [rax + worker.cb_answered], 1
    mov     rdi, r13
    xor     esi, esi
    call    ha_completion_apply
    xor     eax, eax
    jmp     .out
.refused:
    mov     r12, rax                        ; -HTTPASM_ERROR_*
    mov     rdi, r13
    call    free wrt ..plt
    call    .give_back                      ; the caller may answer again, correctly
    mov     rax, r12
    jmp     .out

.later_h2:
    ; HTTP/2: the connection's HPACK encoder is the worker's alone, so this thread checks the
    ; answer (errors come back here, synchronously, as with HTTP/1.1) and posts copies of its
    ; fields and body; the worker encodes them (ha_h2_completion).
    mov     eax, -HTTPASM_ERROR_STATUS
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
    neg     eax
    jmp     .h2_refused
.h2_checked:
    ; One block: the completion, the records, their strings, the body (when it is sent).
    xor     ecx, ecx
    cmp     dword [rsp + RESPOND_BODY], 0
    cmovne  rcx, rbp
    mov     eax, r14d
    shl     rax, 5
    lea     rdi, [rax + rcx + completion_size]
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
    mov     [rdx + completion.body_length], rbp     ; declared: HEAD's content-length too
    xor     ecx, ecx
    cmp     dword [rsp + RESPOND_BODY], 0
    cmovne  rcx, rbp                        ; copied: nothing when it is not sent (the worker's
    mov     rdi, r8                         ; ha_h2_respond never reads it then)
    mov     rsi, r15
    COPY_OCTETS
    mov     r13, rdx                        ; post it, as HTTP/1.1's completions are
    cmp     dword [rsp + RESPOND_APPLY], 0
    jne     .apply                          ; (or apply it: inside an upstream done())
    mov     rax, [rbx + exchange.conn]
    mov     rdi, [rax + conn.worker]
.h2_push:
    mov     rax, [rdi + worker.queue]
    mov     [r13 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r13
    jnz     .h2_push
    call    ha_wake_worker
    xor     eax, eax
    jmp     .out
.h2_refused:
    mov     r12, rax
    call    .give_back                      ; the caller may answer again, correctly
    mov     rax, r12
    jmp     .out

.no_memory:
    call    .give_back
    mov     eax, -ENOMEM
    jmp     .out

.give_back:
    ; A refused or failed answer gives the exchange back as it was: deferred, or inside its
    ; upstream done() (RESPOND_APPLY) - so the caller may answer again, correctly. A local call
    ; (one return address): the frame's slots sit 8 octets higher here.
    mov     ecx, X_DEFERRED
    mov     edx, X_CALLBACK
    cmp     dword [rsp + 8 + RESPOND_APPLY], 0
    cmovne  ecx, edx
    mov     [rbx + exchange.state], ecx
    ret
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
