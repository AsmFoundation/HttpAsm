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
; Pipelined requests behind a deferred one wait for it: responses leave in request order. (With ring delivery
; those that may be worked on side by side are deferred together, and their answers put in that order: connection.asm.)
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
; void *httpasm_exchange_connection_state(httpasm_exchange *exchange, void *state)
;   (2026-12-31) What the program keeps with the exchange's connection (conn.kept), from any thread while the exchange is: with a NULL state, it as it is; else
;   the state is kept if there is none yet, by a compare-exchange, for requests of one connection may come here at once. The first stays for the
;   connection's life. Returns what is kept now: the caller's, or that of whoever came first.
; -----------------------------------------------------------------------------
global httpasm_exchange_connection_state:function (httpasm_exchange_connection_state.end - httpasm_exchange_connection_state)
align 16
httpasm_exchange_connection_state:
    mov     rax, [rdi + exchange.conn]
    lea     rcx, [rax + qconn.kept]
    lea     rdx, [rax + conn.kept]
    cmp     dword [rdi + exchange.kind], EK_QUIC
    cmovb   rcx, rdx                        ; (a qconn's layout is not a conn's)
    test    rsi, rsi
    jz      .as_it_is
    xor     eax, eax
    lock cmpxchg [rcx], rsi                 ; (rax: 0 where ours is kept, else the one that is)
    cmovz   rax, rsi
    ret
.as_it_is:
    mov     rax, [rcx]
    ret
.end:

; QUIC_PATH reg: reg = the path of an exchange over QUIC (rdi) as its request went to the program: its stream's own copy, for the connection may move, or
; end, while the program's threads ask. Clobbers rax.
%macro QUIC_PATH 1
    mov     %1, [rdi + exchange.stream]
    lea     rax, [%1 + h3stream.path]
    lea     %1, [%1 + hqstream.path]
    cmp     dword [rdi + exchange.kind], EK_H3
    cmove   %1, rax
%endmacro

; -----------------------------------------------------------------------------
; int httpasm_exchange_peer(const httpasm_exchange *exchange, httpasm_address *peer)
;   (Phase G) The client the exchange's connection came from, as accept4 reported it when the
;   connection was accepted (accept_all keeps it in conn.peer): the same for every request of
;   the connection, HTTP/2's streams included, and valid while the exchange is (a zombie
;   connection's memory stays until its answer). (2026-12-18, one address type everywhere: either
;   family whole, as an httpasm_address - an IPv6 client got -EAFNOSUPPORT and no address before.)
;   (2026-12-31) Over QUIC, where a connection may move: the address that the client had as this request went to the program.
;   In: rdi = exchange, rsi = the address out.
;   Out: eax = 0; -EINVAL for a NULL exchange or out (nothing written). Clobbers rcx.
; -----------------------------------------------------------------------------
global httpasm_exchange_peer:function (httpasm_exchange_peer.end - httpasm_exchange_peer)
align 16
httpasm_exchange_peer:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out                            ; nowhere to write it: refused, as a NULL exchange
    cmp     dword [rdi + exchange.kind], EK_QUIC
    jae     .quic
    mov     rcx, [rdi + exchange.conn]
    add     rcx, conn.peer
.copy:
    ; The 24 octets as accept_all wrote them, or as the path has them: family, port, scope id, address.
    mov     rax, [rcx]
    mov     [rsi], rax
    mov     rax, [rcx + 8]
    mov     [rsi + 8], rax
    mov     rax, [rcx + 16]
    mov     [rsi + 16], rax
    xor     eax, eax
    times -(httpasm_address_size != 24) db 0    ; (the three moves above are the whole address)
.out:
    ret
.quic:
    QUIC_PATH rcx
    add     rcx, httpasm_quic_path.remote
    jmp     .copy
.end:

; -----------------------------------------------------------------------------
; int httpasm_exchange_local(const httpasm_exchange *exchange, httpasm_address *local)
;   (2026-12-31) The address of this server's that the exchange's client speaks to. Over QUIC it is the path's, as the peer's. Over TCP the
;   kernel is asked, on the caller's thread, each time: a server on one address knows it already, and one on all of them hears this question seldom, while
;   an accept that kept the answer would pay a system call for every connection.
;   The connection's worker may close the descriptor meanwhile, and the number then be another connection's. ha_conn_close takes it out of the connection
;   before it closes it: so whoever finds the same number there behind the call as before it has asked about this connection (x86 shows one thread's
;   stores to the others in their order, and a thread's loads stay in theirs).
;   In: rdi = exchange, rsi = the address out.
;   Out: eax = 0; -ENOTCONN: over TCP, the connection is closed (its client went, and a deferred exchange is left of it), or the kernel says nothing (a
;   seccomp filter); -EINVAL for a NULL exchange or out. Nothing written then. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
EL_ADDRESS  equ 0       ; sockaddr_in6's room, for either family
EL_LENGTH   equ 32
EL_FRAME    equ 40      ; entered at 8 past 16: 40 more is 16-aligned (system calls alone: kept for any later call)
global httpasm_exchange_local:function (httpasm_exchange_local.end - httpasm_exchange_local)
align 16
httpasm_exchange_local:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out
    cmp     dword [rdi + exchange.kind], EK_QUIC
    jae     .quic
    sub     rsp, EL_FRAME
    mov     r8, rsi
    mov     r9, [rdi + exchange.conn]
    mov     edi, [r9 + conn.fd]
    test    edi, edi
    js      .gone                           ; closed already (the kernel would say as much of no descriptor)
    mov     dword [rsp + EL_LENGTH], SOCKADDR_IN6_SIZE
    lea     rsi, [rsp + EL_ADDRESS]
    lea     rdx, [rsp + EL_LENGTH]
    mov     eax, SYS_getsockname
    syscall                                 ; (it keeps rdi, r8 and r9)
    cmp     edi, [r9 + conn.fd]
    jne     .gone                           ; closed meanwhile: whose address that is, nobody knows
    test    eax, eax
    js      .gone
    movzx   eax, word [rsp + EL_ADDRESS]    ; as accept_all keeps the client's: the family, the port in our octets' order, then the address by the family
    movzx   ecx, word [rsp + EL_ADDRESS + 2]
    xchg    cl, ch
    mov     [r8 + httpasm_address.family], ax
    mov     [r8 + httpasm_address.port], cx
    cmp     eax, AF_INET6
    jne     .four
    mov     ecx, [rsp + EL_ADDRESS + 24]
    mov     [r8 + httpasm_address.scope_id], ecx
    mov     rax, [rsp + EL_ADDRESS + 8]
    mov     [r8 + httpasm_address.address], rax
    mov     rax, [rsp + EL_ADDRESS + 16]
    mov     [r8 + httpasm_address.address + 8], rax
    jmp     .told
.four:
    mov     eax, [rsp + EL_ADDRESS + 4]     ; (its other three quarters go to 0 with the load)
    mov     [r8 + httpasm_address.address], rax
    mov     qword [r8 + httpasm_address.address + 8], 0
    mov     dword [r8 + httpasm_address.scope_id], 0
.told:
    xor     eax, eax
    add     rsp, EL_FRAME
.out:
    ret
.gone:
    mov     eax, -ENOTCONN_DRIVER
    add     rsp, EL_FRAME
    ret
.quic:
    ; The path's scope is the interface that the client's datagrams came in by, whatever the address (IPV6_PKTINFO), and an answer goes out by it. An
    ; address has one where it is link-local, as the kernel tells it over TCP: ::1 with a scope would be equal to no program's ::1.
    QUIC_PATH rcx
    mov     rax, [rcx + httpasm_quic_path.local]    ; the family and the port, and the scope id in its upper half
    mov     rdx, [rcx + httpasm_quic_path.local + 8]
    mov     r8d, edx
    and     r8d, 0xc0ff                     ; fe80::/10, the address's first octet lowest (an IPv4 address that looks like it has no scope anyway)
    cmp     r8d, 0x80fe
    je      .scoped
    mov     eax, eax                        ; (the upper half goes)
.scoped:
    mov     [rsi], rax
    mov     [rsi + 8], rdx
    mov     rax, [rcx + httpasm_quic_path.local + 16]
    mov     [rsi + 16], rax
    xor     eax, eax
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
;   relays an upstream's HEAD answer without octets it never had -, or HTTPASM_LENGTH_UNKNOWN, and
;   then it has none). Inside the handler, or after
;   httpasm_exchange_defer from any thread; once. Inside an upstream done() (phase G: the
;   exchange is X_CALLBACK, on its own worker) the answer is built as a deferred one is and
;   applied at once (ha_completion_apply), not posted; the caller of done() drives it out.
;   Returns 0; -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*) when the writer refused the
;   status or a field (nothing is sent, and the exchange may be answered again), STATUS's also
;   for a 2xx to CONNECT (a tunnel, not carried before M6); -EINVAL when it was already
;   answered, never deferred outside its handler, or sent to an upstream and not in its done()
;   (X_UPSTREAM); -ENOMEM - never inside a done() for an answer with neither fields nor content (M5's
;   client, C5: .spare), which so is always left to a caller that must say something. The rules alone
;   (1 to 37) were errno's numbers too until M3 step 7d: -12 was FIELD_VALUE and ENOMEM, -22 TE_UNKNOWN
;   and EINVAL.
;   The fields and body are copied before this returns: the caller may free them.
; -----------------------------------------------------------------------------
; The frame's last 8 octets (after the response record and the Date): 1 when the answer is applied
; on the worker inside an upstream done() rather than posted (phase G, upstream.asm); then 1 when
; the answer sends its body, 0 when it sends none (HEAD, 1xx, 204, 304): the deferred paths then
; neither copy the body nor make room for it.
RESPOND_APPLY       equ httpasm_response_size + 32
RESPOND_BODY        equ httpasm_response_size + 36
RESPOND_LOAN        equ httpasm_response_size + 40      ; the body's loan, or 0: it is neither copied then nor given room, RESPOND_BODY 0
RESPOND_FRAME       equ httpasm_response_size + 56      ; response (48) + date (32) + the slots above + 8: rsp aligned
; ha_respond_loan: the same function for a body that stays where it is (httpasm_exchange_respond_borrowed, loan.asm, which says which bodies): r10 = its
;   loan. An answer that returns 0 has taken it, and ends it (ha_loan_over); after any other result it is the caller's still.
global httpasm_exchange_respond:function (ha_respond_loan.end - httpasm_exchange_respond)
global ha_respond_loan:function hidden (ha_respond_loan.end - ha_respond_loan)
align 16
httpasm_exchange_respond:
    xor     r10d, r10d                      ; copied
ha_respond_loan:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RESPOND_FRAME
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
    cmp     rbp, HTTPASM_LENGTH_UNKNOWN
    je      .length_unknown
.length_said:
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
    mov     [rsp], r10                      ; the loan, or 0: close only as the request decides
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
    mov     [rsp + 8], r10                  ; its loan, or 0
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
    ;   Nor is a lent one, which goes from where it lies: the answer carries its loan.
    mov     [rsp + RESPOND_LOAN], r10
    mov     dword [rsp + RESPOND_BODY], 0
    test    r10, r10
    jnz     .body_decided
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
    ; The response record.
    lea     rdi, [rsp + httpasm_response_size]
    mov     rsi, [rbx + exchange.conn]
    mov     rsi, [rsi + conn.worker]
    call    ha_date_now
    lea     rax, [rsp + httpasm_response_size]
    mov     [rsp + httpasm_response.date], rax
    mov     [rsp + httpasm_response.fields], r13
    mov     [rsp + httpasm_response.field_count], r14d
    mov     [rsp + httpasm_response.status], r12w
    mov     [rsp + httpasm_response.content_length], rbp
    mov     rcx, [rbx + exchange.request]   ; (its own: one of a pipeline's is not the connection's)
    mov     al, [rcx + httpasm_request.version]
    mov     [rsp + httpasm_response.request_version], al
    mov     ax, [rcx + httpasm_request.method_id]
    mov     [rsp + httpasm_response.request_method], al
    xor     eax, eax
    cmp     rbp, HTTPASM_LENGTH_UNKNOWN     ; (a HEAD's alone: .length_unknown)
    setne   al                              ; HTTPASM_RESPONSE_LENGTH
    test    dword [rcx + httpasm_request.flags], HTTPASM_REQUEST_KEEP_ALIVE
    jnz     .persists
    or      eax, HTTPASM_RESPONSE_CLOSE
.persists:
    mov     [rsp + httpasm_response.flags], eax
    mov     rcx, [rbx + exchange.conn]
    ; (M4 step 7d) The server's HTTP/3 advertisement on an HTTPS connection's first final answer, as ha_conn_respond
    ; gives it (read on this thread: the start wrote it before any worker ran, and nothing writes it while the server
    ; runs). conn.advertised is read here, off the worker, which writes no answer of its own to an HTTP/1.1 connection while
    ; one is deferred. A stale 0 would only advertise once more, as do two threads that answer one pipeline's requests at once.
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

    ; Serialize into a completion: its header, the response head, the body. Where that fits it goes into the exchange's own room (exchange.room),
    ; which costs nothing. A block of malloc's costs most where one thread takes it and another gives it back, as here: the
    ; heap then grew and shrank with every batch of answers, page faults included (a sixth of a pipelined request's cost until 2026-12-28).
    xor     ecx, ecx
    cmp     dword [rsp + RESPOND_BODY], 0
    cmovne  rcx, rbp                        ; the body's octets: none when it is not sent
    mov     esi, [rbx + exchange.room_octets]
    sub     rsi, completion_size
    jbe     .no_room                        ; (none at all)
    sub     rsi, rcx
    jbe     .no_room                        ; the body alone is longer
    mov     r13, [rbx + exchange.room]      ; the completion (the fields are in the record)
    mov     qword [r13 + completion.lent], 1    ; (.part, its upper half, 0: a whole answer, here and wherever one is made)
    lea     rdi, [r13 + completion_size]
    mov     rdx, rsp
    call    httpasm_h1_write_response
    test    rax, rax
    jnz     .written                        ; there, or refused
.no_room:
    ; Its own block. The head's size is not known before writing it: start with 1 KiB and double until it fits.
    mov     r12d, HA_ANSWER_HEAD            ; the room for the head (the status is in the record now)
.allocate:
    xor     eax, eax
    cmp     dword [rsp + RESPOND_BODY], 0
    cmovne  rax, rbp                        ; the body's room: none when it is not sent
    lea     rdi, [r12 + rax + completion_size]
    call    malloc wrt ..plt
    xor     ecx, ecx                        ; malloc's: completion.lent 0
    test    rax, rax
    jnz     .allocated
    call    .spare                          ; (a head without the program's fields has room in the first 1 KiB: r12 is that still)
    test    rax, rax
    jz      .no_memory
.allocated:
    mov     [rax + completion.lent], rcx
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
    cmp     dword [rsp + RESPOND_BODY], 0
    je      .no_body
    lea     rdi, [r13 + completion_size + r14]
    mov     rsi, r15
    mov     rcx, rbp
    COPY_OCTETS
    add     r14, rbp
.no_body:
    mov     rax, [rsp + RESPOND_LOAN]
    mov     [r13 + completion.loan], rax
    mov     [r13 + completion.length], r14
    mov     dword [r13 + completion.kind], EK_TCP   ; (6b: its kind, beside .stream)
    mov     qword [r13 + completion.stream], 0  ; HTTP/1.1 (malloc'd: every field the worker
    mov     rax, [rbx + exchange.conn]          ; reads is set, this one decides the path)
    mov     [r13 + completion.conn], rax
    mov     [r13 + completion.exchange], rbx
    xor     ecx, ecx
    test    dword [rsp + httpasm_response.flags], HTTPASM_RESPONSE_CLOSE
    setnz   cl
    mov     [r13 + completion.close], ecx
    cmp     dword [rsp + RESPOND_APPLY], 0  ; (phase G) inside an upstream done(): applied, not posted
    jne     .apply
    ; Post it: push onto the worker's lock-free stack, then ring the worker if it sleeps (the
    ; locked push orders the flag's load after it: ha_notify_worker says why that loses no wake).
    mov     rdi, [rax + conn.worker]
    NO_MORE_EVENTS rbx
.push:
    mov     rax, [rdi + worker.queue]
    mov     [r13 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r13
    jnz     .push
    call    ha_notify_worker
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
    call    ha_completion_apply             ; (the completion is its to free)
    xor     eax, eax
    jmp     .out
.refused:
    sub     rax, HTTPASM_ERROR_RULE         ; the writer's -rule as the rule's code, apart from errno's
    mov     r12, rax
    cmp     dword [r13 + completion.lent], 0
    jne     .nothing_kept                   ; the exchange's room, or the worker's: as free as it was
    mov     rdi, r13
    call    free wrt ..plt
.nothing_kept:
    call    .give_back                      ; the caller may answer again, correctly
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
    cmp     r12d, 205
    jne     .h2_status_ok
    test    rbp, rbp
    jnz     .h2_refused                     ; no 205 has content (RFC9110-15.3.6-3). (Until 2026-12-30 the worker alone said so, to nobody: the call
                                            ; returned 0, and the client got its stream's reset.)
.h2_status_ok:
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
    mov     eax, [rbx + exchange.room_octets]
    cmp     rdi, rax
    ja      .h2_allocate
    mov     rax, [rbx + exchange.room]      ; behind the stream, in its block: nothing to take and nothing to give back
    mov     ecx, 1
    jmp     .h2_allocated
.h2_allocate:
    call    malloc wrt ..plt
    xor     ecx, ecx
    test    rax, rax
    jnz     .h2_allocated
    call    .spare
    test    rax, rax
    jz      .no_memory
.h2_allocated:
    mov     [rax + completion.lent], rcx
    mov     [rsp + httpasm_response_size], rax      ; the completion (the date slot is unused here)
    mov     rdx, rax
    mov     rax, [rbx + exchange.conn]
    mov     [rdx + completion.conn], rax
    mov     rax, [rbx + exchange.stream]
    mov     [rdx + completion.stream], rax
    mov     dword [rdx + completion.kind], EK_TCP   ; (6b: its kind, beside .stream)
    mov     rax, [rsp + RESPOND_LOAN]
    mov     [rdx + completion.loan], rax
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
    NO_MORE_EVENTS rbx
.h2_push:
    mov     rax, [rdi + worker.queue]
    mov     [r13 + completion.next], rax
    lock cmpxchg [rdi + worker.queue], r13
    jnz     .h2_push
    call    ha_notify_worker                ; rings only a sleeping worker, as HTTP/1.1's push
    xor     eax, eax
    jmp     .out
.h2_refused:
    mov     r12, rax
    call    .give_back                      ; the caller may answer again, correctly
    mov     rax, r12
    jmp     .out

.length_unknown:
    ; Nobody knows how long GET's answer would be: a HEAD's may leave it unsaid (RFC 9110 8.6), and the versions' writers do. Any
    ; other answer's client needs the length to find its end, so such a one is refused before anything is written, as a length
    ; past 2^63 - 1 is. A 205 is known after all: it has no content, and says so (15.3.6).
    mov     rax, [rbx + exchange.request]
    cmp     word [rax + httpasm_request.method_id], HTTPASM_METHOD_HEAD
    jne     .length_missing
    cmp     r12w, 205
    jne     .length_said
    xor     ebp, ebp
    jmp     .length_said
.length_missing:
    mov     eax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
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
    call    .give_back
    mov     eax, -ENOMEM
    jmp     .out

.spare:
    ; (M5's client, C5) malloc had nothing. Room of the worker's own (worker.spare) for an answer that has neither fields of the
    ; program's nor content to send, given inside an upstream's done(). Whoever is there has nobody behind it: an exchange that
    ; it leaves unanswered is nobody's, its client waits for as long as it cares to, and no deadline of the server's ends its
    ; connection. (Until 2026-12-26 that was the proxy, whose 502 found no more memory than the answer before it.) Such an
    ; answer goes now, or its connection ends where the output cannot take it either (ha_completion_apply). One posted from
    ; another thread waits in the worker's queue, beside others, so it has no such room, and its caller hears -ENOMEM.
    ;   A local call (one return address): the frame's slots sit 8 octets higher here.
    ;   In: rbx = the exchange, r14d = its answer's fields, rbp = the content's length. Out: rax = the room, or 0; ecx = 1, what
    ;   completion.lent says of it. Clobbers nothing else.
    mov     ecx, 1
    xor     eax, eax
    cmp     dword [rsp + 8 + RESPOND_APPLY], 0
    je      .no_spare
    test    r14d, r14d
    jnz     .no_spare
    cmp     dword [rsp + 8 + RESPOND_BODY], 0
    je      .spared                         ; (what a HEAD's answer declares is no content, and lent content needs no room)
    test    rbp, rbp
    jnz     .no_spare
.spared:
    mov     rax, [rbx + exchange.conn]
    mov     rax, [rax + conn.worker]
    add     rax, worker.spare
.no_spare:
    ret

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
    add     rsp, RESPOND_FRAME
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
    mov     [rax + completion.lent], rcx
    mov     [rax + completion.loan], rcx
    mov     rdx, rax
    mov     rdi, [rsp + XR_WORKER]
    NO_MORE_EVENTS rbx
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
;   handler at once, after a defer posted to the worker), (8b) HTTP/3's h3.asm's (ha_h3_push, the
;   same two ways). NULL for no promised request, for an exchange neither in its handler nor
;   deferred (answered, or its answer posted: its stream may be ending), and where the version has
;   no push: HTTP/1.1, hq-interop.
;   Called from the exchange's own thread: its state is the caller's to read here (ha_h2_push and
;   ha_h3_push claim a deferred one before posting).
; -----------------------------------------------------------------------------
global httpasm_exchange_push:function (httpasm_exchange_push.end - httpasm_exchange_push)
align 16
httpasm_exchange_push:
    test    rsi, rsi
    jz      .none
    ; Answerable: in its handler, or deferred. (Off the handler ha_h2_push and ha_h3_push compare-and-exchange
    ; X_DEFERRED for X_PUSHING before they act, so every other state is refused there too; this answers first, before
    ; the version's code reads the exchange's stream - mutation testing's X5 of step 8c, equivalent.)
    mov     eax, [rdi + exchange.state]
    cmp     eax, X_IN_HANDLER
    je      .answerable
    cmp     eax, X_DEFERRED
    jne     .none
.answerable:
    cmp     dword [rdi + exchange.kind], EK_H3
    je      ha_h3_push                      ; (a tail call: its answer is ours)
    cmp     dword [rdi + exchange.kind], EK_TCP
    jne     .none                           ; hq-interop (EK_QUIC) has no push
    cmp     qword [rdi + exchange.stream], 0
    je      .none                           ; HTTP/1.1 has no push
    jmp     ha_h2_push                      ; (a tail call: its answer is ours)
.none:
    xor     eax, eax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_push_block: (M4 step 8b) a promised request's records, for HTTP/2's push and HTTP/3's alike
; (h2.asm's h2_push_stream, h3.asm's h3_push_stream) - one text, so a promise is the same request
; in both versions; moved here from 8a's h2_push_stream as it was. Made on the calling thread (any:
; of the worker's it reads only the exchange's request, which its caller holds). The four
; pseudo-fields in RFC 9113 8.3.1's order (RFC 9114 4.3.1's too) - :method; :scheme and :authority
; the caller's or, when it names none, the request pushed on's (the client's own :scheme for this
; connection, and an authority the client itself took this server to be authoritative for:
; RFC9113-8.4-8#1, RFC9114-4.6-9#1); :path - then the caller's fields with their names lower-cased
; (both versions' names are: RFC 9113 8.2.1, RFC9114-4.2-2#1), their values as given, their flags
; kept (NEVER_INDEXED and NO_INDEX reach the field encoder, as an answer's do); all copied into one
; malloc'd block, the records first and their strings after them (the pseudo-fields' names stay
; in .rodata: they live as long as the library). The version's request rules then judge and view
; the block (httpasm_h2_request, httpasm_h3_request), and push's own (GET or HEAD, no content).
;   In: rdi = the exchange pushed on, rsi = the promised httpasm_request. Out: rax = the block (the
;   caller's to free), edx = its records (the four and the caller's); or rax = 0 - nothing kept -
;   when the promise names no method or target (NULL or empty), no origin (an empty authority or
;   scheme, or none in the promise nor on the request pushed on: CONNECT's names no scheme), a
;   field count without its records, or no memory. Clobbers every caller-saved register; keeps rbx,
;   rbp, r12-r15.
; -----------------------------------------------------------------------------
PB_SCHEME       equ 0       ; the scheme's octets
PB_SCHEME_LEN   equ 8       ;   their count
PB_AUTH         equ 16      ; the authority's octets
PB_AUTH_LEN     equ 24      ;   their count
PB_RECORDS      equ 32      ; the block's records: the four pseudo-fields and the caller's fields
PB_FRAME        equ 40      ; entered at 8 past 16, six pushes + 40: aligned for the calls

global ha_push_block:function hidden (ha_push_block.end - ha_push_block)
align 16
ha_push_block:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PB_FRAME
    mov     r12, rsi                        ; the promised request
    ; The method and the target: given, and not empty (the rules judge them further). (The emptiness
    ; tests here, the authority's and the scheme's below only refuse sooner, before the block is
    ; copied: the version's request rules refuse an empty :method, :path, :authority or :scheme as
    ; well - mutation testing's B1, B2, B4 and B6 of step 8c, equivalent. The NULL tests are not:
    ; a copy from NULL.)
    cmp     qword [r12 + httpasm_request.method], 0
    je      .refused
    cmp     dword [r12 + httpasm_request.method_length], 0
    je      .refused
    cmp     qword [r12 + httpasm_request.target], 0
    je      .refused
    cmp     dword [r12 + httpasm_request.target_length], 0
    je      .refused
    ; The authority: the caller's, else the request pushed on's - one the client itself took this
    ; server to be authoritative for (RFC9113-8.4-8#1, RFC9114-4.6-9#1: a promise names such an
    ; authority). Empty is none: an empty :authority names no origin. (A request's NULL authority
    ; comes with a length of 0, which .authority's length test refuses too - the pointer test names
    ; the case and keeps the length from being read alone: mutation testing's B11 of step 8c,
    ; equivalent; the scheme's twin below, B12, likewise.)
    mov     rax, [r12 + httpasm_request.authority]
    mov     ecx, [r12 + httpasm_request.authority_length]
    test    rax, rax
    jnz     .authority
    mov     rdx, [rdi + exchange.request]
    mov     rax, [rdx + httpasm_request.authority]
    mov     ecx, [rdx + httpasm_request.authority_length]
    test    rax, rax
    jz      .refused
.authority:
    test    ecx, ecx
    jz      .refused
    mov     [rsp + PB_AUTH], rax
    mov     [rsp + PB_AUTH_LEN], rcx
    ; The scheme: the caller's, else the request pushed on's - the client's own :scheme for this
    ; connection ("https" over TLS and QUIC, "http" in the clear). A request with none (CONNECT's)
    ; names no origin to push from: the caller must name the scheme.
    mov     rax, [r12 + httpasm_request.scheme]
    mov     ecx, [r12 + httpasm_request.scheme_length]
    test    rax, rax
    jnz     .scheme
    mov     rdx, [rdi + exchange.request]
    mov     rax, [rdx + httpasm_request.scheme]
    mov     ecx, [rdx + httpasm_request.scheme_length]
    test    rax, rax
    jz      .refused
.scheme:
    test    ecx, ecx
    jz      .refused
    mov     [rsp + PB_SCHEME], rax
    mov     [rsp + PB_SCHEME_LEN], rcx
    ; The caller's fields: a count with no records is refused.
    mov     r13d, [r12 + httpasm_request.field_count]
    mov     r14, [r12 + httpasm_request.fields]
    test    r13d, r13d
    jz      .counted
    test    r14, r14
    jz      .refused
.counted:
    ; The block's octets: the records, then every string they name but the pseudo-fields' names
    ; (those stay in .rodata: they live as long as the library).
    lea     eax, [r13 + 4]
    mov     [rsp + PB_RECORDS], rax
    mov     rdi, rax
    shl     rdi, 5
    mov     eax, [r12 + httpasm_request.method_length]
    add     rdi, rax
    mov     eax, [r12 + httpasm_request.target_length]
    add     rdi, rax
    add     rdi, [rsp + PB_AUTH_LEN]
    add     rdi, [rsp + PB_SCHEME_LEN]
    mov     ecx, r13d
    mov     rdx, r14
.size:
    test    ecx, ecx
    jz      .sized
    mov     eax, [rdx + httpasm_field.name_length]
    add     rdi, rax
    mov     eax, [rdx + httpasm_field.value_length]
    add     rdi, rax
    add     rdx, httpasm_field_size
    dec     ecx
    jmp     .size
.sized:
    call    malloc wrt ..plt
    test    rax, rax
    jz      .refused
    mov     r15, rax                        ; the block
    ; The records (rbx), the strings after them (rbp): the pseudo-fields in RFC 9113 8.3.1's
    ; order, then the caller's fields.
    mov     rbx, r15
    mov     rax, [rsp + PB_RECORDS]
    shl     rax, 5
    lea     rbp, [r15 + rax]
    lea     rsi, [rel s_method]
    mov     ecx, 7
    mov     rdx, [r12 + httpasm_request.method]
    mov     r8d, [r12 + httpasm_request.method_length]
    call    .pseudo
    lea     rsi, [rel s_scheme]
    mov     ecx, 7
    mov     rdx, [rsp + PB_SCHEME]
    mov     r8d, [rsp + PB_SCHEME_LEN]
    call    .pseudo
    lea     rsi, [rel s_authority]
    mov     ecx, 10
    mov     rdx, [rsp + PB_AUTH]
    mov     r8d, [rsp + PB_AUTH_LEN]
    call    .pseudo
    lea     rsi, [rel s_path]
    mov     ecx, 5
    mov     rdx, [r12 + httpasm_request.target]
    mov     r8d, [r12 + httpasm_request.target_length]
    call    .pseudo
.field:
    ; A caller's field: its name lower-cased into the block (HTTP/2's and HTTP/3's names are lower
    ; case, as their answers' are written), its value as it is, its flags kept (NEVER_INDEXED and
    ; NO_INDEX reach the field encoder, as an answer's do).
    test    r13d, r13d
    jz      .copied
    mov     [rbx + httpasm_field.name], rbp
    mov     ecx, [r14 + httpasm_field.name_length]
    mov     [rbx + httpasm_field.name_length], ecx
    mov     rsi, [r14 + httpasm_field.name]
.lower:
    test    ecx, ecx
    jz      .lowered
    movzx   eax, byte [rsi]
    lea     edx, [rax - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .as_is
    or      eax, 0x20
.as_is:
    mov     [rbp], al
    inc     rsi
    inc     rbp
    dec     ecx
    jmp     .lower
.lowered:
    mov     [rbx + httpasm_field.value], rbp
    mov     ecx, [r14 + httpasm_field.value_length]
    mov     [rbx + httpasm_field.value_length], ecx
    mov     rsi, [r14 + httpasm_field.value]
    mov     rdi, rbp
    rep     movsb
    mov     rbp, rdi
    mov     word [rbx + httpasm_field.id], 0
    mov     ax, [r14 + httpasm_field.flags]
    mov     [rbx + httpasm_field.flags], ax
    mov     dword [rbx + httpasm_field.reserved], 0
    add     rbx, httpasm_field_size
    add     r14, httpasm_field_size
    dec     r13d
    jmp     .field
.copied:
    mov     rax, r15
    mov     edx, [rsp + PB_RECORDS]
    jmp     .out
.refused:
    xor     eax, eax
.out:
    add     rsp, PB_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
; .pseudo: one pseudo-field's record at rbx - its name rsi (ecx octets, in .rodata), its value
; copied from rdx (r8d octets) to rbp - then rbx at the next record and rbp past the copy. A local
; routine (reads nothing of the frame). Clobbers rax, rcx, rsi, rdi.
.pseudo:
    mov     [rbx + httpasm_field.name], rsi
    mov     [rbx + httpasm_field.name_length], ecx
    mov     [rbx + httpasm_field.value], rbp
    mov     [rbx + httpasm_field.value_length], r8d
    mov     word [rbx + httpasm_field.id], 0
    mov     word [rbx + httpasm_field.flags], 0
    mov     dword [rbx + httpasm_field.reserved], 0
    mov     rdi, rbp
    mov     rsi, rdx
    mov     ecx, r8d
    rep     movsb
    mov     rbp, rdi
    add     rbx, httpasm_field_size
    ret
.end:

section .rodata
; An HTTP/1.1 refusal's fields (httpasm_exchange_refuse), spelled as connection.asm's own refusals.
s_content_type: db "Content-Type"
s_text_plain:   db "text/plain"
s_retry_after:  db "Retry-After"
; (M4 step 8) A promised request's pseudo-fields (ha_push_block: its records name these, in HTTP/2's
; promises and HTTP/3's alike).
s_method:       db ":method"
s_scheme:       db ":scheme"
s_authority:    db ":authority"
s_path:         db ":path"
