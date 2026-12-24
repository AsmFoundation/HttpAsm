; =============================================================================
; pinned.asm - (M5's client, C5) a connection that a request can keep, for NTLM and Negotiate (RFC 4559), which authenticate a connection:
; the client's first token, the server's, and the client's second go over one, and nobody else's request may come between
; (docs/DESIGN.md section 7, "C5, credentials, stage 1b"; httpasm.h, "Pinned connections").
;
; How it fits the engine (upstream.asm), which calls in here:
;   - A post asks with HTTPASM_REQUEST_PIN (usend.stream's UST_PIN), and names a connection with httpasm_request.connection (usend.pin),
;     which sends it to that connection's worker (ha_pin_worker).
;   - Where a final head is whole (up_parse), ha_pin_answer looks whether it is a session challenge - a 401 or a 407 that offers one of
;     the two schemes - or the server's last word, a token of theirs under any status, on a connection that lives on. If so the connection
;     gets a number (upx.pinned), which the head names.
;   - Once that answer is whole (up_complete), the connection waits in US_PINNED (ha_pin_wait) in the place of US_IDLE, on its pool's list
;     of such ones. up_dispatch looks at idle lists alone, so no other request is ever placed on it. It counts as open to its member.
;   - The request that names it comes from the posts' stack (ha_up_posted) past up_dispatch: ha_pin_take gives it that connection, or ends
;     it. It is never sent elsewhere: a client's second token means nothing to a connection that did not see the first.
;   - Everything else that ends the wait ends an idle connection too, in the same places: the server's close, the timer (ha_pin_wait says
;     which), a stop, the upstream's last owner's leave (ha_pin_close). One end is its own: an unpin, which gives the connection back
;     (httpasm_upstream_unpin) or closes it (httpasm_upstream_unpin_close).
;
; A number is the worker's index in the lowest UANSWER_WORKER bits, above it a count of the process's pins, and the top bit: no other
; pin has it, before a restart or after, and no tunnel's question (tunnel.asm), whose numbers are made alike without that bit. So a number
; that is over is not found, and a caller that forgets one has forgotten a number: nothing dangles, nothing is to be freed.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"
extern ha_notify_worker                     ; server.asm: (rdi = worker) a post's wake, only when it sleeps

ENOTCONN            equ 107
MSG_PEEK            equ 0x02

section .bss
up_pins:            resq 1                  ; the pins so far, every worker's: each one's number is its own (ha_pin_answer)

section .text

; -----------------------------------------------------------------------------
; ha_pin_worker: the worker that a pinned connection's number names. Whether the connection is there is that worker's to say.
;   In: rdi = server, rsi = the number. Out: rax = the worker, or 0: no answer of this server's can have had that number.
;   Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_pin_worker:function hidden (ha_pin_worker.end - ha_pin_worker)
align 16
ha_pin_worker:
    xor     eax, eax
    bt      rsi, UNPIN_TOP
    jnc     .out                            ; no pin's: a tunnel's question, or nothing's
    mov     ecx, esi
    and     ecx, (1 << UANSWER_WORKER) - 1
    cmp     ecx, [rdi + server.worker_count]
    jae     .out
    imul    rax, rcx, worker_size
    add     rax, [rdi + server.workers]
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pin_answer: a final head is whole, and its request asked to keep the connection: whether it does. It does when the answer says something about
;   this connection that its caller has to answer, or to judge, before anybody else's request goes over it:
;   - a session challenge: a 401 whose WWW-Authenticate, or a 407 whose Proxy-Authenticate, offers NTLM or Negotiate;
;   - the server's last word: a token of theirs in either field, whatever the status. With it the server proves who it is; one that did not is to be
;     given up with its connection. (A scheme's name alone under another status is an offer, and there is nothing to judge.)
;   And the connection must outlive the answer: the answer keeps it, its body is not delimited by the close, the request did not ask for the
;   close, and the worker is not stopping. Then the connection has a number from here on, and the head names it.
;   A request whose content is still held for the server's word (US_EXPECT) sends that content first when it is challenged, where any other final
;   answer, a last word too, ends the expectation and the connection with it (expect_refuse): each of a scheme's messages would, and the
;   authentication could never end. .NET's handler sends it in this case too, whatever its size. The caller reads this answer once more then,
;   after the content left.
;   In: rdi = conn (upx.response's head filled; .send, UST_PIN). Out: eax = 0: no; 1: pinned: upx.pinned, and the head's .connection;
;   2: it will, its content first: nothing said yet. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
PA_FRAME            equ 40                  ; httpasm_challenge; two pushes + this: aligned for the call
    times -(httpasm_challenge_size > PA_FRAME) db 0     ; (an assembly-time check: emits nothing)
%define PA_HEAD     rbx + UPX + upx.response + httpasm_client_response.head
global ha_pin_answer:function hidden (ha_pin_answer.end - ha_pin_answer)
align 16
ha_pin_answer:
    push    rbx
    push    r12
    sub     rsp, PA_FRAME
    mov     rbx, rdi
    mov     [PA_HEAD + httpasm_response_head.library], rbx      ; httpasm_upstream_end_point's way to this connection, pinned or not
    test    dword [PA_HEAD + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_KEEP_ALIVE
    jz      .no                             ; (nor has an answer that the close delimits this flag: h1/response.asm)
    mov     rax, [rbx + UPX + upx.send]
    cmp     dword [rax + usend.close], 0
    jne     .no
    mov     rax, [rbx + conn.worker]
    cmp     dword [rax + worker.stopping], 0
    jne     .no
    mov     r12d, HA_FIELD_WWW_AUTHENTICATE ; first the origin's field, then the proxy's
.field:
    mov     rdi, [PA_HEAD + httpasm_response_head.fields]
    mov     esi, [PA_HEAD + httpasm_response_head.field_count]
    mov     edx, r12d
    mov     ecx, HTTPASM_AUTH_NTLM | HTTPASM_AUTH_NEGOTIATE
    mov     r8, rsp
    call    httpasm_auth_choose             ; eax = the scheme, or 0: neither is in this field
    test    eax, eax
    jz      .next
    mov     eax, 401                        ; the status whose challenge this field is
    mov     ecx, 407
    cmp     r12d, HA_FIELD_PROXY_AUTHENTICATE
    cmove   eax, ecx
    cmp     ax, [PA_HEAD + httpasm_response_head.status]
    je      .challenge
    test    dword [rsp + httpasm_challenge.flags], HTTPASM_CHALLENGE_TOKEN68
    jz      .next                           ; an offer
    cmp     dword [rbx + conn.state], US_EXPECT
    jne     .number                         ; the last word
.next:
    cmp     r12d, HA_FIELD_PROXY_AUTHENTICATE
    je      .no
    mov     r12d, HA_FIELD_PROXY_AUTHENTICATE
    jmp     .field
.challenge:
    mov     eax, 2
    cmp     dword [rbx + conn.state], US_EXPECT
    je      .out
.number:
    mov     ecx, 1
    lock xadd [rel up_pins], rcx
    inc     rcx
    shl     rcx, UANSWER_WORKER
    bts     rcx, UNPIN_TOP
    mov     rax, [rbx + conn.worker]
    mov     rdx, [rax + worker.server]
    sub     rax, [rdx + server.workers]
    xor     edx, edx
    mov     esi, worker_size
    div     rsi                             ; the worker's index
    or      rcx, rax
    mov     [rbx + UPX + upx.pinned], rcx
    mov     [PA_HEAD + httpasm_response_head.connection], rcx
    mov     eax, 1
    jmp     .out
.no:
    xor     eax, eax
.out:
    add     rsp, PA_FRAME
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pin_wait: a connection whose answer pinned it, that answer whole and its caller told: it waits for the request that names it. Its timer
;   is the window an exchange may stand still in, the upstream's response_ms, or HA_UP_PINNED_MS where that is longer: for a caller that
;   forgot it. It is not keepalive_ms, which .NET's handler makes a millisecond where nothing is to be reused, and its lifetime does not
;   end it either: the exchange that it carries is not over.
;   In: rdi = conn (upx.pinned set; .send 0, its input empty, off every list). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_pin_wait:function hidden (ha_pin_wait.end - ha_pin_wait)
align 16
ha_pin_wait:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     dword [rbx + conn.state], US_PINNED
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rax, [rcx + upool.pinned]
    mov     [rbx + UPX + upx.next_idle], rax
    mov     qword [rbx + UPX + upx.prev_idle], 0
    test    rax, rax
    jz      .first
    mov     [rax + UPX + upx.prev_idle], rbx
.first:
    mov     [rcx + upool.pinned], rbx
    mov     rax, [rcx + upool.upstream]
    mov     esi, [rax + upstream.response_ms]
    mov     eax, HA_UP_PINNED_MS
    cmp     esi, eax
    cmova   esi, eax                        ; (unsigned: none at all is UINT32_MAX)
    mov     rax, [rbx + conn.worker]
    add     rsi, [rax + worker.now_ms]
    call    ha_up_heap_set                  ; (rdi: the connection still)
    mov     rdi, rbx
    pop     rbx
    jmp     ha_set_interest                 ; IN and RDHUP: the server's close ends it (a tail call)
.end:

; -----------------------------------------------------------------------------
; ha_pin_unlink: a connection off its pool's list of those that wait: it goes on (ha_pin_take, ha_pin_released: whoever has it next writes its state at
;   once), or it closes (up_close, which asks the state US_PINNED whether it is on the list).
;   In: rdi = conn (on it). Clobbers rax, rcx, rdx. Keeps the rest.
; -----------------------------------------------------------------------------
global ha_pin_unlink:function hidden (ha_pin_unlink.end - ha_pin_unlink)
align 16
ha_pin_unlink:
    mov     rax, [rdi + UPX + upx.prev_idle]
    mov     rcx, [rdi + UPX + upx.next_idle]
    mov     rdx, [rdi + UPX + upx.pool]
    lea     rdx, [rdx + upool.pinned]       ; what points at it: the list's head
    test    rax, rax
    jz      .before
    lea     rdx, [rax + UPX + upx.next_idle]    ; or the one before it
.before:
    mov     [rdx], rcx
    test    rcx, rcx
    jz      .last
    mov     [rcx + UPX + upx.prev_idle], rax
.last:
    ret                                     ; (its own links say nothing off a list: what puts it on one writes both)
.end:

; -----------------------------------------------------------------------------
; ha_pin_close: every connection of a pool that waits for a request closes: the server stops (ha_up_stop), or the upstream has no owner any
;   more, so no request can name one (ha_up_expire). As idle ones close there.
;   In: rdi = pool. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_pin_close:function hidden (ha_pin_close.end - ha_pin_close)
align 16
ha_pin_close:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
.each:
    mov     rdi, [rbx + upool.pinned]
    test    rdi, rdi
    jz      .out
    call    ha_up_close                     ; (unlinks it: the head moves on)
    jmp     .each
.out:
    pop     rbx
    ret
.end:

; pin_find: the connection of a number, wherever it is: every open one is on its worker's timer heap. A connection's answer may still be on its
; way under that number (its state says so).
;   In: rdi = worker, rsi = the number (not 0). Out: rax = the connection, or 0. Clobbers rcx, rdx.
align 16
pin_find:
    mov     rcx, [rdi + worker.uheap]
    mov     rdx, [rdi + worker.uheap_count]
.each:
    dec     rdx
    js      .none
    mov     rax, [rcx + rdx * 8]
    cmp     [rax + UPX + upx.pinned], rsi
    jne     .each
    ret
.none:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; ha_pin_take: a post that names a connection, off the posts' stack: it goes over that one, once a look at it, as up_dispatch looks at an idle one, finds it
;   open. Or done() hears why it does not, and nothing of it was sent: -ENOTCONN when that connection is gone - closed, unpinned, its number never
;   given, or another upstream's -, -EBUSY when the answer that named it is not whole yet. The number is over either way
;   but the last.
;   In: rdi = the pool of the post's upstream, rsi = usend (.pin set; on no list). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_pin_take:function hidden (ha_pin_take.end - ha_pin_take)
align 16
ha_pin_take:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; a peek's octet; three pushes + 16: aligned for the calls
    mov     rbx, rdi                        ; the pool
    mov     r12, rsi                        ; the request
    mov     rax, [r12 + usend.pin]
    mov     r13, [rbx + upool.pinned]
.each:
    test    r13, r13
    jz      .not_waiting
    cmp     [r13 + UPX + upx.pinned], rax
    je      .found
    mov     r13, [r13 + UPX + upx.next_idle]
    jmp     .each
.found:
    cmp     qword [r13 + UPX + upx.tls], 0
    jne     .tls
    ; Still open? One look without waiting, as up_dispatch has it: nothing there is the usual answer, and the end of the stream, or octets
    ; that no request asked for, mean that this connection carries no more (whether the look takes them is no matter then).
    mov     edi, [r13 + conn.fd]
    mov     rsi, rsp
    mov     edx, 1
    mov     r10d, MSG_PEEK | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EAGAIN
    je      .take
    cmp     rax, -EINTR
    je      .take                           ; a signal, not the socket: nothing learned
.gone:
    mov     rdi, r13
    call    ha_up_close                     ; (off the list, and its number with it)
    mov     rdi, rbx
    call    ha_up_pool_kick                 ; whoever waits for room may have its place
    mov     esi, -ENOTCONN
    jmp     .fail
.tls:
    mov     rdi, r13
    call    ha_up_tls_idle                  ; eax = 0: still good (a session ticket, a key update: taken)
    test    eax, eax
    jnz     .gone
.take:
    mov     rdi, r13
    call    ha_pin_unlink
    mov     qword [r13 + UPX + upx.pinned], 0
    mov     rdi, r13
    mov     rsi, r12
    call    ha_up_assign
    jmp     .out
.not_waiting:
    mov     rdi, [rbx + upool.worker]
    mov     rsi, rax
    call    pin_find
    mov     esi, -ENOTCONN
    test    rax, rax
    jz      .fail
    cmp     [rax + UPX + upx.pool], rbx
    jne     .fail                           ; another upstream's
    mov     esi, -EBUSY
.fail:
    mov     rdi, r12
    call    ha_up_fail_request
.out:
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_pin_released: an unpin came off the posts' stack: the connection of its number is no longer anybody's. One that waits goes idle - or closes,
;   past its lifetime, as up_dispatch would have it, or where the unpin says so - and a request waiting for room may take it, or its place; one whose
;   answer is still on its way goes idle, or closes, when that is whole, as any (up_complete finds it unpinned, and a request that asks for the
;   close). None has the number: it is over. The record goes.
;   In: rdi = worker, rsi = struc unpin. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_pin_released:function hidden (ha_pin_released.end - ha_pin_released)
align 16
ha_pin_released:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rsi + unpin.number]
    mov     r13, [rsi + unpin.close]
    mov     rdi, rsi
    call    free wrt ..plt
    mov     rdi, rbx
    mov     rsi, r12
    call    pin_find
    test    rax, rax
    jz      .out
    mov     qword [rax + UPX + upx.pinned], 0
    mov     r12, rax
    cmp     dword [r12 + conn.state], US_PINNED
    jne     .answering
    test    r13, r13
    jnz     .close
    mov     rax, [r12 + UPX + upx.pool]
    mov     rcx, [rax + upool.upstream]
    mov     ecx, [rcx + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .idle
    mov     rdx, [rbx + worker.now_ms]
    sub     rdx, [r12 + UPX + upx.born_ms]
    cmp     rdx, rcx
    jae     .close
.idle:
    mov     rdi, r12
    call    ha_pin_unlink
    mov     rdi, r12
    call    ha_up_idle
    jmp     .kick
.close:
    mov     rdi, r12
    call    ha_up_close                     ; (off the list too)
.kick:
    mov     rdi, [r12 + UPX + upx.pool]     ; (a closed connection's memory stays to the turn's end)
    call    ha_up_pool_kick
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.answering:
    test    r13, r13
    jz      .out
    mov     rax, [r12 + UPX + upx.send]     ; (its number was known, so its answer has a head and its request is here still)
    mov     dword [rax + usend.close], 1    ; (the worker's since the post: up_complete alone reads it from here on)
    jmp     .out
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_unpin(httpasm_server *server, uint64_t connection)
; int httpasm_upstream_unpin_close(httpasm_server *server, uint64_t connection)
;   Gives a pinned connection back to its pool, or closes it, from any thread (httpasm.h): a record of its number onto its worker's posts' stack,
;   pushed as a post is (httpasm_upstream_post says why nothing is lost), which ha_pin_released takes in posting order.
;   In: rdi = server, rsi = the number. Out: eax = 0; -EINVAL (a NULL server, or a number that no answer of it can have had); -ECANCELED (the server is not
;   running, or that worker ended: its connections closed); -ENOMEM (nothing posted: the connection closes by its timer).
; -----------------------------------------------------------------------------
global httpasm_upstream_unpin_close:function (httpasm_upstream_unpin_close.end - httpasm_upstream_unpin_close)
align 16
httpasm_upstream_unpin_close:
    mov     edx, 1
    jmp     httpasm_upstream_unpin.either   ; (a tail call)
.end:
global httpasm_upstream_unpin:function (httpasm_upstream_unpin.end - httpasm_upstream_unpin)
align 16
httpasm_upstream_unpin:
    xor     edx, edx
.either:                                    ; edx = 1: it closes
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, rsi
    mov     r14d, edx
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    call    ha_pin_worker
    mov     r13, rax                        ; the worker
    mov     eax, -EINVAL
    test    r13, r13
    jz      .out
    mov     eax, -ECANCELED
    cmp     dword [rbx + server.started], 0
    je      .out                            ; (the fast refusal, as httpasm_upstream_post's)
    mov     edi, unpin_size
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rax + unpin.number], r12
    mov     [rax + unpin.close], r14
    mov     qword [rax + unpin.mark], HA_POST_UNPIN
    mov     r12, rax
    mov     rax, [r13 + worker.up_posted]
.push:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [r12 + unpin.next], rax
    lock cmpxchg [r13 + worker.up_posted], r12
    jne     .push                           ; another came first: rax holds the new head
    mov     rdi, r13
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out
.closed:
    mov     rdi, r12
    call    free wrt ..plt
    mov     eax, -ECANCELED
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_end_point(const httpasm_client_response *answer, uint8_t out[64])
;   What binds a token to the TLS connection that an answer came over (httpasm.h): the hash of the certificate its server showed, by RFC 5929 4's choice
;   (httpasm_tls_server_end_point). The connection is the head's .library: ha_pin_answer's, for every answer of a request with HTTPASM_REQUEST_PIN,
;   and tunnel_ask's for a refusal; its top layer is whom it speaks to at that moment, the origin or, before a tunnel is open, the proxy.
;   In: rdi = answer (NULL: 0), rsi = out. Out: eax = the octets written, 32, 48 or 64; 0: none.
; -----------------------------------------------------------------------------
EP_LIST             equ 0                   ; the certificate_list, and its octets
EP_LENGTH           equ 8
EP_LEAF             equ 16                  ; the first entry's cert_data, and its octets
EP_LEAF_LENGTH      equ 24
EP_EXTENSIONS       equ 32                  ; httpasm_tls_extensions: the entry's, read and not used
EP_FRAME            equ (EP_EXTENSIONS + httpasm_tls_extensions_size + 15) & ~15    ; one push + this: aligned for the calls
global httpasm_upstream_end_point:function (httpasm_upstream_end_point.end - httpasm_upstream_end_point)
align 16
httpasm_upstream_end_point:
    xor     eax, eax
    test    rdi, rdi
    jz      .none
    mov     rcx, [rdi + httpasm_client_response.head + httpasm_response_head.library]
    test    rcx, rcx
    jz      .none                           ; over HTTP/2 or HTTP/3, or no request that asked
    mov     rdi, [rcx + UPX + upx.tls]
    test    rdi, rdi
    jz      .none                           ; in the clear
    push    rbx
    sub     rsp, EP_FRAME
    mov     rbx, rsi
    lea     rsi, [rsp + EP_LIST]
    lea     rdx, [rsp + EP_LENGTH]
    call    httpasm_tls13_peer_certificates
    test    eax, eax
    jle     .nothing
    mov     rdi, [rsp + EP_LIST]
    mov     rsi, [rsp + EP_LENGTH]
    xor     edx, edx                        ; the leaf comes first
    lea     rcx, [rsp + EP_LEAF]
    lea     r8, [rsp + EP_LEAF_LENGTH]
    lea     r9, [rsp + EP_EXTENSIONS]
    call    httpasm_tls13_certificate_entry
    test    rax, rax
    js      .nothing                        ; (never: the handshake read the same entry)
    mov     rdi, [rsp + EP_LEAF]
    mov     rsi, [rsp + EP_LEAF_LENGTH]
    mov     rdx, rbx
    call    httpasm_tls_server_end_point
    jmp     .out
.nothing:
    xor     eax, eax
.out:
    add     rsp, EP_FRAME
    pop     rbx
.none:
    ret
.end:
