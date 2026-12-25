; =============================================================================
; tunnel.asm - (M5's client, C5) the way through a proxy: an upstream's member is the proxy that is dialled, and what leads
; from it to the origin is here - TLS to the proxy itself, CONNECT (RFC 9110 9.3.6) with whoever answers its refusals,
; SOCKS 4, 4a and 5 (the core's socks.asm) -, between a dial's connect and what follows a connect without a proxy.
; (proxy.asm is something else: the reverse proxy of phase G.)
;
; How it fits the engine (upstream.asm):
;   - An upstream's proxy (struct uproxy, upstream.proxy) is what httpasm_upstream_create made of the caller's words: read-only,
;     its secrets wiped with it. Requests to an HTTP proxy without a tunnel (FORWARD, upstream.forward) are ordinary ones whose
;     request-line names the whole URI, which up_prepare writes with ha_tunnel_line's help; a dial with anything to do before
;     its origin is reached has a way (upstream.tunnel).
;   - A dial stays one dial to its request, to a cancel, to a stop and to its timer until the origin's own handshake ended. What
;     it does meanwhile is one of the handshake's states (US_HANDSHAKE: it waits for octets, US_HS_SEND: for room), and which step
;     it is at stands in a block of its own (upx.tunnel, struct utunnel), gone once the tunnel is open.
;   - The octets go over the connection's top TLS layer when there is one - the proxy's, then - and over the socket when not. Once
;     the tunnel is open the origin's TLS is a layer above it (upstream.asm's utls_*, tlsc.under).
;   - A refused CONNECT is the dial's matter: its answer goes to on_tunnel, never to a request. The next CONNECT takes the same
;     connection where the proxy keeps it, and a new one where it does not (tunnel_move): the dial then goes on there with its
;     requests, its window's end and its place on every list.
;   - Who was asked is told how it went: the answer that opened the tunnel, or that none did, once a dial (tunnel_told).
;   - One message, then its whole answer: microsocks 1.0.5 loses a request that comes with the greeting.
;
; What a request hears of a failure before the tunnel is open has HTTPASM_ERROR_PROXY in it (httpasm.h has every code in words):
; nothing of the request went towards the origin on this way. This side's own failures (no memory) have not.
;
; The value of Proxy-Authorization, SOCKS' user name and password are secrets: no branch, address or system call depends on an
; octet of one (tunnel_value looks at each and decides once), and every block that held one is wiped before it is freed.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"
extern ha_notify_worker                     ; server.asm: (rdi = worker) a post's wake, only when it sleeps
extern ha_tls_alpn_find                     ; names.asm: (rdi, edx = a well-formed ALPN list, rsi = an entry) -> rax its place, or 0
extern httpasm_tls13_alpn                   ; (rdi = a TLS connection, rsi = where its name's address goes) -> rax the protocol's octets, 0: none

EACCES              equ 13
ECONNRESET          equ 104
ETIMEDOUT           equ 110
ENOTCONN            equ 107
EPROTO              equ 71
MSG_PEEK            equ 0x02
; up_fail's kinds (upstream.asm)
UF_NONE             equ 0
UF_DIAL             equ 1
UF_UNSENT           equ 2

TUNNEL_MOST         equ 16          ; CONNECTs a dial sends at most: the last one's refusal stands. NTLM needs two or three; a caller
                                    ; that answers every refusal with the same words would never end otherwise
TUNNEL_READ         equ 16384       ; octets one read takes at most: what comes behind the answer that opens the tunnel is in the
                                    ; read that brought its end, and must fit the next layer's input (TLS_IN_SIZE)
    times -(TUNNEL_READ > TLS_IN_SIZE) db 0     ; (an assembly-time check: emits nothing)
TUNNEL_CONTENT      equ 65536       ; octets of a refusal's content that are read out to keep its connection
TUNNEL_ROOM         equ 1024        ; the input's room behind a refusal's head from which its content is read out there: the head
                                    ; stays where it is, for its fields are on_tunnel's
VALUE_MOST          equ 1048576     ; Proxy-Authorization's value at most, far past every scheme's
HEAD_ROOM           equ 1024        ; CONNECT's head's first guess
AUTHORITY_ROOM      equ 6           ; ":" and a port

section .bss
up_tunnels:         resq 1          ; the CONNECTs asked for so far, every worker's: each one's number is its own (tunnel_ask)

section .rodata
s_authorization:    db "Proxy-Authorization: "
S_AUTHORIZATION     equ $ - s_authorization
s_connect:          db "CONNECT"
S_CONNECT           equ $ - s_connect
alpn_h2:            db 2, "h2"

; What each kind may name beside itself (create), a bit for each: the origin, Proxy-Authorization, a user, CONNECT's fields, TLS,
; on_tunnel. The first of a pair is what it may, the second what it must.
W_ORIGIN            equ 1
W_AUTHORIZATION     equ 2
W_USER              equ 4
W_FIELDS            equ 8
W_TLS               equ 16
W_ASKS              equ 32
kinds:              db W_AUTHORIZATION | W_TLS, 0                                                       ; FORWARD
                    db W_ORIGIN | W_AUTHORIZATION | W_FIELDS | W_TLS | W_ASKS, W_ORIGIN                 ; CONNECT
                    db W_ORIGIN | W_USER, W_ORIGIN                                                      ; SOCKS 4
                    db W_ORIGIN | W_USER, W_ORIGIN                                                      ; SOCKS 4a
                    db W_ORIGIN | W_USER, W_ORIGIN                                                      ; SOCKS 5
socks_versions:     db HTTPASM_SOCKS_4, HTTPASM_SOCKS_4A, HTTPASM_SOCKS_5       ; from HTTPASM_UPSTREAM_PROXY_SOCKS4 on

section .text

; =============================================================================
; The upstream's proxy: made with it, freed with it
; =============================================================================

; -----------------------------------------------------------------------------
; ha_tunnel_create: an upstream's proxy from the caller's options (httpasm_upstream_create): judged whole, then copied into one
;   block - the value, the origin's name, the user and the password, CONNECT's head as the library's own writer makes it, which
;   checks the origin and every field -, so the caller's may go. SOCKS' handshake is tried once without a server: what it refuses
;   is refused here (httpasm_socks_write). Then upstream.proxy, and upstream.forward or .tunnel for what reads them.
;   In: rdi = upstream (its members copied), rsi = const httpasm_upstream_proxy *.
;   Out: eax = 0; -EINVAL (httpasm.h says what for); -EOPNOTSUPP: a member speaks HTTP/3, which no proxy here carries; -ENOMEM.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
CR_REQUEST  equ 0                                   ; httpasm_request: CONNECT
CR_SOCKS    equ CR_REQUEST + httpasm_request_size   ; httpasm_socks: the trial
CR_SIZE     equ CR_SOCKS + httpasm_socks_size       ; the block's octets
CR_ROOM     equ CR_SIZE + 8                         ; of them CONNECT's head's
CR_TRIAL    equ CR_ROOM + 8                         ; the trial's message: a secret may be in it
CR_FRAME    equ (CR_TRIAL + HTTPASM_SOCKS_MESSAGE_MAX + 15) & ~15 | 8   ; six pushes + this: aligned for the calls
global ha_tunnel_create:function hidden (ha_tunnel_create.end - ha_tunnel_create)
align 16
ha_tunnel_create:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, CR_FRAME
    mov     rbx, rdi                        ; upstream
    mov     r12, rsi                        ; the caller's proxy
    xor     r13d, r13d                      ; the block, once allocated
    mov     r15d, -EINVAL
    mov     rdx, [rbx + upstream.members]
    mov     ecx, [rbx + upstream.member_count]
    xor     esi, esi                        ; what the members speak, their flags together
.member:
    or      esi, [rdx + httpasm_upstream_member.flags]
    add     rdx, httpasm_upstream_member_size
    dec     ecx
    jnz     .member
    test    esi, HTTPASM_UPSTREAM_MEMBER_H3
    jz      .protocols
    mov     r15d, -EOPNOTSUPP_DRIVER
    jmp     .refused
.protocols:
    ; What was named, a bit for each, against what the kind may and must name.
    mov     r14d, [r12 + httpasm_upstream_proxy.kind]
    dec     r14d                            ; from 0 on
    cmp     r14d, HTTPASM_UPSTREAM_PROXY_SOCKS5 - 1
    ja      .refused                        ; (unsigned: 0, and every number past the last - the next one the octets behind the table would
                                            ; refuse too, by luck)
    cmp     dword [r12 + httpasm_upstream_proxy.reserved], 0
    jne     .refused
    xor     eax, eax
%macro CR_NAMED 3                           ; the pointer, its length, the bit
    cmp     dword [r12 + httpasm_upstream_proxy.%2], 0
    je      %%none                          ; (a pointer with no length names nothing)
    cmp     qword [r12 + httpasm_upstream_proxy.%1], 0
    je      .refused                        ; a length and nowhere to read it
    or      eax, %3
%%none:
%endmacro
    CR_NAMED host, host_length, W_ORIGIN
    CR_NAMED authorization, authorization_length, W_AUTHORIZATION
    CR_NAMED user, user_length, W_USER
    CR_NAMED password, password_length, W_USER
    CR_NAMED fields, field_count, W_FIELDS
    mov     ecx, W_ORIGIN
    xor     edx, edx
    cmp     dword [r12 + httpasm_upstream_proxy.port], 0
    cmovne  edx, ecx
    or      eax, edx                        ; (a port alone is an origin half said: refused below)
    mov     ecx, W_TLS
    mov     rdx, [r12 + httpasm_upstream_proxy.tls]
    or      rdx, [r12 + httpasm_upstream_proxy.tls_options]
    cmovnz  edx, ecx
    or      eax, edx
    mov     ecx, W_ASKS
    mov     rdx, [r12 + httpasm_upstream_proxy.on_tunnel]
    or      rdx, [r12 + httpasm_upstream_proxy.tunnel_context]
    cmovnz  edx, ecx
    or      eax, edx
    lea     rcx, [rel kinds]
    movzx   edx, byte [rcx + r14 * 2]       ; what it may
    movzx   ecx, byte [rcx + r14 * 2 + 1]   ; what it must
    not     edx
    test    eax, edx
    jnz     .refused
    test    ecx, ecx
    jnz     .origin                         ; (the origin is all that any must: whether it was named shows there)
    test    esi, esi
    jnz     .refused                        ; FORWARD: requests as they are, to a proxy that reads them - HTTP/1.1, in the clear or
                                            ; over the proxy's own TLS, which .tls says, not the member
    jmp     .tls
.origin:
    ; Both halves of it, the host one octet can count (a name's most) and the port one there is.
    mov     eax, [r12 + httpasm_upstream_proxy.host_length]
    dec     eax
    cmp     eax, 254
    ja      .refused                        ; (0 too)
    mov     eax, [r12 + httpasm_upstream_proxy.port]
    dec     eax
    cmp     eax, 65534                      ; (65536 the request writer and SOCKS' trial would refuse too; SOCKS would cut 65537 to
    ja      .refused                        ; port 1)
.tls:
    ; TLS to the proxy: a configuration that is one, with no HTTP/2 in its offer - nothing here speaks it to a proxy -, and options
    ; that resume nothing, as the members' (httpasm_upstream_create says why).
    mov     rax, [r12 + httpasm_upstream_proxy.tls]
    test    rax, rax
    jz      .no_tls
    cmp     qword [rax + httpasm_tls13_client_config.memory], 0
    je      .refused
    mov     rdi, [rax + httpasm_tls13_client_config.alpn]
    mov     edx, [rax + httpasm_tls13_client_config.alpn_length]
    lea     rsi, [rel alpn_h2]
    call    ha_tls_alpn_find
    test    rax, rax
    jnz     .refused
    mov     rax, [r12 + httpasm_upstream_proxy.tls_options]
    test    rax, rax
    jz      .tls_known
    cmp     qword [rax + httpasm_tls13_client_options.session], 0
    jne     .refused
    test    dword [rax + httpasm_tls13_client_options.flags], HTTPASM_TLS_RESUME_EARLY_DATA
    jnz     .refused
    jmp     .tls_known
.no_tls:
    cmp     qword [r12 + httpasm_upstream_proxy.tls_options], 0
    jne     .refused                        ; options of a layer there is none of
.tls_known:
    mov     esi, [r12 + httpasm_upstream_proxy.authorization_length]
    test    esi, esi
    jz      .value_known
    cmp     esi, VALUE_MOST
    ja      .refused
    mov     edx, esi
    mov     rsi, [r12 + httpasm_upstream_proxy.authorization]
    call    tunnel_value
    test    eax, eax
    jnz     .refused                        ; no value a field may have
.value_known:
    ; CONNECT's other fields: the writer judges them, but for the one that has a place of its own here, where it is wiped.
    mov     rbp, [r12 + httpasm_upstream_proxy.fields]
    mov     r14d, [r12 + httpasm_upstream_proxy.field_count]
.field:
    test    r14d, r14d
    jz      .fields_known
    mov     rdi, [rbp + httpasm_field.name]
    mov     esi, [rbp + httpasm_field.name_length]
    call    httpasm_field_id
    cmp     eax, HA_FIELD_PROXY_AUTHORIZATION
    je      .refused
    add     rbp, httpasm_field_size
    dec     r14d
    jmp     .field
.fields_known:

    ; ---- The block: the structure, the caller's octets, "host:port", CONNECT's head. How long the head is only its writing says:
    ; twice the room until it fits.
    mov     qword [rsp + CR_ROOM], HEAD_ROOM
.allocate:
    mov     eax, [r12 + httpasm_upstream_proxy.host_length]
    lea     rdi, [rax * 2 + uproxy_size + AUTHORITY_ROOM]
    mov     eax, [r12 + httpasm_upstream_proxy.authorization_length]
    add     rdi, rax
    mov     eax, [r12 + httpasm_upstream_proxy.user_length]
    add     rdi, rax
    mov     eax, [r12 + httpasm_upstream_proxy.password_length]
    add     rdi, rax
    add     rdi, [rsp + CR_ROOM]
    mov     [rsp + CR_SIZE], rdi
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r13, rax
    mov     rdi, rax
    xor     eax, eax
    mov     ecx, uproxy_size
    rep     stosb                           ; the structure zeroed; rdi: where the octets go
    mov     rax, [rsp + CR_SIZE]
    mov     [r13 + uproxy.size], rax
    mov     eax, [r12 + httpasm_upstream_proxy.kind]
    mov     [r13 + uproxy.kind], eax
    mov     rax, [r12 + httpasm_upstream_proxy.tls]
    mov     [r13 + uproxy.tls], rax
    mov     rax, [r12 + httpasm_upstream_proxy.tls_options]
    mov     [r13 + uproxy.tls_options], rax
    mov     rax, [r12 + httpasm_upstream_proxy.on_tunnel]
    mov     [r13 + uproxy.on_tunnel], rax
    mov     rax, [r12 + httpasm_upstream_proxy.tunnel_context]
    mov     [r13 + uproxy.context], rax
    ; Proxy-Authorization's value.
    mov     ecx, [r12 + httpasm_upstream_proxy.authorization_length]
    test    ecx, ecx
    jz      .value_copied
    mov     [r13 + uproxy.value], rdi
    mov     [r13 + uproxy.value_length], rcx
    mov     rsi, [r12 + httpasm_upstream_proxy.authorization]
    rep     movsb
.value_copied:
    ; SOCKS' user and password.
    mov     ecx, [r12 + httpasm_upstream_proxy.user_length]
    mov     [r13 + uproxy.socks + httpasm_socks.user], rdi
    mov     [r13 + uproxy.socks + httpasm_socks.user_length], ecx
    mov     rsi, [r12 + httpasm_upstream_proxy.user]
    rep     movsb                           ; (none: nothing)
    mov     ecx, [r12 + httpasm_upstream_proxy.password_length]
    mov     [r13 + uproxy.socks + httpasm_socks.password], rdi
    mov     [r13 + uproxy.socks + httpasm_socks.password_length], ecx
    mov     rsi, [r12 + httpasm_upstream_proxy.password]
    rep     movsb
    ; The origin.
    mov     ecx, [r12 + httpasm_upstream_proxy.host_length]
    mov     [r13 + uproxy.socks + httpasm_socks.host], rdi
    mov     [r13 + uproxy.socks + httpasm_socks.host_length], ecx
    mov     rsi, [r12 + httpasm_upstream_proxy.host]
    rep     movsb
    mov     eax, [r12 + httpasm_upstream_proxy.port]
    mov     [r13 + uproxy.socks + httpasm_socks.port], ax
    mov     [rbx + upstream.proxy], r13     ; (from here on a failure of create's frees it with the upstream)
    mov     eax, [r13 + uproxy.kind]
    cmp     eax, HTTPASM_UPSTREAM_PROXY_CONNECT
    je      .connect
    jb      .forward

    ; ---- SOCKS: its first message made once, for its judgment.
    lea     rcx, [rel socks_versions]
    movzx   eax, byte [rcx + rax - HTTPASM_UPSTREAM_PROXY_SOCKS4]
    mov     [r13 + uproxy.socks + httpasm_socks.version], al
    lea     rsi, [r13 + uproxy.socks]
    lea     rdi, [rsp + CR_SOCKS]
    mov     ecx, httpasm_socks_size
    rep     movsb
    lea     rdi, [rsp + CR_SOCKS]
    lea     rsi, [rsp + CR_TRIAL]
    mov     edx, HTTPASM_SOCKS_MESSAGE_MAX
    call    httpasm_socks_write
    mov     ebp, eax
    lea     rdi, [rsp + CR_TRIAL]
    mov     esi, HTTPASM_SOCKS_MESSAGE_MAX
    call    ha_up_wipe                      ; (SOCKS 4's has the user id)
    test    ebp, ebp
    js      .refused
    mov     [rbx + upstream.tunnel], r13
    jmp     .made

.forward:
    mov     [rbx + upstream.forward], r13
    cmp     qword [r13 + uproxy.tls], 0
    je      .made                           ; nothing to do between the connect and a request
    mov     [rbx + upstream.tunnel], r13
    jmp     .made

    ; ---- CONNECT's head (RFC 9112 3.2.3: host and port alone; RFC 9110 9.3.6: the port always, there is no default one).
.connect:
    mov     rbp, rdi                        ; "host:port"
    mov     ecx, [r12 + httpasm_upstream_proxy.host_length]
    mov     rsi, [r12 + httpasm_upstream_proxy.host]
    rep     movsb
    mov     byte [rdi], ':'
    inc     rdi
    mov     eax, [r12 + httpasm_upstream_proxy.port]
    mov     ecx, 10000
    xor     r8d, r8d                        ; 1 once a digit was written
.digit:
    xor     edx, edx
    div     ecx                             ; eax = the digit, edx = the rest
    or      r8d, eax
    jz      .put_not                        ; a leading zero (the last digit is none: create took no port 0)
    add     al, '0'
    stosb
    mov     r8d, 1
.put_not:
    mov     r9d, edx
    mov     eax, ecx
    xor     edx, edx
    mov     ecx, 10
    div     ecx
    mov     ecx, eax                        ; the next place
    mov     eax, r9d
    test    ecx, ecx
    jnz     .digit
    mov     r14, rdi                        ; the head goes behind it
    sub     rdi, rbp
    lea     rdx, [rsp + CR_REQUEST]
    mov     r8, rdi                         ; its octets
    mov     rdi, rdx
    xor     eax, eax
    mov     ecx, httpasm_request_size
    rep     stosb
    lea     rax, [rel s_connect]
    mov     [rdx + httpasm_request.method], rax
    mov     dword [rdx + httpasm_request.method_length], S_CONNECT
    mov     [rdx + httpasm_request.target], rbp
    mov     [rdx + httpasm_request.target_length], r8d
    mov     [rdx + httpasm_request.authority], rbp
    mov     [rdx + httpasm_request.authority_length], r8d
    mov     rax, [r12 + httpasm_upstream_proxy.fields]
    mov     [rdx + httpasm_request.fields], rax
    mov     eax, [r12 + httpasm_upstream_proxy.field_count]
    mov     [rdx + httpasm_request.field_count], eax
    mov     rdi, r14
    mov     rsi, [rsp + CR_ROOM]
    call    httpasm_h1_write_request
    test    rax, rax
    js      .refused                        ; an origin or a field that no request may have
    jz      .longer
    mov     [r13 + uproxy.head], r14
    sub     rax, 2                          ; without the empty line: Proxy-Authorization may go before it (tunnel_compose)
    mov     [r13 + uproxy.head_length], rax
    mov     [rbx + upstream.tunnel], r13
.made:
    xor     r15d, r15d
.refused:                                   ; (the block, if any, goes with the upstream: create frees it)
    mov     eax, r15d
    add     rsp, CR_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.longer:
    shl     qword [rsp + CR_ROOM], 1
    mov     rdi, rbx
    call    ha_tunnel_free                  ; (upstream.proxy 0 again)
    jmp     .allocate
.no_memory:
    mov     r15d, -ENOMEM
    jmp     .refused
.end:

; -----------------------------------------------------------------------------
; ha_tunnel_free: an upstream's proxy, wiped and freed; none: nothing. The upstream names it no more.
;   In: rdi = upstream. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_free:function hidden (ha_tunnel_free.end - ha_tunnel_free)
align 16
ha_tunnel_free:
    xor     eax, eax
    mov     rdx, [rdi + upstream.proxy]
    mov     [rdi + upstream.proxy], rax
    mov     [rdi + upstream.forward], rax
    mov     [rdi + upstream.tunnel], rax
    test    rdx, rdx
    jz      .out
    push    rdx                             ; one push: aligned for the calls
    mov     rdi, rdx
    mov     rsi, [rdx + uproxy.size]
    call    ha_up_wipe
    pop     rdi
    jmp     free wrt ..plt                  ; (a tail call)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; tunnel_value: whether octets may be a field's value (RFC 9110 5.5: no control character but HTAB, no whitespace at either end),
;   as the request writer judges one - but for a secret: every octet is looked at, and one verdict over them all comes out.
;   In: rsi = the octets, rdx = their count (1 at least). Out: eax = 0: they may, else not. Clobbers rcx, rdx, rsi, r8, r9.
; -----------------------------------------------------------------------------
align 16
tunnel_value:
    xor     eax, eax                        ; what was found wrong
%macro TV_BLANK 1                           ; an octet at an end: SP or HTAB is wrong there
    movzx   ecx, byte [%1]
    xor     r8d, r8d
    cmp     ecx, ' '
    sete    r8b
    or      eax, r8d
    cmp     ecx, 9
    sete    r8b
    or      eax, r8d
%endmacro
    TV_BLANK rsi
    TV_BLANK rsi + rdx - 1
.octet:
    movzx   ecx, byte [rsi]
    lea     r8d, [rcx - 0x20]
    shr     r8d, 31                         ; 1 below SP
    xor     r9d, r9d
    cmp     ecx, 9
    setne   r9b
    and     r8d, r9d                        ; but HTAB
    or      eax, r8d
    xor     r9d, r9d
    cmp     ecx, 0x7F
    sete    r9b
    or      eax, r9d
    inc     rsi
    dec     rdx
    jnz     .octet
    HA_DECLASSIFY rax                       ; the one verdict, which the caller is told by a refusal
    ret

; =============================================================================
; A request to an HTTP proxy without a tunnel (FORWARD)
; =============================================================================

; -----------------------------------------------------------------------------
; ha_tunnel_line: up_prepare's question about a request for an HTTP proxy: whether a Proxy-Authorization line of ours joins its head
;   - the options' value, unless the request has a field of that name: the caller's own word, for this request -, and whether the
;   head will hold a secret, either's. (Mutation testing: of the caller's own up_prepare hears a second time, from ha_request_secret, which it asks about every request.)
;   In: rdi = the upstream's proxy (upstream.forward), rsi = httpasm_request. Out: rax = the line's octets (0: none joins),
;   edx = UST_SECRET or 0. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_line:function hidden (ha_tunnel_line.end - ha_tunnel_line)
align 16
ha_tunnel_line:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rsi + httpasm_request.fields]
    mov     r13d, [rsi + httpasm_request.field_count]
.field:
    test    r13d, r13d
    jz      .ours
    mov     rdi, [r12 + httpasm_field.name]
    mov     esi, [r12 + httpasm_field.name_length]
    call    httpasm_field_id
    add     r12, httpasm_field_size
    dec     r13d
    cmp     eax, HA_FIELD_PROXY_AUTHORIZATION
    jne     .field
    xor     eax, eax
    jmp     .secret
.ours:
    xor     edx, edx
    mov     rax, [rbx + uproxy.value_length]
    test    rax, rax
    jz      .out
    add     rax, S_AUTHORIZATION + 2
.secret:
    mov     edx, UST_SECRET
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tunnel_line_put: that line, written before a head's empty line, which moves behind it.
;   In: rdi = the head's end (past its empty line), with the line's octets of room behind it, rsi = the upstream's proxy.
;   Out: rdi = the head's end now. Clobbers rax, rcx, rsi.
; -----------------------------------------------------------------------------
global ha_tunnel_line_put:function hidden (ha_tunnel_line_put.end - ha_tunnel_line_put)
align 16
ha_tunnel_line_put:
    sub     rdi, 2
    mov     rax, rsi
    lea     rsi, [rel s_authorization]
    mov     ecx, S_AUTHORIZATION
    rep     movsb
    mov     rsi, [rax + uproxy.value]
    mov     rcx, [rax + uproxy.value_length]
    rep     movsb
    mov     dword [rdi], 0x0A0D0A0D         ; the line's end, and the head's
    add     rdi, 4
    ret
.end:

; =============================================================================
; A dial on its way
; =============================================================================

; -----------------------------------------------------------------------------
; ha_tunnel_start: a dial's connection to its proxy stands (ha_up_event): the way begins - the block made, or the one that came along
;   from the connection before (tunnel_move) -, with TLS to the proxy first where it speaks that. Goes as far as the socket lets it.
;   In: rdi = conn (connected, its upstream's .tunnel set). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_start:function hidden (ha_tunnel_start.end - ha_tunnel_start)
align 16
ha_tunnel_start:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; tunnel_steps' frame: five pushes, aligned for the calls
    mov     rbx, rdi
    mov     dword [rbx + conn.state], US_HANDSHAKE  ; from here on the handshake's, to whoever reads the state
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     r13, [rax + upstream.tunnel]
    mov     r12, [rbx + UPX + upx.tunnel]
    test    r12, r12
    jnz     .block
    mov     edi, 1
    mov     esi, utunnel_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r12, rax
    mov     [rbx + UPX + upx.tunnel], r12
    lea     rsi, [r13 + uproxy.socks]       ; SOCKS' handshake at its beginning (another kind's: nothing reads it)
    lea     rdi, [r12 + utunnel.socks]
    mov     ecx, httpasm_socks_size
    rep     movsb
.block:
    cmp     qword [r13 + uproxy.tls], 0
    je      tunnel_steps.ready
    mov     dword [r12 + utunnel.step], UTUN_TLS
    mov     rdi, rbx
    mov     rsi, [r13 + uproxy.tls]
    mov     rdx, [r13 + uproxy.tls_options]
    call    ha_up_tls_layer                 ; eax = 0, -ENOMEM, or -EINVAL: the engine refuses to start (httpasm.h)
    test    eax, eax
    jz      tunnel_steps.tls
    mov     esi, eax
    jmp     tunnel_steps.ours
.no_memory:
    mov     esi, -ENOMEM
    jmp     tunnel_steps.ours
.end:

; -----------------------------------------------------------------------------
; ha_tunnel_event: readiness of a connection on its way through a proxy (ha_up_event, upx.tunnel set). An event is a hint: the step
;   tries its input or output, and waits again when the socket has nothing. While on_tunnel's answer is awaited nothing is
;   looked at - what the proxy does meanwhile the next step meets -, so a hang-up may not wake the worker again and again.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_event:function hidden (ha_tunnel_event.end - ha_tunnel_event)
align 16
ha_tunnel_event:
    mov     rax, [rdi + UPX + upx.tunnel]
    cmp     dword [rax + utunnel.step], UTUN_ASK
    je      ha_up_quiet                     ; (a tail call)
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; tunnel_steps' frame
    mov     rbx, rdi
    mov     r12, rax
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     r13, [rax + upstream.tunnel]
    jmp     tunnel_steps
.end:

; -----------------------------------------------------------------------------
; ha_tunnel_answered: on_tunnel's answer came (httpasm_upstream_tunnel_authorize's record, off the worker's posts' stack): the dial
;   that waits for this number goes on, wherever it is among the worker's connections - every open one is on the timer heap. None
;   does - it failed, was cancelled, ended with its window, or had its answer already -: the answer is nobody's. The record goes
;   either way, wiped.
;   In: rdi = worker, rsi = the record (struct uanswer). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_answered:function hidden (ha_tunnel_answered.end - ha_tunnel_answered)
align 16
ha_tunnel_answered:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; tunnel_steps' frame
    mov     r14, rsi
    mov     rax, [r14 + uanswer.number]
    mov     rcx, [rdi + worker.uheap]
    mov     rdx, [rdi + worker.uheap_count]
.each:
    dec     rdx
    js      .nobody
    mov     rbx, [rcx + rdx * 8]
    mov     r12, [rbx + UPX + upx.tunnel]
    test    r12, r12
    jz      .each
    cmp     [r12 + utunnel.number], rax     ; (0 while none is awaited: no number is)
    jne     .each
    mov     qword [r12 + utunnel.number], 0
    and     dword [rbx + conn.flags], ~C_READ_PAUSED
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     r13, [rax + upstream.tunnel]
    xor     r15d, r15d
    cmp     qword [r14 + uanswer.length], 0
    jl      .as_it_was                      ; NULL: as if on_tunnel had returned 0
    lea     rsi, [r14 + uanswer.octets]
    mov     rdx, [r14 + uanswer.length]
    call    tunnel_compose                  ; eax = 0, or -ENOMEM
    mov     r15d, eax
    mov     rdi, r14
    call    ha_tunnel_answer_free
    test    r15d, r15d
    jz      tunnel_steps.carry
    mov     esi, r15d
    jmp     tunnel_steps.ours
.as_it_was:
    mov     rdi, r14
    call    ha_tunnel_answer_free
    test    dword [r12 + utunnel.flags], UTF_REFUSED
    jnz     tunnel_steps.stands
    or      dword [r12 + utunnel.flags], UTF_WAITED ; (it took time to say so, as a value does)
    jmp     tunnel_steps.as_told
.nobody:
    mov     rdi, r14
    call    ha_tunnel_answer_free
    jmp     tunnel_steps.out
.end:

; -----------------------------------------------------------------------------
; tunnel_steps: a dial's way, step by step, as far as the socket lets it go now: until a step waits (US_HANDSHAKE for octets, US_HS_SEND
;   for room, the events asked for), on_tunnel is asked, the tunnel is open (what follows a connect follows: ha_up_linked), or the
;   dial failed (ha_up_fail). The connection may be closed when this returns, or the dial another connection's (tunnel_move).
;   In: rbx = conn, r12 = its block (upx.tunnel), r13 = its upstream's proxy; ha_tunnel_start's frame on the stack, which goes.
; -----------------------------------------------------------------------------
align 16
tunnel_steps:
    mov     eax, [r12 + utunnel.step]
    cmp     eax, UTUN_SEND
    je      .send
    cmp     eax, UTUN_HEAD
    je      .read
    cmp     eax, UTUN_REPLY
    je      .read
    cmp     eax, UTUN_DRAIN
    je      .read

.tls:
    ; ---- TLS to the proxy itself.
    mov     rdi, rbx
    call    ha_up_tls_shake                 ; eax = 0 it ended, 1 it waits, 2 it failed: esi = the error, edx = the kind
    cmp     eax, 1
    je      .out
    ja      .proxys
    ; The protocol: http/1.1, or none chosen. Any other was in the caller's offer (create refuses h2 alone), and is not spoken here.
    sub     rsp, 16                         ; its name
    mov     rdi, [rbx + UPX + upx.tls]
    mov     rsi, rsp
    call    httpasm_tls13_alpn
    mov     rcx, [rsp]
    add     rsp, 16
    test    rax, rax
    jz      .ready
    mov     esi, -EPROTO
    xor     edx, edx                        ; UF_NONE
    cmp     rax, 8
    jne     .proxys
    mov     rax, 'http/1.1'
    cmp     [rcx], rax
    jne     .proxys

.ready:
    ; ---- The proxy hears. First the message that came along from a connection that ended (tunnel_move); else the kind's first.
    cmp     qword [r12 + utunnel.out_length], 0
    jne     .send
    mov     eax, [r13 + uproxy.kind]
    cmp     eax, HTTPASM_UPSTREAM_PROXY_CONNECT
    ja      .speak                          ; SOCKS
    jb      .open                           ; FORWARD: its TLS was all
    cmp     qword [r13 + uproxy.on_tunnel], 0
    je      .as_told
    xor     ecx, ecx                        ; a dial's first CONNECT: nothing was refused
    call    tunnel_ask
    test    eax, eax
    jnz     .out                            ; its answer comes (ha_tunnel_answered)
.as_told:
    ; CONNECT as the options say, with their value or without one.
    mov     rsi, [r13 + uproxy.value]
    mov     rdx, [r13 + uproxy.value_length]
    call    tunnel_compose
    mov     esi, eax
    test    eax, eax
    jnz     .ours
    test    dword [r12 + utunnel.flags], UTF_WAITED
    jz      .send
    jmp     .waited

.speak:
    ; ---- SOCKS' next message.
    call    tunnel_socks                    ; eax = 0, or -ENOMEM
    test    eax, eax
    jz      .send
    mov     esi, eax
    jmp     .ours

.send:
    ; ---- The message out, whole, before its answer is looked for.
    mov     dword [r12 + utunnel.step], UTUN_SEND
    call    tunnel_write                    ; eax = 0 all of it, 1 the socket is full, < 0 an error
    test    eax, eax
    js      .broken
    jnz     .out
    mov     eax, UTUN_HEAD
    mov     ecx, UTUN_REPLY
    cmp     dword [r13 + uproxy.kind], HTTPASM_UPSTREAM_PROXY_CONNECT
    cmovne  eax, ecx
    mov     [r12 + utunnel.step], eax
    mov     dword [r12 + utunnel.interim], 0
    cmp     qword [rbx + conn.rlen], 0
    jne     .look                           ; a server that answers before it is asked: it may be all there already

.read:
    ; ---- Octets of the answer that is due.
    call    tunnel_read                     ; eax = 1 some came, 0 none now, < 0 an error, or the end
    test    eax, eax
    jz      .out
    js      .ended
.look:
    mov     eax, [r12 + utunnel.step]
    cmp     eax, UTUN_DRAIN
    je      .drain
    cmp     eax, UTUN_REPLY
    je      .reply

.head:
    ; ---- CONNECT's answer: an interim one is dropped, any 2xx opens the tunnel, any other refuses it. The interim ones may be as long
    ; together as one head may: a proxy that says them for ever would have this worker read for nothing until the dial's window ends.
    mov     rdi, [rbx + conn.rbuf]
    mov     rsi, [rbx + conn.rlen]
    lea     rdx, [r12 + utunnel.scan]
    xor     ecx, ecx                        ; the default limits
    mov     r8d, HTTPASM_METHOD_CONNECT
    lea     r9, [r12 + utunnel.response + httpasm_client_response.head]
    sub     rsp, 16
    mov     rax, [rbx + conn.fields]
    mov     [rsp], rax                      ; the 7th argument: the records
    call    httpasm_h1_parse_response
    add     rsp, 16
    test    rax, rax
    jz      .read
    js      .no_http
    mov     [r12 + utunnel.head_length], rax
    movzx   ecx, word [r12 + utunnel.response + httpasm_client_response.head + httpasm_response_head.status]
    test    dword [r12 + utunnel.response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_TUNNEL
    jnz     .opened
    lea     edx, [rcx - 100]
    cmp     edx, 100
    jae     .refusal                        ; (000 to 099 too: no status there is, and no 2xx)
    cmp     ecx, 101
    je      .no_status                      ; a switch of protocols that nobody asked for
    add     [r12 + utunnel.interim], eax
    cmp     dword [r12 + utunnel.interim], HA_H1_DEFAULT_MAX_HEAD
    ja      .too_much
    mov     rsi, rax
    call    tunnel_taken
    cmp     qword [rbx + conn.rlen], 0
    jne     .head                           ; (a whole head leaves .scan 0: the next one's end is looked for from its start)
    jmp     .read
.opened:
    ; Who was asked hears it before anything goes into the tunnel, its fields where they lie: the proxy's own proof may be among them
    ; (Negotiate's last token), or what the next dial needs (Digest's next nonce).
    lea     rcx, [r12 + utunnel.response]
    call    tunnel_told                     ; eax = 0, or what on_tunnel has against this proxy
    test    eax, eax
    jnz     .unwanted
    mov     rsi, [r12 + utunnel.head_length]
    call    tunnel_taken                    ; what is behind the head is the tunnel's
    jmp     .open

.refusal:
    ; ---- Refused. Nobody to ask, or asked often enough: it stands. Else its content is read out while that keeps the connection,
    ; and then on_tunnel hears it.
    or      dword [r12 + utunnel.flags], UTF_REFUSED
    cmp     qword [r13 + uproxy.on_tunnel], 0
    je      .stands
    cmp     dword [r12 + utunnel.asked], TUNNEL_MOST
    jae     .stands
    call    tunnel_content                  ; eax = 1 there is some to read out, 0 it is known whether the connection is kept
    test    eax, eax
    jz      .ask_again
    mov     dword [r12 + utunnel.step], UTUN_DRAIN
.drain:
    call    tunnel_drain                    ; eax = 1 more is to come, 0 over
    test    eax, eax
    jnz     .read
.ask_again:
    lea     rcx, [r12 + utunnel.response]
    call    tunnel_ask
    test    eax, eax
    jnz     .out
.stands:
    movzx   esi, word [r12 + utunnel.response + httpasm_client_response.head + httpasm_response_head.status]
    add     esi, HTTPASM_ERROR_PROXY_STATUS
    neg     esi
    xor     edx, edx                        ; UF_NONE: the proxy is up, and would say the same again
    jmp     .fail

.carry:
    ; ---- The next CONNECT is written (ha_tunnel_answered): on this connection when nothing was refused on it, or its proxy keeps
    ; it; else on a new one. So too where the proxy closed it while on_tunnel's answer was on its way, or said anything: that answers no
    ; CONNECT, for none was on its way (RFC9112-9.2-3).
    test    dword [r12 + utunnel.flags], UTF_REFUSED
    jz      .waited
    and     dword [r12 + utunnel.flags], ~UTF_REFUSED
    mov     qword [r12 + utunnel.scan], 0
    mov     qword [rbx + conn.rlen], 0      ; the refusal leaves the input
    btr     dword [r12 + utunnel.flags], UTF_KEPT_BIT
    jnc     .move
.waited:
    or      dword [r12 + utunnel.flags], UTF_WAITED
    call    tunnel_look
    test    eax, eax
    jz      .send
.move:
    call    tunnel_move                     ; eax = 0: the dial is the new connection's; else esi, edx (an error, its kind)
    test    eax, eax
    jz      .out
    jmp     .fail

.reply:
    ; ---- SOCKS' answer.
    lea     rdi, [r12 + utunnel.socks]
    mov     rsi, [rbx + conn.rbuf]
    mov     rdx, [rbx + conn.rlen]
    call    httpasm_socks_read              ; eax = its octets, 0 more are due, < 0 refused, its code whole
    test    eax, eax
    jz      .read
    js      .socks_refused
    mov     esi, eax
    call    tunnel_taken
    cmp     byte [r12 + utunnel.socks + httpasm_socks.state], HTTPASM_SOCKS_OPEN
    jne     .speak

.open:
    ; ---- The tunnel is open. What the origin says before it was asked anything is no answer to a request (over TLS, and in HTTP/2,
    ; it may come first: the layer above reads it).
    cmp     qword [rbx + conn.rlen], 0
    je      .follow
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    imul    eax, [rbx + UPX + upx.member], httpasm_upstream_member_size
    add     rax, [rcx + upstream.members]
    cmp     dword [rax + httpasm_upstream_member.flags], HTTPASM_UPSTREAM_MEMBER_PLAIN
    jne     .follow
    mov     esi, -EPROTO
    xor     edx, edx                        ; UF_NONE
    jmp     .fail
.follow:
    mov     rdi, rbx
    call    ha_tunnel_drop
    mov     rdi, rbx
    call    ha_up_linked
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

    ; ---- The ways a dial ends here.
.ended:
    ; While a refusal's content is read out the end says only that its connection is not kept.
    cmp     dword [r12 + utunnel.step], UTUN_DRAIN
    je      .ask_again
.broken:
    ; eax = the error. A connection that waited for on_tunnel's answer may be closed as the message leaves, a moment after tunnel_look found it
    ; open, as any idle one may: the same message goes again on a new one, for no octet of an answer came.
    mov     esi, eax
    mov     edx, UF_DIAL
    test    dword [r12 + utunnel.flags], UTF_WAITED
    jz      .proxys
    cmp     qword [rbx + conn.rlen], 0
    jne     .proxys
    mov     qword [r12 + utunnel.out_from], 0
    jmp     .move
.no_http:
    movzx   esi, word [r12 + utunnel.response + httpasm_client_response.head + httpasm_response_head.error]
    jmp     .rule
.unwanted:
    mov     esi, -EACCES
    xor     edx, edx                        ; UF_NONE: another connection to it would be refused alike
    jmp     .proxys
.too_much:
    mov     esi, HTTPASM_ERROR_HEAD_TOO_LARGE
    jmp     .rule
.no_status:
    mov     esi, HTTPASM_ERROR_STATUS
.rule:
    add     esi, HTTPASM_ERROR_RULE
    neg     esi
    xor     edx, edx                        ; UF_NONE
.proxys:
    ; esi = an error, edx = its kind: the proxy's - but a lack of memory, which is ours.
    cmp     esi, -ENOMEM
    je      .ours
    sub     esi, HTTPASM_ERROR_PROXY
    jmp     .fail
.socks_refused:
    mov     esi, eax
    xor     edx, edx                        ; UF_NONE
    jmp     .fail
.ours:
    xor     edx, edx                        ; UF_NONE
.fail:
    mov     rdi, rbx
    call    tunnel_failed
    jmp     .out

; -----------------------------------------------------------------------------
; tunnel_failed: a dial ends here: its connection closes, its requests hear the error or go elsewhere (ha_up_fail). A refusal that
;   another connection would meet too fails every request that waits for this dial, HTTP/2's queue among them.
;   In: rdi = conn, esi = the error as a request hears it, edx = the kind (UF_*). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tunnel_failed:
    test    edx, edx
    jnz     ha_up_fail                      ; (tail calls)
    mov     eax, UH2_REFUSED
    cmp     qword [rdi + UPX + upx.h2], 0
    cmovne  edx, eax
    jmp     ha_up_fail

; -----------------------------------------------------------------------------
; ha_tunnel_over: a dial's window ended (ha_up_expire: the timer is off the heap) in an upstream with a proxy. Before the tunnel is
;   open the time ran out at the proxy, or behind it - but for a refusal whose content came too slowly: that is known, and said.
;   In the open tunnel it is the origin's handshake that did not end, told as without a proxy.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_over:function hidden (ha_tunnel_over.end - ha_tunnel_over)
align 16
ha_tunnel_over:
    mov     esi, -ETIMEDOUT
    mov     edx, UF_DIAL
    mov     rax, [rdi + UPX + upx.tunnel]
    test    rax, rax
    jnz     .on_its_way
    cmp     dword [rdi + conn.state], US_CONNECTING
    jne     ha_up_fail                      ; (tail calls)
    jmp     .proxys
.on_its_way:
    cmp     dword [rax + utunnel.step], UTUN_DRAIN
    je      .refused
.proxys:
    sub     esi, HTTPASM_ERROR_PROXY
    jmp     ha_up_fail
.refused:
    movzx   esi, word [rax + utunnel.response + httpasm_client_response.head + httpasm_response_head.status]
    add     esi, HTTPASM_ERROR_PROXY_STATUS
    neg     esi
    xor     edx, edx                        ; UF_NONE
    jmp     tunnel_failed
.end:

; -----------------------------------------------------------------------------
; ha_tunnel_drop: a dial's block goes, its message wiped: the tunnel is open, or the connection closes (up_close) - and on_tunnel, when
;   it was asked anything, hears that no tunnel came of it.
;   In: rdi = conn, which has a block (upx.tunnel: both callers know). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_drop:function hidden (ha_tunnel_drop.end - ha_tunnel_drop)
align 16
ha_tunnel_drop:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.tunnel]
    mov     qword [rbx + UPX + upx.tunnel], 0
    xor     ecx, ecx
    call    tunnel_told                     ; (an open tunnel's was told by its answer)
    call    tunnel_unsaid
    mov     rdi, r12
    call    free wrt ..plt
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; tunnel_unsaid: the message a block holds, sent or not, is wiped and freed. In: r12 = the block. Clobbers the caller-saved registers.
align 16
tunnel_unsaid:
    sub     rsp, 8                          ; aligned for the calls
    mov     rdi, [r12 + utunnel.out]
    test    rdi, rdi
    jz      .none
    mov     rsi, [r12 + utunnel.out_size]
    call    ha_up_wipe                      ; (rdi kept)
    call    free wrt ..plt
    xor     eax, eax
    mov     [r12 + utunnel.out], rax
    mov     [r12 + utunnel.out_length], rax
    mov     [r12 + utunnel.out_from], rax
.none:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; tunnel_compose: CONNECT as it goes out, in a block of its own: create's head, Proxy-Authorization with a value where there is one, the
;   empty line.
;   In: r12 = the dial's block, r13 = the upstream's proxy, rsi = the value, or 0, rdx = its octets.
;   Out: eax = 0 (.out, .out_length), or -ENOMEM (no message). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
tunnel_compose:
    push    r14
    push    r15
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     r14, rsi
    mov     r15, rdx
    call    tunnel_unsaid                   ; the CONNECT that was refused
    mov     rdi, [r13 + uproxy.head_length]
    lea     rdi, [rdi + r15 + S_AUTHORIZATION + 4]
    mov     [r12 + utunnel.out_size], rdi
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + utunnel.out], rax
    mov     rdi, rax
    mov     rsi, [r13 + uproxy.head]
    mov     rcx, [r13 + uproxy.head_length]
    rep     movsb
    test    r14, r14
    jz      .ends
    lea     rsi, [rel s_authorization]
    mov     ecx, S_AUTHORIZATION
    rep     movsb
    mov     rsi, r14
    mov     rcx, r15
    rep     movsb                           ; (every octet alike)
    mov     word [rdi], 0x0A0D
    add     rdi, 2
.ends:
    mov     word [rdi], 0x0A0D
    add     rdi, 2
    sub     rdi, [r12 + utunnel.out]
    mov     [r12 + utunnel.out_length], rdi
    inc     dword [r12 + utunnel.asked]
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret

; -----------------------------------------------------------------------------
; tunnel_socks: SOCKS' message that is due, in the block's room for every one.
;   In: r12 = the dial's block. Out: eax = 0, or -ENOMEM. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tunnel_socks:
    sub     rsp, 8                          ; aligned for the calls
    cmp     qword [r12 + utunnel.out], 0
    jne     .room
    mov     edi, HTTPASM_SOCKS_MESSAGE_MAX
    mov     [r12 + utunnel.out_size], rdi
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [r12 + utunnel.out], rax
.room:
    lea     rdi, [r12 + utunnel.socks]
    mov     rsi, [r12 + utunnel.out]
    mov     edx, HTTPASM_SOCKS_MESSAGE_MAX
    call    httpasm_socks_write             ; (one is due wherever this is called, and create had it judged)
    mov     [r12 + utunnel.out_length], rax
    mov     qword [r12 + utunnel.out_from], 0
    xor     eax, eax
    add     rsp, 8
    ret
.no_memory:
    mov     eax, -ENOMEM
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; tunnel_write: the message's rest out, over the proxy's TLS layer where there is one, else to the socket.
;   In: rbx = conn, r12 = its block. Out: eax = 0: all of it went, the layer's records too; 1: the socket is full, OUT is waited for
;   (US_HS_SEND); < 0: the socket's error, or -ENOTCONN: the layer takes nothing any more. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tunnel_write:
    sub     rsp, 8                          ; aligned for the calls
.more:
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .tls
    mov     rdx, [r12 + utunnel.out_length]
    mov     rsi, [r12 + utunnel.out_from]
    sub     rdx, rsi
    jz      .sent
    add     rsi, [r12 + utunnel.out]
    HA_DECLASSIFY_MEM rsi, rdx              ; in the clear to its proxy, as the caller chose: what counts is what came of it before
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_NOSIGNAL | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    test    rax, rax
    js      .error
    add     [r12 + utunnel.out_from], rax
    jmp     .more
.error:
    cmp     rax, -EINTR
    je      .more
    cmp     rax, -EAGAIN
    jne     .out
.full:
    mov     dword [rbx + conn.state], US_HS_SEND
    mov     rdi, rbx
    call    ha_set_interest
    mov     eax, 1
.out:
    add     rsp, 8
    ret
.tls:
    mov     rdi, rbx
    call    ha_up_tls_flush                 ; rax = 0 every record out, 1 the socket is full, < 0 its error
    test    rax, rax
    js      .out
    jnz     .full
    mov     rdx, [r12 + utunnel.out_length]
    mov     rsi, [r12 + utunnel.out_from]
    sub     rdx, rsi
    jz      .sent
    add     rsi, [r12 + utunnel.out]
    mov     rdi, [rbx + UPX + upx.tls]
    call    httpasm_tls13_send              ; the octets sealed (0: the output is full, and the flush makes room)
    test    rax, rax
    js      .closed
    add     [r12 + utunnel.out_from], rax
    jmp     .tls
.closed:
    mov     eax, -ENOTCONN
    jmp     .out
.sent:
    xor     eax, eax
    jmp     .out

; -----------------------------------------------------------------------------
; tunnel_read: what the socket has, or the proxy's TLS layer, into the input, TUNNEL_READ octets at most. (C5) A proxy whose TLS brings
;   records without an end that hold no octet of an answer - session tickets - is read as any server is, HA_UP_READS times a turn.
;   In: rbx = conn, r12 = its block. Out: eax = 1: some came; 0: none now, more is waited for (US_HANDSHAKE); < 0: the end (-ECONNRESET),
;   an error, a TLS failure's code, or -ENOMEM and -EMSGSIZE (no room). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tunnel_read:
    sub     rsp, 8                          ; aligned for the calls
    mov     rax, [rbx + conn.rcap]
    sub     rax, [rbx + conn.rlen]
    jnz     .again
    mov     rdi, rbx
    call    ha_up_input_grow
    test    eax, eax
    jnz     .out
.again:
    mov     rsi, [rbx + conn.rlen]
    mov     rdx, [rbx + conn.rcap]
    sub     rdx, rsi
    add     rsi, [rbx + conn.rbuf]
    mov     eax, TUNNEL_READ
    cmp     rdx, rax
    cmova   rdx, rax
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .tls
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .again
    jmp     .judge
.tls:
    UP_TURN rbx
    mov     rdi, rbx
    call    ha_up_tls_recv                  ; as a recv: 0 at close_notify, -ECONNRESET at an end without it
    mov     dword [rbx + UPX + upx.reads], 0
.judge:
    test    rax, rax
    jg      .some
    jz      .end
    cmp     rax, -EAGAIN
    jne     .out
    mov     dword [rbx + conn.state], US_HANDSHAKE
    mov     rdi, rbx
    call    ha_set_interest                 ; IN and RDHUP
    xor     eax, eax
    jmp     .out
.some:
    add     [rbx + conn.rlen], rax
    mov     eax, 1
    jmp     .out
.end:
    mov     eax, -ECONNRESET
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; tunnel_look: a connection waited for on_tunnel's answer, and its CONNECT is about to go: whether it is as it was left. Whatever came over it meanwhile
;   answers nothing (RFC9112-9.2-3), however much it looks like an answer: a proxy's 408 (Request Timeout) to a client that said nothing for too long, or more
;   behind a refusal than its framing had, a 2xx even. (up_dispatch and ha_pin_take look so before a request takes a connection that idled.)
;   (Mutation testing: with the stream's end taken for nothing, the answer is the same: the message goes, meets that end, and goes again over a new
;   connection, as UTF_WAITED has it.)
;   In: rbx = conn, nothing in its input. Out: eax = 0: as it was; else it ended, or is in step with nobody: the message goes over another.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tunnel_look:
    mov     rdi, rbx
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     ha_up_tls_idle                  ; (a tail call; a session ticket or a key update of the proxy's leaves it as it was)
    push    0                               ; room for the octet of the peek
    mov     edi, [rbx + conn.fd]
    mov     rsi, rsp
    mov     edx, 1
    mov     r10d, MSG_PEEK | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    pop     rcx
    xor     ecx, ecx
    cmp     rax, -EAGAIN
    je      .out                            ; nothing there: the usual answer
    cmp     rax, -EINTR
    je      .out                            ; a signal, not the socket: nothing learned
    inc     ecx                             ; octets, the stream's end, an error
.out:
    mov     eax, ecx
    ret

; tunnel_taken: the input's first octets are read: the rest moves to its start. In: rbx = conn, rsi = how many. Clobbers rax, rcx, rsi, rdi.
align 16
tunnel_taken:
    mov     rcx, [rbx + conn.rlen]
    sub     rcx, rsi
    mov     [rbx + conn.rlen], rcx
    mov     rdi, [rbx + conn.rbuf]
    add     rsi, rdi
    rep     movsb                           ; (forward: the destination is below the source)
    ret

; -----------------------------------------------------------------------------
; tunnel_content: a refusal's head is whole: whether its connection may carry the next CONNECT, which takes a proxy that keeps it and a
;   content that ends soon: a length of TUNNEL_CONTENT at most, or chunks, with room for them behind the head.
;   In: rbx = conn, r12 = its block (.response, .head_length). Out: eax = 1: content is to be read out (tunnel_drain), 0: none is, and
;   UTF_KEPT says whether the connection is kept. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tunnel_content:
    and     dword [r12 + utunnel.flags], ~UTF_KEPT
    mov     edx, [r12 + utunnel.response + httpasm_client_response.head + httpasm_response_head.flags]
    xor     eax, eax
    test    edx, HTTPASM_RESPONSE_HEAD_KEEP_ALIVE
    jz      .out
    mov     rcx, [rbx + conn.rcap]
    sub     rcx, [r12 + utunnel.head_length]
    cmp     rcx, TUNNEL_ROOM
    jb      .out
    test    edx, HTTPASM_RESPONSE_HEAD_CHUNKED
    jnz     .chunked
    mov     rcx, [r12 + utunnel.response + httpasm_client_response.head + httpasm_response_head.content_length]
    cmp     rcx, TUNNEL_CONTENT             ; (a status without content has 0 here, whatever its fields say)
    ja      .out
    jmp     .measured
.chunked:
    or      dword [r12 + utunnel.flags], UTF_CHUNKED
    pxor    xmm0, xmm0
    movdqu  [rbx + conn.chunked], xmm0
    movdqu  [rbx + conn.chunked + 16], xmm0
    mov     dword [rbx + conn.chunked + httpasm_h1_chunked.flags], HTTPASM_CHUNKED_PADDED   ; (as any answer's)
    mov     ecx, TUNNEL_CONTENT             ; (.scan is 0, as the whole head left it: the search for the trailer section's end uses it next)
    jmp     .set
.measured:
    and     dword [r12 + utunnel.flags], ~UTF_CHUNKED
.set:
    mov     [r12 + utunnel.left], rcx
    mov     eax, 1
.out:
    ret

; -----------------------------------------------------------------------------
; tunnel_drain: what came of a refusal's content behind its head is read and dropped, the head staying. Its connection is kept (UTF_KEPT)
;   when the content ends within its bounds and nothing is behind it.
;   In: rbx = conn, r12 = its block. Out: eax = 1: more is to come, 0: over. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
TD_LIMITS   equ 0                           ; httpasm_h1_limits: the trailer section's
TD_PRODUCED equ 16                          ; the chunked decoder's answer; then the trailers' count
TD_FRAME    equ 24                          ; aligned for the calls
align 16
tunnel_drain:
    sub     rsp, TD_FRAME
    mov     rdx, [rbx + conn.rlen]
    mov     rax, [r12 + utunnel.head_length]
    sub     rdx, rax                        ; what is behind the head
    test    dword [r12 + utunnel.flags], UTF_CHUNKED
    jnz     .chunked
    mov     rcx, [r12 + utunnel.left]
    cmp     rdx, rcx
    ja      .over                           ; more than the content: what follows it was not asked for
    je      .kept
    sub     rcx, rdx
    mov     [r12 + utunnel.left], rcx
    mov     [rbx + conn.rlen], rax
    jmp     .more
.chunked:
    test    rdx, rdx
    jz      .more
    cmp     dword [rbx + conn.chunked + httpasm_h1_chunked.state], HTTPASM_CHUNKED_TRAILERS
    je      .trailers
    sub     [r12 + utunnel.left], rdx
    js      .over                           ; past the bound
    lea     rdi, [rbx + conn.chunked]
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, rax
    lea     rcx, [rsp + TD_PRODUCED]
    call    httpasm_h1_chunked_decode       ; rax = the octets it took: all of them until the last chunk's line
    test    rax, rax
    js      .over                           ; no chunks
    mov     rcx, [rbx + conn.rlen]
    mov     rdi, [r12 + utunnel.head_length]
    sub     rcx, rdi
    sub     rcx, rax                        ; those behind them
    lea     rdx, [rdi + rcx]
    mov     [rbx + conn.rlen], rdx
    add     rdi, [rbx + conn.rbuf]
    lea     rsi, [rdi + rax]
    rep     movsb                           ; (forward: the destination is below the source)
    cmp     dword [rbx + conn.chunked + httpasm_h1_chunked.state], HTTPASM_CHUNKED_TRAILERS
    jne     .more
.trailers:
    ; Into the records behind the head's, which on_tunnel reads: a head has fewer fields than there are records (upstream.asm's
    ; .trailers), so the limit is never 0, which would be the default one.
    xor     eax, eax
    mov     [rsp + TD_LIMITS], rax          ; (.max_head, .max_target: the defaults)
    mov     dword [rsp + TD_LIMITS + httpasm_h1_limits.flags], HTTPASM_H1_JOIN_FOLDS
    mov     r8d, [r12 + utunnel.response + httpasm_client_response.head + httpasm_response_head.field_count]
    mov     eax, HTTPASM_CLIENT_FIELDS
    sub     eax, r8d
    mov     [rsp + TD_LIMITS + httpasm_h1_limits.max_fields], eax
    shl     r8, 5
    add     r8, [rbx + conn.fields]
    mov     rdi, [rbx + conn.rbuf]
    mov     rax, [r12 + utunnel.head_length]
    mov     rsi, [rbx + conn.rlen]
    sub     rsi, rax
    jz      .more
    add     rdi, rax
    lea     rdx, [r12 + utunnel.scan]
    lea     rcx, [rsp + TD_LIMITS]
    lea     r9, [rsp + TD_PRODUCED]
    call    httpasm_h1_parse_trailers
    test    rax, rax
    js      .over
    jz      .whole_not_yet
    add     rax, [r12 + utunnel.head_length]
    cmp     rax, [rbx + conn.rlen]
    jne     .over                           ; something behind it
.kept:
    or      dword [r12 + utunnel.flags], UTF_KEPT
.over:
    xor     eax, eax
    add     rsp, TD_FRAME
    ret
.whole_not_yet:
    mov     rax, [rbx + conn.rlen]
    cmp     rax, [rbx + conn.rcap]
    jae     .over                           ; no room for the rest: the input must not move under the head
.more:
    mov     eax, 1
    add     rsp, TD_FRAME
    ret

; -----------------------------------------------------------------------------
; tunnel_ask: on_tunnel is asked for the CONNECT that is due, on this worker: a dial's first, or the next after a refusal. Its answer, when
;   it says that one comes, is posted (httpasm_upstream_tunnel_authorize), be it from inside the call: so it is met after this returned, by
;   ha_tunnel_answered. Until then the connection is not looked at, and its timer runs on.
;   In: rbx = conn, r12 = its block, r13 = the upstream's proxy, rcx = the refusal (httpasm_client_response *), or 0.
;   Out: eax = 1: an answer comes; 0: none does, all is as the options and the refusal have it. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
tunnel_ask:
    sub     rsp, 8                          ; aligned for the calls
    test    rcx, rcx
    jz      .number
    ; Which CONNECT it refuses: the number of its question. (What a scheme began with that one goes on with this one, and several dials
    ; may be on their way at once.)
    mov     rax, [r12 + utunnel.last]
    mov     [rcx + httpasm_client_response.head + httpasm_response_head.connection], rax
    ; Whether the next goes on this connection stands where a response says so of itself.
    test    dword [r12 + utunnel.flags], UTF_KEPT
    jnz     .number
    and     dword [rcx + httpasm_client_response.head + httpasm_response_head.flags], ~HTTPASM_RESPONSE_HEAD_KEEP_ALIVE
.number:
    ; Its number: the process's next above the worker's index, which tells httpasm_upstream_tunnel_authorize where to post.
    mov     r8d, 1
    lock xadd [rel up_tunnels], r8
    inc     r8
    shl     r8, UANSWER_WORKER
    mov     rax, [rbx + conn.worker]
    mov     rdx, [rax + worker.server]
    sub     rax, [rdx + server.workers]
    xor     edx, edx
    mov     esi, worker_size
    div     rsi
    or      r8, rax
    mov     [r12 + utunnel.number], r8
    mov     [r12 + utunnel.last], r8
    mov     dword [r12 + utunnel.step], UTUN_ASK
    or      dword [rbx + conn.flags], C_READ_PAUSED
    mov     rdx, r8
    call    tunnel_call
    test    eax, eax
    jz      .nobody
    mov     rdi, rbx
    call    ha_up_quiet
    mov     eax, 1
    add     rsp, 8
    ret
.nobody:
    mov     qword [r12 + utunnel.number], 0 ; an answer that comes all the same finds nothing
    and     dword [rbx + conn.flags], ~C_READ_PAUSED
    xor     eax, eax
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; tunnel_told: a dial's way is over: on_tunnel hears it, when the dial asked it anything, once. It is no question (its number is 0): the number of
;   the last one is the answer's .connection, and the answer the one that opened the tunnel, or one that says nothing (its status 0).
;   In: rbx = conn, r12 = its block, rcx = the 2xx (httpasm_client_response *), its fields where they lie, or 0: no tunnel came of it.
;   Out: eax = 0, or what on_tunnel returned. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
tunnel_told:
    xor     eax, eax
    mov     rdx, [r12 + utunnel.last]
    test    rdx, rdx
    jz      .out
    mov     [r12 + utunnel.last], rax
    test    rcx, rcx
    jnz     .answer
    lea     rdi, [r12 + utunnel.response]   ; (a refusal's perhaps, which on_tunnel had: nothing of it is told again)
    mov     ecx, httpasm_client_response_size
    rep     stosb
    lea     rcx, [r12 + utunnel.response]
.answer:
    mov     [rcx + httpasm_client_response.head + httpasm_response_head.connection], rdx
    xor     edx, edx
    jmp     tunnel_call                     ; (a tail call)
.out:
    ret

; tunnel_call: on_tunnel called. In: rbx = conn, its upstream asks; rdx = a question's number, or 0, rcx = the proxy's answer, or 0. Out: eax = what
;   it returned. Clobbers the caller-saved registers. (rsp as at any call of a C function: it goes there with a jump.)
align 16
tunnel_call:
    test    rcx, rcx
    jz      .no_answer
    mov     [rcx + httpasm_client_response.head + httpasm_response_head.library], rbx   ; httpasm_upstream_end_point: the proxy's TLS
.no_answer:
    mov     rsi, [rbx + UPX + upx.pool]
    mov     rsi, [rsi + upool.upstream]
    mov     rax, [rsi + upstream.tunnel]
    mov     rdi, [rax + uproxy.context]
    jmp     [rax + uproxy.on_tunnel]        ; (a tail call)

; -----------------------------------------------------------------------------
; tunnel_move: the dial goes on over a new connection to the same proxy: the one it was on ended with a refusal, or under a CONNECT that
;   nobody answered. What the dial is moves there - its request, or its HTTP/2 block with every request that waits on it, on its
;   member's list where the old one was; the way's block with the message that is due; the window's end, for the dial's time is one -,
;   and the old one closes. (For this moment the member has one more connection open than max_connections may say.)
;   In: rbx = conn, r12 = its block. Out: eax = 0, or -1 with esi = the error as a request hears it, edx = its kind (UF_*): nothing moved.
;   Clobbers the caller-saved registers. Keeps rbp and r12-r13; rbx is the old connection still, closed.
; -----------------------------------------------------------------------------
align 16
tunnel_move:
    push    r14
    push    r15
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rdi, [rbx + UPX + upx.pool]
    mov     esi, [rbx + UPX + upx.member]
    xor     edx, edx                        ; no request of its own yet
    call    ha_up_open                      ; eax = 0 with rcx = the connection, or -errno with edx = 1: the proxy's
    test    eax, eax
    jnz     .not_open
    mov     r14, rcx
    xor     eax, eax
    mov     [rbx + UPX + upx.tunnel], rax
    mov     [r14 + UPX + upx.tunnel], r12
    and     dword [r12 + utunnel.flags], ~UTF_WAITED
    mov     rcx, [rbx + UPX + upx.send]
    mov     [rbx + UPX + upx.send], rax
    mov     [r14 + UPX + upx.send], rcx
    mov     r15, [rbx + UPX + upx.h2]
    test    r15, r15
    jz      .moved
    ; HTTP/2's block: every request on its queue names its connection, its member's list holds that, and its input is larger than a new
    ; connection's.
    mov     [rbx + UPX + upx.h2], rax
    mov     [r14 + UPX + upx.h2], r15
    mov     [r15 + uh2.conn], r14
    mov     rcx, [r15 + uh2.queue]
.queued:
    test    rcx, rcx
    jz      .list
    mov     [rcx + usend.h2_conn], r14
    mov     rcx, [rcx + usend.h2_next]
    jmp     .queued
.list:
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.h2]
    mov     ecx, [rbx + UPX + upx.member]
    lea     rax, [rax + rcx * 8]            ; the link to the member's first
.each:
    mov     rcx, [rax]
    test    rcx, rcx
    jz      .input                          ; (not on it: it left when its lifetime ended, uh2_retire)
    cmp     rcx, rbx
    je      .place
    mov     rcx, [rcx + UPX + upx.h2]
    lea     rax, [rcx + uh2.sibling]
    jmp     .each
.place:
    mov     [rax], r14
.input:
    mov     rax, [rbx + conn.rbuf]
    xchg    rax, [r14 + conn.rbuf]
    mov     [rbx + conn.rbuf], rax
    mov     rax, [rbx + conn.rcap]
    xchg    rax, [r14 + conn.rcap]
    mov     [rbx + conn.rcap], rax
.moved:
    mov     rdi, r14
    mov     rsi, [rbx + conn.deadline]
    call    ha_up_heap_set
    mov     rdi, rbx
    call    ha_up_close
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r15
    pop     r14
    ret
.not_open:
    mov     esi, eax
    test    edx, edx
    mov     edx, UF_UNSENT                  ; this side's: no descriptor, no memory - the requests wait for a tick, as at any dial's
    jz      .failed
    mov     edx, UF_DIAL
    sub     esi, HTTPASM_ERROR_PROXY
.failed:
    mov     eax, -1
    jmp     .out

; =============================================================================
; on_tunnel's answer, from any thread
; =============================================================================

; -----------------------------------------------------------------------------
; int httpasm_upstream_tunnel_authorize(httpasm_server *server, uint64_t tunnel, const uint8_t *value, size_t length)
;   The answer to on_tunnel (httpasm.h): the value copied into a record of its own and pushed onto the posts' stack of the worker that
;   the number names, as a post is (httpasm_upstream_post says why nothing is lost). Whether a dial still waits for it that worker finds.
;   In: rdi = server, rsi = the number, rdx = the value, or NULL, rcx = its octets.
;   Out: eax = 0: posted; -EINVAL: a NULL server, a number no on_tunnel was given, a value of no octets, of more than VALUE_MOST, or that no
;   field may have; -ECANCELED: the server is not running, or the worker ended; -ENOMEM: nothing posted.
; -----------------------------------------------------------------------------
global httpasm_upstream_tunnel_authorize:function (httpasm_upstream_tunnel_authorize.end - httpasm_upstream_tunnel_authorize)
align 16
httpasm_upstream_tunnel_authorize:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi                        ; server
    mov     r12, rsi                        ; the number
    mov     r13, rdx                        ; the value
    mov     r14, rcx                        ; its octets
    mov     eax, -EINVAL
    test    rbx, rbx
    jz      .out
    mov     rcx, r12
    shr     rcx, UANSWER_WORKER
    jz      .out                            ; none of ours: they count from 1
    test    r13, r13
    jz      .none
    lea     rcx, [r14 - 1]
    cmp     rcx, VALUE_MOST - 1
    ja      .out                            ; (0 too)
    mov     rsi, r13
    mov     rdx, r14
    call    tunnel_value
    test    eax, eax
    mov     eax, -EINVAL
    jnz     .out
    jmp     .judged
.none:
    xor     r14d, r14d
.judged:
    mov     eax, -ECANCELED
    cmp     dword [rbx + server.started], 0
    je      .out
    mov     eax, -EINVAL
    mov     r15, r12
    and     r15d, (1 << UANSWER_WORKER) - 1
    cmp     r15d, [rbx + server.worker_count]
    jae     .out                            ; another server's
    imul    r15, r15, worker_size
    add     r15, [rbx + server.workers]     ; the worker
    lea     rdi, [r14 + uanswer_size]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rdx, rax
    mov     [rdx + uanswer.number], r12
    mov     qword [rdx + uanswer.mark], HA_POST_TUNNEL
    mov     rax, -1
    test    r13, r13
    cmovnz  rax, r14
    mov     [rdx + uanswer.length], rax
    lea     rdi, [rdx + uanswer.octets]
    mov     rsi, r13
    mov     rcx, r14
    rep     movsb                           ; (every octet alike; none for NULL)
    mov     rax, [r15 + worker.up_posted]
.push:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [rdx + uanswer.next], rax
    lock cmpxchg [r15 + worker.up_posted], rdx
    jne     .push                           ; another post came first: rax holds the new head
    mov     rdi, r15
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out
.closed:
    mov     rdi, rdx
    call    ha_tunnel_answer_free
    mov     eax, -ECANCELED
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_tunnel_answer_free: an answer's record goes, wiped: taken by its dial, or nobody's (upstream.asm's post_cancel: the worker ends).
;   In: rdi = the record. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_tunnel_answer_free:function hidden (ha_tunnel_answer_free.end - ha_tunnel_answer_free)
align 16
ha_tunnel_answer_free:
    sub     rsp, 8                          ; aligned for the calls
    mov     rsi, [rdi + uanswer.length]
    lea     rsi, [rsi + uanswer_size]       ; (NULL's length is -1: all but one octet of the head, and no secret there)
    call    ha_up_wipe                      ; (rdi kept)
    add     rsp, 8
    jmp     free wrt ..plt                  ; (a tail call)
.end:
