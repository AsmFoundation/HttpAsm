; =============================================================================
; proxy.asm - phase G2's proxy module (docs/DESIGN.md section 7, step G2; httpasm.h "The proxy"):
; an httpasm_handler that routes each request by its host to an upstream (httpasm_exchange_send,
; upstream.asm) and relays the answer, behind a gateway's access rules, with routes, rules and
; fingerprints that swap live.
;
; The parts:
;   - A table (struc ptable): the routes (each host lower-cased), the default route, the access
;     rules (network and mask in host byte order), the fingerprints, certificate_tls. One block,
;     built whole by table_build and never written after it is published: readers take no lock.
;     It holds an owner's reference to each upstream it routes to (ha_up_retain), released with
;     the table (table_release), so an upstream a swap dropped lives until its last request.
;   - The proxy (struc proxy): the current table, and what lets an update free the table it
;     replaced: a version, and two reader counts on cache lines of their own. A reader (the
;     handler, tls_select) adds itself to the count of the version's parity, checks that the
;     version did not move meanwhile, then reads the table; an update stores the new table,
;     moves the version with xchg (a full barrier: no reader can count itself after the update
;     looked at the count and still read the old version), then waits for the old parity's count
;     to drain. A reader that came after the move counts itself in the other parity, which this
;     update does not wait for: the wait is one handler's time at most, never starved by load.
;     The next update waits for that other parity in turn, so no table is freed while read.
;   - The handler: access, routing, the upstream request (its fields filtered and added, its
;     target made origin-form), then httpasm_exchange_send with proxy_done, which relays the
;     answer or answers the failure, on the same worker.
;
; Why counts and not a reference per request: a request reads the table only inside the handler
; (routing, filtering) and tls_select; its upstream is then held by the worker's pool (upstream.asm
; references), and proxy_done reads nothing of the table. Two locked instructions per request on
; a line the workers share are the whole cost; a reference per request would cost the same and
; still need the version check to read the table pointer safely.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"

ETIMEDOUT           equ 110
; (ECANCELED comes from driver.inc since phase G's merge into M5's branch, 2026-12-12: M4 defined it
; there for httpasm_ring_take, and the assembler refuses a second definition, even an identical one.)
HA_PROXY_MAX_ROUTES equ 1024
HA_PROXY_MAX_RULES  equ 256
HA_PROXY_MAX_PRINTS equ 65536
HA_PROXY_HOST_MAX   equ 255
HA_PROXY_TOKENS     equ 16      ; Connection options a message may list beyond close and keep-alive
HA_PROXY_LOCAL      equ 4096    ; the handler's own room for the upstream request's records and strings
HA_PROXY_ADDED      equ 6       ; records a forwarded request may gain (joined cookie, X-Forwarded-For,
                                ; -Proto, -Host, Early-Data; one spare)
HA_PROXY_SPINS      equ 64      ; an update's pauses between yields while the old readers drain

; The ids below must sit in their halves of the 128-bit maps (ids are fixed once given): a field id
; that moved fails the assembly ("TIMES value -1 is negative": the drop maps' halves need checking).
; An assembly-time check, not an %if, since phase G's merge into M5's branch (2026-12-12): the
; coverage build preprocesses each source alone (tests/coverage/instrument.cs), where these equ
; values are unknown, and an %if over them left this file uninstrumented - 4318 octets of
; instructions the gate could not see. It emits nothing when the ids are in place.
    times -(HA_FIELD_TRANSFER_ENCODING >= 64 || HA_FIELD_X_FORWARDED_FOR < 64 || HA_FIELD_UPGRADE >= 128) nop

; -----------------------------------------------------------------------------
; The proxy (httpasm_proxy *): 192 octets, 64-aligned, so each reader count has its own line.
; -----------------------------------------------------------------------------
struc proxy
    .table:             resq 1  ; the current ptable (stored before .version moves)
    .version:           resq 1  ; moved by every update; its parity picks the readers' count
    .lock:              resd 1  ; 1 while an update runs (xchg): updates take turns
    .pad:               resb 44
    .readers:           resq 8  ; [64, 128): readers that entered under an even version
    .readers_odd:       resq 8  ; [128, 192): under an odd one (.readers + 64)
endstruc

; A table: one block, read-only once published.
struc ptable
    .routes:            resq 1  ; proute[route_count] (the default route is not among them)
    .default:           resq 1  ; the default route's upstream, or 0
    .rules:             resq 1  ; prule[rule_count]
    .fingerprints:      resq 1  ; 32 octets each
    .certificate_tls:   resq 1  ; httpasm_proxy_tls_select's choice, or 0
    .route_count:       resd 1
    .rule_count:        resd 1
    .fingerprint_count: resd 1
    .pad:               resd 1
endstruc
struc proute
    .host:              resq 1  ; lower-cased, inside the table's block
    .upstream:          resq 1  ; an owner's reference (ha_up_retain)
    .host_length:       resd 1
    .pad:               resd 1
endstruc
struc prule
    .network:           resd 1  ; host byte order
    .mask:              resd 1  ; host byte order: the prefix's bits
    .access:            resd 1  ; HTTPASM_ACCESS_*
    .pad:               resd 1
endstruc

section .rodata
align 16
; The fields a forwarded request leaves behind, as a 128-bit map of field ids (bit id): the
; pseudo-fields, the hop-by-hop fields (RFC 9110 7.6.1; Proxy-Authenticate and -Authorization
; with them, as Go's httputil does), the request's own framing (Content-Length, Host, Expect),
; the cookies (joined and added back) and the client's X-Forwarded-For (replaced). -Proto and
; -Host have no id: is_forwarded_name finds them by name.
request_drops:
    dq (1 << HA_FIELD_PSEUDO_AUTHORITY) | (1 << HA_FIELD_PSEUDO_METHOD) | (1 << HA_FIELD_PSEUDO_PATH) | (1 << HA_FIELD_PSEUDO_SCHEME) | (1 << HA_FIELD_PSEUDO_STATUS) | (1 << HA_FIELD_CONTENT_LENGTH) | (1 << HA_FIELD_COOKIE) | (1 << HA_FIELD_EXPECT) | (1 << HA_FIELD_HOST) | (1 << HA_FIELD_PROXY_AUTHENTICATE) | (1 << HA_FIELD_PROXY_AUTHORIZATION) | (1 << HA_FIELD_TRANSFER_ENCODING)
    dq (1 << (HA_FIELD_X_FORWARDED_FOR - 64)) | (1 << (HA_FIELD_CONNECTION - 64)) | (1 << (HA_FIELD_KEEP_ALIVE - 64)) | (1 << (HA_FIELD_PROXY_CONNECTION - 64)) | (1 << (HA_FIELD_TE - 64)) | (1 << (HA_FIELD_TRAILER - 64)) | (1 << (HA_FIELD_UPGRADE - 64))
; The fields a relayed answer leaves behind: the hop-by-hop ones, and Content-Length and Date,
; which the server writes itself (a second Date would contradict the first).
response_drops:
    dq (1 << HA_FIELD_PSEUDO_AUTHORITY) | (1 << HA_FIELD_PSEUDO_METHOD) | (1 << HA_FIELD_PSEUDO_PATH) | (1 << HA_FIELD_PSEUDO_SCHEME) | (1 << HA_FIELD_PSEUDO_STATUS) | (1 << HA_FIELD_CONTENT_LENGTH) | (1 << HA_FIELD_DATE) | (1 << HA_FIELD_PROXY_AUTHENTICATE) | (1 << HA_FIELD_PROXY_AUTHORIZATION) | (1 << HA_FIELD_TRANSFER_ENCODING)
    dq (1 << (HA_FIELD_CONNECTION - 64)) | (1 << (HA_FIELD_KEEP_ALIVE - 64)) | (1 << (HA_FIELD_PROXY_CONNECTION - 64)) | (1 << (HA_FIELD_TE - 64)) | (1 << (HA_FIELD_TRAILER - 64)) | (1 << (HA_FIELD_UPGRADE - 64))
s_cookie:           db "cookie"
s_forwarded_for:    db "x-forwarded-for"
s_forwarded_proto:  db "x-forwarded-proto"
s_forwarded_host:   db "x-forwarded-host"
s_early_data:       db "early-data"
s_one:              db "1"
s_https:            db "https"              ; ("http": its first four octets)
s_slash:            db "/"
s_close:            db "close"
s_keep_alive:       db "keep-alive"
s_kerberos:         db "kerberos"
s_credssp:          db "credssp"

section .text

; -----------------------------------------------------------------------------
; httpasm_proxy *httpasm_proxy_create(const httpasm_proxy_options *options, int *error)
;   A proxy whose first table is built from the options (table_build: every check of httpasm.h).
;   The block is 64-aligned (posix_memalign), so the two reader counts never share a line with
;   each other or with the table pointer the readers load.
;   In: rdi = options, rsi = error (may be NULL).
;   Out: rax = the proxy, or 0 with *error = -EINVAL or -ENOMEM.
; -----------------------------------------------------------------------------
global httpasm_proxy_create:function (httpasm_proxy_create.end - httpasm_proxy_create)
align 16
httpasm_proxy_create:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; three pushes + 16: aligned; [rsp] the block
    mov     r12, rsi                        ; error
    call    table_build                     ; rax = the table, or 0 with edx = the error
    test    rax, rax
    jz      .fail
    mov     rbx, rax
    mov     rdi, rsp
    mov     esi, 64
    mov     edx, proxy_size
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .no_memory
    mov     r13, [rsp]
    mov     rdi, r13
    xor     eax, eax
    mov     ecx, proxy_size / 8
    rep     stosq
    mov     [r13 + proxy.table], rbx
    mov     rax, r13
    jmp     .out
.no_memory:
    mov     rdi, rbx                        ; its upstream references go with it
    call    table_release
    mov     edx, -ENOMEM
.fail:
    test    r12, r12
    jz      .null
    mov     [r12], edx
.null:
    xor     eax, eax
.out:
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_proxy_update(httpasm_proxy *proxy, const httpasm_proxy_options *options)
;   A live swap (this file's header says how it stays safe): the new table is built first (a
;   refusal leaves the proxy as it was), published, the version moved, then the old parity's
;   readers drain - pause, and a sched_yield every HA_PROXY_SPINS pauses, since a reader may be
;   preempted inside its handler - and the old table is released (its upstreams with it, those
;   nothing else holds then going as their last requests end).
;   In: rdi = proxy, rsi = options. Out: eax = 0, -EINVAL (a NULL proxy, or options create would
;   refuse) or -ENOMEM.
; -----------------------------------------------------------------------------
global httpasm_proxy_update:function (httpasm_proxy_update.end - httpasm_proxy_update)
align 16
httpasm_proxy_update:
    push    rbx
    push    r12
    push    r13
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    mov     rbx, rdi
    mov     rdi, rsi
    call    table_build
    mov     r12, rax
    mov     eax, edx                        ; (the error, when there is no table)
    test    r12, r12
    jz      .out
.lock:
    mov     eax, 1
    xchg    eax, [rbx + proxy.lock]
    test    eax, eax
    jz      .locked
    pause
    jmp     .lock
.locked:
    mov     r13, [rbx + proxy.table]        ; the old table
    mov     [rbx + proxy.table], r12        ; published before the version moves (x86 keeps
                                            ; stores in order: a reader that sees the new version
                                            ; sees this table)
    mov     rax, [rbx + proxy.version]
    lea     rcx, [rax + 1]
    xchg    rcx, [rbx + proxy.version]      ; the move, and a full barrier before the count is read
    mov     r12d, eax
    and     r12d, 1
    shl     r12d, 6                         ; the old parity's count: .readers + 0 or 64
.drain:
    xor     ecx, ecx
.spin:
    cmp     qword [rbx + proxy.readers + r12], 0
    je      .drained
    pause
    inc     ecx
    cmp     ecx, HA_PROXY_SPINS
    jb      .spin
    mov     eax, SYS_sched_yield            ; a reader preempted mid-handler: let it run
    syscall
    jmp     .drain
.drained:
    mov     dword [rbx + proxy.lock], 0     ; (a plain store releases: x86)
    mov     rdi, r13
    call    table_release
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_proxy_destroy(httpasm_proxy *proxy)
;   Releases the table (and its upstreams) and frees the proxy. Only once no server runs it
;   (httpasm.h's footgun): nothing waits for readers here. NULL does nothing.
;   In: rdi = proxy. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_proxy_destroy:function (httpasm_proxy_destroy.end - httpasm_proxy_destroy)
align 16
httpasm_proxy_destroy:
    test    rdi, rdi
    jz      .out
    push    rbx
    mov     rbx, rdi
    mov     rdi, [rbx + proxy.table]
    call    table_release
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; const httpasm_tls13_server_config *httpasm_proxy_tls_select(void *context,
;                                                             const httpasm_address *peer)
;   The server options' tls_select for a proxy: certificate_tls for a client the first matching
;   rule asks a certificate of (HTTPASM_ACCESS_CERTIFICATE), NULL - the server's configuration -
;   for everyone else, so only those clients are ever asked. Runs on the accepting worker, as a
;   reader of the table (the configuration is the program's, not the table's: it outlives it).
;   (2026-12-18: the server asks it for IPv6 clients too, which fit no rule's IPv4 network: NULL
;   for them without reading the table, as the handler refuses them while rules exist.)
;   In: rdi = proxy, rsi = the client's address (its port unused).
;   Out: rax = the configuration, or 0.
; -----------------------------------------------------------------------------
global httpasm_proxy_tls_select:function (httpasm_proxy_tls_select.end - httpasm_proxy_tls_select)
align 16
httpasm_proxy_tls_select:
    xor     eax, eax
    cmp     word [rsi + httpasm_address.family], AF_INET
    jne     .not_ipv4                       ; (no rule's network holds it: the server's own)
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12d, [rsi + httpasm_address.address]    ; IPv4's four octets, network order
    call    reader_enter                    ; rax = the table, edx = the count's offset
    mov     r13d, edx
    xor     ecx, ecx                        ; the answer: none
    cmp     qword [rax + ptable.certificate_tls], 0
    je      .chosen
    mov     rdi, rax
    mov     esi, r12d
    push    rax
    call    rule_find                       ; rax = the deciding rule, or 0
    pop     rdx                             ; the table
    xor     ecx, ecx
    test    rax, rax
    jz      .chosen
    cmp     dword [rax + prule.access], HTTPASM_ACCESS_CERTIFICATE
    jne     .chosen
    mov     rcx, [rdx + ptable.certificate_tls]
.chosen:
    mov     rdi, rbx
    mov     esi, r13d
    mov     r12, rcx
    call    reader_leave
    mov     rax, r12
    pop     r13
    pop     r12
    pop     rbx
    ret
.not_ipv4:
    ret                                     ; (rax 0: NULL)
.end:

; -----------------------------------------------------------------------------
; void httpasm_proxy_handler(void *context, httpasm_exchange *exchange)
;   One request through the proxy (httpasm.h, "The proxy", steps 1 to 4), on its worker: access,
;   CONNECT, routing, then the upstream request built in an area - the handler's own
;   HA_PROXY_LOCAL octets, or a heap block for a larger request (many fields, long cookies) -
;   and sent with httpasm_exchange_send, which copies everything before it returns, so the area
;   goes at once. An answer the proxy gives itself (403, 421, 501, 400, 502, 503) is applied in
;   the handler. The table is read inside a reader section only (reader_enter .. reader_leave).
;   In: rdi = the proxy, rsi = the exchange. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
PH_REQUEST          equ 0       ; httpasm_request (96): the upstream's
PH_UPSTREAM         equ 96      ; the route's upstream
PH_AREA             equ 104     ; the records, then the strings: PH_LOCALS or a heap block
PH_HEAP             equ 112     ; that heap block, or 0
PH_COOKIES          equ 120     ; cookie fields (dword)
PH_TOKEN_COUNT      equ 124     ; Connection's options kept (dword)
PH_COOKIE_LENGTH    equ 128     ; the cookies' octets
PH_PEER             equ 136     ; X-Forwarded-For's text (at most 15 octets)
PH_TOKENS           equ 152     ; HA_PROXY_TOKENS x (pointer, length)
PH_DIGEST           equ 408     ; the client's leaf certificate's SHA-256
PH_SLOT             equ 440     ; the reader count's offset (reader_leave)
PH_END              equ 448     ; the request's fields' end
PH_STRINGS          equ 456     ; the area's next free string octet
PH_EARLY            equ 464     ; 1: an Early-Data field was kept (a byte; the first eight octets are zeroed together)
PH_CLOSE            equ 468     ; (M5's client, C5) HTTPASM_REQUEST_CLOSE: its credentials may authenticate the connection; or 0 (dword)
PH_LOCALS           equ 472     ; HA_PROXY_LOCAL octets
PH_FRAME            equ PH_LOCALS + HA_PROXY_LOCAL  ; six pushes + this (8 mod 16): aligned
global httpasm_proxy_handler:function (httpasm_proxy_handler.end - httpasm_proxy_handler)
align 16
httpasm_proxy_handler:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PH_FRAME
    mov     rbp, rdi                        ; the proxy
    mov     rbx, rsi                        ; the exchange
    mov     qword [rsp + PH_HEAP], 0
    call    reader_enter                    ; (rdi = proxy) rax = the table, edx = the count
    mov     r12, rax
    mov     [rsp + PH_SLOT], rdx
    mov     r13, [rbx + exchange.request]

    ; 0. (Merged into M5's branch, 2026-12-12: phase G was written before M4.) An exchange over
    ; QUIC - HTTP/3 - cannot go upstream yet (httpasm_exchange_send refuses it), and its .conn is
    ; a qconn, whose layout is not a conn's: answered 501 before anything reads the connection.
    cmp     dword [rbx + exchange.kind], EK_QUIC
    jae     .not_implemented

    ; 1. Access: the first rule whose network holds the client decides; none: served.
    cmp     dword [r12 + ptable.rule_count], 0
    je      .allowed
    ; An IPv6 client (M4's IPv6 listener) has an address no rule's IPv4 network can hold:
    ; refused while any rule exists - fail closed, never judged by its first four octets.
    mov     rax, [rbx + exchange.conn]
    cmp     word [rax + conn.peer + httpasm_address.family], AF_INET6
    je      .forbidden
    mov     rdi, r12
    mov     rax, [rbx + exchange.conn]
    mov     esi, [rax + conn.peer + httpasm_address.address]   ; IPv4's four octets
    call    rule_find
    test    rax, rax
    jz      .allowed
    mov     ecx, [rax + prule.access]
    cmp     ecx, HTTPASM_ACCESS_ALLOW
    je      .allowed
    cmp     ecx, HTTPASM_ACCESS_CERTIFICATE
    jne     .forbidden
    mov     rax, [rbx + exchange.conn]
    mov     rdi, [rax + conn.tls]
    mov     rsi, r12
    lea     rdx, [rsp + PH_DIGEST]
    call    certificate_listed              ; eax = 1 when the client's leaf is listed
    test    eax, eax
    jz      .forbidden
.allowed:

    ; 2. CONNECT asks for a tunnel, which the server cannot carry yet.
    cmp     word [r13 + httpasm_request.method_id], HTTPASM_METHOD_CONNECT
    je      .not_implemented

    ; 3. Routing by the authority's host (its port left out).
    mov     rsi, [r13 + httpasm_request.authority]
    test    rsi, rsi
    jz      .misdirected                    ; HTTP/1.0 without Host: no origin named
    mov     edx, [r13 + httpasm_request.authority_length]
    call    host_length                     ; edx = the host's octets (keeps rsi)
    mov     rdi, r12
    call    route_find                      ; rax = the upstream, or 0
    test    rax, rax
    jz      .misdirected
    mov     [rsp + PH_UPSTREAM], rax

    ; 4. The upstream request. First a survey: the cookies (joined later), and the options
    ; Connection lists (fields that stay behind; HTTP/2 has none: its parser refuses them).
    xor     eax, eax
    mov     [rsp + PH_COOKIES], rax         ; (and PH_TOKEN_COUNT)
    mov     [rsp + PH_COOKIE_LENGTH], rax
    mov     [rsp + PH_EARLY], rax
    mov     r15, [r13 + httpasm_request.fields]
    mov     eax, [r13 + httpasm_request.field_count]
    shl     rax, 5
    add     rax, r15
    mov     [rsp + PH_END], rax
.survey:
    cmp     r15, [rsp + PH_END]
    jae     .surveyed
    movzx   eax, word [r15 + httpasm_field.id]
    cmp     eax, HA_FIELD_COOKIE
    jne     .not_cookie
    inc     dword [rsp + PH_COOKIES]
    mov     ecx, [r15 + httpasm_field.value_length]
    add     [rsp + PH_COOKIE_LENGTH], rcx
    jmp     .surveyed_one
.not_cookie:
    cmp     eax, HA_FIELD_CONNECTION
    jne     .surveyed_one
    mov     rdi, r15
    lea     rsi, [rsp + PH_TOKENS]
    lea     rdx, [rsp + PH_TOKEN_COUNT]
    call    connection_tokens               ; eax = 0, or -1 past HA_PROXY_TOKENS options
    test    eax, eax
    js      .bad_request
.surveyed_one:
    add     r15, httpasm_field_size
    jmp     .survey
.surveyed:

    ; The area: a record for every field kept and each one added, then the strings built here
    ; (the joined cookie, an origin-form target): its own room when they fit, else the heap.
    mov     eax, [r13 + httpasm_request.field_count]
    add     eax, HA_PROXY_ADDED
    shl     rax, 5
    mov     r14, rax                        ; the records' room
    add     rax, [rsp + PH_COOKIE_LENGTH]
    mov     ecx, [rsp + PH_COOKIES]
    lea     rax, [rax + rcx * 2]            ; "; " between cookies
    mov     ecx, [r13 + httpasm_request.target_length]
    lea     rax, [rax + rcx + 16]           ; "/" before a query, and slack
    lea     rcx, [rsp + PH_LOCALS]
    mov     [rsp + PH_AREA], rcx
    cmp     rax, HA_PROXY_LOCAL
    jbe     .area_set
    mov     rdi, rax
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rsp + PH_AREA], rax
    mov     [rsp + PH_HEAP], rax
.area_set:
    mov     rax, [rsp + PH_AREA]
    add     rax, r14
    mov     [rsp + PH_STRINGS], rax

    ; The fields that go on, in order: records copied as they are (their octets stay where the
    ; request keeps them until send copies them).
    mov     r14, [rsp + PH_AREA]            ; the next record
    mov     r15, [r13 + httpasm_request.fields]
.copy:
    cmp     r15, [rsp + PH_END]
    jae     .copied
    movzx   eax, word [r15 + httpasm_field.id]
    cmp     eax, 127
    ja      .listed_check                   ; (no id is that large: kept unless listed)
    bt      [rel request_drops], eax
    jc      .skip
    cmp     eax, HA_FIELD_EARLY_DATA
    jne     .not_early
    mov     byte [rsp + PH_EARLY], 1        ; the client's own Early-Data goes on (RFC 8470 5.1)
.not_early:
    test    eax, eax
    jnz     .listed_check
    mov     rdi, r15
    call    is_forwarded_name               ; X-Forwarded-Proto or -Host: replaced below
    test    eax, eax
    jnz     .skip
.listed_check:
    cmp     dword [rsp + PH_TOKEN_COUNT], 0
    je      .keep
    mov     rdi, r15
    lea     rsi, [rsp + PH_TOKENS]
    mov     edx, [rsp + PH_TOKEN_COUNT]
    call    listed                          ; eax = 1 when Connection named it
    test    eax, eax
    jnz     .skip
.keep:
    movdqu  xmm0, [r15]
    movdqu  xmm1, [r15 + 16]
    movdqu  [r14], xmm0
    movdqu  [r14 + 16], xmm1
    add     r14, httpasm_field_size
    cmp     word [r15 + httpasm_field.id], HA_FIELD_AUTHORIZATION
    jne     .skip
    mov     rdi, r15
    call    connection_bound                ; (C5) eax = HTTPASM_REQUEST_CLOSE, or 0
    or      [rsp + PH_CLOSE], eax
.skip:
    add     r15, httpasm_field_size
    jmp     .copy
.copied:

    ; The cookies: one goes on as it came; several (HTTP/2 splits them) become one, "; "
    ; between them (RFC 9113 8.2.3), in the area's strings.
    mov     ecx, [rsp + PH_COOKIES]
    test    ecx, ecx
    jz      .cookies_done
    mov     r15, [r13 + httpasm_request.fields]
    cmp     ecx, 1
    ja      .join
.find_cookie:
    cmp     word [r15 + httpasm_field.id], HA_FIELD_COOKIE
    je      .one_cookie
    add     r15, httpasm_field_size
    jmp     .find_cookie
.one_cookie:
    movdqu  xmm0, [r15]
    movdqu  xmm1, [r15 + 16]
    movdqu  [r14], xmm0
    movdqu  [r14 + 16], xmm1
    add     r14, httpasm_field_size
    jmp     .cookies_done
.join:
    mov     rdi, [rsp + PH_STRINGS]
    mov     r8, rdi                         ; the joined value's start
.join_next:
    cmp     r15, [rsp + PH_END]
    jae     .joined
    cmp     word [r15 + httpasm_field.id], HA_FIELD_COOKIE
    jne     .join_skip
    cmp     rdi, r8
    je      .join_first
    mov     word [rdi], '; '
    add     rdi, 2
.join_first:
    mov     rsi, [r15 + httpasm_field.value]
    mov     ecx, [r15 + httpasm_field.value_length]
    COPY_OCTETS
.join_skip:
    add     r15, httpasm_field_size
    jmp     .join_next
.joined:
    lea     rax, [rel s_cookie]
    mov     [r14 + httpasm_field.name], rax
    mov     [r14 + httpasm_field.value], r8
    mov     dword [r14 + httpasm_field.name_length], 6
    mov     rax, rdi
    sub     rax, r8
    mov     [r14 + httpasm_field.value_length], eax
    mov     dword [r14 + httpasm_field.id], HA_FIELD_COOKIE     ; (and flags 0)
    mov     dword [r14 + httpasm_field.reserved], 0
    add     r14, httpasm_field_size
    mov     [rsp + PH_STRINGS], rdi
.cookies_done:

    ; X-Forwarded-For: the client's address; -Proto: the connection's scheme; -Host: the
    ; authority as it came (port included). An IPv6 client's address is kept (since 2026-12-18)
    ; but the proxy writes IPv4 alone (format_ipv4; an IPv6 text form, RFC 5952's, is not built):
    ; no X-Forwarded-For for it, rather than a false one.
    mov     rax, [rbx + exchange.conn]
    cmp     word [rax + conn.peer + httpasm_address.family], AF_INET6
    je      .forwarded_proto
    lea     rdi, [rsp + PH_PEER]
    mov     esi, [rax + conn.peer + httpasm_address.address]
    call    format_ipv4                     ; eax = its octets
    lea     rcx, [rel s_forwarded_for]
    mov     [r14 + httpasm_field.name], rcx
    lea     rcx, [rsp + PH_PEER]
    mov     [r14 + httpasm_field.value], rcx
    mov     dword [r14 + httpasm_field.name_length], 15
    mov     [r14 + httpasm_field.value_length], eax
    mov     dword [r14 + httpasm_field.id], HA_FIELD_X_FORWARDED_FOR
    mov     dword [r14 + httpasm_field.reserved], 0
    add     r14, httpasm_field_size
.forwarded_proto:
    lea     rcx, [rel s_forwarded_proto]
    mov     [r14 + httpasm_field.name], rcx
    lea     rcx, [rel s_https]
    mov     [r14 + httpasm_field.value], rcx
    mov     dword [r14 + httpasm_field.name_length], 17
    mov     rax, [rbx + exchange.conn]
    mov     ecx, 4                          ; "http"
    cmp     qword [rax + conn.tls], 0
    je      .scheme_set
    mov     ecx, 5                          ; "https"
.scheme_set:
    mov     [r14 + httpasm_field.value_length], ecx
    mov     dword [r14 + httpasm_field.id], 0
    mov     dword [r14 + httpasm_field.reserved], 0
    add     r14, httpasm_field_size
    lea     rcx, [rel s_forwarded_host]
    mov     [r14 + httpasm_field.name], rcx
    mov     rcx, [r13 + httpasm_request.authority]
    mov     [r14 + httpasm_field.value], rcx
    mov     dword [r14 + httpasm_field.name_length], 16
    mov     ecx, [r13 + httpasm_request.authority_length]
    mov     [r14 + httpasm_field.value_length], ecx
    mov     dword [r14 + httpasm_field.id], 0
    mov     dword [r14 + httpasm_field.reserved], 0
    add     r14, httpasm_field_size

    ; Early-Data: 1 for a request that came in TLS 0-RTT data (RFC 8470 5.1), unless the client
    ; sent one itself (kept above).
    test    dword [r13 + httpasm_request.flags], HTTPASM_REQUEST_EARLY_DATA
    jz      .early_done
    cmp     byte [rsp + PH_EARLY], 0
    jne     .early_done
    lea     rcx, [rel s_early_data]
    mov     [r14 + httpasm_field.name], rcx
    lea     rcx, [rel s_one]
    mov     [r14 + httpasm_field.value], rcx
    mov     dword [r14 + httpasm_field.name_length], 10
    mov     dword [r14 + httpasm_field.value_length], 1
    mov     dword [r14 + httpasm_field.id], HA_FIELD_EARLY_DATA
    mov     dword [r14 + httpasm_field.reserved], 0
    add     r14, httpasm_field_size
.early_done:

    ; The request itself: method, target (an absolute-form one as origin-form), authority as
    ; Host, the fields above; HTTP/1.1, keep-alive (the client's own close is its connection's) -
    ; (C5) unless its credentials may speak for the whole upstream connection, which then ends with the answer.
    lea     rdi, [rsp + PH_REQUEST]
    xor     eax, eax
    mov     ecx, httpasm_request_size / 8
    rep     stosq
    mov     rax, [r13 + httpasm_request.method]
    mov     [rsp + PH_REQUEST + httpasm_request.method], rax
    mov     eax, [r13 + httpasm_request.method_length]
    mov     [rsp + PH_REQUEST + httpasm_request.method_length], eax
    mov     rsi, [r13 + httpasm_request.target]
    mov     edx, [r13 + httpasm_request.target_length]
    cmp     byte [r13 + httpasm_request.target_form], HTTPASM_TARGET_ABSOLUTE
    jne     .target_set
    mov     rdi, [rsp + PH_STRINGS]
    call    origin_form                     ; rsi, edx = the origin-form target
.target_set:
    mov     [rsp + PH_REQUEST + httpasm_request.target], rsi
    mov     [rsp + PH_REQUEST + httpasm_request.target_length], edx
    mov     rax, [r13 + httpasm_request.authority]
    mov     [rsp + PH_REQUEST + httpasm_request.authority], rax
    mov     eax, [r13 + httpasm_request.authority_length]
    mov     [rsp + PH_REQUEST + httpasm_request.authority_length], eax
    mov     rax, [rsp + PH_AREA]
    mov     [rsp + PH_REQUEST + httpasm_request.fields], rax
    mov     rcx, r14
    sub     rcx, rax
    shr     rcx, 5
    mov     [rsp + PH_REQUEST + httpasm_request.field_count], ecx
    mov     byte [rsp + PH_REQUEST + httpasm_request.version], 11
    mov     eax, [r13 + httpasm_request.flags]
    and     eax, HTTPASM_REQUEST_RAW_TARGET ; a target that this server was told to take goes on as it came: what it means is the upstream's to say
    or      eax, [rsp + PH_CLOSE]
    mov     [rsp + PH_REQUEST + httpasm_request.flags], eax

    ; Sent: from here the exchange is the worker's, answered in proxy_done.
    mov     rdi, rbx
    mov     rsi, [rsp + PH_UPSTREAM]
    lea     rdx, [rsp + PH_REQUEST]
    mov     rcx, [rbx + exchange.body]
    mov     r8, [rbx + exchange.body_length]
    lea     r9, [rel proxy_done]
    sub     rsp, 8
    push    rbp                             ; the 7th argument, done's context: the proxy
    call    httpasm_exchange_send
    add     rsp, 16
    test    eax, eax
    jz      .done
    ; Refused, nothing sent: -(HTTPASM_ERROR_RULE + a rule) (the HTTP/1.1 writer refused a field an HTTP/2
    ; request may carry), -ENOMEM, -ECANCELED (the server stops).
    mov     esi, 502
    cmp     eax, -ENOMEM
    je      .unavailable
    cmp     eax, -ECANCELED
    jne     .answer
.unavailable:
    mov     esi, 503
    jmp     .answer
.no_memory:
    mov     esi, 503
    jmp     .answer
.bad_request:
    mov     esi, 400
    jmp     .answer
.forbidden:
    mov     esi, 403
    jmp     .answer
.misdirected:
    mov     esi, 421
    jmp     .answer
.not_implemented:
    mov     esi, 501
.answer:
    ; The proxy's own answer: no fields, no body (a failed respond leaves the exchange to the
    ; server's own 500 and close, as any unanswered handler's).
    mov     rdi, rbx
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    xor     r9d, r9d
    call    httpasm_exchange_respond
.done:
    mov     rdi, [rsp + PH_HEAP]
    test    rdi, rdi
    jz      .leave
    call    free wrt ..plt
.leave:
    mov     rdi, rbp
    mov     rsi, [rsp + PH_SLOT]
    call    reader_leave
    add     rsp, PH_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; proxy_done: the upstream's answer (httpasm_upstream_done), on the exchange's worker: relayed
;   (status, end-to-end fields, body; a HEAD's answer with the upstream's Content-Length and no
;   octets), or a failure answered 504 (timed out), 503 (the server stops, no memory, (C5) no descriptor for a connection, an upstream
;   that says every time that it did not process the request: it takes none for now, as httpasm_exchange_refuse tells an HTTP/1.1 client) or 502
;   (anything else). An answer the client's side refuses (a field HTTP/2 cannot carry, a status
;   past 599) becomes 502, and (C5) one that finds no memory 503. Those have neither fields nor content, and so need no memory to be
;   built (exchange.asm's .spare): after this the client has an answer, or its connection ends.
;   Reads nothing of the proxy's table: a swap may have replaced it since.
;   In: rdi = the proxy (unused), rsi = the exchange, rdx = the answer or 0, ecx = the error.
; -----------------------------------------------------------------------------
PD_FIELDS           equ 0       ; HTTPASM_CLIENT_FIELDS records: the answer's fields that go on
PD_TOKENS           equ HTTPASM_CLIENT_FIELDS * 32  ; HA_PROXY_TOKENS x (pointer, length)
PD_TOKEN_COUNT      equ PD_TOKENS + HA_PROXY_TOKENS * 16
PD_FRAME            equ PD_TOKEN_COUNT + 16         ; five pushes + this (0 mod 16): aligned
align 16
proxy_done:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PD_FRAME
    mov     rbx, rsi                        ; the exchange
    mov     r12, rdx                        ; the answer
    test    r12, r12
    jnz     .relay
    mov     esi, 504
    cmp     ecx, -ETIMEDOUT
    je      .status_only
    cmp     ecx, -(HTTPASM_ERROR_CONNECT + ETIMEDOUT)
    je      .status_only
    mov     esi, 503
    cmp     ecx, -ECANCELED
    je      .status_only
    cmp     ecx, -ENOMEM
    je      .status_only
    cmp     ecx, -EAGAIN
    je      .status_only
    ; (C5) No connection for want of memory or of a descriptor, for all of try_duration_ms: nothing is wrong with the upstream.
    cmp     ecx, -(HTTPASM_ERROR_CONNECT + ENOMEM)
    je      .status_only
    cmp     ecx, -(HTTPASM_ERROR_CONNECT + EMFILE)
    je      .status_only
    cmp     ecx, -(HTTPASM_ERROR_CONNECT + ENFILE)
    je      .status_only
    cmp     ecx, -(HTTPASM_ERROR_CONNECT + ENOBUFS)
    je      .status_only
    jmp     .bad_gateway

.relay:
    ; The options its Connection fields list: those fields stay behind too.
    mov     dword [rsp + PD_TOKEN_COUNT], 0
    mov     r15, [r12 + httpasm_client_response.head + httpasm_response_head.fields]
    mov     r13d, [r12 + httpasm_client_response.head + httpasm_response_head.field_count]
    shl     r13, 5
    add     r13, r15                        ; their end
.survey:
    cmp     r15, r13
    jae     .surveyed
    cmp     word [r15 + httpasm_field.id], HA_FIELD_CONNECTION
    jne     .survey_next
    mov     rdi, r15
    lea     rsi, [rsp + PD_TOKENS]
    lea     rdx, [rsp + PD_TOKEN_COUNT]
    call    connection_tokens
    test    eax, eax
    js      .bad_gateway                    ; more options than any answer needs
.survey_next:
    add     r15, httpasm_field_size
    jmp     .survey
.surveyed:
    lea     r14, [rsp + PD_FIELDS]          ; the next record
    mov     r15, [r12 + httpasm_client_response.head + httpasm_response_head.fields]
.copy:
    cmp     r15, r13
    jae     .copied
    movzx   eax, word [r15 + httpasm_field.id]
    cmp     eax, 127
    ja      .listed_check
    bt      [rel response_drops], eax
    jc      .skip
.listed_check:
    cmp     dword [rsp + PD_TOKEN_COUNT], 0
    je      .keep
    mov     rdi, r15
    lea     rsi, [rsp + PD_TOKENS]
    mov     edx, [rsp + PD_TOKEN_COUNT]
    call    listed
    test    eax, eax
    jnz     .skip
.keep:
    movdqu  xmm0, [r15]
    movdqu  xmm1, [r15 + 16]
    movdqu  [r14], xmm0
    movdqu  [r14 + 16], xmm1
    add     r14, httpasm_field_size
.skip:
    add     r15, httpasm_field_size
    jmp     .copy
.copied:
    lea     rcx, [rsp + PD_FIELDS]
    sub     r14, rcx
    shr     r14, 5                          ; the records' count
    ; The body: as it came; for HEAD, the upstream's declared length and no octets (respond
    ; never reads a HEAD answer's body: exchange.asm). The response parser frames a HEAD's
    ; answer as bodiless without reading its Content-Length (response.asm's .framing), so the
    ; field itself is read here.
    mov     rax, [rbx + exchange.request]
    cmp     word [rax + httpasm_request.method_id], HTTPASM_METHOD_HEAD
    jne     .with_body
    mov     rdi, [r12 + httpasm_client_response.head + httpasm_response_head.fields]
    mov     esi, [r12 + httpasm_client_response.head + httpasm_response_head.field_count]
    call    declared_length                 ; rax = the length, or HTTPASM_LENGTH_UNKNOWN
    mov     r9, rax
    xor     r8d, r8d
    jmp     .body_set
.with_body:
    mov     r8, [r12 + httpasm_client_response.body]
    mov     r9, [r12 + httpasm_client_response.body_length]
.body_set:
    mov     rdi, rbx
    movzx   esi, word [r12 + httpasm_client_response.head + httpasm_response_head.status]
    lea     rdx, [rsp + PD_FIELDS]
    mov     ecx, r14d
    call    httpasm_exchange_respond
    test    eax, eax
    jz      .out
    mov     esi, 503
    cmp     eax, -ENOMEM
    je      .status_only
.bad_gateway:
    mov     esi, 502
.status_only:
    mov     rdi, rbx
    xor     edx, edx
    xor     ecx, ecx
    xor     r8d, r8d
    xor     r9d, r9d
    call    httpasm_exchange_respond
.out:
    add     rsp, PD_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; declared_length: what a HEAD's answer said its GET would send: its Content-Length field's
;   value (RFC 9110 8.6: 1*DIGIT). Several fields must agree. A value that is not a number of at
;   most 19 digits (no overflow), or fields that disagree, are not trusted, and the relayed answer
;   says nothing of its length then, as where the upstream's said nothing: one that GET would send in
;   chunks says none. (Until 2026-12-28 it said 0, which is a length too, and a wrong one.)
;   In: rdi = the answer's field records, esi = their count.
;   Out: rax = the length, or HTTPASM_LENGTH_UNKNOWN. Clobbers rcx, rdx, rsi, rdi, r8, r9.
; -----------------------------------------------------------------------------
align 16
declared_length:
    mov     r9, HTTPASM_LENGTH_UNKNOWN      ; the value so far: none
.field:
    test    esi, esi
    jz      .done
    cmp     word [rdi + httpasm_field.id], HA_FIELD_CONTENT_LENGTH
    jne     .next
    mov     r8, [rdi + httpasm_field.value]
    mov     ecx, [rdi + httpasm_field.value_length]
    test    ecx, ecx
    jz      .untrusted
    cmp     ecx, 19
    ja      .untrusted                      ; 19 digits always fit in 64 bits
    xor     eax, eax
.digit:
    movzx   edx, byte [r8]
    sub     edx, '0'
    cmp     edx, 9
    ja      .untrusted
    imul    rax, rax, 10
    add     rax, rdx
    inc     r8
    dec     ecx
    jnz     .digit
    cmp     r9, HTTPASM_LENGTH_UNKNOWN
    je      .first
    cmp     r9, rax
    jne     .untrusted                      ; fields that disagree
.first:
    mov     r9, rax
.next:
    add     rdi, httpasm_field_size
    dec     esi
    jmp     .field
.done:
    mov     rax, r9
    ret
.untrusted:
    mov     rax, HTTPASM_LENGTH_UNKNOWN
    ret

; -----------------------------------------------------------------------------
; reader_enter: counts the caller as a reader of the proxy's table, under the version it then
;   rechecks (a move between the two means an update may not have seen the count: counted again
;   under the new version), and gives the table. reader_leave ends it; between the two, no
;   update frees that table.
;   In: rdi = proxy. Out: rax = the table, rdx = the count's offset for reader_leave.
;   Clobbers rcx. Keeps everything else.
; -----------------------------------------------------------------------------
align 16
reader_enter:
    mov     rcx, [rdi + proxy.version]
    mov     edx, ecx
    and     edx, 1
    shl     edx, 6
    lock inc qword [rdi + proxy.readers + rdx]
    cmp     rcx, [rdi + proxy.version]
    jne     .moved
    mov     rax, [rdi + proxy.table]
    ret
.moved:
    lock dec qword [rdi + proxy.readers + rdx]
    jmp     reader_enter

; reader_leave: the reader is done with the table (a locked decrement: everything it read is
; read before an update can see the count drop). In: rdi = proxy, rsi = reader_enter's offset.
align 16
reader_leave:
    lock dec qword [rdi + proxy.readers + rsi]
    ret

; -----------------------------------------------------------------------------
; rule_find: the first access rule whose network holds an address.
;   In: rdi = table, esi = the address (network byte order).
;   Out: rax = the rule, or 0 when none holds it. Clobbers rcx, rdx, rsi.
; -----------------------------------------------------------------------------
align 16
rule_find:
    bswap   esi                             ; host order, as the table keeps networks and masks
    mov     ecx, [rdi + ptable.rule_count]
    mov     rax, [rdi + ptable.rules]
.rule:
    test    ecx, ecx
    jz      .none
    mov     edx, esi
    and     edx, [rax + prule.mask]
    cmp     edx, [rax + prule.network]
    je      .out
    add     rax, prule_size
    dec     ecx
    jmp     .rule
.none:
    xor     eax, eax
.out:
    ret

; -----------------------------------------------------------------------------
; certificate_listed: whether the connection's client showed a certificate whose leaf's SHA-256
;   is one of the table's fingerprints. The leaf: the first entry of the chain the client sent
;   (httpasm_tls13_peer_certificates: cert_data's 24-bit length, then its DER), hashed here; a
;   resumed session's: the hash the ticket carried (httpasm_tls13_resumed answers 2). No TLS, no
;   certificate, a resumption without one, a handshake not settled: not listed.
;   In: rdi = conn.tls (the engine's connection, or 0), rsi = table, rdx = 32 octets for the hash.
;   Out: eax = 1 or 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
certificate_listed:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; [rsp] the list, [rsp + 8] its length
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13, rdx
    xor     eax, eax
    test    rbx, rbx
    jz      .out                            ; cleartext: no certificate at all
    mov     rdi, rbx
    mov     rsi, r13
    call    httpasm_tls13_resumed           ; 2: the session's leaf hash in [r13]
    cmp     eax, 2
    je      .compare
    test    eax, eax
    jnz     .not_listed                     ; 1: resumed without one; -1: not settled
    mov     rdi, rbx
    mov     rsi, rsp
    lea     rdx, [rsp + 8]
    call    httpasm_tls13_peer_certificates ; entries, 0 (declined) or -1
    test    eax, eax
    jle     .not_listed
    mov     rsi, [rsp]
    mov     rcx, [rsp + 8]
    cmp     rcx, 3
    jb      .not_listed
    movzx   eax, byte [rsi]                 ; cert_data's length: 24 bits, network order
    shl     eax, 16
    movzx   edx, byte [rsi + 1]
    shl     edx, 8
    or      eax, edx
    movzx   edx, byte [rsi + 2]
    or      eax, edx
    jz      .not_listed
    lea     rdx, [rax + 3]
    cmp     rdx, rcx
    ja      .not_listed                     ; (the engine checked it; checked again, not trusted)
    lea     rdi, [rsi + 3]
    mov     esi, eax
    mov     rdx, r13
    call    httpasm_sha256
.compare:
    mov     ecx, [r12 + ptable.fingerprint_count]
    mov     rdx, [r12 + ptable.fingerprints]
    movdqu  xmm0, [r13]
    movdqu  xmm1, [r13 + 16]
.print:
    test    ecx, ecx
    jz      .not_listed
    movdqu  xmm2, [rdx]
    movdqu  xmm3, [rdx + 16]
    pcmpeqb xmm2, xmm0
    pcmpeqb xmm3, xmm1
    pand    xmm2, xmm3
    pmovmskb eax, xmm2
    cmp     eax, 0xFFFF
    je      .listed
    add     rdx, 32
    dec     ecx
    jmp     .print
.listed:
    mov     eax, 1
    jmp     .out
.not_listed:
    xor     eax, eax
.out:
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; host_length: the host part of an authority: an IP literal through its "]", else everything
;   before the last ":" (the port's; a reg-name or IPv4 address holds no other).
;   In: rsi = authority, edx = its octets. Out: edx = the host's octets. Clobbers rcx. Keeps rsi.
; -----------------------------------------------------------------------------
align 16
host_length:
    test    edx, edx
    jz      .out
    cmp     byte [rsi], '['
    jne     .name
    xor     ecx, ecx
.literal:
    cmp     byte [rsi + rcx], ']'
    je      .literal_end
    inc     ecx
    cmp     ecx, edx
    jb      .literal
    ret                                     ; no "]": all of it (the parser refused such hosts)
.literal_end:
    lea     edx, [ecx + 1]
    ret
.name:
    mov     ecx, edx
.back:
    dec     ecx
    js      .out                            ; no ":": no port
    cmp     byte [rsi + rcx], ':'
    jne     .back
    mov     edx, ecx
.out:
    ret

; -----------------------------------------------------------------------------
; route_find: the route for a host, compared without case; the default route when no route
;   names it.
;   In: rdi = table, rsi = host, edx = its octets.
;   Out: rax = the upstream, or 0 (no route, no default). Clobbers rcx, rdx, r9-r11.
; -----------------------------------------------------------------------------
align 16
route_find:
    mov     r9, [rdi + ptable.routes]
    mov     r10d, [rdi + ptable.route_count]
    mov     r11d, edx
.route:
    test    r10d, r10d
    jz      .default
    cmp     r11d, [r9 + proute.host_length]
    jne     .next
    push    rdi
    mov     rdi, [r9 + proute.host]
    mov     ecx, r11d
    call    ieq                             ; (rsi, rdi, ecx) eax = 1 when equal
    pop     rdi
    test    eax, eax
    jz      .next
    mov     rax, [r9 + proute.upstream]
    ret
.next:
    add     r9, proute_size
    dec     r10d
    jmp     .route
.default:
    mov     rax, [rdi + ptable.default]
    ret

; -----------------------------------------------------------------------------
; ieq: whether two strings of one length are equal without case (ASCII letters only: a host's,
;   a field name's, an option's). Two octets that differ are still equal when they differ by
;   0x20 alone and are a letter: only rax, rcx and rdx are touched, so callers keep r8-r11.
;   In: rsi, rdi = the strings, ecx = their octets. Out: eax = 1 or 0. Clobbers rcx, rdx.
;   Keeps rsi, rdi and every other register.
; -----------------------------------------------------------------------------
global ha_ieq:function hidden
align 16
ha_ieq:                                     ; (C4c: altsvc.asm's too)
ieq:
    test    ecx, ecx
    jz      .equal
.octet:
    movzx   eax, byte [rsi + rcx - 1]
    movzx   edx, byte [rdi + rcx - 1]
    cmp     eax, edx
    je      .same
    xor     edx, eax                        ; the difference: only case may make it
    cmp     edx, 0x20
    jne     .differ
    or      eax, 0x20                       ; a letter, lower-cased (else the difference is real)
    sub     eax, 'a'
    cmp     eax, 'z' - 'a'
    ja      .differ
.same:
    dec     ecx
    jnz     .octet
.equal:
    mov     eax, 1
    ret
.differ:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; connection_tokens: the options a Connection field lists (RFC 9110 7.6.1: a comma-separated
;   list of field names, optional whitespace around them), added to the caller's list, except
;   close and keep-alive (no field of those names goes on anyway). Empty items are skipped.
;   In: rdi = the field, rsi = the list (HA_PROXY_TOKENS x (pointer, length)), rdx = its count.
;   Out: eax = 0, or -1 when the list would pass HA_PROXY_TOKENS (no real message lists that
;   many: the caller refuses it). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
connection_tokens:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     r12, [rdi + httpasm_field.value]
    mov     r13d, [rdi + httpasm_field.value_length]
    mov     r14, rsi
    mov     r15, rdx
    xor     ebx, ebx                        ; the position
.item:
    ; skip separators and whitespace
    cmp     ebx, r13d
    jae     .done
    movzx   eax, byte [r12 + rbx]
    cmp     al, ','
    je      .separator
    cmp     al, ' '
    je      .separator
    cmp     al, 9
    jne     .start
.separator:
    inc     ebx
    jmp     .item
.start:
    mov     r8d, ebx                        ; the item's start
.scan:
    inc     ebx
    cmp     ebx, r13d
    jae     .ended
    cmp     byte [r12 + rbx], ','
    jne     .scan
.ended:
    mov     r9d, ebx                        ; its end, then trailing whitespace off
.trim:
    movzx   eax, byte [r12 + r9 - 1]
    cmp     al, ' '
    je      .trim_one
    cmp     al, 9
    jne     .trimmed
.trim_one:
    dec     r9d
    jmp     .trim                           ; (the start is no whitespace: the loop stops there)
.trimmed:
    sub     r9d, r8d                        ; its length
    lea     rsi, [r12 + r8]
    cmp     r9d, 5
    jne     .not_close
    lea     rdi, [rel s_close]
    mov     ecx, 5
    call    ieq
    test    eax, eax
    jnz     .item
    lea     rsi, [r12 + r8]
.not_close:
    cmp     r9d, 10
    jne     .add
    lea     rdi, [rel s_keep_alive]
    mov     ecx, 10
    call    ieq
    test    eax, eax
    jnz     .item
    lea     rsi, [r12 + r8]
.add:
    mov     eax, [r15]
    cmp     eax, HA_PROXY_TOKENS
    jae     .too_many
    shl     eax, 4
    mov     [r14 + rax], rsi
    mov     [r14 + rax + 8], r9
    inc     dword [r15]
    jmp     .item
.too_many:
    mov     eax, -1
    jmp     .out
.done:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; listed: whether a field's name is one of the options a Connection field listed.
;   In: rdi = the field, rsi = the list (connection_tokens'), edx = its count.
;   Out: eax = 1 or 0. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
listed:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi
    mov     rbx, rsi
    mov     r13d, edx
.option:
    test    r13d, r13d
    jz      .no
    mov     ecx, [r12 + httpasm_field.name_length]
    cmp     rcx, [rbx + 8]
    jne     .next
    mov     rsi, [r12 + httpasm_field.name]
    mov     rdi, [rbx]
    call    ieq
    test    eax, eax
    jnz     .out
.next:
    add     rbx, 16
    dec     r13d
    jmp     .option
.no:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; connection_bound: (M5's client, C5) whether an Authorization field may hold credentials that authenticate the connection they come
;   over rather than their request: NTLM's and Negotiate's (RFC 4559), Kerberos' (squid 6.13's third) and CredSSP's (WinRM's, whose client
;   sends its messages over one connection). The upstream serves whatever comes over that connection afterwards as this client's, so
;   nobody else's request may (RFC 4559 6). One of these schemes anywhere in the value counts, and so does a value that cannot be read
;   to its end: what the upstream makes of it is not known here.
;   In: rdi = the field. Out: eax = HTTPASM_REQUEST_CLOSE, or 0: it speaks for its request alone. Clobbers the caller-saved registers.
;   Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
CB_OFFSET           equ 0       ; how far the value was read
CB_CHALLENGE        equ 8       ; httpasm_challenge: credentials have a challenge's form (RFC 9110 11.4)
CB_FRAME            equ 48      ; one push + 48: aligned for the calls
    times -(CB_CHALLENGE + httpasm_challenge_size > CB_FRAME) db 0  ; (an assembly-time check: emits nothing)
align 16
connection_bound:
    push    rbx
    sub     rsp, CB_FRAME
    mov     rbx, rdi
    mov     qword [rsp + CB_OFFSET], 0
.next:
    mov     rdi, [rbx + httpasm_field.value]
    mov     esi, [rbx + httpasm_field.value_length]
    lea     rdx, [rsp + CB_OFFSET]
    lea     rcx, [rsp + CB_CHALLENGE]
    call    httpasm_challenge_next
    test    eax, eax
    jz      .out                            ; the end
    js      .bound
    test    dword [rsp + CB_CHALLENGE + httpasm_challenge.id], HTTPASM_AUTH_NTLM | HTTPASM_AUTH_NEGOTIATE
    jnz     .bound
    mov     rsi, [rsp + CB_CHALLENGE + httpasm_challenge.scheme]
    mov     ecx, [rsp + CB_CHALLENGE + httpasm_challenge.scheme_length]
    lea     rdi, [rel s_kerberos]
    cmp     ecx, 8
    je      .name
    lea     rdi, [rel s_credssp]
    cmp     ecx, 7
    jne     .next
.name:
    call    ieq
    test    eax, eax
    jz      .next
.bound:
    mov     eax, HTTPASM_REQUEST_CLOSE
.out:
    add     rsp, CB_FRAME
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; is_forwarded_name: whether a field is an X-Forwarded-Proto or X-Forwarded-Host (no field id
;   names them), in any case: the client's go, the proxy's replace them.
;   In: rdi = the field. Out: eax = 1 or 0. Clobbers rcx, rdx, rsi, rdi.
; -----------------------------------------------------------------------------
align 16
is_forwarded_name:
    mov     ecx, [rdi + httpasm_field.name_length]
    mov     rsi, [rdi + httpasm_field.name]
    cmp     ecx, 17
    je      .proto
    cmp     ecx, 16
    jne     .no
    lea     rdi, [rel s_forwarded_host]
    jmp     ieq
.proto:
    lea     rdi, [rel s_forwarded_proto]
    jmp     ieq
.no:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; format_ipv4: an IPv4 address in dotted-decimal (X-Forwarded-For's value).
;   In: rdi = out (15 octets at most), esi = the address (network byte order: its first octet is
;   the low byte). Out: eax = the octets written. Clobbers rcx, rdx, rsi, rdi, r8, r9.
; -----------------------------------------------------------------------------
align 16
format_ipv4:
    mov     r9, rdi                         ; the start
    mov     r8d, 4                          ; octets left
.octet:
    movzx   eax, sil
    shr     esi, 8
    cmp     eax, 100
    jb      .tens
    xor     edx, edx
    mov     ecx, 100
    div     ecx                             ; eax = the hundreds, edx = the rest
    add     al, '0'
    mov     [rdi], al
    inc     rdi
    mov     eax, edx
    jmp     .two_digits                     ; (after a hundreds digit the tens always show)
.tens:
    cmp     eax, 10
    jb      .ones
.two_digits:
    xor     edx, edx
    mov     ecx, 10
    div     ecx
    add     al, '0'
    mov     [rdi], al
    inc     rdi
    mov     eax, edx
.ones:
    add     al, '0'
    mov     [rdi], al
    inc     rdi
    dec     r8d
    jz      .done
    mov     byte [rdi], '.'
    inc     rdi
    jmp     .octet
.done:
    mov     rax, rdi
    sub     rax, r9
    ret

; -----------------------------------------------------------------------------
; origin_form: an absolute-form target ("http://host:port/path?query") as origin-form: its
;   path and query; "/" for none; "/" put before a lone query (in the area's strings).
;   In: rsi = the target, edx = its octets, rdi = room for its octets + 1.
;   Out: rsi, edx = the origin-form target. Clobbers rax, rcx, rdi.
; -----------------------------------------------------------------------------
align 16
origin_form:
    xor     ecx, ecx
.scheme:
    cmp     ecx, edx
    jae     .as_is
    cmp     byte [rsi + rcx], ':'
    je      .colon
    inc     ecx
    jmp     .scheme
.colon:
    lea     eax, [ecx + 3]
    cmp     eax, edx
    ja      .as_is
    cmp     word [rsi + rcx + 1], '//'
    jne     .as_is
    mov     ecx, eax                        ; past "://": the authority
.authority:
    cmp     ecx, edx
    jae     .root
    mov     al, [rsi + rcx]
    cmp     al, '/'
    je      .path
    cmp     al, '?'
    je      .query
    inc     ecx
    jmp     .authority
.path:
    add     rsi, rcx
    sub     edx, ecx
    ret
.query:
    mov     byte [rdi], '/'
    lea     rax, [rdi + 1]
    push    rdi
    mov     rdi, rax
    add     rsi, rcx
    sub     edx, ecx
    mov     ecx, edx
    rep     movsb
    pop     rsi                             ; the "/" and the query after it
    inc     edx
    ret
.root:
    lea     rsi, [rel s_slash]
    mov     edx, 1
    ret
.as_is:
    ret                                     ; (the parser gave an absolute form: not reached)

; -----------------------------------------------------------------------------
; host_valid: whether a route's host is one a request can name: a reg-name of letters, digits,
;   "-", "." and "_" (no port: no ":"), or an IP literal in brackets (hexadecimal digits, ":" and
;   "." inside).
;   In: rsi = host, ecx = its octets (at least 1). Out: eax = 1 or 0. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
align 16
host_valid:
    cmp     byte [rsi], '['
    je      .literal
.name:
    movzx   eax, byte [rsi + rcx - 1]
    lea     edx, [rax - '0']
    cmp     edx, 9
    jbe     .name_ok
    mov     edx, eax
    or      edx, 0x20
    sub     edx, 'a'
    cmp     edx, 'z' - 'a'
    jbe     .name_ok
    cmp     eax, '-'
    je      .name_ok
    cmp     eax, '.'
    je      .name_ok
    cmp     eax, '_'
    jne     .no
.name_ok:
    dec     ecx
    jnz     .name
    mov     eax, 1
    ret
.literal:
    cmp     ecx, 3
    jb      .no
    cmp     byte [rsi + rcx - 1], ']'
    jne     .no
    sub     ecx, 2                          ; the inside: [1 .. length - 1)
.inside:
    movzx   eax, byte [rsi + rcx]
    lea     edx, [rax - '0']
    cmp     edx, 9
    jbe     .inside_ok
    mov     edx, eax
    or      edx, 0x20
    sub     edx, 'a'
    cmp     edx, 'f' - 'a'
    jbe     .inside_ok
    cmp     eax, ':'
    je      .inside_ok
    cmp     eax, '.'
    jne     .no
.inside_ok:
    dec     ecx
    jnz     .inside
    mov     eax, 1
    ret
.no:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; table_build: a table from a proxy's options, every check of httpasm.h first (nothing is
;   allocated for options that are refused), then one block: the header, the routes, the rules,
;   the fingerprints, the hosts lower-cased. Each route's upstream (the default's too) gains an
;   owner: the table (ha_up_retain), released by table_release.
;   In: rdi = options. Out: rax = the table, or 0 with edx = -EINVAL or -ENOMEM.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
TB_HOSTS            equ 0       ; the named routes' host octets
TB_NAMED            equ 8       ; the named routes (dword)
TB_DEFAULT          equ 16      ; the default route's upstream, or 0
TB_PAIRS            equ 24      ; the duplicate check's second routes left (dword)
TB_FRAME            equ 40      ; six pushes + 40 (8 mod 16): aligned
align 16
table_build:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, TB_FRAME
    mov     rbx, rdi                        ; the options
    test    rbx, rbx
    jz      .invalid
    mov     r13d, [rbx + httpasm_proxy_options.route_count]
    test    r13d, r13d
    jz      .invalid
    cmp     r13d, HA_PROXY_MAX_ROUTES
    ja      .invalid
    mov     r12, [rbx + httpasm_proxy_options.routes]
    test    r12, r12
    jz      .invalid
    cmp     dword [rbx + httpasm_proxy_options.rule_count], HA_PROXY_MAX_RULES
    ja      .invalid
    cmp     dword [rbx + httpasm_proxy_options.rule_count], 0
    je      .rules_given
    cmp     qword [rbx + httpasm_proxy_options.rules], 0
    je      .invalid
.rules_given:
    cmp     dword [rbx + httpasm_proxy_options.fingerprint_count], HA_PROXY_MAX_PRINTS
    ja      .invalid
    cmp     dword [rbx + httpasm_proxy_options.fingerprint_count], 0
    je      .prints_given
    cmp     qword [rbx + httpasm_proxy_options.fingerprints], 0
    je      .invalid
.prints_given:
    cmp     dword [rbx + httpasm_proxy_options.flags], 0
    jne     .invalid
    cmp     qword [rbx + httpasm_proxy_options.reserved], 0
    jne     .invalid

    ; The routes: each checked; the hosts counted and measured; one default at most.
    xor     eax, eax
    mov     [rsp + TB_HOSTS], rax
    mov     [rsp + TB_NAMED], rax
    mov     [rsp + TB_DEFAULT], rax
    mov     r14, r12
    mov     r15d, r13d
.route:
    cmp     dword [r14 + httpasm_proxy_route.flags], 0
    jne     .invalid
    cmp     qword [r14 + httpasm_proxy_route.reserved], 0
    jne     .invalid
    cmp     qword [r14 + httpasm_proxy_route.upstream], 0
    je      .invalid
    mov     rsi, [r14 + httpasm_proxy_route.host]
    mov     ecx, [r14 + httpasm_proxy_route.host_length]
    test    rsi, rsi
    jnz     .named
    test    ecx, ecx
    jnz     .invalid
    cmp     qword [rsp + TB_DEFAULT], 0
    jne     .invalid                        ; a second default
    mov     rax, [r14 + httpasm_proxy_route.upstream]
    mov     [rsp + TB_DEFAULT], rax
    jmp     .route_next
.named:
    test    ecx, ecx
    jz      .invalid
    cmp     ecx, HA_PROXY_HOST_MAX
    ja      .invalid
    add     [rsp + TB_HOSTS], rcx
    inc     dword [rsp + TB_NAMED]
    call    host_valid
    test    eax, eax
    jz      .invalid
.route_next:
    add     r14, httpasm_proxy_route_size
    dec     r15d
    jnz     .route

    ; No host named twice (without case): every pair, once, at create or update only.
    mov     r14, r12                        ; the first of the pair
    mov     r15d, r13d
.pair_first:
    cmp     qword [r14 + httpasm_proxy_route.host], 0
    je      .pair_first_next
    lea     rbp, [r14 + httpasm_proxy_route_size]
    lea     eax, [r15d - 1]
    mov     [rsp + TB_PAIRS], eax
.pair_second:
    cmp     dword [rsp + TB_PAIRS], 0
    je      .pair_first_next
    mov     rdi, [rbp + httpasm_proxy_route.host]
    test    rdi, rdi
    jz      .pair_second_next
    mov     ecx, [rbp + httpasm_proxy_route.host_length]
    cmp     ecx, [r14 + httpasm_proxy_route.host_length]
    jne     .pair_second_next
    mov     rsi, [r14 + httpasm_proxy_route.host]
    call    ieq
    test    eax, eax
    jnz     .invalid
.pair_second_next:
    add     rbp, httpasm_proxy_route_size
    dec     dword [rsp + TB_PAIRS]
    jmp     .pair_second
.pair_first_next:
    add     r14, httpasm_proxy_route_size
    dec     r15d
    jnz     .pair_first

    ; The rules: a prefix of 0 to 32, a known access, no network bit past the prefix.
    mov     r14, [rbx + httpasm_proxy_options.rules]
    mov     r15d, [rbx + httpasm_proxy_options.rule_count]
.rule:
    test    r15d, r15d
    jz      .rules_checked
    mov     ecx, [r14 + httpasm_access_rule.prefix]
    cmp     ecx, 32
    ja      .invalid
    cmp     dword [r14 + httpasm_access_rule.access], HTTPASM_ACCESS_CERTIFICATE
    ja      .invalid
    cmp     dword [r14 + httpasm_access_rule.reserved], 0
    jne     .invalid
    call    prefix_mask                     ; (ecx) eax = the mask, host order
    mov     edx, [r14 + httpasm_access_rule.network]
    bswap   edx
    not     eax
    test    edx, eax
    jnz     .invalid                        ; a bit past the prefix: a mistyped network
    add     r14, httpasm_access_rule_size
    dec     r15d
    jmp     .rule
.rules_checked:

    ; One block: header, routes, rules, fingerprints, hosts.
    mov     eax, [rsp + TB_NAMED]
    imul    rax, rax, proute_size
    mov     ecx, [rbx + httpasm_proxy_options.rule_count]
    shl     rcx, 4                          ; prule_size
    add     rax, rcx
    mov     ecx, [rbx + httpasm_proxy_options.fingerprint_count]
    shl     rcx, 5
    add     rax, rcx
    add     rax, [rsp + TB_HOSTS]
    lea     rdi, [rax + ptable_size]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbp, rax                        ; the table
    mov     rax, [rsp + TB_DEFAULT]
    mov     [rbp + ptable.default], rax
    mov     rax, [rbx + httpasm_proxy_options.certificate_tls]
    mov     [rbp + ptable.certificate_tls], rax
    mov     eax, [rsp + TB_NAMED]
    mov     [rbp + ptable.route_count], eax
    mov     eax, [rbx + httpasm_proxy_options.rule_count]
    mov     [rbp + ptable.rule_count], eax
    mov     eax, [rbx + httpasm_proxy_options.fingerprint_count]
    mov     [rbp + ptable.fingerprint_count], eax
    mov     dword [rbp + ptable.pad], 0
    lea     r14, [rbp + ptable_size]        ; the routes
    mov     [rbp + ptable.routes], r14
    mov     eax, [rsp + TB_NAMED]
    imul    rax, rax, proute_size
    lea     r15, [r14 + rax]                ; the rules
    mov     [rbp + ptable.rules], r15
    mov     eax, [rbx + httpasm_proxy_options.rule_count]
    shl     rax, 4
    lea     rdi, [r15 + rax]                ; the fingerprints
    mov     [rbp + ptable.fingerprints], rdi
    mov     rsi, [rbx + httpasm_proxy_options.fingerprints]
    mov     ecx, [rbx + httpasm_proxy_options.fingerprint_count]
    shl     rcx, 5
    COPY_OCTETS
    mov     r8, rdi                         ; the hosts' octets

    ; The rules, in host byte order.
    mov     rsi, [rbx + httpasm_proxy_options.rules]
    mov     r9d, [rbx + httpasm_proxy_options.rule_count]
.rule_copy:
    test    r9d, r9d
    jz      .rules_copied
    mov     ecx, [rsi + httpasm_access_rule.prefix]
    call    prefix_mask
    mov     [r15 + prule.mask], eax
    mov     edx, [rsi + httpasm_access_rule.network]
    bswap   edx
    mov     [r15 + prule.network], edx
    mov     eax, [rsi + httpasm_access_rule.access]
    mov     [r15 + prule.access], eax
    mov     dword [r15 + prule.pad], 0
    add     rsi, httpasm_access_rule_size
    add     r15, prule_size
    dec     r9d
    jmp     .rule_copy
.rules_copied:

    ; The named routes, hosts lower-cased, each upstream retained (the default's below).
    mov     rsi, r12
    mov     r9d, r13d
.route_copy:
    mov     rdi, [rsi + httpasm_proxy_route.host]
    test    rdi, rdi
    jz      .route_copied
    mov     [r14 + proute.host], r8
    mov     ecx, [rsi + httpasm_proxy_route.host_length]
    mov     [r14 + proute.host_length], ecx
    mov     dword [r14 + proute.pad], 0
.lower:
    movzx   eax, byte [rdi]
    lea     edx, [rax - 'A']
    cmp     edx, 'Z' - 'A'
    ja      .lowered
    or      eax, 0x20
.lowered:
    mov     [r8], al
    inc     rdi
    inc     r8
    dec     ecx
    jnz     .lower
    mov     rdi, [rsi + httpasm_proxy_route.upstream]
    mov     [r14 + proute.upstream], rdi
    call    ha_up_retain                    ; (clobbers rax only)
    add     r14, proute_size
.route_copied:
    add     rsi, httpasm_proxy_route_size
    dec     r9d
    jnz     .route_copy
    mov     rdi, [rbp + ptable.default]
    test    rdi, rdi
    jz      .built
    call    ha_up_retain
.built:
    mov     rax, rbp
    jmp     .out
.invalid:
    xor     eax, eax
    mov     edx, -EINVAL
    jmp     .out
.no_memory:
    xor     eax, eax
    mov     edx, -ENOMEM
.out:
    add     rsp, TB_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret

; prefix_mask: a prefix length's mask in host byte order (0 for /0: a shift by 32 would leave
; the value as it is). In: ecx = 0 to 32. Out: eax. Clobbers ecx.
align 16
prefix_mask:
    xor     eax, eax
    test    ecx, ecx
    jz      .out
    mov     eax, -1
    neg     ecx
    add     ecx, 32                         ; 32 - prefix: the host bits
    shl     eax, cl
.out:
    ret

; -----------------------------------------------------------------------------
; table_release: a table goes, and with it its owner's reference to each upstream it routes to
;   (httpasm_upstream_destroy: an upstream no one else holds goes once its workers' pools are
;   done with it). Only once no reader holds the table (an update's drain, or a stopped server).
;   In: rdi = table. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
table_release:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, [rbx + ptable.routes]
    mov     r13d, [rbx + ptable.route_count]
.route:
    test    r13d, r13d
    jz      .default
    mov     rdi, [r12 + proute.upstream]
    call    httpasm_upstream_destroy
    add     r12, proute_size
    dec     r13d
    jmp     .route
.default:
    mov     rdi, [rbx + ptable.default]
    call    httpasm_upstream_destroy        ; (NULL does nothing)
    mov     rdi, rbx
    call    free wrt ..plt
    pop     r13
    pop     r12
    pop     rbx
    ret
