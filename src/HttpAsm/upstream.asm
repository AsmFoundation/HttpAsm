; =============================================================================
; upstream.asm - phase G's asynchronous upstream client (docs/DESIGN.md, section 7, phase G):
; HTTP/1.1 requests to upstream servers, sent and answered inside the server's own workers.
;
; A handler calls httpasm_exchange_send and returns. The worker that read the request then drives
; a connection to one of the upstream's members in its own loop, beside the connections it
; accepted, and when the answer is whole it calls the caller's done() on that same worker, where
; httpasm_exchange_respond applies the answer at once (ha_completion_apply): no other thread, no
; post, no eventfd. A probe that did the same from threads of its own spent 17-35 us of each
; request on the hand-off between them (ContainersAsm benchmarks/results/2026-12-01-request-costs).
;
; How the parts fit the driver (driver.inc, "Phase G"):
;   - An upstream connection is a conn with C_UPSTREAM, followed by a upx in the same block. It
;     is registered like an accepted one (its pointer as epoll data or io_uring user_data);
;     ha_interest_mask gives its events from its state, and the dispatchers hand them to
;     ha_up_event. Under io_uring it only ever has polls (no RECV or SEND): the same
;     non-blocking system calls serve both backends here. The generic close, reap and free
;     apply to it unchanged; up_close keeps this file's books first.
;   - Each worker has a pool per upstream it has a connection to, or a request for (pools.asm): each member's idle connections,
;     newest first; requests waiting for a connection; the connections open to each member. The
;     policy picks the member first and a connection to it second, so FIRST never uses a
;     standby's kept connection while the first member is up, and ROUND_ROBIN alternates per
;     request. Nothing in a pool is shared, so nothing takes a lock. The one shared part is each
;     member's rest (upstream.down_until), plain 8-octet stores and loads.
;   - Every open upstream connection has exactly one timer, on the worker's min-heap
;     (worker.uheap, keyed by conn.deadline): the dial, the response's head, a body's next
;     octets, or the kept-alive idle close. The deadline list cannot hold them: it stays ordered
;     only because all of its entries use the server's one idle timeout.
;   - The codecs are the core's, as the blocking client uses them (client.asm): the request
;     writer, the response parser, the chunked decoder, the trailer parser. The response is read
;     with the same rules, made resumable: a state per step (US_*), advanced as octets arrive.
;   - (M5's client, C5) Behind a proxy a dial has a way to go between its connect and what follows one here: tunnel.asm's.
;   - (C5) A connection may wait for one request alone, which names it (US_PINNED): pinned.asm's.
;   - (C5) A posted request goes to a worker where something idles: idle.asm's.
;
; Retries: a request goes to another connection only when it provably never left (the dial
; failed; a kept-alive connection was found closed before it was written), or when it is
; idempotent (RFC 9110 9.2.2) and was sent on a reused connection that closed before any octet
; of the answer came (RFC 9112 9.3.1 allows a user agent to retry those). A failed dial rests its
; member for fail_ms, on every worker. While no member can take a request it waits, tried again
; every HA_UP_TICK_MS (Caddy's lb_try_interval) until try_ms passed since its first attempt. (C5) How long it
; had waited before that, for a connection or for a stream, does not count: an old request may go again as a new one may.
; What a server says that it did not process goes again by a count, whatever time that takes (uh2_unserved), and
; from the second time on after a pause, which waits here too (ha_up_pool_tick).
;
; done() never runs inside httpasm_exchange_send: a failure found there (a write to a reused
; connection that fails at once) waits on worker.up_later and is delivered at the end of the
; worker's turn (ha_up_expire). Inside done(), the exchange is X_CALLBACK; the answer it gives
; is applied without driving the client's connection, which up_deliver's caller drives once
; done() returned, so no handler ever runs nested inside another's callback.
; =============================================================================
default rel
%include "httpasm.inc"
%include "internal/driver.inc"
extern ha_method_lookup
extern ha_notify_worker                     ; server.asm: (rdi = worker) (M5's client, C0) a post's wake, only when it sleeps
extern ha_wake_worker                       ; server.asm: (rdi = worker) (C5) a wake whether it sleeps or not
extern httpasm_tls13_alpn                   ; (M5's client, C1) the protocol a TLS member chose (the rest of the engine's: httpasm.inc)
extern ha_tls_alpn_find                     ; (C3a step 4) a name in a well-formed ALPN list (names.asm): the h2 offer

SYS_connect         equ 42
; SYS_getsockopt (55): driver.inc's since C4g, which ha_udp_room shares
SYS_mmap            equ 9
SYS_munmap          equ 11
SYS_mremap          equ 25
PROT_READ           equ 1
PROT_WRITE          equ 2
MAP_PRIVATE         equ 0x02
MAP_ANONYMOUS       equ 0x20
MREMAP_MAYMOVE      equ 1
SO_ERROR            equ 4
MSG_PEEK            equ 0x02
EINPROGRESS         equ 115
ETIMEDOUT           equ 110
ECONNREFUSED        equ 111
ECONNRESET          equ 104
ENOTCONN            equ 107         ; (M5's client, C1) a TLS member's engine takes no data any more
EPROTO              equ 71          ; (C1) a TLS member's server chose a protocol other than http/1.1, or
                                    ; sent application data inside the handshake; (C3a step 4) or other
                                    ; than h2 for a member requiring HTTP/2 over TLS
; (EMSGSIZE and ECANCELED come from driver.inc since phase G's merge into M5's branch, 2026-12-12: M4
; defined them there, and the assembler refuses a second definition, even an identical one.)
HA_UP_MAX_MEMBERS   equ 64
HA_UP_TICK_MS       equ 250     ; how often waiting requests are tried again (Caddy's lb_try_interval)
HA_UP_HEAD_ROOM     equ 1024    ; the serialized request's first guess for its head
HA_UP_SLACK         equ 65536   ; input beyond head + max_response: a head, chunk lines, trailers
; up_fail's kinds
UF_NONE             equ 0       ; the request fails with the error
UF_DIAL             equ 1       ; the dial failed: the member rests, the request goes elsewhere
UF_UNSENT           equ 2       ; never left, or safe to repeat: elsewhere, no member rests

; UP_NAMED: (M5's client, C5) a post's look at the connection its request names, before any work: none (0), as nearly always, or one of a
; worker of this server's; else a jump to .out, -EINVAL in eax. rbx = the server, r12 = the request, eax = -EINVAL. Clobbers rcx, rdx, rsi, rdi.
%macro UP_NAMED 0
    mov     rsi, [r12 + httpasm_request.connection]
    test    rsi, rsi
    jz      %%any
    mov     rdi, rbx
    call    ha_pin_worker
    test    rax, rax
    mov     eax, -EINVAL
    jz      .out
%%any:
%endmacro

; UP_POSTED: (C5) up_prepare made a post's record (rax) of the request in r12: the record is r12's from here, with what the request says of
; its connection - which one it must go over, and whether its answer may pin it (pinned.asm). Clobbers rax, rcx.
%macro UP_POSTED 0
    xchg    r12, rax
    mov     rcx, [rax + httpasm_request.connection]
    mov     [r12 + usend.pin], rcx
    mov     ecx, [rax + httpasm_request.flags]
    and     ecx, HTTPASM_REQUEST_PIN
    shl     ecx, UST_PIN_SHIFT
    or      [r12 + usend.stream], ecx       ; (no other thread knows the record yet: a plain or)
%endmacro

; UP_NAMED_WORKER: (C5) in the place of the worker in turn, the one whose connection the record in r12 names, if it names one: to
; .worker with it in rdx. rbx = the server. Clobbers rax, rcx, rdx, rsi, rdi.
%macro UP_NAMED_WORKER 0
    mov     rsi, [r12 + usend.pin]
    test    rsi, rsi
    jz      %%any
    mov     rdi, rbx
    call    ha_pin_worker                   ; (UP_NAMED knew it)
    mov     rdx, rax
    jmp     .worker
%%any:
%endmacro

section .text

; -----------------------------------------------------------------------------
; httpasm_upstream *httpasm_upstream_create(const httpasm_upstream_options *options, int *error)
;   An upstream with these settings (httpasm.h). Every member is checked: a port, its flags
;   known (HTTPASM_UPSTREAM_MEMBER_PLAIN, _TLS, - C3a - _H2C and - C4a - _H3, - C4c - raced ones), its reserved field zero; so is
;   the policy. The members are copied; a zero setting takes its default
;   (driver.inc's HA_UP_*). Each member's rest starts at 0 (not resting).
;   (C5) A proxy between the members and the origin is ha_tunnel_create's to judge.
;   In: rdi = options, rsi = error (may be NULL).
;   Out: rax = the upstream, or 0 with *error = -EINVAL (a check failed), -ENOMEM or (C5) -EOPNOTSUPP (HTTP/3 through a proxy).
; -----------------------------------------------------------------------------
global httpasm_upstream_create:function (httpasm_upstream_create.end - httpasm_upstream_create)
align 16
httpasm_upstream_create:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi                        ; options
    mov     r12, rsi                        ; error
    xor     r13d, r13d                      ; the upstream, once allocated
    mov     r15d, -EINVAL
    test    rbx, rbx
    jz      .fail
    mov     r14d, [rbx + httpasm_upstream_options.member_count]
    test    r14d, r14d
    jz      .fail
    cmp     r14d, HA_UP_MAX_MEMBERS
    ja      .fail
    cmp     qword [rbx + httpasm_upstream_options.members], 0
    je      .fail
    cmp     dword [rbx + httpasm_upstream_options.policy], HTTPASM_UPSTREAM_ROUND_ROBIN
    ja      .fail                           ; (unsigned: every other value is unknown)
    ; (C1) the last word: lifetime_ms (any value) and flags, only the ones this library knows
    test    dword [rbx + httpasm_upstream_options.flags], ~(HTTPASM_UPSTREAM_FAIL_FAST | HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS | HTTPASM_UPSTREAM_PING_ALWAYS | HTTPASM_UPSTREAM_ONE_WORKER | HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS | HTTPASM_UPSTREAM_NO_RESUMPTION | HTTPASM_UPSTREAM_EARLY_DATA)
    jnz     .fail
    mov     rdx, [rbx + httpasm_upstream_options.members]
    mov     ecx, r14d
    xor     esi, esi                        ; (M5's client, C1) any member over TLS, (C4a) or over QUIC: its flag's bit
.check:
    cmp     word [rdx + httpasm_upstream_member.address + httpasm_address.port], 0
    je      .fail
    ; (2026-12-18: one address type everywhere) either family, its address read as the family
    ; says (IPv4's first four octets, IPv6's sixteen and its scope); any other refused here, never
    ; at a dial
    movzx   eax, word [rdx + httpasm_upstream_member.address + httpasm_address.family]
    cmp     eax, AF_INET6
    je      .family_known
    cmp     eax, AF_INET
    jne     .fail
.family_known:
    mov     eax, [rdx + httpasm_upstream_member.flags]
    cmp     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H2C | HTTPASM_UPSTREAM_MEMBER_H3
    ja      .fail                           ; (unsigned: PLAIN, TLS, H2C, - C3a step 4 - TLS with H2C, HTTP/2 over
                                            ; TLS alone, - C4a - H3 alone and - C4c - H3 with TLS, or with both, raced,
                                            ; are known; h2 and h3 need to be offered: below)
    cmp     eax, HTTPASM_UPSTREAM_MEMBER_H2C | HTTPASM_UPSTREAM_MEMBER_H3
    je      .fail                           ; (C4c) HTTP/3 beside HTTP/2 in the clear: no origin is both
    and     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3
    or      esi, eax                        ; (only TLS and HTTP/3 members need the configurations below)
    cmp     dword [rdx + httpasm_upstream_member.reserved], 0
    jne     .fail
    add     rdx, httpasm_upstream_member_size
    dec     ecx
    jnz     .check
    ; (C1) TLS members need the configuration, its memory set by httpasm_tls13_client_config_init;
    ; without one, no configuration (one no member uses is a caller's mistake). The connection
    ; options resume no session and send no early data: each connection shakes hands in full and
    ; sends its request after (a pool's connections are not one client's to resume).
    mov     rax, [rbx + httpasm_upstream_options.tls]
    test    esi, HTTPASM_UPSTREAM_MEMBER_TLS
    jz      .plain_only
    test    rax, rax
    jz      .fail
    cmp     qword [rax + httpasm_tls13_client_config.memory], 0
    je      .fail
.quic:
    ; (C4a) HTTP/3 members need QUIC's configuration, a client's that httpasm_quic_config_init filled (its memory set),
    ; its TLS configuration offering "h3" - the one protocol such a member speaks; without one, no configuration.
    mov     rax, [rbx + httpasm_upstream_options.quic]
    test    esi, HTTPASM_UPSTREAM_MEMBER_H3
    jz      .no_quic
    test    rax, rax
    jz      .fail
    cmp     qword [rax + httpasm_quic_config.memory], 0
    je      .fail
    mov     rcx, [rax + httpasm_quic_config.tls_client]
    test    rcx, rcx
    jz      .fail                           ; a server's
    mov     rdi, [rcx + httpasm_tls13_client_config.alpn]
    mov     edx, [rcx + httpasm_tls13_client_config.alpn_length]
    lea     rsi, [rel up_alpn_h3]
    call    ha_tls_alpn_find                ; rax = its entry, or 0 (an empty list: 0)
    test    rax, rax
    jz      .fail
    jmp     .tls_options
.no_quic:
    test    rax, rax
    jnz     .fail
.tls_options:
    mov     rax, [rbx + httpasm_upstream_options.tls_options]
    test    rax, rax
    jz      .checked
    cmp     qword [rax + httpasm_tls13_client_options.session], 0
    jne     .fail
    test    dword [rax + httpasm_tls13_client_options.flags], HTTPASM_TLS_RESUME_EARLY_DATA
    jnz     .fail
    jmp     .checked
.plain_only:
    test    rax, rax
    jnz     .fail
    test    esi, esi
    jnz     .quic                           ; (C4a: no member over TLS, one over QUIC: tls_options is its)
    cmp     qword [rbx + httpasm_upstream_options.quic], 0
    jne     .fail
    cmp     qword [rbx + httpasm_upstream_options.tls_options], 0
    jne     .fail
.checked:

    mov     r15d, -ENOMEM
    mov     edi, 1
    mov     esi, upstream_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .fail
    mov     r13, rax
    imul    edi, r14d, httpasm_upstream_member_size
    call    malloc wrt ..plt
    mov     [r13 + upstream.members], rax
    test    rax, rax
    jz      .fail
    mov     rdi, rax
    mov     rsi, [rbx + httpasm_upstream_options.members]
    imul    ecx, r14d, httpasm_upstream_member_size
    rep     movsb
    ; (C4c) What IPv4 leaves unused of an address may hold anything in the caller's: zero in ours, so that two endpoints
    ; compare whole (altsvc.asm).
    mov     rdx, [r13 + upstream.members]
    mov     ecx, r14d
    xor     eax, eax
.unused:
    cmp     word [rdx + httpasm_upstream_member.address + httpasm_address.family], AF_INET
    jne     .all_used
    mov     [rdx + httpasm_upstream_member.address + httpasm_address.scope_id], eax
    mov     [rdx + httpasm_upstream_member.address + httpasm_address.address + 4], eax
    mov     [rdx + httpasm_upstream_member.address + httpasm_address.address + 8], rax
.all_used:
    add     rdx, httpasm_upstream_member_size
    dec     ecx
    jnz     .unused
    mov     edi, r14d
    mov     esi, 8 + UP_FIELD_LIMITS
    call    calloc wrt ..plt
    mov     [r13 + upstream.down_until], rax
    test    rax, rax
    jz      .fail
    lea     rax, [rax + r14 * 8]
    mov     [r13 + upstream.field_limits], rax  ; (C5)

    ; The settings: each zero one takes its default.
    mov     [r13 + upstream.member_count], r14d
    mov     eax, [rbx + httpasm_upstream_options.policy]
    mov     [r13 + upstream.policy], eax
%macro UP_SETTING 3                         ; destination field, source field, default
    mov     eax, [rbx + httpasm_upstream_options.%2]
    mov     ecx, %3
    test    eax, eax
    cmovz   eax, ecx
    mov     [r13 + upstream.%1], eax
%endmacro
    UP_SETTING connect_ms, connect_timeout_ms, HA_UP_CONNECT_MS
    UP_SETTING response_ms, response_timeout_ms, HA_UP_RESPONSE_MS
    UP_SETTING keepalive_ms, keepalive_ms, HA_UP_KEEPALIVE_MS
    UP_SETTING fail_ms, fail_duration_ms, HA_UP_FAIL_MS
    UP_SETTING try_ms, try_duration_ms, HA_UP_TRY_MS
    UP_SETTING max_conns, max_connections, HA_UP_MAX_CONNS
    UP_SETTING expect_ms, expect_timeout_ms, HA_UP_EXPECT_MS
    UP_SETTING ping_timeout_ms, ping_timeout_ms, HA_UP_PING_TIMEOUT_MS
    UP_SETTING quic_rest_ms, quic_rest_ms, HA_UP_QUIC_REST_MS
    mov     eax, [rbx + httpasm_upstream_options.ping_delay_ms]   ; (C3c) 0: no ping - no default of its own
    mov     [r13 + upstream.ping_delay_ms], eax
    mov     rax, [rbx + httpasm_upstream_options.max_response]
    mov     ecx, HA_UP_MAX_RESPONSE
    test    rax, rax
    cmovz   rax, rcx
    mov     [r13 + upstream.max_response], rax
    ; (C1) The TLS members' configuration and options, the caller's by pointer.
    mov     rax, [rbx + httpasm_upstream_options.tls]
    mov     [r13 + upstream.tls_config], rax
    mov     rax, [rbx + httpasm_upstream_options.tls_options]
    mov     [r13 + upstream.tls_options], rax
    mov     rax, [rbx + httpasm_upstream_options.quic]     ; (C4a) the HTTP/3 members'
    mov     [r13 + upstream.quic], rax
    mov     rax, [rbx + httpasm_upstream_options.on_alternative]    ; (C4c)
    mov     [r13 + upstream.on_alternative], rax
    mov     rax, [rbx + httpasm_upstream_options.alternative_context]
    mov     [r13 + upstream.alternative_context], rax
    ; (C3a step 4) Whether the configuration offers h2 over ALPN (its list, well-formed since its init): a TLS
    ; member's connections may then speak HTTP/2, the server's choice deciding each; a member requiring HTTP/2
    ; over TLS (TLS with H2C) is refused without the offer, as a configuration it can never use.
    xor     eax, eax
    mov     rcx, [r13 + upstream.tls_config]
    test    rcx, rcx
    jz      .h2_offer
    mov     rdi, [rcx + httpasm_tls13_client_config.alpn]
    mov     edx, [rcx + httpasm_tls13_client_config.alpn_length]
    lea     rsi, [rel up_alpn_h2]
    call    ha_tls_alpn_find                ; rax = its entry, or 0 (an empty list: 0)
    test    rax, rax
    setnz   al
    movzx   eax, al
.h2_offer:
    mov     [r13 + upstream.h2_alpn], eax
    test    eax, eax
    jnz     .h2_checked
    mov     rdx, [r13 + upstream.members]
    mov     ecx, r14d
.h2_member:
    mov     eax, [rdx + httpasm_upstream_member.flags]
    and     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H2C  ; (C4c: raced with HTTP/3 or not)
    cmp     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H2C
    je      .h2_refused
    add     rdx, httpasm_upstream_member_size
    dec     ecx
    jnz     .h2_member
    jmp     .h2_checked
.h2_refused:
    mov     r15d, -EINVAL                   ; (the upstream made so far goes at .fail)
    jmp     .fail
.h2_checked:
    ; (C4c) With a raced member, room for what the workers will know of each member's HTTP/3.
    mov     rdx, [r13 + upstream.members]
    mov     ecx, r14d
.raced:
    mov     eax, [rdx + httpasm_upstream_member.flags]
    and     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3
    cmp     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3
    je      .known
    add     rdx, httpasm_upstream_member_size
    dec     ecx
    jnz     .raced
    jmp     .settled
.known:
    mov     edi, r14d
    mov     esi, uknown_size
    call    calloc wrt ..plt
    mov     [r13 + upstream.known], rax
    test    rax, rax
    jz      .fail
.settled:
    ; (C4e) With a member over QUIC, unless told not to, a keeping place for what each one's connections are given. (Mutation testing:
    ; without one nothing is ever given, and the place would only take its room.)
    cmp     qword [r13 + upstream.quic], 0
    je      .keeps_nothing
    test    dword [rbx + httpasm_upstream_options.flags], HTTPASM_UPSTREAM_NO_RESUMPTION
    jnz     .keeps_nothing
    mov     edi, r14d
    mov     esi, ukept_size
    call    calloc wrt ..plt
    mov     [r13 + upstream.kept], rax
    test    rax, rax
    jz      .fail
.keeps_nothing:
    ; (C5) The members are proxies: how they lead to the origin, judged and copied.
    mov     rsi, [rbx + httpasm_upstream_options.proxy]
    test    rsi, rsi
    jz      .no_proxy
    mov     rdi, r13
    call    ha_tunnel_create                ; eax = 0, -EINVAL, -EOPNOTSUPP or -ENOMEM
    mov     r15d, eax
    test    eax, eax
    jnz     .fail                           ; (what it made goes with the upstream)
.no_proxy:
    ; (C1) the lifetime (0: no limit, no default) and the flags, as given
    mov     eax, [rbx + httpasm_upstream_options.lifetime_ms]
    mov     [r13 + upstream.lifetime_ms], eax
    mov     eax, [rbx + httpasm_upstream_options.flags]
    mov     [r13 + upstream.flags], eax
    ; (C3c) ONE_WORKER: the upstream's turn, the next of a process-wide counter, so the upstreams made one after
    ; another - from any thread - land on the workers in turn (each post divides it by its server's count).
    test    eax, HTTPASM_UPSTREAM_ONE_WORKER
    jz      .no_turn
    mov     eax, 1
    lock xadd [up_turns], eax
    mov     [r13 + upstream.turn], eax
    ; (C4d) With a raced member the flag may go and come back, as its server speaks in streams or not (ha_race_spread).
    mov     eax, [r13 + upstream.max_conns]
    mov     [r13 + upstream.one_worker], eax
.no_turn:
    mov     rax, UP_OWNER                   ; the caller's reference: one owner, no pool yet
    mov     [r13 + upstream.refs], rax
    mov     rax, r13
    jmp     .out

.fail:
    test    r13, r13
    jz      .report
    mov     rdi, r13                        ; what was allocated goes (no reference was given out)
    call    ha_upstream_free
.report:
    test    r12, r12
    jz      .null
    mov     [r12], r15d
.null:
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
; void httpasm_upstream_destroy(httpasm_upstream *upstream)
;   Releases the caller's reference (phase G2: an owner's, upstream.refs). The upstream is freed
;   when that was the last reference: no other owner (a proxy table routing to it) and no
;   worker's pool. Otherwise the pools let their requests finish, and each worker frees its pool
;   once it is empty, at the end of a turn (ha_pools_turn: idle connections close first; (C5) ha_orphans
;   tells the workers to look); the last
;   pool's release frees the upstream. So a program may destroy an upstream it handed to a proxy,
;   or one a running server still has requests on, and must only not send to it again.
;   NULL does nothing.
;   In: rdi = upstream. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global httpasm_upstream_destroy:function (httpasm_upstream_destroy.end - httpasm_upstream_destroy)
align 16
httpasm_upstream_destroy:
    test    rdi, rdi
    jz      .out
    mov     rax, -UP_OWNER
    lock xadd [rdi + upstream.refs], rax    ; rax = the counts before
    mov     rcx, UP_OWNER
    cmp     rax, rcx
    je      ha_upstream_free                ; the last owner and no pool: gone now (a tail call)
    shr     rax, 32
    dec     eax
    jnz     .out                            ; another owner holds it: a post's own reference goes nearly always here
    lock inc qword [ha_orphans]             ; (C5) the last owner, and a worker has a pool of it
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_retain: one more owner of the upstream (phase G2: a proxy table that routes to it; the
;   table's release is httpasm_upstream_destroy). Only while some reference holds it.
;   In: rdi = upstream. Clobbers rax.
; -----------------------------------------------------------------------------
global ha_up_retain:function hidden (ha_up_retain.end - ha_up_retain)
align 16
ha_up_retain:
    mov     rax, UP_OWNER
    lock add [rdi + upstream.refs], rax
    ret
.end:

; -----------------------------------------------------------------------------
; ha_upstream_free: frees an upstream and its arrays (any may be 0, as create's failures
;   leave them). Only once no reference holds it (upstream.refs reached 0), or before any was
;   given out.
;   In: rdi = upstream. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_upstream_free:function hidden (ha_upstream_free.end - ha_upstream_free)
align 16
ha_upstream_free:
    push    rbx
    mov     rbx, rdi
    mov     rdi, [rbx + upstream.members]
    call    free wrt ..plt
    mov     rdi, [rbx + upstream.down_until]
    call    free wrt ..plt
    mov     rdi, [rbx + upstream.known]     ; (C4c)
    call    free wrt ..plt
    mov     rdi, rbx
    call    ha_kept_free                    ; (C4e)
    mov     rdi, rbx
    call    ha_tunnel_free                  ; (C5)
    mov     rdi, [rbx + upstream.idle]      ; (C5)
    call    free wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_in_use(const httpasm_upstream *upstream)
;   (C5) Whether anything but one reference of its owner's holds an upstream (httpasm.h): a proxy that routes to it, a post on its way to a
;   worker, a worker with a connection of it or a request for it. A worker's pool is one while it is not empty (pools.asm), so this is one look
;   at the two counts. From any thread that may read the upstream.
;   In: rdi = upstream. Out: eax = 1 or 0 (0 for NULL). Clobbers rcx.
; -----------------------------------------------------------------------------
global httpasm_upstream_in_use:function (httpasm_upstream_in_use.end - httpasm_upstream_in_use)
align 16
httpasm_upstream_in_use:
    xor     eax, eax
    test    rdi, rdi
    jz      .out
    mov     rcx, UP_OWNER
    cmp     [rdi + upstream.refs], rcx
    setne   al
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_retire(httpasm_server *server, httpasm_upstream *upstream)
;   (C5) From now on no connection of the upstream is kept (httpasm.h): each worker closes those that idle with it at the end of its next turn, and
;   every other one at the end of the turn in which its last request ended (pools.asm). Requests may come all the same, each over a connection of
;   its own. The server's workers are woken for it, a sleeping one and any other: a worker looks at its posts last before it sleeps, and not at
;   this.
;   In: rdi = server, running, or NULL: nobody is woken; rsi = upstream. Out: eax = 0; -EINVAL: no upstream. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global httpasm_upstream_retire:function (httpasm_upstream_retire.end - httpasm_upstream_retire)
align 16
httpasm_upstream_retire:
    mov     eax, -EINVAL
    test    rsi, rsi
    jz      .out
    mov     dword [rsi + upstream.retired], 1
    lock inc qword [ha_orphans]             ; (behind the mark: a worker that sees the count sees that, too)
    test    rdi, rdi
    jz      .done
    cmp     dword [rdi + server.started], 0
    je      .done
    push    rbx
    push    r12
    sub     rsp, 8                          ; aligned for the calls
    mov     rbx, rdi
    xor     r12d, r12d                      ; the worker's index
.worker:
    cmp     r12d, [rbx + server.worker_count]
    jae     .woken
    imul    rdi, r12, worker_size
    add     rdi, [rbx + server.workers]
    call    ha_wake_worker
    inc     r12d
    jmp     .worker
.woken:
    add     rsp, 8
    pop     r12
    pop     rbx
.done:
    xor     eax, eax
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_upstream_field_limit(const httpasm_upstream *upstream, uint32_t member)
;   (C5) How large a request's fields a member's server takes (httpasm.h). In: rdi = upstream or 0, esi = member. Out: rax = the limit, -1:
;   none known. Clobbers rcx, rdx, rsi.
; -----------------------------------------------------------------------------
global httpasm_upstream_field_limit:function (httpasm_upstream_field_limit.end - httpasm_upstream_field_limit)
align 16
httpasm_upstream_field_limit:
    mov     rax, -1
    test    rdi, rdi
    jz      .out
    cmp     esi, [rdi + upstream.member_count]
    jae     .out
    mov     rdx, [rdi + upstream.field_limits]
    mov     esi, esi                        ; (zero-extended)
    shl     rsi, 4                          ; UP_FIELD_LIMITS
    mov     rax, [rdx + rsi]
    mov     rcx, [rdx + rsi + 8]
    cmp     rax, rcx
    cmovb   rax, rcx                        ; complements: the larger is the smaller limit's
    not     rax
.out:
    ret
.end:
    times -(UP_FIELD_LIMITS != 16) db 0     ; (an assembly-time check: emits nothing)

; -----------------------------------------------------------------------------
; ha_up_wipe: (C5) octets that held a secret, zeroed before their memory goes back.
;   In: rdi = the octets (never NULL: whoever may have none has looked), rsi = their count, 0 for none. Keeps rdi. Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_up_wipe:function hidden (ha_up_wipe.end - ha_up_wipe)
align 16
ha_up_wipe:
    push    rdi
    xor     eax, eax
    mov     rcx, rsi
    rep     stosb
    pop     rdi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_unsecret: (C5) a request's head wiped, and its record's mark of a secret in it gone: what .bytes names from here on is none
;   (HA_FREE_OCTETS: it is freed next). A body copied behind the head stays: its octets were never the credentials', and it may be large.
;   In: rdi = usend (UST_SECRET). Clobbers rax, rcx, rdx, rsi, rdi.
; -----------------------------------------------------------------------------
global ha_up_unsecret:function hidden (ha_up_unsecret.end - ha_up_unsecret)
align 16
ha_up_unsecret:
    lock and dword [rdi + usend.stream], ~UST_SECRET    ; (locked: another thread may set UST_QUEUED)
    mov     rsi, [rdi + usend.head]
    mov     rdi, [rdi + usend.bytes]
    jmp     ha_up_wipe                      ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; ha_request_secret: (C5) whether a request brings credentials of its caller's: an Authorization or a Proxy-Authorization field, whatever is in
;   it. Every copy of its head this library makes is wiped then before its memory is anyone else's, as a proxy's own credentials are. (No other
;   field is judged: what a service calls its keys, and which of a site's cookies is a session's, the names do not say.)
;   In: rdi = httpasm_request. Out: eax = UST_SECRET, or 0. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
AUTHORIZATION_OCTETS        equ 13      ; the length of "Authorization"
PROXY_AUTHORIZATION_OCTETS  equ 19      ; and of "Proxy-Authorization"
global ha_request_secret:function hidden (ha_request_secret.end - ha_request_secret)
align 16
ha_request_secret:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, [rdi + httpasm_request.fields]
    mov     r12d, [rdi + httpasm_request.field_count]
.field:
    test    r12d, r12d
    jz      .none
    dec     r12d
    mov     rdi, [rbx + httpasm_field.name]
    mov     esi, [rbx + httpasm_field.name_length]
    add     rbx, httpasm_field_size
    cmp     esi, AUTHORIZATION_OCTETS       ; its length first: of a request's fields few are looked up then
    je      .look
    cmp     esi, PROXY_AUTHORIZATION_OCTETS
    jne     .field
.look:
    call    httpasm_field_id
    cmp     eax, HA_FIELD_AUTHORIZATION
    je      .secret
    cmp     eax, HA_FIELD_PROXY_AUTHORIZATION
    jne     .field
.secret:
    mov     eax, UST_SECRET
    jmp     .out
.none:
    xor     eax, eax
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_exchange_send(httpasm_exchange *exchange, httpasm_upstream *upstream,
;                           const httpasm_request *request, const uint8_t *body, size_t length,
;                           httpasm_upstream_done done, void *context)
;   Sends the request for this exchange and returns at once (httpasm.h). Only in the exchange's
;   handler (X_IN_HANDLER) or in a done() of its own (X_CALLBACK): both run on the exchange's
;   worker, the only thread that may touch its pools. The request is framed as
;   httpasm_client_send frames it (Content-Length from length, or 0 for POST, PUT and PATCH;
;   only HTTPASM_REQUEST_CLOSE kept of the caller's flags) and serialized once with its body, so
;   the caller's request and body may go when this returns, and a retry sends the same octets.
;   Then the exchange is X_UPSTREAM: deferred for its connection, answerable only in done().
;   In: rdi = exchange, rsi = upstream, rdx = request, rcx = body, r8 = length, r9 = done,
;       [rsp + 8] = context.
;   Out: eax = 0; -EINVAL (a NULL argument, a body pointer missing for a length, or not in the
;   handler or done()); -EOPNOTSUPP (an exchange over QUIC - HTTP/3 or hq-interop: phase G was
;   written before M4, and its pools, timers and answers speak to a TCP connection's worker
;   through exchange.conn, which over QUIC is a qconn; refused with nothing touched since the
;   merge into M5's branch, 2026-12-12); -ECANCELED (the worker ended); -(HTTPASM_ERROR_RULE + a rule) (the
;   writer refused the request: nothing sent, the exchange unchanged); -ENOMEM.
;   (M5's client, C0: the framing and the serializing moved into up_prepare, unchanged, which
;   httpasm_upstream_post shares - so the request's copy and the block's sizes left this frame.)
; -----------------------------------------------------------------------------
SND_FRAME   equ 8       ; six pushes + 8: aligned for the calls
SND_CONTEXT equ SND_FRAME + 56      ; the 7th argument, past the pushes and the return address
global httpasm_exchange_send:function (httpasm_exchange_send.end - httpasm_exchange_send)
align 16
httpasm_exchange_send:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, SND_FRAME
    mov     rbx, rdi                        ; exchange
    mov     rbp, rsi                        ; upstream
    mov     r12, rdx                        ; request
    mov     r13, rcx                        ; body
    mov     r14, r8                         ; length
    mov     r15, r9                         ; done
    mov     eax, -EINVAL
    test    rbx, rbx
    jz      .out
    test    rbp, rbp
    jz      .out
    test    r12, r12
    jz      .out
    test    r15, r15
    jz      .out
    test    r14, r14
    jz      .body_known
    test    r13, r13
    jz      .out
.body_known:
    mov     eax, -EOPNOTSUPP_DRIVER
    cmp     dword [rbx + exchange.kind], EK_QUIC
    jae     .out                            ; over QUIC: .conn is a qconn, not served (above)
    mov     eax, -EINVAL
    mov     ecx, [rbx + exchange.state]
    cmp     ecx, X_IN_HANDLER
    je      .answerable
    cmp     ecx, X_CALLBACK
    jne     .out
.answerable:
    mov     rcx, [rbx + exchange.conn]
    mov     rcx, [rcx + conn.worker]
    mov     eax, -ECANCELED
    cmp     dword [rcx + worker.up_closed], 0
    jne     .out

    ; Its record: the request framed and serialized once (up_prepare - httpasm_upstream_post's
    ; too, so a posted request leaves with the octets an exchange's would).
    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    xor     ecx, ecx                        ; the body copied: the caller's may go on return
    mov     r8d, HTTPASM_REQUEST_CLOSE      ; (C2) no expectation: an exchange's body is whole in hand
    mov     r9, [rbp + upstream.forward]    ; (C5)
    call    up_prepare
    test    rax, rax
    js      .out                            ; -(HTTPASM_ERROR_RULE + a rule), nothing sent, or -ENOMEM: eax holds it
    mov     r12, rax                        ; the record (the caller's request is not used again)
    mov     [r12 + usend.exchange], rbx
    mov     [r12 + usend.done], r15
    mov     rax, [rsp + SND_CONTEXT]
    mov     [r12 + usend.context], rax
    mov     rcx, [rbx + exchange.conn]
    mov     r13, [rcx + conn.worker]
    mov     rax, [r13 + worker.now_ms]
    mov     [r12 + usend.started], rax

    ; The worker's pool for this upstream.
    mov     rdi, r13
    mov     rsi, rbp
    call    ha_pool_find
    test    rax, rax
    jz      .no_memory_send
    mov     rbp, rax

    ; From here the exchange is the worker's to answer, in done(). up_dispatch may already find
    ; a failure; under in_send it waits for the turn's end (up_deliver).
    mov     dword [rbx + exchange.state], X_UPSTREAM
    inc     dword [r13 + worker.in_send]
    mov     rdi, rbp
    mov     rsi, r12
    call    up_dispatch
    dec     dword [r13 + worker.in_send]
    xor     eax, eax
    jmp     .out

.no_memory_send:
    HA_FREE_OCTETS r12                      ; the block, then the record: nothing was sent
    mov     rdi, r12
    call    free wrt ..plt
    mov     eax, -ENOMEM
.out:
    add     rsp, SND_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; up_prepare: a request's record, framed and serialized once - the part httpasm_exchange_send and
;   (M5's client, C0) httpasm_upstream_post share, so a posted request leaves with exactly the
;   octets an exchange's would. The request is framed as httpasm_client_send frames it
;   (Content-Length from length, or 0 for POST, PUT and PATCH, and where the caller's flags say
;   HTTPASM_REQUEST_CONTENT_LENGTH; of the caller's flags only those r8d
;   names kept) and written with its body into one block, so the caller's request and body
;   may go once this returns, and a retry on another connection sends the very same octets.
;   (C2: Expect: 100-continue) A post keeps HTTPASM_REQUEST_EXPECT_CONTINUE: when the writer wrote
;   the expectation - content follows: chunked, or a Content-Length above 0 - the record's .hold is
;   the head's octets, all that may leave before the server's word (up_write); else 0. An exchange
;   keeps no expectation: its body is whole in hand, and holding it would only cost a round trip.
;   (C1's write side) A borrowed body (ecx = 1: httpasm_upstream_post_borrowed) is not copied: the
;   block holds the head alone, and the record names the caller's body, which the caller keeps
;   unchanged until done() - up_write sends the two pieces with one sendmsg.
;   (C5) For an HTTP proxy that reads the requests the request-line names the whole URI (HTTPASM_REQUEST_ABSOLUTE), and the proxy's
;   own credentials join the head (ha_tunnel_line). UST_SECRET marks a record whose head holds any, a proxy's or the caller's own
;   (ha_request_secret), and no copy of that head is freed here as it is.
;   In: rdi = request, rsi = body (the caller checked it: not NULL when length is not 0),
;       rdx = length, ecx = 1 to borrow the body, 0 to copy it, (C2) 2 for an upload's head alone;
;       r8d = the caller's flags kept: HTTPASM_REQUEST_CLOSE (an exchange's), and
;       HTTPASM_REQUEST_EXPECT_CONTINUE and _CONTENT_LENGTH too (a post's: UP_POST_FLAGS; an upload's without the
;       second, whose length is an argument); (C5) r9 = upstream.forward.
;   Out: rax = the record - .bytes, .length, .head, .method, .close, .hold, .body and .body_length set; .next,
;   .error, .attempts, .upstream and .worker 0; .exchange, .done, .context and .started left for
;   the caller - or a negative rax: -(HTTPASM_ERROR_RULE + a rule) (the writer refused the request) or -ENOMEM,
;   with nothing left allocated. (rax is tested whole: every caller returns eax, which holds the
;   same error.)
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
PRE_REQUEST equ 0       ; httpasm_request: the caller's, with this client's framing
PRE_CAP     equ 96      ; the serialized block's capacity
PRE_BYTES   equ 104     ; the block
PRE_TOTAL   equ 112     ; its octets: head and body
PRE_KEEP    equ 120     ; (C2) the caller's flags kept (r8d at entry: the calls below clobber r8)
PRE_SECRET  equ 124     ; (C5) UST_SECRET, or 0
PRE_PROXY   equ 128     ; (C5) the HTTP proxy that reads it, or 0
PRE_FRAME   equ 136     ; four pushes + 136: aligned for the calls
; httpasm_request must fit the room for its copy (PRE_CAP): a larger one fails the assembly ("TIMES
; value -1 is negative"). An assembly-time check, not an %if: the coverage build preprocesses each
; source alone (tests/coverage/instrument.cs), where a struc's size is unknown. It emits nothing.
    times -(httpasm_request_size > PRE_CAP) nop
align 16
up_prepare:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, PRE_FRAME
    mov     r12, rdi                        ; request
    mov     r13, rsi                        ; body
    mov     r14, rdx                        ; length
    mov     ebx, ecx                        ; borrow (1), copy (0) or (C2) an upload's head alone (2): rbx is the
                                            ; record only at the end
    mov     [rsp + PRE_KEEP], r8            ; (and PRE_SECRET 0: the flags' upper half is)
    mov     [rsp + PRE_PROXY], r9

    ; The request with this client's framing (as httpasm_client_send frames it).
    lea     rdi, [rsp + PRE_REQUEST]
    mov     rsi, r12
    mov     ecx, httpasm_request_size
    rep     movsb
    ; (C1's write side) The body's room in the block, from here in r12 (the request was copied):
    ; all of it when copied, none when borrowed.
    mov     r12, r14
    test    ebx, ebx
    jz      .room
    xor     r12d, r12d
.room:
    mov     rdi, [rsp + PRE_REQUEST + httpasm_request.method]
    mov     esi, [rsp + PRE_REQUEST + httpasm_request.method_length]
    call    ha_method_lookup
    mov     [rsp + PRE_REQUEST + httpasm_request.method_id], ax
    mov     edx, [rsp + PRE_KEEP]           ; (eax: the method's id, compared below)
    and     [rsp + PRE_REQUEST + httpasm_request.flags], edx
    cmp     ebx, 2
    jne     .framing                        ; (C2) an upload: framed by its length, or chunked when unknown
    cmp     r14, HTTPASM_UPSTREAM_LENGTH_UNKNOWN
    jne     .with_length
    or      dword [rsp + PRE_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CHUNKED
    jmp     .framed
.framing:
    test    r14, r14
    jnz     .with_length
    test    dword [rsp + PRE_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    jnz     .with_length                    ; (M5's client, C5) content of no octets, or a method that the caller knows better
    cmp     eax, HTTPASM_METHOD_POST        ; methods that define content get Content-Length: 0
    je      .with_length                    ; (RFC9110-8.6-5#1); others send none (8.6-5#2)
    cmp     eax, HTTPASM_METHOD_PUT
    je      .with_length
    cmp     eax, HTTPASM_METHOD_PATCH
    jne     .framed
.with_length:
    or      dword [rsp + PRE_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CONTENT_LENGTH
    mov     [rsp + PRE_REQUEST + httpasm_request.content_length], r14
.framed:
    cmp     qword [rsp + PRE_PROXY], 0
    jne     .proxied
.addressed:
    lea     rdi, [rsp + PRE_REQUEST]        ; (C5) the caller's own credentials, wherever the request goes
    call    ha_request_secret
    or      [rsp + PRE_SECRET], eax

    ; Serialized once, head then body in one block (a borrowed body: the head alone). The head's
    ; size is not known before writing it: its room starts at HA_UP_HEAD_ROOM and doubles until it
    ; fits.
    lea     rax, [r12 + HA_UP_HEAD_ROOM]
    mov     [rsp + PRE_CAP], rax
.allocate:
    mov     rdi, [rsp + PRE_CAP]
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rsp + PRE_BYTES], rax
    mov     rdi, rax
    mov     rsi, [rsp + PRE_CAP]
    sub     rsi, r12                        ; the head's room: the rest is the body's
    lea     rdx, [rsp + PRE_REQUEST]
    call    httpasm_h1_write_request
    test    rax, rax
    jnz     .written
    mov     rdi, [rsp + PRE_BYTES]          ; too small: twice the head's room
    cmp     dword [rsp + PRE_SECRET], 0
    jne     .wipe_part
.part_wiped:
    call    free wrt ..plt
    mov     rax, [rsp + PRE_CAP]
    sub     rax, r12
    shl     rax, 1
    add     rax, r12
    mov     [rsp + PRE_CAP], rax
    jmp     .allocate
.written:
    js      .refused
    mov     rdi, [rsp + PRE_BYTES]
    add     rdi, rax
    cmp     qword [rsp + PRE_PROXY], 0
    jne     .credentials
.head_whole:
    mov     rsi, r13
    mov     rcx, r12
    rep     movsb                           ; the body after the head (nothing for none, or borrowed)
    add     rax, r12
    mov     [rsp + PRE_TOTAL], rax

    ; Its record.
    mov     edi, usend_size
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory_bytes
    mov     rbx, rax
    mov     rax, [rsp + PRE_BYTES]
    mov     [rbx + usend.bytes], rax
    mov     rax, [rsp + PRE_TOTAL]
    mov     [rbx + usend.length], rax
    sub     rax, r12                        ; (C5) less a copied body's octets
    mov     [rbx + usend.head], rax
    movzx   eax, word [rsp + PRE_REQUEST + httpasm_request.method_id]
    mov     [rbx + usend.method], eax
    xor     eax, eax
    test    dword [rsp + PRE_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_CLOSE
    setnz   al
    mov     [rbx + usend.close], eax
    ; (C2: Expect: 100-continue) A kept expectation the writer wrote - content follows: chunked, or a
    ; Content-Length above 0 (it drops the flag otherwise, RFC9110-10.1.1-11.1) - holds the body: only
    ; the head (the block's octets less a copied body's) may leave before the server's word.
    xor     ecx, ecx
    mov     eax, [rsp + PRE_REQUEST + httpasm_request.flags]
    test    eax, HTTPASM_REQUEST_EXPECT_CONTINUE
    jz      .held
    test    eax, HTTPASM_REQUEST_CHUNKED
    jnz     .holds
    test    eax, HTTPASM_REQUEST_CONTENT_LENGTH
    jz      .held
    cmp     qword [rsp + PRE_REQUEST + httpasm_request.content_length], 0
    je      .held
.holds:
    mov     rcx, [rsp + PRE_TOTAL]
    sub     rcx, r12                        ; the head's octets
.held:
    mov     [rbx + usend.hold], rcx
    xor     eax, eax
    mov     [rbx + usend.next], rax
    mov     [rbx + usend.error], rax        ; (and .attempts: its first try)
    mov     [rbx + usend.upstream], rax     ; (M5's client: a post's two fields, set by the post)
    mov     [rbx + usend.worker], rax
    ; (C1's write side) The borrowed body - the length less the room the block gave it: all of it
    ; when borrowed, nothing when copied, and then no pointer kept either.
    mov     rax, r14
    sub     rax, r12
    mov     [rbx + usend.body_length], rax
    mov     rcx, r13
    test    rax, rax
    cmovz   rcx, rax
    mov     [rbx + usend.body], rcx
    ; (M5's client, C2) Not streamed (httpasm_upstream_post_streamed sets its own), no stream yet.
    mov     eax, [rsp + PRE_SECRET]
    mov     [rbx + usend.stream], rax       ; (C5: a secret's mark, or 0; and .read_flags)
    xor     eax, eax
    mov     [rbx + usend.on_body], rax
    mov     [rbx + usend.stream_conn], rax
    mov     [rbx + usend.read_buffer], rax
    mov     [rbx + usend.read_capacity], rax
    mov     [rbx + usend.lent], rax
    mov     [rbx + usend.lent_capacity], rax
    mov     [rbx + usend.lent_filled], rax
    mov     [rbx + usend.drain_left], rax
    mov     [rbx + usend.drain_ms], rax     ; (and .unserved)
    ; (C2) No upload (httpasm_upstream_post_upload sets its own): stream_release reads .pieces_out for every stream.
    mov     [rbx + usend.on_sent], rax
    mov     [rbx + usend.upload_conn], rax
    mov     [rbx + usend.piece_first], rax
    mov     [rbx + usend.piece_last], rax
    mov     [rbx + usend.piece_sent], rax
    mov     [rbx + usend.pieces_out], rax
    mov     [rbx + usend.upload_left], rax
    ; (C3a) No HTTP/2 stream: every h2_* field 0 to the record's end (uh2.asm reads them as "none yet"; its
    ; uh2_release puts them back so before a retry). eax is 0 here: rep stosb writes it.
    lea     rdi, [rbx + usend.h2_next]
    mov     ecx, usend_size - usend.h2_next
    rep     stosb
    mov     rax, rbx
    jmp     .out

.proxied:
    ; (C5) To an HTTP proxy that reads it: the whole URI, and the proxy's credentials in a line of ours, whose room is behind the head
    ; with the body's (r12 counts it until .head_whole).
    or      dword [rsp + PRE_REQUEST + httpasm_request.flags], HTTPASM_REQUEST_ABSOLUTE
    mov     rdi, [rsp + PRE_PROXY]
    lea     rsi, [rsp + PRE_REQUEST]
    call    ha_tunnel_line                  ; rax = the line's octets, or 0: none of ours; edx = UST_SECRET or 0
    mov     [rsp + PRE_SECRET], edx
    mov     [rsp + PRE_TOTAL], rax          ; (the line's, until the total is known)
    add     r12, rax
    jmp     .addressed
.credentials:
    mov     rcx, [rsp + PRE_TOTAL]
    test    rcx, rcx
    jz      .head_whole
    sub     r12, rcx
    mov     rsi, [rsp + PRE_PROXY]
    call    ha_tunnel_line_put              ; rdi = the head's end now
    mov     rax, rdi
    sub     rax, [rsp + PRE_BYTES]          ; its octets
    jmp     .head_whole
.wipe_part:
    mov     rsi, [rsp + PRE_CAP]            ; part of a head with the caller's own credentials in it
    sub     rsi, r12                        ; (the head's room: a copied body's is behind it, not written yet)
    call    ha_up_wipe                      ; (rdi kept)
    jmp     .part_wiped
.refused:
    lea     rbx, [rax - HTTPASM_ERROR_RULE] ; the writer's -rule (rax, sign-extended), told apart from every errno: nothing sent
    jmp     .free_bytes
.no_memory_bytes:
    mov     rbx, -ENOMEM                    ; (all 64 bits: the callers test rax's sign)
.free_bytes:
    mov     rdi, [rsp + PRE_BYTES]
    cmp     dword [rsp + PRE_SECRET], 0
    je      .free_plain
    mov     rsi, [rsp + PRE_CAP]
    sub     rsi, r12                        ; (the head's room, as above: whole or in part, the head is within it)
    call    ha_up_wipe
.free_plain:
    call    free wrt ..plt
    mov     rax, rbx
    jmp     .out
.no_memory:
    mov     rax, -ENOMEM                    ; (all 64 bits: the callers test rax's sign)
.out:
    add     rsp, PRE_FRAME
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; int httpasm_upstream_post(httpasm_server *server, httpasm_upstream *upstream,
;                           const httpasm_request *request, const uint8_t *body, size_t length,
;                           httpasm_upstream_done done, void *context)
;   (M5's client, C0) Posts a request to one of a server's workers from any thread (httpasm.h) -
;   usually a server that never listens (HTTPASM_SERVER_NO_LISTEN), whose workers exist for this.
;   The request is framed and serialized here exactly as httpasm_exchange_send frames it
;   (up_prepare), so the caller's request and body may go when this returns. The record names its
;   worker - (C5) one where a connection to this upstream idles (idle.asm), or the next in turn
;   (server.post_next: every poster's lock xadd, so requests spread over
;   the workers, each keeping its own connections), or (C3c) under HTTPASM_UPSTREAM_ONE_WORKER the
;   upstream's own (upstream.turn, taken at create: every post of it on one worker) - and carries the
;   post's own reference to the
;   upstream (ha_up_retain), released once that worker's pool holds one (ha_up_posted): a caller
;   may release the upstream at once. It is pushed onto the worker's lock-free stack
;   (worker.up_posted) and the worker rung only when it sleeps (ha_notify_worker: the posted
;   answers' protocol, so a busy worker makes no system call per post). The worker sends it over
;   its own pool and calls done(context, NULL, the answer or NULL, the error) on itself - never
;   before this returns, never on the caller's thread.
;   Nothing posted is lost: a stack holds HA_POSTS_CLOSED whenever no thread of its worker takes it
;   (before a start opens it; from the worker's end, closed by the same xchg that takes what is
;   left), and the push's lock cmpxchg compares against what it read - so a post either lands while
;   the worker can still take it (its done() then runs, with -ECANCELED if a stop came first) or
;   finds the stack closed and is refused here, done() never called. The started check before the
;   work is only the fast refusal: a post can race past it. A stop under way is not checked: its
;   worker takes the post and ends it with -ECANCELED (ha_up_posted) - or, once ended, refuses it -
;   so every outcome of a post racing a stop is one of the two the stack decides.
;   In: rdi = server, rsi = upstream, rdx = request, rcx = body, r8 = length, r9 = done,
;       [rsp + 8] = context.
;   Out: eax = 0; -EINVAL (a NULL argument, or a body pointer missing for a length); -ECANCELED
;   (the server is not running - never started, or stopped - or the worker in turn has ended:
;   nothing posted); -(HTTPASM_ERROR_RULE + a rule) (the writer refused the request: nothing posted); -ENOMEM.
;   Footgun: the server must outlive the call - httpasm_server_destroy frees the workers this
;   reads and pushes onto (httpasm.h: stop, let every poster return, then destroy).
; -----------------------------------------------------------------------------
UP_POST_FLAGS equ HTTPASM_REQUEST_CLOSE | HTTPASM_REQUEST_EXPECT_CONTINUE | HTTPASM_REQUEST_CONTENT_LENGTH  ; a post's own flags that up_prepare keeps
PST_FRAME   equ 8       ; six pushes + 8: aligned for the calls
PST_MODE    equ 0       ; (C1's write side) the frame's one slot: 1 the body borrowed, 0 copied
PST_CONTEXT equ PST_FRAME + 56      ; the 7th argument, past the pushes and the return address

; -----------------------------------------------------------------------------
; int httpasm_upstream_post_borrowed(httpasm_server *server, httpasm_upstream *upstream,
;                                    const httpasm_request *request, const uint8_t *body,
;                                    size_t length, httpasm_upstream_done done, void *context)
;   (M5's client, C1's write side; the owner's pick of 2026-12-14, "A post of its own") httpasm_upstream_post
;   with the body lent rather than copied: the worker sends it from the caller's memory (up_write: one
;   sendmsg of the head's block and the body), so the caller must keep it allocated and unchanged until
;   done() - every attempt, a retry on another connection included, sends it again from there. The
;   request itself may still go on return (its head is serialized here). Same arguments, results and
;   refusals as httpasm_upstream_post, whose code this enters with eax = 1. Measured (C1's write side,
;   worker1): a lent 1 MiB upload cost half a copied one's CPU, level with .NET's own handler.
;   Footgun: a body changed or freed before done() is sent changed, or read after its free.
; -----------------------------------------------------------------------------
global httpasm_upstream_post_borrowed:function (httpasm_upstream_post_borrowed.end - httpasm_upstream_post_borrowed)
align 16
httpasm_upstream_post_borrowed:
    mov     eax, 1                          ; the body lent until done()
    jmp     httpasm_upstream_post.entry
.end:

global httpasm_upstream_post:function (httpasm_upstream_post.end - httpasm_upstream_post)
align 16
httpasm_upstream_post:
    xor     eax, eax                        ; the body copied: the caller's may go on return
.entry:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PST_FRAME
    mov     [rsp + PST_MODE], eax
    mov     rbx, rdi                        ; server
    mov     rbp, rsi                        ; upstream
    mov     r12, rdx                        ; request
    mov     r13, rcx                        ; body
    mov     r14, r8                         ; length
    mov     r15, r9                         ; done
    mov     eax, -EINVAL
    test    rbx, rbx
    jz      .out
    test    rbp, rbp
    jz      .out
    test    r12, r12
    jz      .out
    test    r15, r15
    jz      .out
    test    r14, r14
    jz      .body_known
    test    r13, r13
    jz      .out
.body_known:
    UP_NAMED
    ; Not running - never started, or stopped -: refused before any work. Only the fast answer: a
    ; post racing a stop or a start passes it, and the worker's stack decides below.
    mov     eax, -ECANCELED
    cmp     dword [rbx + server.started], 0
    je      .out

    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    mov     ecx, [rsp + PST_MODE]           ; borrowed (httpasm_upstream_post_borrowed) or copied
    mov     r8d, UP_POST_FLAGS
    mov     r9, [rbp + upstream.forward]    ; (C5)
    call    up_prepare
    test    rax, rax
    js      .out                            ; -(HTTPASM_ERROR_RULE + a rule) or -ENOMEM: eax holds it
    UP_POSTED                               ; the record: r12
    mov     qword [r12 + usend.exchange], 0 ; posted: no exchange (up_deliver's sign)
    mov     [r12 + usend.done], r15
    mov     rax, [rsp + PST_CONTEXT]
    mov     [r12 + usend.context], rax
    mov     [r12 + usend.upstream], rbp
    mov     rdi, rbp
    call    ha_up_retain                    ; the post's reference, until the worker's pool has one

    ; The worker: the next in turn. The counter's low half is enough - its wrap only moves one
    ; post's turn - and a 32-bit division is the cheaper one. (C3c) Under HTTPASM_UPSTREAM_ONE_WORKER, the
    ; upstream's own turn instead: every post of it to one worker.
    UP_NAMED_WORKER
    mov     eax, [rbp + upstream.turn]
    test    dword [rbp + upstream.flags], HTTPASM_UPSTREAM_ONE_WORKER
    jnz     .turn
    mov     eax, 1
    lock xadd [rbx + server.post_next], eax
    call    ha_idle_claim                   ; (C5) from its turn on, the first where something idles
.turn:
    xor     edx, edx
    div     dword [rbx + server.worker_count]   ; edx = the turn among the workers (at least 1)
    imul    rdx, rdx, worker_size
    add     rdx, [rbx + server.workers]
.worker:
    mov     [r12 + usend.worker], rdx
    mov     r13, rdx

    ; Pushed: lock cmpxchg against the head this read, so a stack closed meanwhile is seen (its
    ; value is HA_POSTS_CLOSED, never a record) and the push - a full barrier - comes before
    ; ha_notify_worker's look at .sleeping (that protocol loses no wake: ha_notify_worker).
    mov     rax, [r13 + worker.up_posted]
.push:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [r12 + usend.next], rax
    lock cmpxchg [r13 + worker.up_posted], r12
    jne     .push                           ; another post came first: rax holds the new head
    mov     rdi, r13
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out

.closed:
    ; The worker's thread has ended, or a start has not opened its stack yet: nothing would take
    ; it. The post's reference goes, then the block and the record; the caller hears -ECANCELED.
    mov     rdi, rbp
    call    httpasm_upstream_destroy
    HA_FREE_OCTETS r12
    mov     rdi, r12
    call    free wrt ..plt
    mov     eax, -ECANCELED
.out:
    add     rsp, PST_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_cancel(httpasm_server *server, void *context)
;   (C1, the owner's pick of 2026-12-14: "Cancel in the worker, now") Ends a posted request early, from any
;   thread (httpasm.h). The caller does not know which worker took its request, so a record naming the
;   context - a usend whose done is 0, which no post ever has - is pushed onto every worker's posts'
;   stack, exactly as a post is pushed (the same lock cmpxchg, the same wake when the worker sleeps).
;   Each worker takes it in posting order, after every post pushed before it - the request's own among
;   them, since a caller cancels only after its post returned - and ends the request with that context
;   if it holds it (up_cancel): one worker does, the others find nothing. Every record is allocated
;   before any is pushed, so a lack of memory leaves no worker with half a cancel.
;   In: rdi = server, rsi = context.
;   Out: eax = 0 (pushed to every worker still taking posts; done() then hears -ECANCELED unless the
;   request ended first, its answer or failure delivered as it is); -EINVAL (a NULL argument);
;   -ECANCELED (the server is not running: a stop ends every request itself); -ENOMEM (nothing
;   pushed: the request goes on to its own end).
;   Footgun: the context is the key. A caller reuses one only once its request's done() ran and its
;   last cancel returned - a context reused sooner could end the request that has it next; two
;   requests in flight with one context are the caller's bug (the first found ends). The server must
;   outlive the call, as for a post (httpasm_server_destroy frees the workers this pushes onto).
; -----------------------------------------------------------------------------
global httpasm_upstream_cancel:function (httpasm_upstream_cancel.end - httpasm_upstream_cancel)
align 16
httpasm_upstream_cancel:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi                        ; server
    mov     r12, rsi                        ; context
    mov     eax, -EINVAL
    test    rbx, rbx
    jz      .out
    test    r12, r12
    jz      .out
    ; Not running - never started, or stopped -: nothing to cancel, the stop ends every request. A
    ; cancel racing a stop passes this check; each worker's stack then decides, as for a post.
    mov     eax, -ECANCELED
    cmp     dword [rbx + server.started], 0
    je      .out

    ; One record a worker, every one allocated first (chained by usend.next until pushed).
    xor     r13d, r13d                      ; the records
    xor     r14d, r14d                      ; how many
.allocate:
    cmp     r14d, [rbx + server.worker_count]
    jae     .push_all
    mov     edi, 1
    mov     esi, usend_size
    call    calloc wrt ..plt                ; zeroed: .done 0 marks a cancel; .bytes and .upstream 0
    test    rax, rax
    jz      .no_memory
    mov     [rax + usend.context], r12
    mov     [rax + usend.next], r13
    mov     r13, rax
    inc     r14d
    jmp     .allocate
.no_memory:
    test    r13, r13                        ; the records so far go back: none was pushed
    jz      .refused
    mov     rdi, r13
    mov     r13, [r13 + usend.next]
    call    free wrt ..plt
    jmp     .no_memory
.refused:
    mov     eax, -ENOMEM
    jmp     .out

.push_all:
    xor     r14d, r14d                      ; the worker's index
.worker:
    cmp     r14d, [rbx + server.worker_count]
    jae     .pushed
    mov     r15, r13                        ; this worker's record
    mov     r13, [r13 + usend.next]
    mov     eax, r14d
    imul    rax, rax, worker_size
    add     rax, [rbx + server.workers]
    mov     rdx, rax                        ; the worker
    ; Pushed as httpasm_upstream_post pushes (its comment says why nothing is lost): against the
    ; head this read, a closed stack seen.
    mov     rax, [rdx + worker.up_posted]
.push:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [r15 + usend.next], rax
    lock cmpxchg [rdx + worker.up_posted], r15
    jne     .push                           ; another post came first: rax holds the new head
    mov     rdi, rdx
    call    ha_notify_worker
    jmp     .next_worker
.closed:
    ; This worker takes no more posts - ended, or not yet opened by a start -: none of its requests
    ; is left to end.
    mov     rdi, r15
    call    free wrt ..plt
.next_worker:
    inc     r14d
    jmp     .worker
.pushed:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; =============================================================================
; (M5's client, C2: the owner's pick of 2026-12-17, "measure both") Streamed answers - httpasm.h's
; httpasm_upstream_post_streamed, httpasm_upstream_resume and httpasm_upstream_read. A streamed post is a post
; whose record names an on_body: the worker gives its head to done() - the httpasm_upstream_head - as soon as it
; is whole, with the record itself as the stream when a body is still on its way, then the body to on_body, pushed
; as it decodes it or pulled into the buffer of the read waiting (the worker's side: up_stream, below up_read).
; Resume and read come from other threads as records on the stream's worker's posts' stack - the stream's own
; record, pushed as a post is: one at a time (UST_QUEUED, set with lock bts), so it never needs memory.
; =============================================================================
PSS_FRAME   equ 8       ; six pushes + 8: aligned for the calls
PSS_HEAD    equ PSS_FRAME + 56      ; the 7th argument, past the pushes and the return address
PSS_BODY    equ PSS_FRAME + 64      ; the 8th
PSS_CONTEXT equ PSS_FRAME + 72      ; the 9th

; -----------------------------------------------------------------------------
; int httpasm_upstream_post_streamed(httpasm_server *server, httpasm_upstream *upstream,
;     const httpasm_request *request, const uint8_t *body, size_t length, uint32_t flags,
;     httpasm_upstream_head head, httpasm_upstream_body on_body, void *context)
;   httpasm_upstream_post with a streamed answer (httpasm.h): the record is httpasm_upstream_post's (up_prepare:
;   the body copied, or lent with HTTPASM_UPSTREAM_STREAM_LENT), its done() the head callback, its on_body the body's,
;   UST_PULL set for HTTPASM_UPSTREAM_STREAM_PULL; then pushed to the worker in turn exactly as
;   httpasm_upstream_post pushes (its comment says why nothing is lost). The push is written out again here rather
;   than shared, so httpasm_upstream_post's frame and arguments stay as they are.
;   In: rdi = server, rsi = upstream, rdx = request, rcx = body, r8 = length, r9d = flags, [rsp + 8] = head,
;       [rsp + 16] = on_body, [rsp + 24] = context.
;   Out: eax as httpasm_upstream_post's; -EINVAL also for a NULL head or on_body, or a flag not known.
; -----------------------------------------------------------------------------
global httpasm_upstream_post_streamed:function (httpasm_upstream_post_streamed.end - httpasm_upstream_post_streamed)
align 16
httpasm_upstream_post_streamed:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PSS_FRAME
    mov     rbx, rdi                        ; server
    mov     rbp, rsi                        ; upstream
    mov     r12, rdx                        ; request
    mov     r13, rcx                        ; body
    mov     r14, r8                         ; length
    mov     r15d, r9d                       ; flags
    mov     eax, -EINVAL
    test    rbx, rbx
    jz      .out
    test    rbp, rbp
    jz      .out
    test    r12, r12
    jz      .out
    cmp     qword [rsp + PSS_HEAD], 0
    je      .out
    cmp     qword [rsp + PSS_BODY], 0
    je      .out
    test    r15d, ~(HTTPASM_UPSTREAM_STREAM_PULL | HTTPASM_UPSTREAM_STREAM_LENT)
    jnz     .out
    test    r14, r14
    jz      .body_known
    test    r13, r13
    jz      .out
.body_known:
    UP_NAMED
    mov     eax, -ECANCELED
    cmp     dword [rbx + server.started], 0
    je      .out                            ; (the fast refusal, as httpasm_upstream_post's)

    mov     rdi, r12
    mov     rsi, r13
    mov     rdx, r14
    mov     ecx, r15d
    shr     ecx, 1
    and     ecx, 1                          ; up_prepare's mode: 1 lent (HTTPASM_UPSTREAM_STREAM_LENT), 0 copied
    mov     r8d, UP_POST_FLAGS
    mov     r9, [rbp + upstream.forward]    ; (C5)
    call    up_prepare
    test    rax, rax
    js      .out                            ; -(HTTPASM_ERROR_RULE + a rule) or -ENOMEM: eax holds it
    UP_POSTED                               ; the record: r12
    mov     qword [r12 + usend.exchange], 0 ; posted: no exchange
    mov     rax, [rsp + PSS_HEAD]
    mov     [r12 + usend.done], rax         ; the head callback, in done()'s place: before the head it is done()
    mov     rax, [rsp + PSS_BODY]
    mov     [r12 + usend.on_body], rax
    mov     rax, [rsp + PSS_CONTEXT]
    mov     [r12 + usend.context], rax
    xor     eax, eax                        ; pushed
    test    r15d, HTTPASM_UPSTREAM_STREAM_PULL
    jz      .mode_set
    mov     eax, UST_PULL
.mode_set:
    or      [r12 + usend.stream], eax       ; (no other thread knows the record yet: a plain store; C5: beside a secret's mark)
    mov     [r12 + usend.upstream], rbp
    mov     rdi, rbp
    call    ha_up_retain                    ; the post's reference, until the worker's pool has one

    ; The worker in turn, then the push: httpasm_upstream_post's, step for step - (C3c) the upstream's own turn
    ; under HTTPASM_UPSTREAM_ONE_WORKER.
    UP_NAMED_WORKER
    mov     eax, [rbp + upstream.turn]
    test    dword [rbp + upstream.flags], HTTPASM_UPSTREAM_ONE_WORKER
    jnz     .turn
    mov     eax, 1
    lock xadd [rbx + server.post_next], eax
    call    ha_idle_claim                   ; (C5) from its turn on, the first where something idles
.turn:
    xor     edx, edx
    div     dword [rbx + server.worker_count]
    imul    rdx, rdx, worker_size
    add     rdx, [rbx + server.workers]
.worker:
    mov     [r12 + usend.worker], rdx
    mov     r13, rdx
    mov     rax, [r13 + worker.up_posted]
.push:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [r12 + usend.next], rax
    lock cmpxchg [r13 + worker.up_posted], r12
    jne     .push                           ; another post came first: rax holds the new head
    mov     rdi, r13
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out
.closed:
    mov     rdi, rbp
    call    httpasm_upstream_destroy
    HA_FREE_OCTETS r12
    mov     rdi, r12
    call    free wrt ..plt
    mov     eax, -ECANCELED
.out:
    add     rsp, PSS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_resume(httpasm_server *server, httpasm_upstream_stream *stream)
; int httpasm_upstream_read(httpasm_server *server, httpasm_upstream_stream *stream, uint8_t *buffer, size_t capacity,
;     uint32_t flags)
;   (C2) A pushed stream's resume after a pause, or a pulled stream's read (httpasm.h): the stream's record goes onto
;   its worker's posts' stack as a post goes - UST_QUEUED set first with lock bts, so a second resume or read while
;   the first is on its way is refused (-EBUSY) rather than pushing the record twice; a read's buffer and capacity are
;   written before the push (and a read's flags: HTTPASM_UPSTREAM_READ_FILL), whose lock cmpxchg is a full barrier:
;   the worker reads them after its xchg. The worker
;   takes the record in posting order (ha_up_posted: stream_control). Never a record of memory of its own: a read
;   costs no allocation.
;   The caller's line, which the library cannot hold for it (httpasm.h): no call after the stream's final status, and
;   none after the server's stop began - the record may be freed then. A stack found closed means the worker ended
;   (a stop): -ECANCELED.
;   In: rdi = server, rsi = stream, (read) rdx = buffer, rcx = capacity, r8d = flags. Out: eax = 0; -EINVAL (a NULL
;   argument, a capacity of 0, a read's flag not known, or the call another mode's - a resume of a pulled stream, a
;   read of a pushed one); -EBUSY; -ECANCELED.
; -----------------------------------------------------------------------------
global httpasm_upstream_resume:function (httpasm_upstream_resume.end - httpasm_upstream_resume)
align 16
httpasm_upstream_resume:
    xor     edx, edx                        ; no buffer
    mov     ecx, 1                          ; (a capacity the check below passes)
    xor     r8d, r8d                        ; a resume: the pushed mode
    xor     r9d, r9d                        ; no flags
    jmp     stream_queue
.end:

global httpasm_upstream_read:function (httpasm_upstream_read.end - httpasm_upstream_read)
align 16
httpasm_upstream_read:
    test    r8d, ~HTTPASM_UPSTREAM_READ_FILL
    jnz     .refused                        ; a flag not known
    mov     r9d, r8d                        ; the read's flags: its post's payload
    mov     r8d, UST_PULL                   ; a read: the pulled mode
    test    rdx, rdx
    jnz     stream_queue
.refused:
    mov     eax, -EINVAL                    ; no buffer to lend, or a flag not known
    ret
.end:

; stream_queue: resume's and read's work. In: rdi = server, rsi = stream, rdx = buffer (read), rcx = capacity,
;   r8d = the mode the call is for (0 pushed, UST_PULL pulled), r9d = a read's flags. Out: eax as above. Keeps rbx,
;   rbp, r12-r15.
align 16
stream_queue:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out
    test    rcx, rcx
    jz      .out                            ; a read of nothing
    mov     r10d, [rsi + usend.stream]
    and     r10d, UST_PULL
    cmp     r10d, r8d
    jne     .out                            ; the other mode's call
    lock bts dword [rsi + usend.stream], UST_QUEUED_BIT
    mov     eax, -EBUSY
    jc      .out                            ; one of them is on its way already
    mov     [rsi + usend.read_flags], r9d   ; every post's own - a resume's 0: never a drain's mark (stream_control)
    test    r8d, r8d
    jz      .push
    mov     [rsi + usend.read_buffer], rdx
    mov     [rsi + usend.read_capacity], rcx
.push:
    mov     rdx, [rsi + usend.worker]
    mov     rax, [rdx + worker.up_posted]
.again:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [rsi + usend.next], rax
    lock cmpxchg [rdx + worker.up_posted], rsi
    jne     .again                          ; another post came first: rax holds the new head
    push    rbx                             ; one push: aligned for the call
    mov     rdi, rdx
    call    ha_notify_worker
    pop     rbx
    xor     eax, eax
    ret
.closed:
    mov     eax, -ECANCELED                 ; the worker ended (a stop): the stream with it
.out:
    ret

; -----------------------------------------------------------------------------
; int httpasm_upstream_drain(httpasm_server *server, httpasm_upstream_stream *stream, size_t max, uint32_t timeout_ms)
;   (C2: the owner's pick of 2026-12-18, "Drain, then reuse") The caller gives the body up (httpasm.h). The stream's
;   record goes onto its worker's posts' stack as a read's does - UST_QUEUED set first with lock bts (-EBUSY when a
;   resume or read is on its way), then stream_queue's push - its payload the most it drops (.read_capacity), its
;   window (.drain_ms) and HA_READ_DRAIN in .read_flags, all written before the push's lock cmpxchg. The worker takes
;   it in posting order (stream_control: stream_drain). Either mode, pulled or pushed, and any max: the worker
;   decides.
;   In: rdi = server, rsi = stream, rdx = max, ecx = timeout_ms. Out: eax = 0; -EINVAL (a NULL argument); -EBUSY;
;   -ECANCELED (the worker ended).
; -----------------------------------------------------------------------------
global httpasm_upstream_drain:function (httpasm_upstream_drain.end - httpasm_upstream_drain)
align 16
httpasm_upstream_drain:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out
    lock bts dword [rsi + usend.stream], UST_QUEUED_BIT
    mov     eax, -EBUSY
    jc      .out                            ; a resume or read of it is on its way
    mov     qword [rsi + usend.read_buffer], 0
    mov     [rsi + usend.read_capacity], rdx    ; the most of the body it drops
    mov     [rsi + usend.drain_ms], ecx
    mov     dword [rsi + usend.read_flags], HA_READ_DRAIN
    jmp     stream_queue.push               ; (rdi: the server, unused past here) pushed as a read is
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; const httpasm_field *httpasm_upstream_trailers(const httpasm_upstream_stream *stream, uint32_t *count)
;   (M5's client, C5) The trailer fields behind a streamed body, for on_body's call with status 1 (httpasm.h). UST_FINAL, set on every way
;   to that call before it is made, tells it from the calls before: a chunked body's trailers may be parsed while octets of it
;   still wait for their reader (UST_WHOLE), and are not told sooner than its end.
;   HTTP/1.1: up_parse's records, in conn.fields behind the head's. Their text lies in the connection's input, which nothing moves any more
;   once the answer was found whole: no read is made of the socket, so nothing is compacted. A failed body has left its
;   connection (stream_finish: .stream_conn 0).
;   HTTP/2 and HTTP/3: the block the section was kept in (.h2_trailers), the stream's until uh2_release, which runs after that call - and
;   before a failure's.
;   In: rdi = stream, or NULL (none), rsi = count, or NULL. Out: rax = the records, or 0; *count = how many, or 0.
;   Clobbers rcx, rdx and the flags.
; -----------------------------------------------------------------------------
global httpasm_upstream_trailers:function (httpasm_upstream_trailers.end - httpasm_upstream_trailers)
align 16
httpasm_upstream_trailers:
    test    rdi, rdi
    jz      .none
    test    dword [rdi + usend.stream], UST_FINAL
    jz      .none                           ; not its end yet
    mov     rax, [rdi + usend.h2_trailers]
    mov     ecx, [rdi + usend.h2_trailer_count]
    mov     rdx, [rdi + usend.stream_conn]
    test    rdx, rdx
    jz      .counted                        ; a stream of HTTP/2's or HTTP/3's, or a failure
    mov     ecx, [rdx + UPX + upx.response + httpasm_client_response.trailer_count]
    mov     eax, [rdx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.field_count]
    shl     rax, 5                          ; httpasm_field_size: 32
    add     rax, [rdx + conn.fields]
.counted:
    test    ecx, ecx
    jnz     .told                           ; (HTTP/2 keeps a section of no fields too: none, like no section)
.none:
    xor     eax, eax
    xor     ecx, ecx
.told:
    test    rsi, rsi
    jz      .out
    mov     [rsi], ecx
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_post_upload(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
;     size_t length, uint32_t flags, httpasm_upstream_head head, httpasm_upstream_body on_body,
;     httpasm_upstream_sent on_sent, void *context, httpasm_upstream_stream **stream)
;   (C2: the owner's pick of 2026-12-18, "The rest of C2": streamed uploads) A post whose body follows it in pieces
;   (httpasm.h): the record is httpasm_upstream_post_streamed's, its head serialized alone (up_prepare's mode 2: framed
;   by length, or chunked for HTTPASM_UPSTREAM_LENGTH_UNKNOWN), UST_UPLOAD set (and UST_CHUNKED for an unknown length),
;   its on_sent kept and the length it holds to in usend.upload_left; *stream is the record, written before the push -
;   the handle httpasm_upstream_send takes, and the one head() names when the answer's body streams. Then the push, as
;   httpasm_upstream_post's.
;   In: rdi = server, rsi = upstream, rdx = request, rcx = length, r8d = flags, r9 = head, [rsp + 8] = on_body,
;       [rsp + 16] = on_sent, [rsp + 24] = context, [rsp + 32] = stream.
;   Out: eax as httpasm_upstream_post_streamed's; -EINVAL also for a NULL on_sent or stream, or a flag but
;   HTTPASM_UPSTREAM_STREAM_PULL. *stream is NULL unless eax is 0.
; -----------------------------------------------------------------------------
PUP_BODY    equ PSS_FRAME + 56      ; the 7th argument, past the pushes and the return address
PUP_SENT    equ PSS_FRAME + 64      ; the 8th
PUP_CONTEXT equ PSS_FRAME + 72      ; the 9th
PUP_STREAM  equ PSS_FRAME + 80      ; the 10th
global httpasm_upstream_post_upload:function (httpasm_upstream_post_upload.end - httpasm_upstream_post_upload)
align 16
httpasm_upstream_post_upload:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, PSS_FRAME
    mov     rbx, rdi                        ; server
    mov     rbp, rsi                        ; upstream
    mov     r12, rdx                        ; request
    mov     r14, rcx                        ; length
    mov     r15d, r8d                       ; flags
    mov     r13, r9                         ; head
    mov     eax, -EINVAL
    mov     rcx, [rsp + PUP_STREAM]
    test    rcx, rcx
    jz      .out                            ; nowhere to give the stream
    mov     qword [rcx], 0                  ; NULL unless the post goes
    test    rbx, rbx
    jz      .out
    test    rbp, rbp
    jz      .out
    test    r12, r12
    jz      .out
    test    r13, r13
    jz      .out
    cmp     qword [rsp + PUP_BODY], 0
    je      .out
    cmp     qword [rsp + PUP_SENT], 0
    je      .out
    test    r15d, ~HTTPASM_UPSTREAM_STREAM_PULL
    jnz     .out
    UP_NAMED
    mov     eax, -ECANCELED
    cmp     dword [rbx + server.started], 0
    je      .out                            ; (the fast refusal, as httpasm_upstream_post's)

    mov     rdi, r12
    xor     esi, esi                        ; no body now: it follows in pieces
    mov     rdx, r14
    mov     ecx, 2                          ; up_prepare's mode 2: the head alone, framed for the pieces
    mov     r8d, HTTPASM_REQUEST_CLOSE | HTTPASM_REQUEST_EXPECT_CONTINUE  ; (C2) a post's expectation kept
    mov     r9, [rbp + upstream.forward]    ; (C5)
    call    up_prepare
    test    rax, rax
    js      .out                            ; -(HTTPASM_ERROR_RULE + a rule) or -ENOMEM: eax holds it
    UP_POSTED                               ; the record: r12
    xor     eax, eax
    mov     [r12 + usend.exchange], rax     ; posted: no exchange
    mov     [r12 + usend.body], rax         ; (mode 2 counts the length as a lent body's: none is lent)
    mov     [r12 + usend.body_length], rax
    mov     [r12 + usend.done], r13         ; head() in done()'s place
    mov     rax, [rsp + PUP_BODY]
    mov     [r12 + usend.on_body], rax
    mov     rax, [rsp + PUP_SENT]
    mov     [r12 + usend.on_sent], rax
    mov     rax, [rsp + PUP_CONTEXT]
    mov     [r12 + usend.context], rax
    mov     [r12 + usend.upload_left], r14  ; (chunked: unread)
    mov     eax, UST_UPLOAD
    cmp     r14, HTTPASM_UPSTREAM_LENGTH_UNKNOWN
    jne     .framed
    or      eax, UST_CHUNKED
.framed:
    test    r15d, HTTPASM_UPSTREAM_STREAM_PULL
    jz      .mode_set
    or      eax, UST_PULL
.mode_set:
    or      [r12 + usend.stream], eax       ; (no other thread knows the record yet: a plain store; C5: beside a secret's mark)
    mov     [r12 + usend.upstream], rbp
    mov     rdi, rbp
    call    ha_up_retain                    ; the post's reference, until the worker's pool has one

    ; The worker in turn, then the push: httpasm_upstream_post's, step for step - (C3c) the upstream's own turn
    ; under HTTPASM_UPSTREAM_ONE_WORKER.
    UP_NAMED_WORKER
    mov     eax, [rbp + upstream.turn]
    test    dword [rbp + upstream.flags], HTTPASM_UPSTREAM_ONE_WORKER
    jnz     .turn
    mov     eax, 1
    lock xadd [rbx + server.post_next], eax
    call    ha_idle_claim                   ; (C5) from its turn on, the first where something idles
.turn:
    xor     edx, edx
    div     dword [rbx + server.worker_count]
    imul    rdx, rdx, worker_size
    add     rdx, [rbx + server.workers]
.worker:
    mov     [r12 + usend.worker], rdx
    mov     r13, rdx
    mov     rcx, [rsp + PUP_STREAM]
    mov     [rcx], r12                      ; the stream, before the push: sends may follow the moment it lands
    mov     rax, [r13 + worker.up_posted]
.push:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [r12 + usend.next], rax
    lock cmpxchg [r13 + worker.up_posted], r12
    jne     .push                           ; another post came first: rax holds the new head
    mov     rdi, r13
    call    ha_notify_worker
    xor     eax, eax
    jmp     .out
.closed:
    mov     rcx, [rsp + PUP_STREAM]
    mov     qword [rcx], 0                  ; refused: no stream
    mov     rdi, rbp
    call    httpasm_upstream_destroy
    HA_FREE_OCTETS r12
    mov     rdi, r12
    call    free wrt ..plt
    mov     eax, -ECANCELED
.out:
    add     rsp, PSS_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; int httpasm_upstream_send(httpasm_server *server, httpasm_upstream_stream *stream, httpasm_upstream_piece *piece)
;   (C2) An upload's next piece (httpasm.h), lent until on_sent: checked, its library words set (PIECE_UPLOAD, PIECE_MARK),
;   counted out (usend.pieces_out, lock inc before the push - the record waits for its answer before its free), then
;   pushed onto the upload's worker's posts' stack as a post is: a record of its own, taken in posting order
;   (ha_up_posted: piece_take). A stack found closed means the worker ended: past the upload's final status, the caller's
;   mistake - the record may be gone, so nothing of it is touched again.
;   In: rdi = server, rsi = stream, rdx = piece. Out: eax = 0; -EINVAL; -ECANCELED.
; -----------------------------------------------------------------------------
global httpasm_upstream_send:function (httpasm_upstream_send.end - httpasm_upstream_send)
align 16
httpasm_upstream_send:
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    test    rsi, rsi
    jz      .out
    test    rdx, rdx
    jz      .out
    test    dword [rsi + usend.stream], UST_UPLOAD
    jz      .out                            ; not an upload's stream
    test    dword [rdx + httpasm_upstream_piece.flags], ~HTTPASM_UPSTREAM_PIECE_LAST
    jnz     .out
    cmp     dword [rdx + httpasm_upstream_piece.reserved], 0
    jne     .out
    cmp     qword [rdx + httpasm_upstream_piece.length], 0
    je      .checked
    cmp     qword [rdx + httpasm_upstream_piece.octets], 0
    je      .out                            ; octets missing for a length
.checked:
    mov     [rdx + PIECE_UPLOAD], rsi
    mov     qword [rdx + PIECE_MARK], HA_POST_PIECE
    lock inc qword [rsi + usend.pieces_out]
    mov     rcx, [rsi + usend.worker]
    mov     rax, [rcx + worker.up_posted]
.again:
    cmp     rax, HA_POSTS_CLOSED
    je      .closed
    mov     [rdx + PIECE_NEXT], rax
    lock cmpxchg [rcx + worker.up_posted], rdx
    jne     .again                          ; another post came first: rax holds the new head
    push    rbx                             ; one push: aligned for the call
    mov     rdi, rcx
    call    ha_notify_worker
    pop     rbx
    xor     eax, eax
    ret
.closed:
    mov     eax, -ECANCELED                 ; the worker ended (a stop): past the upload's end
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_posted: (M5's client, C0) the requests other threads posted to this worker
;   (httpasm_upstream_post), taken whole with an xchg and started in posting order: each goes to the
;   worker's pool for its upstream (ha_pool_find), whose reference replaces the post's own, and is
;   placed as an exchange's request is (up_dispatch), its try_ms counted from now. A worker that is
;   stopping starts none: each ends with -ECANCELED (post_cancel) - a stop lets only requests
;   already on their way finish. (Its upstream side never ended here: ha_up_free, which ends it,
;   runs after the exit's last take, and closes the stack itself.) No memory for a pool: done()
;   hears -ENOMEM. done() may run in here, for a failure found at once - on this worker and after
;   the post returned, as always; it may post again (to this worker too: the turn's end takes it).
;   (C5) A request that names a pinned connection goes to that one, past up_dispatch (ha_pin_take).
;   (C1) A cancel's record (httpasm_upstream_cancel: done 0) comes in the same order: the request it
;   names, if this worker holds it, ends with -ECANCELED (up_cancel), and the record is freed.
;   In: rbx = worker (handle_completions' register). Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_up_posted:function hidden (ha_up_posted.end - ha_up_posted)
align 16
ha_up_posted:
    mov     rax, [rbx + worker.up_posted]
    cmp     rax, HA_POSTS_CLOSED
    jbe     .none                           ; 0: nothing posted (closed: never while the worker runs)
    push    r12
    push    r13
    push    r14                             ; three pushes: aligned for the calls
    xor     eax, eax
    xchg    rax, [rbx + worker.up_posted]   ; the whole stack at once, left open and empty
    ; (C3e) The batch's HTTP/2 connections settle once, at its end (.done: ha_uh2_settle_due): each request only joins
    ; its connection's queue here (ha_uh2_take), so the batch's HEADERS leave in one flush.
    mov     dword [rbx + worker.up_batching], 1
    ; Newest first: reversed into posting order.
    xor     r12d, r12d
.reverse:
    test    rax, rax
    jz      .each
    mov     rcx, [rax + usend.next]
    mov     [rax + usend.next], r12
    mov     r12, rax
    mov     rax, rcx
    jmp     .reverse
.each:
    test    r12, r12
    jz      .done
    mov     r13, r12
    mov     r12, [r13 + usend.next]
    mov     qword [r13 + usend.next], 0     ; (a waiting list chains it anew: up_dispatch)
    cmp     qword [r13 + usend.done], HA_POST_UNPIN
    jbe     .no_request                     ; (no done() is there) a cancel, an upload's piece or (C5) on_tunnel's answer, an unpin
    test    dword [r13 + usend.stream], UST_HEAD
    jnz     .stream_control                 ; (C2) a resume or read of a body on its way: served while stopping too
    cmp     dword [rbx + worker.stopping], 0
    jne     .cancel
    mov     rax, [rbx + worker.now_ms]
    mov     [r13 + usend.started], rax      ; its wait counts from here; try_ms from its first attempt (up_dispatch, uh2_start)
    mov     rdi, rbx
    mov     rsi, [r13 + usend.upstream]
    call    ha_pool_find
    mov     r14, rax                        ; the pool, or 0
    mov     rdi, [r13 + usend.upstream]
    mov     qword [r13 + usend.upstream], 0
    call    httpasm_upstream_destroy        ; the post's reference: the pool holds its own now
    test    r14, r14                        ; (no pool: the upstream may be gone with that release -
    jz      .no_memory                      ; the record no longer names it)
    inc     dword [rbx + worker.sched_count]    ; (C4g) up_schedule's
    mov     rdi, r14
    mov     rsi, r13
    call    ha_idle_posted                  ; (C5) (rdi and rsi kept)
    cmp     qword [r13 + usend.pin], 0
    jne     .named
    call    up_dispatch
    jmp     .each
.named:
    call    ha_pin_take                     ; (C5) the connection it names, or none
    jmp     .each
.no_memory:
    mov     rdi, r13
    mov     esi, -ENOMEM
    call    up_fail_request
    jmp     .each
.cancel:
    mov     rdi, r13
    call    post_cancel
    jmp     .each
.no_request:
    cmp     qword [r13 + usend.done], HA_POST_PIECE
    je      .piece                          ; (C2) an upload's piece: taken while stopping too
    jb      .cancel_record                  ; (C1) a cancel, not a request
    mov     rdi, rbx                        ; (C5) on_tunnel's answer: a dial on its way goes on while stopping too
    mov     rsi, r13
    cmp     qword [r13 + usend.done], HA_POST_UNPIN
    je      .unpin
    call    ha_tunnel_answered
    jmp     .each
.unpin:
    call    ha_pin_released                 ; (stopping, there is none left: ha_up_stop)
    jmp     .each
.cancel_record:
    ; Ended here even while stopping: a request still on its way finishes within the grace, and a
    ; cancel shortens that.
    mov     rdi, rbx
    mov     rsi, [r13 + usend.context]
    call    up_cancel
    mov     rdi, r13
    call    free wrt ..plt
    jmp     .each
.stream_control:
    mov     rdi, r13
    call    stream_control
    jmp     .each
.piece:
    mov     rdi, r13
    call    piece_take
    jmp     .each
.done:
    ; (C3e) The batch is over: requests from here on (a done() below that sends again) settle as they come, and the
    ; connections the batch filled send what they queued, each in one flush.
    mov     dword [rbx + worker.up_batching], 0
    cmp     qword [rbx + worker.uh2_due], 0
    je      .settled
    mov     rdi, rbx
    call    ha_uh2_settle_due
.settled:
    mov     rdi, rbx
    call    up_schedule                     ; (C4g) how the worker is scheduled from here on
    pop     r14
    pop     r13
    pop     r12
.none:
    ret
.end:

; =============================================================================
; How a client engine's worker is scheduled (M5's client, C3e and C4g)
;
; Woken under SCHED_OTHER, the policy every thread has, a worker preempts the thread that woke it, at once and on its CPU: a post's thread, which was about to post more.
; Under SCHED_BATCH it preempts nobody. It runs when the CPU is free, and finds the posts, and the answers that came meanwhile, as one batch: one
; turn, one send. But then nothing wakes it in time either where another thread keeps that CPU busy, not the network, not QUIC's timers: every
; wait is as long as that thread's slice, 3 ms or so. Measured on one CPU (2026-12-23, docs/DESIGN.md section 7, "C4g"), SCHED_OTHER and SCHED_BATCH, requests a second:
;                                                     a CPU of its own            one that another program keeps busy
;   HTTP/2, 128-octet answers, 32 at once             108,000   147,000           16,400   16,600 (at 1.4 times the CPU)
;   HTTP/2, one at a time                              20,600    17,600              510      262
;   HTTP/2, 1 MiB answers, 4 at once                      871       609              129       74
;   HTTP/3, 128-octet answers, 32 at once              76,000   124,000           17,700    1,800
;   HTTP/3, one at a time                              21,500    20,900              504       30
;   HTTP/3, 1 MiB answers, 4 at once                      537       508              195       39
; What SCHED_BATCH earns it earns by the request, so a worker takes it while it is given many of them, and only while it is woken in time, which it
; measures: now and then it bounds a wait to a millisecond and looks at the clock. A wait that lasted half as long again was
; another thread's, and SCHED_BATCH rests, a second at first and twice as long each time it goes wrong again.
; =============================================================================
HA_SCHED_LOOK_MS    equ 10      ; the requests are counted, and SCHED_BATCH's waits timed, once in this long
HA_SCHED_MANY       equ 64      ; requests in that time from which SCHED_BATCH is taken (6,400 a second)
HA_SCHED_WAIT_MS    equ 1       ; a timed wait's bound
HA_SCHED_SLEPT_US   equ 20      ; one that was shorter found something there already: it says nothing of how the worker is woken
HA_SCHED_LATE_US    equ 1500    ; one that lasted this long was not woken in time
HA_SCHED_REST_MOST  equ 64000   ; ms SCHED_BATCH rests at most (HA_SCHED_REST_MS, driver.inc: at first); two minutes of late wakes away, so no
                                ; test waits for it (mutation testing's US17 of C4g)

; -----------------------------------------------------------------------------
; up_schedule: a batch of posts ends (ha_up_posted). Once in HA_SCHED_LOOK_MS the requests taken since the last time decide: SCHED_BATCH
;   for HA_SCHED_MANY of them in that long, unless a late wake has it rest, else SCHED_OTHER. Asked for only when it changes: a system call. A
;   listening server's worker answers clients and keeps SCHED_OTHER whatever is posted to it.
;   In: rdi = the calling thread's worker. Clobbers rax, rcx, rdx, rsi, rdi, r11.
; -----------------------------------------------------------------------------
align 16
up_schedule:
    mov     rcx, [rdi + worker.now_ms]
    mov     rdx, rcx
    sub     rdx, [rdi + worker.sched_since]
    cmp     rdx, HA_SCHED_LOOK_MS
    jb      .kept
    mov     rax, [rdi + worker.server]
    test    dword [rax + server.flags], HTTPASM_SERVER_NO_LISTEN
    jz      .kept
    ; As many in proportion: a worker that was idle has long been counting.
    imul    rdx, rdx, HA_SCHED_MANY
    imul    eax, [rdi + worker.sched_count], HA_SCHED_LOOK_MS
    mov     [rdi + worker.sched_since], rcx
    mov     dword [rdi + worker.sched_count], 0
    cmp     rax, rdx
    jae     .many
    cmp     dword [rdi + worker.policy], SCHED_OTHER
    je      .kept
    mov     esi, SCHED_OTHER
    jmp     up_policy
.many:
    cmp     dword [rdi + worker.policy], SCHED_BATCH
    je      .kept
    cmp     rcx, [rdi + worker.sched_at]
    jb      .kept                           ; it rests
    mov     esi, SCHED_BATCH                ; (.sched_at has passed: the first wait under it is timed)
    jmp     up_policy
.kept:
    ret

; -----------------------------------------------------------------------------
; up_policy: the calling worker under a policy from here on. A refusal (a filter, a kernel without it) changes nothing else: the answer is not
;   read, and the policy not asked for again until it changes.
;   In: rdi = the worker, esi = SCHED_OTHER or SCHED_BATCH. Clobbers rax, rcx, rdx, rdi, r11.
; -----------------------------------------------------------------------------
align 16
up_policy:
    mov     [rdi + worker.policy], esi
    push    0                               ; struct sched_param: priority 0, the only one either policy takes
    xor     edi, edi                        ; this thread
    mov     rdx, rsp
    mov     eax, SYS_sched_setscheduler
    syscall
    pop     rax
    ret

; -----------------------------------------------------------------------------
; ha_up_look: a worker under SCHED_BATCH is about to wait (worker_main). Its first wait, then one every HA_SCHED_LOOK_MS, is timed: bounded to
;   HA_SCHED_WAIT_MS, its start noted for ha_up_awake. A wait that is as short by itself is no look: a poll made one would sleep that
;   millisecond with work due (once in ten, too little for a test to see: mutation testing's US11 of C4g). A worker with nothing to do is not kept
;   awake by it: the wait after a timed one is as long as it would have been, and only something that happened ends it.
;   In: rdi = worker, rsi = the wait (ms; -1: no end; 0: a poll); called with rsp 16-aligned. Out: rax = the wait. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_up_look:function hidden (ha_up_look.end - ha_up_look)
align 16
ha_up_look:
    mov     rax, [rdi + worker.now_ms]
    cmp     rax, [rdi + worker.sched_at]
    jb      .as_it_is
    cmp     rsi, HA_SCHED_WAIT_MS
    jbe     .as_it_is                       ; (unsigned: no end is the longest)
    push    rdi                             ; one push: aligned for the call
    call    ha_up_clock
    pop     rdi
    mov     [rdi + worker.sched_from], rax
    mov     eax, HA_SCHED_WAIT_MS
    ret
.as_it_is:
    mov     rax, rsi
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_awake: a timed wait is over, whatever ended it (worker_main, both backends). One that never slept leaves the next to be timed (taken for
;   one in time it would put the next look off by HA_SCHED_LOOK_MS, no more: mutation testing's US14 of C4g). Woken in
;   time, the next look comes HA_SCHED_LOOK_MS from now, and a rest halves, to its least, so that one bad moment is forgotten. Late,
;   SCHED_OTHER from here on, and SCHED_BATCH rests: twice as long as the time before, HA_SCHED_REST_MOST at most.
;   In: rdi = worker (worker.sched_from set, worker.now_ms fresh); called with rsp 16-aligned. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_up_awake:function hidden (ha_up_awake.end - ha_up_awake)
align 16
ha_up_awake:
    push    rdi                             ; one push: aligned for the call
    call    ha_up_clock
    pop     rdi
    sub     rax, [rdi + worker.sched_from]
    mov     qword [rdi + worker.sched_from], 0
    cmp     rax, HA_SCHED_SLEPT_US
    jb      .nothing
    mov     rdx, [rdi + worker.now_ms]
    mov     ecx, [rdi + worker.sched_rest]
    cmp     rax, HA_SCHED_LATE_US
    jae     .late
    add     rdx, HA_SCHED_LOOK_MS
    mov     [rdi + worker.sched_at], rdx
    shr     ecx, 1
    mov     eax, HA_SCHED_REST_MS
    cmp     ecx, eax
    cmovb   ecx, eax
    mov     [rdi + worker.sched_rest], ecx
.nothing:
    ret
.late:
    add     rdx, rcx
    mov     [rdi + worker.sched_at], rdx
    add     ecx, ecx
    mov     eax, HA_SCHED_REST_MOST
    cmp     ecx, eax
    cmova   ecx, eax
    mov     [rdi + worker.sched_rest], ecx
    mov     esi, SCHED_OTHER
    jmp     up_policy                       ; (a tail call)
.end:

; -----------------------------------------------------------------------------
; ha_up_clock: CLOCK_MONOTONIC in microseconds (the vDSO's, no system call), for a wait or a round trip too short for the worker's
;   coarse clock: a timed wait's (above), (C4h) an HTTP/2 connection's (uh2.asm). Called with rsp 16-aligned. Out: rax. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
global ha_up_clock:function hidden (ha_up_clock.end - ha_up_clock)
align 16
ha_up_clock:
    sub     rsp, 24                         ; a timespec; aligned for the call
    mov     edi, CLOCK_MONOTONIC
    mov     rsi, rsp
    call    clock_gettime wrt ..plt
    mov     rax, [rsp + 8]                  ; nanoseconds
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    imul    rcx, [rsp], 1000000
    add     rax, rcx
    add     rsp, 24
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_cancel_posts: (M5's client, C0) closes a worker's posts' stack - HA_POSTS_CLOSED, so a later
;   post is refused - with the same xchg that takes what is on it, then ends each taken request
;   with -ECANCELED, in posting order (post_cancel). For a worker whose thread is ending (ha_up_free),
;   or never came (httpasm_server_start's failed pthread_create: there done() runs on the starting
;   thread, and only for a post held up across an earlier run's stop and this start). A stack that
;   is closed already gives nothing.
;   In: rdi = worker. Keeps rbx, rbp, r12-r15. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_up_cancel_posts:function hidden (ha_up_cancel_posts.end - ha_up_cancel_posts)
align 16
ha_up_cancel_posts:
    push    r12                             ; one push: aligned for the calls
    mov     eax, HA_POSTS_CLOSED
    xchg    rax, [rdi + worker.up_posted]
    cmp     rax, HA_POSTS_CLOSED
    jbe     .out                            ; empty, or closed before
    xor     r12d, r12d                      ; newest first: reversed into posting order
.reverse:
    test    rax, rax
    jz      .each
    mov     rcx, [rax + usend.next]
    mov     [rax + usend.next], r12
    mov     r12, rax
    mov     rax, rcx
    jmp     .reverse
.each:
    test    r12, r12
    jz      .out
    mov     rdi, r12
    mov     r12, [r12 + usend.next]
    call    post_cancel
    jmp     .each
.out:
    pop     r12
    ret
.end:

; -----------------------------------------------------------------------------
; post_cancel: (M5's client, C0) a posted request that will not be sent - its worker is stopping or
;   ended, or a start failed before its thread -: the post's reference to the upstream goes (when it
;   still holds one), done() hears -ECANCELED with no exchange and no answer, and the block and the
;   record are freed. Never inside a send (worker.in_send is 0 wherever it runs), so done() is called
;   directly, not queued as up_deliver would. (C1) A cancel's record (done 0: httpasm_upstream_cancel)
;   has no done() and no upstream: it is only freed - the worker ending takes its requests with it.
;   In: rdi = usend. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
post_cancel:
    cmp     qword [rdi + usend.done], 0
    je      .record
    cmp     qword [rdi + usend.done], HA_POST_UNPIN
    je      .record                         ; (C5) an unpin: its connection closed with the worker
    cmp     qword [rdi + usend.done], HA_POST_PIECE
    je      .piece                          ; (C2) an upload's piece
    cmp     qword [rdi + usend.done], HA_POST_TUNNEL
    je      ha_tunnel_answer_free           ; (C5: a tail call) on_tunnel's answer: its dial ended with the worker
    test    dword [rdi + usend.stream], UST_HEAD
    jnz     .stream                         ; (C2) a stream's resume or read: no new request
    test    dword [rdi + usend.stream], UST_UPLOAD
    jnz     .upload                         ; (C2) an upload never taken
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     rdi, [rbx + usend.upstream]
    call    httpasm_upstream_destroy        ; (0, the reference already given up: nothing)
    mov     rdi, [rbx + usend.context]
    xor     esi, esi                        ; no exchange
    xor     edx, edx                        ; no answer
    mov     ecx, -ECANCELED
    call    [rbx + usend.done]
    HA_FREE_OCTETS rbx
    mov     rdi, rbx
    pop     rbx
    jmp     free wrt ..plt                  ; (a tail call: the record last)
.record:
    jmp     free wrt ..plt                  ; (rdi: the cancel's record, or an unpin's)
.stream:
    ; (C2) Left on the stack by the worker's end, which gave its stream the final status (ha_up_free): unqueued,
    ; it is freed now (stream_release frees a final record that is not queued).
    lock and dword [rdi + usend.stream], ~UST_QUEUED
    jmp     stream_release
.piece:
    ; (C2) An upload's piece never taken: back to its caller, -ECANCELED; the last one back frees an ended upload.
    mov     rsi, rdi
    mov     rdi, [rsi + PIECE_UPLOAD]
    mov     edx, -ECANCELED
    jmp     piece_answer                    ; (a tail call)
.upload:
    ; (C2) An upload never taken: the post's reference to the upstream goes, then upload_fail - head() hears
    ; -ECANCELED, and the record waits for its pieces, behind it on the stack (each one's answer here frees it last).
    push    rbx                             ; one push: aligned for the call
    mov     rbx, rdi
    mov     rdi, [rbx + usend.upstream]
    mov     qword [rbx + usend.upstream], 0
    call    httpasm_upstream_destroy
    mov     rdi, rbx
    mov     esi, -ECANCELED
    pop     rbx
    jmp     upload_fail                     ; (a tail call)

; -----------------------------------------------------------------------------
; up_cancel: (C1) ends the posted request whose done() would get this context, if this worker holds
;   it - httpasm_upstream_cancel's record, taken in posting order (ha_up_posted). A posted request is
;   in one of two places here: its pool's wait for a connection (upool.waiting), or on a connection
;   (upx.send) - dialing, sending, or awaiting or reading its answer - and every open upstream
;   connection is on the worker's timer heap. Waiting, it leaves the wait (with no request left, the
;   pool's tick goes too: pool_kick clears it only when it finds requests, and a stale one would wake
;   the loop at once, forever). On a connection, the connection closes and the request fails with
;   -ECANCELED, never sent again and no member rested (up_fail, UF_NONE) - the upstream sees it cut
;   short, as an aborted .NET request shows it - and the pool is kicked, so a request waiting for
;   room takes the closed one's place. (C3a) On an HTTP/2 connection - waiting for a stream, or one -
;   only the request ends: its stream is reset (RST_STREAM CANCEL), the connection and its other
;   streams go on (ha_uh2_cancel). (C4h) In neither: a streamed answer whose end came before its reader took
;   what it holds waits on the worker's list, and ends there (ha_uh2_cancel_detached). Every way done(), or on_body,
;   hears -ECANCELED, here and now (no send is
;   under way: worker.in_send is 0), after which a lent body is the caller's again. A request this
;   worker does not hold - answered already, another worker's, or a server exchange's (usend.exchange
;   set: only posts are cancelled) - is left as it is.
;   In: rdi = worker, rsi = context. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
up_cancel:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi                        ; worker
    mov     r12, rsi                        ; context

    ; Waiting: the list of each pool that is due - where a request waits, the pool is (up_dispatch) -, the previous record kept for the unlink. (From 696e3cc6 to
    ; 2026-12-26 the walk began at the first pool that is due and went on along all that there are: whoever waited in one that was made after that one was not found.)
    mov     r13, [rbx + worker.pools_due]
.pool:
    test    r13, r13
    jz      .connections
    xor     r14d, r14d                      ; the previous (0: the list's head)
    mov     r15, [r13 + upool.waiting]
.waiting:
    test    r15, r15
    jz      .next_pool
    cmp     qword [r15 + usend.exchange], 0
    jne     .next_waiting                   ; an exchange's request: not a post's
    cmp     [r15 + usend.context], r12
    je      .unlink
.next_waiting:
    mov     r14, r15
    mov     r15, [r15 + usend.next]
    jmp     .waiting
.unlink:
    mov     rax, [r15 + usend.next]
    test    r14, r14
    jz      .unlink_head
    mov     [r14 + usend.next], rax
    jmp     .unlinked
.unlink_head:
    mov     [r13 + upool.waiting], rax
.unlinked:
    cmp     [r13 + upool.waiting_tail], r15
    jne     .tail_kept
    mov     [r13 + upool.waiting_tail], r14 ; the previous is the tail now (0: none waits)
.tail_kept:
    cmp     qword [r13 + upool.waiting], 0
    jne     .end_waiting
    mov     qword [r13 + upool.retry_at], 0 ; none waits: no tick
.end_waiting:
    mov     rdi, r15
    mov     esi, -ECANCELED
    call    up_fail_request
    jmp     .out
.next_pool:
    mov     r13, [r13 + upool.next_due]
    jmp     .pool

    ; On a connection: every open one is on the timer heap. (C2) A stream's too: its connection closes and
    ; on_body hears -ECANCELED at once (up_fail_request: stream_finish), paused or between reads as well.
.connections:
    xor     r13d, r13d                      ; the heap's index
.connection:
    cmp     r13, [rbx + worker.uheap_count]
    jae     .detached
    mov     rax, [rbx + worker.uheap]
    mov     rdi, [rax + r13 * 8]
    cmp     qword [rdi + UPX + upx.h2], 0
    jne     .h2_connection                  ; (C3a) an HTTP/2 connection: its requests are its streams
    mov     rcx, [rdi + UPX + upx.send]
    test    rcx, rcx
    jz      .next_connection                ; idle
    cmp     qword [rcx + usend.exchange], 0
    jne     .next_connection                ; an exchange's request
    cmp     [rcx + usend.context], r12
    je      .end_connection
.next_connection:
    inc     r13
    jmp     .connection
.h2_connection:
    ; (C3a) Among its streams and its queue: found, the request ends there alone - RST_STREAM(CANCEL) for a stream
    ; open, the others' untouched - and done() hears -ECANCELED (ha_uh2_cancel). The connection may close in it (a
    ; send that failed), leaving the heap: nothing after reads the heap again.
    mov     rsi, r12
    call    ha_uh2_cancel                   ; eax = 1: it held the request
    test    eax, eax
    jnz     .out
    jmp     .next_connection
.end_connection:
    mov     esi, -ECANCELED
    mov     edx, UF_NONE
    call    up_fail                         ; closed (off the heap), done() hears -ECANCELED
    jmp     .out
.detached:
    mov     rdi, rbx
    mov     rsi, r12
    call    ha_uh2_cancel_detached
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; up_dispatch: places a request. The policy picks the member first (member_pick: not resting,
; with an idle connection or room for one more); then that member's newest idle connection takes
; it, after the blocking client's idle check, or a new connection is dialled. (C3a) An H2C member's
; request goes to the member's HTTP/2 connection on this worker instead, as a stream (ha_uh2_take).
; With no member able to take it, it waits - for a connection to free, or the next tick - until its
; window closes (try_ms while every member rests, response_ms while every live one is full), then
; fails. (C3a: ha_up_dispatch to uh2.asm, which sends again the requests a connection lost.)
;   In: rdi = pool, rsi = usend (not on any list). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_up_dispatch:function hidden
align 16
ha_up_dispatch:
up_dispatch:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; a peek's octet; when its wait began, 8 above it
    mov     rbx, rdi                        ; pool
    mov     r12, rsi                        ; usend
    mov     r14, [rbx + upool.worker]
    mov     rax, [r12 + usend.started]
    mov     [rsp + 8], rax
    ; A retry (it was tried and lost a connection) starts nothing new once its window closed: it
    ; fails with the failure it met, as Caddy stops at lb_try_duration. Its first try always runs. (C5) So does one that
    ; waited for its moment, however late the turn is that finds it: the window begins with that (uh2_unserved).
    cmp     dword [r12 + usend.attempts], 0
    je      .pick
    mov     rsi, r12
    call    ha_uh2_again                    ; rax = its moment, else when it was tried first
    mov     rcx, [r14 + worker.now_ms]
    sub     rcx, rax
    jb      .pick                           ; still to come: a connection went, and it goes over another now
    mov     rax, [rbx + upool.upstream]
    mov     eax, [rax + upstream.try_ms]
    cmp     rcx, rax
    jb      .pick
    mov     esi, [r12 + usend.error]
    jmp     .fails
.pick:
    mov     rdi, rbx
    call    member_pick                     ; eax = the member, or -1 with edx = the reason
    test    eax, eax
    js      .none
    mov     r15d, eax
    ; (C5) This may be its first attempt: its try window begins now. (Set before it is given away, for whoever takes it may end it at once;
    ; where nobody does, .wait puts back what it was.)
    cmp     dword [r12 + usend.attempts], 0
    jne     .tried
    mov     rax, [r14 + worker.now_ms]
    mov     [r12 + usend.started], rax
.tried:
    ; (C3a) An H2C member's requests are streams on its HTTP/2 connection - the one this worker keeps, or a new
    ; one dialled for it (ha_uh2_take answers as up_open does) - never an idle HTTP/1.1 connection's. (Step 4)
    ; So are a TLS member's while its connections may speak HTTP/2 (member_h2).
    mov     rdi, rbx
    mov     esi, r15d
    call    member_h2                       ; eax = 1: the HTTP/2 way
    test    eax, eax
    jnz     .h2
    mov     eax, r15d                       ; (the member again: member_h2 took eax)
    mov     rcx, [rbx + upool.idle]
    mov     r13, [rcx + rax * 8]            ; its newest idle connection
    test    r13, r13
    jz      .new
    mov     rdi, r13
    call    idle_unlink
    mov     dword [r13 + conn.state], US_SENDING    ; off the idle list: up_close must not unlink it
    ; (M5's client, C1) Past its lifetime (httpasm_upstream_options.lifetime_ms, from its dial): closed,
    ; never reused - its idle timer ends at the lifetime's end, so only a request in the same turn meets it.
    mov     rax, [rbx + upool.upstream]
    mov     ecx, [rax + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .alive
    mov     rax, [r14 + worker.now_ms]
    sub     rax, [r13 + UPX + upx.born_ms]
    cmp     rax, rcx
    jae     .done_with
.alive:
    ; (M5's client, C1) Over TLS, records that are no answer may wait (a session ticket, a key
    ; update): taken, and the connection still good (utls_idle) - anything else ends it.
    cmp     qword [r13 + UPX + upx.tls], 0
    jne     .tls_check
    ; Still open? One non-blocking peek, as httpasm_client_send looks before it sends: EAGAIN is
    ; the usual answer. The end of the stream (the upstream closed it), octets no request asked
    ; for (RFC9112-9.2-3), or an error: the connection is done, and the next one is tried.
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
.done_with:
    mov     rdi, r13
    call    up_close
    jmp     .pick                           ; the member may have another, or room for a new one
.tls_check:
    mov     rdi, r13
    call    utls_idle                       ; eax = 0: still good
    test    eax, eax
    jnz     .done_with
.take:
    mov     rdi, r13
    mov     rsi, r12
    call    up_assign
    jmp     .out

.h2:
    cmp     eax, 1
    ja      .tcp_rests                      ; (C4c) sent lower to a raced member whose TCP side rests
    mov     rdi, rbx
    mov     esi, r15d
    mov     rdx, r12
    call    ha_uh2_take                     ; eax = 0, or -errno with edx = 1: the member's fault (a dial)
    jmp     .opened
.new:
    mov     rdi, rbx
    mov     esi, r15d
    mov     rdx, r12
    call    up_open                         ; eax = 0, or -errno with edx = 1: the member's fault
.opened:
    test    eax, eax
    jz      .out
    test    edx, edx
    jnz     .member_fault                   ; the member's fault: (C1) the request fails, or another member
    ; A local failure: no descriptor, no memory. It waits for a tick, as when no member can take it, for either may be there
    ; again soon. (C5) But an upstream that fails fast fails the request now, with what was missing, as .NET's handler does:
    ; it had waited for five seconds there and then heard of a refusal, though nobody had been asked.
    mov     r15d, eax                       ; the reason, should it wait: an error, below 0
    mov     rcx, [rbx + upool.upstream]
    test    dword [rcx + upstream.flags], HTTPASM_UPSTREAM_FAIL_FAST
    jz      .wait
    mov     esi, eax                        ; (no proxy's either, where there is one: .whose)
    jmp     .whose
.tcp_rests:
    mov     r15d, 1
    jmp     .wait
.member_fault:
    ; (C1) An upstream that fails fast fails the request with the dial's own error, no member resting;
    ; otherwise the member rests now, and another one is tried. (C4c: judged here, not by each dial: one of a
    ; race's sides refused at once says nothing of the member while the other may open.)
    mov     rcx, [rbx + upool.upstream]
    test    dword [rcx + upstream.flags], HTTPASM_UPSTREAM_FAIL_FAST
    jnz     .fail_fast
    mov     rdi, rbx
    mov     esi, r15d
    xor     edx, edx                        ; (the connection was never made)
    call    member_rest                     ; (C4c: its TCP side alone, perhaps: picked again, the request then waits)
    jmp     .pick
.fail_fast:
    mov     esi, eax
    cmp     qword [rcx + upstream.proxy], 0
    je      .whose
    sub     esi, HTTPASM_ERROR_PROXY        ; (C5) the proxy could not be reached, whatever the origin
.whose:
    DIAL_ERROR esi
    jmp     .fails
.none:
    mov     r15d, edx                       ; 1: every member resting; 2: every one at max_conns (below 0, above: what this side lacks)
.wait:
    mov     rax, [rsp + 8]
    mov     [r12 + usend.started], rax
    mov     rcx, [rbx + upool.upstream]
    mov     edx, [rcx + upstream.try_ms]
    cmp     r15d, 2
    jne     .window
    mov     edx, [rcx + upstream.response_ms]
.window:
    mov     rax, [r14 + worker.now_ms]
    sub     rax, [r12 + usend.started]
    cmp     rax, rdx
    jae     .give_up
    mov     rdi, rbx
    mov     rsi, r12
    mov     rdx, [r14 + worker.now_ms]
    add     rdx, HA_UP_TICK_MS
    call    ha_up_pool_wait
    jmp     .out
.give_up:
    mov     esi, -ECONNREFUSED
    cmp     qword [rcx + upstream.proxy], 0
    je      .refusal
    sub     esi, HTTPASM_ERROR_PROXY        ; (C5) no proxy would take it
.refusal:
    test    r15d, r15d
    cmovs   esi, r15d                       ; (C5) nobody refused it, a proxy neither: what this side lacked, to the last
    DIAL_ERROR esi
    mov     eax, -ETIMEDOUT                 ; (every member that lives is full: no dial failed)
    cmp     r15d, 2
    cmove   esi, eax
.fails:
    ; (C5) esi = the error. Its post may have gone for a connection that idles here still. That one is told of again before the request's caller hears,
    ; as one behind its answer is (up_ending): a program that asks one after the other posts the next request then, and that would dial at another worker.
    mov     r15d, esi                       ; (the member, or the reason: done with)
    mov     rdi, rbx
    call    ha_idle_tell
    mov     rdi, r12
    mov     esi, r15d
    call    up_fail_request
.out:
    mov     rdi, rbx
    call    ha_idle_tell                    ; (C5) what idles here now that it was placed, or was not
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; member_h2: (C3a step 4) whether a member's requests go the HTTP/2 way on this pool's worker
;   (ha_uh2_take: its HTTP/2 list) - an H2C member (2), one requiring HTTP/2 over TLS (3), or a TLS
;   member (1) whose configuration offers h2 (upstream.h2_alpn) and whose server has not chosen
;   HTTP/1.1 on this worker (upool.h1: the downgrade's mark). Those requests wait on the list's
;   connections, one still shaking hands included: one handshake at a time while the protocol is
;   unknown, as .NET's pool tries one HTTP/2 connection at a time. (C4c) A raced member's go where
;   ha_race_route says.
;   In: rdi = pool, esi = member, r12 = the usend (up_dispatch's register). Out: eax = 1 or 0, or (C4c) 2: it waits.
;   Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
member_h2:
    mov     rcx, [rdi + upool.upstream]
    mov     rdx, [rcx + upstream.members]
    imul    eax, esi, httpasm_upstream_member_size
    mov     eax, [rdx + rax + httpasm_upstream_member.flags]
    test    eax, HTTPASM_UPSTREAM_MEMBER_H2C | HTTPASM_UPSTREAM_MEMBER_H3
    jnz     .yes                            ; H2C, TLS with H2C, or (C4a) HTTP/3: streams on a connection either way
    and     eax, [rcx + upstream.h2_alpn]   ; TLS (1) and offered (1); PLAIN (0) never
    jz      .out
    mov     rdx, [rdi + upool.h1]
    mov     ecx, esi
    xor     eax, eax
    cmp     dword [rdx + rcx * 4], 0
    sete    al                              ; not marked: the HTTP/2 way
    ret
.yes:
    and     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3
    cmp     eax, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3
    je      .raced
    mov     eax, 1
.out:
    ret
.raced:
    mov     rdx, r12
    jmp     ha_race_route                   ; (C4c: a tail call; the same answer)

; -----------------------------------------------------------------------------
; member_pick: the member a request goes to: one not resting (its down_until passed) that has an
; idle connection on this worker, (C3a) an HTTP/2 connection there (its slot: a stream, or a wait
; for one - C4c: not one of HTTP/3's in the background alone, which takes none and does not count
; either), or fewer than max_conns open there, in the policy's order -
; FIRST from member 0, ROUND_ROBIN from the upstream's shared counter (lock xadd: every worker
; advances it, so requests alternate across the workers too).
; (C5) And one at max_conns too where its requests are streams and no connection there takes them: each was sent away by its
; server (GOAWAY) or is past its lifetime, and stays open for the answers it still carries. Requests waited for the last of
; those until 2026-12-27, for ever behind an event stream's at a limit of one, though that connection had carried both till
; then; .NET's handler, whose limit counts HTTP/1.1's connections alone, opens another at once. So a member always has a
; connection that takes requests, and of such ones never more than max_conns.
;   In: rdi = pool. Out: eax = the member, or -1 with edx = 1 (every member resting) or 2 (every
;   one that is not resting is full: a connection must free). Clobbers rcx, rdx, rsi, r8-r11.
; -----------------------------------------------------------------------------
align 16
member_pick:
    mov     r8, [rdi + upool.upstream]
    mov     r9, [rdi + upool.worker]
    mov     r9, [r9 + worker.now_ms]
    mov     r10d, [r8 + upstream.member_count]
    xor     r11d, r11d                      ; the first member to try
    cmp     dword [r8 + upstream.policy], HTTPASM_UPSTREAM_ROUND_ROBIN
    jne     .start
    mov     eax, 1
    lock xadd [r8 + upstream.rr], eax
    xor     edx, edx
    div     r10d
    mov     r11d, edx
.start:
    xor     ecx, ecx                        ; members tried
    xor     esi, esi                        ; 1 once a member was skipped for max_conns
.next:
    cmp     ecx, r10d
    jae     .none
    lea     eax, [r11 + rcx]
    cmp     eax, r10d
    jb      .in_range
    sub     eax, r10d
.in_range:
    inc     ecx
    mov     rdx, [r8 + upstream.down_until]
    cmp     [rdx + rax * 8], r9
    ja      .next                           ; resting
    mov     rdx, [rdi + upool.idle]
    cmp     qword [rdx + rax * 8], 0
    jne     .found                          ; an idle connection waits for it
    mov     rdx, [rdi + upool.h2]
    mov     rdx, [rdx + rax * 8]
    test    rdx, rdx
    jnz     .streams                        ; (C3a) its HTTP/2 connection takes it: a stream, or its queue
    mov     rdx, [rdi + upool.open]
    mov     edx, [rdx + rax * 4]
    cmp     edx, [r8 + upstream.max_conns]
    jb      .found
.full:
    ; (C5) Nothing here takes a request. Where the next one would be a stream (member_h2, ha_race_route) nothing will: one more is
    ; dialled. An HTTP/1.1 connection takes the next behind its answer: that one waits.
    imul    edx, eax, httpasm_upstream_member_size
    add     rdx, [r8 + upstream.members]
    mov     edx, [rdx + httpasm_upstream_member.flags]
    test    edx, HTTPASM_UPSTREAM_MEMBER_H2C
    jnz     .found                          ; HTTP/2 alone, in the clear or over TLS
    test    edx, HTTPASM_UPSTREAM_MEMBER_H3
    jnz     .http3
    and     edx, [r8 + upstream.h2_alpn]    ; TLS (1) and h2 offered (1); PLAIN (0) never
    jz      .waits
    mov     rdx, [rdi + upool.h1]
    cmp     dword [rdx + rax * 4], 0
    je      .found                          ; its server has not chosen HTTP/1.1 here
.waits:
    mov     esi, 1
    jmp     .next
.http3:
    mov     rdx, [rdi + upool.h1]
    cmp     dword [rdx + rax * 4], 0
    je      .found                          ; HTTP/3 alone, or raced with a TCP that has not chosen HTTP/1.1
    ; It has. HTTP/3 leads the next dial all the same where it worked last time, unless it shakes hands in the background now.
    mov     rdx, [rdi + upool.h2]
    cmp     qword [rdx + rax * 8], 0
    jne     .waits
    imul    edx, eax, uknown_size
    add     rdx, [r8 + upstream.known]
    cmp     qword [rdx + uknown.until], 0
    jne     .waits
    ret
.streams:
    mov     rdx, [rdx + UPX + upx.h2]
    test    dword [rdx + uh2.flags], UH2F_LATE
    jz      .found
    mov     rdx, [rdi + upool.open]         ; (C4c) TCP's connections beside it: one fewer than are open
    mov     edx, [rdx + rax * 4]
    cmp     edx, [r8 + upstream.max_conns]
    ja      .full
.found:
    ret
.none:
    mov     eax, -1
    lea     edx, [rsi + 1]                  ; 1: resting; 2: at max_conns, over HTTP/1.1
    ret

; -----------------------------------------------------------------------------
; member_rest: a dial to the member failed; it rests fail_ms from now, on every worker.
;   (C3a: ha_up_member_rest to uh2.asm, whose dials fail through ha_uh2_fail.) (C4c) A raced one that HTTP/3 serves does not:
;   ha_race_rest judges, and comes back to ha_up_rest for the others.
;   In: rdi = pool, esi = member, rdx = the connection whose dial failed, or 0: none was made. Clobbers rax, rcx, rdx.
; -----------------------------------------------------------------------------
global ha_up_member_rest:function hidden
global ha_up_rest:function hidden
align 16
ha_up_member_rest:
member_rest:
    mov     rax, [rdi + upool.upstream]
    cmp     qword [rax + upstream.known], 0
    jne     ha_race_rest                    ; (a tail call)
ha_up_rest:
    mov     rdx, [rdi + upool.upstream]
    mov     ecx, [rdx + upstream.fail_ms]
    mov     rax, [rdi + upool.worker]
    add     rcx, [rax + worker.now_ms]
    mov     rax, [rdx + upstream.down_until]
    mov     esi, esi
    mov     [rax + rsi * 8], rcx
    ret

; -----------------------------------------------------------------------------
; up_open: a new connection to a member for a request: the block (conn and upx), its input and
; the response's records, a non-blocking socket, the connect, the registration with the worker's
; wait (epoll now; io_uring at the next submission), and the dial's timer. Room on the timer heap
; is reserved first, so no later timer of this connection can fail for memory.
;   In: rdi = pool, esi = member, rdx = usend.
;   Out: eax = 0 (dialling; the request is the connection's) with rcx = the connection (C3a: an H2C
;   member's dial gets its HTTP/2 block there, ha_uh2_dial, its usend 0), or -errno with edx = 1 when the
;   member is at fault (the connect was refused at once: whether it rests is the caller's) or 0 when this
;   side is (no memory, no descriptor). On failure nothing is left: the request is the caller's again.
;   Clobbers the caller-saved registers. (C3a: ha_up_open to uh2.asm.)
; -----------------------------------------------------------------------------
UO_ADDRESS  equ 0       ; sockaddr_in (16) or sockaddr_in6 (28), room 32: the member's, built
                        ; before the socket
UO_EVENT    equ 32      ; epoll_event (12, packed) / an option value
UO_LENGTH   equ 44      ; the sockaddr's length: 16 or 28
UO_FRAME    equ 48      ; five pushes + 48 + the return address: 96, the calls aligned
    times -((40 + 8 + UO_FRAME) % 16 != 0) db 0
global ha_up_open:function hidden
align 16
ha_up_open:
up_open:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, UO_FRAME
    mov     rbx, rdi                        ; pool
    mov     r14d, esi                       ; member
    mov     r12, rdx                        ; usend
    xor     r13d, r13d                      ; the connection, once allocated
    mov     rdi, [rbx + upool.worker]
    call    heap_reserve
    test    eax, eax
    jnz     .local_failure
    mov     edi, 1
    mov     esi, UPX + upx_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     r13, rax
    mov     rax, [rbx + upool.worker]
    mov     [r13 + conn.worker], rax
    mov     dword [r13 + conn.fd], -1
    mov     dword [r13 + conn.flags], C_UPSTREAM
    mov     dword [r13 + conn.state], US_CONNECTING
    mov     [r13 + UPX + upx.pool], rbx
    mov     [r13 + UPX + upx.send], r12
    mov     [r13 + UPX + upx.member], r14d
    mov     qword [r13 + UPX + upx.heap_index], -1
    mov     edi, HA_BUFFER_INITIAL
    call    malloc wrt ..plt
    mov     [r13 + conn.rbuf], rax
    test    rax, rax
    jz      .no_memory
    mov     qword [r13 + conn.rcap], HA_BUFFER_INITIAL
    mov     edi, HTTPASM_CLIENT_FIELDS * httpasm_field_size
    call    malloc wrt ..plt
    mov     [r13 + conn.fields], rax
    test    rax, rax
    jz      .no_memory

    ; The member's address as the kernel takes it, before the socket: its family decides the
    ; socket's (2026-12-18: IPv4 or IPv6, create admitting no other).
    mov     rcx, [rbx + upool.upstream]
    mov     rcx, [rcx + upstream.members]
    imul    eax, r14d, httpasm_upstream_member_size
    add     rcx, rax
    movzx   eax, word [rcx + httpasm_upstream_member.address + httpasm_address.port]
    xchg    al, ah                          ; network byte order
    mov     [rsp + UO_ADDRESS + 2], ax      ; the port: at 2 in both sockaddrs
    movzx   eax, word [rcx + httpasm_upstream_member.address + httpasm_address.family]
    mov     [rsp + UO_ADDRESS], ax          ; sa_family: at 0 in both
    cmp     eax, AF_INET6
    je      .ipv6
    mov     eax, [rcx + httpasm_upstream_member.address + httpasm_address.address]
    mov     [rsp + UO_ADDRESS + 4], eax
    mov     qword [rsp + UO_ADDRESS + 8], 0 ; sin_zero
    mov     dword [rsp + UO_LENGTH], 16
    jmp     .addressed
.ipv6:
    mov     dword [rsp + UO_ADDRESS + 4], 0 ; sin6_flowinfo
    mov     rax, [rcx + httpasm_upstream_member.address + httpasm_address.address]
    mov     [rsp + UO_ADDRESS + 8], rax     ; sin6_addr
    mov     rax, [rcx + httpasm_upstream_member.address + httpasm_address.address + 8]
    mov     [rsp + UO_ADDRESS + 16], rax
    mov     eax, [rcx + httpasm_upstream_member.address + httpasm_address.scope_id]
    mov     [rsp + UO_ADDRESS + 24], eax    ; sin6_scope_id: a link-local member's interface
    mov     dword [rsp + UO_LENGTH], 28
.addressed:
    movzx   edi, word [rsp + UO_ADDRESS]    ; the family
    mov     esi, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .local_failure                  ; EMFILE, ENFILE, ENOBUFS: this side's
    mov     [r13 + conn.fd], eax
    ; TCP_NODELAY: a request leaves as soon as it is written (one write, whole).
    mov     dword [rsp + UO_EVENT], 1
    mov     edi, eax
    mov     esi, IPPROTO_TCP
    mov     edx, TCP_NODELAY
    lea     r10, [rsp + UO_EVENT]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    ; The member's address (built before the socket, above).
    mov     edi, [r13 + conn.fd]
    lea     rsi, [rsp + UO_ADDRESS]
    mov     edx, [rsp + UO_LENGTH]
    mov     eax, SYS_connect
    syscall
    test    rax, rax
    jz      .dialling                       ; connected at once (loopback): OUT comes at once
    cmp     rax, -EINPROGRESS
    je      .dialling
    cmp     rax, -EINTR
    je      .dialling                       ; it goes on in the background (connect(2))
    ; Refused at once: the member is at fault (an unreachable network, a refusing local port).
    mov     r15, rax
    mov     rdi, r13
    call    free_unregistered
    mov     eax, r15d
    mov     edx, 1
    jmp     .out

.dialling:
    mov     rax, [rbx + upool.worker]
    cmp     dword [rax + worker.uring], 0
    jne     .ring
    mov     dword [rsp + UO_EVENT], EPOLLOUT
    mov     [rsp + UO_EVENT + 4], r13
    mov     edi, [rax + worker.epfd]
    mov     esi, EPOLL_CTL_ADD
    mov     edx, [r13 + conn.fd]
    lea     r10, [rsp + UO_EVENT]
    mov     eax, SYS_epoll_ctl
    syscall
    test    eax, eax
    js      .local_failure
    mov     dword [r13 + conn.pad], EPOLLOUT ; the events epoll has (ha_set_interest compares)
    jmp     .registered
.ring:
    mov     ecx, [rax + worker.ring_gen]
    mov     [r13 + conn.ring_gen], ecx
    mov     rdi, r13
    call    ha_uring_pending                ; the walk arms its poll (OUT: ha_interest_mask)
.registered:
    mov     rax, [rbx + upool.worker]
    inc     qword [rax + worker.conn_count] ; (the generic close counts it down)
    mov     rcx, [rbx + upool.open]
    mov     eax, r14d
    inc     dword [rcx + rax * 4]
    mov     rcx, [rbx + upool.upstream]
    mov     esi, [rcx + upstream.connect_ms]
    mov     rcx, [rbx + upool.worker]
    mov     rax, [rcx + worker.now_ms]
    mov     [r13 + UPX + upx.born_ms], rax  ; (C1) the lifetime counts from the dial
    add     rsi, rax
    mov     rdi, r13
    call    heap_set
    xor     eax, eax
    xor     edx, edx
    mov     rcx, r13                        ; (C3a) the connection, for ha_uh2_take's block
    jmp     .out

.no_memory:
    mov     eax, -ENOMEM
.local_failure:
    mov     r15, rax
    test    r13, r13
    jz      .local_out
    mov     rdi, r13
    call    free_unregistered
.local_out:
    mov     eax, r15d
    xor     edx, edx
.out:
    add     rsp, UO_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; free_unregistered: frees an upstream connection that never joined the worker's wait: its
; descriptor (if any), input, records and block. In: rdi = conn. Keeps rbx, rbp, r12-r15.
align 16
free_unregistered:
    push    rbx
    mov     rbx, rdi
    mov     edi, [rbx + conn.fd]
    test    edi, edi
    js      .no_fd
    mov     eax, SYS_close
    syscall
.no_fd:
    mov     rdi, [rbx + conn.rbuf]
    call    free wrt ..plt
    mov     rdi, [rbx + conn.fields]
    call    free wrt ..plt
    mov     rdi, rbx
    call    free wrt ..plt
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; up_assign: an idle connection (taken off its list, found open) carries a request: it is
; reused, nothing written yet, and the request goes at once (up_write: the socket is writable).
;   In: rdi = conn, rsi = usend. Clobbers the caller-saved registers. (C5: ha_up_assign to pinned.asm.)
; -----------------------------------------------------------------------------
global ha_up_assign:function hidden
align 16
ha_up_assign:
up_assign:
    mov     [rdi + UPX + upx.send], rsi
    mov     dword [rdi + UPX + upx.reused], 1
    mov     qword [rdi + UPX + upx.written], 0
    mov     qword [rdi + UPX + upx.interim], 0
    mov     dword [rdi + conn.state], US_SENDING
    jmp     up_write                        ; a tail call: its contract is this one's

; -----------------------------------------------------------------------------
; up_write: writes the rest of the connection's request, until done or the socket is full. Done:
; the response's turn (US_HEAD), with its timer. Full: OUT is waited for, within the response's window from now (C5). A failure goes to
; up_fail: again elsewhere when nothing was written, or when the request may be repeated
; (may_repeat); otherwise the request fails with the error.
;   (C1's write side) A borrowed body (usend.body_length not 0) goes with its head's block in one
;   sendmsg of the two pieces, from where upx.written left off - the body read from the caller's
;   memory, never copied here.
;   (C2: Expect: 100-continue) While the body is held (usend.hold) every path writes no further than
;   the head; the head out, the server's word is waited for (US_EXPECT) before any of the body.
;   In: rdi = conn (US_SENDING, with a request). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
UW_IOV      equ 0       ; (C1's write side) two iovecs: what is left of the head, then of the body
UW_MSG      equ 32      ; the msghdr naming them (56 octets)
UW_FRAME    equ 96      ; three pushes + 96: aligned for the calls
align 16
up_write:
    push    rbx
    push    r12
    push    r13
    sub     rsp, UW_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .tls                            ; (M5's client, C1) sealed into records
    cmp     qword [r12 + usend.hold], 0
    jne     .send                           ; (C2: Expect) the head alone, whatever follows it
    cmp     qword [r12 + usend.body_length], 0
    jne     .pieces
    test    dword [r12 + usend.stream], UST_UPLOAD
    jnz     .upload_head                    ; (C2) an upload: its head, then its pieces
.send:
    mov     edi, [rbx + conn.fd]
    mov     rsi, [r12 + usend.bytes]
    add     rsi, [rbx + UPX + upx.written]
    mov     rdx, [r12 + usend.length]
    mov     rax, [r12 + usend.hold]
    test    rax, rax
    cmovnz  rdx, rax                        ; (C2: Expect) no further than the head while the body is held
    sub     rdx, [rbx + UPX + upx.written]
    HA_DECLASSIFY_MEM rsi, rdx              ; (C5) in the clear, a proxy's credentials among it: tunnel.asm's tunnel_write says why
    mov     r10d, MSG_NOSIGNAL | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -EAGAIN
    je      .full
    test    rax, rax
    js      .failed
    add     [rbx + UPX + upx.written], rax
    mov     rax, [r12 + usend.length]
    mov     rcx, [r12 + usend.hold]
    test    rcx, rcx
    cmovnz  rax, rcx                        ; (C2: Expect) the head is all that may go while the body is held
    cmp     [rbx + UPX + upx.written], rax
    jb      .send
.sent:
    cmp     qword [r12 + usend.hold], 0
    jne     .expect                         ; (C2: Expect) the head left: the server's word comes before the body
    test    dword [r12 + usend.stream], UST_UPLOAD
    jnz     .upload                         ; (C2) an upload's head left: its pieces
.response:
    ; All of it left: the response's turn.
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .turn
    mov     rdi, rbx
    call    utls_seal_end                   ; (C5) nobody waits for an answer with 64 KiB in hand
.turn:
    mov     dword [rbx + conn.state], US_HEAD
    mov     qword [rbx + UPX + upx.scan_from], 0
    mov     rdi, rbx
    call    response_timer
    mov     rdi, rbx
    call    ha_set_interest                 ; IN and RDHUP
    cmp     qword [rbx + conn.rlen], 0
    je      .out
    ; (C5) Some of the answer is there already: a session challenge that came where a 100 (Continue) was awaited, and waited for
    ; the content to leave (up_parse). The socket may have no more to wake for.
    mov     rdi, rbx
    call    up_read_on
    jmp     .out
.expect:
    ; (C2: Expect: 100-continue) The head left, its body held: the answer's turn for the server's word - a 100
    ; (Continue) releases the body, a final answer refuses it (up_read) - within the expectation's window, whose
    ; end releases it too (ha_up_expire).
    mov     dword [rbx + conn.state], US_EXPECT
    mov     qword [rbx + UPX + upx.scan_from], 0
    mov     dword [rbx + UPX + upx.continued], 0
    mov     rdi, rbx
    call    expect_timer
    mov     rdi, rbx
    call    ha_set_interest                 ; IN and RDHUP
    jmp     .out
.pieces:
    ; (C1's write side) The head's block and the borrowed body: what is left of each, from
    ; upx.written (which counts both).
    mov     rax, [rbx + UPX + upx.written]
    mov     rcx, [r12 + usend.length]       ; the head's octets
    cmp     rax, rcx
    jae     .body_only
    mov     rdx, [r12 + usend.bytes]        ; the head's rest, then the whole body
    add     rdx, rax
    mov     [rsp + UW_IOV], rdx
    sub     rcx, rax
    mov     [rsp + UW_IOV + 8], rcx
    mov     rdx, [r12 + usend.body]
    mov     [rsp + UW_IOV + 16], rdx
    mov     rdx, [r12 + usend.body_length]
    mov     [rsp + UW_IOV + 24], rdx
    mov     edx, 2
    jmp     .message
.body_only:
    sub     rax, rcx                        ; the body's octets already sent
    mov     rdx, [r12 + usend.body]
    add     rdx, rax
    mov     [rsp + UW_IOV], rdx
    mov     rdx, [r12 + usend.body_length]
    sub     rdx, rax
    mov     [rsp + UW_IOV + 8], rdx
    mov     edx, 1
.message:
    xor     eax, eax
    mov     [rsp + UW_MSG], rax             ; msg_name
    mov     [rsp + UW_MSG + 8], rax         ; msg_namelen (and padding)
    lea     rcx, [rsp + UW_IOV]
    mov     [rsp + UW_MSG + 16], rcx        ; msg_iov
    mov     [rsp + UW_MSG + 24], rdx        ; msg_iovlen
    mov     [rsp + UW_MSG + 32], rax        ; msg_control
    mov     [rsp + UW_MSG + 40], rax        ; msg_controllen
    mov     [rsp + UW_MSG + 48], rax        ; msg_flags
.send_message:
    mov     edi, [rbx + conn.fd]
    lea     rsi, [rsp + UW_MSG]
    mov     edx, MSG_NOSIGNAL | MSG_DONTWAIT
    mov     eax, SYS_sendmsg
    syscall
    cmp     rax, -EINTR
    je      .send_message
    cmp     rax, -EAGAIN
    je      .full
    test    rax, rax
    js      .failed
    add     [rbx + UPX + upx.written], rax
    mov     rax, [r12 + usend.length]
    add     rax, [r12 + usend.body_length]
    cmp     [rbx + UPX + upx.written], rax
    jb      .pieces                         ; the socket took part of it: the rest, or EAGAIN
    jmp     .sent
.tls:
    ; (M5's client, C1) A TLS member's request: the records sealed so far go first (utls_flush);
    ; then the next plaintext - the head's rest, then the body's (lent or in the block) - is
    ; sealed (ha_seal: 0 when there is no more room, so the flush runs again), until every octet
    ; is sealed and every record gone. (C5) The flush waits until that room is used, or the last octet sealed: a head and
    ; a small body go in one send, a large body's records four at a time. upx.written counts the plaintext
    ; sealed: a failure with none sealed provably sent nothing, as in the clear.
    mov     rdi, rbx
    call    utls_flush                      ; rax = 0 all out, 1 the socket is full, < 0 its error
    test    rax, rax
    js      .failed
    jnz     .full
    xor     r13d, r13d                      ; 1: something was sealed since
.tls_next:
    mov     rax, [r12 + usend.length]
    add     rax, [r12 + usend.body_length]
    mov     rdx, [r12 + usend.hold]
    test    rdx, rdx
    cmovnz  rax, rdx                        ; (C2: Expect) the head alone while the body is held
    mov     rcx, [rbx + UPX + upx.written]
    cmp     rcx, rax
    jae     .tls_whole                      ; all of it sealed
    mov     r8, rax
    sub     r8, rcx                         ; what is left of it, head and body
    mov     rdx, [r12 + usend.length]       ; the head's octets
    cmp     rcx, rdx
    jae     .tls_body
    mov     rsi, [r12 + usend.bytes]        ; the head's rest
    add     rsi, rcx
    cmp     rdx, rax
    cmova   rdx, rax                        ; (C2: Expect) a copied body's block holds more than may go yet
    sub     rdx, rcx
    jmp     .seal
.tls_body:
    sub     rcx, rdx                        ; the body's octets sealed so far
    mov     rsi, [r12 + usend.body]
    add     rsi, rcx
    mov     rdx, [r12 + usend.body_length]
    sub     rdx, rcx
.seal:
    mov     rdi, [rbx + UPX + upx.tls]
    mov     rcx, r8
    call    ha_seal                         ; the octets it took (0: what is sealed goes first)
    test    rax, rax
    js      .refused
    jz      .tls
    add     [rbx + UPX + upx.written], rax
    mov     r13d, 1
    jmp     .tls_next
.tls_whole:
    test    r13d, r13d
    jnz     .tls                            ; its last records go
    jmp     .sent                           ; they are gone
.refused:
    mov     rax, -ENOTCONN                  ; the engine takes no data any more (it failed)
    jmp     .failed
.upload_head:
    ; (C2) An upload in the clear: its head first (.send), then its pieces.
    mov     rax, [rbx + UPX + upx.written]
    cmp     rax, [r12 + usend.length]
    jb      .send
.upload:
    mov     rdi, rbx
    call    upload_write                    ; eax = 0 the body whole, 1 waiting, < 0 the error
    test    eax, eax
    jz      .response
    jns     .out                            ; waiting - the socket full (OUT) or starved: upload_write saw to it
    movsxd  rax, eax
    jmp     .failed
.full:
    ; (C5) A request that moves keeps its window, as an upload does (upload_write). Until then the connection's timer went on being the one of what it did
    ; before: what was left of the dial's time, or of the keep-alive's, ended a large content in its middle.
    mov     rdi, rbx
    call    response_timer
    mov     rdi, rbx
    call    ha_set_interest                 ; OUT (US_SENDING)
    jmp     .out
.failed:
    mov     r13, rax
    mov     edx, UF_UNSENT
    cmp     qword [rbx + UPX + upx.written], 0
    je      .fail                           ; nothing left: provably never sent
    mov     rdi, rbx
    call    may_repeat
    mov     edx, UF_UNSENT
    test    eax, eax
    jnz     .fail
    mov     edx, UF_NONE
.fail:
    mov     rdi, rbx
    mov     esi, r13d
    call    up_fail
.out:
    add     rsp, UW_FRAME
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; may_repeat: whether a request that may have left can go again on another connection: its
; connection was reused (a kept-alive one closing under it is the usual cause) and its method is
; idempotent (RFC 9110 9.2.2: GET, HEAD, PUT, DELETE, OPTIONS, TRACE), as RFC 9112 9.3.1 allows. (C5) One that can is marked
; (UST_BROKE): its next server may speak HTTP/2 or HTTP/3 and refuse it, and this one may have done what it asks for.
;   In: rdi = conn (with a request). Out: eax = 1 or 0. Clobbers rcx.
; -----------------------------------------------------------------------------
align 16
may_repeat:
    xor     eax, eax
    cmp     dword [rdi + UPX + upx.reused], 0
    je      .out
    mov     rcx, [rdi + UPX + upx.send]
    test    dword [rcx + usend.stream], UST_UPLOAD
    jnz     .out                            ; (C2) an upload: the pieces that left are its caller's again
    mov     ecx, [rcx + usend.method]
    cmp     ecx, 31
    ja      .out
    ; the idempotent methods' ids as bits: GET 1, HEAD 2, PUT 4, DELETE 5, OPTIONS 7, TRACE 8
    mov     eax, (1 << HTTPASM_METHOD_GET) | (1 << HTTPASM_METHOD_HEAD) | (1 << HTTPASM_METHOD_PUT) | (1 << HTTPASM_METHOD_DELETE) | (1 << HTTPASM_METHOD_OPTIONS) | (1 << HTTPASM_METHOD_TRACE)
    shr     eax, cl
    and     eax, 1
    jz      .out
    mov     rcx, [rdi + UPX + upx.send]
    lock or dword [rcx + usend.stream], UST_BROKE
.out:
    ret

; =============================================================================
; (M5's client, C1) TLS members: HTTP/1.1 over TLS 1.3 or 1.2 in the worker's loop, the engine the
; blocking client drives (client.asm's ct_* functions) driven here without ever waiting. A TLS
; connection's block is upx.tls (struc tlsc, driver.inc: the engine's connection first, the
; configuration's memory after the header, tin after the memory), from the dial's end (utls_start)
; to the close (utls_free, from up_close). The handshake runs in US_HS_SEND and US_HANDSHAKE
; (utls_handshake); the request is sealed into records and sent (up_write's TLS path); the answer's
; plaintext comes as a recv would bring it (utls_recv, from up_read); an idle connection takes the
; records that are no answer (utls_idle). Only "http/1.1" or no protocol is spoken; no session is
; resumed and no early data sent (create refuses options that ask for either).
; =============================================================================

; -----------------------------------------------------------------------------
; utls_start: a TLS member's connection, its dial done: its layer (utls_layer) under the upstream's configuration and
;   options, and the handshake begun (utls_handshake: the
;   ClientHello out). No memory: the request fails with -ENOMEM, as a post that finds none does;
;   a start the engine refuses (its random source failed, or a configuration with a trust store
;   and options naming no server: nothing to judge the certificate by) fails it with -EINVAL.
;   In: rdi = conn (US_CONNECTING, dialed; C4c: or US_HELD; C5: or its tunnel open). Clobbers the caller-saved registers.
;   Keeps rbx, rbp, r12-r15. (C4c: ha_up_tls_start to race.asm.)
; -----------------------------------------------------------------------------
global ha_up_tls_start:function hidden
align 16
ha_up_tls_start:
utls_start:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     rsi, [rax + upstream.tls_config]
    mov     rdx, [rax + upstream.tls_options]
    call    utls_layer                      ; eax = 0, -ENOMEM or -EINVAL
    mov     rdi, rbx
    test    eax, eax
    jnz     .fail
    call    utls_handshake
    pop     rbx
    ret
.fail:
    mov     esi, eax
    mov     edx, UF_NONE
    call    up_fail
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_layer: a TLS layer on top of a connection: its block (TLS_ALIGN-aligned, the header
;   zeroed), the engine started under a configuration and options (httpasm_tls13_client_init), upx.tls the new layer,
;   its hello due (US_HS_SEND: the caller runs the handshake). (C5) The layer that was there, a proxy's, is the one below
;   from here on (tlsc.under); and what the tunnel had for the origin's side already - octets behind the answer that opened
;   it - leaves the connection's input for the layer's own: they are its first records.
;   In: rdi = conn, rsi = httpasm_tls13_client_config *, rdx = httpasm_tls13_client_options * or 0. Out: eax = 0; -ENOMEM, or
;   -EINVAL (the engine refused to start: utls_start says when), the connection as it was.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15. (C5: ha_up_tls_layer to tunnel.asm.)
; -----------------------------------------------------------------------------
global ha_up_tls_layer:function hidden
align 16
ha_up_tls_layer:
utls_layer:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 24                         ; posix_memalign's answer; four pushes + 24: aligned
    mov     rbx, rdi
    mov     r13, rsi                        ; the configuration
    mov     r14, rdx                        ; the options
    mov     rdx, [r13 + httpasm_tls13_client_config.memory]
    add     rdx, TLSC_SIZE + TLS_IN_SIZE
    mov     rdi, rsp
    mov     esi, TLS_ALIGN
    call    posix_memalign wrt ..plt
    test    eax, eax
    jnz     .no_memory
    mov     r12, [rsp]
    mov     rdi, r12                        ; the header zeroed: a refused start leaves zeros for
    xor     eax, eax                        ; the wipe, never garbage
    mov     ecx, tlsc_size / 8
    rep     stosq
    mov     rax, [r13 + httpasm_tls13_client_config.memory]
    lea     rax, [r12 + TLSC_SIZE + rax]
    mov     [r12 + tlsc.tin], rax
    mov     rdi, r12
    mov     rsi, r13                        ; the configuration
    lea     rdx, [r12 + TLSC_SIZE]
    mov     rcx, [r13 + httpasm_tls13_client_config.memory]
    mov     r8, r14
    call    httpasm_tls13_client_init       ; 0, or -1 / -3 (no session is offered: never -2)
    test    eax, eax
    jnz     .refused
    mov     rcx, [rbx + conn.rlen]
    test    rcx, rcx
    jnz     .came                           ; (C5)
.hello:
    mov     rax, [rbx + UPX + upx.tls]
    mov     [r12 + tlsc.under], rax         ; (C5: a proxy's layer, or 0)
    mov     [rbx + UPX + upx.tls], r12
    mov     dword [rbx + conn.state], US_HS_SEND
    xor     eax, eax
    jmp     .out
.came:
    ; (tunnel.asm reads no more at once than fits here: TUNNEL_READ)
    mov     [r12 + tlsc.tin_len], rcx
    mov     rdi, [r12 + tlsc.tin]
    mov     rsi, [rbx + conn.rbuf]
    rep     movsb
    mov     [rbx + conn.rlen], rcx          ; 0
    jmp     .hello
.refused:
    mov     rdi, r12
    call    httpasm_tls13_wipe              ; a start whose draw failed wrote the connection
    mov     rdi, r12
    call    free wrt ..plt
    mov     eax, -EINVAL
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    add     rsp, 24
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_flush: the records that wait (ha_sealed: a large content's, then the engine's output) to the socket, as much as it takes now (sendto,
;   MSG_NOSIGNAL | MSG_DONTWAIT: a vanished server is an error code, never SIGPIPE, and nothing waits), each part
;   sent taken off them (ha_sealed_sent). (C5) A layer over another seals its records into that one instead, whose own
;   then go the same way: all of it went once neither has any left.
;   In: rdi = conn (upx.tls set); (C5) utls_layer_flush: rsi = one of its layers. Out: rax = 0 when all of it went; 1 when the
;   socket is full (the
;   rest stays queued: the caller waits for OUT); the socket's -errno, (C5) or -ENOTCONN: the layer below takes no data any more.
;   Clobbers the caller-saved
;   registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_tls_flush:function hidden
align 16
ha_up_tls_flush:
utls_flush:
    mov     rsi, [rdi + UPX + upx.tls]
utls_layer_flush:
    push    rbx
    push    r12
    sub     rsp, 24                         ; [rsp] the output's address; two pushes + 24: aligned
    mov     rbx, rdi
    mov     r12, rsi
.more:
    mov     rdi, r12
    mov     rsi, rsp
    call    ha_sealed                       ; rax = the octets that go next (0: none)
    cmp     qword [r12 + tlsc.under], 0
    jne     .layer
    test    rax, rax
    jz      .out
    mov     edi, [rbx + conn.fd]
    mov     rsi, [rsp]
    mov     rdx, rax
    HA_DECLASSIFY_MEM rsi, rdx              ; (C5) records, sealed: public, whatever they hold
    mov     r10d, MSG_NOSIGNAL | MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_sendto
    syscall
    cmp     rax, -EINTR
    je      .more
    cmp     rax, -EAGAIN
    je      .full
    test    rax, rax
    js      .out
    mov     rdi, r12
    mov     rsi, rax
    call    ha_sealed_sent
    jmp     .more
.full:
    mov     eax, 1
.out:
    add     rsp, 24
    pop     r12
    pop     rbx
    ret
.layer:
    ; (C5) Over another layer: into that one, as much as it has room for; when it has none, or nothing is left here, its own
    ; records go first.
    test    rax, rax
    jz      .below
    mov     rdi, [r12 + tlsc.under]
    mov     rsi, [rsp]
    mov     rdx, rax
    mov     rcx, rax
    call    ha_seal                         ; the octets it took (0: what it has goes first); -1: it takes none any more
    test    rax, rax
    js      .closed
    jz      .room
    mov     rdi, r12
    mov     rsi, rax
    call    ha_sealed_sent
    jmp     .more
.room:
    mov     rdi, rbx
    mov     rsi, [r12 + tlsc.under]
    call    utls_layer_flush
    test    rax, rax
    jz      .more
    jmp     .out                            ; the socket is full, or failed
.below:
    mov     rdi, rbx
    mov     rsi, [r12 + tlsc.under]
    call    utls_layer_flush
    jmp     .out
.closed:
    mov     rax, -ENOTCONN
    jmp     .out

; -----------------------------------------------------------------------------
; utls_seal_end: (C5) what a connection had to say is said, for now: each of its layers gives its buffer for whole records back (ha_seal_end), so that
;   none waits for an answer or for a writer, or idles, with one. A layer whose records wait for the socket still keeps it until the next time, or until
;   the connection closes (utls_free).
;   In: rdi = conn (upx.tls set). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15. (ha_up_seal_end to uh2.asm.)
; -----------------------------------------------------------------------------
global ha_up_seal_end:function hidden
align 16
ha_up_seal_end:
utls_seal_end:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, [rdi + UPX + upx.tls]
.layer:
    mov     rdi, rbx
    call    ha_seal_end
    mov     rbx, [rbx + tlsc.under]
    test    rbx, rbx
    jnz     .layer
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_record: one whole record from tin to the engine (httpasm_tls13_receive opens it in place),
;   as client.asm's ct_record, a session ticket not saved (no session is resumed here).
;   In: rdi = conn (upx.tls set); (C5) utls_layer_record: rsi = one of its layers. Out: eax = the event's kind (HTTPASM_TLS_EVENT_*: DATA with
;   tlsc.pt and pt_len set to its plaintext; CLOSED with TC_PEER_CLOSED set); -1 when tin holds no
;   whole record (the partial one moved to tin's start, so tin's room takes the rest); or -2 for
;   the connection's failure, TC_FAILED set and rdx = its code, -(HTTPASM_ERROR_TLS_ALERT + the
;   alert [+ HTTPASM_ERROR_TLS_PEER: the server's]) - an alert of ours waits in the engine's
;   output. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
utls_record:
    mov     rsi, [rdi + UPX + upx.tls]
utls_layer_record:
    push    rbx
    push    r12
    sub     rsp, 40                         ; [rsp] the event (32); two pushes + 40: aligned
    mov     r12, rsi
    mov     rsi, [r12 + tlsc.tin]
    mov     rax, [r12 + tlsc.tin_off]
    mov     rdx, [r12 + tlsc.tin_len]
    sub     rdx, rax                        ; the octets not taken yet
    jz      .empty
    add     rsi, rax
    mov     rdi, r12                        ; the engine's connection: the block's start
    mov     rcx, rsp
    call    httpasm_tls13_receive
    test    rax, rax
    jz      .partial
    js      .failed
    add     [r12 + tlsc.tin_off], rax
    mov     eax, [rsp + httpasm_tls13_event.kind]
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .data
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    jne     .out                            ; CONNECTED, TICKET, the others: as they are
    or      dword [r12 + tlsc.flags], TC_PEER_CLOSED
    jmp     .out
.data:
    mov     rcx, [rsp + httpasm_tls13_event.data]
    mov     [r12 + tlsc.pt], rcx
    mov     rcx, [rsp + httpasm_tls13_event.length]
    mov     [r12 + tlsc.pt_len], rcx
    jmp     .out
.failed:
    or      dword [r12 + tlsc.flags], TC_FAILED
    mov     edx, [rsp + httpasm_tls13_event.alert]
    add     edx, HTTPASM_ERROR_TLS_ALERT
    lea     ecx, [rdx + HTTPASM_ERROR_TLS_PEER]
    test    dword [rsp + httpasm_tls13_event.flags], HTTPASM_TLS_EVENT_PEER
    cmovnz  edx, ecx                        ; the server's alert: it refused something of ours
    neg     edx
    movsxd  rdx, edx
    mov     eax, -2
    jmp     .out
.partial:
    ; no whole record: the records before it leave tin, its octets move to tin's start
    mov     rdi, [r12 + tlsc.tin]
    mov     rax, [r12 + tlsc.tin_off]
    mov     rcx, [r12 + tlsc.tin_len]
    sub     rcx, rax
    mov     [r12 + tlsc.tin_len], rcx
    mov     qword [r12 + tlsc.tin_off], 0
    test    rax, rax
    jz      .moved                          ; at the start already
    lea     rsi, [rdi + rax]
    rep     movsb                           ; (forward: the destination is below the source)
.moved:
    mov     eax, -1
    jmp     .out
.empty:
    mov     qword [r12 + tlsc.tin_off], 0   ; all taken: tin starts over
    mov     qword [r12 + tlsc.tin_len], 0
    mov     eax, -1
.out:
    add     rsp, 40
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_fill: the socket's octets into tin's room (recvfrom, MSG_DONTWAIT). Called only when tin
;   holds no whole record, the partial one at tin's start: tin's room holds a record whole (the
;   engine refuses a longer one at its header), so it is never full here. (C5) A layer over another is filled with that one's
;   plaintext, which it reads from the socket until there is none (utls_layer_recv): so this layer's reader waits for the socket
;   only once both are empty. A TLS failure of the layer below is told as a broken connection: it says nothing of this one's server.
;   (C5) A reader's turn (upx.reads) ends here, at the socket itself: whatever lies in a layer by then was taken, and no readiness would
;   ever tell of it. And a read that did not fill tin's room emptied the socket: the turn's next one says so by itself (UP_DRY).
;   In: rdi = conn (upx.tls set); (C5) utls_layer_fill: rsi = one of its layers. Out: rax = octets read (> 0); 0 at the end of the
;   stream;
;   -EAGAIN; the socket's -errno. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11 (C5: over a layer, the caller-saved registers). Keeps the
;   rest.
; -----------------------------------------------------------------------------
align 16
utls_fill:
    mov     rsi, [rdi + UPX + upx.tls]
utls_layer_fill:
    push    rbx
    mov     rbx, rsi
    cmp     qword [rbx + tlsc.under], 0
    jne     .layer
    cmp     dword [rdi + UPX + upx.reads], 0
    je      .uncounted
    UP_DRY  rdi, .spent
    dec     dword [rdi + UPX + upx.reads]
    jz      .spent                          ; one more than a turn has: as an empty socket
.uncounted:
    push    rdi                             ; the conn: its descriptor takes the register
    mov     edi, [rdi + conn.fd]
.again:
    mov     rsi, [rbx + tlsc.tin]
    add     rsi, [rbx + tlsc.tin_len]
    mov     rdx, TLS_IN_SIZE
    sub     rdx, [rbx + tlsc.tin_len]
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .again
    pop     rdi
    test    rax, rax
    jle     .out                            ; 0 (the end), -EAGAIN or the socket's -errno
    add     [rbx + tlsc.tin_len], rax
    cmp     rax, rdx
    jae     .out
    mov     dword [rdi + UPX + upx.dry], 1  ; (outside a turn nobody asks for it, and the next one begins with 0)
.out:
    pop     rbx
    ret
.spent:
    mov     rax, -EAGAIN
    jmp     .out
.layer:
    mov     rsi, [rbx + tlsc.tin]
    add     rsi, [rbx + tlsc.tin_len]
    mov     edx, TLS_IN_SIZE
    sub     rdx, [rbx + tlsc.tin_len]
    mov     rcx, [rbx + tlsc.under]
    call    utls_layer_recv                 ; (one push: aligned) as the socket answers, or a TLS failure's code
    cmp     rax, -4095
    jge     .judge
    mov     rax, -ECONNRESET                ; (below every errno: that code)
.judge:
    test    rax, rax
    jle     .out
    add     [rbx + tlsc.tin_len], rax
    jmp     .out

; -----------------------------------------------------------------------------
; utls_shake: the top layer's TLS handshake as far as the socket lets it go now: the engine's flights out
;   (utls_flush), the server's records in (utls_fill) and to the engine (utls_record), until CONNECTED and our last flight
;   is out. (C5: apart from what a member's handshake leads to, utls_handshake, for a proxy's leads elsewhere: ha_up_tls_shake
;   to tunnel.asm.)
;   In: rdi = conn (US_HS_SEND or US_HANDSHAKE, upx.tls set). Out: eax = 0: it ended well; 1: it waits, for OUT with a full
;   socket (US_HS_SEND), for IN with an empty one (US_HANDSHAKE), the events asked for; 2: it failed: esi = the error - the
;   socket's, -ECONNRESET at the server's close, a TLS failure's code (our alert sent first, best effort), -EPROTO for data
;   before its time -, edx = UF_DIAL for the first two, else UF_NONE.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
USH_CODE    equ 0       ; a failure's code
USH_FRAME   equ 8       ; two pushes + 8: aligned for the calls
global ha_up_tls_shake:function hidden
align 16
ha_up_tls_shake:
utls_shake:
    push    rbx
    push    r12
    sub     rsp, USH_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.tls]
.flush:
    mov     rdi, rbx
    call    utls_flush
    test    rax, rax
    js      .io_failed
    jnz     .wait_out
    test    dword [r12 + tlsc.flags], TC_OPEN
    jnz     .connected                      ; the handshake ended, our last flight gone
.record:
    mov     rdi, rbx
    call    utls_record
    cmp     eax, -1
    je      .fill
    cmp     eax, -2
    je      .tls_failed
    cmp     eax, HTTPASM_TLS_EVENT_CONNECTED
    je      .open
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .unexpected                     ; no answer can come before the request
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    je      .closed
    jmp     .flush                          ; a message taken: our answer to it (if any) out first
.open:
    or      dword [r12 + tlsc.flags], TC_OPEN
    jmp     .flush                          ; our Finished out, then the request
.fill:
    mov     rdi, rbx
    call    utls_fill
    test    rax, rax
    jg      .record
    jz      .closed
    cmp     rax, -EAGAIN
    jne     .io_failed
    mov     dword [rbx + conn.state], US_HANDSHAKE
    jmp     .interest
.wait_out:
    mov     dword [rbx + conn.state], US_HS_SEND
.interest:
    mov     rdi, rbx
    call    ha_set_interest
    mov     eax, 1
    jmp     .out
.connected:
    xor     eax, eax
    jmp     .out
.unexpected:
    mov     esi, -EPROTO
    mov     edx, UF_NONE
    jmp     .failed
.tls_failed:
    mov     [rsp + USH_CODE], rdx
    mov     rdi, rbx
    call    utls_flush                      ; our alert, if ours (best effort)
    mov     esi, [rsp + USH_CODE]
    mov     edx, UF_NONE
    jmp     .failed
.closed:
    mov     esi, -ECONNRESET
    mov     edx, UF_DIAL
    jmp     .failed
.io_failed:
    mov     esi, eax
    mov     edx, UF_DIAL
.failed:
    mov     eax, 2
.out:
    add     rsp, USH_FRAME
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_handshake: a member's TLS handshake as far as the socket lets it go now (utls_shake) - until
;   CONNECTED: then the protocol checked (none chosen, or "http/1.1": any
;   other is not this client's to speak, -EPROTO), and the connection's request sent (US_SENDING,
;   up_write). A full socket waits for OUT (US_HS_SEND), an empty one for IN (US_HANDSHAKE). The
;   server's close or a socket error ends the dial as a failed one (up_fail, UF_DIAL: the member
;   rests, the request goes elsewhere); a TLS failure - an alert of ours or the server's - fails
;   the request with its code, ours sent first (best effort): the next member would answer alike.
;   In: rdi = conn (US_HS_SEND or US_HANDSHAKE, upx.tls set). Clobbers the caller-saved
;   registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
UH_NAME     equ 0       ; httpasm_tls13_alpn's answer: the protocol's name
UH_FRAME    equ 8       ; two pushes + 8: aligned for the calls
align 16
utls_handshake:
    push    rbx
    push    r12
    sub     rsp, UH_FRAME
    mov     rbx, rdi
    call    utls_shake                      ; eax = 0 it ended, 1 it waits, 2 it failed: esi = the error, edx = the kind
    cmp     eax, 1
    je      .out
    ja      .fail
    mov     r12, [rbx + UPX + upx.tls]
    mov     rdi, r12
    lea     rsi, [rsp + UH_NAME]
    call    httpasm_tls13_alpn              ; rax = the name's octets (0: none chosen)
    cmp     rax, 2
    jne     .not_h2
    mov     rcx, [rsp + UH_NAME]
    cmp     word [rcx], 'h2'
    je      .h2                             ; (C3a step 4) HTTP/2 over TLS
.not_h2:
    test    rax, rax
    jz      .http1
    cmp     rax, 8
    jne     .unexpected
    mov     rcx, [rsp + UH_NAME]
    mov     rdx, 'http/1.1'
    cmp     [rcx], rdx
    jne     .unexpected
.http1:
    ; (C3a step 4) HTTP/1.1, or no protocol, on a connection that waited to learn its protocol (dialled for an
    ; HTTP/2 list: its block, ha_uh2_take's): a member requiring HTTP/2 over TLS fails it -EPROTO, its whole
    ; queue (UH2_REFUSED at .fail); any other is downgraded - it carries the queue's first request as HTTP/1.1,
    ; the rest dispatched again, the member marked HTTP/1.1 on this worker - and with no request left (every
    ; one cancelled meanwhile) it closes.
    cmp     qword [rbx + UPX + upx.h2], 0
    je      .send
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    mov     rcx, [rcx + upstream.members]
    mov     eax, [rbx + UPX + upx.member]
    imul    eax, eax, httpasm_upstream_member_size
    test    dword [rcx + rax + httpasm_upstream_member.flags], HTTPASM_UPSTREAM_MEMBER_H2C
    jnz     .unexpected                     ; TLS with H2C: HTTP/2 or nothing
    mov     rdi, rbx
    call    ha_race_opened                  ; (C4c) TCP's side of a race won it: what waited on QUIC's is its own
    mov     rdi, rbx
    call    ha_uh2_downgrade                ; eax = 0: upx.send is the queue's first; 1: none was left
    test    eax, eax
    jz      .send
    mov     rdi, rbx
    call    up_close
    jmp     .out
.h2:
    ; (C3a step 4) h2 chosen: the connection speaks HTTP/2 from here (RFC 7301 - the protocol chosen is the one
    ; spoken). One dialled the HTTP/1.1 way (its member marked so here, its request of its own) is adopted first:
    ; its block made, its request queued, the member's mark gone.
    cmp     qword [rbx + UPX + upx.h2], 0
    jne     .h2_dialled
    mov     rdi, rbx
    call    ha_uh2_adopt                    ; eax = 0, or -ENOMEM (the request on its block when there is one)
    test    eax, eax
    jz      .h2_open
    mov     esi, eax
    mov     edx, UF_UNSENT                  ; nothing went: the request elsewhere
    jmp     .fail
.h2_dialled:
    ; (C4c) A race dials for streams a member marked HTTP/1.1 here too: its server chose h2 now. And TCP's side of
    ; a race won it: what waited on QUIC's is its own.
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.h1]
    mov     ecx, [rbx + UPX + upx.member]
    mov     dword [rax + rcx * 4], 0
    mov     rdi, rbx
    call    ha_race_opened
.h2_open:
    mov     rdi, rbx
    call    ha_uh2_tls_open                 ; the preface, the queue as streams, what came behind Finished
    jmp     .out
.send:
    mov     dword [rbx + conn.state], US_SENDING
    mov     qword [rbx + UPX + upx.written], 0
    mov     rdi, rbx
    call    up_write
    jmp     .out
.unexpected:
    mov     esi, -EPROTO
    mov     edx, UF_NONE
.fail:
    ; (C3a step 4) A connection that waited to learn its protocol fails its whole queue on a TLS failure or a
    ; protocol it cannot speak (UF_NONE becomes UH2_REFUSED): the next connection would meet the same; a dial's
    ; failure (UF_DIAL) and a request that never went (UF_UNSENT) stay what they are.
    mov     eax, UH2_REFUSED
    cmp     qword [rbx + UPX + upx.h2], 0
    je      .failing
    test    edx, edx
    cmovz   edx, eax                        ; (UF_NONE is 0)
.failing:
    mov     rdi, rbx
    call    up_fail
.out:
    add     rsp, UH_FRAME
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_recv: up_read's recv over TLS - plaintext into the input as a recvfrom would put it there:
;   the rest of the last record first (tlsc.pt), then the next records' (utls_record), the socket
;   read (utls_fill) when tin holds no whole one; records with no plaintext (a session ticket, a
;   key update) taken on the way, what the engine queues for them sent as far as the socket takes
;   it (the rest goes with the next flush).
;   (C5) utls_layer_recv: the same of one of the connection's layers, rcx: a proxy's, below an origin's (utls_fill).
;   In: rdi = conn (upx.tls set), rsi = where, rdx = the room (> 0). Out: rax = octets copied
;   (> 0); 0 at the server's close_notify (the end of the stream); -EAGAIN when nothing more is
;   there now; -ECONNRESET at a FIN without close_notify (an incomplete close, RFC 9112 9.8); the
;   socket's -errno; or the TLS failure's code (our alert sent first, best effort). Clobbers the
;   caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_tls_recv:function hidden
align 16
ha_up_tls_recv:
utls_recv:
    mov     rcx, [rdi + UPX + upx.tls]
utls_layer_recv:
    push    rbx
    push    r12
    push    r13
    push    r14
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, rcx
    mov     r13, rsi                        ; where
    mov     r14, rdx                        ; the room
.again:
    mov     rcx, [r12 + tlsc.pt_len]
    test    rcx, rcx
    jnz     .copy
    test    dword [r12 + tlsc.flags], TC_PEER_CLOSED
    jnz     .end                            ; nothing is read after close_notify (RFC 9846 6.1)
    mov     rdi, rbx
    mov     rsi, r12
    call    utls_layer_record
    cmp     eax, -1
    je      .fill
    cmp     eax, -2
    je      .failed
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    je      .end
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .again                          ; its plaintext next (an empty one: the next record)
    mov     rdi, rbx
    mov     rsi, r12
    call    utls_layer_flush                ; what the engine queued for it, as far as it goes
    test    rax, rax
    js      .out
    jmp     .again
.copy:
    cmp     rcx, r14
    cmova   rcx, r14                        ; what fits; the rest waits in tlsc.pt
    mov     rax, rcx
    mov     rdi, r13
    mov     rsi, [r12 + tlsc.pt]
    rep     movsb
    mov     [r12 + tlsc.pt], rsi
    sub     [r12 + tlsc.pt_len], rax
    jmp     .out
.fill:
    mov     rdi, rbx
    mov     rsi, r12
    call    utls_layer_fill
    test    rax, rax
    jg      .again
    js      .out                            ; -EAGAIN, or the socket's -errno
    mov     rax, -ECONNRESET                ; a FIN without close_notify
    jmp     .out
.end:
    xor     eax, eax
    jmp     .out
.failed:
    mov     r13, rdx
    mov     rdi, rbx
    mov     rsi, r12
    call    utls_layer_flush                ; our alert, if ours (best effort)
    mov     rax, r13
.out:
    add     rsp, 8
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_idle: an idle TLS connection's records, taken as they come: a session ticket or a key
;   update leaves it idle and good (what the engine queues goes out, best effort); application
;   data (no request asked for it: RFC 9112 9.2), the server's close_notify or FIN, a TLS failure
;   or a socket error end it - (C5) and so does a server that talks for more than HA_UP_READS reads, however slowly: no server
;   has so much to say to nobody. (It is not left for the next turn, as a request's is: "good" means that nothing more is there.)
;   They are counted from look to look, for as long as the connection idles: upx.reads is 0 where that begins, since every reader
;   leaves it so, and 0 again where they are used up. (While each look had as many for itself, until 2026-12-26, a server lost its
;   connection only if it filled all of them in one look, and one that was a little slower than its reader never did.)
;   In: rdi = conn (upx.tls set). Out: eax = 0 (still good: nothing more there now) or -1 (done:
;   the caller closes it). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_tls_idle:function hidden
align 16
ha_up_tls_idle:                             ; (C5: pinned.asm's)
utls_idle:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.tls]
    mov     dword [rbx + UPX + upx.dry], 0  ; (what emptied the socket at the last look says nothing of this one)
    cmp     dword [rbx + UPX + upx.reads], 0
    jne     .record
    UP_TURN rbx                             ; the first look since it idles
.record:
    test    dword [r12 + tlsc.flags], TC_PEER_CLOSED | TC_FAILED
    jnz     .done
    cmp     qword [r12 + tlsc.pt_len], 0
    jne     .done                           ; plaintext no request asked for
    mov     rdi, rbx
    call    utls_record
    cmp     eax, -1
    je      .fill
    cmp     eax, -2
    je      .failed
    cmp     eax, HTTPASM_TLS_EVENT_DATA
    je      .record                         ; (the check above ends it - an empty record does not)
    cmp     eax, HTTPASM_TLS_EVENT_CLOSED
    je      .done
    mov     rdi, rbx
    call    utls_flush                      ; a key update's answer, if any (best effort)
    test    rax, rax
    js      .done
    jmp     .record
.fill:
    mov     rdi, rbx
    call    utls_fill
    test    rax, rax
    jg      .record
    cmp     rax, -EAGAIN
    jne     .done                           ; the end of the stream, or an error
    cmp     dword [rbx + UPX + upx.reads], 0
    je      .done                           ; (C5) spent: it talks on
    xor     eax, eax
    jmp     .out
.failed:
    mov     rdi, rbx
    call    utls_flush                      ; our alert, if ours (best effort)
.done:
    mov     eax, -1
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; utls_free: a TLS connection's layer at its close (up_close): close_notify queued - the engine
;   refuses it after a failure, or before the handshake ended: nothing goes then - and sent as far
;   as the socket takes it now; then the engine wiped and the block freed (its keys are secrets),
;   upx.tls cleared. (C5) Every layer so, from the top down: each one's goodbye goes through those below it.
;   In: rdi = conn (upx.tls set, its socket still open). Clobbers the caller-saved registers.
;   Keeps rbx, rbp, r12-r15. (C5: ha_up_tls_free to uh2.asm, whose connection says it before its FIN.)
; -----------------------------------------------------------------------------
global ha_up_tls_free:function hidden
align 16
ha_up_tls_free:
utls_free:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
.layer:
    mov     r12, [rbx + UPX + upx.tls]
    test    dword [r12 + tlsc.flags], TC_OPEN
    jz      .wipe                           ; never connected: nothing to close
    test    dword [r12 + tlsc.flags], TC_FAILED
    jnz     .wipe                           ; its alert said all there is
    mov     rdi, r12
    call    httpasm_tls13_close             ; (-1 when it cannot: nothing goes)
    mov     rdi, rbx
    call    utls_flush                      ; best effort: a full socket drops it
.wipe:
    mov     rax, [r12 + tlsc.under]
    mov     [rbx + UPX + upx.tls], rax      ; (0: that was all)
    mov     rdi, [r12 + tlsc.tout_bulk]     ; (C5: free(NULL) where it has none)
    call    free wrt ..plt
    mov     rdi, r12
    call    httpasm_tls13_wipe
    mov     rdi, r12
    call    free wrt ..plt
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .layer
    add     rsp, 8
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_up_event: an upstream connection's readiness (epoll's events, or an io_uring poll's result),
; acted on by its state: the dial's end (SO_ERROR says how; ERR and HUP included), more of the
; request, more of the response, or an idle connection that woke (the upstream closed it, or sent
; octets no request asked for: it is done). (C3a) An H2C member's connection: its dial's end sends
; the preface (ha_uh2_connected), and from then on HTTP/2's frames are uh2.asm's (ha_uh2_event).
;   In: rdi = conn (C_UPSTREAM, open), esi = the events. Clobbers the caller-saved registers.
;   Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
; (C4a) An HTTP/3 connection is in the handshake's state until its QUIC handshake completed: every event of it, then and
; after, is uh3.asm's (through ha_uh2_event, which its block's flag sends there).
global ha_up_event:function hidden (ha_up_event.end - ha_up_event)
align 16
ha_up_event:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; SO_ERROR's value and length
    mov     rbx, rdi
    mov     eax, [rbx + conn.state]
    cmp     eax, US_H2
    je      .h2                             ; (C3a) HTTP/2's frames (before the handshake's range: US_H2 is above it)
    cmp     eax, US_CONNECTING
    je      .connecting
    cmp     eax, US_SENDING
    je      .sending
    cmp     eax, US_IDLE
    je      .idle
    cmp     eax, US_EXPECT
    je      .answer                         ; (C2: Expect) the server's word, read as an answer (before the
                                            ; handshake's range: US_EXPECT is above it)
    cmp     eax, US_HANDSHAKE
    jae     .handshake                      ; (M5's client, C1) US_HANDSHAKE or US_HS_SEND
    test    dword [rbx + conn.flags], C_READ_PAUSED
    jnz     .paused                         ; (M5's client, C2) a streamed body its caller is not reading
.answer:
    mov     rdi, rbx                        ; a response is on its way
    call    up_read
    jmp     .out
.paused:
    ; (C2) Woken while paused: epoll's report of an error or a hang-up (made whatever the set), or an event taken
    ; in the same wait as the pause. Nothing is read: the stream meets it when its caller reads again (the set
    ; changes to IN and the report comes again), behind the octets the kernel holds. stream_quiet keeps epoll
    ; from repeating it meanwhile (a set changed since, by any path, is disarmed again here).
    mov     rdi, rbx
    call    stream_quiet
    jmp     .out
.handshake:
    cmp     eax, US_PINNED
    je      .idle                           ; (C5) idle, but for one request: what wakes it ends it, as it ends an idle one
    mov     rdi, rbx                        ; (esi: the events, untouched since the entry)
    cmp     qword [rbx + UPX + upx.tunnel], 0
    jne     .on_its_way                     ; (C5) through a proxy still
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .no_layer
    call    utls_handshake
    jmp     .out
.on_its_way:
    call    ha_tunnel_event
    jmp     .out
.no_layer:
    cmp     dword [rbx + conn.state], US_HELD
    jne     .h2                             ; (C4a) QUIC's: no TLS layer over a socket - its block says whose it is
    call    ha_race_tls                     ; (C4c) a held handshake woken: the server closed, which its start finds
    jmp     .out
.h2:
    mov     rdi, rbx                        ; (esi: the events, untouched since the entry)
    call    ha_uh2_event
    jmp     .out
.connecting:
    mov     dword [rsp], 0
    mov     dword [rsp + 8], 4
    mov     edi, [rbx + conn.fd]
    mov     esi, SOL_SOCKET
    mov     edx, SO_ERROR
    mov     r10, rsp
    lea     r8, [rsp + 8]
    mov     eax, SYS_getsockopt
    syscall
    test    eax, eax
    js      .dial_failed
    mov     eax, [rsp]
    neg     eax                             ; -errno, or 0
    jnz     .dial_failed
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    cmp     qword [rcx + upstream.tunnel], 0
    jne     .tunnel                         ; (C5) to a proxy, and there is more to do before the origin is reached
.linked:
    ; (C1) A TLS member's connection shakes hands first (utls_start), still inside the dial's
    ; window: its timer stays the connect timer until the request is sent, or fills the socket.
    mov     rcx, [rcx + upstream.members]
    mov     eax, [rbx + UPX + upx.member]
    imul    eax, eax, httpasm_upstream_member_size
    test    dword [rcx + rax + httpasm_upstream_member.flags], HTTPASM_UPSTREAM_MEMBER_TLS
    jnz     .tls                            ; (C3a step 4: TLS, or TLS with H2C - the handshake's end decides)
    cmp     dword [rcx + rax + httpasm_upstream_member.flags], HTTPASM_UPSTREAM_MEMBER_H2C
    je      .h2_connected                   ; (C3a) the preface and the streams waiting for the dial
    mov     dword [rbx + conn.state], US_SENDING
    mov     qword [rbx + UPX + upx.written], 0
.sending:
    mov     rdi, rbx
    call    up_write
    jmp     .out
.tls:
    mov     rdi, rbx
    mov     rax, [rbx + UPX + upx.h2]
    test    rax, rax
    jz      .shake_hands
    test    dword [rax + uh2.flags], UH2F_HOLD
    jnz     .hold
.shake_hands:
    call    utls_start
    jmp     .out
.hold:
    call    ha_race_hold                    ; (C4c) QUIC's answer is due about now: a moment for it
    jmp     .out
.h2_connected:
    mov     rdi, rbx
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    cmp     qword [rax + upstream.tunnel], 0
    jne     .h2_through                     ; (C5) its first frames may have come behind the tunnel's answer
    call    ha_uh2_connected
    jmp     .out
.h2_through:
    call    ha_uh2_tls_open
    jmp     .out
.tunnel:
    mov     rdi, rbx
    call    ha_tunnel_start
    jmp     .out
.dial_failed:
    mov     rdi, rbx
    mov     esi, eax
    mov     edx, UF_DIAL
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    cmp     qword [rax + upstream.proxy], 0
    je      .whose
    sub     esi, HTTPASM_ERROR_PROXY        ; (C5) the proxy could not be reached, whatever the origin
.whose:
    call    up_fail
    jmp     .out
.idle:
    ; (C1) An idle TLS connection takes the records that are no answer (a session ticket, a key
    ; update) and stays; anything else ends it, as stray octets end one in the clear.
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .retire
    mov     rdi, rbx
    call    utls_idle                       ; eax = 0: still good
    test    eax, eax
    jz      .out
.retire:
    mov     rdi, rbx
    call    up_retire
.out:
    add     rsp, 16
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_linked: (C5) the way through a proxy ended at an open tunnel (tunnel.asm): from here the connection is what a connect to the origin
;   itself leaves (ha_up_event.linked) - the member's TLS, HTTP/2's preface, or the request.
;   In: rdi = conn (its .tunnel gone). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_linked:function hidden (ha_up_linked.end - ha_up_linked)
align 16
ha_up_linked:
    push    rbx
    push    r12
    push    r13
    sub     rsp, 16                         ; ha_up_event's frame, and its registers
    mov     rbx, rdi
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    jmp     ha_up_event.linked
.end:

; -----------------------------------------------------------------------------
; up_read: reads the response until the socket is empty, parsing as octets come (up_parse) - (C5) or until it was read
; HA_UP_READS times: the rest waits for the next turn, as if it came then. A plain read of a streamed answer that got octets by then is
; answered with them as the turn ends (stream_turn), and a paused connection waits for its socket from there on alone, if it has to.
; Whole: up_complete. The end of the stream ends a body delimited by the close; anywhere else it
; is the upstream's reset, retried elsewhere when nothing of the answer came and the request may
; be repeated (may_repeat). A body's octets keep its window open (response_timer).
;   (C2: Expect: 100-continue) In US_EXPECT the answer is the server's word on a held body: a 100
;   (Continue) releases it (expect_release), a final answer refuses it (expect_refuse) and is
;   delivered as any is; octets that come do not extend the expectation's window.
;   In: rdi = conn (US_HEAD .. US_UNTIL_CLOSE, or US_EXPECT). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
up_read:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    UP_TURN rbx
.room:
    cmp     qword [rbx + UPX + upx.stream_from], 0
    je      .room_known
    mov     rdi, rbx
    call    stream_compact                  ; (C2) a stream's delivered octets leave the input first
.room_known:
    mov     rax, [rbx + conn.rlen]
    cmp     rax, [rbx + conn.rcap]
    jb      .recv
    mov     rdi, rbx
    call    input_grow                      ; eax = 0, -EMSGSIZE or -ENOMEM
    test    eax, eax
    jnz     .invalid
.recv:
    ; (C2) A pulled read waiting on a body of known length: the socket, (C5) or its records, straight into its buffer.
    mov     rcx, [rbx + UPX + upx.send]
    mov     eax, [rcx + usend.stream]
    and     eax, UST_HEAD | UST_PULL | UST_DRAIN
    cmp     eax, UST_HEAD | UST_PULL
    jne     .into_input                     ; (a drain too: no read waits, its octets are dropped from the input)
    mov     rdi, rbx
    call    stream_direct                   ; eax = 2 not direct, 0 waiting, 1 answered or failed
    cmp     eax, 1
    je      .out
    jb      .waits
.into_input:
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .tls_recv
    UP_DRY  rbx, .turn_ends
    dec     dword [rbx + UPX + upx.reads]   ; (C5: over TLS counted where the records are read: utls_layer_fill)
    jz      .turn_ends
    mov     edi, [rbx + conn.fd]
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, [rbx + conn.rlen]
    mov     rdx, [rbx + conn.rcap]
    sub     rdx, [rbx + conn.rlen]
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .recv
    cmp     rax, rdx                        ; (unsigned: an error is above any room)
    jae     .received
    mov     dword [rbx + UPX + upx.dry], 1
    jmp     .received
.tls_recv:
    ; (M5's client, C1) Over TLS the plaintext comes as a recv would bring it (utls_recv): 0 is
    ; the server's close_notify, a FIN without it -ECONNRESET - a body delimited by the close is
    ; whole only with close_notify (RFC 9112 9.8).
    mov     rdi, rbx
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, [rbx + conn.rlen]
    mov     rdx, [rbx + conn.rcap]
    sub     rdx, [rbx + conn.rlen]
    call    utls_recv
.received:
    cmp     rax, -EAGAIN
    je      .turn_ends
    test    rax, rax
    jz      .end_of_stream
    js      .error
    add     [rbx + conn.rlen], rax
    test    dword [rbx + conn.flags], C_READ_PAUSED
    jnz     .parse                          ; (C5) a read that came upon them: no window yet, it begins where the connection has to wait
    cmp     dword [rbx + conn.state], US_HEAD
    je      .parse
    cmp     dword [rbx + conn.state], US_EXPECT
    je      .parse                          ; (C2: Expect) the expectation's window is its own: octets do not extend it
    mov     rcx, [rbx + UPX + upx.send]
    test    dword [rcx + usend.stream], UST_DRAIN
    jnz     .parse                          ; (C2) a drain's window is its own: what it drops does not extend it
    mov     rdi, rbx                        ; a body that moves keeps its window
    call    response_timer
.parse:
    mov     rdi, rbx
    call    up_parse                        ; rax = 0 more, 1 whole, < 0 an invalid answer
    test    rax, rax
    js      .invalid
    mov     rcx, [rbx + UPX + upx.send]
    cmp     qword [rcx + usend.hold], 0
    jne     .held                           ; (C2: Expect) its body still waits for the server's word
.parsed:
    cmp     qword [rcx + usend.on_body], 0
    jne     .streamed                       ; (C2) a streamed answer: up_stream decides
    test    rax, rax
    jz      .room
    mov     rdi, rbx
    call    up_complete
    jmp     .out
.held:
    ; (C2: Expect: 100-continue) Nothing final yet (more needed, still US_EXPECT): a 100 (Continue) among the
    ; interim answers dropped releases the body (expect_release) - what came after the 100 stays in the input, read
    ; on as the answer once the body left - else the wait goes on. A final answer first (whole, or its head with a
    ; body on its way): the body never goes (expect_refuse), and the answer is delivered as any is.
    test    rax, rax
    jnz     .expect_refused
    cmp     dword [rbx + conn.state], US_EXPECT
    jne     .expect_refused
    cmp     dword [rbx + UPX + upx.continued], 0
    je      .room                           ; no word yet: read on
    mov     rdi, rbx
    call    expect_release
    jmp     .out
.expect_refused:
    mov     r13, rax                        ; the parse's outcome, for the delivery
    mov     rdi, rbx
    call    expect_refuse
    mov     rax, r13
    mov     rcx, [rbx + UPX + upx.send]
    jmp     .parsed
.streamed:
    mov     rdi, rbx
    mov     esi, eax
    call    up_stream                       ; eax = 0 read on, 1 stop
    test    eax, eax
    jz      .room
    jmp     .out
.end_of_stream:
    cmp     dword [rbx + conn.state], US_UNTIL_CLOSE
    jne     .cut
    mov     rax, [rbx + conn.rlen]          ; the end of the stream ends this body
    mov     [rbx + UPX + upx.consumed], rax
    mov     rcx, [rbx + UPX + upx.send]
    cmp     qword [rcx + usend.on_body], 0
    je      .complete
    mov     rdi, rbx
    mov     esi, 1
    call    up_stream                       ; (C2) a streamed body's end: its last octets and status 1
    jmp     .out
.complete:
    mov     rdi, rbx
    call    up_complete
    jmp     .out
.cut:
    mov     rax, -ECONNRESET
.error:
    mov     r13, rax
    mov     edx, UF_NONE
    cmp     dword [rbx + conn.state], US_HEAD
    je      .unanswered
    cmp     dword [rbx + conn.state], US_EXPECT
    jne     .broken                         ; (C2: Expect: a held body is no part of an answer either)
.unanswered:
    cmp     qword [rbx + conn.rlen], 0
    jne     .fail                           ; part of the answer came: it may have been acted on
    mov     rdi, rbx
    call    may_repeat
    mov     edx, UF_NONE
    test    eax, eax
    jz      .fail
    mov     edx, UF_UNSENT
.fail:
    mov     rdi, rbx
    mov     esi, r13d
    call    up_fail
    jmp     .out
.invalid:
    mov     r13, rax
.broken:
    mov     rdi, rbx
    mov     esi, r13d
    call    stream_turn                     ; (C5) behind octets that a plain read holds: it gets them, the next one the failure
    test    eax, eax
    jnz     .out
    mov     edx, UF_NONE
    jmp     .fail
.turn_ends:
    ; (C5) Nothing more is there now, or this turn has read enough: a plain read that holds octets is answered with them.
    mov     rdi, rbx
    xor     esi, esi
    call    stream_turn
    test    eax, eax
    jnz     .out
.waits:
    ; The connection waits for its socket. One that is paused still - a read came upon it (stream_read) and found nothing, or not enough - is not from
    ; here on. Until 2026-12-26 it was unpaused before anything was read and paused behind the answer, two system calls for each read that found all it
    ; wanted.
    test    dword [rbx + conn.flags], C_READ_PAUSED
    jz      .out
    mov     rdi, rbx
    call    stream_unpause
.out:
    mov     dword [rbx + UPX + upx.reads], 0    ; (a closed connection's memory stays until the batch ends)
    pop     r13
    pop     r12
    pop     rbx
    ret

; up_read_on: (C5) up_read for an answer some of which is in the input already: what is there is parsed first, then it reads on.
;   In: rdi = conn (US_HEAD, with a request; its input not empty). Clobbers the caller-saved registers.
align 16
up_read_on:
    push    rbx
    push    r12
    push    r13                             ; up_read's frame, and its registers
    mov     rbx, rdi
    UP_TURN rbx
    jmp     up_read.parse

; =============================================================================
; (M5's client, C2) A streamed answer on the worker. up_read hands each parse's outcome to up_stream: before the
; head went, a whole answer is up_complete's (done() - the head callback - gets it whole, stream NULL) and a head
; whole with its body still on its way goes at once (stream_head: the record is the stream); after it, the body is
; pushed (stream_push: what each parse decoded, to on_body, which may pause) or pulled (stream_pull: into the read
; waiting; stream_direct reads a cleartext body of known length straight into it). The input keeps what was not
; delivered from upx.stream_from on; up_read's room moves it down (stream_compact).
; A pulled read is the worker's from the moment it takes the read's post (stream_control copies the post's buffer
; into usend.lent): never sooner - the reader's thread writes the post's fields, and a read answered before it was
; taken would leave its post to find nothing. A stream reads only while its caller wants octets - pushed and not
; paused, or pulled with a read taken - and
; every parse decodes all the input allows before a pause, so what a pause leaves in the input is delivered (pushed)
; or waits for reads (pulled), and the rest is an undecodable piece of framing: a resume, or a read that needs the
; socket, goes straight to up_read; and the input never fills past the head (input_grow is never a stream's). In
; between, the connection is paused (stream_pause: C_READ_PAUSED, its timer never - still on the heap, where up_cancel
; finds every open upstream connection) and nothing on it is looked at: not even an error or a hang-up, which epoll
; reports whatever the set - stream_quiet lets it do so once, and ha_up_event leaves it. The stream meets them when its
; caller reads again, after the octets the kernel holds, as under io_uring (no poll while paused) and as .NET's own
; handler meets a reset only when it reads. So on_body hears a failure only while its caller waits for octets - and at
; once from a cancel or the worker's end (up_fail_request: stream_finish). The end returns the connection as any
; answer's does (up_complete, its delivery skipped).
; A drain (httpasm_upstream_drain, the owner's pick of 2026-12-18: "Drain, then reuse") is the caller giving the body
; up: stream_drain reads the connection again and drops what is decoded (stream_drop, from up_stream) within the
; drain's octets and window, so a body given up near its end leaves its connection in the pool rather than closed.
; (C3a step 2) A body an HTTP/2 stream carries comes from its frames instead: uh2.asm delivers it (uh2_deliver) and
; takes its resumes, reads and drains from stream_control (ha_uh2_control, ha_uh2_drain); stream_finish and
; stream_release stay shared - its failures and its record's free.
; =============================================================================
HA_UP_STREAM_INPUT  equ 65536               ; a streamed body's input: each recv brings up to this (a push's chunk)
HA_UP_NEVER         equ -1                  ; a paused stream's timer: never - the latest in every unsigned comparison
                                            ; of the heap, and ha_up_deadline's "none" when it is the earliest

; stream_available: the decoded body octets the input holds past upx.stream_from. Content-Length: what came of the
; message (no more than its end: past it are stray octets); chunked: the decoded part; until the close: all of it.
;   In: rdi = conn. Out: rax. Clobbers rcx and the flags.
align 16
stream_available:
    mov     rcx, [rdi + conn.rlen]
    cmp     dword [rdi + conn.state], US_UNTIL_CLOSE
    je      .measured
    mov     rcx, [rdi + UPX + upx.body_end] ; chunked: the decoded end; Content-Length: the message's end
    cmp     dword [rdi + conn.state], US_LENGTH
    jne     .measured
    cmp     rcx, [rdi + conn.rlen]
    cmova   rcx, [rdi + conn.rlen]          ; what came of it so far
.measured:
    mov     rax, rcx
    sub     rax, [rdi + UPX + upx.stream_from]
    ret

; stream_compact: the input's octets past upx.stream_from move down to its start (delivered ones gone) - the
; message's end (Content-Length) and the decoded end (chunked) with them. Forward, the destination below the source.
;   In: rdi = conn. Clobbers rax, rcx, rdx, rsi, rdi and the flags.
align 16
stream_compact:
    mov     rcx, [rdi + UPX + upx.stream_from]
    test    rcx, rcx
    jz      .out
    mov     qword [rdi + UPX + upx.stream_from], 0
    cmp     dword [rdi + conn.state], US_UNTIL_CLOSE
    je      .ends_moved
    sub     [rdi + UPX + upx.body_end], rcx
.ends_moved:
    mov     rdx, [rdi + conn.rlen]
    sub     rdx, rcx
    mov     [rdi + conn.rlen], rdx
    mov     rax, rdi
    mov     rdi, [rax + conn.rbuf]
    lea     rsi, [rdi + rcx]
    mov     rcx, rdx
    rep     movsb                           ; (nothing for an input all delivered)
.out:
    ret

; stream_pause: nothing is read on the connection until stream_unpause: out of the wait (stream_quiet), its timer
; never - set only when it is not never already, as a pulled stream pauses after every read (a never timer is on the
; heap: heap_set put it there, and only up_complete, up_close and a due timer take one off).
;   In: rdi = conn. Clobbers the caller-saved registers.
align 16
stream_pause:
    push    rbx
    mov     rbx, rdi
    or      dword [rbx + conn.flags], C_READ_PAUSED
    call    stream_quiet                    ; (rdi = conn)
    cmp     qword [rbx + conn.deadline], HA_UP_NEVER
    je      .out
    mov     rdi, rbx
    mov     rsi, HA_UP_NEVER
    call    heap_set
.out:
    pop     rbx
    ret

; stream_quiet: a paused connection waits for nothing. io_uring: no poll is armed (ha_interest_mask gives nothing, so
; ha_set_interest lets the submission walk remove one). epoll reports an error or a hang-up whatever the set, and
; level-triggered: with a set of 0 a reset connection would wake the worker on every wait for as long as its caller
; does not read. So the set becomes EPOLLONESHOT alone - one report at most, then the registration disarmed - and
; conn.pad says so, as ha_set_interest keeps it: the stream's next read changes the set (IN), which arms it again.
; The server's own connections never pause so; this stays in upstream.asm (C5: ha_up_quiet to tunnel.asm, whose dial waits for its caller).
;   In: rdi = conn. Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
global ha_up_quiet:function hidden
align 16
ha_up_quiet:
stream_quiet:
    mov     rax, [rdi + conn.worker]
    cmp     dword [rax + worker.uring], 0
    jne     ha_set_interest                 ; (a tail call: the walk removes the poll)
    cmp     dword [rdi + conn.pad], EPOLLONESHOT
    je      .out                            ; disarmed already
    sub     rsp, 24                         ; struct epoll_event (12) + alignment
    mov     dword [rdi + conn.pad], EPOLLONESHOT
    mov     dword [rsp], EPOLLONESHOT
    mov     [rsp + 4], rdi                  ; the event's data: the connection, as registered
    mov     edx, [rdi + conn.fd]
    mov     edi, [rax + worker.epfd]
    mov     esi, EPOLL_CTL_MOD
    mov     r10, rsp
    mov     eax, SYS_epoll_ctl
    syscall                                 ; (a MOD of a registered descriptor: nothing to fail on)
    add     rsp, 24
.out:
    ret

; stream_unpause: the connection is read again: IN and RDHUP (a change of set: epoll armed again), and the
; response's window from now.
;   In: rdi = conn. Clobbers the caller-saved registers.
align 16
stream_unpause:
    push    rbx
    mov     rbx, rdi
    and     dword [rbx + conn.flags], ~C_READ_PAUSED
    call    ha_set_interest
    mov     rdi, rbx
    call    response_timer
    pop     rbx
    ret

; stream_release: a stream's record whose final status went is freed - unless it is on its worker's posts' stack as
; a resume or read pushed before that status (UST_QUEUED), which then frees it when taken (stream_control, or
; post_cancel at the worker's end), or (C2) an upload's pieces are still lent (usend.pieces_out): the last one's
; answer frees it (piece_answer).
;   In: rdi = usend. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
;   (C3a step 2: ha_up_stream_release to uh2.asm, an HTTP/2 stream's end - its HTTP/2 state freed first there.)
global ha_up_stream_release:function hidden
align 16
ha_up_stream_release:
stream_release:
    test    dword [rdi + usend.stream], UST_QUEUED
    jnz     .out
    cmp     qword [rdi + usend.pieces_out], 0
    jne     .out                            ; (C2) a piece is still lent: its answer frees it
    push    rbx                             ; one push: aligned for the call
    mov     rbx, rdi
    HA_FREE_OCTETS rbx                      ; (0: freed with the head)
    mov     rdi, rbx
    pop     rbx
    jmp     free wrt ..plt                  ; (a tail call: the record last)
.out:
    ret

; stream_finish: a stream's final status goes now - to the read waiting with its buffer (pulled), or with no octets
; - and its record is released. UST_FINAL is set first: a resume or read pushed before it is found queued then.
; up_fail_request comes here for a stream's failure (its connection closed already, or closing: a cancel, the
; worker's end).
;   In: rdi = usend, esi = the status (1 the end, or < 0). Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
align 16
stream_finish:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12d, esi
    mov     qword [rbx + usend.stream_conn], 0
    mov     r13, [rbx + usend.lent]         ; (a read still on the posts' stack is not the worker's: NULL then)
    mov     qword [rbx + usend.lent], 0
    mov     qword [rbx + usend.lent_filled], 0   ; (a failure: what a fill read held is not delivered)
    lock or dword [rbx + usend.stream], UST_FINAL
    mov     rdi, [rbx + usend.context]
    mov     rsi, r13
    xor     edx, edx
    mov     ecx, r12d
    call    [rbx + usend.on_body]
    mov     rdi, rbx
    call    stream_release
    pop     r13
    pop     r12
    pop     rbx
    ret

; stream_control: a stream's resume or read taken off the posts' stack (ha_up_posted). UST_QUEUED clears first -
; another may be pushed from here on. A stream that ended meanwhile (a cancel: its final status went) is only freed;
; else a read goes to stream_read, a resume unpauses the connection and reads on (up_read: nothing new in the input,
; so the socket). (C3a step 2) An HTTP/2 stream's (usend.h2_id set: uh2.asm's from its head on) goes to uh2.asm -
; its resume, read and drain (ha_uh2_control, ha_uh2_drain) - once its read's buffer is the worker's, as here.
;   In: rdi = usend. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_control:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    test    dword [rbx + usend.read_flags], HA_READ_DRAIN
    jnz     .drain                          ; (the owner's pick of 2026-12-18) a drain, not a read or resume
    ; A read's buffer becomes the worker's now, before UST_QUEUED clears: the post was taken (its payload is
    ; visible: the take's xchg after the push's lock cmpxchg), and no next read can be posted over it until then.
    ; (A resume's record carries no payload: the copy is a read's, harmless for a resume's 0s.)
    mov     rax, [rbx + usend.read_buffer]
    mov     [rbx + usend.lent], rax
    mov     rax, [rbx + usend.read_capacity]
    mov     [rbx + usend.lent_capacity], rax
    mov     qword [rbx + usend.lent_filled], 0
    test    dword [rbx + usend.read_flags], HTTPASM_UPSTREAM_READ_FILL
    jz      .not_fill
    lock or dword [rbx + usend.stream], UST_FILL
    jmp     .flags_taken
.not_fill:
    lock and dword [rbx + usend.stream], ~UST_FILL
.flags_taken:
    lock and dword [rbx + usend.stream], ~UST_QUEUED
    mov     eax, [rbx + usend.stream]
    test    eax, UST_FINAL
    jnz     .release
    cmp     dword [rbx + usend.h2_id], 0
    jne     .h2                             ; (C3a step 2) an HTTP/2 stream: its frames are uh2.asm's
    mov     rdi, [rbx + usend.stream_conn]
    test    eax, UST_PULL
    jnz     .read
    lock and dword [rbx + usend.stream], ~UST_PAUSED
    call    stream_unpause                  ; (rdi = conn)
    mov     rdi, [rbx + usend.stream_conn]
    call    up_read
    jmp     .out
.read:
    call    stream_read                     ; (rdi = conn)
    jmp     .out
.h2:
    mov     rdi, rbx
    call    ha_uh2_control                  ; (C3a step 2) the stream's resume or read, on its connection or detached
    jmp     .out
.release:
    mov     rdi, rbx
    call    stream_release
.out:
    pop     rbx
    ret
.drain:
    ; Its payload becomes the worker's as a read's does, before UST_QUEUED clears: the most it drops.
    mov     rax, [rbx + usend.read_capacity]
    mov     [rbx + usend.drain_left], rax
    lock and dword [rbx + usend.stream], ~UST_QUEUED
    test    dword [rbx + usend.stream], UST_FINAL
    jnz     .release                        ; the body ended meanwhile (its end, a failure, a cancel): only freed
    cmp     dword [rbx + usend.h2_id], 0
    jne     .h2_drain                       ; (C3a step 2) an HTTP/2 stream: reset, its connection kept
    mov     rdi, [rbx + usend.stream_conn]
    call    stream_drain
    jmp     .out
.h2_drain:
    mov     rdi, rbx
    call    ha_uh2_drain
    jmp     .out

; stream_drain: (C2: the owner's pick of 2026-12-18, "Drain, then reuse") a drain taken - the caller gave the body
; up. A read the worker took and has not answered (the caller's mistake: a drain made while its read was on its way)
; ends the stream as a cancel does: closed, that read answered with -ECANCELED. A body the close delimits has no
; connection to keep (-ECANCELED), and a Content-Length body whose rest - held or not - is more than the drain may
; drop is not read for nothing (-EMSGSIZE): both close at once, and a request waiting for room takes the place
; (up_fail). Else UST_DRAIN: the window becomes the drain's own (up_read no longer moves it), the
; connection is read again (a pulled stream pauses between reads, a pushed one may be paused: the set changes to IN,
; which arms epoll again after stream_quiet's EPOLLONESHOT), what the input holds is dropped now (stream_drop: the
; end when it was the last) and the socket read for the rest - up_read decodes into the input as for a pushed body,
; and up_stream drops (stream_drop). A chunked body's rest is not known before its end: it is counted on the way.
;   In: rdi = conn (the stream's, its record not final). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_drain:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     r13d, [r12 + usend.broke]
    test    r13d, r13d
    jnz     .close                          ; (C5) it failed already, behind what the last read got: so the drain ends
    mov     r13d, -ECANCELED
    cmp     qword [r12 + usend.lent], 0
    jne     .close                          ; a read taken: ended as a cancel ends it
    cmp     dword [rbx + conn.state], US_UNTIL_CLOSE
    je      .close                          ; its end is the close: nothing to keep
    cmp     dword [rbx + conn.state], US_LENGTH
    jne     .drain                          ; chunked: counted on the way
    mov     r13d, -EMSGSIZE
    mov     rax, [rbx + UPX + upx.body_end] ; the message's end in the input's terms, less what was delivered:
    sub     rax, [rbx + UPX + upx.stream_from]  ; the body's rest, held or not
    cmp     rax, [r12 + usend.drain_left]
    ja      .close
.drain:
    lock or dword [r12 + usend.stream], UST_DRAIN
    lock and dword [r12 + usend.stream], ~UST_PAUSED
    and     dword [rbx + conn.flags], ~C_READ_PAUSED
    mov     rax, [rbx + conn.worker]
    mov     esi, [r12 + usend.drain_ms]
    add     rsi, [rax + worker.now_ms]
    mov     rdi, rbx
    call    heap_set                        ; the drain's window, from now
    mov     rdi, rbx
    call    ha_set_interest                 ; IN and RDHUP again
    mov     rdi, rbx
    xor     esi, esi
    test    dword [r12 + usend.stream], UST_WHOLE
    setnz   sil                             ; (pulled) the answer whole in the input: what it holds is the rest
    call    stream_drop                     ; eax = 1: ended or closed
    test    eax, eax
    jnz     .out
    mov     rdi, rbx
    call    up_read                         ; the rest, from the socket
    jmp     .out
.close:
    mov     rdi, rbx
    mov     esi, r13d
    mov     edx, UF_NONE
    call    up_fail                         ; closed; on_body's final status (up_fail_request: stream_finish)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; stream_drop: (C2) a drained body's decoded octets are dropped, counted against what the drain may still drop
; (usend.drain_left) - past it the connection closes (-EMSGSIZE) -; the body's end (whole) ends the stream with
; status 1 and no octets, and the connection goes back as any answer's does (up_complete: kept when the answer lets
; it, its stray-octet check included); else the input keeps only its undecoded rest (stream_compact) and is read on.
;   In: rdi = conn, esi = whole. Out: eax = 0 read on, 1 stop (ended or closed: the connection may be idle or
;   closed). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_drop:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     r13d, esi
    mov     rdi, rbx
    call    stream_available                ; rax: the decoded octets held
    sub     [r12 + usend.drain_left], rax
    jb      .over                           ; more than the drain may drop
    add     [rbx + UPX + upx.stream_from], rax
    test    r13d, r13d
    jnz     .ended
    mov     rdi, rbx
    call    stream_compact                  ; only the undecoded rest stays
    xor     eax, eax
    jmp     .out
.ended:
    lock or dword [r12 + usend.stream], UST_FINAL
    mov     rdi, rbx
    call    up_ending                       ; (C5) before its caller hears of it
    mov     rdi, [r12 + usend.context]
    xor     esi, esi                        ; no octets: the caller gave them up
    xor     edx, edx
    mov     ecx, 1
    call    [r12 + usend.on_body]           ; the drain's outcome: the body's end
    mov     rdi, rbx
    call    up_complete                     ; kept or closed; the record freed
    mov     eax, 1
    jmp     .out
.over:
    mov     rdi, rbx
    mov     esi, -EMSGSIZE
    mov     edx, UF_NONE
    call    up_fail                         ; closed; on_body's final status (stream_finish)
    mov     eax, 1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; stream_answer: the read taken gets its answer now - the octets its buffer holds (usend.lent_filled) and the status:
; 1, the body's end (UST_FINAL first; then the end: up_complete, the connection kept or closed, the record freed), or
; 0, and the connection pauses between reads.
;   In: rdi = conn, esi = the status (0 or 1). Out: eax = 1 (stop: the connection may be idle or closed). Clobbers the
;   caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_answer:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     r13d, esi
    test    r13d, r13d
    jz      .status
    lock or dword [r12 + usend.stream], UST_FINAL
    call    up_ending                       ; (C5) (rdi) before the reader hears of it
.status:
    mov     rsi, [r12 + usend.lent]
    mov     rdx, [r12 + usend.lent_filled]
    xor     eax, eax
    mov     [r12 + usend.lent], rax
    mov     [r12 + usend.lent_filled], rax
    mov     rdi, [r12 + usend.context]
    mov     ecx, r13d
    call    [r12 + usend.on_body]
    mov     rdi, rbx
    test    r13d, r13d
    jnz     .ended
    call    stream_pause                    ; between reads: nothing read
    jmp     .out
.ended:
    call    up_complete
.out:
    mov     eax, 1
    pop     r13
    pop     r12
    pop     rbx
    ret

; stream_turn: (C5) a turn of the connection ends, or what it reads failed (esi): a plain read that got octets in it is answered with them, all that
; came however many chunks or records it was, for each answer wakes its reader, and the reader's next read the worker. Until 2026-12-26 it was
; answered after each read of the socket: a long answer in chunks then took two to three times the processor time that .NET's handler takes for
; it, and one over TLS as much and more (docs/DESIGN.md, "C5, a turn for a read"). A failure waits for the next read (usend.broke), which would have met it: whatever a connection
; brought before it broke its reader gets, as over HTTP/2 (uh2_end). A fill read has no use for a part.
;   In: rdi = conn (with a request, streamed or not), esi = 0, or the failure (< 0). Out: eax = 1: answered, and the connection paused; 0: no
;   such read is there, and nothing was done. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_turn:
    mov     rcx, [rdi + UPX + upx.send]
    cmp     qword [rcx + usend.lent_filled], 0  ; (0 without a read taken, and for whoever does not stream)
    je      .none
    test    dword [rcx + usend.stream], UST_FILL
    jnz     .none
    mov     [rcx + usend.broke], esi
    xor     esi, esi
    jmp     stream_answer                   ; (a tail call: eax = 1)
.none:
    xor     eax, eax
    ret

; stream_read: a pulled read arrived (its buffer, room and flags in the record). Octets the input holds - or the answer
; whole in it - go into it first (stream_pull: it is answered with them where they fill it or end the body); the room it has
; left comes from the socket: a cleartext body of known length straight into its buffer (stream_direct), any other through
; the input (up_read: decoded first). (C5) So a plain read is answered with what the input held and what the socket holds by now,
; and neither changes what the connection waits for unless the read has to wait. A body that failed behind the last read's octets fails here.
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_read:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     esi, [r12 + usend.broke]
    test    esi, esi
    jnz     .broke
    test    dword [r12 + usend.stream], UST_WHOLE
    jnz     .held
    mov     rdi, rbx
    call    stream_available
    test    rax, rax
    jz      .socket
.held:
    mov     rdi, rbx
    xor     esi, esi
    test    dword [r12 + usend.stream], UST_WHOLE
    setnz   sil
    call    stream_pull                     ; eax = 1 answered (or ended), 0 it has room for more
    test    eax, eax
    jnz     .out
.socket:
    mov     rdi, rbx
    call    stream_direct                   ; eax = 1 answered or failed, 0 waiting for the socket, 2 not direct
    cmp     eax, 1
    je      .out
    mov     rdi, rbx                        ; (the flags stand)
    ja      .through
    call    stream_unpause                  ; direct, the socket empty: its octets come with IN; the response's window, from now
    jmp     .out
.through:
    call    up_read                         ; decoded first: the socket through the input
    jmp     .out
.broke:
    mov     rdi, rbx
    mov     edx, UF_NONE
    call    up_fail                         ; (up_fail_request: stream_finish - this read gets it)
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; stream_direct: a pulled read waits on a body the input holds nothing of (stream_read lets it take what is held
; first, and up_read reads a pulled stream only while a read waits): a body of known length is read from the
; socket straight into the read's buffer, past what it holds, no more than its room or what the body has left - the
; caller's buffer the only copy's destination after the kernel's. (C5) Over TLS so are its records, opened where they lie (utls_recv), and that
; in a reader's turn alone, whose reads are counted: whoever calls outside one is sent to up_read, which begins it and comes here. In the clear
; a plain read is answered after one receive, which brings all there is; a fill read, and any over TLS, reads on while there are octets,
; answered once full. The body's last octets end it (status 1: the
; input empty, no stray octet came); a socket with nothing more leaves the read waiting - a fill read short of full
; with the response's window from now, (C5) but a plain one is answered with what the input had held -; an end or an error fails the
; body, (C5) behind such octets at the next read (stream_turn).
; What is left of a record behind the body's end stays in the layer: no request asked for it, and the connection is not used again (utls_idle).
;   In: rdi = conn. Out: eax = 2 not direct (another framing, TLS outside a turn), 0 waiting for the socket, 1 answered or failed.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_direct:
    mov     eax, 2
    cmp     dword [rdi + conn.state], US_LENGTH
    jne     .out                            ; chunked or until the close: framing to decode, or no end known
    cmp     qword [rdi + UPX + upx.tls], 0
    je      .direct
    cmp     dword [rdi + UPX + upx.reads], 0
    je      .out
.direct:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    call    stream_compact                  ; (rdi = conn: an input all delivered goes back to empty)
.recv:
    mov     rdx, [r12 + usend.lent_capacity]
    sub     rdx, [r12 + usend.lent_filled]  ; the buffer's room left
    mov     rax, [rbx + UPX + upx.body_end] ; (empty input: the octets the body has left)
    cmp     rdx, rax
    cmova   rdx, rax
    mov     rsi, [r12 + usend.lent]
    add     rsi, [r12 + usend.lent_filled]
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .record
    mov     edi, [rbx + conn.fd]
    mov     r10d, MSG_DONTWAIT
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .recv
.came:
    cmp     rax, -EAGAIN
    je      .waiting
    test    rax, rax
    jz      .cut
    js      .failed
    add     [r12 + usend.lent_filled], rax  ; the octets now in the caller's buffer
    sub     [rbx + UPX + upx.body_end], rax
    cmp     qword [rbx + UPX + upx.body_end], 0
    je      .ended
    mov     rax, [r12 + usend.lent_capacity]
    cmp     [r12 + usend.lent_filled], rax
    jae     .full
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .recv                           ; a record at a time: there may be more of them
    test    dword [r12 + usend.stream], UST_FILL
    jnz     .recv                           ; a fill read with room: the socket may hold more
.full:
    mov     rdi, rbx
    xor     esi, esi
    call    stream_answer
    jmp     .done
.record:
    mov     rdi, rbx
    call    utls_recv                       ; (rsi, rdx) as a receive would answer; 0: the server's close_notify
    jmp     .came
.ended:
    mov     qword [rbx + UPX + upx.consumed], 0   ; the message whole and the input empty: nothing stray
    mov     rdi, rbx
    mov     esi, 1
    call    stream_answer                   ; its last octets, status 1, the end
    jmp     .done
.waiting:
    ; Nothing more now. A fill read already holding octets waits for the rest with a new window: a body that moves
    ; keeps its window, as up_read's reads into the input keep it.
    cmp     qword [r12 + usend.lent_filled], 0
    je      .empty
    mov     rdi, rbx
    xor     esi, esi
    call    stream_turn                     ; (C5) a plain one is answered: eax = 1
    test    eax, eax
    jnz     .done
    mov     rdi, rbx
    call    response_timer
.empty:
    xor     eax, eax
    jmp     .done
.cut:
    mov     rax, -ECONNRESET                ; the end before the body's: the upstream cut it short
.failed:
    mov     r13, rax
    mov     rdi, rbx
    mov     esi, r13d
    call    stream_turn                     ; (C5) behind what the input had held: that is a plain read's answer
    test    eax, eax
    jnz     .done
    mov     rdi, rbx
    mov     esi, r13d
    mov     edx, UF_NONE
    call    up_fail                         ; (up_fail_request: stream_finish - the read waiting gets it)
    mov     eax, 1
.done:
    pop     r13
    pop     r12
    pop     rbx
.out:
    ret

; stream_pull: the read taken takes held octets from the input - as many as its buffer has room for past what it holds.
; The body's last (the answer whole, and everything held taken) end it: status 1 and the end. Else it is answered once
; it is full, and the connection pauses; short of that there may be more in this turn (0: read on), (C5) as whose end a plain
; read is answered with what it got (stream_turn). No read taken: the connection pauses. whole (esi): the parse found the answer
; whole - kept in the record (UST_WHOLE) for the reads still to come.
;   In: rdi = conn, esi = whole. Out: eax = 0 read on (the read has room), 1 stop.
;   Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_pull:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    test    esi, esi
    jz      .whole_known
    lock or dword [r12 + usend.stream], UST_WHOLE
.whole_known:
    cmp     qword [r12 + usend.lent], 0
    je      .idle                           ; no read taken (one on the posts' stack is answered once taken)
    mov     rdi, rbx
    call    stream_available
    mov     r13, rax                        ; held
    mov     r14, [r12 + usend.lent_capacity]
    sub     r14, [r12 + usend.lent_filled]  ; the buffer's room left
    cmp     r13, r14
    cmovb   r14, r13                        ; as many as it has room for
    mov     rdi, [r12 + usend.lent]
    add     rdi, [r12 + usend.lent_filled]
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, [rbx + UPX + upx.stream_from]
    mov     rcx, r14
    rep     movsb
    add     [rbx + UPX + upx.stream_from], r14
    add     [r12 + usend.lent_filled], r14
    test    dword [r12 + usend.stream], UST_WHOLE
    jz      .wants
    cmp     r13, r14
    jne     .wants
    mov     rdi, rbx
    mov     esi, 1
    call    stream_answer                   ; whole, and these were the last: status 1, the end
    jmp     .out
.wants:
    mov     rax, [r12 + usend.lent_capacity]
    cmp     [r12 + usend.lent_filled], rax
    jb      .more
    mov     rdi, rbx
    xor     esi, esi
    call    stream_answer
    jmp     .out
.idle:
    mov     rdi, rbx
    call    stream_pause
    mov     eax, 1
    jmp     .out
.more:
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; stream_push: what the parse decoded goes to on_body now: whole - its last octets, status 1, and the end
; (up_complete); else what is held, status 0, then the input compacted (only the undecoded rest stays) - and a
; nonzero return pauses the connection. (Never called paused: a paused connection is not read.)
;   In: rdi = conn, esi = whole. Out: eax = 0 read on, 1 stop. Clobbers the caller-saved registers. Keeps rbx, rbp,
;   r12-r15.
align 16
stream_push:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     r15d, esi
    mov     rdi, rbx
    call    stream_available
    mov     r13, rax
    test    r15d, r15d
    jnz     .last
    xor     eax, eax
    test    r13, r13
    jz      .out                            ; nothing decoded yet: read on
    mov     rdi, [r12 + usend.context]
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, [rbx + UPX + upx.stream_from]
    mov     rdx, r13
    xor     ecx, ecx
    call    [r12 + usend.on_body]
    mov     r14d, eax                       ; nonzero: pause
    add     [rbx + UPX + upx.stream_from], r13
    mov     rdi, rbx
    call    stream_compact
    xor     eax, eax
    test    r14d, r14d
    jz      .out
    lock or dword [r12 + usend.stream], UST_PAUSED
    mov     rdi, rbx
    call    stream_pause
    mov     eax, 1
    jmp     .out
.last:
    lock or dword [r12 + usend.stream], UST_FINAL
    mov     rdi, rbx
    call    up_ending                       ; (C5) before on_body hears of it
    mov     rdi, [r12 + usend.context]
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, [rbx + UPX + upx.stream_from]
    mov     rdx, r13
    mov     ecx, 1
    call    [r12 + usend.on_body]
    mov     rdi, rbx
    call    up_complete                     ; (the record freed there unless a read or resume is queued)
    mov     eax, 1
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; stream_head: a streamed answer's head is whole and its body still on its way: done() - the head callback - gets
; the head now, the record as its stream, the response's body NULL and 0. The request's octets go (its answer began:
; never sent again; a lent body is the caller's again), the head's octets leave the input (the body starts it), and
; a heap input below HA_UP_STREAM_INPUT grows once to it (each recv then brings up to it; no memory for it: the
; smaller serves). A mapped input is never below it (HA_UP_MAP_THRESHOLD and up).
;   In: rdi = conn. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
stream_head:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    xor     eax, eax
    mov     [rbx + UPX + upx.response + httpasm_client_response.body], rax
    mov     [rbx + UPX + upx.response + httpasm_client_response.body_length], rax
    mov     [rbx + UPX + upx.response + httpasm_client_response.trailers], rax
    mov     [rbx + UPX + upx.response + httpasm_client_response.trailer_count], rax   ; (and .result)
    HA_FREE_OCTETS r12
    xor     eax, eax
    mov     [r12 + usend.bytes], rax
    mov     [r12 + usend.body], rax
    mov     [r12 + usend.body_length], rax
    mov     [r12 + usend.stream_conn], rbx
    mov     qword [rbx + UPX + upx.stream_from], 0
    lock or dword [r12 + usend.stream], UST_HEAD
    mov     rdi, [r12 + usend.context]
    mov     rsi, r12                        ; the stream
    lea     rdx, [rbx + UPX + upx.response]
    xor     ecx, ecx
    call    [r12 + usend.done]              ; the httpasm_upstream_head
    ; The head's octets go: the body starts the input.
    mov     rcx, [rbx + UPX + upx.head_length]
    mov     qword [rbx + UPX + upx.head_length], 0
    cmp     dword [rbx + conn.state], US_UNTIL_CLOSE
    je      .head_gone
    sub     [rbx + UPX + upx.body_end], rcx
.head_gone:
    mov     rdx, [rbx + conn.rlen]
    sub     rdx, rcx
    mov     [rbx + conn.rlen], rdx
    mov     rdi, [rbx + conn.rbuf]
    lea     rsi, [rdi + rcx]
    mov     rcx, rdx
    rep     movsb
    cmp     qword [rbx + conn.rcap], HA_UP_STREAM_INPUT
    jae     .sized
    mov     rdi, [rbx + conn.rbuf]
    mov     esi, HA_UP_STREAM_INPUT
    call    realloc wrt ..plt
    test    rax, rax
    jz      .sized                          ; no memory for it: the smaller input still serves
    mov     [rbx + conn.rbuf], rax
    mov     qword [rbx + conn.rcap], HA_UP_STREAM_INPUT
.sized:
    pop     r13
    pop     r12
    pop     rbx
    ret

; up_stream: a streamed request's parse outcome (up_read). Before the head went: whole - delivered whole
; (up_complete, stream NULL); the head not whole yet - read on; else the head goes now (stream_head). Then the body,
; pushed or pulled.
;   In: rdi = conn, esi = whole (up_parse's 1). Out: eax = 0 read on, 1 stop (paused, waiting for a read, ended - the
;   connection may be idle or closed: not touched again). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
up_stream:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     r13d, esi
    test    dword [r12 + usend.stream], UST_HEAD
    jnz     .body
    test    r13d, r13d
    jnz     .whole
    xor     eax, eax
    cmp     dword [rbx + conn.state], US_HEAD
    je      .out                            ; the head is not whole yet
    mov     rdi, rbx
    call    stream_head
.body:
    mov     rdi, rbx
    mov     esi, r13d
    test    dword [r12 + usend.stream], UST_DRAIN
    jnz     .drop                           ; given up (httpasm_upstream_drain): dropped
    test    dword [r12 + usend.stream], UST_PULL
    jnz     .pull
    call    stream_push
    jmp     .out
.pull:
    call    stream_pull
    jmp     .out
.drop:
    call    stream_drop
    jmp     .out
.whole:
    mov     rdi, rbx
    call    up_complete                     ; done() - the head callback - gets it whole, stream NULL
    mov     eax, 1
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; =============================================================================
; (M5's client, C2: the owner's pick of 2026-12-18, "The rest of C2") Streamed uploads - httpasm.h's
; httpasm_upstream_post_upload and httpasm_upstream_send. An upload is a post whose body follows it in pieces, each the
; caller's httpasm_upstream_piece, lent until on_sent: pushed onto the worker's posts' stack as a post is, its own record
; there - its library words PIECE_NEXT (the link), PIECE_UPLOAD (the upload's record) and PIECE_MARK (HA_POST_PIECE in
; done()'s place) - so any number may be lent at once, none allocates, and the upload's record never goes onto the stack
; itself (its .next may be a pool's waiting list's). The worker takes the pieces in posting order (piece_take) onto the
; record's list; up_write writes the head, then the pieces (upload_write), giving each back once its octets left; out of
; pieces before the last, the connection waits for nothing - no interest, its timer never - until piece_take brings one.
; The record outlives every piece lent (usend.pieces_out: counted up by each send before its push, down by each piece's
; answer) and is freed when it is final, not queued and has no piece out (stream_release), by whichever comes last.
; A failure ends an upload in upload_fail: the pieces it holds go back with the error, then head() hears it.
; =============================================================================
; (PIECE_NEXT, PIECE_UPLOAD, PIECE_MARK and HA_POST_PIECE are driver.inc's since C3b: uh2.asm reads the same layout.)
; A piece is read on the posts' stack as a post's record is: its link and its mark where a record has .next and .done.
; (Assembly-time checks, emitting nothing: a layout that breaks them fails the assembly.)
    times -(PIECE_NEXT != usend.next) nop
    times -(PIECE_MARK != usend.done) nop

; piece_answer: a lent piece goes back to its caller - on_sent(context, piece, status) - and the upload's record, final
; with no other piece out, is freed (stream_release: unless a read or drain of it is queued).
;   In: rdi = the upload's record, rsi = the piece, edx = the status. Clobbers the caller-saved registers. Keeps rbx,
;   rbp, r12-r15.
;   (C3b: ha_up_piece_answer to uh2.asm - an HTTP/2 upload's pieces go back once framed, or at its stream's end.)
global ha_up_piece_answer:function hidden
align 16
ha_up_piece_answer:
piece_answer:
    push    rbx                             ; one push: aligned for the call
    mov     rbx, rdi
    mov     rdi, [rbx + usend.context]
    call    [rbx + usend.on_sent]           ; (rsi, edx: the piece, its status) - the caller's from here
    lock dec qword [rbx + usend.pieces_out]
    jnz     .out                            ; another one is still out: it frees the record, if anything does
    test    dword [rbx + usend.stream], UST_FINAL
    jz      .out                            ; still on its way: its own end frees it
    mov     rdi, rbx
    pop     rbx
    jmp     stream_release                  ; (a tail call)
.out:
    pop     rbx
    ret

; piece_take: an upload's piece taken off the posts' stack (ha_up_posted) - in posting order, after the upload's post. An
; upload already final (it failed, was cancelled, or its answer ended) gives it back at once, -ECANCELED; a piece after
; the last one taken is the caller's mistake, given back -EINVAL (the upload unharmed); else it joins the upload's list,
; the last one marks the upload (UST_LAST), and an upload starved for pieces writes again (up_write) - (C3b) or, carried
; by an HTTP/2 stream, pumps its stream again (ha_uh2_piece): the connection reads on meanwhile, so it is never paused.
;   In: rdi = the piece. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
piece_take:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi                        ; the piece
    mov     r12, [rbx + PIECE_UPLOAD]       ; the upload's record
    mov     eax, [r12 + usend.stream]
    mov     edx, -ECANCELED
    test    eax, UST_FINAL | UST_UNWANTED   ; (C2: Expect) or its body refused by a final answer first
    jnz     .give_back
    mov     edx, -EINVAL
    test    eax, UST_LAST
    jnz     .give_back
    mov     qword [rbx + PIECE_NEXT], 0
    mov     rax, [r12 + usend.piece_last]
    test    rax, rax
    jz      .first
    mov     [rax + PIECE_NEXT], rbx
    jmp     .linked
.first:
    mov     [r12 + usend.piece_first], rbx
.linked:
    mov     [r12 + usend.piece_last], rbx
    test    dword [rbx + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jz      .resume
    lock or dword [r12 + usend.stream], UST_LAST
.resume:
    mov     r13, [r12 + usend.upload_conn]
    test    r13, r13
    jz      .out                            ; not starved: its connection writes it when it can, or it waits for one
    mov     qword [r12 + usend.upload_conn], 0
    cmp     dword [r13 + conn.state], US_H2
    je      .h2                             ; (C3b) a stream of an HTTP/2 connection
    and     dword [r13 + conn.flags], ~C_READ_PAUSED
    mov     rdi, r13
    call    up_write                        ; (OUT again if the socket fills; starved again if it was not the last)
    jmp     .out
.h2:
    mov     rdi, r13
    mov     rsi, r12
    call    ha_uh2_piece                    ; (starved again if it was not the last)
    jmp     .out
.give_back:
    mov     rdi, r12
    mov     rsi, rbx
    call    piece_answer
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; expect_release: (C2: the owner's pick of 2026-12-18, "The rest of C2": Expect: 100-continue) the server's 100
; (Continue) came, or the expectation's window passed: the held body goes, as .NET's handler sends it then. .hold is 0
; for good (a request repeated on another connection then sends its body at once, as RFC 9110 10.1.1 lets a client),
; the body's window is the response's from now (response_timer: a full socket waits within it, as an upload's does),
; the connection writes again (US_SENDING, up_write), and an upload's caller hears it may send its pieces:
; on_sent(context, NULL, 0), before any piece's own on_sent - pieces it sent meanwhile were held, in order.
;   In: rdi = conn (US_EXPECT; its timer on the heap or taken off it). Clobbers the caller-saved registers. Keeps rbx,
;   rbp, r12-r15.
align 16
expect_release:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     rax, [rbx + UPX + upx.send]
    mov     qword [rax + usend.hold], 0
    mov     dword [rbx + conn.state], US_SENDING
    mov     rdi, rbx
    call    response_timer
    mov     rax, [rbx + UPX + upx.send]
    test    dword [rax + usend.stream], UST_UPLOAD
    jz      .write
    mov     rdi, [rax + usend.context]
    xor     esi, esi                        ; no piece: the body may come
    xor     edx, edx
    call    [rax + usend.on_sent]
.write:
    mov     rdi, rbx
    pop     rbx
    jmp     up_write                        ; (a tail call: its contract is this one's)

; expect_refuse: (C2: Expect: 100-continue) a final answer came before the server's 100 (Continue) and before the
; window passed: the held body never goes (.hold 0), and the connection closes after the answer (.close) - the server
; may still wait for that body, and would read the next request as it. (.NET's handler sends a small body, or any
; body after a success, to keep its connection; here a refused body is never sent, and the next request dials.) An
; upload's pieces held go back now, -ECANCELED, and so does any taken later (UST_UNWANTED: piece_take); its caller
; hears no on_sent(NULL) - head() comes with the answer instead.
;   In: rdi = conn (its request's body held). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
expect_refuse:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, [rdi + UPX + upx.send]
    mov     qword [rbx + usend.hold], 0
    mov     dword [rbx + usend.close], 1
    test    dword [rbx + usend.stream], UST_UPLOAD
    jz      .out
    lock or dword [rbx + usend.stream], UST_UNWANTED
.piece:
    mov     rsi, [rbx + usend.piece_first]
    test    rsi, rsi
    jz      .given
    mov     rax, [rsi + PIECE_NEXT]
    mov     [rbx + usend.piece_first], rax
    mov     rdi, rbx
    mov     edx, -ECANCELED
    call    piece_answer                    ; (not final yet: it never frees the record)
    jmp     .piece
.given:
    mov     qword [rbx + usend.piece_last], 0
.out:
    pop     rbx
    ret

; upload_fail: an upload ends before its answer, with head()'s error: the pieces it holds go back first, with the same
; status, then head() hears it, and the record is freed unless a piece is still out (lent and not taken yet: its answer
; frees it). Never inside httpasm_exchange_send (worker.in_send), so head() is called at once: an upload is a posted
; request, and a send dispatches only its own exchange's.
;   In: rdi = the record, esi = the error. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
align 16
upload_fail:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12d, esi
    mov     qword [rbx + usend.upload_conn], 0
    mov     qword [rbx + usend.piece_sent], 0
.piece:
    mov     rsi, [rbx + usend.piece_first]
    test    rsi, rsi
    jz      .given
    mov     rax, [rsi + PIECE_NEXT]
    mov     [rbx + usend.piece_first], rax
    mov     rdi, rbx
    mov     edx, r12d
    call    piece_answer                    ; (not final yet: it never frees the record)
    jmp     .piece
.given:
    mov     qword [rbx + usend.piece_last], 0
    lock or dword [rbx + usend.stream], UST_FINAL
    mov     rdi, [rbx + usend.context]
    xor     esi, esi                        ; no stream
    xor     edx, edx                        ; no answer
    mov     ecx, r12d
    call    [rbx + usend.done]              ; head(), with the error
    mov     rdi, rbx
    call    stream_release                  ; its octets and itself, unless a piece is out
    pop     r13
    pop     r12
    pop     rbx
    ret

; upload_write: an upload's pieces after its head, in order: each one's octets - framed as a chunk when the length is
; unknown (its size line, the octets, CRLF; after the last, the terminating chunk "0" CRLF CRLF, no trailers) - written
; from where the last write left off (usend.piece_sent), and the piece given back (on_sent, 0) once all of it left: its
; memory is the caller's again. A body of known length holds to it: a piece past the length left, or a last piece short
; of it, fails the upload (-EMSGSIZE). Out of pieces before the last: starved - the connection waits for nothing
; (stream_pause: no interest, its timer never; usend.upload_conn names it for piece_take). The socket full: OUT, and the
; response's window from now (an upload that moves keeps it, as a body that moves does). Over TLS each part is sealed
; into records (ha_seal copies what it takes: the piece goes back once sealed), and they go when there is no more room for
; others, or no more to seal; the last piece sealed and its records out, the upload is whole.
;   In: rdi = conn (US_SENDING, its head all left). Out: eax = 0 the body whole (the response's turn), 1 waiting (the
;   socket full, or starved), < 0 the error (the caller fails the connection). Clobbers the caller-saved registers.
;   Keeps rbx, rbp, r12-r15.
UPW_IOV     equ 0       ; four iovecs (64): what is left of the parts
UPW_MSG     equ 64      ; the msghdr naming them (56)
UPW_LINE    equ 120     ; the chunk's size line: its hex digits and CRLF (a size_t's 16 and 2), room 24
UPW_PART    equ 144     ; the piece's four parts as (address, length) pairs (64): the size line, the octets, their CRLF,
                        ; the terminating chunk
UPW_FRAME   equ 208     ; five pushes + 208 + the return address: 256, the calls aligned
    times -((40 + 8 + UPW_FRAME) % 16 != 0) nop
align 16
upload_write:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, UPW_FRAME
    mov     rbx, rdi                        ; conn
    mov     r12, [rbx + UPX + upx.send]     ; the upload's record
.next:
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .clear
    mov     rdi, rbx
    call    utls_flush                      ; (TLS) the records sealed so far first: rax = 0 all out, 1 full, < 0
    test    rax, rax
    js      .out                            ; its error (eax)
    jnz     .full
.clear:
    mov     r13, [r12 + usend.piece_first]
    test    r13, r13
    jz      .empty
    mov     r14, [r13 + httpasm_upstream_piece.length]
    ; A body of known length holds to it.
    test    dword [r12 + usend.stream], UST_CHUNKED
    jnz     .bounded
    mov     eax, -EMSGSIZE
    cmp     r14, [r12 + usend.upload_left]
    ja      .out                            ; past the length left
    test    dword [r13 + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jz      .bounded
    cmp     r14, [r12 + usend.upload_left]
    jne     .out                            ; the last piece short of it
.bounded:
    ; The size line, for a chunked piece with octets: its hex digits and CRLF at UPW_LINE, r15 its length (else 0).
    xor     r15d, r15d
    test    dword [r12 + usend.stream], UST_CHUNKED
    jz      .lined
    test    r14, r14
    jz      .lined                          ; no octets: no chunk (a chunk of 0 would end the body)
    bsr     rcx, r14
    shr     ecx, 2                          ; the highest hex digit's place, counted from the right
    lea     r15d, [rcx + 1]                 ; the digits
    lea     rdx, [rsp + UPW_LINE + rcx]     ; the last digit's place
    mov     rax, r14
    lea     r8, [rel upw_hex]
.digit:
    mov     ecx, eax
    and     ecx, 15
    movzx   ecx, byte [r8 + rcx]
    mov     [rdx], cl
    dec     rdx
    shr     rax, 4
    jnz     .digit
    mov     word [rsp + UPW_LINE + r15], 0x0a0d     ; CRLF
    add     r15d, 2
.lined:
    ; The four parts: the size line, the octets, their CRLF (with a size line), the terminating chunk (a chunked body's
    ; last piece).
    lea     rax, [rsp + UPW_LINE]
    mov     [rsp + UPW_PART], rax
    mov     [rsp + UPW_PART + 8], r15
    mov     rax, [r13 + httpasm_upstream_piece.octets]
    mov     [rsp + UPW_PART + 16], rax
    mov     [rsp + UPW_PART + 24], r14
    lea     rax, [rel upw_crlf]
    mov     [rsp + UPW_PART + 32], rax
    xor     eax, eax
    test    r15, r15
    setnz   al
    add     eax, eax                        ; 2 with a size line, else 0
    mov     [rsp + UPW_PART + 40], rax
    lea     rax, [rel upw_end]
    mov     [rsp + UPW_PART + 48], rax
    xor     eax, eax
    test    dword [r12 + usend.stream], UST_CHUNKED
    jz      .no_end
    test    dword [r13 + httpasm_upstream_piece.flags], HTTPASM_UPSTREAM_PIECE_LAST
    jz      .no_end
    mov     eax, 5                          ; "0" CRLF CRLF
.no_end:
    mov     [rsp + UPW_PART + 56], rax
    ; What is left of them, as iovecs, from where the last write left off.
    mov     rax, [r12 + usend.piece_sent]
    xor     edx, edx                        ; the iovecs
    xor     ecx, ecx                        ; the part
.part:
    mov     r9, rcx
    shl     r9, 4
    mov     rsi, [rsp + UPW_PART + r9]
    mov     r10, [rsp + UPW_PART + r9 + 8]
    cmp     rax, r10
    jb      .left                           ; some of it is left
    sub     rax, r10                        ; all of it went (or it is empty)
    jmp     .part_next
.left:
    add     rsi, rax
    sub     r10, rax
    xor     eax, eax                        ; the parts after it go whole
    mov     r9, rdx
    shl     r9, 4
    mov     [rsp + UPW_IOV + r9], rsi
    mov     [rsp + UPW_IOV + r9 + 8], r10
    inc     edx
.part_next:
    inc     ecx
    cmp     ecx, 4
    jb      .part
    test    edx, edx
    jz      .complete                       ; nothing of it is left: it went
    cmp     qword [rbx + UPX + upx.tls], 0
    jne     .seal
    xor     eax, eax
    mov     [rsp + UPW_MSG], rax            ; msg_name
    mov     [rsp + UPW_MSG + 8], rax        ; msg_namelen (and padding)
    lea     rcx, [rsp + UPW_IOV]
    mov     [rsp + UPW_MSG + 16], rcx       ; msg_iov
    mov     [rsp + UPW_MSG + 24], rdx       ; msg_iovlen
    mov     [rsp + UPW_MSG + 32], rax       ; msg_control
    mov     [rsp + UPW_MSG + 40], rax       ; msg_controllen
    mov     [rsp + UPW_MSG + 48], rax       ; msg_flags
.send:
    mov     edi, [rbx + conn.fd]
    lea     rsi, [rsp + UPW_MSG]
    mov     edx, MSG_NOSIGNAL | MSG_DONTWAIT
    mov     eax, SYS_sendmsg
    syscall
    cmp     rax, -EINTR
    je      .send
    cmp     rax, -EAGAIN
    je      .full
    test    rax, rax
    js      .out                            ; its error (eax)
    add     [r12 + usend.piece_sent], rax
    jmp     .lined                          ; the rest, if the socket took part (the next sendmsg finds it full)
.seal:
    ; (TLS) The first part left into records: ha_seal copies what it takes (0: what is sealed goes first - the flush at .next
    ; makes room, or finds the socket full). (C5) Then the next one behind it, until the piece is sealed: a chunk's size
    ; line, its octets and their CRLF had a send each.
    mov     rcx, [rsp + UPW_PART + 8]
    add     rcx, [rsp + UPW_PART + 24]
    add     rcx, [rsp + UPW_PART + 40]
    add     rcx, [rsp + UPW_PART + 56]
    sub     rcx, [r12 + usend.piece_sent]   ; what is left of the four
    mov     rdi, [rbx + UPX + upx.tls]
    mov     rsi, [rsp + UPW_IOV]
    mov     rdx, [rsp + UPW_IOV + 8]
    call    ha_seal
    test    rax, rax
    js      .refused
    jz      .next
    add     [r12 + usend.piece_sent], rax
    jmp     .lined
.refused:
    mov     eax, -ENOTCONN                  ; the engine takes no data any more (it failed)
    jmp     .out
.complete:
    ; All of it left: off the list, its octets counted against a known length, and back to its caller.
    mov     rax, [r13 + PIECE_NEXT]
    mov     [r12 + usend.piece_first], rax
    test    rax, rax
    jnz     .unlinked
    mov     qword [r12 + usend.piece_last], 0
.unlinked:
    mov     qword [r12 + usend.piece_sent], 0
    test    dword [r12 + usend.stream], UST_CHUNKED
    jnz     .counted
    sub     [r12 + usend.upload_left], r14
.counted:
    mov     r15d, [r13 + httpasm_upstream_piece.flags]      ; (read first: on_sent makes the piece the caller's)
    mov     rdi, r12
    mov     rsi, r13
    xor     edx, edx
    call    piece_answer                    ; (not final: it never frees the record)
    test    r15d, HTTPASM_UPSTREAM_PIECE_LAST
    jz      .another
    lock or dword [r12 + usend.stream], UST_SENT
    jmp     .next                           ; (TLS: the last records' flush; then .empty finds the body whole)
.another:
    cmp     qword [r12 + usend.piece_first], 0
    jne     .clear                          ; (C5) one more is here already: over TLS its records go with these
    jmp     .next
.empty:
    xor     eax, eax
    test    dword [r12 + usend.stream], UST_SENT
    jnz     .out                            ; the body whole: the response's turn
    ; Starved: the connection waits for the next piece, and looks at nothing meanwhile.
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .starved
    mov     rdi, rbx
    call    utls_seal_end                   ; (C5) its writer may take a while
.starved:
    mov     [r12 + usend.upload_conn], rbx
    mov     rdi, rbx
    call    stream_pause
    mov     eax, 1
    jmp     .out
.full:
    mov     rdi, rbx
    call    response_timer                  ; an upload that moves keeps its window
    mov     rdi, rbx
    call    ha_set_interest                 ; OUT (US_SENDING)
    mov     eax, 1
.out:
    add     rsp, UPW_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

section .bss
align 4
; (C3c) The next upstream's turn among a server's workers (HTTPASM_UPSTREAM_ONE_WORKER): each such create takes one
; with lock xadd, from any thread. One counter for the process: a post divides the turn by its own server's worker
; count, so it serves every server; its wrap at 2^32 only moves one upstream's turn.
up_turns:   resd 1

section .rodata
upw_hex:    db "0123456789abcdef"            ; a chunk's size in hex (RFC 9112 7.1: HEXDIG, either case)
upw_crlf:   db 13, 10                        ; a chunk's data's end
upw_end:    db "0", 13, 10, 13, 10           ; the last chunk, and the empty trailer section's CRLF
up_alpn_h2: db 2, "h2"                       ; (C3a step 4) HTTP/2 over TLS as an ALPN list holds it (RFC 9113 3.2)
up_alpn_h3: db 2, "h3"                       ; (C4a) HTTP/3 (RFC 9114 3.1)
section .text

; -----------------------------------------------------------------------------
; input_grow: the input is full and the answer not whole: twice the room, no more than the
; answer can need - a Content-Length body's message end, else the head, max_response and
; HA_UP_SLACK (chunk lines, trailers, a head). Up to HA_UP_MAP_THRESHOLD the input is a heap
; block (realloc); past it, it moves once into a mapping of its own (mmap, the octets held so far
; copied), which then grows with mremap(MREMAP_MAYMOVE): the kernel moves page tables, not octets,
; so a large answer is copied at most once however far it grows (the owner's note on answers past
; 8 MiB). up_complete gives a mapped input back when the connection idles.
;   In: rdi = conn. Out: eax = 0, -EMSGSIZE (already at the most an answer may take) or
;   -ENOMEM. Clobbers the caller-saved registers. (C5: ha_up_input_grow to tunnel.asm: an answer to CONNECT.)
; -----------------------------------------------------------------------------
global ha_up_input_grow:function hidden
align 16
ha_up_input_grow:
input_grow:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     r12, [rax + upstream.max_response]
    add     r12, [rbx + UPX + upx.head_length]
    add     r12, HA_UP_SLACK                ; the most this answer may take
    mov     eax, -EMSGSIZE
    cmp     [rbx + conn.rcap], r12
    jae     .out
    ; A Content-Length body's message end is known: the input grows once, straight to it - one
    ; allocation, one copy of what came so far at most, and every read after it as large as the
    ; socket allows - instead of doubling there from 16 KiB (a 1 MiB body copied about 1 MiB in
    ; steps on the way; M5's C1 buffer study, 2026-12-14). Without a known end (the head, a chunked
    ; body, one delimited by the close) it still doubles.
    mov     r13, [rbx + UPX + upx.body_end]
    cmp     dword [rbx + conn.state], US_LENGTH
    je      .capped
    mov     r13, [rbx + conn.rcap]
    shl     r13, 1
.capped:
    cmp     r13, r12
    cmova   r13, r12
    cmp     dword [rbx + UPX + upx.mapped], 0
    jne     .remap
    cmp     r13, HA_UP_MAP_THRESHOLD
    jae     .map
    mov     rdi, [rbx + conn.rbuf]          ; small: a heap block
    mov     rsi, r13
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    jmp     .grown
.map:
    ; Into a mapping of its own: the one copy of the octets held so far.
    xor     edi, edi
    mov     rsi, r13
    mov     edx, PROT_READ | PROT_WRITE
    mov     r10d, MAP_PRIVATE | MAP_ANONYMOUS
    mov     r8, -1
    xor     r9d, r9d
    mov     eax, SYS_mmap
    syscall
    cmp     rax, -4095
    jae     .no_memory                      ; -errno
    mov     rdi, rax
    mov     rsi, [rbx + conn.rbuf]
    mov     rcx, [rbx + conn.rlen]
    mov     r12, rax                        ; (the limit is not needed any more)
    rep     movsb
    mov     rdi, [rbx + conn.rbuf]
    call    free wrt ..plt
    mov     rax, r12
    mov     dword [rbx + UPX + upx.mapped], 1
    jmp     .grown
.remap:
    ; A mapping already: the kernel grows it, moving it (page tables only) if it must.
    mov     rdi, [rbx + conn.rbuf]
    mov     rsi, [rbx + conn.rcap]
    mov     rdx, r13
    mov     r10d, MREMAP_MAYMOVE
    xor     r8d, r8d
    mov     eax, SYS_mremap
    syscall
    cmp     rax, -4095
    jae     .no_memory
.grown:
    mov     [rbx + conn.rbuf], rax
    mov     [rbx + conn.rcap], r13
    xor     eax, eax
    jmp     .out
.no_memory:
    mov     eax, -ENOMEM
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; input_shrink: a connection going idle keeps its input for the next answer while the input is in
; use - an answer within the last HA_UP_KEEP_MS needed more than a quarter of it (upx.kept_ms, set
; by up_complete) - and no larger than HA_UP_KEEP_INPUT; otherwise, and always past that cap, the
; input goes back, a mapping (munmap) or a heap block (free), for a fresh heap block of
; HA_BUFFER_INITIAL octets (M5's C1 buffer study, 2026-12-14: the owner's "the buffer size
; automatically increases and over time shrinks"). An input of HA_BUFFER_INITIAL octets or fewer
; stays.
;   In: rdi = conn (its input empty). Out: eax = 0, or -ENOMEM (the input is gone: the caller
;   closes the connection, whose free then finds rbuf 0 and nothing mapped). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
input_shrink:
    xor     eax, eax
    mov     rcx, [rdi + conn.rcap]
    cmp     rcx, HA_BUFFER_INITIAL
    jbe     .out                            ; the smallest already: nothing to give back
    cmp     rcx, HA_UP_KEEP_INPUT
    ja      .give_back                      ; past the cap: an idle connection never holds more
    mov     rdx, [rdi + conn.worker]
    mov     rdx, [rdx + worker.now_ms]
    sub     rdx, [rdi + UPX + upx.kept_ms]
    cmp     rdx, HA_UP_KEEP_MS
    jb      .out                            ; in use lately: kept, its pages ready for the next answer
.give_back:
    push    rbx
    mov     rbx, rdi
    mov     rdi, [rbx + conn.rbuf]
    cmp     dword [rbx + UPX + upx.mapped], 0
    je      .heap
    mov     rsi, [rbx + conn.rcap]
    mov     eax, SYS_munmap
    syscall
    mov     dword [rbx + UPX + upx.mapped], 0
    jmp     .fresh
.heap:
    ; Its octets are not needed (the input is empty), so free and a new block rather than a
    ; realloc that might copy them.
    call    free wrt ..plt
.fresh:
    mov     qword [rbx + conn.rbuf], 0
    mov     qword [rbx + conn.rcap], 0
    mov     edi, HA_BUFFER_INITIAL
    call    malloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + conn.rbuf], rax
    mov     qword [rbx + conn.rcap], HA_BUFFER_INITIAL
    xor     eax, eax
    pop     rbx
    ret
.no_memory:
    mov     eax, -ENOMEM
    pop     rbx
.out:
    ret

; -----------------------------------------------------------------------------
; up_parse: advances the response as far as the input allows, with httpasm_client_send's rules
; (client.asm), resumable: interim 1xx heads are dropped (101: refused, never asked for; (C5) refused
; too once those before one answer come to more than a head may, HEAD_TOO_LARGE); the final head decides the framing (no body; Content-Length, refused past max_response; chunked,
; decoded in place behind the head; or until the close); then the body and a chunked body's
; trailers, into the records after the head's.
;   (C5) A final head whose request asked to keep the connection may pin it (ha_pin_answer). When the request's content is still held for the
;   server's word, that answer releases it, as a 100 does, and is read again once the content left (up_write).
;   In: rdi = conn. Out: rax = 0 (more octets needed), 1 (whole: upx.consumed is the message's
;   end), or < 0: -(HTTPASM_ERROR_RULE + a rule) (an invalid answer) or -EMSGSIZE. Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
UP_PRODUCED equ 0
UP_COUNT    equ 8
UP_LIMITS   equ 16      ; httpasm_h1_limits (16)
UP_FRAME    equ 32      ; three pushes + 32: aligned
align 16
up_parse:
    push    rbx
    push    r12
    push    r13
    sub     rsp, UP_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     eax, [rbx + conn.state]
    cmp     eax, US_LENGTH
    je      .length
    cmp     eax, US_CHUNKED
    je      .chunk
    cmp     eax, US_TRAILERS
    je      .trailers
    cmp     eax, US_UNTIL_CLOSE
    je      .until_close
.head:
    mov     rdi, [rbx + conn.rbuf]
    mov     rsi, [rbx + conn.rlen]
    lea     rdx, [rbx + UPX + upx.scan_from]
    xor     ecx, ecx                        ; the default limits
    mov     r8d, [r12 + usend.method]
    lea     r9, [rbx + UPX + upx.response + httpasm_client_response.head]
    mov     rax, [rbx + conn.fields]
    sub     rsp, 16
    mov     [rsp], rax                      ; the 7th argument: the records
    call    httpasm_h1_parse_response
    add     rsp, 16
    test    rax, rax
    js      .bad_head
    jz      .more
    movzx   ecx, word [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.status]
    cmp     ecx, 200
    jae     .final
    cmp     ecx, 100
    jb      .final                          ; 000-099: invalid, a final answer like a 5xx (RFC9110-15-6)
    cmp     ecx, 101
    je      .bad_status                     ; a protocol switch this client never asked for
    ; (C2: Expect: 100-continue) A 100 (Continue) to a request whose body is held is the server's word for it
    ; (up_read releases it); any other interim answer, or a 100 once the body went, is only dropped.
    cmp     ecx, 100
    jne     .interim
    cmp     dword [rbx + conn.state], US_EXPECT
    jne     .interim
    mov     dword [rbx + UPX + upx.continued], 1
.interim:
    ; (C5) All of them together may be as long as one head: a server that sends nothing else would have this worker read for nothing until
    ; the response window ends, and .NET's handler gives none (200 MB in 2.8 s, a worker's CPU whole, were measured).
    add     [rbx + UPX + upx.interim], rax
    cmp     qword [rbx + UPX + upx.interim], HA_H1_DEFAULT_MAX_HEAD
    ja      .too_many
    mov     rcx, [rbx + conn.rlen]          ; an interim response: out of the input, then the next
    sub     rcx, rax
    mov     [rbx + conn.rlen], rcx
    mov     rdi, [rbx + conn.rbuf]
    lea     rsi, [rdi + rax]
    rep     movsb
    mov     qword [rbx + UPX + upx.scan_from], 0
    jmp     .head
.final:
    mov     [rbx + UPX + upx.head_length], rax
    mov     rcx, [rbx + conn.rbuf]
    mov     [rbx + UPX + upx.base], rcx
    test    dword [r12 + usend.stream], UST_PIN
    jnz     .pins
.pins_known:
    mov     rdx, [rbx + UPX + upx.pool]
    mov     rdx, [rdx + upool.upstream]
    cmp     qword [rdx + upstream.known], 0
    jne     .raced
.heard:
    mov     qword [rbx + UPX + upx.response + httpasm_client_response.trailers], 0
    mov     qword [rbx + UPX + upx.response + httpasm_client_response.trailer_count], 0 ; (and .reserved)
    mov     edx, [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.flags]
    ; TUNNEL first: the parser gives a 2xx to CONNECT NO_BODY as well (client.asm says why).
    test    edx, HTTPASM_RESPONSE_HEAD_TUNNEL
    jnz     .bad_status                     ; a tunnel: never carried here
    test    edx, HTTPASM_RESPONSE_HEAD_NO_BODY
    jnz     .no_body
    test    edx, HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH
    jnz     .with_length
    test    edx, HTTPASM_RESPONSE_HEAD_CHUNKED
    jnz     .chunked
    mov     dword [rbx + conn.state], US_UNTIL_CLOSE
    jmp     .until_close
.pins:
    mov     rdi, rbx
    call    ha_pin_answer                   ; (C5) eax = 0 no, 1 pinned, 2 its content goes first
    cmp     eax, 2
    mov     rax, [rbx + UPX + upx.head_length]
    jne     .pins_known
    mov     dword [rbx + UPX + upx.continued], 1    ; up_read: the body goes (expect_release); this head stays in the input
    jmp     .more
.raced:
    ; (C4c) One of the upstream's members is raced: this one, and the answer may say where its HTTP/3 is.
    imul    ecx, [rbx + UPX + upx.member], httpasm_upstream_member_size
    add     rcx, [rdx + upstream.members]
    mov     ecx, [rcx + httpasm_upstream_member.flags]
    not     ecx
    test    ecx, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3
    jnz     .heard
    mov     rdi, rbx
    lea     rsi, [rbx + UPX + upx.response + httpasm_client_response.head]
    call    ha_alt_heard
    mov     rax, [rbx + UPX + upx.head_length]
    jmp     .heard
.no_body:
    mov     [rbx + UPX + upx.body_end], rax
    mov     [rbx + UPX + upx.consumed], rax
    mov     eax, 1
    jmp     .out
.with_length:
    mov     rcx, [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.content_length]
    cmp     qword [r12 + usend.on_body], 0
    jne     .length_bounded                 ; (C2) streamed: max_response bounds answers held whole, not this body
    mov     rdx, [rbx + UPX + upx.pool]
    mov     rdx, [rdx + upool.upstream]
    cmp     rcx, [rdx + upstream.max_response]
    ja      .too_large
.length_bounded:
    add     rax, rcx
    jc      .bad_length
    mov     [rbx + UPX + upx.body_end], rax ; the message's end
    mov     dword [rbx + conn.state], US_LENGTH
.length:
    mov     rax, [rbx + UPX + upx.body_end]
    cmp     [rbx + conn.rlen], rax
    jb      .more
    mov     [rbx + UPX + upx.consumed], rax
    mov     eax, 1
    jmp     .out
.chunked:
    pxor    xmm0, xmm0
    movdqu  [rbx + conn.chunked], xmm0
    movdqu  [rbx + conn.chunked + 16], xmm0
    mov     dword [rbx + conn.chunked + httpasm_h1_chunked.flags], HTTPASM_CHUNKED_PADDED   ; (C5) an answer's sizes may be padded
    mov     [rbx + UPX + upx.body_end], rax ; the decoded body's end: right after the head
    mov     dword [rbx + conn.state], US_CHUNKED
.chunk:
    mov     rdx, [rbx + conn.rlen]
    sub     rdx, [rbx + UPX + upx.body_end]
    jz      .more
    lea     rdi, [rbx + conn.chunked]
    mov     rsi, [rbx + conn.rbuf]
    add     rsi, [rbx + UPX + upx.body_end]
    lea     rcx, [rsp + UP_PRODUCED]
    call    httpasm_h1_chunked_decode
    test    rax, rax
    js      .bad_chunk
    mov     rdx, [rsp + UP_PRODUCED]        ; data now at [body_end, body_end + produced); the
    mov     rcx, [rbx + conn.rlen]          ; octets not consumed at [body_end + consumed, rlen)
    sub     rcx, [rbx + UPX + upx.body_end]
    sub     rcx, rax
    cmp     rax, rdx
    je      .chunk_moved
    test    rcx, rcx
    jz      .chunk_moved
    mov     rdi, [rbx + conn.rbuf]
    add     rdi, [rbx + UPX + upx.body_end]
    lea     rsi, [rdi + rax]
    add     rdi, rdx
    mov     r13, rax
    rep     movsb
    mov     rax, r13
    mov     rdx, [rsp + UP_PRODUCED]
.chunk_moved:
    sub     rax, rdx                        ; framing octets removed
    sub     [rbx + conn.rlen], rax
    add     [rbx + UPX + upx.body_end], rdx
    cmp     qword [r12 + usend.on_body], 0
    jne     .chunk_bounded                  ; (C2) streamed: max_response bounds answers held whole, not this body
    mov     rax, [rbx + UPX + upx.body_end]
    sub     rax, [rbx + UPX + upx.head_length]
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    cmp     rax, [rcx + upstream.max_response]
    ja      .too_large
.chunk_bounded:
    cmp     dword [rbx + conn.chunked + httpasm_h1_chunked.state], HTTPASM_CHUNKED_TRAILERS
    jne     .more
    mov     dword [rbx + conn.state], US_TRAILERS
    mov     qword [rbx + UPX + upx.scan_from], 0
.trailers:
    ; Into the records after the head's: HTTPASM_CLIENT_FIELDS exceeds a head's limit (client.asm
    ; checks the rule when it is assembled), so room is always left.
    mov     dword [rsp + UP_LIMITS + httpasm_h1_limits.max_head], 0
    mov     dword [rsp + UP_LIMITS + httpasm_h1_limits.max_target], 0
    mov     dword [rsp + UP_LIMITS + httpasm_h1_limits.flags], HTTPASM_H1_JOIN_FOLDS
    mov     eax, HTTPASM_CLIENT_FIELDS
    sub     eax, [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.field_count]
    mov     [rsp + UP_LIMITS + httpasm_h1_limits.max_fields], eax
    mov     rdi, [rbx + conn.rbuf]
    add     rdi, [rbx + UPX + upx.body_end]
    mov     rsi, [rbx + conn.rlen]
    sub     rsi, [rbx + UPX + upx.body_end]
    lea     rdx, [rbx + UPX + upx.scan_from]
    lea     rcx, [rsp + UP_LIMITS]
    mov     r8d, [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.field_count]
    shl     r8, 5
    add     r8, [rbx + conn.fields]
    lea     r9, [rsp + UP_COUNT]
    call    httpasm_h1_parse_trailers
    test    rax, rax
    js      .bad_trailers                   ; edx: the rule
    jz      .more
    add     rax, [rbx + UPX + upx.body_end]
    mov     [rbx + UPX + upx.consumed], rax
    mov     eax, [rsp + UP_COUNT]
    mov     [rbx + UPX + upx.response + httpasm_client_response.trailer_count], eax
    mov     eax, 1
    jmp     .out
.until_close:
    cmp     qword [r12 + usend.on_body], 0
    jne     .more                           ; (C2) streamed: max_response bounds answers held whole, not this body
    mov     rax, [rbx + conn.rlen]
    sub     rax, [rbx + UPX + upx.head_length]
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.upstream]
    cmp     rax, [rcx + upstream.max_response]
    ja      .too_large
.more:
    xor     eax, eax
    jmp     .out
.bad_head:
    ; -400 or -431: the head names its rule. (Each is told as httpasm_client_send tells it, -(HTTPASM_ERROR_RULE + the rule): until
    ; 2026-12-24 it was the rule's number alone, and a control character in a field, 12, read as ENOMEM.)
    movzx   ecx, word [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.error]
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    test    ecx, ecx
    jz      .out
    lea     eax, [rcx + HTTPASM_ERROR_RULE]
    neg     rax
    jmp     .out
.bad_status:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)
    jmp     .out
.too_many:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_HEAD_TOO_LARGE)
    jmp     .out
.bad_length:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH)
    jmp     .out
.bad_chunk:
    mov     rax, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CHUNK)
    jmp     .out
.bad_trailers:
    lea     eax, [rdx + HTTPASM_ERROR_RULE]
    neg     rax
    jmp     .out
.too_large:
    mov     rax, -EMSGSIZE
.out:
    add     rsp, UP_FRAME
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; up_complete: the answer is whole. Its record is finished (the body's place and length, the
; trailers; the head parsed again in place if the input moved while the body came), done() gets
; it (up_deliver), and only then is the connection reused or closed: done() reads the answer from
; this connection's buffers. It is kept alive when the answer keeps it (RFC 9112 9.3), the
; request did not ask to close, no stray octet followed the message (RFC9112-9.2-3), the body
; was not delimited by the close, and the worker is not stopping. Then the client's connection is
; driven (the answer applied in done() goes out), and a waiting request may take this one.
;   (C5) One that the answer pinned waits for the request that names it instead (ha_pin_wait), whatever its lifetime; one that is not kept after
;   all is nobody's, and an answer that goes to its caller only now says so.
;   In: rdi = conn. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
up_complete:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; a re-parse's resume point
    mov     rbx, rdi
    mov     r12, [rbx + UPX + upx.send]
    mov     r13, [rbx + UPX + upx.pool]
    test    dword [r12 + usend.stream], UST_HEAD
    jnz     .persistence                    ; (C2) a streamed body's end: its octets and status went to on_body
    mov     rcx, [rbx + UPX + upx.body_end] ; the body's end: chunked (decoded), Content-Length,
    cmp     dword [rbx + conn.state], US_UNTIL_CLOSE    ; no body (the head's end)
    jne     .bounded
    mov     rcx, [rbx + conn.rlen]          ; until the close: everything after the head
.bounded:
    sub     rcx, [rbx + UPX + upx.head_length]
    mov     [rbx + UPX + upx.response + httpasm_client_response.body_length], rcx
    mov     rax, [rbx + conn.rbuf]
    cmp     rax, [rbx + UPX + upx.base]
    je      .pointers
    ; The input moved while the body came: the head's pointers follow it, parsed again in place
    ; (its octets stay at the input's start). The trailers were parsed last, already in place.
    mov     qword [rsp], 0
    mov     rdi, rax
    mov     rsi, [rbx + UPX + upx.head_length]
    mov     rdx, rsp
    xor     ecx, ecx
    mov     r8d, [r12 + usend.method]
    lea     r9, [rbx + UPX + upx.response + httpasm_client_response.head]
    mov     rax, [rbx + conn.fields]
    sub     rsp, 16
    mov     [rsp], rax
    call    httpasm_h1_parse_response
    add     rsp, 16
    test    dword [r12 + usend.stream], UST_PIN
    jz      .pointers
    mov     [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.library], rbx  ; (C5) as ha_pin_answer had it
.pointers:
    mov     rax, [rbx + conn.rbuf]
    add     rax, [rbx + UPX + upx.head_length]
    mov     [rbx + UPX + upx.response + httpasm_client_response.body], rax
    cmp     dword [rbx + UPX + upx.response + httpasm_client_response.trailer_count], 0
    je      .persistence
    mov     eax, [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.field_count]
    shl     rax, 5
    add     rax, [rbx + conn.fields]
    mov     [rbx + UPX + upx.response + httpasm_client_response.trailers], rax
.persistence:
    mov     rdi, rbx
    call    up_ending
    mov     r14d, eax                       ; 1: kept alive, (C5) 2: and pinned
    cmp     qword [rbx + UPX + upx.pinned], 0
    jne     .pinned
.told:
    mov     rdi, rbx
    call    heap_remove                     ; its timer ends with the answer
    mov     qword [rbx + UPX + upx.send], 0
    test    dword [r12 + usend.stream], UST_HEAD
    jnz     .stream_done
    mov     rdi, r12
    lea     rsi, [rbx + UPX + upx.response]
    xor     edx, edx
    call    up_deliver                      ; done(); rax = the client's connection to drive
    mov     r15, rax
    jmp     .delivered
.stream_done:
    ; (C2) The stream's record goes (UST_FINAL: its final status went); the connection reads normally again.
    and     dword [rbx + conn.flags], ~C_READ_PAUSED
    mov     qword [rbx + UPX + upx.stream_from], 0
    mov     rdi, r12
    call    stream_release
    xor     r15d, r15d                      ; a post's: no client connection to drive
.delivered:
    test    r14d, r14d
    jz      .close
    ; An answer that needed more than a quarter of the input marks it in use, so the
    ; connection keeps it HA_UP_KEEP_MS for the next answers; input_shrink gives back one that no
    ; answer has needed that much lately.
    mov     rax, [rbx + conn.rcap]
    shr     rax, 2
    cmp     [rbx + UPX + upx.consumed], rax
    jbe     .light
    mov     rax, [rbx + conn.worker]
    mov     rax, [rax + worker.now_ms]
    mov     [rbx + UPX + upx.kept_ms], rax
.light:
    mov     rdi, rbx                        ; an input not in use lately goes back to a small one
    call    input_shrink
    test    eax, eax
    jnz     .close                          ; no memory for it: the connection is not kept
    mov     qword [rbx + conn.rlen], 0      ; idle: empty, its timer the keep-alive
    mov     qword [rbx + UPX + upx.scan_from], 0
    mov     dword [rbx + UPX + upx.reused], 0
    mov     rdi, rbx
    cmp     r14d, 1
    ja      .wait
    call    up_idle
    jmp     .reused
.wait:
    call    ha_pin_wait                     ; (C5) idle but for the request that names it
    jmp     .reused
.pinned:
    ; (C5) Kept, its answer says the number (again: the head may have been parsed anew above); not kept, it says none, where it can still.
    test    r14d, r14d
    jnz     .waits
    mov     qword [rbx + UPX + upx.pinned], 0
    jmp     .number
.waits:
    mov     r14d, 2
.number:
    mov     rax, [rbx + UPX + upx.pinned]
    mov     [rbx + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.connection], rax
    jmp     .told
.close:
    mov     rdi, rbx
    call    up_close
.reused:
    mov     rdi, r15
    call    drive_client
    mov     rdi, r13
    call    pool_kick
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; up_ending: an answer is whole: whether its connection is kept alive after it. (Of up_complete until C5.) (C5) One that idles then says so
;   here, before the answer's caller hears of its end: a program that asks one request after the other posts its next one at that moment
;   (idle.asm). So a streamed body's last on_body is preceded by this, and up_complete, which comes after it, asks once more.
;   In: rdi = conn (its answer whole: upx.consumed; the request still in upx.send). Out: eax = 1: kept alive; 0: it closes. Clobbers rax, rcx,
;   rdx, rsi, rdi.
; -----------------------------------------------------------------------------
align 16
up_ending:
    mov     rax, [rdi + conn.rlen]
    cmp     rax, [rdi + UPX + upx.consumed]
    ja      .closes                         ; stray octets: the connection cannot be trusted
    cmp     dword [rdi + conn.state], US_UNTIL_CLOSE
    je      .closes                         ; (mutation testing: the next look says so as well: to a content that the close ends the parser gives no keep-alive)
    test    dword [rdi + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.flags], HTTPASM_RESPONSE_HEAD_KEEP_ALIVE
    jz      .closes
    mov     rax, [rdi + UPX + upx.send]
    cmp     dword [rax + usend.close], 0
    jne     .closes
    mov     rax, [rdi + conn.worker]
    cmp     dword [rax + worker.stopping], 0
    jne     .closes                         ; (and here: kept, it would idle until the worker's end closes it, a moment later)
    ; (C5) How long its server keeps it idle (Keep-Alive: timeout=N; up_idle goes by it). What an earlier answer said of that holds
    ; where this one says nothing, as with .NET's client.
    movzx   ecx, word [rdi + UPX + upx.response + httpasm_client_response.head + httpasm_response_head.idle_seconds]
    test    ecx, ecx
    jz      .as_told
    mov     [rdi + UPX + upx.idle_seconds], ecx
.as_told:
    cmp     qword [rdi + UPX + upx.pinned], 0
    jne     .kept                           ; (C5) its lifetime ends a connection between two exchanges: a pinned one is in the middle of its own
    cmp     dword [rdi + UPX + upx.idle_seconds], 1
    je      .closes                         ; a second, less the one that up_idle keeps clear of the server's close: none
    ; (C1) nor past its lifetime (httpasm_upstream_options.lifetime_ms, counted from its dial)
    mov     rdx, [rdi + UPX + upx.pool]
    mov     rcx, [rdx + upool.upstream]
    mov     ecx, [rcx + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .idles
    mov     rax, [rax + worker.now_ms]
    sub     rax, [rdi + UPX + upx.born_ms]
    cmp     rax, rcx
    jae     .closes
.idles:
    mov     rdi, rdx
    call    ha_idle_soon                    ; (a leaf)
.kept:
    mov     eax, 1
    ret
.closes:
    xor     eax, eax
    ret

; -----------------------------------------------------------------------------
; up_idle: a kept connection between two requests: onto its member's idle list, its timer the keep-alive. (Of up_complete until C5: an
;   unpinned connection joins the others here too, ha_pin_released.)
;   In: rdi = conn (on no list, its input empty; younger than its lifetime). Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
global ha_up_idle:function hidden
align 16
ha_up_idle:
up_idle:
    push    rbx                             ; one push: aligned for the calls
    mov     rbx, rdi
    mov     dword [rbx + conn.state], US_IDLE
    call    idle_push
    mov     rdi, [rbx + UPX + upx.pool]
    call    ha_idle_tell                    ; (C5)
    mov     rax, [rbx + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     esi, [rax + upstream.keepalive_ms]
    ; (C5) A second before the server's own time is over, where that is sooner: its close would meet the request that comes then.
    mov     ecx, [rbx + UPX + upx.idle_seconds]
    test    ecx, ecx
    jz      .own
    dec     ecx
    imul    ecx, ecx, 1000                  ; (65,535 at most)
    cmp     esi, ecx
    cmova   esi, ecx
.own:
    ; (C1) The idle timer ends no later than the lifetime: what is left of it, when shorter (the
    ; connection is younger than its lifetime here, or it would not have been kept).
    mov     ecx, [rax + upstream.lifetime_ms]
    test    ecx, ecx
    jz      .idle_timer
    mov     rax, [rbx + conn.worker]
    mov     rdx, [rax + worker.now_ms]
    sub     rdx, [rbx + UPX + upx.born_ms]
    sub     rcx, rdx
    cmp     rsi, rcx
    cmova   rsi, rcx
.idle_timer:
    mov     rax, [rbx + conn.worker]
    add     rsi, [rax + worker.now_ms]
    mov     rdi, rbx
    call    heap_set
    mov     rdi, rbx
    pop     rbx
    jmp     ha_set_interest                 ; IN and RDHUP: a close or stray octets end it (a tail call)

; -----------------------------------------------------------------------------
; up_deliver: gives a request's outcome to its done(), on the exchange's worker - or, inside
; httpasm_exchange_send (worker.in_send), queues it on worker.up_later for the turn's end: done()
; never runs before send returns. Before done() the exchange becomes X_CALLBACK, so its answer is
; applied at once (httpasm_exchange_respond, ha_completion_apply without the drive); done() may
; also send it on again (X_UPSTREAM). One that does neither leaves it deferred (X_DEFERRED),
; answerable later from any thread. An answered exchange is not read again: an HTTP/2 stream's
; memory may be freed by its answer (worker.cb_answered says it was answered). (M5's client, C0) A
; posted request (httpasm_upstream_post: no exchange) names its worker itself; its done() gets a
; NULL exchange, and nothing is applied or driven - there is no client connection.
;   In: rdi = usend, rsi = the answer (or 0), edx = 0 or the error.
;   Out: rax = the client's connection to drive (its answer was applied), or 0. The usend and its
;   octets are freed (unless queued). Clobbers the caller-saved registers.
;   (C3a: ha_up_deliver to uh2.asm, whose answers come whole at a stream's end - never inside a
;   send, so never queued: the answer's blocks it frees after this returns are done() with.)
; -----------------------------------------------------------------------------
global ha_up_deliver:function hidden
align 16
ha_up_deliver:
up_deliver:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi
    mov     r12, rsi
    mov     r13d, edx
    ; The worker: the exchange's (through its client connection), or (M5's client, C0) the one a
    ; posted request names itself - no exchange. One check of in_send serves both: a failure found
    ; inside a send waits for the turn's end either way.
    mov     r14, [rbx + usend.exchange]
    mov     rax, [rbx + usend.worker]
    test    r14, r14
    jz      .worker_known
    mov     r15, [r14 + exchange.conn]      ; the client's connection (an HTTP/2 stream's too)
    mov     rax, [r15 + conn.worker]
.worker_known:
    cmp     dword [rax + worker.in_send], 0
    jne     .later
    test    r14, r14
    jz      .posted
    mov     dword [rax + worker.cb_answered], 0
    mov     dword [r14 + exchange.state], X_CALLBACK
    mov     rdi, [rbx + usend.context]
    mov     rsi, r14
    mov     rdx, r12
    mov     ecx, r13d
    call    [rbx + usend.done]
    mov     rax, [r15 + conn.worker]
    cmp     dword [rax + worker.cb_answered], 0
    jne     .answered
    cmp     dword [r14 + exchange.state], X_CALLBACK
    jne     .unanswered                     ; sent on again (X_UPSTREAM): the worker's still
    mov     dword [r14 + exchange.state], X_DEFERRED
.unanswered:
    xor     r15d, r15d                      ; nothing was applied: nothing to drive
.answered:
    HA_FREE_OCTETS rbx
    mov     rdi, rbx
    call    free wrt ..plt
    mov     rax, r15
    jmp     .out
.posted:
    ; (M5's client, C0) A posted request: done() hears the outcome with no exchange, and there is
    ; nothing to apply or drive.
    mov     rdi, [rbx + usend.context]
    xor     esi, esi                        ; no exchange
    mov     rdx, r12
    mov     ecx, r13d
    call    [rbx + usend.done]
    xor     r15d, r15d                      ; no client connection
    test    dword [rbx + usend.stream], UST_UPLOAD
    jnz     .upload
    jmp     .answered
.upload:
    ; (C2) An upload's record: final now, and freed unless a piece is still lent - one sent after its last, the
    ; caller's mistake, given back when taken (piece_take), whose answer frees it then.
    lock or dword [rbx + usend.stream], UST_FINAL
    mov     rdi, rbx
    call    stream_release
    xor     eax, eax                        ; no client connection
    jmp     .out
.later:
    mov     [rbx + usend.error], r13d
    mov     rcx, [rax + worker.up_later]
    mov     [rbx + usend.next], rcx
    mov     [rax + worker.up_later], rbx
    xor     eax, eax
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; up_fail_request: a request fails with an error: done() gets it (or the turn's end does, inside
; send), and the client's connection is driven when done() answered.
;   In: rdi = usend, esi = the error. Clobbers the caller-saved registers.
;   (C3a: ha_up_fail_request to uh2.asm, its streams' failures.)
global ha_up_fail_request:function hidden
align 16
ha_up_fail_request:
up_fail_request:
    test    dword [rdi + usend.stream], UST_HEAD
    jnz     stream_finish                   ; (C2) a streamed body's failure: on_body's final status (a tail call)
    test    dword [rdi + usend.stream], UST_UPLOAD
    jnz     upload_fail                     ; (C2) an upload's, before its answer: its pieces back, head() (a tail call)
    sub     rsp, 8
    xor     edx, edx
    xchg    esi, edx                        ; (rsi = 0: no answer; edx = the error)
    call    up_deliver
    mov     rdi, rax
    add     rsp, 8
    jmp     drive_client

; drive_client: drives a client's connection whose answer was applied in done(), unless it closed
; meanwhile (its memory stays until the batch ends). In: rdi = conn or 0. Clobbers the
; caller-saved registers. (C3a: ha_up_drive_client to uh2.asm, after a stream's answer.)
global ha_up_drive_client:function hidden
align 16
ha_up_drive_client:
drive_client:
    test    rdi, rdi
    jz      .out
    test    dword [rdi + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .out
    jmp     ha_conn_drive
.out:
    ret

; -----------------------------------------------------------------------------
; up_fail: a connection failed (kind UF_*): the connection closes; its request, if any, goes
; again (UF_DIAL rests the member first; up_dispatch judges whether the window still lasts) or
; fails with the error (UF_NONE). (C3a) An HTTP/2 connection's failure - a dial, a timeout - is
; ha_uh2_fail's: its requests are its streams and its queue, each judged there.
; (C5) A request that named this connection fails with it, and never goes again: -ENOTCONN when nothing of it had left.
; (C5) A dial's errno is told with HTTPASM_ERROR_CONNECT.
; (C5) And a request that waits for room takes the closed one's place at once, as behind an answer. Until 2026-12-25 it waited for the pool's
; tick, up to a quarter of a second, but where a cancel or a drain had closed the connection: past max_connections, a server that hung up on its
; requests got four a second for each connection it was allowed (tests/fuzz/pools.c found it).
;   In: rdi = conn, esi = the error (-errno or one of HTTPASM_ERROR_RULE's, _TLS_ALERT's or _PROXY's), edx = the kind.
;   Clobbers the caller-saved registers. (C5: ha_up_fail to tunnel.asm.)
; -----------------------------------------------------------------------------
global ha_up_fail:function hidden
align 16
ha_up_fail:
up_fail:
    cmp     qword [rdi + UPX + upx.h2], 0
    jne     ha_uh2_fail                     ; (C3a: a tail call, the same contract)
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    mov     rbx, rdi
    mov     r12d, esi
    mov     r13d, edx
    mov     r14, [rbx + UPX + upx.send]
    mov     r15, [rbx + UPX + upx.pool]
    mov     qword [rbx + UPX + upx.send], 0
    cmp     r13d, UF_DIAL
    jne     .closing
    DIAL_ERROR r12d
    ; (C1) HTTPASM_UPSTREAM_FAIL_FAST: the request fails with the dial's error, and no member rests
    mov     rax, [r15 + upool.upstream]
    test    dword [rax + upstream.flags], HTTPASM_UPSTREAM_FAIL_FAST
    jz      .rest
    xor     r13d, r13d                      ; UF_NONE
    jmp     .closing
.rest:
    mov     rdi, r15
    mov     esi, [rbx + UPX + upx.member]
    mov     rdx, rbx
    call    member_rest
.closing:
    mov     rdi, rbx
    call    up_close
    test    r14, r14
    jz      .out
    test    r13d, r13d
    jz      .give_up
    cmp     qword [r14 + usend.pin], 0
    jne     .named
    inc     dword [r14 + usend.attempts]    ; a retry: up_dispatch judges its window
    mov     [r14 + usend.error], r12d       ; (the failure it reports if the window closed)
    mov     rdi, r15
    mov     rsi, r14
    call    up_dispatch
    jmp     .out
.give_up:
    mov     rdi, r14
    mov     esi, r12d
    call    up_fail_request
    jmp     .out
.named:
    cmp     qword [rbx + UPX + upx.written], 0  ; (a closed connection's memory stays to the turn's end)
    jne     .give_up
    mov     r12d, -ENOTCONN
    jmp     .give_up
.out:
    mov     rdi, r15
    call    pool_kick
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; up_close: closes an upstream connection after this file's books: off the timer heap and the
; idle list, one fewer open to its member; then the generic close (the registration by hand, the
; descriptor, the closed list: freed after the batch). Its request, if any, is the caller's.
; (C3a) An HTTP/2 connection leaves its member's slot too, and its gathered field block goes
; (ha_uh2_closing); its block lives on with its memory (ha_conn_free), its streams the caller's.
;   In: rdi = conn. Clobbers the caller-saved registers. (C3a: ha_up_close to uh2.asm.)
; -----------------------------------------------------------------------------
global ha_up_close:function hidden
align 16
ha_up_close:
up_close:
    push    rbx
    mov     rbx, rdi
    test    dword [rbx + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .out
    mov     rdi, rbx
    call    heap_remove
    cmp     dword [rbx + conn.state], US_IDLE
    jne     .not_idle
    mov     rdi, rbx
    call    idle_unlink
.not_idle:
    cmp     dword [rbx + conn.state], US_PINNED
    jne     .not_pinned
    mov     rdi, rbx
    call    ha_pin_unlink                   ; (C5)
.not_pinned:
    cmp     qword [rbx + UPX + upx.h2], 0
    je      .books
    mov     rdi, rbx
    call    ha_uh2_closing
.books:
    mov     rcx, [rbx + UPX + upx.pool]
    mov     rcx, [rcx + upool.open]
    mov     eax, [rbx + UPX + upx.member]
    dec     dword [rcx + rax * 4]
    mov     rdi, [rbx + UPX + upx.pool]
    jnz     .others
    call    ha_pool_due                     ; (C5) the member's last: the pool may have none left (rdi kept)
.others:
    call    ha_idle_tell                    ; (C5) one that idled does no longer
    cmp     qword [rbx + UPX + upx.tunnel], 0
    je      .linked
    mov     rdi, rbx
    call    ha_tunnel_drop                  ; (C5) closed on its way through a proxy
.linked:
    ; (M5's client, C1) A TLS connection's layer goes first, while the socket is still open: its
    ; close_notify, as far as the socket takes it now, then the secrets wiped (utls_free).
    cmp     qword [rbx + UPX + upx.tls], 0
    je      .plain
    mov     rdi, rbx
    call    utls_free
.plain:
    mov     rdi, rbx
    call    ha_conn_close
.out:
    pop     rbx
    ret

; up_retire: an idle connection is done (it woke, or its keep-alive ended): it closes, and a request
; waiting for room may take its place. In: rdi = conn. Clobbers the caller-saved registers.
align 16
up_retire:
    push    rbx
    mov     rbx, [rdi + UPX + upx.pool]
    call    up_close
    mov     rdi, rbx
    pop     rbx
    jmp     pool_kick

; idle_push: onto its member's idle list, newest first. In: rdi = conn. Clobbers rax, rcx, rdx.
align 16
idle_push:
    mov     rcx, [rdi + UPX + upx.pool]
    inc     dword [rcx + upool.idle_all]
    mov     rcx, [rcx + upool.idle]
    mov     edx, [rdi + UPX + upx.member]
    lea     rcx, [rcx + rdx * 8]            ; its member's head
    mov     rax, [rcx]
    mov     [rdi + UPX + upx.next_idle], rax
    mov     qword [rdi + UPX + upx.prev_idle], 0
    test    rax, rax
    jz      .first
    mov     [rax + UPX + upx.prev_idle], rdi
.first:
    mov     [rcx], rdi
    ret

; idle_unlink: off its member's idle list. In: rdi = conn (on the list). Clobbers rax, rcx, rdx.
align 16
idle_unlink:
    mov     rax, [rdi + UPX + upx.pool]
    dec     dword [rax + upool.idle_all]
    mov     rax, [rdi + UPX + upx.prev_idle]
    mov     rcx, [rdi + UPX + upx.next_idle]
    test    rax, rax
    jz      .head
    mov     [rax + UPX + upx.next_idle], rcx
    jmp     .prev_done
.head:
    mov     rdx, [rdi + UPX + upx.pool]
    mov     rdx, [rdx + upool.idle]
    push    rsi
    mov     esi, [rdi + UPX + upx.member]
    mov     [rdx + rsi * 8], rcx            ; its member's head moves on
    pop     rsi
.prev_done:
    test    rcx, rcx
    jz      .done
    mov     [rcx + UPX + upx.prev_idle], rax
.done:
    mov     qword [rdi + UPX + upx.next_idle], 0
    mov     qword [rdi + UPX + upx.prev_idle], 0
    ret

; -----------------------------------------------------------------------------
; pool_kick: every request waiting on the pool is placed again, in order (a connection freed,
; the pool's tick came). One that still finds no place waits again, with a new tick.
;   In: rdi = pool. Clobbers the caller-saved registers. (C3a: ha_up_pool_kick to uh2.asm, whose
;   connections free room as they close.)
; -----------------------------------------------------------------------------
global ha_up_pool_kick:function hidden
align 16
ha_up_pool_kick:
pool_kick:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, [rbx + upool.waiting]
    test    r12, r12
    jz      .out
    mov     qword [rbx + upool.waiting], 0
    mov     qword [rbx + upool.waiting_tail], 0
    mov     qword [rbx + upool.retry_at], 0
.next:
    mov     r13, [r12 + usend.next]
    mov     rdi, rbx
    mov     rsi, r12
    call    up_dispatch
    mov     r12, r13
    test    r12, r12
    jnz     .next
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; ha_up_pool_tick: (C5) the pool's moment came (ha_pools_turn): whoever waits there is placed again, in order, as by
;   pool_kick - but one that its server refused more than once has a moment of its own (ha_uh2_again), and goes on
;   waiting for that: another's may have come long before it. (Mutation testing: one whose moment is this very millisecond
;   may as well wait for the next. The worker looks again at once until then: time alone.)
;   In: rdi = pool. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_pool_tick:function hidden (ha_up_pool_tick.end - ha_up_pool_tick)
align 16
ha_up_pool_tick:
    push    rbx
    push    r12
    sub     rsp, 8                          ; two pushes + 8: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + upool.waiting]
    xor     eax, eax
    mov     [rbx + upool.waiting], rax
    mov     [rbx + upool.waiting_tail], rax
    mov     [rbx + upool.retry_at], rax
.next:
    test    r12, r12
    jz      .out
    mov     rdi, rbx
    mov     rsi, r12
    mov     r12, [rsi + usend.next]         ; (first: it is chained anew, or gone)
    call    ha_uh2_again                    ; rax = its moment (rdi, rsi kept)
    mov     rdx, rax
    mov     rcx, [rbx + upool.worker]
    cmp     rdx, [rcx + worker.now_ms]
    ja      .waits
    call    up_dispatch
    jmp     .next
.waits:
    call    ha_up_pool_wait
    jmp     .next
.out:
    add     rsp, 8
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_pool_wait: (C5) a request waits in its pool, behind those that wait there already: until a connection of the
;   pool's comes free or goes (pool_kick), or a moment comes (ha_up_pool_tick). The pool's moment is the earliest that
;   any of them waits for.
;   In: rdi = pool, rsi = usend (on no list), rdx = the moment (monotonic ms). Clobbers rax, rcx.
; -----------------------------------------------------------------------------
global ha_up_pool_wait:function hidden (ha_up_pool_wait.end - ha_up_pool_wait)
align 16
ha_up_pool_wait:
    mov     qword [rsi + usend.next], 0     ; the waiting list's tail
    mov     rax, [rdi + upool.waiting_tail]
    test    rax, rax
    jz      .first
    mov     [rax + usend.next], rsi
    jmp     .tail
.first:
    mov     [rdi + upool.waiting], rsi
.tail:
    mov     [rdi + upool.waiting_tail], rsi
    mov     rax, [rdi + upool.retry_at]
    dec     rax                             ; (0, none yet, is later than any)
    cmp     rax, rdx
    jb      .out                            ; one no later than this is coming already
    mov     [rdi + upool.retry_at], rdx
    jmp     ha_pool_due                     ; (a tail call) the worker's wait, a cancel and the turn's end find it by that
.out:
    ret
.end:

; expect_timer: (C2: Expect: 100-continue) a held body's window starts now: the server's 100 (Continue) must come
; within upstream.expect_ms, or the body goes anyway (ha_up_expire). In: rdi = conn. Clobbers the caller-saved
; registers.
align 16
expect_timer:
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     esi, [rax + upstream.expect_ms]
    mov     rax, [rdi + conn.worker]
    add     rsi, [rax + worker.now_ms]
    jmp     heap_set

; response_timer: the response's window starts now (its head must come, or a body move, within
; response_ms). In: rdi = conn. Clobbers the caller-saved registers.
align 16
response_timer:
    mov     rax, [rdi + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     esi, [rax + upstream.response_ms]
    mov     rax, [rdi + conn.worker]
    add     rsi, [rax + worker.now_ms]
    jmp     heap_set

; -----------------------------------------------------------------------------
; The timer heap: worker.uheap[0 .. uheap_count) is a binary min-heap of upstream connections by
; conn.deadline; each knows its slot (upx.heap_index, -1 when off). Every open upstream
; connection has exactly one timer, so the heap's room is reserved when a connection opens
; (heap_reserve) and heap_set never needs memory.
; -----------------------------------------------------------------------------

; heap_reserve: room for one more timer. In: rdi = worker. Out: eax = 0 or -ENOMEM.
; Clobbers the caller-saved registers. (C4a: ha_up_heap_reserve to uh3.asm's dial.)
global ha_up_heap_reserve:function hidden
align 16
ha_up_heap_reserve:
heap_reserve:
    mov     rax, [rdi + worker.uheap_count]
    cmp     rax, [rdi + worker.uheap_cap]
    jb      .room
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, [rbx + worker.uheap_cap]
    shl     r12, 1
    mov     eax, HA_UP_HEAP_INITIAL
    test    r12, r12
    cmovz   r12, rax
    mov     rdi, [rbx + worker.uheap]
    lea     rsi, [r12 * 8]
    call    realloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     [rbx + worker.uheap], rax
    mov     [rbx + worker.uheap_cap], r12
    xor     eax, eax
    jmp     .done
.no_memory:
    mov     eax, -ENOMEM
.done:
    pop     r13
    pop     r12
    pop     rbx
    ret
.room:
    xor     eax, eax
    ret

; heap_set: the connection's timer becomes the deadline (off the heap first if it was on, then
; back in its place). In: rdi = conn, rsi = monotonic ms. Clobbers the caller-saved registers.
; (C3a: ha_up_heap_set to uh2.asm: an HTTP/2 connection's one timer, response window or keep-alive.)
global ha_up_heap_set:function hidden
align 16
ha_up_heap_set:
heap_set:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     r12, rsi
    call    heap_remove
    mov     [rbx + conn.deadline], r12
    mov     r13, [rbx + conn.worker]
    mov     rcx, [r13 + worker.uheap_count]
    mov     rax, [r13 + worker.uheap]
    mov     [rax + rcx * 8], rbx
    mov     [rbx + UPX + upx.heap_index], rcx
    inc     qword [r13 + worker.uheap_count]
    mov     rdi, r13
    mov     rsi, rcx
    call    sift_up
    pop     r13
    pop     r12
    pop     rbx
    ret

; heap_remove: off the heap, if on it: the last entry fills its slot, then moves down or up to
; its place (only one of the two moves it). In: rdi = conn. Clobbers the caller-saved registers.
align 16
heap_remove:
    mov     rax, [rdi + UPX + upx.heap_index]
    test    rax, rax
    js      .out
    mov     qword [rdi + UPX + upx.heap_index], -1
    mov     rdx, [rdi + conn.worker]
    mov     r8, [rdx + worker.uheap]
    mov     rcx, [rdx + worker.uheap_count]
    dec     rcx
    mov     [rdx + worker.uheap_count], rcx
    cmp     rax, rcx
    je      .out                            ; it was the last entry
    mov     r9, [r8 + rcx * 8]
    mov     [r8 + rax * 8], r9
    mov     [r9 + UPX + upx.heap_index], rax
    push    rdx
    push    rax
    mov     rdi, rdx
    mov     rsi, rax
    call    sift_down
    pop     rsi
    pop     rdi
    call    sift_up
.out:
    ret

; sift_up: moves heap[i] toward the root while its deadline is earlier than its parent's.
; In: rdi = worker, rsi = i. Clobbers rax, rcx, rsi, r8-r10.
align 16
sift_up:
    mov     r8, [rdi + worker.uheap]
.loop:
    test    rsi, rsi
    jz      .done
    lea     rcx, [rsi - 1]
    shr     rcx, 1                          ; the parent
    mov     r9, [r8 + rsi * 8]
    mov     r10, [r8 + rcx * 8]
    mov     rax, [r9 + conn.deadline]
    cmp     rax, [r10 + conn.deadline]
    jae     .done
    mov     [r8 + rsi * 8], r10
    mov     [r8 + rcx * 8], r9
    mov     [r10 + UPX + upx.heap_index], rsi
    mov     [r9 + UPX + upx.heap_index], rcx
    mov     rsi, rcx
    jmp     .loop
.done:
    ret

; sift_down: moves heap[i] toward the leaves while a child's deadline is earlier.
; In: rdi = worker, rsi = i. Clobbers rax, rcx, rdx, rsi, r8-r11.
align 16
sift_down:
    mov     r8, [rdi + worker.uheap]
    mov     r11, [rdi + worker.uheap_count]
.loop:
    lea     rcx, [rsi * 2 + 1]              ; the left child
    cmp     rcx, r11
    jae     .done
    mov     r9, [r8 + rcx * 8]
    lea     rdx, [rcx + 1]                  ; the right child
    cmp     rdx, r11
    jae     .smaller
    mov     r10, [r8 + rdx * 8]
    mov     rax, [r10 + conn.deadline]
    cmp     rax, [r9 + conn.deadline]
    jae     .smaller
    mov     rcx, rdx
    mov     r9, r10
.smaller:                                   ; rcx, r9: the earlier child
    mov     r10, [r8 + rsi * 8]
    mov     rax, [r10 + conn.deadline]
    cmp     rax, [r9 + conn.deadline]
    jbe     .done
    mov     [r8 + rsi * 8], r9
    mov     [r8 + rcx * 8], r10
    mov     [r9 + UPX + upx.heap_index], rsi
    mov     [r10 + UPX + upx.heap_index], rcx
    mov     rsi, rcx
    jmp     .loop
.done:
    ret

; -----------------------------------------------------------------------------
; ha_up_deadline: when the worker must wake for its upstreams next: now when failures wait on
; up_later; else the earliest upstream timer or pool tick.
;   In: rdi = worker. Out: rax = monotonic ms, or -1 for none. Clobbers rcx, rdx.
; -----------------------------------------------------------------------------
global ha_up_deadline:function hidden (ha_up_deadline.end - ha_up_deadline)
align 16
ha_up_deadline:
    mov     rax, [rdi + worker.now_ms]
    cmp     qword [rdi + worker.up_later], 0
    jne     .out
    mov     rax, -1
    cmp     qword [rdi + worker.uheap_count], 0
    je      .pools
    mov     rcx, [rdi + worker.uheap]
    mov     rcx, [rcx]
    mov     rax, [rcx + conn.deadline]
.pools:
    mov     rcx, [rdi + worker.pools_due]   ; (C5: a pool with a tick to come is due)
.pool:
    test    rcx, rcx
    jz      .out
    mov     rdx, [rcx + upool.retry_at]
    test    rdx, rdx
    jz      .next
    cmp     rdx, rax
    jae     .next                           ; (unsigned: -1 is later than any deadline)
    mov     rax, rdx
.next:
    mov     rcx, [rcx + upool.next_due]
    jmp     .pool
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_expire: the worker's upstream work at the end of each turn: the failures queued inside
; httpasm_exchange_send are delivered; every timer that is due runs (a slow dial fails as the
; member's fault, an idle connection's keep-alive ends it, anything else times out); and the pools
; are looked at (C5: ha_pools_turn): what waits in one is tried again when its tick came, what no
; owner holds any more closes, and what is empty goes. (C3a) An HTTP/2 connection's timer is its
; own (ha_uh2_expire).
;   (C5) A request's window that ended runs on where octets left for the server since it began: our
; kernel takes a request up to 4 MiB before the server's does, all of it or a lump at a time
; (upload_write's and up_write's .full), so the window began too soon for a server that takes it
; slowly. The kernel is asked how long ago that was (ha_conn_way), and the window runs from then.
; (Until 2026-12-27 an upload to a server that read 500,000 octets a second failed at a
; response_timeout_ms of a second.) So does the window of an answer that has begun: a server may send its
; head at once, and the rest when it has read the request. But an answer that its caller gave up has the
; time for that alone, and no more of it for a request that nobody wants an answer to
; (httpasm_upstream_drain).
;   In: rdi = worker. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_expire:function hidden (ha_up_expire.end - ha_up_expire)
align 16
ha_up_expire:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
.later:
    mov     r12, [rbx + worker.up_later]
    test    r12, r12
    jz      .timers
    mov     rax, [r12 + usend.next]
    mov     [rbx + worker.up_later], rax
    mov     rdi, r12
    mov     esi, [r12 + usend.error]
    call    up_fail_request
    jmp     .later
.timers:
    ; (C4a) The HTTP/3 connections' QUIC timers first - an acknowledgment, a loss, the pacer: what they bring may answer a
    ; stream whose millisecond window ends in the same turn. (Again after each millisecond timer: nothing due costs one
    ; look at the clock, and only a worker with HTTP/3 looks.)
    cmp     qword [rbx + worker.uquic], 0
    je      .milliseconds
    mov     rdi, rbx
    call    ha_uh3_expire
.milliseconds:
    cmp     qword [rbx + worker.uheap_count], 0
    je      .ticks
    mov     rax, [rbx + worker.uheap]
    mov     r12, [rax]                      ; the earliest
    mov     rax, [r12 + conn.deadline]
    cmp     rax, [rbx + worker.now_ms]
    ja      .ticks
    mov     rdi, r12
    call    heap_remove
    mov     eax, [r12 + conn.state]
    cmp     eax, US_IDLE
    je      .idle_over
    cmp     eax, US_PINNED
    je      .idle_over                      ; (C5) nobody named it in time
    cmp     eax, US_EXPECT
    je      .expect_over                    ; (C2: Expect: tested before the dial's range, which it is above)
    cmp     eax, US_H2
    je      .h2_over                        ; (C3a: likewise above the dial's range)
    mov     edx, UF_NONE
    cmp     eax, US_CONNECTING
    je      .dial_over
    cmp     eax, US_HANDSHAKE
    jb      .window_over                    ; (US_HANDSHAKE and US_HS_SEND, the highest: the dial's)
.dial_over:
    mov     rax, [r12 + UPX + upx.h2]
    test    rax, rax
    jz      .dial_failed
    mov     rcx, [rax + uh2.left_due]
    test    rcx, rcx
    jz      .dial_kept
    cmp     rcx, [rbx + worker.now_ms]
    jbe     .dial_left
.dial_kept:
    test    dword [rax + uh2.flags], UH2F_RACE
    jz      .dial_failed
    mov     rdi, r12
    call    ha_race_timer                   ; (C4c) eax = 1: a held handshake's, or its rival's moment
    test    eax, eax
    jnz     .timers
.dial_failed:
    mov     edx, UF_DIAL                    ; a dial - (C1) its TLS handshake too - that takes too
                                            ; long is the member's
    mov     rax, [r12 + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    cmp     qword [rax + upstream.proxy], 0
    je      .timed_out
    mov     rdi, r12
    call    ha_tunnel_over                  ; (C5) the proxy's, or in the open tunnel the origin's
    jmp     .timers
.window_over:
    mov     rax, [r12 + UPX + upx.send]
    test    dword [rax + usend.stream], UST_DRAIN
    jnz     .timed_out                      ; the drain's own window (edx: UF_NONE)
    mov     rdi, r12
    call    ha_conn_way                     ; ecx = how long ago the server let octets of the request through
    mov     rax, [r12 + UPX + upx.pool]
    mov     rax, [rax + upool.upstream]
    mov     esi, [rax + upstream.response_ms]
    mov     edx, UF_NONE
    sub     rsi, rcx                        ; what is left of the window that began then
    jle     .timed_out
    add     rsi, [rbx + worker.now_ms]
    mov     rdi, r12
    call    heap_set
    jmp     .timers
.timed_out:
    mov     rdi, r12
    mov     esi, -ETIMEDOUT
    call    up_fail
    jmp     .timers
.dial_left:
    mov     rdi, r12
    call    ha_uh2_give_up                  ; (C5) one of HTTP/2's whose first request left it a while ago: no failure, nobody's
    jmp     .timers
.idle_over:
    mov     rdi, r12
    call    up_retire
    jmp     .timers
.expect_over:
    ; (C2: Expect: 100-continue) No word from the server within the window: the held body goes anyway, as .NET's
    ; handler sends it after Expect100ContinueTimeout (RFC 9110 10.1.1: a client should not wait indefinitely).
    mov     rdi, r12
    call    expect_release
    jmp     .timers
.h2_over:
    ; (C3a) An HTTP/2 connection's timer: its keep-alive ended (it closes), or its response window did (its streams
    ; time out, its queue goes elsewhere) - ha_uh2_expire tells which. (A dial's timer is the dial's, above.)
    mov     rdi, r12
    call    ha_uh2_expire
    jmp     .timers
.ticks:
    mov     rdi, rbx
    call    ha_pools_turn
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_stop: a stop begins: every idle upstream connection closes now (up_complete keeps none
; alive from here on); requests on their way finish within the stop's grace.
;   In: rdi = worker. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_stop:function hidden (ha_up_stop.end - ha_up_stop)
align 16
ha_up_stop:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + worker.pools]
.pool:
    test    r12, r12
    jz      .out
    mov     rdi, r12
    call    ha_pin_close                    ; (C5) no request that names one is taken any more
    xor     r14d, r14d                      ; the member
.member:
    mov     rax, [r12 + upool.upstream]
    cmp     r14d, [rax + upstream.member_count]
    jae     .next
.idle:
    mov     rax, [r12 + upool.idle]
    mov     r13, [rax + r14 * 8]
    test    r13, r13
    jz      .h2
    mov     rdi, r13
    call    up_close                        ; (unlinks it: the head moves on)
    jmp     .idle
.h2:
    ; (C3a) The member's HTTP/2 connections: each closed now when it carries nothing, else it takes no new stream and
    ; closes once its streams end (ha_uh2_stop: they finish within the stop's grace, as an HTTP/1.1 request does).
    ; (Step 3: a list with HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS; every stop takes its connection off it.)
    mov     rax, [r12 + upool.h2]
    mov     rdi, [rax + r14 * 8]
    test    rdi, rdi
    jz      .next_member
    call    ha_uh2_stop
    jmp     .h2
.next_member:
    inc     r14d
    jmp     .member
.next:
    mov     r12, [r12 + upool.next]
    jmp     .pool
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; ha_up_free: the worker ends. No request may start any more (worker.up_closed: send answers
; -ECANCELED, also to a done() below). Failures still queued are delivered; every upstream
; connection still open (each has a timer: the heap holds them all) closes, and its request ends
; with -ECANCELED, as do (C3a step 2) the HTTP/2 streams waiting detached for their readers
; (ha_uh2_end_detached) and the requests still waiting; the pools and the heap are freed, each pool
; releasing its upstream (ha_pool_drop: an upstream no owner holds goes with its last pool). A done()
; that answers an exchange whose client is gone releases it, as any late answer does. (M5's client,
; C0) Last, its posts' stack closes - a post from then on is refused - and what was posted since
; the exit's last take ends with -ECANCELED (ha_up_cancel_posts): last, so a done() above that
; posts to this worker again lands on the stack and is ended there, never left on it.
;   In: rdi = worker. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_up_free:function hidden (ha_up_free.end - ha_up_free)
align 16
ha_up_free:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    mov     dword [rbx + worker.up_closed], 1
.later:
    mov     r12, [rbx + worker.up_later]
    test    r12, r12
    jz      .conns
    mov     rax, [r12 + usend.next]
    mov     [rbx + worker.up_later], rax
    mov     rdi, r12
    mov     esi, [r12 + usend.error]
    call    up_fail_request
    jmp     .later
.conns:
    cmp     qword [rbx + worker.uheap_count], 0
    je      .detached
    mov     rax, [rbx + worker.uheap]
    mov     r12, [rax]
    cmp     qword [r12 + UPX + upx.h2], 0
    jne     .h2_conn
    mov     r13, [r12 + UPX + upx.send]
    mov     qword [r12 + UPX + upx.send], 0
    mov     rdi, r12
    call    up_close
    test    r13, r13
    jz      .conns
    mov     rdi, r13
    mov     esi, -ECANCELED
    call    up_fail_request                 ; (C2) a stream's too: paused or between reads, it ends now
    jmp     .conns
.h2_conn:
    ; (C3a) An HTTP/2 connection closes with every request on it - its streams and its queue - ending -ECANCELED,
    ; none sent again (UH2_ABORT: the worker is ending, and a retry would dial).
    mov     rdi, r12
    mov     esi, -ECANCELED
    mov     edx, UH2_ABORT
    call    ha_uh2_fail
    jmp     .conns
.detached:
    ; (C3a step 2) HTTP/2 streams whose end came before their readers took what they hold are on no connection: they
    ; end here, -ECANCELED, what they hold dropped - as the streams the connections above carried did.
    mov     rdi, rbx
    call    ha_uh2_end_detached
.pools:
    mov     r12, [rbx + worker.pools]
    test    r12, r12
    jz      .heap
.waiting:
    mov     r13, [r12 + upool.waiting]
    test    r13, r13
    jz      .pool_free
    mov     rax, [r13 + usend.next]
    mov     [r12 + upool.waiting], rax
    mov     rdi, r13
    mov     esi, -ECANCELED
    call    up_fail_request
    jmp     .waiting
.pool_free:
    mov     rdi, r12                        ; (its lists are empty: their connections closed above)
    call    ha_pool_drop                    ; with its reference: the upstream may go with it
    jmp     .pools
.heap:
    mov     rdi, [rbx + worker.uheap]
    call    free wrt ..plt
    xor     eax, eax
    mov     [rbx + worker.pools_due], rax   ; (C5) (the marks of pools that went)
    mov     [rbx + worker.uheap], rax
    mov     [rbx + worker.uheap_count], rax
    mov     [rbx + worker.uheap_cap], rax
    ; (C4a) Its HTTP/3 side: every connection of it closed above.
    cmp     qword [rbx + worker.uquic], 0
    je      .posts
    mov     rdi, rbx
    call    ha_uh3_worker_free
.posts:
    ; (M5's client, C0) The posts' stack, closed with what it holds - after every done() above, so
    ; a post one of them made is ended here; a done() in here that posts again finds it closed.
    mov     rdi, rbx
    call    ha_up_cancel_posts
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:
