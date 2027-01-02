; =============================================================================
; server.asm - the server's life (create, start, stop, destroy) and its workers' event loop:
; accepting, reading, flushing, clients that are too slow (clock.asm), completions of deferred exchanges, and a
; graceful stop.
;
; One worker per core (the CPUs this process may run on, unless told otherwise). Each worker
; binds its own listening socket to the same port with SO_REUSEPORT, so the kernel spreads new
; connections across workers: no accept lock, no hand-off, and a connection never changes
; thread. Since M4 step 6a a worker has one listener per address family the server listens on -
; IPv4 on the options' address4, IPv6 (IPV6_V6ONLY) on address6, each family its own SO_REUSEPORT
; group on the one port (httpasm.h, HTTPASM_SERVER_IPV4's rule decides which). A worker sleeps
; until an event arrives or the next connection is to be looked at; with no connection it waits without
; a timeout at all. Nothing ticks, but for the last buffers of a worker that has nothing to do any more: it wakes
; for them once a second until they are gone, twice at the most (buffers.asm).
;
; Waiting and I/O, per worker: through epoll by default (epoll_wait, then recv and send per
; ready connection), or through the worker's own io_uring when the options ask for it with
; HTTPASM_SERVER_URING (uring.asm: one io_uring_enter per loop turn submits the turn's receives,
; sends and polls, and waits for the next completions). epoll is the default because it
; measured as cheap or cheaper on Linux 5.15 (benchmarks/README.md). A kernel or a seccomp
; profile that refuses io_uring_setup leaves the asking worker on epoll, worker by worker
; (httpasm_server_io tells whether all, none or some have rings). Both drive the same
; connection code (connection.asm): only the waiting, and who issues the receives and sends,
; differ.
;
; A turn under epoll: the worker reads from the sockets that are ready first, then has what came served - the parser and the
; handler, one connection after the other - and then sends (serve_read). Each of the three finds its code and its data in the
; caches. Until 2026-12-28 it went through all three with each connection in its turn: the same instructions, and 1.1 to 1.45 times
; the cycles where the handler is an ASP.NET Core application, for the kernel's and the application's memory put each other
; out of the caches with every request. How many connections it takes at a time follows from how long requests took lately:
; where they take long it is one, as before. (Under io_uring the kernel receives and sends for all of a turn as it is.)
;
; Delivery: by default each complete request is one call of the options' handler, on its
; worker. With ring_slots instead (the ASP.NET Core server's SinglethreadDecoupled: its P0 measured
; it against .NET's queues and a batch call per turn, docs/DESIGN.md section 7), the worker defers
; each request itself and publishes the turn's requests together at the turn's end (ha_collect,
; ha_deliver) into its own ring, from which one caller thread per worker takes them
; (httpasm_ring_take); the worker never calls the caller. Of the requests that an HTTP/1.1 client pipelined, those that may
; be worked on side by side are published together too (struc ahead); until 2026-12-28 each waited for the answer to the one before it.
;
; Stopping: httpasm_server_stop sets the server's stop flag and wakes every worker through its
; eventfd. A worker then closes its listener (shut first, so that no copy of its descriptor a
; forked child holds keeps it listening: begin_stop) and the connections that are between
; requests, lets in-flight exchanges finish (deferred ones included, even when their client is
; gone), and after HA_STOP_GRACE_MS closes whatever remains. stop returns when every worker has
; exited.
;
; Each worker's eventfd and completion queue live as long as the server, not only while it
; runs: a deferred exchange may be answered by another thread at any time, also after a stop.
; Its response then waits on the queue (the eventfd stays valid to ring) until the next start
; handles it, or httpasm_server_destroy frees it.
;
; QUIC (M4 step 6b): when the options carry a QUIC configuration, each worker also has a UDP
; socket per family beside its TCP listener, on the same port (udp.asm), and its QUIC state
; (quic_driver.asm). Its loop then waits to the microsecond (epoll_pwait2, or io_uring's own
; timespec): QUIC's timers - a pacer's next send, an acknowledgment's delay - are often well under
; a millisecond away. A turn's QUIC work comes in two halves: the input (the datagrams other
; workers handed over, the timers that came due) after the events, the output (every connection
; with something to send, the turn's answers included, then one sendmmsg per family) after the
; answers. A stop closes the QUIC connections as the TCP ones: at once when nothing is in progress
; on them, else when their exchanges end or the grace does; the UDP sockets stay open until the
; worker exits (the connections' closes leave on them), and are then detached from their
; SO_REUSEPORT group before their close (close_worker), so a fork's copy keeps no share of the
; port's datagrams. Without a configuration nothing of this runs: worker.quic is 0, and the TCP
; side's waits, events and turns are what they were.
; =============================================================================
default rel
%include "httpasm.inc"
%include "h2/h2.inc"
%include "internal/driver.inc"

; (M4 step 6b) QUIC: the driver, the UDP datapath and hq-interop's answers (worker_main, the life's steps).
extern ha_qd_create                         ; (rdi = server, rsi = options) -> eax 0, -EINVAL, -ENOMEM
extern ha_qd_free                           ; (rdi = worker): its QUIC state freed
extern ha_qd_start                          ; (rdi = server) -> eax 0, -EINVAL: steering drawn, configurations made
extern ha_qd_now                            ; (rbx = worker): the microsecond clock read
extern ha_qd_input                          ; (rbx = worker): handed-over datagrams, due timers
extern ha_qd_output                         ; (rbx = worker): the sends, then the flush
extern ha_qd_timeout                        ; (rbx = worker) -> rax: us to the next timer, 0 now, -1 none
extern ha_qd_stop                           ; (rbx = worker): the stop begins - idle connections close
extern ha_qd_settle                         ; (rbx = worker): connections whose exchanges ended close
extern ha_qd_force                          ; (rbx = worker): the grace is over - every connection closes
extern ha_qd_held                           ; (rbx = worker) -> eax: QUIC connections still held
extern ha_udp_open                          ; (rdi = worker, esi = family) -> eax = the socket, or -errno
extern ha_udp_steer                         ; (edi = socket, esi = M, edx = S) -> eax 0 or -errno
extern ha_xdp_start                         ; xdp.asm (M4 step 11b): (rdi = server) -> eax 0 or -errno, nothing left made
extern ha_xdp_stop                          ; (rdi = server): every AF_XDP part undone (none: nothing)
extern ha_xdp_receive                       ; (rbx = worker): the AF_XDP socket's frames to the QUIC driver
extern ha_udp_receive                       ; (rbx = worker, edi = socket, esi = family): its datagrams
extern ha_hq_completion                     ; (rbx = worker, rdi = completion): a QUIC exchange's answer
extern ha_hq_drop                           ; (rdi = completion): one that came after the stop
extern ha_h3_completion                     ; (M4 step 7c) HTTP/3's (EK_H3): the same two, through h3.asm
extern ha_h3_part                           ; (rbx = worker, rdi = a part of an answer over HTTP/3, which is its own)
extern ha_h3_drop

section .text

; -----------------------------------------------------------------------------
; monotonic_ms: the coarse monotonic clock in milliseconds (vDSO, no system call).
;   Out: rax. Clobbers every caller-saved register. Called with rsp 16-byte aligned; the
;   24-octet frame keeps it aligned for clock_gettime.
; -----------------------------------------------------------------------------
global ha_monotonic_ms:function hidden
align 16
ha_monotonic_ms:                            ; (C4c: altsvc.asm's too)
monotonic_ms:
    sub     rsp, 24
    mov     edi, CLOCK_MONOTONIC_COARSE
    mov     rsi, rsp
    call    clock_gettime wrt ..plt
    mov     ecx, [rsp + 8]                  ; nanoseconds, below 10^9
    mov     eax, 0x431BDE83                 ; (2^50 / 10^6, rounded up: for a number of 32 bits this is the division by 10^6, exactly, and a tenth of its cycles)
    imul    rcx, rax
    shr     rcx, 50
    imul    rax, [rsp], 1000
    add     rax, rcx
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; cpu_count: the CPUs this process may run on (its affinity mask), at least 1.
;   Out: eax. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
cpu_count:
    sub     rsp, 136                        ; a 1024-bit CPU mask, aligned
    xor     edi, edi                        ; this thread
    mov     esi, 128
    mov     rdx, rsp
    mov     eax, SYS_sched_getaffinity
    syscall
    test    rax, rax
    jle     .one
    mov     rcx, rax                        ; the octets the kernel wrote
    xor     eax, eax
    xor     edx, edx
.octet:
    movzx   r8d, byte [rsp + rdx]
.bit:
    test    r8d, r8d
    jz      .next
    mov     r9d, r8d
    and     r9d, 1
    add     eax, r9d
    shr     r8d, 1
    jmp     .bit
.next:
    inc     rdx
    cmp     rdx, rcx
    jb      .octet
    test    eax, eax
    jnz     .out
.one:
    mov     eax, 1
.out:
    add     rsp, 136
    ret

; -----------------------------------------------------------------------------
; httpasm_server *httpasm_server_create(const httpasm_server_options *options, int *error)
;   A server with these options, not started. NULL on failure with *error = -errno (EINVAL: not
;   exactly one of handler and ring_slots, ring_slots not a power of two from 16 to 65536,
;   refusal_status neither 0 nor 400-599, a flag that it does not know, in flags, limits.flags or h2.flags, a limit of h2 that HTTP/2 cannot say, HTTPASM_SERVER_HTTP3_ONLY
;   without quic or beside what is TCP's, HTTPASM_SERVER_HTTP1_ONLY or
;   _HTTP2_ONLY beside a TLS configuration or both of them, or a TLS configuration init has not filled - its memory
;   0; (phase G) a tls_select on a cleartext server; (M4 step 6b) or a QUIC configuration the
;   server cannot run - not a server's, no TLS configuration, IDs other than 8 octets, steering
;   already set, a Retry asked for (the flag, or a number in quic_retry_above) without a token key, or one
;   httpasm_quic_config_init refuses -, or QUIC's options (HTTPASM_SERVER_QUIC_RETRY,
;   quic_connections, quic_retry_above) without one; (M4 step 11b) xdp_ifindex without a QUIC
;   configuration or with a family listening on its unspecified address (0.0.0.0, ::), or
;   HTTPASM_SERVER_XDP_COPY without xdp_ifindex; ENOMEM; EMFILE/ENFILE: no descriptor for a
;   worker's eventfd; what httpasm_random says, where h2.max_streams needs a number of its). error may be NULL. See httpasm.h for the options' defaults.
; -----------------------------------------------------------------------------
global httpasm_server_create:function (httpasm_server_create.end - httpasm_server_create)
align 16
httpasm_server_create:
    push    rbx
    push    r12
    push    r13
    mov     r12, rdi                        ; options
    mov     r13, rsi                        ; error
    mov     eax, -EINVAL
    test    r12, r12
    jz      .fail
    ; How requests reach the caller: exactly one way (httpasm.h). Both would leave it unsaid which
    ; one a request takes, and none would leave every request unanswered.
    xor     ecx, ecx                        ; the ways the options give
    cmp     qword [r12 + httpasm_server_options.handler], 0
    je      .no_handler
    inc     ecx
.no_handler:
    mov     edx, [r12 + httpasm_server_options.ring_slots]
    test    edx, edx
    jz      .no_ring
    inc     ecx
    ; A power of two (a slot's index is the position masked: no division per request), from 16
    ; (room for a turn's worth on a quiet worker) to 65536 (512 KiB of slots a worker).
    cmp     edx, 16
    jb      .fail
    cmp     edx, 65536
    ja      .fail
    lea     r8d, [rdx - 1]
    test    edx, r8d
    jnz     .fail
.no_ring:
    ; (M5's client, C0) A server that never listens (HTTPASM_SERVER_NO_LISTEN) serves nothing: no
    ; way of delivering requests may be given, nor TLS or QUIC to serve them with - each a caller's
    ; mistake, refused rather than ignored.
    test    word [r12 + httpasm_server_options.flags], HTTPASM_SERVER_NO_LISTEN
    jz      .delivery_one
    test    ecx, ecx
    jnz     .fail
    cmp     qword [r12 + httpasm_server_options.tls], 0
    jne     .fail
    cmp     qword [r12 + httpasm_server_options.quic], 0
    jne     .fail
    mov     ecx, [r12 + httpasm_server_options.max_connections]     ; (nobody comes, so nobody can be one too many, wait, or be waited with)
    or      ecx, [r12 + httpasm_server_options.backlog]
    jnz     .fail
    test    word [r12 + httpasm_server_options.flags], HTTPASM_SERVER_NAGLE
    jnz     .fail
    jmp     .delivery_checked
.delivery_one:
    cmp     ecx, 1
    jne     .fail
.delivery_checked:
    ; (2027-01-02) Who hears of events is the handler's: a ring gives them itself, and without requests there are none.
    cmp     qword [r12 + httpasm_server_options.event], 0
    je      .event_checked
    cmp     qword [r12 + httpasm_server_options.handler], 0
    je      .fail
.event_checked:
    ; A full ring's answer: 0 (503) or a client or server error the caller picked (429, ...).
    ; Anything else would tell the client the request succeeded or moved, unanswered.
    movzx   ecx, word [r12 + httpasm_server_options.refusal_status]
    test    ecx, ecx
    jz      .refusal_checked
    sub     ecx, 400
    cmp     ecx, 200
    jae     .fail
.refusal_checked:
    ; (M4 step 6a) Flags this library knows, only: one it does not would be silently ignored - a
    ; caller built against a later header asking for something this server never does.
    test    word [r12 + httpasm_server_options.flags], ~HTTPASM_SERVER_FLAGS & 0xFFFF
    jnz     .fail
    ; One version alone: one of the two, and in the clear, for over TLS the configuration's protocols say what is spoken, and a flag that
    ; said something else would count for nothing.
    movzx   ecx, word [r12 + httpasm_server_options.flags]
    and     ecx, HTTPASM_SERVER_HTTP1_ONLY | HTTPASM_SERVER_HTTP2_ONLY
    jz      .versions_checked
    cmp     ecx, HTTPASM_SERVER_HTTP1_ONLY | HTTPASM_SERVER_HTTP2_ONLY
    je      .fail
    cmp     qword [r12 + httpasm_server_options.tls], 0
    jne     .fail
.versions_checked:
    ; (2026-12-31) HTTP/3 alone has no TCP socket. It needs a QUIC configuration, and what is TCP's beside it would count for nothing.
    ; (HTTPASM_SERVER_NO_ALT_SVC as well: ha_qd_create refuses that where there is no TLS over TCP.)
    test    word [r12 + httpasm_server_options.flags], HTTPASM_SERVER_HTTP3_ONLY
    jz      .alone_checked
    test    ecx, ecx
    jnz     .fail                           ; and one of the other two alone
    cmp     qword [r12 + httpasm_server_options.tls], 0
    jne     .fail
    cmp     qword [r12 + httpasm_server_options.quic], 0
    je      .fail
    cmp     dword [r12 + httpasm_server_options.backlog], 0
    jne     .fail                           ; (QUIC has no queue before the workers, and nothing of Nagle's)
    test    word [r12 + httpasm_server_options.flags], HTTPASM_SERVER_NAGLE
    jnz     .fail
.alone_checked:
    ; (2026-12-30) The same of its limits' flags, of which a server reads one: HTTPASM_H1_JOIN_FOLDS is for an answer's trailers, and joined in a
    ; request's it would read what the proxy before it read in another way.
    test    dword [r12 + httpasm_server_options.limits + httpasm_h1_limits.flags], ~HTTPASM_H1_RAW_TARGETS
    jnz     .fail
    ; Each of a head's fields has a record, and there is room for as many as a head may have in every buffer: a number beyond any head's is a mistake,
    ; and its room would not fit into the arithmetic.
    cmp     dword [r12 + httpasm_server_options.limits + httpasm_h1_limits.max_fields], HA_MOST_FIELDS
    ja      .fail
    ; (2027-01-01) HTTP/2's own limits. What the protocol has no way to say is a mistake: a window ends at 2^31 - 1 octets (RFC 9113 6.9.1), and there are no more ids than that either;
    mov     ecx, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.max_streams]
    or      ecx, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.stream_window]
    or      ecx, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.connection_window]
    js      .fail
    ; a connection's window begins with 65,535 octets, and can only be raised (6.9.2);
    mov     ecx, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.connection_window]
    test    ecx, ecx
    jz      .h2_window_checked
    cmp     ecx, H2_DEFAULT_WINDOW
    jb      .fail
.h2_window_checked:
    ; a frame may have from 2^14 to 2^24 - 1 octets (6.5.2);
    mov     ecx, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.max_frame]
    test    ecx, ecx
    jz      .h2_frame_checked
    sub     ecx, H2_MIN_FRAME_SIZE
    cmp     ecx, H2_MAX_FRAME_SIZE - H2_MIN_FRAME_SIZE
    ja      .fail
.h2_frame_checked:
    ; and HPACK's table as many as httpasm_hpack_init takes.
    mov     ecx, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.table]
    cmp     ecx, HTTPASM_H2_NO_TABLE
    je      .h2_table_checked
    cmp     ecx, HTTPASM_HPACK_MAX_LIMIT
    ja      .fail
.h2_table_checked:
    test    dword [r12 + httpasm_server_options.h2 + httpasm_h2_limits.flags], ~(HTTPASM_H2_PLAIN_FIELDS | HTTPASM_H2_PING_IS_ACTIVITY)
    jnz     .fail
    ; Nobody waits for the sign of life that no PING asked for.
    cmp     dword [r12 + httpasm_server_options.h2 + httpasm_h2_limits.ping_delay_ms], 0
    jne     .pings_checked
    cmp     dword [r12 + httpasm_server_options.h2 + httpasm_h2_limits.ping_timeout_ms], 0
    jne     .fail
.pings_checked:
    ; (2027-01-01) A rate has a grace: a client would be cut before its first octet could come without one. And where there is none to keep, a grace would count for nothing.
%macro RATE_CHECKED 2                       ; the fields of the rate and of its grace
    mov     ecx, [r12 + httpasm_server_options.times + httpasm_server_times.%1]
    mov     edx, [r12 + httpasm_server_options.times + httpasm_server_times.%2]
    inc     ecx                             ; 0: no limit; 1: no rate
    cmp     ecx, 2
    sbb     ecx, ecx                        ; -1: it has no grace, else 0
    cmp     edx, 1
    sbb     edx, edx                        ; -1: none was given, else 0
    cmp     ecx, edx
    jne     .fail
%endmacro
    RATE_CHECKED body_rate, body_grace_ms
    RATE_CHECKED answer_rate, answer_grace_ms
    cmp     dword [r12 + httpasm_server_options.times + httpasm_server_times.reserved], 0
    jne     .fail
    ; (M4 step 11b) AF_XDP carries QUIC's datagrams alone: an interface without a QUIC configuration has nothing to
    ; carry, and copy mode's test flag without an interface asks for nothing - each a caller's mistake, refused.
    cmp     dword [r12 + httpasm_server_options.xdp_ifindex], 0
    je      .no_xdp
    cmp     qword [r12 + httpasm_server_options.quic], 0
    je      .fail
    ; The server's own addresses, every family it listens on (HTTPASM_SERVER_IPV4's rule) with its address set: the
    ; datapath's program takes the frames to those alone (xdp_program.asm), as the server's sockets bound to them
    ; would be given them. An unspecified one would take every datagram to the port - a forwarding host's traffic
    ; for others, answered from their addresses - so it is refused. Families named by the flags: each one's address;
    ; none named: the families are those with an address, so one set is enough (neither set listens on both
    ; unspecified addresses). (eax stays -EINVAL throughout: .fail answers it.)
    movzx   r8d, word [r12 + httpasm_server_options.flags]
    mov     ecx, [r12 + httpasm_server_options.address4]
    mov     rdx, [r12 + httpasm_server_options.address6]
    or      rdx, [r12 + httpasm_server_options.address6 + 8]   ; 0: address6 is ::
    test    r8d, HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6
    jnz     .xdp_families
    or      rdx, rcx
    jz      .fail                           ; neither address: both families on their unspecified addresses
    jmp     .xdp_checked
.xdp_families:
    test    r8d, HTTPASM_SERVER_IPV4
    jz      .xdp_six
    test    ecx, ecx
    jz      .fail                           ; IPv4 on 0.0.0.0
.xdp_six:
    test    r8d, HTTPASM_SERVER_IPV6
    jz      .xdp_checked
    test    rdx, rdx
    jz      .fail                           ; IPv6 on ::
    jmp     .xdp_checked
.no_xdp:
    test    word [r12 + httpasm_server_options.flags], HTTPASM_SERVER_XDP_COPY
    jnz     .fail
.xdp_checked:
    ; HTTPS: a configuration httpasm_tls13_server_config_init filled (it sizes a connection's
    ; memory; each connection's httpasm_tls13_server_init checks the rest against it again)
    mov     rcx, [r12 + httpasm_server_options.tls]
    test    rcx, rcx
    jz      .cleartext_options
    cmp     qword [rcx + httpasm_tls13_server_config.memory], 0
    je      .fail
    jmp     .options_checked
.cleartext_options:
    ; (Phase G) A choice of TLS configurations by address without TLS would never be asked: a
    ; program that meant to gate its clients by certificate would serve them all in the clear.
    ; Refused rather than ignored.
    cmp     qword [r12 + httpasm_server_options.tls_select], 0
    jne     .fail
    cmp     qword [r12 + httpasm_server_options.tls_judge], 0
    je      .options_checked
    cmp     qword [r12 + httpasm_server_options.quic], 0
    je      .fail                           ; (nor would who judges their certificates, unless QUIC brings some)
.options_checked:
    mov     edi, 1
    mov     esi, server_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .no_memory
    mov     rbx, rax
    mov     rax, [r12 + httpasm_server_options.handler]
    mov     [rbx + server.handler], rax
    mov     rax, [r12 + httpasm_server_options.context]
    mov     [rbx + server.context], rax
    mov     rax, [r12 + httpasm_server_options.event]
    mov     [rbx + server.event], rax
    mov     rax, [r12 + httpasm_server_options.max_body]
    mov     rcx, HA_DEFAULT_MAX_BODY
    test    rax, rax
    cmovz   rax, rcx
    mov     [rbx + server.max_body], rax
    mov     eax, [r12 + httpasm_server_options.idle_timeout_ms]
    mov     ecx, HA_DEFAULT_IDLE_MS
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.idle_ms], rax
    mov     eax, [r12 + httpasm_server_options.min_data_rate]
    mov     ecx, HA_DEFAULT_MIN_RATE
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.min_rate], eax
    ; How long a client is waited for, by what for (server.clock_ms): the times of the options (checked above), or the idle timeout in the place of a zero; and a tick more. Each is looked at when it is
    ; over (server.look_ms).
    mov     edx, [rbx + server.idle_ms]
%macro CLOCK_KEPT 1                         ; the clock, whose ms are in eax; clobbers esi. (Where a tick more is more than 32 bits hold, 49 days, it has no end; HTTPASM_NO_LIMIT has none as it is.)
    add     eax, HA_TICK_MS
    sbb     esi, esi
    or      eax, esi
    times -(HTTPASM_NO_LIMIT != 0xFFFFFFFF) db 0
    mov     [rbx + server.clock_ms + %1 * 4], eax
    mov     [rbx + server.look_ms + %1 * 4], eax
%endmacro
%macro TIME_KEPT 2                          ; the field, and the clock
    mov     eax, [r12 + httpasm_server_options.times + httpasm_server_times.%1]
    test    eax, eax
    cmovz   eax, edx
    CLOCK_KEPT %2
%endmacro
    TIME_KEPT handshake_ms, CK_HANDSHAKE
    TIME_KEPT keep_alive_ms, CK_IDLE
    TIME_KEPT head_ms, CK_HEAD
    mov     dword [rbx + server.clock_ms + CK_LINGER * 4], HA_LINGER_MS
    mov     dword [rbx + server.look_ms + CK_LINGER * 4], HA_LINGER_MS
    ; A content's and an answer's: the grace of their rate; the window that they are judged by where they have none; and no limit where there is none to the rate.
%macro RATE_KEPT 4                          ; the fields of the rate and of its grace, the clock, and the server's own field for the rate
    mov     ecx, [r12 + httpasm_server_options.times + httpasm_server_times.%1]
    mov     [rbx + server.%4], ecx
    mov     eax, [r12 + httpasm_server_options.times + httpasm_server_times.%2]
    test    eax, eax
    cmovz   eax, edx
    cmp     ecx, HTTPASM_NO_LIMIT
    cmove   eax, ecx
    CLOCK_KEPT %3
%endmacro
    RATE_KEPT body_rate, body_grace_ms, CK_BODY, body_rate
    RATE_KEPT answer_rate, answer_grace_ms, CK_ANSWER, answer_rate
    ; What a client takes of an answer nobody tells until our kernel is asked. Where a rate decides, that is done at the very next tick, and its time counts from there (ha_conn_expire).
    lea     eax, [rcx - 1]
    cmp     eax, HTTPASM_NO_LIMIT - 1
    jae     .no_rate                        ; (0 and HTTPASM_NO_LIMIT, which is the last of all numbers)
    mov     dword [rbx + server.look_ms + CK_ANSWER * 4], 1
.no_rate:
    ; Over QUIC nobody has to be asked: what a client takes it acknowledges, to us. And no clock there has to say when it is looked at, for a connection with a request is, each time that the
    ; shortest of them may have run out (.quic_look_ms).
    mov     eax, [rbx + server.clock_ms + CK_IDLE * 4]
    times -(CK_HEAD != CK_IDLE + 1 || CK_ANSWER != CK_IDLE + 3) db 0
    mov     ecx, CK_HEAD
.shortest:
    mov     edx, [rbx + server.clock_ms + rcx * 4]
    cmp     edx, eax
    cmovb   eax, edx
    inc     ecx
    cmp     ecx, CK_ANSWER
    jbe     .shortest
    mov     [rbx + server.quic_look_ms], eax
    mov     eax, [r12 + httpasm_server_options.address4]
    mov     [rbx + server.address4], eax
    mov     rcx, [r12 + httpasm_server_options.address6]
    mov     rdx, [r12 + httpasm_server_options.address6 + 8]
    mov     [rbx + server.address6], rcx
    mov     [rbx + server.address6 + 8], rdx
    or      rdx, rcx                        ; kept: 0 when address6 is ::, for the families below
    mov     eax, [r12 + httpasm_server_options.scope_id]
    mov     [rbx + server.scope_id], eax
    movzx   eax, word [r12 + httpasm_server_options.port]
    mov     [rbx + server.port], eax
    movzx   eax, word [r12 + httpasm_server_options.flags]
    mov     [rbx + server.flags], eax
    ; (M5's client, C0) No listener: no family listens, whatever the addresses (httpasm.h); each start
    ; then opens the workers' waits alone. The options' port is not read either: nothing binds it, so
    ; httpasm_server_port answers 0 rather than a port no socket holds.
    test    eax, HTTPASM_SERVER_NO_LISTEN
    jz      .families_rule
    mov     dword [rbx + server.port], 0
    xor     eax, eax
    jmp     .families_set
.families_rule:
    ; (M4 step 6a) The families that listen (httpasm.h, HTTPASM_SERVER_IPV4's rule): the flags when
    ; any is set; else each family whose address is set - so a server told an IPv4 loopback never
    ; listens on every IPv6 interface; else both on their unspecified addresses, IPv6 optional
    ; (optional6: worker_open leaves it out where the kernel has no IPv6 at all).
    and     eax, HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6
    jnz     .families_set
    cmp     dword [rbx + server.address4], 0
    je      .no_address4
    or      eax, HTTPASM_SERVER_IPV4
.no_address4:
    test    rdx, rdx                        ; address6's two halves ORed above: all zero?
    jz      .no_address6
    or      eax, HTTPASM_SERVER_IPV6
.no_address6:
    test    eax, eax
    jnz     .families_set
    mov     eax, HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6
    mov     dword [rbx + server.optional6], 1
.families_set:
    mov     [rbx + server.families], eax
    ; (M4 step 11b) AF_XDP's interface (checked above), and its descriptors marked closed until a start opens them
    ; (calloc's 0 is a descriptor: ha_xdp_stop would close it).
    mov     eax, [r12 + httpasm_server_options.xdp_ifindex]
    mov     [rbx + server.xdp_ifindex], eax
    mov     dword [rbx + server.xdp_map], -1
    mov     dword [rbx + server.xdp_prog], -1
    mov     dword [rbx + server.xdp_link], -1
    movdqu  xmm0, [r12 + httpasm_server_options.limits]
    movdqu  [rbx + server.limits], xmm0
    movdqu  xmm0, [r12 + httpasm_server_options.limits + 16]
    movdqu  [rbx + server.limits + 16], xmm0
    times -(httpasm_h1_limits_size != 32) db 0      ; (these two moves are all of it)
    ; HTTP/2's limits (checked above), the defaults in the place of zeros: whoever reads them while the server runs finds what holds.
    mov     eax, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.max_streams]
    mov     ecx, HA_H2_MAX_STREAMS
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.h2 + httpasm_h2_limits.max_streams], eax
    mov     eax, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.stream_window]
    mov     ecx, HA_H2_WINDOW
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.h2 + httpasm_h2_limits.stream_window], eax
    mov     eax, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.connection_window]
    mov     ecx, HA_H2_CONNECTION_WINDOW
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.h2 + httpasm_h2_limits.connection_window], eax
    mov     eax, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.max_frame]
    mov     ecx, HA_H2_FRAME
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.h2 + httpasm_h2_limits.max_frame], eax
    mov     eax, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.flags]
    mov     [rbx + server.h2 + httpasm_h2_limits.flags], eax
    mov     eax, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.ping_delay_ms]
    mov     [rbx + server.h2 + httpasm_h2_limits.ping_delay_ms], eax        ; (0: no PINGs)
    mov     eax, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.ping_timeout_ms]
    mov     ecx, HA_DEFAULT_PING_MS
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.h2 + httpasm_h2_limits.ping_timeout_ms], eax
    mov     edi, [r12 + httpasm_server_options.h2 + httpasm_h2_limits.table]
    mov     eax, HA_H2_TABLE
    test    edi, edi
    cmovz   edi, eax
    xor     ecx, ecx
    cmp     edi, HTTPASM_H2_NO_TABLE
    cmove   edi, ecx                        ; (none: from here on that is 0)
    mov     [rbx + server.h2 + httpasm_h2_limits.table], edi
    ; The server's own answers use as much, and no more than every client has room for from the beginning (the encoder has memory for no more either, and would stop there by itself:
    ; httpasm_hpack_encoder_limit); or nothing (HTTPASM_H2_PLAIN_FIELDS).
    mov     edx, edi
    cmp     edx, eax
    cmova   edx, eax
    test    dword [rbx + server.h2 + httpasm_h2_limits.flags], HTTPASM_H2_PLAIN_FIELDS
    cmovnz  edx, ecx
    mov     [rbx + server.h2_own_table], edx
    ; The memory of a connection's state follows from the table (struc h2 and behind it, driver.inc). One below HTTP/2's own takes that one's all the same, for a client fills
    ; it until it has seen our SETTINGS (ha_h2_start).
    cmp     edi, eax
    cmovb   edi, eax
    call    httpasm_hpack_size
    add     eax, 63
    and     eax, -64
    mov     [rbx + server.h2_decoder_octets], eax
    add     eax, h2_size + 64 + HA_H2_TABLE_OCTETS
    mov     [rbx + server.h2_state_octets], eax
    ; The number behind the index of more streams than a client may have by default (H2_PLACE, h2.asm); without that there is never an index.
    cmp     dword [rbx + server.h2 + httpasm_h2_limits.max_streams], HA_H2_MAX_STREAMS
    jbe     .h2_ready
    lea     rdi, [rbx + server.h2_ids]
    mov     esi, 8
    call    httpasm_random
    test    eax, eax
    jnz     .no_number
    or      qword [rbx + server.h2_ids], 1  ; odd: a product with an even one forgets something of the id
.h2_ready:
    mov     rax, [r12 + httpasm_server_options.tls]
    mov     [rbx + server.tls], rax         ; kept by pointer: it outlives the server (httpasm.h)
    ; The delivery (checked above: exactly one way given), and a full ring's answer.
    xor     ecx, ecx                        ; HA_DELIVER_HANDLER
    mov     eax, [r12 + httpasm_server_options.ring_slots]
    test    eax, eax
    setnz   cl                              ; HA_DELIVER_RING (1) when the ring has slots
    mov     [rbx + server.delivery], ecx
    mov     [rbx + server.ring_slots], eax
    movzx   eax, word [r12 + httpasm_server_options.refusal_status]
    mov     ecx, 503
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.refusal_status], eax
    movzx   eax, word [r12 + httpasm_server_options.refusal_retry_after]
    mov     [rbx + server.refusal_retry], eax
    mov     rax, [r12 + httpasm_server_options.tls_select]
    mov     [rbx + server.tls_select], rax  ; (phase G) asked per accepted connection (ha_tls_open)
    mov     rax, [r12 + httpasm_server_options.tls_select_context]
    mov     [rbx + server.tls_select_context], rax
    movdqu  xmm0, [r12 + httpasm_server_options.tls_judge]
    movdqu  [rbx + server.tls_judge], xmm0  ; (and its context: tls.asm's tls_ask)
    movdqu  xmm0, [r12 + httpasm_server_options.connection_end]
    movdqu  [rbx + server.connection_end], xmm0     ; (and its own: ha_conn_free)
    movdqu  xmm0, [r12 + httpasm_server_options.connection_refused]
    movdqu  [rbx + server.connection_refused], xmm0 ; (and its own: accept_all, and quic_driver.asm's qd_start_connection)
    mov     eax, [r12 + httpasm_server_options.max_connections]
    mov     [rbx + server.max_connections], eax
    mov     ecx, HA_LINGERERS
    cmp     eax, ecx
    cmovb   eax, ecx
    mov     [rbx + server.max_lingering], eax   ; (without a limit nobody is counted, and nobody asks for this one)
    mov     eax, [r12 + httpasm_server_options.backlog]
    mov     ecx, HA_LISTEN_BACKLOG
    test    eax, eax
    cmovz   eax, ecx
    mov     [rbx + server.backlog], eax     ; (however large: the kernel cuts it to net.core.somaxconn)
    mov     eax, [r12 + httpasm_server_options.workers]
    test    eax, eax
    jnz     .count_set
    call    cpu_count
.count_set:
    mov     [rbx + server.worker_count], eax
    ; (M4 step 6b) The workers' array 64-aligned - each worker a whole number of cache lines from
    ; there (driver.inc's struc worker says why: no qword of any worker 4 off, no atomic splitting a
    ; line) - and zeroed, as the calloc it replaces left it: every field's default is 0.
    sub     rsp, 16                         ; posix_memalign's answer, and the octets (rsp stays aligned)
    mov     ecx, eax
    imul    rdx, rcx, worker_size           ; (a 32-bit count times the size: no overflow in 64 bits)
    mov     [rsp + 8], rdx
    mov     rdi, rsp
    mov     esi, 64
    call    posix_memalign wrt ..plt
    mov     rdi, [rsp]                      ; the array (unset when it failed: not used then)
    mov     rcx, [rsp + 8]
    add     rsp, 16
    test    eax, eax
    jnz     .no_memory_free                 ; ENOMEM (the alignment, a power of two, is valid)
    mov     rdx, rdi
    xor     eax, eax
    rep     stosb
    mov     rax, rdx
    mov     [rbx + server.workers], rax
    mov     ecx, [rbx + server.worker_count]
    ; What a buffer has past its class' size (buffers.asm): the records of as many fields as a head may have
    mov     edx, [rbx + server.limits + httpasm_h1_limits.max_fields]
    shl     rdx, 5                          ; (0, the default's, is covered by HA_BUFFER_EXTRA)
    mov     esi, HA_BUFFER_EXTRA
    cmp     rdx, rsi
    cmovb   rdx, rsi
.worker:
    mov     [rax + worker.server], rbx
    mov     [rax + worker.buffer_extra], rdx
    mov     dword [rax + worker.epfd], -1
    mov     dword [rax + worker.listen_fd], -1
    mov     dword [rax + worker.listen6_fd], -1
    mov     dword [rax + worker.wake_fd], -1
    ; A second no realtime clock reads, so the worker's first refresh_clock formats the Date
    ; whatever the clock says. calloc's 0 here matched a clock at 1970-01-01T00:00:00Z (a
    ; machine without an RTC, just booted): that second's responses carried .date's 29 zero
    ; octets as their Date (tests/native/dates.c, 2026-11-26).
    mov     qword [rax + worker.date_second], -1
    ; (M5's client, C0) No thread takes this worker's posts before a start opens its stack
    ; (httpasm_upstream_post refuses a closed one): a post that raced past the not-started check
    ; finds it closed rather than waiting on a stack nothing would ever take.
    mov     qword [rax + worker.up_posted], HA_POSTS_CLOSED
    add     rax, worker_size
    dec     ecx
    jnz     .worker
    ; (M4 step 6b) QUIC, when the options carry a configuration: checked (a server's, its IDs the
    ; steering's 8 octets, a trial init accepting it) and each worker's QUIC state made - its
    ; receive and send areas, its ID table and timer heap (quic_driver.asm). Here, while r12 still
    ; holds the options. A refusal frees what was made (free_server's ha_qd_free; no eventfd yet).
    ; The options' port is kept too: 0 (any) lets a start try another (httpasm_server_start).
    movzx   eax, word [r12 + httpasm_server_options.port]
    mov     [rbx + server.port_asked], eax
    mov     rdi, rbx
    mov     rsi, r12
    call    ha_qd_create
    test    eax, eax
    jnz     .quic_failed
    ; Each worker's eventfd, for the server's whole life (this file's header says why).
    xor     r12d, r12d                      ; the options are copied: r12 counts workers now
.eventfd:
    cmp     r12d, [rbx + server.worker_count]
    jae     .created
    xor     edi, edi
    mov     esi, EFD_NONBLOCK | EFD_CLOEXEC
    mov     eax, SYS_eventfd2
    syscall
    test    eax, eax
    js      .eventfd_failed
    imul    rcx, r12, worker_size
    add     rcx, [rbx + server.workers]
    mov     [rcx + worker.wake_fd], eax
    inc     r12d
    jmp     .eventfd
.eventfd_failed:
.quic_failed:
    ; (-errno either way: an eventfd refused, or QUIC's -EINVAL / -ENOMEM - kept across the cleanup;
    ; the workers' eventfds are -1 until made, so free_server closes only those that were.)
    mov     r12d, eax
    mov     rdi, rbx
    call    free_server                     ; closes the eventfds made so far, frees the rest
    mov     eax, r12d
    jmp     .fail
.created:
    ; Ring delivery: each worker's list of the turn's requests (HA_BATCH_MAX pointers,
    ; ha_collect), and its ring - three cache lines of positions and flags, then the slots -
    ; 64-octet aligned, so that no other memory shares its lines.
    cmp     dword [rbx + server.delivery], HA_DELIVER_HANDLER
    je      .made
    xor     r12d, r12d                      ; the worker
.lists:
    cmp     r12d, [rbx + server.worker_count]
    jae     .made
    mov     edi, HA_BATCH_MAX
    mov     esi, 8
    call    calloc wrt ..plt
    test    rax, rax
    jz      .lists_failed
    imul    rcx, r12, worker_size
    add     rcx, [rbx + server.workers]
    mov     [rcx + worker.batch], rax
    sub     rsp, 16                         ; posix_memalign's answer (16: rsp stays aligned)
    mov     rdi, rsp
    mov     esi, 64
    mov     edx, [rbx + server.ring_slots]
    lea     rdx, [ring_size + rdx*8]
    call    posix_memalign wrt ..plt
    mov     rcx, [rsp]                      ; the ring (unset when it failed: not used then)
    add     rsp, 16
    test    eax, eax
    jnz     .lists_failed                   ; ENOMEM: the alignment, a power of two, is valid
    ; Empty and open; the slots need no clearing (a slot is read only after its publish).
    xor     eax, eax
    mov     [rcx + ring.head], rax
    mov     [rcx + ring.tail], rax
    mov     [rcx + ring.sleeping], eax
    mov     [rcx + ring.signal], eax
    mov     [rcx + ring.closed], eax
    mov     eax, [rbx + server.ring_slots]
    dec     eax
    mov     [rcx + ring.mask], rax
    imul    rdx, r12, worker_size
    add     rdx, [rbx + server.workers]
    mov     [rdx + worker.ring], rcx
    inc     r12d
    jmp     .lists
.lists_failed:
    mov     rdi, rbx
    call    free_server                     ; frees the lists and rings made so far, and the rest
    mov     eax, -ENOMEM
    jmp     .fail
.made:
    mov     rax, rbx
    jmp     .out
.no_number:
    mov     r12d, eax                       ; (the options are read no more)
    mov     rdi, rbx
    call    free wrt ..plt                  ; nothing else was made
    mov     eax, r12d
    jmp     .fail
.no_memory_free:
    mov     rdi, rbx
    call    free wrt ..plt
.no_memory:
    mov     eax, -ENOMEM
.fail:
    test    r13, r13
    jz      .null
    mov     [r13], eax
.null:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; worker_open: a worker's epoll instance or, when the options ask for it (HTTPASM_SERVER_URING)
; and the kernel gives one, its io_uring ring (uring.asm); and its listening sockets - (M4 step
; 6a) one per family in server.listening, which httpasm_server_start set from server.families -,
; bound and listening (open_listener); (M4 step 6b) with QUIC, a UDP socket per such family too
; (ha_udp_open, into the worker's quicw), or alone (HTTPASM_SERVER_HTTP3_ONLY). Under epoll the listeners, the UDP sockets and the
; worker's eventfd (made by httpasm_server_create) join the epoll instance here; under io_uring
; worker_main arms a poll for each instead.
;   In: rdi = worker. Out: eax = 0, or -errno (what is already open stays for close_worker).
;   The first worker of a server with port 0 learns the port the kernel chose from its first
;   listener (HTTP/3 alone: from ha_udp_open), and every later listener binds that one. IPv6 left to the server's choice (the
;   default rule: server.optional6) on a kernel without IPv6: the first worker's socket(AF_INET6)
;   answers EAFNOSUPPORT, and IPv6 leaves server.listening for this start, so the other workers
;   open IPv4 alone. The worker's run state starts over (a server may be started again).
; -----------------------------------------------------------------------------
align 16
worker_open:
    push    rbx
    push    r12
    sub     rsp, 24                         ; (two pushes and 24: rsp aligned for the calls)
    mov     rbx, rdi
    mov     r12, [rbx + worker.server]
    mov     dword [rbx + worker.stopping], 0
    mov     qword [rbx + worker.stop_deadline], 0
    mov     qword [rbx + worker.accept_resume], 0   ; a new listener is watched from the start
    mov     dword [rbx + worker.listen_armed], 0    ; (6a) a new ring holds no poll yet
    ; Ring delivery: a ring a stop closed opens again (its taker of this run waits instead of
    ; hearing -ECANCELED). What the last run's taker left in it stays, to be taken.
    mov     rax, [rbx + worker.ring]
    test    rax, rax
    jz      .ring_open
    mov     dword [rax + ring.closed], 0
.ring_open:
    ; io_uring only when the options ask for it; a kernel without it (or a seccomp profile
    ; refusing it, or a user past RLIMIT_MEMLOCK where the kernel charges rings to it) leaves
    ; the worker on epoll,
    ; which needs no setting at all.
    test    dword [r12 + server.flags], HTTPASM_SERVER_URING
    jz      .epoll
    mov     rdi, rbx
    call    ha_uring_open
    test    eax, eax
    jnz     .epoll                          ; -errno: epoll serves instead
    mov     dword [rbx + worker.epfd], -1   ; no epoll instance (close_worker skips it)
    jmp     .socket
.epoll:
    mov     edi, EPOLL_CLOEXEC
    mov     eax, SYS_epoll_create1
    syscall
    test    eax, eax
    js      .out
    mov     [rbx + worker.epfd], eax
.socket:
    ; The listeners, IPv4's first (its port, when the kernel chooses, is every later listener's),
    ; each joining the wait under its tag (watch_fd: epoll now, io_uring when worker_main starts).
    test    dword [r12 + server.flags], HTTPASM_SERVER_HTTP3_ONLY
    jnz     .udp                            ; none: the workers' listeners stay -1, as in a server that never listens
    test    dword [r12 + server.listening], HTTPASM_SERVER_IPV4
    jz      .ipv6
    mov     rdi, rbx
    mov     esi, AF_INET
    call    open_listener
    test    eax, eax
    js      .out                            ; nothing left open: open_listener closed its socket
    mov     [rbx + worker.listen_fd], eax
    mov     edx, eax
    mov     ecx, HA_TAG_LISTENER
    call    watch_fd
    test    eax, eax
    js      .out
.ipv6:
    test    dword [r12 + server.listening], HTTPASM_SERVER_IPV6
    jz      .udp
    mov     rdi, rbx
    mov     esi, AF_INET6
    call    open_listener
    test    eax, eax
    jns     .ipv6_open
    ; A kernel without IPv6 (built without it, or booted with ipv6.disable=1) refuses the socket
    ; itself. Where the server was left to choose (neither flag nor address: server.optional6) it
    ; serves IPv4 alone, and says so (httpasm_server_listening); where IPv6 was asked for, the
    ; start fails - the caller named a family the machine cannot serve.
    cmp     eax, -EAFNOSUPPORT
    jne     .out
    cmp     dword [r12 + server.optional6], 0
    je      .out
    and     dword [r12 + server.listening], ~HTTPASM_SERVER_IPV6
    jmp     .udp
.ipv6_open:
    mov     [rbx + worker.listen6_fd], eax
    mov     edx, eax
    mov     ecx, HA_TAG_LISTENER6
    call    watch_fd
    test    eax, eax
    js      .out
.udp:
    ; (M4 step 6b) QUIC: a UDP socket per family the TCP listeners opened, on their port (known by
    ; now: this start's first TCP listener bound it; HTTP/3 alone: ha_udp_open chooses it), each joining the wait under its tag as a
    ; listener does (udp.asm). Every worker binds its own in worker order, which is the order of
    ; the family's SO_REUSEPORT group - the steering program names a worker by that index
    ; (httpasm_server_start attaches it once all are bound). A port whose UDP side is taken fails
    ; with EADDRINUSE: the start's to retry when the port was the kernel's choice.
    cmp     qword [rbx + worker.quic], 0
    je      .wake
    test    dword [r12 + server.listening], HTTPASM_SERVER_IPV4
    jz      .udp6
    mov     rdi, rbx
    mov     esi, AF_INET
    call    ha_udp_open
    test    eax, eax
    js      .out                            ; nothing left open: ha_udp_open closed its socket
    mov     rcx, [rbx + worker.quic]
    mov     [rcx + quicw.udp4], eax
    mov     edx, eax
    mov     ecx, HA_TAG_UDP4
    call    watch_fd
    test    eax, eax
    js      .out
.udp6:
    test    dword [r12 + server.listening], HTTPASM_SERVER_IPV6
    jz      .wake
    mov     rdi, rbx
    mov     esi, AF_INET6
    call    ha_udp_open
    test    eax, eax
    jns     .udp6_open
    ; HTTP/3 alone asks the kernel for IPv6 here first: the rule is the listeners' (.ipv6). Beside a listener that has IPv6
    ; already nothing is left out, for the server would say that it serves a family over one of its two sides.
    cmp     eax, -EAFNOSUPPORT
    jne     .out
    cmp     dword [r12 + server.optional6], 0
    je      .out
    test    dword [r12 + server.flags], HTTPASM_SERVER_HTTP3_ONLY
    jz      .out
    and     dword [r12 + server.listening], ~HTTPASM_SERVER_IPV6
    jmp     .wake
.udp6_open:
    mov     rcx, [rbx + worker.quic]
    mov     [rcx + quicw.udp6], eax
    mov     edx, eax
    mov     ecx, HA_TAG_UDP6
    call    watch_fd
    test    eax, eax
    js      .out
.wake:
    mov     edx, [rbx + worker.wake_fd]
    mov     ecx, HA_TAG_WAKE
    call    watch_fd
.out:
    add     rsp, 24
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; xdp_watch: (M4 step 11b) each worker's AF_XDP socket joins its epoll instance under HA_TAG_XSK (watch_fd: nothing
; for a worker on io_uring, whose loop arms a poll for it as it does for the UDP sockets). Called by the start after
; ha_xdp_start, before any worker runs.
;   In: rdi = server. Out: eax = 0, or watch_fd's -errno (ENOMEM, ENOSPC). Keeps rbx, rbp, r12-r15. Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
align 16
xdp_watch:
    push    rbx
    push    r12
    push    r13                             ; three pushes: rsp aligned for the calls
    mov     r12, rdi
    xor     r13d, r13d
.worker:
    cmp     r13d, [r12 + server.worker_count]
    jae     .done
    imul    rbx, r13, worker_size
    add     rbx, [r12 + server.workers]
    mov     rax, [rbx + worker.quic]
    mov     rax, [rax + quicw.xsk]
    test    rax, rax
    jz      .next                           ; a worker past the NIC's queues: no socket
    mov     edx, [rax + xsk.fd]
    mov     ecx, HA_TAG_XSK
    call    watch_fd
    test    eax, eax
    js      .out
.next:
    inc     r13d
    jmp     .worker
.done:
    xor     eax, eax
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; watch_fd: under epoll, a descriptor that is no connection's - a listener, the eventfd - joins the
; worker's epoll instance for EPOLLIN, its tag as the event's data; under io_uring nothing happens
; here: worker_main arms a poll under the same tag when its loop starts.
;   In: rbx = worker, edx = the descriptor, ecx = its tag (HA_TAG_*, below 16). Out: eax = 0, or
;   -errno (ENOMEM, ENOSPC: the user's max_user_watches). Clobbers rax, rcx, rdx, rsi, rdi, r10,
;   r11.
; -----------------------------------------------------------------------------
align 16
watch_fd:
    xor     eax, eax
    cmp     dword [rbx + worker.uring], 0
    jne     .out
    sub     rsp, 24                         ; an epoll_event (packed: 12 octets)
    mov     dword [rsp], EPOLLIN
    mov     [rsp + 4], rcx                  ; the tag (ecx's write cleared the upper half)
    mov     edi, [rbx + worker.epfd]
    mov     esi, EPOLL_CTL_ADD
    mov     r10, rsp
    mov     eax, SYS_epoll_ctl
    syscall
    add     rsp, 24
.out:
    ret

; -----------------------------------------------------------------------------
; open_listener: one of a worker's listening sockets - (M4 step 6a) AF_INET on the server's
; address4, or AF_INET6 on its address6 and scope_id with IPV6_V6ONLY (IPv4 never reaches it as a
; mapped address: IPv4 has its own socket in its own SO_REUSEPORT group, and a dual-stack socket
; would take IPv4's connections outside that group) - with SO_REUSEADDR and SO_REUSEPORT, bound to
; the server's port and listening. While that port is 0 (a start's first listener, the options
; asking for any free port), the port the kernel chose becomes the server's: every later listener
; binds it, IPv6's included (TCP's ports are one space for both families, so the kernel's choice for
; one is free for the other).
;   In: rdi = worker, esi = the family. Out: eax = the descriptor, or -errno - EAFNOSUPPORT from the
;   socket itself for IPv6 on a kernel without it (worker_open's choice), EADDRINUSE, EADDRNOTAVAIL
;   from the bind; the socket is closed then, shut first in case it listened already
;   (close_worker's reason: a fork's copy). Clobbers the caller-saved registers; keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
LS_ADDRESS  equ 0       ; sockaddr_in (16) or sockaddr_in6 (28)
LS_VALUE    equ 32      ; an int option value, then getsockname's socklen_t
LS_FD       equ 36      ; the socket
LS_ERROR    equ 40      ; -errno, kept across the cleanup
LS_FAMILY   equ 44
LS_FRAME    equ 56      ; two pushes and 56: rsp aligned

align 16
open_listener:
    push    rbx
    push    r12
    sub     rsp, LS_FRAME
    mov     rbx, rdi
    mov     r12, [rbx + worker.server]
    mov     [rsp + LS_FAMILY], esi
    mov     edi, esi
    mov     esi, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC
    xor     edx, edx
    mov     eax, SYS_socket
    syscall
    test    eax, eax
    js      .out                            ; no socket: nothing to close
    mov     [rsp + LS_FD], eax
    mov     dword [rsp + LS_VALUE], 1       ; on, for the three options below
    mov     edi, eax
    mov     esi, SOL_SOCKET
    mov     edx, SO_REUSEADDR
    lea     r10, [rsp + LS_VALUE]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .failed
    mov     edi, [rsp + LS_FD]
    mov     esi, SOL_SOCKET
    mov     edx, SO_REUSEPORT
    lea     r10, [rsp + LS_VALUE]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .failed
    ; The address: either family's starts with the family and the port in network order.
    mov     eax, [r12 + server.port]
    xchg    al, ah
    cmp     dword [rsp + LS_FAMILY], AF_INET6
    je      .ipv6
    mov     word [rsp + LS_ADDRESS], AF_INET
    mov     [rsp + LS_ADDRESS + 2], ax
    mov     eax, [r12 + server.address4]    ; already network order
    mov     [rsp + LS_ADDRESS + 4], eax
    mov     qword [rsp + LS_ADDRESS + 8], 0
    mov     edx, 16
    jmp     .bind
.ipv6:
    mov     word [rsp + LS_ADDRESS], AF_INET6
    mov     [rsp + LS_ADDRESS + 2], ax
    mov     dword [rsp + LS_ADDRESS + 4], 0 ; the flow information: none
    mov     rax, [r12 + server.address6]
    mov     [rsp + LS_ADDRESS + 8], rax
    mov     rax, [r12 + server.address6 + 8]
    mov     [rsp + LS_ADDRESS + 16], rax
    mov     eax, [r12 + server.scope_id]
    mov     [rsp + LS_ADDRESS + 24], eax
    mov     edi, [rsp + LS_FD]
    mov     esi, IPPROTO_IPV6
    mov     edx, IPV6_V6ONLY
    lea     r10, [rsp + LS_VALUE]           ; (still 1)
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    test    eax, eax
    js      .failed
    mov     edx, SOCKADDR_IN6_SIZE
.bind:
    mov     edi, [rsp + LS_FD]
    lea     rsi, [rsp + LS_ADDRESS]
    mov     eax, SYS_bind
    syscall
    test    eax, eax
    js      .failed
    mov     edi, [rsp + LS_FD]
    mov     esi, [r12 + server.backlog]
    mov     eax, SYS_listen
    syscall
    test    eax, eax
    js      .failed
    cmp     dword [r12 + server.port], 0
    jne     .opened
    mov     dword [rsp + LS_VALUE], SOCKADDR_IN6_SIZE   ; room for either family's address
    mov     edi, [rsp + LS_FD]
    lea     rsi, [rsp + LS_ADDRESS]
    lea     rdx, [rsp + LS_VALUE]
    mov     eax, SYS_getsockname
    syscall
    test    eax, eax
    js      .failed
    movzx   eax, word [rsp + LS_ADDRESS + 2]    ; the port: at 2 in either family's address
    xchg    al, ah
    mov     [r12 + server.port], eax
.opened:
    mov     eax, [rsp + LS_FD]
.out:
    add     rsp, LS_FRAME
    pop     r12
    pop     rbx
    ret
.failed:
    mov     [rsp + LS_ERROR], eax
    mov     edi, [rsp + LS_FD]              ; (a socket not listening yet answers ENOTCONN: nothing)
    mov     esi, SHUT_RD
    mov     eax, SYS_shutdown
    syscall
    mov     edi, [rsp + LS_FD]
    mov     eax, SYS_close
    syscall
    mov     eax, [rsp + LS_ERROR]
    jmp     .out

; -----------------------------------------------------------------------------
; close_worker: closes the descriptors a worker opened to run (its listeners - (M4 step 6a) one per
; family -, its epoll instance or its ring, and (M4 step 6b) its UDP sockets, detached from their
; group first). The eventfd stays: it is the server's, until free_server.
;   In: rdi = worker. Clobbers rax, rcx, rdx, rsi, rdi, r8, r10, r11.
; -----------------------------------------------------------------------------
align 16
close_worker:
    push    rbx
    mov     rbx, rdi
    call    ha_uring_close                  ; nothing when the worker ran on epoll (rsp aligned)
%macro CLOSE_FD 1
    mov     edi, [rbx + %1]
    test    edi, edi
    js      %%skip
    mov     eax, SYS_close
    syscall
    mov     dword [rbx + %1], -1
%%skip:
%endmacro
    ; A listener still open here belongs to a start that failed (a stop's begin_stop closed its
    ; own): it may be listening already, and a fork meanwhile would keep it listening for the
    ; port's connections, nobody accepting them - so it stops listening first, as begin_stop's
    ; does. Its registration needs no removal: the epoll instance or the ring goes with the
    ; worker, and no worker waits on it. (A socket not listening yet answers ENOTCONN: nothing.)
%macro SHUT_LISTENER 1
    mov     edi, [rbx + %1]
    test    edi, edi
    js      %%none
    mov     esi, SHUT_RD
    mov     eax, SYS_shutdown
    syscall
%%none:
%endmacro
    SHUT_LISTENER worker.listen_fd
    SHUT_LISTENER worker.listen6_fd
    CLOSE_FD worker.listen_fd
    CLOSE_FD worker.listen6_fd
    CLOSE_FD worker.epfd
    ; (M4 step 6b) The UDP sockets, which a stop leaves open until the worker exits (its QUIC
    ; connections' closes leave on them). A fork's copy of one would otherwise keep it in the
    ; port's SO_REUSEPORT group after the close: a share of the port's datagrams - new clients'
    ; Initials by the kernel's hash, and whatever the steering program sends to its index - would
    ; queue on it unread, and the next start's sockets, joining that same group, would no longer
    ; sit at their workers' indices. shutdown() does not help a UDP socket (it stays hashed), but a
    ; rehash detaches it from its group: binding it to an interface index no interface has
    ; (SO_BINDTOIFINDEX, Linux 5.0; unprivileged on a socket bound to none since 5.7) rehashes it,
    ; out of the group, and from then on it matches no datagram at all. The answer is not looked at
    ; (an older kernel refuses: the close alone, as before); the close follows either way.
    mov     rax, [rbx + worker.quic]
    test    rax, rax
    jz      .tcp_alone
    mov     edi, [rax + quicw.udp4]
    call    detach_udp
    mov     rax, [rbx + worker.quic]
    mov     edi, [rax + quicw.udp6]
    call    detach_udp
    mov     rax, [rbx + worker.quic]
    mov     dword [rax + quicw.udp4], -1
    mov     dword [rax + quicw.udp6], -1
.tcp_alone:
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; detach_udp: (M4 step 6b) one of a worker's UDP sockets leaves its SO_REUSEPORT group and matches no
; datagram (bound to HA_UNBOUND_IFINDEX: close_worker says why), then is closed. -1 (never opened)
; does nothing.
;   In: edi = the socket. Clobbers rax, rcx, rdx, rsi, rdi, r8, r10, r11.
; -----------------------------------------------------------------------------
align 16
detach_udp:
    test    edi, edi
    js      .out
    sub     rsp, 24                         ; the option's value (an int), and the socket kept
    mov     dword [rsp], HA_UNBOUND_IFINDEX
    mov     [rsp + 4], edi
    mov     esi, SOL_SOCKET
    mov     edx, SO_BINDTOIFINDEX
    mov     r10, rsp
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
    mov     edi, [rsp + 4]
    mov     eax, SYS_close
    syscall
    add     rsp, 24
.out:
    ret

; -----------------------------------------------------------------------------
; free_server: closes every worker's eventfd and frees the workers (the buffers they kept, their HTTP/2 scratch, ring
; delivery's lists and rings, and (M4 step 6b) their QUIC state) and the server. The server must
; not run, no completion may wait on a queue (drain_queues), and no thread may be in
; httpasm_ring_take.
;   In: rdi = server (its workers array may be NULL). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
free_server:
    push    rbx
    push    r12
    push    r13                             ; three pushes: rsp aligned for the calls below
    mov     rbx, rdi
    mov     r12, [rbx + server.workers]
    test    r12, r12
    jz      .server
    xor     r13d, r13d
.worker:
    cmp     r13d, [rbx + server.worker_count]
    jae     .workers
    imul    rcx, r13, worker_size
    mov     edi, [r12 + rcx + worker.wake_fd]
    test    edi, edi
    js      .scratch                        ; never made (a failed create)
    mov     eax, SYS_close
    syscall
.scratch:
    ; The worker's HTTP/2 scratch, if it ever served HTTP/2 (free(NULL) is a no-op).
    imul    rcx, r13, worker_size
    mov     rdi, [r12 + rcx + worker.h2_fields]
    call    free wrt ..plt
    imul    rcx, r13, worker_size
    mov     rdi, [r12 + rcx + worker.h2_space]
    call    free wrt ..plt
    imul    rcx, r13, worker_size
    mov     rdi, [r12 + rcx + worker.h2_out]
    call    free wrt ..plt
    ; The events that nobody took (flows_forget), then ring delivery's list and ring (0 under handler delivery, or not made yet).
    imul    rdi, r13, worker_size
    add     rdi, r12
    call    flows_forget
    imul    rcx, r13, worker_size
    mov     rdi, [r12 + rcx + worker.batch]
    call    free wrt ..plt
    imul    rcx, r13, worker_size
    mov     rdi, [r12 + rcx + worker.ring]
    call    free wrt ..plt
    ; (M4 step 6b) Its QUIC state - areas, ID table, heap, datagrams still handed to it - when it
    ; has one (ha_qd_free does nothing for a worker without).
    imul    rdi, r13, worker_size
    add     rdi, r12
    call    ha_qd_free
    ; The buffers that zombies gave back after the worker's end (drain_queues); it gave up its own as it ended.
    imul    rdi, r13, worker_size
    add     rdi, r12
    call    ha_buffers_free
.next:
    inc     r13d
    jmp     .worker
.workers:
    mov     rdi, r12
    call    free wrt ..plt
.server:
    mov     rdi, rbx
    call    free wrt ..plt
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; drain_queues: frees the responses that wait on the workers' queues after the workers
; stopped (deferred exchanges answered after a stop), and the zombie connections they were for
; (every deferred connection a stopping worker closed is a zombie; nothing else references it) -
; (M4 step 6b) a QUIC exchange's through hq.asm (ha_hq_drop), its connection being QUIC's.
; A TCP zombie is freed once its last owed answer is taken, as handle_completions releases it:
; conn.deferred counts one per answer owed - an HTTP/2 connection one per deferred stream -, and
; an HTTP/2 stream's answer frees its stream, detached when the connection closed
; (ha_h2_completion drops the answer). Until 2026-12-07 the first answer freed the zombie: the
; next one read the freed connection and freed it again, and the detached streams were lost
; (ServerTests.FreesAnHttp2ZombieOnceAfterItsLastAnswerAtDestroy, under run-linux.sh's checked
; allocator: the plain one let the double free pass). (M4 step 8) Taken in posting order, as
; handle_completions takes them: a promise (EK_H2_PROMISE; 8b EK_H3_PROMISE) must come before its
; promised exchange's answer, posted after it - newest first, the answer would find its stream
; neither counted nor detached, and be written to a zombie whose HTTP/2 state is gone (HTTP/3's
; would count a zombie's owed answers down past its last and free it early).
;   What was lent to these answers is over, and their programs hear of it here, on this thread: each worker's when its answers are gone.
;   (2027-01-02) A part of an answer that is not its last goes nowhere (ha_part_dropped); the last one is its exchange's answer here as a whole one is, and what the exchange had beside (exchange.flow) goes with that.
;   In: rdi = server (stopped). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
drain_queues:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; five pushes + 16: aligned for the calls below
    mov     rbx, rdi
    mov     r12, [rbx + server.workers]
    xor     r13d, r13d
.worker:
    cmp     r13d, [rbx + server.worker_count]
    jae     .out
    imul    rcx, r13, worker_size
    xor     eax, eax
    xchg    rax, [r12 + rcx + worker.queue] ; atomic: a late answer may still be pushing
    ; The stack is newest first: reversed into posting order (handle_completions' loop).
    xor     r14d, r14d
.reverse:
    test    rax, rax
    jz      .completion
    mov     rcx, [rax + completion.next]
    mov     [rax + completion.next], r14
    mov     r14, rax
    mov     rax, rcx
    jmp     .reverse
.completion:
    test    r14, r14
    jz      .next_worker
    mov     r15, r14
    mov     r14, [r15 + completion.next]
    mov     eax, [r15 + completion.lent]    ; (asked now: with its connection or its stream goes the room it may lie in)
    mov     [rsp + 8], eax
    ; (M4 step 6b) A QUIC exchange's answer: its .conn is a QUIC connection, not a TCP one - hq.asm
    ; frees its stream, and the connection when this was a zombie's last owed answer; (M4 step 7c)
    ; HTTP/3's through h3.asm alike.
    cmp     dword [r15 + completion.kind], EK_QUIC
    je      .hq
    cmp     dword [r15 + completion.kind], EK_H2_PROMISE
    je      .promise
    cmp     dword [r15 + completion.kind], EK_H3_PROMISE
    je      .h3_promise
    cmp     dword [r15 + completion.kind], EK_TLS
    je      .judged
    cmp     dword [r15 + completion.kind], EK_TLS_QUIC
    je      .judged_quic
    cmp     dword [r15 + completion.kind], EK_H3
    jne     .tcp
    mov     eax, [r15 + completion.part]
    test    eax, eax
    jz      .h3_answered
    test    eax, HTTPASM_PART_END
    jz      .part
.h3_answered:
    mov     rdi, r15
    call    ha_h3_drop
    jmp     .free_completion
.judged:
    ; What the program said of a client's certificate behind the stop: the client is gone, and what the program keeps with the connection goes
    ; back to it with the zombie.
    mov     rdi, [r15 + completion.conn]
    mov     rax, [r15 + tlsq.kept]
    mov     [rdi + conn.kept], rax
    dec     dword [rdi + conn.deferred]
    jmp     .owed
.judged_quic:
    mov     rdi, r15
    call    ha_qd_judged                    ; (a zombie by now: it goes)
    jmp     .free_completion
.h3_promise:
    ; (M4 step 8b) HTTP/3's promise, as HTTP/2's below: its connection a zombie, ha_h3_promised counts the promised
    ; answer owed and detaches its stream, which that answer's ha_h3_drop then frees - reading nothing of the worker.
    mov     rdi, r15
    call    ha_h3_promised
    jmp     .free_completion
.promise:
    ; (M4 step 8) An HTTP/2 promise posted after the stop (httpasm_exchange_push on an exchange
    ; deferred across it) is no answer: nothing owed is counted down. ha_h2_promised counts the
    ; promised exchange's own answer up and, the connection being a zombie (every connection that
    ; owes an answer at the drain is one), detaches the promised stream - so its answer, when it
    ; is in this queue too, frees the stream (ha_h2_completion) and counts down as any. Taken for an
    ; answer, the promise counted the zombie's owed answers down one too many: the zombie was freed
    ; while the answer it still owed waited behind, which then read it and freed it again.
    mov     rdi, [r15 + completion.conn]
    mov     rsi, r15
    call    ha_h2_promised
    jmp     .free_completion
.hq:
    mov     rdi, r15
    call    ha_hq_drop
    jmp     .free_completion
.tcp:
    mov     eax, [r15 + completion.part]
    test    eax, eax
    jz      .tcp_answered
    test    eax, HTTPASM_PART_END
    jz      .part
.tcp_answered:
    mov     rdi, [r15 + completion.conn]
    mov     [rsp], rdi                      ; (the connection, across the stream's call)
    dec     dword [rdi + conn.deferred]     ; one answer fewer owed on it
    cmp     qword [r15 + completion.stream], 0
    je      .http1
    mov     rsi, r15                        ; HTTP/2: the stream detached at the close is freed,
    call    ha_h2_completion                ; its answer dropped (rdi = the connection)
    mov     rdi, [rsp]
    jmp     .owed
.http1:
    mov     rdi, [r15 + completion.loan]
    imul    rsi, r13, worker_size
    add     rsi, r12
    call    ha_loan_over
    mov     rdi, [rsp]
.owed:
    test    dword [rdi + conn.flags], C_ZOMBIE
    jz      .free_completion
    cmp     dword [rdi + conn.deferred], 0
    jne     .free_completion                ; other streams' answers still owed: it stays
    call    ha_conn_free
.free_completion:
    cmp     dword [rsp + 8], 0
    jne     .completion                     ; its exchange's room: gone already
    mov     rdi, r15
    call    free wrt ..plt
    jmp     .completion
.part:
    mov     rdi, r15
    imul    rsi, r13, worker_size
    add     rsi, r12
    call    ha_part_dropped                 ; (which frees it)
    jmp     .completion
.next_worker:
    imul    rdi, r13, worker_size
    add     rdi, r12
    call    ha_loans_tell
    inc     r13d
    jmp     .worker
.out:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; alt_svc_write: (M4 step 7d) this start's HTTP/3 advertisement (RFC 7838 3, RFC 9114 3.1.1) into server.alt_svc -
; h3=":<port>"; ma=86400, the port this start bound (a restart may bind another: written at each) and RFC 7838's
; default lifetime written out - when the server offers "h3" over QUIC (server.h3_context_length: create writes the
; context only then) and speaks TLS on TCP (server.tls: the HTTPS answers that carry it), unless
; HTTPASM_SERVER_NO_ALT_SVC; otherwise its length 0, and no answer carries one. Built backwards from the room's end
; (the port's digits, however many, need no count first), then moved to its start.
;   In: rdi = the server, its port bound. Clobbers rax, rcx, rdx, rsi, rdi, r8.
; -----------------------------------------------------------------------------
align 16
alt_svc_write:
    mov     dword [rdi + server.alt_svc_length], 0
    cmp     dword [rdi + server.h3_context_length], 0
    je      .done
    cmp     qword [rdi + server.tls], 0
    je      .done
    test    dword [rdi + server.flags], HTTPASM_SERVER_NO_ALT_SVC
    jnz     .done
    lea     r8, [rdi + server.alt_svc + ALT_SVC_ROOM - 11]
    mov     dword [r8], '"; m'              ; the tail: "; ma=86400 (11 octets)
    mov     dword [r8 + 4], 'a=86'
    mov     word [r8 + 8], '40'
    mov     byte [r8 + 10], '0'
    mov     eax, [rdi + server.port]
    mov     ecx, 10
.digit:
    xor     edx, edx
    div     ecx
    add     dl, '0'
    dec     r8
    mov     [r8], dl
    test    eax, eax
    jnz     .digit
    sub     r8, 5
    mov     dword [r8], 'h3="'              ; the head: h3=": (5 octets)
    mov     byte [r8 + 4], ':'
    lea     rcx, [rdi + server.alt_svc + ALT_SVC_ROOM]
    sub     rcx, r8                         ; the value's octets (21 at most: a 5-digit port)
    mov     [rdi + server.alt_svc_length], ecx
    mov     rsi, r8
    lea     rdi, [rdi + server.alt_svc]
    rep     movsb                           ; (down to the room's start: ascending, so the overlap is safe)
.done:
    ret

; -----------------------------------------------------------------------------
; worker_thread: makes the thread that runs worker_main for a worker, on a stack of WORKER_STACK octets at least.
;
; How large a thread's stack is by itself the C library decides: glibc by the process' limit (ulimit -s, 8 MiB as a rule),
; musl with 128 KiB. A worker needs 62 KiB for itself at the most (a certificate that came in Brotli: tests/native/stack
; measures it), but it calls the program too: a handler, a client's done(), and in .NET whatever an application does there, compiled
; on that thread when it is met for the first time. One that went deep ended the process on Alpine (an ASP.NET Core application in
; the Inlined model, 512 KiB down). 1.5 MiB is what .NET gives its own threads there. A larger default stays: whoever set one
; has a reason. It costs address space alone, for a stack's pages come as they are touched.
;   In: rcx = the worker, whose .thread takes the thread's id.
;   Out: eax = 0, or the error number that pthread_create returned. Clobbers the caller-saved registers.
; (The three calls before it cannot fail: the attribute is a local one, and the size is above every minimum.)
;
; A weak reference to one of them: AsmSdk's list of the C library's names, which it links its programs against, has the other
; two and lacks it, and lld refuses a program whose libraries need a name that nobody has, but for weak ones. So a NASM
; program could not be linked with the package (tests/packages/run.sh). It is never missing where it runs: glibc and musl have it.
; -----------------------------------------------------------------------------
extern pthread_attr_getstacksize:weak
WORKER_STACK        equ 1536 * 1024
WT_ATTR             equ 0                   ; a pthread_attr_t: 56 octets on x86-64, glibc's and musl's alike
WT_SIZE             equ 56                  ; size_t: the default
WT_FRAME            equ 64                  ; (with the push below, calls stay aligned)

align 16
worker_thread:
    push    rbx
    mov     rbx, rcx
    sub     rsp, WT_FRAME
    lea     rdi, [rsp + WT_ATTR]
    call    pthread_attr_init wrt ..plt
    lea     rdi, [rsp + WT_ATTR]
    lea     rsi, [rsp + WT_SIZE]
    call    pthread_attr_getstacksize wrt ..plt
    lea     rdi, [rsp + WT_ATTR]
    mov     rsi, [rsp + WT_SIZE]
    mov     eax, WORKER_STACK
    cmp     rsi, rax
    cmovb   rsi, rax
    call    pthread_attr_setstacksize wrt ..plt
    lea     rdi, [rbx + worker.thread]
    lea     rsi, [rsp + WT_ATTR]
    lea     rdx, [rel worker_main]
    mov     rcx, rbx                        ; worker_main's argument
    call    pthread_create wrt ..plt
    mov     ebx, eax
    lea     rdi, [rsp + WT_ATTR]
    call    pthread_attr_destroy wrt ..plt
    mov     eax, ebx
    add     rsp, WT_FRAME
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; int httpasm_server_start(httpasm_server *server)
;   Opens every worker's sockets and starts its thread. Returns 0, or -errno (EADDRINUSE, ...);
;   on failure nothing is left running or open. Starting twice returns -EINVAL.
;   (M4 step 6b) With QUIC: each start draws its steering anew and makes every worker's
;   configuration copy before any socket opens (-EINVAL when that fails: the random source, or a
;   configuration changed since create), opens the UDP sockets beside the listeners, and attaches
;   the steering program once all are bound. A server created with port 0 (any) whose start finds
;   the kernel's choice taken for another of its sockets (EADDRINUSE: the port's UDP side held by
;   another program - TCP's choice never looks at UDP - or IPv6's beside IPv4's; (M4 step 9d) or by
;   another server's SO_REUSEPORT group - one still in its stop's grace above all - which the first
;   worker's UDP socket would otherwise join: udp.asm's udp_port_taken) closes everything
;   and tries again from port 0, up to HA_PORT_TRIES starts; a port the caller named is never
;   changed.
; -----------------------------------------------------------------------------
global httpasm_server_start:function (httpasm_server_start.end - httpasm_server_start)
align 16
httpasm_server_start:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 16                         ; (6b) the port's attempts left; rsp stays aligned for the calls
    mov     rbx, rdi
    mov     eax, -EINVAL
    cmp     dword [rbx + server.started], 0
    jne     .out
    mov     dword [rbx + server.stop], 0
    mov     dword [rsp], HA_PORT_TRIES
.attempt:
    ; (M4 step 6a) This start's families: create's resolution, less IPv6 when the first worker
    ; finds no IPv6 in the kernel and the server was left to choose (worker_open).
    mov     eax, [rbx + server.families]
    mov     [rbx + server.listening], eax
    ; (M4 step 6b) QUIC's part (nothing without QUIC): this start's steering - a new secret
    ; multiplier -, each worker's configuration copy made from it, its ID table emptied and keyed
    ; anew (quic_driver.asm). Before any socket opens, so a refusal leaves nothing to close.
    mov     rdi, rbx
    call    ha_qd_start
    test    eax, eax
    jnz     .out
    mov     r12, [rbx + server.workers]
    mov     r13d, [rbx + server.worker_count]
    xor     r14d, r14d
.open:
    cmp     r14d, r13d
    jae     .steer
    imul    rdi, r14, worker_size
    add     rdi, r12
    call    worker_open
    test    eax, eax
    js      .open_failed
    inc     r14d
    jmp     .open
.open_failed:
    mov     r15d, eax
    xor     r14d, r14d
.close_all:
    cmp     r14d, r13d
    jae     .failed
    imul    rdi, r14, worker_size
    add     rdi, r12
    call    close_worker
    inc     r14d
    jmp     .close_all
.steer:
    ; (M4 step 6b) Every worker's UDP sockets are bound: the steering program goes on each family's
    ; SO_REUSEPORT group through the first worker's socket (any member carries it for the whole
    ; group, whose order is the bind order: worker w at index w). Without it every connection's
    ; datagrams would land on workers by the kernel's hash and be handed over one by one, so a
    ; refusal fails the start rather than run that way unnoticed. One worker steers nothing. (The
    ; program is for cost, not outcome: without it a datagram the kernel's hash puts on another
    ; worker reaches its connection through one hand-over - qd_named still names the owner - which
    ; no test sees: mutation testing's V17 of step 6b, equivalent in every test.)
    cmp     dword [rbx + server.steer], 0
    je      .threads
    mov     rax, [r12 + worker.quic]
    mov     edi, [rax + quicw.udp4]
    test    edi, edi
    js      .steer6                         ; IPv4 does not listen
    mov     esi, [rbx + server.steer]
    mov     edx, [rbx + server.steer_shift]
    call    ha_udp_steer
    test    eax, eax
    js      .open_failed
.steer6:
    mov     rax, [r12 + worker.quic]
    mov     edi, [rax + quicw.udp6]
    test    edi, edi
    js      .threads                        ; IPv6 does not listen
    mov     esi, [rbx + server.steer]
    mov     edx, [rbx + server.steer_shift]
    call    ha_udp_steer
    test    eax, eax
    js      .open_failed
.threads:
    ; (M4 step 11b) AF_XDP's parts (xdp.asm): the program redirects this start's port, final now that every socket
    ; is bound; made before any worker runs, so no worker sees half of them. Each worker's socket then joins its
    ; epoll instance (io_uring's poll is armed by worker_main, as the UDP sockets' are). A refusal fails the start
    ; with every socket closed (.open_failed, then .failed undoes the AF_XDP parts too).
    cmp     dword [rbx + server.xdp_ifindex], 0
    je      .xdp_done
    mov     rdi, rbx
    call    ha_xdp_start
    test    eax, eax
    js      .open_failed
    mov     rdi, rbx
    call    xdp_watch
    test    eax, eax
    js      .open_failed
.xdp_done:
    ; (M4 step 7d) This start's HTTP/3 advertisement - its port final now, every socket bound - written before
    ; any worker runs: the workers and the threads answering deferred exchanges read it without a lock.
    mov     rdi, rbx
    call    alt_svc_write
    xor     r14d, r14d
.thread:
    cmp     r14d, r13d
    jae     .started
    imul    rcx, r14, worker_size
    add     rcx, r12                        ; the worker: worker_main's argument
    ; (M5's client, C0) Its posts' stack opens now, before its thread exists: started is set only
    ; once every thread is made, so a caller that sees the server started finds every stack open,
    ; and the thread takes whatever lands on it from its first turn (pthread_create orders this
    ; store before the thread's first instruction).
    mov     qword [rcx + worker.up_posted], 0
    call    worker_thread
    test    eax, eax
    jnz     .thread_failed
    inc     r14d
    jmp     .thread
.thread_failed:
    neg     eax                             ; pthread_create returns the error number itself
    mov     r15d, eax
    ; (M5's client, C0) This worker's stack was opened for a thread that never came: closed again,
    ; and anything a post left on it meanwhile - only a post that passed its started check in an
    ; earlier run and was held up across that run's stop and this start - ends with -ECANCELED here,
    ; on this thread, since no worker of this start will run (ha_up_cancel_posts). The workers whose
    ; threads did start close their own stacks as they exit (ha_up_free).
    imul    rdi, r14, worker_size
    add     rdi, r12
    call    ha_up_cancel_posts
    ; Stop the threads already running, then close every worker.
    mov     dword [rbx + server.stop], 1
    mov     r13d, r14d                      ; only these started
    xor     r14d, r14d
.wake_started:
    cmp     r14d, r13d
    jae     .join_started
    imul    rdi, r14, worker_size
    add     rdi, r12
    call    ha_wake_worker
    inc     r14d
    jmp     .wake_started
.join_started:
    xor     r14d, r14d
.join:
    cmp     r14d, r13d
    jae     .close_after_join
    imul    rcx, r14, worker_size
    mov     rdi, [r12 + rcx + worker.thread]
    xor     esi, esi
    call    pthread_join wrt ..plt
    inc     r14d
    jmp     .join
.close_after_join:
    mov     r13d, [rbx + server.worker_count]
    xor     r14d, r14d
    jmp     .close_all
.failed:
    ; (M4 step 11b) AF_XDP's parts, whatever this attempt made of them, undone (ha_xdp_stop skips what was not made:
    ; a server without AF_XDP, or one that failed before it, has none).
    mov     rdi, rbx
    call    ha_xdp_stop
    ; (M4 step 6b) Everything is closed. A port the kernel chose and found taken for another of the
    ; server's sockets is tried again from 0 when the options asked for any port - a bounded number
    ; of times, each attempt's sockets all closed before the next. A port the caller named, and any
    ; other failure (a thread's included: pthread's errors are never EADDRINUSE), are final.
    cmp     r15d, -EADDRINUSE
    jne     .final
    cmp     dword [rbx + server.port_asked], 0
    jne     .final
    dec     dword [rsp]
    jz      .final
    mov     dword [rbx + server.port], 0
    jmp     .attempt
.final:
    mov     eax, r15d
    jmp     .out
.started:
    mov     dword [rbx + server.started], 1
    xor     eax, eax
.out:
    add     rsp, 16
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; wake_worker: rings a worker's eventfd. In: rdi = worker. Clobbers caller-saved registers.
; -----------------------------------------------------------------------------
global ha_wake_worker:function hidden (ha_wake_worker.end - ha_wake_worker)
ha_wake_worker:
    sub     rsp, 24
    mov     qword [rsp], 1
    mov     rax, rdi
    mov     edi, [rax + worker.wake_fd]
    mov     rsi, rsp
    mov     edx, 8
    mov     eax, SYS_write
    syscall
    add     rsp, 24
    ret
.end:

; -----------------------------------------------------------------------------
; notify_worker: after a completion was pushed on a worker's queue, rings its eventfd only if
; the worker sleeps or is about to (worker.sleeping); a busy worker takes the queue at the end
; of its turn without being woken (worker_main), so a busy server makes no system call per
; answer. The pair cannot lose a wake: the push is a locked instruction (a full barrier) before
; this load, and the worker's announcement is an xchg (a full barrier) before its last look at
; the queue - either the worker sees the completion, or this sees it about to sleep.
;   Of all who post while it sleeps two ring, the first and the next: each says so in the flag, which goes from HA_ASLEEP up to HA_RUNG, and then
; writes. A worker that was rung runs again only once a processor is free for it, and until then it had looked asleep to every one that
; posted, who rang again for nothing: 0.3 system calls a request where a ring's taker shares its processor with the worker (ASP.NET Core over
; HTTP/2), some hundredths now, and a third of all the CPU that a request took (2026-12-27).
;   Why two: between its word in the flag and its write a thread may stand still, taken from its processor or starved by others, and
; whoever trusts that one ring waits as long as it does. With two, one thread that stands holds up nobody; it takes two at once in those few
; instructions, and then their posts wait until either goes on. (tests/native/claims makes one stand before every instruction of its post.)
; Nobody can say "my write is done" instead, and spare the second: that would touch the worker behind the write, when what was posted may be over
; and its server gone.
;   (Measured beside it and dropped: a taker that wakes the worker only at every 16th of its answers, with a worker that sleeps for a millisecond at
; the most meanwhile. As good with one, two and four processors, but for 8% less CPU with four and few connections.)
;   In: rdi = worker, after the push. Clobbers caller-saved registers.
; -----------------------------------------------------------------------------
global ha_notify_worker:function hidden (ha_notify_worker.end - ha_notify_worker)
ha_notify_worker:
    mov     eax, [rdi + worker.sleeping]    ; (a look first: the line of a worker that is awake stays where it is)
.seen:
    lea     ecx, [rax - HA_ASLEEP]
    cmp     ecx, HA_RUNG - HA_ASLEEP
    jae     .out                            ; awake (0 less HA_ASLEEP is above every other), or two ring already
    lea     ecx, [rax + 1]
    lock cmpxchg [rdi + worker.sleeping], ecx
    jne     .seen                           ; it changed meanwhile: awake now, or asleep again, or somebody else rings
    jmp     ha_wake_worker                  ; (a tail call, and the last touch of the worker)
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_server_workers(const httpasm_server *server)
;   How many workers the server has - fixed at create, so a ring delivery's caller starts one
;   taker per worker (httpasm_ring_take's worker runs from 0 to this, less 1).
; -----------------------------------------------------------------------------
global httpasm_server_workers:function (httpasm_server_workers.end - httpasm_server_workers)
align 16
httpasm_server_workers:
    mov     eax, [rdi + server.worker_count]
    ret
.end:

; -----------------------------------------------------------------------------
; uint64_t httpasm_server_connections_refused(const httpasm_server *server)
;   How many clients were sent away for want of a place since create (ha_place_refused), over every start. An aligned load: whole, whichever worker counts meanwhile.
; -----------------------------------------------------------------------------
global httpasm_server_connections_refused:function (httpasm_server_connections_refused.end - httpasm_server_connections_refused)
align 16
httpasm_server_connections_refused:
    mov     rax, [rdi + server.refused]
    ret
.end:

; -----------------------------------------------------------------------------
; ha_collect: ring delivery (the ASP.NET Core server's SinglethreadDecoupled, docs/DESIGN.md
; section 7) - a complete request its worker deferred itself joins the turn's list; the turn's end
; publishes the list (worker_main's .events_done). A full list goes at once (HTTP/2 can complete
; as many requests in one read as a client may have open, a hundred by default, more than the list holds).
;   In: rdi = worker, rsi = exchange (X_DEFERRED; its connection already counts the deferral).
;   Clobbers every caller-saved register when the list is delivered (rax, rcx otherwise); keeps
;   rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_collect:function hidden (ha_collect.end - ha_collect)
align 16
ha_collect:
    mov     eax, [rdi + worker.batch_count]
    mov     rcx, [rdi + worker.batch]
    mov     [rcx + rax*8], rsi
    inc     eax
    mov     [rdi + worker.batch_count], eax
    cmp     eax, HA_BATCH_MAX
    jae     ha_deliver                      ; full: delivered now (a tail call, rdi = worker)
    ret
.end:

; -----------------------------------------------------------------------------
; ha_deliver: publishes the turn's deferred requests (worker.batch) into the worker's ring for its
; taker and empties the list; the taker's wake costs a system call only while it sleeps. A
; request the ring has no room for is refused at once (deliver_refuse) and never reaches the
; caller: the worker never waits for its taker.
;   In: rdi = worker, its list not empty. Clobbers every caller-saved register; keeps rbx, rbp,
;   r12-r15.
; -----------------------------------------------------------------------------
align 16
ha_deliver:
    push    rbx
    push    r12
    push    r13
    push    r14
    push    r15                             ; five pushes: rsp is 16-byte aligned for the calls
    mov     rbx, rdi
    mov     r12, [rbx + worker.server]
    mov     r13d, [rbx + worker.batch_count]
    ; Emptied first: the refusals below only post (requests are parsed by this worker's loop
    ; alone, never from here), and the list is this worker's to fill again afterwards.
    mov     dword [rbx + worker.batch_count], 0
    mov     r14, [rbx + worker.ring]
    mov     rax, [r14 + ring.tail]          ; this thread alone writes it
    mov     rcx, rax
    sub     rcx, [r14 + ring.head]          ; the slots still taken (the taker frees them later)
    mov     rdx, [r14 + ring.mask]
    lea     r15, [rdx + 1]
    sub     r15, rcx                        ; the slots free
    cmp     r15, r13
    jbe     .room                           ; r13's upper half is 0 (a dword load filled it)
    mov     r15, r13                        ; all of the list fits
.room:
    mov     rsi, [rbx + worker.batch]
    xor     ecx, ecx
.copy:
    cmp     rcx, r15
    jae     .copied
    lea     r8, [rax + rcx]
    and     r8, rdx
    mov     r9, [rsi + rcx*8]
    mov     [r14 + ring.slots + r8*8], r9
    inc     rcx
    jmp     .copy
.copied:
    test    r15, r15
    jz      .refuse                         ; full: nothing published, nobody to wake
    add     rax, r15
    ; Publish. The xchg is a full barrier: the taker cannot see the new tail before the slots
    ; (x86 keeps stores in order anyway), and - what the barrier is for - the look at .sleeping
    ; below cannot happen before the tail's store. A taker that announced its sleep before this
    ; store is seen sleeping here; one that announces after it sees the tail (httpasm_ring_take).
    xchg    [r14 + ring.tail], rax
    cmp     dword [r14 + ring.sleeping], 0
    je      .refuse
    lock inc dword [r14 + ring.signal]      ; the word changes first: a wait about to start returns
    lea     rdi, [r14 + ring.signal]
    mov     esi, FUTEX_WAKE_PRIVATE
    mov     edx, 1
    mov     eax, SYS_futex
    syscall
.refuse:
    ; The requests past the ring's room, in the list's order.
    cmp     r15, r13
    jae     .out
    mov     rax, [rbx + worker.batch]
    mov     rdi, r12
    mov     rsi, [rax + r15*8]
    call    deliver_refuse
    inc     r15
    jmp     .refuse
.out:
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; flows_tell: (2027-01-02) programs hear of what happened in the turn that they wait for (httpasm_exchange_watch, ha_flow_raise). Under ring delivery each event goes into the worker's ring, as requests do. What
;   that has no room for stays in the list, and is tried again a millisecond later at the latest (worker_main): an event is never refused, for whoever waits for one would wait for good. With a handler the options'
;   event function is called, here, where nothing is half done: whatever it does with an exchange is posted.
;   In: rbx = worker (.flows not 0). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
flows_tell:
    push    r12
    push    r13
    push    r14                             ; three pushes: aligned for the calls
    mov     r12, [rbx + worker.flows]
    mov     qword [rbx + worker.flows], 0   ; (taken whole: what the functions called here bring comes the next time)
    mov     r13, [rbx + worker.server]
    mov     r14, [rbx + worker.ring]
    test    r14, r14
    jz      .told_here
    mov     rax, [r14 + ring.tail]          ; this thread alone writes it
    mov     rdx, [r14 + ring.mask]
    mov     rsi, [r14 + ring.head]
    lea     rsi, [rsi + rdx + 1]            ; the tail of a full ring
.slot:
    cmp     rax, rsi
    je      .published
    mov     rcx, rax
    and     rcx, rdx
    lea     r8, [r12 + 1]                   ; (an exchange's address is even)
    mov     r12, [r12 + xflow.next]
    mov     [r14 + ring.slots + rcx * 8], r8
    inc     rax
    test    r12, r12
    jnz     .slot
.published:
    mov     [rbx + worker.flows], r12       ; what had no room
    xchg    [r14 + ring.tail], rax          ; (ha_deliver says what the barrier is for)
    cmp     dword [r14 + ring.sleeping], 0
    je      .out
    lock inc dword [r14 + ring.signal]
    lea     rdi, [r14 + ring.signal]
    mov     esi, FUTEX_WAKE_PRIVATE
    mov     edx, 1
    mov     eax, SYS_futex
    syscall
.out:
    pop     r14
    pop     r13
    pop     r12
    ret
.told_here:
    mov     rdi, r12
    mov     r12, [r12 + xflow.next]
    call    ha_flow_told
    test    eax, eax
    jz      .next
    mov     rdi, [r13 + server.context]
    mov     rsi, rdx
    call    [r13 + server.event]
.next:
    test    r12, r12
    jnz     .told_here
    jmp     .out

; -----------------------------------------------------------------------------
; flows_forget: the events that a worker's program never took go with the server: those of exchanges that are over hold the last of these.
;   In: rdi = worker (its thread gone, and nobody in httpasm_ring_take; its ring may not have been made). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
flows_forget:
    push    rbx
    push    r12
    push    r13                             ; three pushes: aligned for the calls
    mov     rbx, [rdi + worker.flows]
    mov     r12, [rdi + worker.ring]
.listed:
    test    rbx, rbx
    jz      .ring
    mov     rdi, rbx
    mov     rbx, [rbx + xflow.next]
    call    ha_flow_told
    jmp     .listed
.ring:
    test    r12, r12
    jz      .out
    mov     r13, [r12 + ring.head]
.slot:
    cmp     r13, [r12 + ring.tail]
    je      .out
    mov     rcx, r13
    and     rcx, [r12 + ring.mask]
    mov     rdi, [r12 + ring.slots + rcx * 8]
    inc     r13
    btr     rdi, 0
    jnc     .slot                           ; (a request: its connection's)
    call    ha_flow_told
    jmp     .slot
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret

; -----------------------------------------------------------------------------
; deliver_refuse: refuses a request its worker's ring had no room for, the way its version
; refuses (httpasm_exchange_refuse): HTTP/1.1 answers the options' refusal_status (503 by
; default) with their Retry-After; HTTP/2 resets the stream with REFUSED_STREAM. The exchange is
; deferred, so the refusal is posted like any answer, and this worker's turn sends it
; (worker_main's .events_done). Its result is not looked at: the status was checked at create
; (400-599) and the exchange is deferred and unanswered, so only memory can fail (-ENOMEM), and
; then nothing more can be done for the request - its connection waits until its idle deadline.
;   In: rdi = server, rsi = exchange. Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
deliver_refuse:
    mov     rax, rdi
    mov     rdi, rsi
    mov     esi, [rax + server.refusal_status]
    mov     edx, [rax + server.refusal_retry]
    jmp     httpasm_exchange_refuse         ; a tail call

; -----------------------------------------------------------------------------
; int httpasm_ring_take(httpasm_server *server, uint32_t worker, httpasm_ring_entry *out,
;                       uint32_t max, int32_t timeout_ms)
;   Ring delivery: up to max entries from the worker's ring into out, waiting while it is
;   empty - timeout_ms milliseconds, 0 not at all, below 0 until one comes. Each is a request, or
;   (2027-01-02) an event that its program asked for (httpasm_exchange_watch): then .exchange is 0. Returns how many it
;   took, 0 when the time ran out, -ECANCELED once the server stopped and the ring is empty, or
;   -EINVAL (no ring delivery, a worker past the count, no out, max 0). One thread per ring.
;   An event whose exchange has ended since is nobody's: it is passed over, and what it lay in freed (ha_flow_told).
;   What the ring had no room for as its worker ended (worker.flows) comes behind the rest of it: the worker is no more, and so its list is the taker's.
;   No wake is lost: the taker announces its sleep (an xchg: a full barrier), reads the futex
;   word, and looks at .tail and .closed once more before waiting on the word as read. If that
;   look misses a publish, the publish's xchg came after it, so its look at .sleeping saw the
;   announcement and it changes the word (ha_deliver) - after this read, so the wait returns at
;   once or the wake that follows finds it. The stop changes the word after .closed alike.
;   The deadline is CLOCK_MONOTONIC_COARSE's (a few milliseconds coarse); a wake for nothing
;   (a signal, a stale publish's) waits again for what is left of it.
;   (2027-01-02) .closed is read before .tail, each time. Its worker publishes for the last time before the ring is closed, so who finds it closed and then empty has had everything. The other way
;   round an entry could come between the two looks, and a taker that the kernel stopped just there said "stopped, and the ring is empty" of a ring that had it: nobody ever answered that request, or heard of that event (tests/native/takers).
; -----------------------------------------------------------------------------
RT_TIMESPEC equ 0       ; struct timespec: what is left of the wait (16)
RT_DEADLINE equ 16      ; the deadline, monotonic milliseconds
RT_END      equ 24      ; the position behind the last entry that is taken now
RT_WORKER   equ 32
RT_FRAME    equ 40      ; six pushes and 40: rsp aligned for the calls

global httpasm_ring_take:function (httpasm_ring_take.end - httpasm_ring_take)
align 16
httpasm_ring_take:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, RT_FRAME
    mov     eax, -EINVAL
    test    rdi, rdi
    jz      .out
    cmp     dword [rdi + server.delivery], HA_DELIVER_RING
    jne     .out
    mov     esi, esi                        ; a uint32_t: the register's upper half is not the caller's promise
    cmp     esi, [rdi + server.worker_count]
    jae     .out
    test    rdx, rdx
    jz      .out
    test    ecx, ecx
    jz      .out
    mov     r12, rdx                        ; out
    mov     r13d, ecx                       ; max
    mov     ebp, r8d                        ; timeout_ms
    imul    rax, rsi, worker_size
    add     rax, [rdi + server.workers]
    mov     [rsp + RT_WORKER], rax
    mov     rbx, [rax + worker.ring]
    test    ebp, ebp
    jle     .look                           ; no wait, or no deadline
    call    monotonic_ms
    movsxd  rcx, ebp
    add     rax, rcx
    mov     [rsp + RT_DEADLINE], rax
.look:
    mov     r14, [rbx + ring.head]          ; this thread alone writes it
    mov     ecx, [rbx + ring.closed]        ; (first: see above)
    mov     rax, [rbx + ring.tail]
    sub     rax, r14                        ; the entries waiting
    jnz     .take
    test    ecx, ecx
    jnz     .cancelled                      ; stopped, and everything taken
    test    ebp, ebp
    jz      .none                           ; no wait asked
    mov     eax, 1
    xchg    eax, [rbx + ring.sleeping]      ; the announcement (see above)
    mov     r15d, [rbx + ring.signal]       ; the word, read before the last look
    mov     ecx, [rbx + ring.closed]
    mov     rax, [rbx + ring.tail]
    sub     rax, r14
    jnz     .awake_take
    test    ecx, ecx
    jnz     .awake_cancelled
    xor     r10d, r10d                      ; no timeout (NULL)
    test    ebp, ebp
    js      .wait
    call    monotonic_ms
    mov     rcx, [rsp + RT_DEADLINE]
    sub     rcx, rax                        ; milliseconds left
    jle     .timed_out
    mov     rax, rcx
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     [rsp + RT_TIMESPEC], rax        ; seconds
    imul    rdx, rdx, 1000000
    mov     [rsp + RT_TIMESPEC + 8], rdx    ; nanoseconds
    lea     r10, [rsp + RT_TIMESPEC]
.wait:
    lea     rdi, [rbx + ring.signal]
    mov     esi, FUTEX_WAIT_PRIVATE
    mov     edx, r15d
    mov     eax, SYS_futex
    syscall                                 ; 0 woken; -EAGAIN the word changed; -ETIMEDOUT; -EINTR
    mov     dword [rbx + ring.sleeping], 0  ; awake: publishes stop waking until the next announcement
    jmp     .look                           ; whatever ended the wait: the ring and the deadline decide
.awake_take:
    mov     dword [rbx + ring.sleeping], 0
.take:
    mov     ecx, r13d
    cmp     rax, rcx
    cmova   rax, rcx                        ; no more than max
    add     rax, r14
    mov     [rsp + RT_END], rax
    mov     r15, r12                        ; where the next entry goes
.copy:
    mov     rcx, r14
    and     rcx, [rbx + ring.mask]
    mov     rax, [rbx + ring.slots + rcx * 8]
    inc     r14
    xor     edx, edx
    test    al, 1
    jnz     .event
.give:
    mov     [r15 + httpasm_ring_entry.exchange], rax
    mov     [r15 + httpasm_ring_entry.context], rdx
    add     r15, httpasm_ring_entry_size
.given:
    cmp     r14, [rsp + RT_END]
    jb      .copy
    ; The slots are free again: a plain store, which x86 keeps after the loads above, so the
    ; worker cannot fill a slot before it was read.
    mov     [rbx + ring.head], r14
    mov     rax, r15
    sub     rax, r12
    jz      .look                           ; events alone, and nobody's any more: as if nothing had come
    shr     eax, 4                          ; how many (at most 65536)
    times -(httpasm_ring_entry_size != 16) db 0
    jmp     .out
.event:
    lea     rdi, [rax - 1]
    call    ha_flow_told
    test    eax, eax
    mov     eax, 0
    jnz     .give
    jmp     .given
.awake_cancelled:
    mov     dword [rbx + ring.sleeping], 0
.cancelled:
    ; Stopped, and everything taken but for the events that its worker found no room for.
    mov     rbx, [rsp + RT_WORKER]
    mov     r15, r12
.left_over:
    mov     rdi, [rbx + worker.flows]
    test    rdi, rdi
    jz      .all_told
    mov     rax, [rdi + xflow.next]
    mov     [rbx + worker.flows], rax
    call    ha_flow_told
    test    eax, eax
    jz      .left_over
    mov     qword [r15 + httpasm_ring_entry.exchange], 0
    mov     [r15 + httpasm_ring_entry.context], rdx
    add     r15, httpasm_ring_entry_size
    dec     r13d
    jnz     .left_over
.all_told:
    mov     rax, r15
    sub     rax, r12
    shr     eax, 4
    jnz     .out
    mov     eax, -ECANCELED
    jmp     .out
.timed_out:
    mov     dword [rbx + ring.sleeping], 0
.none:
    xor     eax, eax
.out:
    add     rsp, RT_FRAME
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; uint16_t httpasm_server_port(const httpasm_server *server)
;   The port the server listens on: the one asked for, or the one the kernel chose for port 0
;   (known once started).
; -----------------------------------------------------------------------------
global httpasm_server_port:function (httpasm_server_port.end - httpasm_server_port)
align 16
httpasm_server_port:
    movzx   eax, word [rdi + server.port]
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_server_io(const httpasm_server *server)
;   What the running server's workers wait and do their I/O with: HTTPASM_SERVER_IO_URING when
;   every worker has its ring, _EPOLL when none has, _MIXED when some have and some do not, or
;   _NONE when the server is not running. Each worker makes its ring on its own when it opens,
;   so the kernel can refuse some and not others: Linux 6.14 to 7.2 without upstream commit
;   b59cabf9b4ac charge rings to the user's RLIMIT_MEMLOCK, and a user past it gets epoll for
;   the remaining workers (uring.asm, HA_RING_ENTRIES). For tests, measurements and operators that must know what really runs.
;   Every worker's flag is set before httpasm_server_start returns; a stop clears them as the
;   workers exit, so a call racing a stop may see a mix.
;   In: rdi = server. Out: eax. Clobbers rcx, rdx, rsi.
; -----------------------------------------------------------------------------
global httpasm_server_io:function (httpasm_server_io.end - httpasm_server_io)
align 16
httpasm_server_io:
    mov     eax, HTTPASM_SERVER_IO_NONE
    cmp     dword [rdi + server.started], 0
    je      .out
    mov     rcx, [rdi + server.workers]
    mov     edx, [rdi + server.worker_count] ; at least 1: create gives every server a worker
    xor     esi, esi                        ; the workers with a ring
.count:
    cmp     dword [rcx + worker.uring], 0
    je      .next
    inc     esi
.next:
    add     rcx, worker_size
    dec     edx
    jnz     .count
    mov     eax, HTTPASM_SERVER_IO_EPOLL
    test    esi, esi
    jz      .out                            ; none
    mov     eax, HTTPASM_SERVER_IO_URING
    cmp     esi, [rdi + server.worker_count]
    je      .out                            ; all
    mov     eax, HTTPASM_SERVER_IO_MIXED
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; uint32_t httpasm_server_listening(const httpasm_server *server)
;   (M4 step 6a) The address families the running server listens on: HTTPASM_SERVER_IPV4 and
;   HTTPASM_SERVER_IPV6 bits - create's resolution of the options (httpasm.h, HTTPASM_SERVER_IPV4's
;   rule), less IPv6 where the server was left to choose and the kernel has none. 0 when not
;   running: server.listening keeps the last start's families after a stop or a failed start (a
;   start writes it before its workers open, worker_open may take IPv6 out of it), so only a
;   started server's is reported - which also hides a start in progress from a racing call.
;   In: rdi = server. Out: eax. A leaf.
; -----------------------------------------------------------------------------
global httpasm_server_listening:function (httpasm_server_listening.end - httpasm_server_listening)
align 16
httpasm_server_listening:
    xor     eax, eax
    cmp     dword [rdi + server.started], 0
    je      .out                            ; stopped, failed or still starting: nothing listens yet
    mov     eax, [rdi + server.listening]
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_server_stop(httpasm_server *server)
;   Stops accepting, lets in-flight exchanges finish for up to HA_STOP_GRACE_MS, closes every
;   connection, and returns when every worker thread has exited. A deferred exchange still
;   unanswered after the grace period must not be answered afterwards. Stopping a server that
;   is not running does nothing. The server can be started again. Under ring delivery each ring
;   then closes: its taker takes what is left and hears -ECANCELED (httpasm_ring_take).
; -----------------------------------------------------------------------------
global httpasm_server_stop:function (httpasm_server_stop.end - httpasm_server_stop)
align 16
httpasm_server_stop:
    push    rbx
    push    r12
    push    r13
    mov     rbx, rdi
    cmp     dword [rbx + server.started], 0
    je      .out
    mov     dword [rbx + server.stop], 1    ; read by the workers once woken (the eventfd's write orders it)
    mov     r12, [rbx + server.workers]
    xor     r13d, r13d
.wake:
    cmp     r13d, [rbx + server.worker_count]
    jae     .joined_start
    imul    rdi, r13, worker_size
    add     rdi, r12
    call    ha_wake_worker
    inc     r13d
    jmp     .wake
.joined_start:
    xor     r13d, r13d
.join:
    cmp     r13d, [rbx + server.worker_count]
    jae     .rings_start
    imul    rcx, r13, worker_size
    mov     rdi, [r12 + rcx + worker.thread]
    xor     esi, esi
    call    pthread_join wrt ..plt
    inc     r13d
    jmp     .join
.rings_start:
    ; Ring delivery: the workers are gone, so nothing more is published - only now (not when the
    ; stop began: requests finishing in the grace are still published). Each ring closes and
    ; its taker wakes: it takes what is left, then hears -ECANCELED. The futex word changes
    ; after the flag, so a taker between its last look and its wait cannot sleep through it
    ; (httpasm_ring_take).
    xor     r13d, r13d
.ring:
    cmp     r13d, [rbx + server.worker_count]
    jae     .closed_start
    imul    rcx, r13, worker_size
    mov     rdi, [r12 + rcx + worker.ring]
    test    rdi, rdi
    jz      .next_ring                      ; handler delivery: no ring
    mov     dword [rdi + ring.closed], 1
    lock inc dword [rdi + ring.signal]
    add     rdi, ring.signal
    mov     esi, FUTEX_WAKE_PRIVATE
    mov     edx, 0x7FFFFFFF                 ; every waiter (one, by the contract)
    mov     eax, SYS_futex
    syscall
.next_ring:
    inc     r13d
    jmp     .ring
.closed_start:
    xor     r13d, r13d
.close:
    cmp     r13d, [rbx + server.worker_count]
    jae     .stopped
    imul    rdi, r13, worker_size
    add     rdi, r12
    call    close_worker
    inc     r13d
    jmp     .close
.stopped:
    mov     dword [rbx + server.started], 0
    ; (M4 step 11b) AF_XDP's parts, once no worker runs: the program detached first (the link's close), then each
    ; socket, the map, the program, the neighbour table (none without AF_XDP: ha_xdp_stop skips them).
    mov     rdi, rbx
    call    ha_xdp_stop
.out:
    pop     r13
    pop     r12
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; void httpasm_server_destroy(httpasm_server *server)
;   Stops the server if it runs, frees the responses still waiting for a worker (deferred
;   exchanges answered after the stop) with their connections, and frees the server. NULL does
;   nothing. Every deferred exchange must have been answered before this: an answer after it
;   would use freed memory. (A deferred exchange never answered leaks its connection.)
; -----------------------------------------------------------------------------
global httpasm_server_destroy:function (httpasm_server_destroy.end - httpasm_server_destroy)
align 16
httpasm_server_destroy:
    push    rbx
    mov     rbx, rdi
    test    rbx, rbx
    jz      .out
    call    httpasm_server_stop
    mov     rdi, rbx
    call    drain_queues
    mov     rdi, rbx
    call    free_server
.out:
    pop     rbx
    ret
.end:

; -----------------------------------------------------------------------------
; pause_accept: the listener rests for HA_ACCEPT_PAUSE_MS: accept4 ran out of descriptors or
; memory (EMFILE, ENFILE, ENOBUFS, ENOMEM). The connection it could not take stays in the
; backlog, so the listener stays readable: watched again at once (epoll's level-triggered
; interest, or io_uring's poll, level-checked when armed), it would wake the worker again
; and again, a core at full CPU for as long as the descriptors stay exhausted. It is watched
; again (resume_accept) once the pause is over, and the backlog is taken then. nginx does the
; same (it rests 500 ms).
;   epoll: the listener's interest becomes 0 (EPOLL_CTL_MOD; a listening socket reports no
;   error or hang-up). io_uring: its poll is simply not armed again (worker_main's listener
;   completion checks worker.accept_resume). (M4 step 6a) Every listener of the worker rests
;   together: the descriptors and the memory that ran out are the process's, whichever family's
;   connection found them gone.
;   In: rbx = worker (its now_ms current). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
align 16
pause_accept:
    sub     rsp, 8                          ; aligned for the calls below
    mov     rax, [rbx + worker.now_ms]
    add     rax, HA_ACCEPT_PAUSE_MS
    mov     [rbx + worker.accept_resume], rax
    cmp     dword [rbx + worker.uring], 0
    jne     .out
    mov     edx, [rbx + worker.listen_fd]
    mov     ecx, HA_TAG_LISTENER
    xor     esi, esi                        ; no events: resting
    call    listener_interest
    mov     edx, [rbx + worker.listen6_fd]
    mov     ecx, HA_TAG_LISTENER6
    xor     esi, esi
    call    listener_interest
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; listener_interest: under epoll, a listener's interest becomes the events given - EPOLLIN when
; watched, 0 while it rests (pause_accept; (M4 step 6b) a UDP socket's too: ha_udp_rest) - under
; its tag.
;   In: rbx = worker, edx = the listener (below 0: none, nothing done), ecx = its tag (HA_TAG_*),
;   esi = the events. Clobbers rax, rcx, rdx, rsi, rdi, r10, r11.
; -----------------------------------------------------------------------------
align 16
listener_interest:
    ; (A family that does not listen asks nothing of the kernel. Without the test the call would
    ; fail with EBADF, unread: the same outcome - mutation testing's L13, equivalent - one system
    ; call dearer.)
    test    edx, edx
    js      .out
    sub     rsp, 24                         ; an epoll_event (packed: 12 octets)
    mov     [rsp], esi
    mov     [rsp + 4], rcx                  ; the tag (ecx's write cleared the upper half)
    mov     edi, [rbx + worker.epfd]
    mov     esi, EPOLL_CTL_MOD
    mov     r10, rsp
    mov     eax, SYS_epoll_ctl
    syscall
    add     rsp, 24
.out:
    ret

; -----------------------------------------------------------------------------
; resume_accept: resting listeners (pause_accept) are watched again: epoll's interest is EPOLLIN
; again, or io_uring's poll is armed. The backlog that waited is reported at once (a level
; check), and accept_all takes it; if descriptors are still short, they rest again. A listener
; closed meanwhile (a stop) is not watched: only the pause ends.
;   In: rbx = worker. Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
resume_accept:
    sub     rsp, 8                          ; rsp aligned for the calls below
    mov     qword [rbx + worker.accept_resume], 0
    cmp     dword [rbx + worker.uring], 0
    jne     .ring
    mov     edx, [rbx + worker.listen_fd]
    mov     ecx, HA_TAG_LISTENER
    mov     esi, EPOLLIN
    call    listener_interest
    mov     edx, [rbx + worker.listen6_fd]
    mov     ecx, HA_TAG_LISTENER6
    mov     esi, EPOLLIN
    call    listener_interest
    jmp     .out
.ring:
    mov     esi, [rbx + worker.listen_fd]
    mov     edx, HA_TAG_LISTENER
    call    arm_listener
    mov     esi, [rbx + worker.listen6_fd]
    mov     edx, HA_TAG_LISTENER6
    call    arm_listener
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; ha_udp_rest: (M4 step 6b) both of the worker's UDP sockets rest for HA_ACCEPT_PAUSE_MS: a receive failed
; past EAGAIN (udp.asm: ENOMEM, the kernel's memory short). The datagrams stay queued and the
; sockets readable, so watched again at once - epoll's level-triggered interest, or a poll armed
; again - they would wake the worker again and again, a core at full CPU for as long as memory
; stays short; pause_accept's reasoning, and its time. epoll: each socket's interest becomes 0;
; io_uring: worker_main's .uring_udp arms no poll again while quicw.resume is set. Both are watched
; again once the rest is over (udp_resume); a second failure during the rest changes nothing. That
; test is for the rest's length, not outcome (mutation testing's V23, equivalent): a second failure
; comes in the same turn under epoll (the other socket's event of the same wait: the same now_ms,
; so the same end), or under io_uring from the other socket's poll, armed before the rest began -
; without the test it would only move the end later, by the time between the two failures.
;   In: rbx = worker (with QUIC; its now_ms current). Clobbers rax, rcx, rdx, rsi, rdi, r8-r11.
; -----------------------------------------------------------------------------
global ha_udp_rest:function hidden (ha_udp_rest.end - ha_udp_rest)
align 16
ha_udp_rest:
    mov     rax, [rbx + worker.quic]
    cmp     qword [rax + quicw.resume], 0
    jne     .out                            ; resting already: its end stays
    mov     rcx, [rbx + worker.now_ms]
    add     rcx, HA_ACCEPT_PAUSE_MS
    mov     [rax + quicw.resume], rcx
    cmp     dword [rbx + worker.uring], 0
    jne     .out
    sub     rsp, 8                          ; aligned for the calls below
    mov     edx, [rax + quicw.udp4]
    mov     ecx, HA_TAG_UDP4
    xor     esi, esi                        ; no events: resting
    call    listener_interest               ; (-1, a family not listening: nothing)
    mov     rax, [rbx + worker.quic]
    mov     edx, [rax + quicw.udp6]
    mov     ecx, HA_TAG_UDP6
    xor     esi, esi
    call    listener_interest
    add     rsp, 8
.out:
    ret
.end:

; -----------------------------------------------------------------------------
; udp_resume: (M4 step 6b) the resting UDP sockets (ha_udp_rest) are watched again: epoll's interest
; is EPOLLIN again, or io_uring's poll is armed (arm_listener: not twice - a poll still armed when
; the rest began stays the one). What waited in their queues is reported at once (a level check)
; and read; if memory is still short, they rest again.
;   In: rbx = worker (with QUIC). Clobbers every caller-saved register. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
udp_resume:
    sub     rsp, 8                          ; rsp aligned for the calls below
    mov     rax, [rbx + worker.quic]
    mov     qword [rax + quicw.resume], 0
    cmp     dword [rbx + worker.uring], 0
    jne     .ring
    mov     edx, [rax + quicw.udp4]
    mov     ecx, HA_TAG_UDP4
    mov     esi, EPOLLIN
    call    listener_interest
    mov     rax, [rbx + worker.quic]
    mov     edx, [rax + quicw.udp6]
    mov     ecx, HA_TAG_UDP6
    mov     esi, EPOLLIN
    call    listener_interest
    jmp     .out
.ring:
    mov     esi, [rax + quicw.udp4]
    mov     edx, HA_TAG_UDP4
    call    arm_listener
    mov     rax, [rbx + worker.quic]
    mov     esi, [rax + quicw.udp6]
    mov     edx, HA_TAG_UDP6
    call    arm_listener
.out:
    add     rsp, 8
    ret

; -----------------------------------------------------------------------------
; arm_listener: under io_uring, a listener's poll is armed (ha_uring_poll, under its tag) unless it
; is armed already or the listener is closed. (M4 step 6a) With two listeners a pause can begin on
; one while the other's poll stays armed (a poll is consumed only by its own completion); its end
; arms both, and a second poll on the armed one would stay for good - every completion of it
; arming one more. worker.listen_armed's bit for the tag says which are armed: set here, cleared
; by the poll's completion (worker_main's .uring_listener). Both tests are for cost, not outcome
; (mutation testing's L4 and L12, equivalent): a second poll on a listener only doubles its
; completions, each finding the backlog the first one's accepts emptied; a poll armed on a closed
; listener's -1 completes at once with EBADF, which .uring_listener drops - but each would be
; work the worker does for nothing, the second on every turn of a single-family server's pause.
; (M4 step 6b) The UDP sockets' polls go through here too (HA_TAG_UDP4, _UDP6: bits 5 and 6): their
; rest (ha_udp_rest) can end while one's poll is still armed, as a listener's pause can.
;   In: rbx = worker, esi = the listener (below 0: closed, nothing done), edx = its tag
;   (HA_TAG_LISTENER, _LISTENER6, (6b) _UDP4 or _UDP6). Clobbers every caller-saved register.
; -----------------------------------------------------------------------------
align 16
arm_listener:
    test    esi, esi
    js      .out
    bt      dword [rbx + worker.listen_armed], edx
    jc      .out                            ; armed: its completion has not come yet
    bts     dword [rbx + worker.listen_armed], edx
    sub     rsp, 8                          ; aligned for the call
    mov     rdi, rbx
    call    ha_uring_poll
    add     rsp, 8
.out:
    ret

; -----------------------------------------------------------------------------
; accept_all: accepts every pending connection of one listener (a new connection per accept4 until
; EAGAIN). When accept4 runs out of descriptors or memory, the worker's listeners rest
; (pause_accept). A new connection has no buffers: it borrows them when it has something to read (buffers.asm), so one that
; never says anything costs its record alone. Each connection keeps its client's address (phase G: httpasm_exchange_peer, and
; the options' tls_select before its handshake, and their connection_refused for one too many): accept4 writes it as part of the call, the kernel
; copying octets it holds anyway, so there is no getpeername later. (Phase G merged into M5's
; branch, 2026-12-12: M4's IPv6 listener gives a sockaddr_in6, so the room is 28 octets. Since
; 2026-12-18 the connection keeps either family whole, as an httpasm_address - an IPv6 client is
; never an IPv4-mapped one, the listener being IPV6_V6ONLY; a proxy with access rules still
; refuses it, its rules' networks being IPv4's (proxy.asm).)
;   In: rbx = worker, r12 = server, edi = the listener ((M4 step 6a) either family's: a connection
;   is the same whatever its family). Keeps rbx, rbp, r12-r15 (r13, r14 saved here). Clobbers the
;   caller-saved registers.
; -----------------------------------------------------------------------------
AA_EVENT    equ 0       ; an epoll_event (12 octets)
AA_ADDRESS  equ 16      ; a sockaddr_in6 (28): either family's address as accept4 writes it
AA_LENGTH   equ 44      ; its socklen_t, in and out
AA_OPTION   equ 48      ; an option value (TCP_NODELAY's)
AA_LISTENER equ 52      ; the listener
AA_FRAME    equ 56      ; two pushes + 56: rsp aligned for the calls (56 = 8 mod 16)
AF_INET6_FAMILY equ 10  ; sockaddr_in6's family (an IPv4 client's sockaddr_in says AF_INET, 2)
align 16
accept_all:
    push    r13
    push    r14
    sub     rsp, AA_FRAME
    mov     [rsp + AA_LISTENER], edi
.next:
    mov     dword [rsp + AA_LENGTH], 28     ; the room (a sockaddr_in6), again for every call
    mov     edi, [rsp + AA_LISTENER]
    lea     rsi, [rsp + AA_ADDRESS]
    lea     rdx, [rsp + AA_LENGTH]
    mov     r10d, SOCK_NONBLOCK | SOCK_CLOEXEC
    mov     eax, SYS_accept4
    syscall
    cmp     rax, -EINTR
    je      .next
    test    eax, eax
    js      .failed
    mov     r13d, eax                       ; the descriptor
    cmp     dword [rbx + worker.stopping], 0
    jne     .refuse
    mov     edi, 1
    mov     esi, conn_size
    call    calloc wrt ..plt
    test    rax, rax
    jz      .refuse
    mov     r14, rax
    mov     [r14 + conn.fd], r13d
    mov     [r14 + conn.worker], rbx
    ; The client's address before anything can ask for it (ha_tls_open's tls_select, below), as
    ; httpasm_exchange_peer reports it: the family and the port as either sockaddr holds them, then
    ; the address by the family (the scope too for IPv6; the rest stays 0: calloc). The IPv6
    ; listener is IPV6_V6ONLY (listen_on), so no IPv4 client comes through it as an IPv4-mapped
    ; address.
    movzx   eax, word [rsp + AA_ADDRESS + 2]  ; the port: at offset 2 in both families
    xchg    al, ah                          ; network to host byte order
    mov     [r14 + conn.peer + httpasm_address.port], ax
    movzx   eax, word [rsp + AA_ADDRESS]    ; sa_family: at 0 in both
    mov     [r14 + conn.peer + httpasm_address.family], ax
    cmp     eax, AF_INET6_FAMILY
    jne     .ipv4
    mov     rax, [rsp + AA_ADDRESS + 8]     ; sockaddr_in6: sin6_addr at 8, network order
    mov     [r14 + conn.peer + httpasm_address.address], rax
    mov     rax, [rsp + AA_ADDRESS + 16]
    mov     [r14 + conn.peer + httpasm_address.address + 8], rax
    mov     eax, [rsp + AA_ADDRESS + 24]    ; sin6_scope_id: a link-local client's interface
    mov     [r14 + conn.peer + httpasm_address.scope_id], eax
    jmp     .addressed
.ipv4:
    mov     eax, [rsp + AA_ADDRESS + 4]     ; sockaddr_in: the address at 4, network order
    mov     [r14 + conn.peer + httpasm_address.address], eax
.addressed:
    ; (2027-01-01) A place for it, where the server has only so many.
    mov     rdi, r12
    xor     esi, esi
    times -(HA_OPEN_TCP != 0) db 0
    mov     ecx, [r12 + server.max_connections]
    call    ha_place_take
    test    eax, eax
    js      .full
    neg     eax
    and     eax, C_COUNTED
    mov     [r14 + conn.flags], eax         ; its to give back, where anybody counts (calloc: no other flag so far)
    ; HTTPS: the connection's TLS layer (tls.asm). A configuration the engine refuses now (edited
    ; since create checked it) or no memory: the connection closes, nothing said.
    cmp     qword [r12 + server.tls], 0
    je      .cleartext
    mov     rdi, r14
    call    ha_tls_open
    test    eax, eax
    jnz     .free_conn
.cleartext:
    ; TCP_NODELAY: responses leave as soon as they are written (each flush is one whole batch). Nagle's algorithm is on by itself, for who wants it.
    test    dword [r12 + server.flags], HTTPASM_SERVER_NAGLE
    jnz     .sockets_own
    mov     dword [rsp + AA_OPTION], 1
    mov     edi, r13d
    mov     esi, IPPROTO_TCP
    mov     edx, TCP_NODELAY
    lea     r10, [rsp + AA_OPTION]
    mov     r8d, 4
    mov     eax, SYS_setsockopt
    syscall
.sockets_own:
    ; The worker's wait: epoll registers it now; io_uring arms its poll at the next
    ; submission (it is pending; its counts belong to this ring).
    cmp     dword [rbx + worker.uring], 0
    jne     .ring
    mov     dword [rsp + AA_EVENT], EPOLLIN | EPOLLRDHUP
    mov     [rsp + AA_EVENT + 4], r14
    mov     edi, [rbx + worker.epfd]
    mov     esi, EPOLL_CTL_ADD
    mov     edx, r13d
    lea     r10, [rsp + AA_EVENT]
    mov     eax, SYS_epoll_ctl
    syscall
    test    eax, eax
    js      .free_conn
    mov     dword [r14 + conn.pad], EPOLLIN | EPOLLRDHUP
    jmp     .joined
.ring:
    mov     eax, [rbx + worker.ring_gen]
    mov     [r14 + conn.ring_gen], eax
    mov     rdi, r14
    call    ha_uring_pending                ; conn.pad stays 0: nothing armed yet
.joined:
    inc     qword [rbx + worker.conn_count]
    ; Its client is waited for from here on: for a handshake, or for the first request.
    mov     qword [r14 + conn.tick], -1     ; (it is open, and nowhere in the wheel yet)
    mov     rdi, r14
    mov     esi, CK_IDLE
    mov     eax, CK_HANDSHAKE
    cmp     qword [r14 + conn.tls], 0
    cmovne  esi, eax
    call    ha_clock_set
    jmp     .next
.full:
    ; One too many: it closes at once, and the program hears whose it was.
    mov     rdi, r12
    lea     rsi, [r14 + conn.peer]
    xor     edx, edx                        ; (it came over TCP)
    call    ha_place_refused
.free_conn:
    mov     rdi, r14
    call    ha_conn_free
.refuse:
    mov     edi, r13d
    mov     eax, SYS_close
    syscall
    jmp     .next
.failed:
    ; EAGAIN: no more. A failure of one connection's own (ECONNABORTED, and the network errors
    ; accept4 passes on) used that connection up: if more wait, the listener is still readable
    ; and the next wait reports it. Out of descriptors or memory, the connection stays queued
    ; and nothing changes until a descriptor frees: the listener rests (pause_accept).
    cmp     eax, -EMFILE
    je      .pause
    cmp     eax, -ENFILE
    je      .pause
    cmp     eax, -ENOBUFS
    je      .pause
    cmp     eax, -ENOMEM
    jne     .done
.pause:
    call    pause_accept
.done:
    add     rsp, AA_FRAME
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; read_ready: a connection's socket is readable (or its peer half-closed). What came is served with that of the turn's other reads,
; as far as these are worth waiting for: here is decided how many make a portion (serve_read). HTTPS (conn.tls): the records land
; in tlsc.tin instead of the input, and ha_tls_read takes them in (tls.asm). What it reads into is borrowed first (ha_read_borrow),
; and goes back at once where the socket had nothing after all. Without memory for that the connection closes: left open, its socket
; would stay readable, and the worker would come back to it for good.
;   In: rbx = worker, rdi = conn, esi = the epoll events. Keeps rbx, rbp, r12-r15 (r13 saved here). Clobbers
;   the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
read_ready:
    push    r13                             ; also aligns rsp for the calls below
    mov     r13, rdi
    test    dword [r13 + conn.flags], C_DRAINING
    jnz     .drain
    test    dword [r13 + conn.flags], C_DEFERRED
    jnz     .deferred_event
    mov     ecx, [rbx + worker.unserved_count]
    test    ecx, ecx
    jz      .first
    ; Others were read before it in this turn. If it joins them, the answer to each comes later by its read and by what its requests take.
    ; Once all these waits together would be more than they are worth (serve_read), the others are served first, and it begins the next portion.
    mov     rax, [rbx + worker.serve_mean]
    shr     rax, HA_SERVE_MEMORY
    add     rax, HA_SERVE_READ
    imul    rax, rcx
    add     rax, [rbx + worker.unserved_waits]
    cmp     rax, [rbx + worker.serve_worth]
    jae     .others_first
    mov     [rbx + worker.unserved_waits], rax
    ; And each of them holds a buffer until it is served. One more for this one, and what the serving needs, or they are served first as
    ; well: with few buffers a worker serves few at a time, and every one all the same.
    mov     rdi, rbx
    mov     esi, HA_SERVE_BUFFERS + 1
    call    ha_buffers_ready
    test    eax, eax
    jz      .joined
.others_first:
    call    serve_read
.first:
    mov     qword [rbx + worker.unserved_waits], 0
.joined:
    mov     rdi, r13
    call    ha_read_borrow                  ; (rdi: the connection)
    test    eax, eax
    jnz     .close
    mov     rax, [r13 + conn.tls]
    test    rax, rax
    jnz     .tls
    mov     rax, [r13 + conn.rlen]
    cmp     rax, [r13 + conn.rcap]
    jb      .read
    ; The input is full: the processing will make room or answer 413/431.
.full:
    mov     rdi, r13
    call    ha_conn_drive
    jmp     .out
.read:
    mov     edi, [r13 + conn.fd]
    mov     rsi, [r13 + conn.rbuf]
    add     rsi, [r13 + conn.rlen]
    mov     rdx, [r13 + conn.rcap]
    sub     rdx, [r13 + conn.rlen]
    xor     r10d, r10d
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .read
    cmp     rax, -EAGAIN
    je      .nothing
    test    rax, rax
    jz      .eof
    js      .close
    add     [r13 + conn.rlen], rax
    INPUT_PROGRESS r13, rax                 ; a body's octets keep it alive, a head's do not
.noted:                                     ; (rax: the octets that came)
    ; Served with the others of its portion (serve_read), unless so much has come that the first of it would be out of the caches by then:
    ; now. An event brings a connection here once at the most, so there is room for all.
    mov     ecx, [rbx + worker.unserved_count]
    mov     [rbx + worker.unserved + rcx * 8], r13
    inc     dword [rbx + worker.unserved_count]
    add     eax, [rbx + worker.unserved_octets]
    mov     [rbx + worker.unserved_octets], eax
    cmp     eax, HA_SERVE_OCTETS
    jb      .out
    call    serve_read
    jmp     .out
.tls:
    ; HTTPS: into tin's room. A full tin waits for the records it holds to be taken in, which the
    ; processing allows once it made room in the input (or answered 413/431) - as a full input.
    mov     rdx, TLS_IN_SIZE
    sub     rdx, [rax + tlsc.tin_len]
    jz      .full
    mov     edi, [r13 + conn.fd]
    mov     rsi, [rax + tlsc.tin]
    add     rsi, [rax + tlsc.tin_len]
    xor     r10d, r10d
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .tls_again
    cmp     rax, -EAGAIN
    je      .nothing
    test    rax, rax
    jz      .eof
    js      .close
    mov     rcx, [r13 + conn.tls]
    add     [rcx + tlsc.tin_len], rax       ; (what the records hold counts, once they are opened: ha_tls_read)
    jmp     .noted
.tls_again:
    mov     rax, [r13 + conn.tls]
    jmp     .tls
.eof:
    ; The peer finished sending (it may have half-closed after its last request and still
    ; read the answer): whatever it sent is answered first, then the connection closes
    ; (ha_conn_drive sees C_PEER_DONE). Deferred answers are waited for, an HTTP/2
    ; connection's included; nothing more can arrive, so neither EPOLLIN nor EPOLLRDHUP is
    ; asked again (both stay raised at the end; ha_conn_drive's flush updates the interest).
    or      dword [r13 + conn.flags], C_PEER_DONE
    mov     rdi, r13
    call    ha_conn_drive
    jmp     .out
.close:
    mov     rdi, r13
    call    ha_conn_close
    jmp     .out
.drain:
    ; After a closing response: read and discard until the peer closes, or the linger ends (ha_conn_expire). (M5's client, C5)
    ; HA_LINGER_READS reads a turn, and what is left is reported again at the next wait, for the readiness is level-triggered: a peer
    ; that sends as fast as it is read had the worker for itself here until 2026-12-25, for as long as it liked - every other
    ; connection of that worker waited, and the linger's end too, which the worker looks at between its turns. (Under io_uring each
    ; of these reads is a turn of its own.)
    ; The kernel throws the octets away itself (MSG_TRUNC, tcp(7)): no buffer is needed, and the input may not be one. The request of a
    ; deferred exchange may lie in it still, of a connection that a TLS failure or an answer without memory ended: its program, on a
    ; thread of its own, would find what the client sent behind the end in the place of the target and the fields that it had looked at before.
    push    r14                             ; (a register that a system call leaves alone; nothing is called with it here)
    mov     r14d, HA_LINGER_READS
.drain_read:
    mov     edi, [r13 + conn.fd]
    xor     esi, esi                        ; (no buffer)
    mov     edx, HA_LINGER_READ
    mov     r10d, MSG_TRUNC
    xor     r8d, r8d
    xor     r9d, r9d
    mov     eax, SYS_recvfrom
    syscall
    cmp     rax, -EINTR
    je      .drain_read
    test    rax, rax
    jle     .drained
    dec     r14d
    jnz     .drain_read
.drained:
    pop     r14
    cmp     rax, -EAGAIN
    je      .nothing
    test    rax, rax
    jle     .close                          ; the peer closed, or its connection broke
.nothing:                                   ; (or its reads are used up: the rest is the next turn's)
    mov     rdi, r13
    call    ha_conn_rest
    jmp     .out
.deferred_event:
    ; Deferred: nothing is read before the answer. What came stays in the socket and is not asked for again until then (C_HELD),
    ; for it would be reported at every wait. With EPOLLRDHUP the peer finished sending, but may still read
    ; the answer (a half-close after the request): keep the connection, stop asking. Its FIN
    ; was seen, not read (C_FIN_SEEN, not C_PEER_DONE): requests it sent after this one wait in
    ; the socket ahead of it, and are read once the answer went. A reset peer comes as
    ; EPOLLERR/EPOLLHUP instead, and closes it (a zombie until the answer).
    or      dword [r13 + conn.flags], C_HELD
    test    esi, EPOLLRDHUP
    jz      .held
    or      dword [r13 + conn.flags], C_FIN_SEEN
    mov     rdi, r13
    call    ha_exchanges_left               ; (2027-01-02) whoever works on its requests may want to know: most clients that do this are gone
.held:
    mov     rdi, r13
    call    ha_set_interest
.out:
    pop     r13
    ret

; -----------------------------------------------------------------------------
; serve_read: a portion: the connections that were read from since the last one are served, all of them, and then all of them send (this file's
; header, "A turn under epoll"). The handler runs in the first part, so its code and data stay in the caches from one request to the next,
; where a send and a receive in between had the kernel's in their place.
;   How many make a portion (read_ready decides it, one by one): a portion less is a switch less between the two, some us (HA_SERVE_SWITCH) that all
; win who are still to be served: those of the turn, and those that will come before the worker rests, for whom as many stand as came since it did
; (worker_main, .events). But an answer that is there waits for the handlers of all that are behind it in its portion. So connections join as long as the
; waits of a portion's answers, added up, stay below what one switch is worth. With quick handlers these are five of a dozen, and all that the turn has on
; a worker that has been busy for a while. With handlers of 50 us, on one that has not, it is one: read, served and sent by itself, as it always was. What a
; connection's requests will take nobody knows; the mean of what they took lately stands for it (worker.serve_mean).
;   Three other rules were built and measured first (docs/DESIGN.md section 7, "a turn's three phases"). A millisecond for any portion: handlers
; of 50 us then had a fifth more at the 99th percentile, at two thirds of a processor. So many us for each connection that is left: those of 20 us
; had 8% more in the median, for all were read before the first was served. And one by one for a while behind a handler that took a millisecond:
; where one of a hundred takes five, the others still waited 4% longer on the average. By the mean they do not.
;   A mean can be wrong, so while a portion is served what is ready leaves once HA_SERVE_US are over. Nor do large answers wait for each other: once
; HA_SERVE_OCTETS are ready they leave, while the caches have them still, and their buffers take the next ones. Each connection would need its
; own otherwise, and none would be read from a cache.
;   In: rbx = worker (.unserved_count may be 0). Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
align 16
serve_read:
    mov     ecx, [rbx + worker.unserved_count]
    test    ecx, ecx
    jz      .none
    dec     ecx
    or      rcx, [rbx + worker.serve_since]
    jz      .lone
    push    rbp                             ; since when the ones that send next are served, us
    push    r13                             ; when the last one was served
    push    r14                             ; how many were served
    push    r15                             ; how many of these sent
    sub     rsp, 8                          ; the octets that wait to be sent; four pushes + 8: aligned for the calls
    xor     r14d, r14d
    xor     r15d, r15d
.begin:
    mov     qword [rsp], 0
    call    ha_up_clock
    mov     rbp, rax
    mov     r13, rax
.serve:
    mov     rdi, [rbx + worker.unserved + r14 * 8]
    inc     r14d
    test    dword [rdi + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .served                         ; closed since: its memory is there until the reap
    call    ha_conn_serve
.served:
    mov     rdi, [rbx + worker.unserved + r14 * 8 - 8]
    mov     rcx, [rdi + conn.wlen]
    sub     rcx, [rdi + conn.wsent]
    add     [rsp], rcx
    call    ha_up_clock
    mov     rcx, rax
    sub     rcx, r13                        ; so long its requests took, and the mean takes them in
    mov     r13, rax
    mov     rdx, [rbx + worker.serve_mean]
    mov     rsi, rdx
    shr     rsi, HA_SERVE_MEMORY
    sub     rdx, rsi
    add     rdx, rcx
    mov     [rbx + worker.serve_mean], rdx
    cmp     r14d, [rbx + worker.unserved_count]
    je      .send
    cmp     qword [rsp], HA_SERVE_OCTETS
    jae     .send
    sub     rax, rbp
    cmp     rax, HA_SERVE_US
    jb      .serve
.send:
    mov     rdi, [rbx + worker.unserved + r15 * 8]
    inc     r15d
    test    dword [rdi + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .sent
    call    ha_conn_drive
.sent:
    cmp     r15d, r14d
    jb      .send
    cmp     r14d, [rbx + worker.unserved_count]
    jne     .begin
    add     [rbx + worker.serve_since], r14
    mov     qword [rbx + worker.unserved_count], 0  ; (.unserved_octets with it)
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     rbp
.none:
    ret
.lone:
    ; It is the only one of its turn, as most are on a worker that has little to do: nobody waits, and nobody looks at the clock. (The mean does
    ; not hear of it. It is for those that come together, and hears of all of these.)
    mov     rdi, [rbx + worker.unserved]
    mov     [rbx + worker.unserved_count], rcx      ; 0, and .unserved_octets with it
    inc     qword [rbx + worker.serve_since]
    test    dword [rdi + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .none
    jmp     ha_conn_drive                   ; which serves it as well (a tail call: it keeps to this contract)

; -----------------------------------------------------------------------------
; handle_completions: takes every response other threads posted for deferred exchanges, in
; posting order, and answers with each - (M4 step 8) and every HTTP/2 promise they posted
; (EK_H2_PROMISE: ha_h2_promised), (8b) every HTTP/3 one (EK_H3_PROMISE: ha_h3_promised), in that
; same order, so a promise goes before any answer posted after it. A TCP exchange's answer (EK_TCP:
; HTTP/1.1's, or an HTTP/2 stream's) goes through ha_completion_apply (phase G, merged into M5's
; branch on 2026-12-12), whose steps an answer given inside an upstream done() shares.
; The program's word on a client's certificate comes this way as well (EK_TLS: ha_tls_answered; over QUIC EK_TLS_QUIC: ha_qd_judged), and its connection goes on with it.
;   A connection on which other answers are owed still is driven once the whole batch was applied, for they may be in it: the answers
; of an HTTP/2 connection's streams leave in one send. (Until 2026-12-27 each was sent by itself, a system call and a segment an
; answer, which is nearly all that a small answer costs.) So do those of requests that an HTTP/1.1 client pipelined and that were handed
; over together (struc ahead). One that waits for no other, as HTTP/1.1's else, or has
; HA_OUTPUT_GATHER octets to send, is driven at once.
;   In: rbx = worker. Keeps rbx, rbp, r12-r15 (r13-r15 saved here). Clobbers the caller-saved
;   registers.
; -----------------------------------------------------------------------------
HC_DUE      equ 0       ; the connections to drive (conn.due_next), the last one added first
HC_FRAME    equ 16      ; three pushes + 16: rsp is 16-byte aligned for the calls
align 16
handle_completions:
    push    r13
    push    r14
    push    r15
    sub     rsp, HC_FRAME
    mov     qword [rsp + HC_DUE], 0
    ; (M5's client, C0) Requests posted to this worker from other threads (httpasm_upstream_post)
    ; ride the same wake as posted answers: taken here, so every call - a wake, a busy turn's end, the
    ; exit - starts them too (ha_up_posted: each to its pool, or failed when the worker's upstream
    ; side has closed).
    call    ha_up_posted
    xor     eax, eax
    xchg    rax, [rbx + worker.queue]       ; take the whole stack at once (xchg is atomic)
    ; The stack is newest first: reverse it.
    xor     r14d, r14d
.reverse:
    test    rax, rax
    jz      .reversed
    mov     rcx, [rax + completion.next]
    mov     [rax + completion.next], r14
    mov     r14, rax
    mov     rax, rcx
    jmp     .reverse
.reversed:
    test    r14, r14
    jz      .drive
    mov     r15, r14
    mov     r14, [r15 + completion.next]
    ; (M4 step 6b) A QUIC exchange's answer (hq-interop's): its .conn is a QUIC connection, whose
    ; count of owed answers, stream and zombie state hq.asm keeps - none of the TCP steps below
    ; applies. Its stream is written (or the answer dropped, the stream gone), and the connection
    ; sends in this turn's QUIC output. (M4 step 7c) HTTP/3's (EK_H3) likewise, through h3.asm.
    cmp     dword [r15 + completion.kind], EK_QUIC
    je      .quic
    cmp     dword [r15 + completion.kind], EK_H3
    je      .h3
    cmp     dword [r15 + completion.kind], EK_H2_PROMISE
    je      .promise
    cmp     dword [r15 + completion.kind], EK_H3_PROMISE
    je      .h3_promise
    cmp     dword [r15 + completion.kind], EK_TLS
    je      .judged
    cmp     dword [r15 + completion.kind], EK_TLS_QUIC
    je      .judged_quic
    ; A TCP exchange's answer: ha_completion_apply's steps, its connection driven below.
    mov     r13, [r15 + completion.conn]
    mov     rdi, r15
    call    ha_completion_apply             ; (which frees it)
    test    eax, eax
    jnz     .reversed                       ; it waits for its turn: nothing new to send
.applied:
    ; r13: a connection with something new in its output - or closed, its client gone (a zombie, as long as an answer was owed on it: a
    ; drive would do nothing for it, and is spared).
    test    dword [r13 + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .reversed
    cmp     dword [r13 + conn.deferred], 0
    je      .now                            ; nothing more to gather
    mov     rax, [r13 + conn.wlen]
    sub     rax, [r13 + conn.wsent]
    cmp     rax, HA_OUTPUT_GATHER
    jae     .now
    test    dword [r13 + conn.flags], C_DRIVE_DUE
    jnz     .reversed                       ; on the list already
    or      dword [r13 + conn.flags], C_DRIVE_DUE
    mov     rax, [rsp + HC_DUE]
    mov     [r13 + conn.due_next], rax
    mov     [rsp + HC_DUE], r13
    jmp     .reversed
.now:
    mov     rdi, r13                        ; (on the list or not: a drive with nothing to do costs little)
    call    ha_conn_drive
    jmp     .reversed
.judged:
    mov     r13, [r15 + completion.conn]
    mov     rdi, r15
    call    ha_tls_answered
    mov     rdi, r15
    call    free wrt ..plt
    jmp     .applied
.judged_quic:
    mov     rdi, r15
    call    ha_qd_judged                    ; (what it sends goes with this turn's QUIC output)
    mov     rdi, r15
    call    free wrt ..plt
    jmp     .reversed
.quic:
    mov     rdi, r15
    call    ha_hq_completion                ; (rbx = the worker; the completion stays ours to free)
    mov     rdi, r15
    call    free wrt ..plt
    jmp     .reversed
.h3:
    mov     rdi, r15
    cmp     dword [r15 + completion.part], 0
    jne     .h3_part
    call    ha_h3_completion                ; (likewise)
    mov     rdi, r15
    call    free wrt ..plt
    jmp     .reversed
.h3_part:
    call    ha_h3_part                      ; (which frees it, or keeps it until the client has it)
    jmp     .reversed
.promise:
    ; (M4 step 8) An HTTP/2 promise posted from another thread (httpasm_exchange_push after a
    ; defer): no answer, so nothing is counted down - the promised exchange's own answer is owed
    ; from now on (ha_h2_promised counts it up). The PUSH_PROMISE leaves with the connection's
    ; output; a zombie's promise is detached instead, its client gone.
    mov     r13, [r15 + completion.conn]
    mov     rdi, r13
    mov     rsi, r15
    call    ha_h2_promised
    mov     rdi, r15
    call    free wrt ..plt
    jmp     .applied
.h3_promise:
    ; (M4 step 8b) An HTTP/3 promise posted from another thread: as HTTP/2's, nothing is counted down - the promised
    ; exchange's answer is owed from now on (ha_h3_promised counts it up). Its PUSH_PROMISE joins its request stream's
    ; frames, written now or carried by the answer, and the connection sends in this turn's QUIC output (h3.asm pends
    ; it); a zombie's promise is detached instead, its client gone.
    mov     rdi, r15
    call    ha_h3_promised                  ; (rbx = the worker; the completion stays ours to free)
    mov     rdi, r15
    call    free wrt ..plt
    jmp     .reversed
.drive:
    ; The batch is applied. One that closed since (its own drive's failed send) is passed over: its memory is there until the reap, but
    ; not its HTTP/2 state, and its input may have a part of a frame.
    mov     rdi, [rsp + HC_DUE]
    test    rdi, rdi
    jz      .out
    mov     rax, [rdi + conn.due_next]
    mov     [rsp + HC_DUE], rax
    and     dword [rdi + conn.flags], ~C_DRIVE_DUE
    test    dword [rdi + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .drive
    call    ha_conn_drive
    jmp     .drive
.out:
    add     rsp, HC_FRAME
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; ha_completion_apply: one deferred exchange's answer reaches its connection, on the connection's
; worker. Posted by another thread (handle_completions), or built on the worker itself by
; httpasm_exchange_respond inside an upstream done() (upstream.asm), which needs no post: the
; steps are the same.
;   - Its client gone (a zombie): the answer is dropped, what was lent to it is over, and the connection released once no
;     answer is outstanding on it any more.
;   - HTTP/2: the worker encodes and frames it on its stream (ha_h2_completion; a stream detached
;     meanwhile is freed and the answer dropped).
;   - HTTP/1.1: the serialized response goes after the output (behind that its content, where it was lent), the message leaves the input, and
;     reading resumes. No memory for it: the connection closes, since its client could never get
;     the answer - once what its output holds is sent: answers before this one, which their
;     handlers were told had gone. (Until 2026-12-26 it closed outright, and an answer that the
;     socket had not taken yet, or whose SEND io_uring had not begun, was lost with it.)
;   The connection is not driven here: nothing of the answer goes, and no pipelined request is handled, before the caller drives it.
;   handle_completions does so once for all the answers of its batch, and an upstream done() is followed by its drive, so that no
;   handler runs nested inside another's callback.
;   A part of an answer goes to parts.asm (ha_part_taken).
;   In: rdi = the completion, which nobody may read any more afterwards: it is freed here, unless it was lent (completion.lent). Out: eax = 0,
;   or 1: it answers a pipelined request whose turn has not come (ha_ahead_answered), its connection keeps it, and there is nothing new to
;   send. Clobbers the caller-saved registers. Keeps rbx, rbp, r12-r15.
; -----------------------------------------------------------------------------
global ha_completion_apply:function hidden (ha_completion_apply.end - ha_completion_apply)
align 16
ha_completion_apply:
    cmp     dword [rdi + completion.part], 0
    jne     ha_part_taken                   ; (a tail call: it keeps to this contract)
    push    rbx
    push    r12
    push    r13
    push    r15
    sub     rsp, 8                          ; four pushes + 8: aligned for the calls
    mov     r15, rdi                        ; the completion
    mov     r12d, [r15 + completion.lent]   ; (asked now: the room it may lie in goes back with its request. It would read the same behind
                                            ; that, for nobody takes the memory before this returns, but it is not ours to read any more)
    mov     r13, [r15 + completion.conn]
    mov     rbx, [r13 + conn.worker]
    dec     dword [r13 + conn.deferred]     ; one answer fewer outstanding on its connection
    cmp     qword [r15 + completion.stream], 0
    jne     .h2
    test    dword [r13 + conn.flags], C_ZOMBIE
    jz      .live                           ; else its client is gone: the response is dropped, and the
                                            ; connection after this batch
    mov     rdi, [r15 + completion.loan]
    mov     rsi, rbx
    call    ha_loan_over
.zombie_answered:
    cmp     dword [r13 + conn.deferred], 0
    jne     .out                            ; HTTP/2: other streams' answers still to come
    dec     qword [rbx + worker.zombies]
    mov     rdi, r13
    call    ha_conn_release
    jmp     .out
.h2:
    ; An HTTP/2 stream's answer: the worker encodes and frames it (a stream detached meanwhile
    ; is freed and the answer dropped).
    mov     rdi, r13
    mov     rsi, r15
    call    ha_h2_completion
    test    dword [r13 + conn.flags], C_ZOMBIE
    jnz     .zombie_answered
    jmp     .out
.live:
    cmp     qword [r13 + conn.ahead], 0
    jne     .ahead
    and     dword [r13 + conn.flags], ~(C_DEFERRED | C_HELD)
    mov     dword [r13 + conn.exchange + exchange.state], X_RESPONDED
    mov     rdi, r13
    mov     rsi, r15
    call    ha_conn_append
    test    eax, eax
    jnz     .append_failed
    cmp     dword [r15 + completion.close], 0
    je      .appended
    or      dword [r13 + conn.flags], C_CLOSE_AFTER
.appended:
    mov     rdi, r13
    call    ha_conn_finish
    mov     rdi, r13
    call    ha_set_interest                 ; reading resumes
    jmp     .out
.append_failed:
    ; No memory for the response: the client can never get it, so the connection closes behind its
    ; output rather than leave it waiting (no longer deferred: no zombie either).
    or      dword [r13 + conn.flags], C_CLOSE_AFTER
.out:
    test    r12d, r12d
    jnz     .taken
    mov     rdi, r15
    call    free wrt ..plt
.taken:
    xor     eax, eax
.kept:
    add     rsp, 8
    pop     r15
    pop     r13
    pop     r12
    pop     rbx
    ret
.ahead:
    ; One of several requests that were handed over together.
    mov     rdi, r13
    mov     rsi, r15
    call    ha_ahead_answered
    test    eax, eax
    jz      .out
    jmp     .kept
.end:

; -----------------------------------------------------------------------------
; refresh_clock: the worker's monotonic now, and its Date value when the second changed; (M4 step
; 6b) with QUIC, its microsecond clock too (ha_qd_now): the datagrams the turn's events bring are
; handed to their connections with it (an acknowledgment's arrival time, an RTT sample's end).
;   In: rbx = worker. Clobbers caller-saved registers. The 24-octet frame aligns rsp for the
;   calls (entered with rsp 8 past a 16-octet boundary).
; -----------------------------------------------------------------------------
align 16
refresh_clock:
    sub     rsp, 24
    call    read_clock
    mov     edi, CLOCK_REALTIME_COARSE
    mov     rsi, rsp
    call    clock_gettime wrt ..plt
    mov     rax, [rsp]
    cmp     rax, [rbx + worker.date_second]
    je      .dated
    mov     qword [rbx + worker.date_second], -1    ; no second while it is written: other threads read it (ha_date_now)
    lea     rdi, [rbx + worker.date]
    call    ha_date_format
    mov     [rbx + worker.date_second], rax
.dated:
    cmp     qword [rbx + worker.quic], 0
    je      .out
    call    ha_qd_now
.out:
    add     rsp, 24
    ret

; -----------------------------------------------------------------------------
; read_clock: the worker's monotonic now, and its clients' time (worker.clients_ms). That stands still while the worker is held up: whoever had it, a handler of the program's or the machine, which gave it no
;   processor or stood still itself, had it in the place of its clients. They have sent what they owe meanwhile, and nobody has read it: a turn reads for HA_EVENTS of them, and by the machine's time
;   the others would be late before their turn comes.
;   - A turn counts for a tick at the most. So a program whose every handler takes 100 ms has its clients' time pass more slowly, and never stops it: who holds a connection and does nothing is found out all the
;     same.
;   - A wait that is over more than a tick behind its end counts up to a tick before that end, so that nobody's time is over as the worker comes back, which may find no event for a start (a process that was
;     stopped and goes on has EINTR from its wait): the next one finds what came. But for a tick at the least, or a worker that is late each time would never get there.
;     (ASP.NET Core's Kestrel leaves such time out where it judges a pace, for the same reason: TimeoutControl, "the result of server resource starvation".)
;   Called behind every wait (refresh_clock) and before the next one. In: rbx = worker (.now_ms: when this was done last; .due_ms: the same, or the end of the wait that began then). Clobbers every caller-saved
;   register. Called with rsp 16-byte aligned.
; -----------------------------------------------------------------------------
align 16
read_clock:
    sub     rsp, 8
    call    monotonic_ms
    add     rsp, 8
    mov     rcx, [rbx + worker.due_ms]
    lea     rdx, [rcx + HA_TICK_MS]
    cmp     rax, rdx
    jbe     .in_time                        ; (a wait is over long before its end, as a rule)
    sub     rcx, [rbx + worker.now_ms]      ; how long the wait was to be; 0: this was a turn
    sub     rcx, HA_TICK_MS
    mov     edx, HA_TICK_MS
    cmp     rcx, rdx
    cmovl   rcx, rdx                        ; (signed: how much of it counts)
    add     rcx, [rbx + worker.now_ms]
    mov     rdx, rax
    sub     rdx, rcx
    add     [rbx + worker.held_ms], rdx     ; and the rest does not
.in_time:
    mov     [rbx + worker.now_ms], rax
    mov     [rbx + worker.due_ms], rax
    sub     rax, [rbx + worker.held_ms]
    mov     [rbx + worker.clients_ms], rax
    ret

; -----------------------------------------------------------------------------
; begin_stop: closes the listeners and every connection between requests - (M4 step 6b) QUIC's
; with nothing in progress too -; the rest finish.
;   In: rbx = worker. Clobbers the caller-saved registers.
; -----------------------------------------------------------------------------
align 16
begin_stop:
    sub     rsp, 8                          ; aligned for the calls below
    mov     dword [rbx + worker.stopping], 1
    mov     rax, [rbx + worker.now_ms]
    add     rax, HA_STOP_GRACE_MS
    mov     [rbx + worker.stop_deadline], rax
    cmp     dword [rbx + worker.uring], 0
    je      .epoll
    ; io_uring: a listener's poll holds its file, so the socket would outlive its descriptor
    ; (and keep taking connections into its queue through SO_REUSEPORT). The polls go first,
    ; submitted at once; their removals complete inside that call. (M4 step 6a: one per family
    ; that listens; a removal of a tag never armed - a family not listening, a listener resting in
    ; pause_accept - completes with ENOENT, which nothing reads. Since the shutdown below ends a
    ; listener's listening whoever holds its file, a removal no longer decides an outcome -
    ; mutation testing's L11, equivalent: left armed, the shut listener's poll completes with
    ; POLLHUP and .uring_listener's accept on the closed descriptor fails with EBADF, unread. Kept,
    ; so the ring holds nothing of a listener once it is closed.)
    mov     rdi, rbx
    mov     esi, HA_TAG_LISTENER
    call    ha_uring_unpoll
    mov     rdi, rbx
    mov     esi, HA_TAG_LISTENER6
    call    ha_uring_unpoll
    mov     rdi, rbx
    call    ha_uring_submit
    jmp     .close_listener
.epoll:
    ; epoll: the listeners leave the interest list by hand before their close, as each connection
    ; does (ha_conn_close says why): a fork's copy of a listener would keep it registered and
    ; listening, and every connection the kernel queued on that copy would make it readable
    ; again at once - the worker spinning through the stop's grace, accept4 on a closed
    ; descriptor each time (tests/native/forks.c). (A paused listener is registered too: its
    ; interest is 0, pause_accept. A family not listening has -1: EBADF, nothing.)
    mov     edi, [rbx + worker.epfd]
    mov     esi, EPOLL_CTL_DEL
    mov     edx, [rbx + worker.listen_fd]
    xor     r10d, r10d                      ; no event (DEL takes NULL since Linux 2.6.9)
    mov     eax, SYS_epoll_ctl
    syscall
    mov     edi, [rbx + worker.epfd]
    mov     esi, EPOLL_CTL_DEL
    mov     edx, [rbx + worker.listen6_fd]
    xor     r10d, r10d
    mov     eax, SYS_epoll_ctl
    syscall
.close_listener:
    ; The listener stops listening before its descriptor goes. A close() ends a socket only with
    ; its last descriptor, and every fork() copies them all: a child holds the listener until it
    ; execs (a .NET application's Process.Start, a test suite's tools; CLOEXEC acts at the exec
    ; alone) - for its whole life if it never execs. Meanwhile the socket keeps listening in the
    ; port's SO_REUSEPORT group: the kernel queues a share of new connections on it (after a
    ; restart, beside the new listeners), which nobody accepts, and resets them when the copy
    ; closes. shutdown(SHUT_RD) acts on the socket itself, whoever holds it: Linux's
    ; inet_shutdown turns a listener's shut read side into a disconnect - the socket leaves the
    ; listening hash and its group at once, its queue reset (as the close would reset it). Its
    ; interest went first (epoll's DEL, io_uring's poll removal above): the shut socket reports
    ; EPOLLHUP, which a registration still in place would return at every wait.
    ; (tests/native/forks.c, scenarios 2 and 3.) The answer is not looked at: the close follows.
    ; (M4 step 6a: each family's listener; one not listening is -1 and skipped.)
%macro STOP_LISTENER 1
    mov     edi, [rbx + %1]
    test    edi, edi
    js      %%gone
    mov     esi, SHUT_RD
    mov     eax, SYS_shutdown
    syscall
    mov     edi, [rbx + %1]
    mov     eax, SYS_close
    syscall
    mov     dword [rbx + %1], -1
%%gone:
%endmacro
    STOP_LISTENER worker.listen_fd
    STOP_LISTENER worker.listen6_fd
    call    close_idle
    mov     rdi, rbx                        ; (phase G) idle upstream connections close too (upstream.asm)
    call    ha_up_stop
    ; (M4 step 6b) QUIC: no connection starts from now on (quic_driver.asm reads worker.stopping),
    ; and every connection with nothing in progress closes (CONNECTION_CLOSE with NO_ERROR, sent in
    ; this turn's output); the others close as their exchanges end (worker_main's .expired) or at
    ; the grace's end. The UDP sockets stay open: the closes leave on them, and the connections
    ; still finishing answer on them until the worker exits (close_worker closes them then). The
    ; call says the stop's moment: the same pass (ha_qd_settle, one body) runs again at this
    ; turn's end, so without it the closes would leave one turn later, at once (mutation testing's
    ; V12 of step 6b: equivalent in outcome).
    cmp     qword [rbx + worker.quic], 0
    je      .out
    call    ha_qd_stop
.out:
    add     rsp, 8
    ret

; close_idle: closes every connection with no request in progress and nothing to send (an
; HTTP/2 one says GOAWAY as it closes: ha_conn_close). An HTTP/2 connection gets a graceful
; stop's notice first, once (ha_h2_notice: GOAWAY with the last stream 2^31 - 1, then a PING,
; RFC9113-6.8-18), so its client opens nothing new; a later call closes it once its streams are
; done and the PING has come back, the round trip after which no request of the client's can
; still be on its way. Called only while the worker is stopping.
;   Each open connection is in the wheel (clock.asm), so it goes through that slot by slot. One that the notice moves into an earlier slot is not seen again, and one that it moves
; into a later one is, to no effect.
;   In: rbx = worker. Keeps rbx, rbp, r12-r15 (r13-r15 saved here).
align 16
close_idle:
    push    r13
    push    r14
    push    r15                             ; three pushes: aligned for the calls below
    xor     r15d, r15d                      ; the slot
.slot:
    mov     r13, [rbx + worker.wheel + r15 * 8]
.next:
    test    r13, r13
    jz      .slot_done
    mov     r14, [r13 + conn.wheel_next]    ; the close unlinks r13
    cmp     dword [r13 + conn.state], CS_HEAD
    jne     .skip
    cmp     qword [r13 + conn.rlen], 0
    jne     .skip
    mov     rax, [r13 + conn.tls]
    test    rax, rax
    jz      .not_judged
    test    dword [rax + tlsc.flags], TC_HELD
    jnz     .idle                           ; whose certificate the program is judging is in its handshake still, where everybody is closed; the
                                            ; program may well take longer for it than the stop has
.not_judged:
    test    dword [r13 + conn.flags], C_DEFERRED | C_WANT_WRITE | C_SEND_QUEUED
    jnz     .skip                           ; output waits: the socket's (epoll) or the ring's
    cmp     dword [r13 + conn.deferred], 0
    jne     .skip                           ; HTTP/2: a stream's answer is still to come
    H2_STATE_KEPT rax, r13                  ; (a folded one is told of the stop as every other: a request may be on its way to it)
    jz      .idle
    cmp     dword [rax + h2.stream_count], 0
    jne     .skip                           ; HTTP/2: requests in progress
    ; Idle HTTP/2: it closes only once the notice's PING came back (ha_h2_notice), or when the
    ; client is leaving or the connection is closing anyway; until then a request may still be
    ; on its way, and it would be refused. A client that never answers is closed at the stop's
    ; deadline (.force in worker_main), like any connection still open then.
    test    dword [rax + h2.flags], H2F_NOTICE_ACKED | H2F_CLOSING | H2F_GOAWAY_RECEIVED
    jz      .skip
.idle:
    mov     rdi, r13
    call    ha_conn_close
    jmp     .advance
.skip:
    ; Kept open for its requests: an HTTP/2 client is told the stop has begun (once; the
    ; notice may close the connection when its flush fails, which r14 already stepped past).
    mov     rdi, r13
    call    ha_h2_notice                    ; nothing for HTTP/1.1
.advance:
    mov     r13, r14
    jmp     .next
.slot_done:
    inc     r15d
    cmp     r15d, HA_WHEEL_SLOTS
    jb      .slot
    pop     r15
    pop     r14
    pop     r13
    ret

; -----------------------------------------------------------------------------
; worker_main: a worker thread's loop (see this file's header).
;   In: rdi = worker (pthread's argument). Out: rax = NULL.
; -----------------------------------------------------------------------------
align 16
worker_main:
    push    rbx
    push    rbp
    push    r12
    push    r13
    push    r14
    push    r15
    sub     rsp, 8
    mov     rbx, rdi
    mov     r12, [rbx + worker.server]
    mov     dword [rbx + worker.up_closed], 0   ; a start again after a stop: upstream calls may start
    mov     dword [rbx + worker.no_pwait2], 0   ; (M5's client, C4a) epoll_pwait2 is tried again at each start
    mov     qword [rbx + worker.serve_mean], 0  ; (serve_read) nobody knows yet how long requests take
    mov     rdi, rbx
    call    ha_pools_open                       ; (C5) no pool yet
    ; (C3e; C4g) A client engine's worker starts as any thread does and schedules itself by what it does (upstream.asm's up_schedule). A
    ; thread inherits its starter's policy: one the program chose, whatever it is, is the program's, and SCHED_BATCH is then never tried.
    mov     dword [rbx + worker.policy], SCHED_OTHER
    mov     qword [rbx + worker.sched_from], 0  ; (as the last wait of a run before left it, ha_up_awake: mutation testing's US26 of C4g)
    mov     dword [rbx + worker.sched_rest], HA_SCHED_REST_MS
    xor     edi, edi                        ; this thread
    mov     eax, SYS_sched_getscheduler
    syscall
    cmp     eax, 1                          ; (CF: 0, SCHED_OTHER; a refusal, -errno, is no SCHED_OTHER either)
    cmc
    sbb     rax, rax
    mov     [rbx + worker.sched_at], rax    ; 0, or -1
    mov     rax, -2 * HA_TICK_MS
    mov     [rbx + worker.due_ms], rax      ; (later than any moment: nobody held up a worker that did not run)
    mov     qword [rbx + worker.held_ms], 0
    call    refresh_clock
    ; The wheel turns from now on, with nobody in it: a worker that ends has closed every connection.
    mov     rax, [rbx + worker.clients_ms]
    shr     rax, HA_TICK_BITS
    mov     [rbx + worker.wheel_at], rax
    mov     qword [rbx + worker.wheel_first], -1
    cmp     dword [rbx + worker.uring], 0
    je      .wait
    ; io_uring: the listeners' and the eventfd's polls, armed once here and again after each
    ; completion (one-shot, as every poll of the ring; level-checked when armed). (M4 step 6a:
    ; each family's listener that is open - arm_listener skips one that is not.)
    mov     esi, [rbx + worker.listen_fd]
    mov     edx, HA_TAG_LISTENER
    call    arm_listener
    mov     esi, [rbx + worker.listen6_fd]
    mov     edx, HA_TAG_LISTENER6
    call    arm_listener
    mov     rdi, rbx
    mov     esi, [rbx + worker.wake_fd]
    mov     edx, HA_TAG_WAKE
    call    ha_uring_poll
    ; (M4 step 6b) Each UDP socket's poll too (one-shot as the others: armed again after each
    ; completion, .uring_udp), through arm_listener: a rest's end (udp_resume) arms them as a
    ; pause's end arms the listeners, never twice. (A family not listening is -1: skipped.)
    mov     rax, [rbx + worker.quic]
    test    rax, rax
    jz      .wait
    mov     esi, [rax + quicw.udp4]
    mov     edx, HA_TAG_UDP4
    call    arm_listener
    mov     rax, [rbx + worker.quic]
    mov     esi, [rax + quicw.udp6]
    mov     edx, HA_TAG_UDP6
    call    arm_listener
    ; (M4 step 11b) The AF_XDP socket's poll, when the worker has one: armed as the UDP sockets' are, and again after
    ; each completion (.uring_xsk).
    mov     rax, [rbx + worker.quic]
    mov     rax, [rax + quicw.xsk]
    test    rax, rax
    jz      .wait
    mov     esi, [rax + xsk.fd]
    mov     edx, HA_TAG_XSK
    call    arm_listener

.wait:
    ; The turn is over, and nothing half done: programs hear of what they wait for (flows_tell), and of the content that they lent and that nothing reads any more (loan.asm). (Whatever they
    ; answer in done() is posted, and .announce finds it.)
    cmp     qword [rbx + worker.flows], 0
    je      .flows_told
    call    flows_tell
.flows_told:
    cmp     qword [rbx + worker.loans_over], 0
    je      .loans_told
    mov     rdi, rbx
    call    ha_loans_tell
.loans_told:
    call    read_clock                      ; how long the turn took, and when the wait begins
    ; The timeout: the next connection that is to be looked at (the wheel: clock.asm), or the earliest of the upstream timers and ticks
    ; (upstream.asm: they keep their own heap, and are kept to the ms) -
    ; or none at all; a resting listener's return (pause_accept); while stopping, the grace's
    ; end too.
    mov     rdi, rbx
    call    ha_up_deadline                  ; rax = monotonic ms, or -1 (keeps rbx, rbp, r12-r15)
    mov     r13, -1
    cmp     rax, -1
    je      .wheel
    mov     r13, rax
    sub     r13, [rbx + worker.now_ms]
    jns     .wheel
    xor     r13d, r13d
.wheel:
    mov     rdi, rbx
    call    ha_wheel_wait                   ; rax = ms, or -1
    mov     rdx, r13
    cmp     rax, rdx
    cmovb   rdx, rax                        ; (unsigned: none, -1, is later than any)
    mov     rax, [rbx + worker.accept_resume]
    test    rax, rax
    jz      .accepting
    sub     rax, [rbx + worker.now_ms]
    jns     .pause_left
    xor     eax, eax
.pause_left:
    cmp     rdx, -1
    je      .take_pause
    cmp     rax, rdx
    jae     .accepting
.take_pause:
    mov     rdx, rax
.accepting:
    ; The next look at the buffers it keeps (ha_buffers_trim), while it keeps any.
    mov     rax, [rbx + worker.buffer_due]
    test    rax, rax
    jz      .buffers_looked
    sub     rax, [rbx + worker.now_ms]
    jns     .look_left
    xor     eax, eax
.look_left:
    cmp     rax, rdx
    jae     .buffers_looked                 ; (unsigned: none, -1, is later than any)
    mov     rdx, rax
.buffers_looked:
    ; The next look at the HTTP/2 connections that may be folded (ha_h2_look), while there are any.
    mov     rax, [rbx + worker.h2_due]
    test    rax, rax
    jz      .states_looked
    sub     rax, [rbx + worker.now_ms]
    jns     .fold_left
    xor     eax, eax
.fold_left:
    cmp     rax, rdx
    jae     .states_looked
    mov     rdx, rax
.states_looked:
    ; (M4 step 6b) Resting UDP sockets' return (ha_udp_rest), as a resting listener's.
    mov     rax, [rbx + worker.quic]
    test    rax, rax
    jz      .receiving
    mov     rax, [rax + quicw.resume]
    test    rax, rax
    jz      .receiving
    sub     rax, [rbx + worker.now_ms]
    jns     .rest_left
    xor     eax, eax
.rest_left:
    cmp     rdx, -1
    je      .take_rest
    cmp     rax, rdx
    jae     .receiving
.take_rest:
    mov     rdx, rax
.receiving:
    cmp     dword [rbx + worker.stopping], 0
    je      .timeout_set
    mov     rax, [rbx + worker.stop_deadline]
    sub     rax, [rbx + worker.now_ms]
    jns     .grace_left
    xor     eax, eax
.grace_left:
    cmp     rdx, -1
    je      .take_grace
    cmp     rax, rdx
    jae     .timeout_set
.take_grace:
    mov     rdx, rax
.timeout_set:
    ; Events that the ring had no room for: its taker is behind, and they are tried again soon.
    cmp     qword [rbx + worker.flows], 0
    je      .timeout_known
    mov     eax, 1
    cmp     rdx, rax
    cmova   rdx, rax                        ; (unsigned: none, -1, is later than any)
.timeout_known:
    cmp     rdx, 0x7FFFFFFF
    jbe     .timeout_ok
    cmp     rdx, -1
    je      .timeout_ok
    mov     edx, 0x7FFFFFFF
.timeout_ok:
    ; Who comes back from the wait later than that was held up (read_clock). (Without a timeout nobody is waited for; its lower half, 49 days, does as well as any.)
    mov     eax, edx
    add     [rbx + worker.due_ms], rax
    ; (M5's client, C4g) Under SCHED_BATCH a wait is timed now and then: whether the worker is woken late.
    cmp     dword [rbx + worker.policy], SCHED_BATCH
    jne     .announce
    mov     rdi, rbx
    mov     rsi, rdx
    call    ha_up_look
    mov     rdx, rax
.announce:
    ; Wake only when asleep (ha_notify_worker): announce the sleep first - xchg is a full
    ; barrier, so the look at the queue below cannot happen before the store - then look at the
    ; answers' stack once more. One posted meanwhile turns the wait into a poll that returns at
    ; once (its poster may have seen the flag clear and rung nothing); the turn's end takes it.
    mov     eax, HA_ASLEEP
    xchg    eax, [rbx + worker.sleeping]
    ; (M5's client, C0) Requests posted to this worker (worker.up_posted) follow the same protocol:
    ; either stack non-empty makes the wait a poll.
    mov     rcx, [rbx + worker.queue]
    or      rcx, [rbx + worker.up_posted]
    jz      .sleep
    xor     edx, edx
.sleep:
    cmp     qword [rbx + worker.quic], 0
    jne     .quic_wait                      ; (M4 step 6b) to the microsecond
    cmp     qword [rbx + worker.uquic], 0
    jne     .quic_wait                      ; (M5's client, C4a) as an HTTP/3 upstream's timers are
    cmp     dword [rbx + worker.uring], 0
    jne     .uring_wait
.epoll_wait:
    mov     edi, [rbx + worker.epfd]
    lea     rsi, [rbx + worker.events]
    mov     r10d, edx
    mov     edx, HA_EVENTS
    mov     eax, SYS_epoll_wait
    syscall
    mov     ebp, eax
    test    ebp, ebp
    jns     .woken
    xor     ebp, ebp                        ; EINTR: no events
.woken:
    ; Awake: posters stop ringing until the next announcement (one that said it would ring just before
    ; this writes the eventfd once more, which only makes a later wait return at once).
    mov     dword [rbx + worker.sleeping], 0
    call    refresh_clock
    cmp     qword [rbx + worker.sched_from], 0
    je      .events
    mov     rdi, rbx
    call    ha_up_awake                     ; (C4g) the wait was timed
.events:
    xor     r15d, r15d
    ; What a switch less is worth in this turn (serve_read): some us to each connection that it has, and to those that come while the worker is as busy
    ; as it is: about as many as have come since it was not. One that finds a single event, or none, is not.
    cmp     ebp, 1
    ja      .busy
    mov     [rbx + worker.serve_since], r15
.busy:
    mov     eax, ebp
    add     rax, [rbx + worker.serve_since]
    imul    rax, rax, HA_SERVE_SWITCH
    mov     [rbx + worker.serve_worth], rax
.event:
    cmp     r15d, ebp
    jae     .events_done
    imul    rcx, r15, EPOLL_EVENT_SIZE
    lea     rcx, [rbx + worker.events + rcx]
    mov     eax, [rcx]                      ; the events
    mov     rdi, [rcx + 4]                  ; the data
    inc     r15d
    ; (M4 step 6b) One of the worker's own descriptors - a listener, the eventfd, a UDP socket - has
    ; a tag below 16, which no connection's address is (driver.inc): one test sends them all to
    ; .tagged, so a connection's event, the common one, passes a single comparison however many
    ; tags there are.
    cmp     rdi, 16
    jb      .tagged
    ; A connection closed earlier in this batch (its memory waits for the reap): skip it.
    test    dword [rdi + conn.flags], C_CLOSED | C_ZOMBIE
    jnz     .event
    test    dword [rdi + conn.flags], C_UPSTREAM
    jnz     .upstream                       ; one this worker opened (upstream.asm)
    test    eax, EPOLLERR | EPOLLHUP
    jnz     .error_event
    test    eax, EPOLLOUT
    jz      .readable
    test    eax, EPOLLIN
    jnz     .readable                       ; both, which only lent content over HTTP/2 asks for: what came is served first, and what waits is sent with
                                            ; what that makes (a socket that always has room would hide what came otherwise)
    call    ha_conn_go_on                   ; the socket drained: the rest, and what waited behind the back-pressure
    jmp     .event
.readable:
    mov     esi, eax                        ; the events
    call    read_ready
    jmp     .event
.error_event:
    call    ha_conn_close
    jmp     .event
.tagged:
    cmp     edi, HA_TAG_LISTENER
    je      .listener
    cmp     edi, HA_TAG_LISTENER6
    je      .listener6
    cmp     edi, HA_TAG_WAKE
    je      .wake
    cmp     edi, HA_TAG_UDP4
    je      .udp4
    cmp     edi, HA_TAG_XSK
    je      .xsk
    cmp     edi, HA_TAG_UDP6
    jne     .event                          ; (no other tag is ever registered)
    ; (M4 step 6b) A UDP socket is readable: its datagrams go to the QUIC driver (udp.asm, up to
    ; its receive budget; epoll's level-triggered interest reports what is left at the next wait).
    mov     rax, [rbx + worker.quic]
    mov     edi, [rax + quicw.udp6]
    mov     esi, AF_INET6
    call    ha_udp_receive
    jmp     .event
.udp4:
    mov     rax, [rbx + worker.quic]
    mov     edi, [rax + quicw.udp4]
    mov     esi, AF_INET
    call    ha_udp_receive
    jmp     .event
.xsk:
    ; (M4 step 11b) The AF_XDP socket's receive ring has frames: to the QUIC driver (xdp.asm, up to its budget;
    ; epoll's level-triggered interest reports what is left at the next wait).
    call    ha_xdp_receive
    jmp     .event
.upstream:
    ; (Phase G) A connection this worker opened to an upstream (upstream.asm).
    mov     esi, eax                        ; the events: its state decides (ERR and HUP included)
    call    ha_up_event
    jmp     .event
.listener:
    mov     edi, [rbx + worker.listen_fd]
    call    accept_all
    jmp     .event
.listener6:
    mov     edi, [rbx + worker.listen6_fd]
    call    accept_all
    jmp     .event
.wake:
    sub     rsp, 8                          ; drain the eventfd's counter
    mov     edi, [rbx + worker.wake_fd]
    mov     rsi, rsp
    mov     edx, 8
    mov     eax, SYS_read
    syscall
    add     rsp, 8
    call    handle_completions
    cmp     dword [r12 + server.stop], 0
    je      .event
    cmp     dword [rbx + worker.stopping], 0
    jne     .event
    call    serve_read                      ; (a request over TLS may wait among its records, where begin_stop does not look)
    call    begin_stop
    jmp     .event

.quic_wait:
    ; (M4 step 6b) A worker with QUIC waits to the microsecond (this file's header). The timeout is
    ; the TCP side's (rdx: ms, -1 for none, 0 when answers wait) or the QUIC timers'
    ; (ha_qd_timeout: us, -1 for none, 0 when datagrams were handed over or a connection has
    ; something to send), whichever comes first. ha_qd_timeout looks at the hand-overs after the
    ; sleep's announcement above: a worker handing one over rings this one's eventfd only while it
    ; is announced asleep (ha_notify_worker), so - as with the answers' queue - either the
    ; hand-over is seen here or the ring ends the wait.
    mov     r13, rdx                        ; ms (0x7FFFFFFF at most), or -1
    cmp     r13, -1
    je      .quic_timers
    imul    r13, r13, 1000                  ; the TCP side's, in us
.quic_timers:
    cmp     qword [rbx + worker.quic], 0
    je      .upstream_timers
    call    ha_qd_timeout                   ; rax: us, 0, or -1 (clobbers rcx, rdx, rdi)
    cmp     rax, r13
    jae     .upstream_timers                ; unsigned: -1 (none) is the latest of all
    mov     r13, rax
.upstream_timers:
    ; (M5's client, C4a) The HTTP/3 upstreams' (uh3.asm's heap), likewise.
    cmp     qword [rbx + worker.uquic], 0
    je      .quic_earliest
    mov     rdi, rbx
    call    ha_uh3_timeout                  ; rax: us, 0, or -1 (clobbers the caller-saved registers)
    cmp     rax, r13
    jae     .quic_earliest
    mov     r13, rax
.quic_earliest:
    ; Who comes back later than that was held up, as at .timeout_ok, which knew of no timer of QUIC's. (n / 1000, by a multiplication: exact for every n.)
    cmp     r13, -1
    je      .quic_due
    mov     rax, r13
    shr     rax, 3
    mov     rcx, 0x20C49BA5E353F7CF
    mul     rcx
    shr     rdx, 4
    add     rdx, [rbx + worker.now_ms]
    mov     [rbx + worker.due_ms], rdx
.quic_due:
    cmp     dword [rbx + worker.uring], 0
    jne     .quic_uring_wait
    cmp     dword [rbx + worker.no_pwait2], 0
    jne     .quic_ms
    ; epoll_pwait2 (Linux 5.11): epoll_wait with a timespec, NULL for none.
    sub     rsp, 16                         ; the timespec (only a system call follows: no alignment needed)
    xor     r10d, r10d
    cmp     r13, -1
    je      .pwait
    mov     rax, r13
    xor     edx, edx
    mov     ecx, 1000000
    div     rcx
    mov     [rsp], rax                      ; seconds
    imul    rdx, rdx, 1000
    mov     [rsp + 8], rdx                  ; nanoseconds
    mov     r10, rsp
.pwait:
    mov     edi, [rbx + worker.epfd]
    lea     rsi, [rbx + worker.events]
    mov     edx, HA_EVENTS
    xor     r8d, r8d                        ; no signal mask of its own
    xor     r9d, r9d
    mov     eax, SYS_epoll_pwait2
    syscall
    add     rsp, 16
    mov     ebp, eax
    test    ebp, ebp
    jns     .woken
    xor     ebp, ebp                        ; no events
    cmp     eax, -EINTR
    je      .woken
    ; Refused - ENOSYS before Linux 5.11, or EPERM / ENOSYS from a seccomp profile that does not
    ; know the call: epoll_wait's milliseconds for the rest of this start (worker.no_pwait2). This wait
    ; ends as one with no events; the next waits the other way.
    mov     dword [rbx + worker.no_pwait2], 1
    jmp     .woken
.quic_ms:
    ; epoll_wait's milliseconds: rounded up - a timer met early would wake the worker for nothing,
    ; and again - and at most 0x7FFFFFFF, as the TCP side's. Rounded down instead, a wait under a
    ; millisecond would be 0: polls for at most that millisecond before each timer, the timers on
    ; time all the same (mutation testing's V6 of step 6b: a cost tests/native/fallback.c's quiet
    ; window cannot tell from its own noise, the fallback's timers few and far apart).
    mov     rdx, r13
    cmp     r13, -1
    je      .epoll_wait
    lea     rax, [r13 + 999]
    xor     edx, edx
    mov     ecx, 1000
    div     rcx
    mov     rdx, rax
    cmp     rdx, 0x7FFFFFFF
    jbe     .epoll_wait
    mov     edx, 0x7FFFFFFF
    jmp     .epoll_wait
.quic_uring_wait:
    ; io_uring's wait takes its timespec from microseconds alike (uring.asm).
    mov     rdi, rbx
    mov     rsi, r13                        ; us, or -1
    call    ha_uring_enter_us
    jmp     .uring_entered

.uring_wait:
    ; io_uring (uring.asm): the pending connections' work is submitted and the worker waits, in
    ; one io_uring_enter; then every completion is handled in order. The eventfd's only notes
    ; that the deferred answers are due: they are taken after all of the batch's completions,
    ; so no buffer moves between an operation and the handling of its completion.
    mov     rdi, rbx
    mov     rsi, rdx                        ; the timeout: ms, or -1 for none (0: answers wait)
    call    ha_uring_enter
.uring_entered:
    mov     dword [rbx + worker.sleeping], 0    ; awake: as after epoll_wait
    call    refresh_clock
    cmp     qword [rbx + worker.sched_from], 0
    je      .completion
    mov     rdi, rbx
    call    ha_up_awake                     ; (C4g) the wait was timed
.completion:
    mov     rdi, rbx
    call    ha_uring_cqe                    ; rax = user_data (0: none left), edx = res, ecx = flags
    test    rax, rax
    jz      .completions_done
    cmp     rax, 16
    jb      .own                            ; below 16: never a connection's (driver.inc)
    mov     esi, eax
    and     esi, UT_MASK                    ; the operation
    and     rax, ~UT_MASK                   ; the connection
    mov     rdi, rax
    call    ha_uring_conn                   ; edx = res and ecx = flags, as ha_uring_cqe left them
    jmp     .completion
.own:
    cmp     rax, HA_TAG_LISTENER
    je      .uring_listener
    cmp     rax, HA_TAG_LISTENER6
    je      .uring_listener
    cmp     rax, HA_TAG_UDP4
    je      .uring_udp
    cmp     rax, HA_TAG_UDP6
    je      .uring_udp
    cmp     rax, HA_TAG_XSK
    je      .uring_xsk
    cmp     rax, HA_TAG_WAKE
    jne     .completion                     ; UD_IGNORE: a poll update's or removal's
    mov     dword [rbx + worker.wake_due], 1
    jmp     .completion
.uring_udp:
    ; (M4 step 6b) A UDP socket's poll: its datagrams go to the QUIC driver (udp.asm), and the poll
    ; is armed again - level-checked when armed, so datagrams left past the receive budget complete
    ; it at once - unless the sockets rest (ha_udp_rest: a receive failed; udp_resume arms it when
    ; the rest is over). The poll is consumed whatever its result (no longer armed: arm_listener's
    ; bit cleared); one that failed or was cancelled (the ring's close at the exit) is not armed
    ; again. The tag stays in r13 and the socket in r14 (free in the loop, as .uring_listener's).
    btr     dword [rbx + worker.listen_armed], eax
    test    edx, edx
    js      .completion
    mov     r13d, eax
    mov     rcx, [rbx + worker.quic]
    mov     edi, [rcx + quicw.udp4]
    mov     esi, AF_INET
    cmp     eax, HA_TAG_UDP4
    je      .uring_datagrams
    mov     edi, [rcx + quicw.udp6]
    mov     esi, AF_INET6
.uring_datagrams:
    mov     r14d, edi
    call    ha_udp_receive
    mov     rax, [rbx + worker.quic]
    cmp     qword [rax + quicw.resume], 0
    jne     .completion                     ; resting: udp_resume arms it
    mov     esi, r14d
    mov     edx, r13d
    call    arm_listener
    jmp     .completion
.uring_xsk:
    ; (M4 step 11b) The AF_XDP socket's poll: its frames go to the QUIC driver (xdp.asm), and the poll is armed again
    ; (level-checked when armed: frames left past the budget complete it at once). Consumed whatever its result; one
    ; that failed or was cancelled (the ring's close at the exit) is not armed again.
    btr     dword [rbx + worker.listen_armed], eax
    test    edx, edx
    js      .completion
    call    ha_xdp_receive
    mov     rax, [rbx + worker.quic]
    mov     rax, [rax + quicw.xsk]
    mov     esi, [rax + xsk.fd]
    mov     edx, HA_TAG_XSK
    call    arm_listener
    jmp     .completion
.uring_listener:
    ; (M4 step 6a) Either family's listener, by its tag (eax): its descriptor's slot, then the
    ; same steps for both. The tag stays in r13 (free in the loop: .expire sets it again). The
    ; poll is consumed, whatever its result: no longer armed (arm_listener).
    btr     dword [rbx + worker.listen_armed], eax
    test    edx, edx
    js      .completion                     ; removed by the stop (or failed): not armed again
    mov     r13d, eax
    mov     edi, [rbx + worker.listen_fd]
    cmp     eax, HA_TAG_LISTENER
    je      .uring_accept
    mov     edi, [rbx + worker.listen6_fd]
.uring_accept:
    call    accept_all
    cmp     qword [rbx + worker.accept_resume], 0
    jne     .completion                     ; resting (pause_accept): resume_accept arms it
    mov     esi, [rbx + worker.listen_fd]
    cmp     r13d, HA_TAG_LISTENER
    je      .uring_rearm
    mov     esi, [rbx + worker.listen6_fd]
.uring_rearm:
    mov     edx, r13d                       ; the tag (arm_listener skips a listener closed meanwhile)
    call    arm_listener
    jmp     .completion
.completions_done:
    cmp     dword [rbx + worker.wake_due], 0
    je      .events_done
    mov     dword [rbx + worker.wake_due], 0
    mov     rdi, rbx                        ; armed again before the drain: a write after the
    mov     esi, [rbx + worker.wake_fd]     ; drain still finds it armed (level-checked when the
    mov     edx, HA_TAG_WAKE                ; next submission arms it)
    call    ha_uring_poll
    sub     rsp, 8                          ; drain the eventfd's counter
    mov     edi, [rbx + worker.wake_fd]
    mov     rsi, rsp
    mov     edx, 8
    mov     eax, SYS_read
    syscall
    add     rsp, 8
    call    handle_completions
    cmp     dword [r12 + server.stop], 0
    je      .events_done
    cmp     dword [rbx + worker.stopping], 0
    jne     .events_done
    call    begin_stop

.events_done:
    ; What the turn read is served and sent, before ring delivery: a request either is in the batch that goes out below.
    call    serve_read
    ; (M4 step 6b) QUIC's input half (quic_driver.asm): the datagrams other workers handed over,
    ; then the timers that came due - before ring delivery, so a request either completes is
    ; published with the turn's. (The loop back here after the answers runs it again: what was
    ; handed over meanwhile is taken; no timer of the first pass is due twice, each out of the
    ; heap until its connection's send.)
    cmp     qword [rbx + worker.quic], 0
    je      .quic_input_done
    call    ha_qd_input
.quic_input_done:
    ; Ring delivery: the turn's deferred requests are published together, before the queue is
    ; taken, so the ring's refusals (posted like answers) leave in this turn.
    cmp     dword [rbx + worker.batch_count], 0
    je      .delivered
    mov     rdi, rbx
    call    ha_deliver
.delivered:
    ; Answers posted while this worker was busy: their posters rang nothing (ha_notify_worker
    ; saw the worker awake), so every turn takes the queue here - (M5's client, C0) and the
    ; requests posted to it (worker.up_posted), which handle_completions takes first.
    mov     rax, [rbx + worker.queue]
    or      rax, [rbx + worker.up_posted]
    jz      .answers_taken
    call    handle_completions
    ; The answers resumed their connections, and requests pipelined behind them (HTTP/1.1) were
    ; parsed and collected meanwhile: those go in this turn too. (The worker's exit needs no
    ; such step: every connection is closed by then, so its last answers only release zombies.)
    cmp     dword [rbx + worker.batch_count], 0
    jne     .events_done
.answers_taken:
    ; (M4 step 6b) QUIC's output half: every connection with something to send sends - the
    ; answers just taken included - its next deadline back in the heap, then the send area goes to
    ; the kernel (one sendmmsg per family's run).
    cmp     qword [rbx + worker.quic], 0
    je      .quic_output_done
    call    ha_qd_output
    ; Resting UDP sockets (ha_udp_rest) whose rest is over are watched again (udp_resume): what
    ; waited in their queues is reported by the next wait.
    mov     rax, [rbx + worker.quic]
    mov     rax, [rax + quicw.resume]
    test    rax, rax
    jz      .quic_output_done
    cmp     rax, [rbx + worker.now_ms]
    ja      .quic_output_done
    call    udp_resume
.quic_output_done:
    ; The buffers that nobody needed since the last look go back to the allocator (buffers.asm).
    mov     rax, [rbx + worker.buffer_due]
    test    rax, rax
    jz      .buffers_kept
    cmp     rax, [rbx + worker.now_ms]
    ja      .buffers_kept
    mov     rdi, rbx
    call    ha_buffers_trim
.buffers_kept:
    ; HTTP/2 connections that were quiet for a while give up the room for their streams and tables (fold.asm).
    mov     rax, [rbx + worker.h2_due]
    test    rax, rax
    jz      .states_kept
    cmp     rax, [rbx + worker.now_ms]
    ja      .states_kept
    mov     rdi, rbx
    call    ha_h2_look
.states_kept:
    cmp     dword [rbx + worker.h2_resting_count], HA_H2_HOT
    jbe     .states_few
    mov     rdi, rbx
    call    ha_h2_crowded
.states_few:
    ; A resting listener (pause_accept) whose pause is over is watched again; its backlog is
    ; reported by the next wait.
    mov     rax, [rbx + worker.accept_resume]
    test    rax, rax
    jz      .expire
    cmp     rax, [rbx + worker.now_ms]
    ja      .expire
    call    resume_accept
    ; The connections that are to be looked at by now are judged (ha_conn_expire, by way of the wheel): whose client owes something for longer than it may, those end.
.expire:
    mov     rdi, rbx
    call    ha_wheel_turn
    ; The upstream side's turn (upstream.asm): failures found inside httpasm_exchange_send, the
    ; timers that are due, and the pools whose tick came.
    mov     rdi, rbx
    call    ha_up_expire
    cmp     dword [rbx + worker.stopping], 0
    je      .reap
    call    close_idle
    ; (M4 step 6b) QUIC connections whose exchanges have ended close now - their closes leave in
    ; the next turn's output, which comes at once (ha_qd_timeout is 0 while a connection has
    ; something to send) - and the worker exits only once it holds none (ha_qd_held: 0 without
    ; QUIC). Their zombies count in worker.zombies with the TCP side's.
    cmp     qword [rbx + worker.quic], 0
    je      .quic_settled
    call    ha_qd_settle
.quic_settled:
    cmp     qword [rbx + worker.conn_count], 0
    jne     .grace
    call    ha_qd_held
    test    eax, eax
    jnz     .grace
    cmp     qword [rbx + worker.zombies], 0
    je      .exit                           ; nothing in flight: done
.grace:
    mov     rax, [rbx + worker.now_ms]
    cmp     rax, [rbx + worker.stop_deadline]
    jb      .reap
.force:                                     ; the grace is over: close everything left
    mov     rdi, rbx
    call    ha_wheel_any
    test    rax, rax
    jz      .forced
    mov     rdi, rax
    call    ha_conn_close
    jmp     .force
.forced:
    ; (M4 step 6b) Every QUIC connection still held closes too (NO_ERROR, its close sent at once,
    ; then it ends; an answer still owed finds a zombie, as a TCP connection's does).
    cmp     qword [rbx + worker.quic], 0
    je      .exit
    call    ha_qd_force
    jmp     .exit
.reap:
    ; The batch is done: no event can name the connections closed in it any more.
    mov     rdi, rbx
    call    ha_conn_reap
    jmp     .wait
.exit:
    ; Answers that came meanwhile release their zombies; then everything closed is freed.
    ; Zombies still unanswered stay: their answers find the queue later (the next start, or
    ; httpasm_server_destroy, frees them). The ring goes before the reap: closing it cancels
    ; the polls still armed, no completion can name a connection after that, and the reap
    ; frees every closed connection whatever its counts (worker.uring is 0 then).
    call    handle_completions
    mov     rdi, rbx                        ; upstream connections close and their requests end
    call    ha_up_free                      ; (-ECANCELED); its pools and timers go
    mov     rdi, rbx
    call    ha_uring_close                  ; nothing under epoll
    mov     rdi, rbx
    call    ha_conn_reap
    mov     rdi, rbx
    call    ha_buffers_free                 ; the last connections' among them
    cmp     qword [rbx + worker.flows], 0
    je      .last_told
    call    flows_tell                      ; whoever waits hears that nobody is there any more (what a full ring has no room for its taker finds: httpasm_ring_take)
.last_told:
    mov     rdi, rbx
    call    ha_loans_tell                   ; and of what was lent to them
    xor     eax, eax
    add     rsp, 8
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rbx
    ret
