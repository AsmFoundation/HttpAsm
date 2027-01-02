; =============================================================================
; internal/driver.inc - the Linux driver's internal structures and constants: the server, its
; workers, their connections, and the exchange a handler sees. Not part of the C ABI: callers
; hold only opaque pointers (httpasm_server *, httpasm_exchange *).
;
; The driver (docs/DESIGN.md, "Architecture") runs one worker thread per core. Each worker owns
; an epoll instance (or, when the options ask for it and the kernel gives one, an io_uring ring:
; uring.asm), its own listening sockets - one per address family since M4 step 6a (SO_REUSEPORT:
; the kernel spreads connections, so no accept lock and no hand-off) -, an eventfd that wakes it,
; and every connection it accepted.
; Nothing is shared between workers but the server's read-only settings, so no request takes a
; lock. Workers sleep in epoll_wait (or io_uring_enter) until an event arrives or the nearest
; clock of a connection's ends: no tick, no spin.
; =============================================================================
%ifndef HTTPASM_DRIVER_INC
%define HTTPASM_DRIVER_INC

; (M5's client, C5) HA_DECLASSIFY and HA_DECLASSIFY_MEM, for the constant-time check: a proxy's credentials pass through the drivers
%include "declassify.inc"

; ---- Linux x86-64 system calls the driver makes directly (they return -errno) ----
SYS_read            equ 0
SYS_write           equ 1
SYS_close           equ 3
SYS_ioctl           equ 16
SYS_socket          equ 41
SYS_accept4         equ 288
SYS_sendto          equ 44
SYS_recvfrom        equ 45
SYS_shutdown        equ 48
SYS_madvise         equ 28      ; a freed buffer's pages go back to the kernel (buffers.asm)
MADV_DONTNEED       equ 4       ; madvise(2): they are nobody's any more, and read as zeros from now on
SYS_sched_yield     equ 24      ; a lock's holder, or a reader, is off its CPU: it gets ours (proxy.asm; C4c: altsvc.asm)
SYS_bind            equ 49
SYS_listen          equ 50
SYS_getsockname     equ 51
SYS_setsockopt      equ 54
SYS_getsockopt      equ 55
SYS_futex           equ 202 ; a ring's taker waits on its futex word (httpasm_ring_take)
SYS_sched_getaffinity equ 204
SYS_sched_setscheduler equ 144  ; (C3e) a client engine's workers take SCHED_BATCH, (C4g) and leave it (upstream.asm's up_schedule)
SYS_sched_getscheduler equ 145  ; (C4g) the policy a worker started under
SCHED_OTHER         equ 0       ; (C4g) sched(7): the policy a thread has unless it asks for another
SCHED_BATCH         equ 3       ; (C3e) sched(7): a woken thread of this policy does not preempt the running one
SYS_epoll_wait      equ 232
SYS_epoll_ctl       equ 233
SYS_eventfd2        equ 290
SYS_epoll_create1   equ 291

AF_INET             equ 2
AF_INET6            equ 10      ; (M4 step 6a) the IPv6 listeners'
IPPROTO_IPV6        equ 41
IPV6_V6ONLY         equ 26      ; an IPv6 socket takes IPv6 alone: IPv4 has its own socket (and group)
SOCKADDR_IN6_SIZE   equ 28      ; family, port, flow info, the 16 octets, the scope
EAFNOSUPPORT        equ 97      ; socket(AF_INET6) on a kernel without IPv6; (phase G, merged) an IPv6 client's
                                ; address asked of httpasm_exchange_peer's IPv4-only form
EOPNOTSUPP_DRIVER   equ 95      ; (phase G, merged into M5's branch) a phase G call on an exchange over QUIC,
                                ; which phase G - written before M4 - does not serve yet (EOPNOTSUPP; named
                                ; apart from client_quic.asm's own EOPNOTSUPP, which includes this file)
ENOTCONN_DRIVER     equ 107     ; (2026-12-31) httpasm_exchange_local: the connection is closed
SOCK_STREAM         equ 1
SOCK_NONBLOCK       equ 0x800
SOCK_CLOEXEC        equ 0x80000
SOL_SOCKET          equ 1
SO_REUSEADDR        equ 2
SO_REUSEPORT        equ 15
SO_LINGER           equ 13
IPPROTO_TCP         equ 6
TCP_NODELAY         equ 1
EPOLLIN             equ 0x001
EPOLLOUT            equ 0x004
EPOLLERR            equ 0x008
EPOLLHUP            equ 0x010
EPOLLRDHUP          equ 0x2000
EPOLLONESHOT        equ 0x40000000  ; (M5's client, C2) one report, then disarmed until the next EPOLL_CTL_MOD
EPOLL_CTL_ADD       equ 1
EPOLL_CTL_DEL       equ 2
EPOLL_CTL_MOD       equ 3
EPOLL_CLOEXEC       equ 0x80000
EFD_NONBLOCK        equ 0x800
EFD_CLOEXEC         equ 0x80000
MSG_NOSIGNAL        equ 0x4000
MSG_DONTWAIT        equ 0x40    ; this one call never blocks (io_uring: fails with EAGAIN, never waits)
SHUT_RD             equ 0   ; a listener's: it stops listening, whoever holds copies (begin_stop)
SHUT_WR             equ 1
SIOCOUTQ            equ 0x5411  ; (M5's client, C5) how many octets a TCP socket has that the peer's did not acknowledge, its FIN one of them
EAGAIN              equ 11
EBUSY               equ 16      ; (M5's client, C2) a stream's resume or read already on its way
EINTR               equ 4
EINVAL              equ 22
ENOMEM              equ 12
ENFILE              equ 23      ; the system's descriptor table is full
EMFILE              equ 24      ; this process's descriptor limit (RLIMIT_NOFILE) is reached
ENOBUFS             equ 105
ECANCELED           equ 125     ; httpasm_ring_take: the server stopped and the ring is empty
; futex(2) operations on process-private memory (the rings are never shared across processes,
; and the private kind skips the kernel's lookup of the mapping's inode).
FUTEX_WAIT_PRIVATE  equ 128     ; FUTEX_WAIT | FUTEX_PRIVATE_FLAG
FUTEX_WAKE_PRIVATE  equ 129     ; FUTEX_WAKE | FUTEX_PRIVATE_FLAG
CLOCK_REALTIME         equ 0
CLOCK_REALTIME_COARSE  equ 5
CLOCK_MONOTONIC_COARSE equ 6

; ---- Tunables ----
HA_EVENTS           equ 64          ; epoll events per wait
; A turn's portions under epoll (server.asm, serve_read):
HA_SERVE_SWITCH     equ 3           ; us: so much sooner a connection is through that is served behind another one, and not behind a send: 2 with a handler in C, 8 and more with an ASP.NET Core application
HA_SERVE_READ       equ 3           ; us: a read
HA_SERVE_MEMORY     equ 6           ; how long a connection's requests take is a mean that forgets: each one served counts for a 2^6th of it
HA_SERVE_US         equ 1000        ; us: once a portion's requests took so long, against all that this mean had said, the answers that are there leave;
HA_SERVE_OCTETS     equ 131072      ; no more octets are read before they are served, nor made ready before they are sent, but for the last connection's: half of a small server's
                                    ; second-level cache. (What it saves is memory: 64 answers of 64 KiB each took a buffer of their own without it)
HA_SERVE_BUFFERS    equ 2           ; and so many buffers the serving needs beside those that hold what was read: one for an answer, and over TLS one for what the records held
HA_BUFFER_INITIAL   equ 16384       ; a connection's input to start with; a worker's buffers are so large, four times as large and so
                                    ; on (buffers.asm), and an upstream connection's input starts with so many octets
HA_STREAM_STACK     equ HA_BUFFER_CLASSES + 1
HA_BUFFER_STACKS    equ HA_BUFFER_CLASSES + 3   ; a worker's stacks: the classes', one of HTTP/2 connections' states (HA_H2_STATE_OCTETS), and two
                                    ; of HTTP/2 streams (HA_STREAM_STACK's HA_H2_STREAM_OCTETS, and HA_H2_STREAM_LARGE)
HA_BUFFER_CLASSES   equ 5           ; the sizes a worker keeps: 16 KiB, 64, 256, 1 MiB and 4 MiB, each with room for a head or the
                                    ; frames around so much content behind it (worker.buffer_extra); a larger one goes back
                                    ; to the allocator as soon as nothing is in it
HA_BUFFER_EXTRA     equ 4096        ; ... that room, where the server's max_fields do not need more: 128 fields' records
    times -(HA_H1_DEFAULT_MAX_FIELDS * httpasm_field_size > HA_BUFFER_EXTRA) db 0
HA_MOST_FIELDS      equ 65536       ; the most that a server's max_fields may say: 2 MiB of records in every buffer (httpasm_server_create refuses more)
HA_BUFFER_REST_MS   equ 1000        ; buffers that no connection needed for so long go back to the allocator
HA_BUFFER_TRIM      equ 4194304     ; so many octets of them in one turn of the worker, or the one buffer that passes it: a quarter
                                    ; of a millisecond for the pages, while its connections wait
HA_H2_HOT           equ 1024        ; HTTP/2 connections without a stream whose state a worker keeps ready to use: 21 MiB of them; of
                                    ; more, the longest quiet ones are folded at the turn's end (fold.asm)
HA_OUTPUT_HIGH      equ 1048576     ; output pending past this: stop reading the connection
HA_AHEAD_MAX        equ 32          ; ring delivery: so many requests of one HTTP/1.1 connection are with the program at once, at the most
                                    ; (struc ahead). Their answers are kept until their turn comes, so this bounds what one client can have
                                    ; the server keep; HTTP/2 allows a connection three times as many streams
HA_OUTPUT_GATHER    equ 65536       ; answers of other threads gather in an output up to here before they are sent (server.asm,
                                    ; handle_completions): many small ones are one send, and large ones do not pile up
; Answers whose content is sent from where it lies (loan.asm, httpasm_exchange_respond_borrowed):
; (What a loan costs beside the copy was measured on 2026-12-30, in cycles of the server's threads, lent over copied, one core of a Xeon E5-2690 v2.)
HA_LOAN_LEAST       equ 4096        ; a shorter one is copied all the same. At 4 KiB where another thread answers 0.95 over HTTP/1.1 and 0.55 over HTTP/2, where the handler does 0.86 over
                                    ; HTTP/2 and 1.0 over HTTP/3; at 1 KiB 1.1
HA_LOAN_LEAST_FAR   equ 1024        ; but where another thread answers over HTTP/1.1 or HTTP/2, one from here on is lent if its copy has no room beside its request (exchange.room): then the copy needs a
                                    ; block that one thread takes and another gives back, which costs more than the octets do. HTTP/2 0.77 at 1.5 KiB, 0.69 at 2, 0.57 at 3; requests that were
                                    ; handed over together 0.58 at 2 KiB. With room beside its request the copy is the better one, 1.02 to 1.14
HA_LOAN_HEAD        equ 256         ; so much of that room is left for the answer's fields
HA_LOAN_LEAST_HERE  equ 8192        ; and over HTTP/1.1 a shorter one than this that the handler answers with: 1.04 at 4 KiB, 0.96 at 8
HA_LOAN_PIPED       equ 131072      ; or than this, where the client has sent more requests already. Behind lent content nothing is answered before that has left, so each answer of a pipeline
                                    ; is a send of its own, where one send takes all that the output holds: 1.4 at 32 KiB, 1.2 at 64, 1.0 at 128, 0.8 at 256
HA_LOAN_PIPED_FAR   equ 32768       ; and what a ring's program answers shorter than this, the worker copies where requests were handed over together: 1.0 at 32 KiB, 0.9 at 64, for it has to
                                    ; fetch those octets from another processor's caches
HA_LOAN_TURN        equ 1048576     ; a connection that has sent so much of a loan, to a client that takes it as fast as it comes, lets the worker's others
                                    ; go first: it waits for a socket that has room, and is back at the next wait
HA_GATHER_FRAMES    equ 64          ; HTTP/2 in the clear: so many DATA frames of lent content, 1 MiB of it, are one sendmsg at the most (struc gather)
HA_GATHER_LEAST     equ 1024        ; HTTP/2 over TLS: a record that has a frame already gets no other one with less content than this
HA_DEFAULT_MAX_BODY equ 1048576     ; request body limit: 413 beyond
HA_DEFAULT_IDLE_MS  equ 60000       ; how long each thing is waited for that has no time of its own (httpasm_server_options.idle_timeout_ms)
HA_DEFAULT_MIN_RATE equ 240         ; octets a second a transfer keeps to earn another idle window
                                    ; (ha_conn_expire; ASP.NET Core Kestrel's MinRequestBodyDataRate)
HA_LINGER_MS        equ 2000        ; after a closing response: read and discard this long, then close
; (2027-01-01) The clocks of a server's TCP connections (clock.asm). One runs at a time on each, by what its client is waited for. (Over QUIC the first five say which of the
; server's times is meant: many run there side by side, ha_h3_expire.)
CK_IDLE             equ 0           ; for the next request: since the last answer, or since the connection began. Over HTTP/2: while no stream is open
CK_HEAD             equ 1           ; for the rest of a request's head, once its first octet came (HTTP/1.1's; of HTTP/2 the preface's alone)
CK_BODY             equ 2           ; for a request's content (HTTP/1.1's)
CK_ANSWER           equ 3           ; to take what this side has for it: the socket is full
CK_HANDSHAKE        equ 4           ; for TLS's handshake, whoever has the word in it. Nothing else starts before it is over,
CK_LINGER           equ 5           ; and nothing any more behind our last word: for the client's end, HA_LINGER_MS
CK_KINDS            equ 6
HA_TICK_BITS        equ 6           ; the wheel's tick, 64 ms: so much later than it ought to be a connection is looked at, at the most, and never earlier. And so much of a worker's turn counts for its clients, at
                                    ; the most (read_clock), which each clock has on top of its time (server.clock_ms)
HA_TICK_MS          equ 1 << HA_TICK_BITS
HA_WHEEL_SLOTS      equ 1024        ; its slots, one for each tick: a round is 65.5 s. A power of two
HA_DEFAULT_PING_MS  equ 20000       ; HTTP/2: how long a client has for a sign of life behind the server's PING (httpasm_h2_limits.ping_timeout_ms; Kestrel's)
HA_ANSWER_PIECE     equ 65536       ; an answer that has a rate is judged by pieces of so many octets at the most (ha_answer_ms): as Kestrel's are, which writes a file so
HA_LINGER_READS     equ 16          ; (M5's client, C5) and so many reads of such a socket in one turn of its worker (server.asm),
HA_LINGER_READ      equ 65536       ; each of so many octets at the most, which the kernel throws away itself (MSG_TRUNC)
HA_STOP_GRACE_MS    equ 5000        ; httpasm_server_stop waits this long for in-flight exchanges
HA_SCHED_REST_MS    equ 1000        ; (C4g) SCHED_BATCH rests this long once a client engine's worker was woken late under it, and
                                    ; twice as long each time after (upstream.asm)
HA_LISTEN_BACKLOG   equ 4096
HA_ACCEPT_PAUSE_MS  equ 100         ; accept4 out of descriptors or memory: the listener rests this
                                    ; long (the connection waits in the backlog), instead of a
                                    ; worker spinning on a listener that stays readable

; epoll_event is packed on x86-64: a u32 of events and a u64 of data, 12 octets.
EPOLL_EVENT_SIZE    equ 12

; The epoll data of the two descriptors that are not connections. Under io_uring they are the
; user_data of their polls; a connection's operations are its address (16-aligned by malloc)
; plus a UT_* tag, so values below 16 are never a connection.
HA_TAG_LISTENER     equ 1       ; the IPv4 listener (worker.listen_fd)
HA_TAG_WAKE         equ 2
UD_IGNORE           equ 3       ; a listener poll's removal (ha_uring_unpoll): its completion means nothing here
HA_TAG_LISTENER6    equ 4       ; (M4 step 6a) the IPv6 listener (worker.listen6_fd)
UT_POLL             equ 1       ; the connection's POLL_ADD
UT_RECV             equ 2       ; its RECV
UT_SEND             equ 3       ; its SEND
UT_UNPOLL           equ 4       ; the removal of its poll: an -EALREADY answer sends another (uring.asm)
UT_GO_ON            equ 5       ; nothing: the connection had its share of a turn, and this brings it back in the next (U_GO_ON)
UT_MASK             equ 15

; -----------------------------------------------------------------------------
; COPY_OCTETS: rep movsb (rdi <- rsi, rcx octets), skipped when rcx is 0. An empty rep movsb
; is not free: it costs about 30 ns on the i9-13900K (measured by tests/native/floods,
; 2026-11-26), because the fast short-copy path (FSRM) starts at 1 octet. That made each empty
; SETTINGS frame's ACK cost 2.3 times a PING's. Use it where a peer decides the length and
; can make it 0 on every frame: an empty frame's payload, an empty fragment, an empty DATA
; frame, input consumed whole. Leaves rdi, rsi and rcx as rep movsb does (rcx 0).
; -----------------------------------------------------------------------------
%macro COPY_OCTETS 0
    test    rcx, rcx
    jz      %%copied
    rep     movsb
%%copied:
%endmacro

; -----------------------------------------------------------------------------
; The server: the options it was created with, and its workers.
; -----------------------------------------------------------------------------
H3_CONTEXT_ROOM equ 32          ; (M4 step 7c) server.h3_context's room: a SETTINGS frame of three settings is 16
                                ; octets at most (type, length, three identifiers of one octet, values of 2, 8, 1)
ALT_SVC_ROOM    equ 32          ; (M4 step 7d) server.alt_svc's room: h3=":65535"; ma=86400 is 22 octets
HA_OPEN_TCP         equ 0       ; server.open: a place of TCP's (C_COUNTED)
HA_OPEN_QUIC        equ 1       ; and of QUIC's (QF_COUNTED),
HA_OPEN_HANDSHAKES  equ 2       ; and how many of these are in their handshake still (QF_HANDSHAKE), whose addresses may be invented
HA_OPEN_LINGERING   equ 3       ; and a place for one of TCP's whose last answer is out (C_LINGERS)
HA_OPEN_COUNTS      equ 4
HA_LINGERERS        equ 64      ; as many of these there may be as there are places (server.max_lingering), and so many at the least: of a server with few places each client would
                                ; have to wait otherwise until the worker that it left has had a moment for its end
struc server
    .handler:           resq 1
    .context:           resq 1
    .max_body:          resq 1
    .idle_ms:           resq 1
    .workers:           resq 1  ; worker[worker_count]
    .worker_count:      resd 1
    .address4:          resd 1  ; (M4 step 6a) options.address4: the IPv4 listeners' address, network order
    .port:              resd 1  ; the bound port, host order
    .started:           resd 1
    .stop:              resd 1  ; set by httpasm_server_stop; workers read it when woken
    .flags:             resd 1  ; HTTPASM_SERVER_* from the options
    .min_rate:          resd 1  ; octets a second (options.min_data_rate, or HA_DEFAULT_MIN_RATE)
    .pad:               resd 1  ; keeps .limits 8-octet aligned
    ; (2027-01-01) The time that each thing has (httpasm_server_times, with .idle_ms in the place of zeros): ms by CK_*, or HTTPASM_NO_LIMIT. A content's and an
    ; answer's is the grace where they have a rate, and the window that they are judged by where they have none. Each with a tick more than was asked for: a clock that starts in a turn starts with
    ; the turn, whose clock was read before its work, and so up to a tick too early (but the linger's, for which that is nothing).
    .clock_ms:          resd CK_KINDS
    .look_ms:           resd CK_KINDS           ; in how many ms a clock that starts has the connection looked at: as .clock_ms, but for an answer that has a rate (conn.asked)
    .body_rate:         resd 1  ; octets a second that a content has to keep, all of it taken together; 0: .min_rate, in each window; HTTPASM_NO_LIMIT: none
    .answer_rate:       resd 1  ; and what an answer has to
    .quic_look_ms:      resd 1  ; over QUIC a connection that has a request is looked at so often, at the least: the shortest time that anything of a request's has (clock.asm)
    .quic_pad:          resd 1  ; keeps .limits 8-octet aligned
    .limits:            resb httpasm_h1_limits_size
    .tls:               resq 1  ; HTTPS: the options' TLS server configuration, or 0 (tls.asm)
    ; How complete requests reach the caller: one handler call each (HA_DELIVER_HANDLER), or,
    ; deferred by the worker itself, the turn's requests published together into the worker's
    ; ring for httpasm_ring_take (HA_DELIVER_RING; the ASP.NET Core server's SinglethreadDecoupled,
    ; docs/DESIGN.md section 7).
    .delivery:          resd 1  ; HA_DELIVER_*
    .ring_slots:        resd 1  ; a power of two: each worker's ring (HA_DELIVER_RING)
    .refusal_status:    resd 1  ; a full ring's answer: 503 (the default) or the options' 400-599
    .refusal_retry:     resd 1  ; its Retry-After in seconds; 0: none
    ; (M4 step 6a) The address families: what create resolved from the options (httpasm.h,
    ; HTTPASM_SERVER_IPV4's rule) and what the running start opened.
    .families:          resd 1  ; HTTPASM_SERVER_IPV4 | _IPV6: the listeners each start opens
    .optional6:         resd 1  ; 1: IPv6 came from the rule's default (neither flag nor address):
                                ; left out at start where the kernel has no IPv6 at all
    .listening:         resd 1  ; the families the last start opened (kept past a stop or a failure:
                                ; httpasm_server_listening reports it only while started)
    .scope_id:          resd 1  ; options.scope_id: address6's interface (a link-local address's)
    .address6:          resb 16 ; options.address6: the IPv6 listeners' address, network order
    ; (M4 step 6b) QUIC on UDP beside TCP (quic_driver.asm): the caller's configuration (0: TCP
    ; alone; kept by pointer, each start copies it into every worker's quicw), the limits, and
    ; this start's worker steering (one secret odd multiplier for every worker's IDs).
    .quic:              resq 1  ; const httpasm_quic_config *, or 0
    .quic_connections:  resd 1  ; per worker at most (options.quic_connections, or QD_CONNECTIONS)
    .quic_retry_above:  resd 1  ; handshakes in progress past which a Retry comes first; 0: once they hold half of the places
                                ; that established connections leave; HTTPASM_QUIC_RETRY_NEVER: never (asked for, or for want of a token key)
    .steer:             resd 1  ; this start's M (odd; 0 with one worker: no steering)
    .steer_shift:       resd 1  ; S = 32 - the bits that name the workers
    .port_asked:        resd 1  ; (6b) the options' port: 0 (any) lets a start whose socket finds the
                                ; kernel's choice taken (EADDRINUSE: UDP's side, IPv6's) try another
                                ; (HA_PORT_TRIES); a port the caller named is never changed
    .pad6b:             resd 1
    ; (M4 step 7c) A server that offers "h3": HTTP/3's settings as its workers' QUIC configurations'
    ; application context (config.context, h3.asm's ha_h3_context: 0-RTT only under tickets of the
    ; same settings), written at create - the copies point here for the server's life.
    .h3_context:        resb H3_CONTEXT_ROOM
    .h3_context_length: resd 1  ; its octets; 0: the server offers no "h3" (no context)
    ; (M4 step 7d) The HTTP/3 advertisement (RFC 7838 3, RFC 9114 3.1.1), h3=":<port>"; ma=86400, written at
    ; each start (the port known then: a restart may bind another) by a server that offers "h3" over QUIC
    ; and speaks TLS on TCP, unless HTTPASM_SERVER_NO_ALT_SVC; each HTTPS connection's first final answer,
    ; HTTP/1.1's or HTTP/2's, carries it as its Alt-Svc field (connection.asm, exchange.asm, h2.asm:
    ; conn.advertised, H2F_ADVERTISED). Workers read it while they run: written before they start, never
    ; during.
    .alt_svc_length:    resd 1  ; its octets; 0: no advertisement
    ; (2027-01-01) HTTP/2's limits, the options' with their defaults in the place of zeros (.table: 0 is none there); and what follows from them.
    .h2:                resb httpasm_h2_limits_size
    .h2_ids:            resq 1  ; what the index of a large table of streams multiplies ids with (h2_slot): odd, and random where a client may have
                                ; more than HA_H2_MAX_STREAMS, so that none can choose ids that fall together
    .h2_decoder_octets: resd 1  ; the memory of a connection's HPACK decoder, a multiple of 64
    .h2_state_octets:   resd 1  ; a connection's state (ha_h2_state_take): struc h2, the decoder and the encoder
    .h2_own_table:      resd 1  ; the octets that the server's own answers use of HPACK's table at the most, whatever the client allows: 0 to HA_H2_TABLE
    .h2_pad:            resd 1
    .alt_svc:           resb ALT_SVC_ROOM
    ; (M4 step 11b) AF_XDP's datapath (xdp.asm): the options' interface (0: none) and what each start made on it -
    ; the descriptors are -1 when not open (create sets them so: 0 is a descriptor), the table 0 when not made.
    alignb 8
    .xdp_ifindex:       resd 1  ; options.xdp_ifindex
    .xdp_queues:        resd 1  ; the queues this start serves: min(the NIC's, the workers'): workers past it have
                                ; no AF_XDP socket (their share of the traffic stays the kernel's)
    .xdp_map:           resd 1  ; the XSKMAP: queue -> its worker's socket
    .xdp_prog:          resd 1  ; the XDP program
    .xdp_link:          resd 1  ; the BPF link that attaches it (its close detaches it)
    .xdp_copy:          resd 1  ; 1: some socket runs in copy mode (HTTPASM_SERVER_XDP_COPY allowed it)
    .xdp_mac:           resb 8  ; the interface's MAC (6 octets): every frame's source
    .xdp_neigh:         resq 1  ; the neighbour table (XDP_NEIGH_SLOTS xneigh records), or 0
    ; Phase G: the options' choice of a TLS configuration by the client's address
    ; (httpasm_tls_select_fn), asked by ha_tls_open as each connection is accepted; 0: .tls for all
    .tls_select:        resq 1
    .tls_select_context: resq 1
    ; (2026-12-31) Who judges a client's certificate (httpasm_tls_judge_fn: tls.asm's tls_ask; 0: nobody is asked), and who gets back what the
    ; program keeps with a connection (httpasm_connection_end_fn: ha_conn_free; 0: nobody)
    .tls_judge:         resq 1
    .tls_judge_context: resq 1
    .connection_end:    resq 1
    .connection_end_context: resq 1
    .event:             resq 1  ; (2027-01-02) who hears of what httpasm_exchange_watch asked for, where a handler gets the requests (httpasm_event_fn: flows_tell; 0: nobody can ask); its first argument is .context
    ; (M5's client, C0) The next worker a post goes to (httpasm_upstream_post): a counter every
    ; poster increments with lock xadd, taken modulo the workers - requests spread over them in turn.
    .post_next:         resq 1
    ; (2027-01-01) How many clients there may be at once, over all workers, of TCP's and of QUIC's each so many (options.max_connections; 0: nobody counts), and who hears of one
    ; that is sent away (httpasm_connection_refused_fn; 0: nobody).
    .max_connections:   resd 1
    .max_lingering:     resd 1  ; and how many more may wait for their client's end behind their last answer (HA_OPEN_LINGERING)
    .backlog:           resd 1  ; options.backlog, or HA_LISTEN_BACKLOG: for each listener over TCP
    .max_pad:           resd 1
    .connection_refused: resq 1
    .connection_refused_context: resq 1
    ; How many there are, by HA_OPEN_*: ha_place_take and its opposites. Every worker writes it, so it has its cache lines to itself: beside what is read with each request a client
    ; that comes or goes at one worker would cost all the others a miss.
    .open_before:       resb 64
    .open:              resd HA_OPEN_COUNTS
    .refused:           resq 1  ; how many were sent away for want of a place since the server was made (ha_place_refused; httpasm_server_connections_refused)
    .open_behind:       resb 64 - (HA_OPEN_COUNTS * 4 + 8)
endstruc

HA_DELIVER_HANDLER  equ 0       ; options.handler, once per request (M1's contract)
HA_DELIVER_RING     equ 1       ; each worker's ring (options.ring_slots), taken by httpasm_ring_take
HA_BATCH_MAX        equ 64      ; requests a turn's list holds; a full list is published at once

; -----------------------------------------------------------------------------
; A worker's ring (HA_DELIVER_RING): its worker publishes deferred exchanges, one thread takes
; them (httpasm_ring_take). Single producer, single consumer, so neither side locks: the
; producer reads .head to see room, writes slots and then .tail; the consumer reads .tail,
; copies slots and then writes .head. .head sits on a cache line of its own (the consumer's
; stores never disturb the producer's line). Waking follows the workers' own protocol
; (ha_notify_worker), on a futex word of its own (.signal): the consumer announces its sleep
; with an xchg, reads .signal, and looks at .tail and .closed once more before it waits on
; .signal as read; the producer publishes .tail with an xchg and, only if .sleeping is set,
; changes .signal and wakes it - so a publish between the consumer's look and its wait makes
; the wait return at once (httpasm_ring_take proves it). .tail itself cannot be the futex word:
; the stop must change the word too, without touching the ring's positions.
; -----------------------------------------------------------------------------
struc ring
    .head:              resq 1  ; the consumer's next slot (written by the consumer only)
    .pad0:              resb 56
    .tail:              resq 1  ; the producer's next slot (written by the producer only)
    .sleeping:          resd 1  ; 1 while the consumer waits or is about to
    .signal:            resd 1  ; the futex word: changed by a publish the consumer may sleep through, and by the stop
    .closed:            resd 1  ; 1 once the server stopped: an empty ring then answers -ECANCELED
    .pad1:              resb 44
    .mask:              resq 1  ; slots - 1 (written once, by httpasm_server_create)
    .pad2:              resb 56
    .slots:                     ; httpasm_exchange *[slots] follow, from the 4th cache line
endstruc

; -----------------------------------------------------------------------------
; The exchange: one request and its response, as the handler sees it. HTTP/1.1 embeds it in
; its connection; HTTP/2 in each stream (h2stream), with .stream set, so a pointer to it leads
; back to both.
; -----------------------------------------------------------------------------
struc exchange
    .conn:              resq 1
    .state:             resd 1  ; X_*
    .trailer_count:     resd 1
    .body:              resq 1  ; the decoded body (HTTP/1.1: in the input buffer; HTTP/2: the stream's)
    .body_length:       resq 1
    .trailers:          resq 1  ; httpasm_field[trailer_count]
    .request:           resq 1  ; httpasm_request * (the connection's, or the stream's)
    .stream:            resq 1  ; HTTP/2: the h2stream; 0 for HTTP/1.1; (6b) QUIC: the hqstream; (7c) HTTP/3: the
                                ; h3stream
    .kind:              resd 1  ; (M4 step 6b) EK_*: whose exchange - .stream alone no longer tells
    .room_octets:       resd 1  ; .room's; 0: it has none
    .room:              resq 1  ; memory for an answer that comes from another thread (completion.lent), beside the request, and as
                                ; long as that the exchange's own: nothing else is written there, so the answering thread asks
                                ; nobody. HTTP/1.1: what the request's records leave of their area, or (struc ahead) its share
                                ; of the buffer; HTTP/2: what the stream and its request's head leave of their block
                                ; (HA_H2_STREAM_OCTETS or HA_H2_STREAM_LARGE). HTTP/3 and hq-interop have none: their answers
                                ; cost many times what malloc does
    ; (2027-01-02) Of an answer that comes in parts, and of a program that waits for something (parts.asm):
    .flow:              resq 1  ; what either needs (struc xflow), made by the first who does; 0: nobody did
    .client:            resd 1  ; what there is to say of its client, by HTTPASM_EVENT_*: GONE once nothing more of an answer will reach it, while the program still works on that, and LEFT once it has ended its side.
                                ; The worker writes it, and the program's threads read it
    .pad:               resd 1
endstruc

; exchange.kind (M4 step 6b): HTTP/1.1 and HTTP/2 kept their test of .stream; a QUIC exchange is
; told apart first (exchange.asm, server.asm's handle_completions).
EK_TCP              equ 0       ; HTTP/1.1 or HTTP/2 (.stream says which)
EK_QUIC             equ 1       ; an application over QUIC: .conn the qconn, .stream the hqstream
EK_H3               equ 2       ; (M4 step 7c) HTTP/3: .conn the qconn, .stream the h3stream (h3.asm); its answers
                                ; are HTTP/2's in rules and posting (fields and body copied), QPACK-encoded by the
                                ; worker
EK_H2_PROMISE       equ 3       ; (M4 step 8) a completion's kind alone, never an exchange's: an HTTP/2 promise
                                ; posted from another thread (httpasm_exchange_push after a defer) - .conn the
                                ; connection, .stream the promised h2stream (its .parent the stream it goes on).
                                ; The worker writes the PUSH_PROMISE, or refuses the push (the promised stream
                                ; then detached), before any answer posted after it (handle_completions keeps
                                ; the posting order)
EK_H3_PROMISE       equ 4       ; (M4 step 8b) HTTP/3's, as EK_H2_PROMISE: .conn the qconn, .stream the promised
                                ; h3stream (its .parent the request stream it goes on). The worker adds the
                                ; PUSH_PROMISE to that stream's frames (h3.asm's ha_h3_promised), or refuses the
                                ; push (the promised stream then detached); drain_queues detaches it at destroy
EK_TLS              equ 5       ; (2026-12-31) a completion's kind alone: what the program said of a client's certificate (struc tlsq, whose first
                                ; part the completion is). Its connection had waited for it as for a deferred exchange's answer: C_DEFERRED,
                                ; conn.deferred
EK_TLS_QUIC         equ 6       ; the same of a client over QUIC: .conn the qconn (QF_HELD, qconn.deferred)

X_IDLE              equ 0       ; no request
X_IN_HANDLER        equ 1       ; the handler runs: respond writes straight into the output
X_DEFERRED          equ 2       ; the handler deferred: respond posts the response to the worker
X_RESPONDED         equ 3       ; answered
X_POSTED            equ 4       ; a deferred response was posted; the worker has not taken it yet
X_PUSHING           equ 5       ; (M4 step 8) deferred, and a push from another thread is posting its promise
                                ; on it (ha_h2_push; 8b ha_h3_push): X_DEFERRED again once posted. An answer or a push from a
                                ; second thread meanwhile fails (-EINVAL, NULL) instead of slipping between - an
                                ; answer posted before the promise could end and free the stream the promise
                                ; names. A handler that deferred its exchange may return while another thread
                                ; pushes: its dispatcher takes this state for deferred.
; Phase G (upstream.asm): an exchange sent to an upstream by httpasm_exchange_send. The worker that
; owns it calls the caller's done() when the upstream answers; meanwhile it is deferred for every
; purpose of the connection (the handler's return treats it as X_DEFERRED), but no other thread may
; answer it: httpasm_exchange_respond refuses X_UPSTREAM, so the worker's done() and a stray answer
; can never race for it. (6 and 7 since the merge of phase G into M5's branch, 2026-12-12: phase G
; had numbered them 5 and 6 before M4's X_PUSHING took 5; every test of a state is an equality, so
; the numbers carry no order.)
X_UPSTREAM          equ 6
; Inside done(), on the owning worker: httpasm_exchange_respond applies the answer at once
; (ha_completion_apply), with no post and no eventfd; httpasm_exchange_send may chain another
; upstream call. A done() that answers nothing leaves the exchange X_DEFERRED afterwards.
X_CALLBACK          equ 7
; (2027-01-02) Deferred, and its answer begun in parts (httpasm_exchange_part): the program's still, until the part that ends it (X_POSTED).
X_ANSWERING         equ 8

; -----------------------------------------------------------------------------
; (2027-01-02) What an exchange needs beside its request and a whole answer (parts.asm): a block of malloc's, so that nobody else pays for it. It is freed once the exchange is over and no event of its is on the
; way to the program any more, whichever comes last.
;   An event is on its way (XS_ENTRY) from the moment that something happened which the program waits for: first in its worker's list (worker.flows), then, under ring delivery, in the ring, until the taker has it.
; -----------------------------------------------------------------------------
completion_room     equ 112     ; .final's: a posted answer and the few octets of an answer's end over HTTP/1.1 (struc completion is defined further down, and checked there)
struc xflow
    .signals:           resd 1  ; XS_*, atomic: what the program waits to be told, and whether an event of its is on the way
    .flags:             resd 1  ; XF_*: the answering thread's alone
    .next:              resq 1  ; the next one in worker.flows
    .context:           resq 1  ; what an event says (httpasm_exchange_watch): written before one is asked for
    .room:              resq 1  ; and how many octets may still wait for HTTPASM_EVENT_ROOM, likewise
    .to_come:           resq 1  ; the content's octets that are still to be given, or HTTPASM_LENGTH_UNKNOWN. The answering thread's
    .posted:            resq 1  ; the octets given so far: written by the answering thread, read by the worker
    .left:              resq 1  ; those of them that have left: written by the worker, read by the program's threads
    .applied:           resq 1  ; HTTP/1.1: those that went into the connection's output; HTTP/3: those that the core was given. The worker's alone, as all that follows
    .first:             resq 1  ; HTTP/1.1 and HTTP/3: the parts that came and wait for what is before them (completion.next), or 0. HTTP/2: the loan of the stream's chain that the next frame is made of: the first one
                                ; (h2stream.loan), but while a plan of frames is under way, which may have several
    .last:              resq 1  ; HTTP/1.1 and HTTP/3: the last of these; HTTP/2: the last loan of the stream's chain, or 0: nothing waits
    .tail:              resq 1  ; HTTP/2: the part with the trailers, while content waits before it; or 0
    .tail_block:        resq 1  ; its block, where nobody else frees that
    .final:             resb completion_room    ; the last word's own place (httpasm_exchange_part's end without content, _abort): it never fails for want of memory
endstruc
; xflow.signals. The first ones are HTTPASM_EVENT_*, each while the program waits for it.
XS_ROOM             equ 1
XS_GONE             equ 2
XS_LEFT             equ 4
XS_ENTRY            equ 0x100   ; an event of its is on the way
XS_OVER             equ 0x200   ; the exchange is over: whoever takes that event frees the block (ha_flow_told)
XS_ENDED            equ 0x400   ; the program has said its last word on the exchange, so it hears of nothing any more
    times -(XS_ROOM != HTTPASM_EVENT_ROOM) db 0
    times -(XS_GONE != HTTPASM_EVENT_GONE) db 0
    times -(XS_LEFT != HTTPASM_EVENT_LEFT) db 0
; xflow.flags
XF_NO_CONTENT       equ 1       ; the content that is given is not sent: a HEAD's answer, a 204, 205 or 304
XF_CHUNKED          equ 2       ; HTTP/1.1: it goes in chunks
XF_OWED             equ 4       ; the last chunk went without the end of its line, for its content was lent: the next part brings that
XF_CLOSES           equ 8       ; HTTP/1.1: the connection ends behind the answer

; -----------------------------------------------------------------------------
; A connection.
; -----------------------------------------------------------------------------
struc conn
    .fd:                resd 1
    .flags:             resd 1  ; C_*
    .state:             resd 1  ; CS_*
    .pad:               resd 1
    .worker:            resq 1
    ; A server's connection borrows its buffers from its worker (buffers.asm): the input from the read that brings octets
    ; until the last of them left it, the output from the first octet written until the last one was sent. Between
    ; those it has none, and .rcap or .wcap is 0: whoever writes asks for room first (ha_input_borrow, ha_output_reserve).
    ; An upstream's connection keeps its own (upstream.asm).
    .rbuf:              resq 1  ; input: the current message starts at offset 0
    .rcap:              resq 1  ; its octets; 0: no input now (.rlen is 0 then)
    .rlen:              resq 1
    .wbuf:              resq 1  ; output: wbuf[wsent..wlen) is waiting to be sent
    .wcap:              resq 1  ; its octets; 0: no output now (.wlen and .wsent are 0 then)
    .wlen:              resq 1
    .wsent:             resq 1
    .scan_from:         resq 1  ; the head parser's resume point
    .head_length:       resq 1
    .body_end:          resq 1  ; the end of the body decoded so far (chunked), or of the body
    .message_end:       resq 1  ; the end of the whole message, once complete
    ; (2027-01-01) The clock that runs on a server's connection, and its place in the wheel that brings it before its judge in time (clock.asm)
    .deadline:                  ; (an upstream connection's, which has neither: monotonic ms, its timer on the worker's upstream heap)
    .since:             resq 1  ; monotonic ms: since when .clock runs
    .moved:             resq 1  ; the octets that came of a content, or left of an answer, since then (ha_conn_expire judges by them)
    .wheel_next:        resq 1  ; the next connection in the same slot; of a closed one: on the worker's list of those (worker.closed)
    .wheel_from:        resq 1  ; where the pointer to this one stands: in the slot, or in the one before it; 0: it is in no slot
    .tick:              resq 1  ; the tick at which it is looked at; -1: it is new, or before its judge; 0: closed, and never looked at again
    .clock:             resd 1  ; CK_*
    .asked:             resd 1  ; CK_ANSWER, with a rate: 1 once our kernel was asked what the client's has (.acked), which the first look does; .since is then
    .fields:            resq 1  ; httpasm_field[max_fields]; a server's connection has them at the start of the buffer
                                ; that its first HA_BUFFER_INITIAL octets of input lie in, and gives that buffer back by
                                ; this pointer: 0 without an input, and with one that HTTP/2 took (its records are the
                                ; worker's h2_fields)
    .h2:                resq 1  ; HTTP/2: the connection's h2 state (h2.asm); 0 otherwise, and while it is folded
    .h2_folded:         resq 1  ; that state folded, of a connection that idles (fold.asm); 0: it is not. Who meets a connection that
                                ; may have idled reads conn.h2 through H2_STATE_KEPT, or calls ha_h2_unfold first
    .proto:             resd 1  ; HA_PROTO_*: decided by the connection's first octets
    .deferred:          resd 1  ; exchanges deferred and not answered yet (HTTP/1.1: 0 or 1, and as many more as were
                                ; handed over with it, .ahead; HTTP/2: any number of streams): while above 0, a closed
                                ; connection stays allocated as a zombie
    ; io_uring (uring.asm; unused under epoll). conn.pad holds the mask of the armed poll.
    .u_next:            resq 1  ; the worker's pending list: work to submit before the next wait
    .uops:              resd 1  ; references io_uring holds: queued or submitted operations whose
                                ; completions are not handled yet, and the pending list; the
                                ; memory outlives a close until it is 0 (ha_conn_reap)
    .uflags:            resd 1  ; U_*
    .ring_gen:          resd 1  ; the ring the counts above belong to (worker.ring_gen at accept)
    .advertised:        resd 1  ; (M4 step 7d; was upad) 1 once a final answer of this HTTPS connection offered
                                ; the server's HTTP/3 advertisement (Alt-Svc): the next ones go without it. A
                                ; dword of its own, stored 1 by the worker (ha_conn_respond) or by a thread posting a
                                ; deferred answer (exchange.asm): two stores of 1 cannot conflict, and conn.flags,
                                ; which the worker changes by read-modify-write, is never touched from outside.
                                ; 1 from the handshake on where the name that the client asked for has no HTTP/3
                                ; (HTTPASM_TLS_NO_ALT_SVC: tls.asm's tls_choose): nothing is offered then
    .tls:               resq 1  ; HTTPS: the connection's TLS layer (struc tlsc, tls.asm), or 0.
                                ; With it the socket's octets are records: reads land in tlsc.tin
                                ; and sends leave from tlsc.tout, while rbuf and wbuf keep the
                                ; plaintext the HTTP layers parse and write, as on cleartext
    .acked:             resq 1  ; the octets that the client's kernel had acknowledged since the connection opened when
                                ; ha_conn_expire last asked ours (ha_conn_way); 0: it never did
    .due_next:          resq 1  ; the next connection whose answers were applied in this batch and that is to be driven at its
                                ; end (C_DRIVE_DUE: handle_completions)
    .ahead:             resq 1  ; ring delivery: the requests that were handed over together with the one in .request, which the
                                ; client had pipelined behind it (struc ahead, in a buffer of the worker's); 0: none
    .loan:              resq 1  ; HTTP/1.1: an answer's content that is sent from the program's own memory, behind all that the output holds (struc
                                ; loan; C_LOAN says so too); 0: none. An HTTP/2 stream has its own
    .kept:              resq 1  ; what the program keeps with the connection (httpasm_tls_answer, httpasm_exchange_connection_state), or 0. Written once: by
                                ; the worker before the first request, or by a compare-exchange of the threads that have one. The program gets it back
                                ; as the memory goes (server.connection_end)
    ; Phase G: the client's address as accept4 gave it (httpasm_exchange_peer; the server's
    ; tls_select, before the handshake), all zero on an upstream connection (it has a member).
    ; (2026-12-18, one address type everywhere: an httpasm_address, either family whole - the 8
    ; octets before held an IPv4 address, the port and the family, an IPv6 client's address left
    ; out. The IPv6 listener is IPV6_V6ONLY: no IPv4 client comes through it mapped.)
    .peer:              resb httpasm_address_size
    .chunked:           resb httpasm_h1_chunked_size
    .request:           resb httpasm_request_size
    .exchange:          resb exchange_size
endstruc

HA_PROTO_UNKNOWN    equ 0       ; nothing read yet, or a prefix of HTTP/2's preface
HA_PROTO_H1         equ 1
HA_PROTO_H2         equ 2       ; h2c with prior knowledge (RFC 9113 3.3)

; conn.flags
C_CLOSE_AFTER       equ 0x0001  ; close once the output is flushed (a closing response was written)
C_DRAINING          equ 0x0002  ; half-closed: reading and discarding until EOF or the linger ends
C_WANT_WRITE        equ 0x0004  ; output is waiting for EPOLLOUT (POLLOUT, the same bit, under io_uring)
C_DEFERRED          equ 0x0008  ; an exchange is deferred: the connection waits for its response
C_ZOMBIE            equ 0x0010  ; closed while deferred: freed when the response arrives
C_CONTINUE_SENT     equ 0x0020  ; 100 Continue went out for the current request
C_READ_PAUSED       equ 0x0040  ; EPOLLIN is off (deferred, or output past HA_OUTPUT_HIGH)
; The end of the peer's stream was read (a recv returned 0): every octet it sent is in the
; input, and nothing more can arrive. Neither EPOLLIN nor EPOLLRDHUP is asked for again: both
; stay raised at the end of the stream, and asking would wake the worker in a loop while the
; connection cannot act (ha_interest_mask). The connection answers what it holds, its deferred
; answers included (an HTTP/1.1 exchange's C_DEFERRED, HTTP/2's conn.deferred), then closes;
; no request octet can be left unread, so it closes without lingering (ha_conn_flush).
C_PEER_DONE         equ 0x0080
; Closed and on its worker's closed list: the memory stays until the end of the event batch,
; because a later event of the same batch (epoll_wait's events, or io_uring's completions) may
; still name the connection; under io_uring also until its last operation's completion is
; handled (conn.uops, ha_conn_reap). Events for a closed (or zombie) connection are skipped.
C_CLOSED            equ 0x0100
; A request head parsed on this connection: its peer speaks HTTP/1.x. Until then, a refused head
; whose request-line carries no HTTP-version is not HTTP at all (an HTTP/2 client's broken
; preface, another protocol), and the connection closes without an answer.
C_SPOKE             equ 0x0200
; io_uring: the output is with the ring (a SEND is queued for the next submission, or submitted
; and its completion not handled yet). Its completion continues what ha_conn_flush does under
; epoll; meanwhile ha_conn_drive stops, as it does for C_WANT_WRITE. Never set under epoll.
C_SEND_QUEUED       equ 0x0400
; The peer's FIN arrived (EPOLLRDHUP, or io_uring's POLLRDHUP, while a deferred exchange stopped
; the reading) but the end of the stream was not read: requests the client sent before its
; half-close may still wait in the socket ahead of it. EPOLLRDHUP stays raised from the FIN on,
; so it is not asked for again; EPOLLIN still is, once the reading resumes, and the octets
; before the end are read and answered in order, then the end itself (C_PEER_DONE). Counting
; this as the end read closed the connection over those unread requests, a reset that could
; cost the client the answer already sent (RFC 9112 9.6), until 2026-11-26.
C_FIN_SEEN          equ 0x0800
; Phase G (upstream.asm): this connection is one the worker opened to an upstream, not one it
; accepted. Its block is a conn followed by a upx (struc upx, below); conn.state holds its US_*
; state, conn.deadline its timer (the worker's upstream heap, not the wheel: its
; timeouts are the upstream's, not the server's idle one), conn.fields the response's records.
; The dispatchers send its events to ha_up_event, and ha_interest_mask gives its events from its
; state; the generic close, reap and free apply to it unchanged.
C_UPSTREAM          equ 0x1000
; On handle_completions' list of the connections to drive once every answer of the batch was applied (conn.due_next), so that the
; answers of one connection leave in one send however many came: it is there once.
C_DRIVE_DUE         equ 0x2000
; Something came from the peer while an exchange was deferred (C_DEFERRED): it stays in the socket, and EPOLLIN is not asked for
; again before the answer. Until something comes it is, though nothing would be read: nearly every client waits for its answer
; and sends nothing, and to take the interest back for each request and ask for it again behind the answer were two system calls of the
; four that a request cost.
C_HELD              equ 0x4000
; HTTP/1.1: a loan is the last thing that the connection has to send (conn.loan). Nothing is answered before it has left.
C_LOAN              equ 0x8000
; HTTP/2: lent content of some stream may be able to go on, as far as anybody knows: the next flush looks for it, and sends it from where it lies, behind what
; the output holds (h2.asm, "Lent content (loan.asm) on HTTP/2"). Off while the windows hold all of it back, or there is none; so never on where the state is folded (h2_fold takes it off).
C_H2_LOANS          equ 0x10000
; The connection has one of the places that a server with options.max_connections has (server.open): from its accept until it closes, or, where the program still has a request of its
; then, until that is answered (ha_conn_uncount).
C_COUNTED           equ 0x20000
; And that is not one of its clients' any more, but of those that linger behind their last answer (HA_OPEN_LINGERING; ha_conn_lingers).
C_LINGERS           equ 0x40000
; HTTP/1.1: (2027-01-02) a part of an answer went into the output, and not yet its last one: each flush says how much of it has left (ha_parts_left).
C_PARTS             equ 0x80000
; HTTP/1.1: (2027-01-02) such an answer's content ends where the connection does, for nothing else says where (an HTTP/1.0 client, and no length), and its last part is not in the output: the connection's end, if it came
; now, would be none in order, which over TLS an alert says in the place of close_notify (tls_last_word; RFC 9112 9.8).
C_CUT               equ 0x100000

; conn.uflags (io_uring only)
U_PENDING           equ 0x01    ; on the worker's pending list
U_POLL              equ 0x02    ; a POLL_ADD is armed (submitted, its completion not handled)
U_WANT_RECV         equ 0x04    ; a RECV is to be queued at the next submission
U_RECV              equ 0x08    ; a RECV is submitted, its completion not handled
U_SEND              equ 0x10    ; a SEND is submitted, its completion not handled
U_GO_ON             equ 0x20    ; lent content of HTTP/2's stopped with its share of the turn, and its socket may have room: the next turn is to go on with it (uring_conn_work)

; conn.state
CS_HEAD             equ 0       ; waiting for a request head
CS_BODY_LENGTH      equ 1       ; reading a Content-Length body
CS_BODY_CHUNKED     equ 2       ; decoding a chunked body
CS_TRAILERS         equ 3       ; reading the chunked body's trailer section
CS_READY            equ 4       ; the message is complete: the handler may run

; INPUT_PROGRESS conn, octets: request octets just read count as progress (conn.moved, judged
; by ha_conn_expire) while the connection reads an HTTP/1.1 body (CS_BODY_LENGTH,
; CS_BODY_CHUNKED, CS_TRAILERS). A head's octets do not: a head has its time as a
; whole, however it trickles in (slowloris). An HTTP/2 connection stays CS_HEAD here; h2_data
; counts its DATA. Over TLS it is what the records hold that counts (ha_tls_read), and not the records: an
; octet in each would pass for 22 of them. Clobbers ecx and the flags.
%macro INPUT_PROGRESS 2
    mov     ecx, [%1 + conn.state]
    sub     ecx, CS_BODY_LENGTH
    cmp     ecx, CS_TRAILERS - CS_BODY_LENGTH
    ja      %%not_a_body
    add     [%1 + conn.moved], %2
%%not_a_body:
%endmacro

; -----------------------------------------------------------------------------
; A worker.
; -----------------------------------------------------------------------------
HA_POOL_FIRST_BITS  equ 3       ; (M5's client, C5) a worker's own slots for its pools (pools.asm), as a power of two: enough for a server's few upstreams
; (M5's client, C5) The room that a deferred answer over HTTP/1.1 is given for its head at first, doubled until it fits; and what worker.spare has for one, with the completion before it (which is
; defined further down: the check stands there).
HA_ANSWER_HEAD      equ 1024
HA_SPARE            equ HA_ANSWER_HEAD + 128
; What worker.sleeping says (0: awake). Between the two: as many ring as it is above HA_ASLEEP.
HA_ASLEEP           equ 1       ; the worker waits, or is about to, and nobody rings yet
HA_RUNG             equ 3       ; two ring: who posts from now on leaves it to them (ha_notify_worker says why two)
MSGHDR_IOV          equ 16      ; struct msghdr: its vector, and how many parts that has
MSGHDR_IOVLEN       equ 24
; The next DATA frames of lent content over HTTP/2, for one sendmsg or for one record (h2.asm, h2_loans_planned): their heads lie here, their content wherever its programs have it. The
; worker's, for they are made, sent and done with in one go.
struc gather
    .message:           resb 56 ; struct msghdr, whose vector begins with .parts
    .parts:             resb 16                     ; struct iovec: what is left of the output
    .frames:            resb 32 * HA_GATHER_FRAMES  ; two of them for each frame: its head and its content
    .heads:             resb 16 * HA_GATHER_FRAMES  ; the heads, nine octets of sixteen
    .streams:           resq HA_GATHER_FRAMES       ; whose content it is
    .loans:             resq HA_GATHER_FRAMES       ; and the loan that it is a piece of (an answer in parts has several)
    .count:             resq 1  ; (dword) how many frames the record has that is being sealed
endstruc
struc worker
    .server:            resq 1
    .thread:            resq 1  ; pthread_t
    .queue:             resq 1  ; completions posted by other threads (a lock-free stack)
    .sleeping:          resq 1  ; HA_ASLEEP (low dword) while the worker waits or is about to: a thread that
                                ; posts a completion rings the eventfd only then, and counts it up to HA_RUNG,
                                ; at which nobody else does (ha_notify_worker);
                                ; a busy worker takes its queue at the end of every turn instead
    .batch:             resq 1  ; HA_DELIVER_RING: the turn's deferred exchanges (HA_BATCH_MAX
                                ; pointers), published into the ring at the turn's end
    .batch_count:       resq 1  ; how many (low dword)
    .ring:              resq 1  ; HA_DELIVER_RING: this worker's ring (struc ring), else 0
    ; (2027-01-01) The wheel (clock.asm): every open connection of a server's stands in it, in the slot of the tick at which it is to be looked at (.wheel)
    .wheel_at:          resq 1  ; the last tick whose slot was looked at
    .wheel_first:       resq 1  ; nobody is to be looked at before this tick; -1: nobody is there; 0: that has to be found out first (ha_wheel_wait)
    .wheel_due:         resq 1  ; the connections that this turn has still to judge, linked as in a slot; 0 between two turns
    .wheel_marks:       resq HA_WHEEL_SLOTS / 64        ; a bit for each slot that has somebody
    .conn_count:        resq 1
    .now_ms:            resq 1  ; monotonic, read behind every wait and at each turn's end
    ; (2027-01-01) The clients' time, by which they are waited for (clock.asm): as .now_ms, but that it stood still while the worker was held up.
    .clients_ms:        resq 1
    .held_ms:           resq 1  ; for how long that was, all in all
    .due_ms:            resq 1  ; by when the clock is to be read again (in .now_ms' time) by a worker that nobody holds up: as it was read last, or the end of the wait that began then
    .stop_deadline:     resq 1  ; monotonic ms when stopping forces the remaining connections closed
    .closed:            resq 1  ; connections closed during this batch, linked by conn.wheel_next
    .zombies:           resq 1  ; closed connections whose deferred answer has not come yet: a
                                ; stopping worker waits for them too (within the grace)
    ; HTTP/2 scratch, allocated on the worker's first HTTP/2 connection and shared by all of
    ; them (a worker handles one connection at a time): a field block decodes here, and the
    ; result is copied into its stream's own memory before any handler runs.
    .h2_fields:         resq 1  ; httpasm_field[max_fields]
    .h2_space:          resq 1  ; the decoded strings: max_head octets
    .h2_out:            resq 1  ; a response's field list, lower-cased names and HPACK block
    .h2_out_cap:        resq 1
    .epfd:              resd 1
    .listen_fd:         resd 1  ; the IPv4 listener, or -1 (not listening on IPv4, or closed)
    .listen6_fd:        resd 1  ; (M4 step 6a) the IPv6 listener, or -1
    .listen_armed:      resd 1  ; (6a) io_uring: bit 1 << HA_TAG_LISTENER* while that listener's poll
                                ; is armed (server.asm's arm_listener) - with two listeners a pause
                                ; can end while one poll is still armed, and arming it again would
                                ; leave two polls on one listener for good
    .wake_fd:           resd 1
    .stopping:          resd 1
    ; io_uring (uring.asm): the worker's ring when .uring is 1; epoll (.epfd) otherwise.
    .uring:             resd 1  ; 1: this worker waits and does its I/O through its ring
    .ring_fd:           resd 1
    .ring_gen:          resd 1  ; counts the rings this worker made (a start each)
    .sq_mask:           resd 1
    .sq_entries:        resd 1
    .sq_tail:           resd 1  ; the local tail: SQEs written, published at submission
    .cq_mask:           resd 1
    .wake_due:          resd 1  ; the eventfd's poll fired in the batch being handled
    .sq_khead:          resq 1  ; -> the kernel's SQ head (u32)
    .sq_ktail:          resq 1  ; -> the SQ tail the kernel reads (u32)
    .sqes:              resq 1  ; io_uring_sqe[sq_entries]
    .cq_khead:          resq 1  ; -> the CQ head this side advances (u32)
    .cq_ktail:          resq 1  ; -> the CQ tail the kernel advances (u32)
    .cqes:              resq 1  ; io_uring_cqe[cq_entries]
    .ring_map:          resq 1  ; the SQ and CQ rings' one mapping (IORING_FEAT_SINGLE_MMAP)
    .ring_map_size:     resq 1
    .sqes_size:         resq 1
    .pending:           resq 1  ; connections with work for the next submission (conn.u_next)
    .accept_resume:     resq 1  ; monotonic ms when a resting listener is watched again (accept4
                                ; ran out of descriptors or memory: pause_accept); 0: watched
    .quic:              resq 1  ; (M4 step 6b) the worker's QUIC state (struc quicw), or 0 without QUIC
    ; Phase G (upstream.asm): the upstreams this worker has called, and its upstream timers.
    .pools:             resq 1  ; upool list (upool.next), one per upstream that this worker has a connection to, or a request for
    ; (M5's client, C5) How they are found, and which of them has something to do (pools.asm).
    .pool_slots:        resq 1  ; upool *[1 << (64 - .pool_shift)], by the upstream's address: .pool_first, or a block of its own
    .pools_due:         resq 1  ; those to be looked at when the turn ends (upool.next_due): every one where a request waits among them
    .orphans:           resq 1  ; ha_orphans as this worker saw it last
    .pool_shift:        resd 1
    .pool_count:        resd 1
    .pool_first:        resq 1 << HA_POOL_FIRST_BITS
    .uheap:             resq 1  ; conn *[uheap_cap]: a min-heap by conn.deadline (upstream timers)
    .uheap_count:       resq 1
    .uheap_cap:         resq 1
    .up_later:          resq 1  ; requests whose failure was found inside httpasm_exchange_send:
                                ; done() never runs inside send, so they are delivered at the
                                ; end of the worker's turn (ha_up_expire), chained by usend.next
    .up_detached:       resq 1  ; (M5's client, C3a step 2) HTTP/2 streams whose end came before
                                ; their readers took what they hold (UH2S_DETACHED): on no
                                ; connection, so the worker's end finds them here
                                ; (ha_uh2_end_detached), chained both ways by usend.h2_next/h2_prev
    .cb_answered:       resd 1  ; set by httpasm_exchange_respond inside a done(): the exchange
                                ; was answered there (and may be freed: HTTP/2 streams are)
    .in_send:           resd 1  ; > 0 while httpasm_exchange_send runs on this worker
    .up_closed:         resd 1  ; 1 once ha_up_free ran: no request may start (send: -ECANCELED)
    .no_pwait2:         resd 1  ; (M5's client, C4a: here from quicw.flags, both of the wait's microsecond users
                                ; reading it) 1 once epoll_pwait2 was refused (a kernel before 5.11, a seccomp
                                ; profile without it): epoll_wait's milliseconds, rounded up, for the rest of this
                                ; start
    .uquic:             resq 1  ; (C4a) the worker's HTTP/3 upstream side (struc uqw, uh3.asm), made at its first
                                ; HTTP/3 dial and freed as the worker ends, or 0: then nothing of a turn or a wait
                                ; looks at microseconds for an upstream
    ; (M5's client, C0) Requests posted to this worker from other threads (httpasm_upstream_post): a
    ; lock-free stack of usend records, newest first - pushed with lock cmpxchg as answers are onto
    ; .queue, the worker rung only when it sleeps (ha_notify_worker), taken whole with an xchg by
    ; ha_up_posted (in handle_completions: on a wake, at a busy turn's end, at the exit). It holds
    ; HA_POSTS_CLOSED whenever no thread of this worker will take it - from create, and again from
    ; the worker's end (ha_up_free closes it with the same xchg that takes it) until the next start
    ; opens it just before the thread is made: a post that finds it closed is refused, so none is
    ; ever pushed where nothing takes it.
    .up_posted:         resq 1
    ; (M5's client, C3e) A batch of posts taken whole (ha_up_posted) lets each HTTP/2 connection it gives requests to
    ; settle once, at the batch's end: while .up_batching is set, ha_uh2_take queues a request on such a connection
    ; and links the connection here (uh2.due_next, UH2F_DUE) instead of settling it for each request - so the
    ; batch's HEADERS leave in one flush, not one sendto each (C3e measured one a request at 32 streams in flight).
    .uh2_due:           resq 1  ; uh2 blocks to settle at the batch's end (ha_uh2_settle_due), or 0
    .up_batching:       resd 1  ; 1 while ha_up_posted starts a batch's requests
    ; (M5's client, C4g) How the worker is scheduled (upstream.asm's up_schedule, ha_up_look, ha_up_awake; worker_main starts them).
    .policy:            resd 1  ; SCHED_OTHER, or a client engine's SCHED_BATCH
    .sched_at:          resq 1  ; monotonic ms: under SCHED_BATCH, when a wait is next timed; else when SCHED_BATCH may be tried
                                ; (again): -1 never, the program gave the thread a policy of its own
    .sched_from:        resq 1  ; the timed wait's start (monotonic us), or 0: the wait is not timed
    .sched_since:       resq 1  ; monotonic ms: since when .sched_count counts
    .sched_count:       resd 1  ; the requests taken from the posts' stack since then
    .sched_rest:        resd 1  ; ms SCHED_BATCH rests once a wake came late
    ; The buffers that no connection holds now (buffers.asm), by size: HA_BUFFER_INITIAL << (2 * class) octets and
    ; .buffer_extra more. Each class is a stack, linked through its buffers' first qword, so the next connection gets
    ; the one used last, whose lines the caches still have. No lock: a connection never leaves its worker.
    ; The last three stacks have the blocks of HTTP/2 connections' states (ha_h2_state_take) and of its streams (ha_h2_stream_take): sizes of their own, so
    ; that none ever sits in the memory that a large answer went through, all of its pages touched.
    .buffers:           resq HA_BUFFER_STACKS
    .buffer_count:      resd HA_BUFFER_STACKS   ; how many each stack has
    .buffer_low:        resd HA_BUFFER_STACKS   ; the fewest it had since the last look (ha_buffers_trim): nobody needed those
    .buffer_due:        resq 1  ; monotonic ms of the next look, or 0: no stack has any, and nothing wakes the worker
    .buffer_extra:      resq 1  ; octets every buffer has past its class': the records of the server's max_fields,
                                ; HA_BUFFER_EXTRA at least (written once, by httpasm_server_create)
    ; HTTP/2 connections without a stream, whose states are folded once they were quiet for a while (fold.asm): a list through the states
    .h2_resting:        resq 1  ; the first of them, or 0
    .h2_resting_last:   resq 1  ; the last, where the next one goes
    .h2_due:            resq 1  ; monotonic ms of the next look through them, or 0: there is none, and nothing wakes the worker
    .h2_resting_count:  resd 1  ; how many there are
    .h2_look:           resd 1  ; how many of them the look that has begun still has to see
    .buffer_look:       resd 1  ; the stack at which the look at the buffers goes on, where a turn did not end it; else 0
    .large_streams:     resd 1  ; not 0: the HTTP/2 streams that begin get a block of HA_H2_STREAM_LARGE octets, for so many answers more (HA_H2_LARGE_FOR)
    .loans_over:        resq 1  ; the loans that nothing reads any more and whose programs do not know it yet (loan.next), or 0
    .flows:             resq 1  ; (2027-01-02) likewise the exchanges something happened to that their programs wait for (xflow.next), or 0: they hear of it as the turn ends (server.asm, flows_tell)
    ; epoll: the connections that the turn has read from and not served yet, its portion so far, in the order of their events (server.asm, serve_read)
    .unserved_count:    resd 1
    .unserved_octets:   resd 1  ; and how much that was (cleared with the count before it, in one store)
    .unserved_waits:    resq 1  ; us: what their answers will have waited for one another, added up, if requests take as long as they did lately,
    .serve_worth:       resq 1  ; and what that may be in this turn
    .serve_mean:        resq 1  ; 2^HA_SERVE_MEMORY times the us that a connection's requests took lately
    .serve_since:       resq 1  ; how many connections were served since a turn had one event or none: the busier the worker, the more
    .unserved:          resq HA_EVENTS
    .events:            resb HA_EVENTS * EPOLL_EVENT_SIZE
    ; The Date, in a cache line that changes once a second: threads that answer the worker's requests read it as well (ha_date_now), and
    ; beside something that each turn writes they would wait for the line each time.
    alignb 64
    .date_second:       resq 1  ; the realtime second that .date stands for; -1 while it is being written (and before the first)
    .date:              resb 32 ; IMF-fixdate, 29 octets
    ; (M5's client, C5) Room for the one answer that must not fail for want of memory: one with neither fields nor content, given
    ; inside an upstream's done() where malloc has nothing for it (exchange.asm's .spare). ha_completion_apply takes it before that
    ; call returns, on this worker, so one is enough; and it is no block of malloc's, which completion.lent says.
    .spare:             resb HA_SPARE
    ; The DATA frames of lent content that are being made (h2.asm). At the end, for it is as large as nearly all that a turn touches together, and is needed for lent content alone: in the middle it
    ; would put a page between them.
    .gather:            resb gather_size
    ; The wheel's slots: the first connection of each, or 0. Here for the same reason: a turn touches one of them at the most.
    .wheel:             resq HA_WHEEL_SLOTS
    ; (M4 step 6b) A whole number of cache lines, the workers' array 64-aligned (httpasm_server_create):
    ; each worker starts a line of its own, so every qword field is 8-aligned in every worker - the
    ; size was 1,100 octets until then, which left the odd workers' qwords 4 off: LeakSanitizer could
    ; not see their pointers (the QUIC fuzzer's first run reported their quicw leaked), and the atomic
    ; ones split cache lines in some workers (.queue's lock cmpxchg from the threads that post
    ; answers: a split lock, which locks the bus and which kernels with split-lock detection
    ; slow down on purpose) - and no two workers' hot fields share a line.
    alignb 64
endstruc
    ; (a whole number of cache lines: the assembler refuses a negative count - never %if over a struc's
    ; size, which the coverage build's preprocess-only pass cannot evaluate)
    times -(worker_size % 64 != 0) db 0

; -----------------------------------------------------------------------------
; HTTPS (M2 step 5, tls.asm): a connection's TLS layer, between its socket and the HTTP layers.
; One allocation (TLS_ALIGN-aligned): this header, which starts with the engine's connection
; (its record keys 16-aligned inside it), then the engine's memory (the configuration's
; .memory). The ciphertext's buffers are the worker's, as the plaintext's are (buffers.asm): .tin
; from the read that brings records until the last of them was taken in, .tout from the first
; octet for the socket until the last one left; a client's and an upstream's layer have .tin in
; their own block. The layer reads like a socket for the HTTP layers:
; tls_read copies plaintext into rbuf's room and keeps the rest of a record's (.pt, .pt_len)
; for the next call, so a full input stops it as a full socket buffer would - the HTTP layers'
; limits (431, 413) and back-pressure work unchanged. Its writes seal wbuf's plaintext straight
; into .tout (httpasm_tls13_send_to: whole records, no copy; M2 step 6g) behind what the
; engine's output queued (copied into .tout first), and .tout never moves while io_uring's SEND
; reads it (the engine's output span is compacted by output_done). While a large answer waits,
; .tout is a buffer of four whole records: which it is gets chosen whenever it is empty, by what
; waits (tls_out).
; -----------------------------------------------------------------------------
TLS_IN_SIZE         equ 19456   ; ciphertext read: one whole record at the most and part of the
                                ; next - (M3 step 9) TLS 1.2's framing takes 2^14 + 2048 octets of
                                ; fragment (RFC 5246 6.2.3; TLS 1.3's 2^14 + 256), so such a record
                                ; must fit whole to be judged (record_overflow once opened): a
                                ; smaller tin would wait for room that never comes
TLS_OUT_SIZE        equ 17408   ; ciphertext to send: a whole record at a time at least
TLS_ALIGN           equ 64
    times -(TLS_IN_SIZE < HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS12_CIPHERTEXT_MAX) db 0
; TLS_RECORD_MAX: the largest record the driver seals, one of 2^14 octets of data with either
; version's overhead at its larger (header, data, and TLS 1.2's explicit nonce of AES-GCM - 8 -
; and tag, more than TLS 1.3's type octet and tag: M3 step 9); TLS_OUT_BULK: .tout while a large
; answer waits - four of them, so a send takes
; 64 KiB at a time (M2 step 6g, measured: a 64 KiB .tout with whole records cost 21% less CPU a
; MiB than 17 KiB with records cut to the engine's span, every round of five - a MiB in 16
; sends instead of 60 gave about half of that, alone 1.117, and whole records the rest; the
; engine's span one record larger instead gave nothing measurable). Borrowed only for that
; answer, so small answers fill the 17 KiB alone and idle connections have neither.
TLS_RECORD_MAX      equ HTTPASM_TLS_RECORD_HEADER + 16384 + HTTPASM_TLS12_EXPLICIT_NONCE + HTTPASM_TLS_TAG
TLS_OUT_BULK        equ 4 * TLS_RECORD_MAX
    times -(TLS_OUT_SIZE < TLS_RECORD_MAX) db 0     ; (the smaller tout holds a whole record)
    ; (a server's: tin and the smaller tout each lie in a buffer of the first class, the larger in one of the second)
    times -(TLS_IN_SIZE > HA_BUFFER_INITIAL + HA_BUFFER_EXTRA) db 0
    times -(TLS_OUT_SIZE > HA_BUFFER_INITIAL + HA_BUFFER_EXTRA) db 0
    times -(TLS_OUT_BULK > 4 * HA_BUFFER_INITIAL + HA_BUFFER_EXTRA) db 0

struc tlsc
    .engine:            resb httpasm_tls13_connection_size  ; first: TLS_ALIGN-aligned
    .tin:               resq 1  ; ciphertext from the socket: [tin_off, tin_len) not taken yet
    .tin_off:           resq 1  ;  (taken records before tin_off hold the plaintext .pt points
    .tin_len:           resq 1  ;  into, kept until .pt_len is 0); 0: a server's, none borrowed now
    .pt:                resq 1  ; the last DATA record's plaintext not copied into rbuf yet
    .pt_len:            resq 1
                                ; (M5's client, C5) A client's layer has no .tout: its records wait in the engine, and a large
                                ; content's in .tout_bulk, [tout_sent, tout_len) of it (seal.asm)
    .tout:              resq 1  ; ciphertext for the socket: [tout_sent, tout_len) waiting, in a
    .tout_len:          resq 1  ;  buffer of the worker's (switched only while empty: no SEND reads
    .tout_sent:         resq 1  ;  it then)
    .tout_capacity:     resq 1  ; .tout's octets: TLS_OUT_SIZE, or TLS_OUT_BULK while a large answer
                                ; waits; 0: none borrowed now
    .tout_bulk:         resq 1  ; a client's alone (seal.asm): its large content's records, or 0
    .early_end:         resq 1  ; the plaintext input's octets [0, early_end) came in 0-RTT data
                                ; (moved down as messages leave the input: ha_tls_consumed)
    .flags:             resd 1  ; TC_*
    .pad:               resd 1
    .under:             resq 1  ; (M5's client, C5) the layer below: its records go into that one's as data and come out of it (upstream.asm's
                                ; utls_*: an origin's TLS inside a proxy's); 0: the socket
    .memory:            resq 1  ; a server's: the engine's memory, one of the worker's buffers, while the handshake lasts
                                ; (ha_tls_rest gives it back); 0: settled, or a client's, whose memory follows this record
    .memory_octets:     resq 1  ; its octets, as ha_buffer_take told them
endstruc
TLSC_SIZE           equ (tlsc_size + TLS_ALIGN - 1) / TLS_ALIGN * TLS_ALIGN   ; a client's engine's memory after it, or
TLS_ROOM            equ 256     ; a server's room for what its engine still needs once the handshake is over (ha_tls_settle, which refuses a
                                ; smaller one: nothing would ever be given back)

; tlsc.flags
TC_OPEN             equ 0x01    ; the protocol is chosen (ALPN): plaintext may flow to the HTTP layers
TC_H2               equ 0x02    ; ALPN chose h2: the connection must open with HTTP/2's preface
TC_FAILED           equ 0x04    ; the engine failed: its alert goes out, then the connection closes
TC_CLOSING          equ 0x08    ; our close_notify is queued (the connection closes after it)
TC_PEER_CLOSED      equ 0x10    ; the peer's close_notify came: it sends nothing more
TC_EARLY            equ 0x20    ; the plaintext .pt holds is 0-RTT data
TC_ASKED            equ 0x40    ; the program was asked about the client's certificate (tls_ask): once in a connection's life
TC_HELD             equ 0x80    ; and has not said yet what it thinks of it: no record is taken until then

; -----------------------------------------------------------------------------
; The C ABI's client (client.asm; httpasm_client): one connection, blocking, one thread at a time - HTTP/1.1
; over TCP, in the clear or over TLS (.tls), or (M4 step 9) HTTP/3 over QUIC (.quic: client_quic.asm). Kept
; here since step 9 so both files read the same record.
; -----------------------------------------------------------------------------
struc client
    .rbuf:              resq 1
    .rcap:              resq 1
    .rlen:              resq 1
    .consumed:          resq 1  ; the last response's octets: they leave the input next call
    .wbuf:              resq 1
    .wcap:              resq 1
    .fields:            resq 1  ; httpasm_field[HA_CLIENT_FIELDS]
    .fd:                resd 1
    .open:              resd 1  ; 1 while the connection may carry another request
    .chunked:           resb httpasm_h1_chunked_size
    .tls:               resq 1  ; HTTPS: the TLS block (driver.inc's struc tlsc: the engine, then
                                ; its memory, then tin; (C5) a large content's records in .tout_bulk: seal.asm),
                                ; or 0 on a cleartext client
    .session:           resq 1  ; the newest session the server's tickets gave (malloc'd, exactly
                                ; .session_length octets; a secret: wiped before it is freed)
    .session_length:    resq 1
    .max_input:         resq 1  ; httpasm_client_limit's bound on the input's octets (0: none)
    .deadline:          resq 1  ; the current send's end, CLOCK_MONOTONIC milliseconds (0: none)
    .total:             resd 1  ; httpasm_client_limit's milliseconds for each send (0: none)
    .timeout:           resd 1  ; the connect's timeout_ms, or (C5) httpasm_client_timeout's: each wait's
                                ; bound (0: none), which a deadline's poll keeps as SO_RCVTIMEO and SO_SNDTIMEO do
    .quic:              resq 1  ; (M4 step 9) the QUIC block (struc qclient, client_quic.asm): the client speaks
                                ; HTTP/3 over it, .fd its UDP socket; 0: a TCP client
    .secret:            resq 1  ; (M5's client, C5) a request's own credentials stand among wbuf's first octets, up to here: wiped once its
                                ; head left, before wbuf grows, and as the connection is given up (client_unsecret); 0: none
    .opened:            resd 1  ; (C5) httpasm_client_open was called: a client has one connection in its life
    ; (C5) What httpasm_client_cancel, on another thread, and the calls it ends tell each other (client.asm: httpasm_client_cancel
    ; says in which order, and why):
    .cancelled:         resd 1  ; 1, for good: every call from then on ends with -ECANCELED
    .cancelling:        resd 1  ; how many cancels are between their look at .fd and their last use of it: no close meanwhile
    .dialling:          resd 1  ; 1 from before .fd is known until its connect is over
    .answered:          resd 1  ; (C5) 1 once a request was answered: a TLS failure met before the next is an end like any other then (ct_idle)
    alignb 8
    .idle_until:        resq 1  ; (C5) from when on the server may close this idle connection, less a second (ha_clock_ms's milliseconds);
                                ; 0: it never said
    .idle_seconds:      resd 1  ; (C5) how long it keeps one, by the last of its answers whose Keep-Alive told; 0: none has
    alignb 8
endstruc

; -----------------------------------------------------------------------------
; A response posted from another thread to a deferred exchange's worker. HTTP/1.1's is
; serialized by the answering thread (the writer is pure). HTTP/2's cannot be: its HPACK
; encoder belongs to the connection, so the completion carries copies of the fields and the
; body, and the worker encodes them.
; -----------------------------------------------------------------------------
struc completion
    .next:              resq 1
    .conn:              resq 1
    .exchange:          resq 1  ; HTTP/1.1: the exchange that it answers, by which the answer to one of a pipeline finds its
                                ; place (ha_ahead_answered)
    .length:            resq 1  ; HTTP/1.1: the serialized response's octets, after this header
    .stream:            resq 1  ; HTTP/2: the h2stream; 0 for HTTP/1.1
    .fields:            resq 1  ; HTTP/2: httpasm_field[field_count], in this block
    .body:              resq 1  ; HTTP/2: the body, in this block
    .body_length:       resq 1
    .close:             resd 1  ; HTTP/1.1: the response closes the connection
    .status:            resd 1  ; HTTP/2: the status; 0: httpasm_exchange_refuse's REFUSED_STREAM
                                ; (6b) QUIC: the status (hq: 2xx sends the body, any other resets)
    .field_count:       resd 1
    .kind:              resd 1  ; (M4 step 6b) EK_*: a QUIC exchange's answer (.conn the qconn,
                                ; .stream the hqstream, .body/.body_length the copy) is told apart
                                ; by it; every completion sets it (they are malloc'd). (7c) EK_H3:
                                ; .stream the h3stream, .fields and .body copies as HTTP/2's, .status
                                ; 0 httpasm_exchange_refuse's (our side reset: H3_REQUEST_REJECTED)
    .lent:              resd 1  ; 1: it lies in its exchange's room (exchange.room) or in worker.spare, and nobody frees it; 0: it is a
                                ; block of malloc's. Whoever frees one asks before it is applied: the room goes back with its request
    .part:              resd 1  ; (2027-01-02) HTTPASM_PART_* and HP_*: a part of an answer (parts.asm); 0: a whole one. (Whoever makes an answer writes it with .lent, as one qword)
    .loan:              resq 1  ; an answer's content that is not copied into it (struc loan), or 0. Set in every completion but a promise's: whoever
                                ; drops an answer has to end its loan (ha_loan_over)
endstruc
    times -(completion_size + HA_ANSWER_HEAD > HA_SPARE) db 0       ; worker.spare holds one and its head
    times -(completion.part - completion.lent != 4) db 0
    times -(completion_size + 8 > completion_room) db 0             ; xflow.final has one and the last chunk, with a line's end that is owed

; NO_MORE_EVENTS: the last word on an exchange is about to be posted, and nothing can keep it from that any more: its program hears of no event behind it (httpasm.h). Before the push, for behind that the exchange
;   may be gone. %1 = the register with the exchange. Clobbers rax and the flags.
%macro NO_MORE_EVENTS 1
    mov     rax, [%1 + exchange.flow]
    test    rax, rax
    jz      %%none                          ; (nearly always: nobody ever asked for one)
    lock or dword [rax + xflow.signals], XS_ENDED
%%none:
%endmacro

; completion.part: httpasm_answer_part's flags, and
HP_PART             equ 0x80    ; always: no part is 0
HP_ABORT_BIT        equ 8
HP_ABORT            equ 1 << HP_ABORT_BIT   ; the answer breaks off (with HTTPASM_PART_END): .body_length is httpasm_exchange_abort's error

; A question to the program about a client's certificate (tls.asm's tls_ask): a block of malloc's, with the place for the answer in it, so that an answer
; asks nobody for memory. The program has it until httpasm_tls_answer, which posts it; the worker frees it then.
struc tlsq
    .posted:            resb completion_size    ; .kind EK_TLS or EK_TLS_QUIC, .conn the connection; the rest 0
    .alert:             resd 1  ; the answer: 0, or the alert by which the connection ends
    .flags:             resd 1  ; HTTPASM_TLS_FORGET, HTTPASM_TLS_TICKETS
    .kept:              resq 1  ; what the program keeps with the connection (conn.kept, qconn.kept), or 0
endstruc

; An answer's content that is sent from the program's own memory (loan.asm): a block of malloc's, made by the thread that answers. It hangs on the posted
; answer (completion.loan), then on the connection or the stream, and last on the worker's list of those that are over, which tells the program and frees it.
struc loan
    .next:              resq 1  ; worker.loans_over: the next one
    .body:              resq 1  ; the first octet that has not left (over HTTP/3: that the core was not given)
    .left:              resq 1  ; how many have not
    .done:              resq 1  ; what is called once nothing reads the body any more, or 0
    .context:           resq 1  ; its argument; without a function the uint32_t that becomes 1, or 0
    ; HTTP/1.1 in the clear: what a SENDMSG takes. Here, for io_uring reads it when the turn's submissions go.
    .message:           resb 56 ; struct msghdr, whose vector is .parts
    .parts:             resb 32 ; struct iovec[2]: what is left of the output, what is left of the body
    ; (2027-01-02) HTTP/2, an answer in parts:
    .chain:             resq 1  ; the loan of the next part that waits, or 0
    .size:              resq 1  ; how many octets it had
    .ends:              resd 1  ; H2_FLAG_END_STREAM where the answer ends with it, as every whole one; 0: more may come
    .pad:               resd 1
endstruc

; A part of an answer over HTTP/2 or HTTP/3 (parts.asm): one block, which begins as a posted answer. Where its content has to wait the block becomes the content's loan, so nothing is copied twice;
; what such a part has beside that stands behind.
struc xpart
    .posted:            resb loan_size  ; struc completion, then perhaps struc loan
    .trailers:          resq 1  ; httpasm_field[trailer_count], in this block
    .trailer_count:     resd 1
    .pad:               resd 1
    .declared:          resq 1  ; with the head: the content's whole length, or HTTPASM_LENGTH_UNKNOWN
endstruc
PT_BLOCK            equ xpart_size      ; the fields' records and strings are behind it, then the content
    times -(loan_size < completion_size) db 0
    times -(PT_BLOCK % 16 != 0) db 0

; -----------------------------------------------------------------------------
; Requests handed over ahead of their turn (ring delivery, HTTP/1.1; connection.asm). A client may send requests without waiting for
; the answers (RFC 9112 9.3.2). One at a time each of them costs a trip to the taker's thread and one back, with a send of
; its own, where HTTP/2's streams share one of each. So what is whole in the input behind the request that is handed over goes
; with it, as long as the program may work on them side by side: all have safe methods and none has a content. Each has an
; exchange, a request and its fields' records of its own here, in a buffer that the worker lends the connection until the last
; one is answered; their octets stay in the input, which does not move meanwhile. The answers leave in the requests'
; order, whatever order they come in: one that comes early waits in its request's place.
;   What the records leave of the buffer is shared out among them as the rooms of their answers (exchange.room). A share too small for a short
; answer would only cost a try: they have none then.
; -----------------------------------------------------------------------------
HA_AHEAD_ROOM       equ 1024        ; a share at the most: a completion, a head, and a content of some 700 octets
HA_AHEAD_ROOM_LEAST equ 256         ; and at the least: a completion, a head with a few fields, and a line of text
struc ahead
    .octets:            resq 1  ; the buffer's, which ha_buffer_give must be told
    .turn:              resq 1  ; the exchange whose answer goes into the output next: conn.exchange at first
    .first:             resq 1  ; the first aheadreq, 0 for none
    .end:               resq 1  ; where the last of them ends in the input
    .requests:                  ; the aheadreqs, each behind the records of the one before it; behind the last one's, the rooms
endstruc
struc aheadreq
    .exchange:          resb exchange_size          ; (first: an exchange's address is its aheadreq's)
    .request:           resb httpasm_request_size
    .answer:            resq 1  ; its answer (a completion), come before its turn; 0
    .next:              resq 1  ; the aheadreq behind it, 0 for the last
    .fields:                    ; httpasm_field[request.field_count]
endstruc

; -----------------------------------------------------------------------------
; HTTP/2 (h2.asm): what this side advertises, and the engine's state.
; -----------------------------------------------------------------------------
; (2027-01-01) The defaults of the server's own limits (httpasm_server_options.h2).
HA_H2_MAX_STREAMS       equ 100         ; SETTINGS_MAX_CONCURRENT_STREAMS
; (M4 step 8) The streams this side promised (server push) that one connection holds at once, in
; the stream table beside the client's own (room of their own: a client within its
; limit is never refused for a push's slot). A push past it - or past the client's
; SETTINGS_MAX_CONCURRENT_STREAMS - is refused to the caller (httpasm_exchange_push: NULL), as
; the client then fetches the resource itself. 32: a page's critical resources rarely number
; more, and the table's lookup costs per active stream (h2_slot).
HA_H2_PUSHES            equ 32
HA_H2_WINDOW            equ 262144      ; SETTINGS_INITIAL_WINDOW_SIZE: each stream's receive window
HA_H2_CONNECTION_WINDOW equ 16777216    ; the connection's receive window (a WINDOW_UPDATE at start)
HA_H2_TABLE             equ 4096        ; SETTINGS_HEADER_TABLE_SIZE: sent where it is another
HA_H2_FRAME             equ 16384       ; SETTINGS_MAX_FRAME_SIZE: likewise
HA_H2_SLOTS             equ HA_H2_MAX_STREAMS + HA_H2_PUSHES    ; the active streams that struc h2 itself has room for
HA_H2_SLOTS_LARGE       equ 512         ; the first larger room (h2_room), a power of two; each further one is twice as large
HA_H2_CLOSED_RING       equ 64          ; recently closed streams remembered, with how they closed
HA_H2_MAX_CONTINUATIONS equ 128         ; CONTINUATION frames in one field block (a flood beyond)
HA_H2_RESET_FLOOR       equ 128         ; peer resets tolerated before the rapid-reset rule applies
; The glitch budget (h2_glitch): frames that cost work and move no request forward - PRIORITY,
; empty DATA without END_STREAM, unknown frame types, and every stream error the peer's frames
; provoke. A token bucket per connection: HA_H2_GLITCH_BURST at once, refilled by
; HA_H2_GLITCH_RATE a second; spent, the connection ends with ENHANCE_YOUR_CALM (RFC9113-10.5-6).
; nghttp2 1.71's defaults (NGHTTP2_DEFAULT_GLITCH_BURST and _RATE), which carried it through the
; 2023-2025 flood disclosures: no ordinary client comes near them.
HA_H2_GLITCH_BURST      equ 10000
HA_H2_GLITCH_RATE       equ 330

; Both ends of a list, or a stream's place in one: the list goes round, so its first stream's .previous and its last one's .next are the list itself, and an empty one
; is its own neighbour (ha_h2_state_made). A stream can leave the one it is in without anybody asking which that is.
struc h2links
    .next:              resq 1
    .previous:          resq 1
endstruc

struc h2
    ; What only a connection in use needs: the folded copy of an idle one does without it (fold.asm).
    .next:              resq 1  ; the worker's list of states that may be folded (worker.h2_resting), or 0 at its end
    .previous:          resq 1
    .conn:              resq 1  ; the connection whose state this is
    .used:              resq 1  ; monotonic ms: the end of its last drive (ha_h2_rest)
    .decoder:           resq 1  ; the HPACK decoder's table (in this block, after the stream table)
    .encoder:           resq 1  ; the encoder's
    ; (2027-01-01) Where the active streams are: in this block (.streams), or, where a client has more than fit there, in one of their own (h2_room).
    .streams_at:        resq 1  ; their addresses, .stream_count of them
    .table:             resq 1  ; that block, or 0
    .index:             resq 1  ; in it, behind the addresses: a hash table of (id, slot << 32), twice as many as it has slots, 0 for none; 0: .ids says it
    .index_times:       resq 1  ; server.h2_ids, with which an id's place in it is found
    .index_mask:        resd 1  ; its entries, less 1: a power of two less 1
    .room:              resd 1  ; the slots at .streams_at
    .block:             resq 1  ; a field block assembled from HEADERS and CONTINUATION, or 0
    .block_length:      resq 1
    .block_cap:         resq 1
    .frame_payload:     resq 1  ; the frame being handled: its payload
    .frame_length:      resd 1  ;   its length
    .frame_stream:      resd 1  ;   its stream id (the reserved bit cleared)
    .frame_type:        resd 1
    .frame_flags:       resd 1
    .block_stream:      resd 1  ; the stream whose field block is being assembled; 0 when none
    .block_kind:        resd 1  ; H2K_*: what the block will be once whole
    .block_flags:       resd 1  ; the HEADERS frame's flags (END_STREAM) and H2B_*
    .block_frames:      resd 1  ; CONTINUATION frames so far
    ; (M4 step 8) Server push (RFC 9113 8.4; ha_h2_push, h2_promise).
    .promises:          resq 1  ; the streams the running handler promised, newest first (linked by
                                ; h2stream.promised), settled when it returns (h2_dispatch); else 0
    .resting:           resd 1  ; H2R_*
    .waiting:           resd 1  ; (2027-01-01) how many streams are in .held and .lent
    ; (2027-01-01) The time of the connection's streams (H2_CLOCK, h2.asm): it stands still while the socket is full, for nothing is read from the client then
    .still:             resq 1  ; monotonic ms: since when it stands; 0: it goes
    .stood:             resq 1  ; ms: how long it has stood in all
    .block_since:       resq 1  ; in it: when the field block began that is open (.block_stream)
    ; (2027-01-01) The clock of the connection's window, for which all who are in .held or .lent wait together, in turn: how long that was, and what the client let through meanwhile, for any
    ; of them (ha_h2_expire). Its runs are added up until no stream is open (h2_close): whoever lets an octet through from time to time would begin one after the other.
    .window_waited:     resq 1  ; ms of the connection's own time. While somebody waits, less the time at which that began: with the time now it is how long they have waited (h2_waits)
    .window_taken:      resq 1  ; the content octets that went, whoever waited or not
    ; (2027-01-01) The streams whose content waits and whose own window would let some go (struc h2links; h2_waits). Whoever may let something go looks here, and never at
    ; all that the client has open.
    .held:              resb h2links_size   ; copied content, which the connection's window holds back: .send_window is 0 or less where somebody is here (but within h2_resume_held)
    .lent:              resb h2links_size   ; lent content, in the order of their turns: the connection's flush takes it from here
    ; What a folded copy keeps as it is, from here up to .closed (H2_KEPT octets).
    .send_window:       resq 1  ; signed: what this side may still send on the connection
    .recv_window:       resq 1  ; what the peer may still send on it
    .recv_unacked:      resq 1  ; received DATA octets not given back with WINDOW_UPDATE yet
    .opened:            resq 1  ; streams the peer opened (rapid-reset accounting)
    .glitch_tokens:     resq 1  ; the glitch budget left, in thousandths of a glitch (h2_glitch)
    .glitch_time:       resq 1  ; monotonic ms the budget was last refilled to
    .heard:             resq 1  ; monotonic ms: when the client's last frame came, whatever it was (ha_h2_expire asks for one behind a long silence)
    .ping_at:           resq 1  ; monotonic ms: when it was asked for one; 0: nothing is asked of it
    .state:             resd 1  ; H2S_*
    .flags:             resd 1  ; H2F_*
    .last_stream:       resd 1  ; the highest stream id the peer opened
    .stream_count:      resd 1  ; streams in .streams
    .peer_window:       resd 1  ; the peer's SETTINGS_INITIAL_WINDOW_SIZE
    .peer_frame:        resd 1  ; the peer's SETTINGS_MAX_FRAME_SIZE
    .resets:            resd 1  ; active streams reset: by the peer, or by this side because of
                                ; the peer's frames (h2_count_reset)
    .closed_next:       resd 1  ; the ring's next slot
    .push_enabled:      resd 1  ; the client's SETTINGS_ENABLE_PUSH: 1 (its initial value) or 0
    .peer_streams:      resd 1  ; the client's SETTINGS_MAX_CONCURRENT_STREAMS (no limit until it
                                ; says: 0xFFFFFFFF) - the streams this side may have open at once,
                                ; promised ones counted too (h2_promise: a reserved stream turns
                                ; half-closed at its HEADERS, which must not pass the limit)
    .pushes:            resd 1  ; the active streams this side promised (in .streams)
    .next_push:         resd 1  ; the next promised stream's id: 2, 4, ... (RFC 9113 5.1.1: even and
                                ; rising; an even id at or past it is idle)
    .closed:            resq HA_H2_CLOSED_RING  ; id | H2C_* << 32
    ; The active streams, unordered: the client's (server.h2's max_streams at most, h2_headers) and
    ; (M4 step 8) the ones this side promised (HA_H2_PUSHES at most, h2_promise). Footgun: they are here only as long as
    ; they all fit (.streams_at says where).
    .streams:           resq HA_H2_SLOTS
    ; Each active stream's id, in the same slot as .streams: h2_slot compares four per SSE2
    ; instruction from this one array instead of following every stream's pointer. Slots past
    ; stream_count hold stale ids (or 0), and the 4 past the last slot pad its 16-octet loads. (Not kept where .index is.)
    .ids:               resd HA_H2_SLOTS + 4
endstruc
H2_KEPT             equ h2.closed - h2.send_window
    times -(H2_KEPT % 8 != 0) db 0
    times -(h2_size % 8 != 0) db 0
; A state's block: the record above, then HPACK's two tables, 64-aligned in malloc's 16-aligned block: the decoder's, of server.h2_decoder_octets, and the
; encoder's, of httpasm_hpack_size(HA_H2_TABLE) whatever the limits say: a header, a ring of so many slots as is the power of two above the most entries, its
; data twice. So many octets in all (server.h2_state_octets) by default, and for any decoder's table up to the default's:
HA_H2_TABLE_SLOTS   equ 256
    times -(HA_H2_TABLE_SLOTS <= HA_H2_TABLE / 32 + 1) db 0
    times -(HA_H2_TABLE_SLOTS / 2 > HA_H2_TABLE / 32 + 1) db 0
HA_H2_TABLE_OCTETS  equ 64 + 4 * HA_H2_TABLE_SLOTS + 2 * HA_H2_TABLE + 64
HA_H2_STATE_OCTETS  equ h2_size + 64 + 2 * HA_H2_TABLE_OCTETS

; An idle connection's state, folded (fold.asm; conn.h2_folded): one allocation, exactly as large as it has to be.
struc h2folded
    .kept:              resb H2_KEPT    ; struc h2 from .send_window up to .closed, as it was
    .remembered:        resq 1          ; how many of the closed streams' records follow
    ; then those records (h2.closed's, 8 octets each), the decoder's table and the encoder's, packed (ha_hpack_pack)
endstruc

; H2_STATE_KEPT reg, conn: reg = where the fields of struc h2 that a folded copy keeps are, by their names in struc h2, whether the state of
; that connection (a register) is folded or not; 0, and ZF set, when it speaks no HTTP/2. Clobbers the flags.
; Footgun: a folded one has nothing else there: what lies before .send_window or from .closed on is not its memory. It is for who asks
; for the flags or the last stream of a connection that may have idled; frames and streams need ha_h2_unfold.
%macro H2_STATE_KEPT 2
    mov     %1, [%2 + conn.h2]
    test    %1, %1
    jnz     %%there
    mov     %1, [%2 + conn.h2_folded]
    test    %1, %1
    jz      %%there
    sub     %1, h2.send_window - h2folded.kept  ; (never 0: ZF clear)
%%there:
%endmacro

; Whether a state is on its worker's list of those that may be folded (h2.resting).
H2R_NONE            equ 0       ; it is not: it was made, or unfolded, and its first drive has not ended yet, or a stream has been open since
H2R_LISTED          equ 1       ; it is
H2R_AGAIN           equ 2       ; it is, and was used again since it went there

H2S_PREFACE         equ 0       ; the client's preface is next
H2S_SETTINGS        equ 1       ; its first frame must be SETTINGS
H2S_OPEN            equ 2

H2F_CLOSING         equ 0x01    ; the final GOAWAY is written (an error, or a goodbye): input ignored, close after it
H2F_GOAWAY_RECEIVED equ 0x02    ; the peer is leaving: close once no stream is active
H2F_NOTICE          equ 0x04    ; a graceful stop's first GOAWAY (last stream 2^31 - 1) went out:
                                ; streams already on their way are still served, none should follow
H2F_NOTICE_ACKED    equ 0x08    ; the PING sent after that GOAWAY came back: everything the client
                                ; sent before it saw the notice has arrived (RFC 9113 6.8's round
                                ; trip), so an idle connection may now close with the final GOAWAY
H2F_UNSEEN          equ 0x10    ; (2027-01-01) the connection's judge came while its output waited, or its handshake lasted, and left its streams alone: they are
                                ; looked at once their time goes on (ha_clock_goes_on)
H2F_ADVERTISED      equ 0x20    ; (M4 step 7d) a final answer on this connection carried an Alt-Svc - the
                                ; server's HTTP/3 advertisement or the handler's own: the next ones go without
                                ; the server's (ha_h2_respond)

; How a remembered stream closed: what a later frame on it means (RFC 9113 5.1).
H2C_NORMAL          equ 1       ; both sides ended it: DATA or HEADERS are a connection error STREAM_CLOSED
H2C_PEER_RESET      equ 2       ; the peer reset it: a stream error STREAM_CLOSED
H2C_RESET           equ 3       ; this side reset it: frames already in flight are ignored

; What a field block is (block_kind)
H2K_REQUEST         equ 1       ; a new stream's request head
H2K_TRAILERS        equ 2       ; an open stream's trailer section
H2K_DISCARD         equ 3       ; decoded only to keep HPACK in step, then dropped
H2K_REFUSE          equ 4       ; a new stream over the concurrency limit: RST_STREAM REFUSED_STREAM
H2K_CLOSED          equ 5       ; a half-closed or reset stream: RST_STREAM STREAM_CLOSED after decoding
H2B_SELF_DEPENDENT  equ 0x100   ; block_flags: the HEADERS' priority named the stream itself
H2B_EARLY           equ 0x200   ; block_flags: the HEADERS frame began in TLS 0-RTT data (HTTPS):
                                ; its request is HTTPASM_REQUEST_EARLY_DATA (RFC 8470)

struc h2stream
    ; (2027-01-01) Its place in h2.held or h2.lent while its content waits there (h2_waits); .next 0: it is in neither. Footgun: at the front, for the lists' records lead here.
    .waits:             resb h2links_size
    .send_window:       resq 1  ; signed: what this side may still send on the stream
    .recv_window:       resq 1  ; what the peer may still send on it
    .recv_unacked:      resq 1  ; received octets not given back with WINDOW_UPDATE yet
    .body:              resq 1  ; the request's body (grows), or 0
    .body_length:       resq 1
    .body_cap:          resq 1
    .out:               resq 1  ; the response body not sent yet (a copy), or 0
    .out_length:        resq 1
    .out_sent:          resq 1
    .head:              resq 1  ; the request's fields and their strings, a block of their own; 0: they lie behind the stream, in its own
    .tail:              resq 1  ; the trailers' fields and strings, one block, or 0
    .conn:              resq 1
    .moved:             resq 1  ; DATA octets since .moved_since: of its request's content those that came, of its answer's those that left (ha_h2_expire)
    .moved_since:       resq 1  ; since when its client is waited for, with a content, or with a window of this stream's: in the connection's own time (H2_CLOCK). While it is in
                                ; h2.held or h2.lent that time stands still, for there it is the connection's window that it waits for, or the socket: then
                                ; this is how long it ran until then, as a negative number (h2_waits). While the program has the request it says nothing
    ; (M4 step 8) A stream this side promised (HSF_PUSHED):
    .promised:          resq 1  ; promised by the running handler: the next of h2.promises' list (0 at
                                ; its end) - read once, when the handler returns
    .parent:            resq 1  ; its promise posted from another thread (EK_H2_PROMISE): the stream it
                                ; is promised on, until the worker writes the promise or refuses it (0
                                ; after) - that stream is deferred, so it outlives the wait
    .loan:              resq 1  ; the response body where it is the program's own memory (struc loan), and then .out is 0; or 0
    .head_count:        resd 1  ; its request's records in .head, the four pseudo-fields first: what the
                                ; PUSH_PROMISE's field block encodes
    .id:                resd 1
    .flags:             resd 1  ; HSF_*
    .trailer_count:     resd 1
    .request:           resb httpasm_request_size
    .exchange:          resb exchange_size
endstruc
    times -(h2stream.waits != 0) db 0
; A client's stream, its request's head and the room of its answer (exchange.room) are one block of so many octets, which the worker keeps for the next one (ha_h2_stream_take): a
; request without a content, answered with a few hundred octets by whatever thread, asks the allocator for nothing. A head that does not fit has a block of its own (.head),
; an answer as well (completion.lent), and a stream that a program holds for long costs these 2 KiB, a tenth of what a held HTTP/1.1 request may touch, or the 5 of a larger block.
;   Until 2026-12-28 there were three blocks, the answer's allocated by one thread and freed by another, which is the allocator's slow way at both ends: a ninth of what
; a small answer cost ASP.NET Core. (Rooms alone, in a larger block of malloc's for each stream, gained nothing: a thread's own cache keeps seven blocks of a size.)
HA_H2_STREAM_OCTETS equ 2032                                                ; (with malloc's own 16 octets: 2 KiB)
; Where other threads' answers are longer than that leaves room for, and shorter than what is lent in any case (HA_LOAN_LEAST), the streams that begin get a larger block, until so many answers in a
; row did not need it (worker.large_streams: the answers count it, not the streams, of which hundreds may begin before the first of their answers comes). An answer in a block of the allocator's costs more than its own octets, as above, and the more of them
; are under way at once the more: 128 KiB of them freed together at the end of that thread's heap go back to the kernel, and come again a page fault at a time. (2026-12-30, ASP.NET
; Core over HTTP/2 on one core of a Xeon E5-2690 v2, cycles beside those of blocks of 2 KiB: 0.64 for answers of 1,500 octets, 0.54 for 3,000. Not for all streams: a small answer costs 1.03 of what it does
; in a small block, for they are spread over more pages.)
HA_H2_STREAM_LARGE  equ 5104                                                ; (5 KiB)
HA_H2_LARGE_FOR     equ 32
    times -(h2stream_size + completion_size + 512 > HA_H2_STREAM_OCTETS) db 0   ; (512 octets of records, strings and content at the least)
    times -(h2stream_size % 32 != 0) db 0                                       ; h2_new_stream clears it by 32 octets

HSF_END_RECEIVED    equ 0x0001  ; the request ended (END_STREAM): half-closed (remote)
HSF_HEADERS_SENT    equ 0x0002  ; the final response's HEADERS went out
HSF_END_SENT        equ 0x0004  ; the response ended (END_STREAM): half-closed (local)
HSF_DISPATCHED      equ 0x0008  ; the handler has the exchange (or had it)
HSF_DEFERRED        equ 0x0010  ; the handler deferred: an answer from another thread will come
HSF_CANCELLED       equ 0x0020  ; detached while deferred (reset, or the connection closed):
                                ; freed when the answer comes, which is then dropped
HSF_IN_HANDLER      equ 0x0040  ; the handler runs: a finished stream is freed after it returns
HSF_ANSWERED        equ 0x0080  ; a final response was given (also an early error response)
HSF_CONTINUE_SENT   equ 0x0100  ; 100 (Continue) went out
HSF_LARGE_BIT       equ 10      ; its block has HA_H2_STREAM_LARGE octets: the bit that says which of the worker's stacks it goes back to
HSF_PARTS           equ 0x0800  ; (2027-01-02) its answer comes in parts (ha_h2_part): what waits of it is .loan and the chain behind that, and the program may have more
HSF_PUSHED          equ 0x0200  ; (M4 step 8) a stream this side promised (server push): an even id, its
                                ; request the server's own (.head, .head_count). HSF_END_RECEIVED from
                                ; the start - the client never sends on it (RFC 9113 8.4.2) - and
                                ; "reserved (local)" until its HEADERS (HSF_HEADERS_SENT): a frame
                                ; but RST_STREAM, PRIORITY or WINDOW_UPDATE on it then is a connection
                                ; error, STREAM_CLOSED after (RFC 9113 5.1)

; -----------------------------------------------------------------------------
; (M5's client, C4a) HTTP/3's client side of one QUIC connection: what both of the library's HTTP/3 clients keep of it -
; the blocking one, whose block begins with it (struc qclient, client_quic.asm), and an upstream connection's (struc uh3,
; uh3.asm). Our control stream and the server's unidirectional streams - its control stream's SETTINGS and GOAWAY, the two
; QPACK streams, any other - are then one code, client_quic.asm's ha_h3c_* (r12 = this structure, rbx the owner's own); what
; an error or a GOAWAY means to the requests is the owner's, through .fail and .away.
; -----------------------------------------------------------------------------
HC_UNIS            equ 8       ; the server's unidirectional streams at once: our initial_max_streams_uni (RFC 9114 6.2
                                ; asks for 3 at least: control and QPACK; the rest for reserved types)
HC_TAIL            equ 64      ; a QPACK stream's instruction not yet whole (our decoder refuses one past 30 octets at
                                ; capacity 0, our encoder takes none past 10: never full)
HC_OPENING         equ 32      ; our control stream's octets: its type, then SETTINGS of two settings (23 at most)
HC_FIELD_SECTION   equ HA_H1_DEFAULT_MAX_HEAD  ; our SETTINGS_MAX_FIELD_SECTION_SIZE: HTTP/1.1's head (64 KiB)
HC_FAILED          equ 0x0008  ; h3c.flags: we closed the connection (the server broke a rule): .fail sets it, and what
                                ; is still read of the server's streams is dropped. The other bits are the owner's
HC_SETTLED         equ 0x0020  ; (C4e) h3c.flags: the server's SETTINGS came whole (uh3.asm takes the bit away as it acts on it)
HC_LIMITED         equ 0x0200  ; (C4e) h3c.flags: they named a field section limit
HC_ANOTHER         equ 0x0400  ; (C4e) h3c.flags, uh3.asm's own: the connection runs another QUIC version than the dials begin in, so nothing
                                ; its server gives is any later one's

; One of the server's unidirectional streams.
struc h3cuni
    .id:                resq 1      ; the stream's ID; 0: the slot is free (the server's are 3, 7, 11 ...)
    .type:              resq 1      ; its type (RFC 9114 6.2), -1 until its header came whole
    .reader:            resb HTTPASM_H3_READER_SIZE
endstruc

struc h3c
    .conn:              resb HTTPASM_QUIC_CONNECTION_SIZE   ; first: the blocking client's block begins with its TLS
                                                            ; state - the connection's own first member
    .fail:              resq 1      ; edi = an HTTP/3 or QPACK error code of the server's making (RFC 9114 8, 9204 6), called
                                    ; with rsp 16-aligned: a connection error - it sets HC_FAILED and closes, now or soon
    .away:              resq 1      ; called with rsp 16-aligned once .goaway moved: the requests at or past it fail or go again
    .h3event:           resb httpasm_h3_event_size          ; what the HTTP/3 reader found
    .unis:              resb HC_UNIS * h3cuni_size         ; the server's unidirectional streams
    .opening:           resb HC_OPENING                    ; our control stream's octets: read until acknowledged
    .enc_tail:          resb HC_TAIL                       ; the server's encoder stream's instruction not yet whole
    .dec_tail:          resb HC_TAIL                       ; its decoder stream's
    .decoder:           resq 1      ; the QPACK decoder (no table: SETTINGS_QPACK_MAX_TABLE_CAPACITY's default)
    .encoder:           resq 1      ; the QPACK encoder (the static table alone)
    .control:           resq 1      ; our control stream (-1 until it opens)
    .peer_control:      resq 1      ; the server's control stream (-1 until it comes)
    .peer_encoder:      resq 1      ; its QPACK encoder stream (-1 until it comes)
    .peer_decoder:      resq 1      ; its QPACK decoder stream (-1 until it comes)
    .peer_field_limit:  resq 1      ; its SETTINGS_MAX_FIELD_SECTION_SIZE (UINT64_MAX until its SETTINGS say)
    .peer_table:        resq 1      ; its SETTINGS_QPACK_MAX_TABLE_CAPACITY (0 until said)
    .peer_blocked:      resq 1      ; its SETTINGS_QPACK_BLOCKED_STREAMS (0 until said)
    .goaway:            resq 1      ; its GOAWAY's stream ID (UINT64_MAX until one came)
    .enc_tail_length:   resd 1
    .dec_tail_length:   resd 1
    .opening_length:    resd 1      ; our control stream's octets (0 until made: qc_open_control)
    .flags:             resd 1      ; HC_FAILED, and the owner's own bits
endstruc
; client_quic.asm's routines over it. Each: r12 = the h3c, called with rsp 16-aligned; keeps rbx, rbp, r12-r15.
extern ha_h3c_open_control  ; -> eax 0, or -1 (no unidirectional stream may open now): our control stream and its SETTINGS
extern ha_h3c_uni_data      ; (r15 = a STREAM event on a unidirectional stream of the server's): its octets read
extern ha_h3c_uni_reset     ; (r15 = a STREAM_RESET event on one)

; -----------------------------------------------------------------------------
; (M4 step 6b) QUIC on UDP beside TCP: the UDP datapath (udp.asm), the QUIC driver
; (quic_driver.asm), the timer heap (timers.asm) and hq-interop, the first application over QUIC
; (hq.asm). docs/DESIGN.md section 7, M4 step 6.
; -----------------------------------------------------------------------------
SYS_sendmsg         equ 46
SYS_recvmsg         equ 47      ; (M5's client, C4a: here from client_quic.asm, uh3.asm's too)
SYS_recvmmsg        equ 299
SYS_sendmmsg        equ 307
SYS_epoll_pwait2    equ 441     ; Linux 5.11: epoll_wait with a timespec (QUIC's microsecond timers)
SOCK_DGRAM          equ 2
IPPROTO_IP          equ 0
SOL_UDP             equ 17
UDP_SEGMENT         equ 103     ; a send's segment size: one sendmsg, many datagrams (GSO)
UDP_GRO             equ 104     ; receive one flow's datagrams as one message, their size in a cmsg
SO_RCVBUF           equ 8       ; a socket's receive buffer in octets: asked for V, the kernel lets it have the lesser of V and
                                ; net.core.rmem_max, and counts and reports twice that (its own overhead is in the count)
UDP_RCVBUF          equ 4 << 20 ; (M5's client, C4g) what each QUIC socket of ours asks for at least (ha_udp_room). The default
                                ; (net.core.rmem_default, 208 KiB with the overhead) holds a few GSO trains: what comes while the thread
                                ; is off its CPU, or busy with the train before, is dropped, and each such loss costs the sender
                                ; three tenths of its window (CUBIC's)
IP_TOS              equ 1       ; the ECN field's carrier (its low two bits): a send's cmsg, a receive's
IP_PKTINFO          equ 8       ; the local address a datagram came to / goes from
IP_MTU_DISCOVER     equ 10
IP_RECVTOS          equ 13
IP_PMTUDISC_PROBE   equ 3       ; DF set, the kernel's path-MTU cache not used: DPLPMTUD decides
IPV6_MTU_DISCOVER   equ 23
IPV6_RECVPKTINFO    equ 49
IPV6_PKTINFO        equ 50
IPV6_RECVTCLASS     equ 66
IPV6_TCLASS         equ 67
IPV6_PMTUDISC_PROBE equ 3
SO_ATTACH_REUSEPORT_CBPF equ 51
MSG_TRUNC           equ 0x20
EADDRINUSE          equ 98
EMSGSIZE            equ 90
EIO                 equ 5
CLOCK_MONOTONIC     equ 1       ; QUIC's clock (microseconds; the coarse one ticks in milliseconds)
SO_BINDTOIFINDEX    equ 62      ; Linux 5.0: bind a socket to an interface by index (close_worker's detach)
HA_UNBOUND_IFINDEX  equ 0x7FFFFFFF  ; an interface index no interface has: a UDP socket bound to it matches no datagram
HA_PROBE_IFINDEX    equ 1           ; (M4 step 9d's suite) udp.asm's port probe's device: the loopback interface (Linux's
                                    ; LOOPBACK_IFINDEX, the first of every network namespace) - a real one, since an IPv6
                                    ; bind to a given address fails with ENODEV on a device no interface is; never
                                    ; HA_UNBOUND_IFINDEX, so a socket a stop detached is no conflict for the probe
HA_PORT_TRIES       equ 8       ; starts' attempts at a free port when the options asked for any (port 0) and the
                                ; kernel's choice for one socket was taken for another (UDP's side, IPv6's)

HA_TAG_UDP4         equ 5       ; the worker's IPv4 UDP socket (quicw.udp4)
HA_TAG_UDP6         equ 6       ; its IPv6 one (quicw.udp6)
HA_TAG_XSK          equ 7       ; (M4 step 11b) its AF_XDP socket (quicw.xsk's xsk.fd)

; (M4 step 11b) ha_qd_datagram's ecx: the datagram came off an AF_XDP socket's ring (xdp.asm). An Initial for no
; connection then starts one at this worker, whatever worker the client's own ID names: the NIC's hash keeps the
; flow's 4-tuple on this socket's queue, so every later datagram of it comes to this worker too. Left to the name, the
; connection would sit at a worker the queue does not feed - each of its datagrams copied over to it (the first VM
; run: 8 workers on 4 queues, every answer of a connection named past the queues sent through the kernel's UDP, a
; worker there having no socket of its own). Above the ECN mark's two bits, apart from QD_STRAY_BIT (0x100,
; quic_driver.asm, which checks the two never meet).
QD_XSK_BIT          equ 0x200

; (M4 step 11b) AF_XDP (xdp.asm). One ring of an AF_XDP socket as this side keeps it: the kernel's mapping and the
; places in it (the producer and consumer indices are u32s the two sides share; flags carries XDP_RING_NEED_WAKEUP),
; and this side's own index - the producer for a ring it fills (fill, send), the consumer for one it drains (receive,
; completion) - published with a plain store after the descriptors it covers (x86's store order is the release).
struc xring
    .map:               resq 1  ; the mapping's start (munmap's), 0 when not mapped
    .map_size:          resq 1
    .producer:          resq 1  ; -> u32
    .consumer:          resq 1  ; -> u32
    .flags:             resq 1  ; -> u32
    .descs:             resq 1  ; the descriptors: u64 addresses (fill, completion) or xdp_desc (receive, send)
    .cached:            resd 1  ; this side's index
    .pad:               resd 1
endstruc
XSK_RING            equ 1024    ; every ring's entries (a power of two): the fill ring holds every receive frame
XSK_FRAME           equ 2048    ; a UMEM chunk: a received frame lands 256 octets in (XDP_PACKET_HEADROOM), so 1,792
                                ; octets are left - a 1,500-octet MTU's frames; a sent frame may use all 2,048
XSK_RX_FRAMES       equ 1024    ; the receive half of the UMEM (the fill ring's): frames XSK_FRAME apart from 0
XSK_TX_FRAMES       equ 1024    ; the send half, after it
XSK_UMEM            equ (XSK_RX_FRAMES + XSK_TX_FRAMES) * XSK_FRAME     ; 4 MiB a worker, locked (RLIMIT_MEMLOCK)
; A worker's AF_XDP socket (calloc'd at the start, freed at the stop): its descriptor, the UMEM, the four rings, the
; send half's free frames, and its counters (read by httpasm_server_xdp_stats from another thread: each an aligned
; qword, a torn read impossible).
struc xsk
    .fd:                resd 1  ; -1 until the socket is open
    .pad_fd:            resd 1  ; (the qwords after it aligned)
    .umem:              resq 1  ; the UMEM's mapping, 0 when not mapped
    .rx:                resb xring_size
    .tx:                resb xring_size
    .fill:              resb xring_size
    .comp:              resb xring_size
    .free_count:        resd 1  ; send frames free: .free[0 .. free_count)
    .pad:               resd 1
    .received:          resq 1  ; frames the parser took, handed to the driver
    .handed:            resq 1  ; of those, datagrams the driver handed to another worker (a peer that moved queues)
    .refused:           resq 1  ; frames it refused: dropped
    .sent:              resq 1  ; datagrams sent as frames
    .fallbacks:         resq 1  ; bursts left to the kernel's UDP socket (no MAC, no frames free, too large)
    .free:              resq XSK_TX_FRAMES  ; the send half's free frames: their UMEM addresses
endstruc

; Tunables.
QD_CONNECTIONS      equ 1024    ; QUIC connections a worker holds at once when the options say 0
QD_TABLE_FIRST      equ 64      ; slots that a worker's ID table has at the least, a power of two: 2,560 octets, for the two to five IDs of some ten connections (qd_table_room)
QD_BATCH            equ 32      ; messages one recvmmsg takes
QD_BUFFER           equ 65536   ; one message's room: a GRO batch is 64 KiB at most
QD_SENDS            equ 16      ; messages one sendmmsg sends: a burst of one connection each
QD_SEND_ROOM        equ 65535   ; a burst's room (UDP's largest payload: GSO's whole train)
QD_SEGMENTS         equ 64      ; datagrams one UDP_SEGMENT send carries at most (UDP_MAX_SEGMENTS)
QD_EVENTS           equ 64      ; events one receive or expire reports at most
QD_CONTROL          equ 96      ; a message's control room: GRO/GSO, TOS/TCLASS, PKTINFO cmsgs
QD_NAME             equ 32      ; a message's address room (sockaddr_in6: 28)
QD_RECEIVE_BUDGET   equ 8       ; recvmmsg calls a socket's readiness takes before the turn goes on
QD_STRAYS           equ 1024    ; datagrams handed to a worker at once at most (more are dropped)
QD_REPLY_BURST      equ 64      ; stateless replies (VN, (M4 step 12a) refusal, reset) a worker sends at once at most...
QD_REPLY_RATE       equ 1000    ; ...refilled at this many a second
QD_HELLOS           equ 64      ; (M5's client, C5) refusals that a worker remembers at once at most, a power of two; past it the
                                ; oldest is forgotten. (2027-01-01) And as many Retries
QD_HELLO_FOR        equ 500000  ; us that it remembers each: far more than lies between a hello's two datagrams, and less than the
                                ; 999 ms (RFC 9002 6.2.2) behind which a client that missed its refusal says its hello again

; mmsghdr (64 octets): a msghdr (56) and the octets the call moved.
MMSG_NAME           equ 0
MMSG_NAMELEN        equ 8
MMSG_IOV            equ 16
MMSG_IOVLEN         equ 24
MMSG_CONTROL        equ 32
MMSG_CONTROLLEN     equ 40
MMSG_FLAGS          equ 48
MMSG_LEN            equ 56
MMSG_SIZE           equ 64

; The timer heap (timers.asm): a 4-ary min-heap of the worker's connections by qconn.deadline.
struc qheap
    .items:             resq 1  ; qconn *[capacity]
    .count:             resd 1
    .capacity:          resd 1  ; the worker's connection cap: an insert never grows it
endstruc
HA_HEAP_NONE        equ 0xFFFFFFFF      ; qconn.heap_index when not in the heap

; (M5's client, C5) A client that a worker refused lately (qd_start_connection).
struc qhello
    .client:            resq 1  ; the first 8 octets of the Destination ID that its hello names: a client draws 8 at the least, at
                                ; random (RFC 9000 7.2; behind a Retry they are ours, as random), and names the same in every
                                ; datagram until it is answered
    .until:             resq 1  ; us until when whatever comes under it is answered likewise
endstruc
QHELLO_SHIFT        equ 4       ; the stride's shift
    times -(qhello_size != 1 << QHELLO_SHIFT) db 0

; (2027-01-01) The last clients whom a worker gave one kind of answer without a connection: a refusal, or a Retry (qd_hello_note, qd_hello_known).
struc qhellos
    .next:              resd 1  ; how many there were: the next one's slot, modulo QD_HELLOS
    .pad:               resd 1
    .until:             resq 1  ; us until when the last of them is remembered; past, or 0 before the first: nobody to look for
    .last:              resb QD_HELLOS * qhello_size
endstruc

; A worker's QUIC state (one allocation per worker, made at create when the options carry a QUIC
; configuration, freed with the server). The receive and send areas are separate allocations
; large enough that the C library maps them (pages committed only as they are touched).
struc quicw
    .config:            resb httpasm_quic_config_size   ; this worker's copy for this start
    .table:             resq 1  ; the ID table: qslot[table_mask + 1], as large as what is in it asks for (qd_table_room, qd_remove)
    .table_mask:        resq 1
    .table_key:         resq 2  ; SipHash-1-3's key, drawn at each start (client IDs are attacker-chosen)
    .heap:              resb qheap_size     ; the timer heap (timers.asm)
    .now:               resq 1  ; CLOCK_MONOTONIC in microseconds, refreshed after every wait
    .clients:           resq 1  ; (2027-01-01) the clients' time as it was then, us: worker.clients_ms, of which a turn counts for a tick at the most. What a client owes is
                                ; waited for by this one, and everything else, timers of ours among it, goes by .now
    .pending:           resq 1  ; connections with something to send this turn (qconn.pending_next)
    .all:               resq 1  ; every connection the worker holds (qconn.all_next), zombies not
    .strays:            resq 1  ; datagrams other workers handed over (a lock-free stack of struc stray)
    .refilled:          resq 1  ; us the reply bucket was last refilled
    .resume:            resq 1  ; monotonic ms when the UDP sockets are watched again after a receive failed past
                                ; EAGAIN (ENOMEM: ha_udp_rest), as a resting listener's accept_resume; 0: watched
    .rx:                resq 1  ; the receive area (QD_BATCH messages: headers, names, controls, buffers)
    .tx:                resq 1  ; the send area (QD_SENDS messages)
    .xsk:               resq 1  ; (M4 step 11b) this worker's AF_XDP socket (struc xsk), or 0: none this start
    .udp4:              resd 1  ; the IPv4 UDP socket, or -1
    .udp6:              resd 1  ; the IPv6 UDP socket, or -1
    .conns:             resd 1  ; QUIC connections held
    .handshakes:        resd 1  ; of them, not CONNECTED yet (quic_retry_above's count)
    .stray_count:       resd 1  ; strays handed over and not taken yet (atomic; QD_STRAYS at most)
    .tokens:            resd 1  ; the stateless replies' bucket
    .tx_count:          resd 1  ; messages queued in the send area
    .flags:             resd 1  ; QW_*
    .table_count:       resd 1  ; IDs in the table (half of its slots at the most, three quarters where there was no memory for a larger one)
    .index:             resd 1  ; this worker's index (the one its IDs name under steering)
    .xsk_pending:       resd 1  ; (M4 step 11b) frames queued on the AF_XDP socket's send ring since the last flush:
                                ; the send pass flushes when this or tx_count is not 0 (an AF_XDP send adds no message)
    .pad:               resd 1
    .own_octets:        resq 1  ; what a connection's memory is made of (ha_quic_layout, as .config is this start): the part it has while it
    .handshake_octets:  resq 1  ; lives, and its handshake's, lent from the worker's buffers (qd_new)
    .refused:           resb qhellos_size ; (M5's client, C5) whom it refused lately
    .asked:             resb qhellos_size ; (2027-01-01) and whom it asked to prove an address (a Retry)
    .events:            resb QD_EVENTS * httpasm_quic_event_size
endstruc

QW_GSO_OFF          equ 0x01    ; no UDP_SEGMENT send will pass (EIO: no checksum offload on the route; EINVAL: a kernel
                                ; without it, ha_udp_segments): one datagram a message from then on, for this start
                                ; (0x02: M4's QW_NO_PWAIT2, worker.no_pwait2 since M5's C4a)

; An ID table slot (40 octets): linear probing, a removal shifting the cluster back (no tombstones).
; A slot is indexed as index x 40 (QSLOT_SIZE, checked below against the struc): a QUIC ID's 20 octets,
; its length and hash, and the 8-aligned pointer need more than 32 - the first draft's 32-octet stride
; let each slot's pointer overlap the next slot's ID (QuicServerTests found it: a route left to a
; connection's ID read the neighbour's octets as a qconn).
struc qslot
    .id:                resb 20
    .length:            resb 1  ; the ID's octets; 0: the slot is empty
    .pad:               resb 3
    .hash:              resd 1  ; the ID's hash (its low bits are its home slot)
    .pad2:              resd 1  ; keeps .conn 8-aligned
    .conn:              resq 1  ; the qconn it routes to
endstruc
QSLOT_SIZE          equ 40      ; the stride: index x 5 x 8 (two LEAs), never a shift
    times -(qslot_size != QSLOT_SIZE) db 0  ; (every index computation in quic_driver.asm assumes it)

QCONN_IDS           equ HTTPASM_QUIC_IDS_MAX + 1    ; our IDs in the table at once at most (the handshake's, issued ones)
QCONN_ID            equ 24      ; one remembered ID: its length (1), 3 spare, the octets (20)

; A QUIC connection the driver holds: this header, then (64-aligned) the core's connection, then
; its memory: the part of the configuration's .memory octets that it needs for as long as it lives (quicw.own_octets; the rest is lent to
; its handshake: .lent). One allocation, freed when the core says CLOSED
; and no answer from another thread is still owed (a zombie until then).
struc qconn
    .worker:            resq 1
    .quic:              resq 1  ; httpasm_quic_connection *, inside this allocation
    .deadline:          resq 1  ; the heap's key, us (UINT64_MAX: not in the heap)
    .pending_next:      resq 1  ; the worker's send list
    .all_next:          resq 1  ; every connection of the worker (quicw.all): what a stop closes
    .all_prev:          resq 1
    .app:               resq 1  ; the application's state (hq.asm's hqconn), or 0 before CONNECTED
    .heap_index:        resd 1  ; HA_HEAP_NONE when not in the heap
    .flags:             resd 1  ; QF_*
    .deferred:          resd 1  ; exchanges whose answers other threads still owe
    .id_count:          resd 1  ; .ids in use
    .odcid_length:      resd 1  ; the client's original Destination ID, routed until CONNECTED (0: none)
    .app_kind:          resd 1  ; (M4 step 7c) QA_*: which application .app is - the driver's hooks call its
                                ; functions by it (hq.asm's or h3.asm's); 0 before one opened
    .odcid:             resb 24
    .lent:              resq 1  ; the memory for its handshake, a buffer of the worker's (buffers.asm); 0 once it went back (qd_lent_back)
    .lent_octets:       resq 1  ; that buffer's octets, as ha_buffer_take said them
    .kept:              resq 1  ; (2026-12-31) what the program keeps with the connection, as conn.kept: written once, by its word on the client's
                                ; certificate or by the first request that gives something; or 0. server.connection_end gets it back
    .look:              resq 1  ; (2027-01-01) when its judge has to come (qd_judge), us: what its client owes may be late by then. UINT64_MAX: nobody waits for anything
    .since:             resq 1  ; since when its handshake is waited for, by the clients' time (quicw.clients); and once that is over, since when it was
    .ids:               resb QCONN_IDS * QCONN_ID
endstruc
QCONN_SIZE          equ (qconn_size + 63) / 64 * 64     ; the core's connection follows, 64-aligned

QF_PENDING          equ 0x01    ; on the worker's send list
QF_HANDSHAKE        equ 0x02    ; counted in quicw.handshakes, and with QF_COUNTED in the server's (HA_OPEN_HANDSHAKES): not CONNECTED yet (qd_handshaken)
QF_ENDED            equ 0x04    ; the core reported the end (CLOSED, or a closed answer): freed once CLOSED
QF_ZOMBIE           equ 0x08    ; out of every table and list, its memory kept for answers still owed
QF_CLOSING          equ 0x10    ; the driver closed it (a stop; (2026-12-31) or its client refused, qd_refuse): nothing new is dispatched
QF_DISCARD          equ 0x20    ; ended once its close went out (started closing, or closed by force)
QF_HELD             equ 0x40    ; (2026-12-31) the program has not said yet what it thinks of the client's certificate (qd_ask): requests that are
                                ; whole wait (H3Q_HELD), and the certificate stays where the program reads it, though the connection end meanwhile
QF_COUNTED          equ 0x80    ; (2027-01-01) as C_COUNTED: it has a place of the server's, until it closes or its last answer is there (qd_uncount)

; qconn.app_kind (M4 step 7c): the application ALPN chose.
QA_HQ               equ 1       ; hq-interop (hq.asm)
QA_H3               equ 2       ; HTTP/3 (h3.asm)

; A datagram one worker hands to another (its connection's owner): one allocation, the octets after.
struc stray
    .next:              resq 1
    .path:              resb httpasm_quic_path_size
    .ecn:               resd 1
    .size:              resd 1
endstruc

; hq-interop (hq.asm): a connection's streams, and each request's.
HQ_INLINE           equ 192     ; a request line's room inside its stream (a longer one grows a buffer)

struc hqconn
    .streams:           resq 1  ; the streams with a request in progress or an answer unacknowledged
    .count:             resd 1
    .pad:               resd 1
    .idle_since:        resq 1  ; when the last of them left, by the clients' time; or 0 (qconn.since counts then)
endstruc

struc hqstream
    .next:              resq 1
    .prev:              resq 1
    .conn:              resq 1  ; the qconn
    .id:                resq 1  ; the QUIC stream
    .line:              resq 1  ; the request line gathered so far (.inline, or a grown buffer)
    .line_length:       resd 1
    .line_capacity:     resd 1
    .flags:             resd 1  ; HQS_*
    .status:            resd 1  ; a deferred answer's status, kept until it is written
    .body:              resq 1  ; the answer's body (a copy, ours until its FIN is acknowledged), or 0
    .body_length:       resq 1
    .path:              resb httpasm_quic_path_size     ; as h3stream.path
    .request:           resb httpasm_request_size
    .exchange:          resb exchange_size
    .inline:            resb HQ_INLINE
endstruc

HQS_DISPATCHED      equ 0x0001  ; the request went to the handler
HQS_IN_HANDLER      equ 0x0002  ; the handler runs
HQS_DEFERRED        equ 0x0004  ; an answer from another thread is owed
HQS_ANSWERED        equ 0x0008  ; the answer was written (or the stream reset)
HQS_FIN_RECEIVED    equ 0x0010  ; the request's side ended
HQS_DONE_SENDING    equ 0x0020  ; our side's FIN acknowledged, or our side reset
HQS_CANCELLED       equ 0x0040  ; detached while deferred (reset, stopped, or the connection gone)
HQS_REFUSED         equ 0x0080  ; the request was refused unread (a bad line): nothing to dispatch
HQS_EARLY           equ 0x0100  ; (M4 step 12c) octets of the request line came in 0-RTT: the request is replayable,
                                ; and hq_dispatch marks it HTTPASM_REQUEST_EARLY_DATA (RFC 8470), as HTTP/3's

; HTTP/3 (h3.asm, M4 step 7c): a connection's state, the peer's unidirectional streams, each request's stream, and our
; QPACK decoder stream's writes.
H3_QPACK_CAPACITY   equ 4096    ; our SETTINGS_QPACK_MAX_TABLE_CAPACITY: nghttp3 1.19.0's own encoder maximum - its
                                ; encoder writes every Required Insert Count against that maximum, so against a peer
                                ; advertising another non-zero capacity its sections are refused (M4 step 7a's finding,
                                ; DESIGN.md); 4,096 is also RFC 9204's example and what most stacks advertise
H3_QPACK_BLOCKED    equ 0       ; our SETTINGS_QPACK_BLOCKED_STREAMS: no field section ever waits for an insertion, so
                                ; a section that would is a connection error (RFC9204-2.1.2-4#2) and no request holds
                                ; memory waiting for the encoder stream
H3_OPENING          equ 64      ; our control stream's octets' room: its type, then SETTINGS of four settings (at most
                                ; 1 + 1 + 1 + (1 + 2) + (1 + 8) + (1 + 1) + (8 + 8) = 34 octets)
H3_CHUNK_ROOM       equ 512     ; a decoder-stream chunk's first room: above HTTPASM_QPACK_DRAIN_MIN, which every drain
                                ; needs free
H3_HOLD             equ 16      ; the peer's decoder-stream instruction not whole yet: one not whole is at most 10
                                ; octets (its prefix octet and nine continuation octets: QPACK refuses a tenth)
HA_H3_PUSHES        equ 32      ; (M4 step 8b) push streams a connection holds at once (promised, not done yet) - as
                                ; HTTP/2's HA_H2_PUSHES: each holds its promised request and, once answered, its
                                ; answer until acknowledged; the client's own limits (MAX_PUSH_ID, its
                                ; unidirectional streams) and config.streams may stop pushes sooner
H3_PROMISE_ROOM     equ 17      ; (8b) a PUSH_PROMISE's head at most: its type's octet, its Length (8) and its push
                                ; ID (8), written before the field section it carries
H3_CANCEL_ROOM      equ 64      ; (8b) the CANCEL_PUSH chunk's first room (six frames of 10 octets at most), grown
                                ; by as much whenever a frame would not fit

struc h3conn
    .streams:           resq 1  ; the request streams (h3stream): being read, with the handler, or answered and waiting
                                ; for the answer's acknowledgment
    .unis:              resq 1  ; the peer's unidirectional streams being read (h3uni)
    .count:             resd 1  ; request streams on .streams
    .flags:             resd 1  ; H3C_*
    .control:           resq 1  ; our control stream's ID
    .qpack_decoder:     resq 1  ; our QPACK decoder stream's ID
    .peer_control:      resq 1  ; the peer's control stream's ID, -1 before it came (one alone: RFC9114-6.2.1-2#3)
    .peer_encoder:      resq 1  ; the peer's QPACK encoder stream's ID, -1 before (one alone: RFC9204-4.2-3#2)
    .peer_decoder:      resq 1  ; the peer's QPACK decoder stream's ID, -1 before
    .peer_field_limit:  resq 1  ; the peer's SETTINGS_MAX_FIELD_SECTION_SIZE: an answer's field section above it is
                                ; refused (RFC9114-4.2.2-2); UINT64_MAX until its SETTINGS say (unlimited by default)
    .peer_table:        resq 1  ; the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY, kept until its SETTINGS end
    .peer_blocked:      resq 1  ; the peer's SETTINGS_QPACK_BLOCKED_STREAMS, likewise
    .peer_goaway:       resq 1  ; the ID of the peer's last GOAWAY (a client's: a push ID), UINT64_MAX before one:
                                ; a later one may not be larger (RFC9114-5.2-7#3)
    .max_push:          resq 1  ; the peer's MAX_PUSH_ID (with H3C_MAX_PUSH): a later one may not be smaller
                                ; (RFC9114-7.2.7-6); push itself is M4 step 8's
    .goaway:            resq 1  ; (the stop) our GOAWAY's ID: the first request stream not processed - every request
                                ; stream at or past it is rejected (RFC9114-5.2-2#1); UINT64_MAX while none went
    .next_request:      resq 1  ; the request stream past the highest one opened (its ID + 4): what a GOAWAY names
    .goaway_end:        resq 1  ; our control stream's offset past the GOAWAY: its acknowledgment there tells the stop
                                ; the client knows it (UINT64_MAX while none went)
    .decoder:           resq 1  ; our QPACK decoder (H3_QPACK_CAPACITY, H3_QPACK_BLOCKED), in this allocation
    .encoder:           resq 1  ; our QPACK encoder (the static table alone, Huffman), in this allocation
    .tail:              resq 1  ; the peer's encoder-stream octets our decoder did not take yet - an instruction not
                                ; whole (malloc'd, grown), or 0
    .tail_length:       resd 1
    .tail_capacity:     resd 1
    .chunks:            resq 1  ; our decoder stream's writes not acknowledged yet (h3chunk, oldest first)
    .chunks_last:       resq 1  ; its last
    .pending:           resq 1  ; our decoder stream's octets not written yet (an h3chunk being filled: the stream took
                                ; no write - every segment in use - or nothing was drained into it), or 0
    .decoder_sent:      resq 1  ; the octets written on our decoder stream so far (its next write's offset)
    ; (M4 step 8b) Server push (RFC 9114 4.6; h3.asm's ha_h3_push, h3_promise).
    .next_push:         resq 1  ; the next push ID: 0, 1, 2 ... (RFC9114-4.6-3#1); 0 also says no push was ever
                                ; promised (no stream of ours but the control and decoder streams)
    .promises:          resq 1  ; the push streams the running handler promised (h3stream.promised links), settled
                                ; when it returns (h3_settle_promises); 0 outside a handler
    .cancels:           resq 1  ; our control stream's CANCEL_PUSH frames written and not acknowledged (an h3chunk,
                                ; its .end the stream's offset past them): one such write at a time, or 0
    .cancelling:        resq 1  ; CANCEL_PUSH frames not written yet (an h3chunk being filled), or 0
    .control_sent:      resq 1  ; the octets written on our control stream: the opening, CANCEL_PUSH chunks, the
                                ; GOAWAY - the next write's offset, which its acknowledgment is judged against
    .pushes:            resd 1  ; push streams on .streams (HA_H3_PUSHES at most)
    .goaway_length:     resd 1  ; (M4 step 8c) the GOAWAY's octets in .opening after the opening's, while its write
                                ; waits for a segment (H3C_GOAWAY_WAITING)
    .held:              resd 1  ; .hold's octets
    .opening_length:    resd 1  ; .opening's octets
    .idle_since:        resq 1  ; (2027-01-01) when the last stream left .streams, by the clients' time, or 0 (qconn.since counts then); and, once our GOAWAY went to an idle client, when that was
    .taken:             resq 1  ; the octets of all answers that the client acknowledged: what each of them is judged by, from when it was given (h3stream.counted)
    .parts:             resd 1  ; (2027-01-02) the streams on .streams whose answers come in parts (H3Q_PARTS): while there is one, whoever makes it hears behind each send how much of it has left (ha_h3_sent)
    .pad1:              resd 1
    .hold:              resb H3_HOLD    ; the peer's decoder-stream instruction not whole yet (our encoder's input)
    .opening:           resb H3_OPENING ; our control stream's octets: its type and SETTINGS, which the core reads until
                                ; they are acknowledged (the control stream never ends: RFC9114-6.2.1-2#4)
endstruc

H3C_STOPPING        equ 0x0002  ; (the stop) our GOAWAY went: request streams at or past .goaway are rejected
H3C_FAILED          equ 0x0004  ; a connection error closed it: nothing more is read or written
H3C_MAX_PUSH        equ 0x0008  ; a MAX_PUSH_ID came (.max_push)
H3C_GOAWAY_ACKED    equ 0x0010  ; (the stop) the client acknowledged our GOAWAY (or it could not be sent: nothing to wait
                                ; for) - the connection may close once its exchanges end
H3C_GOAWAY_WAITING  equ 0x0020  ; (M4 step 8c) the stop's GOAWAY is made (.goaway_length octets after the opening's) and
                                ; its write waits for a segment of our control stream - every one in use, config.segments
                                ; under three; the control stream's next acknowledgment writes it, before any
                                ; CANCEL_PUSH frames that gathered meanwhile

; One write on our decoder stream: this header, then its octets - filled as .pending, then written and kept until the
; peer acknowledges its last octet (the core reads the octets again until then: it never copies them).
struc h3chunk
    .next:              resq 1
    .end:               resq 1  ; the stream offset just past its octets (set as it is written)
    .length:            resd 1  ; its octets
    .capacity:          resd 1  ; its room
endstruc

; A unidirectional stream the peer opened, read from its first octet: its type, then what the type carries.
struc h3uni
    .next:              resq 1
    .id:                resq 1
    .type:              resq 1  ; HTTPASM_H3_STREAM_* once its type came, -1 before
    .since:             resq 1  ; when its first octets came, us
    .reader:            resb HTTPASM_H3_READER_SIZE
endstruc

; A request stream: a client's bidirectional stream, its request read whole before the handler runs, its answer
; written whole at once (HEADERS, DATA, the FIN in one write).
struc h3stream
    .next:              resq 1
    .prev:              resq 1
    .conn:              resq 1  ; the qconn
    .id:                resq 1  ; the QUIC stream
    .flags:             resd 1  ; H3Q_*
    .pad0:              resd 1
    .reader:            resb HTTPASM_H3_READER_SIZE
    .section:           resq 1  ; a HEADERS frame's field section, gathered (malloc'd at its frame's length), or 0
    .section_length:    resq 1  ; its octets so far
    .body:              resq 1  ; the request's body (malloc'd, grown frame by frame up to max_body), or 0
    .body_length:       resq 1
    .body_capacity:     resq 1
    .fields:            resq 1  ; the request's records and their strings (h3_keep_head's block), or 0
    .trailers:          resq 1  ; the trailers' records and strings (h3_keep_tail's block), or 0
    .trailer_count:     resd 1
    .head_count:        resd 1  ; (M4 step 8b) a push stream's: the records in .fields (ha_push_block's block: the
                                ; four pseudo-fields and the caller's), which its PUSH_PROMISE encodes
    .answer:            resq 1  ; the answer's block - HEADERS, DATA's head, the body - ours until its FIN is
                                ; acknowledged or our side is reset, or 0
    .answer_start:      resq 1  ; (M4 step 8c) while the answer waits for a segment (H3Q_ANSWER_WAITING): where in
    .answer_length:     resq 1  ; .answer its write begins (after the block's head room) and its octets
    ; (M4 step 8b) Server push. A push stream (H3Q_PUSHED) is ours, unidirectional, opened at its promise: .id its
    ; QUIC stream, .fields its promised request's block (ha_push_block), its reading over from the start.
    .push_id:           resq 1  ; a push stream's push ID
    .parent:            resq 1  ; a push stream's request stream (the one its PUSH_PROMISE goes on) until that stream is
                                ; settled - its answer acknowledged whole, every promise on it with it - or its side
                                ; ends unfinished, which cancels the push (h3_promises_dropped: its PUSH_PROMISE may
                                ; never have reached the client); else 0. Compared, never followed, but by
                                ; ha_h3_promised (a posted one's: alive behind X_PUSHING until the worker takes it)
    .promised:          resq 1  ; the next of h3conn.promises (the handler's), or 0
    .promising:         resq 1  ; a request stream's PUSH_PROMISE frames not written yet (an h3chunk being filled),
                                ; or 0: carried by its answer, or written as one chunk
    .promise_out:       resq 1  ; a request stream's PUSH_PROMISE chunk written and not acknowledged (its .end the
                                ; stream's offset past it), or 0: one at a time, so a request stream keeps three
                                ; writes at most (100 Continue, promises, the answer), or four (a lent answer's
                                ; content); under so many segments
                                ; (config.segments) a write that finds none free waits for an acknowledgment - a
                                ; chunk's (h3_promise_flush) and, since M4 step 8c, the answer's (H3Q_ANSWER_WAITING)
    .sent:              resq 1  ; the octets written on a request stream before its answer (100 Continue, promise
                                ; chunks): the next chunk's offset
    .loan:              resq 1  ; the answer's content where it is the program's own memory (struc loan): a write of its own, with the FIN,
                                ; behind .answer's, and the core's to read until the FIN is acknowledged or our side is reset, which
                                ; ends the stream, and the loan with it (h3_free); or 0
    ; (2027-01-01) What its client is waited for with (ha_h3_expire), one thing at a time: the rest of the head, from the stream's first octets on; the content, from the
    ; head's end on (H3Q_CONTENT); and, once it is answered, that it takes the answer, from when that was given.
    .since:             resq 1  ; since when it is, by the clients' time (quicw.clients); 0: nothing was asked for yet (a request that comes whole never is)
    .counted:           resq 1  ; what had come or gone by then: of a content its octets (0, or what a window before had); of an answer h3conn.taken
    .acked:             resq 1  ; the octets of ours that the client acknowledged on this stream, from its first on
    .length:            resq 1  ; and those that there are in all, once it is answered: up to the FIN
    .shut_before:       resq 1  ; where no rate is set, and an answer's own limit holds it back: what ha_quic_shut said as its last window began, us
    .shut_acked:        resq 1  ; and .acked as it was then; both 0 in the first one, and where there is a rate
    .shut_held:         resq 1  ; for how long the worker had been held up by then, or by when the answer was given, us: ha_quic_shut knows nothing of that
    ; (2027-01-02) An answer in parts (H3Q_PARTS). The parts that wait hang on its exchange's flow (xflow.first). What was written stays until the client has it:
    .written:           resq 1  ; the blocks that the core reads from, in the order of their writes (struc completion: .next, .length where on the stream it ends, .loan the program's content with it), or 0:
    .written_last:      resq 1  ; the head's, and then the parts' own. The last one
    .small:             resq 1  ; and the block that small parts share (struc h3small), while it is filled, or 0
    .path:              resb httpasm_quic_path_size     ; (2026-12-31) our address and the client's as its request went to the program
                                ; (httpasm_exchange_local, _peer): a connection may move, and its program's threads ask when they like. A promised
                                ; request has those of the one that it was promised on
    .request:           resb httpasm_request_size
    .exchange:          resb exchange_size
endstruc

; (H3Q_DISPATCHED, H3Q_ANSWERED and H3Q_REFUSED are the stream's history, written where each happens and read by no rule:
; what a debugger or a core dump shows of a stream. The rules read the other flags - FIN_RECEIVED stops a refused
; request's reading, so nothing dispatches it, and an answer goes once because the exchange's state allows one - so a
; change to these three changes nothing a peer or a handler sees: mutation testing leaves them out, M4 step 7c.)
H3Q_HEADERS         equ 0x0001  ; the request's head came whole and was taken: DATA and trailers may follow
H3Q_TRAILERS        equ 0x0002  ; its trailers' HEADERS began: only the FIN may follow them (RFC 9114 4.1)
H3Q_FIN_RECEIVED    equ 0x0004  ; the request's side is over: its FIN read, its reset taken, or its reading stopped
H3Q_DISPATCHED      equ 0x0008  ; the request went to the handler
H3Q_DEFERRED        equ 0x0020  ; an answer from another thread is owed
H3Q_ANSWERED        equ 0x0040  ; the answer was written (or the stream reset)
H3Q_DONE_SENDING    equ 0x0080  ; our side is over: the answer's FIN acknowledged, or our side reset
H3Q_CANCELLED       equ 0x0100  ; detached while an answer was owed (reset, stopped, or the connection gone)
H3Q_REFUSED         equ 0x0200  ; refused before the handler (malformed, too large, no memory): nothing to dispatch
H3Q_SECTION         equ 0x0400  ; a HEADERS frame's payload is being gathered into .section
H3Q_EARLY           equ 0x0800  ; octets of the request's head came in 0-RTT (HTTPASM_REQUEST_EARLY_DATA)
H3Q_DATA            equ 0x1000  ; a DATA frame began: the body has begun (100 Continue is moot then)
H3Q_CONTINUE_SENT   equ 0x2000  ; 100 (Continue) went
                                ; (0x4000: free - (M4 step 12b) a malformed head is a stream error now, never an
                                ; answer whose stop needs marking)
H3Q_PUSHED          equ 0x8000  ; (M4 step 8b) a push stream: ours, its request the promised one, its answer led by
                                ; the push stream's type and push ID
H3Q_IN_HANDLER      equ 0x10000 ; (8b) a push stream the running handler promised (on h3conn.promises): never freed
                                ; until h3_settle_promises settles it after the handler, as the handler holds it
H3Q_PROMISED        equ 0x20000 ; (8b) a request stream pushes were promised on: some push stream's .parent names it,
                                ; released when it settles, cancelled when its side ends unfinished
H3Q_ANSWER_WAITING  equ 0x40000 ; (M4 step 8c) the answer is made (.answer, .answer_start, .answer_length) and its write
                                ; waits for a segment - every one of the stream's in use by writes not acknowledged yet
                                ; (100 Continue, a PUSH_PROMISE chunk: config.segments under three); the stream's next
                                ; acknowledgment writes it (h3_answer_flush). Before 8c such a refusal was read as a
                                ; closing connection's and the answer was lost
H3Q_LOAN_BEHIND     equ 0x80000 ; ... and it has no FIN: the lent content (.loan) goes behind it, the next write
H3Q_HELD            equ 0x100000    ; (2026-12-31) the request is whole, and waits for the program's word on its client's certificate (QF_HELD)
H3Q_CONTENT         equ 0x200000    ; (2027-01-01) its head is over, and .since is the content's time
H3Q_PARTS           equ 0x400000    ; (2027-01-02) its answer comes in parts, and the first one was taken (ha_h3_part). For good: h3conn.parts counts it while it is on the list
H3Q_HEAD_WAITS      equ 0x800000    ; and what waits for a segment (H3Q_ANSWER_WAITING) is its head, which the rest goes behind: it has no FIN

; completion.close, of a part that waits (HTTP/3): how far it was written.
P3_LENT             equ 1       ; the head of its DATA frame was, and its content, which the program has lent, is the next write

; (2027-01-02) The core keeps a few writes a stream (httpasm_quic_config.segments: 8) until they are acknowledged, and takes no more of them before. That is plenty for what is large; but of a program that gives a few
; octets at a time, as they happen, the ninth would wait for the client's word on the first: a whole way there and back. Octets that lie in memory right behind those that were written last are no write more, though.
; So small parts lie behind each other in a block that they share, once several writes are on their way.
struc h3small
    .posted:            resb completion_size    ; for h3stream.written, which the block joins when it is full: .length, where on the stream its last octet is
    .at:                resq 1  ; where the next octet goes
    .end:               resq 1  ; behind the last one that it has room for
endstruc
H3_SMALL_PART       equ 4096        ; a part up to this may share one, where H3_SMALL_BEHIND blocks are on their way already
H3_SMALL_BEHIND     equ 3
H3_SMALL_CROWDED    equ 65536       ; and one up to this where others wait behind it: there is no room for a write each
H3_SMALL_LEAST      equ 16384       ; its octets: as many as wait, but so many at the least,
H3_SMALL_MOST       equ 262144      ; and so many at the most: 8 of them on their way are 2 MiB
H3_SMALL_HEADS      equ 1024        ; with room for the heads of the DATA frames

; ---- functions shared between the driver's files ----
extern ha_date_format       ; (rdi = 32-octet buffer) -> the current IMF-fixdate, rax = its second
extern ha_date_now          ; (rdi = 32-octet buffer, rsi = worker): the same on any thread, from the worker's where that is this second's
extern ha_conn_process      ; (rdi = conn) -> eax 1 when back-pressure stopped it: parse, dispatch, answer
extern ha_conn_drive        ; (rdi = conn): process and flush until no more can be done now
extern ha_conn_serve        ; (rdi = conn): what its input holds is answered, and not sent: a drive comes later
extern ha_read_rest         ; buffers.asm: (rdi = conn): what it borrowed to read goes back, as far as nothing is in it
extern ha_buffers_ready     ; buffers.asm: (rdi = worker, esi = how many) -> eax 0, or -ENOMEM: the worker has not so many buffers to lend
extern ha_conn_flush        ; (rdi = conn) -> eax 0 ok, 1 the connection was closed
extern ha_conn_go_on        ; (rdi = conn) -> eax as ha_conn_flush: flushed, and driven where that emptied the output
extern ha_conn_close        ; (rdi = conn): close (or turn into a zombie while deferred); freed by ha_conn_reap
extern ha_conn_reap         ; (rdi = worker): frees the connections closed since the last reap
extern ha_conn_release      ; (rdi = conn): a zombie whose answer came: onto the closed list
extern ha_conn_respond      ; (rdi = conn, esi = status, rdx = fields, ecx = count, r8 = body, r9 = len, [rsp+8] = 1 to close, else
                            ;   the body's loan or 0)
extern ha_head_judge        ; (rdi = a decoded head's httpasm_hpack_output, rsi = its httpasm_request, rdx = the server, r9d = the version's limit for one
                            ;   name or value, or 0) -> eax 0, or the status that refuses it: 414, 431
; The time that a server's TCP connections have (clock.asm):
extern ha_clock_start       ; (rdi = conn, esi = CK_*): its client is waited for something else from now on; nothing while the handshake or the linger lasts
extern ha_clock_set         ; (rdi = conn, esi = CK_*): the same, whatever runs. Both keep rdi
extern ha_clock_goes_on     ; (rdi = conn): a handshake is over, or an answer out: the clock of what comes next
extern ha_h2_heard          ; (rdi = conn, rdx = its struct h2): its client's silence begins now, and a PING that waited for an answer is forgotten
extern ha_due_by            ; (rdi = conn, esi = ms, 1 at the least): it is looked at in so many at the latest; keeps rdi
extern ha_conn_full         ; (rdi = conn): its socket takes no more now: C_WANT_WRITE, an answer's clock, and the interest in room
extern ha_conn_drained      ; (rdi = conn): nothing of its output waits any more
extern ha_answer_ms         ; (rdi = server, rsi = octets taken, rax = octets left) -> rax: the ms that an answer's client has in all, by server.answer_rate
extern ha_content_ms        ; (rdi = server, rax = octets that came) -> rax: and that a request's content has, by .body_rate
extern ha_pace              ; (rdi = server, esi = CK_BODY or CK_ANSWER, r9 = ms that it ran, rdx = octets in that time, rax = octets left) -> rax: the ms that are left of its time, or
                            ;   0: too slow; edx 1: a new window begins
extern ha_wheel_leave       ; (rdi = conn): out of the wheel for good
extern ha_wheel_turn        ; (rdi = worker): those whose tick came are judged
extern ha_wheel_wait        ; (rdi = worker) -> rax: the ms until the next one, or -1
extern ha_wheel_any         ; (rdi = worker) -> rax: some connection of its own, or 0
extern ha_tls_answered      ; (rdi = a struc tlsq): what the program said of a client's certificate, on its connection's worker
extern ha_qd_judged         ; (rdi = a struc tlsq): the same of a client over QUIC; on the worker, or behind its end
extern ha_qd_gone           ; (rdi = a qconn that nobody names any more): what the program kept with it goes back, then its memory
extern ha_h3_let_in         ; (rbx = worker, r13 = qconn): its requests that waited for the program's word go to the handler
extern ha_h3_expire         ; (rbx = worker, r13 = qconn) -> rax = the ms until it has to be looked at again, edx 1: it has to close
extern ha_hq_expire         ; (rbx = worker, r13 = qconn) -> the same of hq-interop, where nothing but an idle client is late
extern ha_qd_idles          ; (rbx = worker, r13 = qconn, rax = when its last stream left, us, or 0) -> rax = the ms that its client has for a new one, or 0: none
extern ha_conn_expire       ; (rdi = conn) -> eax: the ms until it has to be looked at again, unless it is closed: what its client has owed for too long
extern ha_conn_way          ; (rdi = conn) -> rax octets its peer's kernel has, edx 1 more on their way, ecx ms since it let some through
extern ha_conn_waiting      ; (rbx = conn) -> rax octets of its answers that wait for its socket
extern ha_conn_reset        ; (rdi = conn): it closes at once, with a reset
extern ha_set_interest      ; (rdi = conn): the events waited for follow the connection's flags
extern ha_collect           ; (rdi = worker, rsi = exchange, deferred): ring delivery - it joins the
                            ;   turn's list (server.asm), published at once when the list is full
extern ha_interest_mask     ; (rdi = conn) -> esi: those events (EPOLL* = POLL*); clobbers ecx
extern ha_uring_open        ; (rdi = worker) -> eax 0 or -errno: the worker's ring (uring.asm)
extern ha_uring_close       ; (rdi = worker): unmaps and closes the ring; .uring becomes 0
extern ha_uring_sqe         ; (rdi = worker) -> rax: a zeroed SQE in the ring, submitted next
extern ha_uring_pending     ; (rdi = conn): onto the pending list (work for the next submission)
extern ha_uring_enter       ; (rdi = worker, rsi = timeout ms or -1): submit, then wait for a CQE
extern ha_uring_enter_us    ; (rdi = worker, rsi = timeout us or -1): the same, to the microsecond (6b: QUIC's timers)
extern ha_uring_conn        ; (rdi = conn, esi = UT_*, edx = res): one completion of a connection
extern ha_uring_submit      ; (rdi = worker): the SQEs written go to the kernel now, all of them, no wait
extern ha_uring_poll        ; (rdi = worker, esi = fd, edx = tag): POLL_ADD for the listener or eventfd
extern ha_uring_unpoll      ; (rdi = worker, esi = tag): removes the poll armed under the tag
extern ha_uring_cqe         ; (rdi = worker) -> rax = user_data (0: none left), edx = res
extern ha_conn_append       ; (rdi = conn, rsi = completion) -> eax 0 or -ENOMEM: another thread's answer, and its loan
extern ha_conn_finish       ; (rdi = conn): the answered message leaves the input
extern ha_ahead_answered    ; (rdi = conn, rsi = completion) -> eax 1 it waits for its turn and is the connection's: an answer to one of a pipeline
extern ha_ahead_written     ; (rdi = conn, esi = 1 where nothing may follow): one in parts is in the output, all of it: the next one's turn
extern ha_ahead_dropped     ; (rdi = conn): one of them came to its end behind the last one that leaves
extern ha_conn_free         ; (rdi = conn): frees a closed connection's memory
extern ha_place_take        ; (rdi = server, esi = HA_OPEN_*, ecx = how many there are, 0: nobody counts) -> eax 1 a place for one more, to be given back; 0 nobody counts; -1 none is left
extern ha_conn_lingers      ; (rdi = conn): its last answer is out: its place is another's from here on
extern ha_place_refused     ; (rdi = server, rsi = the client's httpasm_address, edx = 0 or HTTPASM_REFUSED_QUIC): it was sent away for want of one
extern ha_output_reserve    ; (rdi = conn, rsi = octets) -> eax 0 or -ENOMEM: room after the output's end
extern ha_input_reserve     ; (rdi = conn, rsi = capacity) -> eax 0 or -ENOMEM: the input holds this much
; Lent content (loan.asm):
extern ha_part_taken        ; (rdi = completion, .part not 0) -> eax 1: nothing new to send: ha_completion_apply's for a part of an answer (parts.asm)
extern ha_part_dropped      ; (rdi = completion, rsi = worker): a part that goes nowhere
extern ha_parts_drop        ; (rdi = exchange, rsi = worker): likewise, HTTP/1.1's that wait
extern ha_parts_write       ; (rdi = conn, rsi = exchange) -> eax 0 the answer goes on, 1 all of it is in the output, 2 and nothing may follow
extern ha_parts_go          ; (rdi = conn): what may go now of an answer in parts goes
extern ha_parts_left        ; (rdi = conn): how much of it has left
extern ha_exchange_gone     ; (rdi = worker, rsi = exchange): nobody is there any more for its answer
extern ha_exchanges_gone    ; (rdi = conn, esi = 1: but for the one whose turn it is): likewise, of all that the program still has of an HTTP/1.1 connection
extern ha_exchange_left     ; (rdi = worker, rsi = exchange): its client has ended its side
extern ha_exchanges_left    ; (rdi = conn): likewise, of all that the program still has of an HTTP/1.1 connection
extern ha_flow_over         ; (rdi = flow or 0): its exchange is over
extern ha_flow_told         ; (rdi = flow, whose event has arrived) -> eax 1, rdx = what it says; 0: its exchange is over, and the flow is freed
extern ha_flow_left         ; (rdi = worker, rsi = flow, rcx = octets): so much of its answer has left
extern ha_loan_over         ; (rdi = loan or 0, rsi = worker): nothing reads it any more; its program hears of it at the turn's end
extern ha_loans_tell        ; (rdi = worker): they hear of it now
extern ha_loan_message      ; (rbx = conn, C_LOAN) -> rsi = the struct msghdr of what is left of its output and of its loan
extern ha_loan_sent         ; (rbx = conn, C_LOAN, rax = octets that left) -> eax 1: the loan is over
extern ha_loan_left         ; (rdi = conn, C_LOAN): it left whole; what waited behind it goes on
extern ha_loan_drop         ; (rdi = conn): it has none any more
; The worker's buffers (buffers.asm), a server's connections' alone:
extern ha_buffer_take       ; (rdi = worker, rsi = octets) -> rax = a buffer or 0, rdx = what it has
extern ha_buffer_give       ; (rdi = worker, rsi = buffer, rdx = what it has): back to the worker; keeps rdi
extern ha_buffers_trim      ; (rdi = worker): those that nobody needed for a while back to the allocator
extern ha_buffers_free      ; (rdi = worker): all of them
extern ha_input_borrow      ; (rdi = conn) -> eax 0 or -ENOMEM: an input, if it has none
extern ha_read_borrow       ; (rdi = conn) -> eax 0 or -ENOMEM: what its socket's next octets go into, if it has none
extern ha_input_give        ; (rdi = conn, with an input): the input back, its fields' records with it
extern ha_output_give       ; (rdi = conn): the output back, all of it sent (none: nothing)
extern ha_conn_rest         ; (rdi = conn): what it borrowed to read back, as far as nothing is in it
extern ha_h2_state_take     ; (rdi = worker) -> rax: a block for an HTTP/2 connection's state, or 0
extern ha_h2_state_give     ; (rdi = worker, rsi = block): it back
extern ha_h2_stream_take    ; (rdi = worker) -> rax: a block for an HTTP/2 stream, or 0; rdx = its octets, HA_H2_STREAM_OCTETS or HA_H2_STREAM_LARGE
extern ha_h2_stream_give    ; (rdi = worker, rsi = block, edx = 1 for a large one, else 0): it back
extern ha_h2_state_made     ; (rdi = block, rsi = conn) -> rax = the block: a state with nothing in it
extern ha_h2_state_free     ; (rdi = conn): its state given up, folded or not
extern ha_h2_rest           ; (rdi = conn, HTTP/2): a drive ended; it may be folded once it was quiet for a while
extern ha_h2_left           ; (rdi = conn, HTTP/2, .deferred above 0): its client has ended its side: the programs that work on its streams may want to know
extern ha_h2_look           ; (rdi = worker): the quiet ones are folded
extern ha_h2_crowded        ; (rdi = worker, more than HA_H2_HOT on its list): the longest quiet ones are, until there are so many
extern ha_h2_unfold         ; (rdi = conn) -> eax 0 or -ENOMEM: conn.h2 is there again
extern ha_hpack_packed      ; (the core's: rdi = table) -> eax: its packed copy's octets
extern ha_hpack_pack        ; (the core's: rdi = table, rsi = place) -> rax = the copy's end
extern ha_hpack_unpack      ; (the core's: rdi = memory, rsi = copy) -> rax = the copy's end
extern ha_tls_place         ; (the core's: rdi = engine) -> eax = where a record has its content, edx = the most octets that it has there
extern ha_tls_settle        ; (the core's: rdi = engine, rsi = room, rdx = its octets) -> eax 0: its memory is not needed any more; -1: it is
extern ha_quic_layout       ; (the core's: rdi = configuration, rsi = 0, rdx = 0: measured) -> rax = a connection's octets, rdx of them its own part's
extern ha_quic_accept_lent  ; (the core's: httpasm_quic_accept, rdx = the memory of the connection's own part, r10 = of its handshake's)
extern ha_quic_handshake_over   ; (the core's: rdi = connection) -> rax = its handshake's memory, wiped, once it needs it no more; 0: it does
extern ha_quic_tickets      ; (the core's: rdi = connection) -> eax = 0, or -1: the tickets that TLS held back go to the client now
extern ha_quic_path_now     ; (the core's: rdi = connection, rsi = an httpasm_quic_path): the path that it is on, into that
extern ha_quic_shut         ; (the core's: rdi = connection, rsi = a stream's ID, rdx = now, us) -> rax = for how long octets have waited there at the stream's own limit, us
extern ha_quic_clock        ; (the core's: rdi = connection, rsi = now, us): before something is written to it behind a pause
extern ha_quic_unsent       ; (the core's: rdi = connection, rsi = a stream's ID) -> rax = the octets written to it that have not left yet, edx = how many writes more it takes
extern ha_h2_detect         ; (rdi = conn) -> eax 1 HTTP/2's preface, 0 HTTP/1.1, -1 too few octets to tell,
                            ;   2 an HTTP/2 preface broken after its first line (close silently)
extern ha_h2_start          ; (rdi = conn) -> eax 0 or -ENOMEM: the connection speaks HTTP/2 from now on
extern ha_h2_process        ; (rdi = conn) -> eax 1 when back-pressure stopped it: frames in the input
extern ha_h2_respond        ; (rdi = conn, rsi = stream, edx = status, rcx = fields, r8d = count, r9 = body, [rsp+8] = length,
                            ;   [rsp+16] = the body's loan or 0)
extern ha_h2_completion     ; (rdi = conn, rsi = completion): a deferred stream's answer arrived
extern ha_h2_loans_send     ; (rbx = conn, C_H2_LOANS, no TLS) -> eax 0 nothing more may go, 1 the rest waits for the socket, 2 for the next turn, < 0 it has to close
extern ha_h2_loans_ready    ; (rbx = conn, C_H2_LOANS, rdi = enough) -> rax = what the streams may send, or 0 (C_H2_LOANS off)
extern ha_h2_loans_record   ; (rbx = conn, C_H2_LOANS, rdi = place, rsi = a record's most, rdx = room) -> rax = the next record's octets, written there, or 0
extern ha_h2_loans_sealed   ; (rbx = conn, edi = 1 or 0): they are in a record, or not after all
extern ha_h2_push           ; (rdi = exchange, rsi = promised request) -> rax the promised exchange or 0 (M4
                            ;   step 8: httpasm_exchange_push's HTTP/2 side, any thread)
extern ha_h2_promised       ; (rdi = conn, rsi = completion): a promise posted from another thread (EK_H2_PROMISE)
extern ha_push_block        ; (rdi = exchange, rsi = promised request) -> rax its records' block or 0, edx their
                            ;   count (M4 step 8b, exchange.asm: one promised request for HTTP/2 and HTTP/3)
extern ha_h3_push           ; (rdi = exchange, rsi = promised request) -> rax the promised exchange or 0 (M4
                            ;   step 8b: httpasm_exchange_push's HTTP/3 side, any thread)
extern ha_h3_promised       ; (rdi = completion): an HTTP/3 promise posted from another thread (EK_H3_PROMISE),
                            ;   on the worker - or at destroy (drain_queues), its connection a zombie
extern ha_h2_free           ; (rdi = conn): frees the HTTP/2 state; deferred streams are detached
extern ha_h2_goodbye        ; (rdi = conn): GOAWAY(NO_ERROR) and one best-effort send, before a close
extern ha_h2_notice         ; (rdi = conn) -> eax 1 if closed: a graceful stop's GOAWAY(2^31 - 1), flushed
extern ha_h2_expire         ; (rdi = conn) -> eax ms until the next look, edx 1: it idles: its streams, each on its own, an open field block, the server's PING
extern ha_h2_renegotiation  ; (rdi = conn): (M3 step 9d) a TLS renegotiation came - RFC 9113 9.2.1's connection
                            ;   error: GOAWAY(PROTOCOL_ERROR), or a close with nothing said before HTTP/2 began
extern ha_check_fields      ; (rdi = fields, esi = count, edx = HA_CHECK_*) -> eax 0 or HTTPASM_ERROR_*
extern ha_status_reason     ; (edi = status) -> rax = its reason phrase, edx = its length (0: none)
extern ha_tls_open          ; (rdi = conn) -> eax 0, -ENOMEM, -EINVAL: its TLS layer (HTTPS, tls.asm)
extern ha_tls_free          ; (rdi = conn): the TLS layer's secrets wiped and its memory freed (none: nothing)
extern ha_tls_borrow        ; (rdi = conn) -> eax 0 or -ENOMEM: a buffer for its socket's records, if it has none
extern ha_tls_rest          ; (rdi = conn): that buffer back, unless a record is in it
extern ha_tls_read          ; (rdi = conn) -> eax 1 when something moved: records' plaintext into the input
extern ha_tls_goodbye       ; (rdi = conn, about to close): what waits, as records, and close_notify
extern ha_tls_flush         ; (rdi = conn) -> eax 0 or 1 (closed): ha_conn_flush for a TLS connection
extern ha_tls_consumed      ; (rdi = conn, rsi = octets): they left the input's front (the 0-RTT mark moves)
extern ha_tls_early         ; (rdi = conn, rsi = offset) -> eax 1 when that input octet came in 0-RTT data

; ha_check_fields' modes (the core's h1/write.asm WR_*)
HA_CHECK_RESPONSE       equ 0
HA_CHECK_REQUEST        equ 1       ; (M4 step 9) a client's request fields: HTTP/3's client holds them to HTTP/1.1's
                                    ; writer's rules (the client's own fields - Host, Expect, the framing - refused)
HA_CHECK_H2_RESPONSE    equ 3

; -----------------------------------------------------------------------------
; Phase G (upstream.asm): the asynchronous upstream client. Every worker drives the connections
; it opened to upstreams in its own loop, beside the ones it accepted (DESIGN.md, phase G).
; -----------------------------------------------------------------------------
; An upstream (httpasm_upstream *): its members and limits, copied from the options at create and
; read-only after, shared by every worker of every server that uses it. The mutable parts are
; each member's rest (.down_until): written by whichever worker saw the dial fail, read by all; a
; stale read costs one more dial to a resting member, never a wrong answer, so plain 8-octet
; stores and loads suffice (they are atomic on x86-64) - and its references (.refs).
;
; References (phase G2, for live swaps): .refs holds two counts in one atomic qword, its owners
; in the high half (the creator until httpasm_upstream_destroy, and each proxy table that routes
; to it) and its pools in the low half (one per worker that has one: a pool exists while that
; worker may still touch the upstream). The upstream is freed by whoever takes the qword to 0, so
; neither count can reach 0 alone while the other holds it. A worker frees its pool of an upstream
; once the pool is empty, at the end of a turn (pools.asm; until C5 only that of an upstream with no
; owner left). Where no owner is left it closes the pool's idle connections first: nothing can send
; to such an upstream any more, by the API's contract.
UP_OWNER            equ 1 << 32 ; one owner's share of upstream.refs (a pool's is 1)
struc upstream
    .members:           resq 1  ; httpasm_upstream_member[member_count], a copy
    .down_until:        resq 1  ; uint64_t[member_count]: monotonic ms its rest ends (0: none)
    .max_response:      resq 1  ; the largest response read whole, octets
    .refs:              resq 1  ; owners << 32 | pools (lock add / lock xadd only)
    .member_count:      resd 1
    .policy:            resd 1  ; HTTPASM_UPSTREAM_FIRST or _ROUND_ROBIN
    .connect_ms:        resd 1
    .response_ms:       resd 1
    .keepalive_ms:      resd 1
    .fail_ms:           resd 1
    .try_ms:            resd 1
    .max_conns:         resd 1  ; per member and worker, idle ones included
    .rr:                resd 1  ; round-robin's next member (lock xadd: shared by the workers)
    .expect_ms:         resd 1  ; (C2) httpasm_upstream_options.expect_timeout_ms (0: HA_UP_EXPECT_MS): how
                                ; long a held body waits for the server's 100 (Continue)
    ; (M5's client, C1) The TLS members' configuration and connection options, the caller's by
    ; pointer (httpasm_upstream_options' tls and tls_options): 0 when no member is TLS.
    .tls_config:        resq 1
    .tls_options:       resq 1
    .lifetime_ms:       resd 1  ; (C1) httpasm_upstream_options.lifetime_ms: 0, no limit
    .flags:             resd 1  ; (C1) HTTPASM_UPSTREAM_FAIL_FAST, (C3a step 3) _MULTIPLE_HTTP2_CONNECTIONS
    .h2_alpn:           resd 1  ; (C3a step 4) 1 when the TLS configuration's ALPN list offers "h2": a TLS member's
                                ; connections may speak HTTP/2, the server's choice deciding (create reads it once)
    .ping_delay_ms:     resd 1  ; (C3c) httpasm_upstream_options.ping_delay_ms: an HTTP/2 connection silent this long
                                ; pings (uh2_timer, ha_uh2_expire); 0: never
    .ping_timeout_ms:   resd 1  ; (C3c) .ping_timeout_ms (0: HA_UP_PING_TIMEOUT_MS): its ACK's window
    .turn:              resd 1  ; (C3c) HTTPASM_UPSTREAM_ONE_WORKER: the upstream's turn among a server's workers
                                ; (upstream.asm's up_turns at create); every post divides it by the server's count
    .quic:              resq 1  ; (C4a) httpasm_upstream_options.quic: the HTTP/3 members' QUIC configuration, the
                                ; caller's by pointer (every connection keeps it): 0 when no member speaks HTTP/3
    .known:             resq 1  ; (C4c) what its workers learned of each raced member's HTTP/3 (struc uknown[member_count]),
                                ; or 0: no member is raced
    .quic_rest_ms:      resd 1  ; (C4c) httpasm_upstream_options.quic_rest_ms (0: HA_UP_QUIC_REST_MS): how long HTTP/3
                                ; that failed on a raced member is not tried again there
    .one_worker:        resd 1  ; (C4d) HTTPASM_UPSTREAM_ONE_WORKER: max_connections as given, which the one worker holds whole and
                                ; all of them share while a raced member's server speaks HTTP/1.1 (race.asm's ha_race_spread
                                ; takes the flag's bit away meanwhile); 0: made without the flag
    .on_alternative:    resq 1  ; (C4c) httpasm_upstream_options.on_alternative: hears of an alternative on another host
                                ; than the origin's, to resolve it; 0: such alternatives are passed over
    .alternative_context: resq 1
    .kept:              resq 1  ; (C4e) what its HTTP/3 members' connections were given for later ones (struc ukept[member_count]:
                                ; sessions.asm), or 0: none speaks HTTP/3, or HTTPASM_UPSTREAM_NO_RESUMPTION
    ; (C5) Its members are proxies (tunnel.asm): how they lead to the origin, one block under up to three names, each 0 where it does not
    ; apply, so that whoever has nothing to do with it asks with one compare.
    .proxy:             resq 1  ; struc uproxy: any kind's; 0: the members are the origin
    .forward:           resq 1  ; the same, an HTTP proxy that reads the requests: up_prepare writes them for it
    .tunnel:            resq 1  ; the same, a dial has a way to go between its connect and a request: TLS to the proxy, CONNECT, SOCKS
    .idle:              resq 1  ; (C5) struc uidle: where its connections idle, told by the workers to those who post (idle.asm); 0 until a posted
                                ; request came to a worker of a server that has several. Freed with the upstream
    .retired:           resd 1  ; (C5) 1: no connection of it is kept any more (httpasm_upstream_retire; pools.asm)
    .retired_pad:       resd 1
    .field_limits:      resq 1  ; (C5) uint64_t[member_count][2], behind .down_until's in one block: how large a request's fields each member's
                                ; server takes, by its last word over HTTP/2 and over HTTP/3, as the number's complement; 0: it named no
                                ; limit. Any worker's to write and read, with plain 8-octet stores and loads (ha_uh2_limit_at)
endstruc
UP_FIELD_LIMITS     equ 16      ; a member's octets there
; (C5) Of each worker, how many of an upstream's connections idle there that no post has gone for yet (idle.asm): an octet each, for a post looks at
; sixteen at once. Whole cache lines of their own: many threads write them, and beside them lies nothing that they only read.
struc uidle
    .count:             resd 1  ; how many workers it has room for: a multiple of 16, and no fewer than the server had whose request made it
    .pad:               resd 3  ; (the counts begin at a multiple of 16)
    .units:                     ; uint8_t[.count]
endstruc
    times -(uidle.units & 15) db 0  ; (an assembly-time check: emits nothing)
; (C5) How an upstream's members lead to the origin: httpasm_upstream_proxy as create took it (ha_tunnel_create), read-only after. The
; caller's octets are behind the structure, secrets among them: the block is wiped whole before it is freed.
struc uproxy
    .size:              resq 1  ; the block's octets
    .kind:              resd 1  ; HTTPASM_UPSTREAM_PROXY_*
    .pad:               resd 1
    .tls:               resq 1  ; TLS to the proxy itself: its configuration, the caller's by pointer; 0: in the clear
    .tls_options:       resq 1  ;   and its options, likewise, or 0
    .on_tunnel:         resq 1  ; httpasm_upstream_tunnel_fn: asked before each CONNECT, or 0
    .context:           resq 1
    .value:             resq 1  ; Proxy-Authorization's value (a secret), or 0
    .value_length:      resq 1
    .head:              resq 1  ; CONNECT's head, all but its empty line
    .head_length:       resq 1
    .socks:             resb httpasm_socks_size     ; SOCKS' handshake at its beginning (and the origin, whatever the kind)
    .octets:
endstruc
; A dial's way through a proxy (upx.tunnel): from its connect until the tunnel is open, over as many connections as that takes.
struc utunnel
    .step:              resd 1  ; UTUN_*
    .flags:             resd 1  ; UTF_*
    .number:            resq 1  ; what on_tunnel was told and its answer names, while one is awaited; else 0
    .last:              resq 1  ; the last question's number, by which the next one and the way's end are told whose dial they are; 0: none was
                                ; asked, or the end was told
    .asked:             resd 1  ; CONNECTs written so far
    .interim:           resd 1  ; octets of the interim answers to the one that is due (tunnel_steps .head has their bound)
    .out:               resq 1  ; the message that is due or was sent (malloc'd: a secret may be in it), or 0
    .out_size:          resq 1  ; its block's octets: what is wiped
    .out_length:        resq 1  ; its own
    .out_from:          resq 1  ; those that went
    .scan:              resq 1  ; CONNECT's answer: the parser's resume point
    .head_length:       resq 1  ;   its head's octets, which stay in the input while a refusal's content is read out behind them
    .left:              resq 1  ;   that content's octets still to come, or (chunked) those it may still take
    .socks:             resb httpasm_socks_size
    .response:          resb httpasm_client_response_size   ; the answer, as on_tunnel hears it
endstruc
UTUN_TLS            equ 1       ; the proxy's TLS handshake
UTUN_ASK            equ 2       ; on_tunnel said that an answer comes: it is awaited, the connection not looked at
UTUN_SEND           equ 3       ; a message leaves
UTUN_HEAD           equ 4       ; CONNECT's answer is due
UTUN_DRAIN          equ 5       ; a refusal's content is read out
UTUN_REPLY          equ 6       ; SOCKS' answer is due
UTF_REFUSED         equ 1       ; the last CONNECT was refused: the next goes where UTF_KEPT says, and no answer lets the refusal stand
UTF_KEPT_BIT        equ 1
UTF_KEPT            equ 1 << UTF_KEPT_BIT   ; its connection carries the next one
UTF_CHUNKED         equ 4       ; its content is chunked
UTF_WAITED          equ 8       ; this connection waited for on_tunnel's answer: its proxy may have closed it since, as any that idles
; on_tunnel's answer on its way to the worker (httpasm_upstream_tunnel_authorize): a record on the posts' stack, told from a post's by its
; mark, which lies where that one's done() does.
struc uanswer
    .next:              resq 1
    .number:            resq 1
    .mark:              resq 1  ; HA_POST_TUNNEL
    .length:            resq 1  ; the value's octets; -1: NULL, as if on_tunnel had returned 0
    .octets:                    ; the value: a secret (ha_tunnel_answer_free wipes it)
endstruc
UANSWER_WORKER      equ 24      ; a number's lowest bits: the index of the worker that asked
; (C5) An unpin on its way to the worker (httpasm_upstream_unpin, _unpin_close): a record on the posts' stack too, told by its mark. Its number is
; made as a question's is, with the top bit set: a question's never has it, so neither is ever taken for the other (pinned.asm).
struc unpin
    .next:              resq 1
    .number:            resq 1
    .mark:              resq 1  ; HA_POST_UNPIN
    .close:             resq 1  ; 1: the connection closes; 0: it goes back to its pool
endstruc
UNPIN_TOP           equ 63      ; that bit
; (C4e) One member's keeping place, every worker's: TLS sessions and address tokens, each used once, the newest first. All are of the
; endpoint that gave the newest.
US_KEPT             equ 8       ; of each kind at most: a server gives one or two a connection, and each later connection - one a
                                ; worker, or several at once - takes one
struc ukinds
    .first:             resq 1  ; struc ukeep, or 0
    .count:             resd 1
    .pad:               resd 1
endstruc
struc ukept
    .place:             resb httpasm_address_size
    .lock:              resd 1  ; bit 0: a thread holds it (ha_known_lock)
    .pad:               resd 1
    .givers:            resq 1  ; the connections that gave something so far: each one's number (uh3.giver)
    .sessions:          resb ukinds_size
    .tokens:            resb ukinds_size
endstruc
struc ukeep                     ; one of them, a block of its own; a session is a secret (ha_kept_drop wipes it)
    .next:              resq 1  ; the next older, or 0
    .length:            resq 1  ; its octets
    .giver:             resq 1  ; the number of the connection it came on: its server's SETTINGS may come later (ha_kept_limit)
    .field_limit:       resq 1  ; a session's: the SETTINGS_MAX_FIELD_SECTION_SIZE its server told on that connection (-1: none)
    .octets:
endstruc
HA_ALT_USED         equ 264     ; (C4c) an Alt-Used value's room: a host of 255 octets, and ":65535" written as eight
; (C4c) One alternative service of a raced member's (RFC 7838): where its HTTP/3 is while it is fresh (altsvc.asm).
struc alt_service
    .endpoint:          resb httpasm_address_size   ; what its family leaves unused is zero, so that two compare whole
    .until:             resq 1  ; monotonic ms: fresh until then; 0: there is none
    .persist:           resd 1  ; 1: it outlives a change of network ("persist=1")
    .used_length:       resd 1  ; 0: its host is the origin's own, which TLS has no name for
    .used:              resb HA_ALT_USED        ; uri-host [ ":" port ]: what Alt-Used says of it
endstruc
; (C4c) What an upstream's workers know of a raced member's HTTP/3: how a dial goes depends on it (race.asm), and where to
; (altsvc.asm). Written under its lock but for .tcp_until; .until, .took and .tcp_until are read without it, each word alone.
struc uknown
    .until:             resq 1  ; monotonic ms: HTTP/3 failed - .failed says where -, or its origin said "clear", and it is not
                                ; tried before then; 0: neither, since it last worked
    .took:              resd 1  ; ms its last handshake there took, and one more; 0: none ended well, or it failed since
    .lock:              resd 1  ; bit 0: a thread holds it (ha_known_lock); above it a count that moves on when an open
                                ; HTTP/3 connection has something to look at (uh2.known_at)
    .tcp_until:         resq 1  ; monotonic ms: TCP rests - it failed a dial while HTTP/3 carried the member's requests, or was
                                ; about to, so the member does not (upstream.down_until) -; requests sent lower wait for it
    .failed:            resb httpasm_address_size   ; the endpoint .until is about; of family 0: none, the origin said "clear"
    .alt:               resb alt_service_size       ; the alternative: HTTP/3's while it is fresh, in place of the member's address
endstruc
; HA_ENDPOINTS_DIFFER a, b: ZF set when two endpoints (24 octets, the unused ones zero) are one. Clobbers rax, r8.
%macro HA_ENDPOINTS_DIFFER 2
    mov     rax, [%1]
    xor     rax, [%2]
    mov     r8, [%1 + 8]
    xor     r8, [%2 + 8]
    or      rax, r8
    mov     r8, [%1 + 16]
    xor     r8, [%2 + 16]
    or      rax, r8
%endmacro
    times -(httpasm_address_size != 24) db 0    ; (an assembly-time check: emits nothing)
; One worker's dealings with one upstream (pools.asm: found by its upstream, made on its first use,
; freed once it is empty, or with the worker): its idle connections, the requests waiting for one, the
; connections open per member. It holds one of the upstream's references. What it has of each member
; (.idle, .h2, .open, .h1, .taking) is behind it in the same block.
struc upool
    .next:              resq 1  ; the worker's list, both ways
    .prev:              resq 1
    .same:              resq 1  ; (C5) the next pool in its slot of the worker's table
    .next_due:          resq 1  ; (C5) the next one that is looked at when the turn ends (ha_pool_due), where .due is 1
    .due:               resd 1
    .due_pad:           resd 1
    .upstream:          resq 1
    .worker:            resq 1  ; the worker it belongs to
    .idle:              resq 1  ; conn *[member_count]: each member's idle connections, newest
                                ; first (chained by upx.next_idle). Per member, so the policy picks
                                ; the member before a connection: a kept-alive connection to a
                                ; standby is never used while the first member is up (FIRST), and
                                ; ROUND_ROBIN alternates per request, not per new connection
    .waiting:           resq 1  ; requests waiting for a connection, oldest first (usend.next)
    .waiting_tail:      resq 1
    .open:              resq 1  ; uint32_t[member_count]: connections open to each member
    .retry_at:          resq 1  ; monotonic ms the waiting requests are tried again (0: none waits): (C5) the earliest moment
                                ; that any of them waits for (ha_up_pool_wait)
    .h2:                resq 1  ; (M5's client, C3a) conn *[member_count]: each H2C member's HTTP/2
                                ; connection on this worker - the one that takes its requests as
                                ; streams (uh2.asm) - or 0. (Step 3) The first of a list through
                                ; uh2.sibling: more than one only with HTTPASM_UPSTREAM_MULTIPLE_HTTP2_
                                ; CONNECTIONS. (Step 4) A TLS member's too, while its connections may
                                ; speak HTTP/2: one still shaking hands is on it, its queue waiting for
                                ; the protocol ALPN chooses. A connection leaves the list when it may
                                ; take no new stream (GOAWAY, its lifetime, a stop, its close, a
                                ; downgrade), so a request then goes to the next, or dials a new one;
                                ; it counts in .open while it is open, and in .taking no longer
    .h1:                resq 1  ; (C3a step 4) uint32_t[member_count]: 1 once a TLS member's server chose
                                ; HTTP/1.1 on this worker (the downgrade, uh2.asm): its requests go the
                                ; HTTP/1.1 way from then, as .NET's pool stops trying HTTP/2 - until a
                                ; connection of it chooses h2 again (ha_uh2_adopt clears it)
    .taking:            resq 1  ; (C5) uint32_t[member_count]: of the open ones those that take requests, which is what
                                ; max_connections holds for: all but the ones that left .h2's list and are open for the
                                ; answers on them alone (uh2_leave_slot, uh2_counts)
    .pinned:            resq 1  ; (C5) its connections that wait for a request that names them (US_PINNED, chained as idle ones are,
                                ; by upx.next_idle and .prev_idle): pinned.asm's. On no idle list, so no other request finds one
    ; (C5) What its worker tells those who post (idle.asm)
    .idle_all:          resd 1  ; the connections on its idle lists, every member's
    .told:              resd 1  ; of these, so many as the worker told of and no request arrived yet that claimed one: what .tells_at's count would be,
                                ; were none on its way (signed: idle.asm's ha_idle_posted)
    .tells_at:          resq 1  ; its worker's count (uidle.units); 0: it tells nobody: no posted request came yet, or its server has no other worker
endstruc
; One request on its way (httpasm_exchange_send): serialized once, so a retry on another
; connection sends the very same octets, and the caller's request may live on its stack.
struc usend
    .next:              resq 1  ; upool.waiting's chain
    .exchange:          resq 1
    .done:              resq 1  ; void (*)(void *context, httpasm_exchange *, const httpasm_client_response *, int)
    .context:           resq 1
    .bytes:             resq 1  ; the request: its head, then its body (malloc'd)
    .length:            resq 1
    .head:              resq 1  ; (C5) of these, its head's: where credentials are in it (UST_SECRET) this much is wiped, not the body behind it
    .started:           resq 1  ; monotonic ms of its first attempt: try_ms counts from here; (C5) or of a server's last word that
                                ; it had not processed it (uh2_unserved), from which its next one is timed (ha_uh2_again)
    .method:            resd 1  ; HTTPASM_METHOD_* (HEAD and CONNECT decide the response's framing)
    .close:             resd 1  ; 1: the request asked to close, so the connection closes after
    .error:             resd 1  ; its last failure (-errno): delivered from worker.up_later, or when
                                ; a retry finds its window closed
    .attempts:          resd 1  ; connections it was tried on and lost: a retry (> 0) starts no new
                                ; dial once try_ms passed since .started (Caddy's lb_try_duration)
    ; (M5's client, C0) A request posted from any thread (httpasm_upstream_post) has no exchange
    ; (.exchange 0): its worker is named here, and its upstream rides along, with the post's own
    ; reference, until the worker has its pool (ha_up_posted).
    .upstream:          resq 1  ; the posted request's upstream (0 once the worker took it)
    .worker:            resq 1  ; the posted request's worker; 0 for an exchange's (its conn's worker)
    ; (C1's write side) A body the caller lends until done() (httpasm_upstream_post_borrowed): .bytes
    ; and .length are then the head alone, and up_write sends both pieces with one sendmsg - the
    ; body never copied. 0 and 0 for a body copied into .bytes (every other request).
    .body:              resq 1  ; the borrowed body, or 0
    .body_length:       resq 1  ; its octets, or 0
    ; (M5's client, C2) A streamed answer (httpasm_upstream_post_streamed). .on_body 0: the answer goes whole to
    ; done() (every other request). Else done() is the httpasm_upstream_head, called as soon as the head is whole
    ; - with this record as the stream when a body is still on its way - and the body goes to .on_body: pushed
    ; as the worker decodes it, or pulled into the buffers httpasm_upstream_read lends. The record lives until the
    ; body's final status went and no resume or read of it is on its way (UST_QUEUED).
    .on_body:           resq 1  ; int (*)(void *context, const uint8_t *octets, size_t length, int status), or 0
    .stream_conn:       resq 1  ; the connection carrying the body, from the head on; 0 once it closed
    .read_buffer:       resq 1  ; (pulled) httpasm_upstream_read's buffer: its post's payload, written by the
                                ; reader's thread before the push - the worker reads it only in stream_control
    .read_capacity:     resq 1  ;          its room, likewise
    .lent:              resq 1  ; (pulled) the read the worker took and answers next: its buffer, or 0 (none
                                ; taken) - the worker's alone, copied from .read_buffer when it takes the post
    .lent_capacity:     resq 1  ;          its room
    .lent_filled:       resq 1  ;          the octets already put in it (a fill read fills it over several turns; (C5) any
                                ;          other is answered as the turn ends that brought its first: stream_turn)
    .stream:            resd 1  ; UST_* bits
    .read_flags:        resd 1  ; httpasm_upstream_read's flags (pulled), a drain's HA_READ_DRAIN (either mode), or a
                                ; resume's 0: every post's payload, as .read_buffer (the worker turns
                                ; HTTPASM_UPSTREAM_READ_FILL into UST_FILL when it takes the post)
    ; (C2: the owner's pick of 2026-12-18, "Drain, then reuse") A drain (httpasm_upstream_drain): its post's payload
    ; is .read_capacity (the most of the body it drops), .drain_ms, and HA_READ_DRAIN in .read_flags.
    .drain_left:        resq 1  ; the body's octets the drain may still drop: the worker's, copied from
                                ; .read_capacity when it takes the drain and counted down as it drops (stream_drop)
    .drain_ms:          resd 1  ; the drain's window, ms: the post's payload
    .unserved:          resd 1  ; (C5) how many times a server said that it had not processed this request (uh2_unserved's bound)
    ; (C2: the owner's pick of 2026-12-18, "The rest of C2") An upload (httpasm_upstream_post_upload: UST_UPLOAD):
    ; its body follows the post in pieces, each the caller's httpasm_upstream_piece, lent until on_sent.
    .on_sent:           resq 1  ; void (*)(void *context, httpasm_upstream_piece *, int status), or 0
    .upload_conn:       resq 1  ; the connection starved for pieces (it waits for nothing until one comes), or 0
    .piece_first:       resq 1  ; the pieces taken and not written yet, in order (their PIECE_NEXT links them)
    .piece_last:        resq 1
    .piece_sent:        resq 1  ; the first piece's octets written so far, its framing counted (a chunk's line, CRLF)
    .pieces_out:        resq 1  ; pieces lent and not given back: each send's lock inc before its push, each
                                ; answer's lock dec - the record is freed only at 0 (stream_release)
    .upload_left:       resq 1  ; a known length's octets not written yet (UST_CHUNKED: unread)
    ; (C2: the owner's pick of 2026-12-18, "The rest of C2": Expect: 100-continue) A post's expectation, written
    ; with content: the head leaves alone and the body waits for the server's 100 (Continue), or for the upstream's
    ; expect_ms (US_EXPECT).
    .hold:              resq 1  ; the request's octets that may leave before the server's word - its head's - while
                                ; the body is held; 0 when none, and for good once released (expect_release) or
                                ; refused (expect_refuse)
    ; (M5's client, C3a: the owner's picks of 2026-12-18, "C3, HTTP/2" and "Measure both") A request carried as an
    ; HTTP/2 stream (an H2C member's, uh2.asm): on its connection's lists - waiting for a stream (uh2.queue) or open
    ; (uh2.streams) - from ha_uh2_take to its answer, its failure or its retry; the answer's head, body and trailers
    ; gathered here until the stream's END_STREAM delivers them whole. Every field from .h2_next to the end is 0 for a
    ; request no HTTP/2 connection carries (up_prepare zeroes them; uh2_release puts them back before a retry), so a
    ; retry starts a stream afresh.
    ; (C3a step 2) A streamed post's answer (.on_body set) is not gathered: head() names the record as its stream at
    ; the final head (UST_HEAD), and the body goes to its reader as C2 delivers an HTTP/1.1 one - pushed from the
    ; connection's input, or pulled into the read's buffer -, what the reader did not take yet held in .h2_body (the
    ; stream's input: at most its window). A stream whose end came before its reader took everything leaves the
    ; connection and waits detached, on its worker's list (worker.up_detached), with what it holds and its end (.h2_end).
    .h2_next:           resq 1  ; the connection's queue or open list; (step 2) detached, its worker's list
    .h2_prev:           resq 1  ; (step 2) detached: the worker's list backwards (0: the first), so any record leaves
                                ; it at once; (C5) on the open list the same
    .h2_chain:          resq 1  ; (C5) open: the next stream of its bucket (uh2.table), or 0
    .h2_content_end:    resq 1  ; (C5) where its content ends in the connection's output, counted as uh2.left counts, once all of it was framed; 0: it has none, or
                                ; not yet. The end of its answer makes that the connection's affair (uh2_content_wanted): what was given up is nobody's
    .h2_went:           resq 1  ; (C5) where the last frame of its request ends in the output so far, HEADERS or DATA, counted likewise: until the server has that,
                                ; its response window is not over (uh2_goes_on)
    .h2_conn:           resq 1  ; the connection it is on, or 0 (detached too)
    .h2_head:           resq 1  ; the final head's kept section (its records, then their strings: uh2_keep), or 0
    .h2_trailers:       resq 1  ; the trailers' kept section, or 0; (C5) a streamed body's too, until its end was told
                                ; (httpasm_upstream_trailers)
    .h2_body:           resq 1  ; the answer's body, grown as DATA comes (realloc), or 0; (step 2) a streamed body's
                                ; input: UH2_HOLD octets made on the first held, more once they are not enough (uh2_hold)
    .h2_body_length:    resq 1  ; the body's octets so far (a streamed body's: every one that came, taken or held -
                                ; its content-length's check)
    .h2_body_capacity:  resq 1
    .h2_from:           resq 1  ; (step 2) a streamed body's first octet held in .h2_body
    .h2_held:           resq 1  ; (step 2) the octets held from there, waiting for the reader
    ; (C3a step 3) Its response window: while it waits on the server, on its connection's timer list (uh2.timed,
    ; the order its window ends - every window as long, so each frame moves it to the end); while it waits for a
    ; stream, its place on the queue is that order already. .h2_due is when its window ends.
    .h2_tnext:          resq 1  ; the timer list, onwards (0: the last)
    .h2_tprev:          resq 1  ; the timer list, backwards (0: the first)
    .h2_due:            resq 1  ; monotonic ms: its window's end (a stream waiting on the server, or a queued request)
    .h2_data:           resq 1  ; the request's content not sent yet: where it continues (after the head in .bytes,
                                ; or in the lent .body; (step 2) in .bytes again once a streamed answer's head()
                                ; handed a lent body back - its rest copied there first)
    .h2_data_left:      resq 1  ; its octets
    .h2_send_window:    resq 1  ; signed: what the server's window lets this stream send (a SETTINGS change may take
                                ; it below 0: RFC 9113 6.9.2)
    .h2_id:             resd 1  ; its stream's id (0 until it starts) - (step 2) nonzero from the head on for a
                                ; streamed body carried by HTTP/2: stream_control's mark for uh2.asm
    .h2_recv_window:    resd 1  ; DATA octets the server may still send on it
    .h2_unacked:        resd 1  ; DATA octets taken and not granted again (WINDOW_UPDATE)
    .h2_flags:          resd 1  ; UH2S_*
    .h2_trailer_count:  resd 1  ; its records
    .h2_end:            resd 1  ; (step 2) a detached stream's end: 1, or its failure (-errno, -HTTPASM_ERROR_*) - its
                                ; reader hears it after what the stream holds (the response below stays 8-aligned)
    .h2_window:         resd 1  ; (C4h) the receive window it keeps, the one it began with or what it grew to: a WINDOW_UPDATE
                                ; goes once it is worth a quarter of this (uh2_credit)
    .h2_interim:        resd 1  ; (C5) what the interim (1xx) heads of its answer came to so far, as SETTINGS_MAX_HEADER_LIST_SIZE counts a
                                ; list (uh2_section's and uh3_section's bound)
    .h2_credit_us:      resq 1  ; (C4h) when its last WINDOW_UPDATE went (monotonic us; 0: none yet, as the machine's start
                                ; longer ago than a round trip): the next is timed from it
    ; (C4a) Over HTTP/3 the same fields serve: .h2_id is the QUIC stream's ID + 1 (a client's first is 0, and 0 says "no
    ; stream" here), .h2_data what QUIC was not given yet, the windows unused (QUIC keeps its own).
    .h3_stream:         resq 1  ; (C4a) an HTTP/3 stream's own state (struc uh3s: its reader, the octets QUIC still
                                ; reads), or 0: HTTP/2's, or a stream that left its connection
    .h2_response:       resb httpasm_client_response_size  ; the answer done() gets, built here
    .pin:               resq 1  ; (C5) the pinned connection a post names (httpasm_request.connection): it goes over that one or over none; 0: any
    .broke:             resd 1  ; (C5) (pulled, HTTP/1.1) what its connection failed with behind octets that a plain read was answered with: the
                                ; next read's to hear, or a drain's (stream_turn); 0: nothing
                        resd 1
endstruc
; usend.h2_flags (uh2.asm)
UH2S_FINAL          equ 1       ; the final head came: DATA and trailers may follow
UH2S_ENDED_LOCAL    equ 2       ; our END_STREAM went: the request's content is all sent
UH2S_CALLER_BIT     equ 2
UH2S_CALLER         equ 1 << UH2S_CALLER_BIT    ; (step 2) open, its reader waits on its caller - pushed and paused,
                                ; or pulled with no read taken: counted in uh2.held, so it holds no response window
                                ; (uh2_timer)
UH2S_DETACHED       equ 8       ; (step 2) its end came before its reader took what it holds: off the connection, on
                                ; its worker's list (worker.up_detached) until the reader took the rest and the end
UH2S_TIMED          equ 16      ; (step 3) on its connection's timer list: it waits on the server, its window running
UH2S_EXPECT         equ 32      ; (C3b) its content waits for the server's 100 (Continue) or its expectation window:
                                ; on its connection's expectation list (uh2.expecting), not the timer list
UH2S_STARVED        equ 64      ; (C3b) an upload out of pieces before its last: it waits on its caller - off the
                                ; timer list until its answer's head came - and usend.upload_conn names its
                                ; connection for piece_take
UH2S_PIECE          equ 128     ; (C3b) an upload's first piece (usend.piece_first) is being framed: .h2_data and
                                ; .h2_data_left are its rest, and it goes back to its caller once that is 0
UH2S_BORROWED       equ 256     ; (C3e) .h2_body points into the connection's input (uh2_whole_ahead: a body in one
                                ; DATA frame of the same read): lent to head() as it lies, never freed
UH2S_READY_BIT      equ 10
UH2S_READY          equ 1 << UH2S_READY_BIT ; (C4h) open, and the plain read taken holds octets of this turn: answered as it ends (uh2_ready; counted in
                                ; uh2.ready)
UH2S_EARLY          equ 512     ; (C4e) it went in early data (0-RTT): a 425 (Too Early) is not its answer, it goes again
UH2S_WAY_BIT        equ 11
UH2S_WAY            equ 1 << UH2S_WAY_BIT   ; (C5) at its window's last end its request was on its way to the server still (uh2_goes_on)
; (C5) The buckets of a connection's table of open streams (uh2.table): a power of two. A client's ids go up by 2 over HTTP/2, and usend.h2_id by 4 over HTTP/3: no two of 256 open ones, or of 128, that
; came one after the other share a bucket, which is as many as servers allow for the most part.
UH2_BUCKETS         equ 256

; UH2_BUCKET register: a stream's id (usend.h2_id) becomes its bucket's index.
%macro UH2_BUCKET 1
    shr     %1, 1
    and     %1, UH2_BUCKETS - 1
%endmacro

; (C3a) The connection's block of an HTTP/2 upstream connection (upx.h2: one calloc, with HPACK's two tables, the
; request head's records and the decoder's strings behind the structure; freed with the connection's memory by
; ha_conn_free, so a routine that closed the connection may still read it until the batch ends).
struc uh2
    .conn:              resq 1  ; the connection
    .streams:           resq 1  ; the streams open (HEADERS sent, no answer yet), oldest first (usend.h2_next, .h2_prev; the youngest: .streams_tail)
    .queue:             resq 1  ; requests waiting for a stream - the dial, the server's MAX_CONCURRENT_STREAMS -,
    .queue_tail:        resq 1  ; oldest first
    .send_window:       resq 1  ; signed: the connection's window for our DATA
    .recv_window:       resq 1  ; DATA octets the server may still send on the connection
    .recv_unacked:      resq 1  ; DATA octets taken and not granted again (WINDOW_UPDATE on stream 0)
    .block:             resq 1  ; a field block gathered across HEADERS and CONTINUATION (malloc'd), or 0
    .block_length:      resq 1
    .block_capacity:    resq 1
    .space:             resq 1  ; the decoder's strings (UH2_SPACE octets), and the request's lower-cased names
    .rfields:           resq 1  ; the request head's records, parsed back (UH2_REQUEST_FIELDS)
    .encoder:           resq 1  ; HPACK's tables (httpasm_hpack_init), each the connection's own
    .decoder:           resq 1
    ; (step 3) The streams waiting on the server, in the order their response windows end (usend.h2_tnext/h2_tprev:
    ; the first ends first), and when anything last came on the connection - a stream's window that ends with nothing
    ; heard since it began finds the whole connection silent.
    .timed:             resq 1
    .timed_tail:        resq 1
    ; (C3b) The streams whose content waits for the server's 100 (Continue) (UH2S_EXPECT), in the order their
    ; expectation windows end (usend.h2_tnext/h2_tprev/h2_due, which such a stream does not use for the timer list):
    ; every window is the upstream's expect_ms, so the first ends first.
    .expecting:         resq 1
    .expecting_tail:    resq 1
    .heard_ms:          resq 1  ; worker.now_ms at the last octets read from the socket
    ; (C3c) The keep-alive PING (upstream.ping_delay_ms): when ours went (read while UH2F_PING: one awaits its ACK),
    ; the count its payload carries (the ACK names it back), and the keep-alive's end once its idle timer is set
    ; (uh2_timer: a timer that comes for a ping before it must not close the connection, nor move that end).
    .ping_sent_ms:      resq 1
    .ping_count:        resq 1
    .idle_due:          resq 1
    .sibling:           resq 1  ; (step 3) the member's next HTTP/2 connection on this worker (upool.h2's list:
                                ; more than one only with HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS), or 0
    .rival:             resq 1  ; (C4c) the other side of its race while both dial (race.asm: QUIC's and TCP's name each
                                ; other), or 0
    .due_next:          resq 1  ; (C3e) the next connection on worker.uh2_due (UH2F_DUE: on it), or 0
    .frame_end:         resq 1  ; (C3e) the input's offset past the frame being handled (uh2_frames): where the frames
                                ; after a head start, for uh2_whole_ahead's look
    .rtt_us:            resq 1  ; (M5's client, C4h) a far server's round trip (us), the least the kernel measured (uh2_far)
    .output:            resb httpasm_hpack_output_size  ; the decoder's output record
    .flags:             resd 1  ; UH2F_*
    .active:            resd 1  ; streams open
    .held:              resd 1  ; (step 2) of those, the ones whose readers wait on their callers (UH2S_CALLER): while
                                ; every open stream does and none is queued, the connection has no timer
    .queued:            resd 1  ; (step 3) requests on .queue: the shortest queue takes a request past every
                                ; connection's stream limit (HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS)
    .next_id:           resd 1  ; the next stream's id (odd: a client's, RFC 9113 5.1.1)
    .last_id:           resd 1  ; GOAWAY's last stream id (2^31 - 1 until one came)
    .max_streams:       resd 1  ; the server's SETTINGS_MAX_CONCURRENT_STREAMS (no limit unless it sets one; (C5) UH2_STREAMS_FIRST from the
                                ; connection's opening until its first SETTINGS)
    .peer_window:       resd 1  ; its SETTINGS_INITIAL_WINDOW_SIZE: a new stream's send window
    .peer_frame:        resd 1  ; its SETTINGS_MAX_FRAME_SIZE: our frames' largest payload
    .peer_list:         resd 1  ; its SETTINGS_MAX_HEADER_LIST_SIZE: no request's fields past it are sent (uh2_headers_out). (C5) Until its
                                ; first SETTINGS what the last connection's server said (upstream.field_limits); -1: no limit
    .block_stream:      resd 1  ; the stream whose field block is being gathered (0: none)
    .block_flags:       resd 1  ; that block's HEADERS flags (END_STREAM)
    ; (C4a) What the upstream's settings say for this connection, so uh2_timer need not ask its protocol: HTTP/2's are
    ; the upstream's own; HTTP/3's come from the QUIC idle timeout in force too (uh3_connected).
    .ping_ms:           resd 1  ; silent this long, it pings (0: never)
    .keep_ms:           resd 1  ; carrying nothing, it closes after this
    ; (C4c) A race's QUIC side whose TCP side failed: that failure (an error below 0, and ha_uh2_fail's kind), reported
    ; should QUIC's fail too; 0: it did not. And its TCP side's round trip, ms, as the SYN-ACK measured it.
    .rival_error:       resd 1
    .rival_kind:        resd 1
    .race_rtt:          resd 1
    .known_at:          resd 1  ; (C4c) HTTP/3 to a raced member: uknown.lock's count when it last looked what is known
    .window:            resd 1  ; (C4h) from a far server the widest receive window a stream of the connection came to, which a
                                ; narrower one takes over (uh2_credit); 0: no credit went yet, and nobody knows how far it is (uh2_far)
    .first_window:      resd 1  ; (C4h) the window a stream begins with where that is not our SETTINGS': UH2_FAR_WINDOW, once the
                                ; server is known to be far; 0: as they say
    .ready:             resd 1  ; (C4h) its streams marked UH2S_READY: only inside a turn, whose end answers them
    .goaway_error:      resd 1  ; (C5) once the server's GOAWAY came (HTTP/2's, which says why), the error its code makes: what the streams
                                ; hear that end with the connection; 0: none came
    .path:              resq 1  ; (C5) through a proxy's tunnel, where the kernel's round trip ends at the proxy: how long the server took to
                                ; acknowledge our SETTINGS (us); until it did, less than 0: when they went, its sign turned; 0: no tunnel
    .secret:            resq 1  ; (C5) requests' credentials (UST_SECRET) stand among the output's first octets, up to here, in HEADERS that wait or
                                ; that left: wiped as the output empties (uh2_flush), grows or goes (connection.asm); 0: none. (The output
                                ; is one buffer for as long as the connection lives: nothing else would ever write over them for sure)
    .left:              resq 1  ; (C5) the octets of output that left it since the connection opened: to the socket, or sealed into TLS's records. Over
                                ; HTTP/3 a count of the acknowledgments that came for contents behind their answers (uh3.lingering)
    .acks_from:         resq 1  ; (C5) where the first of the acknowledgments that .acks counts begins, in octets of output since then
    .acks:              resd 1  ; (C5) acknowledgments of the server's SETTINGS and PINGs written from there on (uh2_count_ack)
    .reads_id:          resd 1  ; (C5) with UH2F_READS_ON: the first stream whose HEADERS went behind the content that the server reads on. Its answer, or a later
                                ; one's, says that the content was read
    .left_due:          resq 1  ; (C5) while it dials: when it is given up, the request that began it having left (uh2_left); 0: that one waits yet
    .lingered:          resq 1  ; (C5) with no stream open: how much the server had of the output as its window began, and one more, where a content was on its way
                                ; behind its answer then (uh2_lingers; over HTTP/3 .left and one more); 0: none was. Once it closes in stages (UH2F_PARTED): what was
                                ; on its way at the last look that found it changed
    .content_end:       resq 1  ; (C5) where the furthest content ends whose request was answered, in octets of output since the connection opened
                                ; (uh2_lingers, uh2_parts); 0: there was none. Not HTTP/3's
    .ping_end:          resq 1  ; (C5) where our PING ends in the output, counted as .left is; and how much of that the server's kernel had at the
    .ping_way:          resq 1  ; last look (uh2_ping_waits): no less than .ping_end: its time counts as it stands. Both 0 over HTTP/3
    .streams_tail:      resq 1  ; (C5) the youngest open stream, behind which the next one goes; 0: none is open
    .table:             resq UH2_BUCKETS ; (C5) the open streams once more, by their ids (UH2_BUCKET), each bucket's through usend.h2_chain, the youngest
                                ; first: a frame finds the one it names among thousands without a walk over the others (uh2_find)
endstruc
; Sizes of both multiplexed protocols (C4a: here from uh2.asm)
UH2_LIST_SIZE       equ 65536       ; our SETTINGS_MAX_HEADER_LIST_SIZE: .NET's MaxResponseHeadersLength, 64 KiB
UH2_SPACE           equ 65536       ; the decoder's strings: a list within UH2_LIST_SIZE fits
UH2_FIELDS          equ HTTPASM_CLIENT_FIELDS       ; a section's records (conn.fields' room)
UH2_UNSERVED_AGAIN  equ 3           ; (C5) a request that its server did not process goes again this many times: .NET's MaxConnectionFailureRetries
UH2_AGAIN_MS        equ 40          ; (C5) ... at once the first time, this many ms after the server's word the second, four times as many the third (ha_uh2_again). QUIC sends a lost
                                    ; datagram again after a round trip and 25 ms, and twice as long later the next time (RFC 9002 6.2.1): 30 and 90 ms, where the server is near
UH2_ACKS_MOST       equ 1000        ; (C5) acknowledgments written behind one that cannot leave: .NET's bound for what waits, and nghttp2's
UH2_LEFT_MS         equ 5000        ; (C5) a dial goes on this long without the request that began it: .NET's PendingConnectionTimeoutOnRequestCompletion
UH2_LINGER_LEAST    equ 5000        ; (C5) ms that a connection with no stream open waits at the least for the next octets of a content to leave that goes
                                    ; on behind its answer (uh2_lingers), however short the keep-alive: over HTTP/3 what was lost is sent again after a
                                    ; few round trips, and later each time (RFC 9002 6.2)
UH2_PARTED_STOP     equ 1000        ; (C5) ms that a worker which stops gives a server that has all of a content, and our FIN behind it, to read it and to close: a slow
                                    ; one is at the last 128 KiB of its socket for some tenths of a second. Every other connection has its whole window for that
UH2_AT_ONCE         equ 65536       ; (C5) octets of a content that a server's kernel takes whether its program reads or not: a socket's first receive window. So
                                    ; long a content has to be before anybody asks whether it is on its way as its answer ends, for the question is a system call
UH2_PARTED_LOOK     equ 250         ; (C5) ms from one look after a connection that closes in stages to the next (ha_uh2_expire): nothing else says that
                                    ; the server's kernel has all of it
UH2_UNTOLD          equ 0x7FFFFFFF  ; (C5) uh2_on_the_way's answer where the kernel has none: more octets than a socket holds
UH2_FIRST_FLIGHT    equ 12000       ; (C5) octets that a connection sends before it has heard anything of them: ten segments (RFC 6928) of a link that carries 1,280 at a
                                    ; time. Whatever sent no more altogether has sent all of it, though the kernel does not say so (uh2_parts)
UH2_PING_AHEAD      equ 65536       ; (C5) octets: so few that wait before our PING need no time beside its answer's (uh2_ping_send)
UH2_REQUEST_FIELDS  equ HTTPASM_CLIENT_FIELDS - 4   ; a request head's fields parsed back: room for 4 pseudo-fields
; uh2.flags
UH2F_SETTINGS_SEEN  equ 1       ; the server's preface (its first SETTINGS) came
UH2F_GOAWAY         equ 2       ; GOAWAY came: no new stream; it closes once its streams end
UH2F_CLOSING        equ 4       ; no new stream (a stop, its lifetime, the ids run out, its close)
UH2F_BUSY           equ 8       ; inside its own turn: a request taken now waits on the queue for the turn's end
UH2F_RESPONSE_TIMER equ 16      ; its timer is a response window: (step 3) the earliest of its streams' and queued
                                ; requests' (uh2_timer)
UH2F_IDLE_TIMER     equ 32      ; its timer is the keep-alive (nothing on it)
                                ; (64: step 1's UH2F_PROGRESS, gone in step 3 - each stream's window is its own)
UH2F_ANSWERED       equ 128     ; it answered a stream: proven, so a failure of it may send idempotent requests again
UH2F_MORE           equ 256     ; content was held back by the output's mark (UH2_OUTPUT_HIGH), not a window: once the
                                ; socket took the output, the turn's end pumps again (uh2_settle)
UH2F_TLS_OUT        equ 1024    ; (step 4) over TLS: sealed records wait in the engine for the socket's room, so
                                ; the connection asks for OUT (ha_interest_mask) though its frames all left wbuf
UH2F_NO_TIMER       equ 512     ; (step 2) its timer is never: every open stream waits on its caller and none is
                                ; queued - as a paused HTTP/1.1 connection has none (it stays on the heap, where
                                ; up_cancel and ha_up_free find every open upstream connection)
UH2F_PING           equ 2048    ; (C3c) our keep-alive PING awaits its ACK (uh2.ping_sent_ms: since when): its end is
                                ; among the timer's moments whatever the policy, and nothing more is sent before it
UH2F_DUE            equ 4096    ; (C3e) on worker.uh2_due: a batch of posts queued requests on it, and the batch's end
                                ; settles it once (ha_uh2_settle_due)
UH2F_H3             equ 8192    ; (C4a) HTTP/3 over QUIC: the block is a struc uh3, which begins with this one. uh2.asm's
                                ; engine - queue, streams, windows, readers, retries - serves it as it is; the protocol's
                                ; own work tests this bit and goes to uh3.asm
UH2F_PING_IDLE      equ 16384   ; (C4a: from upstream.flags) its pings go on while no stream is open:
                                ; HTTPASM_UPSTREAM_PING_ALWAYS with a ping_delay_ms of the caller's
UH2F_REFUSED        equ 32768   ; (C4a) HTTP/3: the kernel reported an ICMP refusal while a datagram was sent - judged at the
                                ; turn's end while the handshake runs (nothing listens there), ignored after it but for UH2F_GONE
UH2F_RACE           equ 65536   ; (C4c) a raced member's, over QUIC or TCP. Its dial's timer, its opening and its failure are
                                ; race.asm's first, and its answers may say where the member's HTTP/3 is (altsvc.asm)
UH2F_LATE           equ 131072  ; (C4c) HTTP/3 shaking hands in the background: TCP serves, no request waits for it (its
                                ; .max_streams is 0 too), and it is the last on its member's list
UH2F_HOLD           equ 262144  ; (C4c) a TCP side: its TLS handshake waits for QUIC's answer once it connected (US_HELD);
                                ; cleared when it held once (one more round trip then, if the server was heard)
UH2F_RIVAL_DUE      equ 524288  ; (C4c) HTTP/3's handshake runs alone, and its timer is the moment TCP's side is dialled
UH2F_SPREADS        equ 1048576 ; (C4d) it opened, or another closed: requests that wait here and find its server's streams taken are
                                ; placed again, once (uh2_spread)
UH2F_EARLY          equ 2097152 ; (C4e) HTTP/3 shaking hands with a session that takes early data: the requests that may go in it do
                                ; (ha_uh3_early), streams already; until the handshake's end, or another takes them
UH2F_SECURE         equ 4194304 ; (C5) its member speaks TLS: its requests' :scheme is https. The member says it, not the connection's having a
                                ; layer, which may be a proxy's before an origin in the clear
UH2F_LOWER          equ 8388608 ; (C5) its GOAWAY's code was HTTP_1_1_REQUIRED: what the server did not take is not sent again, for the next
                                ; connection of HTTP/2 would hear the same: it ends -HTTPASM_ERROR_HTTP11_REQUIRED
UH2F_PARTED         equ 16777216 ; (C5) it closes in stages (uh2_parts): our FIN went behind the last content, what comes is discarded, and it
                                ; closes once its server has
UH2F_READS_ON       equ 134217728 ; (C5) a content was on its way yet as its answer ended (uh2_content_wanted): the server reads on behind its answer, and no
                                ; count of its kernel's says how far it is. So the connection closes in stages (uh2_parts), until a later request is answered
UH2F_CONTENT        equ 67108864 ; (C5) a stream may be open whose content is not all sent: uh2_pump goes through them once a turn. Without it there is none, however
                                ; many are open
UH2B_AWAY           equ 28
UH2F_AWAY           equ 1 << UH2B_AWAY ; (C5) it left its member's list, and with it the count of those that take requests (upool.taking), until it
                                ; closes or goes on otherwise (uh2_counts)
UH2F_GONE           equ 33554432 ; (C5) HTTP/3: the server is gone: its port refused what was sent, and again a probe later, and nothing was heard since
                                ; (uh3_refused). The rest of a content waits for it no longer (uh2_lingers); a request still does, for its own window

; -----------------------------------------------------------------------------
; (M5's client, C4a) HTTP/3 in the upstream client (uh3.asm; docs/DESIGN.md section 7, "C4a's design"): a connection to a
; member marked HTTPASM_UPSTREAM_MEMBER_H3, over QUIC on a UDP socket of its own. Its block (upx.h2) begins with the engine's
; part (struc uh2, UH2F_H3 set), so every hook of upstream.asm and every routine of uh2.asm that names no HTTP/2 frame
; takes it for what it is: a connection with streams.
; -----------------------------------------------------------------------------
UH3_HELD_MAX        equ 65536   ; a burst the socket had no room for, kept whole at most
UH3S_BLOCK          equ 1024    ; a stream's block from the connection's pool: struc uh3s, then its head frames' room
struc uh3
    .engine:            resb uh2_size   ; first: uh2.asm's part
    alignb 16
    .side:              resb h3c_size   ; HTTP/3's client side, shared with the blocking client: the QUIC connection, our
                                        ; control stream, the server's unidirectional ones (client_quic.asm)
    .timer:             resb (qconn.flags + 7) & ~7     ; its place in the worker's microsecond heap (uqw.heap): the first fields
                                        ; of a struc qconn, as far as timers.asm reads one (.deadline, .heap_index), .app
                                        ; holding the connection
    .path:              resb httpasm_quic_path_size     ; our socket's address and the server's
    .burst:             resb httpasm_quic_burst_size    ; what httpasm_quic_send wrote
    .blocks:            resq 1  ; struc uh3s blocks free for the next streams (uh3s.next)
    .lingering:         resq 1  ; streams whose request ended with octets of theirs not acknowledged yet (uh3s.next):
                                ; QUIC still reads them, so their blocks wait for the acknowledgment
    .held:              resq 1  ; a burst the socket had no room for (malloc'd, UH3_HELD_MAX at most), or 0: nothing more
                                ; is sealed until it left (UH2F_TLS_OUT asks for OUT)
    .held_from:         resd 1  ; its next octet
    .held_length:       resd 1  ; its octets
    .held_size:         resd 1  ; its datagrams' size (the last possibly shorter)
    .ecn_sent:          resd 1  ; the ECN codepoint the socket's IP_TOS / IPV6_TCLASS carries now (0: Not-ECT, the
                                ; kernel's default): set again only when a burst asks for another
    .error:             resd 1  ; the HTTP/3 or QPACK code a rule the server broke closes the connection with (uh3_failed;
                                ; HC_FAILED set)
    .grant:             resd 1  ; octets a streamed body's reader took that are told to QUIC at once (ha_uh3_grant): a
                                ; quarter of the stream's window at most
    .alt_used_length:   resd 1  ; (C4c) connected to an alternative service: the Alt-Used its requests carry (RFC 7838 5);
                                ; 0: none, the member's own address
    .alt_pad:           resd 1
    .alt_used:          resb HA_ALT_USED
    .session:           resq 1  ; (C4e) the session its hello offers (struc ukeep), which TLS reads until the handshake ended; 0: a
                                ; full handshake, or one that ended
    .promised:          resq 1  ; (C4e) the field section limit its early data went by, the session's: the server took that data, so its
                                ; SETTINGS must name one no lower (RFC 9114 7.2.4.2); -1: nothing to hold it to. Set at a dial that
                                ; may send early data, else as the handshake ends; nothing reads it between
    .giver:             resq 1  ; (C4e) its number among those that gave its member something to keep (ukept.givers); 0: it gave nothing
    .refused_ms:        resq 1  ; (C5) worker time: the first refusal of a datagram since the last one that was heard; 0: none (uh3_refused)
    .sent_ms:           resq 1  ; (C5) worker time: when the socket last took a datagram: whose refusal the next one told is (uh3_refused)
endstruc
; An HTTP/3 stream's state (usend.h3_stream), a block of the connection's: its response's reader, and the octets of its
; request QUIC reads until they are acknowledged - which may outlive the request (uh3.lingering).
struc uh3s
    .next:              resq 1  ; the pool's next, or the lingering list's
    .id:                resq 1  ; the QUIC stream
    .written:           resq 1  ; octets given to QUIC
    .acked:             resq 1  ; of them, acknowledged
    .received:          resq 1  ; the stream's octets QUIC delivered (frames' heads and sections among them)
    .told:              resq 1  ; of them, told consumed (flow control moves with these)
    .kept:              resq 1  ; content the stream still reads that its request gave up (malloc'd: a copied body, or
                                ; httpasm_quic_stream_detach's copy of a lent one's rest), or 0
    .section:           resq 1  ; a HEADERS frame's section cut between datagrams, gathered (malloc'd), or 0
    .section_length:    resq 1  ; that frame's length
    .gathered:          resq 1  ; its octets so far
    .flags:             resd 1  ; UH3S_*
    .data_head:         resd 1  ; (C4b) octets of the content's DATA frame head not given to QUIC yet, or 0: a content
                                ; held for the server's 100 (Continue) holds it too
    .data_at:           resq 1  ; (C4b) where they lie: behind the request's head, in .octets
    ; (C4b) An upload's pieces (usend.piece_first's list): the first of them are QUIC's - lent, read until acknowledged -,
    ; the rest not given to it yet.
    .piece_out:         resq 1  ; the last piece QUIC still reads, or 0: none is lent
    .piece_from:        resq 1  ; the stream's offset where the first piece not given back begins (its DATA head, chunked)
    .copies:            resq 1  ; blocks of small pieces' octets, copied and their pieces given back at once (struc uh3k),
                                ; in the stream's order, or 0
    .copies_last:       resq 1  ; the one the next small piece goes in, or 0
    .secret:            resq 1  ; (C5) its request's credentials are among the first of .octets, up to here: wiped as the block is given back
                                ; (uh3_give) - the pool keeps it for as long as the connection lives; 0: none
    .reader:            resb HTTPASM_H3_READER_SIZE     ; the response's frames
    .octets:                    ; HEADERS' head (written just before the section: 16 octets of room), the section, DATA's
endstruc
UH3S_SENT           equ 1       ; our side is over: its FIN acknowledged, or reset - no octet of it is QUIC's any more
UH3S_LARGE          equ 2       ; a block of its own (malloc'd past UH3S_BLOCK), not the pool's
UH3S_TRAILERS       equ 4       ; the trailers came: only the stream's end may follow
UH3S_SECTION        equ 8       ; a HEADERS frame's section is on its way
UH3S_COPIED         equ 16      ; QUIC reads its request's body from the record's own octets (usend.bytes)
UH3S_FRAMED         equ 32      ; (C4b) the next piece's DATA head went, its octets not yet (QUIC had no segment for them)
; (C4b) A block of an upload's small pieces, their DATA heads among them, as the stream carries them: pieces written one
; after another lie one after another, so QUIC holds them as one segment. A piece this small goes back to its caller at
; once - lent until its acknowledgment, a caller of few pieces would wait a round trip for each one it flushed.
struc uh3k
    .next:              resq 1  ; the block after it, or 0
    .end:               resq 1  ; the stream's offset after its last octet
    .used:              resd 1  ; its octets written
    .pad:               resd 1
    .octets:
endstruc
UH3_COPY_ROOM       equ 16384   ; a block's octets
UH3_COPY_PIECE      equ 8192    ; a piece up to this many octets is copied
UH3_COPY_MAX        equ 262144  ; octets a stream may have unacknowledged and still copy: past them its pieces are lent, so
                                ; the server's pace is the caller's
UH3_DATA_HEAD       equ 16      ; a DATA frame head's room (9 octets at most), and an upload piece's words for one:
PIECE_DATA_HEAD     equ PIECE_UPLOAD    ; its own (chunked), over its library words - free once it was taken (piece_take) -,
PIECE_DATA_SIZE     equ PIECE_UPLOAD + 15   ; and the head's octets in the last of them
; A worker's HTTP/3 upstream side (worker.uquic): the microsecond timers and the rooms its connections' datagrams share -
; one worker, one turn at a time, so one of each.
UQ_ROOM             equ 65536   ; a receive's room: a whole GRO batch; and a burst's (httpasm_quic_send)
UQ_EVENTS           equ 64      ; events one receive or expire reports at most
UQ_CMSG             equ 128     ; a received datagram's control messages: its ECN mark, the batch's segment size
struc uqw
    .heap:              resb qheap_size ; the connections by their next QUIC deadline (timers.asm's heap)
    .now:               resq 1  ; CLOCK_MONOTONIC in microseconds, as last read (uh3_clock)
    .decoder_size:      resq 1  ; what a connection's QPACK decoder and encoder take, without a dynamic table: room behind its block
    .encoder_size:      resq 1  ; (each connection has its own: a codec that refused its server's octets takes and gives no more)
    .gso_off:           resd 1  ; 1 once no UDP_SEGMENT send will pass (EIO: no checksum offload on the route; EINVAL: a kernel
                                ; without it, ha_udp_segments): one datagram a send from then on
    .conns:             resd 1  ; HTTP/3 connections open on the worker: the heap has room for each
    .h3event:           resb httpasm_h3_event_size
    .events:            resb UQ_EVENTS * httpasm_quic_event_size
    .cmsg:              resb UQ_CMSG
    alignb 64
    .in:                resb UQ_ROOM
    .out:               resb UQ_ROOM
endstruc
; (C4d) The flags with which a member may have several connections for streams on one worker
UP_MULTIPLE         equ HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS | HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS
UH2_STREAMS_FIRST   equ 100     ; (C5) the streams an HTTP/2 connection opens before its server said how many it takes: what RFC 9113 6.5.2 asks every
                                ; server to allow, and .NET's number. One that allows a hundred refuses the 101st, and a refused upload whose pieces
                                ; went back to their caller cannot go again
; ha_uh2_fail's kinds beyond up_fail's own - upstream.asm's UF_NONE (0), UF_DIAL (1) and UF_UNSENT (2), which it takes too
UH2_TIMEOUT         equ 3       ; the response window passed: its streams fail (-ETIMEDOUT), its queue goes elsewhere
UH2_ABORT           equ 4       ; the worker ends: every request on it fails with the error, none is sent again
UH2_REFUSED         equ 5       ; (step 4) its protocol cannot carry them: the TLS handshake failed, or ALPN chose
                                ; another protocol for a member that requires h2 - every request on it fails with
                                ; the error, none is sent again (the next connection would answer alike), and a
                                ; request waiting on the pool may take its room
; usend.stream's bits (C2). UST_QUEUED alone is set by other threads (httpasm_upstream_resume, _read and _drain,
; with lock bts); the worker clears it and owns every other bit - always with lock or / lock and, as a bts may come
; between its read and its write.
UST_PULL            equ 1       ; pulled reads; pushed chunks without it
UST_HEAD            equ 2       ; the head went with this record as its stream: the body streams, and its
                                ; failures go to .on_body
UST_PAUSED          equ 4       ; (pushed) on_body asked to pause: nothing is read until a resume
UST_QUEUED_BIT      equ 3       ; this record is on its worker's posts' stack as a resume or a read
UST_QUEUED          equ 1 << UST_QUEUED_BIT
UST_FINAL           equ 16      ; its final status went: no call follows; freed once it is not queued
UST_WHOLE           equ 32      ; (pulled) the answer is whole in the input: what is left is delivery
UST_FILL            equ 64      ; (pulled) the read taken is a fill read: answered once its buffer is full or the
                                ; body ended (HTTPASM_UPSTREAM_READ_FILL)
UST_DRAIN           equ 128     ; the caller gave the body up (httpasm_upstream_drain): what is decoded is dropped,
                                ; counted against .drain_left, and the window is the drain's own (up_read leaves it)
UST_UPLOAD          equ 256     ; (C2) an upload: the body comes in pieces after the post (httpasm_upstream_send)
UST_LAST            equ 512     ; its last piece was taken: a piece after it is the caller's mistake (-EINVAL)
UST_SENT            equ 1024    ; its last piece left (over TLS: sealed): the body is whole once the records are out
UST_CHUNKED         equ 2048    ; its length unknown: chunked, each piece with octets framed as a chunk
UST_UNWANTED        equ 4096    ; (C2: Expect) a final answer came before the server's 100 (Continue): the body
                                ; never goes, and a piece taken from then on goes back at once, -ECANCELED.
                                ; (C3b) Over HTTP/2 also every other end of an upload's stream while pieces were
                                ; still to go: a failure, a cancel, a reset, its answer's end (uh2_upload_stop)
UST_PIECED          equ 8192    ; (C3b) a piece of this upload went back to its caller: its body can no longer go
                                ; again whole, so a refused HTTP/2 stream (REFUSED_STREAM, past GOAWAY's last id)
                                ; ends -EAGAIN rather than going again: its caller may send it anew
UST_LOWER           equ 16384   ; (C4c) HTTP/3 could not serve it - H3_VERSION_FALLBACK, or a connection that ended
                                ; unanswered -: it goes over TCP, past a raced member's HTTP/3 connections (race.asm)
UST_STAYS           equ 32768   ; (C4d) a connection more was dialled for it beside full ones, and was not to be had: it waits
                                ; for a stream on those, and has none dialled for it again (ha_uh2_take)
UST_LATER           equ 65536   ; (C4e) not for early data: it has content, or a head past the limit its session remembers, or its
                                ; server answered 425 (Too Early)
UST_RELAYED         equ 131072  ; (C4e) it carries Early-Data (an intermediary's, whose client sent it in early data: RFC 8470 5.1): a 425
                                ; is its answer
UST_SECRET          equ 262144  ; (C5) a secret is in its head (.bytes, .head): a proxy's credentials (ha_tunnel_line), or the caller's
                                ; own (ha_request_secret). HA_FREE_OCTETS wipes it, and whoever writes that head anew for HTTP/2 or HTTP/3
                                ; wipes that (uh2.secret, uh3s.secret). Set before the record is known to another thread; gone with the wipe
UST_PIN             equ 524288  ; (C5) HTTPASM_REQUEST_PIN: a session challenge, or a server's last word, that answers it pins its connection (pinned.asm)
UST_PIN_SHIFT       equ 9       ; from the request's flag
UST_CLAIMED         equ 1048576 ; (C5) its post took a connection off its worker's count of those that idle (ha_idle_claim), and comes for it
UST_BROKE           equ 2097152 ; (C5) it went again because its connection broke under it, as its method allows: that server may have done what it
                                ; asks for, so whoever refuses it after that says too little for -EAGAIN (uh2_unserved)
    times -(HTTPASM_REQUEST_PIN << UST_PIN_SHIFT != UST_PIN) db 0   ; (an assembly-time check: emits nothing)
; HA_FREE_OCTETS record: (C5) a request's octets (usend.bytes) go, wiped before where a secret is among them - every free of theirs is this
; one, so that no way a request can end leaves one behind. The register given must be one a call keeps. .bytes stays as it was: whoever
; goes on with the record writes it. Clobbers the caller-saved registers.
%macro HA_FREE_OCTETS 1
    test    dword [%1 + usend.stream], UST_SECRET
    jz      %%plain
    mov     rdi, %1
    call    ha_up_unsecret
%%plain:
    mov     rdi, [%1 + usend.bytes]
    call    free wrt ..plt
%endmacro
; (C2) An upload's piece (httpasm_upstream_piece) on the worker's posts' stack and the upload's list: its library
; words. (C3b: here rather than in upstream.asm, so uh2.asm reads the same layout.)
PIECE_NEXT          equ httpasm_upstream_piece.library          ; the stack's link, then the upload's list's
PIECE_UPLOAD        equ httpasm_upstream_piece.library + 8      ; the upload's record (httpasm_upstream_send)
PIECE_MARK          equ httpasm_upstream_piece.library + 16     ; HA_POST_PIECE, where a post's record holds its done()
HA_POST_PIECE       equ 1                                       ; no done() is at 1: a record whose done() this is, is
                                                                ; a piece
HA_POST_TUNNEL      equ 2                                       ; (C5) nor at 2: on_tunnel's answer (struc uanswer)
HA_POST_UNPIN       equ 3                                       ; (C5) nor at 3: an unpin (struc unpin)
    times -(uanswer.next != usend.next) db 0                    ; (assembly-time checks: they emit nothing)
    times -(uanswer.mark != usend.done) db 0
    times -(unpin.next != usend.next) db 0
    times -(unpin.mark != usend.done) db 0
HA_READ_DRAIN       equ 0x80000000  ; .read_flags' mark of a drain's post - never a read's flag: httpasm_upstream_read
                                ; refuses every flag but HTTPASM_UPSTREAM_READ_FILL
; What follows a C_UPSTREAM conn in its block (UPX: its offset).
struc upx
    .pool:              resq 1
    .send:              resq 1  ; the request in flight, or 0 while idle
    .next_idle:         resq 1  ; the pool's idle list (both ways: a timer may close any of them)
    .prev_idle:         resq 1
    .written:           resq 1  ; octets of send.bytes written; 0: provably never left
    .scan_from:         resq 1  ; the head's (or the trailers') parser resume point
    .head_length:       resq 1  ; the final response head's length, once parsed
    .body_end:          resq 1  ; chunked: the decoded body's end; Content-Length: the message's
    .consumed:          resq 1  ; the whole message's octets, once complete (more: stray octets)
    .base:              resq 1  ; rbuf when the head was parsed: a moved input re-parses it
    .heap_index:        resq 1  ; the conn's slot in worker.uheap, -1 when it has no timer
    .kept_ms:           resq 1  ; worker.now_ms when an answer last needed more than a
                                ; quarter of the input: input_shrink keeps it HA_UP_KEEP_MS after
    .tls:               resq 1  ; (M5's client, C1) a TLS member's connection: its block (struc
                                ; tlsc: the engine's connection, its memory, tin), from the dial's
                                ; end to the close (up_close wipes and frees it); 0 in the clear
    .born_ms:           resq 1  ; (C1) worker.now_ms at its dial: its lifetime's start
                                ; (httpasm_upstream_options.lifetime_ms)
    .member:            resd 1  ; the member it is connected to
    .reused:            resd 1  ; 1: taken idle for this request (a failure before any octet
                                ; written is then the upstream's close, and retried)
    .mapped:            resd 1  ; 1: conn.rbuf is a mapping of its own (mmap), grown by mremap and
                                ; freed by munmap (ha_conn_free), not a heap block (input_grow)
    .continued:         resd 1  ; (C2: Expect) a 100 (Continue) was dropped while the body was held (US_EXPECT):
                                ; up_read releases the body (up_parse sets it; US_EXPECT's start clears it)
    .response:          resb httpasm_client_response_size
    ; (M5's client, C2) A streamed body's octets in the input start here: those before it were delivered (a pulled
    ; read takes less than the input holds; the rest is moved down only when the input needs room).
    .stream_from:       resq 1
    ; (M5's client, C3a) An H2C member's connection: its HTTP/2 block (struc uh2), from the dial on (ha_uh2_take) to
    ; the connection's memory's end (ha_conn_free); 0 for every HTTP/1.1 connection. Such a connection never has a
    ; request in .send: its requests are its streams, on the block's lists.
    .h2:                resq 1
    ; (C4c) A raced member's: the Alt-Svc values it heard last (their hash) and when, so that the same ones again, as on every
    ; answer of an origin with HTTP/3, are read once a second (altsvc.asm).
    .alt_hash:          resq 1
    .alt_ms:            resq 1
    .tunnel:            resq 1  ; (C5) its way through a proxy, while the dial is on it (struc utunnel: tunnel.asm); 0: open, or none to go
    .pinned:            resq 1  ; (C5) the number under which the answer in hand pinned it, or the one it waits with (US_PINNED); 0: not pinned
    .interim:           resq 1  ; (C5) the octets of the interim (1xx) heads before the answer in hand so far (up_parse's bound)
    .reads:             resd 1  ; (C5) the reads of its socket that this turn's reader has left, and one more (UP_TURN); 0 outside a reader: nobody counts.
                                ; Over TLS, while it idles, what all that time has left (utls_idle)
    .dry:               resd 1  ; (C5) 1: the last of them brought less than it had room for, so the socket was empty then (UP_DRY)
    .idle_seconds:      resd 1  ; (C5) how long its server keeps it idle, by the last of its answers whose Keep-Alive told; 0: none has
    alignb 8
endstruc
; (C5) The reads of its socket that one turn of an upstream connection makes at the most. A server may send faster than its octets are
; read, and for as long as it likes, what costs it next to nothing and the caller hears nothing of: frames without content, session
; tickets, chunks of one octet with much around it. Read until the socket is empty, such a one kept the worker for itself: every other
; request of that worker waited, and so did a cancel of its own, for that is a post to the worker. So its reader stops here as if the
; socket were empty, and what is left there is reported again at the next wait (both backends' readiness is level-triggered). HTTP/3
; counts its reads itself (uh3.asm's UH3_READS). A read brings 64 KiB at the most in the clear and 19 KiB over TLS, so a transfer pays
; one wait more for each 300 KiB, if it ever comes to that many reads in a row. (A TLS connection that idles has as many for all that
; time: utls_idle.)
HA_UP_READS         equ 16
; UP_TURN: a reader of the connection's octets begins (%1 = a register that holds the conn): its reads are counted from here on. It sets
; upx.reads back to 0 when it ends, but for utls_idle, which counts on at its next look: a reader begins anew whatever that left.
%macro UP_TURN 1
    mov     qword [%1 + UPX + upx.reads], HA_UP_READS + 1   ; (and upx.dry: 0)
%endmacro
; UP_DRY: in a reader's turn (%1 = a register that holds the conn), before it reads its socket: to %2 where the last read emptied it. Asked once
; more there and then the socket has nothing, as a rule, and that is a system call for each answer that comes in pieces; what does come meanwhile
; the next wait tells. A content that ends with the connection is asked for all the same: its end is there already more often than not, and
; would be another turn's.
%macro UP_DRY 2
    cmp     dword [%1 + UPX + upx.dry], 0
    je      %%ask
    cmp     dword [%1 + conn.state], US_UNTIL_CLOSE
    jne     %2
%%ask:
%endmacro
; An answer whose input passes this moves once into a mapping of its own, which then grows with
; mremap: the kernel moves page tables, not octets, so a 64 MiB answer is never copied as it grows
; (the owner's note on answers past 8 MiB). glibc's realloc does so only above its dynamic mmap
; threshold, which rises as large blocks are freed, so it cannot be counted on.
HA_UP_MAP_THRESHOLD equ 1024 * 1024
; A connection going idle keeps an input of at most this many octets - a mapping too - for its next
; answer while the input is in use (HA_UP_KEEP_MS): an answer no larger than the last then needs no
; growth, no copy and no fresh page (the owner's note of 2026-12-14: "dynamic buffer that increases
; up to 16MB ... and over time shrinks"; M5's C1 buffer study measured it: with the handler's pooled
; body, the workers engine's 1 MiB answers went from 0.44-0.48 of SocketsHttpHandler's cost to
; 0.96-1.09). A larger input always goes back, and an idle connection's goes with it at the
; keep-alive's end.
HA_UP_KEEP_INPUT    equ 16 * 1024 * 1024
; ("and over time shrinks") An input is kept only while in use: some answer within the last this many
; milliseconds needed more than a quarter of it (upx.kept_ms). Otherwise the connection, going idle,
; gives it back for HA_BUFFER_INITIAL octets - a heap input too, which until 2026-12-14 stayed at its
; largest for the connection's life. Measured beside keeping it until the cap: no cost a run of
; 1 MiB answers or one large answer in eight could tell from a build measured against itself.
HA_UP_KEEP_MS       equ 1000
UPX                 equ (conn_size + 15) & ~15      ; the extension's offset in the block
; conn.state for C_UPSTREAM connections
US_CONNECTING       equ 1       ; the connect is in progress: waiting for OUT (SO_ERROR then)
US_SENDING          equ 2       ; the request's octets are leaving: OUT
US_HEAD             equ 3       ; waiting for the response head (1xx skipped): IN
US_LENGTH           equ 4       ; a Content-Length body: IN
US_CHUNKED          equ 5       ; a chunked body, decoded in place: IN
US_TRAILERS         equ 6       ; the chunked body's trailer section: IN
US_UNTIL_CLOSE      equ 7       ; a body delimited by the close: IN until the end of the stream
US_IDLE             equ 8       ; kept alive between requests: IN (a close or stray octets end it)
US_HANDSHAKE        equ 9       ; (M5's client, C1) a TLS member's handshake waits for the server's
                                ; records: IN
US_HS_SEND          equ 10      ; the handshake's flight is leaving (the socket was full): OUT
US_EXPECT           equ 11      ; (C2: Expect: 100-continue) the head left, the body held for the server's word:
                                ; IN - a 100 (Continue) or the window's end (upstream.expect_ms) releases the
                                ; body, a final answer first refuses it. Above the handshake's states: every
                                ; range compare on the states (ha_up_event, ha_up_expire) tests it first
US_H2               equ 12      ; (M5's client, C3a) an H2C member's connection once its dial ended: HTTP/2's
                                ; frames both ways (uh2.asm) - IN and RDHUP always, OUT while output waits. Above
                                ; the handshake's states, as US_EXPECT is: every range compare tests it first
US_HELD             equ 13      ; (C4c) a race's TCP side, connected: its TLS handshake waits a moment for QUIC's answer
                                ; (race.asm) - IN: the server's close. One of the handshake's states to every range
                                ; compare, as its number says: above US_HANDSHAKE
US_PINNED           equ 14      ; (C5) idle, but for one request alone, which names it: IN, as US_IDLE (pinned.asm). Above the
                                ; handshake's states too, so that an answer's event compares no more than before: the range
                                ; compares look for it where they look for a handshake
; DIAL_ERROR r32: (C5) a failed dial's error as its requests hear it: an errno gets HTTPASM_ERROR_CONNECT, by which it is told apart from
; the same errno of a connection that was open; a TLS failure's code, a proxy's, and one that has the bit already, say by themselves
; what they are. In: a negative error. Clobbers the flags.
%macro DIAL_ERROR 1
    cmp     %1, -4096
    jle     %%told
    sub     %1, HTTPASM_ERROR_CONNECT
%%told:
%endmacro
; CODE_ERROR r64, whose: (C5) an HTTP/2 or HTTP/3 error code becomes the error that tells it: -(whose + the code), whose one of
; HTTPASM_ERROR_STREAM_RESET, _CONNECTION_ENDED and _PROTOCOL. A code past what has room there (QUIC's have 62 bits) is told as
; HTTPASM_ERROR_CODE_OTHER. In: the code, zero-extended. Out: the error in the same register, as its 32-bit half reads it. Clobbers the flags.
%macro CODE_ERROR 2
    cmp     %1, HTTPASM_ERROR_CODE_OTHER
    jbe     %%fits
    mov     %1, HTTPASM_ERROR_CODE_OTHER
%%fits:
    add     %1, %2
    neg     %1
%endmacro
; Defaults of httpasm_upstream_options (DESIGN.md, phase G: Caddy's settings for the homelab's
; applications, which fastrun's activators depend on)
HA_UP_CONNECT_MS    equ 3000
HA_UP_RESPONSE_MS   equ 30000
HA_UP_KEEPALIVE_MS  equ 5000    ; fastrun stops an idle app only once its connections close
HA_UP_FAIL_MS       equ 30000
HA_UP_TRY_MS        equ 5000
HA_UP_MAX_CONNS     equ 64
HA_UP_EXPECT_MS     equ 1000    ; (C2) .NET's SocketsHttpHandler.Expect100ContinueTimeout
HA_UP_PING_TIMEOUT_MS equ 20000 ; (C3c) .NET's SocketsHttpHandler.KeepAlivePingTimeout
HA_UP_QUIC_REST_MS  equ 600000  ; (C4c) .NET's: an authority whose HTTP/3 failed is not tried for 10 minutes
HA_UP_MAX_RESPONSE  equ 64 * 1024 * 1024    ; the owner: past 8 MiB, grow rather than fail
HA_UP_HEAP_INITIAL  equ 64      ; timer slots to start with; the heap doubles as it needs
HA_UP_PINNED_MS     equ 120000  ; (C5) a pinned connection waits this long at most, whatever response_ms: .NET's handler gives none
; (M5's client, C0) worker.up_posted's value while no thread of the worker takes its posts: never a
; record's address (malloc's are 16-aligned), and above 0 (an open, empty stack), so "anything to
; take" is one unsigned compare (above HA_POSTS_CLOSED).
HA_POSTS_CLOSED     equ 1
extern ha_up_event          ; (rdi = conn, esi = events): an upstream connection's readiness
extern ha_up_mask           ; (rdi = conn) -> esi: the events its state waits for; keeps the rest
extern ha_up_deadline       ; (rdi = worker) -> rax: the earliest upstream timer (-1: none)
extern ha_up_expire         ; (rdi = worker): runs every upstream timer that is due
extern ha_up_stop           ; (rdi = worker): a stop begins: idle upstream connections close
extern ha_up_free           ; (rdi = worker): the worker ends: every upstream connection and pool goes
extern ha_up_posted         ; (rbx = worker): (M5's client) takes the requests posted to it and starts each
extern ha_up_cancel_posts   ; (rdi = worker): (M5's client) closes its posts' stack; what it held hears -ECANCELED
extern ha_completion_apply  ; (rdi = completion): an answer applied on the worker; the caller drives its connection
extern ha_up_retain         ; (rdi = upstream): one more owner (a proxy table routes to it; G2)
; (and httpasm_upstream_destroy releases an owner: the creator's, or a proxy table's)
; (M5's client, C3a) upstream.asm's routines that HTTP/2's connections (uh2.asm) share - each keeps its contract there
extern ha_up_open           ; (rdi = pool, esi = member, rdx = usend or 0) -> eax 0 with rcx = the conn, or -errno, edx
                            ; fault
extern ha_up_close          ; (rdi = conn): closes it after upstream.asm's books (the timer heap, the counts)
extern ha_up_dispatch       ; (rdi = pool, rsi = usend): places a request (member, connection, or the wait)
extern ha_up_deliver        ; (rdi = usend, rsi = answer or 0, edx = error) -> rax: a client conn to drive, or 0
extern ha_up_fail_request   ; (rdi = usend, esi = error): done() hears the failure (a stream's, an upload's too)
extern ha_up_drive_client   ; (rdi = conn or 0): drives a client connection whose answer done() applied
extern ha_up_pool_kick      ; (rdi = pool): the requests waiting on the pool are placed again
extern ha_up_pool_tick      ; (rdi = pool): (C5) the same as its moment came, but for those whose own is still to come
extern ha_up_pool_wait      ; (rdi = pool, rsi = usend, rdx = monotonic ms): (C5) a request waits there, until then at the latest; clobbers rax, rcx
extern ha_up_member_rest    ; (rdi = pool, esi = member, rdx = the conn whose dial failed, or 0): the member rests fail_ms -
                            ; or, raced and served over HTTP/3, its TCP side alone
extern ha_up_rest           ; (rdi = pool, esi = member): (C4c) it rests, whatever it is; clobbers rax, rcx, rdx
extern ha_up_heap_set       ; (rdi = conn, rsi = monotonic ms): its one timer
extern ha_up_stream_release ; (rdi = usend): (C3a step 2) a streamed body's final record freed unless queued
extern ha_up_tls_start      ; (rdi = conn, its dial done): (C4c) utls_start - its TLS handshake begins; may fail it
extern ha_up_tls_free       ; (rdi = conn, upx.tls set): (C5) utls_free - close_notify as far as the socket takes it, then the layer and its keys go
extern ha_up_tls_flush      ; (rdi = conn): (C3a step 4) utls_flush - a TLS connection's sealed records to the socket
extern ha_up_seal_end       ; (rdi = conn, upx.tls set): (C5) utls_seal_end - its layers' buffers for whole records given back, but for one that waits
; (C5) and seal.asm's, for whoever sends as a client: a layer's (struc tlsc) records, whole ones where there is much to say
extern ha_seal              ; (rdi = layer, rsi = octets, rdx = count, rcx = all there are) -> rax those taken, 0 (what is sealed goes first), -1
extern ha_sealed            ; (rdi = layer, rsi = where) -> rax the octets that go next (0: none), their address there: httpasm_tls13_output for both
extern ha_sealed_sent       ; (rdi = layer, rsi = count): they are gone: httpasm_tls13_output_done for both
extern ha_sealed_waits      ; (rdi = layer) -> rcx the octets that wait for the socket in it and in those below it; keeps every other register but rdi
extern ha_seal_end          ; (rdi = layer): its buffer given back, where nothing waits in it
extern ha_up_tls_recv       ; (rdi = conn, rsi = where, rdx = room): (C3a step 4) utls_recv - plaintext into the input
extern ha_up_piece_answer   ; (rdi = usend, rsi = piece, edx = status): (C3b) piece_answer - a lent piece back to its
                            ; caller (on_sent), the record freed when final with no piece out
; (M5's client, C5) and tunnel.asm's dials
extern ha_up_fail           ; (rdi = conn, esi = error, edx = UF_*): up_fail
extern ha_up_linked         ; (rdi = conn): the way to its origin is open: what follows a connect without a proxy
extern ha_up_input_grow     ; (rdi = conn) -> eax 0, -EMSGSIZE or -ENOMEM: input_grow
extern ha_up_quiet          ; (rdi = conn, C_READ_PAUSED): stream_quiet - it waits for nothing, a hang-up told once
extern ha_up_tls_layer      ; (rdi = conn, rsi = configuration, rdx = options) -> eax 0, -ENOMEM, -EINVAL: a TLS layer on top, its hello due
extern ha_up_tls_shake      ; (rdi = conn) -> eax 0 the top layer's handshake ended, 1 it waits, 2 it failed: esi = error, edx = UF_*
extern ha_up_wipe           ; (rdi = octets, never NULL, rsi = count): zeroed; rdi kept; clobbers rax, rcx
extern ha_request_secret    ; (rdi = httpasm_request) -> eax UST_SECRET when it brings credentials of its caller's, or 0
; and pinned.asm's connections
extern ha_up_assign         ; (rdi = conn, off every list, found open, rsi = usend): up_assign - it carries the request
extern ha_up_idle           ; (rdi = conn, its last answer done with): up_idle - idle: on its list, its timer the keep-alive
extern ha_up_tls_idle       ; (rdi = conn) -> eax 0 or -1: utls_idle - whether an idle TLS connection is still good
extern ha_up_unsecret       ; (rdi = usend, UST_SECRET): its head wiped, the mark gone; clobbers rax, rcx, rdx, rsi, rdi
; tunnel.asm's entries: an upstream's proxy, and a dial's way through it
extern ha_tunnel_create     ; (rdi = upstream, rsi = httpasm_upstream_proxy *) -> eax 0, -EINVAL, -EOPNOTSUPP, -ENOMEM
extern ha_tunnel_free       ; (rdi = upstream): its proxy wiped and freed
extern ha_tunnel_line       ; (rdi = struc uproxy, rsi = httpasm_request) -> rax the Proxy-Authorization line's octets to add, edx UST_SECRET or 0
extern ha_tunnel_line_put   ; (rdi = a head's end, rsi = struc uproxy) -> rdi its end with that line in it; clobbers rax, rcx, rsi
extern ha_tunnel_start      ; (rdi = conn, connected to its proxy): the way begins
extern ha_tunnel_event      ; (rdi = conn, upx.tunnel set): readiness on it
extern ha_tunnel_over       ; (rdi = conn): the dial's window ended in an upstream with a proxy
extern ha_tunnel_drop       ; (rdi = conn): its way's block wiped and freed
extern ha_tunnel_answered   ; (rdi = worker, rsi = struc uanswer): on_tunnel's answer came
extern ha_tunnel_answer_free    ; (rdi = struc uanswer): wiped and freed
; pools.asm's entries (C5): a worker's pools
extern ha_orphans           ; (uint64_t) upstreams that lost their last owner while a worker held them, or were retired: count it up behind that
extern ha_pools_open        ; (rdi = worker): it begins, without a pool; clobbers rax
extern ha_pool_find         ; (rdi = worker, rsi = upstream) -> rax its pool, made if there is none, or 0: no memory
extern ha_pool_due          ; (rdi = pool): it is looked at when the turn ends; clobbers rax, rcx
extern ha_pool_drop         ; (rdi = pool, empty): it goes, with its reference to the upstream
extern ha_pools_turn        ; (rdi = worker): the turn's end: what waits is tried again, what no owner holds closes, what is empty goes
extern ha_upstream_free     ; upstream.asm: (rdi = upstream) nothing holds it any more
; pinned.asm's entries (C5): a connection that a request can keep
extern ha_pin_worker        ; (rdi = server, rsi = a number) -> rax the worker it names, or 0: none can have had it; clobbers rcx, rdx
extern ha_pin_answer        ; (rdi = conn, a final head whole, its request UST_PIN) -> eax 0, 1 it pins, 2 it would, its content first
extern ha_pin_wait          ; (rdi = conn, upx.pinned set, its answer done with): US_PINNED, for the request that names it
extern ha_pin_take          ; (rdi = pool, rsi = usend, .pin set): over that connection, or done() hears why not
extern ha_pin_released      ; (rdi = worker, rsi = struc unpin): an unpin came
extern ha_pin_unlink        ; (rdi = conn, US_PINNED): off its pool's list; clobbers rax, rcx, rdx
extern ha_pin_close         ; (rdi = pool): every connection that waits there closes
; idle.asm's entries (C5): where a connection idles, told to those who post
extern ha_idle_claim        ; (rbx = server, rbp = upstream, r12 = a post's record, eax = its turn) -> eax its worker, or the turn; clobbers the caller-saved registers
extern ha_idle_posted       ; (rdi = pool, rsi = usend; both kept): a posted request came to it; clobbers the other caller-saved registers
extern ha_idle_soon         ; (rdi = pool): one more connection of it is about to idle; clobbers rax, rcx, rdx, rsi
extern ha_idle_tell         ; (rdi = pool): its connections changed, or its requests; clobbers rax, rcx, rdx, rsi
; uh2.asm's entries (HTTP/2 to an H2C member)
extern ha_uh2_take          ; (rdi = pool, esi = member, rdx = usend) -> eax 0, or -errno with edx as ha_up_open's
extern ha_uh2_connected     ; (rdi = conn): its dial ended well: the preface, the queued streams
extern ha_uh2_limit_at      ; (rbx = conn, r12 = block) -> rax: (C5) where upstream.field_limits has its member's, in its protocol; a leaf
extern ha_uh2_event         ; (rdi = conn, esi = events): US_H2's readiness
extern ha_uh2_expire        ; (rdi = conn): its timer came (off the heap already)
extern ha_uh2_fail          ; (rdi = conn, esi = error, edx = kind UF_*): up_fail's work for it
extern ha_uh2_closing       ; (rdi = conn): up_close's part: out of its slot, the gathered block freed
extern ha_uh2_stop          ; (rdi = conn): the worker stops (or its upstream lost its owners)
extern ha_uh2_cancel        ; (rdi = conn, rsi = context) -> eax 1: it carried the posted request, now cancelled
extern ha_uh2_give_up       ; (rdi = conn, dialling): (C5) uh2.left_due came: the dial ends, who waits on it begins another
extern ha_uh2_cancel_detached ; (rdi = worker, rsi = context): (C4h) the same for a stream whose end came first: on no connection
extern ha_uh2_control       ; (rdi = usend): (C3a step 2) stream_control's resume or read of an HTTP/2 stream
extern ha_uh2_drain         ; (rdi = usend): (C3a step 2) stream_control's drain of an HTTP/2 stream
extern ha_uh2_end_detached  ; (rdi = worker): (C3a step 2) the worker ends: its detached streams end -ECANCELED
extern ha_uh2_tls_open      ; (rdi = conn): (C3a step 4) its TLS handshake chose h2: open as HTTP/2, read what came
extern ha_uh2_adopt         ; (rdi = conn) -> eax 0 or -ENOMEM: (C3a step 4) an HTTP/1.1-dialled one chose h2
extern ha_uh2_downgrade     ; (rdi = conn) -> eax 0 (upx.send set) or 1 (none left): (C3a step 4) HTTP/1.1 chosen
extern ha_uh2_piece         ; (rdi = conn, rsi = usend): (C3b) piece_take's - a piece came for an HTTP/2 upload
                            ; starved for one: its content pumped, the turn settled
extern ha_uh2_settle_due    ; (rdi = worker): (C3e) a batch of posts ended: the connections it filled settle once
; (M5's client, C4c) race.asm's entries - a raced member's requests and dials -, and what uh2.asm hands it
extern ha_race_route        ; (rdi = pool, esi = member, rdx = usend) -> eax 1: a stream (ha_uh2_take), 0: HTTP/1.1's way,
                            ; 2: it waits, for TCP alone would do and rests
extern ha_race_rest         ; ha_up_member_rest's contract, for an upstream with raced members
extern ha_race_lower        ; ha_uh2_take's contract, for a request marked UST_LOWER: TCP's connections alone
extern ha_race_dial         ; ha_uh2_take's contract, with no connection to wait on: the race, or the side that leads
extern ha_race_hold         ; (rdi = conn, connected): its TLS handshake waits a moment for QUIC's answer (US_HELD)
extern ha_race_tls          ; (rdi = conn, US_HELD): it waits no longer
extern ha_race_window       ; (rdi = conn): a QUIC side's timer is its handshake's window
extern ha_race_timer        ; (rdi = conn, dialling, off the heap) -> eax 1: the race's timer, 0: the dial's window ended
extern ha_race_opened       ; (rdi = conn): its handshake ended well: the winner's work (nothing without UH2F_RACE)
extern ha_race_failed       ; (ha_uh2_fail's registers) -> eax 1: its requests are the other side's, 0: ha_uh2_fail's
extern ha_race_lowered      ; (rbx = conn, r12 = block): HTTP/3 cannot serve this member: it rests
extern ha_race_spread       ; (rdi = conn): (C4d) its server speaks HTTP/1.1: the upstream's posts go to every worker
extern ha_race_gather       ; (rdi = conn): (C4d) it speaks in streams: they go to one again, where that was asked for
extern ha_uh2_dial          ; (rdi = pool, esi = member) -> as ha_up_open: a TCP connection with its block, on no list
extern ha_uh2_link          ; (rdi = conn): onto its member's list, last (but before one UH2F_LATE)
extern ha_uh2_leave         ; (rdi = conn): off it
extern ha_uh2_counts        ; (C5) (rdi = conn): one of those that take requests again, by upool.taking
extern ha_uh2_enqueue       ; (rdi = block, rsi = usend): it waits there, its window from now; clobbers rax, rcx
extern ha_uh2_attach        ; (rdi = pool, rsi = conn, rdx = usend) -> eax 0: it waits there, started when it can be
; (M5's client, C4c) altsvc.asm's entries: what is known of a raced member's HTTP/3, under its lock
extern ha_known_lock        ; (rdi = struc uknown): its lock taken; clobbers rax, rcx, r11 alone
extern ha_alt_target        ; (rdi = upstream, esi = member, rdx = now, locked) -> rcx = its endpoint, rax = the struc uknown
extern ha_alt_dial          ; (rdi = pool, esi = member, rdx = block): the endpoint, Alt-Used and count of a dial now
extern ha_alt_look          ; (rdi = conn) -> eax 0: it goes on, 1: the origin said "clear", 2: HTTP/3 is elsewhere now
extern ha_alt_opened        ; (rdi = conn): HTTP/3 works there, and how long it took
extern ha_alt_failed        ; (rdi = pool, esi = member, rdx = conn or 0): it failed there: HTTP/3 rests
extern ha_alt_misdirected   ; (rdi = conn): a 421 came over it: the alternative forgotten, HTTP/3 rests, it retires
extern ha_alt_heard         ; (rdi = conn, rsi = httpasm_response_head): a final answer's Alt-Svc, if any
extern ha_alt_frame         ; (rbx = conn, r12 = block, rdi = payload, esi = octets, edx = stream): an ALTSVC frame
; (M5's client, C4e) sessions.asm's entries: what QUIC connections were given for later ones, under a lock of its own
extern ha_kept_take         ; (rdi = pool, esi = member, rdx = endpoint, r10d = ukept.sessions or .tokens) -> rax the newest, or 0
extern ha_kept_keep         ; (rdi = conn, rsi = octets, rdx = their count, ecx = the kind): a copy is kept
extern ha_kept_limit        ; (rdi = conn): its server's SETTINGS came: the sessions it gave before them go by them
extern ha_kept_forget       ; (rdi = conn): its member's sessions go
extern ha_kept_free         ; (rdi = upstream): everything goes
extern ha_kept_drop         ; (rdi = struc ukeep or 0): wiped and freed
extern ha_uh3_early         ; (rdi = conn): what waits for its handshake and may go in its early data goes (UH2F_EARLY)
extern ha_uh2_early         ; (rdi = conn, dialling): the same, now or at the end of a batch of posts
extern ha_uh2_unstart       ; (rbx = conn, r12 = block): what went in it waits on the queue again
extern ha_uh2_start         ; (rbx, r12, rdi = usend, off the queue) -> eax 0: a stream, or -errno
extern ha_uh2_place         ; (rdi = pool, rsi = usend, off every list): placed anew, no attempt counted
extern ha_ieq               ; proxy.asm's ieq: (rsi, rdi, ecx = octets) -> eax 1: equal but for case; clobbers rcx, rdx
extern ha_monotonic_ms      ; server.asm's monotonic_ms -> rax: worker.now_ms's clock; clobbers the caller-saved registers
extern ha_up_look           ; upstream.asm: (rdi = worker, under SCHED_BATCH, rsi = its wait's ms or -1) -> rax the wait, timed where one is due
extern ha_up_awake          ; (rdi = worker, worker.sched_from set): the timed wait is over, and says how it is scheduled from here on
extern ha_up_clock          ; () -> rax CLOCK_MONOTONIC's microseconds; clobbers the caller-saved registers
extern ha_udp_room          ; udp.asm: (edi = a UDP socket) its receive buffer made what QUIC needs; clobbers rax, rcx, rdx, rsi, rdi, r8, r10, r11
extern ha_udp_segments      ; udp.asm: (edi = a UDP socket) -> eax = 1 when the kernel knows UDP_SEGMENT, else 0; clobbers rcx, rdx, rsi, r8, r10, r11
; (M5's client, C4a) uh3.asm's entries - from upstream.asm, connection.asm and server.asm -, and what uh2.asm hands it
extern ha_uh3_expire        ; (rdi = worker, with worker.uquic): the QUIC timers that are due run
extern ha_uh3_timeout       ; (rdi = worker, with worker.uquic) -> rax us to the earliest QUIC timer, 0 due, -1 none
extern ha_uh3_worker_free   ; (rdi = worker): its HTTP/3 side goes, its connections closed before
extern ha_uh3_free          ; (rdi = an HTTP/3 connection's block): its streams' blocks freed, then the block
extern ha_uh3_dial          ; (rdi = pool, esi = member) -> eax 0 with rcx = the conn and its block, or -errno, edx fault
extern ha_uh3_event         ; (rdi = conn, esi = events): an HTTP/3 connection's readiness, its handshake's included
extern ha_uh3_headers       ; uh2_headers_out's contract: a request's field list as its stream's HEADERS
extern ha_uh3_content       ; uh2_send_data's contract: its content to QUIC
extern ha_uh3_flush         ; uh2_flush's contract: what QUIC may send now, to the socket; its next deadline
extern ha_uh3_control       ; uh2_control's contract: a stream's reset (H2_RST_STREAM) or credit (H2_WINDOW_UPDATE)
extern ha_uh3_room          ; (rbx = conn, r12 = block): uh2.max_streams from what QUIC lets us open now
extern ha_uh3_ping          ; uh2_ping_send's contract: a PING
extern ha_uh3_grant         ; uh2_stream_grant's contract: the octets a reader took, told consumed
extern ha_uh3_own           ; (rbx, r12, rdi = usend) -> eax 0 or -ENOMEM: its content no buffer of the caller's any more
extern ha_uh3_leave         ; (rdi = usend with .h3_stream): its stream's block back to the pool, or lingering
extern ha_uh3_closing       ; (rdi = conn): CONNECTION_CLOSE as far as the socket takes it, off the heap, secrets wiped
; uh2.asm's routines uh3.asm takes its streams to (each keeps its contract there: rbx = conn, r12 = its block)
extern ha_uh2_settle        ; -> eax 0 open, 1 closed: the turn's end
extern ha_uh2_find          ; (edi = usend.h2_id) -> rax the open stream's record, or 0
extern ha_uh2_unlink        ; (rdi = usend): off the open list
extern ha_uh2_touch         ; (rdi = usend): its response window from now, when it waits on the server
extern ha_uh2_keep          ; -> rax the section just decoded in a block of its own, or 0
extern ha_uh2_body_append   ; (rdi = usend, rsi = octets, ecx = count) -> eax 0 or -ENOMEM
extern ha_uh2_answer        ; (rdi = usend) -> eax 0: its answer is whole
extern ha_uh2_stream_head   ; (rdi = usend) -> eax 0: a streamed answer's head to its caller
extern ha_uh2_deliver       ; (rdi = usend, rsi = data, edx = octets, ecx = nonzero at the end) -> eax 0
extern ha_uh2_stream_error  ; (rdi = usend, esi = code (H2_*), edx = error) -> eax 0
extern ha_uh2_end           ; (rdi = usend off the lists, esi = error): its reader hears the failure
extern ha_uh2_retry         ; (rdi = pool, rsi = usend off the lists, edx = error): it goes again
extern ha_uh2_unserved      ; (C5) (rdi = pool, rsi = usend off the lists, r12 = block): its server did not process it: again, a few times, then -EAGAIN
extern ha_uh2_again         ; (C5) (rsi = usend) -> rax: monotonic ms, from when on it may go again after such a word; clobbers rcx; a leaf
extern ha_uh2_continue      ; (rdi = usend holding its content): the content goes
extern ha_uh2_refuse        ; (rdi = usend holding its content): it never goes
extern ha_uh2_upload_stop   ; (rdi = usend, esi = status): an upload's pieces back
extern ha_uh2_goaway        ; (eax = the last stream's .h2_id the server took): no new stream; the ones past it go again
extern ha_uh2_open          ; the queue's windows from now, the keep-alive's silence too: a dial ended
extern ha_uh2_settings      ; the upstream's keep-alive and ping into a new connection's block
; upstream.asm's, for uh3.asm's dial
extern ha_up_heap_reserve   ; (rdi = worker) -> eax 0 or -ENOMEM: room for one more millisecond timer

; ---- the C library ----
extern malloc
extern calloc
extern realloc
extern free
extern posix_memalign
extern pthread_create
extern pthread_join
extern pthread_attr_init
extern pthread_attr_setstacksize
extern pthread_attr_destroy
extern clock_gettime

%endif
