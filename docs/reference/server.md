# The server

The server (Linux): one worker thread per core, each with its own listening socket (SO\_REUSEPORT), io\_uring ring (or epoll, where io\_uring is refused or not wanted), and connections. Handlers run on the worker that read the request.

**In this section:** [`httpasm_server`](#httpasm_server) · [`httpasm_exchange`](#httpasm_exchange) · [`httpasm_handler`](#httpasm_handler) · [`httpasm_tls_select_fn`](#httpasm_tls_select_fn) · [`httpasm_tls_question`](#httpasm_tls_question) · [`httpasm_tls_judge_fn`](#httpasm_tls_judge_fn) · [`httpasm_connection_end_fn`](#httpasm_connection_end_fn) · [`httpasm_connection_refused_fn`](#httpasm_connection_refused_fn) · [`httpasm_h2_limits`](#httpasm_h2_limits) · [`httpasm_server_times`](#httpasm_server_times) · [`httpasm_server_options`](#httpasm_server_options) · [`httpasm_tls_answer`](#httpasm_tls_answer) · [`httpasm_ring_take`](#httpasm_ring_take) · [`httpasm_server_workers`](#httpasm_server_workers) · [`httpasm_server_connections_refused`](#httpasm_server_connections_refused) · [`httpasm_server_create`](#httpasm_server_create) · [`httpasm_server_start`](#httpasm_server_start) · [`httpasm_server_port`](#httpasm_server_port) · [`httpasm_server_io`](#httpasm_server_io) · [`httpasm_server_listening`](#httpasm_server_listening) · [`httpasm_xdp_stats`](#httpasm_xdp_stats) · [`httpasm_server_xdp_stats`](#httpasm_server_xdp_stats) · [`httpasm_server_stop`](#httpasm_server_stop) · [`httpasm_server_destroy`](#httpasm_server_destroy) · [`httpasm_exchange_request`](#httpasm_exchange_request) · [`httpasm_exchange_body`](#httpasm_exchange_body) · [`httpasm_exchange_trailers`](#httpasm_exchange_trailers) · [`httpasm_exchange_defer`](#httpasm_exchange_defer) · [`httpasm_exchange_respond`](#httpasm_exchange_respond) · [`httpasm_exchange_respond_borrowed`](#httpasm_exchange_respond_borrowed) · [`httpasm_exchange_refuse`](#httpasm_exchange_refuse) · [`httpasm_exchange_push`](#httpasm_exchange_push) · [`httpasm_exchange_tls`](#httpasm_exchange_tls) · [`httpasm_exchange_connection_state`](#httpasm_exchange_connection_state) · [`httpasm_exchange_peer`](#httpasm_exchange_peer) · [`httpasm_exchange_local`](#httpasm_exchange_local)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_server"></a>
<a id="httpasm_exchange"></a>

### `httpasm_server`, `httpasm_exchange`

```c
typedef struct httpasm_server httpasm_server;       /* opaque */
typedef struct httpasm_exchange httpasm_exchange;   /* one request and its response; opaque */
```

<a id="httpasm_handler"></a>

### `httpasm_handler`

```c
/* Called on a worker thread for each complete request (head, body, trailers). The handler
 * answers with httpasm_exchange_respond before returning, or calls httpasm_exchange_defer and
 * answers later from any thread. It must not block the worker for long: every connection of
 * that worker waits meanwhile, and so may answers that are given already. For a worker on epoll reads from
 * several connections, calls their handlers one after the other, and only then sends. How many it takes at a
 * time follows from how long handlers took lately: where they take their time, each connection's answers are
 * sent before the next one's handler runs.
 * A handler that returns without either answers 500, which ends an
 * HTTP/1.1 connection, and over HTTP/2 and HTTP/3 its stream alone (over hq-interop, which has no
 * statuses, the stream is reset with 500).
 * A worker's stack is the C library's default - glibc's is 8 MiB unless ulimit -s says less -, and 1.5 MiB
 * where that is less, as with musl, whose own is 128 KiB. */
typedef void (*httpasm_handler)(void *context, httpasm_exchange *exchange);
```

<a id="httpasm_tls_select_fn"></a>

### `httpasm_tls_select_fn`

```c
/* (Phase G) Chooses the TLS configuration a new connection's handshake starts under, by its
 * client's address: peer as httpasm_exchange_peer reports it later, valid during the call only.
 * Return a configuration httpasm_tls13_server_config_init filled, or NULL for the options' tls.
 * Called once per accepted connection, IPv4 or IPv6 (2026-12-18: IPv4 clients alone before, an
 * IPv6 one served by the options' tls unasked), on its worker, before any octet of it is read, so it must be quick (that worker's other connections wait)
 * and thread-safe (every worker calls it). The chosen configuration serves the connection as
 * the options' tls would: its memory sizes the connection's (no fit with the options' tls is
 * needed), and its own SNI callback may still switch, under that callback's rules. What it is
 * for: asking only some networks for a client certificate - a configuration with
 * HTTPASM_TLS_CLIENT_AUTH_REQUEST for the VPN's address, none for the LAN (httpasm_proxy_tls_select
 * decides it from a proxy's access rules).
 * Footgun: every configuration returned must outlive the connections that started under it (the
 * engine reads it live); a program that swaps configurations keeps each replaced one until those
 * connections closed - simplest, until the server stopped. */
typedef const httpasm_tls13_server_config *(*httpasm_tls_select_fn)(void *context,
                                                                    const httpasm_address *peer);
```

<a id="httpasm_tls_question"></a>

### `httpasm_tls_question`

```c
/* What a server asks its program about a client's certificate (httpasm_tls_judge_fn), from the question
 * until httpasm_tls_answer; opaque. */
typedef struct httpasm_tls_question httpasm_tls_question;
```

<a id="httpasm_tls_judge_fn"></a>

### `httpasm_tls_judge_fn`

```c
/* The options' tls_judge: asked once about each client that showed a certificate, before anything else
 * that it says is acted on. The engine has checked by then that the client holds the certificate's key,
 * and with a trust store in the configuration that the store vouches for the chain. What is left is the
 * program's: without a trust store all of it - issuers, dates, revocation -, and with one who may come in.
 * Over TLS 1.2 the question comes inside the handshake, which fails where the client is refused; over TLS
 * 1.3 the client has finished its side by then, and learns of a refusal as it reads. Over QUIC, which is
 * TLS 1.3, the refusal is the connection's end: a CONNECTION_CLOSE with CRYPTO_ERROR, 0x100 and the alert
 * (RFC 9001 4.8).
 *   tls: the connection: its certificates (httpasm_tls13_peer_certificates), the name that it asked for
 *   (httpasm_tls13_server_name), and what else httpasm_exchange_tls tells. config: the configuration that
 *   serves it, which its SNI callback may have chosen. Both may be read until the question is answered.
 * Returns 0: the client may go on. 1 to 255: it is refused, and this is the alert that it gets
 * (HTTPASM_TLS_ALERT_UNKNOWN_CA, _BAD_CERTIFICATE, _CERTIFICATE_EXPIRED, _CERTIFICATE_REVOKED, ...); a
 * larger number refuses it with internal_error. HTTPASM_TLS_LATER: httpasm_tls_answer says it, once, from
 * any thread. Until then nothing is read from the client, and the worker serves the others. (HTTP/3's
 * requests are read, and those that are whole wait.)
 * Called on the connection's worker, by every worker at once: ask a revocation list, a name server or a
 * database on a thread of your own. The client's wait counts against its handshake's time
 * (times.handshake_ms; over QUIC the connection's own idle timeout), whoever takes it: behind that its
 * connection is closed, as it is by a stop of the server, and the answer has to come all the same. (A stop
 * waits for it as for a deferred exchange's.)
 * Nobody is asked about a client that showed no certificate - HTTPASM_TLS_CLIENT_AUTH_REQUIRE refuses it
 * by itself, with _REQUEST its requests come, and httpasm_tls13_peer_certificates answers 0 or -1 -, nor
 * about one that comes back with a session ticket, which shows none: httpasm_tls13_resumed says so, with the
 * hash of the certificate behind it. So a client that was judged gets tickets only by an answer with
 * HTTPASM_TLS_TICKETS; one that is let in by a returned 0 shows its certificate the next time too, and is
 * judged again. Footgun: servers that share ticket keys take each other's word for it. So do the two sides
 * of a server that has TLS over TCP and QUIC, where their configurations share theirs: a client that got a
 * ticket over the one is let in with it over the other.
 * hq-interop has no place for a client that waits for the program's word: its connection closes. */
typedef int (*httpasm_tls_judge_fn)(void *context, httpasm_tls_question *question,
                                    const httpasm_tls13_connection *tls,
                                    const httpasm_tls13_server_config *config);
#define HTTPASM_TLS_LATER           (-1)
```

<a id="httpasm_connection_end_fn"></a>

### `httpasm_connection_end_fn`

```c
/* The options' connection_end: a connection is gone that the program kept a state with
 * (httpasm_tls_answer, httpasm_exchange_connection_state), and nobody names it any more: the state is the
 * program's alone. Once for each, whatever ended the connection, on its worker - or on the thread that
 * destroys the server, for one whose last answer came behind the stop. */
typedef void (*httpasm_connection_end_fn)(void *context, void *state);
```

<a id="httpasm_connection_refused_fn"></a>

### `httpasm_connection_refused_fn`

```c
/* The options' connection_refused: a client was sent away because every place is taken, its transport's of max_connections, or over
 * QUIC the worker's own (quic_connections). Called on the worker that it came to, once for each, before its connection closes.
 *   context: connection_refused_context. peer: the client's address, for the length of the call. flags: HTTPASM_REFUSED_QUIC, or 0:
 *     it came over TCP.
 * Footguns: nobody else of that worker is served meanwhile, and whoever wants this to be called as often as a worker can has but to
 * connect: leave to another thread what takes time. A line in a log for each is a client's to fill. And over QUIC
 * nobody has proven that address: a first packet names whichever it likes. Who only wants to know how many they are leaves this
 * out and asks httpasm_server_connections_refused now and then. */
typedef void (*httpasm_connection_refused_fn)(void *context, const httpasm_address *peer, uint32_t flags);
#define HTTPASM_REFUSED_QUIC        1
```

<a id="httpasm_h2_limits"></a>

### `httpasm_h2_limits`

```c
/* What one HTTP/2 connection of a server may take (32 octets; 2027-01-01): what the server tells its clients in its
 * SETTINGS, and holds them to. A zero field takes its default. The heads' limits are HTTP/1.1's (httpasm_h1_limits). */
typedef struct httpasm_h2_limits {
    uint32_t max_streams;       /* requests that a client may have open on a connection at once (SETTINGS_MAX_CONCURRENT_STREAMS);
                                   default 100, 2^31 - 1 at the most. One beyond gets REFUSED_STREAM, and the client may send it
                                   again. Each open request holds 2 KiB at the least, more for a large head, and what came of
                                   its content: the most that one connection can make the server hold grows with this */
    uint32_t stream_window;     /* octets of content that a client may send on one stream before the server has given some back
                                   (SETTINGS_INITIAL_WINDOW_SIZE); default 262144, 2^31 - 1 at the most. It gives back what came
                                   once that is half of it. An upload runs no faster than one window a round trip */
    uint32_t connection_window; /* the same for all streams of a connection together; default 16 MiB, 65535 at the least (every
                                   connection begins with that, and a window can only be raised), 2^31 - 1 at the most */
    uint32_t max_frame;         /* octets in one frame, its header not counted (SETTINGS_MAX_FRAME_SIZE): 16384, the default, to
                                   16777215. Footgun: a frame is read whole before anything is done with it, so a connection's
                                   input grows to what stands here */
    uint32_t table;             /* octets that HPACK keeps of the heads before (RFC 7541 4.1), for each direction: of the client's
                                   (SETTINGS_HEADER_TABLE_SIZE), and of the server's, where that is 4096 at the most and never
                                   more than the client allows. Default 4096, 16 MiB at the most (HTTPASM_HPACK_MAX_LIMIT). Footgun:
                                   a connection that is not idle has a block of two and a quarter times as many octets for the
                                   client's, of which the pages become memory that a client writes to; an idle one has what is in it.
                                   HTTPASM_H2_NO_TABLE: none in either direction. A client has HTTP/2's 4096 until it has seen the
                                   SETTINGS, whatever is said here (RFC 9113 4.3.1) */
    uint32_t flags;             /* HTTPASM_H2_*, or 0. Any other: -EINVAL */
    uint32_t ping_delay_ms;     /* a client that has said nothing for so long, no frame of any kind, is sent a PING: one that is
                                   gone without a word - its machine lost power, its network changed - is found out while a request
                                   of its is under way, where nobody would wait for it otherwise. 0: none is sent */
    uint32_t ping_timeout_ms;   /* then it has so long for a frame, the PING's ACK or any other, or the connection ends (GOAWAY with
                                   INTERNAL_ERROR); default 20000. HTTPASM_NO_LIMIT: it is asked, and nothing comes of it. Only
                                   with a ping_delay_ms, or -EINVAL */
} httpasm_h2_limits;
```

```c
#define HTTPASM_H2_NO_TABLE     0xFFFFFFFFu /* httpasm_h2_limits.table: HPACK keeps nothing from one head to the next */
#define HTTPASM_H2_PLAIN_FIELDS 1       /* httpasm_h2_limits.flags: an answer's fields are written out each time and none goes into the
                                           table, so that nobody who sees the answers' lengths can tell from them whether two had
                                           the same field (CRIME's kind of guess). Answers are longer for it */
#define HTTPASM_H2_PING_IS_ACTIVITY 2   /* httpasm_h2_limits.flags: a PING begins the time anew that an idle connection has
                                           (times.keep_alive_ms), as on ASP.NET Core's Kestrel. Footgun: a client then keeps an idle
                                           connection for as long as it likes, for 17 octets a time; and so does the ACK to one of
                                           the server's own: with a ping_delay_ms below keep_alive_ms no idle connection whose client
                                           is there ever closes */
```

<a id="httpasm_server_times"></a>

### `httpasm_server_times`

```c
/* How long a server's clients are waited for, by what for (32 octets; 2027-01-01). A zero field takes its default, which
 * goes by idle_timeout_ms; HTTPASM_NO_LIMIT waits for as long as it takes. "Timeouts", below, says what comes of each, and how exactly. */
typedef struct httpasm_server_times {
    uint32_t handshake_ms;      /* TLS's handshake, and QUIC's with it, from a connection's beginning on, all of it: default idle_timeout_ms */
    uint32_t keep_alive_ms;     /* the next request's first octet, from a connection's beginning or its last answer on; HTTP/2 and HTTP/3: for
                                   as long as no request is open. Default idle_timeout_ms */
    uint32_t head_ms;           /* the rest of a head, from its first octet on; HTTP/2: of a field block that takes more than one
                                   frame; HTTP/3: the type of a unidirectional stream as well. Default idle_timeout_ms */
    uint32_t body_rate;         /* octets a second that a request's content has to bring, all of it taken together since it began.
                                   Default: min_data_rate, in each window of idle_timeout_ms */
    uint32_t body_grace_ms;     /* with a body_rate: for so long nobody judges a content that has just begun. 0 without one (and
                                   with HTTPASM_NO_LIMIT): a rate without a grace, or a grace without a rate, is -EINVAL */
    uint32_t answer_rate;       /* octets a second at which a client has to take an answer that waits for it. Default: min_data_rate,
                                   in each window of idle_timeout_ms */
    uint32_t answer_grace_ms;   /* with an answer_rate: the least time that it has for the next piece of one, however small that is.
                                   As body_grace_ms, 0 without a rate and not with one */
    uint32_t reserved;          /* 0, or -EINVAL */
} httpasm_server_times;
```

```c
#define HTTPASM_NO_LIMIT        0xFFFFFFFFu /* httpasm_server_times, httpasm_h2_limits.ping_timeout_ms: for as long as it takes. Footgun: a client
                                           that does nothing then holds its connection for good, and all that the server keeps for it */
```

<a id="httpasm_server_options"></a>

### `httpasm_server_options`

```c
/* The server's settings (272 octets: 120 through M4's xdp_ifindex and its padding, phase G's two
 * pointers, four of 2026-12-31 after, the limits' four of 2027-01-01, HTTP/2's own, the clients' times, and how many clients there may be). A zero field takes its default. (M4 step 6a: the IPv4-only bind_address became
 * address4 beside address6 and scope_id - which families listen is HTTPASM_SERVER_IPV4's rule,
 * below; 6b: quic and its two limits; 11b: xdp_ifindex; phase G's tls_select and its context since the merge of
 * 2026-12-12, tls_judge and connection_end with theirs, h2, times, and max_connections with what belongs to it last.) */
typedef struct httpasm_server_options {
    httpasm_handler handler;    /* one of handler and ring_slots, exactly */
    void *context;              /* passed to the handler */
    uint64_t max_body;          /* request bodies past this get 413; default 1 MiB */
    uint32_t workers;           /* worker threads; default: the CPUs this process may run on. Each has a name of its own, which top -H, ps -L, perf
                                   and debuggers show: "HttpAsm srv 0", "HttpAsm srv 1", and "HttpAsm cli 0" under HTTPASM_SERVER_NO_LISTEN */
    uint32_t idle_timeout_ms;   /* how long a client is waited for where times says nothing; default
                                   60000 (see Timeouts, below) */
    uint32_t address4;          /* (6a) the IPv4 address to listen on, network byte order (0:
                                   0.0.0.0); whether IPv4 listens: HTTPASM_SERVER_IPV4 */
    uint16_t port;              /* 0: any free port (httpasm_server_port tells which); every
                                   family listens on the same port - and (6b) QUIC's UDP side on
                                   it too, or alone (HTTPASM_SERVER_HTTP3_ONLY). With 0, a start
                                   whose port the kernel chose for one
                                   socket turns out taken for another (the UDP side held by
                                   another program, or IPv6's beside IPv4's) closes everything and
                                   tries another, up to 8 times; a restart tries the last start's
                                   port first. A port given here is never changed: such a start
                                   fails with -EADDRINUSE. (M4 step 9d) "Held" includes another
                                   server's SO_REUSEPORT sockets, of this process or one of the
                                   same user: a server still in its stop's grace keeps its UDP
                                   side until the stop ends, and a server started on that port
                                   meanwhile fails rather than share it (the kernel would hand a
                                   share of its new clients to the stopping one). Footgun: that
                                   look is at the UDP side, which only a server with QUIC has.
                                   Two servers of one user over TCP alone both start on a port,
                                   and the kernel spreads its new connections over the two: a
                                   program started twice by mistake hears of nothing */
    uint16_t flags;             /* HTTPASM_SERVER_* */
    httpasm_h1_limits limits;   /* the heads' limits; and by their flags, for every version, whether a target may hold
                                   what no URI may (HTTPASM_H1_RAW_TARGETS). Any other flag there: -EINVAL */
    uint32_t min_data_rate;     /* octets a second a transfer must keep in each window of
                                   idle_timeout_ms, where times has no rate for it; default 240
                                   (ASP.NET Core Kestrel's; see Timeouts, below) */
    uint32_t scope_id;          /* (6a) address6's interface index, which a link-local address
                                   (fe80::/10) needs; 0 otherwise */
    /* HTTPS (M2 step 5): every connection speaks TLS 1.3 under this configuration, initialized
     * by httpasm_tls13_server_config_init (its memory set), outliving the server and left as
     * init made it while the server runs; NULL: cleartext, as before (HTTP/1.1, and HTTP/2 with
     * prior knowledge). Its alpn decides the protocol: "h2" chosen - HTTP/2, the connection
     * opening with HTTP/2's preface (RFC 9113 3.4: anything else closes it); "http/1.1" chosen,
     * or no ALPN - HTTP/1.1 (no HTTP/2 over TLS without ALPN: RFC 9113 3.3). Offer
     * "\x02h2\x08http/1.1" to serve both. A configuration whose alpn has other protocols and not
     * "http/1.1" serves no HTTP/1.1 (since 2026-12-31): the connection of a client without ALPN
     * closes behind its handshake, and one that offers "http/1.1" alone gets
     * no_application_protocol. A connection borrows the configuration's memory from its
     * worker for the handshake, and buffers for its records while there are any: idle, it holds
     * about 5 KiB (with a client's certificate, or over TLS 1.2, the configuration's memory
     * besides, until it closes). The configuration's callbacks (random, time, SNI,
     * tickets, key log) run on every worker thread at once: they must be thread-safe
     * (httpasm_tls_random and httpasm_tls_time are). 0-RTT is the configuration's choice
     * (max_early_data); the requests that came in it carry HTTPASM_REQUEST_EARLY_DATA.
     * A handshake has a time of its own (times.handshake_ms). A TLS failure closes the connection after its alert. */
    const httpasm_tls13_server_config *tls;
    /* Ring delivery, instead of a handler (the ASP.NET Core server's SinglethreadDecoupled,
     * measured in its P0): a power of two from 16 to 65536. Every
     * request is deferred by its worker and, at the end of the worker's turn (at once when 64 have
     * gathered), published into the worker's ring of this many slots, for one thread per worker
     * to take with httpasm_ring_take; the worker never calls the caller, so nothing the caller
     * does (a GC, a blocked thread) holds up accepting, handshakes, parsing or refusals. A request
     * that finds its worker's ring full is refused at once (httpasm_exchange_refuse: HTTP/1.1 with
     * refusal_status and refusal_retry_after, HTTP/2 with REFUSED_STREAM), never reaching the
     * caller.
     * One connection's requests may be with the caller at the same time, over HTTP/1.1 as over HTTP/2: of
     * those that a client sent without waiting for the answers, up to 32 that follow one another, came whole,
     * have a safe method (GET, HEAD, OPTIONS, TRACE) and no content are published together, as RFC 9112
     * 9.3.2 allows. Answer them in any order: the answers leave in the requests' order, and one that comes
     * early is kept until its turn. Any other request waits for the answers to those before it. Where the
     * server finds no memory for an answer the connection ends in its place, and what the caller answers to
     * the requests behind it goes nowhere. */
    uint32_t ring_slots;
    uint16_t refusal_status;    /* a full ring's HTTP/1.1 answer: 0 = 503 (RFC 9110 15.6.4), or
                                   400-599 (429: RFC 6585 4) */
    uint16_t refusal_retry_after; /* its Retry-After field, in seconds; 0: none */
    uint8_t address6[16];       /* (6a) the IPv6 address to listen on, network byte order (all
                                   zero: ::); whether IPv6 listens: HTTPASM_SERVER_IPV6 */
    /* (M4 step 6b) QUIC on UDP beside TCP: the same port and families, a UDP socket per worker and
     * family (HTTP over QUIC, below). A server configuration (HTTPASM_QUIC_CF_SERVER) whose TLS
     * configuration has HTTPASM_TLS_QUIC and the protocols the server speaks over QUIC in its ALPN
     * ("hq-interop", and (M4 step 7c) "h3": HTTP/3 - for which params must let the client open its
     * three unidirectional streams with 1,024 octets each, initial_max_streams_uni 3 or more and
     * initial_max_stream_data_uni 1,024 or more, both present: RFC 9114 6.2; create refuses less,
     * -EINVAL - and whose 0-RTT the server then binds to its HTTP/3 settings: each worker's copy
     * carries them as its context, so a ticket issued under other settings - another max_head,
     * across a restart under the same ticket keys - resumes without its early data, RFC 9114
     * 7.2.4.2), its context left 0 (the server's to set: create refuses one), its random source,
     * reset key and - for Retry -
     * token key set, and cid_length 0 or 8 (the steering program reads 8-octet IDs); kept by pointer
     * and left as it is while the server runs, its steer, steer_shift and worker left 0: each start
     * copies it per worker and steers each copy's IDs to that worker. params.max_idle_timeout may stay 0,
     * none: a client that vanished is found by its times (Timeouts, below), in the middle of its handshake
     * too. Footgun: with one, QUIC ends a connection over which nothing goes for so long, and the request
     * with it that the program is still working on. NULL: TCP alone - and then
     * QUIC's options (HTTPASM_SERVER_QUIC_RETRY, quic_connections, quic_retry_above) must be 0:
     * create refuses them (-EINVAL), as it refuses a flag it does not know. */
    const httpasm_quic_config *quic;
    uint32_t quic_connections;  /* (6b) QUIC connections a worker holds at once at most (0: 1024):
                                   each takes about 9 KiB and two thirds of quic->memory, of which
                                   an idle one has written a quarter. The other third is the
                                   worker's, lent to a connection for its handshake (for as long as
                                   it lives where its client gave a certificate). A client past it is
                                   refused (CONNECTION_REFUSED), and what else comes of its hello
                                   within half a second with it, room or not */
    uint32_t quic_retry_above;  /* (6b) handshakes in progress on a worker past which a new
                                   connection whose first Initial carries no token that holds is
                                   asked to prove its address with a Retry first (RFC 9000 8.1.2: a flood
                                   of spoofed Initials then costs the server no state). 0, nothing
                                   said: where quic has a token_key, once they hold half of the
                                   places that established connections leave of quic_connections -
                                   invented addresses never get the last places so, and on an
                                   ordinary day no client pays the round trip -, and never where it
                                   has none. HTTPASM_QUIC_RETRY_NEVER: never. Any other number needs
                                   quic->token_key. HTTPASM_SERVER_QUIC_RETRY asks every client,
                                   whatever stands here; and where the server has max_connections, 0 and
                                   every number ask as well once as many handshakes are in progress, all
                                   workers' together, as places are left of those */
    /* (M4 step 11b) AF_XDP: the interface index whose NIC's own rings carry QUIC's datagrams, past the kernel's
     * IP and UDP layers (0: none - the kernel's UDP sockets alone). Needs quic set; the server's own addresses -
     * every family it listens on with its address (address4, address6) set, never 0.0.0.0 or ::, which create
     * refuses (-EINVAL): the datapath takes the frames to those addresses alone, as sockets bound to them are
     * given them, and leaves the rest - a forwarding host's datagrams for others - to the kernel; root
     * (CAP_NET_ADMIN, CAP_BPF and CAP_NET_RAW), an Ethernet interface, and a driver with native XDP and AF_XDP
     * zero-copy - mlx5, ice,
     * i40e and their like: a start on any other fails with -EOPNOTSUPP (copy mode measured 5.5 times the kernel
     * UDP's CPU an octet on sends) unless HTTPASM_SERVER_XDP_COPY allows it (tests). Each start attaches an XDP
     * program to the interface - its frames for the server's UDP port, IPv4 without options and not a fragment,
     * IPv6 with UDP next, go to the AF_XDP socket of the queue they came on, and everything else to the kernel as
     * before - and gives each worker a socket on the queue of its index, up to the NIC's queues. A connection is
     * the worker's whose queue its first Initial came on (the NIC's hash keeps a flow on one queue, so its
     * datagrams need no hand-over between workers): a worker past the NIC's queues takes none of the
     * interface's, and a NIC's queues past the workers' stay the kernel's - give the NIC as many queues as the
     * server has workers (ethtool -L DEV combined N). The UDP sockets stay too: the program leaves them what it
     * does not take, and a peer whose MAC the server has not seen yet is answered on them. Each socket's UMEM, 4
     * MiB, is locked memory (RLIMIT_MEMLOCK, unless CAP_IPC_LOCK). The stop detaches the program first.
     * httpasm_server_xdp_stats counts what went each way. A start checks the interface first (-ENODEV, and
     * -EOPNOTSUPP for one that is not Ethernet: no privilege needed), then AF_XDP itself (-EAFNOSUPPORT: a kernel
     * built without it; -EPERM: no privilege); Linux 5.9 or later (the program is attached through a BPF link).
     * Footguns: replies go to the MAC the peer's frames came from (the peer's, or its router's) - with asymmetric
     * routing (another gateway for the way back) leave this 0; a frame forged on the link teaches the server a MAC
     * as ARP does; the interface's other XDP program, if any, must be detached first (the attach fails with
     * -EBUSY). A queue another AF_XDP socket holds is waited for, up to a second: the kernel lets go of a closed
     * socket's queue a moment after its close (a stop then a start meet it), and a server started while another
     * still holds the interface takes it over when that one stops within the second; held past it, the start
     * fails with -EBUSY. */
    uint32_t xdp_ifindex;
    /* (Phase G) A connection's configuration by its client's address (httpasm_tls_select_fn),
     * asked as each connection is accepted; NULL: tls serves every connection. Only with tls:
     * create refuses it on a cleartext server (-EINVAL). After M4's fields since the merge of
     * 2026-12-12 (the 4 octets of padding after xdp_ifindex keep it 8-aligned). */
    httpasm_tls_select_fn tls_select;
    void *tls_select_context;   /* its first argument */
    /* (2026-12-31) Who judges the certificates that clients show (httpasm_tls_judge_fn). NULL: nobody is
     * asked, and a handler that cares looks at httpasm_tls13_peer_certificates itself, with each request.
     * Only with tls or quic: create refuses it on a cleartext server (-EINVAL). */
    httpasm_tls_judge_fn tls_judge;
    void *tls_judge_context;    /* its first argument */
    /* (2026-12-31) Gives back what the program kept with a connection (httpasm_connection_end_fn). NULL:
     * nobody hears that a connection is gone. */
    httpasm_connection_end_fn connection_end;
    void *connection_end_context; /* its first argument */
    /* (2027-01-01) HTTP/2's own limits, for its connections over TLS and in the clear. */
    httpasm_h2_limits h2;
    /* (2027-01-01) How long clients are waited for, by what for. */
    httpasm_server_times times;
    /* (2027-01-01) How many clients there are at once. */
    uint32_t max_connections;   /* so many connections over TCP, all workers' together, and as many over QUIC, which are counted by themselves.
                                   One more is closed as soon as it is accepted, and over QUIC its handshake is refused
                                   (CONNECTION_REFUSED); connection_refused hears of it. A connection counts from its first packet on, and
                                   until it closes, or until the last request is answered that the program still has of it then. Over TCP it
                                   counts no more once its last answer is out, where that ends it (Connection: close), for its client may be
                                   back at once; the server then waits up to two seconds for the client's end, for as many connections at a
                                   time as there are places, 64 at the least: so many descriptors more there may be. 0: no
                                   such limit, and the process' descriptors are one for TCP, quic_connections one for QUIC. Footgun: who
                                   connects and says nothing has a place for as long as times gives it */
    uint32_t backlog;           /* connections over TCP that may wait in the kernel until a worker accepts them, for each worker and each
                                   family (listen(2)); the kernel allows net.core.somaxconn at the most. Default 4096. -EINVAL where nothing
                                   listens over TCP */
    httpasm_connection_refused_fn connection_refused; /* hears of the clients that are sent away for want of a place; NULL: nobody does */
    void *connection_refused_context; /* its first argument */
} httpasm_server_options;
```

<a id="httpasm_tls_answer"></a>

### `httpasm_tls_answer`

```c
/* Says what the program thinks of a client's certificate, where its tls_judge returned HTTPASM_TLS_LATER:
 * from any thread, once - inside the callback too, by which it can say more than yes or no at once.
 *   alert: 0: the client may go on; 1 to 255: it is refused with this alert (httpasm_tls_judge_fn).
 *   flags: 0, or of these: HTTPASM_TLS_FORGET: the program needs the certificates no more. Over TLS 1.3 the
 *     connection gives its handshake's memory back then, 68 KiB with the usual limits (over QUIC some 260), while
 *     without the flag it holds that for its certificates as long as it lives;
 *     httpasm_tls13_peer_certificates answers -1 afterwards.
 *     HTTPASM_TLS_TICKETS: the client gets session tickets, as the configuration has them. It comes back
 *     sooner with one, and unasked: until the ticket ends (ticket_lifetime) it is let in, whatever became
 *     of its certificate meanwhile.
 *   state: what the program keeps with the connection from here on, or NULL: each of its requests finds it
 *     (httpasm_exchange_connection_state), and connection_end gives it back as the connection goes, also
 *     where the client was refused, or had gone before the answer came.
 * Returns 0; or -EINVAL for an alert above 255 or a flag that this library does not know, and the question
 * is open still. It never lacks memory: the answer's came with the question.
 * Footgun: every question has to be answered before httpasm_server_destroy, as every deferred exchange
 * has: an answer after it uses freed memory, and one that never comes leaks its connection's. */
int httpasm_tls_answer(httpasm_tls_question *question, uint32_t alert, uint32_t flags, void *state);
#define HTTPASM_TLS_FORGET          1
#define HTTPASM_TLS_TICKETS         2
```

<a id="httpasm_ring_take"></a>

### `httpasm_ring_take`

```c
/* (ring_slots) Takes up to max exchanges from worker's ring into out, waiting while the ring
 * is empty: up to timeout_ms milliseconds (0: not at all; -1: until one comes). Each exchange is
 * deferred: answer it from any thread. One thread per ring may take (the ring has one consumer).
 * Returns how many were taken (0: the time ran out), -ECANCELED once the server stopped and the
 * ring is empty (its taker can end), or -EINVAL (no ring delivery, a worker past the count, no
 * out, max 0). Footgun: the wait is in the kernel - a .NET caller makes it a normal P/Invoke
 * (never SuppressGCTransition), so a GC does not wait for it. */
int httpasm_ring_take(httpasm_server *server, uint32_t worker, httpasm_exchange **out, uint32_t max,
                      int32_t timeout_ms);
```

<a id="httpasm_server_workers"></a>

### `httpasm_server_workers`

```c
/* How many workers the server has (each with its ring under ring delivery). */
uint32_t httpasm_server_workers(const httpasm_server *server);
```

<a id="httpasm_server_connections_refused"></a>

### `httpasm_server_connections_refused`

```c
/* (2027-01-01) How many clients the server has sent away since create because every place was taken, its transport's of the options'
 * max_connections, or over QUIC the worker's own (quic_connections): TCP's and QUIC's together, each client once. Any thread may ask,
 * until the server is destroyed. For a program's metrics, or a line in its log now and then: it costs the workers no call, where
 * the options' connection_refused is one for each. */
uint64_t httpasm_server_connections_refused(const httpasm_server *server);
```

```c
/* Timeouts. A server waits for a client for one thing at a time, and each has its time (the options' times, or idle_timeout_ms):
 * - TLS's handshake, all of it, whoever has the word in it. Then the connection closes.
 * - The next request (keep_alive_ms). Then an HTTP/1.1 connection closes without a word, and an HTTP/2 one with a GOAWAY; an HTTP/3 one behind
 *   a GOAWAY, once its client has acknowledged that, or two seconds later. What is no request
 *   is no activity: not an empty line, and not a PING (but for HTTPASM_H2_PING_IS_ACTIVITY). While the last answer is still on its way
 *   to the client's kernel, and that one takes it, the client is no idle one, though this side has nothing more to do for it.
 * - A head, all of it, however it trickles in (slowloris). Then it is answered 408 (RFC 9110 15.5.9), and the connection closes; an
 *   HTTP/2 one with a GOAWAY, INTERNAL_ERROR, for nothing else may come on it before its field block ends.
 * - A content has to keep a pace (a slow POST, RUDY), or it is answered 408 as well, and the connection closes. With times.body_rate that is the mean
 *   since it began, judged from body_grace_ms on.
 * - An answer that waits for its client, because the socket is full, has to be taken at a pace (a slow
 *   read holds the answer's memory), or the connection is reset. With times.answer_rate what the client took has the time that so much takes at it; and for the
 *   next piece, 64 KiB at the most, the client has as long as that takes, and answer_grace_ms at the least. So nobody is cut who takes an answer as fast
 *   as that, and who stops in the middle of a large one is, soon: at 240 octets a second after four and a half minutes and the time that it had earned.
 *   What the client took is what its kernel acknowledged: ours takes megabytes at once, and then none for a while.
 * Without a rate of its own a transfer has windows of idle_timeout_ms, judged as each ends: who moved min_data_rate octets a second over it gets
 * another. By a rate or without one, a large transfer takes as long as it needs, at any pace that a real client keeps.
 * An HTTP/2 stream is judged on its own, so a busy connection hides no stuck stream: one whose content is too slow is answered 408 and
 * reset, and one whose client does not open its window at the pace of an answer is reset with CANCEL. Those that the window of the whole connection holds
 * back wait for it together: content that the client lets through for any of them counts for all, and where it is too little all of them are
 * reset. ping_delay_ms finds a client that is gone while its request is under way.
 * An HTTP/3 request is judged on its own from its head on: where that gets no further, or a content is too slow, it is answered 408 and the rest is
 * not read; an answer that its client does not take is reset with H3_REQUEST_CANCELLED. What the client takes it acknowledges, to the server itself:
 * whatever it takes of any answer counts for each that was given before, and an answer that waits at its own stream's limit is judged by its own octets
 * as well. A unidirectional stream that has not said its type in the time of a head is not read any more. Of hq-interop's the handshake and the next
 * request are waited for so, and nothing else.
 * A deferred exchange (httpasm_exchange_defer) holds its connection open: the handler decides, and no clock runs.
 * No client is cut before its time is over, and hardly later: up to 128 ms, and up to 192 where an answer over TCP has a rate, for which the time
 * counts from the first look at it on. What a worker is held up for, by a handler that takes long or by a machine that stands still, is none
 * of its clients' time, for nobody reads what they send meanwhile: a turn of the worker's counts for 64 ms of it at the most.
 * (Until 2027-01-01 HTTP/3 had none of these rules: a client that sent a PING now and then held its connection, its streams and what they keep for as
 * long as it liked.)
 * Footgun: a program that reads slowly is seen to read only when its kernel says that there is
 * room again, and that may take nearly all of its receive buffer: on Linux, over loopback, 127,000
 * octets of the 128 KiB that it has at first, for a packet's memory is free once its last octet was
 * read, and packets have up to 64 KiB there. One that needs longer for so much than a window, or than the next piece's time, is cut,
 * however steady it is. The default window of a minute leaves it time; one of a second or two may not. */
```

```c
/* The workers wait and do their I/O through epoll, unless HTTPASM_SERVER_URING asks each worker
 * for its own io_uring (Linux 5.13 or later) instead; a worker whose ring the kernel refuses
 * runs on epoll all the same (seccomp profiles such as Docker's default refuse every ring).
 * epoll is the default because it measured as cheap or cheaper (Linux 5.15):
 * 4.99 us of server CPU per HTTP/1.1 keep-alive request against 5.10-5.46 on io_uring, the same
 * pipelined and over HTTP/2.
 * Footgun: Linux 6.14 to 7.2 charge each worker's ring to the user's RLIMIT_MEMLOCK (84 KiB, up
 * to 144 KiB while the kernel rounds its allocation up), unless the kernel carries upstream
 * commit b59cabf9b4ac (2026-10-06), which reverts that 6.14 regression and is backported to
 * stable kernels. The limit is shared by all of the user's processes (8 MiB by default on
 * Ubuntu 24.04: at least 57 rings); a worker past it silently runs on epoll. On such kernels,
 * raise the limit (ulimit -l, systemd's LimitMEMLOCK=) for large or many servers, and check
 * httpasm_server_io.
 * Footgun: some tens of milliseconds after such a server stopped, a call that the thread which started it
 * waits in may end with EINTR, once for each worker, though no signal came and no handler is set:
 * the kernel has work to do in every thread that used a ring once the ring is gone. On Linux 6.12
 * epoll_wait ends so, and recv on a socket with SO_RCVTIMEO; poll, select, nanosleep and a recv
 * without a time limit go on. Make the call again, as after a signal: this library's own calls do. */
#define HTTPASM_SERVER_URING        0x0001
```

```c
/* (M4 step 6a) The address families the server listens on, every one on the same port, each with
 * its own socket per worker (an IPv6 one is IPV6_V6ONLY: IPv4 never reaches it as a mapped address).
 * HTTPASM_SERVER_IPV4 listens on address4, HTTPASM_SERVER_IPV6 on address6. With neither flag, each
 * family whose address is set (not all zero) listens; with neither address set either, both listen
 * on their unspecified addresses (0.0.0.0 and ::), IPv6 left out where the kernel has none (its
 * socket refused with EAFNOSUPPORT: httpasm_server_listening tells). A family that cannot listen
 * otherwise fails the start (EADDRNOTAVAIL for an address no interface holds, EAFNOSUPPORT ...).
 * Footgun: naming one family's address (an IPv4 loopback, say) listens on that family alone - so
 * that a server told 127.0.0.1 never listens on every IPv6 interface; name both addresses, or set
 * both flags, to serve both families on specific addresses. Unknown flags make create fail
 * (-EINVAL). */
#define HTTPASM_SERVER_IPV4         0x0002
#define HTTPASM_SERVER_IPV6         0x0004
```

```c
/* (M4 step 6b) HTTP over QUIC (options.quic): each worker has a UDP socket per family the server
 * listens on, beside its TCP listener, on the same port, in the port's SO_REUSEPORT group with the
 * steering program attached (httpasm_quic_steer_program: each start draws a new secret multiplier,
 * and every connection ID a worker issues names it, so a client's datagrams reach the worker that
 * owns its connection after a migration or a NAT rebinding too; a datagram that still reaches
 * another worker - its 4-tuple coalesced with another connection's, say - is handed over to its
 * owner). Datagrams are read a batch at a time (recvmmsg, each message a GRO batch of one flow's
 * datagrams), with their ECN marks and the local address they came to (the reply's source), from
 * a receive buffer of 4 MiB ((M5's client, C4g) SO_RCVBUF, asked for by each QUIC socket of the
 * library's, a client's too, unless net.core.rmem_default gives it more: what comes while the worker is
 * busy or off its CPU waits there, and what finds no room is lost, which its sender takes for
 * congestion. The kernel lets a socket have net.core.rmem_max at most - 208 KiB on many systems as
 * installed: raise it where HTTP/3 carries uploads), and each connection's bursts are sent as one
 * datagram train each (UDP_SEGMENT; one datagram at a time where the route or the kernel cannot
 * cut a train: a device without checksum offload, a gVisor sandbox), several connections'
 * in one sendmmsg; the IP layer's own path-MTU discovery is off (IP_PMTUDISC_PROBE): the
 * transport's DPLPMTUD sizes datagrams. A client's first datagram starts a connection (a Version
 * Negotiation answers a version the configuration does not accept; a Retry comes first under
 * HTTPASM_SERVER_QUIC_RETRY or once quic_retry_above says so), a short header for no connection a stateless
 * reset (both rate-limited), each connection's timers in the worker's microsecond timer heap.
 * The application is chosen by ALPN. "hq-interop" (HTTP/0.9 over QUIC, the QUIC interop runner's):
 * each request a client's bidirectional stream carrying "GET /path\r\n", which reaches the handler
 * as a request of version 9 (HTTP/0.9: method GET, the path, no fields, no body; (M4 step 12c)
 * HTTPASM_REQUEST_EARLY_DATA when its line came in 0-RTT, as HTTP/3's) - deferred and
 * ring delivery included - and whose answer's body goes back on the stream with its FIN (HTTP/0.9
 * has no status or fields: a status other than 2xx resets the stream with the status as its error).
 * (M4 step 7c) "h3" (HTTP/3, RFC 9114, its fields in QPACK, RFC 9204): the server opens its control
 * stream (SETTINGS: a QPACK table of 4,096 octets, no blocked stream, max_head as the field
 * section's limit) and its QPACK decoder stream first; each request is a client's bidirectional
 * stream - HEADERS, DATA, trailers - read whole before the handler runs, as HTTP/2's are (HTTP/2's
 * field rules, version 30, deferred and ring delivery included; requests that came in 0-RTT carry
 * HTTPASM_REQUEST_EARLY_DATA), its answer HEADERS (the static table alone) and DATA with the FIN;
 * httpasm_exchange_refuse resets the stream with H3_REQUEST_REJECTED. (M4 step 8b) Server push:
 * httpasm_exchange_push, PUSH_PROMISE on the request stream and the answer on a push stream.
 * A stop closes every QUIC connection (CONNECTION_CLOSE, NO_ERROR) once its exchanges are answered
 * or the grace ends - an HTTP/3 one after its GOAWAY (naming the first request it did not take)
 * is acknowledged, with H3_NO_ERROR. The UDP sockets stay open until their workers exit, and are then taken out of
 * the port's SO_REUSEPORT group before their close (bound to an interface index no interface has:
 * Linux 5.7+ allows it unprivileged), so a fork's copy - a child that has not exec'd yet - takes no
 * share of the port's datagrams and moves no worker of a restart off its index; on an older kernel
 * such a copy keeps its place until it closes. Footgun: one server per port - another process's
 * SO_REUSEPORT UDP socket on the port, under the same user, joins the group and receives a share
 * of the datagrams the steering program sends by index. It need not name the port: a UDP socket that
 * has the option set and asks for any port (a bind to 0) may be given this one, for Linux does not
 * pass over ports that are held so. One that sets the option once it is bound gets a port of its own. */
#define HTTPASM_SERVER_QUIC_RETRY   0x0008  /* every new QUIC connection proves its address with a
                                              * Retry first (RFC 9000 8.1.2): a round trip more for
                                              * every client but one that brings a token of an earlier
                                              * connection's (8.1.3); needs quic->token_key */
/* options.quic_retry_above's word for never (2026-12-30; until then 0 said it). For a server whose clients are known - behind a
 * proxy, say - and that would rather spare them the round trip in a rush. Footgun: anybody who can send it 1,200 octets from an
 * invented address takes one of a worker's places then, and keeps it for as long as a handshake may take (times.handshake_ms);
 * quic_connections of them keep every other client out. Needs no token key. */
#define HTTPASM_QUIC_RETRY_NEVER    0xFFFFFFFFu
```

```c
/* (M4 step 7d) How clients learn of HTTP/3 (RFC 9114 3.1.1, RFC 7838): a server that serves it - quic
 * set, "h3" among quic->tls_server's ALPN names - and speaks TLS on TCP (tls set) advertises it on the
 * first final answer of each of its HTTPS connections, HTTP/1.1's and HTTP/2's: the field Alt-Svc:
 * h3=":<port>"; ma=86400 - the server's port (its UDP side shares it: RFC 9114 3.1-5's explicit port),
 * cached by the client a day (RFC 7838's default, written out). A client that takes it opens HTTP/3 for
 * the origin's next requests; it caches the advertisement for the origin, so the connection's later
 * answers go without it (each carrying it cost an HTTP/2 answer 4-8% more server CPU: M4 step
 * 7d). Footgun: a connection that coalesces several origins advertises on its first answer, so the other
 * origins learn of HTTP/3 on connections of their own. Cleartext answers carry none (an http origin's:
 * RFC 9114 3.1.2), nor do HTTP/3's own. An answer whose fields carry an Alt-Svc of the handler's goes
 * with that one alone (its "clear" or its alternatives: one list holding both would be invalid, RFC 7838
 * 3) - on the connection's first answer, in the advertisement's place. Over HTTP/2 the field goes as a
 * header field, not RFC 7838 4's ALTSVC frame (3's SHOULD): every client of RFC 7838 reads the field,
 * and curl reads nothing else - its HTTP/2 code takes no ALTSVC frame (curl 8.5's alt-svc cache, in
 * tests/interop/run.sh's curl cases, holds the advertisement after either version's answer).
 * HTTPASM_SERVER_NO_ALT_SVC: no advertisement - a caller that advertises otherwise (another port,
 * behind a balancer) or wants no client to move. For one name of several: its TLS configuration's
 * HTTPASM_TLS_NO_ALT_SVC. */
#define HTTPASM_SERVER_NO_ALT_SVC   0x0010
```

```c
/* (M4 step 11b) AF_XDP in copy mode where the NIC refuses zero-copy: for tests only (options.xdp_ifindex says
 * why - copy mode costs more than the kernel's own UDP). Without xdp_ifindex, create refuses it (-EINVAL). */
#define HTTPASM_SERVER_XDP_COPY     0x0020
```

```c
/* (M5's client, phase C0) A server that opens no listener: its workers run their loops for the requests
 * httpasm_upstream_post hands them from any thread, sent over each worker's pooled upstream connections - an
 * asynchronous client engine. Create refuses it (-EINVAL) beside a handler, ring_slots, tls or quic: it serves
 * nothing, so nothing to serve with may be given. The address and port are not read; httpasm_server_port answers 0
 * and httpasm_server_listening no family. (C3e, C4g) How its workers are scheduled follows what they do (sched(7)). While
 * many requests come, 64 in 10 ms, a worker runs under SCHED_BATCH: woken, it does not preempt the thread that posts, which
 * goes on posting, and finds requests and answers in batches - one turn and one write each - where every post had cost
 * a turn, a write and two context switches of its own. But it then waits for whichever thread has its CPU, so it times a wait
 * every 10 ms, and once one was half a millisecond too long it is back under SCHED_OTHER, for a second at first and twice as
 * long each time after. A worker inherits the policy of the thread that calls httpasm_server_start, and keeps one other than
 * SCHED_OTHER whatever it does. */
#define HTTPASM_SERVER_NO_LISTEN    0x0040
```

```c
/* One version alone in the clear. By itself a server without TLS speaks both, for a connection's first octets tell which
 * one its client speaks: HTTP/2's preface (RFC 9113 3.3, prior knowledge), or anything else. With one of these flags the
 * other's clients are told what they need, and their connections close:
 * - HTTPASM_SERVER_HTTP1_ONLY: the preface gets a GOAWAY frame with HTTP_1_1_REQUIRED (RFC 9113 7), which an HTTP/2 client
 *   reads as what to do instead.
 * - HTTPASM_SERVER_HTTP2_ONLY: an HTTP/1.x request gets a 400 in HTTP/1.1 whose text says that the server speaks HTTP/2
 *   alone, once its first line is whole. What is neither gets a GOAWAY frame with PROTOCOL_ERROR (RFC 9113 3.4: an invalid
 *   preface).
 * All these answers are Kestrel's, whose endpoints without HTTPS speak one version each.
 * Over TLS these are not needed, and create refuses them beside tls (-EINVAL), as it refuses the two together: there the
 * configuration's protocols say what is spoken ("tls" below). */
#define HTTPASM_SERVER_HTTP1_ONLY   0x0080
#define HTTPASM_SERVER_HTTP2_ONLY   0x0100
```

```c
/* (2026-12-31) HTTP/3 alone: the server opens QUIC's UDP sockets and no TCP listener. For a program whose TCP side is
 * another server's on the same port, or that is to have none. Create refuses it (-EINVAL) without quic, and beside
 * tls, the two flags above and HTTPASM_SERVER_NO_ALT_SVC, which are TCP's and would count for nothing. With port 0
 * the kernel chooses among the UDP ports, whatever TCP has there. Footgun: browsers learn of HTTP/3 from an answer
 * over TCP (Alt-Svc) or from DNS. A server like this is met by who was told to speak HTTP/3. */
#define HTTPASM_SERVER_HTTP3_ONLY   0x0200
```

```c
/* (2027-01-01) Nagle's algorithm (RFC 9293 3.7.4) on the connections over TCP, which a server turns off by itself (TCP_NODELAY): an
 * answer's last octets, where they fill no segment, wait for the client's acknowledgment of what went before them. Fewer packets, for who
 * has many small answers and a line on which each packet costs. Footgun: a client may keep that acknowledgment back for 40 ms and more, and
 * an answer then takes so much longer. Create refuses it where nothing listens over TCP (-EINVAL). */
#define HTTPASM_SERVER_NAGLE        0x0400
#define HTTPASM_SERVER_IO_NONE      0   /* httpasm_server_io: not running */
#define HTTPASM_SERVER_IO_EPOLL     1   /* every worker on epoll */
#define HTTPASM_SERVER_IO_URING     2   /* every worker on its own io_uring */
#define HTTPASM_SERVER_IO_MIXED     3   /* some workers on io_uring, the others on epoll */
```

<a id="httpasm_server_create"></a>

### `httpasm_server_create`

```c
/* A server with these options, not started. NULL on failure, with *error = -EINVAL (not exactly one
 * of handler and ring_slots, ring_slots not a power of two from 16 to 65536, a refusal_status that is
 * neither 0 nor 400-599, a TLS configuration init has not filled, (phase G) a tls_select without tls, a
 * tls_judge without tls or beside a QUIC configuration that asks for certificates,
 * (6a) a flag this library does not know, HTTPASM_SERVER_HTTP1_ONLY or _HTTP2_ONLY beside tls or both together, a backlog or HTTPASM_SERVER_NAGLE where nothing listens over TCP,
 * or (6b) a QUIC configuration options.quic says create
 * refuses - (7c) one offering "h3" with too few unidirectional streams or too little credit for them
 * among it), -ENOMEM, or -EMFILE/-ENFILE (no descriptor left for a worker's eventfd); error may be
 * NULL. */
httpasm_server *httpasm_server_create(const httpasm_server_options *options, int *error);
```

<a id="httpasm_server_start"></a>

### `httpasm_server_start`

```c
/* Opens every worker's socket and starts its thread. 0, or -errno (EADDRINUSE, ... - with QUIC
 * also when a live socket of anyone's holds the port's UDP side, another server's still stopping
 * included: httpasm_server_options.port): on failure nothing is left running. -EINVAL when
 * already running. */
int httpasm_server_start(httpasm_server *server);
```

<a id="httpasm_server_port"></a>

### `httpasm_server_port`

```c
/* The port the server listens on (the kernel's choice for port 0, once started). */
uint16_t httpasm_server_port(const httpasm_server *server);
```

<a id="httpasm_server_io"></a>

### `httpasm_server_io`

```c
/* What the running server's workers use: HTTPASM_SERVER_IO_URING (all of them), _EPOLL (all),
 * _MIXED (asked for io_uring, each worker makes its ring on its own, and the kernel refused
 * some: see HTTPASM_SERVER_URING's footgun), or HTTPASM_SERVER_IO_NONE when not running. A call
 * racing httpasm_server_stop may see _MIXED as the workers exit. */
uint32_t httpasm_server_io(const httpasm_server *server);
```

<a id="httpasm_server_listening"></a>

### `httpasm_server_listening`

```c
/* (M4 step 6a) The address families the running server listens on: HTTPASM_SERVER_IPV4 and
 * HTTPASM_SERVER_IPV6 bits - what the options asked for, less IPv6 where the server was left to
 * choose and the kernel has none (HTTPASM_SERVER_IPV4's rule); 0 when the server is not running. */
uint32_t httpasm_server_listening(const httpasm_server *server);
```

<a id="httpasm_xdp_stats"></a>

### `httpasm_xdp_stats`

```c
/* (M4 step 11b) AF_XDP's counts since the start (options.xdp_ifindex), every worker's summed: frames taken from
 * the NIC's rings and handed to QUIC; of those, datagrams handed to another worker (copied: a connection is the
 * worker's whose queue its Initial came on, and the NIC's hash keeps a flow on one queue, so this counts peers that
 * moved - a NAT's rebinding, a migration - and stays near 0 otherwise; a count that grows with the traffic says the
 * NIC spreads one flow over queues); frames refused (dropped, as the kernel drops them: httpasm_xdp_frame_parse's
 * rules); datagrams sent as frames; bursts sent on the kernel's UDP socket instead (a peer whose MAC is not known
 * yet, no frame free, a datagram larger than a frame); the workers with a socket; and whether every socket is
 * zero-copy. Each count is read while the workers run, so the sum is a moment's, not a snapshot. */
typedef struct httpasm_xdp_stats {
    uint64_t received;
    uint64_t handed;                    /* of received: handed to the worker that owns the connection */
    uint64_t refused;
    uint64_t sent;
    uint64_t fallbacks;
    uint32_t sockets;                   /* workers with an AF_XDP socket */
    uint32_t zero_copy;                 /* 1: every socket zero-copy; 0: copy mode (HTTPASM_SERVER_XDP_COPY) */
} httpasm_xdp_stats;
```

<a id="httpasm_server_xdp_stats"></a>

### `httpasm_server_xdp_stats`

```c
/* Fills stats (above). Returns 0, or -1 (stats untouched) when the server is not running, or runs without
 * AF_XDP. */
int httpasm_server_xdp_stats(const httpasm_server *server, httpasm_xdp_stats *stats);
```

<a id="httpasm_server_stop"></a>

### `httpasm_server_stop`

```c
/* Stops accepting, lets exchanges in flight finish for up to 5 seconds (deferred ones too, even
 * when their client is gone; (M5's client, C5) and an upstream's requests, to the end of a content
 * whose answer came first), closes every connection, and returns when every worker has
 * exited. A deferred exchange may still be answered after that (its answer is dropped, freed by
 * the next start or by httpasm_server_destroy). The server may be started again.
 * The listeners stop listening at once (shut before they are closed), even where another process
 * holds copies of their descriptors - a child between its fork and its exec (Process.Start, a
 * tool a test runs), or one that never execs: connections to the port are refused from then on,
 * or taken by a restart's listeners alone, never queued on a listener nobody accepts from (the
 * port's SO_REUSEPORT group would otherwise give it a share of them, reset when the copy goes).
 * Connections the kernel had queued but no worker had accepted yet are reset, as by a close. */
void httpasm_server_stop(httpasm_server *server);
```

<a id="httpasm_server_destroy"></a>

### `httpasm_server_destroy`

```c
/* Stops the server if it runs, and frees it with every answer still waiting for it. Every
 * deferred exchange must be answered before this: an answer after it uses freed memory, and an
 * exchange never answered leaks its connection's memory. */
void httpasm_server_destroy(httpasm_server *server);
```

<a id="httpasm_exchange_request"></a>

### `httpasm_exchange_request`

```c
/* The request: valid until the exchange is answered. */
const httpasm_request *httpasm_exchange_request(const httpasm_exchange *exchange);
```

<a id="httpasm_exchange_body"></a>

### `httpasm_exchange_body`

```c
/* The request's body, decoded (no chunked framing), *length octets; valid until answered. Never
 * NULL, on every version: with no body (*length 0) it still points at valid memory, so the caller
 * may hand it to memcpy and the like as it is (C makes a NULL there undefined, even for 0 octets).
 * length may be NULL when the caller needs only the pointer. */
const uint8_t *httpasm_exchange_body(const httpasm_exchange *exchange, size_t *length);
```

<a id="httpasm_exchange_trailers"></a>

### `httpasm_exchange_trailers`

```c
/* The trailer fields (HTTP/1.1's chunked trailers, HTTP/2's and HTTP/3's trailing HEADERS), *count
 * of them (0 when none), kept apart from the header. Never NULL, on every version: with none it
 * still points at valid memory, as the body's pointer does. count may be NULL. */
const httpasm_field *httpasm_exchange_trailers(const httpasm_exchange *exchange, uint32_t *count);
```

<a id="httpasm_exchange_defer"></a>

### `httpasm_exchange_defer`

```c
/* In the handler: answer later, from any thread. The connection waits; later requests on it
 * too (responses leave in request order). 0, or -EINVAL outside the handler. */
int httpasm_exchange_defer(httpasm_exchange *exchange);
```

```c
/* httpasm_exchange_respond's length for the answer to a HEAD when nobody knows how long GET's would be:
 * the answer says nothing of it. Not 0: a Content-Length that is not what GET would send must not be sent
 * (RFC 9110 8.6), and a client that asks for a file's size with HEAD believes it. */
#define HTTPASM_LENGTH_UNKNOWN ((size_t)-1)
```

<a id="httpasm_exchange_respond"></a>

### `httpasm_exchange_respond`

```c
/* Answers the exchange: status, the caller's fields (the library adds Date, Content-Length or
 * chunked, Connection), and the body (left out for HEAD, 1xx, 204, 304 - and then never read, so
 * body may be NULL; for HEAD, length is still the Content-Length sent: what GET would send, as a
 * proxy relays an upstream's HEAD answer, or HTTPASM_LENGTH_UNKNOWN; any other method's answer with
 * that one is refused, CONTENT_LENGTH's code). In the handler, or
 * after httpasm_exchange_defer from any thread; once. The fields and body are copied before it
 * returns. 0; -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*) when the status or a field is
 * refused (nothing sent: answer again); -EINVAL when already answered; -ENOMEM - apart since M3
 * step 7d: the rules alone shared errno's numbers (-12 FIELD_VALUE and ENOMEM) - when there is no
 * memory for the answer: nothing of it was sent, over any version, so answer again, with less (a
 * 503 without content, say), or return from the handler, and the server says 500. (M5's client, C5) In
 * an upstream's done() no server says it for you, so an answer without fields that sends no content (a
 * HEAD's may declare one) never gets -ENOMEM there. An answer given from another thread, or in a
 * done(), returned 0 once it was on its way; where its worker finds no
 * memory for it, the client gets a 500 (HTTP/3), its stream's reset (HTTP/2) or the connection's
 * close, behind the answers before it (HTTP/1.1). Footgun: a 2xx to
 * CONNECT is refused (STATUS's code), because it would start a tunnel the server cannot carry
 * yet; answer CONNECT with a 4xx or 5xx (501, 405). */
int httpasm_exchange_respond(httpasm_exchange *exchange, uint16_t status,
                             const httpasm_field *fields, uint32_t count, const uint8_t *body,
                             size_t length);
```

<a id="httpasm_exchange_respond_borrowed"></a>

### `httpasm_exchange_respond_borrowed`

```c
/* httpasm_exchange_respond with the body lent rather than copied (2026-12-30): the server sends it from the caller's memory,
 * and done(context) says that it is the caller's again. For large answers - a file mapped into memory, a cached page - in the
 * handler or from any thread: nothing copies the body but the kernel, or TLS's records as they are sealed (and over HTTP/2 the
 * rest of a frame that a full socket cut, 16 KiB at the most), so a client that reads slowly holds no copy of it, however many
 * such clients there are. What is cheaper copied is copied all the same, and done() comes at once: a body shorter than 4 KiB as
 * a rule, or than 1 KiB where another thread answers and the copy would need memory of its own; and over HTTP/1.1, where the
 * handler itself answers, one shorter than 8 KiB, or than 128 KiB while the client's next request waits already.
 * The same arguments, results and refusals as httpasm_exchange_respond, and:
 * - 0: done(context) is called, exactly once, when nothing reads the body any more: it left whole (over TLS: in records, of which
 *   the last may leave a moment later; over HTTP/3: the client has it whole), or its client is gone, or the server ends. That may
 *   be before this function returns, on this thread - a body that is copied, or not sent at all (HEAD, 1xx, 204, 304) - and else is
 *   on the connection's worker, between two of its turns, or on the thread that calls httpasm_server_destroy.
 * - Any other result: done() is never called, and the body is the caller's still, as nothing was sent: answer again.
 * - done NULL: the uint32_t that context points to becomes 1 instead (whoever reads the 1 may free or change the body), for a
 *   runtime whose code no worker should wait for. context NULL as well: nobody wants to know, the body being there for good.
 * Until then the body must stay allocated and unchanged. Footgun: what is changed before leaves changed, in part, and over HTTP/3
 * what is sent again may differ from what was sent. Footgun: the exchange's own memory is not the caller's to lend: the
 * request's body and fields are gone once it is answered, so an echo is httpasm_exchange_respond's. Footgun: done() runs on a
 * worker, whose connections all wait for it: it must not block, nor call httpasm_server_stop or httpasm_server_destroy; it may
 * answer other exchanges, lending again. Footgun: a slow client keeps the body for as long as it reads, which times.answer_rate bounds, or
 * min_data_rate and idle_timeout_ms, as they do every answer. */
int httpasm_exchange_respond_borrowed(httpasm_exchange *exchange, uint16_t status,
                                      const httpasm_field *fields, uint32_t count, const uint8_t *body,
                                      size_t length, void (*done)(void *context), void *context);
```

<a id="httpasm_exchange_refuse"></a>

### `httpasm_exchange_refuse`

```c
/* Refuses the request unprocessed (overload), the way its version refuses: HTTP/1.1 answers status
 * (400-599: 503 for an overloaded server, RFC 9110 15.6.4; 429 for a client asking too much, RFC
 * 6585 4) with no content and, when retry_after is not 0, Retry-After: retry_after seconds; HTTP/2
 * resets the stream with REFUSED_STREAM (RFC 9113 8.7: not processed, so the client may retry it,
 * a POST included), whatever the status. In the handler, or after httpasm_exchange_defer from any
 * thread; once, as an answer. HTTP/2's reset happens at the worker's turn's end, inside the
 * handler too. 0; -EINVAL when the status is not 400-599, or the exchange was answered already or
 * never deferred outside its handler; -ENOMEM (nothing sent: refuse or answer again). Footgun: only
 * for a request nothing acted on - RFC 9113 8.7 forbids saying a stream was not processed unless
 * that is guaranteed, and the client may send it again; once the application touched the request,
 * answer 503 with httpasm_exchange_respond instead. */
int httpasm_exchange_refuse(httpasm_exchange *exchange, uint16_t status, uint32_t retry_after);
```

<a id="httpasm_exchange_push"></a>

### `httpasm_exchange_push`

```c
/* (M4 step 8) Server push (RFC 9113 8.4, RFC 9114 4.6): promises the client a response to a
 * request it did not send - a PUSH_PROMISE carrying `promised` goes out on the exchange's stream -
 * and returns the promised exchange, to answer like any other: httpasm_exchange_respond (its body
 * and fields copied as always), or httpasm_exchange_refuse, which cancels the push (HTTP/2
 * RST_STREAM CANCEL, HTTP/3 CANCEL_PUSH) whatever its status. Its request view is the promised one
 * (HTTPASM_REQUEST_PUSHED set, version 20 or 30, no body, no trailers).
 *   promised: method "GET" or "HEAD" - a promised request is safe and cacheable and has no content
 *   (RFC 9113 8.4) -, target (its :path), authority (NULL: the exchange's own request's, which the
 *   client already took this server to be authoritative for), scheme (NULL: the exchange's own
 *   request's; CONNECT's names none, so a push on it names its own), fields and field_count (names
 *   lower-cased, as an answer's are). The
 *   whole is checked by the request rules of the exchange's version - a promised request is held
 *   to every rule a client's is (no connection-specific field, :path's octets, :authority's form)
 *   - and has no Content-Length or Expect. The rest of the record is not read. Everything is copied
 *   before this returns.
 * Threads, as httpasm_exchange_respond: in the handler (the worker's thread) the promise is made
 * now - HTTP/2 writes its PUSH_PROMISE at once; (8b) HTTP/3 gathers the handler's and sends them
 * in the exchange's answer, before its HEADERS, or as one write when the handler returns without
 * answering - and the promised exchange is in the handler too until the handler returns - answer
 * it in the handler, or httpasm_exchange_defer it and answer later from any thread; one left
 * neither when the handler returns is cancelled. After httpasm_exchange_defer, from any thread:
 * the promise is posted, the worker making it before any answer posted after it, and the promised
 * exchange comes back deferred already. Either way a promised exchange is owed an answer, as a
 * deferred one is: its connection waits for it (a stop too).
 * NULL - nothing promised - on HTTP/1.1 and hq-interop (no push); on a promised exchange (only a
 * client's request pushes); for an exchange already answered (or whose answer was posted), or one
 * whose stream is gone; for a promised request the rules refuse, or a missing method, target or
 * authority; without memory; and, in the handler, whenever the client refuses it: HTTP/2's
 * SETTINGS_ENABLE_PUSH 0 (its initial value is 1) or its SETTINGS_MAX_CONCURRENT_STREAMS reached
 * (promised streams not answered yet counted too), HTTP/3 before the client's MAX_PUSH_ID or past
 * it, the unidirectional streams it allows taken (a push stream opens with its promise, within
 * config.streams too), or a promised request past its SETTINGS_MAX_FIELD_SECTION_SIZE; this side's
 * own limit (32 promised streams a connection at once); a GOAWAY either way, or the server
 * stopping; or our END_STREAM sent on the exchange's stream (HTTP/2: a promise goes only on a
 * stream "open" or "half-closed (remote)").
 * From another thread NULL covers its own failures alone: the client's refusals are the worker's
 * to see - it cancels a promise refused meanwhile, and that exchange's answer is then dropped, as
 * a reset stream's is. (8b) Over HTTP/3 a promise also ends when the client cancels it
 * (CANCEL_PUSH, STOP_SENDING on its push stream), when the client's GOAWAY names a push ID at or
 * below its own, and when the exchange it was made on is reset - refused, its answer failed - or
 * stopped by the client before its answer was acknowledged whole (its PUSH_PROMISE may never have
 * arrived): the server cancels it (CANCEL_PUSH) and its answer is dropped.
 * Footgun: browsers removed push (Chrome 106 for HTTP/2; none ever took HTTP/3's); it serves the
 * clients that still ask for it - and a push of what the client already holds wastes the bandwidth
 * it was to save. Push before answering the exchange: a client that reads the answer first may
 * already have asked for the resource (RFC 9113 8.4.1's SHOULD). */
httpasm_exchange *httpasm_exchange_push(httpasm_exchange *exchange, const httpasm_request *promised);
```

<a id="httpasm_exchange_tls"></a>

### `httpasm_exchange_tls`

```c
/* HTTPS (M2 step 5): the TLS state of the exchange's connection, or NULL on a cleartext
 * connection - for the handler to read what the handshake established: the client's
 * certificates under client authentication (httpasm_tls13_peer_certificates; validated by the
 * engine when the configuration has a trust store - httpasm_tls13_peer_verified - else whether
 * to trust them is the handler's), the server name (httpasm_tls13_server_name),
 * the protocol (httpasm_tls13_alpn), the suite and group (httpasm_tls13_negotiated), the
 * compression used (httpasm_tls13_compression). Valid while the exchange is (a deferred one's
 * too). Footgun: read only - a handler that sends, receives, updates keys or wipes through it
 * breaks the connection's records under the server. */
const httpasm_tls13_connection *httpasm_exchange_tls(const httpasm_exchange *exchange);
```

<a id="httpasm_exchange_connection_state"></a>

### `httpasm_exchange_connection_state`

```c
/* What the program keeps with the exchange's connection: the state that httpasm_tls_answer gave it, or
 * that a call of this one did. With a NULL state it only tells: NULL where nothing is kept. Else the state
 * is kept if nothing is yet, for as long as the connection lives - it cannot be changed or taken back -,
 * and connection_end returns it to the program. Of several requests that come here at once one wins.
 * Returns what is kept now: whoever gets another than its own state has to let go of its own.
 * From any thread, while the exchange is: before its answer is given. */
void *httpasm_exchange_connection_state(httpasm_exchange *exchange, void *state);
```

<a id="httpasm_exchange_peer"></a>

### `httpasm_exchange_peer`

```c
/* (Phase G) The client the exchange's connection came from, as accept saw it, into *peer: an IPv4
 * client or (2026-12-18; -EAFNOSUPPORT before, the address left out) an IPv6 one, with its scope
 * id when its address is link-local. Every request of a connection (each HTTP/2 stream's too)
 * gives the same. Over QUIC (HTTP/3, hq-interop; since 2026-12-31) a connection may move: it is the
 * address that the client had as this request came whole, and the next request may have another.
 * Valid for the exchange's whole life, a deferred one's too. Returns 0; -EINVAL for a NULL
 * exchange or peer, nothing written.
 * Footgun: behind a NAT or another proxy this is that hop's address, not the browser's (the VPN's
 * gateway, for every VPN client): a decision by address trusts the network that address stands
 * for. */
int httpasm_exchange_peer(const httpasm_exchange *exchange, httpasm_address *peer);
```

<a id="httpasm_exchange_local"></a>

### `httpasm_exchange_local`

```c
/* (2026-12-31) The address of this server's that the exchange's client speaks to, into *local: for a server
 * that listens on several addresses or on all of them, and answers by which one it was. From any thread,
 * while the exchange is. Over TCP the kernel is asked, a system call each time: whoever needs it for every
 * request keeps it with the connection (httpasm_exchange_connection_state). Over QUIC it costs nothing, and
 * is the one of httpasm_exchange_peer's moment.
 * Returns 0; -ENOTCONN over TCP where the connection is closed already, its client gone, and only a deferred
 * exchange is left of it, or where the kernel does not say it (a seccomp filter's refusal); -EINVAL for a NULL
 * exchange or local. Nothing is written then. */
int httpasm_exchange_local(const httpasm_exchange *exchange, httpasm_address *local);
```
