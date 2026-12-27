# Upstreams

Upstreams (phase G): an asynchronous HTTP client inside the server's own workers, over HTTP/1.1, HTTP/2 and HTTP/3 as each member speaks it, in the clear or over TLS, straight or through a proxy. A handler sends its exchange's request to an upstream (httpasm\_exchange\_send) and returns; the worker that read the request drives the upstream connection in its own loop and, when the answer is whole, calls the caller's done() on that same worker, where httpasm\_exchange\_respond answers the exchange at once: no other thread, no post, no wake. Any other thread posts its request (httpasm\_upstream\_post and what follows it), and a worker sends it the same way. Connections to each member are kept alive and reused per worker; a member whose dial fails rests, and requests go to the others. Linux, like the server.

**In this section:** [`httpasm_upstream`](#httpasm_upstream) · [`httpasm_upstream_policy`](#httpasm_upstream_policy) · [`httpasm_upstream_member_flags`](#httpasm_upstream_member_flags) · [`httpasm_upstream_flags`](#httpasm_upstream_flags) · [`httpasm_upstream_member`](#httpasm_upstream_member) · [`httpasm_upstream_alternative_fn`](#httpasm_upstream_alternative_fn) · [`httpasm_upstream_proxy_kind`](#httpasm_upstream_proxy_kind) · [`httpasm_upstream_tunnel_fn`](#httpasm_upstream_tunnel_fn) · [`httpasm_upstream_proxy`](#httpasm_upstream_proxy) · [`httpasm_upstream_options`](#httpasm_upstream_options) · [`httpasm_upstream_create`](#httpasm_upstream_create) · [`httpasm_upstream_destroy`](#httpasm_upstream_destroy) · [`httpasm_upstream_in_use`](#httpasm_upstream_in_use) · [`httpasm_upstream_retire`](#httpasm_upstream_retire) · [`httpasm_upstream_field_limit`](#httpasm_upstream_field_limit) · [`httpasm_upstream_alternative`](#httpasm_upstream_alternative) · [`httpasm_upstream_network_changed`](#httpasm_upstream_network_changed) · [`httpasm_upstream_unpin`](#httpasm_upstream_unpin) · [`httpasm_upstream_unpin_close`](#httpasm_upstream_unpin_close) · [`httpasm_upstream_end_point`](#httpasm_upstream_end_point) · [`httpasm_upstream_tunnel_authorize`](#httpasm_upstream_tunnel_authorize) · [`httpasm_upstream_done`](#httpasm_upstream_done) · [`httpasm_exchange_send`](#httpasm_exchange_send) · [`httpasm_upstream_post`](#httpasm_upstream_post) · [`httpasm_upstream_post_borrowed`](#httpasm_upstream_post_borrowed) · [`httpasm_upstream_cancel`](#httpasm_upstream_cancel) · [`httpasm_upstream_stream`](#httpasm_upstream_stream) · [`httpasm_upstream_head`](#httpasm_upstream_head) · [`httpasm_upstream_body`](#httpasm_upstream_body) · [`httpasm_upstream_trailers`](#httpasm_upstream_trailers) · [`httpasm_upstream_post_streamed`](#httpasm_upstream_post_streamed) · [`httpasm_upstream_resume`](#httpasm_upstream_resume) · [`httpasm_upstream_read`](#httpasm_upstream_read) · [`httpasm_upstream_drain`](#httpasm_upstream_drain) · [`httpasm_upstream_piece`](#httpasm_upstream_piece) · [`httpasm_upstream_sent`](#httpasm_upstream_sent) · [`httpasm_upstream_post_upload`](#httpasm_upstream_post_upload) · [`httpasm_upstream_send`](#httpasm_upstream_send)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_upstream"></a>

### `httpasm_upstream`

```c
typedef struct httpasm_upstream httpasm_upstream;   /* opaque; read-only once created */
```

<a id="httpasm_upstream_policy"></a>

### `httpasm_upstream_policy`

```c
/* How a request picks a member. */
typedef enum httpasm_upstream_policy {
    HTTPASM_UPSTREAM_FIRST = 0,         /* the first member that is not resting, in the options'
                                           order (Caddy's lb_policy first): the others are
                                           standbys */
    HTTPASM_UPSTREAM_ROUND_ROBIN = 1    /* each request starts one member further */
} httpasm_upstream_policy;
```

<a id="httpasm_upstream_member_flags"></a>

### `httpasm_upstream_member_flags`

```c
/* What a member speaks. (C3a step 4) TLS | H2C (3) is HTTP/2 over TLS alone: the TLS configuration must offer "h2"
 * over ALPN (create's -EINVAL otherwise), and a handshake that ends with another protocol, or none, fails its
 * requests -EPROTO, none sent again (.NET's RequestVersionExact 2.0).
 *
 * (M5's client, C4c) H3 beside TLS is a race. TLS | H3 (5) is HTTP/3, or what a TLS member speaks (.NET's 3.0 under
 * RequestVersionOrLower, and 1.1 under RequestVersionOrHigher over https); TLS | H2C | H3 (7) is HTTP/3 or HTTP/2
 * (2.0 under RequestVersionOrHigher); H2C | H3 without TLS is refused. The one address is TCP's and UDP's (RFC 9114
 * 3.1), and both configurations are needed. On each worker:
 *   - the first request dials both. The TLS handshake waits for QUIC's answer, from the SYN-ACK: a quarter of the
 *     round trip that measured and 4 ms, and a round trip more once the server was heard over QUIC. Whichever
 *     connection opens first takes the requests that waited: an origin with HTTP/3 answers a round trip sooner than
 *     over TCP, and one without costs that first request a few milliseconds;
 *   - once HTTP/3 worked, a dial is QUIC's alone; TCP joins it when it takes half as long again as last time, after
 *     250 ms at the latest;
 *   - once it failed - a port nothing listens on, no answer within 10 s (or connect_timeout_ms), a handshake that
 *     broke, a connection that ended before it answered anything - TCP carries everything for quic_rest_ms, on every
 *     worker, or until the origin names another place for its HTTP/3; then HTTP/3 is tried again in the background, no
 *     request waiting for it;
 *   - an HTTP/3 connection that opens while TCP serves takes the requests from then on, and those still waiting for a
 *     stream; TCP's close as their streams end;
 *   - where its HTTP/3 is the origin says in its answers (RFC 7838) - Alt-Svc over any version, HTTP/2's ALTSVC frame -, and
 *     every worker goes by it: to another port of its own host by itself, to another host once the caller resolved it
 *     (on_alternative, httpasm_upstream_alternative). The place is dialled in the background and takes the requests, each
 *     with Alt-Used, when it opened; TLS asks for the origin's name there too and judges the certificate by it. "clear"
 *     ends HTTP/3 until the origin names it again; naming the place that failed ends no rest. A 421 (Misdirected Request)
 *     over HTTP/3 forgets the place it came from, and its request goes again over TCP.
 * HTTP/3's failure neither fails a request nor rests the member while TCP can carry it, and when both fail the error is
 * TCP's. A request its server would serve over a lower version alone (H3_VERSION_FALLBACK, RFC 9114 8.1) goes again
 * over TCP. A member rests (fail_duration_ms) when neither side has an answer: a dial of TCP's that fails while HTTP/3 is
 * open, or leads a dial, rests TCP alone, for which only the requests sent lower wait; and HTTP/3 opening ends a rest. The
 * answer's head says which protocol carried it (version 30, 20, 11 or 10).
 * Footgun: a network that drops UDP costs one request in quic_rest_ms those few milliseconds, never a timeout; a QUIC
 * configuration that no server accepts (its ALPN, its trust) shows only in that every answer comes over TCP. */
typedef enum httpasm_upstream_member_flags {
    HTTPASM_UPSTREAM_MEMBER_PLAIN = 0,  /* HTTP/1.1 in the clear */
    HTTPASM_UPSTREAM_MEMBER_TLS = 1,    /* (M5's client, C1) HTTP/1.1 over TLS 1.3 or 1.2, under the
                                           upstream options' tls and tls_options: the handshake runs
                                           in the worker's loop after the dial, inside the connect
                                           timeout (a handshake that takes longer, or a connection
                                           the server drops during it, rests the member as a failed
                                           dial does; a TLS alert fails the request with its code).
                                           (C3a step 4) When the configuration offers "h2" over
                                           ALPN, the protocol the server chose decides each
                                           connection (.NET's RequestVersionOrLower 2.0): h2 - HTTP/2,
                                           as an H2C member's below; http/1.1 or none - HTTP/1.1. While
                                           it is unknown the requests wait for one handshake, not a
                                           dial each; a server that chose HTTP/1.1 marks the member
                                           HTTP/1.1 on that worker, its requests going that way at once
                                           from then, until one of its connections chooses h2 again */
    HTTPASM_UPSTREAM_MEMBER_H2C = 2,    /* (M5's client, C3a) HTTP/2 in the clear by prior knowledge
                                           (RFC 9113 3.3): each worker keeps one connection to the
                                           member (C3a step 3: more past the server's stream limit
                                           with HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS) and
                                           sends every request for it as a stream there, as many at
                                           once as the server's MAX_CONCURRENT_STREAMS allows (the
                                           rest wait for a stream, response_timeout_ms at most).
                                           (C3a step 3) Each stream's response timeout is its own:
                                           one the server stalls fails alone (-ETIMEDOUT, the stream
                                           reset with CANCEL), the connection and its other streams
                                           going on - unless nothing at all came on the connection
                                           for that stream's whole window: then the connection is
                                           taken for dead, its streams fail -ETIMEDOUT and its
                                           waiting requests go to a new one. Each answer comes
                                           whole to done() at its stream's end, as an HTTP/1.1
                                           answer does, within max_response_bytes; (C3a step 2) a
                                           streamed post's streams (httpasm_upstream_post_streamed:
                                           head() at the final head, the body pushed or pulled from
                                           the stream's frames, its window granted back only as the
                                           reader takes octets). (C4h) A near server may send 64 KiB
                                           ahead of the reader and what the read that waits has room
                                           for; one a millisecond away or more 1 MiB, and up to 16 MiB
                                           while it waits for more. A request's content goes
                                           within the server's flow-control windows: (C3b) an upload's
                                           pieces as DATA frames as they come, each back to on_sent once
                                           in frames, the last ending the stream. With Expect:
                                           100-continue the content waits for the server's 100 or
                                           expect_timeout_ms; a final answer first refuses it, the stream
                                           reset with CANCEL at the answer's end and the connection kept.
                                           CONNECT is refused (-EOPNOTSUPP). GOAWAY sends the streams the server
                                           did not take again on a new connection, as does
                                           REFUSED_STREAM; any other RST_STREAM fails its request with
                                           -(HTTPASM_ERROR_STREAM_RESET + the code) ((C5) HTTP_1_1_REQUIRED with
                                           -HTTPASM_ERROR_HTTP11_REQUIRED, a GOAWAY's too, whose streams do not
                                           go again then); a malformed answer fails with
                                           -(HTTPASM_ERROR_RULE + the rule), and what is on a connection
                                           whose server broke HTTP/2's rules with -(HTTPASM_ERROR_PROTOCOL +
                                           the code) (GOAWAY sent first). A request whose answer began goes
                                           again in no case. */
    HTTPASM_UPSTREAM_MEMBER_H3 = 4      /* (M5's client, C4a) HTTP/3 (RFC 9114) over QUIC by prior
                                           knowledge, the address's port UDP's, under the options'
                                           quic and tls_options: .NET's RequestVersionExact 3.0
                                           (C4c: with TLS beside it, the race above). Each
                                           worker keeps one connection to the member (more past the
                                           server's stream limit with
                                           HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS), its requests
                                           streams on it, and everything said above of an H2C
                                           member's - the wait for a stream, each stream's own response
                                           timeout, whole and streamed answers, cancels, GOAWAY,
                                           refused streams going again - holds for it. What differs:
                                           the QUIC handshake is the dial, inside connect_timeout_ms (a
                                           port nothing listens on is -ECONNREFUSED at once, where the
                                           network reports it; TLS's alert its code); a streamed body's
                                           window is the configuration's
                                           (quic->params.initial_max_stream_data_bidi_local), and
                                           octets a paused or absent reader left are held up to it; the
                                           request's body is not copied but read by QUIC until
                                           acknowledged - a lent one comes back as ever, what was not
                                           acknowledged then copied, an upload's pieces as
                                           httpasm_upstream_post_upload says -; and a connection with a
                                           stream open pings within a third of QUIC's idle timeout,
                                           whatever ping_delay_ms says, or the timeout would end a slow
                                           answer's connection (RFC 9114 5.1). A connection quiet to
                                           within a second of that timeout is not used again */
} httpasm_upstream_member_flags;
```

<a id="httpasm_upstream_flags"></a>

### `httpasm_upstream_flags`

```c
/* (M5's client, C1) How an upstream treats its failures, (C3a step 3) how many HTTP/2
 * connections it opens, and (C3c) when its HTTP/2 connections ping and which worker its posts go to
 * (httpasm_upstream_options.flags). */
typedef enum httpasm_upstream_flags {
    HTTPASM_UPSTREAM_FAIL_FAST = 1,     /* a failed dial - a connect refused or timed out, a TLS
                                           handshake cut short or timed out, (C5) no descriptor or no
                                           memory for a connection - fails its request at once
                                           with its own error, HTTPASM_ERROR_CONNECT added to an errno,
                                           and no member rests: a client's
                                           semantics, one origin and a dial per request that needs one
                                           (HttpAsmHandler's). Without it, a proxy's: the member rests
                                           fail_duration_ms and the request is tried elsewhere for
                                           try_duration_ms, then fails with -(HTTPASM_ERROR_CONNECT +
                                           ECONNREFUSED). (C4d) A
                                           connection more, beside others that serve, does neither
                                           when it fails (the two flags below) */
    HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS = 2, /* (M5's client, C3a step 3) .NET's
                                           EnableMultipleHttp2Connections: an H2C member's requests
                                           past its server's MAX_CONCURRENT_STREAMS open another
                                           connection on the worker, within max_connections; without
                                           it they wait for a stream on the one connection, failing
                                           with -ETIMEDOUT after response_timeout_ms. (C4d) One more
                                           is dialled at a time: requests that all came before the
                                           first opened go on from each to the next. A server that
                                           will not have it - it refuses, or is silent for
                                           connect_timeout_ms - costs them nothing more: they wait
                                           for a stream after all. Past max_connections the first
                                           stream that ends on any of them takes the oldest that
                                           waits, and one that closes makes room for another */
    HTTPASM_UPSTREAM_PING_ALWAYS = 4,   /* (C3c) .NET's HttpKeepAlivePingPolicy.Always (its
                                           default): with ping_delay_ms set, an HTTP/2 connection
                                           pings while idle too; without it (WithActiveRequests)
                                           only while a stream is open */
    HTTPASM_UPSTREAM_ONE_WORKER = 8,    /* (C3c) every post of this upstream (httpasm_upstream_post
                                           and its kin) goes to one worker of the posting server: a
                                           turn the upstream takes at its creation from a process-wide
                                           counter - upstreams spread over the workers -, modulo the
                                           server's worker count. Its members' HTTP/2 connections are
                                           then one per member (.NET's model, one per origin), where
                                           without it each worker that posts keeps its own. (C3e)
                                           Measured on four workers against .NET's handler, one per
                                           origin cost less CPU a request in every scenario; one per
                                           worker carried 1 MiB answers faster (four threads, not
                                           one) - HttpAsmHandler sets the flag by default. Footgun:
                                           that worker carries all of the upstream's requests - its
                                           thread their ceiling; past the server's stream limit add
                                           HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS. HTTP/1.1
                                           requests too: a TLS member offering h2 and http/1.1 whose
                                           server chooses http/1.1 carries them all on that worker,
                                           a connection each (HttpAsmHandler then sends the origin's
                                           requests to an upstream without the flag, as .NET's
                                           handler stops offering h2 to it); (C4d) a raced member's
                                           (H3 beside TLS) go to every worker by themselves from
                                           then on, each within its share of max_connections, until
                                           the member speaks HTTP/2 or HTTP/3 - (C5) where that share
                                           is 64 or more: with less they stay on the one worker, for
                                           a request waits for a connection of its worker's own,
                                           though another one's idles; and max_connections
                                           counts on that one worker, the member's every connection.
                                           httpasm_exchange_send stays on its exchange's worker */
    HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS = 16, /* (C4a) .NET's EnableMultipleHttp3Connections: an
                                           HTTP/3 member's requests past its server's stream limit
                                           (QUIC's MAX_STREAMS) open another connection on the worker,
                                           within max_connections; without it they wait for a stream */
    HTTPASM_UPSTREAM_NO_RESUMPTION = 32, /* (C4e) every HTTP/3 connection shakes hands in full and names
                                           no earlier one. Without it an upstream keeps what an HTTP/3
                                           member's connections are given for later ones - TLS's session
                                           tickets, QUIC's address tokens: in memory alone, eight of
                                           each a member at most, each used once -, and a later
                                           connection resumes a session: neither side signs or
                                           checks a certificate again (the server proved its own when
                                           the session began, seven days ago at most), the key
                                           exchange is made all the same, and a server that wants
                                           its client's address proven has the proof at once. For a
                                           client whose connections a server must not link: a ticket
                                           says that they are one client's. .NET's AllowTlsResume,
                                           false. TLS over TCP resumes nothing either way */
    HTTPASM_UPSTREAM_EARLY_DATA = 64    /* (C4e) requests that wait for an HTTP/3 connection to resume a
                                           session go in its early data (0-RTT), where the server's
                                           tickets allow that: their answers come a round trip sooner.
                                           GET, HEAD, OPTIONS and TRACE alone, and none with content.
                                           Footgun: early data can be replayed. Who watches the network
                                           can record it and send it to the server again, which may
                                           then process the request twice, or later than it was meant
                                           (RFC 9001 9.2, RFC 8470): set this where a GET changes
                                           nothing that matters; a proxy that sets it says so for
                                           every such request it forwards (RFC 8470 4). Nothing else
                                           changes: early data the server does not take is sent again
                                           after the handshake, a 425 (Too Early) answer never
                                           reaches the caller but has its request sent again then,
                                           and a dial that fails or loses its race gives its requests
                                           back. Only a request that carries Early-Data, which a
                                           proxy forwards for a client that sent it early, has the
                                           425 as its answer: it is that client's to send again
                                           (RFC 8470 5.2) */
} httpasm_upstream_flags;
```

<a id="httpasm_upstream_member"></a>

### `httpasm_upstream_member`

```c
/* One server an upstream's requests may go to (32 octets; 2026-12-18: 16, IPv4 alone, before). */
typedef struct httpasm_upstream_member {
    httpasm_address address;            /* IPv4 or IPv6, and its port (not 0) */
    httpasm_upstream_member_flags flags;
    uint32_t reserved;                  /* zero */
} httpasm_upstream_member;
```

<a id="httpasm_upstream_alternative_fn"></a>

### `httpasm_upstream_alternative_fn`

```c
/* (M5's client, C4c) An answer of a raced member's named an alternative on another host for its HTTP/3
 * (RFC 7838: Alt-Svc, or HTTP/2's ALTSVC frame): the first "h3" of the value, its max_age already less
 * the answer's Age and 30 days at most, its host not empty. The library has no resolver to ask in a
 * worker, so the caller resolves the host as it did the origin's and gives its address to
 * httpasm_upstream_alternative, at once or from any thread later; until then HTTP/3 goes to the
 * member's own address. Called on the worker that read the answer, with alternative valid during the
 * call alone: be quick. An origin says the same on every answer: a connection asks again after a
 * second at the earliest, and not while the alternative given is the one named, so remember what is
 * being resolved. context: the options' alternative_context. */
typedef void (*httpasm_upstream_alternative_fn)(void *context, httpasm_upstream *upstream, uint32_t member,
                                                const httpasm_alt_svc *alternative);
```

<a id="httpasm_upstream_proxy_kind"></a>

### `httpasm_upstream_proxy_kind`

```c
/* (M5's client, C5) How an upstream's members lead to the origin when they are proxies
 * (httpasm_upstream_options.proxy). A member is what is dialled, so its address is the proxy's then; its flags go on
 * saying what is spoken with the origin, and the options' tls and tls_options are the origin's still. Several members
 * are several proxies to one origin, which rest and take turns as ever. HTTP/3 goes through none of them. */
typedef enum httpasm_upstream_proxy_kind {
    HTTPASM_UPSTREAM_PROXY_FORWARD = 1, /* an HTTP proxy that reads each request and sends it on: the way to origins
                                           whose scheme is http. The request-line names the whole URI (RFC 9112
                                           3.2.2), "http://", the request's authority and its target, so requests to
                                           any origin share the connections, and one upstream serves them all. What
                                           the proxy answers for itself, a 407 (Proxy Authentication Required) too,
                                           comes to done() as any answer does. HTTP/1.1 alone: every member is
                                           HTTPASM_UPSTREAM_MEMBER_PLAIN */
    HTTPASM_UPSTREAM_PROXY_CONNECT = 2, /* an HTTP proxy that is asked for a tunnel (RFC 9110 9.3.6), which any 2xx
                                           opens. Whatever a member can speak goes through it, but HTTP/3 */
    HTTPASM_UPSTREAM_PROXY_SOCKS4 = 3,  /* a SOCKS 4 server: a tunnel to an IPv4 address */
    HTTPASM_UPSTREAM_PROXY_SOCKS4A = 4, /* SOCKS 4a: or to a name, which the server resolves */
    HTTPASM_UPSTREAM_PROXY_SOCKS5 = 5   /* SOCKS 5 (RFC 1928): to a name, an IPv4 or an IPv6 address */
} httpasm_upstream_proxy_kind;
```

<a id="httpasm_upstream_tunnel_fn"></a>

### `httpasm_upstream_tunnel_fn`

```c
/* (C5) What the way of a dial through an HTTP proxy asks of whoever has the credentials, and how it ended. Called on the worker,
 * each dial that gets as far as a CONNECT:
 *
 * Before each CONNECT, tunnel not 0: who has its Proxy-Authorization? answer is NULL for a dial's first; for each one after
 * it, the proxy's answer to the CONNECT before, which is no 2xx: its status and its fields, valid during the call alone,
 * its content read out before and dropped (body NULL). Return
 *   0  nobody: the first CONNECT goes with the options' authorization, or without one; a refusal stands, and the
 *      requests that wait for the tunnel hear -(HTTPASM_ERROR_PROXY_STATUS + its status);
 *   1  the value comes: httpasm_upstream_tunnel_authorize(server, tunnel, ...), from inside this call or any time
 *      later, from any thread. The dial waits for it, within its connect_timeout_ms. A proxy that closes meanwhile, or says
 *      something (a 408 to a client that is silent for too long), ends that connection alone: the CONNECT goes over a new one.
 * tunnel is a number for this one question, unlike any other in the process: a value that comes too late, twice or
 * never finds nothing and leaves nothing behind. answer's head.connection is the number of the question whose CONNECT it
 * refuses: what was begun with that one, as NTLM and Negotiate begin, goes on with this one, and several dials may be on
 * their way at once. HTTPASM_RESPONSE_HEAD_KEEP_ALIVE in answer's head.flags says that the next CONNECT goes on the same
 * connection - what a connection proves by itself, as NTLM does, holds there alone; without it the dial goes on over a new
 * one. A dial sends 16 CONNECTs at most: the last refusal stands.
 *
 * Once more, tunnel 0, when the way is over. answer's head.connection is the number of the dial's last question, and
 * nothing more comes of it: what was kept under it may go. answer's head.status says how: the 2xx that opened the tunnel,
 * with its fields (Proxy-Authentication-Info, or Negotiate's last token), or 0, no tunnel came of it - refused, failed, out of
 * time, or nobody wants it any more. Return 0. Anything else at a 2xx refuses the proxy, which did not prove who it is, say:
 * nothing goes into the tunnel, and the requests that wait for it hear -(HTTPASM_ERROR_PROXY + EACCES). It may come while a value is
 * still being made on another thread, and after the requests heard of their end.
 *
 * It may be called until every server whose workers carried the upstream's requests has stopped (httpasm_server_stop
 * returned), and not after: context has to last as long. Releasing the upstream ends no dial, and one of HTTP/2's outlives
 * the request that began it, by five seconds at most (connect_timeout_ms).
 *
 * Footgun: it runs inside the worker's loop, for several dials at once when several workers dial: be quick, and answer
 * from another thread what takes time. Return 1 without ever answering, and the dial holds its requests to the end of
 * its window (-(HTTPASM_ERROR_PROXY + ETIMEDOUT)). */
typedef int (*httpasm_upstream_tunnel_fn)(void *context, httpasm_upstream *upstream, uint64_t tunnel,
                                          const httpasm_client_response *answer);
```

<a id="httpasm_upstream_proxy"></a>

### `httpasm_upstream_proxy`

```c
/* (C5) An upstream's proxy (104 octets, struct id 118). Copied by httpasm_upstream_create, every octet its pointers
 * name too, but for the two TLS ones, which are kept as they are and must outlive the upstream. Zero what a kind does
 * not have: create refuses it (-EINVAL), as it refuses an origin, a field or a value that no request may have.
 * What a request hears when the way fails has HTTPASM_ERROR_PROXY in it (its block above has every code in words): nothing of it
 * was sent on that way. connect_timeout_ms covers the whole way, from the connect to the end of the origin's TLS
 * handshake. A proxy that is not reached, or closes, or is silent, is a failed dial (HTTPASM_UPSTREAM_FAIL_FAST, or
 * the member rests); one that refuses fails the requests that wait for the tunnel, for another connection would
 * hear the same.
 * The value, the user and the password are secrets to the library: no branch, address or system call depends on one,
 * and what held one is wiped before it is freed. */
typedef struct httpasm_upstream_proxy {
    httpasm_upstream_proxy_kind kind;
    uint32_t port;                      /* the origin's, 1 to 65535 (FORWARD: 0) */
    const uint8_t *host;                /* the origin's (FORWARD: NULL): a name, which the proxy resolves; an IPv4
                                           address; an IPv6 one in brackets. SOCKS 4 knows IPv4 addresses alone, and
                                           4a no IPv6 one */
    const uint8_t *authorization;       /* FORWARD, CONNECT: Proxy-Authorization's value ("Basic dXNlcjpwYXNz"),
                                           sent unasked: with every request that has no such field of its own, with
                                           every CONNECT for which on_tunnel brings no other. NULL: none */
    const uint8_t *user;                /* SOCKS 5: the user name, offered beside no authentication at all; SOCKS 4
                                           and 4a: the user id. NULL: none */
    const uint8_t *password;            /* SOCKS 5: the password. NULL: none */
    const httpasm_field *fields;        /* CONNECT: its other fields - User-Agent -, but Host and what the request
                                           writer owns, and Proxy-Authorization, which has its place above */
    uint32_t host_length;               /* 1 to 255 (FORWARD: 0) */
    uint32_t authorization_length;      /* 1 MiB at most */
    uint32_t user_length;               /* 255 at most */
    uint32_t password_length;           /* 255 at most, 0 without a user */
    uint32_t field_count;
    uint32_t reserved;                  /* zero */
    const httpasm_tls13_client_config *tls;  /* FORWARD, CONNECT: TLS to the proxy itself, below whatever is spoken
                                           with the origin; NULL: in the clear. Its ALPN list offers no h2: HTTP/1.1
                                           is what a proxy is asked in here. Footgun: a configuration with no trust
                                           store takes any certificate, and the proxy is told credentials */
    const httpasm_tls13_client_options *tls_options;  /* the proxy's name, for SNI and its certificate, as the
                                           options' is the origin's; NULL: none */
    httpasm_upstream_tunnel_fn on_tunnel;  /* CONNECT: asked before each one, told when the way is over; NULL: nobody is, and a
                                           refusal stands */
    void *tunnel_context;               /* its first argument, for as long as it may be called */
} httpasm_upstream_proxy;
```

<a id="httpasm_upstream_options"></a>

### `httpasm_upstream_options`

```c
/* An upstream's settings (120 octets: 72 in M5's C1, 80 with C2's expectation window, 88 with C3c's ping, 96 with
 * C4a's quic, 112 with C4c's on_alternative, 120 with C5's proxy).
 * A zero field takes its default. */
typedef struct httpasm_upstream_options {
    const httpasm_upstream_member *members;  /* copied by create */
    uint32_t member_count;              /* 1 to 64 */
    httpasm_upstream_policy policy;
    uint32_t connect_timeout_ms;        /* a dial that takes longer fails (the member rests);
                                           default 3000. (C5) HTTP/2's and HTTP/3's requests share
                                           one: when the request that began it is cancelled it goes
                                           on for the others, or for the next, but five seconds at
                                           most, as .NET's handler has it. Then it ends without
                                           failing: the member does not rest, and the requests that
                                           wait for it begin another, their own */
    uint32_t response_timeout_ms;       /* the response head must come within this of the request
                                           leaving, and a body must keep moving within it, the
                                           request's as well as the answer's; default 30000. (C5) A
                                           request has left once the server's kernel has it, not
                                           before: one of many megabytes to a server that takes them
                                           slowly has this long from its last octets on, for its
                                           answer's rest too, where that began before them */
    uint32_t keepalive_ms;              /* an idle connection closes after this; default 5000. (C5) Sooner
                                           where its server says how long it keeps one (an answer's
                                           Keep-Alive: timeout=N): a second before that, so that no
                                           request meets the server's close.
                                           Footgun: an activator that stops an idle application
                                           only once its connections close (fastrun's) is kept
                                           running by a longer one */
    uint32_t fail_duration_ms;          /* a member whose dial failed rests this long: no request
                                           tries it meanwhile, on any worker; default 30000 */
    uint32_t try_duration_ms;           /* while no member can take a request, it is tried again
                                           every 250 ms for this long, then fails with
                                           ECONNREFUSED, or with what this side lacked for a connection
                                           (HTTPASM_ERROR_CONNECT); default 5000. (M5's client, C5) One that a
                                           connection failed under goes again, where it may, for as
                                           long from its first attempt on: the time it waited for a
                                           connection or a stream before that does not count */
    uint32_t max_connections;           /* per member and worker, idle ones included: past it,
                                           requests wait for one (and fail with -ETIMEDOUT after
                                           response_timeout_ms); default 64. (M5's client, C5) An HTTP/2
                                           or HTTP/3 connection that takes no more requests, past
                                           lifetime_ms or sent away by its server (GOAWAY), stays
                                           open for the answers it still carries, and nothing waits
                                           for the end of those: where a member has no other, one
                                           more is opened. So of connections that take requests
                                           there are never more than this, and a server may see a
                                           few more for as long as such answers last */
    uint64_t max_response;              /* the largest answer read whole, its body's octets: past
                                           it, done() gets -EMSGSIZE. A Content-Length body's
                                           input grows once, to the message's end; any other
                                           doubles. Past 1 MiB it moves once into a mapping of
                                           its own, which then grows with mremap (no further
                                           copy). A connection going idle keeps an input of up to
                                           16 MiB while it is in use - an answer in the last
                                           second needed a quarter of it - and gives it back for
                                           16 KiB otherwise; default 64 MiB */
    const httpasm_tls13_client_config *tls;  /* (M5's client, C1) the TLS configuration of the members
                                           marked HTTPASM_UPSTREAM_MEMBER_TLS (required with one,
                                           NULL without: create's -EINVAL), its memory set by
                                           httpasm_tls13_client_config_init; kept by pointer, so it
                                           must outlive the upstream and every worker that uses it.
                                           Its trust store, when set, judges each server's chain
                                           against tls_options' server name. Footgun: a
                                           configuration with no trust store accepts any
                                           certificate - judging it is then the caller's */
    const httpasm_tls13_client_options *tls_options; /* (C1) every TLS connection's options: the
                                           server name sent (SNI) and the certificate must carry;
                                           kept by pointer, read at each dial; NULL: none (then a
                                           configuration with a trust store refuses to start:
                                           there is no name to judge the certificate by). Its
                                           session fields must be zero: TLS over TCP resumes no
                                           session, (C4e) HTTP/3's connections the upstream's own */
    uint32_t lifetime_ms;               /* (C1) a connection older than this from its dial closes once
                                           its answer came, never reused - kept idle no longer than
                                           its lifetime, and never taken from idle past it; 0: no
                                           limit (no default). Spreads a long-lived client's requests
                                           over the instances behind one address */
    uint32_t flags;                     /* (C1) httpasm_upstream_flags; any other bit: create's
                                           -EINVAL */
    uint32_t expect_timeout_ms;         /* (C2) how long a post that expects 100 (Continue) holds its
                                           body for the server's word (HTTPASM_REQUEST_EXPECT_CONTINUE:
                                           httpasm_upstream_post); default 1000, as .NET's
                                           Expect100ContinueTimeout. The server's 100 ends the wait at
                                           once; a server that never sends one (an HTTP/1.0 hop) costs
                                           every such request this much */
    uint32_t ping_delay_ms;             /* (C3c) an HTTP/2 connection from which nothing came for
                                           this long sends a PING (.NET's KeepAlivePingDelay) -
                                           only while a stream is open, unless
                                           HTTPASM_UPSTREAM_PING_ALWAYS; 0: no ping. HTTP/1.1
                                           connections never ping */
    uint32_t ping_timeout_ms;           /* (C3c) its ACK must come within this, else the connection
                                           fails -ETIMEDOUT - its requests failing, or going again
                                           where a broken connection's may (.NET's
                                           KeepAlivePingTimeout); default 20000. (C5) Behind a
                                           content that is still on its way it begins anew for as
                                           long as the server takes any of that: a slow line is no
                                           dead one */
    uint32_t quic_rest_ms;              /* (C4c) a raced member's HTTP/3 that failed is not tried
                                           again for this long, on any worker (the reserved word
                                           before); default 600000, .NET's 10 minutes. Shorter
                                           finds a network that lets UDP through again sooner, at
                                           a QUIC handshake for nothing each time it does not */
    const httpasm_quic_config *quic;    /* (C4a) the QUIC configuration of the members marked
                                           HTTPASM_UPSTREAM_MEMBER_H3 (required with one, NULL
                                           without: create's -EINVAL): a client's, filled by
                                           httpasm_quic_config_init - httpasm_quic_config_h3_client
                                           writes the library's own choices -, its tls_client offering
                                           "h3" over ALPN; kept by pointer, as tls. tls_options serve
                                           QUIC's handshake as they serve TLS's */
    httpasm_upstream_alternative_fn on_alternative;  /* (C4c) hears of an HTTP/3 alternative on another
                                           host than the origin's, to resolve it; NULL: such
                                           alternatives are passed over. Those on the origin's own
                                           host - another port - need no resolver, and are used
                                           either way */
    void *alternative_context;          /* its first argument */
    const httpasm_upstream_proxy *proxy;  /* (C5) the members are proxies, and lead to the origin as this says; NULL:
                                           they are the origin */
} httpasm_upstream_options;
```

<a id="httpasm_upstream_create"></a>

### `httpasm_upstream_create`

```c
/* An upstream with these settings, shared by every worker of every server that uses it. NULL
 * on failure with *error = -EINVAL (no members, more than 64, a port of 0, a family other than
 * AF_INET and AF_INET6, a member's reserved field set, a policy, a member kind or a flag not
 * known, (C1) TLS settings that do not agree, (C4a) QUIC's likewise, (C5) a proxy that is not as httpasm_upstream_proxy
 * wants it), -ENOMEM, or (C5) -EOPNOTSUPP: a member speaks HTTP/3, which no proxy here carries; error may be
 * NULL. */
httpasm_upstream *httpasm_upstream_create(const httpasm_upstream_options *options, int *error);
```

<a id="httpasm_upstream_destroy"></a>

### `httpasm_upstream_destroy`

```c
/* Releases the caller's reference to an upstream (create gave one). It is freed once nothing
 * holds it: no proxy routes to it (a proxy holds its own reference: httpasm_proxy_create and
 * _update), and no worker of a running server still has requests or connections on it - those
 * finish as usual, idle connections close at the end of their worker's turn, and the last
 * worker's release frees it (at the latest when the server stops). So a program may release an
 * upstream it handed to a proxy at once, or one a live swap replaced. Footgun: do not send to it
 * after this call (httpasm_exchange_send on a released upstream may use freed memory). NULL does
 * nothing. */
void httpasm_upstream_destroy(httpasm_upstream *upstream);
```

<a id="httpasm_upstream_in_use"></a>

### `httpasm_upstream_in_use`

```c
/* (M5's client, C5) Whether anything beside one owner's reference holds an upstream: 1 while a worker has a connection of
 * it - one that idles too, until its keep-alive closes it - or a request for it, while a post is on its way to a worker, and
 * while a proxy routes to it; else 0. For a program that reaches many servers and lets go of those it has nothing to ask any
 * more: once nobody can post to the upstream, a 0 is final. httpasm_upstream_destroy then frees it there and then, and what its
 * options named by pointer (tls, tls_options, quic) may go behind that call; released while it was in use it is freed by a
 * worker later, and those must outlive that. From any thread, while the caller holds its reference. NULL: 0. */
int httpasm_upstream_in_use(const httpasm_upstream *upstream);
```

<a id="httpasm_upstream_retire"></a>

### `httpasm_upstream_retire`

```c
/* (M5's client, C5) From now on no connection of an upstream is kept: those that idle close at the end of their worker's
 * next turn, every other one once the requests on it are over. Requests go on, and more may be sent and posted, each over a
 * new connection (one that a worker takes before that turn's end may still find an old one); a connection that is pinned waits
 * for its request as before. For a program that is done with an upstream while others of its threads still have requests under
 * way there: httpasm_upstream_destroy does the same, but nobody may send after it. server: its workers are woken to do it now;
 * NULL: nobody is, and each worker does it at its next turn, whatever that comes for (of several upstreams the last call may
 * wake them for all). There is no way back. From any thread, while the caller holds its reference and the server runs. Returns
 * 0, or -EINVAL for a NULL upstream. */
int httpasm_upstream_retire(httpasm_server *server, httpasm_upstream *upstream);
```

<a id="httpasm_upstream_field_limit"></a>

### `httpasm_upstream_field_limit`

```c
/* (M5's client, C5) How large a request's head a member's server takes, as the last connection to it heard: HTTP/2's
 * SETTINGS_MAX_HEADER_LIST_SIZE or HTTP/3's SETTINGS_MAX_FIELD_SECTION_SIZE, of a member that speaks both the smaller one, in the octets
 * that the two protocols count: each field's name and value and 32 more, the pseudo-fields' too. UINT64_MAX: no server said so yet,
 * or the last one named no limit; so for NULL, and for a member that the upstream does not have. A request past it ends with
 * -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT), and this is the number to tell whoever wrote it. Over HTTP/2 the first
 * requests on a new connection go by it too, for they leave before that server's own word comes; over HTTP/3 those in early data do, by
 * what came with their session (RFC 9114 7.2.4.2). From any thread, while the caller holds its reference. */
uint64_t httpasm_upstream_field_limit(const httpasm_upstream *upstream, uint32_t member);
```

<a id="httpasm_upstream_alternative"></a>

### `httpasm_upstream_alternative`

```c
/* (M5's client, C4c) Where a raced member's HTTP/3 is (RFC 7838), said by the caller: at address, for the
 * alternative's max_age (30 days at most), in place of the member's own address - what an answer's
 * Alt-Svc says by itself of the origin's own host - none named, or tls_options' identity, its server_name where that
 * is NULL -, and the answer to on_alternative for another's.
 * alternative: its protocol "h3"; its host and port are what Alt-Used says of it; address: where its
 * host resolved to, with the port to dial. TLS goes on sending the origin's name (tls_options) and
 * judging the certificate by it, whatever the host: an alternative that cannot prove itself the origin
 * is not used. Requests under way go on where they are; the next one starts a dial to the new address in
 * the background, and HTTP/3's connections to the one before close as their streams end. Both NULL: there
 * is no alternative, HTTP/3 is at the member's own address again.
 * From any thread, while the caller holds its reference. Returns 0, or -EINVAL: a NULL upstream or one
 * argument without the other, a member that is not raced, a protocol other than "h3", a port of 0 or
 * a family other than AF_INET and AF_INET6. */
int httpasm_upstream_alternative(httpasm_upstream *upstream, uint32_t member, const httpasm_alt_svc *alternative,
                                 const httpasm_address *address);
```

<a id="httpasm_upstream_network_changed"></a>

### `httpasm_upstream_network_changed`

```c
/* (M5's client, C4c) The machine's network changed: what the upstream learned on the one before goes.
 * Alternatives that did not say "persist=1" (RFC 7838 2.2), HTTP/3's rests - UDP may pass now -, and the
 * members' rests after failed dials. Open connections stay: one that broke with the network fails by its own
 * windows. From any thread, while the caller holds its reference; NULL does nothing. */
void httpasm_upstream_network_changed(httpasm_upstream *upstream);
```

```c
/* (M5's client, C5) Pinned connections. NTLM and Negotiate (RFC 4559) authenticate a connection, not a request: the
 * client's first token, the server's, and the client's second go over one, and nobody else's request may come between.
 * So a post may keep the connection that its answer came over, and the next post name it:
 *
 *   1. Post every request that these schemes may have to answer for with HTTPASM_REQUEST_PIN.
 *   2. An answer that is their challenge - a 401 whose WWW-Authenticate, or a 407 whose Proxy-Authenticate, offers one of
 *      the two - pins its connection: its head's connection is a number, not 0. Once that answer is whole, to done() or
 *      with its body's last call, a drained one's too, the connection waits, and no other request goes over it.
 *   3. Post the next message with that number in its connection, and HTTPASM_REQUEST_PIN again, for its answer may be
 *      one more challenge. It goes over that connection, or over none: done() hears -ENOTCONN when the connection is
 *      gone, -EBUSY when the answer that named it is not whole yet, and nothing was sent. It never goes elsewhere, for a
 *      second token means nothing to a connection that did not see the first.
 *   4. The server's last word pins too: an answer with a token of one of the two in its WWW-Authenticate or its
 *      Proxy-Authenticate, whatever its status. With it the server proves that it is who it says (Kerberos' mutual
 *      authentication), and nobody else's request goes over the connection before that was judged. So whoever gets a number
 *      has to let go of it. The proof is right, or there is no answer to a challenge: httpasm_upstream_unpin gives
 *      the connection back. The proof is wrong, or the conversation breaks off in its middle: httpasm_upstream_unpin_close
 *      closes it. Both from the head on, inside the callback too.
 *   5. Any other answer pins nothing, one that only offers the two schemes under another status either: its connection
 *      goes back to its pool, as ever.
 *
 * The head's connection is 0, and the next message goes wherever a request goes, when the answer closes its connection,
 * when the request asked for that (HTTPASM_REQUEST_CLOSE), over HTTP/2 and HTTP/3, and while the server stops. A
 * connection that waits counts among its member's (max_connections), but the request that names it needs no room. The
 * wait ends by itself when the origin closes the connection, when the server whose worker keeps it stops, at that
 * worker's next turn after the upstream's last owner released it, and after response_timeout_ms or two minutes, whichever
 * is less; lifetime_ms does not end it.
 * A request that expects 100 (Continue) and hears such a challenge instead sends its content all the same, whatever its
 * length, for the connection to live on; after any other final answer, a last word too, the content stays, and the
 * connection closes.
 *
 * Footgun: a connection that was authenticated speaks for its user with every later request, and it goes back to a pool
 * that all the upstream's requests share. So they must all be that user's. Where they are not, send the last message
 * with HTTPASM_REQUEST_CLOSE. */
```

<a id="httpasm_upstream_unpin"></a>

### `httpasm_upstream_unpin`

```c
/* Gives a pinned connection back to its pool, from any thread: nobody will name it. One whose answer is still on its way
 * goes back when that is whole; one past its lifetime closes; one that is gone already: nothing happens. Returns 0;
 * -EINVAL (a NULL server, or a number that no answer of it can have had); -ECANCELED (the server is not running: its
 * connections closed); -ENOMEM (the connection closes when its wait ends). Footgun: the server must outlive the call, as
 * for a post. */
int httpasm_upstream_unpin(httpasm_server *server, uint64_t connection);
```

<a id="httpasm_upstream_unpin_close"></a>

### `httpasm_upstream_unpin_close`

```c
/* Closes a pinned connection instead, from any thread: at once where it waits; where its answer is still on its way, when
 * that is whole, and its reader hears nothing of it. For a server whose last word does not prove who it is, and for a
 * conversation that nobody goes on with: given back, the connection would be the next request's, which would take that
 * server's word for granted, or be a stranger among somebody's messages. Whoever waits for room has its place. Returns
 * and footgun: as httpasm_upstream_unpin. */
int httpasm_upstream_unpin_close(httpasm_server *server, uint64_t connection);
```

<a id="httpasm_upstream_end_point"></a>

### `httpasm_upstream_end_point`

```c
/* What binds a token to the TLS connection an answer came over (httpasm_tls_server_end_point, of the certificate its
 * server showed), inside the callback that brought it: done() or head() for a request with HTTPASM_REQUEST_PIN, pinned
 * or not - or on_tunnel for the proxy's answer, whose connection is the one to the proxy. Returns the octets written, 32, 48 or
 * 64; 0: nothing binds, for the connection is in the clear, or HTTP/2's or HTTP/3's, or the certificate gives none.
 * Footgun: not after the callback returned: the connection that answer points to may be gone. */
int httpasm_upstream_end_point(const httpasm_client_response *answer, uint8_t out[64]);
```

<a id="httpasm_upstream_tunnel_authorize"></a>

### `httpasm_upstream_tunnel_authorize`

```c
/* (M5's client, C5) The answer to on_tunnel's question tunnel, for which it returned 1: Proxy-Authorization's value for
 * the CONNECT that waits for it (copied: the caller's may go), or NULL: none after all, as if on_tunnel had returned 0. From any
 * thread, on_tunnel's own call included; server is the one whose worker asks. What becomes of it the requests
 * tell: a dial that ended meanwhile - its window passed, its requests were cancelled, the server stopped - or
 * was answered already takes nothing, and that is no error. Returns 0; -EINVAL (a NULL server, a number that is none, a
 * value of no octets, of more than 1 MiB, or with an octet no field value may have: a control character but HTAB,
 * whitespace at an end); -ECANCELED (the server is not running); -ENOMEM (nothing posted: the dial waits on).
 * Footgun: the server must outlive the call, as for a post. */
int httpasm_upstream_tunnel_authorize(httpasm_server *server, uint64_t tunnel, const uint8_t *value, size_t length);
```

<a id="httpasm_upstream_done"></a>

### `httpasm_upstream_done`

```c
/* The answer to httpasm_exchange_send, on the exchange's own worker. response: the whole
 * answer (1xx skipped; the body decoded, a chunked body's trailers apart), its pointers valid
 * only until done() returns; or NULL with error < 0:
 *   -(HTTPASM_ERROR_CONNECT + an errno)  (M5's client, C5) no connection to the origin came of it, and the request may go again,
 *                  whatever its method: the dial's own error, what this side lacked for one (EMFILE, say), or ECONNREFUSED: no
 *                  member could take it within try_duration_ms
 *   -ETIMEDOUT     the response head, or a body's next octets, did not come in time (or the
 *                  request waited past response_timeout_ms for a connection - (C3a step 3) to
 *                  an HTTP/2 member, for a stream)
 *   -ECONNRESET    the upstream closed or reset the connection before the answer was whole - (C5) or that happened to a request
 *                  that could go again, and the servers it went to then refused it as -EAGAIN below says: the first may have
 *                  done what it asks for
 *   -EPIPE         the same, met by a send
 *   -(HTTPASM_ERROR_STREAM_RESET, HTTPASM_ERROR_CONNECTION_ENDED or HTTPASM_ERROR_PROTOCOL + an error code)  (M5's client, C5)
 *                  over HTTP/2 or HTTP/3: the upstream broke the request off or ended the connection, or broke the
 *                  protocol's rules, by that code
 *   -EMSGSIZE      the answer is larger than max_response
 *   -(HTTPASM_ERROR_PROXY + ...)  (M5's client, C5) the way through a proxy failed: the request may go another way
 *   -(HTTPASM_ERROR_RULE + a rule's HTTPASM_ERROR_*)  an invalid answer (its framing, its head, an interim 101, more
 *                  than 64 KiB of 1xx before it: HTTPASM_ERROR_HEAD_TOO_LARGE)
 *   -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT)  (M5's client, C5) over HTTP/2 or HTTP/3: the request's fields come to
 *                  more than the server takes (httpasm_upstream_field_limit says how much that is): nothing was sent, and
 *                  the connection serves the others
 *   -EAGAIN        (M5's client, C5) every server it went to over HTTP/2 or HTTP/3 said that it had not processed it, the
 *                  first and three more, however long each took to say so - or the first alone, for an upload whose content its
 *                  caller has (httpasm_upstream_post_upload): it may safely be sent again, whatever its method
 *   -HTTPASM_ERROR_HTTP11_REQUIRED (M5's client, C5) the server wants the request over HTTP/1.1
 *   -ENOTCONN, -EBUSY (C5) the pinned connection the request named is gone, or its answer is not
 *                  whole yet: nothing was sent
 *   -ENOMEM, -ECANCELED (the server stopped first)
 * The exchange may be answered here (httpasm_exchange_respond applies at once) or sent on again
 * (httpasm_exchange_send). A done() that does neither leaves it deferred, to be answered later
 * from any thread as httpasm_exchange_defer's are. Footgun: an exchange whose client is gone
 * (a closed connection, a reset stream) still comes to done(), and its memory stays until it is
 * answered: always answer. (M5's client, C5) One whose answer finds no memory (-ENOMEM) too: a status
 * alone needs none here (httpasm_exchange_respond), and a done() that gives up instead leaves its
 * client waiting, for no deadline of the server's ends that. After answering, the exchange may already
 * be freed: do not touch it again. */
typedef void (*httpasm_upstream_done)(void *context, httpasm_exchange *exchange,
                                      const httpasm_client_response *response, int error);
```

<a id="httpasm_exchange_send"></a>

### `httpasm_exchange_send`

```c
/* Sends a request to the upstream for this exchange and returns at once: inside the exchange's
 * handler, or inside a done() of its own (to try another upstream). The request is written by
 * httpasm_h1_write_request (method, target, authority as Host, fields; Content-Length set by
 * this call from length, or 0 for POST, PUT and PATCH; HTTPASM_REQUEST_CLOSE kept) and copied
 * with body[0..length): the caller's request and body may be freed when this returns. From then
 * on the exchange is deferred for its connection and answerable only in done(): another
 * thread's httpasm_exchange_respond gets -EINVAL. done() never runs before this returns.
 * Requests are retried on another connection only when they provably never left (the dial
 * failed, or a kept-alive connection was found closed first), when an HTTP/2 or HTTP/3 server said
 * that it had not processed them (REFUSED_STREAM, a GOAWAY, H3_REQUEST_REJECTED: three times
 * more at most, then -EAGAIN; at once the first time, 40 ms behind the second such word and
 * 160 behind the third, or as soon as that connection takes no more), or when an idempotent request
 * (RFC 9110 9.2.2) was sent on a reused connection that closed before any octet of the answer
 * came (RFC 9112 9.3.1). Returns 0; -EINVAL (not in its handler or done(), a NULL argument);
 * -EOPNOTSUPP (an exchange over QUIC - HTTP/3, hq-interop - not served yet: nothing sent, the
 * exchange unchanged); -(HTTPASM_ERROR_RULE + a rule) (the request writer refused it: nothing sent, the
 * exchange unchanged); -ENOMEM. */
int httpasm_exchange_send(httpasm_exchange *exchange, httpasm_upstream *upstream,
                          const httpasm_request *request, const uint8_t *body, size_t length,
                          httpasm_upstream_done done, void *context);
```

<a id="httpasm_upstream_post"></a>

### `httpasm_upstream_post`

```c
/* (M5's client, phase C0) Posts a request to one of a server's workers from any thread - usually a server that never
 * listens (HTTPASM_SERVER_NO_LISTEN), whose workers exist for this: an asynchronous client engine. The request is
 * framed and copied here as httpasm_exchange_send frames it (the caller's request and body may go when this returns),
 * handed to a worker (each keeps its own connections to every upstream) - (C5) one where a connection to this upstream
 * idles, or the next in turn; (C3c) under HTTPASM_UPSTREAM_ONE_WORKER the upstream's own -, which wakes only if it
 * sleeps, sends it over its pooled connections and calls done(context, NULL, response, error) on itself - the
 * exchange argument NULL, the response's pointers valid until done returns; never before this returns, never on the
 * caller's thread. The upstream gains a reference for the post: the caller may release it at once. done is called
 * exactly once for every post that returned 0: a stop lets requests already on their way finish within its grace and
 * ends the rest - and any posted while it runs, which the worker takes and ends - with -ECANCELED in done; a post that
 * races a stop either lands before the worker's end (and hears -ECANCELED in done) or is refused here. Returns 0;
 * -EINVAL (a NULL argument, a body pointer missing for a length); -ECANCELED (the server is not running - never
 * started, or stopped - or that worker already ended: nothing posted, done never called); -(HTTPASM_ERROR_RULE + a rule) (the
 * writer refused the request: nothing posted, done never called); -ENOMEM.
 * (M5's client, C5) Each post goes for an idle HTTP/1.1 connection of its own, whichever worker has it, while there is
 * one: so one request after the other keeps to one connection, however many workers the server has, and as many at once
 * as connections idle open none. A connection idles from the moment its answer's end is told: a post from inside done(),
 * or from inside a streamed body's last on_body, finds it. That is a hint and no promise: where the server closed the
 * connection meanwhile the request dials, as it would have in its turn. One that is pinned, and one that requests of
 * its worker wait for (max_connections), is nobody's to go for. Footgun: servers that share an upstream go for each
 * other's connections too, and dial beside them; give each an upstream of its own.
 * (C2: the owner's pick of 2026-12-18, "The rest of C2") HTTPASM_REQUEST_EXPECT_CONTINUE in the request's flags -
 * kept as HTTPASM_REQUEST_CLOSE is, and (C5) _CONTENT_LENGTH, no other but _PIN - with content (a length above 0; for an upload, unknown or above
 * 0): the head leaves alone, with Expect: 100-continue, and the body follows once the server's 100 (Continue) came
 * or the upstream's expect_timeout_ms passed, as .NET's handler sends it. A final answer that comes first is the
 * request's answer: the body is never sent, and the connection closes after the answer (the server may still wait
 * for that body) - where .NET's handler sends a small body, or any body after a success, to keep its connection.
 * Without content the flag is dropped (RFC 9110 10.1.1: no expectation without content). A request repeated on
 * another connection after its body was released sends it at once (RFC 9110 10.1.1 lets a client).
 * (M5's client, C5) HTTPASM_REQUEST_PIN is kept too, and the request's connection: "Pinned connections" says of both. A
 * connection that is no number of this server's: -EINVAL.
 * (C5) A request's own Authorization or Proxy-Authorization is a secret to the library: every copy of the request's head that it makes, HTTP/2's
 * and HTTP/3's among them, is wiped before its memory serves anything else, however the request ends and whichever way it was sent - here, by
 * httpasm_exchange_send or through the blocking client. Footgun: that holds for these two fields alone. A cookie, or a key in a field of a service's
 * own, may stay in memory that was freed; and the value the caller passed is the caller's to wipe.
 * Footgun: httpasm_server_destroy frees the workers - a post that may run during or after it reads freed memory;
 * stop the server, and let every posting thread finish its call, before destroying it. Only on a worker that ends
 * through a failed start does done run on another thread: the one that called httpasm_server_start (only a post held
 * up across a stop and that start can be there). */
int httpasm_upstream_post(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                          const uint8_t *body, size_t length, httpasm_upstream_done done, void *context);
```

<a id="httpasm_upstream_post_borrowed"></a>

### `httpasm_upstream_post_borrowed`

```c
/* (M5's client, C1) httpasm_upstream_post with the body lent rather than copied: the request's head is serialized
 * here (the request may go when this returns), and the worker sends head and body with one sendmsg from the caller's
 * memory - no copy of the body anywhere before the kernel's. The body must stay allocated and unchanged until done()
 * runs: every attempt reads it from there, a retry on another connection included. Measured on a 1 MiB upload, a
 * lent body cost half a copied one's CPU; a body of a few KiB costs about what its copy does. The same arguments,
 * results and refusals as httpasm_upstream_post; a refused post leaves the body unread.
 * Footgun: a body freed or changed before done() is sent freed or changed - lend only what nothing else writes. */
int httpasm_upstream_post_borrowed(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                                   const uint8_t *body, size_t length, httpasm_upstream_done done, void *context);
```

<a id="httpasm_upstream_cancel"></a>

### `httpasm_upstream_cancel`

```c
/* (M5's client, C1) Ends a posted request early, from any thread: the worker that holds the request whose done()
 * would get this context drops it from its pool's wait for a connection, or closes the connection it is on - dialing,
 * sending, or awaiting its answer: the upstream sees the request cut short - and calls done(context, NULL, NULL,
 * -ECANCELED) on itself; a lent body is the caller's again from then. The cancel is posted to every worker, as a
 * request is posted, and each takes it after the posts that came before it - so a cancel made after its post returned
 * always finds the request unless it ended first; a request already answered or failed is left as it is, done() as
 * it came - (C4h) a streamed answer only once on_body told its final status: whatever of it still waits for its reader, a
 * cancel ends it. Returns 0; -EINVAL (a NULL argument); -ECANCELED (the server is not running: a stop ends every request
 * itself); -ENOMEM (nothing done: the request goes on to its own end).
 * Footgun: the context is the request's key - reuse one only once its done() ran and its last cancel returned, or a
 * cancel may end the request that has it next; the server must outlive the call, as for a post. */
int httpasm_upstream_cancel(httpasm_server *server, void *context);
```

<a id="httpasm_upstream_stream"></a>

### `httpasm_upstream_stream`

```c
/* (M5's client, C2) A streamed answer's body on its way: the handle httpasm_upstream_post_streamed's head callback
 * gives, valid until the body's final status (httpasm_upstream_body) - opaque. */
typedef struct httpasm_upstream_stream httpasm_upstream_stream;
```

<a id="httpasm_upstream_head"></a>

### `httpasm_upstream_head`

```c
/* (C2) A streamed post's head, on the worker: stream names the body still on its way - response's head whole, its body
 * NULL and body_length 0, every pointer valid until this returns - or is NULL when no body follows: the answer came
 * whole with its head (response as httpasm_upstream_done gets it, the body in it) or failed (response NULL, error < 0,
 * as done()'s errors). Copy what is kept: the head's octets are the input's, reused for the body once this returns. */
typedef void (*httpasm_upstream_head)(void *context, httpasm_upstream_stream *stream,
                                      const httpasm_client_response *response, int error);
```

<a id="httpasm_upstream_body"></a>

### `httpasm_upstream_body`

```c
/* (C2) A streamed body's octets, on the worker: octets[0..length), valid until it returns, and status 0 (more to come),
 * 1 (the body's end: no call follows) or < 0 (the body failed - -ECONNRESET, -ETIMEDOUT, -ECANCELED, -EMSGSIZE,
 * -(HTTPASM_ERROR_RULE + a rule), (C5) an HTTP/2 or HTTP/3 error code behind HTTPASM_ERROR_STREAM_RESET and its two neighbours: no
 * call follows). Pushed (the post without HTTPASM_UPSTREAM_STREAM_PULL): called as the worker
 * decodes the body, each time with what is there; a nonzero return pauses the connection's reads until
 * httpasm_upstream_resume (the return of a call with status != 0 is not read). Pulled: called once for each
 * httpasm_upstream_read, octets that read's buffer and length what was put in it - and once with no read waiting
 * (octets NULL) for a cancel's or a stop's final status. (C5) Trailer fields that came behind the body are told in the
 * call with status 1, to whoever asks there: httpasm_upstream_trailers. */
typedef int (*httpasm_upstream_body)(void *context, const uint8_t *octets, size_t length, int status);
```

<a id="httpasm_upstream_trailers"></a>

### `httpasm_upstream_trailers`

```c
/* (M5's client, C5) The trailer fields behind a streamed body: those of HTTP/1.1's last chunk, or HTTP/2's and HTTP/3's
 * HEADERS behind the DATA. gRPC says there, and nowhere else, whether a call succeeded (grpc-status). For on_body's
 * call with status 1: *count records, each flagged HTTPASM_FIELD_FLAG_TRAILER, valid with everything they point at until
 * that call returns; NULL and 0 where none came - and before the body's end, for a body that failed and for a NULL stream too. count
 * may be NULL. (An answer that head() gets whole has them in its response.) A section that breaks its version's rules
 * fails the body, -(HTTPASM_ERROR_RULE + the rule), and tells none. After a drain (httpasm_upstream_drain) they are there
 * where the worker read that far.
 * Footgun: that call is the only place: the stream's record is freed once it returned, and a question from another
 * thread, or later, reads freed memory. Copy what is kept.
 * Footgun: a trailer is no field of the head that came late. Whoever adds them to the head's lets a server change what was decided by
 * those - a length, a cache's rule, a cookie -: RFC 9110 6.5.1 allows it only for a field whose definition does. */
const httpasm_field *httpasm_upstream_trailers(const httpasm_upstream_stream *stream, uint32_t *count);
```

```c
#define HTTPASM_UPSTREAM_STREAM_PULL  1u   /* (C2) pulled reads: nothing is read past the head until a read lends its
                                              buffer (httpasm_upstream_read); without it, pushed chunks */
#define HTTPASM_UPSTREAM_READ_FILL    1u   /* (C2) httpasm_upstream_read's flag: answered only once the buffer is
                                              full, the body ended or it failed */
#define HTTPASM_UPSTREAM_STREAM_LENT  2u   /* (C2) the request's body lent until the answer's head (or its final
                                              failure), as httpasm_upstream_post_borrowed lends it; copied without */
```

<a id="httpasm_upstream_post_streamed"></a>

### `httpasm_upstream_post_streamed`

```c
/* (M5's client, C2: the owner's pick of 2026-12-17, "measure both") httpasm_upstream_post whose answer streams: head()
 * as soon as the answer's head is whole, then the body as it comes - pushed to on_body as the worker decodes it, or
 * (HTTPASM_UPSTREAM_STREAM_PULL) pulled into the buffers httpasm_upstream_read lends. An answer whose whole body came
 * with its head goes to head() whole, stream NULL, as httpasm_upstream_done would get it: nothing streams. A streamed
 * body is not bounded by the upstream's max_response (it bounds the answers held whole): the reader holds the body, the
 * library one input of it at most: 64 KiB, or over HTTP/2 and HTTP/3 what the server may send ahead of the reader. Before the head, a request is retried and cancelled as a post is; after
 * it, a failure and a cancel (httpasm_upstream_cancel, the same context) end the body with that status in on_body, and
 * a stop lets it go on within its grace, then ends it (-ECANCELED). No resume or read may follow the stream's final
 * status: serialize them with on_body's final call - one racing it may touch the record after its free. Returns as
 * httpasm_upstream_post; -EINVAL also for a NULL head or on_body, or a flag not known.
 * (C3a step 2) To an HTTP/2 member (HTTPASM_UPSTREAM_MEMBER_H2C) the body comes from its stream's frames: pushed, each
 * DATA frame's octets as they came; pulled, straight into the read waiting (or held for the next). (C4h) How far the server
 * may send ahead of the reader: next to it the stream's window, 64 KiB, and what the read that waits has room for; from a
 * millisecond away 1 MiB, and up to 16 MiB while it waits for more, for a window a round trip is all that comes. It may send more
 * only as the reader takes octets, or lends room for them, so a reader that waits - paused, or no read lent - holds
 * that stream's server alone, the connection and its other streams going on, and holds no response timeout. A body
 * whose end, or failure, came while its reader waited stays with the octets held: the reader gets them, then the end
 * - status 1 with the last ones, or the failure on its own (a fill read short of full gets the failure, its octets
 * dropped). A cancel ends such a body too, as it ends any whose final status was not told yet: -ECANCELED, what is held
 * dropped.
 * (C3e) "Came with its head" over HTTP/2: the frames right after the head in the read that brought it are its stream's
 * DATA alone, its data in one frame at most, the last with END_STREAM - and the request's own content has all gone (a
 * GET's at its HEADERS): head() gets it whole, the body lent from the connection's input until it returns. Measured on
 * small answers against .NET's handler, streaming such a body cost a read posted back and an on_body call each time.
 * (C5) Its trailers may be behind the data in that read, one HEADERS frame that ends the stream: so a server answers a unary
 * gRPC call. Then too head() gets it whole, with them in the response - but for data past max_response, which streams. HTTP/3's
 * answers go by the same rules.
 * Footgun: pushed, on_body's octets come as fast as the server sends - copy and return, or pause; a pause holds the
 * connection, which the server's own sending then waits on. */
int httpasm_upstream_post_streamed(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                                   const uint8_t *body, size_t length, uint32_t flags, httpasm_upstream_head head,
                                   httpasm_upstream_body on_body, void *context);
```

<a id="httpasm_upstream_resume"></a>

### `httpasm_upstream_resume`

```c
/* (C2) Pushed: reads on after on_body asked to pause. Only while paused: a paused connection is not read and nothing on
 * it is looked at - a reset that came meanwhile is met after this resume, behind the octets the kernel holds (a cancel
 * or a stop ends the body at once). From any thread; once per pause. Returns 0; -EINVAL (a NULL argument, or a pulled
 * stream); -EBUSY (a resume or read of this stream is already on its way); -ECANCELED (its worker ended: a caller's
 * mistake, past the final status). */
int httpasm_upstream_resume(httpasm_server *server, httpasm_upstream_stream *stream);
```

<a id="httpasm_upstream_read"></a>

### `httpasm_upstream_read`

```c
/* (C2) Pulled: lends buffer[0..capacity) for the body's next octets; on_body then gets them on the worker - as many as
 * came, at least one, or status 1 at the end (with any last octets) or < 0. With HTTPASM_UPSTREAM_READ_FILL the read
 * is answered only once its buffer is full, the body ended (status 1, the octets that came) or it failed: a whole body
 * read into one buffer in one answer - what a caller that buffers the body wants (the read waits for the octets the
 * server has not sent yet, within the response timeout). A body of known length is read from the socket straight into the
 * buffer, (C5) or opened into it from its TLS records; a chunked one, and one that ends with the connection, are copied out of the
 * connection's input. (C4h; over HTTP/1.1 since C5) A read gets all that came for it in one turn of the connection, many chunks, records,
 * frames or datagrams, and next to an HTTP/2 server its room is what the server may send: lend a large buffer (a long body read in
 * 256 KiB costs a fraction of one read in 16). What came before the connection failed is such an answer too, with status 0: the
 * failure is the next read's (a fill read short of full gets the failure alone). Octets that break HTTP/1.1's framing, a chunk
 * without a size, are refused with whatever came in one receive with them, good chunks too. One read at a time;
 * between reads nothing is read (nor looked at, as for a pause), so the server's sending waits in TCP for a reader
 * that waits. From any thread. The buffer must stay until on_body returns. Returns 0; -EINVAL (a NULL argument,
 * capacity 0, a flag not known, or a pushed stream); -EBUSY (a read is already on its way); -ECANCELED (its worker
 * ended: a caller's mistake, past the final status). */
int httpasm_upstream_read(httpasm_server *server, httpasm_upstream_stream *stream, uint8_t *buffer, size_t capacity,
                          uint32_t flags);
```

<a id="httpasm_upstream_drain"></a>

### `httpasm_upstream_drain`

```c
/* (C2: the owner's pick of 2026-12-18, "Drain, then reuse") Gives the body up before its end, from any thread, and
 * keeps its connection when that is cheap: the worker reads the rest and drops it - no more than max of the body's
 * octets (those it holds included; framing and TLS records not counted), within timeout_ms - and the connection then
 * goes back to its pool as any answer's does. on_body's final call says how it went: status 1 with no octets when the
 * body ended within both; else a failure, the connection closed: -EMSGSIZE (more was left than max - known at once
 * for a Content-Length body, met on the way for a chunked one), -ECANCELED (a body delimited by the close, whose end
 * is the close: nothing to keep; or a read the worker took and had not answered - a drain made while a read was on
 * its way ends the stream as a cancel does, that read answered with the status), -ETIMEDOUT (timeout_ms passed
 * first), or the error the connection met. Pulled or pushed; on_body gets no octets once the worker took the drain
 * (a pushed body's chunks may come until then). max 0 keeps only a connection whose body has nothing left;
 * SocketsHttpHandler's own limits are 1 MiB within 2 s (MaxResponseDrainSize, ResponseDrainTimeout). No call on the
 * stream may follow a drain. (C3a step 2) Over HTTP/2 nothing is read: the connection stays whatever one stream does, so
 * the stream is reset (RST_STREAM CANCEL), what it holds dropped, and the final status comes at once - 1 whatever max
 * and timeout_ms, or the failure a body whose end came first waited with (a read taken: -ECANCELED, as above).
 * Returns 0; -EINVAL (a NULL argument); -EBUSY (a resume or read of this stream was posted and not taken yet);
 * -ECANCELED (its worker ended: a caller's mistake, past the final status). */
int httpasm_upstream_drain(httpasm_server *server, httpasm_upstream_stream *stream, size_t max, uint32_t timeout_ms);
```

<a id="httpasm_upstream_piece"></a>

### `httpasm_upstream_piece`

```c
/* (C2: the owner's pick of 2026-12-18, "The rest of C2") A piece of a request body that streams
 * (httpasm_upstream_post_upload): the caller's memory - the struct and its octets both - lent to the library from
 * httpasm_upstream_send until on_sent gives it back. */
typedef struct httpasm_upstream_piece {
    void *library[3];           /* the library's while the piece is lent: its links on the worker */
    const uint8_t *octets;      /* the piece's octets (NULL only with a length of 0) */
    size_t length;
    uint32_t flags;             /* HTTPASM_UPSTREAM_PIECE_LAST: the body ends with this piece (any length, 0 too) */
    uint32_t reserved;          /* 0 */
} httpasm_upstream_piece;
```

```c
#define HTTPASM_UPSTREAM_PIECE_LAST      1u            /* (C2) httpasm_upstream_piece's flag: the body's last piece */
#define HTTPASM_UPSTREAM_LENGTH_UNKNOWN  ((size_t)-1)  /* (C2) httpasm_upstream_post_upload's length: chunked */
```

<a id="httpasm_upstream_sent"></a>

### `httpasm_upstream_sent`

```c
/* (C2) A lent piece given back, on the worker: status 0 once its octets left (over TLS, once sealed into records; (C3b)
 * over HTTP/2, once copied into the stream's DATA frames; (C4b) over HTTP/3, once the server acknowledged them, but a
 * small piece's once copied: httpasm_upstream_post_upload), < 0 when the upload ended without them - the upload's
 * failure, -ECANCELED for a piece that reached an upload already ended (or one whose body a final answer refused, or
 * (C3b) over HTTP/2 one held when the answer ended first), -EINVAL for one after the last piece. The piece and its
 * octets are the caller's again in this call. (C2: Expect: 100-continue) piece NULL, status 0: an upload that
 * expects 100 (Continue) may send its body now - the server's 100 came, or expect_timeout_ms passed - called once,
 * before any piece's own on_sent, and never when a final answer came first. */
typedef void (*httpasm_upstream_sent)(void *context, httpasm_upstream_piece *piece, int status);
```

<a id="httpasm_upstream_post_upload"></a>

### `httpasm_upstream_post_upload`

```c
/* (C2: the owner's pick of 2026-12-18, "The rest of C2": streamed uploads) httpasm_upstream_post_streamed whose
 * request body follows the post in pieces (httpasm_upstream_send): framed by length (Content-Length) when it is known -
 * the pieces must add up to it exactly - or chunked for HTTPASM_UPSTREAM_LENGTH_UNKNOWN. *stream is the upload's handle
 * at once, and the one head() names when the answer's body streams; flags as post_streamed's for the answer
 * (HTTPASM_UPSTREAM_STREAM_PULL). The worker writes the head as soon as it has a connection, then each piece in the
 * order sent as it comes, giving each back to on_sent once its octets left, and reads the answer once the last piece
 * left; between pieces the connection waits for nothing, with no timer (the caller's own bounds the wait). A failure
 * ends the upload with head()'s error, the pieces it holds given back first with the same status: a body longer or
 * shorter than length (-EMSGSIZE), the connection's, a cancel's (httpasm_upstream_cancel, the same context). Before
 * its head left a request is retried as a post is; once it began to leave, never. Returns as
 * httpasm_upstream_post_streamed; -EINVAL also for a NULL on_sent or stream, or a flag but
 * HTTPASM_UPSTREAM_STREAM_PULL; *stream is NULL unless 0 is returned.
 * Footgun: no send may follow the upload's final status (head()'s error, or its answer's body's final status) - a
 * caller serializes its sends with those callbacks, as with reads - and every piece lent comes back through on_sent,
 * a failure's too: keep its memory until then. (C2: Expect: 100-continue) With HTTPASM_REQUEST_EXPECT_CONTINUE and
 * a body (length unknown, or above 0) the head leaves alone and the pieces wait - held as they come - for the
 * server's 100 (Continue) or the upstream's expect_timeout_ms; then on_sent(context, NULL, 0) says the body may
 * come (a caller that makes its body only then, as .NET's handler serializes its content only then, makes none for
 * a server that refuses). A final answer first comes to head() with no such call: the pieces held go back with
 * -ECANCELED, as do any sent later, and the connection closes after the answer.
 * (C3b) To an HTTP/2 member the upload is a stream: no chunked framing (DATA frames carry the pieces, END_STREAM the
 * last; a known length goes as content-length), each piece copied into frames within the stream's and the
 * connection's windows and given back once in them, the connection carrying other streams while this one waits for
 * pieces. The answer may come and stream while the upload still goes (the server's choice); if it ends first, the
 * stream is reset with CANCEL and the pieces held go back with -ECANCELED. Refused by the server (REFUSED_STREAM, or
 * past GOAWAY's last stream id) it goes again only while no piece went back - (C5) else it ends -EAGAIN: nothing was done
 * with it, and a caller that has its whole body still, or can make it once more, may post it anew. With
 * Expect: 100-continue a final answer first refuses the body as above, but the stream is reset with CANCEL and the
 * connection kept.
 * (C4b) To an HTTP/3 member it is a stream the same way, and a piece comes back later: QUIC reads its octets where they
 * lie, to send them again if they are lost, until the server acknowledged them - a round trip, or as long as the
 * server's windows hold them back. So a caller that wants the path kept full lends as many octets as it holds (its
 * bandwidth times its round trip), not one piece at a time. A small piece (8 KiB at most, no larger one out before it)
 * is copied instead and comes back at once, while no more than 256 KiB of the upload wait for their acknowledgment: a
 * caller that flushes a little at a time waits for no round trip. Pieces still out when the answer ends come back 0,
 * what the server had not acknowledged copied and still on its way - past 1 MiB of it, or without the memory, the rest
 * is cancelled and they come back -ECANCELED. A server that asks for no more of the body (STOP_SENDING) gives them
 * back -ECANCELED too, and its answer still comes. */
int httpasm_upstream_post_upload(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                                 size_t length, uint32_t flags, httpasm_upstream_head head,
                                 httpasm_upstream_body on_body, httpasm_upstream_sent on_sent, void *context,
                                 httpasm_upstream_stream **stream);
```

<a id="httpasm_upstream_send"></a>

### `httpasm_upstream_send`

```c
/* (C2) Lends an upload's next piece (httpasm_upstream_post_upload): pushed onto its worker's posts' stack as a post
 * is - no allocation, any number lent at once - and written in the order sent. From any thread, on_sent's included.
 * Returns 0 (on_sent will be called exactly once for it); -EINVAL (a NULL argument, a stream that is no upload, a
 * flag but HTTPASM_UPSTREAM_PIECE_LAST, reserved not 0, octets NULL with a length; nothing lent); -ECANCELED (its
 * worker ended: a caller's mistake, past the final status - the piece is not lent). */
int httpasm_upstream_send(httpasm_server *server, httpasm_upstream_stream *stream, httpasm_upstream_piece *piece);
```
