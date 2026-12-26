# The client

The client (Linux): one blocking HTTP/1.1 connection, requests answered in order, in the clear (httpasm\_client\_connect) or over TLS (httpasm\_client\_connect\_tls: TLS 1.3, or 1.2 to a server that speaks no more) - or (M4 step 9) one HTTP/3 connection over QUIC (httpasm\_client\_connect\_quic), one request at a time, driven by the calling thread. Not thread-safe: one thread at a time per client, but for httpasm\_client\_cancel, by which another thread ends what that one waits for.

**In this section:** [`httpasm_client`](#httpasm_client) · [`httpasm_client_response`](#httpasm_client_response) · [`httpasm_client_connect`](#httpasm_client_connect) · [`httpasm_client_create`](#httpasm_client_create) · [`httpasm_client_open`](#httpasm_client_open) · [`httpasm_client_cancel`](#httpasm_client_cancel) · [`httpasm_client_send`](#httpasm_client_send) · [`httpasm_client_close`](#httpasm_client_close) · [`httpasm_client_limit`](#httpasm_client_limit) · [`httpasm_client_timeout`](#httpasm_client_timeout) · [`httpasm_client_connect_quic`](#httpasm_client_connect_quic) · [`httpasm_client_send_many`](#httpasm_client_send_many) · [`httpasm_client_update_keys`](#httpasm_client_update_keys) · [`httpasm_client_connect_tls`](#httpasm_client_connect_tls) · [`httpasm_client_tls`](#httpasm_client_tls) · [`httpasm_client_session`](#httpasm_client_session)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_client"></a>

### `httpasm_client`

```c
typedef struct httpasm_client httpasm_client;       /* opaque */
```

```c
/* The field records httpasm_client_send keeps for one response: the head's fields first, read
 * under httpasm_h1_limits' defaults (at most 128, in a head of at most 65536 octets), then a
 * chunked body's trailer fields in the rest (at most HTTPASM_CLIENT_FIELDS less the head's, in
 * a section of at most 65536 octets). A response past either is refused:
 * -HTTPASM_ERROR_TOO_MANY_FIELDS or -HTTPASM_ERROR_HEAD_TOO_LARGE. */
#define HTTPASM_CLIENT_FIELDS 256
```

<a id="httpasm_client_response"></a>

### `httpasm_client_response`

```c
/* What httpasm_client_send reads (96 octets). Every pointer is valid until the next call on the
 * client (they point into its input buffer - or, M4 step 9, a QUIC client's own buffers). */
typedef struct httpasm_client_response {
    httpasm_response_head head;     /* status, reason, fields, flags (HTTPASM_RESPONSE_HEAD_*) */
    const uint8_t *body;            /* the decoded body (chunked framing removed) */
    size_t body_length;
    const httpasm_field *trailers;  /* a chunked body's trailer fields (kept apart), or NULL */
    uint32_t trailer_count;
    int32_t result;                 /* (M4 step 9b) this response's answer: 0, or what httpasm_client_send would
                                       answer for its request alone - httpasm_client_send_many's per request
                                       (httpasm_client_send sets 0 on success) */
} httpasm_client_response;
```

<a id="httpasm_client_connect"></a>

### `httpasm_client_connect`

```c
/* Connects to an address, IPv4 or IPv6 (2026-12-18: an IPv4 address and a port before), read
 * during the call only; timeout_ms bounds the connect and every later read and write (0: none).
 * NULL with *error = -errno on failure (error may be NULL): -EINVAL for a NULL address,
 * -EAFNOSUPPORT for a family other than AF_INET and AF_INET6, -ETIMEDOUT when timeout_ms passed
 * first, -ECONNREFUSED, -ENETUNREACH (no route of the family: an IPv6 address on a host without
 * IPv6), -ENOMEM, or the socket's own error. */
httpasm_client *httpasm_client_connect(const httpasm_address *address, uint32_t timeout_ms,
                                       int *error);
```

<a id="httpasm_client_create"></a>

### `httpasm_client_create`

```c
/* (M5's client, C5) A client in two steps, made and then opened. httpasm_client_connect and
 * httpasm_client_connect_tls are both in one, and hand the client out once it is connected: too late
 * for whoever may want to give the connecting up, since httpasm_client_cancel needs the client.
 * Returns a client without a connection, or NULL (no memory). Before it is opened
 * httpasm_client_send answers -ENOTCONN, and httpasm_client_limit may be set. httpasm_client_close
 * frees it, opened or not. */
httpasm_client *httpasm_client_create(void);
```

<a id="httpasm_client_open"></a>

### `httpasm_client_open`

```c
/* (M5's client, C5) Connects a client of httpasm_client_create's: without a config (NULL; options are
 * not read then) as httpasm_client_connect does, with one as httpasm_client_connect_tls, the
 * handshake complete before it returns. Returns 0; or what those two give as *error; -EISCONN for a
 * client that was opened before, whatever became of that: a client has one connection in its life;
 * -ECANCELED once httpasm_client_cancel was called, before or meanwhile. After a failure there is
 * nothing to do with the client but httpasm_client_close - except for a config or options refused
 * with -EINVAL, which are looked at before anything is tried: it may be opened again with others. */
int httpasm_client_open(httpasm_client *client, const httpasm_address *address, uint32_t timeout_ms,
                        const httpasm_tls13_client_config *config,
                        const httpasm_tls13_client_options *options);
```

<a id="httpasm_client_cancel"></a>

### `httpasm_client_cancel`

```c
/* (M5's client, C5) From any thread, and from several at once: ends what another thread waits for in
 * httpasm_client_open or httpasm_client_send on this client, whatever it waits for - the server's
 * answer to a connect, room to send, the next octet -, and all that is asked of the client later. Each
 * such call answers -ECANCELED, its connection closed, as soon as its thread runs again, where a
 * timeout would have ended it only in its own time. Returns 0 without waiting for that; -EOPNOTSUPP
 * for a QUIC client (httpasm_client_connect_quic's), whose calls go on.
 * For good: close the client and make another. The server learns no more than that the connection was
 * closed, so a request that had left may be carried out. An answer that came whole in the same moment
 * is not given.
 * Footguns: never beside or after httpasm_client_close, which frees the client: whoever may cancel has
 * to be kept from it first. Not from a signal handler: it may have interrupted the very connect that
 * the cancel would wait to see begin. */
int httpasm_client_cancel(httpasm_client *client);
```

<a id="httpasm_client_send"></a>

### `httpasm_client_send`

```c
/* Sends a request (method, target, authority as Host, fields; flags HTTPASM_REQUEST_CLOSE,
 * _EXPECT_CONTINUE or _CONTENT_LENGTH; the framing is the client's: Content-Length when there is a body, or
 * the method defines one, or that last flag says so) and reads the final response whole: 1xx skipped, the body by its framing
 * (chunked decoded, trailers apart, or until the close). 0; -(HTTPASM_ERROR_RULE + the rule's
 * HTTPASM_ERROR_*) for a request the writer refuses (nothing sent) or an invalid response
 * (connection closed; a trailer section's rule too, and the limits of HTTPASM_CLIENT_FIELDS:
 * HTTPASM_ERROR_TOO_MANY_FIELDS, and of the 1xx before one answer, 64 KiB together:
 * HTTPASM_ERROR_HEAD_TOO_LARGE); -errno for I/O
 * (ETIMEDOUT, ECONNRESET, ENOMEM; connection closed) - httpasm_client_limit's bounds among them:
 * -EMSGSIZE for a response past its max_response, -ETIMEDOUT past its total_ms (connection
 * closed); -ENOTCONN once the connection is closed,
 * which also follows a response that does not keep it, or a request that asked to close - and when it
 * ended since the last call, the server having closed or reset it while it was idle, which this call
 * finds before it sends anything (its own TLS failure too, once a request was answered here). A TLS
 * connection counts as ended too whose server talks on while nobody asked it anything: after sixteen
 * reads of session tickets, which are what it may send then.
 * (M5's client, C5) So it is from one second before the server would close an idle connection, where
 * its answers say when that is (Keep-Alive: timeout=N; head.idle_seconds): its close would meet the
 * request on its way. An answer that says N = 1 is its connection's last, and its flags say so.
 * Unsolicited octets are never read as a response (RFC 9112 9.2): octets after a response
 * close the connection once it is returned; octets that came while idle fail the next send
 * with -EPROTO, before anything is sent.
 * So -ENOTCONN and -EPROTO on a connection that had answered say that nothing of this request was
 * sent: a new connection may have it, whatever its method. -ECONNRESET, -EPIPE and a TLS failure
 * do not: the server may have acted on it, so only a request that may be repeated goes again
 * (RFC 9110 9.2.2). (Until 2026-12-25 an idle connection's end was -ECONNRESET as well.)
 * (M4 step 9) Over HTTP/3 (httpasm_client_connect_quic's client): one request on a new stream -
 * HEADERS (:method; :scheme, the request's or "https"; :authority, the request's or the connect's
 * server_name; :path; content-length as HTTP/1.1's framing; expect: 100-continue when asked; the
 * fields' names lower-cased), DATA with the body, the FIN - its response read whole: interim
 * answers skipped (101 malformed), the final head held to the response rules
 * (httpasm_h3_response), DATA within its content-length (none for HEAD, 204, 304), trailers kept
 * apart (response->trailers). The request is held to HTTP/1.1's writer's field rules, to
 * HTTP/3's request rules (httpasm_h3_request: an https request needs an authority) and to the
 * server's SETTINGS_MAX_FIELD_SECTION_SIZE (HTTPASM_ERROR_PEER_FIELD_LIMIT): refused,
 * -(HTTPASM_ERROR_RULE + rule), nothing sent. A malformed response - its head's rule, DATA past or
 * short of content-length or where none may come (HTTPASM_ERROR_CONTENT_LENGTH), a section past
 * 64 KiB (the interim ones' together too), 128 fields or QPACK's integers - fails the request alone,
 * -(HTTPASM_ERROR_RULE + rule):
 * the stream is stopped and reset (H3_MESSAGE_ERROR, RFC 9114 4.1.2; H3_EXCESSIVE_LOAD past the
 * limits) and the connection goes on; so does a request past max_response (-EMSGSIZE) or past
 * total_ms or the connect's timeout_ms without a datagram (-ETIMEDOUT), its stream cancelled
 * (H3_REQUEST_CANCELLED). -EAGAIN: the server did not process it (H3_REQUEST_REJECTED, or past its
 * GOAWAY) - safe to retry; -(HTTPASM_ERROR_STREAM_RESET + the code): it reset the stream otherwise;
 * -ECONNRESET: it ended the stream before a final answer. A GOAWAY that leaves the next request
 * unprocessed closes the client once the call it
 * came in ends (-ENOTCONN after); one found before anything is sent fails the call with
 * -ENOTCONN, nothing sent. The connection's end fails the call and closes the client: the
 * server's close (-(HTTPASM_ERROR_CONNECTION_ENDED + its code), -ECONNRESET for one that is QUIC's own
 * or a stateless reset - but -ENOTCONN for one found before anything is sent, whatever ended
 * the connection, once it carried a request: safe to retry), a
 * breach of HTTP/3's rules (-(HTTPASM_ERROR_PROTOCOL + the code the connection was closed with, for frames out of
 * order H3_FRAME_UNEXPECTED ...) or of QUIC's (-EPROTO), the idle timeout (-ETIMEDOUT). Footgun: between calls nothing runs a
 * QUIC client - what the server sends waits in the socket and acknowledgments owed wait for the
 * next call - so one left idle past its idle timeout (30 s, or the server's shorter one) finds its
 * connection over at the next send.
 * (M5's client, C5) A request's own Authorization or Proxy-Authorization is wiped from the client's
 * memory once its head left, or never will. Over HTTP/3 that is when the server's acknowledgment
 * was heard, which the next call may be the first to hear, and at the client's close at the
 * latest. httpasm_upstream_post says what of a request is a secret, and what is not. */
int httpasm_client_send(httpasm_client *client, const httpasm_request *request,
                        const uint8_t *body, size_t length, httpasm_client_response *response);
```

<a id="httpasm_client_close"></a>

### `httpasm_client_close`

```c
/* Closes the connection and frees the client. NULL does nothing. HTTPS: close_notify goes
 * first (best effort: a full socket drops it rather than block the close), then the TLS state's
 * secrets and the saved session are wiped. (M4 step 9) QUIC: CONNECTION_CLOSE with H3_NO_ERROR
 * (once, best effort: nothing waits for the server), then the connection's secrets and the saved
 * session are wiped. */
void httpasm_client_close(httpasm_client *client);
```

<a id="httpasm_client_limit"></a>

### `httpasm_client_limit`

```c
/* Bounds each later httpasm_client_send (M3 step 7d; HTTPS too): max_response octets of input -
 * the response's head and body as they arrive, a chunked body's framing counted until it is
 * decoded (0: no bound) - past which the send fails with -EMSGSIZE and the connection closes (a
 * Content-Length past it fails at once, before its octets come); total_ms for the whole of each
 * send, the request's writing and the response's reading together (0: none), past which it fails
 * with -ETIMEDOUT and closes. Under total_ms every wait is a poll for the time left (each still
 * bounded by the connect's timeout_ms, whichever is nearer), sends never block, and a call that
 * is interrupted (EINTR) or finds nothing after its poll (EAGAIN) is made again: only the time
 * ends a send. Footgun: without them the server sets the cost - the input grows as
 * long as octets come, and timeout_ms bounds each wait, not their sum, so a server sending one
 * octet per wait holds a send for as long as it likes. Any client talking to a server it does not
 * trust (a URI from a certificate: httpasm_fetch sets both) wants them. (M4 step 9) Over HTTP/3
 * max_response counts every frame's payload of the response as it begins (HEADERS' sections,
 * DATA), and either bound fails the request alone: its stream is cancelled, the connection goes
 * on. */
void httpasm_client_limit(httpasm_client *client, size_t max_response, uint32_t total_ms);
```

<a id="httpasm_client_timeout"></a>

### `httpasm_client_timeout`

```c
/* (M5's client, C5) What each later wait of a connected client may take, in the place of the connect's
 * timeout_ms, which holds for them until this is called: room to send, the response's next octets, over HTTP/3
 * the server's next datagram. 0: no bound, for a caller who gives a connect little time and an answer as much as
 * it needs; from another thread httpasm_client_cancel still ends the call. httpasm_client_limit's total_ms bounds
 * a send besides, whichever is nearer. Returns 0; -EINVAL (a NULL client); -ENOTCONN (not connected yet, or no
 * more); the socket's own -errno. */
int httpasm_client_timeout(httpasm_client *client, uint32_t timeout_ms);
```

<a id="httpasm_client_connect_quic"></a>

### `httpasm_client_connect_quic`

```c
/* (M4 step 9) HTTP/3 over QUIC (RFC 9114, RFC 9000): a client on one QUIC connection to address
 * (IPv4 or IPv6, its port in host order) from a connected UDP socket, the handshake complete before
 * it returns - QUIC version 1 first with version 2 offered (RFC 9368), ALPN "h3" - and its control
 * stream written: SETTINGS_MAX_FIELD_SECTION_SIZE 65536 and a reserved setting. Its decoder's
 * QPACK table is 0 octets and its encoder uses the static table alone, so it opens no QPACK
 * stream (RFC 9204 4.2). httpasm_client_send, _close, _limit, _tls and _session work on it.
 * tls: initialized by httpasm_tls13_client_config_init with HTTPASM_TLS_QUIC and ALPN offering
 * "h3" - kept by pointer, it outlives the client; a server choosing another protocol the
 * configuration offered is closed with no_application_protocol (0x0178, RFC 9001 8.1) and the
 * connect fails with -EPROTO. (M4 step 12c) A configuration offering "hq-interop" alone makes the
 * client speak HTTP/0.9 over QUIC instead - the QUIC interop runner's protocol: no control or
 * QPACK stream, none of the server's unidirectional streams allowed (initial_max_streams_uni 0);
 * each request "GET target CRLF" on a stream of its own with the FIN, its answer the stream's
 * octets up to the FIN, given as status 200, version 9, no fields (a reset fails it as an HTTP/3
 * request's). What that line cannot carry is refused unsent: another method, a field, a body or
 * HTTPASM_REQUEST_EXPECT_CONTINUE -EOPNOTSUPP; a target that is no absolute path of visible ASCII
 * -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_TARGET). Its 0-RTT is HTTP/3's. A configuration offering
 * both speaks HTTP/3 (a server choosing hq-interop then fails the connect, -EPROTO). server_name (NUL-terminated, NULL: none): TLS's server_name, the
 * reference identity of a validating configuration (6f's rules, as httpasm_client_connect_tls's
 * options.server_name), and every request's :authority unless the request names its own.
 * session (NULL: none): httpasm_client_session's from an earlier QUIC client of this server,
 * copied - one the engine cannot offer (expired, another name's) is dropped and the handshake goes
 * on in full. (9c) A session whose ticket allows early data makes it 0-RTT (RFC 9001 4.6): the
 * connect returns as soon as its first flight and the control stream went, before the handshake
 * completes, and the next call's safe requests (GET, HEAD, OPTIONS, TRACE) go in 0-RTT - before
 * anything of the server's is read; any other method waits for the handshake (replayable data:
 * RFC 8470's advice, which RFC 9114 10.9 makes HTTP/3's). A server that refuses the 0-RTT has every
 * such request sent over in 1-RTT (RFC 9001 4.6.2); a 425 (Too Early) answer is the caller's, whose
 * retry then goes in 1-RTT. Footgun: with 0-RTT the handshake's failures - the server's
 * certificate, its protocol - fail that next call, not the connect. timeout_ms bounds the handshake, then
 * each later wait for the server: no datagram from it for that long fails a send with -ETIMEDOUT
 * (0: QUIC's idle timeout alone, 30 s of silence). NULL on failure with *error (error may be
 * NULL): -EINVAL (no address or configuration, one init did not fill, one QUIC refuses - without
 * HTTPASM_TLS_QUIC -, a server_name past 253 octets), -EAFNOSUPPORT (a family other than AF_INET
 * and AF_INET6), -ENOMEM, the socket's -errno, -ETIMEDOUT, -ECONNREFUSED (nothing listens - an
 * ICMP port unreachable - or no QUIC version in common), -ECONNRESET (the server closed, or reset
 * statelessly), -EPROTO (it broke QUIC's rules, or chose another protocol),
 * -(HTTPASM_ERROR_CONNECTION_ENDED + the code) (its HTTP/3 closed the connection),
 * -(HTTPASM_ERROR_PROTOCOL + the code) (it broke HTTP/3's rules), or the TLS
 * failure, -(HTTPASM_ERROR_TLS_ALERT + alert [+ HTTPASM_ERROR_TLS_PEER]). Footgun: WITHOUT a trust
 * store in tls, the engine proves the server holds its certificate's key, not who it is - check
 * httpasm_tls13_peer_certificates on httpasm_client_tls before sending what the wrong server must
 * not see (as httpasm_client_connect_tls's footgun says). */
httpasm_client *httpasm_client_connect_quic(const httpasm_address *address,
                                            uint32_t timeout_ms,
                                            const httpasm_tls13_client_config *tls,
                                            const char *server_name, const uint8_t *session,
                                            size_t session_length, int *error);
```

<a id="httpasm_client_send_many"></a>

### `httpasm_client_send_many`

```c
/* (M4 step 9b) HTTP/3's concurrent requests on a QUIC client (httpasm_client_connect_quic's):
 * every request at once, one stream each, in order, as the server's MAX_STREAMS and the
 * connection's own limit allow - the rest open as earlier ones end -, and returns once every one
 * settled: its answer whole, or its failure. Every request goes without content (a request with a
 * body is httpasm_client_send's; POST, PUT and PATCH go with content-length 0, HTTP/1.1's
 * framing), each held to the rules httpasm_client_send holds one to. responses[i] is what
 * httpasm_client_send would have filled for requests[i], and responses[i].result that call's
 * answer: 0, a rule's refusal (nothing sent for it), a malformed answer's rule, -EAGAIN (not
 * processed: H3_REQUEST_REJECTED, or past a GOAWAY - safe to retry), -(HTTPASM_ERROR_STREAM_RESET +
 * the code) (reset otherwise), -ECONNRESET (ended
 * unanswered, or not sent: past a GOAWAY that came before it opened), -EMSGSIZE (past max_response),
 * -ETIMEDOUT (httpasm_client_limit's total_ms - the whole call's here -, or the connect's timeout_ms
 * without a datagram: every request still open is cancelled, every one unopened fails unsent),
 * -ENOMEM, or the connection's end. Returns 0 when every request was answered, else the first
 * failure's answer in the requests' order; count 0 returns 0 and reads nothing. The connection
 * closes after the call when a request asked to (HTTPASM_REQUEST_CLOSE) or a GOAWAY left the next
 * request unprocessed - every later call then -ENOTCONN, as after the connection's end. Every
 * pointer stays valid until the next call on the client. -EINVAL for a NULL client;
 * -EOPNOTSUPP for an HTTP/1.1 client (no streams: httpasm_client_send, one at a time). */
int httpasm_client_send_many(httpasm_client *client, const httpasm_request *requests,
                             size_t count, httpasm_client_response *responses);
```

<a id="httpasm_client_update_keys"></a>

### `httpasm_client_update_keys`

```c
/* (M4 step 12c) A QUIC client's key update (RFC 9001 6): from its next packet on the connection
 * sends under the next generation of 1-RTT keys, its Key Phase bit flipped, and the server answers
 * in kind (the connection also updates by itself before AES-GCM's limit, and follows the server's
 * updates: a call is for a caller that wants fresh keys sooner - the QUIC interop runner's keyupdate
 * case does, early in a transfer). The core refuses an update until the handshake is confirmed (the
 * server's HANDSHAKE_DONE, a round trip after the connect returned) and while an earlier one settles
 * (httpasm_quic_update_keys): meanwhile the call runs the connection in 10 ms rounds - taking what
 * comes, sending what is owed, nothing of its own - for up to the connect's timeout_ms (1 s when
 * that was 0). The update sends nothing itself: the next call's packets carry it. Returns 0;
 * -EINVAL for NULL; -EOPNOTSUPP for a client over TCP (TLS 1.3's KeyUpdate is not this call's);
 * -ENOTCONN once the connection is over; the connection's end when it came while waiting (later
 * calls then -ENOTCONN); -ETIMEDOUT when no update was possible in time - footgun: a second update
 * with nothing sent since the first stays refused (its generation has no acknowledged packet yet),
 * so send between updates; or poll's -errno. */
int httpasm_client_update_keys(httpasm_client *client);
```

<a id="httpasm_client_connect_tls"></a>

### `httpasm_client_connect_tls`

```c
/* HTTPS (M2 step 5): httpasm_client_connect, then a TLS 1.3 handshake - or (M3 step 9d) a TLS
 * 1.2 one with a server that speaks no more (the hello offers 1.2 beside 1.3 unless config is
 * HTTPASM_TLS_TLS13_ONLY; httpasm_tls13_version on httpasm_client_tls tells which) - complete
 * before it returns; every request and response after it travels in records (a TLS 1.2 record's
 * 2^14 + 2048 octets of fragment read whole, judged when complete), with httpasm_client_send and
 * httpasm_client_close as on cleartext. A TLS 1.2 server's renegotiation request (HelloRequest)
 * is refused with a warning, the connection going on (RFC 5746 4.4).
 * config: initialized by httpasm_tls13_client_config_init (its memory set), kept by pointer -
 * it must outlive the client and stay as init made it. options (NULL: none): server_name (send
 * it: servers choose their certificate by it), a session to resume (httpasm_client_session's,
 * from an earlier connection to this server - one the engine cannot offer, expired or got
 * under another name, is dropped and the handshake is a full one: httpasm_tls13_resumed tells),
 * ECH configs; read during the call only. 0-RTT is refused (HTTPASM_TLS_RESUME_EARLY_DATA:
 * -EINVAL): this client completes the handshake before its first request. timeout_ms bounds the
 * connect and every read and write of the handshake, as later.
 * The protocol is HTTP/1.1: a configuration with ALPN must let the server choose "http/1.1"
 * (or nothing); a server choosing another protocol it offered (h2) gets close_notify, and the
 * connect fails with -EPROTO.
 * Returns the client, or NULL with *error (error may be NULL): -EINVAL (no address or
 * configuration, one init did not fill, options the engine refuses, 0-RTT asked for, or the
 * random source failed), -EAFNOSUPPORT (a family other than AF_INET and AF_INET6), -ENOMEM, the
 * connect's -errno, -ETIMEDOUT, -ECONNRESET (the server closed during the
 * handshake), -EPROTO, or the TLS failure, -(HTTPASM_ERROR_TLS_ALERT + alert
 * [+ HTTPASM_ERROR_TLS_PEER]), our alert sent before the close.
 * Validation (6f): with a trust store in config, the engine validates the server's chain and
 * holds it to options' identity or server_name - give the URI's host as options' identity
 * (httpasm_identity_host's form) when it is an address or differs from the name sent - and a
 * chain that fails ends the connect with its alert's code (bad_certificate for a name it does
 * not hold, unknown_ca for no path to the store's anchors...). Footgun: WITHOUT a store, the
 * engine proves the server holds the key of the certificate it sent, not who the server is:
 * check httpasm_tls13_peer_certificates on httpasm_client_tls (pin the leaf, or validate its
 * chain yourself) before sending anything the wrong server must not see. ECH a server rejects
 * fails the connect with ech_required's code, and the retry
 * configs go with the connection: a caller that wants them drives the engine itself
 * (httpasm_tls13_ech). Stack: the handshake runs on the calling thread, as deep as the engine
 * goes (an FFDHE group's or RSA signing's frame: about 50 KiB; Brotli certificates: about 60
 * KiB - see the engine's sections).
 * httpasm_client_send over TLS: the idle check before a request takes the records the server
 * may send while idle (NewSessionTicket: saved for httpasm_client_session; KeyUpdate) and keeps
 * its answers for the rest (application data: -EPROTO; close_notify, a FIN or a reset: -ENOTCONN,
 * the request not sent); a body delimited by the close ends only at close_notify - a FIN without it
 * is a truncation (RFC 9112 9.8): -ECONNRESET; a record that fails (a changed octet, the
 * server's alert) fails the call with its TLS code and closes the connection. One met by the idle
 * check has that code before the first answer alone - a server that refuses the client's certificate
 * says so behind the handshake -, and is -ENOTCONN after it. */
httpasm_client *httpasm_client_connect_tls(const httpasm_address *address, uint32_t timeout_ms,
                                           const httpasm_tls13_client_config *config,
                                           const httpasm_tls13_client_options *options,
                                           int *error);
```

<a id="httpasm_client_tls"></a>

### `httpasm_client_tls`

```c
/* The client's TLS state (httpasm_client_connect_tls's), or NULL for a cleartext client or a
 * NULL one: the server's certificates (httpasm_tls13_peer_certificates), whether the engine
 * validated them (httpasm_tls13_peer_verified: with a trust store in the configuration, 6f), the
 * protocol (httpasm_tls13_alpn), the suite and group (httpasm_tls13_negotiated), whether it resumed
 * (httpasm_tls13_resumed). Valid until httpasm_client_close. Footgun: read only - sending,
 * receiving, updating keys or wiping through it breaks the client's records. (M4 step 9) A QUIC
 * client's is its QUIC connection's TLS state (the connection's first member), read the same way;
 * resumed, httpasm_tls13_resumed answers 2 (the session carries the server's leaf). */
const httpasm_tls13_connection *httpasm_client_tls(const httpasm_client *client);
```

<a id="httpasm_client_session"></a>

### `httpasm_client_session`

```c
/* The newest session the server's tickets (NewSessionTicket) gave this connection, saved as it
 * came - the next httpasm_client_connect_tls's options.session: returns the octets copied into
 * session; 0 when there is none (none came yet: TLS 1.3's tickets follow the handshake, with or
 * before the first response; or none ever: a configuration without a clock saves none, a server
 * that sends none, a cleartext or NULL client has none); or minus the octets needed when
 * capacity is too small, nothing copied (session may be NULL then). (M3 step 9d) Over TLS 1.2
 * the server's ticket comes inside the handshake (RFC 5077: before its Finished), so the session
 * is here as soon as httpasm_client_connect_tls returns, and an abbreviated handshake's renewed
 * ticket replaces it; offered again, a TLS 1.2 session resumes TLS 1.2 alone (a configuration of
 * HTTPASM_TLS_TLS13_ONLY or one offering ECH drops it: a full handshake). A connection a fatal
 * alert ends - the server's, or ours on what it sent - forgets its session there (zeroed and
 * freed: 0 from then on), either version (RFC 5246 7.2: such a session "MUST NOT be resumed";
 * RFC 9846 6: its ticket PSKs "SHOULD be discarded"); the server's close_notify, or a close
 * without one, keeps it. Footgun: a session holds the resumption secret - keep it as a secret
 * (memory others cannot read; wiped when done); one copied out before a later failure is yours
 * to drop. (M4 step 9) A QUIC client's is httpasm_quic_session_save's - TLS's session with the
 * server's transport parameters and version, for the next httpasm_client_connect_quic of this
 * server - saved as each ticket comes (a session past 64 KiB is not kept); a connection a TLS
 * alert ended forgets it as over TCP. */
int64_t httpasm_client_session(const httpasm_client *client, uint8_t *session, size_t capacity);
```
