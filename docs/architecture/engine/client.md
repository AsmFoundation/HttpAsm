# The client

The client is blocking and simple by design: one connection, driven by the calling thread, one thread at a
time per client - but for the one that gives a call up (below). It is built on the same codecs the server uses.

| Connect with | Speaks | Requests |
|---|---|---|
| `httpasm_client_connect` | HTTP/1.1 in the clear | one at a time, answered in order |
| `httpasm_client_connect_tls` | HTTP/1.1 over TLS 1.3, or TLS 1.2 to a server that speaks no more | one at a time |
| `httpasm_client_connect_quic` | HTTP/3 over QUIC | one at a time (`httpasm_client_send`), or many at once (`httpasm_client_send_many`) |

Each connects to an `httpasm_address`, the library's one address type: IPv4 or IPv6, with its port (and, for a
link-local IPv6 address, its interface in `scope_id`).

## A request

`httpasm_client_send` writes the request - the client adds the framing: Content-Length when there is a body
or the method defines one - and reads the final answer whole before it returns: interim answers skipped,
the body by its framing (chunked decoded, trailers kept apart, or until the close). Every pointer in the
answer stays valid until the next call on the client.

- **Unsolicited octets are never read as an answer** (RFC 9112 9.2). Octets after an answer close the
  connection once it is returned; octets that came while idle fail the next send with `-EPROTO`, and an idle
  connection the server closed fails it with `-ENOTCONN` - before anything is sent, so that request can
  safely be retried on a new connection, whatever its method. `-ECONNRESET` is a connection that ended under a
  request, which the server may have acted on. Over HTTP/3 the server says why, and the error tells that code
  (`HTTPASM_ERROR_CONNECTION_ENDED`, or `HTTPASM_ERROR_STREAM_RESET` for one request).
- **Over TLS** the idle check takes what a server may send while idle (session tickets, saved for
  `httpasm_client_session`; key updates), sixteen reads of it at the most: the connection of a server that
  talks on counts as ended. A body delimited by the close ends only at close_notify: a FIN
  without it is a truncation (RFC 9112 9.8).
- **A content over TLS** goes in whole records, four to a send, and a small one in one send with its head
  (see [The upstream client](upstream.md#what-goes-out-over-tls), which sends the same way).

## Bounds

`timeout_ms` bounds the connect and each later wait, not their sum; `httpasm_client_timeout` gives the later ones a bound of
their own, or none. `httpasm_client_limit` adds two bounds to every later send: `max_response` octets of input (a Content-Length past it fails at once) and `total_ms`
for the whole send, writing and reading together. Under `total_ms` every wait is a poll for the time left,
sends never block, and an interrupted or empty call is made again: only the time ends a send.

One bound needs no asking: the interim answers (1xx) before one final answer may come to 64 KiB together, as much as a
head may, and past that the call answers `HTTPASM_ERROR_HEAD_TOO_LARGE`.

**Footgun:** without the two, the server sets the cost - the input grows as long as octets come, and a server
sending one octet per wait holds a send as long as it likes. A client talking to a server it does not trust
wants both; the fetcher sets both (see [Fetching](../certificates/online.md)).

## Giving a call up

`httpasm_client_cancel` ends, from another thread, whatever a call waits for: the connect, the TLS handshake, the
request at any point. It shuts the socket down (`shutdown`), which wakes every sleeper on it, and the call answers
`-ECANCELED`; the client is of no more use then. `httpasm_client_create` and `httpasm_client_open` exist for it:
the client is there before it connects.

Three moments need more than the shutdown:

- **Before there is a socket:** the cancel leaves a mark, and the opening looks at it once the socket is known. Each
  side writes with a locked instruction before it reads what the other wrote, so one of them sees the other.
- **Before the connect has begun:** the kernel answers `ENOTCONN`, and a connect that begins then would still wait its
  whole time, so the cancel tries again until it has begun.
- **While the socket is closed:** its number may belong to another socket a moment later. The closing thread takes the
  number away first, and waits until no cancel is using it.

## HTTP/3

`httpasm_client_connect_quic` completes the QUIC handshake before it returns - version 1 first with version
2 offered (RFC 9368), ALPN `h3` - and writes its control stream (SETTINGS_MAX_FIELD_SECTION_SIZE 65,536 and
a reserved setting). Its QPACK decoder's table is 0 octets and its encoder uses the static table alone, so it
opens no QPACK streams.

- **Many requests at once:** `httpasm_client_send_many` opens a stream per request, as the server's
  MAX_STREAMS and the connection's own limit allow, and returns once every one settled. Each answer carries
  its own result: an answer, a rule's refusal, `-EAGAIN` for a request the server did not process
  (H3_REQUEST_REJECTED, or past a GOAWAY - safe to retry), a reset, a bound.
- **0-RTT:** a session whose ticket allows early data makes the next call's safe requests (GET, HEAD,
  OPTIONS, TRACE) go in 0-RTT, before anything of the server's is read; any other method waits for the
  handshake, since early data is replayable. A server that refuses the 0-RTT gets the requests again in
  1-RTT. **Footgun:** with 0-RTT, the handshake's failures - the server's certificate, its protocol - fail
  that next call, not the connect.
- **Bounds fail the request alone:** its stream is cancelled, and the connection goes on.
- **ECN:** each datagram leaves with the codepoint the connection asks for (ECT(0) while it tests the path
  or found it capable), and each datagram's mark from the server is read and counted, so the
  acknowledgments report it (RFC 9000 13.4).
- **Key updates on request:** `httpasm_client_update_keys` moves the connection's next packets to the next
  generation of keys (RFC 9001 6). The connection refuses an update until the handshake is confirmed, a
  round trip after the connect, and while an earlier update settles; the call runs the connection
  meanwhile, for up to the connect's timeout. **Footgun:** a second update with nothing sent since the
  first stays refused, so send between updates.

## HTTP/0.9 over QUIC

A TLS configuration offering `hq-interop` alone makes the same client speak HTTP/0.9 over QUIC, the
protocol the QUIC interop runner tests transports with:

- **The request** is `GET`, its target and CRLF on a stream of its own, ended with the stream's FIN. What
  that line cannot carry is refused before anything is sent: another method, a field, a body or an
  expectation (`-EOPNOTSUPP`), and a target that is not an absolute path of visible ASCII.
- **The answer** is the stream's octets up to its FIN, given as status 200, version 9, with no fields. A
  server's reset fails the request, as for HTTP/3.
- **No other stream:** no control or QPACK stream opens, and the server may open no unidirectional stream.
- **0-RTT** works as for HTTP/3: GET is safe, so the first call's requests go in 0-RTT.

A configuration offering `h3` too speaks HTTP/3.

## Who the server is

With a trust store in its TLS configuration, the engine validates the server's chain and holds it to the
name the caller gives. **Footgun: without a store, the engine proves only that the server holds the key of
the certificate it sent, not who the server is.** Check `httpasm_tls13_peer_certificates` on
`httpasm_client_tls` - pin the leaf, or validate its chain - before sending anything the wrong server must
not see.

## Not built

This blocking client speaks HTTP/1.1, HTTP/3 and HTTP/0.9 over QUIC, not HTTP/2: the asynchronous
[upstream client](upstream.md) (`httpasm_upstream_*`, a server's workers carrying the requests) speaks HTTP/1.1, HTTP/2 and
HTTP/3, and finds out by a race which of them an origin speaks best. The QUIC client
does not move to a server's preferred address: its socket is connected to the address it was given. The
`HttpClient` handler for .NET stands on the upstream client, and on this one where a program chooses it: see
[HttpClient](../../guide/httpclient.md).
