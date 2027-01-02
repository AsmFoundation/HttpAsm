# Limits, floods and timeouts

Every resource a peer can make the server spend has a bound, and past each bound the server answers the way
its protocol says. The defaults, and what happens past them:

## Requests

| Limit | Default | Past it |
|---|---|---|
| A request head (HTTP/1.1), a field section (HTTP/2's list size, HTTP/3's SETTINGS_MAX_FIELD_SECTION_SIZE) | 65,536 octets (`limits.max_head`) | 431 |
| A request target | 8,192 octets (`limits.max_target`) | 414 |
| Field lines | 128 (`limits.max_fields`; a server takes 65,536 at the most, for each of its connections has 32 octets for each while it has input) | 431 |
| A request line; over HTTP/2 and HTTP/3 the method, the scheme, the authority and the path | none of its own (`limits.max_line`; not in 0.1.0-prerelease1) | 414 |
| All field lines together, the trailer section's among them over HTTP/1.1; over HTTP/2 and HTTP/3 all names and values | none of its own (`limits.max_section`; not in 0.1.0-prerelease1) | 431 |
| One name or one value over HTTP/2, and over HTTP/3 | none of its own (`limits.max_h2_field`, `limits.max_h3_field`; not in 0.1.0-prerelease1) | 431 |
| A request body | 1 MiB (`options.max_body`) | 413 |
| HTTP/3: a HEADERS frame | twice `max_head` | 431, the frame unread |

The body is read whole before the handler runs, on every version: streaming bodies are not built yet.

The last three are Kestrel's way to bound a head, by its parts, and the ASP.NET Core server sets them. A request
that passes `max_line` or `max_section` is refused as soon as that much of it has come, whole or not, and whatever
else is wrong with it: how the network cuts a head into pieces changes nothing about its answer. `max_head` and
`max_target` stay in force beside them, so a server that allows a longer line raises those too.

## Connections

| Limit | Default | Past it |
|---|---|---|
| A TLS handshake, QUIC's among them | 60 s (`idle_timeout_ms`, or `times.handshake_ms`) | the connection closes |
| No request on a connection | 60 s (`idle_timeout_ms`, or `times.keep_alive_ms`) | the connection closes, over HTTP/2 and HTTP/3 behind a GOAWAY |
| A head not complete (HTTP/1.1, a field block of HTTP/2's in several frames, HTTP/3) | 60 s (`idle_timeout_ms`, or `times.head_ms`) | 408, and the connection closes; over HTTP/2 a GOAWAY (INTERNAL_ERROR); over HTTP/3 the connection goes on |
| A one-way stream over HTTP/3 that does not say its type | as a head | it is not read any more (H3_STREAM_CREATION_ERROR) |
| Nothing comes over a QUIC connection, its handshake complete or not | none, unless `quic->params.max_idle_timeout` names one, or the client's own does | the connection ends, silently |
| A content's pace | 240 octets a second (`min_data_rate`, or `times.body_rate`) | 408, and the connection closes; over HTTP/2 and HTTP/3 that request alone ends |
| The pace at which an answer that waits is taken | 240 octets a second (`min_data_rate`, or `times.answer_rate`) | the connection is reset; where it is a window of HTTP/2's that is shut, the requests that wait for it are, and over HTTP/3 that request |
| Silence on an HTTP/2 connection | none of its own (`h2.ping_delay_ms`) | the client gets a PING, and has `h2.ping_timeout_ms` for a sign of life |
| Output waiting to be sent | 1 MiB | the connection is not read until it drains |
| A stop's grace for exchanges in flight | 5 s | whatever remains closes |
| Connections at once, all workers' together: over TCP, and as many over QUIC | none of its own (`max_connections`; not in 0.1.0-prerelease1). Over TCP the process' descriptors are one, over QUIC the next line | the next client is sent away: its connection closes, and over QUIC it is refused as in the next line |
| QUIC connections a worker holds | 1,024 (`quic_connections`) | the next client is refused (CONNECTION_REFUSED), and what else comes of its hello within half a second |
| Connections that wait over TCP until a worker accepts them | 4,096 for each worker and family (`backlog`; not in 0.1.0-prerelease1), and `net.core.somaxconn` at the most | the kernel drops what the client sends, which sends it again a second later |
| Handshakes in progress on a worker before new clients must prove their address | half of the places that established connections leave, where the configuration has a token key, else never (`quic_retry_above`; in 0.1.0-prerelease1 never unless it is set). Beside `max_connections` also as many, all workers' together, as it has places left | a new client whose first Initial carries no token that holds gets a Retry first, and so does what else comes of its hello |

See [Timers and timeouts](../engine/timers.md) for how they are judged. What `times` and the two of `h2` set is not in 0.1.0-prerelease1, and neither are the 408s over HTTP/1.1: there the connection closes without a word.

**0.1.0-prerelease1 has no limit for slow clients over HTTP/3.** Any packet of its client's keeps a QUIC connection there, a PING or an
acknowledgment too: a head that never ends, a body of an octet now and then and an answer that is never read hold their
streams for as long as the client likes. How much one client holds so is bounded: `max_body` for each request's body,
the size of each answer, `initial_max_streams_bidi` streams a connection, `quic_connections` connections a worker.

## HTTP/2

| Limit | Default | Past it |
|---|---|---|
| Concurrent streams | 100 (`h2.max_streams`) | REFUSED_STREAM |
| What a client sends ahead on a stream | 256 KiB (`h2.stream_window`) | the stream ends (FLOW_CONTROL_ERROR) |
| What it sends ahead on the connection | 16 MiB (`h2.connection_window`) | the connection ends (FLOW_CONTROL_ERROR) |
| A frame | 16,384 octets (`h2.max_frame`) | the connection ends (FRAME_SIZE_ERROR) |
| What HPACK keeps of earlier heads | 4,096 octets (`h2.table`) | the connection ends (COMPRESSION_ERROR) |
| CONTINUATION frames in a field block | 128 | the connection ends (a flood) |
| Resets | 128, then one for every two streams opened | ENHANCE_YOUR_CALM |
| Glitches (PRIORITY, empty DATA, unknown frames, a window that changes for open streams, peer-caused stream errors) | 10,000 at once, 330 a second | ENHANCE_YOUR_CALM |
| Promised streams | 32 a connection | the push is refused to the caller |

Where a default has a name in parentheses a server may set it ([HTTP/2's limits](../../guide/server.md#http2s-limits); not in 0.1.0-prerelease1).

## HTTP/3 and QPACK

| Limit | Value | Past it |
|---|---|---|
| The QPACK table the server offers | 4,096 octets, no blocked streams | QPACK's errors |
| Push streams | 32 a connection | the push is refused to the caller |
| A QPACK integer | 62 bits | that stream's error (QPACK_TOO_LARGE), the connection goes on |
| Streams a client opens | the server's transport parameters (`initial_max_streams_bidi` and `_uni`), raised again only as streams end | QUIC's STREAM_LIMIT_ERROR |

## Overload

A server refuses work it cannot take before it costs anything: a full ring refuses the request at once
(HTTP/1.1 503, or 429 with Retry-After; HTTP/2 REFUSED_STREAM; HTTP/3 H3_REQUEST_REJECTED), and a program may
refuse any request it has not acted on with `httpasm_exchange_refuse`. Only a request nothing acted on may be
refused so: REFUSED_STREAM tells the client it may send the request again.

## Floods

The published attacks have a corpus each, and HttpAsm is held to all of them: HTTP/2's floods (each frame at
most 4 times a baseline's CPU per octet, the heap bounded), HPACK bombs, CONTINUATION floods, rapid reset and
MadeYouReset, slowloris, slow bodies and slow reads (over HTTP/1.1 and HTTP/2), and request smuggling (see
[Floods and smuggling](../../proof/floods.md)).
