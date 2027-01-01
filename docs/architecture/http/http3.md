# HTTP/3

HTTP/3 (RFC 9114) runs over the engine's QUIC connections when ALPN chooses `h3`. A request reaches the same
handler and exchange as HTTP/1.1's and HTTP/2's (`version` 30), through the request rules HTTP/2 shares, and
its answer is checked by the same field rules: one set of rules for every version.

## The codec

The core reads HTTP/3 a stream at a time: `httpasm_h3_read` takes a stream's octets in pieces of any size, as
QUIC hands them over, and reports one event per call - a frame, a piece of its payload, its end, a setting,
or a unidirectional stream's type. A header or an integer cut between pieces is kept inside the reader (48
octets of caller memory).

- **It reads a stream from its first octet,** a unidirectional stream's type too, then the rules of what the
  stream is: control, push, QPACK's encoder or decoder, or an unknown type, reported and discarded.
- **A frame where RFC 9114 does not allow it** - from the wrong side, of HTTP/2's reserved types, or whose
  payload is not exactly its fields - fails at once, with the negated HTTP/3 error code for the caller's
  CONNECTION_CLOSE. Unknown frame types are skipped (RFC 9114 9); a control stream must start with SETTINGS.
- **What depends on the connection** - push IDs allowed, GOAWAY's IDs only falling, one control stream per
  peer, the order of HEADERS and DATA - is the caller's.

Writers make frame heads, CANCEL_PUSH, GOAWAY, MAX_PUSH_ID, PUSH_PROMISE's head and SETTINGS, which refuses
HTTP/2's identifiers and repeats.

## The server

**Opening.** The server's control stream opens first with SETTINGS: QPACK's table of 4,096 octets and no
blocked stream, the server's `max_head` as the field section's limit (its `max_section` where it has one; not in
0.1.0-prerelease1), and one reserved setting of random identifier and value, as RFC 9114 7.2.4.1 asks. Then its QPACK decoder stream. Its encoder uses the static
table alone, so it opens no encoder stream: every answer's section stands by itself, never blocks, and costs
no table memory.

**The client's streams.** Its control stream's SETTINGS, GOAWAY (IDs never rising), MAX_PUSH_ID (never
falling) and CANCEL_PUSH; its QPACK encoder stream fed to the decoder; its decoder stream to the encoder. A
second control or QPACK stream is a connection error, and so is a critical stream's end or reset.

**A request stream is read whole before the handler runs,** as HTTP/2's is: its HEADERS' field section
gathered and decoded, DATA within `max_body` (413 past it) and the declared content-length, trailers, then the
handler at the FIN. Frames out of order are a connection error (H3_FRAME_UNEXPECTED). Every octet QUIC
delivers is consumed at once, so flow control never waits on the engine, and memory stays within `max_head`
and `max_body` per stream and the streams QUIC lets the client open.

**The answer** is one block written at once with the FIN: HEADERS with `:status`, date, content-length (but
for 204 and 304) and the caller's fields lower-cased, then DATA. An answer whose section passes the client's
SETTINGS_MAX_FIELD_SECTION_SIZE is refused to the caller. 100 (Continue) is sent for `Expect: 100-continue`
before the body begins.

**Refusals:**

| What | The server's answer |
|---|---|
| An early answer (413, 414, 417, 431) | the answer, then the request's reading stopped with H3_NO_ERROR |
| A malformed head | the stream reset with H3_MESSAGE_ERROR, and its reading stopped with it while the client still sends: no answer, the handler never sees it |
| A malformed body or trailers, a field QPACK cannot decode | the stream reset with the error's code |
| A stream that ends before a whole head | reset with H3_REQUEST_INCOMPLETE |
| The client's reset of a request still being read | our reset with H3_REQUEST_REJECTED: nothing was processed |
| `httpasm_exchange_refuse` | reset with H3_REQUEST_REJECTED: the client may retry |

**0-RTT** is bound to the server's HTTP/3 settings: a ticket issued under other settings - another
`max_head` or `max_section`, a restart's - resumes without its early data, as RFC 9114 7.2.4.2 requires. Requests that came in
0-RTT carry `HTTPASM_REQUEST_EARLY_DATA`: answer 425 (Too Early) unless acting twice is harmless.

**Stopping:** an HTTP/3 connection closes after its GOAWAY, naming the first request it did not take, is
acknowledged.

## The client

The client side is in [The client](../engine/client.md): one connection, requests one at a time or many at
once, the response held to HTTP/3's response rules (`httpasm_h3_response`).

## Proven by

The registry's rows of RFC 9114, the HTTP/3 fuzzers, the server against nghttp3 over OpenSSL 3.5.9's QUIC
client and its pushes against aioquic's client, the client against OpenSSL's demo HTTP/3 server and aioquic's
(see [Interop](../../proof/interop.md)), h3spec's conformance cases (see [Conformance](../../proof/conformance.md)),
and the QUIC interop runner's HTTP/3 case, our server against its clients and our client against its servers.
