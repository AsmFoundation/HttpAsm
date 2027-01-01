# HTTP/1.1

HTTP/1.1 (RFC 9112) is a codec in the core - parsers and writers that do no I/O - and a connection loop in
the engine that drives it.

## Parsing a request head

`httpasm_h1_parse_request` parses one head from the octets received so far:

- **> 0:** the head's length. The request view and its field records point into the buffer.
- **0:** the head is incomplete. The caller appends what arrives next and calls again; `scan_from`
  remembers where the search for the head's end resumes, so no octet is searched twice. A stale
  `scan_from` past the buffer's end costs a rescan, never a missed line.
- **< 0:** a status to answer before closing the connection: 400, 414, 417, 431, 501 or 505, with the
  broken rule named.

The parser is strict where leniency is what request smuggling feeds on:

- **Lines end in CRLF.** A bare LF is refused.
- **Transfer-Encoding with Content-Length is refused,** as is Transfer-Encoding in an HTTP/1.0 message, or
  one whose final coding is not chunked. Codings other than chunked answer 501.
- **Limits:** a head of 65,536 octets at most (431 past it), a target of 8,192 (414), 128 field lines
  (431) - each the caller's to change (`httpasm_h1_limits`). The request line by itself (414) and the field lines
  by themselves (431) may have a limit too (not in 0.1.0-prerelease1; see [Limits](limits.md#requests)).
- **A target holds a URI's characters,** each `%` with its two digits. Browsers send others too, as a script wrote
  them (`/search?tags=a|b`), and a server that is told to takes them as they are (`HTTPASM_H1_RAW_TARGETS`, which
  the ASP.NET Core server sets by itself; not released yet): every visible ASCII character but `#`. Control
  characters, spaces and octets beyond ASCII are refused in any case, for one server may take them for a target's
  end and the next for a part of it. See [Targets that are no URIs](../../guide/server.md#targets-that-are-no-uris).

The head is scanned sixteen octets at a time: the baseline uses SSE2, which every x86-64 processor has,
and a v2 version SSE4.2 (see [CPU tiers](../cpu-tiers.md)).

## Bodies

- **Content-Length** bodies are read to their length.
- **Chunked bodies are decoded in place** (`httpasm_h1_chunked_decode`): the data octets move to the front
  of the buffer, the framing goes. A chunk size past 2^63 is refused; chunk extensions are skipped, at most
  4,096 octets a line, without control characters.
- **Trailers** come after the last chunk and are kept apart from the head (`HTTPASM_FIELD_FLAG_TRAILER`),
  never merged into it.
- **`Expect: 100-continue`** gets one 100 (Continue) while the body has not all arrived; an HTTP/1.0
  request never gets a 1xx (RFC 9110 15.2).

## The connection

- **The input buffer always starts with the current message,** which the parser reads in place. When a body
  is larger than the buffer, the buffer grows, and every pointer into it moves by the same distance.
- **Pipelining:** every request a read brought is answered before the flush, in request order, so pipelined
  requests cost one send for the batch (RFC 9112 9.3.2). A request that a handler defers holds up the ones
  behind it: answers leave in order. With [rings](../engine/workers.md#handlers-and-rings) those that a server may work on
  side by side do not wait for each other: up to 32 that came whole, all with a safe method (GET, HEAD, OPTIONS, TRACE) and without
  a content, are handed over together. Their answers may come in any order and leave in the requests'. A POST, or whatever
  else comes between, waits until those before it are answered.
- **Back-pressure:** while more than 1 MiB of output waits to be sent, the connection is not read.
- **Persistence:** a connection stays open after an answer unless the request asked to close it, or is
  HTTP/1.0 without keep-alive (RFC 9112 9.3), or is a CONNECT: every CONNECT is answered with an error, and a
  server that rejects one closes the connection (RFC 9931 8), so octets a client sent behind it - a tunnel's,
  before any answer - are never read as the next request.
- **A 505** says which versions the server speaks - "HTTP/1.1, and HTTP/2 with prior knowledge", or HTTP/1.1
  alone where it was [told so](../../guide/server.md#one-version-alone) - not only that it refused one.

## The client's side

`httpasm_h1_parse_response` reads one response head for a request whose method it is told (HEAD and
CONNECT decide the framing). An obsolete line folding is replaced with spaces in place, as RFC 9112 5.2
requires of a user agent, before anything looks at the value: a folded Content-Length frames the body by
all of its lines. The folds of an answer's trailer section go the same way (`HTTPASM_H1_JOIN_FOLDS`), and those of a
request's are refused. A 1xx comes back marked bodiless: the caller reads the final answer after it. A 2xx to CONNECT opens a
tunnel whatever its framing fields hold, one that cannot be read too (RFC 9112 6.3): the octet behind the head is the tunnel's. A
status line that ends with its code, without the space that a server must send behind it (RFC 9112 4), is read
with an empty reason. Blanks behind a chunk's size, which some servers pad to a width though no grammar has it, are
read in an answer (`HTTPASM_CHUNKED_PADDED`) and refused in a request, whose chunks a proxy in front may read otherwise.

`Keep-Alive: timeout=5, max=100` is what Node and Apache say of a connection that they keep, though no RFC defines the
two words. The parser tells how long the server waits (`idle_seconds`), and a `timeout` or a `max` of 0 ends the
connection as `Connection: close` does. Both clients use a connection a second less than its server said, so that no
request meets the server's close on its way.

## Writers

- `httpasm_h1_write_response`: the status line, the framing fields, Date, the caller's fields.
- `httpasm_h1_write_request`: the request line, Host first, the fields, the framing. For a proxy that reads the request it writes the whole URI
  (`HTTPASM_REQUEST_ABSOLUTE`: RFC 9112 3.2.2). A `TE` field goes out as `trailers` and nothing else, with the connection option that
  belongs to it (RFC 9110 10.1.4), for nothing here undoes a transfer coding but chunked.
- `httpasm_h1_write_chunk` and `httpasm_h1_write_last_chunk`: chunks, and the end with its trailers.

A writer never sends what HttpAsm's own parser would refuse to read: a Content-Length past 2^63 - 1 is
refused on writing as on reading.

## Proven by

The registry's rows of RFC 9110 and 9112, the two published smuggling corpora (1,671 requests, each judged
by the parser and by an independent strict reading: see [Floods and smuggling](../../proof/floods.md)), the
HTTP/1.1 fuzzers, and interop with curl and the reference servers.
