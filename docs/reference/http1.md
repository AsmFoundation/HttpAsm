# HTTP/1.1

HTTP/1.1 (RFC 9112), sans-I/O

**In this section:** [`httpasm_h1_parse_request`](#httpasm_h1_parse_request) · [`httpasm_h1_chunked_decode`](#httpasm_h1_chunked_decode) · [`httpasm_h1_parse_trailers`](#httpasm_h1_parse_trailers) · [`httpasm_h1_parse_response`](#httpasm_h1_parse_response) · [`httpasm_h1_write_response`](#httpasm_h1_write_response) · [`httpasm_h1_write_request`](#httpasm_h1_write_request) · [`httpasm_h1_write_chunk`](#httpasm_h1_write_chunk) · [`httpasm_h1_write_last_chunk`](#httpasm_h1_write_last_chunk)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_h1_parse_request"></a>

### `httpasm_h1_parse_request`

```c
/* Parses one request head from buf[0..len). Returns:
 *   > 0  the head's length, leading empty lines included. *request and fields[0..field_count)
 *        are filled, with pointers into buf; *scan_from is reset to 0.
 *   0    the head is incomplete: call again with more octets appended (the buffer may move; the
 *        offsets may not). *scan_from remembers where the search for the head's end resumes;
 *        set it to 0 before each new message. A *scan_from past len (a value left over from a
 *        longer buffer) is ignored and the search starts over, so a stale one costs a rescan,
 *        never a missed line; one at or below len is trusted: octets before it are not searched
 *        again.
 *   < 0  -status (400, 414, 417, 431, 501 or 505): answer with that status and close the
 *        connection. request->error names the rule. *scan_from is reset to 0.
 * limits may be NULL (every default); fields must hold limits->max_fields records (default 128).
 * How a head is cut into pieces changes nothing about its outcome.
 * Lines must end in CRLF (a bare LF is refused). A Transfer-Encoding with Content-Length, in an
 * HTTP/1.0 message, or whose final coding is not chunked is refused. Codings other than chunked
 * answer 501 for now. A target holds a URI's characters, unless limits->flags says
 * HTTPASM_H1_RAW_TARGETS. */
int64_t httpasm_h1_parse_request(const uint8_t *buf, size_t len, size_t *scan_from,
                                 const httpasm_h1_limits *limits, httpasm_request *request,
                                 httpasm_field *fields);
```

<a id="httpasm_h1_chunked_decode"></a>

### `httpasm_h1_chunked_decode`

```c
/* Decodes a chunked body in place: in[0..len) are body octets as received; the data octets are
 * moved to in[0..*produced) and the framing removed. Returns the octets consumed, or -400 (the
 * state becomes HTTPASM_CHUNKED_ERROR and stays so). It stops after the last chunk's line
 * (state HTTPASM_CHUNKED_TRAILERS): the trailer section starts at in[consumed]. chunk-size is
 * refused past 2^63; chunk-ext is skipped (at most 4096 octets per line, no control
 * characters). state->flags says how strictly it reads (HTTPASM_CHUNKED_PADDED). */
int64_t httpasm_h1_chunked_decode(httpasm_h1_chunked *state, uint8_t *in, size_t len,
                                  size_t *produced);
```

<a id="httpasm_h1_parse_trailers"></a>

### `httpasm_h1_parse_trailers`

```c
/* The trailer section after the last chunk (its fields flagged HTTPASM_FIELD_FLAG_TRAILER, never
 * merged into the header section). Returns its length (2 when empty), 0 incomplete (scan_from as
 * for a head), -400 or -431. *count receives the number of fields. limits->flags says whose it is
 * (HTTPASM_H1_JOIN_FOLDS: an answer's). */
int64_t httpasm_h1_parse_trailers(uint8_t *buf, size_t len, size_t *scan_from,
                                  const httpasm_h1_limits *limits, httpasm_field *fields,
                                  uint32_t *count);
```

<a id="httpasm_h1_parse_response"></a>

### `httpasm_h1_parse_response`

```c
/* The client's side: one response head. request_method is the request's HTTPASM_METHOD_* (HEAD
 * and CONNECT decide the framing). buf is writable: an obs-fold is replaced with SP in place, as
 * RFC 9112 5.2 requires of a user agent. Returns the head's length, 0 incomplete (*scan_from as
 * for httpasm_h1_parse_request, a stale one past len included), -400 (close and discard;
 * head->error names the rule) or -431. A 1xx comes back with HTTPASM_RESPONSE_HEAD_NO_BODY; read
 * the final response after it. Any 2xx to CONNECT opens the tunnel (HTTPASM_RESPONSE_HEAD_TUNNEL): the
 * octets behind the head are the tunnel's, and a Content-Length or Transfer-Encoding among its fields is
 * ignored (RFC 9112 6.3), whatever it holds. (C5) A status line that ends with its code, without the space a
 * server must send behind it (RFC 9112 4), is read as one with an empty reason. */
int64_t httpasm_h1_parse_response(uint8_t *buf, size_t len, size_t *scan_from,
                                  const httpasm_h1_limits *limits, uint32_t request_method,
                                  httpasm_response_head *head, httpasm_field *fields);
```

<a id="httpasm_h1_write_response"></a>

### `httpasm_h1_write_response`

```c
/* A server's response head into out[0..cap): the status-line, the writer's framing fields
 * (Content-Length or Transfer-Encoding, Connection, Date), the caller's fields, CRLF. See
 * httpasm_response for the flags it reports. Returns the head's length, 0 if cap is too small,
 * or -HTTPASM_ERROR_* (nothing written). A content_length past 2^63 - 1 is refused
 * (-HTTPASM_ERROR_CONTENT_LENGTH): HttpAsm's own parsers refuse such a length, and a writer
 * never sends what its library would refuse to read. */
int64_t httpasm_h1_write_response(uint8_t *out, size_t cap, httpasm_response *response);
```

<a id="httpasm_h1_write_request"></a>

### `httpasm_h1_write_request`

```c
/* A client's request head from an httpasm_request: method, target, authority (sent first as
 * Host), fields; flags HTTPASM_REQUEST_CONTENT_LENGTH (with content_length) or _CHUNKED, _CLOSE,
 * _EXPECT_CONTINUE (written only when the request has content: chunked, or a length above 0).
 * Always HTTP/1.1. Returns the length, 0 if cap is too small, or -HTTPASM_ERROR_* (a
 * content_length past 2^63 - 1: -HTTPASM_ERROR_CONTENT_LENGTH, as for responses). (M5's client, C5) For an
 * HTTP proxy, HTTPASM_REQUEST_ABSOLUTE writes the target as an http URI, Host all the same (RFC 9112 3.2.2);
 * an authority that names no host is then -HTTPASM_ERROR_AUTHORITY.
 * (C5) A TE field goes as "trailers" alone, which tells the server that trailer fields are welcome (gRPC's servers want it), with
 * the connection option it needs ("Connection: TE", or "close, TE": RFC 9110 10.1.4); requests over HTTP/2 and HTTP/3, which have no
 * Connection field, carry TE alone. Any other value is -HTTPASM_ERROR_FRAMING_FIELD: it would ask for a transfer coding, and nothing
 * here undoes one but chunked. */
int64_t httpasm_h1_write_request(uint8_t *out, size_t cap, const httpasm_request *request);
```

<a id="httpasm_h1_write_chunk"></a>

### `httpasm_h1_write_chunk`

```c
/* One chunk (len >= 1): hex size CRLF data CRLF. Returns the length, 0 if cap is too small, or
 * -HTTPASM_ERROR_CHUNK for len 0. */
int64_t httpasm_h1_write_chunk(uint8_t *out, size_t cap, const uint8_t *data, size_t len);
```

<a id="httpasm_h1_write_last_chunk"></a>

### `httpasm_h1_write_last_chunk`

```c
/* The end of a chunked body: "0" CRLF, the trailers, CRLF. Returns the length, 0 if cap is too
 * small, or -HTTPASM_ERROR_* for a trailer field that is invalid or not allowed in trailers. */
int64_t httpasm_h1_write_last_chunk(uint8_t *out, size_t cap, const httpasm_field *trailers,
                                    uint32_t count);
```
