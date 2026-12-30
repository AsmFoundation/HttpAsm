# HTTP/2

HTTP/2 (RFC 9113): the request view of a decoded header list. The server speaks HTTP/2 on its own (h2c with prior knowledge); these are its rules, for callers that decode themselves.

**In this section:** [`httpasm_h2_request`](#httpasm_h2_request) · [`httpasm_h2_trailers`](#httpasm_h2_trailers) · [`httpasm_h3_request`](#httpasm_h3_request) · [`httpasm_h3_trailers`](#httpasm_h3_trailers) · [`httpasm_h2_response`](#httpasm_h2_response) · [`httpasm_h3_response`](#httpasm_h3_response)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_h2_request"></a>

### `httpasm_h2_request`

```c
/* Checks a request's decoded header list (RFC 9113 8.2, 8.3: lower-case token names, valid
 * values, pseudo-fields first and once, no connection-specific field, TE only "trailers",
 * :path with HTTP/1.1's target octets, :authority without userinfo and matching any Host) and
 * fills request: method, target (:path; :authority for CONNECT), authority (else Host), scheme,
 * version 20, flags, content_length, and fields/field_count (the regular fields, after the
 * pseudo-fields in the same array). flags (2026-12-30): HTTPASM_H1_RAW_TARGETS takes a :path that
 * holds what no URI may, as HTTP/1.1's parser does with it; else 0. Returns 0, or -HTTPASM_ERROR_*
 * with request->error set: malformed (a stream error PROTOCOL_ERROR), except -HTTPASM_ERROR_EXPECT
 * (answer 417). */
int httpasm_h2_request(httpasm_field *fields, uint32_t count, httpasm_request *request,
                       uint32_t flags);
```

<a id="httpasm_h2_trailers"></a>

### `httpasm_h2_trailers`

```c
/* Checks a trailer section, a request's or a response's: no pseudo-field, valid names and values, and (M5's client, C5) no
 * connection-specific field, TE only "trailers", as in the head (RFC 9113 8.2.2: "any message containing" one). Flags each
 * record HTTPASM_FIELD_FLAG_TRAILER. 0, or -HTTPASM_ERROR_H2_PSEUDO / -FIELD_NAME / -FIELD_VALUE /
 * -H2_CONNECTION_FIELD. */
int httpasm_h2_trailers(httpasm_field *fields, uint32_t count);
```

<a id="httpasm_h3_request"></a>

### `httpasm_h3_request`

```c
/* (M4 step 7b) HTTP/3's request view (RFC 9114 4.2-4.4): httpasm_h2_request's rules - one source,
 * so neither version takes a request the other refuses for a rule they share - with version 30
 * and RFC 9114 4.3.1's two of its own: a request whose :scheme is "http" or "https" (any case)
 * names its authority, by :authority or Host (else -HTTPASM_ERROR_H2_MISSING), and a Host present
 * is not empty (else -HTTPASM_ERROR_HOST_INVALID). The same flags and codes as httpasm_h2_request's;
 * each code but -HTTPASM_ERROR_EXPECT makes the request malformed: H3_MESSAGE_ERROR on its stream
 * (4.1.2). */
int httpasm_h3_request(httpasm_field *fields, uint32_t count, httpasm_request *request,
                       uint32_t flags);
```

<a id="httpasm_h3_trailers"></a>

### `httpasm_h3_trailers`

```c
/* HTTP/3's trailer section (RFC 9114 4.2, 4.3), as httpasm_h2_trailers checks it. */
int httpasm_h3_trailers(httpasm_field *fields, uint32_t count);
```

<a id="httpasm_h2_response"></a>

### `httpasm_h2_response`

```c
/* (M4 step 9) Checks a response's decoded header list - what a client takes from a server (RFC 9113 8.2, 8.3, 8.3.2;
 * RFC 9114 4.2, 4.3, 4.3.2): lower-case token names and valid values, as a request's; the pseudo-field first and once,
 * and only :status (a request's pseudo-fields and undefined ones are malformed); :status present, three digits of 100
 * to 599 (RFC 9110 15); no connection-specific field - Connection, Keep-Alive, Proxy-Connection, Transfer-Encoding,
 * Upgrade, and TE, whose one exception is a request's; Content-Length 1*DIGIT (repeated only with the same value) - and
 * fills head: status, version 20, flags (KEEP_ALIVE always; CONTENT_LENGTH with content_length; NO_BODY for 1xx, 204
 * and 304 - a response to HEAD has none either, which only the caller knows), and fields/field_count: the regular
 * fields, after the pseudo-field in the same array. reason and head_length stay 0. 0, or -HTTPASM_ERROR_* with
 * head->error set - H2_PSEUDO, H2_MISSING, STATUS, H2_CONNECTION_FIELD, FIELD_NAME, FIELD_VALUE, CONTENT_LENGTH - each
 * a malformed response (a stream error PROTOCOL_ERROR: RFC 9113 8.1.1), which a client must not accept. Footgun: that
 * the DATA matches Content-Length is the caller's to check. */
int httpasm_h2_response(httpasm_field *fields, uint32_t count, httpasm_response_head *head);
```

<a id="httpasm_h3_response"></a>

### `httpasm_h3_response`

```c
/* (M4 step 9) HTTP/3's response view (RFC 9114 4.2-4.3.2): httpasm_h2_response's rules - one source, so a client of
 * either version refuses what the other refuses - with version 30. Every failure is a malformed response:
 * H3_MESSAGE_ERROR on its stream (RFC 9114 4.1.2), which a client MUST NOT accept (RFC9114-4.1.2-5#2). */
int httpasm_h3_response(httpasm_field *fields, uint32_t count, httpasm_response_head *head);
```
