# Structures

Structures

**In this section:** [`httpasm_field`](#httpasm_field) · [`httpasm_request`](#httpasm_request) · [`httpasm_response`](#httpasm_response) · [`httpasm_response_head`](#httpasm_response_head) · [`httpasm_h1_chunked`](#httpasm_h1_chunked) · [`httpasm_h1_limits`](#httpasm_h1_limits) · [`httpasm_hpack_output`](#httpasm_hpack_output)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_field"></a>

### `httpasm_field`

```c
/* One field line (32 octets). name and value point into the caller's buffer and are not
 * NUL-terminated. id is the field's HTTPASM_FIELD_* id (httpasm_fields.h), 0 when it is not a
 * known field. */
typedef struct httpasm_field {
    const uint8_t *name;
    const uint8_t *value;
    uint32_t name_length;
    uint32_t value_length;
    uint16_t id;
    uint16_t flags;             /* HTTPASM_FIELD_FLAG_* */
    uint32_t reserved;
} httpasm_field;
```

```c
#define HTTPASM_FIELD_FLAG_TRAILER 0x0001   /* the field came in a trailer section */
/* HPACK: decoder out, the field came as a literal never indexed; encoder in, encode it so. A
 * credential keeps this form when forwarded, so it never enters a compression context
 * (RFC 7541 6.2.3, 7.1.3). */
#define HTTPASM_FIELD_FLAG_NEVER_INDEXED 0x0002
/* HPACK encoder in: do not add this field to the dynamic table (a value that will not repeat). */
#define HTTPASM_FIELD_FLAG_NO_INDEX 0x0004
```

<a id="httpasm_request"></a>

### `httpasm_request`

```c
/* One request's head, as every HTTP version presents it (96 octets). */
typedef struct httpasm_request {
    const uint8_t *method;
    const uint8_t *target;      /* the request-target (HTTP/1.1) or :path (HTTP/2) */
    const uint8_t *authority;   /* HTTP/1.1: Host's value, or the authority of an absolute-form
                                   or authority-form target; HTTP/2: :authority. NULL if none. */
    const uint8_t *scheme;      /* an absolute-form target's scheme; HTTP/2: :scheme. Or NULL. */
    httpasm_field *fields;      /* the caller's array, filled from index 0 */
    uint64_t content_length;    /* with HTTPASM_REQUEST_CONTENT_LENGTH */
    uint32_t method_length;
    uint32_t target_length;
    uint32_t authority_length;
    uint32_t scheme_length;
    uint32_t field_count;
    uint32_t flags;             /* HTTPASM_REQUEST_* */
    uint32_t head_length;       /* HTTP/1.x: the head's octets, leading empty lines included */
    uint16_t method_id;         /* HTTPASM_METHOD_*, 0 for any other method */
    uint8_t version;            /* 10 = HTTP/1.0, 11 = HTTP/1.1, 20 = HTTP/2, 30 = HTTP/3 */
    uint8_t target_form;        /* HTTPASM_TARGET_* */
    uint16_t error;             /* HTTPASM_ERROR_* when parsing failed, else 0 */
    uint16_t reserved0;
    uint32_t reserved1;
    uint64_t reserved2;
} httpasm_request;
```

```c
#define HTTPASM_REQUEST_KEEP_ALIVE      0x0001  /* the connection persists after the response */
#define HTTPASM_REQUEST_CONTENT_LENGTH  0x0002  /* content_length is the body's length */
#define HTTPASM_REQUEST_CHUNKED         0x0004  /* the body is chunked */
#define HTTPASM_REQUEST_EXPECT_CONTINUE 0x0008  /* Expect: 100-continue (HTTP/1.1 and later) */
#define HTTPASM_REQUEST_HOST            0x0010  /* a Host field was present */
#define HTTPASM_REQUEST_TE_TRAILERS     0x0020  /* TE lists "trailers" */
#define HTTPASM_REQUEST_UPGRADE         0x0040  /* an Upgrade field was present */
#define HTTPASM_REQUEST_CLOSE           0x0080  /* Connection: close was present */
/* (HTTPS, M2 step 5) The request's head began in TLS 0-RTT data (the server's configuration
 * allows early data: max_early_data, tickets and a replay filter). Such data is REPLAYABLE (RFC
 * 9846 8: an attacker may deliver it again on another connection): answer 425 (Too Early, RFC
 * 8470 5.2) unless acting on the request twice is harmless; the client then sends it again after
 * the handshake. */
#define HTTPASM_REQUEST_EARLY_DATA      0x0100
/* (M4 step 8) A request the server promised itself (server push: httpasm_exchange_push): the client
 * never sent it, and its exchange answers a PUSH_PROMISE. Set on the promised exchange's request
 * view alone. */
#define HTTPASM_REQUEST_PUSHED          0x0200
```

```c
/* Methods of RFC 9110 section 9.3, and PATCH (RFC 5789). Methods are case-sensitive. */
#define HTTPASM_METHOD_GET      1
#define HTTPASM_METHOD_HEAD     2
#define HTTPASM_METHOD_POST     3
#define HTTPASM_METHOD_PUT      4
#define HTTPASM_METHOD_DELETE   5
#define HTTPASM_METHOD_CONNECT  6
#define HTTPASM_METHOD_OPTIONS  7
#define HTTPASM_METHOD_TRACE    8
#define HTTPASM_METHOD_PATCH    9
```

```c
/* Request-target forms (RFC 9112 section 3.2). */
#define HTTPASM_TARGET_ORIGIN    1  /* "/path?query" */
#define HTTPASM_TARGET_ABSOLUTE  2  /* "http://host/path" */
#define HTTPASM_TARGET_AUTHORITY 3  /* "host:port", CONNECT only */
#define HTTPASM_TARGET_ASTERISK  4  /* "*", OPTIONS only */
```

```c
/* Why a head was refused: httpasm_request.error. */
#define HTTPASM_ERROR_BARE_LF                1  /* a line ended in LF without CR */
#define HTTPASM_ERROR_METHOD                 2  /* the method is not a token */
#define HTTPASM_ERROR_REQUEST_LINE           3  /* not single-SP-separated elements */
#define HTTPASM_ERROR_TARGET                 4  /* an octet or escape a URI may not hold */
#define HTTPASM_ERROR_TARGET_TOO_LONG        5  /* 414 */
#define HTTPASM_ERROR_TARGET_FORM            6  /* the target's form does not suit the method */
#define HTTPASM_ERROR_VERSION                7  /* not HTTP-version's grammar */
#define HTTPASM_ERROR_VERSION_UNSUPPORTED    8  /* a major version other than 1: 505 */
#define HTTPASM_ERROR_OBS_FOLD               9  /* a line starts with whitespace */
#define HTTPASM_ERROR_FIELD_NAME            10  /* a field name is empty or not a token */
#define HTTPASM_ERROR_WHITESPACE_BEFORE_COLON 11
#define HTTPASM_ERROR_FIELD_VALUE           12  /* a control character in a field value */
#define HTTPASM_ERROR_HEAD_TOO_LARGE        13  /* 431 */
#define HTTPASM_ERROR_TOO_MANY_FIELDS       14  /* 431 */
#define HTTPASM_ERROR_HOST_MISSING          15  /* an HTTP/1.1 request without Host */
#define HTTPASM_ERROR_HOST_DUPLICATE        16
#define HTTPASM_ERROR_HOST_INVALID          17  /* Host is not uri-host [ ":" port ] (HTTP/1.1, HTTP/2) */
#define HTTPASM_ERROR_CONTENT_LENGTH        18  /* not 1*DIGIT, or values that differ */
#define HTTPASM_ERROR_TE_AND_CL             19  /* both Transfer-Encoding and Content-Length */
#define HTTPASM_ERROR_TE_HTTP10             20  /* Transfer-Encoding in an HTTP/1.0 message */
#define HTTPASM_ERROR_TE_NOT_CHUNKED        21  /* chunked missing, repeated, or not final */
#define HTTPASM_ERROR_TE_UNKNOWN            22  /* a coding not implemented yet: 501 */
#define HTTPASM_ERROR_EXPECT                23  /* an expectation other than 100-continue: 417 */
#define HTTPASM_ERROR_FRAMING_FIELD         24  /* a writer was given a field it owns */
#define HTTPASM_ERROR_STATUS                25  /* a status outside 100-599, or a bad status-line */
#define HTTPASM_ERROR_CHUNK                 26  /* malformed chunked framing */
#define HTTPASM_ERROR_AUTHORITY             27  /* an authority with octets Host may not hold */
/* HPACK decoding errors: in HTTP/2 each is a COMPRESSION_ERROR for the whole connection, since
 * the decoder's table can no longer be trusted to match the peer's encoder. */
#define HTTPASM_ERROR_HPACK_INDEX           28  /* index 0, or past both tables */
#define HTTPASM_ERROR_HPACK_INTEGER         29  /* past 2^32-1, or more than 5 continuation octets */
#define HTTPASM_ERROR_HPACK_TRUNCATED       30  /* the block ends inside a representation */
#define HTTPASM_ERROR_HPACK_HUFFMAN         31  /* EOS in a string, or bad padding */
#define HTTPASM_ERROR_HPACK_SIZE_UPDATE     32  /* a size update after a field, or above the limit */
#define HTTPASM_ERROR_HPACK_LIMIT           33  /* httpasm_hpack_init: limit too large, or memory too small */
/* HTTP/2 malformed requests (RFC 9113 8.1.1): a stream error PROTOCOL_ERROR for that request. */
#define HTTPASM_ERROR_H2_PSEUDO             34  /* a pseudo-field unknown, repeated, a response's,
                                                   after a regular field, or in trailers */
#define HTTPASM_ERROR_H2_MISSING            35  /* :method, :scheme or :path (CONNECT: :authority)
                                                   missing or empty */
#define HTTPASM_ERROR_H2_CONNECTION_FIELD   36  /* a connection-specific field, or TE but "trailers" */
#define HTTPASM_ERROR_H2_AUTHORITY          37  /* :authority empty, not uri-host [ ":" port ]
                                                   (userinfo included), a CONNECT's without a
                                                   port of 1-65535, or a Host naming another
                                                   authority */
/* (M4 step 7a) QPACK (RFC 9204): the first three each name the HTTP/3 connection error they
 * stand for, and after any of them the table no longer matches the peer's and must not be used
 * again; TOO_LARGE is one stream's error alone. */
#define HTTPASM_ERROR_QPACK_DECOMPRESSION   38  /* a field section that cannot be decoded:
                                                   QPACK_DECOMPRESSION_FAILED (0x200) */
#define HTTPASM_ERROR_QPACK_ENCODER_STREAM  39  /* an encoder instruction refused:
                                                   QPACK_ENCODER_STREAM_ERROR (0x201) */
#define HTTPASM_ERROR_QPACK_DECODER_STREAM  40  /* a decoder instruction refused:
                                                   QPACK_DECODER_STREAM_ERROR (0x202) */
#define HTTPASM_ERROR_QPACK_LIMIT           41  /* init: a capacity or a count of blocked streams
                                                   past the maximum, or memory too small; a
                                                   queue the caller did not drain */
#define HTTPASM_ERROR_QPACK_TOO_LARGE       42  /* a field section holding an integer past 62
                                                   bits, or of 2 GiB or more: a value too large
                                                   to decode, the stream's error
                                                   QPACK_DECOMPRESSION_FAILED (RFC 9204 7.4) -
                                                   the table untouched */
/* (M5's client, C5) HTTP authentication: why no answer to a challenge was made, or what a server
 * failed to prove. */
#define HTTPASM_ERROR_AUTH_CHALLENGE        60  /* no Digest challenge that can be answered: another
                                                   scheme's, no nonce, an unknown algorithm or qop,
                                                   a parameter given twice */
#define HTTPASM_ERROR_AUTH_USER             61  /* a user name with a colon or a control character */
#define HTTPASM_ERROR_AUTH_PASSWORD         62  /* Basic: a password with a control character */
#define HTTPASM_ERROR_AUTH_COUNT            63  /* the nonce was counted to its end, 2^32 - 1 */
#define HTTPASM_ERROR_AUTH_CONTENT          64  /* qop=auth-int, and no digest of the content */
#define HTTPASM_ERROR_AUTH_PROOF            65  /* Authentication-Info's rspauth is not this
                                                   request's: whoever answered did not prove that
                                                   it knows the password */
#define HTTPASM_ERROR_AUTH_MEMORY           66  /* a session's memory is too small, or its random
                                                   octets are too few */
```

```c
/* HTTPS clients (M2 step 5): a TLS failure as an error code. httpasm_client_connect_tls and
 * httpasm_client_send answer -(HTTPASM_ERROR_TLS_ALERT + the alert's description: one of
 * HTTPASM_TLS_ALERT_*), plus HTTPASM_ERROR_TLS_PEER when the server sent the alert (it refused
 * something of ours: our certificate, our hello) rather than our engine (it refused the
 * server's: its certificate's signature, a record that does not open). Above every errno and
 * every HTTPASM_ERROR_* rule, so no code means two things. */
#define HTTPASM_ERROR_TLS_ALERT           0x1000
#define HTTPASM_ERROR_TLS_PEER            0x0100
```

```c
/* The HTTP clients: an HTTP rule broken - by the response, or by the request the writer refused -
 * as an error code: httpasm_client_send (and httpasm_fetch and httpasm_ocsp_fetch, which return
 * its answers) answer -(HTTPASM_ERROR_RULE + the rule's HTTPASM_ERROR_*). Footgun fixed in M3
 * step 7d: the rules alone (1 to 37) were errno's numbers too - -12 meant HTTPASM_ERROR_FIELD_VALUE
 * and ENOMEM, -32 a rule and EPIPE. Above every errno (Linux's stay below 4096), apart from the TLS
 * codes (0x1000 to 0x11FF) and the fetch's (0x2001 on), so no code is two things. */
#define HTTPASM_ERROR_RULE                0x3000
```

<a id="httpasm_response"></a>

### `httpasm_response`

```c
/* What a server answers (48 octets), for httpasm_h1_write_response. flags is in and out. */
typedef struct httpasm_response {
    const httpasm_field *fields;    /* the handler's fields; never Content-Length,
                                       Transfer-Encoding, Connection, Keep-Alive, TE */
    const uint8_t *date;            /* a 29-octet IMF-fixdate, or NULL (no Date field) */
    uint64_t content_length;        /* with HTTPASM_RESPONSE_LENGTH */
    uint32_t field_count;
    uint32_t flags;                 /* HTTPASM_RESPONSE_* */
    uint16_t status;                /* 100-599 */
    uint8_t request_version;        /* the request's: 10 or 11 */
    uint8_t request_method;         /* the request's HTTPASM_METHOD_*: HEAD and CONNECT matter */
    uint32_t alt_svc_length;        /* (M4 step 7d) alt_svc's octets; 0: none (was reserved) */
    const uint8_t *alt_svc;         /* (M4 step 7d) an Alt-Svc field value (RFC 7838), written as
                                       "Alt-Svc: <value>" into a final response (not a 1xx) unless
                                       fields carry an Alt-Svc of their own - the caller's wins, so a
                                       handler's "clear" never meets an advertisement in one list,
                                       which RFC 7838 3 makes invalid. Checked as any field value (no
                                       CTL but HTAB, no whitespace at either end): a bad one, or
                                       NULL with a length, is HTTPASM_ERROR_FIELD_VALUE. The server
                                       sets it on HTTPS answers while it serves HTTP/3 (was
                                       reserved2) */
} httpasm_response;
```

```c
#define HTTPASM_RESPONSE_LENGTH   0x0001  /* in: content_length is the body's length */
#define HTTPASM_RESPONSE_CLOSE    0x0002  /* in/out: the connection closes after this response */
#define HTTPASM_RESPONSE_CHUNKED  0x0004  /* out: send the body chunked */
#define HTTPASM_RESPONSE_NO_BODY  0x0008  /* out: send nothing after the head */
```

<a id="httpasm_response_head"></a>

### `httpasm_response_head`

```c
/* A response's head as a client reads it (64 octets). */
typedef struct httpasm_response_head {
    const uint8_t *reason;
    httpasm_field *fields;          /* the caller's array */
    uint64_t content_length;        /* with HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH */
    uint32_t reason_length;
    uint32_t field_count;
    uint32_t flags;                 /* HTTPASM_RESPONSE_HEAD_* */
    uint32_t head_length;
    uint16_t status;                /* the 3DIGIT as received */
    uint8_t version;                /* 10, 11; 20 over HTTP/2 (httpasm_h2_response), 30 over HTTP/3, 9 for
                                       hq-interop's HTTP/0.9 */
    uint8_t reserved0;
    uint16_t error;                 /* HTTPASM_ERROR_* when parsing failed */
    uint16_t reserved1;
    uint64_t reserved2;
    uint64_t reserved3;
} httpasm_response_head;
```

```c
#define HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH 0x0001 /* the body is content_length octets */
#define HTTPASM_RESPONSE_HEAD_CHUNKED       0x0002  /* the body is chunked */
#define HTTPASM_RESPONSE_HEAD_UNTIL_CLOSE   0x0004  /* the body runs until the server closes */
#define HTTPASM_RESPONSE_HEAD_NO_BODY       0x0008  /* no body (HEAD, 1xx, 204, 304) */
#define HTTPASM_RESPONSE_HEAD_TUNNEL        0x0010  /* a 2xx to CONNECT */
#define HTTPASM_RESPONSE_HEAD_KEEP_ALIVE    0x0020  /* the connection may carry another request */
```

<a id="httpasm_h1_chunked"></a>

### `httpasm_h1_chunked`

```c
/* The chunked decoder's state between calls (32 octets): zero it before each body. */
typedef struct httpasm_h1_chunked {
    uint64_t remaining;             /* data octets left in the current chunk */
    uint64_t total;                 /* data octets decoded so far */
    uint32_t state;                 /* HTTPASM_CHUNKED_* */
    uint32_t extension_length;
    uint32_t size_digits;
    uint32_t reserved;
} httpasm_h1_chunked;
```

```c
#define HTTPASM_CHUNKED_SIZE      0
#define HTTPASM_CHUNKED_EXTENSION 1
#define HTTPASM_CHUNKED_SIZE_LF   2
#define HTTPASM_CHUNKED_DATA      3
#define HTTPASM_CHUNKED_DATA_CR   4
#define HTTPASM_CHUNKED_DATA_LF   5
#define HTTPASM_CHUNKED_TRAILERS  6   /* the last chunk was read: the trailer section follows */
#define HTTPASM_CHUNKED_ERROR     7
#define HTTPASM_CHUNKED_EXTENSION_BWS 8 /* whitespace after chunk-size: only ";" may follow */
```

<a id="httpasm_h1_limits"></a>

### `httpasm_h1_limits`

```c
/* What one HTTP/1.1 head may take (16 octets). A zero field takes its default. */
typedef struct httpasm_h1_limits {
    uint32_t max_head;          /* the head's octets; default 65536 (431 beyond) */
    uint32_t max_target;        /* the request-target's octets; default 8192 (414 beyond) */
    uint32_t max_fields;        /* field lines; the fields array holds this many; default 128 */
    uint32_t reserved;
} httpasm_h1_limits;
```

<a id="httpasm_hpack_output"></a>

### `httpasm_hpack_output`

```c
/* Where httpasm_hpack_decode puts a header block's fields (48 octets). Names and values from
 * HPACK's static table point at the library's constant text; all others are copied into space,
 * so the records stay valid however the dynamic table changes afterwards. */
typedef struct httpasm_hpack_output {
    httpasm_field *fields;      /* the caller's array */
    uint8_t *space;             /* decoded names and values go here */
    size_t space_size;
    size_t space_used;          /* out */
    uint64_t list_size;         /* out: RFC 9113 6.5.2's header list size (name + value + 32 per
                                   field), over every field, those that did not fit included */
    uint32_t max_fields;
    uint32_t count;             /* out: records written */
} httpasm_hpack_output;
```
