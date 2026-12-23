# Field rules

Field rules (RFC 9110 sections 5.1, 5.5, 5.6.2)

**In this section:** [`httpasm_token_length`](#httpasm_token_length) · [`httpasm_field_value_scan`](#httpasm_field_value_scan) · [`httpasm_field_id`](#httpasm_field_id) · [`httpasm_field_name`](#httpasm_field_name) · [`httpasm_alt_svc`](#httpasm_alt_svc) · [`httpasm_alt_svc_next`](#httpasm_alt_svc_next)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_token_length"></a>

### `httpasm_token_length`

```c
/* The number of leading octets of p[0..n) that are tchar, n when all are. p holds a valid token
 * (a method, a field name) when n > 0 and the result is n. Reads nothing past p + n; p may be
 * NULL when n is 0. */
size_t httpasm_token_length(const uint8_t *p, size_t n);
```

<a id="httpasm_field_value_scan"></a>

### `httpasm_field_value_scan`

```c
/* The index of the first octet of p[0..n) that a field value may not hold, n when there is none.
 * The forbidden octets are the control characters other than HTAB: 0x00-0x08, 0x0A-0x1F, 0x7F.
 * CR, LF and NUL must never reach a peer. HttpAsm also refuses the other control characters,
 * which RFC 9110 lets a recipient keep. Whitespace at the value's ends is not checked: HTTP/1.1
 * trims it, and HTTP/2 and HTTP/3 forbid it. May read up to 16 octets from p when n < 16, but
 * only within p's 4 KiB page, which cannot fault. p may be NULL when n is 0. */
size_t httpasm_field_value_scan(const uint8_t *p, size_t n);
```

<a id="httpasm_field_id"></a>

### `httpasm_field_id`

```c
/* The HTTPASM_FIELD_* id of a field name, compared without regard to case (RFC 9110 5.1); 0 when
 * the name is not a known field or not a token. */
uint32_t httpasm_field_id(const uint8_t *name, size_t n);
```

<a id="httpasm_field_name"></a>

### `httpasm_field_name`

```c
/* A known field's name, lower case and not NUL-terminated, with its length in *length; NULL and
 * 0 for an id that is not a known field's. length may be NULL. */
const uint8_t *httpasm_field_name(uint32_t id, size_t *length);
```

<a id="httpasm_alt_svc"></a>

### `httpasm_alt_svc`

```c
/* (M5's client, C4c) One alternative service of an Alt-Svc field value (RFC 7838 3), as
 * httpasm_alt_svc_next reads it (528 octets; struct id 105): a protocol, a host and a port at
 * which an origin says it is served too, and for how long that may be believed. Neither name is
 * NUL-terminated; what lies past their lengths means nothing. */
typedef struct httpasm_alt_svc {
    uint32_t max_age;                   /* the seconds it may be used for new connections, counted
                                           from when its answer was generated - the answer's Age
                                           counts against them -: "ma", 2147483648 at most (RFC
                                           9111 1.2.2), 86400 when the value names none (3.1).
                                           0: not at all */
    uint16_t port;                      /* 1 to 65535 */
    uint8_t persist;                    /* 1: "persist=1", it outlives a change of network; 0:
                                           a client that notices one forgets it (2.2) */
    uint8_t protocol_length;            /* 1 to 255 */
    uint8_t host_length;                /* 0: the origin's own host */
    uint8_t reserved[7];
    uint8_t protocol[256];              /* its ALPN protocol name, the percent-encoding undone:
                                           "h3", "h2", "http/1.1", ... */
    uint8_t host[256];                  /* a uri-host (RFC 3986 3.2.2): a name, an IPv4 address,
                                           or an IPv6 one in its brackets */
} httpasm_alt_svc;
```

<a id="httpasm_alt_svc_next"></a>

### `httpasm_alt_svc_next`

```c
/* The next alternative of an Alt-Svc field value (or of an ALTSVC frame's), value[0..length) -
 * the server's preferred one first -, from *offset on: 0 for the first call, moved past what was
 * read by each. An answer with several Alt-Svc fields has one list spread over them, in their
 * order. Returns:
 *   1   an alternative, in *alternative;
 *   2   "clear": the origin wants every alternative known for it forgotten, those of the same
 *       answer included, wherever it stands among them (3);
 *   0   the value's end;
 *   -1  a malformed member: *offset stays there, so each later call answers so again. What came
 *       before it stands; what follows cannot be told apart, for a quoted-string may hold commas.
 * Passed over, for they name nothing a client could reach: a port of 0, none, or one past 65535;
 * a host that is no uri-host or longer than 255 octets; a protocol's name past ALPN's 255 octets
 * or with a "%" that starts no escape; and an "ma" that is no number, whose lifetime would be a
 * guess. Ignored: unknown parameters, a "persist" other than 1, empty members. *alternative is
 * written only as scratch for every answer but 1.
 * Footgun: this reads, it does not judge. An alternative is the origin's only once it presents a
 * certificate for the ORIGIN's name (RFC 7838 2.1), whatever host it names here; the request's
 * URI, its Host and its :authority stay the origin's too. */
int httpasm_alt_svc_next(const uint8_t *value, size_t length, size_t *offset,
                         httpasm_alt_svc *alternative);
```
