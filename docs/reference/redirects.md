# Redirects

Redirects (M5's client, C5): where an answer sends a client next (RFC 9110 15.4), and a URI reference resolved against its base (RFC 3986 5). Neither sends anything, allocates anything or keeps anything: a program asks after each 3xx, and makes the next request of the answer.

**In this section:** [`httpasm_uri_resolve`](#httpasm_uri_resolve) · [`httpasm_redirect_flags`](#httpasm_redirect_flags) · [`httpasm_next_flags`](#httpasm_next_flags) · [`httpasm_redirect_answer`](#httpasm_redirect_answer) · [`httpasm_redirect`](#httpasm_redirect) · [`httpasm_redirect_next`](#httpasm_redirect_next) · [`httpasm_redirect_keeps`](#httpasm_redirect_keeps)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* The room httpasm_uri_resolve and httpasm_redirect_next ask for, whatever comes out: every octet of the two texts
 * may become three (an octet no URI holds, percent-encoded), and four are added at most. */
#define HTTPASM_URI_ROOM(base_length, reference_length) \
    (3 * ((size_t)(base_length) + (size_t)(reference_length)) + 4)
```

<a id="httpasm_uri_resolve"></a>

### `httpasm_uri_resolve`

```c
/* reference[0..reference_length), a URI reference - what a Location, a Link or a page says -, resolved against
 * base[0..base_length), an absolute URI, into out: RFC 3986's transform (5.2.2), dot segments removed (5.2.4), its
 * fragment the reference's own. A reference with a scheme needs no base (NULL, 0). Returns the result's octets, not
 * NUL-terminated, and what lies behind them in out means nothing; -1 when neither text has a scheme, or one is 4 GiB or
 * longer; -2 when capacity is less than HTTPASM_URI_ROOM of the two lengths, whatever the result would have needed. out
 * must not overlap the texts.
 * What no grammar allows is read, never refused:
 *   - whitespace round the reference is no part of it;
 *   - an octet no URI may hold - a control, a space, one of < > \ ^ ` { | } and DQUOTE, anything past 0x7E - is
 *     percent-encoded, each octet by itself, as browsers do it: a letter of UTF-8, or of Latin-1, becomes its own
 *     octets' escapes (.NET's Uri, given Latin-1 octets as a string, writes the two octets such a letter has in
 *     UTF-8). Browsers leave a few as they are, which .NET's Uri encodes too: "|" in a path, \ ^ ` { | } in a query;
 *   - a "%" that starts no escape becomes "%25", as .NET's Uri has it (browsers send it as it is, which no
 *     request-target may hold);
 *   - "[", "]" and a second "#" stay as they are: they are reserved, and to encode one would name another resource;
 *   - in an http or https URI a "\" before the query is a "/", and "http:g" on an http base is "g" (5.2.2's lenient
 *     parser);
 *   - "%2e" is a "." where dot segments are looked for.
 * The scheme comes out in lower case; nothing else is normalized, and nothing is said of what the result is: its host
 * may be none, its scheme any. */
int64_t httpasm_uri_resolve(uint8_t *out, size_t capacity, const uint8_t *base, size_t base_length,
                            const uint8_t *reference, size_t reference_length);
```

<a id="httpasm_redirect_flags"></a>

### `httpasm_redirect_flags`

```c
/* httpasm_redirect.flags: the content of the request that was answered. */
typedef enum httpasm_redirect_flags {
    HTTPASM_REDIRECT_CONTENT = 1,       /* it had content, be it empty */
    HTTPASM_REDIRECT_CONTENT_ONCE = 2   /* which cannot be sent a second time: it came from a stream that is
                                           read. Means nothing without HTTPASM_REDIRECT_CONTENT */
} httpasm_redirect_flags;
```

<a id="httpasm_next_flags"></a>

### `httpasm_next_flags`

```c
/* httpasm_redirect.next_flags: the next request. */
typedef enum httpasm_next_flags {
    HTTPASM_NEXT_SECURE = 1,            /* it goes over https */
    HTTPASM_NEXT_CROSSES = 2,           /* to another origin than the answered request's: another scheme, host or
                                           port */
    HTTPASM_NEXT_RESEND = 4,            /* with the content again */
    HTTPASM_NEXT_BARE = 8,              /* it became a GET: without content, nor the fields that describe one */
    HTTPASM_NEXT_ENCODED_HOST = 16      /* its host holds percent-encodings: a name in UTF-8 that must become its
                                           A-labels (IDNA) before it can be looked up. Decoded it holds no
                                           delimiter, space or control. .NET's Uri does not parse such a host;
                                           decode it first */
} httpasm_next_flags;
```

<a id="httpasm_redirect_answer"></a>

### `httpasm_redirect_answer`

```c
/* What httpasm_redirect_next answers: HTTPASM_REDIRECT_FOLLOW, or why the answer is the caller's own. When several
 * reasons hold, what the Location is comes before what the request may do: another scheme, a user, no place, a
 * downgrade, content that is spent, the limit. */
typedef enum httpasm_redirect_answer {
    HTTPASM_REDIRECT_NONE = 0,          /* no redirect: another status than 300, 301, 302, 303, 307 and 308, no
                                           Location or an empty one, a CONNECT */
    HTTPASM_REDIRECT_FOLLOW = 1,        /* the next request is in the structure */
    HTTPASM_REDIRECT_MALFORMED = 2,     /* the Location names no place: no host; one that no host can be, or that
                                           hides behind percent-encodings what none may hold ("a.example%2F.b");
                                           port 0, or none that exists */
    HTTPASM_REDIRECT_SCHEME = 3,        /* another scheme than http and https */
    HTTPASM_REDIRECT_USERINFO = 4,      /* a user before its host ("https://bank.example@evil.example/"), which is
                                           an error in what a server sends (RFC 9110 4.2.4) */
    HTTPASM_REDIRECT_DOWNGRADE = 5,     /* from https to http */
    HTTPASM_REDIRECT_SPENT = 6,         /* the content would have to go again, and cannot */
    HTTPASM_REDIRECT_LIMIT = 7          /* .most were followed for this request already */
} httpasm_redirect_answer;
```

```c
/* As many redirects are followed for one request unless the caller says otherwise: .NET's MaxAutomaticRedirections. */
#define HTTPASM_REDIRECT_MOST 50
```

<a id="httpasm_redirect"></a>

### `httpasm_redirect`

```c
/* One redirect (88 octets; struct id 110): what httpasm_redirect_next is told of a request and its answer, and what
 * it says of the next request. The caller fills the first half, the function the second. */
typedef struct httpasm_redirect {
    const uint8_t *uri;                 /* in: the URI the answered request was sent for, absolute, http or https,
                                           with the fragment the caller's own URI had: the next one inherits it */
    const uint8_t *location;            /* in: the answer's Location - the first, when it has several -, or NULL */
    uint8_t *next;                      /* in: the room for the next URI; overlaps neither text, and what lies behind
                                           the URI in it means nothing */
    uint32_t uri_length;
    uint32_t location_length;
    uint32_t next_capacity;             /* in: HTTPASM_URI_ROOM(uri_length, location_length) at least */
    uint32_t flags;                     /* in: httpasm_redirect_flags */
    uint16_t status;                    /* in: the answer's */
    uint16_t method;                    /* in: the request's HTTPASM_METHOD_*, 0 for any other */
    uint32_t followed;                  /* in: the redirects followed for this request before this one */
    uint32_t most;                      /* in: as many are followed; 0: HTTPASM_REDIRECT_MOST */
    uint32_t next_length;               /* out, from here on: the next URI's octets, in next. Told with
                                           _MALFORMED, _SCHEME and _USERINFO too, as httpasm_uri_resolve has it */
    uint32_t next_flags;                /* httpasm_next_flags */
    uint16_t next_method;               /* HTTPASM_METHOD_GET, or method again (0: the same other one) */
    uint16_t next_port;                 /* host byte order: the URI's, or its scheme's own */
    uint32_t authority;                 /* offsets into next: the value of the next Host field - the host, and the
                                           port where it is not the scheme's own - ... */
    uint32_t authority_length;
    uint32_t host_length;               /* ... whose first octets are the host, an IPv6 address in its brackets */
    uint32_t target;                    /* the path and the query: the next request-target */
    uint32_t target_length;
    uint32_t reserved;                  /* zero */
} httpasm_redirect;
```

<a id="httpasm_redirect_next"></a>

### `httpasm_redirect_next`

```c
/* What follows an answer: a httpasm_redirect_answer; -1 when uri is no http or https URI with a host, -2 when
 * next_capacity is too small - the caller's mistakes both, never a server's. With HTTPASM_REDIRECT_FOLLOW, and with
 * _DOWNGRADE, _SPENT and _LIMIT for a program that decides otherwise, the next request is told whole:
 *   - its URI: the Location resolved against uri (httpasm_uri_resolve), with uri's fragment when it names none (RFC
 *     9110 10.2.2), in http's normal form (4.2.3): the host in lower case, no default port, "/" for no path;
 *   - its method: GET after 303 to anything but GET and HEAD, and after 300, 301 and 302 to a POST; the request's own
 *     otherwise, always after 307 and 308;
 *   - the content again when the method stayed (HTTPASM_NEXT_RESEND);
 *   - which of the request's fields go along: httpasm_redirect_keeps.
 * Footgun: a redirect to another origin (HTTPASM_NEXT_CROSSES) after 307 or 308 carries the content there, as the RFC
 * wants; a program whose content is not for everybody looks at that flag before it sends. */
int httpasm_redirect_next(httpasm_redirect *redirect);
```

<a id="httpasm_redirect_keeps"></a>

### `httpasm_redirect_keeps`

```c
/* Whether a field of the answered request - its name[0..length), in any case - goes with the next one: 1 or 0, by
 * next_flags of a redirect that httpasm_redirect_next answered HTTPASM_REDIRECT_FOLLOW for (RFC 9110 15.4's list).
 * Left behind are
 *   - always: Authorization and Proxy-Authorization, which whoever holds the credentials adds again where they are
 *     due;
 *   - to another origin: Host, Cookie, Referer and Origin;
 *   - with a request that became a GET: Content-* and what else describes content - Digest, Repr-Digest,
 *     Last-Modified, Transfer-Encoding, Trailer, Expect.
 * What a client makes anew for each request - Host, Cookie, Content-Length, Transfer-Encoding - it leaves out before
 * it asks.
 * Footgun: a field of the program's own goes along to whatever origin comes next. A secret in one that nobody else
 * knows to be a secret (an X-Api-Key) is the caller's to hold back when HTTPASM_NEXT_CROSSES is set. */
int httpasm_redirect_keeps(const httpasm_redirect *redirect, const uint8_t *name, size_t length);
```
