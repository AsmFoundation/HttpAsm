# Authentication

HTTP authentication (RFC 9110 11, RFC 7617, RFC 7616), a client's side: the challenges of a 401 or a 407 read, and Basic's and Digest's answers to them made. Everything works in the caller's memory; nothing is sent, asked or remembered: which user and which password, and whether a request may be sent again, are the caller's. Negotiate's and NTLM's challenges are read here too; their answers are not made (they authenticate a connection, not a request). User names and passwords are octets. Give them in UTF-8, whether or not the challenge asks for it (charset="UTF-8"): it is the one charset the RFCs define, and what other clients send. Where a challenge does ask, the server expects them in Unicode's normalization form C as well (RFC 7617 2.1), which is the caller's to see to. No branch, address or system call depends on a password, on H(A1), or on a user name that goes out hashed (Digest's userhash) or encoded (Basic), and every buffer, register and stack frame they passed through is wiped before a function returns. So is what a signal wrote meanwhile: it has the kernel put every register on the stack, where they stay when its handler is done. For that httpasm\_basic\_write and httpasm\_digest\_init, \_write, \_verify and \_next need 11 KiB of stack each.

**In this section:** [`httpasm_challenge`](#httpasm_challenge) · [`httpasm_challenge_next`](#httpasm_challenge_next) · [`httpasm_auth_param`](#httpasm_auth_param) · [`httpasm_auth_param_next`](#httpasm_auth_param_next) · [`httpasm_auth_param_value`](#httpasm_auth_param_value) · [`httpasm_auth_choose`](#httpasm_auth_choose) · [`httpasm_basic_text_length`](#httpasm_basic_text_length) · [`httpasm_basic_write`](#httpasm_basic_write) · [`httpasm_basic_covers`](#httpasm_basic_covers) · [`httpasm_digest`](#httpasm_digest) · [`httpasm_digest_request`](#httpasm_digest_request) · [`httpasm_digest_strength`](#httpasm_digest_strength) · [`httpasm_digest_stale`](#httpasm_digest_stale) · [`httpasm_digest_size`](#httpasm_digest_size) · [`httpasm_digest_init`](#httpasm_digest_init) · [`httpasm_digest_wipe`](#httpasm_digest_wipe) · [`httpasm_digest_qop`](#httpasm_digest_qop) · [`httpasm_digest_content_init`](#httpasm_digest_content_init) · [`httpasm_digest_content_update`](#httpasm_digest_content_update) · [`httpasm_digest_content_final`](#httpasm_digest_content_final) · [`httpasm_digest_text_length`](#httpasm_digest_text_length) · [`httpasm_digest_write`](#httpasm_digest_write) · [`httpasm_digest_verify`](#httpasm_digest_verify) · [`httpasm_digest_next_size`](#httpasm_digest_next_size) · [`httpasm_digest_next`](#httpasm_digest_next) · [`httpasm_digest_covers`](#httpasm_digest_covers)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* The schemes with an id: a bit each, so that several make a set (httpasm_auth_choose). */
#define HTTPASM_AUTH_BASIC          0x0001      /* RFC 7617 */
#define HTTPASM_AUTH_DIGEST         0x0002      /* RFC 7616 */
#define HTTPASM_AUTH_NTLM           0x0004
#define HTTPASM_AUTH_NEGOTIATE      0x0008      /* RFC 4559 */
```

<a id="httpasm_challenge"></a>

### `httpasm_challenge`

```c
/* One challenge (RFC 9110 11.3) of a WWW-Authenticate or a Proxy-Authenticate value (32 octets;
 * struct id 115). Both pointers are into the value read; neither text is NUL-terminated. */
typedef struct httpasm_challenge {
    const uint8_t *scheme;      /* its name, in the server's spelling (a scheme has no case) */
    const uint8_t *text;        /* its token68, or its parameters for httpasm_auth_param_next; NULL
                                   when the scheme stands alone, as NTLM's first challenge does */
    uint32_t scheme_length;
    uint32_t text_length;
    uint32_t id;                /* HTTPASM_AUTH_*; 0 for any other scheme */
    uint32_t flags;             /* HTTPASM_CHALLENGE_* */
} httpasm_challenge;
```

```c
#define HTTPASM_CHALLENGE_TOKEN68   0x0001      /* text is a token68 (NTLM's, Negotiate's data) */
/* A proxy's challenge: Digest's "domain" means nothing in it (RFC 7616 3.3). httpasm_auth_choose
 * sets it; who reads a Proxy-Authenticate value with httpasm_challenge_next sets it for
 * httpasm_digest_init. */
#define HTTPASM_CHALLENGE_PROXY     0x0002
```

<a id="httpasm_challenge_next"></a>

### `httpasm_challenge_next`

```c
/* The next challenge of a field's value, value[0..length), from *offset on: 0 for the first call,
 * moved past what was read by each. An answer may spread its challenges over several fields and put
 * several into one (RFC 9110 11.6.1). Returns:
 *   1   a challenge, in *challenge;
 *   0   the value's end;
 *   -1  nothing that can be read: *offset stays where that begins, so each later call answers so
 *       again. What came before stands. A quoted-string that never closes does it, an octet no field value may hold,
 *       a parameter with no scheme before it, and a value of 2 GiB or more.
 * More is taken than RFC 9110's grammar allows, for a challenge refused is a request that fails: a
 * value without its quotes that is no token (realm=NETGEAR DG834G, nonce=ab/c==), a value that is not
 * there (opaque=), a space where a comma was due, octets that begin nothing. Whatever .NET's reader of
 * these fields takes, this one takes, with the same schemes and the same texts.
 * *challenge is written only as scratch for every answer but 1. */
int httpasm_challenge_next(const uint8_t *value, size_t length, size_t *offset,
                           httpasm_challenge *challenge);
```

<a id="httpasm_auth_param"></a>

### `httpasm_auth_param`

```c
/* One parameter (RFC 9110 11.2) of a challenge, or of an Authentication-Info value (32 octets;
 * struct id 116). Both pointers are into the text read. */
typedef struct httpasm_auth_param {
    const uint8_t *name;        /* in the server's spelling (a name has no case) */
    const uint8_t *value;       /* a quoted-string's octets between its DQUOTEs, quoted-pairs and all;
                                   any other value as it stands */
    uint32_t name_length;
    uint32_t value_length;      /* may be 0 */
    uint32_t id;                /* HTTPASM_AUTH_PARAM_*; 0 for any other name */
    uint32_t flags;             /* HTTPASM_AUTH_PARAM_QUOTED, _ESCAPED */
} httpasm_auth_param;
```

```c
#define HTTPASM_AUTH_PARAM_REALM        1
#define HTTPASM_AUTH_PARAM_DOMAIN       2
#define HTTPASM_AUTH_PARAM_NONCE        3
#define HTTPASM_AUTH_PARAM_OPAQUE       4
#define HTTPASM_AUTH_PARAM_STALE        5
#define HTTPASM_AUTH_PARAM_ALGORITHM    6
#define HTTPASM_AUTH_PARAM_QOP          7
#define HTTPASM_AUTH_PARAM_CHARSET      8
#define HTTPASM_AUTH_PARAM_USERHASH     9
#define HTTPASM_AUTH_PARAM_NEXTNONCE    10
#define HTTPASM_AUTH_PARAM_RSPAUTH      11
#define HTTPASM_AUTH_PARAM_CNONCE       12
#define HTTPASM_AUTH_PARAM_NC           13
```

```c
#define HTTPASM_AUTH_PARAM_QUOTED   0x0001      /* the value was a quoted-string */
#define HTTPASM_AUTH_PARAM_ESCAPED  0x0002      /* and holds quoted-pairs (a "\" before an octet) */
```

<a id="httpasm_auth_param_next"></a>

### `httpasm_auth_param_next`

```c
/* The next parameter of a challenge's text, or of a whole Authentication-Info or
 * Proxy-Authentication-Info value (RFC 9110 11.6.3), from *offset on, as httpasm_challenge_next goes:
 * 1 one in *param, 0 the end, -1 nothing that can be read. A name may come twice, though it must not
 * (11.2): which one counts is the caller's (httpasm_digest_init takes neither). */
int httpasm_auth_param_next(const uint8_t *text, size_t length, size_t *offset,
                            httpasm_auth_param *param);
```

<a id="httpasm_auth_param_value"></a>

### `httpasm_auth_param_value`

```c
/* A parameter's value as it is meant, its quoted-pairs undone: returns its octets, and writes the
 * first `capacity` of them to out (which may be NULL for a capacity of 0). Footgun: an answer past
 * capacity means that out holds a part of it. */
size_t httpasm_auth_param_value(const httpasm_auth_param *param, uint8_t *out, size_t capacity);
```

<a id="httpasm_auth_choose"></a>

### `httpasm_auth_choose`

```c
/* The strongest challenge of an answer that a client with credentials for `schemes` (HTTPASM_AUTH_*
 * bits) can answer, in *challenge: of every one of its fields[0..count) whose id is `field`,
 * HTTPASM_FIELD_WWW_AUTHENTICATE of a 401 or HTTPASM_FIELD_PROXY_AUTHENTICATE of a 407. Negotiate goes
 * before NTLM, NTLM before Digest, Digest before Basic, the order .NET's handler asks in; of several
 * Digest challenges one with a SHA-2 before one with MD5; among equals the server's first. A Digest
 * challenge that httpasm_digest_strength finds nothing to answer with is passed over. Returns the
 * scheme's bit, or 0 when there is none, *challenge then untouched. The pointers are into the fields'
 * values. A caller whose credentials turn out not to be for the scheme takes its bit out of `schemes`
 * and asks again. */
uint32_t httpasm_auth_choose(const httpasm_field *fields, uint32_t count, uint32_t field,
                             uint32_t schemes, httpasm_challenge *challenge);
```

```c
/* ---- Basic (RFC 7617) ---- */
```

<a id="httpasm_basic_text_length"></a>

### `httpasm_basic_text_length`

```c
/* The octets httpasm_basic_write writes for a user name and a password of these lengths; SIZE_MAX when
 * either has 1 GiB or more. */
size_t httpasm_basic_text_length(size_t user_length, size_t password_length);
```

<a id="httpasm_basic_write"></a>

### `httpasm_basic_write`

```c
/* Writes the value of an Authorization or a Proxy-Authorization field that carries a user name and a
 * password, "Basic " and their Base64, into out[0..capacity), which may overlap neither. Returns its
 * octets; 0 when capacity is too small; -HTTPASM_ERROR_AUTH_USER for a user name with a colon (the
 * server would take what follows it for a part of the password) or a control character;
 * -HTTPASM_ERROR_AUTH_PASSWORD for a password with a control character. Nothing is written unless it
 * succeeds. Footgun: Base64 hides nothing. Who sees this value has the password: send it over TLS
 * alone (4), mark its field HTTPASM_FIELD_FLAG_NEVER_INDEXED, never log it, and wipe it after use. */
int64_t httpasm_basic_write(uint8_t *out, size_t capacity, const uint8_t *user, size_t user_length,
                            const uint8_t *password, size_t password_length);
```

<a id="httpasm_basic_covers"></a>

### `httpasm_basic_covers`

```c
/* Whether a request for `target` may carry, unasked, the Basic credentials that a request for
 * `authenticated` at the same origin was let in with (RFC 7617 2.2): 1 when it begins with that one's
 * path up to its last "/", else 0. Both are paths with or without a query, as requests carry them;
 * anything else ("*", a whole URI) covers nothing. Footgun: the octets are compared as they are, so
 * /docs/../secret begins with /docs/: resolve dot segments first. */
int httpasm_basic_covers(const uint8_t *authenticated, size_t authenticated_length,
                         const uint8_t *target, size_t target_length);
```

```c
/* ---- Digest (RFC 7616) ---- */
```

<a id="httpasm_digest"></a>

### `httpasm_digest`

```c
/* An authentication session (RFC 7616 3.6): one challenge, one user and password, any number of
 * requests. Opaque; one block of the caller's memory, 8-octet aligned, that holds no pointer: it may be
 * moved while nothing uses it. Any number of threads may write credentials in one session at once. It
 * is made of a password, and with it anybody can answer in the user's name: wipe it
 * (httpasm_digest_wipe) before its memory is given back. */
typedef struct httpasm_digest httpasm_digest;
```

```c
#define HTTPASM_DIGEST_RANDOM       12          /* the fewest random octets a session is made with */
```

```c
/* The qualities of protection: what a server offers, and what a request was answered with. */
#define HTTPASM_DIGEST_AUTH         0x0001      /* qop=auth */
#define HTTPASM_DIGEST_AUTH_INT     0x0002      /* qop=auth-int: the content is covered too */
```

<a id="httpasm_digest_request"></a>

### `httpasm_digest_request`

```c
/* One request, for the credentials it gets and for what its answer proves (40 octets; struct id
 * 117). */
typedef struct httpasm_digest_request {
    const uint8_t *method;      /* "GET", as the request carries it */
    const uint8_t *target;      /* the request-target as the request carries it: /path?query; through a
                                   proxy the whole URI; for CONNECT host:port (RFC 7616 3.4.6) */
    const uint8_t *content;     /* the digest of the content (httpasm_digest_content_final), for
                                   qop=auth-int; NULL without one */
    uint32_t method_length;
    uint32_t target_length;
    uint32_t count;             /* out: the nonce count (nc) it was given; 0 without a qop */
    uint32_t qop;               /* out: HTTPASM_DIGEST_AUTH or _AUTH_INT; 0: the server offers none, and
                                   it was answered in RFC 2069's form */
} httpasm_digest_request;
```

<a id="httpasm_digest_strength"></a>

### `httpasm_digest_strength`

```c
/* Whether a Digest challenge can be answered, and how strong it is: 2 with a SHA-2 (SHA-256 or
 * SHA-512-256), 1 with MD5, 0 not at all - another scheme's, no nonce, an algorithm or a qop that this
 * library does not know, -sess without a qop, a parameter given twice. */
int httpasm_digest_strength(const httpasm_challenge *challenge);
```

<a id="httpasm_digest_stale"></a>

### `httpasm_digest_stale`

```c
/* 1 when a challenge to a request that had credentials says stale=true: its nonce had grown old, and the
 * same user and password with this challenge's nonce will do. 0 when it does not (or cannot be answered):
 * they were refused, and sending them again would only be refused again (RFC 7616 3.3) - unless the
 * request had used an older nonce than its own answer's, when one more try is due, for a server that has
 * forgotten its nonces cannot tell that they were its own. */
int httpasm_digest_stale(const httpasm_challenge *challenge);
```

<a id="httpasm_digest_size"></a>

### `httpasm_digest_size`

```c
/* The octets a session of this challenge and a user name of user_length octets needs at most; SIZE_MAX
 * when either has 16 MiB or more. */
size_t httpasm_digest_size(const httpasm_challenge *challenge, size_t user_length);
```

<a id="httpasm_digest_init"></a>

### `httpasm_digest_init`

```c
/* Makes a session of a challenge in digest[0..size), size at least httpasm_digest_size's. Nothing of the
 * challenge, the user name or the password is needed afterwards: they can be wiped. random is 12 octets or
 * more from httpasm_random (the first 48 are used): the cnonce is made of them, which keeps a server from
 * choosing all that the password is hashed with (5.9 to 5.11). Footgun: a cnonce that can be guessed gives
 * that away, and nothing will show it. Returns 0; -HTTPASM_ERROR_AUTH_CHALLENGE when
 * httpasm_digest_strength is 0; -HTTPASM_ERROR_AUTH_USER for a user name with a colon or a control
 * character (4), or of 16 MiB; -HTTPASM_ERROR_AUTH_MEMORY for too little memory or too few random
 * octets. The memory is untouched unless it returns 0. A user name past US-ASCII goes as username* in
 * UTF-8, or hashed where the server takes that (userhash=true). */
int httpasm_digest_init(httpasm_digest *digest, size_t size, const httpasm_challenge *challenge,
                        const uint8_t *user, size_t user_length, const uint8_t *password,
                        size_t password_length, const uint8_t *random, size_t random_length);
```

<a id="httpasm_digest_wipe"></a>

### `httpasm_digest_wipe`

```c
/* Zeros over a whole session, which must not be in use by any thread. It is none then: make it anew. */
void httpasm_digest_wipe(httpasm_digest *digest);
```

<a id="httpasm_digest_qop"></a>

### `httpasm_digest_qop`

```c
/* What the server offers: HTTPASM_DIGEST_AUTH, HTTPASM_DIGEST_AUTH_INT, both, or 0 for neither. With
 * HTTPASM_DIGEST_AUTH_INT alone every request needs its content's digest, that of no octets where it has
 * no content. */
uint32_t httpasm_digest_qop(const httpasm_digest *digest);
```

<a id="httpasm_digest_content_init"></a>
<a id="httpasm_digest_content_update"></a>
<a id="httpasm_digest_content_final"></a>

### `httpasm_digest_content_init`, `httpasm_digest_content_update`, `httpasm_digest_content_final`

```c
/* A message's content through the session's own hash, in as many pieces as it comes in: init, update for
 * each piece, final, which writes the digest (16 octets, or 32: give it room for 32) and wipes h. The
 * content is hashed without any transfer coding, before it is sent or as it arrives (RFC 7616 3.4.5). */
void httpasm_digest_content_init(const httpasm_digest *digest, httpasm_sha512_ctx *h);
void httpasm_digest_content_update(const httpasm_digest *digest, httpasm_sha512_ctx *h,
                                   const uint8_t *data, size_t n);
void httpasm_digest_content_final(const httpasm_digest *digest, httpasm_sha512_ctx *h,
                                  uint8_t out[32]);
```

<a id="httpasm_digest_text_length"></a>

### `httpasm_digest_text_length`

```c
/* The most octets httpasm_digest_write writes for a target of target_length octets. */
size_t httpasm_digest_text_length(const httpasm_digest *digest, size_t target_length);
```

<a id="httpasm_digest_write"></a>

### `httpasm_digest_write`

```c
/* Writes the value of an Authorization (or, for a proxy, a Proxy-Authorization) field for one request
 * into out[0..capacity), and what the request was given into request->count and ->qop. The qop is
 * auth-int where request->content is given and the server takes it, else auth. Each call uses up one
 * nonce count, however many threads call: write credentials for a request that is sent, and new ones
 * when it is sent again, for a server takes a count that comes twice for a replay. Returns the value's
 * octets; 0 when capacity is too small; -HTTPASM_ERROR_TARGET for a target that is empty or holds an octet
 * no request-target may; -HTTPASM_ERROR_AUTH_CONTENT when the server takes auth-int alone and there is no
 * content digest; -HTTPASM_ERROR_AUTH_COUNT when the nonce was used 4,294,967,295 times (ask for another:
 * send the request without credentials). Nothing is written, and no count used, unless it succeeds. */
int64_t httpasm_digest_write(httpasm_digest *digest, httpasm_digest_request *request, uint8_t *out,
                             size_t capacity);
```

<a id="httpasm_digest_verify"></a>

### `httpasm_digest_verify`

```c
/* Whether an answer's Authentication-Info value (for a proxy, Proxy-Authentication-Info's; either may
 * come in the trailers) proves that the server knows the password too (RFC 7616 3.5's rspauth). request is
 * the one httpasm_digest_write filled in, in this session, ->content now the digest of the ANSWER's
 * content where that is known. Returns 1: proven; 0: the value holds no proof (which a server need not
 * give, so whoever stands in between can leave it out); -HTTPASM_ERROR_AUTH_PROOF: it holds one, and it is
 * wrong, or for another request; -HTTPASM_ERROR_AUTH_CONTENT: it covers the content (qop=auth-int), and
 * request->content is NULL. */
int httpasm_digest_verify(const httpasm_digest *digest, const httpasm_digest_request *request,
                          const uint8_t *info, size_t length);
```

<a id="httpasm_digest_next_size"></a>

### `httpasm_digest_next_size`

```c
/* The octets the session that httpasm_digest_next makes needs at most, for an Authentication-Info value
 * of length octets; SIZE_MAX for 16 MiB or more. */
size_t httpasm_digest_next_size(const httpasm_digest *digest, size_t length);
```

<a id="httpasm_digest_next"></a>

### `httpasm_digest_next`

```c
/* The session for the requests after an answer whose Authentication-Info names another nonce (RFC 7616
 * 3.5: a client "SHOULD use it"), in next[0..size), beside the one it was made of: requests already
 * written, and threads still writing, go on with that one, which is wiped when the last of them is done.
 * Returns 1: made; 0: the value names no nonce, or the one in use (its count goes on: a session that began
 * it again would repeat itself); -HTTPASM_ERROR_AUTH_MEMORY: size is too small. `next` is untouched unless
 * it returns 1. */
int httpasm_digest_next(const httpasm_digest *digest, const uint8_t *info, size_t length,
                        httpasm_digest *next, size_t size);
```

<a id="httpasm_digest_covers"></a>

### `httpasm_digest_covers`

```c
/* Whether a request for `target` (a path and query) at the origin that gave the challenge may carry
 * this session's credentials unasked (RFC 7616 3.3's domain): 1 when the challenge named no protection
 * space, or came from a proxy, and when the target begins with one of the URIs it named; else 0. origin is
 * the challenger's as RFC 6454 6.2 writes it, "https://www.example.org" or "http://www.example.org:8080":
 * in small letters, without a port that is the scheme's own. A URI of the list on another origin covers
 * nothing: the RFC allows a client to send the credentials there too, on the word of the challenging
 * server alone, and this library does not. */
int httpasm_digest_covers(const httpasm_digest *digest, const uint8_t *origin, size_t origin_length,
                          const uint8_t *target, size_t target_length);
```
