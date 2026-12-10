# Fetching

Fetching what certificates name (M3 step 7d, Linux): a CRL from a CRL distribution point (RFC 5280 4.2.1.13), a certificate from an authority information access' caIssuers (4.2.2.1), an OCSP response from its responder (RFC 6960 A.1, RFC 9919 6) - over http (httpasm\_url\_read's URIs), with the client above: one connection, one request, closed after. Blocking: the calling thread waits for the network (an event loop's thread should not fetch). Footgun: the URI is the certificate's, and anyone can write a certificate - a peer's chain chooses what gets fetched. So the fetch connects only to addresses the IANA IPv4 Special-Purpose Address Registry (RFC 6890) calls globally reachable, unless the options' flags open loopback, link-local or the private ranges; 0.0.0.0/8, multicast and 240/4 never. The address judged is the one connected to, after resolution, whatever the name's form ("localhost", "2130706433" and "0x7f.1" all resolve to loopback). It reads at most capacity octets of body (and a head's room), ends by total\_ms, follows no redirect, uses no proxy.

**In this section:** [`httpasm_resolver`](#httpasm_resolver) · [`httpasm_resolve`](#httpasm_resolve) · [`httpasm_fetch_address_allowed`](#httpasm_fetch_address_allowed) · [`httpasm_fetch_options`](#httpasm_fetch_options) · [`httpasm_fetch_result`](#httpasm_fetch_result) · [`httpasm_fetch`](#httpasm_fetch) · [`httpasm_ocsp_fetch`](#httpasm_ocsp_fetch)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_resolver"></a>

### `httpasm_resolver`

```c
/* A name resolver: at most capacity IPv4 addresses of host (a reg-name as httpasm_url_read found
 * it, NUL-terminated; never an IPv4address, which the fetch takes as it is) into addresses,
 * network byte order; returns how many (0: none), or a negative value when the name does not
 * resolve. context: the options' own. Called on the fetching thread, before any connect. */
typedef int (*httpasm_resolver)(void *context, const char *host, uint32_t *addresses,
                                uint32_t capacity);
```

<a id="httpasm_resolve"></a>

### `httpasm_resolve`

```c
/* The default resolver: getaddrinfo(host, AF_INET, SOCK_STREAM) - /etc/hosts, then DNS as
 * nsswitch.conf says - each IPv4 address once, in getaddrinfo's order. Returns the count, or
 * getaddrinfo's EAI_* code (negative). context is unused. Footgun: getaddrinfo takes no timeout
 * and nothing can cut it short: resolv.conf's (5 s a try, 2 tries by default) bound it, so a
 * fetch can outlast its total_ms by them (it fails with -ETIMEDOUT after); a caller that needs a
 * hard bound plugs in a resolver of its own. */
int httpasm_resolve(void *context, const char *host, uint32_t *addresses, uint32_t capacity);
```

```c
#define HTTPASM_FETCH_TIMEOUT_MS        5000    /* the default timeout_ms */
#define HTTPASM_FETCH_TOTAL_MS          10000   /* the default total_ms */
```

```c
/* httpasm_fetch_options.flags: the ranges a fetch may connect to beyond the globally reachable
 * addresses, and the request's own asks. Any other bit is refused (-EINVAL). */
#define HTTPASM_FETCH_ALLOW_LOOPBACK    0x0001  /* 127.0.0.0/8 */
#define HTTPASM_FETCH_ALLOW_PRIVATE     0x0002  /* 10/8, 100.64/10, 172.16/12, 192.168/16, and the
                                                   registry's other non-global unicast: 192.0.0/24,
                                                   192.0.2/24, 192.88.99/24, 198.18/15,
                                                   198.51.100/24, 203.0.113/24 */
#define HTTPASM_FETCH_ALLOW_LINK_LOCAL  0x0004  /* 169.254.0.0/16 - where clouds' metadata services
                                                   answer: open it only where a responder lives */
#define HTTPASM_FETCH_NO_CACHE          0x0010  /* send Cache-Control: no-cache and Pragma: no-cache:
                                                   for a fetch again after a stale response (RFC
                                                   9919 7.2 forbids them otherwise) */
```

<a id="httpasm_fetch_address_allowed"></a>

### `httpasm_fetch_address_allowed`

```c
/* Whether the fetch's policy lets it connect to address (network byte order) under flags'
 * HTTPASM_FETCH_ALLOW_* bits: 1 or 0 - the one judge httpasm_fetch asks, for a caller that holds
 * its own connections (or a resolver's answers) to the same rule. */
int httpasm_fetch_address_allowed(uint32_t address, uint32_t flags);
```

<a id="httpasm_fetch_options"></a>

### `httpasm_fetch_options`

```c
/* How a fetch reaches a URI (32 octets). NULL options, or zero fields, take the defaults. */
typedef struct httpasm_fetch_options {
    httpasm_resolver resolver;      /* NULL: httpasm_resolve */
    void *context;                  /* the resolver's */
    uint32_t timeout_ms;            /* each connect and each wait; 0: HTTPASM_FETCH_TIMEOUT_MS */
    uint32_t total_ms;              /* the whole fetch, resolution included; 0: _TOTAL_MS */
    uint32_t flags;                 /* HTTPASM_FETCH_* */
    uint32_t reserved;              /* 0 (else -EINVAL) */
} httpasm_fetch_options;
```

```c
#define HTTPASM_FETCH_RESULT_NO_STORE   0x0001  /* the response's Cache-Control said no-store */
#define HTTPASM_FETCH_RESULT_NO_CACHE   0x0002  /* ... no-cache (qualified or not) */
#define HTTPASM_FETCH_RESULT_POST       0x0004  /* httpasm_ocsp_fetch sent POST (GET otherwise) */
```

<a id="httpasm_fetch_result"></a>

### `httpasm_fetch_result`

```c
/* What a fetch did (32 octets), written whole on every answer. max_age is the response's
 * Cache-Control max-age less its Age (RFC 9111: the first max-age; an invalid one 0, stale; past
 * 2^31, 2^31; 0 at least), -1 without one - caching guidance only: a CRL's or an OCSP response's
 * own nextUpdate decides (RFC 9919 8.5). */
typedef struct httpasm_fetch_result {
    uint64_t length;                /* the body's octets in out (0 unless the fetch returned it) */
    int64_t max_age;                /* seconds, or -1 */
    uint32_t address;               /* the address connected to, or the last tried (network
                                       order); 0 when none was */
    uint16_t status;                /* the response's status, 0 before one came */
    uint16_t port;                  /* the port connected to, or the last tried */
    uint32_t flags;                 /* HTTPASM_FETCH_RESULT_* */
    uint32_t reserved;
} httpasm_fetch_result;
```

```c
/* The fetch's own failures, negated - above every errno, apart from the rule (HTTPASM_ERROR_RULE)
 * and TLS (HTTPASM_ERROR_TLS_ALERT) codes. */
#define HTTPASM_ERROR_FETCH_URI         0x2001  /* no http URI (httpasm_url_read's -1) */
#define HTTPASM_ERROR_FETCH_UNSUPPORTED 0x2002  /* a URI the library does not fetch (its -2:
                                                   https, ldap, an IP-literal...) */
#define HTTPASM_ERROR_FETCH_RESOLVE     0x2003  /* the name resolved to no IPv4 address */
#define HTTPASM_ERROR_FETCH_REFUSED     0x2004  /* every address of the name is one the policy
                                                   refuses: nothing was connected to */
#define HTTPASM_ERROR_FETCH_STATUS      0x2005  /* a status other than 200 (result.status) */
```

<a id="httpasm_fetch"></a>

### `httpasm_fetch`

```c
/* GETs an http URI: a CRL (a CRL distribution point's: RFC 5280 4.2.1.13 wants one DER CRL
 * there), a certificate or a certs-only CMS message (a caIssuers': 4.2.2.1) - with Host the URI's
 * authority octet for octet (RFC 9112 3.2: "h", "h:80", "h:0080" as written) and Connection:
 * close; the URI's fragment is not sent, an empty path goes as "/". The body of a 200
 * response is copied to out; returns its octets. Nothing checks what the body holds: the reader
 * of its kind does (httpasm_crl_store_add, httpasm_certificate_read). Failures: -EINVAL (options
 * with a flag unknown or reserved set; out NULL with capacity > 0), -HTTPASM_ERROR_FETCH_*,
 * -ETIMEDOUT (total_ms passed: in resolution, a connect, the request or the response), -EMSGSIZE
 * (a body past capacity), httpasm_client_connect's -errno (the last address tried:
 * -ECONNREFUSED...), and httpasm_client_send's (-ECONNRESET, an invalid response's
 * -(HTTPASM_ERROR_RULE + rule)). result (NULL: not wanted) is written whole on every answer. */
int64_t httpasm_fetch(const httpasm_fetch_options *options, const uint8_t *uri, size_t length,
                      uint8_t *out, size_t capacity, httpasm_fetch_result *result);
```

<a id="httpasm_ocsp_fetch"></a>

### `httpasm_ocsp_fetch`

```c
/* Sends an OCSPRequest (httpasm_ocsp_request_write's) to a responder's URI (AIA's id-ad-ocsp) as
 * RFC 9919 6 says: GET when the whole URL - the URI's scheme and authority as written, its path, a
 * "/" unless the path ends in one, and the request's base64 (RFC 4648 4) with "+", "/" and "="
 * percent-encoded - is 255 octets or fewer (caches can answer it); POST with Content-Type:
 * application/ocsp-request otherwise, or to a URI with a query (the encoding cannot follow one).
 * The body of a 200 response is copied to out (an OCSPResponse for httpasm_ocsp_response_read);
 * returns its octets. Failures: httpasm_fetch's, and -EINVAL for a request NULL or empty. */
int64_t httpasm_ocsp_fetch(const httpasm_fetch_options *options, const uint8_t *uri, size_t length,
                           const uint8_t *request, size_t request_length, uint8_t *out,
                           size_t capacity, httpasm_fetch_result *result);
```
