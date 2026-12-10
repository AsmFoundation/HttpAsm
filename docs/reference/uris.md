# URIs to fetch

URIs to fetch (M3 step 7d): what a certificate's CRL distribution points and authority information access name (RFC 5280 4.2.1.13, 4.2.2.1) read as http URIs (RFC 3986's syntax for RFC 9110 4.2.1's scheme), for the library's client to fetch.

**In this section:** [`httpasm_url`](#httpasm_url) · [`httpasm_url_read`](#httpasm_url_read) · [`httpasm_ocsp_next`](#httpasm_ocsp_next) · [`httpasm_ocsp_request_write`](#httpasm_ocsp_request_write)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_URL_SLASH   1   /* the URI's path is empty: the request's target is "/" then
                                   .target (its query, or nothing) - RFC 9112 3.2.1 */
#define HTTPASM_URL_IPV4    2   /* the host is an IPv4address (RFC 3986 3.2.2: four dec-octets,
                                   no leading zeros): .address holds it, 0.0.0.0 too */
```

<a id="httpasm_url"></a>

### `httpasm_url`

```c
/* An http URI as httpasm_url_read found it (32 octets; struct id 72). The pointers are into the
 * URI read: nothing is decoded - a target's pct-encodings stay as the URI wrote them, and it goes
 * out so (a host with one is not read: -2). */
typedef struct httpasm_url {
    const uint8_t *host;        /* the reg-name or IPv4address, without the port (its case as
                                   written: DNS names compare case-insensitively) */
    const uint8_t *target;      /* the path and the query - the fragment left out (it is never
                                   sent); with HTTPASM_URL_SLASH, "/" goes before it */
    uint32_t host_length;
    uint32_t target_length;
    uint32_t address;           /* with HTTPASM_URL_IPV4: the address, network byte order (its
                                   first octet the lowest), as httpasm_client_connect takes it */
    uint16_t port;              /* the URI's, or 80 */
    uint16_t flags;             /* HTTPASM_URL_* */
} httpasm_url;
```

<a id="httpasm_url_read"></a>

### `httpasm_url_read`

```c
/* Reads uri[0..length) as an http URI into url (written whole first; all zeros again on failure).
 * The scheme case-insensitively "http"; "//" and an authority that is not empty: uri-host by the
 * grammar Host follows (no userinfo - RFC 9110 4.2.4 -, each pct-encoding whole) and an optional
 * port, 1 to 65535 (empty or absent: 80); a path and query of octets a request-target may hold
 * but "[" and "]", each "%" followed by two HEXDIG; a fragment checked so and dropped. Returns 0;
 * -1 when it is no http URI (no scheme, no "//", an empty host, a userinfo, a port of 0 or past
 * 65535, an octet a target may not hold, a broken pct-encoding, a second "#", more than 4 GiB);
 * -2 when it is a URI the library does not fetch: another scheme (https, ldap, ...: the rest
 * unread; a caller passes over it, as RFC 5280 4.2.1.13 expects http for CRLs), or an http URI
 * valid whole whose host is an IP-literal (the client connects over IPv4) or holds a
 * pct-encoding (a resolver takes names; a non-ASCII name needs IDNA's conversion first) - every
 * part is checked before that answer, so -1 always means malformed. Footgun: the URI comes from
 * a certificate, which anyone can write - a host of 127.0.0.1 or an internal name is the
 * certificate's choice, not the network's (fetching it unchecked is a server-side request
 * forgery): the fetcher's policy, not this reader, decides what may be reached. */
int httpasm_url_read(httpasm_url *url, const uint8_t *uri, size_t length);
```

<a id="httpasm_ocsp_next"></a>

### `httpasm_ocsp_next`

```c
/* The cursor's next single response into single, the cursor past it: SingleResponse { CertID {
 * hashAlgorithm, issuerNameHash OCTET STRING, issuerKeyHash OCTET STRING, serialNumber INTEGER },
 * certStatus good [0] NULL | revoked [1] { revocationTime GeneralizedTime, revocationReason [0]
 * EXPLICIT CRLReason OPTIONAL (0 to 10 but 7) } | unknown [2] NULL, thisUpdate GeneralizedTime,
 * nextUpdate [0] EXPLICIT GeneralizedTime OPTIONAL, singleExtensions [1] EXPLICIT OPTIONAL of one
 * extension at least (each once; all counted but (8a) RFC 6962 3.3's SCT list, whose extnValue must
 * hold one OCTET STRING: kept in sct_list) }. Returns 1 for a single response, 0 at the end
 * (single untouched), -1 when the octets are no single response - which a cursor of a response
 * httpasm_ocsp_response_read read never meets. single is written whole first. */
int httpasm_ocsp_next(httpasm_ocsp_cursor *cursor, httpasm_ocsp_single *single);
```

<a id="httpasm_ocsp_request_write"></a>

### `httpasm_ocsp_request_write`

```c
/* Writes the OCSPRequest asking a responder for certificate's status (RFC 6960 4.1, in RFC 9919
 * 3.1's profile: one Request, no singleRequestExtensions, no requestorName, unsigned) into
 * out[0..capacity): its CertID under hash - HTTPASM_HASH_SHA256 (9919 3.1.1's MUST) or
 * HTTPASM_HASH_SHA1 (for a responder that answers no other; 9919 has clients transition from it) -
 * over the certificate's issuer Name (as the certificate holds it), the issuer key's
 * subjectPublicKey bits (issuer's, httpasm_certificate_read's) and its serial; and, when
 * nonce_length is not 0, requestExtensions holding the nonce alone (RFC 9654 2.1: 1 to 128 octets -
 * a requester's MUST is 32 from a strong random source, the caller's). Returns the request's
 * octets; -1 when hash is another, nonce_length passes 128, nonce is NULL with a length, or
 * issuer's key is no subjectPublicKeyInfo; -2 when capacity is smaller (nothing guaranteed
 * written). Deterministic: the same inputs, the same octets (a responder's cache can key on them).
 * Footgun: issuerNameHash hashes the certificate's issuer field, as RFC 6960 4.1.1 says, where
 * OpenSSL's and Go's requests hash the issuer certificate's subject - the same octets unless a CA
 * writes its name in another encoding in the certificates it issues, when a responder keyed on
 * the subject's hash does not recognize the request (path validation takes either hash). */
int64_t httpasm_ocsp_request_write(uint8_t *out, size_t capacity, const httpasm_certificate *certificate,
                                   const httpasm_certificate *issuer, uint32_t hash,
                                   const uint8_t *nonce, size_t nonce_length);
```
