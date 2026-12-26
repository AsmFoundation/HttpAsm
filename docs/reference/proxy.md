# The proxy

The proxy (phase G2): an httpasm\_handler that routes each request by its host to an upstream and relays the answer, behind a gateway's access rules - by the client's network, and by a client certificate's fingerprint. Run it as a server's handler (handler httpasm\_proxy\_handler, context the proxy); its routes, rules and fingerprints swap live (httpasm\_proxy\_update), so a gateway reloads its configuration without dropping a connection. Linux, like the server. What a request goes through, in order: 1. Access: the first rule whose network holds the client's address (httpasm\_exchange\_peer) decides - ALLOW serves it, DENY answers 403, CERTIFICATE serves it only over TLS with a client certificate whose leaf's SHA-256 is one of the fingerprints (a resumed session's leaf counts), 403 otherwise. No rule holds the address: served. 2. CONNECT is answered 501 (no tunnels yet). 3. Routing: the request's authority (Host, or HTTP/2's :authority) without its port, compared without case to each route's host; none matches - the default route, or 421 (Misdirected Request: RFC 9110 15.5.20) without one. No authority at all (HTTP/1.0): 421. 4. Forwarding (RFC 9110 7.6): the request goes on as HTTP/1.1 with its method, its target (an absolute-form target as origin-form), Host from the authority, its body (decoded) with Content-Length, and its end-to-end fields. Left behind: the hop-by-hop fields (Connection and every field it lists, Keep-Alive, Proxy-Connection, TE, Transfer-Encoding, Upgrade, Trailer, Proxy-Authenticate, Proxy-Authorization), Expect, Content-Length and Host (the request's own framing), the request's trailer fields, and any X-Forwarded-For, -Proto or -Host the client sent. Added: X-Forwarded-For (the client's address), X-Forwarded-Proto ("https" over TLS, else "http"), X-Forwarded-Host (the authority as received), and Early-Data: 1 for a request that came in TLS 0-RTT data (RFC 8470 5.1). HTTP/2's cookie fields are joined into one, "; " between them (RFC 9113 8.2.3). Credentials that authenticate a connection - Authorization with NTLM, Negotiate, Kerberos or CredSSP, or one that cannot be read to its end - end the upstream connection they go over with their answer, so no other client's request is served as this one's (RFC 4559 6). Negotiate with Kerberos works so, each request with credentials of its own. NTLM does not: its three messages need one connection, and the third is refused. (To an upstream member that speaks HTTP/2 nothing closes: IIS and ASP.NET Core take these schemes over HTTP/1.1 alone.) 5. The answer: its status, its end-to-end fields (the same hop-by-hop ones left behind, and Content-Length and Date, which the server writes itself), its body; a HEAD's answer keeps the upstream's Content-Length. An upstream that fails: 504 when it timed out, 503 when the server is stopping, out of memory or, for all of try\_duration\_ms, out of descriptors for a connection, or the upstream says every time that it did not process the request (-EAGAIN), 502 for everything else (refused, reset, too large, invalid) - and 502 too for an answer the client's protocol cannot carry, (M5's client, C5) 503 for one that finds no memory. The client always has one of these, its stream's reset (HTTP/2) or its connection's end.

**In this section:** [`httpasm_proxy`](#httpasm_proxy) · [`httpasm_access`](#httpasm_access) · [`httpasm_proxy_route`](#httpasm_proxy_route) · [`httpasm_access_rule`](#httpasm_access_rule) · [`httpasm_proxy_options`](#httpasm_proxy_options) · [`httpasm_proxy_create`](#httpasm_proxy_create) · [`httpasm_proxy_update`](#httpasm_proxy_update) · [`httpasm_proxy_destroy`](#httpasm_proxy_destroy) · [`httpasm_proxy_handler`](#httpasm_proxy_handler) · [`httpasm_proxy_tls_select`](#httpasm_proxy_tls_select)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_proxy"></a>

### `httpasm_proxy`

```c
typedef struct httpasm_proxy httpasm_proxy;         /* opaque */
```

<a id="httpasm_access"></a>

### `httpasm_access`

```c
/* What an access rule asks of the clients of its network. */
typedef enum httpasm_access {
    HTTPASM_ACCESS_ALLOW = 0,           /* served */
    HTTPASM_ACCESS_DENY = 1,            /* answered 403 */
    HTTPASM_ACCESS_CERTIFICATE = 2      /* served only over TLS, with a client certificate whose
                                           leaf's SHA-256 is one of the options' fingerprints;
                                           403 otherwise (cleartext included). The certificate is
                                           only asked for by a TLS configuration with
                                           HTTPASM_TLS_CLIENT_AUTH_REQUEST: give it to these
                                           clients with httpasm_proxy_tls_select */
} httpasm_access;
```

<a id="httpasm_proxy_route"></a>

### `httpasm_proxy_route`

```c
/* One route (32 octets): requests for a host go to an upstream. */
typedef struct httpasm_proxy_route {
    const uint8_t *host;                /* the host (a name - letters, digits, '-', '.', '_' - or an
                                           IP literal in brackets), compared without case and
                                           without the request's port; NULL: the default route,
                                           for every host no other route names (at most one) */
    uint32_t host_length;               /* 1 to 255; 0 with NULL */
    uint32_t flags;                     /* zero: none defined yet */
    httpasm_upstream *upstream;         /* the proxy takes a reference of its own: the caller may
                                           release its own at once (httpasm_upstream_destroy) */
    uint64_t reserved;                  /* zero */
} httpasm_proxy_route;
```

<a id="httpasm_access_rule"></a>

### `httpasm_access_rule`

```c
/* One access rule (16 octets): a network and what its clients must show. */
typedef struct httpasm_access_rule {
    uint32_t network;                   /* IPv4, network byte order, with no bit set past the
                                           prefix (192.168.50.0, not 192.168.50.7, for a /24) */
    uint32_t prefix;                    /* its prefix length, 0 to 32 (32: one address; 0: all) */
    httpasm_access access;
    uint32_t reserved;                  /* zero */
} httpasm_access_rule;
```

<a id="httpasm_proxy_options"></a>

### `httpasm_proxy_options`

```c
/* A proxy's settings (56 octets), copied by create and update: the caller's arrays may go when
 * they return. */
typedef struct httpasm_proxy_options {
    const httpasm_proxy_route *routes;  /* the routes: no two name the same host */
    uint32_t route_count;               /* 1 to 1024 */
    uint32_t rule_count;                /* 0 to 256 */
    const httpasm_access_rule *rules;   /* in order: the first whose network holds the client
                                           decides; NULL with 0 (everyone is served) */
    const uint8_t *fingerprints;        /* the SHA-256 of each client leaf certificate a
                                           CERTIFICATE rule accepts, 32 octets each, one after
                                           the other (sha256 over the certificate's DER) */
    uint32_t fingerprint_count;         /* 0 to 65536 */
    uint32_t flags;                     /* zero: none defined yet */
    const httpasm_tls13_server_config *certificate_tls;  /* what httpasm_proxy_tls_select gives
                                           the clients a CERTIFICATE rule covers: a configuration
                                           with HTTPASM_TLS_CLIENT_AUTH_REQUEST (or _REQUIRE),
                                           kept by pointer - it must outlive every connection that
                                           started under it, across updates; NULL: none */
    uint64_t reserved;                  /* zero */
} httpasm_proxy_options;
```

<a id="httpasm_proxy_create"></a>

### `httpasm_proxy_create`

```c
/* A proxy with these options. NULL on failure with *error (error may be NULL): -EINVAL for options
 * it cannot use (no routes or more than 1024, a host empty, longer than 255 octets, holding a port
 * or an octet a host cannot, two routes for one host, two default routes, a route without an
 * upstream, a rule with a prefix past 32, an unknown access or network bits past its prefix, more
 * than 256 rules or 65536 fingerprints, an array missing for its count, a flag or reserved field
 * set), or -ENOMEM. */
httpasm_proxy *httpasm_proxy_create(const httpasm_proxy_options *options, int *error);
```

<a id="httpasm_proxy_update"></a>

### `httpasm_proxy_update`

```c
/* Replaces the proxy's routes, rules, fingerprints and certificate_tls while servers run it: each
 * request is routed under the old set or the new one, never a mixture; requests already sent go
 * on to their old upstreams, which the proxy then releases (upstream connections of one nothing
 * holds any more close as they go idle). Returns once no request reads the old set any more (a
 * handler's time at most), then 0; -EINVAL as create (the proxy unchanged), or -ENOMEM.
 * Thread-safe: concurrent updates take turns. */
int httpasm_proxy_update(httpasm_proxy *proxy, const httpasm_proxy_options *options);
```

<a id="httpasm_proxy_destroy"></a>

### `httpasm_proxy_destroy`

```c
/* Frees the proxy and releases its upstreams. Footgun: only after every server that runs it
 * stopped (a handler running meanwhile reads freed memory); its answers still on their way end
 * with the stop. NULL does nothing. */
void httpasm_proxy_destroy(httpasm_proxy *proxy);
```

<a id="httpasm_proxy_handler"></a>

### `httpasm_proxy_handler`

```c
/* The handler: give it to a server with the proxy as its context. An exchange over QUIC (HTTP/3) is
 * answered 501 (not proxied yet); an IPv6 client is refused 403 while any access rule exists (its
 * address fits no rule's IPv4 network: fail closed), and otherwise proxied without X-Forwarded-For
 * (the proxy writes IPv4 addresses alone). */
void httpasm_proxy_handler(void *context, httpasm_exchange *exchange);
```

<a id="httpasm_proxy_tls_select"></a>

### `httpasm_proxy_tls_select`

```c
/* An httpasm_tls_select_fn (the server options' tls_select, context the proxy): the options'
 * certificate_tls for a client a CERTIFICATE rule covers - the first rule whose network holds its
 * address - and NULL (the server's own configuration) for every other client, an IPv6 one among
 * them (its address in no rule's IPv4 network). So only those clients are asked for a
 * certificate: a LAN browser never sees the request. */
const httpasm_tls13_server_config *httpasm_proxy_tls_select(void *context, const httpasm_address *peer);
```
