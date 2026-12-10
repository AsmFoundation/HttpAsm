# Online verification

Online verification (M3 step 7d, Linux): path building that fetches what its verdict lacks. httpasm\_chain\_verify answers from what it is given; httpasm\_chain\_verify\_online, while the verdict is one a fetch could change, fetches that and searches again: - HTTPASM\_PATH\_ERROR\_REVOCATION\_UNKNOWN on a certificate (nothing determined its status): its issuer's OCSP responder first (the certificate's authority information access, id-ad-ocsp: RFC 9919 4.1), then its CRL distribution points' CRLs (each fullName's http URIs, and its freshestCRL's, in turn); - HTTPASM\_PATH\_ERROR\_UNTRUSTED on a certificate (its issuer is nowhere): its caIssuers' http URIs - one DER certificate, or a certs-only CMS message (httpasm\_pkcs7\_certificates) - whose certificates join the list it searches; until the verdict stands, nothing is left to try, or the verification's fetches run out. What it fetches is kept in the online object's cache (RFC 9919 7.1: a client MUST cache the authoritative responses) until it expires - a CRL at its nextUpdate, an OCSP response at its single responses' earliest nextUpdate (a response without one is refused, RFC 9919 5, never kept), a CA's certificates a day after the fetch; each earlier when the response's Cache-Control max-age says so - and shared by every verification on the object, on any threads at once (a reader-writer lock: validations read the cache, adding writes it, no lock is held while fetching). Fresh means fresh at the verification's own time (options-\>time). Footgun: a CRL, once in the cache's store, is consulted by every search until its own nextUpdate passes (path validation judges that) or it leaves (for room, or replaced): a max-age on it only bounds when its URI is fetched again for a certificate the store could not decide - a CA that publishes CRLs more often than their nextUpdate says is heard at that nextUpdate. Blocking: a verification that fetches waits for the network; HTTPASM\_ONLINE\_CACHED keeps an object (an event loop's) to its cache alone. Footgun: what is fetched is chosen by the peer's certificates. The fetch options' address policy bounds where a fetch may connect, max\_fetches how many fetches one verification makes, max\_body what each may bring. And the fetches are plain http (RFC 5280's choice): anyone on the path can answer them. A forged answer never makes a verdict wrong - signatures are verified where an answer is used - but kept as fresh it would shut the genuine one out for as long as it claimed. So an answer a verification took for a certificate stays in the cache only when the search after it decided that certificate (its status determined, its issuer found); one that decided nothing - forged, unauthorized, out of scope, "unknown" - is dropped at once.

**In this section:** [`httpasm_online`](#httpasm_online) · [`httpasm_online_options`](#httpasm_online_options) · [`httpasm_online_create`](#httpasm_online_create) · [`httpasm_online_destroy`](#httpasm_online_destroy) · [`httpasm_online_stats`](#httpasm_online_stats) · [`httpasm_online_stats_get`](#httpasm_online_stats_get) · [`httpasm_online_work`](#httpasm_online_work) · [`httpasm_chain_verify_online`](#httpasm_chain_verify_online) · [`httpasm_online_verify`](#httpasm_online_verify) · [`httpasm_online_staple`](#httpasm_online_staple)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_online"></a>

### `httpasm_online`

```c
typedef struct httpasm_online httpasm_online;   /* opaque: the cache, its lock, the settings */
```

```c
/* httpasm_online_options.flags: what the verifications on the object may fetch. */
#define HTTPASM_ONLINE_NO_OCSP          0x0001  /* never ask a responder */
#define HTTPASM_ONLINE_NO_CRLS          0x0002  /* never fetch a CRL */
#define HTTPASM_ONLINE_NO_ISSUERS       0x0004  /* never fetch a missing issuer */
#define HTTPASM_ONLINE_CACHED           0x0008  /* never fetch at all: what the cache holds alone */
```

```c
#define HTTPASM_ONLINE_MAX_OCTETS       (64u << 20) /* the default max_octets: 64 MiB */
#define HTTPASM_ONLINE_MAX_BODY         (16u << 20) /* the default max_body: 16 MiB (a large CA's
                                                       CRL takes a few) */
#define HTTPASM_ONLINE_MAX_FETCHES      4       /* the default max_fetches */
#define HTTPASM_ONLINE_SMALL_MAX        65536   /* an OCSP response's or a caIssuers body's octets,
                                                   at most (max_body bounds CRLs) */
#define HTTPASM_ONLINE_ISSUERS          4       /* the certificates one verification may add to
                                                   the list it was given */
#define HTTPASM_ONLINE_CERTIFICATE_MAX  16384   /* each one's octets, at most */
```

<a id="httpasm_online_options"></a>

### `httpasm_online_options`

```c
/* The online object's settings (64 octets, struct id 75). NULL options, or zero fields, take the
 * defaults. */
typedef struct httpasm_online_options {
    httpasm_fetch_options fetch;        /* every fetch's: the resolver, the timeouts, the address
                                           policy (its HTTPASM_FETCH_ALLOW_* flags) */
    uint64_t max_octets;                /* the cache's bodies' octets, at most (0: 64 MiB); past
                                           it the entries fetched longest ago go first */
    uint32_t max_body;                  /* one fetched CRL's octets, at most (0: 16 MiB) */
    uint32_t max_fetches;               /* one verification's fetches, at most (0: 4) */
    uint32_t flags;                     /* HTTPASM_ONLINE_* */
    uint32_t reserved[3];               /* 0 */
} httpasm_online_options;
```

<a id="httpasm_online_create"></a>

### `httpasm_online_create`

```c
/* A new online object, its cache empty (malloc'd). NULL with *error (when error is not NULL):
 * -EINVAL - options' reserved fields or an unknown flag, the fetch options' reserved field or an
 * unknown flag, a max_body past max_octets - or -ENOMEM (the object, or its lock). */
httpasm_online *httpasm_online_create(const httpasm_online_options *options, int *error);
```

<a id="httpasm_online_destroy"></a>

### `httpasm_online_destroy`

```c
/* Frees the object and everything it cached. No verification may be running on it (footgun: one
 * that is reads freed memory). NULL does nothing. */
void httpasm_online_destroy(httpasm_online *online);
```

<a id="httpasm_online_stats"></a>

### `httpasm_online_stats`

```c
/* What an online object's cache holds and has done (56 octets, struct id 76). The memory it holds
 * is octets (the bodies, the CRLs' DER among them, max_octets at most) and room (the CRLs' store,
 * which also indexes their entries - 32 octets an entry - and keeps twice what they need, so that
 * later CRLs are added in place): room is not bounded by max_octets. */
typedef struct httpasm_online_stats {
    uint64_t entries;                   /* the entries held: CRLs, OCSP responses, caIssuers bodies */
    uint64_t octets;                    /* their bodies' octets */
    uint64_t fetches;                   /* fetches made by every verification so far */
    uint64_t dropped;                   /* entries dropped: deciding nothing, replaced, expired, or
                                           past max_octets */
    uint64_t searches;                  /* searches made by every verification so far (each one
                                           httpasm_chain_verify: a verification's cost is mostly
                                           its searches') */
    uint64_t crls;                      /* the CRLs in the cache's store - each one a CRL entry's */
    uint64_t room;                      /* the store's room in octets (malloc'd when the store was
                                           last rebuilt: twice what its CRLs needed then, 1 MiB at
                                           least - later CRLs added in place; 0 with no CRL) */
} httpasm_online_stats;
```

<a id="httpasm_online_stats_get"></a>

### `httpasm_online_stats_get`

```c
/* The object's numbers now, into stats (a snapshot: other threads may change them the next
 * moment). */
void httpasm_online_stats_get(httpasm_online *online, httpasm_online_stats *stats);
```

<a id="httpasm_online_work"></a>

### `httpasm_online_work`

```c
/* The work room httpasm_chain_verify_online needs over count received certificates:
 * httpasm_chain_work(count + HTTPASM_ONLINE_ISSUERS, HTTPASM_CHAIN_MAX at most), the fetched
 * issuers' copies (HTTPASM_ONLINE_ISSUERS of HTTPASM_ONLINE_CERTIFICATE_MAX octets) and the
 * verification's own lists; SIZE_MAX for a count of 0 or past HTTPASM_CHAIN_MAX. */
size_t httpasm_online_work(size_t count);
```

<a id="httpasm_chain_verify_online"></a>

### `httpasm_chain_verify_online`

```c
/* httpasm_chain_verify with the online object's cache consulted and, while the verdict is one a
 * fetch could change, fetching (this section's header). Before its first search, the cache's OCSP
 * responses for each received certificate under the issuer it most likely has - the next
 * certificate in the list when that one's subject is its issuer name, octet for octet, and the
 * trust store's anchors of that name - join the responses judged: a verification whose answers the
 * cache holds searches once (a list in another order costs a search more a certificate whose
 * issuer is not next to it). (7d3) The end entity is left out of that when options->revocation
 * gives responses: they speak for it (a TLS peer's staple), and the cache's newer response would
 * take its word - the cache's joins only when they leave its status undetermined, so path.ocsp
 * names the caller's response whenever one decided. options->revocation is taken as
 * httpasm_chain_verify takes it - its CRLs, flags and responses (a stapled one) - with the cache's
 * CRLs (as its more_crls, which must be NULL) and responses beside them; under
 * HTTPASM_REVOCATION_SOFT the searches judge hard - so an undetermined status is still fetched for -
 * and, when the last one's verdict is HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN, one more judges soft.
 * Footgun: that is stricter than httpasm_chain_verify under SOFT, which judges every path soft - a
 * verdict determined otherwise (the first path to reach an anchor REVOKED, say) is the answer here
 * even when another path stands whose status is only undetermined, a path httpasm_chain_verify
 * would take. Returns as httpasm_chain_verify: 0 valid; -1 not, result->path saying why
 * after the last search; -2 refused - work_size below httpasm_online_work(count), online, store,
 * certificates, lengths, options or work NULL, options->revocation's more_crls set, or a
 * revocation block httpasm_chain_verify refuses (the verdict HTTPASM_PATH_ERROR_WORK, its index
 * -1; result NULL: -2 and nothing written). A count of 0 or past HTTPASM_CHAIN_MAX is
 * httpasm_chain_verify's LENGTH, nothing fetched. The result's order may name certificates past
 * count - issuers the verification fetched, copied into the work room (the path's policies may
 * point into them: they hold while the room does) - and path.ocsp a response past the caller's
 * ocsp_count (one the cache held: an index alone - the response stays the cache's, which may drop
 * it the moment the call returns). Blocking while it fetches. Needs about 20.5 KiB of stack:
 * httpasm_trust_store_query's 20 KiB under this function's frames when it looks for the anchors
 * of a certificate's issuer name before the first search (a long name's canonical form; the
 * fixtures' short ones take 14,104 octets there - tests/native/stack), httpasm_crl_store_add's 14
 * KiB when a fetched CRL joins the store (14,568 measured; 16 more since 7d3b's staple slot in
 * this function's frame), httpasm_chain_verify's 12.5 KiB in its searches. */
int httpasm_chain_verify_online(httpasm_chain_result *result, httpasm_online *online,
                                const httpasm_trust_store *store, const uint8_t *const *certificates,
                                const size_t *lengths, size_t count,
                                const httpasm_path_options *options, void *work, size_t work_size);
```

<a id="httpasm_online_verify"></a>

### `httpasm_online_verify`

```c
/* httpasm_chain_verify_online in httpasm_chain_verify_fn's shape (7d3): a TLS configuration's
 * verify - verify_context the online object, verify_room httpasm_online_work(chain_max) - so the
 * engine fetches what its verdict on the peer's chain lacks. online first, the rest as
 * httpasm_chain_verify_online takes them; its answers. */
int httpasm_online_verify(void *online, httpasm_chain_result *result,
                          const httpasm_trust_store *store, const uint8_t *const *certificates,
                          const size_t *lengths, size_t count, const httpasm_path_options *options,
                          void *work, size_t work_size);
```

<a id="httpasm_online_staple"></a>

### `httpasm_online_staple`

```c
/* (7d3b) The OCSP response a server staples for its own certificate (RFC 6066 8, as RFC 9846
 * 4.5.1.1 carries it in the end entity's CertificateEntry: a configuration's ocsp[0], 7c): its
 * chain - the end entity first, as it sends it - judged through the online object at time, the end
 * entity's status alone and hard (HTTPASM_REVOCATION_END_ENTITY), so its responder is asked (the
 * cache's fresh answer first; the CRLs only when the object fetches them and no response decides),
 * and the OCSPResponse whose word that status took copied into out by the search that decided,
 * under the cache's lock: the copy is the caller's whatever the cache does next. store holds the
 * anchor the chain must reach - the server's root, or its issuer alone (the end entity's status is
 * judged under an anchor's certificate as under a received issuer's). No purpose, flags or
 * policies are asked of the chain: the staple concerns its status, not its role.
 * Returns the response's octets; -1 when there is nothing to staple - the chain is not valid
 * (result->path says why: REVOKED, the responder says so - not a certificate to serve;
 * REVOCATION_UNKNOWN, no responder answered; UNTRUSTED ...) or it is valid and no response decided
 * the end entity's status (a CRL did, or it is exempt: RFC 9608's noRevAvail; result->path.error 0
 * then); -2 refused as httpasm_chain_verify_online refuses (result NULL: nothing written), or out
 * NULL with a capacity; -EMSGSIZE when the response is longer than capacity (nothing copied: a
 * room of HTTPASM_TLS_STAPLE_MAX octets always holds one a configuration takes). With a response,
 * *expires (when expires is not NULL) is the second the cache stops serving it fresh - its
 * nextUpdate, or sooner under the responder's max-age (RFC 9919 7.1): call again by then.
 * Footgun: a staple is only as fresh as the configuration holding it - a server initializes a new
 * configuration with the new response (7c copies it at init) before the old one's nextUpdate, as
 * for a new certificate; a client ends the handshake bad_certificate_status_response on a stale
 * one. Blocking while it fetches; work_size httpasm_online_work(count) at least; its stack is
 * httpasm_chain_verify_online's and a 152-octet frame (14,216 octets measured with the fixtures'
 * PKI, the leaf's response fetched: tests/native/stack). */
int64_t httpasm_online_staple(httpasm_online *online, httpasm_chain_result *result,
                              const httpasm_trust_store *store, const uint8_t *const *certificates,
                              const size_t *lengths, size_t count, int64_t time, uint8_t *out,
                              size_t capacity, int64_t *expires, void *work, size_t work_size);
```
