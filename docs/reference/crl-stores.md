# CRL stores

CRL stores (M3 step 7a): the certificate revocation lists a caller holds, consulted by path validation for each certificate's status (RFC 5280 6.3). Each CRL is read, checked and indexed once, when added: read whole (httpasm\_crl\_read) and its extensions read (httpasm\_crl\_extensions); refused when RFC 5280 says it cannot be used; its entries sorted by serial, so finding a certificate is a binary search (a CRL of a million entries answers in twenty comparisons, where a walk would read them all); and indexed by its issuer's canonical form (httpasm\_name\_canonical), as a trust store indexes its anchors' subjects - path validation asks "which CRLs did this certificate's issuer publish" with one hash and one comparison a CRL of that name. Its signature is not verified when added: it is verified in each validation, by the key of the issuer the certificate's own path proves (RFC 5280 6.3.3 (f), (g)), so a CRL can be added before, and whatever, the anchors it will chain to. The room is the caller's (httpasm\_crl\_store\_room); nothing is allocated. A store is only added to: adds must not overlap anything, while validations and queries alone may run on any threads at once (they write only their own work rooms and queries). A newer CRL of a scope is added beside the older one, in any order: validation searches every CRL of a certificate's issuer for its listing, then takes the current ones newest thisUpdate first - or the application builds a new store and swaps it in (the old CRLs' room is then reclaimed, and a store that only grows costs a binary search a CRL of the issuer per certificate validated). Files and fetching (CRL distribution points) are step 7d's. CRLs are public: nothing here is constant time.

**In this section:** [`httpasm_crl_record`](#httpasm_crl_record) · [`httpasm_crl_store`](#httpasm_crl_store) · [`httpasm_crl_query`](#httpasm_crl_query) · [`httpasm_crl_store_room`](#httpasm_crl_store_room) · [`httpasm_crl_store_init`](#httpasm_crl_store_init) · [`httpasm_crl_store_add`](#httpasm_crl_store_add) · [`httpasm_crl_store_add_pem`](#httpasm_crl_store_add_pem) · [`httpasm_crl_store_load`](#httpasm_crl_store_load) · [`httpasm_crl_store_free`](#httpasm_crl_store_free) · [`httpasm_crl_store_record`](#httpasm_crl_store_record) · [`httpasm_crl_store_query`](#httpasm_crl_store_query) · [`httpasm_crl_store_next`](#httpasm_crl_store_next) · [`httpasm_crl_record_find`](#httpasm_crl_record_find) · [`httpasm_revocation`](#httpasm_revocation)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* httpasm_crl_record.flags */
#define HTTPASM_CRL_RECORD_DELTA    1u  /* a delta CRL (deltaCRLIndicator, RFC 5280 5.2.4): used
                                           only to update a complete CRL of its scope, never alone */
#define HTTPASM_CRL_RECORD_PROFILE  2u  /* it breaks a MUST of RFC 5280 5's profile that a
                                           validator can tolerate: a v1 CRL (5: CRLs issued are
                                           v2); no authorityKeyIdentifier's
                                           keyIdentifier, or one marked critical (5.2.1, 4.2.1.1);
                                           a CRL number past 20 octets (5.2.3); a deltaCRLIndicator
                                           or issuingDistributionPoint not critical (5.2.4,
                                           5.2.5); a freshestCRL or authorityInfoAccess critical
                                           (5.2.6, 5.2.7); an entry's certificateIssuer not
                                           critical, or its reasonCode or invalidityDate critical
                                           (5.3.1-5.3.3); removeFromCRL in a complete CRL (5.3.1:
                                           delta CRLs only). Consulted, but not under
                                           HTTPASM_PATH_STRICT (HTTPASM_REVOCATION_WHY_PROFILE) */
```

<a id="httpasm_crl_record"></a>

### `httpasm_crl_record`

```c
/* One CRL as a store holds it (456 octets): read-only for callers - footgun: path validation
 * verifies the CRL's signature over the digest kept here, so a record written to after its add
 * verifies a signature over octets the record no longer holds. */
typedef struct httpasm_crl_record {
    uint64_t name_hash;                 /* XXH64 of its issuer's canonical form */
    uint32_t next;                      /* the next CRL of its bucket, as its index + 1 (0: none) */
    uint32_t flags;                     /* HTTPASM_CRL_RECORD_* */
    const uint8_t *der;                 /* its DER: the store's copy */
    size_t der_length;
    const void *index;                  /* its entries sorted by serial, in the store's own form
                                           (httpasm_crl_record_find reads it) */
    uint64_t index_count;               /* the entries: crl.entries */
    httpasm_crl crl;                    /* its parts: pointers into der */
    httpasm_x509_crl_extensions extensions; /* its extensions, read (pointers into der) */
    uint32_t digest_hash;               /* (7a) HTTPASM_HASH_* of its signature's digest, made once
                                           when added: SHA-256, -384 or -512 by its
                                           signatureAlgorithm; 0 when it has none to make - pure
                                           EdDSA signs the TBSCertList itself, and an algorithm
                                           the library does not verify signs nothing it takes */
    uint32_t digest_length;             /* its octets: 32, 48, 64 */
    uint8_t digest[64];                 /* the TBSCertList's digest under that hash: what each
                                           validation verifies the signature over, so none hashes
                                           the whole list again (290 us for one of 10,000
                                           entries) */
    uint64_t reserved[2];
} httpasm_crl_record;
```

<a id="httpasm_crl_store"></a>

### `httpasm_crl_store`

```c
/* A store (64 octets): the room's layout and counts. Its fields are the functions' to keep. */
typedef struct httpasm_crl_store {
    uint8_t *room;                      /* the memory init was given */
    size_t capacity;
    uint32_t *index;                    /* the buckets, at the room's start */
    uint8_t *data;                      /* the DER copies' and the entry indexes' start */
    size_t data_used;                   /* the octets they take */
    uint8_t *top;                       /* the records' top: they grow down from it */
    uint32_t count;                     /* the CRLs held */
    uint32_t buckets;                   /* the index's buckets: a power of two */
    uint32_t skipped;                   /* CRLs add_pem has left out (add's -1 and -3) */
    uint32_t reserved;
} httpasm_crl_store;
```

<a id="httpasm_crl_query"></a>

### `httpasm_crl_query`

```c
/* A search for the CRLs of one issuer name (32 octets): httpasm_crl_store_query starts it,
 * httpasm_crl_store_next walks it. */
typedef struct httpasm_crl_query {
    const uint8_t *name;                /* the Name sought, kept by pointer */
    size_t name_length;
    uint64_t hash;                      /* its canonical form's XXH64 */
    uint32_t next;                      /* the next CRL to look at, as index + 1 (0: no more) */
    uint32_t reserved;
} httpasm_crl_query;
```

<a id="httpasm_crl_store_room"></a>

### `httpasm_crl_store_room`

```c
/* The capacity a store needs for `crls` CRLs listing `entries` revoked certificates in all,
 * whose DER takes der_octets: 456 octets a CRL, 32 an entry (its place in the sorted index),
 * the DER, the buckets and alignment; SIZE_MAX when it passes 64 bits. httpasm_crl_read's
 * crl.entries counts a CRL's entries; without reading, der_octets / 20 bounds them (an entry is
 * 20 octets at least). A room of that size holds them, whatever its alignment. */
size_t httpasm_crl_store_room(size_t crls, size_t entries, size_t der_octets);
```

<a id="httpasm_crl_store_init"></a>

### `httpasm_crl_store_init`

```c
/* An empty store over room[0..capacity) (any alignment: init aligns inside it). The buckets are
 * one per 64 KiB of room (16 to 2^16). Returns 0; -1 when room is NULL, room + capacity wraps, or
 * the capacity does not hold the buckets (store then all zeros: it holds and finds nothing). The
 * room must outlive the store; nothing is allocated. */
int httpasm_crl_store_init(httpasm_crl_store *store, void *room, size_t capacity);
```

<a id="httpasm_crl_store_add"></a>

### `httpasm_crl_store_add`

```c
/* Adds one CRL's DER, copied into the room (der may be anywhere but the room's free part).
 * Returns 1 (added); 0 when a CRL of the same DER is held (nothing changes); -1 when it does not
 * read - httpasm_crl_read or httpasm_crl_extensions refuses it, it passes 4 GiB, or its issuer's
 * canonical form passes 8 KiB (64 RDNs, 64 attributes an RDN: no query could find it); -3 when it
 * reads but RFC 5280 forbids its use for any certificate's status: a v2 CRL without cRLNumber, or
 * one marked critical (5.2.3: every conforming CRL carries a non-critical one - x509-limbo's
 * crlnumber-missing and -critical; a v1 CRL, which has no extensions, is taken: 5's p10 has an
 * application process v1 complete CRLs, HTTPASM_CRL_RECORD_PROFILE flags it), no nextUpdate
 * (5.1.2.5: its freshness could not be judged),
 * a critical CRL extension or entry extension the library does not process (5.2, 5.3: the
 * application MUST NOT use the CRL), onlyContainsAttributeCerts (6.3.3 (b)(2)(iv): it never
 * covers a public-key certificate), one serial listed twice for the same certificate issuer (the
 * list is not what it claims to be: CA/Browser Forum servercert#589, x509-limbo's
 * crl-duplicate-revoked-serial), or one serial listed for more than 64 certificate issuers (an
 * indirect CRL's entries of one serial are walked at each lookup: the bound keeps that short) -
 * nothing kept for -1 and -3; -2 when the room does not hold it
 * (456 octets, its DER and 32 octets an entry beyond what it holds). Its signature is not
 * checked here (above), but its digest is made here, once: the TBSCertList hashed by its
 * signatureAlgorithm's hash (the record's digest_hash), so every validation verifies the
 * signature over it instead of hashing the list again - an add costs that hash more (about 300
 * us for a list of 10,000 entries), each validation that much less. Needs about 14 KiB of stack
 * (the issuer's canonical form, httpasm_name_canonical's own; a page at a time). */
int httpasm_crl_store_add(httpasm_crl_store *store, const uint8_t *der, size_t length);
```

<a id="httpasm_crl_store_add_pem"></a>

### `httpasm_crl_store_add_pem`

```c
/* Adds every "X509 CRL" block of a PEM text (RFC 7468 6). Each block is measured first and
 * only a CRL's decoded, straight into the room. CRLs add refuses (-1, -3) add to store->skipped;
 * CRLs held already are passed over; blocks of other labels are ignored. Returns the CRLs added;
 * -1 when a block is malformed, -2 when the room runs out - either way the store is exactly as
 * it was before the call (all or nothing). */
int64_t httpasm_crl_store_add_pem(httpasm_crl_store *store, const uint8_t *text, size_t length);
```

<a id="httpasm_crl_store_load"></a>

### `httpasm_crl_store_load`

```c
/* (M3 step 7d) A store of every CRL in the files and directories named, allocated to fit them (one
 * malloc: httpasm_crl_store_free it) - as httpasm_trust_store_load reads anchors. A path is a
 * directory (each entry not starting with '.' read as a file; an entry that does not read, or
 * holds no CRL to take - a DER that is no CRL, a malformed PEM block -, is left out) or a file: a
 * DER CRL (its first octet a SEQUENCE's: the whole file one CRL, the usual .crl) or a PEM text,
 * its "X509 CRL" blocks the CRLs (RFC 7468 5; other labels passed over, a text of none adding
 * nothing). A named file that does not read (-3), a named DER that is no CRL or PEM text with a
 * malformed block (-1), or a named directory that does not open (-3) fails the load. Each CRL is
 * added as httpasm_crl_store_add adds it: one held already passed over, one add refuses (-1, -3:
 * RFC 5280 forbids its use) counted in store->skipped. Returns the store, or NULL with *error (when
 * error is not NULL) the reason: -1, -3, or -5 (memory, or more than 64 MiB read). *error is 0 on
 * success; store->count and store->skipped say what it took and left out. Footgun: a CRL is
 * current until its nextUpdate - a store loaded once and kept goes stale (validations then find
 * the status undetermined: certificate_unknown, unless soft); load anew and swap the
 * configuration's store as the files are refreshed. */
httpasm_crl_store *httpasm_crl_store_load(const char *const *paths, size_t count, int *error);
```

<a id="httpasm_crl_store_free"></a>

### `httpasm_crl_store_free`

```c
/* Frees a store httpasm_crl_store_load made (one allocation); NULL does nothing. Footgun: never
 * while a validation or a configuration still uses it. */
void httpasm_crl_store_free(httpasm_crl_store *store);
```

<a id="httpasm_crl_store_record"></a>

### `httpasm_crl_store_record`

```c
/* The i-th CRL in the order added (0 the first), or NULL past the last: how a caller walks every
 * CRL held - to list them, or to find a record for httpasm_crl_record_find without an issuer
 * search. The record lies in the store's room: it stays where it is through later adds (records
 * never move) and is gone with the room. */
const httpasm_crl_record *httpasm_crl_store_record(const httpasm_crl_store *store, size_t i);
```

<a id="httpasm_crl_store_query"></a>

### `httpasm_crl_store_query`

```c
/* Starts a search for the CRLs whose issuer matches name[0..length) - a Name's DER: a
 * certificate's issuer, or a distribution point's cRLIssuer - by RFC 5280 7.1
 * (httpasm_name_equal). The name is kept by pointer and must outlive the search. A name whose
 * canonical form passes 8 KiB matches no CRL and finds nothing. Returns 0; -1 when name is not a
 * Name (the search then finds nothing). Needs about 14 KiB of stack (the canonical form,
 * httpasm_name_canonical's own; a page at a time). */
int httpasm_crl_store_query(const httpasm_crl_store *store, httpasm_crl_query *query,
                            const uint8_t *name, size_t length);
```

<a id="httpasm_crl_store_next"></a>

### `httpasm_crl_store_next`

```c
/* The search's next CRL (complete or delta) whose issuer matches its name, newest added first,
 * or NULL when there is no more (a hash collision never answers). */
const httpasm_crl_record *httpasm_crl_store_next(const httpasm_crl_store *store,
                                                 httpasm_crl_query *query);
```

<a id="httpasm_crl_record_find"></a>

### `httpasm_crl_record_find`

```c
/* Finds the certificate of serial[0..serial_length) (an INTEGER's contents, as
 * httpasm_certificate.serial holds them) and issuer[0..issuer_length) (the certificate's issuer
 * Name, whole DER) on record's CRL: an entry of that serial whose certificate issuer is that
 * name - the entry's certificateIssuer (or the one an earlier entry named: 5.3.3) holding it as a
 * directoryName, or, when no entry before it named one, the CRL's own issuer being it (RFC 5280
 * 7.1). Returns 1 with entry filled (httpasm_crl_next's form); 0 when it is not listed (entry
 * untouched). A branch-free binary search over the store's index, then the names of the entries of
 * that serial - an issuer of the CRL issuer's very octets is the CRL's at once (the common case: a
 * CA writes its subject as its children's issuer), any other compared by name. A hit reads its
 * entry again from the CRL's DER (the index keeps where it lies, not its fields). Listed is all it
 * says: whether that revokes is RFC 5280 6.3's (path validation: removeFromCRL un-lists, a delta
 * CRL may hold newer news). */
int httpasm_crl_record_find(const httpasm_crl_record *record, httpasm_crl_entry *entry,
                            const uint8_t *serial, size_t serial_length, const uint8_t *issuer,
                            size_t issuer_length);
```

```c
/* httpasm_revocation.flags */
#define HTTPASM_REVOCATION_END_ENTITY   (1u << 0)   /* judge the end entity alone (OpenSSL's
                                                       X509_V_FLAG_CRL_CHECK); without it, every
                                                       certificate of the path but the anchor's
                                                       own (RFC 5280 6.1.3 (a)(3) asks it of each:
                                                       OpenSSL's CRL_CHECK_ALL, webpki's Chain) */
#define HTTPASM_REVOCATION_SOFT         (1u << 1)   /* a certificate whose status nothing
                                                       determines passes ("soft fail": webpki's
                                                       UnknownStatusPolicy::Allow); without it,
                                                       HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN.
                                                       Footgun: an attacker who keeps a client from
                                                       fresh revocation data then keeps a revoked
                                                       certificate in use - a listing in any
                                                       authentic CRL still revokes, stale or not */
```

<a id="httpasm_revocation"></a>

### `httpasm_revocation`

```c
/* What a validation judges certificates' revocation by (64 octets): httpasm_path_options'
 * revocation. Kept by pointer for the validation's length only. A certificate is judged by the
 * OCSP responses first (7b): a current, authorized single response of its CertID says good,
 * revoked or unknown; then by the CRLs - all of them when no response determined it, their
 * listings alone after a good one (a listing in an authentic CRL revokes whatever else says, as
 * 7a's rule has it). Neither determining it: undetermined (soft or hard by flags). */
typedef struct httpasm_revocation {
    const httpasm_crl_store *crls;      /* the CRLs consulted, or NULL: none */
    uint32_t flags;                     /* HTTPASM_REVOCATION_* */
    uint32_t reserved0;                 /* 0 */
    const uint8_t *const *ocsp;         /* (7b) OCSPResponses' DER, ocsp_count of them (any order;
                                           each read, its single responses matched by CertID to
                                           every certificate judged), or NULL: none */
    const size_t *ocsp_lengths;         /* their octets */
    uint64_t ocsp_count;                /* 0 with ocsp NULL; at most HTTPASM_REVOCATION_OCSP_MAX */
    const httpasm_crl_store *more_crls; /* (7d) a second store consulted beside crls - the online
                                           verification's cache (httpasm_chain_verify_online), or
                                           an application's second source - or NULL: none. The two
                                           are searched as one store whose more_crls CRLs were all
                                           added after its crls ones: every CRL of an issuer in
                                           either for a listing; the current ones newest first
                                           across both, of one thisUpdate the one added last (in
                                           more_crls before crls). Either may be NULL */
    uint64_t reserved[2];               /* 0 */
} httpasm_revocation;
```

```c
/* httpasm_revocation.ocsp_count at most: each response is read for each certificate judged, so the
 * bound keeps a validation's work in step with the path's (a client staples one; RFC 6961's
 * multi-stapling, which TLS 1.3 carries in each CertificateEntry, one a certificate). */
#define HTTPASM_REVOCATION_OCSP_MAX 64
```

```c
/* httpasm_path_result.reason for HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN: why neither an OCSP
 * response nor a CRL determined the certificate's status - of the responses and CRLs passed over,
 * the most specific reason (the highest value). */
#define HTTPASM_REVOCATION_WHY_NONE             0   /* no response of its CertID, and the store holds
                                                       no CRL of the certificate's issuer, nor of a
                                                       distribution point's CRL issuer */
#define HTTPASM_REVOCATION_WHY_SCOPE            1   /* the issuer's CRLs do not cover it, or not for
                                                       every reason: an issuing distribution point
                                                       of another name, onlyContainsUserCerts for a
                                                       CA, onlyContainsCACerts for an end entity,
                                                       onlySomeReasons short of all */
#define HTTPASM_REVOCATION_WHY_ISSUER           2   /* a distribution point names a CRL issuer that
                                                       is no CA of the path nor its anchor: an
                                                       indirect CRL whose signer's own path the
                                                       library cannot validate (6.3.3 (f)); (7b) an
                                                       OCSP response its issuer did not authorize -
                                                       its responder neither the issuer nor a
                                                       certificate the issuer's very key issued,
                                                       current, for id-kp-OCSPSigning, and not
                                                       revoked (6960 4.2.2.2) */
#define HTTPASM_REVOCATION_WHY_STALE            3   /* the CRL that covers it is past its
                                                       nextUpdate (and does not list it); (7b) a
                                                       single response past its nextUpdate, or
                                                       without one (RFC 9919 5) */
#define HTTPASM_REVOCATION_WHY_NOT_YET_VALID    4   /* its thisUpdate is after the time (a CRL's or
                                                       a single response's) */
#define HTTPASM_REVOCATION_WHY_PROFILE          5   /* (HTTPASM_PATH_STRICT) it breaks RFC 5280 5's
                                                       profile: HTTPASM_CRL_RECORD_PROFILE */
#define HTTPASM_REVOCATION_WHY_KEY_USAGE        6   /* its issuer's certificate is v3 without
                                                       keyUsage's cRLSign (RFC 10007's 6.3.3 (f):
                                                       the key is not certified to sign CRLs); (7b)
                                                       a delegated OCSP responder's certificate
                                                       whose keyUsage holds neither
                                                       digitalSignature nor nonRepudiation (RFC
                                                       5280 4.2.1.12's bits for OCSP signing) */
#define HTTPASM_REVOCATION_WHY_ALGORITHM        7   /* signed under an algorithm the library does
                                                       not verify (SHA-1 among them) */
#define HTTPASM_REVOCATION_WHY_SIGNATURE        8   /* its issuer's key (or, 7b, its responder's)
                                                       did not make its signature */
#define HTTPASM_REVOCATION_WHY_UNKNOWN          9   /* (7b) a current, authorized OCSP response says
                                                       unknown: its responder knows nothing of the
                                                       certificate (6960 2.2) */
```
