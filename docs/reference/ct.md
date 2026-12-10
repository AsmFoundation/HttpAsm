# Certificate Transparency

Certificate Transparency (M3 step 8a: RFC 6962; RFC 9162's version 2 read): the Signed Certificate Timestamps a server's certificate comes with - in the certificate's own extension (1.3.6.1.4.1.11129.2.4.2: SCTs for its precertificate, which the logs saw before it was issued), in the TLS extension signed\_certificate\_timestamp and in the stapled OCSP response's single response (1.3.6.1.4.1.11129.2.4.5: SCTs for the certificate itself) - judged against the logs a client trusts and a policy. Each SCT's signature is verified by its log's key over the entry it stands for, rebuilt as parts and never copied: an x509\_entry over the certificate's DER; a precert\_entry over the SHA-256 of the issuer's SubjectPublicKeyInfo and the certificate's TBSCertificate re-encoded without its SCT list (the precertificate's, RFC 6962 3.2: the extension left out, the lengths around it written again, the \[3\] dropped when it was the only extension). An SCT stamped after the time judged at is refused (6962 5.2's MUST). Version 2 (RFC 9162: experimental, unused by browsers): TransItems x509\_sct\_v2 and precert\_sct\_v2 are read wherever a list holds them and judged against a log the caller names by its OID, over a TimestampedCertificateEntryDataV2 (a precertificate's TBSCertificate without 1.3.101.75). No log list is built in: Chrome's and Apple's lists give each log's key, operator, state and the notAfter interval it accepts. CT data are public: nothing here is constant time, and nothing allocates.

**In this section:** [`httpasm_sct`](#httpasm_sct) · [`httpasm_sct_cursor`](#httpasm_sct_cursor) · [`httpasm_sct_list_init`](#httpasm_sct_list_init) · [`httpasm_sct_next`](#httpasm_sct_next) · [`httpasm_ct_log`](#httpasm_ct_log) · [`httpasm_ct_log_init`](#httpasm_ct_log_init) · [`httpasm_ct_input`](#httpasm_ct_input) · [`httpasm_sct_verify`](#httpasm_sct_verify) · [`httpasm_ct_policy`](#httpasm_ct_policy) · [`httpasm_ct_result`](#httpasm_ct_result) · [`httpasm_ct_check`](#httpasm_ct_check)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_SCT_V1                  1   /* RFC 6962's (its version octet 0) */
#define HTTPASM_SCT_V2                  2   /* RFC 9162's TransItem: x509_sct_v2 (0x0102) or
                                               precert_sct_v2 (0x0103) */
```

<a id="httpasm_sct"></a>

### `httpasm_sct`

```c
/* An SCT as read (48 octets, struct id 77): pointers into the list it was read from. */
typedef struct httpasm_sct {
    const uint8_t *log_id;              /* v1: the log's 32-octet id (SHA-256 of its key); v2: its
                                           LogID - the OBJECT IDENTIFIER's contents, 2 to 127 octets */
    uint64_t timestamp;                 /* milliseconds since 1970 */
    const uint8_t *extensions;          /* v1 CtExtensions, v2 sct_extensions: their octets (the
                                           signed entry carries them again) */
    const uint8_t *signature;           /* v1: the digitally-signed signature (ECDSA: an
                                           Ecdsa-Sig-Value's DER); v2: its signature */
    uint16_t log_id_length;             /* 32 for v1 */
    uint16_t extensions_length;
    uint16_t signature_length;
    uint16_t algorithm;                 /* v1: its SignatureAndHashAlgorithm, hash << 8 | signature:
                                           0x0403 (ECDSA, SHA-256) and 0x0401 (RSASSA-PKCS1-v1_5,
                                           SHA-256) are judged; v2: 0 (the log's key names it) */
    uint8_t version;                    /* HTTPASM_SCT_V1, _V2 */
    uint8_t precert;                    /* v2: 1 for precert_sct_v2, 0 for x509_sct_v2; v1: 0 (its
                                           source names the entry) */
    uint8_t reserved[6];
} httpasm_sct;
```

<a id="httpasm_sct_cursor"></a>

### `httpasm_sct_cursor`

```c
/* A walk over an SCT list (16 octets, struct id 78). */
typedef struct httpasm_sct_cursor {
    const uint8_t *next;
    const uint8_t *end;
} httpasm_sct_cursor;
```

<a id="httpasm_sct_list_init"></a>

### `httpasm_sct_list_init`

```c
/* A cursor over list[0..length): a SignedCertificateTimestampList (RFC 6962 3.3) or a
 * TransItemList (RFC 9162 6.3) - one TLS encoding: a 2-octet length, then the serialized items,
 * each with its own 2-octet length. Returns 0; -1 when the length is not the octets' that follow
 * it, or none follow (both lists are <1..2^16-1>). */
int httpasm_sct_list_init(httpasm_sct_cursor *cursor, const uint8_t *list, size_t length);
```

<a id="httpasm_sct_next"></a>

### `httpasm_sct_next`

```c
/* The list's next item: 1 with an SCT read into sct; 0 at the list's end; 2 for an item this
 * library does not read, passed over - a v1 SCT of a version past 0, a TransItem of another type
 * (an inclusion proof, a tree head), the reserved first octets; -1 when the item is malformed - a
 * length past the list or the item's fields, an empty item, a v2 LogID of a length out of 2..127,
 * octets past the last field - and the walk stops there (every later call -1). A v1 SCT's first
 * octet is its version, 0; a TransItem's first two its type (0x01 0x02, 0x01 0x03). sct is written
 * only for a 1: every length is checked first, so a 0, a 2 or a -1 leaves it as it was. */
int httpasm_sct_next(httpasm_sct_cursor *cursor, httpasm_sct *sct);
```

```c
/* httpasm_ct_log.state: a log's state in the client's list (Chrome's names: RFC 9162 has none). */
#define HTTPASM_CT_LOG_PENDING          0   /* not yet trusted: its SCTs never count */
#define HTTPASM_CT_LOG_QUALIFIED        1   /* trusted */
#define HTTPASM_CT_LOG_USABLE           2   /* trusted */
#define HTTPASM_CT_LOG_READONLY         3   /* trusted, no longer logging */
#define HTTPASM_CT_LOG_RETIRED          4   /* its SCTs count when stamped before state_since */
#define HTTPASM_CT_LOG_REJECTED         5   /* never trusted: its SCTs never count */
```

<a id="httpasm_ct_log"></a>

### `httpasm_ct_log`

```c
/* A log a client trusts (2,344 octets, struct id 79): the caller fills the "in" fields from its log
 * list, and httpasm_ct_log_init reads the key and fills the rest (a log may be copied after: its
 * key read holds no pointer). Footgun: oid is kept by pointer - it must outlive the log; key is
 * read only at init. */
typedef struct httpasm_ct_log {
    const uint8_t *key;                 /* in: its SubjectPublicKeyInfo's DER - v1: P-256, or RSA of
                                           2,048 bits at least; v2: P-256 or Ed25519 */
    size_t key_length;
    const uint8_t *oid;                 /* in: a v2 log's LogID (its OBJECT IDENTIFIER's contents),
                                           or NULL for a v1 log: a log is one or the other */
    size_t oid_length;
    uint32_t operator_id;               /* in: its operator - the policy counts distinct ones */
    uint32_t state;                     /* in: HTTPASM_CT_LOG_* now */
    int64_t state_since;                /* in: when it entered that state, seconds since 1970, 0
                                           to 9,223,372,036,854,775 (its milliseconds an int64: init
                                           refuses others); a retired log's SCTs count only when
                                           stamped before */
    int64_t accepts_from;               /* in: the notAfter interval [from, until) its certificates
                                           must fall in (a temporal shard's), seconds; 0 and 0: any */
    int64_t accepts_until;
    uint8_t id[32];                     /* out: SHA-256 of key - a v1 SCT's log_id */
    httpasm_public_key public_key;      /* out: key read */
} httpasm_ct_log;
```

<a id="httpasm_ct_log_init"></a>

### `httpasm_ct_log_init`

```c
/* Reads log->key into log->public_key and hashes it into log->id. Returns 0; -1 for a key that
 * does not read or is none a log of its version signs with (v1: P-256, RSA of 2,048 bits or more;
 * v2: P-256, Ed25519), an oid of a length out of 2..127, a state past REJECTED, a state_since
 * before 1970 or past 9,223,372,036,854,775 (a retirement there would wrap the comparison with an
 * SCT's milliseconds and let every SCT count), or an interval whose until is not past its from (0
 * and 0 aside) - log->id and log->public_key then undefined. */
int httpasm_ct_log_init(httpasm_ct_log *log);
```

<a id="httpasm_ct_input"></a>

### `httpasm_ct_input`

```c
/* What httpasm_ct_check judges: the end entity, its issuer's key, the SCTs delivered beside it, the
 * time (80 octets, struct id 80). The certificate's own SCTs are read from it. */
typedef struct httpasm_ct_input {
    const uint8_t *certificate;         /* the end entity's DER (it must read) */
    size_t certificate_length;
    const uint8_t *issuer_key;          /* its issuer's SubjectPublicKeyInfo DER: a precertificate's
                                           entry hashes it (NULL: no precert entry verifies) */
    size_t issuer_key_length;
    const uint8_t *tls;                 /* the TLS extension's SignedCertificateTimestampList, or NULL */
    size_t tls_length;
    const uint8_t *ocsp;                /* the stapled response's single response's list
                                           (httpasm_ocsp_single.sct_list), or NULL */
    size_t ocsp_length;
    int64_t time;                       /* now, seconds since 1970: 0 to 9,223,372,036,854,775 (its
                                           milliseconds an int64) - refused otherwise, as a time
                                           whose milliseconds wrap would put no SCT in the future */
    uint64_t reserved;                  /* zero */
} httpasm_ct_input;
```

```c
/* Where an SCT came from: the entry it stands for. */
#define HTTPASM_SCT_EMBEDDED            1   /* the certificate's own extension: a precert entry (v1) */
#define HTTPASM_SCT_TLS                 2   /* the TLS extension: an x509 entry (v1) */
#define HTTPASM_SCT_OCSP                3   /* the staple's single response: an x509 entry (v1) */
```

```c
/* One SCT's verdict (httpasm_sct_verify's answer, httpasm_ct_result.why's). */
#define HTTPASM_SCT_VALID               0
#define HTTPASM_SCT_UNKNOWN_LOG         1   /* no log of the list has its id (or its OID) */
#define HTTPASM_SCT_UNSUPPORTED         2   /* a version, an item or an algorithm not judged here */
#define HTTPASM_SCT_FUTURE              3   /* stamped after the time judged at (6962 5.2) */
#define HTTPASM_SCT_LOG_STATE           4   /* its log pending or rejected, or retired before it */
#define HTTPASM_SCT_INTERVAL            5   /* the certificate's notAfter outside its log's interval */
#define HTTPASM_SCT_SIGNATURE           6   /* the signature does not verify over the entry rebuilt
                                               (or the log's key does not make its algorithm) */
#define HTTPASM_SCT_MALFORMED           7   /* the list did not read there: its walk stopped */
```

<a id="httpasm_sct_verify"></a>

### `httpasm_sct_verify`

```c
/* One SCT judged, from source, for input (its certificate read; its issuer_key for a precert
 * entry): its log found among logs[0..count) - a v1 SCT by id, a v2 by OID - then its timestamp
 * against input->time, its log's state and interval, its signature over its entry rebuilt.
 * Returns HTTPASM_SCT_*; *log (when not NULL) the log found, NULL when none. -1 when sct, input,
 * or the certificate is missing or does not read, source is none of HTTPASM_SCT_EMBEDDED, _TLS and
 * _OCSP, logs is NULL with a count, or input->time is out of its range (*log then untouched). */
int httpasm_sct_verify(const httpasm_sct *sct, int source, const httpasm_ct_input *input,
                       const httpasm_ct_log *logs, size_t count, const httpasm_ct_log **log);
```

<a id="httpasm_ct_policy"></a>

### `httpasm_ct_policy`

```c
/* A policy: how many valid SCTs, from how many operators (16 octets, struct id 81). Zeros are
 * Chrome's and Apple's numbers: a certificate's own SCTs, 2 for a lifetime of 180 days or less and
 * 3 above it; delivered ones (TLS, OCSP), 2; from 2 distinct operators; one from a log qualified,
 * usable or read-only now. */
typedef struct httpasm_ct_policy {
    uint32_t short_days;                /* a lifetime of at most this many days is short (0: 180) */
    uint8_t short_count;                /* the certificate's own valid SCTs, from distinct logs, a
                                           short-lived one needs (0: 2) */
    uint8_t long_count;                 /* a longer-lived one (0: 3) */
    uint8_t delivered_count;            /* valid TLS and OCSP SCTs from distinct logs (0: 2) */
    uint8_t operators;                  /* distinct operators among them (0: 2) */
    uint32_t flags;                     /* HTTPASM_CT_ANY_LOG: no SCT need come from a log usable now */
    uint32_t reserved;                  /* zero */
} httpasm_ct_policy;
```

```c
#define HTTPASM_CT_ANY_LOG              1u
```

```c
/* httpasm_ct_check's verdict. */
#define HTTPASM_CT_COMPLIANT            0
#define HTTPASM_CT_NO_SCTS              1   /* no valid SCT from any source */
#define HTTPASM_CT_TOO_FEW              2   /* fewer valid SCTs from distinct logs than asked */
#define HTTPASM_CT_OPERATORS            3   /* enough, from too few operators */
#define HTTPASM_CT_NOT_CURRENT          4   /* none from a log qualified, usable or read-only now */
```

```c
#define HTTPASM_CT_MAX                  32  /* SCTs httpasm_ct_check records, at most */
```

<a id="httpasm_ct_result"></a>

### `httpasm_ct_result`

```c
/* httpasm_ct_check's answer (88 octets, struct id 82). */
typedef struct httpasm_ct_result {
    uint32_t verdict;                   /* HTTPASM_CT_*: the embedded rule's failure when the
                                           certificate has valid SCTs of its own, else the delivered
                                           rule's */
    uint32_t count;                     /* SCTs judged and recorded below (the certificate's, then
                                           the TLS extension's, then the staple's), HTTPASM_CT_MAX
                                           at most - those past it are neither read nor judged, so
                                           a peer's lists cannot make a client verify more
                                           signatures than that (a valid SCT past it counts for
                                           nothing) */
    uint32_t embedded;                  /* distinct logs with a valid SCT of the certificate's own */
    uint32_t delivered;                 /* distinct logs with a valid TLS or OCSP SCT */
    uint32_t needed;                    /* the embedded SCTs the certificate's lifetime asks */
    uint32_t operators;                 /* distinct operators behind the rule the verdict reports */
    uint8_t source[HTTPASM_CT_MAX];     /* each recorded SCT's HTTPASM_SCT_EMBEDDED, _TLS, _OCSP */
    uint8_t why[HTTPASM_CT_MAX];        /* its HTTPASM_SCT_* */
} httpasm_ct_result;
```

<a id="httpasm_ct_check"></a>

### `httpasm_ct_check`

```c
/* The certificate's SCTs from every source judged (httpasm_sct_verify each), then the policy
 * (NULL: the defaults) - compliant when the certificate's own valid SCTs, from distinct logs, are
 * as many as its lifetime (notAfter - notBefore) asks, from enough operators, one from a log
 * current now; or else when the delivered ones are (TLS and OCSP together). A log counts once per
 * rule however many SCTs it gave. Returns 0 compliant; -1 not (result says why); -2 refused
 * (result untouched): result, input or the certificate missing or not reading (its extensions
 * too), logs NULL with a count, a reserved field set, input->time out of its range. Stack: about 9 KiB (9,280 octets measured for a real end entity's two P-256 SCTs and an RSA
 * log's: tests/native/stack). */
int httpasm_ct_check(httpasm_ct_result *result, const httpasm_ct_input *input,
                     const httpasm_ct_log *logs, size_t count, const httpasm_ct_policy *policy);
```
