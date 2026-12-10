# CRLs

Certificate revocation lists (RFC 5280 5; M3 step 4c): a CRL read and checked whole, its entries walked by a cursor, its extensions read. Revocation (step 7) builds on these: which CRL covers a certificate, whether it is fresh, whether the certificate is listed. CRLs are public: none of this is constant time.

**In this section:** [`httpasm_crl`](#httpasm_crl) · [`httpasm_crl_read`](#httpasm_crl_read) · [`httpasm_crl_entry`](#httpasm_crl_entry) · [`httpasm_crl_cursor`](#httpasm_crl_cursor) · [`httpasm_crl_cursor_init`](#httpasm_crl_cursor_init) · [`httpasm_crl_next`](#httpasm_crl_next) · [`httpasm_x509_crl_extensions`](#httpasm_x509_crl_extensions) · [`httpasm_crl_extensions`](#httpasm_crl_extensions)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_CRL_NEXT_UPDATE 1u      /* httpasm_crl.flags: nextUpdate present */
```

<a id="httpasm_crl"></a>

### `httpasm_crl`

```c
/* A CRL as httpasm_crl_read found it (144 octets): pointers into the DER read, valid while it is. */
typedef struct httpasm_crl {
    const uint8_t *tbs;                 /* tbsCertList's whole encoding: what the signature covers */
    size_t tbs_length;
    const uint8_t *issuer;              /* the issuer's whole encoding (a Name, not empty) */
    size_t issuer_length;
    const uint8_t *revoked;             /* revokedCertificates' contents (httpasm_crl_next walks
                                           them), or NULL: nothing revoked */
    size_t revoked_length;
    const uint8_t *extensions;          /* [0]'s Extensions SEQUENCE, whole, or NULL */
    size_t extensions_length;
    const uint8_t *signature_algorithm; /* the outer signatureAlgorithm's whole encoding */
    size_t signature_algorithm_length;
    const uint8_t *signature;           /* signatureValue's octets */
    size_t signature_length;
    int64_t this_update;                /* seconds since 1970-01-01T00:00:00Z */
    int64_t next_update;                /* 0 when absent (flags has no HTTPASM_CRL_NEXT_UPDATE) */
    uint64_t entries;                   /* revoked certificates listed */
    uint32_t version;                   /* 1 or 2 */
    uint32_t flags;                     /* HTTPASM_CRL_* */
    uint32_t entry_issuers;             /* entries carrying a certificateIssuer (an indirect CRL's) */
    uint32_t entry_unknown;             /* entry extensions of other identifiers, in all entries */
    uint32_t entry_unknown_critical;    /* of them, critical: RFC 5280 5.3 - the application MUST
                                           NOT use the CRL for any certificate's status */
    uint32_t reserved;
} httpasm_crl;
```

<a id="httpasm_crl_read"></a>

### `httpasm_crl_read`

```c
/* Reads a CRL's DER (der[0..length), one element exactly) and checks it whole in one pass, so a
 * CRL that reads is well-formed throughout (a lookup that stops at its match must not answer from
 * a list whose later entries are malformed): CertificateList { tbsCertList, signatureAlgorithm,
 * signatureValue whole octets }; TBSCertList in order - version present only as v2, signature the
 * outer algorithm octet for octet (5.1.1.2), the issuer a non-empty Name (5.1.2.3), thisUpdate,
 * nextUpdate OPTIONAL (Times by a certificate's rules: 5.1.2.4), revokedCertificates absent rather
 * than empty (5.1.2.6), crlExtensions [0] OPTIONAL of one extension at least, each { extnID,
 * critical TRUE or absent, extnValue }; extensions of a v2 CRL only (5.1). Each entry:
 * { userCertificate INTEGER (any sign), revocationDate, crlEntryExtensions OPTIONAL }, its known
 * extensions read (reasonCode a CRLReason of 0 to 10 but 7, invalidityDate a GeneralizedTime,
 * certificateIssuer GeneralNames; each once), others counted (at most HTTPASM_CRL_ENTRY_UNKNOWN_MAX
 * an entry). crl is written whole first. Returns 0, or -1. */
int httpasm_crl_read(httpasm_crl *crl, const uint8_t *der, size_t length);
```

```c
/* The entry extensions the library knows (httpasm_crl_entry.present and .critical). */
#define HTTPASM_CRL_ENTRY_REASON             1u  /* reasonCode, 2.5.29.21 (5.3.1) */
#define HTTPASM_CRL_ENTRY_INVALIDITY_DATE    2u  /* invalidityDate, 2.5.29.24 (5.3.2) */
#define HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER 4u  /* certificateIssuer, 2.5.29.29 (5.3.3) */
```

```c
/* One entry's extensions of other identifiers at most: a resource limit (twins are found by
 * holding each identifier). */
#define HTTPASM_CRL_ENTRY_UNKNOWN_MAX 16
```

<a id="httpasm_crl_entry"></a>

### `httpasm_crl_entry`

```c
/* One revoked certificate (72 octets). */
typedef struct httpasm_crl_entry {
    const uint8_t *serial;              /* userCertificate's contents (two's complement, big-endian) */
    size_t serial_length;
    const uint8_t *certificate_issuer;  /* its certificate issuer: GeneralNames' contents - this
                                           entry's certificateIssuer, else the last one an earlier
                                           entry named, else NULL: the CRL's issuer (5.3.3) */
    size_t certificate_issuer_length;
    int64_t revocation_date;
    int64_t invalidity_date;            /* 0 when absent (present has no _INVALIDITY_DATE) */
    uint32_t reason;                    /* CRLReason (keyCompromise 1 ... aACompromise 10); 0 when
                                           absent, as unspecified */
    uint32_t present;                   /* HTTPASM_CRL_ENTRY_*: the entry's own extensions */
    uint32_t critical;                  /* of them, those marked critical */
    uint32_t unknown;                   /* its extensions of other identifiers */
    uint32_t unknown_critical;          /* of them, critical */
    uint32_t reserved;
} httpasm_crl_entry;
```

<a id="httpasm_crl_cursor"></a>

### `httpasm_crl_cursor`

```c
/* A walk over a CRL's entries (32 octets): it carries the certificate issuer an indirect CRL's
 * entries inherit from the ones before them. */
typedef struct httpasm_crl_cursor {
    const uint8_t *next;
    const uint8_t *end;
    const uint8_t *issuer;
    size_t issuer_length;
} httpasm_crl_cursor;
```

<a id="httpasm_crl_cursor_init"></a>

### `httpasm_crl_cursor_init`

```c
/* A cursor at crl's first entry (none when nothing is revoked). */
void httpasm_crl_cursor_init(httpasm_crl_cursor *cursor, const httpasm_crl *crl);
```

<a id="httpasm_crl_next"></a>

### `httpasm_crl_next`

```c
/* The cursor's next entry into entry, the cursor past it. Returns 1 for an entry, 0 at the end
 * (entry untouched), -1 when the octets are no entry - which a cursor of a CRL httpasm_crl_read
 * read never meets. Footgun: entries are walked in the CRL's order, not by serial - finding a
 * certificate is a walk (step 7 indexes large CRLs). */
int httpasm_crl_next(httpasm_crl_cursor *cursor, httpasm_crl_entry *entry);
```

```c
/* The CRL extensions the library knows, as bits of httpasm_x509_crl_extensions.present, .critical. */
#define HTTPASM_CRL_EXT_AUTHORITY_KEY_ID           (1u << 0)  /* 2.5.29.35 (5.2.1) */
#define HTTPASM_CRL_EXT_ISSUER_ALT_NAME            (1u << 1)  /* 2.5.29.18 (5.2.2) */
#define HTTPASM_CRL_EXT_CRL_NUMBER                 (1u << 2)  /* 2.5.29.20 (5.2.3) */
#define HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR        (1u << 3)  /* 2.5.29.27 (5.2.4): a delta CRL */
#define HTTPASM_CRL_EXT_ISSUING_DISTRIBUTION_POINT (1u << 4)  /* 2.5.29.28 (5.2.5): its scope */
#define HTTPASM_CRL_EXT_FRESHEST_CRL               (1u << 5)  /* 2.5.29.46 (5.2.6) */
#define HTTPASM_CRL_EXT_AUTHORITY_INFO_ACCESS      (1u << 6)  /* 1.3.6.1.5.5.7.1.1 (5.2.7) */
```

```c
/* The issuing distribution point's BOOLEANs (httpasm_x509_crl_extensions.idp_flags). */
#define HTTPASM_IDP_USER_CERTS      1u  /* onlyContainsUserCerts */
#define HTTPASM_IDP_CA_CERTS        2u  /* onlyContainsCACerts */
#define HTTPASM_IDP_INDIRECT        4u  /* indirectCRL: entries may name other certificate issuers */
#define HTTPASM_IDP_ATTRIBUTE_CERTS 8u  /* onlyContainsAttributeCerts */
```

<a id="httpasm_x509_crl_extensions"></a>

### `httpasm_x509_crl_extensions`

```c
/* What httpasm_crl_extensions read (176 octets). Pointers into the CRL's DER; absent: NULL, 0. */
typedef struct httpasm_x509_crl_extensions {
    uint32_t present;                   /* HTTPASM_CRL_EXT_* */
    uint32_t critical;                  /* of them, those marked critical */
    uint32_t unknown;                   /* extensions of other identifiers, counted */
    uint32_t unknown_critical;          /* of them, critical: RFC 5280 5.2 - the application MUST
                                           NOT use the CRL for any certificate's status */
    uint32_t idp_flags;                 /* HTTPASM_IDP_* */
    uint32_t idp_reasons;               /* onlySomeReasons' bits (bit n as 1 << n); 0x1FF without
                                           it: every reason */
    uint32_t idp_name_kind;             /* HTTPASM_DP_*: the issuing distribution point's name */
    uint32_t reserved;
    const uint8_t *authority_key_id;    /* authorityKeyIdentifier's keyIdentifier octets */
    size_t authority_key_id_length;
    const uint8_t *authority_cert_issuer;   /* its authorityCertIssuer: GeneralNames' contents */
    size_t authority_cert_issuer_length;
    const uint8_t *authority_cert_serial;   /* its authorityCertSerialNumber's contents */
    size_t authority_cert_serial_length;
    const uint8_t *issuer_alt_names;    /* GeneralNames' contents */
    size_t issuer_alt_names_length;
    const uint8_t *crl_number;          /* cRLNumber's contents (non-negative, big-endian) */
    size_t crl_number_length;
    const uint8_t *base_crl_number;     /* deltaCRLIndicator's BaseCRLNumber: this is a delta CRL */
    size_t base_crl_number_length;
    const uint8_t *idp_name;            /* the issuing distribution point's name's contents
                                           (fullName's GeneralNames, or the RDN) */
    size_t idp_name_length;
    const uint8_t *freshest_crl;        /* freshestCRL's distribution points' contents */
    size_t freshest_crl_length;
    const uint8_t *authority_info_access;   /* contents: id-ad-caIssuers descriptions alone */
    size_t authority_info_access_length;
} httpasm_x509_crl_extensions;
```

<a id="httpasm_crl_extensions"></a>

### `httpasm_crl_extensions`

```c
/* Reads every extension of crl (httpasm_crl_read's) into x, which it writes whole first. Returns
 * 0, or -1 when an extension breaks RFC 5280 5.2's rules for its content: a value that is not its
 * syntax; an extension twice; a negative CRL number or base; an issuing distribution point empty,
 * of FALSE written out (DER leaves the DEFAULT out), out of order or with two of its
 * onlyContains... scopes; a freshestCRL with reasons or a cRLIssuer, or in a delta CRL (5.2.6); an
 * authorityInfoAccess with a method other than id-ad-caIssuers (5.2.7); entries naming their
 * certificate issuer in a CRL that is not indirect (5.2.5, 5.3.3); more than
 * HTTPASM_EXT_UNKNOWN_MAX extensions of other identifiers. Footgun: unknown_critical (and the
 * CRL's entry_unknown_critical) are only counted - a caller using the CRL without step 7 must
 * refuse it when either is not 0. crl is taken as untrusted too. */
int httpasm_crl_extensions(httpasm_x509_crl_extensions *x, const httpasm_crl *crl);
```
