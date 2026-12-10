# OCSP

OCSP (RFC 6960, with RFC 9654's nonce and RFC 9919's profile; M3 step 7b): a response read and checked whole, its single responses walked by a cursor, and a request written. Path validation judges certificates by the responses a caller holds (httpasm\_revocation's ocsp: a TLS server's stapled one, 7c; fetched ones, 7d): a single response whose CertID is the certificate's, in a response its issuer signed or a responder its issuer authorized (6960 4.2.2.2), current (9919 5: nextUpdate present, thisUpdate \<= time \<= nextUpdate). The messages are public: none of this is constant time.

**In this section:** [`httpasm_ocsp_response`](#httpasm_ocsp_response) · [`httpasm_ocsp_response_read`](#httpasm_ocsp_response_read) · [`httpasm_ocsp_single`](#httpasm_ocsp_single) · [`httpasm_ocsp_cursor`](#httpasm_ocsp_cursor) · [`httpasm_ocsp_cursor_init`](#httpasm_ocsp_cursor_init)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* httpasm_ocsp_response.status: OCSPResponseStatus (6960 4.2.1). Only a successful response has
 * responseBytes; the others carry no field but the status (4 is not used). */
#define HTTPASM_OCSP_SUCCESSFUL         0u
#define HTTPASM_OCSP_MALFORMED_REQUEST  1u
#define HTTPASM_OCSP_INTERNAL_ERROR     2u
#define HTTPASM_OCSP_TRY_LATER          3u
#define HTTPASM_OCSP_SIG_REQUIRED       5u
#define HTTPASM_OCSP_UNAUTHORIZED       6u
```

```c
/* httpasm_ocsp_response.responder_kind: ResponderID's choice (6960 4.2.1). */
#define HTTPASM_OCSP_BY_NAME 1u             /* byName [1]: responder holds the Name's whole encoding */
#define HTTPASM_OCSP_BY_KEY  2u             /* byKey [2]: responder holds the KeyHash's 20 octets -
                                               SHA-1 of the responder key's subjectPublicKey bits
                                               (RFC 9919 3.2.2: what responders conforming to it use) */
```

```c
/* httpasm_ocsp_response.flags */
#define HTTPASM_OCSP_NONCE 1u               /* responseExtensions carry a nonce (RFC 9654) */
```

<a id="httpasm_ocsp_response"></a>

### `httpasm_ocsp_response`

```c
/* An OCSPResponse as httpasm_ocsp_response_read found it (160 octets, struct id 69): pointers into
 * the DER read, valid while it is. */
typedef struct httpasm_ocsp_response {
    uint32_t status;                    /* HTTPASM_OCSP_*: a status other than SUCCESSFUL leaves
                                           every other field zero */
    uint32_t responder_kind;            /* HTTPASM_OCSP_BY_NAME, _BY_KEY */
    const uint8_t *tbs;                 /* tbsResponseData's whole encoding: what the signature covers */
    size_t tbs_length;
    const uint8_t *responder;           /* byName: the Name's whole encoding; byKey: the 20 octets */
    size_t responder_length;
    const uint8_t *responses;           /* responses' contents (httpasm_ocsp_next walks them) */
    size_t responses_length;
    const uint8_t *signature_algorithm; /* signatureAlgorithm's whole encoding */
    size_t signature_algorithm_length;
    const uint8_t *signature;           /* signature's octets (the BIT STRING's, whole octets) */
    size_t signature_length;
    const uint8_t *certs;               /* certs' contents - the certificates' DER one after the
                                           other, each read whole (httpasm_certificate_read) - or NULL */
    size_t certs_length;
    const uint8_t *nonce;               /* the nonce's octets (1 to 128: RFC 9654 2.1), or NULL */
    size_t nonce_length;
    int64_t produced_at;                /* seconds since 1970-01-01T00:00:00Z */
    uint64_t single_responses;          /* SingleResponses in responses (0 is possible: it serves none) */
    uint32_t certificates;              /* certificates in certs */
    uint32_t flags;                     /* HTTPASM_OCSP_NONCE */
    uint32_t unknown;                   /* responseExtensions of other identifiers */
    uint32_t unknown_critical;          /* of them, critical: 6960 4.1.2 - not understood, the
                                           response is not to be used (path validation does not) */
    uint32_t single_unknown_critical;   /* singleExtensions of other identifiers marked critical, in
                                           all single responses (each such one is not to be used) */
    uint32_t reserved;
} httpasm_ocsp_response;
```

<a id="httpasm_ocsp_response_read"></a>

### `httpasm_ocsp_response_read`

```c
/* Reads an OCSPResponse's DER (der[0..length), one element exactly) and checks it whole in one
 * pass, as httpasm_crl_read checks a CRL: OCSPResponse { responseStatus ENUMERATED (0-3, 5, 6),
 * responseBytes [0] EXPLICIT present for a successful status alone }; responseType
 * id-pkix-ocsp-basic (1.3.6.1.5.5.7.48.1.1: 6960 4.2.1's one type; any other is refused) whose
 * response OCTET STRING is exactly a BasicOCSPResponse { tbsResponseData, signatureAlgorithm,
 * signature BIT STRING of whole octets, certs [0] EXPLICIT SEQUENCE OF Certificate OPTIONAL };
 * ResponseData { version [0] absent (v1 is its DEFAULT, which DER leaves out), responderID byName
 * [1] a Name or byKey [2] an OCTET STRING of 20 octets, producedAt GeneralizedTime (Zulu, no
 * fraction: RFC 9919 3.2.4), responses SEQUENCE OF SingleResponse, responseExtensions [1] OPTIONAL
 * of one extension at least, each once - the nonce read (RFC 9654: an OCTET STRING of 1 to 128
 * octets), others counted }. Each SingleResponse is checked as httpasm_ocsp_next reads it. response
 * is written whole first. Returns 0, or -1 (response's fields then unspecified). Footgun: a read
 * response is not yet authentic - its signature, its signer's authority and its freshness are path
 * validation's to judge (httpasm_revocation's ocsp), or the caller's. */
int httpasm_ocsp_response_read(httpasm_ocsp_response *response, const uint8_t *der, size_t length);
```

```c
/* httpasm_ocsp_single.status: CertStatus' choice. */
#define HTTPASM_OCSP_GOOD    0u             /* good [0]: not revoked (6960 2.2: possibly not issued) */
#define HTTPASM_OCSP_REVOKED 1u             /* revoked [1]: revocation_time, reason */
#define HTTPASM_OCSP_UNKNOWN 2u             /* unknown [2]: the responder does not know it */
```

```c
/* httpasm_ocsp_single.flags */
#define HTTPASM_OCSP_NEXT_UPDATE 1u         /* nextUpdate present (RFC 9919 5: a response without it is
                                               refused by path validation) */
#define HTTPASM_OCSP_REASON      2u         /* revocationReason present */
```

<a id="httpasm_ocsp_single"></a>

### `httpasm_ocsp_single`

```c
/* One SingleResponse (112 octets, struct id 70). */
typedef struct httpasm_ocsp_single {
    const uint8_t *name_hash;           /* CertID's issuerNameHash: the hash of the issuer's Name */
    size_t name_hash_length;
    const uint8_t *key_hash;            /* CertID's issuerKeyHash: the hash of the issuer key's
                                           subjectPublicKey bits */
    size_t key_hash_length;
    const uint8_t *serial;              /* CertID's serialNumber's contents */
    size_t serial_length;
    int64_t this_update;
    int64_t next_update;                /* 0 when absent (flags without HTTPASM_OCSP_NEXT_UPDATE) */
    int64_t revocation_time;            /* revoked: RevokedInfo's revocationTime; else 0 */
    uint32_t hash;                      /* CertID's hashAlgorithm: HTTPASM_HASH_SHA1, _SHA256,
                                           _SHA384, _SHA512 (parameters NULL or absent); 0 another -
                                           such a CertID names no certificate the library hashes */
    uint32_t status;                    /* HTTPASM_OCSP_GOOD, _REVOKED, _UNKNOWN */
    uint32_t reason;                    /* revoked: revocationReason (a CRLReason of 0 to 10 but 7);
                                           0 when absent, as unspecified */
    uint32_t flags;                     /* HTTPASM_OCSP_NEXT_UPDATE, _REASON */
    uint32_t unknown;                   /* singleExtensions of other identifiers */
    uint32_t unknown_critical;          /* of them, critical: this single response is not to be used */
    const uint8_t *sct_list;            /* (M3 step 8a) RFC 6962 3.3's SCT list extension
                                           (1.3.6.1.4.1.11129.2.4.5: not counted in unknown): its
                                           SignedCertificateTimestampList's TLS encoding - the
                                           certificate's SCTs, httpasm_ct_input.ocsp - or NULL */
    size_t sct_list_length;
} httpasm_ocsp_single;
```

<a id="httpasm_ocsp_cursor"></a>

### `httpasm_ocsp_cursor`

```c
/* A walk over a response's single responses (16 octets, struct id 71). */
typedef struct httpasm_ocsp_cursor {
    const uint8_t *next;
    const uint8_t *end;
} httpasm_ocsp_cursor;
```

<a id="httpasm_ocsp_cursor_init"></a>

### `httpasm_ocsp_cursor_init`

```c
/* A cursor at response's first single response (none for a response without, or not successful). */
void httpasm_ocsp_cursor_init(httpasm_ocsp_cursor *cursor, const httpasm_ocsp_response *response);
```
