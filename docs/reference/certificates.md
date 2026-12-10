# Certificates

Certificates (RFC 5280 4.1): their structure, in DER, and their subject's public key; what a server reads of its own chain (to know its key's kind and that the key is the certificate's) and a TLS client of its peer's leaf. Chain validation (names, constraints, the extensions' meanings, revocation, time) is M3's: these read and check the encoding and its shape only.

**In this section:** [`httpasm_certificate`](#httpasm_certificate) · [`httpasm_certificate_read`](#httpasm_certificate_read) · [`httpasm_public_key`](#httpasm_public_key) · [`httpasm_public_key_read`](#httpasm_public_key_read) · [`httpasm_private_key_matches`](#httpasm_private_key_matches) · [`httpasm_certificate_extension`](#httpasm_certificate_extension)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_certificate"></a>

### `httpasm_certificate`

```c
/* A certificate's parts (152 octets): pointers into the DER read, valid while it is. */
typedef struct httpasm_certificate {
    const uint8_t *tbs;                 /* tbsCertificate's whole encoding: what the signature covers */
    size_t tbs_length;
    const uint8_t *serial;              /* serialNumber's contents (two's complement, big-endian) */
    size_t serial_length;
    const uint8_t *issuer;              /* the issuer's whole encoding (a Name) */
    size_t issuer_length;
    const uint8_t *subject;             /* the subject's */
    size_t subject_length;
    const uint8_t *spki;                /* subjectPublicKeyInfo's whole encoding (httpasm_public_key_read) */
    size_t spki_length;
    const uint8_t *extensions;          /* [3]'s Extensions SEQUENCE, whole, or NULL */
    size_t extensions_length;
    const uint8_t *signature_algorithm; /* the outer signatureAlgorithm's whole encoding */
    size_t signature_algorithm_length;
    const uint8_t *signature;           /* signatureValue's octets */
    size_t signature_length;
    int64_t not_before;                 /* validity, in seconds since 1970-01-01T00:00:00Z */
    int64_t not_after;
    uint32_t version;                   /* 1, 2 or 3 */
    uint32_t flags;                     /* HTTPASM_CERTIFICATE_* */
} httpasm_certificate;
```

```c
/* httpasm_certificate.flags: an RFC 9925 unsigned certificate - id-alg-unsigned
 * (1.3.6.1.5.5.7.6.36) in both algorithm fields, parameters omitted, a signature of no octets. It
 * reads (9925 4: a receiver not verifying signatures MAY accept it: a certificate carried only
 * for its key and names); footgun: it is no signed certificate - a validator MUST NOT take it in
 * a certification path (9925 4), and its issuer is often the placeholder 9925 3.2 allows. */
#define HTTPASM_CERTIFICATE_UNSIGNED 1u
```

<a id="httpasm_certificate_read"></a>

### `httpasm_certificate_read`

```c
/* Reads a certificate's DER (der[0..length), one element exactly): the TBSCertificate's fields
 * in order (version present only as v2 or v3, DER's omission of v1; the inner signature the
 * outer signatureAlgorithm's octets exactly, RFC 5280 4.1.1.2; the unique identifiers v2+ and
 * the extensions v3 only, one at least, each { extnID, critical TRUE or absent, extnValue }),
 * names as RDNSequences (non-empty SETs in DER's order of { type, value }), the issuer not empty
 * (RFC 5280 4.1.2.4: MUST), the validity's two times (UTCTime as 1950-2049, GeneralizedTime
 * without fractions: RFC 5280 4.1.2.5), the signature whole octets. An RFC 9925 unsigned
 * certificate reads with HTTPASM_CERTIFICATE_UNSIGNED in flags; id-alg-unsigned with parameters,
 * or with a signature, is refused (9925 3.1's MUSTs). Returns 0, or -1. */
int httpasm_certificate_read(httpasm_certificate *c, const uint8_t *der, size_t length);
```

<a id="httpasm_public_key"></a>

### `httpasm_public_key`

```c
/* A public key from a SubjectPublicKeyInfo (2248 octets). */
typedef struct httpasm_public_key {
    uint32_t kind;                      /* HTTPASM_KEY_* */
    uint32_t bits;
    uint32_t pss_hash;                  /* HTTPASM_KEY_RSA_PSS: the hash its parameters bind, 0: any */
    uint32_t pss_salt;
    uint32_t point_length;              /* point's octets: 65/97/133, 32, 57; 0 for RSA */
    uint32_t reserved[3];
    uint8_t point[136];                 /* a curve's 04 || x || y, or an Edwards key */
    httpasm_rsa_public_key rsa;         /* RSA: the key prepared for verification */
} httpasm_public_key;
```

<a id="httpasm_public_key_read"></a>

### `httpasm_public_key_read`

```c
/* Reads a SubjectPublicKeyInfo's DER (a certificate's spki): rsaEncryption (parameters NULL)
 * and id-RSASSA-PSS (the private keys' parameter rules) with RSAPublicKey { n, e } prepared;
 * id-ecPublicKey on P-256/384/521 with an uncompressed point of the curve's length (checked on
 * the curve when it is used); Ed25519 and Ed448 keys, parameters absent. Returns the kind, or
 * -1 (key then all zeros). */
int httpasm_public_key_read(httpasm_public_key *key, const uint8_t *spki, size_t length);
```

<a id="httpasm_private_key_matches"></a>

### `httpasm_private_key_matches`

```c
/* Whether pub (a certificate's key) is key's public half: an RSA modulus and exponent (either
 * RSA kind with either), a curve and its point, an Edwards key. Returns 0 for one key pair,
 * else -1. */
int httpasm_private_key_matches(const httpasm_private_key *key, const httpasm_public_key *pub);
```

<a id="httpasm_certificate_extension"></a>

### `httpasm_certificate_extension`

```c
/* Finds the extension whose extnID is oid - the OBJECT IDENTIFIER's contents octets as DER writes
 * them (keyUsage, 2.5.29.15: 55 1D 0F), without tag and length - among a certificate's extensions
 * (httpasm_certificate_read's). Returns 0 when there is none; 1 when there is one, not critical;
 * 2 when there is one, critical; -1 when there are two or more (RFC 5280 4.2's MUST NOT), *value
 * naming the first. When found, *value and *value_length (either may be NULL) are the extnValue
 * OCTET STRING's contents: the extension's own DER, for the caller to read. (4f3: a delegated
 * credential's leaf needs DelegationUsage and keyUsage's digitalSignature; M3 reads the rest.) */
int httpasm_certificate_extension(const httpasm_certificate *certificate, const uint8_t *oid,
                                  size_t oid_length, const uint8_t **value, size_t *value_length);
```
