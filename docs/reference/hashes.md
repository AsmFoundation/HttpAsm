# Hashes

Hashes (FIPS 180-4). No function allocates or fails; none branches or picks an address by the data, so hashing a secret shows nothing but its length.

**In this section:** [`httpasm_sha256_ctx`](#httpasm_sha256_ctx) · [`httpasm_sha256_init`](#httpasm_sha256_init) · [`httpasm_sha256_update`](#httpasm_sha256_update) · [`httpasm_sha256_final`](#httpasm_sha256_final) · [`httpasm_sha256`](#httpasm_sha256) · [`httpasm_sha1_ctx`](#httpasm_sha1_ctx) · [`httpasm_sha1_init`](#httpasm_sha1_init) · [`httpasm_sha1_update`](#httpasm_sha1_update) · [`httpasm_sha1_final`](#httpasm_sha1_final) · [`httpasm_sha1`](#httpasm_sha1) · [`httpasm_md5_ctx`](#httpasm_md5_ctx) · [`httpasm_md5_init`](#httpasm_md5_init) · [`httpasm_md5_update`](#httpasm_md5_update) · [`httpasm_md5_final`](#httpasm_md5_final) · [`httpasm_md5`](#httpasm_md5) · [`httpasm_sha224_init`](#httpasm_sha224_init) · [`httpasm_sha224_final`](#httpasm_sha224_final) · [`httpasm_sha224`](#httpasm_sha224) · [`httpasm_sha512_ctx`](#httpasm_sha512_ctx) · [`httpasm_sha512_init`](#httpasm_sha512_init) · [`httpasm_sha384_init`](#httpasm_sha384_init) · [`httpasm_sha512_update`](#httpasm_sha512_update) · [`httpasm_sha512_final`](#httpasm_sha512_final) · [`httpasm_sha384_final`](#httpasm_sha384_final) · [`httpasm_sha512`](#httpasm_sha512) · [`httpasm_sha384`](#httpasm_sha384) · [`httpasm_sha512_224_init`](#httpasm_sha512_224_init) · [`httpasm_sha512_256_init`](#httpasm_sha512_256_init) · [`httpasm_sha512_224_final`](#httpasm_sha512_224_final) · [`httpasm_sha512_256_final`](#httpasm_sha512_256_final) · [`httpasm_sha512_224`](#httpasm_sha512_224) · [`httpasm_sha512_256`](#httpasm_sha512_256) · [`httpasm_sha3_ctx`](#httpasm_sha3_ctx) · [`httpasm_sha3_224_init`](#httpasm_sha3_224_init) · [`httpasm_sha3_256_init`](#httpasm_sha3_256_init) · [`httpasm_sha3_384_init`](#httpasm_sha3_384_init) · [`httpasm_sha3_512_init`](#httpasm_sha3_512_init) · [`httpasm_shake128_init`](#httpasm_shake128_init) · [`httpasm_shake256_init`](#httpasm_shake256_init) · [`httpasm_sha3_update`](#httpasm_sha3_update) · [`httpasm_sha3_final`](#httpasm_sha3_final) · [`httpasm_shake_squeeze`](#httpasm_shake_squeeze) · [`httpasm_sha3_224`](#httpasm_sha3_224) · [`httpasm_sha3_256`](#httpasm_sha3_256) · [`httpasm_sha3_384`](#httpasm_sha3_384) · [`httpasm_sha3_512`](#httpasm_sha3_512) · [`httpasm_shake128`](#httpasm_shake128) · [`httpasm_shake256`](#httpasm_shake256)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_SHA256_DIGEST 32    /* octets of a SHA-256 digest */
#define HTTPASM_SHA256_BLOCK  64    /* octets of a SHA-256 block (HMAC pads its key to one) */
```

<a id="httpasm_sha256_ctx"></a>

### `httpasm_sha256_ctx`

```c
/* A running SHA-256 hash (112 octets). Its octets are its whole state: a copy forks the hash
 * (a TLS transcript hashed up to one message and then on). */
typedef struct httpasm_sha256_ctx {
    uint32_t state[8];              /* H0-H7 */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[64];             /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_sha256_ctx;
```

<a id="httpasm_sha256_init"></a>

### `httpasm_sha256_init`

```c
/* Starts a hash (or starts it over). */
void httpasm_sha256_init(httpasm_sha256_ctx *h);
```

<a id="httpasm_sha256_update"></a>

### `httpasm_sha256_update`

```c
/* Feeds n octets (n may be 0). The whole message must stay below 2^61 octets. */
void httpasm_sha256_update(httpasm_sha256_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_sha256_final"></a>

### `httpasm_sha256_final`

```c
/* Writes the digest of everything fed, then wipes h to zeros (it held the message's last
 * octets): call httpasm_sha256_init before feeding it again. */
void httpasm_sha256_final(httpasm_sha256_ctx *h, uint8_t digest[HTTPASM_SHA256_DIGEST]);
```

<a id="httpasm_sha256"></a>

### `httpasm_sha256`

```c
/* The digest of n octets at once. */
void httpasm_sha256(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA256_DIGEST]);
```

```c
#define HTTPASM_SHA1_DIGEST 20      /* octets of a SHA-1 digest */
#define HTTPASM_SHA1_BLOCK  64      /* octets of a SHA-1 block (HMAC pads its key to one) */
```

<a id="httpasm_sha1_ctx"></a>

### `httpasm_sha1_ctx`

```c
/* A running SHA-1 hash (112 octets: httpasm_sha256_ctx's layout, the state's last three words
 * zero). SHA-1 is broken for collisions (chosen-prefix collisions are practical): the library uses
 * it only where a protocol fixes it and no collision helps an attacker - PKCS #12's MAC and key
 * derivation (RFC 7292 App. B), PBKDF2's default PRF (RFC 8018), OCSP's CertID (RFC 6960 4.1.1),
 * key identifiers (RFC 5280 4.2.1.2) - and never as the hash of a signature it trusts (RFC
 * 9155). Use SHA-256 for anything new. A copy forks the hash, as SHA-256's. */
typedef struct httpasm_sha1_ctx {
    uint32_t state[8];              /* H0-H4, then three zeros */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[64];             /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_sha1_ctx;
```

<a id="httpasm_sha1_init"></a>

### `httpasm_sha1_init`

```c
/* Starts a SHA-1 hash (or starts it over). */
void httpasm_sha1_init(httpasm_sha1_ctx *h);
```

<a id="httpasm_sha1_update"></a>

### `httpasm_sha1_update`

```c
/* Feeds n octets (n may be 0). The whole message must stay below 2^61 octets. */
void httpasm_sha1_update(httpasm_sha1_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_sha1_final"></a>

### `httpasm_sha1_final`

```c
/* Writes the digest of everything fed, then wipes h to zeros (it held the message's last
 * octets): call httpasm_sha1_init before feeding it again. */
void httpasm_sha1_final(httpasm_sha1_ctx *h, uint8_t digest[HTTPASM_SHA1_DIGEST]);
```

<a id="httpasm_sha1"></a>

### `httpasm_sha1`

```c
/* The SHA-1 digest of n octets at once. */
void httpasm_sha1(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA1_DIGEST]);
```

```c
#define HTTPASM_MD5_DIGEST 16       /* octets of an MD5 digest */
```

<a id="httpasm_md5_ctx"></a>

### `httpasm_md5_ctx`

```c
/* (M5's client, C5) A running MD5 hash (RFC 1321; 112 octets, struct id 114: httpasm_sha256_ctx's
 * layout, the state's last four words zero). It is here for HTTP Digest, whose oldest algorithm it
 * is and still what most servers offer (RFC 7616 3.2: "supported but NOT RECOMMENDED"), and for
 * nothing else. Footgun: two texts of one MD5 take a PC seconds to make, so it can tell no two
 * apart: never a signature's hash, a certificate's, a name for content or a check of its
 * integrity. Use SHA-256 for anything new. A copy forks the hash, as SHA-256's. */
typedef struct httpasm_md5_ctx {
    uint32_t state[8];              /* A to D, then four zeros */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[64];             /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_md5_ctx;
```

<a id="httpasm_md5_init"></a>

### `httpasm_md5_init`

```c
/* Starts an MD5 hash (or starts it over). */
void httpasm_md5_init(httpasm_md5_ctx *h);
```

<a id="httpasm_md5_update"></a>

### `httpasm_md5_update`

```c
/* Feeds n octets (n may be 0). A message may have any length: its bits are counted modulo 2^64, as
 * RFC 1321 3.2 has it. */
void httpasm_md5_update(httpasm_md5_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_md5_final"></a>

### `httpasm_md5_final`

```c
/* Writes the digest of everything fed, then wipes h to zeros (it held the message's last
 * octets): call httpasm_md5_init before feeding it again. */
void httpasm_md5_final(httpasm_md5_ctx *h, uint8_t digest[HTTPASM_MD5_DIGEST]);
```

<a id="httpasm_md5"></a>

### `httpasm_md5`

```c
/* The MD5 digest of n octets at once. */
void httpasm_md5(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_MD5_DIGEST]);
```

```c
#define HTTPASM_SHA224_DIGEST 28    /* octets of a SHA-224 digest */
```

<a id="httpasm_sha224_init"></a>

### `httpasm_sha224_init`

```c
/* SHA-224 (FIPS 180-4 6.3; M3 step 2: one of the PRFs RFC 8018 B.1.2 lets PBES2 carry, and the
 * hash of the rare sha224WithRSAEncryption and ecdsa-with-SHA224 signatures): SHA-256's
 * computation from its own H(0), the digest its first 28 octets. It runs in an
 * httpasm_sha256_ctx: start it with httpasm_sha224_init, feed it with httpasm_sha256_update, and
 * finish it with httpasm_sha224_final - footgun: httpasm_sha256_final on a SHA-224 hash gives 32
 * octets of neither digest, with nothing to tell. The final wipes the context. */
void httpasm_sha224_init(httpasm_sha256_ctx *h);
```

<a id="httpasm_sha224_final"></a>

### `httpasm_sha224_final`

```c
/* Writes the 28-octet SHA-224 digest of everything fed (exactly 28 octets: nothing past them),
 * then wipes h to zeros. */
void httpasm_sha224_final(httpasm_sha256_ctx *h, uint8_t digest[HTTPASM_SHA224_DIGEST]);
```

<a id="httpasm_sha224"></a>

### `httpasm_sha224`

```c
/* The SHA-224 digest of n octets at once. */
void httpasm_sha224(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA224_DIGEST]);
```

```c
#define HTTPASM_SHA512_DIGEST 64    /* octets of a SHA-512 digest */
#define HTTPASM_SHA384_DIGEST 48    /* octets of a SHA-384 digest */
#define HTTPASM_SHA512_BLOCK  128   /* octets of a SHA-512 (and SHA-384) block */
```

<a id="httpasm_sha512_ctx"></a>

### `httpasm_sha512_ctx`

```c
/* A running SHA-512 or SHA-384 hash (208 octets): the two differ only in their start (init) and
 * in how much of the state their final writes, so they share this context and the update. As
 * with SHA-256, a copy forks the hash. Feeding a SHA-384 context to httpasm_sha512_final (or the
 * reverse) gives neither digest: finish a hash with the final of the init that started it. */
typedef struct httpasm_sha512_ctx {
    uint64_t state[8];              /* H0-H7 */
    uint64_t length;                /* octets fed so far */
    uint8_t buffer[128];            /* the next block's first octets */
    uint32_t buffered;              /* how many of them */
    uint32_t reserved;
} httpasm_sha512_ctx;
```

<a id="httpasm_sha512_init"></a>
<a id="httpasm_sha384_init"></a>

### `httpasm_sha512_init`, `httpasm_sha384_init`

```c
/* Starts a SHA-512 hash, or a SHA-384 one (or starts it over). */
void httpasm_sha512_init(httpasm_sha512_ctx *h);
void httpasm_sha384_init(httpasm_sha512_ctx *h);
```

<a id="httpasm_sha512_update"></a>

### `httpasm_sha512_update`

```c
/* Feeds n octets to either (n may be 0). The whole message must stay below 2^61 octets: the
 * length is counted in octets, and FIPS 180-4's 2^128-bit bound is far past any TLS use. */
void httpasm_sha512_update(httpasm_sha512_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_sha512_final"></a>
<a id="httpasm_sha384_final"></a>

### `httpasm_sha512_final`, `httpasm_sha384_final`

```c
/* Write the digest of everything fed (64 octets for SHA-512, 48 for SHA-384), then wipe h to
 * zeros: call an init before feeding it again. */
void httpasm_sha512_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA512_DIGEST]);
void httpasm_sha384_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA384_DIGEST]);
```

<a id="httpasm_sha512"></a>
<a id="httpasm_sha384"></a>

### `httpasm_sha512`, `httpasm_sha384`

```c
/* The digests of n octets at once. */
void httpasm_sha512(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA512_DIGEST]);
void httpasm_sha384(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA384_DIGEST]);
```

```c
#define HTTPASM_SHA512_224_DIGEST 28    /* octets of a SHA-512/224 digest */
#define HTTPASM_SHA512_256_DIGEST 32    /* octets of a SHA-512/256 digest */
```

<a id="httpasm_sha512_224_init"></a>
<a id="httpasm_sha512_256_init"></a>

### `httpasm_sha512_224_init`, `httpasm_sha512_256_init`

```c
/* SHA-512/224 and SHA-512/256 (FIPS 180-4 6.7; M3 step 2: PRFs RFC 8018 B.1.2 lets PBES2 carry):
 * SHA-512's computation from the H(0)s 5.3.6's IV generation function makes, the digest its first
 * 28 or 32 octets - not SHA-512's digest cut short, which is another value. They run in an
 * httpasm_sha512_ctx as SHA-384 does: start with their init, feed with httpasm_sha512_update,
 * finish with their own final (footgun: another final gives a wrong digest of the wrong length,
 * with nothing to tell); the final wipes the context. */
void httpasm_sha512_224_init(httpasm_sha512_ctx *h);
void httpasm_sha512_256_init(httpasm_sha512_ctx *h);
```

<a id="httpasm_sha512_224_final"></a>
<a id="httpasm_sha512_256_final"></a>

### `httpasm_sha512_224_final`, `httpasm_sha512_256_final`

```c
/* Write the digest of everything fed - exactly 28 (SHA-512/224: three qwords and the high half
 * of the fourth) or 32 octets, nothing past them - then wipe h to zeros. */
void httpasm_sha512_224_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA512_224_DIGEST]);
void httpasm_sha512_256_final(httpasm_sha512_ctx *h, uint8_t digest[HTTPASM_SHA512_256_DIGEST]);
```

<a id="httpasm_sha512_224"></a>
<a id="httpasm_sha512_256"></a>

### `httpasm_sha512_224`, `httpasm_sha512_256`

```c
/* The SHA-512/224 or SHA-512/256 digest of n octets at once. */
void httpasm_sha512_224(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA512_224_DIGEST]);
void httpasm_sha512_256(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA512_256_DIGEST]);
```

```c
/* SHA-3 and SHAKE (FIPS 202): ML-KEM's hashes (SHA3-256, SHA3-512) and XOFs (SHAKE128,
 * SHAKE256), for TLS 1.3's post-quantum hybrids. Keccak-f[1600] with rorx and andn (v3) or
 * plain rotates (v1). */
#define HTTPASM_SHA3_224_DIGEST 28
#define HTTPASM_SHA3_256_DIGEST 32
#define HTTPASM_SHA3_384_DIGEST 48
#define HTTPASM_SHA3_512_DIGEST 64
```

<a id="httpasm_sha3_ctx"></a>

### `httpasm_sha3_ctx`

```c
/* A running SHA3-224/256/384/512 or SHAKE128/256 (216 octets): the sponge's state, into which
 * input octets are XORed at once (no buffer), and where it stands. A copy forks it. */
typedef struct httpasm_sha3_ctx {
    uint64_t state[25];             /* the Keccak lanes */
    uint32_t rate;                  /* octets a block */
    uint32_t position;              /* octets absorbed into, or squeezed from, the current block */
    uint8_t suffix;                 /* 0x06 for SHA-3, 0x1F for SHAKE */
    uint8_t squeezing;              /* 1 once the input is padded */
    uint8_t reserved[6];
} httpasm_sha3_ctx;
```

<a id="httpasm_sha3_224_init"></a>
<a id="httpasm_sha3_256_init"></a>
<a id="httpasm_sha3_384_init"></a>
<a id="httpasm_sha3_512_init"></a>
<a id="httpasm_shake128_init"></a>
<a id="httpasm_shake256_init"></a>

### `httpasm_sha3_224_init`, `httpasm_sha3_256_init`, `httpasm_sha3_384_init`, `httpasm_sha3_512_init`, `httpasm_shake128_init`, `httpasm_shake256_init`

```c
/* Starts (or starts over) a hash or an XOF of the kind named. */
void httpasm_sha3_224_init(httpasm_sha3_ctx *h);
void httpasm_sha3_256_init(httpasm_sha3_ctx *h);
void httpasm_sha3_384_init(httpasm_sha3_ctx *h);
void httpasm_sha3_512_init(httpasm_sha3_ctx *h);
void httpasm_shake128_init(httpasm_sha3_ctx *h);
void httpasm_shake256_init(httpasm_sha3_ctx *h);
```

<a id="httpasm_sha3_update"></a>

### `httpasm_sha3_update`

```c
/* Feeds n octets (n may be 0) to any of them, before its final or first squeeze. */
void httpasm_sha3_update(httpasm_sha3_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_sha3_final"></a>

### `httpasm_sha3_final`

```c
/* Writes the digest of everything fed - 28, 32, 48 or 64 octets, by the init that started h (a
 * SHAKE context gives its first 16 or 32 octets) - then wipes h to zeros. */
void httpasm_sha3_final(httpasm_sha3_ctx *h, uint8_t *digest);
```

<a id="httpasm_shake_squeeze"></a>

### `httpasm_shake_squeeze`

```c
/* Writes the next n octets of a SHAKE's output: the first call ends the input, later calls go
 * on with the same stream (pieces of any sizes give what one call would). h is not wiped, as
 * more may follow: zero it when done if the input was secret. */
void httpasm_shake_squeeze(httpasm_sha3_ctx *h, uint8_t *out, size_t n);
```

<a id="httpasm_sha3_224"></a>
<a id="httpasm_sha3_256"></a>
<a id="httpasm_sha3_384"></a>
<a id="httpasm_sha3_512"></a>
<a id="httpasm_shake128"></a>
<a id="httpasm_shake256"></a>

### `httpasm_sha3_224`, `httpasm_sha3_256`, `httpasm_sha3_384`, `httpasm_sha3_512`, `httpasm_shake128`, `httpasm_shake256`

```c
/* All at once: the SHA-3 digests, and out_n octets of SHAKE128 or SHAKE256 (out_n may be 0). */
void httpasm_sha3_224(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_224_DIGEST]);
void httpasm_sha3_256(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_256_DIGEST]);
void httpasm_sha3_384(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_384_DIGEST]);
void httpasm_sha3_512(const uint8_t *data, size_t n, uint8_t digest[HTTPASM_SHA3_512_DIGEST]);
void httpasm_shake128(const uint8_t *data, size_t n, uint8_t *out, size_t out_n);
void httpasm_shake256(const uint8_t *data, size_t n, uint8_t *out, size_t out_n);
```
