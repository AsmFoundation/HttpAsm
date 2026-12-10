# MACs and key derivation

MACs and key derivation: HMAC (FIPS 198-1, RFC 2104) and HKDF (RFC 5869) over SHA-256 and SHA-384, TLS 1.3's two hashes, over SHA-512 (RFC 6979's nonces at P-521), and over SHA-1 (M3: PKCS \#12 and PBKDF2); HMAC alone over SHA-224, SHA-512/224 and SHA-512/256 (M3: PBKDF2's other PRFs). Every buffer that held key octets is wiped before a function returns, and finals wipe their context.

**In this section:** [`httpasm_hmac_sha256_ctx`](#httpasm_hmac_sha256_ctx) · [`httpasm_hmac_sha256_init`](#httpasm_hmac_sha256_init) · [`httpasm_hmac_sha256_update`](#httpasm_hmac_sha256_update) · [`httpasm_hmac_sha256_final`](#httpasm_hmac_sha256_final) · [`httpasm_hmac_sha256`](#httpasm_hmac_sha256) · [`httpasm_hkdf_sha256_extract`](#httpasm_hkdf_sha256_extract) · [`httpasm_hkdf_sha256_expand`](#httpasm_hkdf_sha256_expand) · [`httpasm_hmac_sha384_ctx`](#httpasm_hmac_sha384_ctx) · [`httpasm_hmac_sha384_init`](#httpasm_hmac_sha384_init) · [`httpasm_hmac_sha384_update`](#httpasm_hmac_sha384_update) · [`httpasm_hmac_sha384_final`](#httpasm_hmac_sha384_final) · [`httpasm_hmac_sha384`](#httpasm_hmac_sha384) · [`httpasm_hkdf_sha384_extract`](#httpasm_hkdf_sha384_extract) · [`httpasm_hkdf_sha384_expand`](#httpasm_hkdf_sha384_expand) · [`httpasm_hmac_sha512_ctx`](#httpasm_hmac_sha512_ctx) · [`httpasm_hmac_sha512_init`](#httpasm_hmac_sha512_init) · [`httpasm_hmac_sha512_update`](#httpasm_hmac_sha512_update) · [`httpasm_hmac_sha512_final`](#httpasm_hmac_sha512_final) · [`httpasm_hmac_sha512`](#httpasm_hmac_sha512) · [`httpasm_hkdf_sha512_extract`](#httpasm_hkdf_sha512_extract) · [`httpasm_hkdf_sha512_expand`](#httpasm_hkdf_sha512_expand) · [`httpasm_hmac_sha1_ctx`](#httpasm_hmac_sha1_ctx) · [`httpasm_hmac_sha1_init`](#httpasm_hmac_sha1_init) · [`httpasm_hmac_sha1_update`](#httpasm_hmac_sha1_update) · [`httpasm_hmac_sha1_final`](#httpasm_hmac_sha1_final) · [`httpasm_hmac_sha1`](#httpasm_hmac_sha1) · [`httpasm_hkdf_sha1_extract`](#httpasm_hkdf_sha1_extract) · [`httpasm_hkdf_sha1_expand`](#httpasm_hkdf_sha1_expand) · [`httpasm_hmac_sha224_ctx`](#httpasm_hmac_sha224_ctx) · [`httpasm_hmac_sha512_224_ctx`](#httpasm_hmac_sha512_224_ctx) · [`httpasm_hmac_sha512_256_ctx`](#httpasm_hmac_sha512_256_ctx) · [`httpasm_hmac_sha224_init`](#httpasm_hmac_sha224_init) · [`httpasm_hmac_sha512_224_init`](#httpasm_hmac_sha512_224_init) · [`httpasm_hmac_sha512_256_init`](#httpasm_hmac_sha512_256_init) · [`httpasm_hmac_sha224_update`](#httpasm_hmac_sha224_update) · [`httpasm_hmac_sha512_224_update`](#httpasm_hmac_sha512_224_update) · [`httpasm_hmac_sha512_256_update`](#httpasm_hmac_sha512_256_update) · [`httpasm_hmac_sha224_final`](#httpasm_hmac_sha224_final) · [`httpasm_hmac_sha512_224_final`](#httpasm_hmac_sha512_224_final) · [`httpasm_hmac_sha512_256_final`](#httpasm_hmac_sha512_256_final) · [`httpasm_hmac_sha224`](#httpasm_hmac_sha224) · [`httpasm_hmac_sha512_224`](#httpasm_hmac_sha512_224) · [`httpasm_hmac_sha512_256`](#httpasm_hmac_sha512_256) · [`httpasm_pbkdf2`](#httpasm_pbkdf2) · [`httpasm_tls12_prf_sha256`](#httpasm_tls12_prf_sha256) · [`httpasm_tls12_prf_sha384`](#httpasm_tls12_prf_sha384) · [`httpasm_rc2_cbc_decrypt`](#httpasm_rc2_cbc_decrypt) · [`httpasm_des_ede3_cbc_decrypt`](#httpasm_des_ede3_cbc_decrypt)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_hmac_sha256_ctx"></a>

### `httpasm_hmac_sha256_ctx`

```c
/* A running HMAC-SHA256 (224 octets): the inner and outer hashes, each past its key block. The
 * key is not kept. A copy of a freshly started context MACs another message under the same key
 * without hashing the key again. */
typedef struct httpasm_hmac_sha256_ctx {
    httpasm_sha256_ctx inner;
    httpasm_sha256_ctx outer;
} httpasm_hmac_sha256_ctx;
```

<a id="httpasm_hmac_sha256_init"></a>

### `httpasm_hmac_sha256_init`

```c
/* Starts an HMAC under key[0..n) (any length: a key longer than 64 octets is hashed first). */
void httpasm_hmac_sha256_init(httpasm_hmac_sha256_ctx *h, const uint8_t *key, size_t n);
```

<a id="httpasm_hmac_sha256_update"></a>

### `httpasm_hmac_sha256_update`

```c
/* Feeds n octets of the message. */
void httpasm_hmac_sha256_update(httpasm_hmac_sha256_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_hmac_sha256_final"></a>

### `httpasm_hmac_sha256_final`

```c
/* Writes the 32-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha256_final(httpasm_hmac_sha256_ctx *h, uint8_t mac[HTTPASM_SHA256_DIGEST]);
```

<a id="httpasm_hmac_sha256"></a>

### `httpasm_hmac_sha256`

```c
/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha256(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA256_DIGEST]);
```

<a id="httpasm_hkdf_sha256_extract"></a>

### `httpasm_hkdf_sha256_extract`

```c
/* HKDF-Extract: prk = HMAC-SHA256(salt, ikm). An empty salt is 32 zeros (RFC 5869 2.2). */
void httpasm_hkdf_sha256_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                                 size_t ikm_length, uint8_t prk[HTTPASM_SHA256_DIGEST]);
```

<a id="httpasm_hkdf_sha256_expand"></a>

### `httpasm_hkdf_sha256_expand`

```c
/* HKDF-Expand: okm[0..length) from the pseudorandom key and info (RFC 5869 2.3). Returns 0, or
 * -1 when length exceeds 255 * 32 = 8160 octets (nothing is written then). */
int httpasm_hkdf_sha256_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                               size_t info_length, uint8_t *okm, size_t length);
```

<a id="httpasm_hmac_sha384_ctx"></a>

### `httpasm_hmac_sha384_ctx`

```c
/* A running HMAC-SHA384 (416 octets): as httpasm_hmac_sha256_ctx, over SHA-384's hashes (the
 * key schedule of TLS_AES_256_GCM_SHA384). */
typedef struct httpasm_hmac_sha384_ctx {
    httpasm_sha512_ctx inner;
    httpasm_sha512_ctx outer;
} httpasm_hmac_sha384_ctx;
```

<a id="httpasm_hmac_sha384_init"></a>

### `httpasm_hmac_sha384_init`

```c
/* Starts an HMAC-SHA384 under key[0..n) (any length: a key longer than 128 octets is hashed
 * first). */
void httpasm_hmac_sha384_init(httpasm_hmac_sha384_ctx *h, const uint8_t *key, size_t n);
```

<a id="httpasm_hmac_sha384_update"></a>

### `httpasm_hmac_sha384_update`

```c
/* Feeds n octets of the message. */
void httpasm_hmac_sha384_update(httpasm_hmac_sha384_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_hmac_sha384_final"></a>

### `httpasm_hmac_sha384_final`

```c
/* Writes the 48-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha384_final(httpasm_hmac_sha384_ctx *h, uint8_t mac[HTTPASM_SHA384_DIGEST]);
```

<a id="httpasm_hmac_sha384"></a>

### `httpasm_hmac_sha384`

```c
/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha384(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA384_DIGEST]);
```

<a id="httpasm_hkdf_sha384_extract"></a>

### `httpasm_hkdf_sha384_extract`

```c
/* HKDF-Extract: prk = HMAC-SHA384(salt, ikm). An empty salt is 48 zeros (RFC 5869 2.2). */
void httpasm_hkdf_sha384_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                                 size_t ikm_length, uint8_t prk[HTTPASM_SHA384_DIGEST]);
```

<a id="httpasm_hkdf_sha384_expand"></a>

### `httpasm_hkdf_sha384_expand`

```c
/* HKDF-Expand over SHA-384 (RFC 5869 2.3). Returns 0, or -1 when length exceeds
 * 255 * 48 = 12240 octets (nothing is written then). */
int httpasm_hkdf_sha384_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                               size_t info_length, uint8_t *okm, size_t length);
```

<a id="httpasm_hmac_sha512_ctx"></a>

### `httpasm_hmac_sha512_ctx`

```c
/* A running HMAC-SHA512 (416 octets): httpasm_hmac_sha384_ctx's layout over SHA-512's hashes. No
 * TLS 1.3 cipher suite uses it; RFC 6979's deterministic nonces at P-521 do (httpasm_p521_sign's
 * HMAC_DRBG), and so may a protocol of the caller's. A context is finished by the final of the
 * HMAC that started it. */
typedef struct httpasm_hmac_sha512_ctx {
    httpasm_sha512_ctx inner;
    httpasm_sha512_ctx outer;
} httpasm_hmac_sha512_ctx;
```

<a id="httpasm_hmac_sha512_init"></a>

### `httpasm_hmac_sha512_init`

```c
/* Starts an HMAC-SHA512 under key[0..n) (any length: a key longer than 128 octets is hashed
 * first). */
void httpasm_hmac_sha512_init(httpasm_hmac_sha512_ctx *h, const uint8_t *key, size_t n);
```

<a id="httpasm_hmac_sha512_update"></a>

### `httpasm_hmac_sha512_update`

```c
/* Feeds n octets of the message. */
void httpasm_hmac_sha512_update(httpasm_hmac_sha512_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_hmac_sha512_final"></a>

### `httpasm_hmac_sha512_final`

```c
/* Writes the 64-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha512_final(httpasm_hmac_sha512_ctx *h, uint8_t mac[HTTPASM_SHA512_DIGEST]);
```

<a id="httpasm_hmac_sha512"></a>

### `httpasm_hmac_sha512`

```c
/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha512(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA512_DIGEST]);
```

<a id="httpasm_hkdf_sha512_extract"></a>

### `httpasm_hkdf_sha512_extract`

```c
/* HKDF-Extract: prk = HMAC-SHA512(salt, ikm). An empty salt is 64 zeros (RFC 5869 2.2). */
void httpasm_hkdf_sha512_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                                 size_t ikm_length, uint8_t prk[HTTPASM_SHA512_DIGEST]);
```

<a id="httpasm_hkdf_sha512_expand"></a>

### `httpasm_hkdf_sha512_expand`

```c
/* HKDF-Expand over SHA-512 (RFC 5869 2.3). Returns 0, or -1 when length exceeds
 * 255 * 64 = 16320 octets (nothing is written then). */
int httpasm_hkdf_sha512_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                               size_t info_length, uint8_t *okm, size_t length);
```

<a id="httpasm_hmac_sha1_ctx"></a>

### `httpasm_hmac_sha1_ctx`

```c
/* A running HMAC-SHA-1 (224 octets): httpasm_hmac_sha256_ctx's shape over two httpasm_sha1_ctx.
 * For the protocols that fix it: PKCS #12's MAC (RFC 7292 App. B) and PBKDF2's default PRF
 * (RFC 8018) - HMAC's security rests on the hash's pseudorandomness, not its collision
 * resistance, so SHA-1's collisions do not break it; still, use HMAC-SHA256 for anything new.
 * A copy of a freshly started context MACs another message under the same key, as
 * httpasm_hmac_sha256_ctx's does. */
typedef struct httpasm_hmac_sha1_ctx {
    httpasm_sha1_ctx inner;
    httpasm_sha1_ctx outer;
} httpasm_hmac_sha1_ctx;
```

<a id="httpasm_hmac_sha1_init"></a>

### `httpasm_hmac_sha1_init`

```c
/* Starts an HMAC-SHA-1 under key[0..n) (any length: a key longer than 64 octets is hashed
 * first). */
void httpasm_hmac_sha1_init(httpasm_hmac_sha1_ctx *h, const uint8_t *key, size_t n);
```

<a id="httpasm_hmac_sha1_update"></a>

### `httpasm_hmac_sha1_update`

```c
/* Feeds n octets of the message. */
void httpasm_hmac_sha1_update(httpasm_hmac_sha1_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_hmac_sha1_final"></a>

### `httpasm_hmac_sha1_final`

```c
/* Writes the 20-octet MAC and wipes h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha1_final(httpasm_hmac_sha1_ctx *h, uint8_t mac[HTTPASM_SHA1_DIGEST]);
```

<a id="httpasm_hmac_sha1"></a>

### `httpasm_hmac_sha1`

```c
/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha1(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                       uint8_t mac[HTTPASM_SHA1_DIGEST]);
```

<a id="httpasm_hkdf_sha1_extract"></a>

### `httpasm_hkdf_sha1_extract`

```c
/* HKDF-Extract over SHA-1: prk = HMAC-SHA-1(salt, ikm); an empty salt is 20 zeros (RFC 5869
 * 2.2). It comes with HMAC-SHA-1's shared source (RFC 5869's test cases 4 to 7 are SHA-1's);
 * no protocol of the library's derives keys with it. */
void httpasm_hkdf_sha1_extract(const uint8_t *salt, size_t salt_length, const uint8_t *ikm,
                               size_t ikm_length, uint8_t prk[HTTPASM_SHA1_DIGEST]);
```

<a id="httpasm_hkdf_sha1_expand"></a>

### `httpasm_hkdf_sha1_expand`

```c
/* HKDF-Expand over SHA-1 (RFC 5869 2.3). Returns 0, or -1 when length exceeds
 * 255 * 20 = 5100 octets (nothing is written then). */
int httpasm_hkdf_sha1_expand(const uint8_t *prk, size_t prk_length, const uint8_t *info,
                             size_t info_length, uint8_t *okm, size_t length);
```

<a id="httpasm_hmac_sha224_ctx"></a>
<a id="httpasm_hmac_sha512_224_ctx"></a>
<a id="httpasm_hmac_sha512_256_ctx"></a>

### `httpasm_hmac_sha224_ctx`, `httpasm_hmac_sha512_224_ctx`, `httpasm_hmac_sha512_256_ctx`

```c
/* HMAC over SHA-224, SHA-512/224 and SHA-512/256 (M3 step 2): the remaining PRFs RFC 8018 B.1.2
 * lets PBES2 carry (hmacWithSHA224, hmacWithSHA512-224, hmacWithSHA512-256), so the library's
 * PBKDF2 takes every one. Their contexts are the same structures as HMAC-SHA256's and
 * HMAC-SHA512's (the same hashes underneath, other starts): the typedefs name the pairing, and a
 * context must be finished by the final of the HMAC that started it. No HKDF comes with them: no
 * protocol of the library's derives keys so. */
typedef httpasm_hmac_sha256_ctx httpasm_hmac_sha224_ctx;
typedef httpasm_hmac_sha512_ctx httpasm_hmac_sha512_224_ctx;
typedef httpasm_hmac_sha512_ctx httpasm_hmac_sha512_256_ctx;
```

<a id="httpasm_hmac_sha224_init"></a>
<a id="httpasm_hmac_sha512_224_init"></a>
<a id="httpasm_hmac_sha512_256_init"></a>

### `httpasm_hmac_sha224_init`, `httpasm_hmac_sha512_224_init`, `httpasm_hmac_sha512_256_init`

```c
/* Start an HMAC under key[0..n) (any length: a key longer than the block - 64 octets for SHA-224,
 * 128 for the SHA-512/t - is hashed first). */
void httpasm_hmac_sha224_init(httpasm_hmac_sha224_ctx *h, const uint8_t *key, size_t n);
void httpasm_hmac_sha512_224_init(httpasm_hmac_sha512_224_ctx *h, const uint8_t *key, size_t n);
void httpasm_hmac_sha512_256_init(httpasm_hmac_sha512_256_ctx *h, const uint8_t *key, size_t n);
```

<a id="httpasm_hmac_sha224_update"></a>
<a id="httpasm_hmac_sha512_224_update"></a>
<a id="httpasm_hmac_sha512_256_update"></a>

### `httpasm_hmac_sha224_update`, `httpasm_hmac_sha512_224_update`, `httpasm_hmac_sha512_256_update`

```c
/* Feed n octets of the message. */
void httpasm_hmac_sha224_update(httpasm_hmac_sha224_ctx *h, const uint8_t *data, size_t n);
void httpasm_hmac_sha512_224_update(httpasm_hmac_sha512_224_ctx *h, const uint8_t *data, size_t n);
void httpasm_hmac_sha512_256_update(httpasm_hmac_sha512_256_ctx *h, const uint8_t *data, size_t n);
```

<a id="httpasm_hmac_sha224_final"></a>
<a id="httpasm_hmac_sha512_224_final"></a>
<a id="httpasm_hmac_sha512_256_final"></a>

### `httpasm_hmac_sha224_final`, `httpasm_hmac_sha512_224_final`, `httpasm_hmac_sha512_256_final`

```c
/* Write the MAC (28, 28 and 32 octets) and wipe h. Compare MACs with a constant-time comparison. */
void httpasm_hmac_sha224_final(httpasm_hmac_sha224_ctx *h, uint8_t mac[HTTPASM_SHA224_DIGEST]);
void httpasm_hmac_sha512_224_final(httpasm_hmac_sha512_224_ctx *h, uint8_t mac[HTTPASM_SHA512_224_DIGEST]);
void httpasm_hmac_sha512_256_final(httpasm_hmac_sha512_256_ctx *h, uint8_t mac[HTTPASM_SHA512_256_DIGEST]);
```

<a id="httpasm_hmac_sha224"></a>
<a id="httpasm_hmac_sha512_224"></a>
<a id="httpasm_hmac_sha512_256"></a>

### `httpasm_hmac_sha224`, `httpasm_hmac_sha512_224`, `httpasm_hmac_sha512_256`

```c
/* The MAC of data[0..n) under the key, at once. */
void httpasm_hmac_sha224(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                         uint8_t mac[HTTPASM_SHA224_DIGEST]);
void httpasm_hmac_sha512_224(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                             uint8_t mac[HTTPASM_SHA512_224_DIGEST]);
void httpasm_hmac_sha512_256(const uint8_t *key, size_t key_length, const uint8_t *data, size_t n,
                             uint8_t mac[HTTPASM_SHA512_256_DIGEST]);
```

```c
/* PBKDF2's pseudorandom functions (RFC 8018 B.1): HMAC over each hash, as PBES2's
 * AlgorithmIdentifiers name them (hmacWithSHA1 ... hmacWithSHA512-256). */
#define HTTPASM_PRF_HMAC_SHA1        1
#define HTTPASM_PRF_HMAC_SHA224      2
#define HTTPASM_PRF_HMAC_SHA256      3
#define HTTPASM_PRF_HMAC_SHA384      4
#define HTTPASM_PRF_HMAC_SHA512      5
#define HTTPASM_PRF_HMAC_SHA512_224  6
#define HTTPASM_PRF_HMAC_SHA512_256  7
```

<a id="httpasm_pbkdf2"></a>

### `httpasm_pbkdf2`

```c
/* PBKDF2 (RFC 8018 5.2; M3 step 2: PBES2's key derivation, PKCS #12's PBMAC1): out[0..length)
 * derived from the password and salt by `iterations` rounds of the PRF (HTTPASM_PRF_HMAC_*). The
 * password keys the HMAC once; each iteration is then the PRF's two compressions on blocks built
 * in place. The output's blocks are derived one after another (they do not depend on each other,
 * so two could run side by side to hide the compressions' latency; not done: the PRFs' single
 * block covers the key of every modern PBES2 file). Constant time in the password and salt
 * octets (their lengths and the iteration count are public). Returns 0, or -1 for an unknown
 * PRF, 0 iterations, or a length of 0 or past RFC 8018's (2^32 - 1) * hLen (the block index is
 * four octets) - nothing written then. Slow on purpose: the caller's iteration count is the cost
 * an attacker pays per guess (RFC 8018 4.2 asks for 1,000 at least, and current
 * password-storage guidance for far more). */
int httpasm_pbkdf2(int prf, const uint8_t *password, size_t password_length, const uint8_t *salt,
                   size_t salt_length, uint64_t iterations, uint8_t *out, size_t length);
```

<a id="httpasm_tls12_prf_sha256"></a>
<a id="httpasm_tls12_prf_sha384"></a>

### `httpasm_tls12_prf_sha256`, `httpasm_tls12_prf_sha384`

```c
/* TLS 1.2's PRF (RFC 5246 5; M3 step 2, for the TLS 1.2 engine of M3 step 9): out[0..length) =
 * the first `length` octets of P_hash(secret, label || seed), P_hash over HMAC-SHA256 - the PRF
 * of every TLS 1.2 suite but the *_SHA384 ones - or HMAC-SHA384 (RFC 5289's). The RFC's PRF
 * takes label and seed joined; here they come apart, and each HMAC reads the label, then the
 * seed - so a caller passes "master secret" (or RFC 7627's "extended master secret", or "key
 * expansion", "client finished", "server finished") and the randoms or the session hash as they
 * are, nothing copied together. Any lengths: secret may be empty or longer than a block (HMAC
 * hashes it first), label and seed empty; length 0 writes nothing. out must not overlap label or
 * seed (each block reads them again); it may overlap secret, which is keyed before anything is
 * written. Constant time in the secret, label and seed octets (their lengths and the output
 * length are public). Every working state is wiped before the function returns. */
void httpasm_tls12_prf_sha256(const uint8_t *secret, size_t secret_length, const uint8_t *label,
                              size_t label_length, const uint8_t *seed, size_t seed_length,
                              uint8_t *out, size_t length);
void httpasm_tls12_prf_sha384(const uint8_t *secret, size_t secret_length, const uint8_t *label,
                              size_t label_length, const uint8_t *seed, size_t seed_length,
                              uint8_t *out, size_t length);
```

<a id="httpasm_rc2_cbc_decrypt"></a>

### `httpasm_rc2_cbc_decrypt`

```c
/* RC2 decryption in CBC mode (RFC 2268; M3 step 2, for older PKCS #12 files): P_i = D(C_i) ^
 * C_(i-1), C_0's predecessor the IV. The key is key[0..key_length), 1 to 128 octets (RFC 2268's
 * T), with effective_bits of it in force (T1, 1 to 1,024: the expansion masks the rest away) -
 * PKCS #12's pbeWithSHAAnd40BitRC2-CBC is 5 octets and 40 bits, its 128-bit cipher 16 and 128;
 * RFC 8018 B.2.3's RC2-CBC-Pad names its bits by an RC2ParameterVersion (160: 40, 120: 64, 58:
 * 128, 256 and up: the number itself), which the caller maps. Raw: any padding stays in the
 * output (httpasm_pkcs7_unpad checks it, block 8). length a multiple of 8: 0 writes nothing.
 * out may be in itself, no other overlap. Constant time in the key and ciphertext octets
 * (their lengths and the effective bits are public): the key expansion reads the whole PITABLE
 * for every lookup, and the decryption's key words chosen by the data (r-mash) are found among
 * all 64. Decryption only - RC2 is broken as a cipher (a 40-bit key falls to exhaustive search),
 * kept to open old files. Returns 0, or -1 for a key length, effective bits or length out of
 * range (nothing written). */
int httpasm_rc2_cbc_decrypt(const uint8_t *key, size_t key_length, size_t effective_bits,
                            const uint8_t iv[8], const uint8_t *in, size_t length, uint8_t *out);
```

<a id="httpasm_des_ede3_cbc_decrypt"></a>

### `httpasm_des_ede3_cbc_decrypt`

```c
/* 3DES decryption in CBC mode (TDEA, NIST SP 800-67 - FIPS 46-3's DES three times; M3 step 2,
 * for older PKCS #12 files): P_i = D_K1(E_K2(D_K3(C_i))) ^ C_(i-1), C_0's predecessor the IV,
 * key = K1 || K2 || K3, 8 octets each (their parity bits ignored, as DES ignores them). Two-key
 * 3DES - PKCS #12's pbeWithSHAAnd2-KeyTripleDES-CBC - is K1 || K2 || K1, and single DES (RFC
 * 8018 B.2.1's DES-CBC-Pad) K || K || K. Raw: any padding stays in the output
 * (httpasm_pkcs7_unpad checks it, block 8). length a multiple of 8: 0 writes nothing. out may be
 * in itself, no other overlap. Bitsliced - 128 blocks a pass, the S-boxes as gates, the key
 * schedule a choice of bits - so constant time in the key and ciphertext octets (their lengths
 * are public); a pass of fewer blocks costs a whole pass. Decryption only - DES's 56-bit keys
 * fall to exhaustive search, and NIST disallowed 3DES for encryption after 2023 - kept to open
 * old files. Returns 0, or -1 for a partial block (nothing written). Takes about 40 KiB of
 * stack (the three keys' round planes), touched a page at a time. */
int httpasm_des_ede3_cbc_decrypt(const uint8_t key[24], const uint8_t iv[8], const uint8_t *in,
                                 size_t length, uint8_t *out);
```
