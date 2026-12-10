# RSA

RSA signatures (RFC 8017): verification of RSASSA-PKCS1-v1\_5 (certificates' sha256With- RSAEncryption and its kin) and RSASSA-PSS with MGF1 (TLS 1.3's rsa\_pss\_rsae\_\*, rsa\_pss\_pss\_\*), for moduli of 1024 to 8192 bits. Every input is public: these run in variable time. Products by mulx with adcx/adox, or by mul. Stack: verification needs up to about 13 KiB of the calling thread's stack (a key's setup, 12,944 octets measured by tests/native/stack; a verification 7,304), signing about 56 KiB (a private key's setup 56,592 octets, a signature 49,792: the table of powers and the CRT's values), each touched a page at a time on the way down, so a thread with too little faults on its guard page rather than writing past it; signing's frame is wiped before it returns.

**In this section:** [`httpasm_rsa_public_key`](#httpasm_rsa_public_key) · [`httpasm_rsa_public_key_init`](#httpasm_rsa_public_key_init) · [`httpasm_rsa_verify_pkcs1`](#httpasm_rsa_verify_pkcs1) · [`httpasm_rsa_verify_pss`](#httpasm_rsa_verify_pss) · [`httpasm_rsa_private_numbers`](#httpasm_rsa_private_numbers) · [`httpasm_rsa_private_key`](#httpasm_rsa_private_key) · [`httpasm_rsa_private_key_init`](#httpasm_rsa_private_key_init) · [`httpasm_rsa_sign_pkcs1`](#httpasm_rsa_sign_pkcs1) · [`httpasm_rsa_sign_pss`](#httpasm_rsa_sign_pss)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_HASH_SHA1   1           /* PKCS#1 v1.5 verification only (legacy certificates) */
#define HTTPASM_HASH_SHA224 2           /* PKCS#1 v1.5 verification only */
#define HTTPASM_HASH_SHA256 3
#define HTTPASM_HASH_SHA384 4
#define HTTPASM_HASH_SHA512 5
#define HTTPASM_HASH_SHA512_224 6       /* PKCS #12's MACs and KDF only (RFC 7292 B.2's table) */
#define HTTPASM_HASH_SHA512_256 7       /* (hash n is HTTPASM_PRF_HMAC_* n: the same order) */
```

```c
#define HTTPASM_RSA_MIN_BITS 1024
#define HTTPASM_RSA_MAX_BITS 8192
```

<a id="httpasm_rsa_public_key"></a>

### `httpasm_rsa_public_key`

```c
/* A public key ready for verification (2080 octets): the modulus, the Montgomery constants its
 * products need (computed once by the init: a long division, about one product's worth, 1.8 us
 * at 2048 bits), the exponent. Its octets are its whole state: copy it freely; nothing to free.
 * A certificate's key verifies one signature: the init is part of that verification's cost. */
typedef struct httpasm_rsa_public_key {
    uint64_t opaque[260];
} httpasm_rsa_public_key;
```

<a id="httpasm_rsa_public_key_init"></a>

### `httpasm_rsa_public_key_init`

```c
/* Prepares key from the modulus n and the public exponent e, both big-endian octet strings
 * (leading zero octets allowed, as DER's INTEGERs carry them). Returns 0; or -1 when n is even
 * or outside 1024..8192 bits, or e is even, below 3 or above 2^64 - 1 (key is then all zeros
 * and every verification under it fails). */
int httpasm_rsa_public_key_init(httpasm_rsa_public_key *key, const uint8_t *n, size_t n_length,
                                const uint8_t *e, size_t e_length);
```

<a id="httpasm_rsa_verify_pkcs1"></a>

### `httpasm_rsa_verify_pkcs1`

```c
/* RSASSA-PKCS1-v1_5 verification (RFC 8017 8.2.2) of a digest made by the hash named (one of
 * HTTPASM_HASH_*: the digest is that hash's length). Returns 0 when valid; -1 otherwise: an
 * unknown hash, a signature whose length is not the modulus' octets or whose value is not below
 * n, or any octet of the encoding other than expected (the DigestInfo is compared whole, so no
 * BER variant or trailing data passes: the forgeries of Bleichenbacher's 2006 kind fail). */
int httpasm_rsa_verify_pkcs1(const httpasm_rsa_public_key *key, int hash, const uint8_t *digest,
                             const uint8_t *signature, size_t signature_length);
```

<a id="httpasm_rsa_verify_pss"></a>

### `httpasm_rsa_verify_pss`

```c
/* RSASSA-PSS verification (RFC 8017 8.1.2, MGF1 with the same hash) of a digest of SHA-256,
 * SHA-384 or SHA-512 (HTTPASM_HASH_*), with the salt's length known (TLS 1.3: the digest's
 * length; a certificate's parameters otherwise). Returns 0 when valid; -1 otherwise: another
 * hash, a wrong length or value as for PKCS#1 v1.5, or an encoding that fails any of RFC 8017
 * 9.1.2's checks. */
int httpasm_rsa_verify_pss(const httpasm_rsa_public_key *key, int hash, const uint8_t *digest,
                           size_t salt_length, const uint8_t *signature, size_t signature_length);
```

<a id="httpasm_rsa_private_numbers"></a>

### `httpasm_rsa_private_numbers`

```c
/* An RSAPrivateKey's numbers (RFC 8017 A.1.2) for httpasm_rsa_private_key_init: big-endian octet
 * strings with their lengths (leading zero octets allowed). d itself is not needed. */
typedef struct httpasm_rsa_private_numbers {
    const uint8_t *n;    size_t n_length;
    const uint8_t *e;    size_t e_length;
    const uint8_t *p;    size_t p_length;
    const uint8_t *q;    size_t q_length;
    const uint8_t *dp;   size_t dp_length;      /* d mod (p - 1) */
    const uint8_t *dq;   size_t dq_length;      /* d mod (q - 1) */
    const uint8_t *qinv; size_t qinv_length;    /* q^-1 mod p */
} httpasm_rsa_private_numbers;
```

<a id="httpasm_rsa_private_key"></a>

### `httpasm_rsa_private_key`

```c
/* A private key ready to sign (6720 octets): its public key first (verify under
 * (const httpasm_rsa_public_key *)&key), then the primes, the CRT exponents and the Montgomery
 * constants. Its octets ARE the secret: copy it only where it may live, zero it when done. */
typedef struct httpasm_rsa_private_key {
    uint64_t opaque[840];
} httpasm_rsa_private_key;
```

<a id="httpasm_rsa_private_key_init"></a>

### `httpasm_rsa_private_key_init`

```c
/* Prepares key from an RSAPrivateKey's numbers. Returns 0; or -1 (key then all zeros) when the
 * public part is refused as httpasm_rsa_public_key_init refuses it, a prime is even, 1, or over
 * 4096 bits, p q is not n, dp is not below p, dq not below q, qinv not below p, or a test signature
 * made with the key does not verify under e (inconsistent numbers). The primes' sizes need not
 * match. Constant time in the secrets; about one signature's worth (the test signature is most
 * of it: 0.59 ms at 2048 bits), so prepare a key once and keep it. */
int httpasm_rsa_private_key_init(httpasm_rsa_private_key *key, const httpasm_rsa_private_numbers *numbers);
```

<a id="httpasm_rsa_sign_pkcs1"></a>

### `httpasm_rsa_sign_pkcs1`

```c
/* RSASSA-PKCS1-v1_5 signature (RFC 8017 8.2.1) of a digest of the hash named (HTTPASM_HASH_*),
 * signature_length octets: the modulus' length. CRT with constant-time exponentiation (fixed
 * windows over the primes' whole width, 5 bits up to 1024-bit primes and 6 above, every table
 * entry read), checked against faults
 * by verifying it under e before it is returned. It needs about 48 KiB of stack (the window
 * table of 64 entries at 4096 bits each, whatever the key's size), all of it zeroed before it
 * returns, as httpasm_rsa_private_key_init does: a thread that signs must have that room. Returns
 * 0; or -1 (signature zeroed when its length was right) for an unknown hash, a wrong length, a
 * refused key, or a result that failed the check. */
int httpasm_rsa_sign_pkcs1(const httpasm_rsa_private_key *key, int hash, const uint8_t *digest,
                           uint8_t *signature, size_t signature_length);
```

<a id="httpasm_rsa_sign_pss"></a>

### `httpasm_rsa_sign_pss`

```c
/* RSASSA-PSS signature (RFC 8017 8.1.1, MGF1 with the same hash) of a SHA-256, SHA-384 or
 * SHA-512 digest with the caller's salt (TLS 1.3: random octets of the digest's length, from
 * httpasm_random; salt may be NULL when salt_length is 0). The same as httpasm_rsa_sign_pkcs1
 * otherwise; also -1 when the salt does not fit (RFC 8017 9.1.1 step 3). */
int httpasm_rsa_sign_pss(const httpasm_rsa_private_key *key, int hash, const uint8_t *digest,
                         const uint8_t *salt, size_t salt_length, uint8_t *signature,
                         size_t signature_length);
```
