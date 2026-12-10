# AES

The block cipher: AES-128, AES-192 and AES-256 (FIPS 197), the base of AES-GCM and of QUIC's header protection; and (M3 step 2) its decryption and the CBC mode, for PBES2 - PKCS \#12's encryption. With AES-NI where the CPU has it; otherwise a constant-time bitsliced version that looks nothing up by key or data.

**In this section:** [`httpasm_aes_key`](#httpasm_aes_key) · [`httpasm_aes_init`](#httpasm_aes_init) · [`httpasm_aes_encrypt_block`](#httpasm_aes_encrypt_block) · [`httpasm_aes_decrypt_block`](#httpasm_aes_decrypt_block) · [`httpasm_aes_cbc_encrypt`](#httpasm_aes_cbc_encrypt) · [`httpasm_aes_cbc_decrypt`](#httpasm_aes_cbc_decrypt) · [`httpasm_pkcs7_unpad`](#httpasm_pkcs7_unpad)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_AES_BLOCK 16        /* octets of an AES block */
```

<a id="httpasm_aes_key"></a>

### `httpasm_aes_key`

```c
/* An expanded AES key (496 octets): both versions' round keys, so a key made at one CPU tier
 * works at any other. It holds the key's secret: wipe it when done (explicit_bzero). */
typedef struct httpasm_aes_key {
    uint8_t round_keys[240];        /* FIPS 197's schedule, 16 octets a round */
    uint8_t ct[240];                /* the constant-time version's, compressed */
    uint32_t rounds;                /* 10 (AES-128), 12 (AES-192) or 14 (AES-256) */
    uint32_t reserved[3];
} httpasm_aes_key;
```

<a id="httpasm_aes_init"></a>

### `httpasm_aes_init`

```c
/* Expands a 16-octet (AES-128), 24-octet (AES-192: M3 step 2, PBES2's aes192-CBC-Pad) or
 * 32-octet (AES-256) key. Returns 0, or -1 for any other length (k is then untouched). Every
 * octet of k is written - the round-key slots a shorter key does not use are zeroed - so a k that
 * held another key keeps nothing of it, and the same key makes the same 496 octets at every CPU
 * tier. A key serves both directions. */
int httpasm_aes_init(httpasm_aes_key *k, const uint8_t *key, size_t length);
```

<a id="httpasm_aes_encrypt_block"></a>

### `httpasm_aes_encrypt_block`

```c
/* Encrypts one block (in and out may be the same octets). */
void httpasm_aes_encrypt_block(const httpasm_aes_key *k, const uint8_t in[HTTPASM_AES_BLOCK],
                               uint8_t out[HTTPASM_AES_BLOCK]);
```

<a id="httpasm_aes_decrypt_block"></a>

### `httpasm_aes_decrypt_block`

```c
/* Decrypts one block (M3 step 2; in and out may be the same octets): FIPS 197 5.3's inverse
 * cipher - AES-NI's equivalent inverse cipher, its keys made from k's as they are needed, or the
 * bitsliced version's inverse S-box. */
void httpasm_aes_decrypt_block(const httpasm_aes_key *k, const uint8_t in[HTTPASM_AES_BLOCK],
                               uint8_t out[HTTPASM_AES_BLOCK]);
```

<a id="httpasm_aes_cbc_encrypt"></a>
<a id="httpasm_aes_cbc_decrypt"></a>

### `httpasm_aes_cbc_encrypt`, `httpasm_aes_cbc_decrypt`

```c
/* CBC (NIST SP 800-38A 6.2; M3 step 2), raw: whole blocks, no padding added or removed. Encrypt:
 * C_i = E(P_i ^ C_(i-1)), the IV before C_1; decrypt: P_i = D(C_i) ^ C_(i-1). length must be a
 * multiple of 16 (0: nothing written). out may be in itself (in place), no other overlap.
 * Return 0, or -1 for a partial block, with nothing written. Padding: add PKCS #7's before
 * encrypting; after decrypting, check it with httpasm_pkcs7_unpad - and treat a refusal like any
 * other decryption failure, without saying which (padding oracles). Footgun: CBC has no
 * integrity of its own; PBES2's content is protected by the PFX's MAC, which must be checked
 * first (RFC 7292 4). Decryption takes eight blocks side by side; encryption is a chain, one
 * block after another. */
int httpasm_aes_cbc_encrypt(const httpasm_aes_key *k, const uint8_t iv[HTTPASM_AES_BLOCK],
                            const uint8_t *in, size_t length, uint8_t *out);
int httpasm_aes_cbc_decrypt(const httpasm_aes_key *k, const uint8_t iv[HTTPASM_AES_BLOCK],
                            const uint8_t *in, size_t length, uint8_t *out);
```

<a id="httpasm_pkcs7_unpad"></a>

### `httpasm_pkcs7_unpad`

```c
/* The length of decrypted data[0..length) without its PKCS #7 padding (RFC 5652 6.3; RFC 8018
 * 6.1.1 and B.2.5's CBC-Pad): its last octet n is 1 to block and its last n octets are all n.
 * Returns that length (0 when everything was padding), or -1 when the padding is not that, when
 * length is 0 or no multiple of block, or when block is not 8 (DES, RC2) or 16 (AES). Constant
 * time in data's octets (the last block's octets are all read and compared under masks; no
 * branch shows how a forged padding differs). M3 step 2. */
int64_t httpasm_pkcs7_unpad(const uint8_t *data, size_t length, size_t block);
```
