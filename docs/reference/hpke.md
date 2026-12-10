# HPKE

HPKE: Hybrid Public Key Encryption (RFC 9180; M2 step 4f4). A sender encrypts to a recipient's public key: one setup gives the encapsulated key (enc) to send and a context whose AEAD seals messages under nonces of a running sequence and which exports secrets; the recipient sets up the same context from enc and its private key. ECH (RFC 9849) is its TLS user. Every suite of RFC 9180 7 but none: the five DHKEMs (P-256, P-384, P-521, X25519, X448, each on its own HKDF), HKDF-SHA256/384/512, AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 and export-only; all four modes (base, psk, auth, auth\_psk) with every KEM. The labeled HKDF steps are streamed: info, the PSK, its id and an exporter's context have no length limit but HMAC's own. Secrets (private keys, DH outputs, the schedule) go through the library's constant-time curves and HMACs, and every copy the functions make on their stack is wiped before they return. Stack: 10,432 octets at most (tests/native/stack: a P-521 sender's setup in auth\_psk mode; an X448 sender's 8,648; Seal and Open 4.6 KiB at v1), touched a page at a time.

**In this section:** [`httpasm_hpke_params`](#httpasm_hpke_params) · [`httpasm_hpke_context`](#httpasm_hpke_context) · [`httpasm_hpke_setup_sender`](#httpasm_hpke_setup_sender) · [`httpasm_hpke_setup_receiver`](#httpasm_hpke_setup_receiver) · [`httpasm_hpke_seal`](#httpasm_hpke_seal) · [`httpasm_hpke_open`](#httpasm_hpke_open) · [`httpasm_hpke_export`](#httpasm_hpke_export) · [`httpasm_hpke_derive_key_pair`](#httpasm_hpke_derive_key_pair) · [`httpasm_hpke_public_key`](#httpasm_hpke_public_key) · [`httpasm_hpke_wipe`](#httpasm_hpke_wipe)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_HPKE_KEM_P256_SHA256        0x0010u /* DHKEM(P-256, HKDF-SHA256): Npk 65, Nsk 32 */
#define HTTPASM_HPKE_KEM_P384_SHA384        0x0011u /* DHKEM(P-384, HKDF-SHA384): Npk 97, Nsk 48 */
#define HTTPASM_HPKE_KEM_P521_SHA512        0x0012u /* DHKEM(P-521, HKDF-SHA512): Npk 133, Nsk 66 */
#define HTTPASM_HPKE_KEM_X25519_SHA256      0x0020u /* DHKEM(X25519, HKDF-SHA256): Npk 32, Nsk 32 */
#define HTTPASM_HPKE_KEM_X448_SHA512        0x0021u /* DHKEM(X448, HKDF-SHA512): Npk 56, Nsk 56 */
#define HTTPASM_HPKE_KDF_SHA256             0x0001u /* HKDF-SHA256 */
#define HTTPASM_HPKE_KDF_SHA384             0x0002u /* HKDF-SHA384 */
#define HTTPASM_HPKE_KDF_SHA512             0x0003u /* HKDF-SHA512 */
#define HTTPASM_HPKE_AEAD_AES128_GCM        0x0001u
#define HTTPASM_HPKE_AEAD_AES256_GCM        0x0002u
#define HTTPASM_HPKE_AEAD_CHACHA20_POLY1305 0x0003u
#define HTTPASM_HPKE_AEAD_EXPORT_ONLY       0xFFFFu /* no AEAD: the context only exports */
#define HTTPASM_HPKE_MODE_BASE              0
#define HTTPASM_HPKE_MODE_PSK               1       /* a PSK authenticates the sender */
#define HTTPASM_HPKE_MODE_AUTH              2       /* the sender's key does */
#define HTTPASM_HPKE_MODE_AUTH_PSK          3       /* both */
#define HTTPASM_HPKE_SENDER                 1       /* httpasm_hpke_context.role */
#define HTTPASM_HPKE_RECEIVER               2
#define HTTPASM_HPKE_PSK_MIN                32      /* a PSK's octets at least (RFC 9180 5.1.2) */
#define HTTPASM_HPKE_ENC_MAX                133     /* the largest enc: DHKEM(P-521)'s */
#define HTTPASM_HPKE_NONCE                  12      /* every AEAD's nonce */
#define HTTPASM_HPKE_TAG                    16      /* every AEAD's tag: what Seal adds */
```

<a id="httpasm_hpke_params"></a>

### `httpasm_hpke_params`

```c
/* A setup's inputs (136 octets). Every length goes with its pointer (NULL with 0 is "none", the
 * RFC's ""); keys are SerializePublicKey's and SerializePrivateKey's octets (a NIST curve's
 * 04 || x || y and its big-endian scalar; X25519's and X448's raw octets). The sender reads peer
 * (pkR), key (skS, the auth modes), and ikm (its ephemeral key's material, Nsk octets at least)
 * or, when ikm is NULL, Nsk octets drawn from random; the recipient reads key (skR) and peer
 * (pkS, the auth modes). A field the role or mode does not read must be empty, and the PSK and
 * its id come together, in the psk modes alone (5.1.2): the setups refuse anything else. */
typedef struct httpasm_hpke_params {
    uint16_t kem;                       /* HTTPASM_HPKE_KEM_* */
    uint16_t kdf;                       /* HTTPASM_HPKE_KDF_* */
    uint16_t aead;                      /* HTTPASM_HPKE_AEAD_* */
    uint8_t mode;                       /* HTTPASM_HPKE_MODE_* */
    uint8_t reserved0;                  /* 0 */
    const uint8_t *info;
    size_t info_length;
    const uint8_t *psk;                 /* HTTPASM_HPKE_PSK_MIN octets at least */
    size_t psk_length;
    const uint8_t *psk_id;
    size_t psk_id_length;
    const uint8_t *peer;                /* Npk octets */
    size_t peer_length;
    const uint8_t *key;                 /* Nsk octets: a secret */
    size_t key_length;
    const uint8_t *ikm;                 /* a secret: never reuse it (RFC 9180 9.2.3) */
    size_t ikm_length;
    httpasm_tls_random_fn random;       /* the sender's source when ikm is NULL (httpasm_tls_random) */
    void *random_context;
    uint64_t reserved[2];               /* 0 */
} httpasm_hpke_params;
```

<a id="httpasm_hpke_context"></a>

### `httpasm_hpke_context`

```c
/* A set-up context (1160 octets). Its secrets live while it does: httpasm_hpke_wipe it when
 * done. A failed setup leaves it zeroed (role 0: nothing seals, opens or exports with it). The
 * fields are the library's; read them, never write them (the sequence orders every message). */
typedef struct httpasm_hpke_context {
    uint16_t kem;
    uint16_t kdf;
    uint16_t aead;
    uint8_t mode;
    uint8_t role;                       /* HTTPASM_HPKE_SENDER or _RECEIVER; 0: none */
    uint32_t key_length;                /* Nk: 16 or 32; 0 for export-only */
    uint32_t hash_length;               /* the KDF's Nh */
    uint64_t sequence;                  /* the next message's number */
    uint8_t base_nonce[HTTPASM_HPKE_NONCE];
    uint32_t reserved;
    uint8_t key[32];
    uint8_t exporter_secret[64];
    httpasm_aes_gcm_key aead_key;       /* AES-GCM's prepared key (unused by the others) */
} httpasm_hpke_context;
```

<a id="httpasm_hpke_setup_sender"></a>

### `httpasm_hpke_setup_sender`

```c
/* SetupBaseS / SetupPSKS / SetupAuthS / SetupAuthPSKS (RFC 9180 5.1) by params->mode: Encap (or
 * AuthEncap) to params->peer, ctx set up as a sender's (Seal, Export), enc[0..Npk) the
 * encapsulated key to send. Returns Npk; -1 for parameters it refuses (an unknown or missing id,
 * a reserved field set, a length without its pointer, PSK inputs against 5.1.2 or a PSK under 32
 * octets, a key of the wrong length, an ikm under Nsk octets, no ikm and no random source, a pkR
 * that does not validate - a NIST point off its curve, an X25519/X448 key giving an all-zero
 * secret - an skS out of range, enc NULL); -2 when capacity is under Npk (nothing done); -3 when
 * the random source fails. ctx is zeroed on -1 and -3. Footgun: a fixed ikm makes the same enc
 * and keys every time - pass one only for tests and known-answer vectors. */
int64_t httpasm_hpke_setup_sender(httpasm_hpke_context *ctx, const httpasm_hpke_params *params,
                                  uint8_t *enc, size_t capacity);
```

<a id="httpasm_hpke_setup_receiver"></a>

### `httpasm_hpke_setup_receiver`

```c
/* SetupBaseR / SetupPSKR / SetupAuthR / SetupAuthPSKR (RFC 9180 5.1): Decap (or AuthDecap) of
 * enc[0..enc_length) with params->key, ctx set up as a recipient's (Open, Export). Returns 0; -1
 * for parameters it refuses (as the sender's), an enc not Npk octets or that does not validate,
 * an skR out of range, a pkS that does not validate (ctx zeroed). */
int httpasm_hpke_setup_receiver(httpasm_hpke_context *ctx, const httpasm_hpke_params *params,
                                const uint8_t *enc, size_t enc_length);
```

<a id="httpasm_hpke_seal"></a>

### `httpasm_hpke_seal`

```c
/* ContextS.Seal (RFC 9180 5.2): out[0..length + 16) = plaintext's AEAD ciphertext and tag over
 * aad, under the next sequence number's nonce; the sequence + 1. Returns length + 16; -1 (nothing
 * written, the sequence kept) for a context not a sender's (a recipient's never seals), an
 * export-only one, the sequence at 2^64 - 1, a length without its pointer, out NULL, or a length
 * past the AEAD's limit (AES-GCM 2^36 - 32 octets, ChaCha20Poly1305 2^38 - 64). out may be
 * plaintext. Footgun: messages must be opened in the order they were sealed (9.7.1). */
int64_t httpasm_hpke_seal(httpasm_hpke_context *ctx, const uint8_t *aad, size_t aad_length,
                          const uint8_t *plaintext, size_t length, uint8_t *out);
```

<a id="httpasm_hpke_open"></a>

### `httpasm_hpke_open`

```c
/* ContextR.Open (RFC 9180 5.2): out[0..length - 16) = the plaintext of ciphertext[0..length) (its
 * tag last) over aad, under the next sequence number's nonce; the sequence + 1 on success only.
 * Returns length - 16; -1 for a context not a recipient's, an export-only one, the sequence at
 * 2^64 - 1, a ciphertext under 16 octets or without its pointer, an aad length without its
 * pointer, out NULL with a plaintext of octets to write, or a tag that does not verify (out then
 * zeroed, the sequence kept: the right message still opens next). out may be ciphertext. */
int64_t httpasm_hpke_open(httpasm_hpke_context *ctx, const uint8_t *aad, size_t aad_length,
                          const uint8_t *ciphertext, size_t length, uint8_t *out);
```

<a id="httpasm_hpke_export"></a>

### `httpasm_hpke_export`

```c
/* Context.Export (RFC 9180 5.3): out[0..length) = LabeledExpand(exporter_secret, "sec",
 * exporter_context, length), from either role's context (export-only's too). Returns 0; -1 for a
 * context not set up, a length over 255 * Nh (HKDF's bound), a context length without its
 * pointer, or out NULL with octets to write (nothing written). */
int httpasm_hpke_export(const httpasm_hpke_context *ctx, const uint8_t *exporter_context,
                        size_t context_length, uint8_t *out, size_t length);
```

<a id="httpasm_hpke_derive_key_pair"></a>

### `httpasm_hpke_derive_key_pair`

```c
/* DeriveKeyPair (RFC 9180 7.1.3): a key pair of kem's from ikm[0..ikm_length) (Nsk octets at
 * least, of real entropy: the key is as secret as ikm), private_key[0..Nsk) (SerializePrivateKey's
 * form; X25519's and X448's unclamped, as RFC 9180's vectors keep them) and public_key[0..Npk).
 * Returns 0; -1 for an unknown kem, an ikm shorter than Nsk or NULL, an output NULL, or
 * DeriveKeyPairError (no candidate in 256: never met in practice; both outputs zeroed). */
int httpasm_hpke_derive_key_pair(uint32_t kem, const uint8_t *ikm, size_t ikm_length,
                                 uint8_t *private_key, uint8_t *public_key);
```

<a id="httpasm_hpke_public_key"></a>

### `httpasm_hpke_public_key`

```c
/* SerializePublicKey(pk(sk)) (RFC 9180 7.1.1; 4f5): public_key[0..Npk) of kem's
 * private_key[0..Nsk) - a NIST curve's 04 || x || y, X25519's and X448's u-coordinate - for a key
 * from elsewhere (a file; an ECH key: httpasm_tls_ech_config_make derives its public key so).
 * Returns 0; -1 for an unknown kem or a key out of range (a NIST scalar 0, or n and over; X448's
 * 4q), public_key then zeros. */
int httpasm_hpke_public_key(uint32_t kem, const uint8_t *private_key, uint8_t *public_key);
```

<a id="httpasm_hpke_wipe"></a>

### `httpasm_hpke_wipe`

```c
/* Zeroes ctx whole (its key, nonce, exporter secret; role 0). */
void httpasm_hpke_wipe(httpasm_hpke_context *ctx);
```
