# ChaCha20-Poly1305

ChaCha20, Poly1305 and ChaCha20-Poly1305 (RFC 8439), TLS 1.3's TLS\_CHACHA20\_POLY1305\_SHA256 and QUIC's. Keys are raw octets: ChaCha20 keeps no schedule, and Poly1305's key is new for every message. Versions: AVX2 (eight blocks at once), SSSE3 and SSE2 (four), each with Poly1305 interleaved in the AEAD; every one constant time.

**In this section:** [`httpasm_chacha20`](#httpasm_chacha20) · [`httpasm_poly1305`](#httpasm_poly1305) · [`httpasm_chacha20_poly1305_seal`](#httpasm_chacha20_poly1305_seal) · [`httpasm_chacha20_poly1305_open`](#httpasm_chacha20_poly1305_open)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_CHACHA20_KEY   32       /* octets of a ChaCha20 (and AEAD) key */
#define HTTPASM_CHACHA20_NONCE 12       /* octets of its nonce */
#define HTTPASM_POLY1305_KEY   32       /* octets of a one-time Poly1305 key (r, then s) */
#define HTTPASM_POLY1305_TAG   16       /* octets of a Poly1305 tag, and of the AEAD's */
```

<a id="httpasm_chacha20"></a>

### `httpasm_chacha20`

```c
/* Xors in[0..length) with ChaCha20's keystream from block `counter` on into out (out may be in,
 * or must not overlap it). The block counter is 32 bits and wraps with the nonce unchanged, so
 * past (2^32 - counter) * 64 octets the keystream repeats: the caller stays below that. QUIC's
 * header protection is one call over five zero octets (RFC 9001 5.4.4). */
void httpasm_chacha20(const uint8_t key[HTTPASM_CHACHA20_KEY], uint32_t counter,
                      const uint8_t nonce[HTTPASM_CHACHA20_NONCE], const uint8_t *in, size_t length,
                      uint8_t *out);
```

<a id="httpasm_poly1305"></a>

### `httpasm_poly1305`

```c
/* The one-time authenticator: tag = Poly1305 over message[0..length) under key (r is clamped
 * here). A key must never authenticate two messages: two tags under one key give it away. */
void httpasm_poly1305(const uint8_t key[HTTPASM_POLY1305_KEY], const uint8_t *message, size_t length,
                      uint8_t tag[HTTPASM_POLY1305_TAG]);
```

<a id="httpasm_chacha20_poly1305_seal"></a>

### `httpasm_chacha20_poly1305_seal`

```c
/* Encrypts in[0..length) into out (out may be in, or must not overlap it) and writes the tag
 * over aad[0..aad_length) and the ciphertext. Returns 0, or -1 when length exceeds 2^38 - 64
 * octets (the 32-bit block counter's reach from 1; nothing is written then). Never reuse a nonce
 * under a key: the keystream and the Poly1305 key both repeat, and forgeries follow. */
int httpasm_chacha20_poly1305_seal(const uint8_t key[HTTPASM_CHACHA20_KEY],
                                   const uint8_t nonce[HTTPASM_CHACHA20_NONCE], const uint8_t *aad,
                                   size_t aad_length, const uint8_t *in, size_t length, uint8_t *out,
                                   uint8_t tag[HTTPASM_POLY1305_TAG]);
```

<a id="httpasm_chacha20_poly1305_open"></a>

### `httpasm_chacha20_poly1305_open`

```c
/* Verifies the full 16-octet tag over aad and in[0..length) and decrypts into out (out may be in,
 * or must not overlap it). Returns 0; or -1 when the tag does not match (out[0..length) is then
 * all zeros) or length exceeds seal's limit (nothing is written). The comparison takes the same
 * time whichever octet differs. */
int httpasm_chacha20_poly1305_open(const uint8_t key[HTTPASM_CHACHA20_KEY],
                                   const uint8_t nonce[HTTPASM_CHACHA20_NONCE], const uint8_t *aad,
                                   size_t aad_length, const uint8_t *in, size_t length,
                                   const uint8_t tag[HTTPASM_POLY1305_TAG], uint8_t *out);
```
