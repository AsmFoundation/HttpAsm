# Private keys

Private keys from their files: the key a server signs its handshakes with. PEM or DER, in PKCS\#8 (RFC 5958's OneAsymmetricKey, "PRIVATE KEY"), PKCS\#1 ("RSA PRIVATE KEY") or SEC1 (RFC 5915, "EC PRIVATE KEY"); BER accepted throughout (RFC 5958: receivers MUST). Read in constant time in the key's secret numbers, scalar or seed; every buffer that held them is wiped.

**In this section:** [`httpasm_private_key`](#httpasm_private_key) · [`httpasm_private_key_load`](#httpasm_private_key_load)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_KEY_RSA     1       /* rsaEncryption: PKCS#1 v1.5 and PSS signatures */
#define HTTPASM_KEY_RSA_PSS 2       /* id-RSASSA-PSS (RFC 4055): PSS signatures only */
#define HTTPASM_KEY_P256    3       /* id-ecPublicKey on prime256v1 */
#define HTTPASM_KEY_P384    4       /* ... on secp384r1 */
#define HTTPASM_KEY_P521    5       /* ... on secp521r1 */
#define HTTPASM_KEY_ED25519 6       /* id-Ed25519 (RFC 8410) */
#define HTTPASM_KEY_ED448   7       /* id-Ed448 */
```

<a id="httpasm_private_key"></a>

### `httpasm_private_key`

```c
/* A private key, prepared (6888 octets): its kind and size first, then the key of that kind
 * ready to sign (an httpasm_rsa_private_key, a curve's scalar with its public key, an
 * httpasm_ed25519/ed448_private_key). Its octets ARE the secret: zero it when done. */
typedef struct httpasm_private_key {
    uint32_t kind;                  /* HTTPASM_KEY_* */
    uint32_t bits;                  /* the modulus' or the curve's size in bits */
    uint32_t pss_hash;              /* HTTPASM_KEY_RSA_PSS: the hash its parameters bind (HTTPASM_HASH_*), 0: any */
    uint32_t pss_salt;              /* and the salt length they name (0 when absent) */
    uint32_t public_length;         /* public's octets: 65/97/133 (04 || x || y), 32, 57; 0 for RSA */
    uint32_t reserved[3];
    uint8_t public_key[136];        /* the public key (an RSA key's n and e are in the secret part) */
    uint64_t opaque[840];
} httpasm_private_key;
```

<a id="httpasm_private_key_load"></a>

### `httpasm_private_key_load`

```c
/* Loads the private key in data[0..length): DER when its first octet is 0x30, else PEM text
 * (the first "PRIVATE KEY", "RSA PRIVATE KEY" or "EC PRIVATE KEY" block; other blocks, a
 * certificate's or "EC PARAMETERS", are skipped). Accepted: OneAsymmetricKey v1 and v2 (whose
 * publicKey must be the key's own), RSA keys of two primes (rsaEncryption with NULL or absent
 * parameters; id-RSASSA-PSS with no parameters, or SHA-256/384/512 and MGF1 over the same hash),
 * P-256/384/521 keys on a named curve (their scalar padded if a writer dropped its leading
 * zeros; a public key given must be d G's, uncompressed or compressed), Ed25519 and Ed448 keys.
 * Returns the kind (HTTPASM_KEY_*) with key filled; -2 when the text's only private key is an
 * "ENCRYPTED PRIVATE KEY" (httpasm_private_key_load_encrypted decrypts it, M3 step 5); -1 otherwise (key
 * then all zeros): any other format, algorithm (X25519 and X448 keys sign nothing) or
 * inconsistency (an RSA key's numbers that do not make one, a scalar outside 1..n-1). Needs
 * about 90 KiB of stack (touched a page at a time). */
int httpasm_private_key_load(httpasm_private_key *key, const uint8_t *data, size_t length);
```
