# PKCS #12

PKCS \#12 (RFC 7292) and encrypted private keys (RFC 5958 3), M3 step 5: a .pfx / .p12's key and certificates, and an "ENCRYPTED PRIVATE KEY", opened with a password and handed over as PEM's are - the key as httpasm\_private\_key\_load prepares one, the certificates as httpasm\_pem\_certificates lists a fullchain.pem's - for httpasm\_tls13\_server\_config\_init (or the client's). What opens: integrity by RFC 7292's HMAC (Appendix B's key under SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 or SHA-512/256) or RFC 9879's PBMAC1 (PBKDF2's key, an HMAC of the seven), checked before anything is decrypted; privacy by PBES2 (PBKDF2 under any of RFC 8018's PRFs, with AES-128/192/256-CBC, 3DES, DES or RC2), RFC 7292 C's PBEs (3DES of three keys or two, RC2 of 128 or 40 bits) and PBES1 under SHA-1 (DES, RC2) - what OpenSSL, .NET, Windows, Java and macOS wrote in every era. What does not: RC4 (RFC 7292 C's first two), PBES1 over MD2 or MD5, public-key integrity (signedData) and privacy (envelopedData): -4. Passwords are UTF-8 text, at most HTTPASM\_PKCS12\_PASSWORD\_MAX (512) octets: PBES2, PBES1 and PBMAC1 take its octets as given (RFC 9879 6: UTF-8, no terminator), RFC 7292's own KDF its BMPString (B.1: UTF-16BE and 00 00, httpasm\_pkcs12\_password). An empty password is the terminator alone or no octets at all, writers differ (OpenSSL's NULL password): both are tried. Work: a file names its own iteration counts, and a hostile one could ask for billions (a denial of service): every derivation adds iterations x output blocks, and a file past work\_max (HTTPASM\_PKCS12\_WORK\_DEFAULT, 4,000,000, when 0) is refused (-5) before the excess is spent. Secrets - the password, derived keys, decrypted contents - are handled in constant time and wiped from every buffer of the library's before it returns.

**In this section:** [`httpasm_pkcs12`](#httpasm_pkcs12) · [`httpasm_pkcs12_load`](#httpasm_pkcs12_load) · [`httpasm_private_key_load_encrypted`](#httpasm_private_key_load_encrypted) · [`httpasm_pkcs12_kdf`](#httpasm_pkcs12_kdf) · [`httpasm_pbkdf1_sha1`](#httpasm_pbkdf1_sha1) · [`httpasm_pkcs12_password`](#httpasm_pkcs12_password) · [`httpasm_pkcs7_certificates`](#httpasm_pkcs7_certificates)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_PKCS12_PASSWORD_MAX     512u        /* a password's UTF-8 octets, at most */
#define HTTPASM_PKCS12_KDF_PASSWORD_MAX 1026u       /* httpasm_pkcs12_kdf's (BMPString) password */
#define HTTPASM_PKCS12_KDF_SALT_MAX     512u        /* a salt's octets, at most */
#define HTTPASM_PKCS12_KEY_MAX          16384u      /* an encrypted key's octets, at most */
#define HTTPASM_PKCS12_CHAIN_MAX        16u         /* certificates ordered into the key's chain */
#define HTTPASM_PKCS12_WORK_DEFAULT     4000000u    /* the KDF work allowed when work_max is 0 */
```

```c
#define HTTPASM_PKCS12_ALLOW_NO_MAC 1u  /* flags: a file without MacData reads - footgun: nothing
                                           then shows the file is the one its writer wrote */
```

```c
#define HTTPASM_PKCS12_MAC_NONE   0u    /* mac: none (HTTPASM_PKCS12_ALLOW_NO_MAC) */
#define HTTPASM_PKCS12_MAC_HMAC   1u    /* RFC 7292's HMAC under Appendix B's key (mac_hash: its hash) */
#define HTTPASM_PKCS12_MAC_PBMAC1 2u    /* RFC 9879's PBMAC1 (mac_hash: messageAuthScheme's hash) */
```

```c
/* encryptions: the schemes decrypted, as bits */
#define HTTPASM_PKCS12_ENC_PBES2_AES   0x001u  /* PBES2 with AES-128/192/256-CBC-Pad */
#define HTTPASM_PKCS12_ENC_PBES2_DES3  0x002u  /* PBES2 with des-EDE3-CBC */
#define HTTPASM_PKCS12_ENC_PBES2_DES   0x004u  /* PBES2 with desCBC */
#define HTTPASM_PKCS12_ENC_PBES2_RC2   0x008u  /* PBES2 with rc2CBC */
#define HTTPASM_PKCS12_ENC_P12_3DES    0x010u  /* pbeWithSHAAnd3-KeyTripleDES-CBC */
#define HTTPASM_PKCS12_ENC_P12_2DES    0x020u  /* pbeWithSHAAnd2-KeyTripleDES-CBC */
#define HTTPASM_PKCS12_ENC_P12_RC2_128 0x040u  /* pbeWithSHAAnd128BitRC2-CBC */
#define HTTPASM_PKCS12_ENC_P12_RC2_40  0x080u  /* pbewithSHAAnd40BitRC2-CBC (a 40-bit key: no secrecy) */
#define HTTPASM_PKCS12_ENC_PBES1_DES   0x100u  /* pbeWithSHA1AndDES-CBC */
#define HTTPASM_PKCS12_ENC_PBES1_RC2   0x200u  /* pbeWithSHA1AndRC2-CBC */
```

<a id="httpasm_pkcs12"></a>

### `httpasm_pkcs12`

```c
/* httpasm_pkcs12_load's room, arrays, policy and report (88 octets, struct id 57). */
typedef struct httpasm_pkcs12 {
    uint8_t *room;                  /* in: the certificates' DER and the decryption's work space */
    size_t capacity;                /* in: room's octets, 3 x the file's at least; out on -3: that */
    const uint8_t **certificates;   /* in: room for count pointers; out: each certificate's DER */
    size_t *lengths;                /* in: room for count lengths; out: theirs */
    size_t count;                   /* in: the arrays' entries; out: the certificates found */
    size_t chain;                   /* out: how many of them, from the first, are the key's chain */
    uint64_t work_max;              /* in: the KDF work the file may ask for (0: the default) */
    uint64_t work;                  /* out: the KDF work done */
    uint32_t flags;                 /* in: HTTPASM_PKCS12_ALLOW_NO_MAC, or 0 */
    uint32_t mac;                   /* out: HTTPASM_PKCS12_MAC_* */
    uint32_t mac_hash;              /* out: its hash (HTTPASM_HASH_*) */
    uint32_t encryptions;           /* out: HTTPASM_PKCS12_ENC_* decrypted */
    uint32_t keys;                  /* out: key bags met (the first is the one loaded) */
    uint32_t skipped;               /* out: bags passed over: CRLs, secrets, other certificate
                                       types, bag types this library does not know */
} httpasm_pkcs12;
```

<a id="httpasm_pkcs12_load"></a>

### `httpasm_pkcs12_load`

```c
/* Opens a PKCS #12 file (pfx[0..length), DER or BER) with the password: the MAC verified first,
 * then every SafeContents read (decrypted where it is encrypted), the first key bag's key
 * prepared into key (NULL: keys counted, not decrypted), and every X.509 certificate's DER
 * copied into p12->room and listed in p12->certificates and p12->lengths: the key's certificate
 * first (the first whose public key is the key's, one whose localKeyId is also the key's
 * preferred), then its issuer, that one's issuer and on (RFC 5280 7.1's name comparison; up to
 * HTTPASM_PKCS12_CHAIN_MAX, ending at a self-issued one or one whose issuer is not in the file)
 * - p12->chain says how many - then the file's other certificates in its order. Without a key,
 * or without the key's certificate, the file's order and chain 0. The certificates are read
 * only as far as the ordering needs; the configuration's init judges them.
 * The room: at least 3 x length octets - the certificates first, then two work areas, each
 * length long, both wiped before return (a decrypted SafeContents may hold a key in the clear).
 * Returns the key's kind (HTTPASM_KEY_*); 0 when the file holds no key (a trust store's .p12)
 * or key is NULL; -1 malformed (any structure, a password over 512 octets or not UTF-8, a key the
 * loader refuses, a flag the library does not know, NULL room or arrays); -2 the wrong password
 * (the MAC differs; or a decryption's padding, or a plaintext that is no key, without one);
 * -3 the room under 3 x length (p12->capacity then says it) or the arrays shorter than the
 * certificates (p12->count then says how many: call again - the work is done again); -4 an
 * algorithm or mode this library lacks (above); -5 the work past p12->work_max, or a file
 * without MacData and no HTTPASM_PKCS12_ALLOW_NO_MAC. On a negative answer key is all zeros and
 * chain 0; p12->work, mac, mac_hash, encryptions, keys and skipped say how far it went. Needs
 * about 125 KiB of stack (its 24 KiB and the key loader's under it), touched a page at a time. */
int httpasm_pkcs12_load(httpasm_pkcs12 *p12, httpasm_private_key *key, const uint8_t *pfx,
                        size_t length, const uint8_t *password, size_t password_length);
```

<a id="httpasm_private_key_load_encrypted"></a>

### `httpasm_private_key_load_encrypted`

```c
/* Loads a private key file decrypting it with the password: an unencrypted one loads as
 * httpasm_private_key_load loads it (the password unused); an EncryptedPrivateKeyInfo - DER, or
 * PEM's "ENCRYPTED PRIVATE KEY" (other blocks before it passed over) - is decrypted by the
 * schemes above (OpenSSL's `pkcs8 -topk8` of every era, .NET's ExportEncryptedPkcs8PrivateKey,
 * Java's) under HTTPASM_PKCS12_WORK_DEFAULT, its plaintext (16 KiB at most) loaded and wiped.
 * Returns the kind; -1 malformed (or the loader's refusal of an unencrypted file); -2 the wrong
 * password (a padding refused, or a plaintext that is no key - a wrong key's padding passes by
 * chance once in 256); -4 unsupported; -5 the work past the default. On any negative answer key
 * is all zeros. Needs about 125 KiB of stack, touched a page at a time. */
int httpasm_private_key_load_encrypted(httpasm_private_key *key, const uint8_t *data, size_t length,
                                       const uint8_t *password, size_t password_length);
```

<a id="httpasm_pkcs12_kdf"></a>

### `httpasm_pkcs12_kdf`

```c
/* RFC 7292 Appendix B's key derivation: out[0..length) from a password - its BMPString octets
 * with the terminator, as httpasm_pkcs12_password makes them - the salt and iteration count,
 * under hash (HTTPASM_HASH_SHA1 ... HTTPASM_HASH_SHA512_256) for purpose id (1 a key, 2 an IV, 3
 * a MAC key: B.3). The iterations are one compression each (the digest in a block of constant
 * padding), the first hash D || I's blocks. Constant time in the password and salt octets (their
 * lengths and the count are public); every buffer that held them is wiped. Returns 0, or -1 for
 * an unknown hash or id, 0 iterations, length 0, a password over 1,026 octets or a salt over 512
 * (nothing written). Slow on purpose (the count is a guess's cost). */
int httpasm_pkcs12_kdf(int hash, int id, const uint8_t *password, size_t password_length,
                       const uint8_t *salt, size_t salt_length, uint64_t iterations,
                       uint8_t *out, size_t length);
```

<a id="httpasm_pbkdf1_sha1"></a>

### `httpasm_pbkdf1_sha1`

```c
/* PBKDF1 under SHA-1 (RFC 8018 5.1) with PBES1's sizes: out = T_c's first 16 octets (a DES key,
 * then its IV), T_1 = SHA-1(password || salt), T_i = SHA-1(T_(i-1)). Constant time in the
 * password and salt; its frame wiped. Returns 0, or -1 for 0 iterations (nothing written). */
int httpasm_pbkdf1_sha1(const uint8_t *password, size_t password_length, const uint8_t salt[8],
                        uint64_t iterations, uint8_t out[16]);
```

<a id="httpasm_pkcs12_password"></a>

### `httpasm_pkcs12_password`

```c
/* RFC 7292 B.1's password from UTF-8 text: each character's UTF-16 code units big-endian (past
 * U+FFFF its surrogate pair, as OpenSSL and .NET write it), then 00 00. Returns the octets
 * written (2 for an empty password), or -1 for a capacity under 2 * length + 2, or text that is
 * not UTF-8 (an octet no sequence starts with, a cut or broken sequence, an overlong form, a
 * surrogate, past U+10FFFF) - out then wiped. No branch or address depends on a code point;
 * the characters' UTF-8 and UTF-16 lengths (the password's shape) steer the position. */
int64_t httpasm_pkcs12_password(uint8_t *out, size_t capacity, const uint8_t *utf8, size_t length);
```

<a id="httpasm_pkcs7_certificates"></a>

### `httpasm_pkcs7_certificates`

```c
/* (M3 step 7d) The certificates of a certs-only CMS message (RFC 5652's SignedData without a
 * signer: the ".p7c" a CA publishes), what an authority information access's caIssuers may hold
 * besides one DER certificate (RFC 5280 4.2.2.1: "a collection of certificates in a BER or DER
 * encoded 'certs-only' CMS message"). in[0..length) must be one ContentInfo exactly, BER as the
 * sender chose it (indefinite lengths too): contentType id-signedData; SignedData's version 0 to
 * 5, digestAlgorithms and signerInfos SETs (their members not read: nothing here verifies a
 * signature - a certs-only message has none - and every certificate is judged where a path uses
 * it), encapContentInfo a SEQUENCE starting with an OBJECT IDENTIFIER, the optional certificates
 * [0] and crls [1] in their order, nothing after signerInfos. Every member of the CertificateSet
 * must be an element; each that is a Certificate reading whole as DER (httpasm_certificate_read:
 * a signature covers DER octets, so one encoded otherwise could never be validated) is one of
 * the answer's, in the set's order - attribute certificates and other choices passed over. The
 * first capacity of them are written to certificates[] and lengths[] (pointers into in; the
 * arrays may be NULL with capacity 0, to count). Returns how many the message holds, whatever
 * capacity is; -1 when it is malformed, nothing written (the structure and every member are read
 * before the first certificate is written). No allocation; certificates are public: nothing is
 * constant time. */
int64_t httpasm_pkcs7_certificates(const uint8_t *in, size_t length, const uint8_t **certificates,
                                   size_t *lengths, size_t capacity);
```
