# Cryptography in HttpAsm

Every algorithm TLS, QUIC, ECH and the certificates need is HttpAsm's own, in assembly, written from its standard:
FIPS 180-4, 197, 198-1, 202 and 203, NIST SP 800-38A and 800-38D, SP 800-186, FIPS 186-5, and RFCs 2104, 5869, 7748,
7919, 8017, 8018, 8032, 8439, 9180. No external cryptographic library is linked.

| Page | Algorithms |
|---|---|
| [Hashes](hashes.md) | SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512, SHAKE128, SHAKE256; XXH64 |
| [MACs and key derivation](kdf.md) | HMAC over every SHA-2 and SHA-1; HKDF; PBKDF2; TLS 1.2's PRF; PKCS #12's KDF |
| [AES and AES-GCM](aes-gcm.md) | AES-128, -192, -256; GCM; CBC; QUIC's header protection |
| [ChaCha20-Poly1305](chacha20-poly1305.md) | ChaCha20, Poly1305, the AEAD |
| [Elliptic curves](curves.md) | X25519, X448, P-256, P-384, P-521 (ECDH and ECDSA), Ed25519, Ed448 |
| [RSA](rsa.md) | RSASSA-PKCS1-v1_5 and RSASSA-PSS, signing and verifying, 1,024 to 8,192 bits |
| [ML-KEM](ml-kem.md) | ML-KEM-512, -768, -1024 |
| [FFDHE and HPKE](ffdhe-and-hpke.md) | RFC 7919's five groups; RFC 9180's every suite and mode |
| [Randomness](randomness.md) | the kernel's generator |

Beside them, three legacy ciphers exist for one purpose alone - opening old PKCS #12 files: DES, 3DES (decryption) and
RC2 (decryption). Nothing else uses them.

## Constant time

Every routine that handles a secret runs in constant time: no branch and no memory address depends on a secret
value, and a loop's count only on public lengths. Where an algorithm's input is public - a signature being
verified, a public key, a certificate - the code may run in variable time, and its documentation says so.

This is checked, not assumed: valgrind's memcheck runs every secret-handling routine with its secrets marked
undefined, so any branch or address that depends on them is reported; the places where a value becomes public by
design (a tag's verdict, a decrypted length) are marked as such, 104 of them in 29 files (see
[Constant time](../../proof/constant-time.md)).

## Faster versions

The hot algorithms have faster versions beside their baseline - AES-NI and VAES, PCLMULQDQ and VPCLMULQDQ, the SHA
extensions, AVX2, MULX with ADX - chosen by the processor's features (see [CPU tiers](../cpu-tiers.md)). Every
version computes the same results, so a key made at one tier works at any other: an AES key's structure holds both
the AES-NI round keys and the constant-time version's.

## Secrets in memory

Key structures hold their secrets in the caller's memory: wipe them when done. Every buffer a function uses for key
material on its own stack is wiped before it returns, and frames as deep as RSA signing's are zeroed.

## Proven by

The standards' own vectors, NIST's CAVP and ACVP archives (SHA-1, SHA-2, SHA-3, SHAKE, HMAC, AES, GCM, ECC CDH,
ECDSA, RSA, TDES, SP 800-135's KDFs), Wycheproof's 62 files in 22 classes, every tier under the tier program, and
constant time under valgrind (see [Conformance](../../proof/conformance.md)).
