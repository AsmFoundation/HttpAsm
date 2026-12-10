# MACs and key derivation

## HMAC

HMAC (FIPS 198-1, RFC 2104) over SHA-256, SHA-384, SHA-512 and SHA-1, and over SHA-224, SHA-512/224 and SHA-512/256 for
PBKDF2's other PRFs: one call, or a running MAC.

- **The key is not kept:** a running HMAC holds the inner and outer hashes, each past its key block. A copy of a
  freshly started context MACs another message under the same key without hashing the key again.
- **Every buffer that held key octets is wiped** before a function returns, and the finals wipe their context.

## HKDF

HKDF (RFC 5869), Extract and Expand, over SHA-256, SHA-384 and SHA-512: TLS 1.3's key schedule (as HKDF-Expand-Label),
QUIC's packet keys, HPKE's labeled steps, ECH.

## The password-based and legacy derivations

| Function | Standard | Used by |
|---|---|---|
| `httpasm_pbkdf2` | RFC 8018 PBKDF2, under HMAC with any SHA-2 or SHA-1 | PKCS #12's PBES2 and PBMAC1, encrypted private keys |
| PKCS #12's KDF | RFC 7292 appendix B | PKCS #12's own MAC and PBEs |
| `httpasm_tls12_prf_sha256`, `_sha384` | RFC 5246 5 | TLS 1.2's key schedule and Finished |

PKCS #12 derivations run in constant time in the password and salt octets, and count their work against the file's
bound before it is spent (see [PKCS #12](../certificates/pkcs12.md)).

## Proven by

NIST's CAVP HMAC vectors, RFC 4231's HMAC and RFC 5869's HKDF vectors, SP 800-135's TLS KDF vectors and ACVP's
extended-master-secret KDF, Wycheproof's files (HKDF's length limit, PBKDF2 under each PRF among them), RFC 8448's
key schedules, and constant time under valgrind (HMAC and HKDF under secret keys).
