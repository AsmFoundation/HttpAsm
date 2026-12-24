# Hashes

## SHA-1 and SHA-2

FIPS 180-4: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 and SHA-512/256, each as one call or as a running
hash (init, update, final).

- **No function allocates or fails, and none branches or picks an address by the data,** so hashing a secret shows
  nothing but its length.
- **A running hash's octets are its whole state:** a copy forks it. TLS hashes its transcript up to one message,
  copies the state, and goes on.
- **Versions:** SHA-1 and SHA-256 with the SHA extensions (SHA-NI) where the processor has them; SHA-512 with AVX2;
  a baseline beside each.
- **SHA-1 is for what still needs it** - PKCS #12's old files, PBKDF2's old PRF - and never for a signature:
  certificates signed with SHA-1 are refused (RFC 9155).

## MD5

RFC 1321, for HTTP Digest alone, whose oldest algorithm it is (see [Authentication](../http/authentication.md)). It has the same
calls and the same context as SHA-256, and one version for every processor.

**Footgun:** MD5 is broken. Anybody can make two texts with one MD5 in seconds, so it can tell no two texts apart: never
use it for a signature, a certificate, a name for content or a check that content is whole.

## SHA-3 and SHAKE

FIPS 202: SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256 (squeezed to any length). Keccak's
permutation has a v3 version with BMI2. Ed448 uses SHAKE256; ML-KEM uses SHA3-256, SHA3-512, SHAKE128 and SHAKE256.

## XXH64

XXH64, a fast non-cryptographic hash, is Zstandard's frame checksum (RFC 8878) and the trust store's name index.
It is no cryptographic hash, and nothing relies on it as one.

## Proven by

NIST's CAVP archives for SHA-1, SHA-2 and SHA-3 (the short, long and Monte Carlo messages) and SHAKE, every tier under
the tier program, and constant time under valgrind. MD5 by RFC 1321's test suite and against .NET's at every length around its
block, its 64 steps generated from the RFC and proven (see [Generated tables](../../proof/generated.md)).
