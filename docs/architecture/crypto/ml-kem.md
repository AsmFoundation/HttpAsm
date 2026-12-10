# ML-KEM

ML-KEM (FIPS 203) is the post-quantum key encapsulation inside TLS 1.3's hybrid groups (RFC 10024):
X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. Each hybrid's secret holds unless both the classical exchange
and ML-KEM are broken.

## The functions

For each of ML-KEM-512, ML-KEM-768 and ML-KEM-1024: key generation, encapsulation and decapsulation.

- **Every function is deterministic:** the caller draws the randomness (`httpasm_random`) and passes it in. That
  also makes them testable against fixed vectors.
- **Constant time in every secret,** the decapsulation's implicit rejection included: a modified ciphertext gives an
  unrelated key, not an error, and nothing in the timing says which.
- **Versions:** v1, plain scalar code over 16-bit coefficients (HttpAsm's own reference), and v3 in AVX2, sixteen
  coefficients a register.

## Memory

Each call needs up to about 27 KiB of the calling thread's stack (27,232 octets: ML-KEM-1024 with AVX2, which holds its
whole matrix; 11 KiB without AVX2), touched a page at a time, so a thread with too little faults on its guard page
rather than writing past it. All of it but the public matrix is wiped before the call returns.

## Proven by

Project Wycheproof's ML-KEM files - key generation from seeds (FIPS 203's own vectors), encapsulation with C2SP
CCTV's modulus-overflow keys, decapsulation with implicit rejection, CCTV's strcmp case and malleable ciphertexts -
and a second implementation of FIPS 203 written apart in C#, run on random seeds and messages, corrupted ciphertexts
and invalid keys; every tier under the tier program; constant time under valgrind, the implicit rejection included.
