# Elliptic curves

| Curve | Standard | Used for | Versions |
|---|---|---|---|
| X25519 | RFC 7748 | TLS 1.3's first group, X25519MLKEM768, HPKE | MULX with ADCX/ADOX on four 64-bit limbs; MUL on five 51-bit limbs |
| X448 | RFC 7748 | TLS's x448 group, HPKE | eight 56-bit limbs, Karatsuba over 2^224, products in pairs; MULX or MUL |
| P-256 | SP 800-186, FIPS 186-5 | ECDH, SecP256r1MLKEM768, ECDSA, HPKE | MULX with ADCX/ADOX and AVX2 table scans; MUL with SSE2 |
| P-384 | SP 800-186, FIPS 186-5 | ECDH, SecP384r1MLKEM1024, ECDSA, HPKE | the same |
| P-521 | SP 800-186, FIPS 186-5 | ECDH, ECDSA, HPKE | the same |
| Ed25519 | RFC 8032 5.1 | TLS's ed25519 scheme, certificates (RFC 8410) | MULX with AVX2 table scans on four 64-bit limbs; MUL with SSE2 on five 51-bit limbs |
| Ed448 | RFC 8032 5.2 | TLS's ed448 scheme, certificates | X448's field; MULX and AVX2, or MUL and SSE2 |

## Constant time

- **Key exchange** is constant time in the private scalar and in the peer's point. X25519 and X448 clamp the scalar
  themselves, so any 32 or 56 random octets are a private key, and report an all-zero shared secret - a point of
  small order - so TLS 1.3 aborts as RFC 9846 7.4.2 requires.
- **Signing** is constant time in the key and the nonce: table lookups scan every entry (the AVX2 and SSE2 table
  scans), so no address depends on a secret.
- **Verification** takes public inputs, and runs in variable time.

## ECDSA's nonces

ECDSA's nonce is RFC 6979's deterministic k, derived from the key and the digest with HMAC - exactly RFC 6979's for a
matching hash - **with 32 random octets mixed in** as RFC 6979 3.6's extra input when the caller gives them. A
hedged signature keeps the key safe from a weak random generator (the deterministic part) and from faults and
side channels on a deterministic computation (the random part) alike. The TLS engines' ECDSA signatures are hedged
with octets from the configuration's random source.

## EdDSA

Ed25519 and Ed448 are pure EdDSA: the message itself is signed, not a digest. Ed448 uses SHAKE256 and its dom4
prefix. A private key is a 32- or 57-octet seed (RFC 8032 5.1.5, 5.2.5), drawn from the random source.

## Points

ECDH and ECDSA take and give the uncompressed form a TLS key share carries (04 || x || y). A point not on the
curve is refused.

## Proven by

RFC 7748's and RFC 8032's vectors, NIST's ECC CDH and ECDSA vectors (CAVP), Wycheproof's ECDH, ECDSA, X25519, X448 and
EdDSA files, every tier under the tier program, constant time under valgrind.
