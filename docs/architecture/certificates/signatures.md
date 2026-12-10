# Signatures

`httpasm_certificate_verify` and its kin verify a signature made under an X.509 AlgorithmIdentifier: a
certificate's by its issuer's key, and any structure signed the same way - a CRL, an OCSP response. Path
validation calls them for every link.

## Verified

| Algorithm | Keys | Rules |
|---|---|---|
| ecdsa-with-SHA256, -SHA384, -SHA512 | P-256, P-384, P-521 (any curve with any of the three hashes) | parameters absent (RFC 5758 3.2); the signature's DER read strictly: minimal, positive INTEGERs no wider than the order, nothing after |
| sha256/384/512WithRSAEncryption | rsaEncryption | parameters NULL or absent (RFC 4055 5); an id-RSASSA-PSS key signs PSS alone |
| id-RSASSA-PSS | rsaEncryption, or id-RSASSA-PSS with matching parameters | SHA-256/384/512, MGF1 over the same hash, any salt, trailerField 1; the defaults recognized written out or left out |
| Ed25519, Ed448 | Ed25519, Ed448 | parameters absent (RFC 8410 6); pure EdDSA |

## Refused

**SHA-1 in any role** (RFC 9155; RFC 9846 4.2.3): a chosen-prefix collision forges a SHA-1 certificate.
RSASSA-PSS's SHA-1 defaults are recognized and refused. Also MD2, MD5, SHA-224, the SHA-512 truncations,
SHA-3's, DSA, MGF1 over another hash than the signature's, and every other algorithm. A path that needs one of
them is refused.

**Footgun for uses outside TLS:** a PSS key whose parameters are written must sign with exactly those
parameters - RFC 9846 4.3.3's rule, the same hash and salt length - where RFC 4055 3.3 would take a longer
salt.

## Not constant time

Signatures and keys being verified are public. Signing - the TLS engines' CertificateVerify, OCSP requests -
is the cryptography's constant-time code (see [Crypto](../crypto/index.md)).

## Proven by

Wycheproof's ECDSA, EdDSA and RSA files, NIST's CAVP signature vectors, x509-limbo's signature cases, and the
certificate-signature fuzzer.
