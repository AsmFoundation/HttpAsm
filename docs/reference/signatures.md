# Signatures

Signatures under X.509 AlgorithmIdentifiers (M3 step 6a): a certificate's by its issuer's key, and any structure signed the same way (a CRL, an OCSP response). Path validation calls these for every link; they are usable alone. Verified: ecdsa-with-SHA256/384/512 (parameters absent: RFC 5758 3.2) under a P-256, P-384 or P-521 key - any curve with any of the three hashes - the signature's DER ECDSA-Sig-Value read strictly (minimal, positive INTEGERs no wider than the order, nothing after); sha256/384/512WithRSAEncryption (parameters NULL or absent: RFC 4055 5) under an rsaEncryption key (an id-RSASSA-PSS key signs PSS alone: RFC 4055 1.2); id-RSASSA-PSS with its parameters (RFC 4055 3.1: SHA-256/384/512, MGF1 over the same hash, any salt, trailerField 1; defaults recognized written out or left out) under an rsaEncryption key, an id-RSASSA-PSS key without parameters, or one whose parameters the signature's are (RFC 9846 4.3.3: identical, the same hash and salt length - RFC 4055 3.3 would take a longer salt; footgun for non-TLS uses: such a signature answers -1 here); Ed25519 and Ed448 (parameters absent: RFC 8410 6), pure EdDSA over the signed octets. Not verified (-4): SHA-1 in any role (RFC 9155, RFC 9846 4.2.3: a chosen-prefix collision forges a SHA-1 certificate; RSASSA-PSS's SHA-1 defaults are recognized and refused), MD2, MD5, SHA-224, the SHA-512 truncations, SHA-3's, DSA, MGF1 over another hash than the signature's, and every other algorithm. Not constant time: signatures and keys are public.

**In this section:** [`httpasm_signature_verify`](#httpasm_signature_verify) · [`httpasm_certificate_verify`](#httpasm_certificate_verify)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_signature_verify"></a>

### `httpasm_signature_verify`

```c
/* Verifies a signature over data[0..length) by key (httpasm_public_key_read's) under the
 * AlgorithmIdentifier algorithm[0..algorithm_length) (its whole DER: a certificate's
 * signatureAlgorithm), signature being the BIT STRING's octets after its unused-bits octet (as
 * httpasm_certificate.signature holds them). Returns 0 when the key made that signature over the
 * data under that algorithm; -1 when it did not - or the AlgorithmIdentifier or signature is
 * malformed, the parameters break the algorithm's rules, or the key is of another kind; -4 for an
 * algorithm this library does not verify (above). */
int httpasm_signature_verify(const httpasm_public_key *key, const uint8_t *algorithm,
                             size_t algorithm_length, const uint8_t *data, size_t length,
                             const uint8_t *signature, size_t signature_length);
```

<a id="httpasm_certificate_verify"></a>

### `httpasm_certificate_verify`

```c
/* A certificate's signature (its signatureAlgorithm over its tbsCertificate) by the issuer's
 * key: httpasm_signature_verify's answers. An RFC 9925 unsigned certificate
 * (HTTPASM_CERTIFICATE_UNSIGNED) answers -1 - it carries no signature, and RFC 9925 4 has a
 * validator never take it in a certification path. The signature alone: whether the issuer is
 * the certificate's issuer (names, key identifiers, its authority to sign) is path validation's. */
int httpasm_certificate_verify(const httpasm_certificate *c, const httpasm_public_key *issuer);
```
