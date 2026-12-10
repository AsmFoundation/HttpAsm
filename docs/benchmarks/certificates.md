# Certificates

`bench.sh`'s rivals, one core, against the pinned OpenSSL 3.5.9 and the machine's 3.0.13 doing the same work through
their X.509 APIs (`X509_verify_cert` and its flags, `OCSP_basic_verify`, `d2i_*`), each verdict checked against
HttpAsm's first. Each figure is the case's fastest; the last column is the paired ratio.

## Reading

| Case (2026-12-01/02) | HttpAsm | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| a TLS leaf's extensions (2 DNS names, key usage, EKU, AIA, a policy, 2 SCTs) | 3.36 µs | 32.0 µs | 145 µs | 9.5x 3.5.9 |
| a certificate from PEM | 3.78 µs | 17.9 µs | 22.2 µs | 5.0x |
| the system bundle into a trust store (120 certificates) | 1.48 ms | 7.45 ms | 32.9 ms | 5.4x |
| a trust store search for one root's subject | 922 ns | 5.78 µs | 7.00 µs | 5.8x |
| two names compared, identical octets | 178 ns | - | 7.89 µs | 44x 3.0.13 |

## Validation

| Case | HttpAsm | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| path validation, ECDSA chain (P-256 leaf and CA, P-384 root) | 439 µs | 1,620 µs | 1,984 µs | 3.5x |
| path validation, RSA chain (2048-bit leaf and CA, 4096-bit root) | 135 µs | 276 µs | 648 µs | 2.1x |
| path building, the ECDSA chain from the list | 288 µs | 902 µs | 1,147 µs | 3.1x |
| service identity, a name the leaf holds | 146 ns | 597 ns | 616 ns | 4.1x |
| x509-limbo, every case (9,807; 2026-12-02, with revocation) | 621 ms | 2,141 ms | - | 3.4x |
| x509-limbo's pathological cases (11) | 1.64 ms | 23.7 ms | - | 14x |
| TLS handshake, the chain validated (2026-12-02) | 776 µs | 2,627 µs | 2,824 µs | 3.2x |

## Revocation

| Case (2026-12-02/03) | HttpAsm | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| a CRL of 10,000 entries into a store (read, indexed, sorted) | 2.71 ms | 9.09 ms | 9.67 ms | 3.4x |
| path validation with both CRLs consulted | 224 µs | 904 µs | 1,110 µs | 4.0x |
| a CRL lookup, a serial it lists | 166 ns | 71 ns | - | **OpenSSL 2.3x faster** |
| a CRL lookup, a serial it does not list | 36.5 ns | - | 44.5 ns | 1.22x |
| an OCSP response read whole | 339 ns | 2,726 ns | 2,722 ns | 8.0x |
| path validation with the leaf's OCSP response | 167 µs | 428 µs | 696 µs | 2.6x |
| TLS handshake, validated, the leaf's staple judged | 555 µs | 2,437 µs | 2,792 µs | 4.5x |
| online verification, two OCSP responses in the cache (2026-12-03) | 186 µs | - | - | the same as given |

**The loss:** a listed serial costs more than twice OpenSSL's, because HttpAsm reads the entry again from the CRL's DER
(about 100 ns), which OpenSSL decoded when it loaded the CRL. Path validation with CRLs is still 4.0x faster: a CRL's
digest is made once, when it joins the store, instead of in every validation (about 290 µs of SHA-256 over a 397 KB
list, which OpenSSL pays each time).

## Transparency and files

| Case | HttpAsm | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| CT: a leaf's two embedded SCTs judged (2026-12-04) | 112 µs | 447 µs | 1.51 ms | 3.98x |
| PKCS #12, OpenSSL 3's default (AES-256, SHA-256 MAC, 2,048 iterations) | 657 µs | 1.04 ms | 2.40 ms | 1.58x |
| PKCS #12, Windows (3DES, SHA-1 MAC, 2,000 iterations) | 866 µs | 1.44 ms | 2.41 ms | 1.65x |
| a CA's certs-only PKCS #7 read | 1.37 µs | 53.5 µs | 291 µs | 39x |
