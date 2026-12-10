# FFDHE and HPKE

## FFDHE

Finite-field Diffie-Hellman over RFC 7919's five named groups - ffdhe2048, 3072, 4096, 6144 and 8192, generator 2 -
for the TLS 1.3 clients and servers that still offer them.

- **The private exponent is the caller's to draw,** at least RFC 7919 appendix A's advised length (225, 275, 325, 375
  and 400 bits for the five groups) and at most p's size. Its length is public - the work follows it - and its value
  is not: the exponentiation is constant time in it, RSA signing's code and frame.
- **Public keys and shared secrets** are p's size in octets, big-endian, left-padded (RFC 9846 4.2.8.1, 7.4.1).
- **A peer's public key is checked:** 1 < Y < p - 1 (RFC 7919 5.1), or TLS ends the handshake with
  illegal_parameter.
- **Stack:** about 49 KiB (RSA signing's frame), wiped before a call returns.

FFDHE is TLS 1.3's alone in HttpAsm: TLS 1.2's finite-field exchange is forbidden (RFC 10015). The prime tables are
generated from RFC 7919's text and checked (`specs/ffdhe.cs`).

## HPKE

Hybrid Public Key Encryption (RFC 9180): a sender encrypts to a recipient's public key. One setup gives the
encapsulated key to send and a context whose AEAD seals messages under a running sequence of nonces and exports
secrets; the recipient sets up the same context from the encapsulated key and its private key. ECH is its TLS user.

| | Supported |
|---|---|
| KEMs | DHKEM over P-256, P-384, P-521, X25519 and X448, each on its own HKDF |
| KDFs | HKDF-SHA256, -SHA384, -SHA512 |
| AEADs | AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, and export-only |
| Modes | base, psk, auth, auth_psk, with every KEM |

Every suite of RFC 9180 7 is there. The labeled HKDF steps are streamed: info, the PSK, its id and an exporter's
context have no length limit but HMAC's. Secrets go through the constant-time curves and HMACs, and every copy on the
functions' stack is wiped before they return (10,432 octets of stack at most).

## Proven by

FFDHE against .NET's BigInteger arithmetic over the primes read from the pinned RFC text, for exponents of every
allowed length. HPKE against every one of the CFRG's 128 vectors, and against a reference written apart from the
library and held to the same vectors, over every suite and mode (5 KEMs × 3 KDFs × 4 AEADs × 4 modes, those the
vectors lack among them), with every refusal; the HPKE fuzzer; ECH handshakes against Go's crypto/tls.
