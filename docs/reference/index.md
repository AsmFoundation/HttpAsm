# Reference

The C ABI of `libhttpasm.so`, section by section, as `httpasm.h` declares it: every function, structure and callback
with its contract - what it takes, what it returns, what it refuses, its footguns - in the header's own words. 559 functions and 160 types in 65 sections.

> [!NOTE]
> **Not released yet.** The ABI's version is 0 (`httpasm_abi_version`), and nothing is promised before the first
> release: check the version against the header a program was compiled with.

## Conventions

- **System V AMD64**, Linux x64. Every function is `httpasm_*`; nothing else is exported.
- **Structures have fixed layouts.** `httpasm_struct_size(id)` returns each one's size (see [the library](library.md#httpasm_struct_size)),
  so a binding checks its own copies.
- **No function allocates unless it says so.** Parsers fill the caller's structures, with pointers into the caller's
  buffers, valid while those are.
- **Errors are negative:** `-errno` for the system's failures, `-(HTTPASM_ERROR_RULE + rule)` for an HTTP rule,
  `HTTPASM_ERROR_TLS_ALERT + alert` for TLS, and each protocol's own codes negated.
- **Footguns are marked** `Footgun:` in the comments.

## Basics

| Section | Declares |
|---|---|
| [Structures](structures.md) | no function, 7 types |
| [The library](library.md) | 2 functions, no type |
| [Addresses](addresses.md) | no function, 1 type |
| [CPU tiers](cpu.md) | 3 functions, no type |
| [Randomness](random.md) | 1 function, no type |
| [Known fields](fields.md) | the ids of `httpasm_fields.h` |
| [NASM](nasm.md) | `httpasm.inc` for assembly programs |

## HTTP

| Section | Declares |
|---|---|
| [Field rules](field-rules.md) | 5 functions, 1 type |
| [Authentication](authentication.md) | 22 functions, 4 types |
| [HTTP/1.1](http1.md) | 8 functions, no type |
| [HPACK](hpack.md) | 8 functions, 1 type |
| [HTTP/2](http2.md) | 6 functions, no type |
| [QPACK](qpack.md) | 17 functions, 2 types |
| [HTTP/3](http3.md) | 7 functions, 3 types |
| [Redirects](redirects.md) | 3 functions, 4 types |
| [Cookies](cookies.md) | 14 functions, 7 types |

## Server and client

| Section | Declares |
|---|---|
| [The server](server.md) | 19 functions, 6 types |
| [The client](client.md) | 14 functions, 2 types |
| [SOCKS](socks.md) | 2 functions, 1 type |
| [Upstreams](upstreams.md) | 18 functions, 16 types |
| [The proxy](proxy.md) | 5 functions, 5 types |

## QUIC

| Section | Declares |
|---|---|
| [QUIC: integers and packet protection](quic-protection.md) | 22 functions, 2 types |
| [QUIC: codecs](quic-codecs.md) | 9 functions, 3 types |
| [QUIC: the connection](quic-connection.md) | 35 functions, 7 types |

## TLS

| Section | Declares |
|---|---|
| [TLS 1.3: key schedule and records](tls13-records.md) | 10 functions, 1 type |
| [TLS 1.2: records and key schedule](tls12-records.md) | 17 functions, 2 types |
| [The TLS engine](tls-engine.md) | 24 functions, 17 types |
| [TLS: QUIC's mode](tls-quic.md) | 9 functions, no type |
| [TLS: the engines' validation](tls-validation.md) | 11 functions, no type |
| [HPKE](hpke.md) | 8 functions, 2 types |

## Certificates

| Section | Declares |
|---|---|
| [ASN.1](asn1.md) | 5 functions, 1 type |
| [PEM](pem.md) | 2 functions, 1 type |
| [The DER writer](der.md) | 18 functions, 1 type |
| [Private keys](private-keys.md) | 1 function, 1 type |
| [Certificates](certificates.md) | 4 functions, 2 types |
| [Names](names.md) | 4 functions, no type |
| [Certificate extensions](extensions.md) | 7 functions, 6 types |
| [CRLs](crls.md) | 4 functions, 4 types |
| [OCSP](ocsp.md) | 2 functions, 3 types |
| [URIs to fetch](uris.md) | 3 functions, 1 type |
| [Signatures](signatures.md) | 2 functions, no type |
| [Trust stores](trust-stores.md) | 11 functions, 3 types |
| [CRL stores](crl-stores.md) | 10 functions, 4 types |
| [Path validation](path-validation.md) | 2 functions, 3 types |
| [Path building](path-building.md) | 2 functions, 2 types |
| [Service identity](identity.md) | 4 functions, no type |
| [Certificate Transparency](ct.md) | 5 functions, 6 types |
| [PKCS #12](pkcs12.md) | 6 functions, 1 type |
| [Fetching](fetching.md) | 4 functions, 3 types |
| [Online verification](online.md) | 7 functions, 3 types |

## Cryptography

| Section | Declares |
|---|---|
| [Hashes](hashes.md) | 43 functions, 5 types |
| [MACs and key derivation](macs.md) | 41 functions, 7 types |
| [AES](aes.md) | 6 functions, 1 type |
| [AES-GCM](aes-gcm.md) | 3 functions, 1 type |
| [ChaCha20-Poly1305](chacha20-poly1305.md) | 4 functions, no type |
| [X25519](x25519.md) | 2 functions, no type |
| [X448](x448.md) | 2 functions, no type |
| [P-256](p256.md) | 4 functions, no type |
| [P-384](p384.md) | 4 functions, no type |
| [P-521](p521.md) | 4 functions, no type |
| [Ed25519](ed25519.md) | 4 functions, 1 type |
| [Ed448](ed448.md) | 4 functions, 1 type |
| [ML-KEM](ml-kem.md) | 9 functions, no type |
| [FFDHE](ffdhe.md) | 3 functions, no type |
| [RSA](rsa.md) | 6 functions, 3 types |

## Compression

| Section | Declares |
|---|---|
| [Compression](compression.md) | 11 functions, no type |
| [Content codings](content-codings.md) | 7 functions, 2 types |
