# The registry, document by document

Each document HttpAsm implements is pinned by its SHA-256, and every MUST, SHOULD and MAY in its text, with each grammar block, is a row of the requirement registry. A row is proven by a test that names it, deferred by a rule that gives its reason, or open. These pages are written by `specs/pages.cs` from the registry, the tests' names and the deferral rules, and change only when those do.

**In all:** 103 documents, 5,678 rows: 3,212 proven, 2,358 deferred, 108 open. 13 documents give no rows: test data proves them.

## Milestone 1: HTTP/1.1 and HTTP/2

| Document | Title | Rows | Proven | Deferred | Open |
|---|---|---:|---:|---:|---:|
| [RFC 9110](rfc9110.md) | HTTP Semantics | 509 | 120 | 389 | 0 |
| [RFC 9112](rfc9112.md) | HTTP/1.1 | 160 | 118 | 42 | 0 |
| [RFC 9113](rfc9113.md) | HTTP/2 | 302 | 230 | 72 | 0 |
| [RFC 7541](rfc7541.md) | HPACK: Header Compression for HTTP/2 | 20 | 20 | 0 | 0 |
| [RFC 6585](rfc6585.md) | Additional HTTP Status Codes | 12 | 2 | 10 | 0 |
| **All** | | **1,003** | **490** | **513** | **0** |

## Milestone 2: TLS 1.3 and cryptography

| Document | Title | Rows | Proven | Deferred | Open |
|---|---|---:|---:|---:|---:|
| [RFC 9846](rfc9846.md) | The Transport Layer Security (TLS) Protocol Version 1.3 | 500 | 372 | 128 | 0 |
| [RFC 8448](rfc8448.md) | Example Handshake Traces for TLS 1.3 | 0 | 0 | 0 | 0 |
| [RFC 10024](rfc10024.md) | Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3 | 5 | 4 | 1 | 0 |
| [RFC 9963](rfc9963.md) | Legacy RSASSA-PKCS1-v1\_5 Code Points for TLS 1.3 | 10 | 9 | 1 | 0 |
| [RFC 8449](rfc8449.md) | Record Size Limit Extension for TLS | 16 | 11 | 5 | 0 |
| [RFC 7301](rfc7301.md) | Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension | 13 | 11 | 2 | 0 |
| [RFC 6066](rfc6066.md) | Transport Layer Security (TLS) Extensions: Extension Definitions | 79 | 28 | 51 | 0 |
| [RFC 7919](rfc7919.md) | Negotiated Finite Field Diffie-Hellman Ephemeral Parameters for Transport Layer Security (TLS) | 40 | 6 | 34 | 0 |
| [RFC 9849](rfc9849.md) | TLS Encrypted Client Hello | 132 | 102 | 30 | 0 |
| [RFC 9180](rfc9180.md) | Hybrid Public Key Encryption | 57 | 33 | 24 | 0 |
| [RFC 9149](rfc9149.md) | TLS Ticket Requests | 14 | 10 | 4 | 0 |
| [RFC 9850](rfc9850.md) | The SSLKEYLOGFILE Format for TLS | 8 | 4 | 4 | 0 |
| [RFC 9345](rfc9345.md) | Delegated Credentials for TLS and DTLS | 33 | 29 | 4 | 0 |
| [RFC 8879](rfc8879.md) | TLS Certificate Compression | 16 | 16 | 0 | 0 |
| [RFC 1950](rfc1950.md) | ZLIB Compressed Data Format Specification version 3.3 | 0 | 0 | 0 | 0 |
| [RFC 1951](rfc1951.md) | DEFLATE Compressed Data Format Specification version 1.3 | 0 | 0 | 0 | 0 |
| [RFC 7932](rfc7932.md) | Brotli Compressed Data Format | 0 | 0 | 0 | 0 |
| [RFC 8878](rfc8878.md) | Zstandard Compression and the 'application/zstd' Media Type | 0 | 0 | 0 | 0 |
| [RFC 7748](rfc7748.md) | Elliptic Curves for Security | 10 | 6 | 4 | 0 |
| [RFC 8032](rfc8032.md) | Edwards-Curve Digital Signature Algorithm (EdDSA) | 11 | 0 | 11 | 0 |
| [RFC 8439](rfc8439.md) | ChaCha20 and Poly1305 for IETF Protocols | 12 | 6 | 6 | 0 |
| [RFC 5869](rfc5869.md) | HMAC-based Extract-and-Expand Key Derivation Function (HKDF) | 2 | 2 | 0 | 0 |
| [RFC 8017](rfc8017.md) | PKCS #1: RSA Cryptography Specifications Version 2.2 | 57 | 29 | 28 | 0 |
| [RFC 6979](rfc6979.md) | Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA) | 5 | 0 | 5 | 0 |
| [X.690](x690.md) | ITU-T X.690 (02/2021): ASN.1 encoding rules: BER, CER and DER | 75 | 74 | 1 | 0 |
| [RFC 7468](rfc7468.md) | Textual Encodings of PKIX, PKCS, and CMS Structures | 36 | 21 | 15 | 0 |
| [RFC 5958](rfc5958.md) | Asymmetric Key Packages | 16 | 10 | 6 | 0 |
| [RFC 5915](rfc5915.md) | Elliptic Curve Private Key Structure | 12 | 9 | 3 | 0 |
| [RFC 5480](rfc5480.md) | Elliptic Curve Cryptography Subject Public Key Information | 27 | 13 | 14 | 0 |
| [RFC 8410](rfc8410.md) | Algorithm Identifiers for Ed25519, Ed448, X25519, and X448 for Use in the Internet X.509 Public Key Infrastructure | 10 | 5 | 5 | 0 |
| [RFC 4055](rfc4055.md) | Additional Algorithms and Identifiers for RSA Cryptography for use in the Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile | 93 | 35 | 58 | 0 |
| **All** | | **1,289** | **845** | **444** | **0** |

## Milestone 3: TLS 1.2 and certificates

| Document | Title | Rows | Proven | Deferred | Open |
|---|---|---:|---:|---:|---:|
| [RFC 5280](rfc5280.md) | Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile | 532 | 298 | 234 | 0 |
| [RFC 6818](rfc6818.md) | Updates to the Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile | 16 | 0 | 16 | 0 |
| [RFC 4518](rfc4518.md) | Lightweight Directory Access Protocol (LDAP): Internationalized String Preparation | 2 | 1 | 1 | 0 |
| [RFC 3454](rfc3454.md) | Preparation of Internationalized Strings ("stringprep") | 48 | 16 | 32 | 0 |
| [UnicodeData.txt 3.2.0](unicode32-data.md) | The Unicode Character Database 3.2.0: UnicodeData.txt | 0 | 0 | 0 | 0 |
| [CompositionExclusions.txt 3.2.0](unicode32-exclusions.md) | The Unicode Character Database 3.2.0: CompositionExclusions.txt | 0 | 0 | 0 | 0 |
| [RFC 9549](rfc9549.md) | Internationalization Updates to RFC 5280 | 16 | 4 | 12 | 0 |
| [RFC 9598](rfc9598.md) | Internationalized Email Addresses in X.509 Certificates | 21 | 4 | 17 | 0 |
| [RFC 9608](rfc9608.md) | No Revocation Available for X.509 Public Key Certificates | 11 | 8 | 3 | 0 |
| [RFC 9618](rfc9618.md) | Updates to X.509 Policy Validation | 15 | 9 | 6 | 0 |
| [RFC 9925](rfc9925.md) | Unsigned X.509 Certificates | 18 | 7 | 11 | 0 |
| [RFC 10007](rfc10007.md) | Clarification to Processing Key Usage Values During Certificate Revocation List (CRL) Validation | 5 | 3 | 2 | 0 |
| [RFC 9525](rfc9525.md) | Service Identity in TLS | 61 | 20 | 41 | 0 |
| [RFC 7292](rfc7292.md) | PKCS #12: Personal Information Exchange Syntax v1.1 | 4 | 4 | 0 | 0 |
| [RFC 9879](rfc9879.md) | Use of Password-Based Message Authentication Code 1 (PBMAC1) in PKCS #12 Syntax | 25 | 25 | 0 | 0 |
| [RFC 8018](rfc8018.md) | PKCS #5: Password-Based Cryptography Specification Version 2.1 | 7 | 7 | 0 | 0 |
| [RFC 2268](rfc2268.md) | A Description of the RC2(r) Encryption Algorithm | 0 | 0 | 0 | 0 |
| [RFC 6960](rfc6960.md) | X.509 Internet Public Key Infrastructure Online Certificate Status Protocol - OCSP | 131 | 79 | 52 | 0 |
| [RFC 9654](rfc9654.md) | Online Certificate Status Protocol (OCSP) Nonce Extension | 6 | 2 | 4 | 0 |
| [RFC 9919](rfc9919.md) | The Lightweight Online Certificate Status Protocol (OCSP) Profile for High-Volume Environments | 92 | 61 | 31 | 0 |
| [RFC 6962](rfc6962.md) | Certificate Transparency | 49 | 12 | 37 | 0 |
| [RFC 9162](rfc9162.md) | Certificate Transparency Version 2.0 | 138 | 0 | 138 | 0 |
| [RFC 5246](rfc5246.md) | The Transport Layer Security (TLS) Protocol Version 1.2 | 195 | 92 | 103 | 0 |
| [RFC 7627](rfc7627.md) | Transport Layer Security (TLS) Session Hash and Extended Master Secret Extension | 27 | 15 | 12 | 0 |
| [RFC 8422](rfc8422.md) | Elliptic Curve Cryptography (ECC) Cipher Suites for Transport Layer Security (TLS) Versions 1.2 and Earlier | 54 | 44 | 10 | 0 |
| [RFC 5288](rfc5288.md) | AES Galois Counter Mode (GCM) Cipher Suites for TLS | 12 | 10 | 2 | 0 |
| [RFC 5289](rfc5289.md) | TLS Elliptic Curve Cipher Suites with SHA-256/384 and AES Galois Counter Mode (GCM) | 2 | 1 | 1 | 0 |
| [RFC 7905](rfc7905.md) | ChaCha20-Poly1305 Cipher Suites for Transport Layer Security (TLS) | 0 | 0 | 0 | 0 |
| [RFC 5746](rfc5746.md) | Transport Layer Security (TLS) Renegotiation Indication Extension | 46 | 19 | 27 | 0 |
| [RFC 7685](rfc7685.md) | A Transport Layer Security (TLS) ClientHello Padding Extension | 3 | 1 | 2 | 0 |
| [RFC 9325](rfc9325.md) | Recommendations for Secure Use of Transport Layer Security (TLS) and Datagram Transport Layer Security (DTLS) | 101 | 56 | 45 | 0 |
| [RFC 8996](rfc8996.md) | Deprecating TLS 1.0 and TLS 1.1 | 21 | 16 | 5 | 0 |
| [RFC 9852](rfc9852.md) | New Protocols Using TLS Must Require TLS 1.3 | 9 | 1 | 8 | 0 |
| [RFC 10015](rfc10015.md) | Deprecating Obsolete Key Exchange Methods in TLS 1.2 and DTLS 1.2 | 20 | 11 | 9 | 0 |
| [RFC 9155](rfc9155.md) | Deprecating MD5 and SHA-1 Signature Hashes in TLS 1.2 and DTLS 1.2 | 8 | 8 | 0 | 0 |
| [RFC 9851](rfc9851.md) | TLS 1.2 is in Feature Freeze | 0 | 0 | 0 | 0 |
| **All** | | **1,695** | **834** | **861** | **0** |

## Milestone 4: QUIC and HTTP/3

| Document | Title | Rows | Proven | Deferred | Open |
|---|---|---:|---:|---:|---:|
| [RFC 9000](rfc9000.md) | QUIC: A UDP-Based Multiplexed and Secure Transport | 545 | 418 | 127 | 0 |
| [RFC 9001](rfc9001.md) | Using TLS to Secure QUIC | 127 | 101 | 26 | 0 |
| [RFC 9002](rfc9002.md) | QUIC Loss Detection and Congestion Control | 85 | 65 | 20 | 0 |
| [RFC 9114](rfc9114.md) | HTTP/3 | 260 | 163 | 97 | 0 |
| [RFC 9204](rfc9204.md) | QPACK: Field Compression for HTTP/3 | 48 | 48 | 0 | 0 |
| [RFC 8999](rfc8999.md) | Version-Independent Properties of QUIC | 5 | 5 | 0 | 0 |
| [RFC 9368](rfc9368.md) | Compatible Version Negotiation for QUIC | 52 | 38 | 14 | 0 |
| [RFC 9369](rfc9369.md) | QUIC Version 2 | 16 | 16 | 0 | 0 |
| [RFC 9287](rfc9287.md) | Greasing the QUIC Bit | 9 | 7 | 2 | 0 |
| [RFC 9221](rfc9221.md) | An Unreliable Datagram Extension to QUIC | 23 | 18 | 5 | 0 |
| [RFC 8899](rfc8899.md) | Packetization Layer Path MTU Discovery for Datagram Transports | 87 | 33 | 54 | 0 |
| [RFC 9438](rfc9438.md) | CUBIC for Fast and Long-Distance Networks | 25 | 18 | 7 | 0 |
| [RFC 9406](rfc9406.md) | HyStart++: Modified Slow Start for TCP | 9 | 7 | 2 | 0 |
| [RFC 9959](rfc9959.md) | Careful Resume: Convergence of Congestion Control from Retained State | 19 | 18 | 1 | 0 |
| [RFC 7838](rfc7838.md) | HTTP Alternative Services | 38 | 28 | 10 | 0 |
| [RFC 8470](rfc8470.md) | Using Early Data in HTTP | 28 | 13 | 15 | 0 |
| [RFC 9931](rfc9931.md) | Security Considerations for Optimistic Protocol Transitions in HTTP/1.1 | 9 | 3 | 6 | 0 |
| [RFC 5756](rfc5756.md) | Updates for RSAES-OAEP and RSASSA-PSS Algorithm Parameters | 17 | 1 | 16 | 0 |
| [RFC 8813](rfc8813.md) | Clarifications for Elliptic Curve Cryptography Subject Public Key Information | 2 | 0 | 2 | 0 |
| [RFC 9295](rfc9295.md) | Clarifications for Ed25519, Ed448, X25519, and X448 Algorithm Identifiers | 10 | 0 | 10 | 0 |
| **All** | | **1,414** | **1,000** | **414** | **0** |

## Milestone 5: the .NET interfaces

| Document | Title | Rows | Proven | Deferred | Open |
|---|---|---:|---:|---:|---:|
| [RFC 6265](rfc6265.md) | HTTP State Management Mechanism | 63 | 0 | 63 | 0 |
| [RFC 7616](rfc7616.md) | HTTP Digest Access Authentication | 74 | 37 | 37 | 0 |
| [RFC 7617](rfc7617.md) | The 'Basic' HTTP Authentication Scheme | 10 | 6 | 4 | 0 |
| [RFC 1321](rfc1321.md) | The MD5 Message-Digest Algorithm | 0 | 0 | 0 | 0 |
| [RFC 4559](rfc4559.md) | SPNEGO-based Kerberos and NTLM HTTP Authentication in Microsoft Windows | 1 | 0 | 1 | 0 |
| [RFC 1928](rfc1928.md) | SOCKS Protocol Version 5 | 18 | 0 | 18 | 0 |
| [RFC 1929](rfc1929.md) | Username/Password Authentication for SOCKS V5 | 1 | 0 | 1 | 0 |
| [RFC 1952](rfc1952.md) | GZIP file format specification version 4.3 | 0 | 0 | 0 | 0 |
| [RFC 9659](rfc9659.md) | Window Sizing for Zstandard Content Encoding | 2 | 0 | 2 | 0 |
| [RFC 3986](rfc3986.md) | Uniform Resource Identifier (URI): Generic Syntax | 0 | 0 | 0 | 0 |
| **All** | | **169** | **43** | **126** | **0** |

## Not taken by a milestone yet

| Document | Title | Rows | Proven | Deferred | Open |
|---|---|---:|---:|---:|---:|
| [RFC 9111](rfc9111.md) | HTTP Caching | 108 | 0 | 0 | 108 |
| **All** | | **108** | **0** | **0** | **108** |
