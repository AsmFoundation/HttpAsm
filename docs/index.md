# HttpAsm

**HTTP/1.1, HTTP/2 and HTTP/3, with QUIC and TLS of its own, written in x86-64 assembly from the RFCs.**

HttpAsm is a networking library: a program links it and calls it through one C ABI, `httpasm.h`, or from
NASM through `httpasm.inc`. Its protocol core does no I/O - bytes go in, bytes and events come out - and
per-core event loops drive it, or a host's own loop, or a test. It belongs to the
[AsmFoundation](https://asmfoundation.github.io/), and [AsmSdk](https://asmfoundation.github.io/AsmSdk/)
builds it.

> [!NOTE]
> **A prerelease.** HttpAsm is in development. Its packages are on nuget.org ([Getting started](guide/getting-started.md)), and
> any version may still change the C ABI and the .NET API. Milestones 1 to 4 are complete, QUIC and HTTP/3 the fourth; the fifth, the
> .NET interfaces, is under way. It runs on Linux x64 only.

## What it implements

| Area | What | The documents |
|---|---|---|
| HTTP | HTTP/1.1, HTTP/2 with HPACK, HTTP/3 with QPACK, server push for HTTP/2 and HTTP/3, Alt-Svc | RFC 9110, 9112, 9113, 7541, 9114, 9204, 7838 |
| What a client does with an answer | Redirects, cookies, Basic and Digest authentication, content codings; the way through HTTP and SOCKS proxies | RFC 3986, 6265, 7616, 7617, 1928, 1929 |
| QUIC | Versions 1 and 2, both roles: the handshake, streams and datagrams, connection IDs and migration, path MTU discovery, loss recovery, NewReno and CUBIC with HyStart++, Careful Resume | RFC 9000, 9001, 9002, 8999, 9368, 9369, 9287, 9221, 8899, 9438, 9406, 9959 |
| TLS | TLS 1.3 both roles, with resumption, 0-RTT, the post-quantum hybrids, Encrypted Client Hello, certificate compression, delegated credentials and the key log; TLS 1.2 within RFC 9325's bounds | RFC 9846, 10024, 9849, 9180, 8879, 9345, 9850, 5246, 7627, 9325, and more |
| Certificates | X.509 path building and validation, service identity, CRLs and OCSP (stapled, supplied or fetched), Certificate Transparency, PKCS #12, every key format | RFC 5280, 9618, 9525, 6960, 6962, PKCS #12, and more |
| Cryptography | SHA-1, SHA-2, SHA-3, HMAC, HKDF, PBKDF2, AES-GCM, AES-CBC, ChaCha20-Poly1305, X25519, X448, the NIST curves, Ed25519, Ed448, RSA, ML-KEM, FFDHE, HPKE | FIPS 180-4, 197, 202, 203, SP 800-38D, RFC 8439, 7748, 8032, 8017, 7919, 9180 |
| Codecs | DEFLATE, zlib and gzip, Brotli, Zstandard | RFC 1950, 1951, 1952, 7932, 8878 |

Every routine that handles a secret runs in constant time, and the hot routines have faster versions beside
their baseline (SSE4.2, AVX2, AVX-512, AES-NI, VAES, carry-less multiplication, the SHA extensions, ADX):
the CPU's features are read once, when the library loads, and each routine's entry jumps to its best
version. See [CPU tiers](architecture/cpu-tiers.md).

## How it is proven

Every MUST, SHOULD and MAY of those documents is a row of a registry, proven by a test that names it or
deferred with a written reason. Beside the registry: h2spec, BoGo and tlsfuzzer; x509-limbo and Wycheproof;
interop with curl, OpenSSL, GnuTLS, BoringSSL, rustls, nginx, h2o, Chromium, Firefox and Schannel; a
fuzzer for every parser at every CPU tier; constant time under valgrind; a coverage gate over every branch edge; mutation
testing; every allocation and system call failed in turn. See [Proof](proof/index.md).

## Where to go

- **[Docs](guide/index.md):** what HttpAsm is, getting started, serving and fetching over each protocol.
- **[Examples](examples/index.md):** whole programs, explained.
- **[Reference](reference/index.md):** the C ABI, area by area.
- **[Architecture](architecture/index.md):** how each part works, and why it was built that way.
- **[Proof](proof/index.md):** how each claim is checked, and the registry document by document.
- **[Benchmarks](benchmarks/index.md):** how HttpAsm is measured, and the results.
- **[Articles](articles/index.md):** the stories behind some of the decisions.

## License

Apache-2.0. The RFC files HttpAsm's registry is built from are the RFC Editor's unmodified copies of IETF
documents, under the IETF Trust's legal provisions (BCP 78).
