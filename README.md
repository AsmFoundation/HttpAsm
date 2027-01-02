<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/httpasm-dark.svg">
    <img src="docs/images/httpasm.svg" alt="HttpAsm" width="92" height="97">
  </picture>
</p>

<h1 align="center">HttpAsm</h1>

<p align="center">
  <strong>Extreme performance HTTP and networking library</strong>
</p>

<p align="center">
  <a href="https://github.com/AsmFoundation/HttpAsm/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/AsmFoundation/HttpAsm/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://www.nuget.org/packages/HttpAsm.Net.Http"><img alt="NuGet: HttpAsm.Net.Http" src="https://img.shields.io/nuget/vpre/HttpAsm.Net.Http.svg?label=HttpAsm.Net.Http"></a>
  <img alt="Platforms: Linux, Windows, macOS" src="https://img.shields.io/badge/platform-Linux%20%C2%B7%20Windows%20%C2%B7%20macOS-0e7490.svg">
  <img alt="Architectures: x86-64, ARM64" src="https://img.shields.io/badge/arch-x86--64%20%C2%B7%20ARM64-0e7490.svg">
  <a href="https://github.com/summerwind/h2spec"><img alt="h2spec: 146 of 146" src="https://img.shields.io/badge/h2spec-146%2F146-2da44e.svg"></a>
  <a href="#security-review-with-claude-mythos"><img alt="Security review: Claude Mythos" src="https://img.shields.io/badge/security%20review-Claude%20Mythos-D97757.svg?logo=claude&logoColor=white"></a>
  <a href="benchmarks/README.md"><img alt="Benchmarks" src="https://img.shields.io/badge/benchmarks-results-06706d.svg"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-007ec6.svg"></a>
</p>

<p align="center">
  HttpAsm is an HTTP and networking library written in assembly, for x86-64 and ARM64<br>
  on Linux, Windows and macOS: HTTP/1.1, HTTP/2 and HTTP/3, client and server, over QUIC<br>
  and TLS 1.2 and 1.3 of its own. One C ABI serves C, C++, .NET, Python, Rust, Go, Zig<br>
  and NASM programs alike.
</p>

<p align="center">
  HttpAsm's compatibility target is <strong>the RFCs</strong>, read from the RFC Editor's own files, and it is held to<br>
  <strong>parity with six enterprise languages</strong>: its client and server are tested against the HTTP and TLS stacks<br>
  of C#, C, Rust, Python, Java and Go. Every MUST, SHOULD and MAY is a row of the <a href="specs/requirements.tsv">requirement registry</a><br>
  that a test names; where a stack and an RFC differ, the RFC is the source of truth and HttpAsm aligns.
</p>

## What is HttpAsm?

HttpAsm is a library, not a server program: a program links it and calls it through one C ABI,
[`include/httpasm.h`](src/HttpAsm/include/httpasm.h) (and
[`httpasm.inc`](src/HttpAsm/include/httpasm.inc) for NASM).
[AsmSdk](https://asmfoundation.github.io/AsmSdk/), which builds it, takes it to every language
AsmSdk serves: C#, F# and Visual Basic reference it as a .NET package and call it through the
bindings AsmSdk generates, and C, C++, Python, Rust, Go and Zig call it through its C header. Its
protocol core does no I/O: bytes go in, and bytes and events come out. Per-core event loops drive
it, and so can a host's own loop or a test. It belongs to the
[AsmFoundation](https://github.com/AsmFoundation) family, next to
[KvAsm](https://github.com/AsmFoundation/KvAsm) and [GrpcAsm](https://github.com/AsmFoundation/GrpcAsm).

## The stack

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/stack-dark.svg">
    <img src="docs/images/stack.svg" alt="HttpAsm's stack: the C ABI, .NET and Python over HTTP/1.1, HTTP/2 and HTTP/3, over TLS 1.2, TLS 1.3 and QUIC, over the certificates and the cryptography in assembly, on x86-64 and ARM64 with Linux, Windows and macOS" width="800">
  </picture>
</p>

## Features

- **HTTP/1.1** - both directions: RFC 9112's request and status lines, field lines, chunked
  bodies and pipelining, and section 6.3's request-smuggling defenses, held to 1,671 published
  smuggling requests.
- **HTTP/2** - client and server: frames, streams, flow control, HPACK (its Huffman code
  generated from RFC 7541) and server push; h2c, and h2 by ALPN;
  [h2spec](https://github.com/summerwind/h2spec) 146/146, and 25 floods served or cut
  with ENHANCE_YOUR_CALM.
- **HTTP/3 and QUIC** - client and server: QUIC's transport, its TLS handshake and its loss
  recovery (RFC 9000, 9001, 9002), HTTP/3 and QPACK (RFC 9114, 9204), and server push built once
  for HTTP/2 and HTTP/3.
- **TLS 1.3 and 1.2** - both roles, on cryptography of its own. TLS 1.3 (RFC 9846) with
  resumption and 0-RTT behind a replay filter, post-handshake authentication,
  [Encrypted Client Hello](https://www.rfc-editor.org/rfc/rfc9849), certificate compression
  (zlib, Brotli, Zstandard: each codec its own), delegated credentials, the key log and the
  post-quantum hybrids X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024; TLS 1.2 within
  RFC 9325's bounds: ECDHE with AEAD suites, the extended master secret. Sans-I/O: the caller's
  memory, random source and clock.
- **Certificates** - both TLS roles validate the peer's chain against a trust store (the
  system's or the caller's) as the handshake goes, each failure ending it with its alert: X.509
  path building over whatever the peer sends (RFC 4158's search) and
  path validation (RFC 5280, with RFC 9618's policy graph), server identity (RFC 9525), OCSP
  and CRLs stapled, supplied or fetched, Certificate Transparency's SCTs, PKCS #12 files, and
  the keys' formats (PEM, PKCS #8, PKCS #1, SEC1).
- **Cryptography** - SHA-1, SHA-2, SHA-3, HMAC, HKDF, PBKDF2, AES-GCM and AES-CBC,
  ChaCha20-Poly1305, X25519, X448, ECDH and ECDSA on P-256/384/521, Ed25519, Ed448, RSA, ML-KEM
  and FFDHE; held to NIST's and Wycheproof's vectors, checked for constant time under valgrind
  and timed by dudect.
- **For every consumer** - a worker per core; handlers answer at once, or later from any
  thread; slow clients cut by a minimum data rate. C and NASM call the C ABI; .NET gets an
  ASP.NET Core server and an `HttpClient` handler; Python gets ASGI.
- **CPU Acceleration** - Every platform's fastest path - x86-64 and ARM64, on Linux, Windows and
  macOS: every accelerated routine (SSE2 to AVX-512, AES-NI, VAES and the SHA extensions on
  x86-64; NEON and the cryptography extensions on ARM64) has a plain version beside it, chosen
  once at load; `HTTPASM_CPU` caps the tier.

> [!WARNING]
> **Footguns.** 0-RTT data is replayable: the handler sees `HTTPASM_REQUEST_EARLY_DATA` and
> should act on it only where doing it twice is harmless. The key log hands out every secret: a
> build with `HttpAsmNoKeyLog=true` cannot log at all.

## How it is proven

| Check | Result | What it covers |
|---|---|---|
| The requirement registry | 5,678 requirements, 103 documents | every row proven by a test that names it, or deferred with a reason; HTTP caching's 108 are open |
| [h2spec](https://github.com/summerwind/h2spec) | 146 of 146 | HTTP/2, in cleartext and over TLS |
| [h3spec](https://github.com/kazu-yamamoto/h3spec) | 83 of 86 run, none fails | HTTP/3 and QUIC; the other three are skipped, each with its reason |
| BoGo (BoringSSL's runner) | about 1,080 pass, none fails | TLS, both roles |
| tlsfuzzer | every script passes | the TLS server: about 46,000 scripted probes a run |
| RFC 8448 | five traces, octet for octet | the key schedule, records and handshakes, where RFC 9846 still holds them |
| Interop | every case passes | curl, OpenSSL, GnuTLS, BoringSSL, rustls, nginx, h2o, Chromium, Firefox; over QUIC msquic and aioquic too |
| [The QUIC interop runner](https://github.com/quic-interop/quic-interop-runner) | both roles | against 16 clients and 17 servers, every case; the cause of each failure is on record |
| .NET's own tests | 3,606 of 4,313 | .NET's tests of its `HttpClient` handler, run over HttpAsm's; each of the others has its reason in writing |
| gRPC's own tests | 441 of 449 | grpc-dotnet's functional tests over HttpAsm's `HttpClient` handler, over HTTP/2 and again over HTTP/3; the others likewise |
| [x509-limbo](https://github.com/C2SP/x509-limbo) | 9,778 of 9,807 as expected | X.509 path validation and revocation by CRLs; the other 29 are decisions on record, and every verdict that differs from OpenSSL 3.5.9's is explained |
| Public chains | 20 servers, 112 roots | real Web PKI chains and Ubuntu's root bundle, under the default rules and RFC 5280's profile |
| Fuzzing | 81 fuzzers | every parser, at every CPU tier, against a guard page; whole clients and servers against a hostile peer; QUIC's and HTTP/3's 13 ran 3.4 billion inputs |
| Floods and smuggling | 25 floods, 1,671 requests | every published HTTP/2 flood; defparam's and PortSwigger's mutations |
| Hostile servers | 194 published faults of 16 HTTP clients | each asked of the `HttpClient` handler, beside the test that holds it; and servers and proxies that lie at random |
| Faults | every allocation, 36 system calls | each failed in turn: no crash, hang or spin |
| Constant time | valgrind and dudect | every function that takes a secret |
| Coverage gate | every block and branch edge | runs, or is listed with the reason it cannot |

The suite runs at every CPU tier the machine has; every multi-version routine also runs under
Intel SDE's AVX-512 where the CPU has none.

## Security review with Claude Mythos

HttpAsm's code is reviewed with [Claude Mythos](https://www.anthropic.com/claude/mythos),
Anthropic's model for cyber defense, through Anthropic's
[Cyber Verification Program](https://support.claude.com/en/articles/14604842-cyber-verification-program).
Claude Mythos reads the assembly, the parsers and the cryptography the way an attacker would, to
find vulnerabilities before a release does. Each finding is fixed, and a test that reproduces it
joins the suite, beside the fuzzers, the coverage gate and the conformance suites above.

## Performance

HttpAsm's first prerelease on an Intel Core i9-13900K under WSL2 (Linux 5.15), 2026-12-29, the
servers and the load generators on separate CPUs of the same machine: the medians of 12 starts of
each server in cleartext and of 5 rounds over TLS, CPU time per request being the measure
(requests a second follow the load generator as much as the server). Absolute numbers depend on
the machine: compare within a row. [benchmarks/README.md](benchmarks/README.md) has every run,
its method and the candidates it rejected.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/performance-dark.svg">
    <img src="docs/images/performance.svg" alt="Server CPU per request relative to HttpAsm's (1x): nginx 1.24 from 1.81x to 9.98x, h2o 2.2.5 from 1.35x to 15.3x" width="800">
  </picture>
</p>

Cleartext: four workers each. HTTPS: one worker each, TLS 1.3 with X25519, ECDSA P-256 and
AES-128-GCM. In one process, the TLS engine does 3.0x OpenSSL 3.5.9's handshakes, 2.9x its
resumptions and 1.72x its AES-128-GCM records (2026-12-01); over TLS 1.2, 2.5x its handshakes and
4.5x its resumptions (2026-12-04).

Under .NET, on four cores for either side of the same machine: an ASP.NET Core application answers
1.5x to 2.8x as many requests a second on HttpAsm as on Kestrel, and an `HttpClient` gets
1.0x to 1.5x as many small answers as with .NET's own handler, by the protocol
([C# and assembly on four cores](https://asmfoundation.github.io/HttpAsm/benchmarks/four-cores.html)).

## Quick start

An `HttpClient` over HTTP/1.1, HTTP/2 and HTTP/3:

```bash
dotnet add package HttpAsm.Net.Http --prerelease
```

```csharp
using HttpAsm.Net.Http;

using var client = new HttpClient(new HttpAsmHandler());
Console.WriteLine(await client.GetStringAsync("https://example.com/"));
```

[HttpAsm.Extensions.Http](https://www.nuget.org/packages/HttpAsm.Extensions.Http) brings it to
`IHttpClientFactory`, and [HttpAsm.AspNetCore.Kestrel](https://www.nuget.org/packages/HttpAsm.AspNetCore.Kestrel)
puts an ASP.NET Core application on HttpAsm's workers.

In C, a server answering every request "Hello, World!", over HTTP/1.1 and HTTP/2 alike:

```c
// hello.c
#include <httpasm.h>
#include <stdio.h>
#include <unistd.h>

static void hello(void *context, httpasm_exchange *exchange)
{
    static const httpasm_field type = {
        .name = (const uint8_t *)"Content-Type", .name_length = 12,
        .value = (const uint8_t *)"text/plain", .value_length = 10,
    };
    httpasm_exchange_respond(exchange, 200, &type, 1, (const uint8_t *)"Hello, World!", 13);
}

int main(void)
{
    httpasm_server_options options = { .handler = hello, .port = 8080 };
    httpasm_server *server = httpasm_server_create(&options, NULL);
    if (server == NULL || httpasm_server_start(server) != 0)
        return 1;
    printf("listening on port %u\n", httpasm_server_port(server));
    pause();                                /* serve until the process is stopped */
}
```

The package [HttpAsm](https://www.nuget.org/packages/HttpAsm) has the headers and the library:

```bash
httpasm=~/.nuget/packages/httpasm/<version>
cc hello.c -I $httpasm/include -L $httpasm/runtimes/linux-x64/native -lhttpasm \
    -Wl,-rpath,$httpasm/runtimes/linux-x64/native -o hello
```

Handlers may also answer later, from any thread (`httpasm_exchange_defer`), and a `tls`
configuration in the options makes the same server HTTPS. Every function is documented in
[`include/httpasm.h`](src/HttpAsm/include/httpasm.h).

## Build and test

AsmSdk builds HttpAsm with `dotnet build` from Windows, macOS or Linux, for each of them on
x86-64 and ARM64.

```bash
dotnet build HttpAsm.slnx                          # the library, the sample and the tests
tests/run-linux.sh Release                         # every test, at every CPU tier, on both Linux backends
benchmarks/bench.sh --quick                        # single-thread routines, every tier, the rivals
tests/coverage/run.sh                              # every block and branch edge, and the gate
```

`HTTPASM_CPU` caps the library's CPU tier in any program, as `OPENSSL_ia32cap` does for OpenSSL:
`v1` is the plain version. The fuzzers, the constant-time checks, BoGo, tlsfuzzer and the interop
suite each have their `run.sh`: [docs/DESIGN.md](docs/DESIGN.md) lists them all.

## Documentation

- **Start here** - [The design](docs/DESIGN.md) ·
  [The C ABI (`httpasm.h`)](src/HttpAsm/include/httpasm.h) ·
  [The NASM include](src/HttpAsm/include/httpasm.inc)
- **Examples** - [Hello in C](#quick-start) · [Hello in NASM](samples/Hello/hello.asm) · an
  AsmSdk library called from [C#](https://github.com/AsmFoundation/AsmSdk/tree/main/samples/Crc32C.Net),
  [C++](https://github.com/AsmFoundation/AsmSdk/tree/main/samples/callers/cpp),
  [Python](https://github.com/AsmFoundation/AsmSdk/tree/main/samples/callers/python),
  [Rust](https://github.com/AsmFoundation/AsmSdk/tree/main/samples/callers/rust),
  [Go](https://github.com/AsmFoundation/AsmSdk/tree/main/samples/callers/go) and
  [Zig](https://github.com/AsmFoundation/AsmSdk/tree/main/samples/callers/zig) ·
  [AsmSdk's walkthroughs](https://asmfoundation.github.io/AsmSdk/examples/index.html)
- **Evidence** - [Benchmarks and their method](benchmarks/README.md) ·
  [The requirement registry](specs/requirements.tsv)
- **Building assembly** - [AsmSdk's documentation](https://asmfoundation.github.io/AsmSdk/)

## License

Apache-2.0 - see [LICENSE](LICENSE). The files under `specs/rfc/` are the RFC Editor's unmodified
copies of IETF documents, under the IETF Trust's legal provisions (BCP 78).

## Related AsmFoundation projects

- [AsmSdk](https://github.com/AsmFoundation/AsmSdk) - the MSBuild SDK that builds HttpAsm:
  assembly projects next to `.csproj`
- [KvAsm](https://github.com/AsmFoundation/KvAsm) - a gRPC key-value server in assembly
- [GrpcAsm](https://github.com/AsmFoundation/GrpcAsm) - a gRPC server and client in assembly
- [AsmFoundation](https://asmfoundation.github.io) - Free Open Source Assembly Software
