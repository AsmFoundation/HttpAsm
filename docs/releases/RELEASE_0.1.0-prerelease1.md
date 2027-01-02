# HttpAsm 0.1.0-prerelease1 - HTTP/1.1, HTTP/2 and HTTP/3 in Assembly

**There is a newer version: take [0.1.0-prerelease2](https://github.com/AsmFoundation/HttpAsm/releases/tag/v0.1.0-prerelease2).** This one serves an ASP.NET Core application that asks for HTTPS in the clear, without a word, and three more of its faults are about security. All four are mended there.

Five weeks and a thousand commits after its first line, HttpAsm has its first release: HTTP/1.1, HTTP/2 and HTTP/3 in x86-64 assembly, with QUIC, TLS and cryptography of its own.
It is a part of the AsmFoundation: free, open source infrastructure software written in assembly, for any platform, container or programming language. I want it measured, not argued, so every figure below names its run, and the runs that we lose are on the same page.
Change one line in your `HttpClient` and it runs on HttpAsm. This is a prerelease. The client is the part to try hard, the ASP.NET Core server is in its first phase. Break them, and tell me how.

```csharp
using HttpAsm.Net.Http;

using var client = new HttpClient(new HttpAsmHandler());
Console.WriteLine(await client.GetStringAsync("https://example.com/"));
```

### 🧭 Overview
- **4 new NuGet packages:**
  - **[HttpAsm.Net.Http](https://www.nuget.org/packages/HttpAsm.Net.Http/0.1.0-prerelease1)** - an `HttpClient` handler for HTTP/1.1, HTTP/2 and HTTP/3. It follows redirects, keeps cookies, authenticates (Basic, Digest, NTLM, Negotiate), goes through HTTP and SOCKS proxies and decompresses answers, and gRPC's .NET client runs over it.
  - **[HttpAsm.Extensions.Http](https://www.nuget.org/packages/HttpAsm.Extensions.Http/0.1.0-prerelease1)** - the same under `IHttpClientFactory`: `UseHttpAsm()` on a named or typed client.
  - **[HttpAsm.AspNetCore.Kestrel](https://www.nuget.org/packages/HttpAsm.AspNetCore.Kestrel/0.1.0-prerelease1)** - an ASP.NET Core server in Kestrel's place. A first phase to try out: HTTP/1.1 and HTTP/2 in the clear on one IPv4 endpoint, no HTTPS yet.
  - **[HttpAsm](https://www.nuget.org/packages/HttpAsm/0.1.0-prerelease1)** - the library under all three: `libhttpasm.so`, the C header and the NASM include, with servers and clients for all three versions.
- **Four cores of C# beside four cores of assembly**, in requests a second on a Core i9-13900K ([every figure](https://asmfoundation.github.io/HttpAsm/benchmarks/four-cores.html)):
  - ASP.NET Core - the same application answers **1.5x to 2.8x** the requests that it does on Kestrel: 1,070,000 a second over HTTP/1.1 where Kestrel has 454,000, and 3,100,000 over HTTP/2 where it has 1,090,000.
  - HTTP/3 servers - HttpAsm by itself answers 2,370,000 requests a second, Kestrel 189,000. HttpAsm's ASP.NET Core server does not speak HTTP/3 yet.
  - `HttpClient` - **1.5x** the small answers that .NET 10's handler gets over HTTP/1.1 with TLS and over HTTP/3, and over HTTP/2 **2.2x** the answers of 1 MiB. Small requests without TLS are level on this PC, and so are small answers over HTTP/2. Over HTTP/3 one core with HttpAsm gets more done than four with .NET's: 170,000 uploads of 1 KiB a second beside 99,600.
  - C# stays ahead in one of the twenty pairs, answers of 1 MiB over HTTP/3 (0.73x). Four others are level. With a connection for each worker (`Http2ConnectionPerWorker`) HttpAsm does 2.2x to 4.1x what .NET's handler does for 1 MiB over HTTP/2 and HTTP/3.
  - A Xeon of 2013 does a fifth to two thirds of these rates, with HttpAsm ahead by 1.9x to 2.4x under ASP.NET Core and by 1.4x to 2.9x for small answers to `HttpClient`.
- **Less processor time for the same requests**, on one core ([every run](https://asmfoundation.github.io/HttpAsm/benchmarks/)):
  - `HttpClient` - for small requests, 32 at a time, .NET 10's handler takes **3.1x to 3.7x** as much over HTTP/3, **1.5x to 2.0x** over HTTP/1.1 and **1.2x** over HTTP/2. One request at a time costs up to 1.6x as much with ours, except over HTTP/3.
  - ASP.NET Core - for a small answer Kestrel takes **2.9x** as much over HTTP/1.1 and **3.5x** over HTTP/2 on the Core i9, **1.9x** and **2.4x** on the Xeon.
  - HTTP/3 servers - nginx takes **3.9x** as much for a small answer, h2o **2.9x**, ngtcp2 **1.9x**. For answers of 1 MiB nginx is level.
- **Held to other people's tests** - all 146 of h2spec, about 1,080 of BoringSSL's TLS tests, the QUIC interop runner in both roles, 3,606 of the 4,313 tests that .NET's own handler passes, 441 of grpc-dotnet's 449. Each of the others has [its reason in writing](https://asmfoundation.github.io/HttpAsm/proof/dotnet-tests.html).
- **Every MUST, SHOULD and MAY of 103 documents is a row of [a registry](https://asmfoundation.github.io/HttpAsm/proof/registry.html)** - 5,678 rows: 3,288 proven by a test that names them, 2,282 deferred with a reason, 108 open (HTTP caching).
- **A prerelease** - any later version may change the .NET API and the C ABI. The breakdown ends with what is not there yet: client certificates, WebSockets, metrics and traces for the client, HTTPS for the server, any system but Linux x64.

## Detailed Breakdown
<details>
  <summary>Show All</summary>

### 📦 New NuGet Packages

The four share one version, and each takes the ones it needs at exactly that version. An application that uses them builds on any system and runs on Linux x64, with glibc or musl (Alpine). Publish it in any of .NET's ways: framework-dependent, self-contained, single-file, trimmed or native AOT.

- **HttpAsm.Net.Http** - `HttpAsmHandler`, whose connections, HTTP, QUIC and TLS are all assembly.
  - Versions - a request's `Version` and `VersionPolicy` choose, as with .NET's handler. Where HTTP/3 is allowed, the first request already tries QUIC beside TCP, without waiting for an `Alt-Svc`.
  - Above the wire - redirects, cookies, Basic, Digest, NTLM and Negotiate, answers in gzip, deflate, Brotli and Zstandard, trailers; grpc-dotnet's client over HTTP/2 and HTTP/3.
  - Proxies - HTTP, HTTPS and SOCKS; the machine's own proxy settings apply.
  - Settings - `HttpAsmClientOptions` has the handler's own. `SocketsHttpHandlerOptions` has .NET's names and defaults, so an application's settings copy line for line.
  - Elsewhere - `HttpAsmHandler.IsSupported` is false on Windows, on macOS and on ARM64, so an application can keep .NET's handler there.
- **HttpAsm.Extensions.Http** - `UseHttpAsm()`, `UseHttpAsm(options => ...)` and `UseHttpAsm((options, services) => ...)` on a client's builder. One handler serves the client for its whole life: the factory's handler rotation is turned off.
- **HttpAsm.AspNetCore.Kestrel** - `builder.WebHost.UseHttpAsm()`, and HttpAsm's workers own the connections, the parsing and the framing.
  - Where the application's code runs - by default the workers never call .NET, and one .NET thread for each worker takes its requests (`SinglethreadDecoupled`); `OffloadToThreadPool` runs each request on the thread pool, as Kestrel does; `Inlined` runs it on the worker until its first `await`.
  - Under load - past `Admission.MaxRequestsInFlight` a request is refused before .NET sees it: 503 with `Retry-After`, or `REFUSED_STREAM` over HTTP/2.
- **HttpAsm** - one C ABI for servers and clients.
  - `libhttpasm.so` (3.3 MB) - runs on any x86-64 processor, and picks the fastest form of each routine as it loads (SSE4.2, AVX2, AVX-512, AES-NI, VAES, the SHA extensions).
  - `httpasm.h` and `httpasm.inc` - [every function](https://asmfoundation.github.io/HttpAsm/reference/) for C, C++ and NASM. An [AsmSdk](https://asmfoundation.github.io/AsmSdk/) project references the package just as a C# project does.

### 🌐 What It Speaks

- **HTTP** - HTTP/1.1, HTTP/2 with HPACK, HTTP/3 with QPACK, server push for both, `Alt-Svc`.
- **QUIC** - versions 1 and 2 in both roles: streams and datagrams, connection migration, path MTU discovery, loss recovery, CUBIC with HyStart++ and NewReno.
- **TLS** - 1.3 in both roles, with resumption, 0-RTT, the post-quantum hybrids (`X25519MLKEM768` and two more), Encrypted Client Hello and certificate compression; 1.2 within the bounds of RFC 9325.
- **Certificates** - path building and validation, host names, CRLs and OCSP, Certificate Transparency, PKCS #12.
- **Cryptography** - SHA-2, SHA-3, HMAC, HKDF, AES-GCM, ChaCha20-Poly1305, X25519, X448, the NIST curves, Ed25519, Ed448, RSA, ML-KEM. Whatever handles a secret runs in constant time.
- **Content codings** - DEFLATE, zlib and gzip, Brotli, Zstandard.

### ⚡ Performance
**Four cores of C#, four cores of assembly** (a Core i9-13900K, 2026-12-29; beside it the ratios of a Xeon E5-2690 v2, 2026-12-28 and 29)

The program is the same C# on both sides. Below it is what .NET 10 brings, or HttpAsm. Each side had four cores and its load others; a ratio is the median of paired rounds, and above 1 HttpAsm is ahead. The rates are the Core i9's, a PC with Linux under Windows (WSL2) and in use meanwhile. [A rate belongs to its machine](https://asmfoundation.github.io/HttpAsm/benchmarks/four-cores.html#a-rate-belongs-to-its-machine): HttpAsm by itself answers 1,470,000 HTTP/1.1 requests a second there, and 300,000 on the Xeon of 2013.

| Requests a second, four cores each | C#: Kestrel | Assembly: HttpAsm, the same application | | on one core | on a Xeon of 2013 | HttpAsm by itself, no .NET |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 454,000 | 1,070,000 | **2.42x** | 2.94x | 2.03x | 1,470,000 |
| HTTP/1.1, a JSON answer | 408,000 | 981,000 | **2.45x** | 2.71x | 2.10x |  |
| HTTP/2 | 1,090,000 | 3,100,000 | **2.84x** | 3.50x | 2.38x | 6,950,000 |
| HTTP/1.1, pipelined | 2,620,000 | 3,780,000 | **1.48x** | 1.35x | 1.87x | 11,000,000 |
| HTTP/3, answers of 128 octets | 189,000 | not yet | | | | 2,370,000 |

| Requests a second, four cores each | C#: `SocketsHttpHandler` | Assembly: `HttpAsmHandler` | | on one core | on a Xeon of 2013 |
|---|---:|---:|---:|---:|---:|
| HTTP/1.1 | 301,000 | 305,000 | 1.02x | 1.24x | 1.78x |
| HTTP/1.1 over TLS | 189,000 | 284,000 | **1.53x** | 1.61x | 2.93x |
| HTTP/2 over TLS | 490,000 | 469,000 | 0.99x | 1.33x | 1.38x |
| HTTP/3 | 198,000 | 283,000 | **1.46x** | 3.29x | 1.82x |

| HttpAsm's requests a second over .NET's, on the Core i9 and on the Xeon | HTTP/1.1 | HTTP/1.1 over TLS | HTTP/2 over TLS | HTTP/3 |
|---|---:|---:|---:|---:|
| Uploads of 1 KiB | 0.97x, 1.61x | **1.46x**, 2.66x | **1.19x**, 1.39x | **2.24x**, 2.52x |
| Answers of 1 MiB | **1.31x**, 0.83x | **1.14x**, 1.23x | **2.19x**, 1.74x | 0.73x, 1.05x |
| Uploads of 1 MiB | 0.95x, 1.04x | **1.36x**, 1.39x | **2.16x**, 1.99x | **1.84x**, 1.42x |

C# is ahead in one of the twenty pairs on the Core i9, answers of 1 MiB over HTTP/3 (0.73x), and in one on the Xeon, answers of 1 MiB over HTTP/1.1 without TLS (0.83x). With `Http2ConnectionPerWorker` the first is HttpAsm's, 2.23x. In four more the rounds on the Core i9 cannot tell the two handlers apart (0.95x to 1.02x). Kestrel with the settings of .NET's own TechEmpower entry does 1.06x to 1.11x of what it does as it comes, and HttpAsm 1.31x to 2.75x of that. [Every setting, how it was measured, and the command to ask it again](https://asmfoundation.github.io/HttpAsm/benchmarks/four-cores.html).

*The other's processor time ÷ HttpAsm's, for the same requests on one core. Above 1, HttpAsm is the cheaper. Two figures are two machines.*

**`HttpClient` against .NET 10's handler** (the packages, 2026-12-28)

| | HTTP/1.1 | HTTP/1.1, TLS | HTTP/2, TLS | HTTP/3 |
|---|---:|---:|---:|---:|
| Small answers, 32 at a time | 1.80, 1.47 | 1.99, 1.93 | 1.24, 1.21 | **3.11, 3.66** |
| Answers of 1 MiB, 4 at a time | 1.19, 1.24 | 1.85, 1.49 | 1.69, 1.63 | 1.35, 1.39 |
| Uploads of 1 KiB, 32 at a time | 1.68, 1.40 | 1.89, 1.78 | 1.45, 1.47 | **6.94, 8.39** |
| Uploads of 1 MiB, 4 at a time | 0.99, 1.03 | 1.31, 1.39 | 2.85, 2.20 | 2.15, 1.76 |
| One small request at a time | 0.93, 0.62 | 0.92, 1.06 | 1.16, 0.93 | 1.42, 1.79 |

**ASP.NET Core against Kestrel** (the packages, a small answer)

| | HTTP/1.1 | HTTP/1.1, JSON | HTTP/2 | HTTP/1.1, pipelined |
|---|---:|---:|---:|---:|
| A Core i9-13900K, 2026-12-29 | 2.95 | 2.72 | 3.54 | 1.36 |
| A Xeon E5-2690 v2, 2026-12-28 and 29 | 1.93 | 1.98 | 2.38 | 1.58 |

**The library's server over HTTP/3** (a Core i9-13900K, 2026-12-11)

| | nginx 1.30.8 | h2o | ngtcp2 1.26.0 | quiche 0.30.1 |
|---|---:|---:|---:|---:|
| Answers of 128 octets | 3.85 | 2.89 | 1.91 | 18.3 |
| Answers of 1 MiB | 1.02 | 1.91 | 1.29 | 1.86 |
| New connections | 2.30 | 1.25 | 2.54 | 1.74 |

An idle connection holds 0.5 KiB of the server's memory over HTTP/1.1, 5.8 over HTTP/2 with TLS and 48.9 over HTTP/3 (2026-12-28). [Every run, how it is measured, and where HttpAsm loses](https://asmfoundation.github.io/HttpAsm/benchmarks/).

### 🧪 How It Is Proven

| Asked by | What passes |
|---|---|
| [h2spec](https://asmfoundation.github.io/HttpAsm/proof/conformance.html) | 146 of 146, in the clear and over TLS |
| h3spec | 83 of its 86 cases run, none fails |
| BoGo, BoringSSL's TLS tests | about 1,080, none fails |
| x509-limbo | 9,807 cases of certificate validation, 29 decided otherwise on purpose |
| [The QUIC interop runner](https://asmfoundation.github.io/HttpAsm/proof/interop.html) | against 16 clients and 17 servers, the cause of each failure on record |
| [.NET's own tests of its handler](https://asmfoundation.github.io/HttpAsm/proof/dotnet-tests.html) | 3,606 of the 4,313 that .NET's handler passes |
| grpc-dotnet's functional tests | 441 of 449, over HTTP/2 and over HTTP/3 |
| [The project's own suite](https://asmfoundation.github.io/HttpAsm/proof/) | more than 13,500 tests, at every CPU tier, on epoll and on io_uring |
| [81 fuzzers](https://asmfoundation.github.io/HttpAsm/proof/fuzzing.html) | every parser, against a guard page, on every push |

### 📚 Documentation

- [Getting started](https://asmfoundation.github.io/HttpAsm/guide/getting-started.html), in .NET, in C and in NASM.
- [HttpClient](https://asmfoundation.github.io/HttpAsm/guide/httpclient.html) and [coming from SocketsHttpHandler](https://asmfoundation.github.io/HttpAsm/guide/httpclient-moving.html).
- [ASP.NET Core](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html).
- [Examples](https://asmfoundation.github.io/HttpAsm/examples/), whole programs that the CI builds and runs.
- [Architecture](https://asmfoundation.github.io/HttpAsm/architecture/), [Proof](https://asmfoundation.github.io/HttpAsm/proof/) and [Benchmarks](https://asmfoundation.github.io/HttpAsm/benchmarks/).
- [Issues](https://github.com/AsmFoundation/HttpAsm/issues), for what broke, and how.

### 🚧 Not There Yet

- **Systems** - only Linux x64 so far. Elsewhere an application builds, and gets a `PlatformNotSupportedException` when it runs.
- **The client** - client certificates, a certificate callback, a choice of TLS versions; `ConnectCallback`, and with it Unix sockets; WebSockets; metrics and traces; trying a server's next address when its first one is dead. [The whole list](https://asmfoundation.github.io/HttpAsm/guide/httpclient-moving.html#what-is-not-there-yet), beside what the two handlers do differently.
- **The ASP.NET Core server** - HTTPS and HTTP/3, a second endpoint, IPv6; bodies that stream (a request's is read whole, 1 MiB at most by default, and an answer leaves once the application is done); trailers, and with them gRPC services; WebSockets; `RequestAborted`. [What an application finds](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#what-an-app-finds).
- **Footgun of the server** - a task that goes on behind its answer must leave its `HttpContext` alone: the server uses it again for a later request, which here may be another client's.
- **HTTP caching**, and an ABI to rely on: `httpasm_abi_version()` is 0 until the first stable release.

</details>
