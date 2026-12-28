# HttpAsm.Net.Http

**An `HttpClient` handler whose HTTP/1.1, HTTP/2, HTTP/3, QUIC, TLS and connections are x86-64 assembly.** Give it to an `HttpClient` in
place of .NET's own, and the rest of the application stays as it is.

```sh
dotnet add package HttpAsm.Net.Http --prerelease
```

```csharp
using HttpAsm.Net.Http;

using var client = new HttpClient(new HttpAsmHandler());
Console.WriteLine(await client.GetStringAsync("https://example.com/"));
```

- **Every version of HTTP:** a request's `Version` and `VersionPolicy` choose, as with .NET's handler. HTTP/3 needs nothing else on the
  machine: QUIC and TLS are in the library.
- **What an application expects of a handler:** redirects, cookies, credentials (Basic, Digest, NTLM, Negotiate), HTTP and SOCKS proxies,
  answers in gzip, deflate, Brotli and Zstandard. gRPC's client for .NET runs over it.
- **Settings:** `HttpAsmClientOptions` has the handler's own. `SocketsHttpHandlerOptions` has .NET's names and .NET's defaults, so an
  application's settings copy line for line:

```csharp
using HttpAsm.Net.Http;

HttpMessageHandler handler = HttpAsmHandler.IsSupported
    ? new HttpAsmHandler(new SocketsHttpHandlerOptions { AllowAutoRedirect = false, MaxConnectionsPerServer = 8 })
    : new SocketsHttpHandler { AllowAutoRedirect = false, MaxConnectionsPerServer = 8 };
```

Keep one handler for the application's life, as with .NET's: its connections and its threads are its own. For `IHttpClientFactory` there is
[HttpAsm.Extensions.Http](https://www.nuget.org/packages/HttpAsm.Extensions.Http).

## What it costs

The processor time of a request on one core, against .NET 10's handler, 32 small requests at a time (2026-12-26): 1.4 to 1.8 times less over
HTTP/1.1, level over HTTP/2, 2.8 to 3.2 times less over HTTP/3. One request at a time costs 1.3 to 1.4 times more over HTTP/1.1 in the
clear. [Every scenario, and how it is measured](https://asmfoundation.github.io/HttpAsm/benchmarks/httpclient.html).

## Where it runs

Linux x64, on .NET 10 or later. Anywhere else the first request throws `PlatformNotSupportedException`; `HttpAsmHandler.IsSupported` says it
beforehand.

## This is a prerelease

The next version may change its API. What .NET's handler has and this one has not yet, client certificates, `ConnectCallback`, WebSockets,
metrics and traces among it, is [listed](https://asmfoundation.github.io/HttpAsm/guide/httpclient-moving.html#what-is-not-there-yet), beside
what the two do differently.

## More

- [The guide](https://asmfoundation.github.io/HttpAsm/guide/httpclient.html), and
  [coming from SocketsHttpHandler](https://asmfoundation.github.io/HttpAsm/guide/httpclient-moving.html)
- [.NET's own tests over this handler](https://asmfoundation.github.io/HttpAsm/proof/dotnet-tests.html)
- [The source](https://github.com/AsmFoundation/HttpAsm) and [what changed](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md)

Apache-2.0. Files that began as .NET's own are under the MIT license; `THIRD-PARTY-NOTICES.txt` in the package has it.
