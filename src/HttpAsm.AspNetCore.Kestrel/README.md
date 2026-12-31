# HttpAsm.AspNetCore.Kestrel

**An ASP.NET Core server that takes Kestrel's place: connections, parsing and framing are x86-64 assembly, and the application runs
unchanged.**

```sh
dotnet add package HttpAsm.AspNetCore.Kestrel --prerelease
```

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseHttpAsm();

var app = builder.Build();
app.MapGet("/", () => "Hello from HttpAsm");
app.Run();
```

`UseHttpAsm` replaces the Kestrel that the builder registers. It listens where Kestrel would, over HTTPS too: where `ConfigureKestrel`, the
`Kestrel` section of the configuration or the application's URLs say, with the certificates that they name.

## This is its first phase

It is for trying out, behind a proxy or inside a network, and not for an application that needs one of these:

| | Now | Next |
|---|---|---|
| Protocols | HTTP/1.1 and HTTP/2, over TLS 1.3 and 1.2 and in the clear; HTTP/3, without `libmsquic` | time limits for slow clients over HTTP/3 |
| HTTPS | certificates from code, files and stores, by name and by a callback; clients' certificates | a handshake's time limit, callbacks that answer each handshake |
| Endpoints | over IPv4 and IPv6, as Kestrel has them | Unix sockets |
| Bodies | whole: a request's is read before the application runs (30,000,000 octets at most, `Limits.MaxRequestBodySize`), an answer's is sent once the application is done | streaming both ways |
| Of a request | no trailers, so no gRPC services; no WebSockets; `RequestAborted` never fires | all three |
| Kestrel's settings | where to listen, HTTPS, the body's limit, the server's name, synchronous I/O | the rest |

Whatever else of Kestrel's an application has set, the server refuses as it starts, all of it at once and by name: nothing is left out
without a word. The guide lists
[what else an application finds different](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#what-an-app-finds).

## What it costs

The processor time of a request on one core of a Xeon E5-2690 v2, against Kestrel (2026-12-28): 1.93 times less over HTTP/1.1, 2.38 times
less over HTTP/2, 1.58 times less where a client pipelines.
[The figures, and how they are measured](https://asmfoundation.github.io/HttpAsm/benchmarks/aspnetcore.html).

## Where it runs

Linux x64, on .NET 10 or later. Anywhere else the start throws `PlatformNotSupportedException`.

This is a prerelease: the next version may change its API.

## More

- [The guide](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html): where the application's code runs, the options, refusing load
- [The source](https://github.com/AsmFoundation/HttpAsm) and [what changed](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md)

Apache-2.0.
