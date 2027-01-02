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

## What it does, and what it does not do yet

It is for trying out, behind a proxy or inside a network, and not for an application that needs something of the right column:

| | Now | Not yet |
|---|---|---|
| Protocols | HTTP/1.1, HTTP/2 and HTTP/3, over TLS 1.3 and 1.2, and the first two in the clear. HTTP/3 needs no `libmsquic` | |
| HTTPS | certificates from code, files and stores, by name and by a callback; clients' certificates | callbacks that answer each handshake; a client's certificate asked for later |
| Endpoints | over IPv4 and IPv6, as many as there are, as Kestrel has them | Unix sockets, sockets from systemd |
| Kestrel's settings | where to listen; the limits of a request's head and body; HTTP/2's numbers; how long clients are waited for; how many there may be; how much of an answer may wait | connection middleware, and a few limits |
| Bodies | an answer's leaves as the application makes it, with trailers over HTTP/2 and HTTP/3. A request's is read whole before the application runs (30,000,000 octets at most, `Limits.MaxRequestBodySize`) | a request's as it comes |
| Of a request | `RequestAborted` as its client leaves, `HttpContext.Abort`, and a reset with a code over HTTP/2 and HTTP/3 | trailers, and with them gRPC services; WebSockets |

What an application asks Kestrel for and this server cannot do stops the start, all of it at once and by name: nothing is left out
without a word. The guide lists
[what else an application finds different](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#what-an-app-finds).

## What it costs

The processor time of a small answer on one core of a Xeon E5-2690 v2, against Kestrel (2027-01-01): 1.89 times less over HTTP/1.1, 2.43 times
less over HTTP/2, and over HTTPS 3.58 and 4.31 times less; 13.3 times less over HTTP/3.
[The figures, and how they are measured](https://asmfoundation.github.io/HttpAsm/benchmarks/aspnetcore.html).

## Where it runs

Linux x64, on .NET 10 or later. Anywhere else the start throws `PlatformNotSupportedException`.

This is a prerelease: the next version may change its API.

## More

- [The guide](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html): where the application's code runs, the options, refusing load
- [The source](https://github.com/AsmFoundation/HttpAsm) and [what changed](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md)

Apache-2.0.
