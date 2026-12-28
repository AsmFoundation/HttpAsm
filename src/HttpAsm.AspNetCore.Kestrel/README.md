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

`UseHttpAsm` replaces the Kestrel that the builder registers. It listens where the application's URLs say, or where
`options.Listen(address, port)` does.

## This is its first phase

It is for trying out, behind a proxy or inside a network, and not for an application that needs one of these:

| | Now | Next |
|---|---|---|
| HTTPS | HTTP/1.1, and HTTP/2 with prior knowledge, in the clear | HTTPS |
| Endpoints | one, over IPv4 | several, and IPv6; Unix sockets later |
| Bodies | whole: a request's is read before the application runs (1 MiB at most, `MaxRequestBodySize`), an answer's is sent once the application is done | streaming both ways |
| What an application asks for | no trailers, which gRPC services need, no WebSockets, and `RequestAborted` never fires | each of them |
| Kestrel's settings | the few of `HttpAsmServerOptions`; the configuration's `Kestrel` section is not read | the rest |

An endpoint that it cannot serve it refuses at start, with a message that says what is missing.
[What an application finds different from Kestrel](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#what-an-app-finds) is
listed; the tests run the same applications on both servers.

## What it costs

The processor time of a request on one core of a Xeon E5-2690 v2, against Kestrel (2026-12-27): 1.52 times less over HTTP/1.1, 1.40 times
less over HTTP/2. This version costs less again than the one that was measured there.
[The figures, and how they are measured](https://asmfoundation.github.io/HttpAsm/benchmarks/aspnetcore.html).

## Where it runs

Linux x64, on .NET 10 or later. Anywhere else the start throws `PlatformNotSupportedException`.

This is a prerelease: the next version may change its API.

## More

- [The guide](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html): where the application's code runs, the options, refusing load
- [The source](https://github.com/AsmFoundation/HttpAsm) and [what changed](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md)

Apache-2.0.
