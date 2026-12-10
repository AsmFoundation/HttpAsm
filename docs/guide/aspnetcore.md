# ASP.NET Core

`HttpAsm.AspNetCore.Kestrel` is an ASP.NET Core server that takes Kestrel's place: HttpAsm's assembly workers own the
connections - parsing, framing, refusals - and the app runs unchanged.

> [!NOTE]
> **Its first phase.** The server serves one IPv4 endpoint in cleartext - HTTP/1.1, and HTTP/2 with prior
> knowledge - with request bodies read whole. HTTPS endpoints, several listeners and IPv6 come next; then streaming
> bodies; then Unix sockets. Where it cannot serve, it refuses to start with an error naming what is missing. Linux
> x64 only: elsewhere it throws `PlatformNotSupportedException`.

## Using it

```csharp
var builder = WebApplication.CreateBuilder(args);
builder.WebHost.UseHttpAsm(options =>
{
    options.Listen(IPAddress.Loopback, 8080);
});

var app = builder.Build();
app.MapGet("/", () => "Hello from HttpAsm");
app.Run();
```

`UseHttpAsm` lives in Kestrel's namespace, so it reads as `UseKestrel` does; the last server registered wins, so it
replaces the Kestrel that `WebApplication`'s builder registers. The project references `HttpAsm.AspNetCore.Kestrel`,
which brings `libhttpasm.so` to `runtimes/linux-x64/native/`.

## Where the app's code runs

| `ExecutionModel` | The app runs | Footgun |
|---|---|---|
| `SinglethreadDecoupled` (the default) | the workers never call .NET: each publishes its requests into its own ring, and one .NET thread per worker - its taker - runs each request until its first `await`; the rest resumes on the thread pool | synchronous work before the first `await` holds that worker's taker, its requests wait in the ring, and once the ring is full they are refused |
| `Inlined` | on the worker that read the request, until the first `await`; then the thread pool, as under Kestrel | synchronous work before the first `await` holds every other connection of that worker |
| `Singlethread` | the handler and every `await` after it on the worker | not available yet |

**`OffloadToThreadPool`** makes `SinglethreadDecoupled` run every request on the thread pool, as Kestrel does - for an
app that blocks before its first `await`: a blocked request then holds a pool thread, and the pool grows.

Measured on one core (2026-12-05), Kestrel's CPU per request against each model's - above 1, HttpAsm's server is
the cheaper; below 1, Kestrel is:

| Scenario | `SinglethreadDecoupled` | with `OffloadToThreadPool` | `Inlined` |
|---|---:|---:|---:|
| HTTP/1.1 | 3.07× | 2.57× | 2.67× |
| HTTP/1.1, a JSON answer | 3.20× | 2.63× | 3.09× |
| HTTP/2 | 0.88× | 0.76× | 1.69× |
| HTTP/1.1, pipelined | 0.41× | 0.36× | 0.97× |

So the default model wins plainly on HTTP/1.1 and loses on HTTP/2 and on pipelined requests, where a request's own
work is small and the hand-off to the taker is not: it adds 3.6 µs a request over HTTP/2 and 6.0 pipelined above the
network side and the app alone, where `Inlined` adds 1.0 and 2.1. See
[The ASP.NET Core server](../benchmarks/aspnetcore.md).

## The options

| Option | Default | Kestrel's |
|---|---|---|
| `Listen(address, port)` | - | `Listen`: one IPv4 endpoint so far; port 0 lets the kernel choose |
| `ExecutionModel` | `SinglethreadDecoupled` | - |
| `Workers` | one per CPU the process may run on | as Kestrel sizes its I/O queues |
| `AddServerHeader` | true: `Server: HttpAsm` | `AddServerHeader` |
| `AllowSynchronousIO` | false | `AllowSynchronousIO` |
| `MaxRequestBodySize` | 1 MiB (413 past it) | `MaxRequestBodySize` - Kestrel's default is 30,000,000; the body is read whole here, so the bound is the memory a request holds |
| `OffloadToThreadPool` | false | - |
| `RingSlots` | 4,096 a worker | - |
| `Admission.MaxRequestsInFlight` | no limit | - |
| `Admission.RejectionStatusCode` | 503 (429 for a client asking too much) | - |
| `Admission.RetryAfter` | 1 second | - |

## Refusing load

The server refuses what it cannot take in assembly, before .NET sees the request: past `MaxRequestsInFlight`, or when a
worker's ring is full, HTTP/1.1 is answered 503 (or 429) with Retry-After, and an HTTP/2 stream is reset with
REFUSED_STREAM - which tells the client it may send the request again, a POST included.
