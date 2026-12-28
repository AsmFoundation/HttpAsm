# ASP.NET Core

`HttpAsm.AspNetCore.Kestrel` is an ASP.NET Core server that takes Kestrel's place: HttpAsm's assembly workers own the
connections - parsing, framing, refusals - and the app runs unchanged.

> [!NOTE]
> **Its first phase.** The server serves one IPv4 endpoint in cleartext - HTTP/1.1, and HTTP/2 with prior
> knowledge - with request bodies read whole. HTTPS endpoints, several listeners and IPv6 come next; then streaming
> bodies; then Unix sockets. Where it cannot serve, it refuses to start with an error naming what is missing. Linux
> x64 only: elsewhere it throws `PlatformNotSupportedException`.

## Using it

```sh
dotnet add package HttpAsm.AspNetCore.Kestrel --prerelease
```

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
replaces the Kestrel that `WebApplication`'s builder registers. The package brings `libhttpasm.so` with it.

## Where the app's code runs

| `ExecutionModel` | The app runs | Footgun |
|---|---|---|
| `SinglethreadDecoupled` (the default) | the workers never call .NET: each publishes its requests into its own ring, and one .NET thread per worker - its taker - runs each request until its first `await`; the rest resumes on the thread pool | synchronous work before the first `await` holds that worker's taker, its requests wait in the ring, and once the ring is full they are refused |
| `Inlined` | on the worker that read the request, until the first `await`; then the thread pool, as under Kestrel | synchronous work before the first `await` holds every other connection of that worker |
| `Singlethread` | the handler and every `await` after it on the worker | not available yet |

**`OffloadToThreadPool`** makes `SinglethreadDecoupled` run every request on the thread pool, as Kestrel does - for an
app that blocks before its first `await`: a blocked request then holds a pool thread, and the pool grows.

Measured on one core of a Xeon E5-2690 v2 (2026-12-27), Kestrel's CPU per request against each model's - above 1, HttpAsm's server is
the cheaper; below 1, Kestrel is:

| Scenario | `SinglethreadDecoupled` | with `OffloadToThreadPool` | `Inlined` |
|---|---:|---:|---:|
| HTTP/1.1 | 1.52× | 1.34× | 1.03× |
| HTTP/1.1, a JSON answer | 1.57× | 1.45× | 1.01× |
| HTTP/2 | 1.40× | 1.56× | 1.44× |
| HTTP/1.1, pipelined | 0.25× | 0.25× | 0.93× |

So the default model wins, on HTTP/1.1 and on HTTP/2. The last row is from before 2026-12-28: each request of a pipeline waited for the answer to the one before it
then, and those that may run side by side reach the app together since. How much it wins depends on the machine: on an i9-13900K HTTP/1.1 costs
3.07 times less than on Kestrel (2026-12-05). See [The ASP.NET Core server](../benchmarks/aspnetcore.md).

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
