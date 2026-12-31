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

Measured on one core of a Xeon E5-2690 v2 (2026-12-28), Kestrel's CPU per request against each model's - above 1, HttpAsm's server is
the cheaper; below 1, Kestrel is:

| Scenario | `SinglethreadDecoupled` | with `OffloadToThreadPool` | `Inlined` |
|---|---:|---:|---:|
| HTTP/1.1 | 1.93× | 1.73× | 1.27× |
| HTTP/1.1, a JSON answer | 1.98× | 1.77× | 1.15× |
| HTTP/2 | 2.38× | 1.66× | 2.28× |
| HTTP/1.1, pipelined | 1.58× | 1.05× | 1.43× |

So each model costs less than Kestrel in all of them. How much less depends on the machine: on one core of a Core i9-13900K the default model
takes 2.95 times less than Kestrel over HTTP/1.1, 2.72 for a JSON answer, 3.54 over HTTP/2 and 1.36 pipelined (2026-12-29). Pipelined requests with
`OffloadToThreadPool` take 1.6 times as much as Kestrel there. See [The ASP.NET Core server](../benchmarks/aspnetcore.md).

In the next version (not released yet) `Inlined` costs little more than the default model, and 1.9 to 2.9 times less than Kestrel. What holds its worker up stays the same.

## What an app finds

The app runs unchanged. The tests run the same apps on this server and on Kestrel, send both the same octets, and compare what the app saw, what its client got
and what the app found behind its answer, over HTTP/1.1 and HTTP/2. These things differ:

- **An answer leaves whole,** once the app is done with it, and has a `Content-Length` where Kestrel sends chunks. Flushing fixes the status and the headers, as there, but
  sends nothing yet: an answer without an end, server-sent events for one, has to wait for the next phase. It lies in the server's memory until then, and from there it is sent: the next version does
  not copy a larger one any more ([what that saves](../benchmarks/aspnetcore.md#larger-answers-the-next-version); not released yet).
- **An app that fails half-way answers 500,** for nothing of its answer has left. It is the same for one that is cancelled, and for one that writes less than it announced. Kestrel has sent
  the beginning by then, and cuts the connection.
- **`RequestAborted` never fires** yet, and `HttpContext.Abort` does nothing.
- **Requests that an HTTP/1.1 client pipelines overlap** in the decoupled model, up to 32 of them, as long as all have a method that only reads (GET, HEAD, OPTIONS, TRACE) and none has a
  content; Kestrel runs them one after the other. Their answers leave in the requests' order either way.
- **A target with a character that no URI may hold gets 400** in 0.1.0-prerelease1, and the app never hears of it: `|`, `{`, `}`, `^`, `` ` ``, `\`, `"`, `<` or `>` as they are, and a `%` without two hexadecimal digits behind it. Kestrel lets them through, and browsers send some of them as a script wrote
  them: `fetch("/search?tags=a|b")` is answered there and refused here. The next version does as Kestrel (not released yet). Until then encode what you put into a URL (`encodeURIComponent`, `Uri.EscapeDataString`), as the standard has it. A tab or another control character stays refused, though Kestrel lets a tab through.
- **Header names have the letters that the client sent** (`user-agent`), where Kestrel writes the names that it knows its own way (`User-Agent`). Asking for one goes without case on both.
- **A request header's value has a character for each octet** (Latin-1) in 0.1.0-prerelease1. Kestrel reads it as UTF-8, and answers 400 where it is none. The next version does as Kestrel (not released yet). Until then, for a client that sends letters beyond ASCII in
  UTF-8, `Encoding.UTF8.GetString(Encoding.Latin1.GetBytes(value))` has the text; take that line out with the next version, for it spoils a text that is right.
- **Escapes in a path:** those that are UTF-8 are decoded, and `%2F` stays, as on Kestrel. Where a path's octets are no UTF-8 (`%FF`), each is a character of its own in 0.1.0-prerelease1; Kestrel leaves those escapes as the client wrote them. `%00` is a character of
  the path there, and 400 on Kestrel. The next version does as Kestrel in both (not released yet).
- **Where a target is a whole URI, the host is that URI's,** whatever the Host line says (RFC 9112 3.2.2). Kestrel answers 400 where the two differ, unless its `AllowHostHeaderOverride` is set.
- **The connection is the server's.** What an app says of it is left out: `Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `TE`. So `Connection: close` closes nothing yet.
- **A status below 200 or beyond 599** is sent as 500: there is no such answer (RFC 9110 15).
- **Of its own address the server says what it listens on.** Where that is every address, `Connection.LocalIpAddress` is null, and Kestrel names the one that the client reached. An IPv4 client is `203.0.113.7` here also then, where
  Kestrel has it mapped to IPv6, `::ffff:203.0.113.7`: mind it in a list of addresses.
- **`Connection.Id` is the client's address and port.** No other open connection has the same, but a later one may.

These are not there yet, and an app that asks for them is told so in ASP.NET Core's own way:

- **Trailers,** a request's and an answer's: `SupportsTrailers()` says no. gRPC services need them.
- **WebSockets** and other upgrades: `IsWebSocketRequest` is false.
- **A size of its own for one endpoint's requests** (`[RequestSizeLimit]`): the server's `MaxRequestBodySize` is for all.

And these are as on Kestrel, and easily got wrong on either:

- **A request's content is read once, forwards, and ends with the answer.** `EnableBuffering` keeps a copy that can be read again until the request is over, also by an `OnCompleted` callback that is
  registered behind it. A task that nobody awaited and that goes on reading gets an `ObjectDisposedException`, and so does one that goes on writing.
- **`HttpContext` ends with its request,** and with it all that hangs on it: the request, the response, the features, the connection, the answer's stream and writer, the headers of both sides. A task that nobody awaited, and that goes on with one of them, gets an `ObjectDisposedException` or finds nothing in it; on Kestrel it reaches the
  same connection's next requests. Take along the values that you need, never the context. (It is a class of the server's own, not `DefaultHttpContext`: a cast to that one fails.) **Not so in 0.1.0-prerelease1** (the next version is not released yet): there the server uses all of it again for the thread's next request, which may be any client's, and such a task
  writes into that one's answer and reads its headers. In a container with one processor that is nearly every time: in a shop with one forgotten `await`, 350 of 400 answers to another client began with the task's line; on sixteen processors 13 of 400.
- **An answer to HEAD** says how long GET's would be, where the app says so in `ContentLength` or writes the content all the same. What it writes is not sent.
- **Behind a proxy `Connection.RemoteIpAddress` is the proxy's,** until `UseForwardedHeaders` puts the client's in its place. Say in `KnownProxies` or `KnownIPNetworks` who your proxies are: it takes the word of those, by itself of this machine alone, and from
  anybody else an `X-Forwarded-For` is what somebody claims.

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
