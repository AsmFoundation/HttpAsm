# HttpAsm 0.1.0-prerelease2 - HTTPS and HTTP/3 for ASP.NET Core in Assembly

The first prerelease took your ASP.NET Core application from Kestrel over to assembly, but not over HTTPS. This one does: HTTPS, clients' certificates and HTTP/3, said in the places and the words that you use for Kestrel, and its limits and timeouts with them. What it cannot do yet stops the start and is named.
**If you have 0.1.0-prerelease1, update.** It serves an application that asks for HTTPS in the clear and says nothing of it, and three more of its faults are about security. They come first in the breakdown.
It came about by asking: the same application on both servers, the same clients, and every answer compared. Where the two still differ, the guide says so. Break it, and tell me how.

```csharp
using Microsoft.AspNetCore.Server.Kestrel.Core;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(options => options.ListenAnyIP(443, listen =>
{
    listen.UseHttps("shop.pfx", "its password");
    listen.Protocols = HttpProtocols.Http1AndHttp2AndHttp3;
}));
builder.WebHost.UseHttpAsm();          // the one line that is not Kestrel's

var app = builder.Build();
app.MapGet("/", (HttpContext context) => $"Hello over {context.Request.Protocol}");
app.Run();
```

### 🧭 Overview
- **Set up as you set up Kestrel** - `ConfigureKestrel`, the `Kestrel` section of `appsettings.json`, URLs and environment variables say where the server listens, over IPv4 and IPv6 and at as many endpoints as you name. Kestrel's own code decides it, so its rules, its log lines and its errors stay the same.
- **HTTPS with TLS of its own** - certificates from code, files and stores, by name and by a callback; clients' certificates, judged by your callback; .NET's development certificate. TLS 1.3 and 1.2.
- **HTTP/3 without `libmsquic`** - the QUIC is HttpAsm's own, so there is nothing to install. Names (`Sni`) work over it, which on Kestrel they do not.
- **Kestrel's limits count** - the parts of a request's head, HTTP/2's numbers, how long slow clients are waited for, how many clients there may be. What does not count yet is refused as the server starts, all of it at once and by name.
- **Less processor time than Kestrel** for the same requests, on one core of a Xeon of 2013 ([every figure](https://asmfoundation.github.io/HttpAsm/benchmarks/aspnetcore.html#over-https-and-http3)):
  - Over HTTPS - Kestrel takes **3.6x** as much with HTTP/1.1, **4.3x** with HTTP/2, and **3.7x** for a client that connects for one request.
  - HTTP/3 - Kestrel takes **13.3x** as much, at the number of connections where it is at its best.
  - In the clear - **1.9x** with HTTP/1.1 and **2.4x** with HTTP/2. On a Core i9 it was 2.95x and 3.54x with the first prerelease.
- **Large answers are sent from where they lie** - a hundred clients that read one file slowly no longer hold a hundred copies of it. ASP.NET Core applications get it by themselves, C programs with [one call](https://asmfoundation.github.io/HttpAsm/guide/server.html#large-answers).
- **Four security fixes, and HTTP/3 on the oldest processors** - at the top of the breakdown, and under its Fixed.
- **Some things change for your code** - the limits are Kestrel's now, and two C structures have grown. The breakdown has the list, and [the changelog](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md) every detail.
- **A prerelease** - any later version may change the .NET API and the C ABI. Not there yet: bodies that stream, trailers and with them gRPC services, WebSockets on either side, any system but Linux x64. The `HttpClient` handler is the first prerelease's.

## Detailed Breakdown
<details>
  <summary>Show All</summary>

### 🔒 Security

All four are in 0.1.0-prerelease1.

- **HTTPS that was asked for and not served** - the ASP.NET Core server read none of Kestrel's settings. An application whose HTTPS endpoint stood in `appsettings.json` or in `ConfigureKestrel` was served without TLS at `http://localhost:5000`, without a word. It is served over HTTPS now.
- **A forgotten `await` could write into another client's answer** - the server used a request's `HttpContext` again for the next request of the same thread, whosever that was. In a shop with one task that nobody awaited, 350 of 400 answers to another client began with that task's line on one processor. What an application keeps of a request is that request's alone now, and ends with it.
- **An invented token went past an HTTP/3 server's check of addresses** - a server that asks new clients to prove their address let in whoever put any octet into the token's place. The token has to hold now. And a server with a token key asks by itself, once a worker is half full.
- **One client's octets could go to another on io_uring** - where the kernel had no memory for a send in the very moment in which a connection closed. It concerns programs in C that chose `HTTPASM_SERVER_URING`; epoll, the default, never had it, and the .NET packages are not concerned.

### 🖥️ The ASP.NET Core Server

- **Where it listens** - [as Kestrel does](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#where-it-listens-and-kestrels-settings): `localhost` is 127.0.0.1 and ::1, `*` is every address of both families, a port that is taken is an error, and endpoints open and close when the configuration changes.
- **HTTPS** - [all of `UseHttps`, `ConfigureHttpsDefaults` and the configuration's certificates](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#https), names below `Sni`, a `ServerCertificateSelector`.
- **Clients' certificates** - [`ClientCertificateMode` and your callback](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#clients-certificates), which runs on the thread pool while the worker serves its other connections. A client that is refused is told why.
- **HTTP/3** - [by an endpoint's `Protocols`](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#http3), beside the other versions or alone.
- **A request's head** - [Kestrel's limits, to the octet](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#what-a-requests-head-may-have), and `AllowHostHeaderOverride`, `AllowAlternateSchemes` and the encoding selectors.
- **HTTP/2's numbers** - [streams, windows, frames and HPACK's table](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#http2s-numbers).
- **Slow clients** - [`KeepAliveTimeout`, `RequestHeadersTimeout`, both data rates, HTTP/2's PINGs and `HandshakeTimeout`](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#how-long-clients-are-waited-for), over all three versions. While the server itself is held up, no time passes for its clients.
- **How many clients** - [`MaxConcurrentConnections`](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#how-many-clients-there-may-be), and `Backlog` and `NoDelay` of `UseSockets`.
- **Requests as browsers send them** - `fetch("/search?tags=a|b")` reaches the application, as on Kestrel; it got 400. A header's value is UTF-8: `Zoë` had arrived as `ZoÃ«`.
- **Traces and logs** - a request whose handler only passes a task on keeps its flow: OpenTelemetry finds its status and its route, and `IHttpContextAccessor` its `HttpContext`. A stop waits for `OnCompleted` callbacks.

### 🧱 The Library, for C and NASM

- **`httpasm_exchange_respond_borrowed`** - an answer that is sent from the program's own memory, from a handler or any other thread, over every version. `done()` says when the memory is the program's again.
- **`options.times`** - [a time for each thing that a client is waited for](https://asmfoundation.github.io/HttpAsm/guide/server.html#how-long-a-client-is-waited-for), over HTTP/3 as well, which had none of these rules.
- **`options.h2`, `max_connections`, `backlog`, `max_line` and `max_section`** - [what one connection may take](https://asmfoundation.github.io/HttpAsm/guide/server.html#http2s-limits), how many there may be, and the parts of a head.
- **`tls_judge`** - [the program judges its clients' certificates](https://asmfoundation.github.io/HttpAsm/guide/https.html#judging-clients-certificates) once for each connection, at once or from another thread later. What it learned can stay with the connection.
- **`httpasm_exchange_local`** - which of the server's addresses a client reached, and `httpasm_exchange_peer` over HTTP/3.
- **One version alone** - `HTTPASM_SERVER_HTTP1_ONLY`, `HTTPASM_SERVER_HTTP2_ONLY` and `HTTPASM_SERVER_HTTP3_ONLY`.

### 🐛 Fixed

- **HTTP/3 on x86-64 processors without POPCNT** - a Core 2, or a virtual machine with KVM's model `kvm64`, ended with "Illegal instruction" at the first request, as a server and as a client. CI runs the whole library on an emulated Pentium 4 now.
- **Answers that stood still** - an HTTP/2 client that asked for much in one piece and read slowly could be left without the rest of its answers.
- **Clients cut without cause** - one that had just read all there was as its time ended; one whose handshake had used that time up; and those who had sent in time while the server was held up.
- **The last requests before a stop** - one that came in the very moment in which a server with rings stops, and the ASP.NET Core server has rings by default, could stay without an answer. A test stops the thread that takes them at each of its instructions now.
- **One trace for everything** - an application that was started inside an `Activity` had that as the parent of every request's, and the starter's `AsyncLocal` values in them.
- **Two floods over HTTP/2** - updates of a window cost a server 11 times as much as the same octets of PING, and changes of its size 16 times. An update costs 1.4 times a PING now, and a client that sends some ten thousand changes is sent away.
- **Memory for nobody** - a server of 16 workers took 10.9 MiB for HTTP/3 before its first client, and 641 MiB when it was to allow 65,536 connections for each. It takes 1 MiB, and grows with its clients.
- Every one of them, and what else changed, is in [the changelog](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md).

### ⚡ Performance
**The ASP.NET Core server beside Kestrel** (one core of a Xeon E5-2690 v2 in a virtual machine, Linux 6.12, ASP.NET Core 10.0.16, 2027-01-01)

*Kestrel's processor cycles for one request over HttpAsm's; above 1 HttpAsm is the cheaper. Twelve starts of each server, a small answer, TLS 1.3 with a certificate on P-256.*

| | Kestrel's over HttpAsm's | right 95 times in a hundred |
|---|---:|---:|
| HTTP/1.1 | **1.89x** | 1.84 to 1.95 |
| HTTP/2 | **2.43x** | 2.31 to 2.55 |
| HTTP/1.1 over HTTPS | **3.58x** | 3.40 to 3.79 |
| HTTP/2 over HTTPS | **4.31x** | 4.22 to 4.42 |
| HTTP/3 | **13.3x** | 12.0 to 14.9 |
| A visit over HTTPS: a handshake, one request of HTTP/1.1, and gone | **3.73x** | 3.66 to 3.80 |
| A visit over HTTP/3 | **3.65x** | 3.60 to 3.72 |

HTTPS adds some 111,000 cycles to a request of HTTP/1.1 on Kestrel and some 8,700 here. What a request over HTTP/3 costs Kestrel goes by how many connections carry the load; over one, two and eight of them it takes 5.6x, 9.0x and 12.3x as much.

**What became cheaper, and what did not**

| The ASP.NET Core server on one core of that Xeon | Processor cycles, now over before |
|---|---:|
| An answer of 16 KiB from an ASP.NET Core application, over HTTP/2 | 0.38 |
| An answer of 1 MiB, over HTTP/2 and over HTTP/1.1 | 0.45, 0.40 |
| A small answer in the `Inlined` model, over HTTP/1.1 and as JSON | 0.78, 0.69 |
| A small answer in the default model, over HTTP/1.1 and over HTTP/2 | 1.01, 1.03 |

The last line is what an `HttpContext` that no other request ever sees costs. [Rates on four cores](https://asmfoundation.github.io/HttpAsm/benchmarks/four-cores.html), up to 2.8x Kestrel's on a Core i9, were measured with the first prerelease, and [the page with every run](https://asmfoundation.github.io/HttpAsm/benchmarks/) says where HttpAsm loses.

### 🔁 What You Have to Change

**An ASP.NET Core application**

| | 0.1.0-prerelease1 | Now, as on Kestrel |
|---|---|---|
| `options.MaxRequestBodySize` | 1 MiB by itself | `options.Limits.MaxRequestBodySize`, 30,000,000 octets by itself |
| A request's headers | 65,536 octets, 128 of them | 32,768 octets, 100 of them: large cookies need `Limits.MaxRequestHeadersTotalSize` |
| `ConfigureKestrel`, the `Kestrel` section | no effect | they count, or the start is refused |
| `http://localhost:5000`, `http://*:5000` | IPv4 alone | IPv4 and IPv6; under `*` an IPv4 client's address reads `::ffff:203.0.113.7` |
| A client that does nothing | a minute for everything | 130 seconds for its next request, 30 for the rest of a request's head, then 408 |
| Several large uploads at once over HTTP/2, from far away | 16 MiB ahead on a connection | 1 MiB: `Limits.Http2.InitialConnectionWindowSize` raises it |
| Letters beyond ASCII in a header | Latin-1 | UTF-8: take out a line that decoded them by hand |
| `(DefaultHttpContext)context` | worked | fails: the class is the server's own |

**A program in C or NASM** - compile against the new header, for `httpasm_server_options` and `httpasm_h1_limits` have grown. `httpasm_h2_request` and `httpasm_h3_request` take one argument more. `quic_retry_above = 0` leaves it to the server now when to ask for a Retry; `HTTPASM_QUIC_RETRY_NEVER` is never. A server whose ALPN list leaves `http/1.1` out serves none.

### 🧪 How It Is Proven

- **Kestrel beside it** - the same applications on both servers, asked the same: for HTTPS in 82 ways, for HTTP/3 in 36, where to listen in more than 50, and eleven kinds of clients with certificates in 23 settings. .NET's own client has to see the same certificate, version, protocol and answer, or the same end.
- **Planted faults** - 178 mutants of the assembly and 62 of the C# behind the answers that are lent alone: 226 were caught, and the other 14 change nothing that a test could see.
- **The suite** - more than 15,600 tests, at every CPU tier, on epoll and on io_uring, and 81 fuzzers on every push.
- **Other people's tests** - h2spec 146 of 146, h3spec 83 of its 86 cases run and none failing, about 1,080 of BoringSSL's TLS tests, 3,606 of the 4,313 that .NET's own `HttpClient` handler passes, 441 of grpc-dotnet's 449. [What each covers, and why the others do not pass](https://asmfoundation.github.io/HttpAsm/proof/).

### 🚧 Not There Yet

- **The ASP.NET Core server** - bodies that stream (a request's is read whole, and an answer leaves once the application is done), which comes next; trailers, and with them gRPC services; WebSockets; `RequestAborted`; Unix sockets; connection middleware. [What an application finds different](https://asmfoundation.github.io/HttpAsm/guide/aspnetcore.html#what-an-app-finds).
- **The client** - client certificates, a certificate callback, `ConnectCallback` and Unix sockets, WebSockets, metrics and traces, a server's next address when its first one is dead. [The whole list](https://asmfoundation.github.io/HttpAsm/guide/httpclient-moving.html#what-is-not-there-yet).
- **Systems** - only Linux x64 so far, with glibc or musl (Alpine). Elsewhere an application builds, and gets a `PlatformNotSupportedException` when it runs.
- **HTTP caching**, and an ABI to rely on: `httpasm_abi_version()` is 0 until the first stable release.

</details>
