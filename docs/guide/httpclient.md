# HttpClient

`HttpAsm.Net.Http` is an `HttpMessageHandler` whose connections, TLS and HTTP/1.1 are HttpAsm's: give `HttpAsmHandler`
to an `HttpClient` in place of .NET's `SocketsHttpHandler`, and the rest of the application stays as it is.

> [!NOTE]
> **Its first phases.** HTTP/1.1 in the clear and over TLS 1.3 or 1.2, to IPv4 and IPv6 addresses and to names that
> resolve to one (a name's IPv4 address first when it has both), response bodies streamed as the caller reads them and
> request bodies sent whole, connections pooled per origin. Streamed request bodies, HTTP/2 and HTTP/3, redirects,
> cookies, decompression, credentials and proxies come next; a request that needs one is refused with an exception
> naming what is missing, never served some other way. Linux x64 only: elsewhere the first request throws
> `PlatformNotSupportedException`, and building the handler still works everywhere.

## Using it

```csharp
using var client = new HttpClient(new HttpAsmHandler());
string page = await client.GetStringAsync("https://example.com/");
```

One handler for the application's life, as with .NET's own: its pools and its worker threads are its own, so a handler
per request opens a connection - and starts workers - per request.

## With IHttpClientFactory

The `HttpAsm.Extensions.Http` package gives a named or typed client's builder `UseHttpAsm`, beside `AddHttpClient`:

```csharp
builder.Services.AddHttpClient("api", c => c.BaseAddress = new Uri("https://api.example.com/"))
    .UseHttpAsm(o => o.ConnectionLifetime = TimeSpan.FromMinutes(5));
```

- `HttpAsmHandler` becomes the client's primary handler, built from the options the delegate sets; the factory's own
  handlers stay in front of it. `UseHttpAsm((o, services) => ...)` reads the application's services - its
  configuration - when the handler is built, and `UseHttpAsm()` takes the defaults.
- **One handler for the client's life:** the handler lifetime becomes infinite. The factory's two-minute rotation would
  start new worker threads each time; the handler already looks each host name up again once a minute for its new
  connections, and `ConnectionLifetime` retires old ones where requests must follow a changing address.
- **The handlers end with the service provider.** The factory never disposes a handler it holds active, not even when
  its provider is disposed, so `UseHttpAsm` disposes the ones it built then: their workers stop and their connections
  close. A client kept past that throws `ObjectDisposedException`.
- Footgun: every client name gets a handler, and workers, of its own - one worker per CPU by default. Give a client that
  sends little fewer `Workers`, or share one name. A `SetHandlerLifetime` after `UseHttpAsm` wins, and then each new
  handler starts new workers.

## The engines

| `Engine` | Each request | Choose it |
|---|---|---|
| `Workers` (the default) | is handed to one of HttpAsm's event loops, sent over that loop's pooled connections and answered there; the caller's code resumes on the thread pool | for requests in flight together - the cheapest there |
| `Blocking` | runs whole as one blocking call of the library's client, on a thread-pool thread | for one request at a time - the cheapest there |

Footgun: under `Blocking`, every request in flight holds a thread-pool thread for its whole exchange, and the pool adds
threads slowly - 256 requests waiting on a slow server complete a few hundred a second, not thousands.

## HTTPS

Every server's certificate chain is validated by HttpAsm's engine: it must reach a trusted root, and the certificate
must name the request's host - its DNS name, which is also sent as the server name, or its address for an address
literal. By default the trusted roots are the system's: the distribution's bundle, or the files and directories the
`SSL_CERT_FILE` and `SSL_CERT_DIR` environment variables name. `TrustedRoots` replaces them - it never adds to them:

```csharp
var options = new HttpAsmClientOptions
{
    Tls = new HttpAsmTlsOptions { TrustedRoots = [X509CertificateLoader.LoadCertificateFromFile("internal-root.cer")] },
};
using var client = new HttpClient(new HttpAsmHandler(options));
```

A refused server fails the request with the alert that ended the handshake in the message - `unknown_ca` for a chain
no trusted root signs, `bad_certificate` for a certificate that names another host, `certificate_expired`. There is no
option that accepts any certificate. [Validating certificates](certificates.md) has what the engine checks.

## Response bodies

`SendAsync` completes at the response's head, and the body follows as the caller reads it - the worker reads none of
it ahead of the caller, so a reader that waits leaves the rest in the server's sending and the kernel's buffers, as
with .NET's own handler:

- **Reads of the response's stream** smaller than 256 KiB go through a 256 KiB read-ahead: one hand-off from the
  worker for each 256 KiB, then the reads after it are answered from what it brought. A larger read is lent to the
  worker whole, and a body in the clear with a Content-Length is received straight into it.
- **HttpClient's own buffering** - `GetByteArrayAsync`, `GetStringAsync`, `ReadAsByteArrayAsync`, and `GetAsync` with
  its default `ResponseContentRead` - takes the body in reads of its length, up to 1 MiB each, each answered only once
  it is full: a 1 MiB answer is one hand-off from the worker.
- **A response disposed before its end is drained**: its worker reads the rest and drops it, then keeps the
  connection for the next request - unless more is left than `MaxResponseDrainSize` (known at once from a
  Content-Length; then the connection closes at once), the drain takes longer than `ResponseDrainTimeout`, or the
  body ends with the connection's close. A body disposed while a read of it waits on another thread closes its
  connection.
- **A body is read once**: a second stream or serialization of its content is refused, as .NET's handler refuses a
  network body read twice.
- A failure after the head - the server cut the body short, a reset - fails the read that meets it with an
  `HttpIOException` (`ResponseEnded`), as .NET's handler reports it.

## The options

| `HttpAsmClientOptions` | Default | `SocketsHttpHandler`'s counterpart |
|---|---|---|
| `MaxConnectionsPerOrigin` | unlimited | `MaxConnectionsPerServer` |
| `ConnectTimeout` | infinite (the caller's timeout bounds it) | `ConnectTimeout` |
| `IdleTimeout` | one minute | `PooledConnectionIdleTimeout` |
| `ConnectionLifetime` | infinite | `PooledConnectionLifetime` |
| `Tls` | the system's trusted roots | `SslOptions` |
| `Engine` | `Workers` | - |
| `Workers` | one per CPU the process may use | - |
| `IoBackend` | `Epoll` (or `IoUring`) | - |
| `MaxResponseDrainSize` | 1 MiB | `MaxResponseDrainSize` |
| `ResponseDrainTimeout` | two seconds | `ResponseDrainTimeout` |

The handler copies the options when it is built: changing them afterwards changes no handler.

- **No response timeout of its own**, as with .NET's handler: `HttpClient.Timeout` and the request's token end a
  request at once - in the worker, its connection closed rather than kept busy.
- **A connect that fails fails its request at once**, with its own error (`ECONNREFUSED`, `ETIMEDOUT`, the TLS alert);
  the next request dials again.
- **`IdleTimeout` or `ConnectionLifetime` at zero** reuses nothing: every request asks the server to close.
- **`MaxResponseDrainSize` or `ResponseDrainTimeout` at zero** drains nothing: a response disposed before its end
  closes its connection.
- **Host names** are resolved once a minute rather than for every request; a request that fails makes the next one
  resolve its name again.

## Footguns

- **A handler per request** opens a connection, and starts the workers engine's threads, per request.
- **`TrustedRoots` replaces the system's roots**: a handler trusting a private root fails every public site
  (`unknown_ca`). Use one handler per trust.
- **`Blocking` with many requests waiting** starves (above).
- **A response never disposed holds its connection**: its body's rest waits unread, and the connection carries no
  other request. Dispose every response - a `using` - or read its body to the end, as with .NET's own handler.
- **`ExpectContinue` sends no expectation** until streamed request bodies come: the body goes with the head, so a
  server that would refuse the request reads its body first. (HTTP allows a client never to ask; the request is
  answered either way.)
- **Redirects are returned, not followed**, until the phase that brings them: a 3xx answer is the response.

What it costs against `SocketsHttpHandler`, measured: [the HttpClient handler's benchmarks](../benchmarks/httpclient.md).
