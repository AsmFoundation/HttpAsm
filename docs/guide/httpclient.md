# HttpClient

`HttpAsm.Net.Http` is an `HttpMessageHandler` whose connections, TLS, QUIC, HTTP/1.1, HTTP/2 and HTTP/3 are HttpAsm's:
give `HttpAsmHandler` to an `HttpClient` in place of .NET's `SocketsHttpHandler`, and the rest of the application stays
as it is.

> [!NOTE]
> **Its phases so far.** HTTP/1.1 in the clear and over TLS 1.3 or 1.2, HTTP/2, and HTTP/3 over https, for the requests
> that ask for them (below), to IPv4 and IPv6 addresses and to names that resolve to one (a name's IPv4 address first when
> it has both); response bodies streamed as the caller reads them and decompressed on the way, request bodies sent whole or
> streamed as they are written, connections pooled per origin; redirects followed, cookies kept and sent. Credentials and proxies come next; a
> request that needs one is refused with an exception naming what is missing, never served some other way. Linux x64
> only: elsewhere the first request throws `PlatformNotSupportedException`, and building the handler still works
> everywhere.

## Using it

```csharp
using var client = new HttpClient(new HttpAsmHandler());
string page = await client.GetStringAsync("https://example.com/");
```

One handler for the application's life, as with .NET's own: its pools and its worker threads are its own, so a handler
per request opens a connection - and starts workers - per request.

## HTTP versions

The workers engine, the default, speaks HTTP/2 and HTTP/3 for a request whose version and policy ask for them, as .NET's
`SocketsHttpHandler` reads them:

| The request | https | http |
|---|---|---|
| 1.1 under `RequestVersionOrLower` (HttpClient's default) or `RequestVersionExact` | HTTP/1.1 | HTTP/1.1 |
| 1.1 under `RequestVersionOrHigher` | HTTP/3 when the server has it, else HTTP/2 when it chooses it | HTTP/1.1 |
| 2.0 under `RequestVersionOrLower` | HTTP/2 when the server chooses it | HTTP/1.1 |
| 2.0 under `RequestVersionExact` | HTTP/2 alone | HTTP/2 by prior knowledge |
| 2.0 under `RequestVersionOrHigher` | HTTP/3 when the server has it, else HTTP/2 | HTTP/2 by prior knowledge |
| 3.0 under `RequestVersionOrLower` | HTTP/3 when the server has it, else HTTP/2 when it chooses it | HTTP/1.1 |
| 3.0 under `RequestVersionExact` or `RequestVersionOrHigher` | HTTP/3 alone | refused: HTTP/3 has no form in the clear |

```csharp
using var client = new HttpClient(new HttpAsmHandler())
{
    DefaultRequestVersion = HttpVersion.Version30,
    DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
};
```

`HttpResponseMessage.Version` is the answer's own: 3.0, 2.0, 1.1 or 1.0, whatever the request asked for.

- **Over TLS** the server chooses between the protocols offered over TCP (ALPN): `h2` and `http/1.1` where HTTP/1.1 is allowed
  too, `h2` alone where it is not - and a server that cannot speak HTTP/2 then fails the request.
- **In the clear** HTTP/2 goes only where no lower version is allowed, by prior knowledge: like .NET's handler, this
  one never upgrades a connection to `h2c`.
- **The requests of each kind have connections of their own:** the table's rows above, for one origin. Many HTTP/2 or
  HTTP/3 requests share one connection, each a stream. An application that asks one origin for several versions and
  policies has a connection for each; one default for the client, as in the example, has one.
- **The blocking engine** speaks HTTP/1.1 alone: it sends a request that may go lower as HTTP/1.1, and refuses one
  that must be HTTP/2 or HTTP/3.

### HTTP/3

- **Found out by the first request.** Where HTTP/3 or a lower version may carry a request, the first one to an origin
  starts both handshakes, QUIC's and TCP's, and goes with the one that is done first; TLS waits for QUIC's answer, about as long
  as a round trip and a few milliseconds more, so an origin with HTTP/3 computes one handshake and not two. .NET's
  handler goes lower until an answer names HTTP/3 (Alt-Svc).
- **Remembered.** Where HTTP/3 worked the next connection is QUIC's alone, with TCP joining when it takes longer than last
  time. Where it failed - nothing listens there, a network drops UDP - TCP carries everything for ten minutes, .NET's own
  rest, and then HTTP/3 is tried again in the background; a change of the machine's network ends that rest.
- **Where the server says it is.** `Alt-Svc` moves an origin's HTTP/3 to another port or another host, and says when it is
  gone; the certificate there must name the origin's own host, as everywhere.
- **`RequestVersionExact` 3.0** makes no TCP connection at all, and fails where HTTP/3 cannot be had - after ten seconds, or
  `ConnectTimeout`, where nothing answers.
- **Later connections resume.** A connection to an origin resumes the TLS session an earlier one was given: keys are exchanged as always, but no
  certificate is sent or checked again. `Tls.AllowTlsResume` turns that off, as in .NET's handler.
- **Early data, if you ask for it.** With `EnableEarlyData` the requests that wait for such a connection go in its very first packets, and their
  answers come a round trip sooner: GET, HEAD, OPTIONS and TRACE without content; every other request waits for the handshake.
  A server that does not want them early gets them again by itself. Read the footgun below first.
- **Past the server's stream limit** requests wait for a stream; `EnableMultipleHttp3Connections` opens more connections for
  them, as its HTTP/2 counterpart does.
- **From far away,** over HTTP/3 and HTTP/2, a response's receive window grows to 16 MiB while the server waits for it, as `SocketsHttpHandler`'s does over
  HTTP/2, and the connection's later responses begin where one came to
  ([the measurement](../benchmarks/httpclient.md#on-a-long-path)).

### HTTP/2

- **One connection per origin**, as .NET's handler keeps, HTTP/3's too: every HTTP/2 request to an origin goes to one worker, which
  sends it on that origin's connection. Measured against a connection per worker, it cost less CPU a request in every
  scenario; a connection per worker carried 1 MiB answers faster on four cores, four threads reading them instead of
  one ([the measurement](../benchmarks/httpclient.md#http2)). Footgun: that worker's one thread carries every HTTP/2
  request of the origin. `Http2ConnectionPerWorker = true` gives every worker a connection of its own to the origin
  instead - for one origin's large downloads on many cores, at more CPU a request, and one connection per worker where
  RFC 9113 asks a client for one.
- **A server that chooses HTTP/1.1** when offered `h2` as well is spoken to in HTTP/1.1 from its first such answer on,
  offering `http/1.1` alone, as .NET's handler stops offering it `h2`; the origin's requests then spread over the
  workers, as HTTP/1.1's do.
- **Past the server's stream limit** (its `SETTINGS_MAX_CONCURRENT_STREAMS`) the requests wait for a stream on the
  open connection; with `EnableMultipleHttp2Connections` another connection opens for them, on the same worker, up to
  `MaxConnectionsPerOrigin`.
- **Keep-alive pings:** with `KeepAlivePingDelay` set, a connection from which nothing came for that long sends a
  PING, and one whose ACK does not come within `KeepAlivePingTimeout` is taken for broken: its requests fail with an
  `HttpRequestException` - except an idempotent request (not a streamed upload) whose answer had not begun, on a
  connection that had answered before, which goes again on a new one. `KeepAlivePingPolicy` says whether idle
  connections ping too (`Always`, .NET's default) or only those carrying a request (`WithActiveRequests`). Pings
  never keep an idle connection open: `IdleTimeout` still closes it.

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
- Footgun: the handler's cookies live as long as it does, and go with every request of that client, whoever it is made for: in an
  application that serves many users, one's session is the next one's. Set `o.Cookies = null` there.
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
  connection. All this is HTTP/1.1's: over HTTP/2 and HTTP/3 the stream alone ends, at once, and the connection goes on.
- **A body is read once**: a second stream or serialization of its content is refused, as .NET's handler refuses a
  network body read twice.
- A failure after the head - the server cut the body short, a reset - fails the read that meets it with an
  `HttpIOException` (`ResponseEnded`), as .NET's handler reports it.

## Content codings

A plain handler reads compressed answers. Its requests ask for `gzip, deflate, br, zstd`, and a content that comes in one of
them is decoded while it is read: the program sees the text, and neither the `Content-Encoding` nor the `Content-Length`,
which spoke of the compressed octets. .NET's handler does this once `AutomaticDecompression` is set, and not before.

`HttpAsmClientOptions.Decompression` says which codings, in .NET's own type, `DecompressionMethods`; `None` asks for none and
decodes none. `Zstandard` is a member of that type from .NET 11 on. Under .NET 10 it is `(DecompressionMethods)8`, and in `All`.

**Setting the option changes the rule, not only the list.** While nobody sets it, the handler keeps out of the way of a
program that knows nothing of it. Once it is set, to whatever, .NET's rule holds:

| | Left alone | Set |
|---|---|---|
| A request that names no codings | asks for all four, in what is sent: its own headers stay as they are | has the set ones added to its headers |
| A request with an `Accept-Encoding` of its own | is sent as it is, and its answer comes as the server sent it | has the missing ones added, and its answer is decoded |
| A `HEAD` request | asks for none | asks as any other |
| A content that cannot be decoded | `HttpRequestException` from `HttpClient`'s methods and `HttpIOException` from the content's stream: `InvalidResponse`, or `ResponseEnded` where it stops in the middle | `InvalidDataException` from both |

- **What came is read at once**, before more is waited for. Where a server flushes its compressed stream, the reader has
  everything up to there: the lines of an event stream come as they are sent.
- **Several codings of one content** (`Content-Encoding: gzip, br`) are undone one after another, the last one first: up to
  one that is unknown or not set, and four at the most. The field then names what is left.
- **A part of a content (206) is never decoded**, since a part of compressed octets decodes to nothing. A request for a range
  therefore asks for `identity`, unless it names codings itself.
- **What it holds** while a content is read: a buffer of 256 KiB at the most, and a decoder of 127 KiB. br's and zstd's grow
  with the content, up to the window the server compressed it with: 24 MiB for br and 9 MiB for zstd at the most. Both
  go back at the content's end. The process keeps decoders of up to 1 MiB for the next answers, one for each
  processor, and frees those that two full garbage collections found unused.

### Where it differs from .NET's handler

Set or left alone, and each on purpose:

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | For the other way |
|---|---|---|---|
| A content that stops in the middle of its coding | hands over the beginning as if it were all | fails: half a document must not pass for a whole one. What came before is read first | read the stream, and catch the exception at its end |
| `Content-Encoding: gzip, br` | undoes `br`; the program gets gzip | undoes both | set the codings to undo: `Brotli` alone leaves gzip |
| `zstd` and `x-gzip` | come as they were sent (.NET 11 has zstd) | are decoded; RFC 9110 has `x-gzip` mean `gzip` | leave `Zstandard` out |
| A request with a `Range` | asks for the codings; then it fails over the part, or hands over what the part's first octets decode to | asks for none, and the part comes as it was sent | none: a part cannot be decoded |
| Answers without content: to HEAD, 204, 304 | lose their `Content-Encoding` and `Content-Length`, with nothing decoded | keep them: they speak of what a GET would bring | - |
| A broken `br` content, with the option set | `InvalidOperationException` | `InvalidDataException`, as for every other coding | catch both |
| A chunked message cut off right behind its `br` stream | is not noticed | fails (`ResponseEnded`), as with every other coding | - |
| A second copy of a content that was copied already | `ArgumentException` | `InvalidOperationException`, as for every content read twice | `LoadIntoBufferAsync` first |

## Request bodies

- **`ByteArrayContent`, `StringContent`, `FormUrlEncodedContent` and `ReadOnlyMemoryContent`** hold their octets
  already: the content's own memory is lent to the worker whole, one hand-off, nothing copied.
- **Any other content** - a `StreamContent`, a `JsonContent`, a content of your own - is sent as it writes itself.
  Its writes are gathered into pieces lent to the worker, four at most at once - 64 KiB at first, 1 MiB once the body
  outgrows that; a write of 1 MiB or more is
  lent as it is, from the writer's own memory, and completes once the worker is done with it, as a write to a
  socket completes once the kernel took it. The body is framed by the content's length, or chunked when it
  declares none. A content that ends inside its first piece, and the whole declared body written at once, go in
  one post, as a kept content does.
- **A content that writes more or fewer octets than it declared** fails its request with an
  `HttpRequestException`, as .NET's handler fails it; so does a content that throws, its exception inside.
- **`Expect: 100-continue`** (`request.Headers.ExpectContinue = true`): under `Workers` the head goes first and the
  body once the server's 100 came or `Expect100ContinueTimeout` passed, as .NET's handler sends it - and a content
  that writes itself is serialized only then. A server that answers first (a 401, a 413) gets no body, and the
  content is never serialized: the answer is the response, and the connection closes after it. `Blocking` sends
  no expectation: its bodies go with their heads.

## Redirects

A redirect is followed as .NET's handler follows it, up to 50 of them one after another:

| The answer | The next request |
|---|---|
| 300, 301, 302 | A POST becomes a GET without content; any other method goes again, with its content |
| 303 | Any method but GET and HEAD becomes a GET without content |
| 307, 308 | The same method, with the same content |

- **The answer says where it came from:** `response.RequestMessage` is your request as it went last, its `RequestUri` the last place
  asked, with the fragment of your own URI where the Location named none.
- **Your request's fields go along,** but `Authorization` and `Proxy-Authorization`, which never do. To another origin - another scheme,
  host or port - its own `Host`, `Cookie`, `Referer` and `Origin` stay behind too, where .NET's handler sends them there. The
  handler's own cookies are looked up again for each place.
- **Some redirects are yours to judge.** The 3xx answer itself is the response, its Location yours to read, past the limit; from https
  to http; without a Location; and, unlike with .NET's handler, where the Location has a user before its host
  (`https://bank.example@evil.example/`) or a scheme that is not HTTP's.
- **Content goes again** (307, 308) from the same `HttpContent`. Footgun: one that can be read only once - a `StreamContent` over a
  network stream - fails the request there. Call `LoadIntoBufferAsync` on it first where a server may redirect it.

`MaxRedirects` sets the limit, and 0 follows none. Footgun: a server chooses where a redirect leads. A program that fetches addresses
other people give it can be led to one inside its own network; there, follow each yourself once you have judged it:

```csharp
using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { MaxRedirects = 0 }));
using HttpResponseMessage response = await client.GetAsync(uri);
if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
{
    uri = new Uri(uri, location);       // may this program go there?
}
```

## Cookies

The handler keeps the cookies that answers set, a redirect's and a refusal's too, and sends each with the requests it is for, by RFC
6265. They are in a store of HttpAsm's own, `HttpAsmCookies`. Give the handler one of yours to read a session's cookie, to set one, or
to share what two handlers know:

```csharp
var cookies = new HttpAsmCookies();
using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Cookies = cookies }));

string? session = cookies["https://shop.example/", "sid"];                       // what a request there would send
cookies.Add(new HttpAsmCookie("lang", "en", "shop.example") { Secure = true });  // one of your own
cookies.Clear();                                                                 // logged out everywhere
cookies.ClearSession();                                                          // as a browser that closes

foreach (HttpAsmCookie cookie in cookies.GetCookies("https://shop.example/"))    // logged out of one site
{
    cookies.Remove(cookie);
}
```

What is listed or enumerated is a copy, so any thread may do all this while requests are on their way. `Cookies = null` keeps none and
sends none. A request that brings a `Cookie` field of its own is sent with both, in one field.

**A session across runs** is a line each way, with .NET's JSON:

```csharp
File.WriteAllText("cookies.json", JsonSerializer.Serialize(cookies));
HttpAsmCookies cookies = [.. JsonSerializer.Deserialize<HttpAsmCookie[]>(File.ReadAllText("cookies.json"))!];
```

Footgun: that file holds every session in the clear, and whoever reads it is logged in. Keep it where you keep passwords.

**When a cookie is not kept,** the handler says nothing, as .NET's. Ask the store: `cookies.SetCookie(uri, value)` judges a Set-Cookie value
as if a server had sent it, and throws a `CookieException` that names the rule and what to do. `Add` throws one too for a cookie of your
own that could not be sent; it takes the place of the one with its name, domain and path.

**The limits** are the store's: `Capacity` 3,000, `PerDomainCapacity` 180, `MaxCookieSize` 4,096 octets. Past the first two the cookie goes
that was not used for longest. Footgun: no list of public suffixes comes with HttpAsm, so a server at `a.co.uk` can set a cookie that
`b.co.uk` is sent, as with .NET's container; `IsPublicSuffix` takes a function that knows the list.

### Coming from CookieContainer

| .NET's `CookieContainer` | `HttpAsmCookies` |
|---|---|
| `container.GetCookies(uri)["sid"]?.Value` | `cookies[uri, "sid"]` |
| `container.GetCookieHeader(uri)` | `cookies.GetCookieHeader(uri)` |
| `container.Add(uri, new Cookie("a", "1"))` | `cookies.Add(new HttpAsmCookie("a", "1", uri.Host))` |
| `container.SetCookies(uri, "a=1, b=2")` | `cookies.SetCookie(uri, "a=1")` for each |
| `container.GetAllCookies()` | the store itself: `foreach (HttpAsmCookie cookie in cookies)` |
| `cookie.Expired = true` | `cookies.Remove(cookie)` |

The store has no `System.Net.Cookie` in it, for two reasons. That type cannot say that a cookie is for its host alone: a session saved with
it and loaded again is sent to every host below that one from then on. And a program deletes a .NET cookie by setting its `Expired`, which
would compile against a copy, and delete nothing.

A server's cookies are read otherwise in places, by the RFC or as browsers read them; what matters of it is listed
[beside CookieContainer](../architecture/http/cookies.md#beside-cookiecontainer).

## The options

| `HttpAsmClientOptions` | Default | `SocketsHttpHandler`'s counterpart |
|---|---|---|
| `MaxRedirects` | 50; 0 follows none | `MaxAutomaticRedirections`, `AllowAutoRedirect` |
| `Cookies` | a store of its own; null keeps none | `CookieContainer`, `UseCookies` |
| `MaxConnectionsPerOrigin` | unlimited | `MaxConnectionsPerServer` |
| `ConnectTimeout` | infinite (the caller's timeout bounds it) | `ConnectTimeout` |
| `IdleTimeout` | one minute | `PooledConnectionIdleTimeout` |
| `ConnectionLifetime` | infinite | `PooledConnectionLifetime` |
| `Tls` | the system's trusted roots; HTTP/3 sessions resumed (`AllowTlsResume`) | `SslOptions` |
| `Engine` | `Workers` | - |
| `Workers` | one per CPU the process may use | - |
| `IoBackend` | `Epoll` (or `IoUring`) | - |
| `MaxResponseDrainSize` | 1 MiB | `MaxResponseDrainSize` |
| `ResponseDrainTimeout` | two seconds | `ResponseDrainTimeout` |
| `Expect100ContinueTimeout` | one second | `Expect100ContinueTimeout` |
| `EnableMultipleHttp2Connections` | false | `EnableMultipleHttp2Connections` |
| `EnableMultipleHttp3Connections` | false | `EnableMultipleHttp3Connections` |
| `EnableEarlyData` | false | - |
| `Http2ConnectionPerWorker` | false (one HTTP/2 or HTTP/3 connection per origin) | - |
| `KeepAlivePingDelay` | infinite (no pings) | `KeepAlivePingDelay` |
| `KeepAlivePingTimeout` | 20 seconds | `KeepAlivePingTimeout` |
| `KeepAlivePingPolicy` | `Always` | `KeepAlivePingPolicy` |
| `Decompression` | gzip, deflate, br and zstd, by the handler's own rule ([Content codings](#content-codings)) | `AutomaticDecompression` (`None`) |

The handler copies the options when it is built: changing them afterwards changes no handler.

- **No response timeout of its own**, as with .NET's handler: `HttpClient.Timeout` and the request's token end a
  request at once - in the worker, its connection closed rather than kept busy.
- **A connect that fails fails its request at once**, with its own error (`ECONNREFUSED`, `ETIMEDOUT`, the TLS alert);
  the next request dials again.
- **`IdleTimeout` or `ConnectionLifetime` at zero** reuses nothing: every request asks the server to close.
- **`MaxResponseDrainSize` or `ResponseDrainTimeout` at zero** drains nothing: a response disposed before its end
  closes its connection (over HTTP/2 and HTTP/3, its stream alone, as it does with any limit).
- **Host names** are resolved once a minute rather than for every request; a request that fails makes the next one
  resolve its name again.

## Footguns

- **A handler per request** opens a connection, and starts the workers engine's threads, per request. One that nobody disposes
  ends, its threads and its connections with it, only once the garbage collector finds that nobody holds it.
- **`TrustedRoots` replaces the system's roots**: a handler trusting a private root fails every public site
  (`unknown_ca`). Use one handler per trust.
- **`Blocking` with many requests waiting** starves (above).
- **A response never disposed holds its connection**, or its stream over HTTP/2 and HTTP/3: its body's rest waits unread, and
  the next request may wait for its place. The garbage collector gives it back once nothing of the response can be reached, as with
  .NET's own handler - but it runs when memory asks for it, not when connections run out. Dispose every response - a `using` - or read its
  body to the end.
- **A server that never sends a 100** costs every request that expects one `Expect100ContinueTimeout`: an HTTP/1.0
  hop, or a server that answers only once it has the body. Ask only where a refusal before the body saves more than
  a round trip costs.
- **A final answer before the 100 closes the connection**: the server may still wait for the body, so the next
  request dials. .NET's handler sends a small body, or any body after a success, to keep its connection. A 417
  (Expectation Failed) is returned as it came, not repeated without the expectation - as .NET's handler returns it.
- **`KeepAlivePingDelay` under the default policy** pings every pooled HTTP/2 connection while it idles - a frame
  each way per delay, for as long as `IdleTimeout` keeps it. `WithActiveRequests` pings only connections carrying a
  request.
- **One origin's HTTP/2 or HTTP/3 requests run on one worker**: its connection, and any more `EnableMultipleHttp2Connections`
  or `EnableMultipleHttp3Connections` opens, belong to one worker, whose one thread carries them all - several origins spread over the workers, one origin
  does not. On four cores that worker read 1 MiB answers 1.29 times slower than four workers each with a connection of
  its own, and cost less CPU for every answer; `Http2ConnectionPerWorker` gives each worker its own.
- **`EnableEarlyData` lets a stranger repeat a GET.** Whoever watches the network can record a connection's first packets and send them to the
  server again, which may answer the request twice, or later than it was meant. Turn it on only for origins where a repeated GET changes
  nothing that matters.
- **One handler sends one set of cookies**, whoever asks: a server that shares a client among its users sends one user's session
  with the next one's request. `Cookies = null` there, or a handler for each user.
- **A field of your own goes wherever a redirect leads:** an `X-Api-Key` in `DefaultRequestHeaders` is sent to whatever host a server
  names. `Authorization` is not, and `MaxRedirects = 0` leaves the decision to you.
- **An `Accept-Encoding` of your own turns decoding off** while `Decompression` is left alone. A
  `DefaultRequestHeaders.AcceptEncoding` that a program had for another handler brings compressed octets: take it out, or
  set `Decompression`.
- **A few compressed octets can stand for gigabytes.** Nothing is decoded before it is read, and
  `HttpClient.MaxResponseContentBufferSize` counts decoded octets: lower it (it is 2 GB) where a program reads strangers'
  answers whole, and count for yourself where you read a stranger's stream.

What it costs against `SocketsHttpHandler`, measured: [the HttpClient handler's benchmarks](../benchmarks/httpclient.md).
