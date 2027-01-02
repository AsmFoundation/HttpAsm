# HttpClient

`HttpAsm.Net.Http` is an `HttpMessageHandler` whose connections, TLS, QUIC, HTTP/1.1, HTTP/2 and HTTP/3 are HttpAsm's:
give `HttpAsmHandler` to an `HttpClient` in place of .NET's `SocketsHttpHandler`, and the rest of the application stays
as it is. It does for a request what .NET's does: it goes through the machine's proxy, follows redirects, keeps cookies, and
answers a server or a proxy that asks who is there. Compressed answers come decoded.

> [!NOTE]
> **Linux x64 only:** elsewhere the first request throws `PlatformNotSupportedException`, though building the handler works
> everywhere; `HttpAsmHandler.IsSupported` says it beforehand, and the exception names what to use there: .NET's handler, or in a browser app `new HttpClient()`. What `SocketsHttpHandler` has and this handler has not yet - client certificates, `ConnectCallback`, WebSockets, metrics and
> traces among it - is [listed](httpclient-moving.md#what-is-not-there-yet).

## Using it

```sh
dotnet add package HttpAsm.Net.Http --prerelease
```

```csharp
using var client = new HttpClient(new HttpAsmHandler());
string page = await client.GetStringAsync("https://example.com/");
```

One handler for the application's life, as with .NET's own: its pools and its worker threads are its own, so a handler
per request opens a connection - and starts workers - per request.

An application that has settings for .NET's handler keeps them under their names:
[Coming from SocketsHttpHandler](httpclient-moving.md) has the line to change, and what behaves otherwise after it.

## With IHttpClientFactory

The package `HttpAsm.Extensions.Http` (`dotnet add package HttpAsm.Extensions.Http --prerelease`) gives a named or typed client's builder
`UseHttpAsm`, beside `AddHttpClient`:

```csharp
builder.Services.AddHttpClient("api", c => c.BaseAddress = new Uri("https://api.example.com/"))
    .UseHttpAsm(o => o.ConnectionLifetime = TimeSpan.FromMinutes(5));
```

- `HttpAsmHandler` becomes the client's primary handler, built from the options the delegate sets; the factory's own
  handlers stay in front of it. `UseHttpAsm((o, services) => ...)` reads the application's services - its
  configuration - when the handler is built, `UseHttpAsm()` takes the defaults, and `UseHttpAsm(options)` takes options made before,
  under HttpAsm's names or .NET's. Footgun: client names that are given the same options share their cookies.
- **One handler for the client's life:** the handler lifetime becomes infinite. The factory's two-minute rotation would
  start new worker threads each time, and the handler needs none: it follows a server that moves by itself ([how](#the-options)).
  Set `ConnectionLifetime` where several servers stand behind one name or one balancer.
- **The handlers end with the service provider.** The factory never disposes a handler it holds active, not even when
  its provider is disposed, so `UseHttpAsm` disposes the ones it built then. A client kept past that throws
  `ObjectDisposedException`; what is under way goes on to its end, and the workers stop behind it.
- Footgun: the handler's [cookies](#cookies) live as long as it does. In an application that serves many users set `o.Cookies = null`.
- Footgun: every client name gets a handler, and workers, of its own - one worker per CPU by default. Give a client that
  sends little fewer `Workers`, or share one name. A `SetHandlerLifetime` after `UseHttpAsm` wins, and then each new
  handler starts new workers. An old one goes once no client of it is left; an answer that is still read then is read to its
  end all the same.

## What to set

Most programs need nothing, or one property of `HttpAsmClientOptions`:

| For | Set |
|---|---|
| Servers whose certificates a root of your own signs | `Tls = new HttpAsmTlsOptions { TrustedRoots = [...] }` ([HTTPS](#https)) |
| A proxy; or none, whatever the machine's settings say | `Proxy = new WebProxy(...)`; `Proxy = null` ([Proxies](httpclient-proxies.md)) |
| A server that asks for a name and a password | `Credentials` ([Credentials](httpclient-credentials.md)) |
| An application that asks for many users with one client | `Cookies = null` ([Cookies](#cookies)) |
| Addresses that other people give the program | `MaxRedirects = 0` ([Redirects](#redirects)) |
| Servers that come and go behind one name or one balancer | `ConnectionLifetime`: a few minutes |
| A gateway that closes a connection after a time of silence | `IdleTimeout`: less than that |
| A client that sends little | `Workers`: 1 or 2 threads rather than one for each CPU |
| HTTP/2 or HTTP/3 | nothing here: the request's version and policy ([HTTP versions](#http-versions)) |
| A server at an address, with a name of its own | nothing here: the request's `Host` header ([HTTPS](#https)) |

[The options](#the-options) lists all of them, with their defaults.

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

Footgun: a field of your own goes wherever a redirect leads, and so does the content after 307 and 308. An `X-Api-Key` in
`DefaultRequestHeaders` is sent to whatever host a server names.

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
```

**Logging out** is taking cookies out of the store: `cookies.Clear()` takes all of them, `cookies.ClearSession()` those that a browser
forgets when it closes, and this one site's:

```csharp
foreach (HttpAsmCookie cookie in cookies.GetCookies("https://shop.example/"))
{
    cookies.Remove(cookie);
}
```

What is listed or enumerated is a copy, so any thread may do all this while requests are on their way. A request that brings a `Cookie`
field of its own is sent with both, in one field.

Footgun: **one handler sends one set of cookies**, whoever it asks for. An application that shares a client among its users sends one
user's session with the next one's request. Set `Cookies = null` there, which keeps none and sends none, or give each user a handler.

**A session across runs** is a line each way, with .NET's JSON:

```csharp
File.WriteAllText("cookies.json", JsonSerializer.Serialize(cookies));                                         // at the end of one run
HttpAsmCookies kept = [.. JsonSerializer.Deserialize<HttpAsmCookie[]>(File.ReadAllText("cookies.json"))!];    // at the start of the next
```

Footgun: that file holds every session in the clear, and whoever reads it is logged in. Keep it where you keep passwords.

**When a cookie is not kept,** the handler says nothing, as .NET's. Ask the store: `cookies.SetCookie(uri, value)` judges a Set-Cookie value
as if a server had sent it, and throws a `CookieException` that names the rule and what to do. `Add` throws one too for a cookie of your
own that could not be sent; it takes the place of the one with its name, domain and path.

**The limits** are the store's: `Capacity` 3,000, `PerDomainCapacity` 180, `MaxCookieSize` 4,096 octets. Past the first two the cookie goes
that was not used for longest. Footgun: no list of public suffixes comes with HttpAsm, so a server at `a.co.uk` can set a cookie that
`b.co.uk` is sent, as with .NET's container; `IsPublicSuffix` takes a function that knows the list.

For a program that has a `CookieContainer`, [each of its calls](httpclient-moving.md#cookies) has a counterpart here.

## Credentials and proxies

- **A server that asks who is there (401)** is answered with Basic, Digest, NTLM or Negotiate once `Credentials` are set:
  [Credentials](httpclient-credentials.md).
- **The machine's proxy settings hold,** as for .NET's handler, until `Proxy` is set. Requests go through HTTP and SOCKS proxies:
  [Proxies](httpclient-proxies.md).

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
- **What it holds** while a content is read, for each of its codings: a buffer for what comes, 16 KiB where that is little at a time
  and 256 KiB at the most, and a decoder of 127 KiB.
  br's and zstd's grow with the content, up to the window the server compressed it with: 22 MiB for br and 9 MiB for zstd at
  the most. Both go back at the content's end. The process keeps decoders of up to 1 MiB for the next answers, one for each
  processor, and frees those that two full garbage collections found unused.

Footgun: **an `Accept-Encoding` of your own turns decoding off** while `Decompression` is left alone. A
`DefaultRequestHeaders.AcceptEncoding` that a program had for another handler brings compressed octets: take it out, or set
`Decompression`.

Footgun: **a few compressed octets can stand for gigabytes.** Nothing is decoded before it is read, and
`HttpClient.MaxResponseContentBufferSize` counts decoded octets: lower it (it is 2 GB) where a program reads strangers' answers whole,
and count for yourself where you read a stranger's stream.

Set or left alone, a content that stops in the middle of its coding fails here, where .NET's handler hands over its beginning. That and the
other differences: [Content codings](httpclient-moving.md#content-codings).

## Request bodies

- **`ByteArrayContent`, `StringContent`, `FormUrlEncodedContent` and `ReadOnlyMemoryContent`** hold their octets
  already: the content's own memory is lent to the worker whole, one hand-off, nothing copied.
- **Any other content** - a `StreamContent`, a `JsonContent`, a content of your own - is sent as it writes itself.
  Its writes are gathered into pieces lent to the worker, four at most at once - 64 KiB at first, 1 MiB once the body
  outgrows that and for as long as it fills them; a write of 1 MiB or more is
  lent as it is, from the writer's own memory, and completes once the worker is done with it, as a write to a
  socket completes once the kernel took it. The body is framed by the content's length, or chunked when it
  declares none. A content that ends inside its first piece, and the whole declared body written at once, go in
  one post, as a kept content does.
- **A content that waits** - for a recording to go on, for the next part of what it passes on - has what it wrote sent 20 ms after the
  first octet of it, and its request's head as long after it began to wait, though it never flushes; a flush sends both at once.
  (.NET's handler keeps up to 4 KiB over HTTP/1.1 and 32 KiB over HTTP/2 until a flush.)
- **A content that flushes often** never waits for what it flushed to leave. While three pieces are on their way, whatever else is flushed stays with what is written next, and leaves as soon as one of the three has. So a flush behind each small message costs little ([Uploads that flush](../benchmarks/httpclient.md#uploads-that-flush)).
  - Footgun: a flush is no border that the server sees. Several may come as one chunk or one frame, as over any network.
- **What an upload holds** goes by what is on its way: nothing while its content waits, 64 KiB while that writes a little at a time, and 4 MiB
  where the server reads more slowly than the content writes. So that many such uploads do not take a process's memory, there are never more pieces of 1 MiB than an
  eighth of it, 256 at the most. An upload that finds none left goes on in pieces of 64 KiB.
- **A content that waits hears that its request is over** - refused, given up, or answered to its end over HTTP/2 or HTTP/3 - by the
  token that its `SerializeToStreamAsync` was given. A write after that throws an `OperationCanceledException`, or, where the request
  failed, an `IOException` that says why. The send's own token ends the content only until the answer is there.
  - Footgun: over HTTP/1.1 nobody looks for the answer before the content's end, as with .NET's handler. A server that answers early,
    or closes, is heard with the content's next write.
- **What was sent arrives, though the answer came first.** Over HTTP/2 and HTTP/3 a server may answer before it has read a content. The connection stays
  until the server has all of it. A `Dispose` right behind such an answer waits for that, five seconds at the most. (.NET's handler closes the
  connection, and the server may lose what it had not read yet.) Nobody waits for the content of a request that was cancelled, or that failed.
- **A content may be asked for the same again:** after a redirect or a challenge, and where a server over HTTP/2 or HTTP/3 says that it did
  nothing with a request whose content had begun to leave. Servers do when they retire a connection (`GOAWAY`) or have too much to do. The request goes again
  then, three times at the most, whatever its method, and its `SerializeToStreamAsync` is called once more, as by .NET's handler: at once the first time, after
  40 ms the second, after 160 the third.
  - A content that cannot say it again - a `StreamContent` over a stream that does not seek, a gRPC call that streams its messages - fails its request with
    that refusal, by which the program may open its source anew and ask again. So does one that writes less than it had written, or that does not
    come to its end within a second of the refusal.
  - A content that fails by itself is told by its own exception, whether its server had refused the request before or not.
  - Footgun: a content of your own that passes on what it has left when it is asked again sends its server the rest for the whole. Give it a length
    (`Content-Length`), which is held to, or have it throw.
- **A content that writes more or fewer octets than it declared** fails its request with an
  `HttpRequestException`, as .NET's handler fails it. What a content throws comes out of the request as it does there: an
  `IOException` and an `InvalidOperationException` inside an `HttpRequestException`, any other as it was thrown.
- **`Expect: 100-continue`** (`request.Headers.ExpectContinue = true`): under `Workers` the head goes first and the
  body once the server's 100 came or `Expect100ContinueTimeout` passed, as .NET's handler sends it - and a content
  that writes itself is serialized only then. A server that answers first (a 413, say) gets no body, and the
  content is never serialized: the answer is the response, and the connection closes after it. After a 401 that the
  handler has [credentials](httpclient-credentials.md) for, the request goes again, and its content with it; only a server that asks by
  NTLM or Negotiate is sent it each time, for its connection has to go on. `Blocking` sends no expectation: its bodies go with
  their heads.
  - Footgun: a server that never sends a 100 - an HTTP/1.0 hop, one that answers only once it has the body - costs each such request
    one `Expect100ContinueTimeout`. Ask only where a refusal before the body saves more than a round trip costs.
  - Footgun: a final answer before the 100 closes the connection, for the server may still wait for the body, and the next request
    dials. .NET's handler sends a small body, or any body after a success, to keep its connection.
  - A 417 (Expectation Failed) is returned as it came, not repeated without the expectation, as .NET's handler returns it.

## Response bodies

`SendAsync` completes at the response's head, and the body follows as the caller reads it - the worker reads none of
it ahead of the caller, so a reader that waits leaves the rest in the server's sending and the kernel's buffers, as
with .NET's own handler. (The `Blocking` engine is another matter: there `SendAsync` completes once the whole answer is in memory.)

- **Reads of the response's stream** smaller than 256 KiB go through a read-ahead of up to 256 KiB: one hand-off from
  the worker for each 256 KiB, then the reads after it are answered from what it brought. A larger read is lent to the
  worker whole, and over HTTP/1.1 a body with a Content-Length is received straight into it, or opened into it from its TLS
  records. A read gets what is there by then, however many chunks, records or frames that is. A body that names no length
  is asked for 64 KiB first, and then for as much as its server keeps up with: one that waits for the server's next word,
  an event stream say, holds 16 KiB.
- **A read into an empty buffer** (`ReadAsync(Memory<byte>.Empty)`) waits until there is something to read, or the end, and takes
  nothing, as with .NET's handler: who carries many quiet streams needs a buffer only for one that has said something.
- **HttpClient's own buffering** - `GetByteArrayAsync`, `GetStringAsync`, `ReadAsByteArrayAsync`, and `GetAsync` with
  its default `ResponseContentRead` - takes the body in reads of its length, up to 1 MiB each, each answered only once
  it is full: a 1 MiB answer is one hand-off from the worker. One without a length is asked for 64 KiB first and four
  times as much each time, so its first megabyte is three.
- **A response disposed before its end is drained**: its worker reads the rest and drops it, then keeps the
  connection for the next request - unless more is left than `MaxResponseDrainSize` (known at once from a
  Content-Length; then the connection closes at once), the drain takes longer than `ResponseDrainTimeout`, or the
  body ends with the connection's close. A body disposed while a read of it waits on another thread closes its
  connection. All this is HTTP/1.1's: over HTTP/2 and HTTP/3 the stream alone ends, at once, and the connection goes on.
- **A read that waits while its response is disposed on another thread** ends with an `IOException`, as with .NET's handler; one whose
  token is cancelled with a `TaskCanceledException`, over any protocol. A read that begins after the disposal is a mistake of the
  program's: `ObjectDisposedException`.
- Footgun: **a response never disposed holds its connection**, or its stream over HTTP/2 and HTTP/3: its body's rest waits unread, and
  the next request may wait for its place. The garbage collector gives it back once nothing of the response can be reached, as with
  .NET's own handler - but it runs when memory asks for it, not when connections run out. Dispose every response - a `using` - or read
  its body to the end.
- **A body that streams is read once**: a second stream or serialization of its content is refused, as .NET's handler refuses a
  network body read twice. (A small one that came whole with its head is in memory, and may be read again.)
- **Trailer fields**, what a server says behind a body, are in `response.TrailingHeaders` once the body was read to its end. A server may
  want to hear that they are welcome: `request.Headers.TE.Add(new("trailers"))` tells it. HTTP/1.1's come without those that are too late there
  to mean anything (`Content-Length`, `Set-Cookie` and their like), as with .NET's handler.
- A failure after the head fails the read that meets it with an `HttpIOException`, as .NET's handler reports it: `ResponseEnded` where the
  server cut the body short, an `HttpProtocolException` with the error code where it broke off an HTTP/2 or HTTP/3 stream.

**gRPC** tells in a trailer field how a call ended. grpc-dotnet's client works over this handler, over HTTP/2 and HTTP/3, in calls and in
streams both ways:

```csharp
using var channel = GrpcChannel.ForAddress("https://api.example.com",
    new GrpcChannelOptions { HttpHandler = new HttpAsmHandler(), DisposeHttpClient = true });
```

`HttpVersion = HttpVersion.Version30` beside these two asks for HTTP/3.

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

`HttpResponseMessage.Version` is the answer's own: 3.0, 2.0, 1.1 or 1.0, whatever the request asked for. A request of version 1.0
goes as one of 1.1, and one of any other version than these four is refused.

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
  time. Where it failed - nothing listens there, a network drops UDP - TCP carries everything for ten minutes, as with
  .NET's handler, and then HTTP/3 is tried again in the background; a change of the machine's network ends that rest.
- **Where the server says it is.** `Alt-Svc` moves an origin's HTTP/3 to another port or another host, and says when it is
  gone; the certificate there must name the origin's own host, as everywhere.
- **`RequestVersionExact` 3.0** makes no TCP connection at all, and fails where HTTP/3 cannot be had - after ten seconds, or a
  shorter `ConnectTimeout`, where nothing answers.
- **Later connections resume.** A connection to an origin resumes the TLS session an earlier one was given: keys are exchanged as always, but no
  certificate is sent or checked again. `Tls.AllowTlsResume` turns that off, as in .NET's handler.
- **Early data, if you ask for it.** With `EnableEarlyData` the requests that wait for such a connection go in its very first packets, and their
  answers come a round trip sooner: GET, HEAD, OPTIONS and TRACE without content; every other request waits for the handshake.
  A server that does not want them early gets them again by itself. Footgun: **it lets a stranger repeat a GET.** Whoever watches the
  network can record a connection's first packets and send them to the server again, which may answer the request twice, or later than it
  was meant. Turn it on only for origins where a repeated GET changes nothing that matters.
- **Past the server's stream limit** requests wait for a stream; `EnableMultipleHttp3Connections` opens more connections for
  them, as its HTTP/2 counterpart does.
- **From far away,** over HTTP/3 and HTTP/2, a response's receive window grows to 16 MiB while the server waits for it, as `SocketsHttpHandler`'s does over
  HTTP/2, and the connection's later responses begin where one came to
  ([the measurement](../benchmarks/httpclient.md#on-a-long-path)).

### HTTP/2

- **One connection per origin**, as .NET's handler keeps, HTTP/3's too: every HTTP/2 request to an origin goes to one worker, which
  sends it on that origin's connection, and on any more that `EnableMultipleHttp2Connections` opens. Footgun: that worker's one thread
  carries them all; several origins spread over the workers, one origin does not. `Http2ConnectionPerWorker = true` gives every worker a
  connection of its own to the origin instead - for one origin's large downloads on many cores. On four cores it read 1 MiB answers
  1.29 times faster, and cost more CPU a request in every scenario ([the measurement](../benchmarks/httpclient.md#http2)); and RFC 9113
  asks a client for one connection.
- **A server that chooses HTTP/1.1** when offered `h2` as well is spoken to in HTTP/1.1 from its first such answer on,
  offering `http/1.1` alone, as .NET's handler stops offering it `h2`; the origin's requests then spread over the
  workers, as HTTP/1.1's do (under [a low limit on connections](#the-options) neither: one worker carries them, and offers both).
- **Past the server's stream limit** (its `SETTINGS_MAX_CONCURRENT_STREAMS`) the requests wait for a stream on the
  open connection; with `EnableMultipleHttp2Connections` another connection opens for them, on the same worker, up to
  `MaxConnectionsPerOrigin`.
- **Keep-alive pings:** with `KeepAlivePingDelay` set, a connection from which nothing came for that long sends a
  PING, and one whose ACK does not come within `KeepAlivePingTimeout` is taken for broken: its requests fail with an
  `HttpRequestException` - except an idempotent request (not a streamed upload) whose answer had not begun, on a
  connection that had answered before, which goes again on a new one. A ping behind an upload has that time anew for as long as the server takes
  some of it: a slow line is not taken for a dead one. `KeepAlivePingPolicy` says whether idle
  connections ping too (`Always`, .NET's default: a frame each way per delay, for as long as `IdleTimeout` keeps them) or only
  those carrying a request (`WithActiveRequests`). Pings never keep an idle connection open: `IdleTimeout` still closes it.

## HTTPS

Every server's certificate chain is validated by HttpAsm's engine: it must reach a trusted root, and the certificate
must name the request's host - its DNS name, which is also sent as the server name, or its address for an address
literal. Which roots are trusted is read once, at the handler's first `https` request:

| A root | Is trusted |
|---|---|
| in the distribution's bundle, on Debian `/etc/ssl/certs/ca-certificates.crt` | by default |
| in a file of its own beside it in `/etc/ssl/certs`, as a container's mount leaves it, whatever its name | by default |
| in the file that `SSL_CERT_FILE` names | in the place of the bundle's |
| in a folder that `SSL_CERT_DIR` names | in the place of those in `/etc/ssl/certs` |
| in `TrustedRoots` | in the place of all others |

The two variables mean what they mean to .NET's handler, and each stands in the place of its own half alone:

- **`SSL_CERT_DIR=/my/roots` adds a folder of your own** to the bundle. What else lies in `/etc/ssl/certs` as a file of its own no longer counts:
  `SSL_CERT_DIR=/my/roots:/etc/ssl/certs` keeps that too.
- **`SSL_CERT_FILE` with a root of your own adds it** to those of the folder, which on Debian are the public ones.
- **Your own roots and no other** are what `TrustedRoots` says, or both variables together.

A handler that finds no root at all says so with its first `https` request.

`TrustedRoots` never adds to the system's roots, so a handler that trusts a private one fails every public site (`unknown_ca`), and each
trust wants a handler of its own:

```csharp
var options = new HttpAsmClientOptions
{
    Tls = new HttpAsmTlsOptions { TrustedRoots = [X509CertificateLoader.LoadCertificateFromFile("internal-root.cer")] },
};
using var client = new HttpClient(new HttpAsmHandler(options));
```

A refused server fails the request with the alert that ended the handshake in the message - `unknown_ca` for a chain
that no trusted root signs, or that misses a certificate between, `bad_certificate` for a certificate that does not name the host,
`certificate_expired`. There is no option that accepts any certificate. Whether one was revoked is not asked, as .NET's handler does not ask unless it is told to.
[Validating certificates](certificates.md) has what the engine checks.

**A server reached by its address:** put the address in the URI and the name in the request's `Host` header
(`request.Headers.Host = "api.example.com"`). That name is sent, and is the one the certificate must have, as with .NET's handler.

**Some old servers that .NET's handler still talks to are refused.** HttpAsm speaks TLS 1.3, and TLS 1.2 as its rules stand
today (RFC 9325): key exchange by ECDHE, AES-GCM or ChaCha20-Poly1305, and the extended master secret. A server that has
nothing newer than CBC suites, or whose TLS library does not know the extended master secret (OpenSSL's does since 1.1.0, of
August 2016), ends in `handshake_failure`, where .NET's handler goes by the system's OpenSSL and connects. No option changes that:
[TLS 1.2](../architecture/tls/tls12.md) has the rules, each with its document.

## The engines

| `Engine` | Each request | Choose it |
|---|---|---|
| `Workers` (the default) | is handed to one of HttpAsm's event loops, sent over that loop's pooled connections and answered there; the caller's code resumes on the thread pool | for requests in flight together - the cheapest there |
| `Blocking` | runs whole as one blocking call of the library's client, on a thread-pool thread | for one request at a time - the cheapest there |

Footgun: under `Blocking`, every request in flight holds a thread-pool thread for its whole exchange, and the pool adds
threads slowly: 256 requests at a time to a server that takes 50 ms for each went through at 143 a second, where that server allows
5,120 and `Workers` reached them ([the measurement](../benchmarks/httpclient.md#in-the-clear)).

Footgun: `Blocking` reads an answer whole before the program sees its head, and holds it in memory till then: 2 GB, if the server
sends so much. `HttpClient.MaxResponseContentBufferSize` does not make it less, nor does reading the answer as a stream. Choose
`Workers` for servers that are not your own: it holds back what nobody has read yet.

## The options

| `HttpAsmClientOptions` | Default | `SocketsHttpHandler`'s counterpart |
|---|---|---|
| `MaxRedirects` | 50; 0 follows none | `MaxAutomaticRedirections`, `AllowAutoRedirect` |
| `Cookies` | a store of its own; null keeps none | `CookieContainer`, `UseCookies` |
| `Decompression` | gzip, deflate, br and zstd, by the handler's own rule ([Content codings](#content-codings)) | `AutomaticDecompression` (`None`) |
| `Credentials` | none: a 401 is the response ([Credentials](httpclient-credentials.md)) | `Credentials` |
| `PreAuthenticate` | false: Basic and Digest wait to be asked, each time | `PreAuthenticate` (Basic alone) |
| `Proxy` | the machine's settings ([Proxies](httpclient-proxies.md)); null goes directly | `Proxy` and `UseProxy` |
| `DefaultProxyCredentials` | none | `DefaultProxyCredentials` |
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

The handler copies the options when it is built: changing them afterwards changes no handler.

**`SocketsHttpHandlerOptions` has the same settings under .NET's names,** the third column's, with .NET's defaults, for an application that
[moves over](httpclient-moving.md). One default differs between the two classes, the content codings': .NET's name begins with none.

- **No response timeout of its own**, as with .NET's handler: `HttpClient.Timeout` and the request's token end a
  request at once - in the worker, its connection closed rather than kept busy. Footgun: both count until the answer is
  handed over, and with `ResponseHeadersRead` or `GetStreamAsync` that is at its head. From there a server that says nothing
  more holds its reader until the token of that read is cancelled: give each `ReadAsync` one.
- **A connect that fails fails its request at once** ([what a program catches](#when-a-request-fails)); the next request
  dials again.
- **A connection that the server closed while it idled fails no request.** Its end is seen before anything is sent, and the
  request takes the next connection, a POST too. A server that closes just as the request comes is another matter: it may
  have acted on it, so an idempotent request (not a streamed upload) goes again and any other fails with `ResponseEnded`.
  Over HTTP/1.1 a server may say how long it keeps an idle connection (`Keep-Alive: timeout=N`); the handler then leaves that
  connection a second sooner, whatever `IdleTimeout` says, as .NET's does. For a server that does not say it, an `IdleTimeout`
  below its own avoids that moment.
- **`IdleTimeout` or `ConnectionLifetime` at zero** reuses nothing: every request asks the server to close. `Timeout.InfiniteTimeSpan`
  sets either no end, and so does anything past 24 days, `TimeSpan.MaxValue` say. The two windows of the pings read them alike.
- **`MaxConnectionsPerOrigin` counts the connections of all workers together.** Requests over HTTP/1.1 that come past it wait, and go
  in the order they came. Where a request leaves the protocol to its server (`https`, and version 2.0 or 3.0 with
  `RequestVersionOrLower`), a limit that gives each worker fewer than 64 connections, below 1,024 on a machine with 16 CPUs, has one
  worker carry that server's requests: enough for HTTP/2, and a ceiling where the server chooses HTTP/1.1. Such a program asks for
  1.1 if it needs the speed of all its CPUs. An HTTP/2 or HTTP/3 connection that takes no more requests, past its `ConnectionLifetime` or
  sent away by its server, stays open for the answers still on it, and another opens in its place meanwhile: the server may see one more
  than the limit for as long as such an answer lasts, an event stream's say.
- **A server that no request came for in a while is forgotten,** once its connections closed: a program may reach as many in its
  life as it likes, and pays for those that it still asks. The next request there begins as the first one did.
- **`MaxResponseDrainSize` or `ResponseDrainTimeout` at zero** drains nothing: a response disposed before its end
  closes its connection (over HTTP/2 and HTTP/3, its stream alone, as it does with any limit).
- **Host names** are looked up once a minute rather than for every request, and one address of a name is used: its first IPv4 one, or its
  first IPv6 one where it has no other. No second address is tried; after a request that failed the next one that has to connect looks the name up again.
- **A server that moves is followed.** While connections are open no request waits for its name: the one that finds the minute over goes
  over them, and the lookup beside it says where the next one goes. .NET's handler stays with its connection for as long as that lives.
  A name server that is out, or that has no such name any more, stops nobody whose connections are open; a request that has to
  open one waits for it, for 1.8 seconds at most where an address was known before, and then goes there.
- **A name of several servers** keeps to one of them while connections are open there and the name still has it, for as long as a connection may live
  (`ConnectionLifetime`). So a name that answers with another server first each time costs no new connections, and a limit brings the
  requests to every server in turn.

## When a request fails

What a program catches is what .NET's handler has it catch, so a retry policy written for the one holds for the other. The
exception's message names the library's own code.

| What happened | What is thrown | .NET's own exception inside |
|---|---|---|
| The request names no absolute URI | `InvalidOperationException` | - |
| It asks for a version or a scheme that is none of HTTP's, or for `TransferEncodingChunked` in HTTP/1.0; or it needs HTTP/2, HTTP/3 or a proxy, and the engine is `Blocking` | `NotSupportedException` | - |
| It sets `TransferEncodingChunked` and has no content | `HttpRequestException`: `Unknown` | `InvalidOperationException` |
| It cannot be sent: a character past US-ASCII or a control character in a field; a field `Upgrade`; CONNECT | `HttpRequestException`: `Unknown` | - |
| HTTP/3 alone may carry it, and it goes over `http` or through a proxy | `HttpRequestException`: `VersionNegotiationError` | - |
| The name does not resolve | `HttpRequestException`: `NameResolutionError` | `SocketException` |
| Nothing listens there, no route leads there | `HttpRequestException`: `ConnectionError` | `SocketException` |
| `ConnectTimeout` passed | `TaskCanceledException` | `TimeoutException` |
| A proxy opened no tunnel ([Proxies](httpclient-proxies.md#when-the-way-fails)) | `HttpRequestException`: `ProxyTunnelError`, an HTTP proxy's status in `StatusCode` | `IOException` of a SOCKS one, else - |
| The TLS handshake failed: the certificate, the alert, a server that closed in it | `HttpRequestException`: `SecureConnectionError` | `AuthenticationException` |
| The server closed its connection in the middle of NTLM or Negotiate, or did not prove who it is itself | `HttpRequestException`: `UserAuthenticationError` | - |
| The connection ended before the answer did | `HttpRequestException`: `ResponseEnded` | `HttpIOException` |
| What came is no HTTP, or has [a form that is refused](httpclient-moving.md#messages) | `HttpRequestException`: `InvalidResponse` | `HttpIOException` |
| The request's header fields come to more than an HTTP/2 or HTTP/3 server says that it takes. Nothing was sent, and the message has the number | `HttpRequestException` | - |
| A head of more than 64 KiB or 128 fields (255 over HTTP/2 and HTTP/3), or 64 KiB of interim answers (1xx); under `Blocking` a content of more than 2 GB | `HttpRequestException`: `ConfigurationLimitExceeded` | - |
| Over HTTP/2 or HTTP/3 the server broke the request off, or ended the connection, by an error code; or it broke a rule itself | `HttpRequestException`: `HttpProtocolError` | `HttpProtocolException`, the code in its `ErrorCode` |
| The server said that it did nothing with the request: four times, or once of a [content that cannot be asked again](#request-bodies) | `HttpRequestException`: `HttpProtocolError` | `HttpProtocolException`: `REFUSED_STREAM` (7) or `H3_REQUEST_REJECTED` (0x10b) |
| It left a keep-alive ping unanswered | `HttpRequestException`: `HttpProtocolError` | `HttpProtocolException`: `PROTOCOL_ERROR` (1), as .NET's; over HTTP/3, where QUIC gives a silent connection up, `HttpIOException` |
| It speaks no version that the request may go by: it chose HTTP/1.1 in the TLS handshake where 2.0 exactly was asked for, or resets a request for 3.0 alone with `H3_VERSION_FALLBACK` | `HttpRequestException`: `VersionNegotiationError` | -, or `HttpProtocolException` |

A response's stream throws the exception inside itself. `ErrorCode` is a number of [RFC 9113, section 7](https://www.rfc-editor.org/rfc/rfc9113#section-7) over HTTP/2 -
`CANCEL` is 8, `ENHANCE_YOUR_CALM` 11 - and of [RFC 9114, section 8.1](https://www.rfc-editor.org/rfc/rfc9114#section-8.1) over HTTP/3, where they begin at 0x100. A
server's own code from 0x7FFF on is told as 0x7FFF.

## Footguns

Those of one subject stand where it is told, above, and those of [credentials](httpclient-credentials.md#footguns) and
[proxies](httpclient-proxies.md#footguns) on their pages. For the handler as a whole:

- **A handler per request** opens a connection, and starts the workers engine's threads, per request. One that nobody disposes
  ends, its threads and its connections with it, only once the garbage collector finds that nobody holds it.
- **Disposing a handler ends no request.** New ones are refused, and what idles closes at once; but what is under way goes on for as
  long as it takes, as with .NET's handler: an answer that is read slowly, an upload, a redirect's next hop. The handler's threads and
  connections go with the last of it. Cancel what should stop. (`HttpClient`'s own disposal cancels the sends that it still waits for,
  and leaves an answer that you have to you.)
- **One handler is one user:** its [cookies](#cookies) go with every request, and a connection that
  [NTLM or Negotiate](httpclient-credentials.md#ntlm-and-negotiate) opened speaks for whoever asked first.

What it costs against `SocketsHttpHandler`, measured: [the HttpClient handler's benchmarks](../benchmarks/httpclient.md).
