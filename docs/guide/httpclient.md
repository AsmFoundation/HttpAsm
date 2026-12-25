# HttpClient

`HttpAsm.Net.Http` is an `HttpMessageHandler` whose connections, TLS, QUIC, HTTP/1.1, HTTP/2 and HTTP/3 are HttpAsm's:
give `HttpAsmHandler` to an `HttpClient` in place of .NET's `SocketsHttpHandler`, and the rest of the application stays
as it is. It does for a request what .NET's does: it goes through the machine's proxy, follows redirects, keeps cookies, and
answers a server or a proxy that asks who is there. Compressed answers come decoded.

> [!NOTE]
> **Linux x64 only:** elsewhere the first request throws `PlatformNotSupportedException`, and building the handler still works
> everywhere. **What `SocketsHttpHandler` has and this handler has not yet:** client certificates and the callbacks of `SslOptions`,
> `ConnectCallback`, `PlaintextStreamFilter`, `MaxResponseHeadersLength` (a head may have 64 KiB here, .NET's default),
> `InitialHttp2StreamWindowSize`, the two encoding selectors, and its metrics and traces. An answer's trailer fields do not come to
> `TrailingHeaders` yet, which gRPC's clients need.

## Using it

```csharp
using var client = new HttpClient(new HttpAsmHandler());
string page = await client.GetStringAsync("https://example.com/");
```

One handler for the application's life, as with .NET's own: its pools and its worker threads are its own, so a handler
per request opens a connection - and starts workers - per request.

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

## Credentials

A server that asks who is there (401) is answered once the handler has `Credentials`; without any, the 401 is the response. A
`CredentialCache` says what is for which server, and by which scheme:

```csharp
var options = new HttpAsmClientOptions
{
    Credentials = new CredentialCache
    {
        { new Uri("https://reports.example.com/"), "Digest", new NetworkCredential("ada", password) },
        { new Uri("https://intranet.example.com/"), "Negotiate", CredentialCache.DefaultNetworkCredentials },
    },
    PreAuthenticate = true,
};
using var client = new HttpClient(new HttpAsmHandler(options));
```

Of the schemes that a server offers, the strongest that you have something for is answered, in .NET's order:

| Scheme | What the server is told | What it is good for |
|---|---|---|
| `Negotiate` | a Kerberos ticket, or NTLM's messages | the requests over one connection, HTTP/1.1 alone |
| `NTLM` | that you know the password, in three messages | the same |
| `Digest` | a hash of the password, the request and a number that the server chose: MD5, SHA-256 or SHA-512/256 | one request |
| `Basic` | the name and the password, readable for whoever sees the request | one request |

- **A 401 that comes again after the answer is the response:** the server does not want these. An `ICredentials` of your own is
  asked for one scheme after the other, the strongest first, until it has something.
- **`PreAuthenticate` saves the refusals.** With Basic and Digest each request is refused once and sent again, unless the handler may
  send what a place took before. Basic's then go with every request in and below the folder of the path that took them, Digest's
  with every request to the space that the server named, or to its whole origin where it named none. Where a folder inside another
  has users of its own, each request carries what is for the inner one.
- **NTLM and Negotiate prove who is at the other end of a connection.** The handler keeps one for the messages, and over TLS binds
  them to the server's certificate; from then on that connection is the user's, and the requests over it need no word about
  credentials. The messages are .NET's (`NegotiateAuthentication`). Kerberos takes the machine's GSS-API library, and a password
  or the ticket that `kinit` left (`CredentialCache.DefaultNetworkCredentials`). NTLM takes the package `gss-ntlmssp`, or .NET's own,
  which the switch `System.Net.Security.UseManagedNtlm` turns on.
- **Over HTTP/2 and HTTP/3,** where a connection carries many requests at once, those two do not exist. A server that offers Digest
  or Basic beside them is answered with that. One that offers nothing else is asked again over HTTP/1.1, if the request's version
  policy allows it (`RequestVersionOrLower`).
- **Your request stays yours.** `response.RequestMessage` shows the fields that you wrote, never the credentials that the handler
  sent. An `Authorization` field of your own goes as it is; after a 401 the handler's goes in its place.
- **The content goes again** with each repeat, whole. One that can be read only once - a `StreamContent` over a network stream -
  fails there with an `HttpRequestException`. Two things help: `PreAuthenticate`, once a request without content was let in; and, with
  Basic and Digest over `Workers`, `ExpectContinue`, for the server then refuses the head alone and the content goes once.
- **After a redirect** only a `CredentialCache` is asked. A `NetworkCredential` by itself names no place, and is not sent to wherever
  a server points.

### Where the answer to a 401 differs from .NET's handler

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | For the other way |
|---|---|---|---|
| The credentials that the handler sent | stay in `RequestMessage.Headers` | are never there: a log of a request shows no password | - |
| `PreAuthenticate` with Digest | each request is refused first | a session goes on, counting in the server's number: a round trip less | leave it off |
| `PreAuthenticate`, and an `Authorization` of the request's own | is overwritten | goes; the handler's only after a 401 | no field of your own |
| The paths that get Basic's unasked | begin with the same letters: what `/some/page` took goes to `/something` and to `/SOME/` too | lie in or below the folder, as RFC 7617 has it: the neighbour may be somebody else's | - |
| What you took out of the `CredentialCache` | is sent until a server refuses it | is sent no more | - |
| Several Digest challenges in one answer | the first is answered | the strongest is | - |
| A Digest challenge that nobody can answer, before a Basic one | the 401 is the response | Basic is answered | - |
| A name with a colon, by Basic | is sent, and the server reads another name | is not: the 401 is the response | no colon |
| Names and passwords where the server asks for UTF-8 | go as they were typed | go in Unicode's form C (RFC 7617): é is one letter, whatever keyboard made it | - |
| Digest over the content (`auth-int`) | covers the content read as text, which is wrong for anything else | covers the octets that are sent | - |
| NTLM or Negotiate offered over HTTP/2 or HTTP/3 | the 401 is the response, whatever else is offered | see above | - |
| A server that closes its connection in the middle of NTLM or Negotiate | the last message goes out all the same, and fails with some other error | `HttpRequestException` that says so (`UserAuthenticationError`) | - |

## Proxies

```csharp
var options = new HttpAsmClientOptions
{
    Proxy = new WebProxy("socks5://proxy.example.com:1080") { Credentials = new NetworkCredential("user", "password") },
};
using var client = new HttpClient(new HttpAsmHandler(options));
```

While nobody sets `Proxy`, the machine's settings decide, as for .NET's handler: `HttpClient.DefaultProxy`, which reads the
`http_proxy`, `https_proxy`, `all_proxy` and `no_proxy` variables. `Proxy = null` goes to every server directly, whatever they
say. An `IWebProxy` of your own is asked for every request: `IsBypassed`, then `GetProxy`.

The address says how the proxy is spoken to:

| The proxy | An `http` request | An `https` request |
|---|---|---|
| `http://`, `https://` | The proxy reads it and sends it on | Goes through a tunnel (CONNECT), with the server's own TLS inside it |
| `socks5://`, `socks4a://` | Goes through a tunnel | The same |
| `socks4://` | Goes through a tunnel, to an IPv4 address | The same |

- **An `https://` proxy is spoken to over TLS,** and its certificate is judged as a server's is: by the system's roots or by
  `TrustedRoots`, for the name in its address.
- **The proxy looks the server's name up,** and this machine need not know it. A `socks4://` proxy can only be told an
  address, so there the name is looked up here.
- **HTTP versions.** HTTP/2 goes through a tunnel as it goes without a proxy. HTTP/3 goes through none, for it runs over UDP: a
  request that may go lower does, at once, and one that may not fails (`VersionNegotiationError`).
- **Connections.** All `http` servers behind an HTTP proxy share the connections to it, and `MaxConnectionsPerOrigin` counts
  these together. A tunnel leads to one server, and its connections are counted for that one.
- **`ConnectTimeout` covers the whole way:** the proxy, the tunnel, the server's TLS handshake.
- **Credentials** are the proxy's own (`IWebProxy.Credentials`), or `DefaultProxyCredentials` where it has none. A SOCKS 5
  proxy is told the name and the password if it wants them, a SOCKS 4 one the name. They are asked for with every request, so a
  new password is used from the next one on.
- **An HTTP proxy that wants to know who asks (407)** is answered with Negotiate, NTLM, Digest or Basic, the strongest of those it
  offers that there are credentials for. They are looked up by the proxy's address, never by the server's. What it took once goes
  with every later request and every later tunnel. A second refusal stands: it is the answer of a request that the proxy reads,
  and the end of a tunnel. A request that the proxy reads is sent again with its content, so one whose content can be read
  only once fails there unless the proxy took the credentials before, or the request has `ExpectContinue`. Set that for a
  content of more than 64 KiB too, where it may be the first thing such a proxy sees: squid stops reading a content that it
  refused there, and the request would wait until its timeout.
- **When the way fails,** the exception says so as .NET's handler does. A proxy that would not open the tunnel is a
  `ProxyTunnelError`, with its status in `StatusCode`; one that was not found, not reached or not trusted a
  `NameResolutionError`, a `ConnectionError` or a `SecureConnectionError`. The message names the proxy. Such a request can
  safely go again, whatever its method. What a proxy that reads the requests says for itself, a 502 say, is an answer like any
  other.
- **The `Blocking` engine goes through no proxy.** It refuses a request that has one before it (`NotSupportedException`): it does
  not go around it.

### Where the way through a proxy differs from .NET's handler

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | For the other way |
|---|---|---|---|
| HTTP/2 in the clear behind an HTTP proxy | Fails (`VersionNegotiationError`) | Goes through a tunnel, which carries anything. gRPC in the clear works | Allow a lower version |
| A SOCKS address without a port | Fails (`ArgumentOutOfRangeException`) | Means 1080, SOCKS' own | Name the port |
| SOCKS credentials that change | Are asked for at each new connection. The open ones go on as the old user's | Are asked for with every request, and a connection opened for one user never carries another's | - |
| SOCKS credentials with neither a name nor a password | Are offered | Are none, for SOCKS has no empty name | - |
| A 2xx to CONNECT that is not 200 | Is a refusal | Opens the tunnel (RFC 9110 9.3.6) | - |
| A proxy that closes in place of answering a CONNECT | Is asked sixteen times | Is asked once: that was its answer | Send the request again |
| The `User-Agent` in a CONNECT | Is the last request's, whatever server that went to | Is the first one's to this server | - |
| A proxy that took the credentials before | Is asked without them again, and refuses each request and each new tunnel once | Gets them at once | - |
| The proxy and the server both ask | What the proxy was told goes twice. One that counts (Digest) refuses the second | Each is told what is theirs, once | - |
| A server that asks in NTLM, whose name only the proxy knows | Fails (`SocketException`) | Is named as the URI names it | Set the `Host` header |
| A connect whose only request was cancelled | Goes on for five seconds | Ends at once | - |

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
  with the content, up to the window the server compressed it with: 22 MiB for br and 9 MiB for zstd at the most. Both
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
  `HttpRequestException`, as .NET's handler fails it. What a content throws comes out of the request as it does there: an
  `IOException` and an `InvalidOperationException` inside an `HttpRequestException`, any other as it was thrown.
- **`Expect: 100-continue`** (`request.Headers.ExpectContinue = true`): under `Workers` the head goes first and the
  body once the server's 100 came or `Expect100ContinueTimeout` passed, as .NET's handler sends it - and a content
  that writes itself is serialized only then. A server that answers first (a 413, say) gets no body, and the
  content is never serialized: the answer is the response, and the connection closes after it. After a 401 that the
  handler has [credentials](#credentials) for, the request goes again, and its content with it; only a server that asks by
  NTLM or Negotiate is sent it each time, for its connection has to go on. `Blocking` sends no expectation: its bodies go with
  their heads.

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
goes as one of 1.1 does, and any version that is not among these four is refused.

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
threads slowly - 256 requests waiting on a slow server complete a few hundred a second, not thousands.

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
  its provider is disposed, so `UseHttpAsm` disposes the ones it built then. A client kept past that throws
  `ObjectDisposedException`; what is under way goes on to its end, and the workers stop behind it.
- Footgun: the handler's cookies live as long as it does, and go with every request of that client, whoever it is made for: in an
  application that serves many users, one's session is the next one's. Set `o.Cookies = null` there.
- Footgun: every client name gets a handler, and workers, of its own - one worker per CPU by default. Give a client that
  sends little fewer `Workers`, or share one name. A `SetHandlerLifetime` after `UseHttpAsm` wins, and then each new
  handler starts new workers. An old one goes once no client of it is left; an answer that is still read then is read to its
  end all the same.

## The options

| `HttpAsmClientOptions` | Default | `SocketsHttpHandler`'s counterpart |
|---|---|---|
| `MaxRedirects` | 50; 0 follows none | `MaxAutomaticRedirections`, `AllowAutoRedirect` |
| `Cookies` | a store of its own; null keeps none | `CookieContainer`, `UseCookies` |
| `Decompression` | gzip, deflate, br and zstd, by the handler's own rule ([Content codings](#content-codings)) | `AutomaticDecompression` (`None`) |
| `Credentials` | none: a 401 is the response ([Credentials](#credentials)) | `Credentials` |
| `PreAuthenticate` | false: Basic and Digest wait to be asked, each time | `PreAuthenticate` (Basic alone) |
| `Proxy` | the machine's settings ([Proxies](#proxies)); null goes directly | `Proxy` and `UseProxy` |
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

**`SocketsHttpHandlerOptions` has the same settings under .NET's names,** the third column's, with .NET's defaults. For an application
that moves over, whose settings then copy line for line:

```csharp
var handler = new HttpAsmHandler(new SocketsHttpHandlerOptions { AllowAutoRedirect = false, MaxConnectionsPerServer = 8 });
```

What `SocketsHttpHandler` has and HttpAsm has not yet is not there either, so a program that sets it does not compile. The one default that
differs between the two classes is the content codings': .NET's name begins with none.

- **No response timeout of its own**, as with .NET's handler: `HttpClient.Timeout` and the request's token end a
  request at once - in the worker, its connection closed rather than kept busy.
- **A connect that fails fails its request at once** ([what a program catches](#when-a-request-fails)); the next request
  dials again.
- **A connection that the server closed while it idled fails no request.** Its end is seen before anything is sent, and the
  request takes the next connection, a POST too. A server that closes just as the request comes is another matter: it may
  have acted on it, so an idempotent request (not a streamed upload) goes again and any other fails with `ResponseEnded`.
  An `IdleTimeout` below the server's own avoids that moment.
- **`IdleTimeout` or `ConnectionLifetime` at zero** reuses nothing: every request asks the server to close. Without an end they
  are at `Timeout.InfiniteTimeSpan`, and at anything past 24 days (`TimeSpan.MaxValue`) too, as the two windows of the pings are.
- **A server that no request came for in a while is forgotten,** once its connections closed: a program may reach as many in its
  life as it likes, and pays for those that it still asks. The next request there begins as the first one did.
- **`MaxResponseDrainSize` or `ResponseDrainTimeout` at zero** drains nothing: a response disposed before its end
  closes its connection (over HTTP/2 and HTTP/3, its stream alone, as it does with any limit).
- **Host names** are resolved once a minute rather than for every request, and a name's IPv4 address is taken first where it has
  both kinds; a request that fails makes the next one resolve its name again.

## When a request fails

What a program catches is what .NET's handler has it catch, so a retry policy written for the one holds for the other. The
exception's message names the library's own code.

| What happened | What is thrown | .NET's own exception inside |
|---|---|---|
| The request names no absolute URI | `InvalidOperationException` | - |
| It asks for a version or a scheme that is none of HTTP's, or for `TransferEncodingChunked` in HTTP/1.0 | `NotSupportedException` | - |
| It sets `TransferEncodingChunked` and has no content | `HttpRequestException`: `Unknown` | `InvalidOperationException` |
| The name does not resolve | `HttpRequestException`: `NameResolutionError` | `SocketException` |
| Nothing listens there, no route leads there | `HttpRequestException`: `ConnectionError` | `SocketException` |
| `ConnectTimeout` passed | `TaskCanceledException` | `TimeoutException` |
| A proxy opened no tunnel ([Proxies](#proxies)) | `HttpRequestException`: `ProxyTunnelError`, an HTTP proxy's status in `StatusCode` | `IOException` of a SOCKS one, else - |
| The TLS handshake failed: the certificate, the alert, a server that closed in it | `HttpRequestException`: `SecureConnectionError` | `AuthenticationException` |
| The connection ended before the answer did | `HttpRequestException`: `ResponseEnded` | `HttpIOException` |
| What came is no HTTP | `HttpRequestException`: `InvalidResponse` | `HttpIOException` |
| A head of more than 64 KiB, or that much of interim answers (1xx) | `HttpRequestException`: `ConfigurationLimitExceeded` | - |
| The server said four times that it did not take the request; or it left a keep-alive ping unanswered | `HttpRequestException`: `HttpProtocolError` | `HttpIOException` |

A response's stream throws the `HttpIOException` itself, with the same kind.

## Footguns

- **A handler per request** opens a connection, and starts the workers engine's threads, per request. One that nobody disposes
  ends, its threads and its connections with it, only once the garbage collector finds that nobody holds it.
- **Disposing a handler ends no request.** New ones are refused, and what idles closes at once; but what is under way goes on for as
  long as it takes, as with .NET's handler: an answer that is read slowly, an upload, a redirect's next hop. The handler's threads and
  connections go with the last of it. Cancel what should stop. (`HttpClient`'s own disposal cancels the sends that it still waits for,
  and leaves an answer that you have to you.)
- **`TrustedRoots` replaces the system's roots**: a handler trusting a private root fails every public site
  (`unknown_ca`). Use one handler per trust.
- **`Blocking` with many requests waiting** starves (above).
- **A machine's `http_proxy` holds for this handler too.** A program that says nothing of proxies sends its `http` requests to
  whoever that variable names, to read and to change. Set `Proxy = null` where nothing may stand between.
- **An `IWebProxy` that throws means no proxy,** as for .NET's handler: the request goes to the server directly. Where nothing may
  go around the proxy, catch what can fail inside it, and return the proxy's address all the same.
- **A user and a password in a proxy's address are not read** (`new WebProxy("socks5://user:password@...")`): set `Credentials`. The
  machine's variables may hold them.
- **`TrustedRoots` judges an `https://` proxy too.** A handler that trusts the servers' private root alone refuses a proxy with a
  public certificate.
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
- **A `NetworkCredential` given to `Credentials` by itself is for every server that asks,** and a server that asks for Basic is told
  the password. A `CredentialCache` names the place and the scheme.
- **Basic over `http` is a password in the clear,** and the handler sends it there as over `https`, as .NET's does.
- **One handler, one user.** A connection that NTLM or Negotiate opened speaks for its user, and any later request of the handler's
  may go over it. In an application that asks in the name of many users, give each a handler.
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
