# Coming from SocketsHttpHandler

For an application whose `HttpClient` runs over .NET's own handler today. One line changes. What behaves otherwise after it is on this
page, so that nobody has to find it in production.

HttpAsm's tests ask both handlers the same, and .NET's own tests run over this one too. Where the two differ, it is written here with
its reason.

## The change

```csharp
HttpMessageHandler handler = HttpAsmHandler.IsSupported
    ? new HttpAsmHandler(new SocketsHttpHandlerOptions { AllowAutoRedirect = false, MaxConnectionsPerServer = 8 })
    : new SocketsHttpHandler { AllowAutoRedirect = false, MaxConnectionsPerServer = 8 };
```

- **`IsSupported` is for the machines where HttpAsm does not run,** a developer's Windows or Mac say: only Linux x64 has it, and anywhere
  else the first request throws `PlatformNotSupportedException`.
- **`SocketsHttpHandlerOptions` has .NET's names and .NET's defaults,** so the settings copy line for line. `HttpClientHandler` has the
  same names for the settings that both have; its `UseDefaultCredentials = true` is `Credentials = CredentialCache.DefaultCredentials`.
- **A setting that HttpAsm does not have is not there:** a program that uses it does not compile, rather than run without it.
- **`ToHttpAsmClientOptions()`** gives the same settings as `HttpAsmClientOptions`, which has what HttpAsm alone has: `Tls`, `Workers`,
  early data ([The options](httpclient.md#the-options)).
- **With `IHttpClientFactory`** `UseHttpAsm(options)` takes either class ([With IHttpClientFactory](httpclient.md#with-ihttpclientfactory)).

Going back is the same line again. Only a program with a store of cookies of its own has more to change ([Cookies](#cookies)).

## Before a service moves

1. **Where does it run?** On Linux x64 with .NET 10 or later, on any x86-64 processor. The oldest kernel that its tests ran on is 5.15,
   and the only C library glibc: nobody has tried it on Alpine, which has musl.
2. **Does it use something of the next section?** Traces and metrics are the ones that no compiler finds.
3. **Does it talk to old servers?** One that has nothing newer than TLS 1.2 with CBC suites is refused
   ([HTTPS](httpclient.md#https)).
4. **How many handlers does it make, and with how many threads?** Each handler has worker threads of its own, one for each CPU the
   process may use. Give a client that sends little fewer `Workers`.
5. **Does a name of a server's have several addresses?** Only one of them is asked. Where another one is to take over when it dies, the name
   has to change, or a balancer stand before them.
6. **What if it has a fault?** It is native code inside your process, and what goes wrong there may end the process, where managed code would
   throw. What stands against that is on the pages under [Proof](../proof/index.md).

## What is not there yet

| In your program | Over `HttpAsmHandler` |
|---|---|
| Client certificates, a certificate callback, a choice of TLS versions or suites (`SslOptions`; `HttpClientHandler`'s `ClientCertificates`, `ServerCertificateCustomValidationCallback`, `SslProtocols`) | No such setting. TLS 1.3 and 1.2 are spoken, and `Tls.TrustedRoots` trusts a root of your own |
| `ConnectCallback`, `PlaintextStreamFilter`: a Unix socket, a connection of your own | No such setting |
| Metrics (`http.client.request.duration` and the others of the meter `System.Net.Http`, `MeterFactory`) and traces (the activity `System.Net.Http.HttpRequestOut`, `ActivityHeadersPropagator`) | None are made, and no `traceparent` goes to the server: a trace ends at this client, and OpenTelemetry's instrumentation of `HttpClient`, which reads these, shows nothing. A `DelegatingHandler` in front of the handler can do both |
| The event source `System.Net.Http`, which `dotnet-trace` and `dotnet-counters` read | `HttpClient`'s own events and counters go on: requests that began, ended and failed. Those of connections, of heads and of the queue are missing |
| `ClientWebSocket` over the handler, and any other request with `Upgrade` | Is refused, and nothing is sent |
| CONNECT as a request of your own | Is refused likewise |
| A server's name with several addresses, of which one may be dead | The first IPv4 address alone is asked, or the first IPv6 one where there is no other, and the request fails where that one does not answer. .NET's handler tries each. The address is kept for a minute, and looked up again after a failure |
| TLS sessions, resumed over TCP | Each new connection makes a whole handshake. HTTP/3's connections resume |
| `MaxResponseHeadersLength` | A head may have 64 KiB, .NET's default, and 128 fields |
| `InitialHttp2StreamWindowSize`; of .NET 11 `InitialHttp2MaxConcurrentStreams` and `ShouldEvictConnection` | No such settings. A window grows while a server waits for it |
| A request whose head is larger than an HTTP/2 or HTTP/3 server says it takes | Is sent all the same, and the server judges it. .NET's handler fails it here |
| `RequestHeaderEncodingSelector`, `ResponseHeaderEncodingSelector` | Without them .NET's handler sends ASCII and reads Latin-1, and so does this one |
| A request of version 1.0 | Goes as one of 1.1 |
| Options of your own in `Connection` | Are left out, the fields that they name go; `close` is obeyed. A `Proxy-Connection` field is refused |
| `TransferEncodingChunked = true` on a content that knows its length | Goes with its `Content-Length` |
| The `TransportContext` that a content of your own is asked to write with | Is null, for the content may be written before there is a connection |
| grpc-dotnet's client-side load balancing, a channel's `State` and `ConnectAsync` | Refused by grpc-dotnet, which allows them over .NET's handler alone. Calls and streams work ([Response bodies](httpclient.md#response-bodies)) |

## Where the two differ

Each on purpose; where no reason stands beside one, it is that more works this way. "The other way" says how a program gets what it had.

### Connections

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | The other way |
|---|---|---|---|
| A server that closes the connection in place of an answer | A request without content goes again, a POST too, up to three times more. One with content fails (`ResponseEnded`) | One whose method can be repeated (GET, HEAD, PUT, DELETE, OPTIONS, TRACE) goes again where the connection had carried an answer before, unless its content streams. Any other fails: the server may have done what it asks for | Send it again |
| Whether a server has HTTP/3, for a request that may use it | Is known once an answer says so (`Alt-Svc`) | Is found out by the first request, which tries QUIC beside TCP | Version 2.0 or 1.1 with `RequestVersionOrLower` |
| `Expect: 100-continue` on a request without content | Is sent | Is not: there is nothing to wait with | - |
| `HttpClient.Send`, the synchronous one, for HTTP/2 or HTTP/3 | `NotSupportedException` | Is sent, as any other | - |
| .NET's own switches: `System.Net.SocketsHttpHandler.Http3Support` and the others, the `DOTNET_SYSTEM_NET_HTTP_*` variables | Are obeyed | Are not read | The request's version and policy |

### Messages

An answer that two readers could read two ways is refused, for that is how one answer is smuggled behind another. The request fails with
`HttpRequestError.InvalidResponse`.

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why |
|---|---|---|
| CR, LF or NUL inside a field's value | Become blanks | The answer is refused (RFC 9110 5.5 allows both) |
| A blank between a field's name and its colon | Is passed over | The answer is refused (RFC 9112 5.1) |
| Lines that end with LF alone | Are read | The answer is refused (RFC 9112 2.2 allows both) |
| Two `Content-Length` fields that differ | One of them is believed | The answer is refused (RFC 9112 6.3) |
| More than 128 fields | Are read | The answer is refused (`ConfigurationLimitExceeded`) |
| A later version of HTTP/1, `HTTP/1.7` | Is told as 1.7 | Is told as 1.1, which it is read as (RFC 9110 2.5) |
| A control character in a request's field or cookie | Goes out, but for CR, LF and NUL | The request is refused, and nothing is sent |

### Contents

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler` |
|---|---|---|
| A content of your own is asked to write | Once its request has a connection, or a stream | At once. One that throws before it wrote anything ends its request, and nothing is dialled |
| A content that disposes the stream it writes to, as a `StreamWriter` around it does | Fails its request | Is fine: the content is over once its method returns |
| An answer that came whole with its head | Is a stream that reads once | Is a stream over memory: it can seek, and be read again |

### Redirects

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | The other way |
|---|---|---|---|
| Your `Host`, `Cookie`, `Referer` and `Origin` at another origin | Are sent there | Stay behind: they were for the first server | `MaxRedirects = 0`, and follow yourself |
| A Location with a user before its host: `https://bank.example@evil.example/` | Is followed | Is not: such a URI is made to be mistaken for another. The 3xx is the response | The same |
| A Location with a scheme that is not HTTP's | Is asked in HTTP all the same, or fails | The 3xx is the response | - |

### Cookies

`HttpAsmCookies` takes the place of `CookieContainer`:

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

### Credentials

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | The other way |
|---|---|---|---|
| The credentials that the handler sent | Stay in `RequestMessage.Headers` | Are never there: a log of a request shows no password | - |
| `PreAuthenticate` with Digest | Each request is refused first | A session goes on, counting in the server's number: a round trip less | Leave it off |
| `PreAuthenticate`, and an `Authorization` of the request's own | Is overwritten | Goes; the handler's only after a 401 | No field of your own |
| The paths that get Basic's unasked | Begin with the same letters: what `/some/page` took goes to `/something/else` and to `/SOME/` too | Lie in or below the folder, as RFC 7617 has it: the neighbour may be somebody else's | - |
| What you took out of the `CredentialCache` | Is sent until a server refuses it | Is sent no more | - |
| Several Digest challenges in one answer | The first is answered | The strongest is | - |
| Digest with SHA-512/256 | The 401 is the response | Is answered | - |
| A Digest challenge that nobody can answer, before a Basic one | The 401 is the response | Basic is answered | - |
| A challenge that the grammar does not allow: a value without its quotes, a comma that is missing | The 401 is the response | Is answered, as browsers do | - |
| A name with a colon, by Basic | Is sent, and the server reads another name | Is not: the 401 is the response | No colon |
| Names and passwords where the server asks for UTF-8 | Go as they were typed | Go in Unicode's form C (RFC 7617): é is one letter, whatever keyboard made it | - |
| Digest over the content (`auth-int`) | Covers the content read as text, which is wrong for anything else | Covers the octets that are sent | - |
| NTLM or Negotiate offered over HTTP/2 or HTTP/3 | The 401 is the response, whatever else is offered | Digest or Basic beside them is answered; alone, they are asked for again over HTTP/1.1 where the request may go so low | - |
| A server that closes its connection in the middle of NTLM or Negotiate | The last message goes out all the same, and fails with some other error | `HttpRequestException` that says so (`UserAuthenticationError`) | - |

### Proxies

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | The other way |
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

### Content codings

`HttpAsmClientOptions` decodes gzip, deflate, br and zstd unless it is told not to; `SocketsHttpHandlerOptions` decodes nothing until
`AutomaticDecompression` is set, as .NET's handler. Either way:

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | The other way |
|---|---|---|---|
| A content that stops in the middle of its coding | Hands over the beginning as if it were all | Fails: half a document must not pass for a whole one. What came before is read first | Read the stream, and catch the exception at its end |
| `Content-Encoding: gzip, br` | Undoes `br`; the program gets gzip | Undoes both | Set the codings to undo: `Brotli` alone leaves gzip |
| `zstd` and `x-gzip` | Come as they were sent (.NET 11 has zstd) | Are decoded; RFC 9110 has `x-gzip` mean `gzip` | Leave `Zstandard` out |
| A request with a `Range` | Asks for the codings; then it fails over the part, or hands over what the part's first octets decode to | Asks for none, and the part comes as it was sent | None: a part cannot be decoded |
| Answers without content: to HEAD, 204, 304 | Lose their `Content-Encoding` and `Content-Length`, with nothing decoded | Keep them: they speak of what a GET would bring | - |
| A broken `br` content, with the option set | `InvalidOperationException` | `InvalidDataException`, as for every other coding | Catch both |
| A chunked message cut off right behind its `br` stream | Is not noticed | Fails (`ResponseEnded`), as with every other coding | - |
| A second copy of a content that was copied already | `ArgumentException` | `InvalidOperationException`, as for every content read twice | `LoadIntoBufferAsync` first |

## What does not change

- **What a program catches:** the same exceptions, with the same `HttpRequestError`, so a retry policy holds
  ([When a request fails](httpclient.md#when-a-request-fails)).
- **What bounds a request:** `HttpClient.Timeout` and the request's token, and the timeouts of the options under their names.
- **How a handler is used:** one for the application's life. What it costs beside .NET's is measured:
  [the HttpClient handler's benchmarks](../benchmarks/httpclient.md).
