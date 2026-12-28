# Coming from SocketsHttpHandler

For an application whose `HttpClient` runs over .NET's own handler today. One line changes. What behaves otherwise after it is on this
page, so that nobody has to find it in production.

HttpAsm's tests ask both handlers the same, and [.NET's own tests](../proof/dotnet-tests.md) run over this one too. Where the two differ, it is written here with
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

1. **Where does it run?** On Linux x64 with .NET 10, on any x86-64 processor. Its tests run on Ubuntu 24.04 and Debian 13 (glibc 2.39 and
   2.41), on kernels from 5.15 on. Trimmed, in a single file, compiled ahead of time and on Alpine (musl), an application asks over each
   version of HTTP with every commit; the other tests do not run there. With .NET 11 it was tried once, with 200 requests in the clear and 200
   over TLS (2026-12-25), and worked.
2. **Does it use something of the next section?** A setting that is missing does not compile. That traces and metrics are
   missing, nobody tells you.
3. **Does it talk to old servers?** One that has nothing newer than TLS 1.2 with CBC suites is refused
   ([HTTPS](httpclient.md#https)).
4. **How many handlers does it make, and with how many threads?** Each handler has worker threads of its own, one for each CPU the
   process may use. Give a client that sends little fewer `Workers`.
5. **Does a name of a server's have several addresses?** Only one of them is asked. Where another one is to take over when it dies, the name
   has to change, or a balancer stand before them.
6. **Does it trust a private root?** One in the machine's bundle is found, or beside it in `/etc/ssl/certs`, or where `SSL_CERT_FILE` and
   `SSL_CERT_DIR` say. One in .NET's own store of the user is not ([HTTPS](httpclient.md#https)).
7. **What if it has a fault?** It is native code inside your process, and what goes wrong there may end the process, where managed code would
   throw. What stands against that is on the pages under [Proof](../proof/index.md).

## What is not there yet

### What a program is told

| In your program | Over `HttpAsmHandler` |
|---|---|
| Metrics (`http.client.request.duration` and the others of the meter `System.Net.Http`, `MeterFactory`) and traces (the activity `System.Net.Http.HttpRequestOut`, `ActivityHeadersPropagator`) | None are made, and no `traceparent` goes to the server: a trace ends at this client, and OpenTelemetry's instrumentation of `HttpClient`, which reads these, shows nothing. A `DelegatingHandler` in front of the handler can do both |
| The event source `System.Net.Http`, which `dotnet-trace` and `dotnet-counters` read | `HttpClient`'s own events and counters go on: requests that began, ended and failed. Those of connections, of heads and of the queue are missing |

### Reaching a server

| In your program | Over `HttpAsmHandler` |
|---|---|
| `ConnectCallback`, `PlaintextStreamFilter`: a Unix socket, a connection of your own | No such setting |
| `ClientWebSocket` over the handler, and any other request with `Upgrade` | Is refused, and nothing is sent |
| CONNECT as a request of your own | Is refused likewise |
| A server's name with several addresses, of which one may be dead | The first IPv4 address alone is asked, or the first IPv6 one where there is no other, and the request fails where that one does not answer. .NET's handler tries each. The name is looked up again once a minute, and after a failure |
| TLS sessions, resumed over TCP | Each new connection makes a whole handshake. HTTP/3's connections resume |

### HTTPS

| In your program | Over `HttpAsmHandler` |
|---|---|
| Client certificates, a certificate callback, a choice of TLS versions or suites (`SslOptions`; `HttpClientHandler`'s `ClientCertificates`, `ServerCertificateCustomValidationCallback`, `SslProtocols`) | No such setting. TLS 1.3 and 1.2 are spoken, and `Tls.TrustedRoots` trusts a root of your own |
| A server that does not send its intermediate certificate | The request fails (`unknown_ca`). .NET's handler fetches what is missing. The server has to send it; or trust the intermediate itself, which is enough here |
| A trusted root in .NET's own store of the user, where `dotnet dev-certs https --trust` puts its certificate | Is not seen (`unknown_ca`). That command leaves the certificate in a folder too, which `SSL_CERT_DIR` can name beside the system's: `SSL_CERT_DIR=$HOME/.aspnet/dev-certs/trust:/etc/ssl/certs` ([HTTPS](httpclient.md#https)) |
| A root that comes while the program runs | Is trusted by a new handler. .NET's looks again within minutes |

### Requests and answers

| In your program | Over `HttpAsmHandler` |
|---|---|
| A `Keep-Alive` or `Proxy-Connection` field of your own, options of your own in `Connection`, a `TE` that asks for more than `trailers` | Are left out. The fields that the options name go; `close` is obeyed |
| A request of version 1.0 | Goes as one of 1.1 |
| A content of your own that still writes when its answer has ended, over HTTP/2 or HTTP/3 | Ends with the answer: its token is cancelled, and its next write throws an `OperationCanceledException`. .NET's handler sends it to its end |
| `TransferEncodingChunked = true` on a content that knows its length | Goes in chunks, but for the `Blocking` engine, which sends its `Content-Length` |
| `RequestHeaderEncodingSelector`, `ResponseHeaderEncodingSelector` | Without them .NET's handler sends ASCII and reads Latin-1, and so does this one |
| `MaxResponseHeadersLength` | A head may have 64 KiB, .NET's default, and 128 fields, over HTTP/2 and HTTP/3 255 |
| A request over HTTP/2 or HTTP/3 with more than 250 fields, or with more than 64 KiB of names alone | Fails (`ConfigurationLimitExceeded`), and nothing is sent. Over HTTP/1.1 it goes |
| `InitialHttp2StreamWindowSize`; of .NET 11 `InitialHttp2MaxConcurrentStreams` and `ShouldEvictConnection` | No such settings. A window grows while a server waits for it |
| The `TransportContext` that a content of your own is asked to write with | Is null, for the content may be written before there is a connection |
| grpc-dotnet's client-side load balancing, a channel's `State` and `ConnectAsync` | Refused by grpc-dotnet, which allows them over .NET's handler alone. Calls and streams work ([Response bodies](httpclient.md#response-bodies)) |

## Where the two differ

Each on purpose; where no reason stands beside one, it is that more works this way. "The other way" says how a program gets what it had.

### Connections

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | The other way |
|---|---|---|---|
| A server that closes the connection in place of an answer | A request without content goes again, a POST too, up to three times more. One with content fails (`ResponseEnded`) | One whose method can be repeated (GET, HEAD, PUT, DELETE, OPTIONS, TRACE) goes again where the connection had carried an answer before, unless its content streams. Any other fails: the server may have done what it asks for | Send it again |
| An answer in HTTP/1.0 without `Connection: keep-alive` | Its connection is used again | Its connection is closed, as HTTP/1.0 has it (RFC 9112 9.3) | The server says it |
| Whether a server has HTTP/3, for a request that may use it | Is known once an answer says so (`Alt-Svc`) | Is found out by the first request, which tries QUIC beside TCP | Version 2.0 or 1.1 with `RequestVersionOrLower` |
| `Expect: 100-continue` on a request without content, or with an empty one | Is sent | Is not: there is nothing to wait with | - |
| `HttpClient.Send`, the synchronous one, for HTTP/2 or HTTP/3 | `NotSupportedException` | Is sent, as any other | - |
| HTTP/2: a frame of a type that nobody told the client of | Ends the connection, and every request on it fails (`PROTOCOL_ERROR`) | Is passed over, as RFC 9113 (4.1, 5.5) has it | - |
| HTTP/2: a server that breaks a rule of the connection's | Sees the connection close | Hears by a `GOAWAY` which rule it was, then the connection closes (RFC 9113 5.4.1) | - |
| HTTP/2: a content that comes before its answer's head | Ends the connection, and every request on it fails | Makes that answer malformed: its request alone fails (RFC 9113 8.1.1) | - |
| HTTP/2: a server that wants HTTP/1.1 for a request (`HTTP_1_1_REQUIRED`) | The request fails, but for one that answers with NTLM or Negotiate | Is asked over HTTP/1.1, where the request may go so low (RFC 9113 7) | A request for 2.0 alone (`RequestVersionExact`) fails |
| Several requests that wait for one new connection to a server that is not there | Each has an attempt of its own | Hear of the failure together | - |
| HTTP/2: a request with `Expect: 100-continue` that the server refuses (`REFUSED_STREAM`, a `GOAWAY`) before it said 100 | Fails (`TaskCanceledException`) | Goes again, as any other: nothing was done with it | - |
| HTTP/2: a request that the server refuses while its content waits by the token it was given | Goes again, or fails (`TaskCanceledException`): whichever is heard first, the refusal or the content's end | Goes again | - |
| HTTP/2: the server closes with a `GOAWAY` four times, each time without the request | The code is the last `GOAWAY`'s: `NO_ERROR`, as a rule | The code is `REFUSED_STREAM`'s: the request may safely go again | - |
| HTTP/2 and HTTP/3: a server that refuses a request each time (`REFUSED_STREAM`, `H3_REQUEST_REJECTED`) | Is asked four times within a moment | Is asked four times in a fifth of a second: at once, after 40 ms, after 160 more. A server whose `GOAWAY` was lost on its way can say it again by then | - |
| HTTP/2: the server refuses a request whose content was read already, and that content writes nothing when it is asked again: a gRPC call that streams its messages does so | Goes again without the content, whole in its server's eyes: a gRPC service hears a call without a message, and answers it | Fails with the refusal, `Unavailable` to a gRPC call: the content has to write as much again as it had | Ask again, with the content made anew |
| HTTP/2: a keep-alive ping behind an upload that a slow line has not carried yet | Has `KeepAlivePingTimeout` from when it was written, and the connection breaks at its end | Has it anew for as long as the server takes some of the upload | - |
| HTTP/2: a read of a content whose token is cancelled | Ends that read alone: the next one reads on | Ends the content, as over HTTP/1.1 and HTTP/3 with either handler | - |
| HTTP/3: a request for 3.0 alone, to an origin whose handshake failed before | Fails for ten minutes, without asking the origin | Asks the origin | - |
| HTTP/3: a server that says nothing for as long as QUIC lets a connection idle, half a minute as a rule, with an answer to give | The connection ends, and the request fails | The connection is kept open, as over TCP (RFC 9114 5.1): your timeout counts | `HttpClient.Timeout` |
| .NET's own switches: `System.Net.SocketsHttpHandler.Http3Support` and the others, the `DOTNET_SYSTEM_NET_HTTP_*` variables | Are obeyed | Are not read | The request's version and policy |

### Certificates

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why | The other way |
|---|---|---|---|
| A certificate that names its host in its subject alone, as `openssl req -x509 -subj /CN=...` makes one | Is taken | Is refused, `bad_certificate`: that name must not be used (RFC 9110 4.3.4) | One with a `subjectAltName` |
| A certificate signed with SHA-1 | Is taken | Is refused, `bad_certificate`: SHA-1 no longer protects a signature | One signed with SHA-256 |
| A server's certificate whose key usage allows no signature | Is taken | Is refused, `unsupported_certificate` (RFC 9846 4.5.1.2) | One with `digitalSignature` |
| An intermediate that is trusted, its root not | Is not enough | Is enough | - |

### Messages

An answer that two readers could read two ways is refused, for that is how one answer is smuggled behind another. The request fails with
`HttpRequestError.InvalidResponse`.

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler`, and why |
|---|---|---|
| CR or NUL inside a field's value, LF too over HTTP/2 and HTTP/3 | Become blanks | The answer is refused (RFC 9110 5.5 allows both) |
| Another control character there | Is told as it came | The answer is refused, as Go and Node do |
| A blank between a field's name and its colon | Is passed over | The answer is refused (RFC 9112 5.1) |
| Lines that end with LF alone | Are read | The answer is refused (RFC 9112 2.2 allows both) |
| Two `Content-Length` fields that differ | One of them is believed | The answer is refused (RFC 9112 6.3) |
| `Content-Length` beside `Transfer-Encoding: chunked` | The chunks are the content, and the connection carries the next request | The chunks are the content, and the connection closes behind it: a proxy that went by the length would hand on more, as the next request's answer (RFC 9112 6.3) |
| A content over HTTP/2 or HTTP/3 of another length than its `Content-Length` says | Is handed over | The answer is refused (RFC 9113 8.1.1, RFC 9114 4.1.2) |
| A trailer field over HTTP/2 or HTTP/3 that speaks of the connection: `Connection`, `Transfer-Encoding`, `Upgrade` | Is handed over | The answer is refused, as it is for such a field in its head (RFC 9113 8.2.2, RFC 9114 4.2) |
| More than 128 fields, over HTTP/2 and HTTP/3 more than 255 | Are read | The answer is refused (`ConfigurationLimitExceeded`) |
| A later version of HTTP/1, `HTTP/1.7` | Is told as 1.7 | Is told as 1.1, which it is read as (RFC 9110 2.5) |
| A control character in a request's field or cookie | Goes out, but for CR, LF and NUL | The request is refused, and nothing is sent |
| A server's cookie that is not ASCII | Is kept, and every later request to that server fails | Goes back as the octets it came in (RFC 6265 5.4) |

### Contents

| | `SocketsHttpHandler` (.NET 10) | `HttpAsmHandler` |
|---|---|---|
| A content of your own is asked to write | Once its request has a connection, or a stream | At once. One that throws before it wrote anything ends its request, and nothing is dialled |
| A content that disposes the stream it writes to, as a `StreamWriter` around it does | Fails its request | Is fine: the content is over once its method returns |
| An answer that came whole with its head | Is a stream that reads once | Is a stream over memory: it can seek, and be read again |
| An answer's stream, read on once it was disposed | Is at its end over HTTP/1.1, and throws `ObjectDisposedException` over HTTP/2 and HTTP/3 | Throws `ObjectDisposedException` |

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
| An `https://` proxy that closes inside its own TLS handshake, before a tunnel | Is a failed handshake (`SecureConnectionError`) | Is one that closed in place of an answer (`ResponseEnded`): the library has one word for both, and either way no server saw the request | - |
| The `User-Agent` in a CONNECT | Is the last request's, whatever server that went to | Is the first one's to this server | - |
| A proxy that took the credentials before | Is asked without them again, and refuses each request and each new tunnel once | Gets them at once | - |
| The proxy and the server both ask | What the proxy was told goes twice. One that counts (Digest) refuses the second | Each is told what is theirs, once | - |
| A server that asks in NTLM, whose name only the proxy knows | Fails (`SocketException`) | Is named as the URI names it | Set the `Host` header |
| A connect whose only request was cancelled | Goes on for five seconds | HTTP/1.1's ends at once. HTTP/2's goes on as long, for the next request may use it | - |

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
| Trailer fields behind a content in `br` | Are lost over HTTP/2, and over HTTP/1.1 where they come later than the content | Are in `TrailingHeaders`, as behind any other content | - |
| A second copy of a content that was copied already | `ArgumentException` | `InvalidOperationException`, as for every content read twice | `LoadIntoBufferAsync` first |

## What does not change

- **What a program catches:** the same exceptions, with the same `HttpRequestError`, so a retry policy holds
  ([When a request fails](httpclient.md#when-a-request-fails)).
- **What bounds a request:** `HttpClient.Timeout` and the request's token, and the timeouts of the options under their names.
- **How a handler is used:** one for the application's life. What it costs beside .NET's is measured:
  [the HttpClient handler's benchmarks](../benchmarks/httpclient.md).
