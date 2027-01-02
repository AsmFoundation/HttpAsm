# Troubleshooting

## Building and starting a program

| Symptom | Cause | What to do |
|---|---|---|
| "undefined reference to `pthread_create'" in `libhttpasm.so` as a C program is linked; "undefined symbol: pthread_rwlock_init" as one starts | a glibc older than 2.34 (Ubuntu 20.04, Debian 11, RHEL 8), where threads are a library of their own | `-lpthread` behind `-lhttpasm`. A .NET application has it from .NET |
| "error while loading shared libraries: libhttpasm.so" | the linker was told where the library lies, and the program was not | `-Wl,-rpath,` with its folder, or `LD_LIBRARY_PATH` |

## The server

| Symptom | Cause | What to do |
|---|---|---|
| `httpasm_server_create` fails with `-EINVAL` | not exactly one of `handler` and `ring_slots`; a `ring_slots` that is not a power of two from 16 to 65,536; an unknown flag; a TLS or QUIC configuration init did not fill; QUIC options without a QUIC configuration; an HTTP/3 configuration with too few unidirectional streams | fix the option it names |
| `httpasm_server_start` fails with `-EADDRINUSE` (-98) | the named port is taken - on TCP or, with QUIC, on UDP, a server still in its stop's grace included | wait for the other server's stop to end, choose another port, or pass 0 |
| Some connections are answered by another program, or by an old build of yours | a second HttpAsm server of the same user listens on the port: over TCP alone, without QUIC, both start | end the other one (`ss -ltnp` names who listens) |
| io_uring was asked for and `httpasm_server_io` says epoll or mixed | the kernel refused the ring: Docker's default seccomp profile, an old kernel, `io_uring_disabled`, or `RLIMIT_MEMLOCK` on Linux 6.14 to 7.2 | raise the memory-lock limit, or run on epoll: it serves the same |
| Requests answered 500 and the connection closed | the handler returned without answering or deferring | answer or defer in every path of the handler |
| Requests answered 503 or reset with REFUSED_STREAM | a full ring (ring delivery), or the program refused them | more takers' speed, a larger `ring_slots`, or less load |
| `HttpAsm does not start: the application asks for what the server cannot do yet` | the application, or its configuration, sets something for Kestrel that the ASP.NET Core server does not have yet (not in 0.1.0-prerelease1, which leaves it out without a word) | each line names a setting or an endpoint, and what helps ([Kestrel's settings](aspnetcore.md#where-it-listens-and-kestrels-settings)) |
| 400 for a request that another server takes | it is not written as the standard has it: a character in the target that no URI may hold (`{`, `}`, `^`, `\`, a vertical bar and others, which browsers send in a query as a script wrote them), a `%` without two hexadecimal digits, a line that ends in LF alone, a control character in a header, `Content-Length` beside chunks | encode what goes into a URL (`encodeURIComponent`), and mend the client: the server reads strictly, for what two servers in a row read differently lets requests be smuggled. What browsers send in a target it takes where it is told to, and the ASP.NET Core server by itself ([Targets that are no URIs](server.md#targets-that-are-no-uris); not released yet) |
| 413, 414, 431 | the body, the target or the head passed its limit. Behind single sign-on it is often the cookies | raise `max_body` or `limits` if the requests are legitimate; for the ASP.NET Core server [Kestrel's settings](aspnetcore.md#what-a-requests-head-may-have), not released yet |
| Connections that close as soon as they are made. The ASP.NET Core server's log says `rejected because the maximum number of concurrent connections has been reached` | as many clients are there as there may be: `max_connections`, or `Limits.MaxConcurrentConnections` (neither is in 0.1.0-prerelease1). An idle one counts as well | raise the number, or give idle clients less time ([How many clients there may be](server.md#how-many-clients-there-may-be)) |
| Slow clients disconnected, or answered 408 | a transfer below `min_data_rate` (240 octets a second), or idle past `idle_timeout_ms`; or past one of the server's `times` | raise the timeout or lower the rate for such clients; give [what they are slow with](server.md#how-long-a-client-is-waited-for) a time of its own. For the ASP.NET Core server [Kestrel's settings](aspnetcore.md#how-long-clients-are-waited-for), not released yet |
| An HTTP/2 connection that only PINGs is closed with GOAWAY | control frames are no activity | expected: a connection without a request closes once its time is over. `HTTPASM_H2_PING_IS_ACTIVITY` has PINGs count, and the ASP.NET Core server has them count as Kestrel does (not released yet) |
| ENHANCE_YOUR_CALM | a peer passed HTTP/2's reset or glitch budget | expected for floods; a real client never comes near (10,000 glitches at once, 330 a second) |
| COMPRESSION_ERROR once you gave HTTP/2 a smaller table (`h2.table`, `HeaderTableSize`) | that client goes on using more than it was told, and does not say so | it breaks RFC 9113 4.3.1. Leave the table at 4,096 octets for it; a client that uses none, as .NET's, is served with any |

## TLS

| Alert, or result | Cause |
|---|---|
| `bad_certificate` | the chain names another server, breaks a rule, or uses a refused algorithm (SHA-1) |
| `unknown_ca` | no path to the trust store's anchors: an intermediate missing, or the wrong store |
| `certificate_expired` | a certificate outside its validity at the configuration's clock's time |
| `certificate_unknown` | revocation undetermined - the default judges every certificate, and only the leaf was stapled: see [Validating certificates](certificates.md) |
| `bad_certificate_status_response` | the server stapled an expired or unauthorized OCSP response |
| `no_application_protocol` | no protocol in common by ALPN; over QUIC, ALPN is required |
| `protocol_version` | TLS 1.0 or 1.1 offered, or a configuration held to one version the peer does not speak |
| `-EPROTO` at a client's connect | the server chose a protocol the client did not expect (h2 to the HTTP/1.1 client) |
| `httpasm_tls13_server_config_init` answers -2 | a certificate that does not parse, or a leaf whose key is not the configuration's |
| -3 from an init | the buffer is too small: the configuration's `certificate_length` holds the size needed |

A client's connect returns `-(HTTPASM_ERROR_TLS_ALERT + alert)`, with `HTTPASM_ERROR_TLS_PEER` added when the server
sent the alert - it refused something of the client's - rather than the client's engine.

## QUIC and HTTP/3

| Symptom | Cause |
|---|---|
| Clients never use HTTP/3 | they did not see Alt-Svc - it rides HTTPS answers only, not cleartext ones - or a firewall drops UDP |
| A client ends with CONNECTION_REFUSED (0x02) | the worker holds `quic_connections` connections already, or the server as many as its `max_connections` - a vanished client's counts until its time is over, in 0.1.0-prerelease1 until `max_idle_timeout` ends it, and for good without one -, or it stops |
| A client's first datagram unanswered | it is under 1,200 octets; or its worker has more than some thousand of them to refuse a second, and answers no more than that |
| `httpasm_client_connect_quic` fails `-ECONNREFUSED` | nothing listens on the UDP port, or no QUIC version in common |
| Answers time out under loss | see [Loss recovery](../architecture/quic/loss-recovery.md); `-ETIMEDOUT` comes after `timeout_ms` of silence |

## The HttpClient handler

[When a request fails](httpclient.md#when-a-request-fails) lists what is thrown for what. This is what it does not say by itself:

| Symptom | Cause | What to do |
|---|---|---|
| `PlatformNotSupportedException` at the first request | the program runs on something else than Linux x64 | .NET's handler where `HttpAsmHandler.IsSupported` is false ([The change](httpclient-moving.md#the-change)) |
| `SecureConnectionError`, `handshake_failure`, where .NET's handler connects | a server with nothing newer than TLS 1.2 with CBC suites, or without the extended master secret | the server; see [HTTPS](httpclient.md#https) |
| `SecureConnectionError`, `unknown_ca` | the chain ends at a root that nobody here trusts, or misses an intermediate; or `TrustedRoots` took the place of the system's roots, or `SSL_CERT_DIR` that of the files in `/etc/ssl/certs` | the root into `/etc/ssl/certs`, or into `TrustedRoots`; `SSL_CERT_DIR` with both folders, a colon between them; the server's chain |
| `SecureConnectionError`, `bad_certificate`, where .NET's handler connects | the certificate names the host in its subject alone, or is signed with SHA-1 | a certificate with a `subjectAltName`, signed with SHA-256 |
| `InvalidResponse` from a server that other clients read, "an HTTP rule was broken: ..." | its answer has a form that HttpAsm refuses, and the message says which: lines ended by LF alone, a blank before a colon, a control character in a value, two lengths that differ | the server, or what stands before it: see [Messages](httpclient-moving.md#messages) |
| "refused the request: an HTTP rule was broken: ...", and the server saw nothing | the request cannot be sent: a control character in a field, an `Upgrade`, a CONNECT | take it out; see [What is not there yet](httpclient-moving.md#what-is-not-there-yet) |
| "refused the request ...: its header fields are too large together" | the server's limit, which the message names. Cookies above all, or a token that grew | fewer or smaller fields, or the server's limit raised (Kestrel's `MaxRequestHeadersTotalSize`, 32 KiB) |
| `ResponseEnded` now and then, for a POST | the server closed an idle connection just as the request came. A POST is not sent twice, for the server may have acted on it | `IdleTimeout` below the server's own. Not needed over HTTP/1.1 where the server says its time (`Keep-Alive: timeout=N`), which the handler keeps |
| Requests wait, though the server is quick | responses that nobody read to the end or disposed hold their connections, up to `MaxConnectionsPerOrigin` or the server's stream limit | `using` around every response |
| `ConnectionError` with `SocketError.TooManyOpenSockets` inside: "as many files and sockets open as it may (EMFILE)" | the process has reached its limit of open files. The server was not asked | `using` around every response and one client for all requests; `MaxConnectionsPerOrigin`; or a higher limit (`ulimit -n`, a service's `LimitNOFILE`) |
| A server is not reached, though its name has another address that answers | one address of a name is asked, and no second one | see [What is not there yet](httpclient-moving.md#what-is-not-there-yet) |
| A distributed trace ends at this client, `http.client.*` metrics are missing | the handler makes neither yet | a `DelegatingHandler` that does, in front of it |
| A 3xx answer comes back though redirects are followed | it leads from https to http, names a user or a scheme that is not HTTP's, has no Location, or `MaxRedirects` were followed already | read `response.Headers.Location` and go there yourself if you trust it |
| A request with a `StreamContent` fails once a server redirects it (307, 308) | the content would have to go again, and its stream can be read once | `await content.LoadIntoBufferAsync()` before the request |
| A session is lost: the next request goes without the server's cookie | the handler's `Cookies` is null, or another store than the first request's; or the cookie was refused | `cookies.SetCookie(uri, value)` with the answer's Set-Cookie value says which rule stood against it |
| `CookieException` | a cookie of your own cannot be sent as it is, or a server's is refused | the message names the property, the rule and what to do |
| A content comes compressed, its `Content-Encoding` still there | the request names an `Accept-Encoding` of its own and `Decompression` was left alone; or the answer is a part (206); or its coding is one the handler does not know | take the header out, or set `Decompression`; see [Content codings](httpclient.md#content-codings) |
| `InvalidDataException`, or an `HttpRequestException` with one inside: "cannot be decoded as" | the server's octets are not what its `Content-Encoding` says, or stop in the middle: the message says which. .NET's handler hides the second | the server is at fault, or a proxy before it: `Decompression = None` shows the octets as they come |
| A 401 although `Credentials` are set | the `CredentialCache` has nothing for that place by that scheme; or a redirect led there, and a `NetworkCredential` by itself is not sent on; or the name has a colon, which neither Basic nor Digest can carry | add the place, with the scheme as the server spells it in `WWW-Authenticate`: `Basic`, `Digest`, `NTLM` or `Negotiate` |
| A 401 from a server that offers Negotiate or NTLM | nothing on the machine can make the message: no ticket (`klist`), none for `HTTP/` and the server's canonical name, or no library - Kerberos takes `libgssapi_krb5`, NTLM the package `gss-ntlmssp` or .NET's own | `kinit`; the package; or `AppContext.SetSwitch("System.Net.Security.UseManagedNtlm", true)` before the first request. With that switch `Negotiate` is NTLM alone where `gss-ntlmssp` is not installed, and Kerberos alone where it is |
| NTLM works at first, and no more after some three hundred connections | `gss-ntlmssp` 1.2.0 keeps three of the process' 1,024 thread keys with every password it is given | .NET's own NTLM (the switch above) |
| A 401 over HTTP/2 or HTTP/3 alone | the server offers NTLM or Negotiate and nothing else, and the request may not go lower | `HttpVersionPolicy.RequestVersionOrLower` |
| `UserAuthenticationError` | the server closed its connection in the middle of NTLM or Negotiate, or let the request in without proving who it is itself: the message says which | see what stands between you and the server: one that shares its connections breaks both schemes, and one that answers in the server's name fails here on purpose |
| `ConfigurationLimitExceeded` for a small answer | `MaxResponseContentBufferSize` counts what the answer decodes to; or its head has more than 64 KiB, or more than 128 fields (255 over HTTP/2 and HTTP/3) | raise it, or read the stream; the head's limits stand |

### Proxies

| Symptom | Cause | What to do |
|---|---|---|
| `ProxyTunnelError`, status 407 | the proxy wants to know who asks | `Credentials` of the proxy, or `DefaultProxyCredentials` |
| `ProxyTunnelError`, status 403 | the proxy allows no tunnel there: many allow port 443 alone | the proxy's configuration; or let the server be bypassed |
| `ProxyTunnelError`, status 502, 503 or 504 | the proxy did not reach the server, or does not know its name | whether the server is there from the proxy's side |
| `ProxyTunnelError`, "none of the ways to say who asks" | a SOCKS 5 proxy wants a name and a password | `Credentials` of the proxy |
| `ProxyTunnelError`, "speaks no SOCKS" | something else listens at that port, an HTTP proxy often | the scheme in the proxy's address |
| `SecureConnectionError` that names the proxy | the proxy speaks no TLS, or its certificate is not trusted for the name in its address | `http://` for a proxy without TLS; or trust its root |
| A request fails or is slow on one machine alone | that machine's `http_proxy`, `https_proxy` or `all_proxy` names a proxy | the variables; `no_proxy`; or `Proxy = null` |
| `NotSupportedException` that names a proxy | the `Blocking` engine goes through none | `HttpAsmClientEngine.Workers`, or `Proxy = null` |

## The tests

| Symptom | Cause |
|---|---|
| `tests/run-linux.sh` fails at once in Docker | Docker's image has no C compiler or SDE, so the tier program cannot run: the run says so and fails rather than pass by skipping it |
| A native test "skipped" makes the run fail | `HTTPASM_REQUIRE_LINUX=1`: nothing passes by not running |
| h2spec or vector tests fail to start | run `tests/tools.sh` to fetch the pinned tools and vectors |
