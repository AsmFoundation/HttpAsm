# What HttpAsm is

HttpAsm is an HTTP networking library written in x86-64 assembly: HTTP/1.1, HTTP/2 and HTTP/3, with QUIC, TLS,
certificates, cryptography and compression of its own, as server and client. A program links `libhttpasm.so`
and calls it through one C ABI.

> [!NOTE]
> **A prerelease.** HttpAsm is in development and runs on Linux x64 only. Its packages are on nuget.org, and any version may
> still change the C ABI, whose own version is 0 until then, and the .NET API.

## What is there

| Part | Built |
|---|---|
| A server | HTTP/1.1 and HTTP/2 (cleartext with prior knowledge, or over TLS by ALPN), HTTP/3 over QUIC beside them on the same port; per-CPU workers on epoll or io_uring; handlers, deferred answers from any thread, or rings taken in batches; answers in parts, made while they leave (not in 0.1.0-prerelease2); server push |
| A client | an asynchronous one on the workers (`httpasm_upstream_*`): HTTP/1.1, HTTP/2 and HTTP/3, in the clear or over TLS, and a race that finds out which an origin speaks best; many requests on one connection, or on more past the server's stream limit, each with its own timeout; bodies whole or in pieces as they come, both ways; through HTTP and SOCKS proxies. A blocking one (`httpasm_client_*`), a connection driven by the calling thread: HTTP/1.1 and HTTP/3, with many requests at once and 0-RTT. IPv4 and IPv6 alike |
| What an answer asks for next | where a redirect leads, a cookie store, Basic and Digest authentication, gzip, deflate, br and zstd undone as they come - each usable alone |
| TLS | TLS 1.3 and 1.2, both roles, as an engine any program can drive: resumption, 0-RTT, post-quantum hybrids, ECH, certificate compression, delegated credentials, client certificates |
| QUIC | versions 1 and 2, both roles, as a connection any program can drive: streams, datagrams, migration, path MTU discovery, loss recovery, CUBIC, NewReno, HyStart++, Careful Resume |
| Certificates | X.509 validation and path building, server identity, CRLs, OCSP, fetching, Certificate Transparency, PKCS #12 |
| Codecs | HTTP/1.1's parser and writers, HPACK, QPACK, HTTP/3's frames - each usable alone |
| .NET | an ASP.NET Core server that replaces Kestrel, over HTTP/1.1, HTTP/2 and HTTP/3, with HTTPS (bodies whole so far, no streams yet); an `HttpClient` handler over HTTP/1.1, HTTP/2 and HTTP/3 - redirects, cookies, credentials, proxies and content codings as an application expects them -, and its `IHttpClientFactory` integration ([HttpClient](httpclient.md)) |

## What is not

- **Other platforms:** Linux x64 alone, until the protocols are complete.
- **HTTP/2 in the blocking client** (`httpasm_client_*`): the asynchronous upstream client speaks HTTP/2, in the
  clear by prior knowledge or over TLS by ALPN; the blocking client speaks HTTP/1.1 and HTTP/3.
- **Requests' bodies as they come:** a server reads a request's body whole before its handler runs, within `max_body`.
- **A host's own event loop driving HttpAsm's** through one waitable descriptor: designed, not built.
- **Multipath QUIC, HTTP/3's extensions** (priorities, WebSocket, datagrams): not built, and not in milestone 4,
  which brought QUIC and HTTP/3.

## Where to go

1. [Getting started](getting-started.md): the packages, a first server, and building it yourself.
2. [Serving HTTP](server.md), [HTTPS](https.md), [HTTP/3](http3.md): a server, step by step.
3. [Fetching with the client](client.md) and [Validating certificates](certificates.md).
4. [ASP.NET Core](aspnetcore.md): an ASP.NET Core app on HttpAsm's workers.
   [HttpClient](httpclient.md): an application's requests over them.
5. [Security](security.md), [Footguns](footguns.md), [Troubleshooting](troubleshooting.md).

The [Examples](../examples/index.md) are whole programs, each tested. The [Reference](../reference/index.md) is
every call's contract. [Architecture](../architecture/index.md) says how each part works and why, and
[Proof](../proof/index.md) how each claim is checked.
