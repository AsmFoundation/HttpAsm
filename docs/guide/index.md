# What HttpAsm is

HttpAsm is an HTTP networking library written in x86-64 assembly: HTTP/1.1, HTTP/2 and HTTP/3, with QUIC, TLS,
certificates, cryptography and compression of its own, as server and client. A program links `libhttpasm.so`
and calls it through one C ABI.

> [!NOTE]
> **Not released yet.** HttpAsm is in development and runs on Linux x64 only. Nothing is published as a
> package, and its ABI may still change: its version is 0 until the first release.

## What is there

| Part | Built |
|---|---|
| A server | HTTP/1.1 and HTTP/2 (cleartext with prior knowledge, or over TLS by ALPN), HTTP/3 over QUIC beside them on the same port; per-CPU workers on epoll or io_uring; handlers, deferred answers from any thread, or rings taken in batches; server push |
| A client | HTTP/1.1 in the clear or over TLS; HTTP/2 and HTTP/3 to upstream members - HTTP/2 in the clear by prior knowledge, or over TLS when ALPN chooses h2; HTTP/3 over QUIC by prior knowledge - many requests on one connection (or more past the server's stream limit), their answers whole or streamed, each with its own timeout, their bodies whole or in pieces as they come, Expect: 100-continue held for the server's word (not released yet); a blocking client for HTTP/3 too, with many requests at once and 0-RTT; IPv4 and IPv6 alike |
| TLS | TLS 1.3 and 1.2, both roles, as an engine any program can drive: resumption, 0-RTT, post-quantum hybrids, ECH, certificate compression, delegated credentials, client certificates |
| QUIC | versions 1 and 2, both roles, as a connection any program can drive: streams, datagrams, migration, path MTU discovery, loss recovery, CUBIC, NewReno, HyStart++, Careful Resume |
| Certificates | X.509 validation and path building, server identity, CRLs, OCSP, fetching, Certificate Transparency, PKCS #12 |
| Codecs | HTTP/1.1's parser and writers, HPACK, QPACK, HTTP/3's frames - each usable alone |
| .NET | an ASP.NET Core server that replaces Kestrel (its first phase: cleartext HTTP/1.1 and HTTP/2); an `HttpClient` handler over HTTP/1.1, HTTP/2 and HTTP/3 - redirects, cookies, credentials and content codings as an application expects them -, and its `IHttpClientFactory` integration ([HttpClient](httpclient.md)) |

## What is not

- **Other platforms:** Linux x64 alone, until the protocols are complete.
- **HTTP/2 in the blocking client** (`httpasm_client_*`): the asynchronous upstream client speaks HTTP/2, in the
  clear by prior knowledge or over TLS by ALPN; the blocking client speaks HTTP/1.1 and HTTP/3.
- **Streaming bodies:** a server reads a request's body whole before its handler runs, within `max_body`.
- **A host's own event loop driving HttpAsm's** through one waitable descriptor: designed, not built.
- **The `HttpClient` handler's last part above the wire:** proxies.
- **Multipath QUIC, HTTP/3's extensions** (priorities, WebSocket, datagrams): not built, and not in milestone 4,
  which brought QUIC and HTTP/3.

## Where to go

1. [Getting started](getting-started.md): build it, run the tests, run a first server.
2. [Serving HTTP](server.md), [HTTPS](https.md), [HTTP/3](http3.md): a server, step by step.
3. [Fetching with the client](client.md) and [Validating certificates](certificates.md).
4. [ASP.NET Core](aspnetcore.md): an ASP.NET Core app on HttpAsm's workers.
5. [Security](security.md), [Footguns](footguns.md), [Troubleshooting](troubleshooting.md).

The [Examples](../examples/index.md) are whole programs, each tested. The [Reference](../reference/index.md) is
every call's contract. [Architecture](../architecture/index.md) says how each part works and why, and
[Proof](../proof/index.md) how each claim is checked.
