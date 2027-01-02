# Changelog

All notable changes to HttpAsm: libhttpasm.so's C ABI and the .NET packages beside it (HttpAsm.Net.Http,
HttpAsm.Extensions.Http, HttpAsm.AspNetCore.Kestrel). The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

The C ABI's version (`httpasm_abi_version`) stays 0 until 0.1.0 is released: any prerelease may break it, and the .NET
API with it. This file begins on 2026-12-18; what came before - milestones 1 to 4 and M5's client phases C0 and C1 -
is recorded in docs/DESIGN.md, its decision log first.

## [Unreleased]

### Added: an ASP.NET Core application's answer leaves while it is made (2027-01-02)

What an application flushes leaves while it goes on, over HTTP/1.1, HTTP/2 and HTTP/3: server-sent events, the items of an `IAsyncEnumerable<T>`, a large file, whatever a library writes into `Response.Body`. The server had kept every answer until the application was done with it. An application that is faster than its client waits for it, by `Limits.MaxResponseBufferSize` and by `MaxWriteBufferSize` of
`UseSockets` and of `UseQuic`, which the server refused until now. Trailers go behind an answer over HTTP/2 and HTTP/3. The tests have an application write its answer in 71 ways on both servers, and compare what a client gets ([An answer as it is made](docs/guide/aspnetcore.md#an-answer-as-it-is-made), with what differs).

| An application that | 0.1.0-prerelease2 | Now |
|---|---|---|
| flushes, and waits for something | nothing leaves until it is done | what it flushed leaves then |
| writes its answer in one go, behind a database or not, as most do | one answer with a `Content-Length` | the same |
| fails once a part of its answer has left | 500 in the place of all of it, for nothing had | the answer breaks off, as on Kestrel: over HTTP/1.1 the connection ends, over HTTP/2 and HTTP/3 the stream is reset |
| writes faster than its client reads | the server holds all of it | its write waits once more than 64 KiB wait |
| asks `Response.SupportsTrailers()` over HTTP/2 | no | yes |
| announces a length for a 204, or one above 0 for a 205 | a 500 in the place of its answer, and a HEAD's goes as if nothing was said | an `InvalidOperationException` where the answer starts, as on Kestrel, so that it may take the one or the other back; a 500 if it does not, for HEAD too |

### Added: an ASP.NET Core application hears of a client that leaves, and may abort a request (2027-01-02)

`HttpContext.RequestAborted` fires once its client is gone, has reset its stream or has ended its side of the connection. `HttpContext.Abort` ends a request without an answer, or without the rest of one, and `IHttpResetFeature` does so with a code of the application's own over HTTP/2 and HTTP/3. ASP.NET Core's log has 499 for a request whose client left before its answer started. The tests let go of
requests from both ends, at every stage and by every version, beside Kestrel ([When a client leaves](docs/guide/aspnetcore.md#when-a-client-leaves), with what differs).

| | 0.1.0-prerelease2 | Now |
|---|---|---|
| `RequestAborted` | never fires | fires as the client leaves, 10 to 20 milliseconds later at the most |
| `HttpContext.Abort()` | nothing | the connection is reset over HTTP/1.1, the stream over HTTP/2 and HTTP/3 |
| An application that ends with an `OperationCanceledException`, for its client has left | a 500 for nobody, and an error in the log | 499 in the log, and no error |

### Added: answers in parts: `httpasm_exchange_part`, `httpasm_exchange_watch`, `httpasm_exchange_abort` (2027-01-02)

A program gives an answer part by part, from any thread, while it leaves: for events, for a download that is larger than the memory it may have, for an answer whose end nobody knows yet. Each call says how much waits for the client, and the program hears once there is room again, that the client is gone, or that it has ended its side of the connection: by `httpasm_server_options.event`, or as an entry of the ring. `httpasm_server_options` has
280 octets: compile against the new header. [An answer in parts](docs/guide/server.md#an-answer-in-parts), and [a whole program](docs/examples/parts.md).

### Changed: `httpasm_ring_take` gives entries (2027-01-02)

A ring brings events beside requests now, so what it gives has two members: **every program that takes from a ring has to change.**

| 0.1.0-prerelease2 | Now |
|---|---|
| `httpasm_exchange *batch[64];` | `httpasm_ring_entry batch[64];` |
| `batch[i]` | `batch[i].exchange`, or NULL: an event that the program asked for with `httpasm_exchange_watch`, and `batch[i].context` says which |

## [0.1.0-prerelease2] - 2027-01-02

The ASP.NET Core server speaks HTTPS and HTTP/3, listens where Kestrel would and goes by its limits, and what it cannot do yet it refuses as it starts. Four faults that are about security are mended, all of them in 0.1.0-prerelease1: update if you have it. [The release's notes](docs/releases/RELEASE_0.1.0-prerelease2.md) have all of this in short,
with a table of what an application has to change.

### Fixed: a ring's last requests are not missed as its server stops (2027-01-02)

`httpasm_ring_take` answers `-ECANCELED` once the server has stopped and the ring is empty. It looked whether there is anything in the ring first, and whether that is closed then, and what its worker published in between it missed: a taker that the kernel stopped just there ended, and left requests behind that nobody
ever answered, and the memory of their connections with them. It concerns every program that takes from rings, and so the ASP.NET Core server in its default model. No run of ours had met it, for the moment is one instruction long. `tests/native/takers` has a taker stand before each of its instructions while the server stops.

### Fixed: an ASP.NET Core application's requests no longer begin in the flow of whoever started it (2027-01-02)

In the default execution model each request began in the `ExecutionContext` of the code that had started the application: what an `AsyncLocal<T>` held there every request saw, and where the start ran inside an `Activity`, that was the parent of every request's, so that all of them came out as one trace. A request begins with
nothing of it now, as on Kestrel.

### Fixed: a server over HTTP/3 holds no memory for clients who are not there (2027-01-01)

`quic_connections` says how many connections over QUIC each worker may have, and until now every worker had the table of their IDs for all of those from its start on: 640 octets for each. That table grows with the connections now, and shrinks behind them ([Memory and threads](docs/architecture/memory-and-threads.md#a-servers-buffers)).

| A server of 16 workers that nobody has come to | 0.1.0-prerelease1 | Now |
|---|---:|---:|
| `quic_connections` of 1,024, the default | 10.9 MiB | 1.0 MiB |
| of 65,536 | 641 MiB | 0.9 MiB |

An ASP.NET Core application with one HTTPS endpoint has 91 MiB before its first client on a machine of 16 processors, as it has on Kestrel, and with sixteen of them 111 MiB, where Kestrel has 94.

### Added: how many clients an ASP.NET Core application has at once, by Kestrel's own settings (2027-01-01)

`Limits.MaxConcurrentConnections`, and `Backlog` and `NoDelay` of `UseSockets`, count as on Kestrel. The server refused to start where one was changed. Whoever comes too late is sent away before anybody reads a word of it, and the log says how many there were, as the event that Kestrel has for that, once a second at the most
([How many clients there may be](docs/guide/aspnetcore.md#how-many-clients-there-may-be), with what differs).

### Changed: Kestrel's switches are looked at (2027-01-01)

An application may have changed Kestrel by a switch of the process (`AppContext`), such as `EnableInsecureChunkedRequestParsing`. The server had no word for them, and now it refuses to start with one that asks for something else than it does, by name ([Kestrel's switches](docs/guide/aspnetcore.md#kestrels-switches)). **What an application has to change:** take the switch out, or stay on Kestrel for the
clients that need it.

### Added: `max_connections`, `backlog` and `HTTPASM_SERVER_NAGLE` (2027-01-01)

`httpasm_server_options.max_connections` is how many connections a server has at once, all workers' together, TCP's and QUIC's each; by itself there is no such limit. `httpasm_server_connections_refused` counts the clients that are sent away, and a `connection_refused` hears of each. `backlog` is how many may wait in the kernel, and
`HTTPASM_SERVER_NAGLE` turns Nagle's algorithm on ([How many clients there may be](docs/guide/server.md#how-many-clients-there-may-be)). `httpasm_server_options` has 272 octets: compile against the new header.

### Fixed: the rest of a hello behind a Retry no longer opens a connection that nobody goes on with (2027-01-01)

A client's hello over QUIC fills two datagrams as a rule. Where the first was answered with a Retry and the second came when the server saw no more reason to ask, that one opened a connection: its client was on the way with its proof under another ID, and never went on with it. It held its place, and its memory, until the
handshake's time was over. A server that stood just at the number of handshakes from which on it asks met this again and again. It is so in 0.1.0-prerelease1 with `quic_retry_above`, and for good there without a `max_idle_timeout`. Who was asked is known for half a second now, and is asked again, which a client passes over (RFC 9000 17.2.5.2).

### Added: how long clients are waited for, as an application says it to Kestrel (2027-01-01)

`Limits.KeepAliveTimeout`, `RequestHeadersTimeout`, `MinRequestBodyDataRate` and `MinResponseDataRate`, `KeepAlivePingDelay` and `KeepAlivePingTimeout` of `Limits.Http2`, and an HTTPS endpoint's `HandshakeTimeout` count as on Kestrel, over HTTP/1.1, HTTP/2 and HTTP/3, and so do their defaults. The server refused to start where one was changed. The tests have clients that each owe one thing come to both servers ([How long clients are waited for](docs/guide/aspnetcore.md#how-long-clients-are-waited-for), with what differs).

| A client over TCP has | 0.1.0-prerelease1 | Now, as on Kestrel |
|---|---|---|
| for the next request | 60 seconds | 130 seconds; over HTTP/2 its PINGs begin them anew |
| for the rest of a request's head | 60 seconds | 30 seconds, then 408 |
| for its content | 240 octets a second in each minute | 240 a second since it began, judged after 5 seconds, then 408 |
| to read an answer | 240 octets a second in each minute | the time that 64 KiB take at 240 a second, and what it has earned before |
| for TLS's handshake | no HTTPS | 10 seconds |

### Added: `httpasm_server_times`, a time for each thing that a server waits for, and PINGs over HTTP/2 (2027-01-01)

`httpasm_server_options.times` has a time for TLS's handshake, for the next request and for the rest of a head, and a rate with its grace for contents and for answers; `HTTPASM_NO_LIMIT` is none. 0 is what was: `idle_timeout_ms` and `min_data_rate`. `h2.ping_delay_ms` and `h2.ping_timeout_ms` find an HTTP/2 client that is gone while its request is under way, and `HTTPASM_H2_PING_IS_ACTIVITY` has a client's PINGs keep its idle connection ([How long a client is waited for](docs/guide/server.md#how-long-a-client-is-waited-for)).

### Fixed: a server that was held up no longer cuts the clients who sent in time (2027-01-01)

A handler that takes long holds its worker up, and a machine may stand still. What the worker's clients sent meanwhile lay unread, and whoever's time was over by then was closed: of 150 clients that had paid what they owed while a server with limits of half a second stood still for a second and a half, 86 were. Such time is none of the clients' now. It is so in 0.1.0-prerelease1, where the limit is a minute and hardly any server stands still for so long ([A worker that is held up](docs/architecture/engine/timers.md#a-worker-that-is-held-up)).

### Fixed: what a server's own socket takes of an answer is not its client's progress any more (2027-01-01)

Without a rate of its own an answer that waits for its client has to move by `min_data_rate` octets a second in each window of `idle_timeout_ms`. What the server's socket took counted for that, and a socket takes more as its buffer grows, or as another answer is written behind the one that waits. So a client that took nothing could get another window, in 0.1.0-prerelease1 too. Now what the client's kernel acknowledged counts, over HTTP/1.1 and HTTP/2, in the clear and over TLS.

### Added: an HTTP/3 server waits for its clients as for those over TCP, and no longer (2027-01-01)

`times`, `idle_timeout_ms` and `min_data_rate` count over HTTP/3 too. 0.1.0-prerelease1 has no such rule there: a client that sent a PING now and then kept its connection, its requests and its answers for as long as it liked, and one that vanished in its handshake kept its place for good where the configuration had no `max_idle_timeout`. Each request is judged by itself ([HTTP/3: each request by itself](docs/architecture/engine/timers.md#http3-each-request-by-itself)).

| A client over HTTP/3 whose time is over for | gets |
|---|---|
| the handshake | its connection closed |
| the next request | a GOAWAY, and its connection closed once it has that, or two seconds later |
| a head, a content | 408, and the rest is not read; the connection goes on |
| an answer | that request reset (H3_REQUEST_CANCELLED) |

`params.max_idle_timeout` is not needed any more to find out who is gone, and ends a request too on which the program works for longer. The ASP.NET Core server sets none now, as Kestrel: with its 60 seconds a request that took the application longer than that lost its connection.

### Changed: what a client is told whose time is over (2027-01-01)

| | 0.1.0-prerelease1 | Now |
|---|---|---|
| a head over HTTP/1.1 that is not complete in time, a content that is too slow | the connection closes | 408, then the connection closes |
| an answer that the client does not take | the connection closes, and what the kernel had of the answer still goes | the connection is reset |
| a field block over HTTP/2 that never ends | GOAWAY with NO_ERROR, then the connection closes | GOAWAY with INTERNAL_ERROR, then it closes |
| answers that the window of a whole HTTP/2 connection holds back | each has to move by itself | what the client takes of any counts for all of them |

`httpasm_server_options` has 248 octets, and `httpasm_h2_limits.reserved` is gone: compile against the new header.

### Fixed: HTTP/3 on x86-64 processors without POPCNT (2027-01-01)

HttpAsm runs on any x86-64 processor, its pages say. Over HTTP/3 it did not: one instruction on the way of every datagram that a server or a client sends came with x86-64-v2, and a processor without it ended the process there, with "Illegal instruction", at the first request. A Core 2 is such a processor, and so is the one that a virtual machine has with KVM's generic model `kvm64`. HTTP/1.1 and HTTP/2 were not concerned. It is so in 0.1.0-prerelease1.

CI runs every routine, and a whole server with its clients over the three versions and TLS, on an emulated Pentium 4 now, where no instruction above x86-64-v1 passes ([How every tier is proven](docs/architecture/cpu-tiers.md#how-every-tier-is-proven)).

### Added: HTTP/2's numbers as an application gives them to Kestrel (2027-01-01)

`Limits.Http2.MaxStreamsPerConnection`, `InitialStreamWindowSize`, `InitialConnectionWindowSize`, `MaxFrameSize` and `HeaderTableSize`, and `AllowResponseHeaderCompression`, count as on Kestrel, and so do their defaults. The server refused to start where one was changed. The tests read from both servers what a connection begins with, fill each number to the last octet and go one past it ([HTTP/2's numbers](docs/guide/aspnetcore.md#http2s-numbers), with what differs).

| How far ahead a client may send | 0.1.0-prerelease1 | Now, as on Kestrel |
|---|---|---|
| one request's content | 256 KiB | 768 KiB |
| all contents on a connection | 16 MiB | 1 MiB: for several large uploads at once from far away raise `Limits.Http2.InitialConnectionWindowSize` |

### Added: `httpasm_h2_limits`, what one HTTP/2 connection may take, and `httpasm_hpack_decoder_limit` (2027-01-01)

`httpasm_server_options.h2` says how many requests a client may have open on a connection, how far ahead it may send on one and on all, how large a frame may be, and how much HPACK keeps of earlier heads, or that it keeps none. 0 is what was. Any number of requests may be open, and each holds 2 KiB at the least ([HTTP/2's limits](docs/guide/server.md#http2s-limits)). Whoever runs HPACK without the server makes a decoder's table smaller with `httpasm_hpack_decoder_limit`, once the peer has acknowledged it.

### Fixed: two kinds of HTTP/2 frames that cost a server far more than a PING (2027-01-01)

A WINDOW_UPDATE that lets an answer go on, and SETTINGS that change the client's window, had the server look at every stream of the connection. With 100 open, which is the most by default, a flood of the first kind cost 11 times the processor time of as many octets of PING, and one of the second 16 times (on a Xeon E5-2690 v2). An update looks at the answers that wait for it now, and costs 1.4 times a PING. A change of the window counts as a glitch: a client that makes some ten thousand of them is sent away (`ENHANCE_YOUR_CALM`). It is so in 0.1.0-prerelease1. CI runs both floods now, and three more ([Floods and smuggling](docs/proof/floods.md)).

### Added: Kestrel's limits on a request's head, and its rules for a request, for ASP.NET Core applications (2027-01-01)

`Limits.MaxRequestLineSize`, `MaxRequestHeadersTotalSize` and `MaxRequestHeaderCount`, and `MaxRequestHeaderFieldSize` of `Limits.Http2` and `Limits.Http3`, count as on Kestrel, to the octet and over every version of HTTP. So do `AllowHostHeaderOverride`, `AllowAlternateSchemes`, `DisableStringReuse`, `RequestHeaderEncodingSelector` and `ResponseHeaderEncodingSelector`. The tests send both servers the same heads, at each limit and
one past it ([What a request's head may have](docs/guide/aspnetcore.md#what-a-requests-head-may-have), with what differs).

**What an application has to change:**

| | 0.1.0-prerelease1 | Now, as on Kestrel |
|---|---|---|
| a request's headers | 65,536 octets together with the request line, and 128 of them | 32,768 octets without it, and 100 of them: `Limits.MaxRequestHeadersTotalSize` and `MaxRequestHeaderCount` say otherwise |
| its request line | a target of 8,192 octets | the line has 8,192, with the method, the version and its end: `Limits.MaxRequestLineSize` |
| a target that is a whole URI, beside a Host line with another host | the URI's counted | 400; `AllowHostHeaderOverride` has the URI's count |
| a `:scheme` that is not the connection's, over HTTP/2 | the application was told the connection's | 400; with `AllowAlternateSchemes` the application is told the client's |

### Added: `max_line`, `max_section`, `max_h2_field` and `max_h3_field`, limits for the parts of a head (2027-01-01)

`httpasm_h1_limits` may say how long a request line is at the most (414 past it), all field lines together (431), and over HTTP/2 and HTTP/3 one name or one value (431). 0 is no such limit, as before. A request is refused as soon as too much of it has come, and how it is cut into packets changes nothing about its answer ([Limits for the parts of a head](docs/guide/server.md#limits-for-the-parts-of-a-head)).

### Changed: `httpasm_h1_limits` has 32 octets, `httpasm_server_options` 216, and a server takes a `max_fields` of 65,536 at the most (2027-01-01)

Compile against the new header. `httpasm_server_create` answers `-EINVAL` to a larger number: each of a server's buffers has 32 octets for each field.

### Added: HTTP/3 for ASP.NET Core applications (2027-01-01)

An endpoint with HTTPS serves it where its `Protocols` name it, as on Kestrel: beside the other versions or alone, in code or in the configuration, by certificates, names (`Sni`) and callbacks, with clients' certificates too. The QUIC is HttpAsm's own, so there is no `libmsquic` to install. `UseQuic` says how many requests a client may have open. The tests ask both
servers for it in 36 ways and compare who is served, by which certificate and what is logged, and send both the same requests ([HTTP/3](docs/guide/aspnetcore.md#http3), with what differs: names work over it, which on Kestrel they do not).

### Fixed: an ASP.NET Core application is told which address its client reached (2027-01-01)

`Connection.LocalIpAddress` was null where the server listens on every address, as most do. It names the client's now, as on Kestrel, over all versions of HTTP. It is so in 0.1.0-prerelease1.

### Added: `httpasm_exchange_local`, and `httpasm_exchange_peer` over HTTP/3 (2027-01-01)

A server that listens on several addresses can ask by which one a client came. Over TCP the kernel is asked, a system call each time. Where the client is, `httpasm_exchange_peer` says over HTTP/3 and hq-interop too, for which it returned `-EOPNOTSUPP`. A client of theirs may move to another address: both calls say what was true as the request came whole ([Addresses](docs/guide/server.md#addresses)).

### Added: `tls_judge` and `httpasm_exchange_connection_state` over HTTP/3 (2027-01-01)

A program judges the certificates of its clients over HTTP/3 as over TCP. Requests that come before its word wait, and a refused client's connection closes with the alert (CRYPTO_ERROR, RFC 9001 4.8). `httpasm_server_create` refused such a server until now. What a program keeps with a connection it can keep with one over QUIC, and gets back by `connection_end`.

### Added: `HTTPASM_SERVER_HTTP3_ONLY`, for a server that has HTTP/3 and nothing beside it (2027-01-01)

It opens QUIC's UDP sockets and no TCP listener: for a program whose TCP side is another server's on the same port, or that is to have none ([HTTP/3 alone](docs/guide/http3.md#http3-alone)).

### Added: `HTTPASM_TLS_NO_ALT_SVC`, for a name that is not served in HTTP/3 (2027-01-01)

A server that has HTTP/3 tells its clients so with the first answer of each TCP connection. For a client whose name leads to a TLS configuration with this flag it does not: that client would try, be refused, and have lost the time.

### Fixed: a client that reads on is no longer cut for having taken all that was on its way (2026-12-31)

As a connection's idle window ends, the server asks its kernel what the client has taken. "Nothing is on its way" counted as idleness, and it is so for a moment in the middle of a long answer too, whenever a client has just emptied the server's socket. The connection was closed then, if the server's own kernel had taken nothing in that window either, as is usual with a client that reads
slowly. On io_uring a test with windows of 400 ms met it in one run of twenty on a busy machine; on epoll, the default, the moment is far shorter. It is so in 0.1.0-prerelease1. What waits for the socket is in progress now, and what the client took in the window decides ([What moved](docs/architecture/engine/timers.md#what-moved)).

### Fixed: behind a TLS handshake a new idle window begins (2026-12-31)

A handshake and the request behind it shared one window of `idle_timeout_ms`. A client that needed most of it to shake hands was closed as idle right behind its handshake, before it could ask for anything. With the default of 60 seconds hardly anybody will have met that; with 400 ms a .NET client did, whose first handshake takes about that long on a busy machine. It is so in 0.1.0-prerelease1 ([Idle timeouts are windows](docs/architecture/engine/timers.md#idle-timeouts-are-windows)).

### Added: clients' certificates for ASP.NET Core applications (2026-12-31)

`ClientCertificateMode` (`AllowCertificate`, `RequireCertificate`), `ClientCertificateValidation`, `AllowAnyClientCertificate` and `CheckCertificateRevocation` do what they do on Kestrel: in code and in the configuration, for an endpoint and for one of its names. A request has the certificate in `Connection.ClientCertificate`, and what its connection's TLS agreed on in `ITlsConnectionFeature`,
`ITlsHandshakeFeature` and `ITlsApplicationProtocolFeature`. The callback runs on the thread pool, and the worker serves its other connections meanwhile. The tests have eleven kinds of clients come to both servers in 23 such settings ([Clients' certificates](docs/guide/aspnetcore.md#clients-certificates), with what differs).

### Added: `tls_judge`, for a server whose program judges its clients' certificates (2026-12-31)

Without a trust store the engine proves that a client holds its certificate's key, and a handler had to look at the certificate with each request, when the connection was made and a ticket for the next one was out. `httpasm_server_options.tls_judge` is asked once for each connection whose client shows a certificate, before anything of its requests is acted on. It says yes, an alert, or
`HTTPASM_TLS_LATER`, and then `httpasm_tls_answer` says it from any thread ([Judging clients' certificates](docs/guide/https.md#judging-clients-certificates)).

A program may keep something with a connection: by that answer, or by `httpasm_exchange_connection_state` from a request. `connection_end` gives it back once the connection is gone. With `HTTPASM_TLS_FORGET` a connection over TLS 1.3 holds 68 KiB less from its handshake's end on.

For whoever drives the engine without the server: `httpasm_tls13_abort` ends a connection with an alert of the caller's, `httpasm_tls13_hold_tickets` keeps a client's tickets back until it is judged, and `httpasm_tls13_give_tickets` lets them go.

### Changed: a server's engine tells of a TLS 1.2 client's certificate inside the handshake; `httpasm_server_options` has four new fields (2026-12-31)

`HTTPASM_TLS_EVENT_AUTHENTICATED` meant the answer to `httpasm_tls13_request_certificate` alone. A server's engine says it now as well where a TLS 1.2 client's certificate is there and its signature holds, before the handshake is over: the moment in which that client can be refused. A loop of your own that takes the event for an answer behind the handshake has to look at `httpasm_tls13_version` too; one that passes it over goes on as before.

The options have four new fields at their end. Compile against the new header.

### Added: HTTPS for ASP.NET Core applications (2026-12-31)

An application asks for it as it does on Kestrel, and finds the same: `UseHttps` with a certificate, a file or a store's, `ConfigureHttpsDefaults`, an `https` URL, the certificates, endpoints and names (`Sni`) of its configuration, a `ServerCertificateSelector`, .NET's development certificate. TLS 1.3 and 1.2 are HttpAsm's own, and the workers make the handshakes. The tests ask both servers for it in 82 ways and have .NET's own client
compare them ([HTTPS](docs/guide/aspnetcore.md#https), with what differs).

Not there yet, and refused by name as the server starts: `HandshakeTimeout`, callbacks that answer each handshake, connection middleware on either side of HTTPS.

### Added: `HTTPASM_SERVER_HTTP1_ONLY` and `HTTPASM_SERVER_HTTP2_ONLY`, for a server that speaks one version in the clear (2026-12-31)

Without TLS a server speaks HTTP/1.1 and HTTP/2 on its port, as each client begins. With one of the flags it speaks that version alone, and tells the other's clients so in Kestrel's words before it closes: a GOAWAY frame with `HTTP_1_1_REQUIRED`, or a 400 in HTTP/1.1 ([One version alone](docs/guide/server.md#one-version-alone)). ASP.NET Core applications get it by an endpoint's `Protocols`.

### Fixed: the versions of TLS that a name's configuration speaks (2026-12-31)

A server's SNI callback may lead a client to another configuration, and that one's `HTTPASM_TLS_TLS12_ONLY` or `HTTPASM_TLS_TLS13_ONLY` counted for nothing: the version was settled before the callback was asked. A name that was to be served over TLS 1.3 alone was served over 1.2 as well. It is so in 0.1.0-prerelease1.

### Changed: a server whose protocols leave HTTP/1.1 out serves none over TLS (2026-12-31)

A client that offers no protocol (ALPN) speaks HTTP/1.1. Where a configuration's `alpn` names others and not `http/1.1`, its connection closes now behind the handshake; it was served. Put `http/1.1` into the list to go on serving such clients. A configuration without a list serves HTTP/1.1, as before.

### Security: an ASP.NET Core application that asks for HTTPS is no longer served in the clear (2026-12-31)

The ASP.NET Core server read none of Kestrel's settings, and said nothing of it. An application whose HTTPS endpoint stood in `appsettings.json` or in `ConfigureKestrel` was served without TLS, at `http://localhost:5000` or where its URLs said, and a limit that it had set had no effect. It is so in 0.1.0-prerelease1.

It is served over HTTPS now (above). What the server cannot do yet it refuses as it starts: every endpoint and every setting by its name, all of them at once, with what helps ([Kestrel's settings](docs/guide/aspnetcore.md#where-it-listens-and-kestrels-settings)).

### Changed: the ASP.NET Core server listens where Kestrel would, and its options are Kestrel's (2026-12-31)

It had one IPv4 endpoint. Now an application says where it listens as it does for Kestrel - `ConfigureKestrel`, the `Kestrel` section of the configuration, URLs, nothing at all - and is there: over IPv4 and IPv6, at as many endpoints as it names, and at others when the configuration changes; and in the versions of HTTP that an endpoint names, one alone too. Kestrel's own code decides it, and more than fifty
tests hold the outcome against Kestrel's.

`HttpAsmServerOptions` inherits `KestrelServerOptions`, and `IOptions<KestrelServerOptions>` gives the same object. A start costs 60 ms more than before for it on the lab's Xeon E5-2690 v2, and as much as Kestrel's.

**What an application has to change:**

| | Before | Now |
|---|---|---|
| `options.MaxRequestBodySize` | 1 MiB by itself | `options.Limits.MaxRequestBodySize`, 30,000,000 by itself, as on Kestrel; `null` is no limit, 0 takes no body at all |
| a second `Listen` or URL, an IPv6 address, a host's name in a URL | the start was refused | an endpoint for each; a name stands for every address, as on Kestrel |
| `http://localhost:5000` | 127.0.0.1 | 127.0.0.1 and ::1 |
| `http://*:5000`, `http://+:5000`, `http://[::]:5000` | every IPv4 address | every address of both families; an IPv4 client's is mapped then (`::ffff:203.0.113.7`), as on Kestrel |
| `ConfigureKestrel`, the `Kestrel` section | no effect | they count, or the start is refused |
| a `RejectionStatusCode` that is no error, a negative `Workers`, a `RetryAfter` of a day | 503, the default, 18 hours, without a word | `ArgumentOutOfRangeException` where it is set |
| `new HttpAsmServer(options, loggerFactory)` | | `UseHttpAsm` alone makes one |

### Fixed: `AllowSynchronousIO` is asked with each request of an ASP.NET Core application (2026-12-31)

An application that changed it while it ran, on the options that .NET hands it, was heard one request late.

### Security: on io_uring, what the kernel had no memory for no longer goes out late, to whoever has the socket's number by then (2026-12-31)

A server with `HTTPASM_SERVER_URING` hands its sends and receives over to the kernel together, once a turn. (epoll, the default, has nothing of this.) A kernel that has no memory for one of them takes fewer than it was given, or none, and the rest waited for the next turn. A connection that was closed in between, because its time was over say, had given its socket's number and its buffers back by then. So one client's octets could go to another
client, or to any other socket of the program's that had the number, and what came for that one could be read away. It takes a kernel that is out of memory in the very moment in which a connection closes; a test that refuses such calls on purpose showed it every time. It is so in 0.1.0-prerelease1. What the kernel did not take is handed over again now before the worker does anything else.

The .NET packages are not concerned: the ASP.NET Core server runs on epoll, and with `IoBackend = IoUring` the `HttpClient` handler sends and receives by calls of its own.

### Added: `httpasm_exchange_respond_borrowed`, for an answer that is sent from the program's own memory (2026-12-30)

`httpasm_exchange_respond` copies the body before it returns, and every client that reads slowly keeps a copy of its own until it has read it: a hundred of them that fetch one file of 16 MiB had the server hold 1.6 GiB. With the new call the server sends the body from where it lies, and tells the program when it has it back:

```c
int rc = httpasm_exchange_respond_borrowed(exchange, 200, fields, count, file, length, done, context);
```

Where that returns 0, `done(context)` is called once, as soon as nothing reads the body any more: it has left, its client is gone, or the server ends. Where it returns anything else, `done` is never called. With `NULL` for `done` the `uint32_t` at `context` becomes 1 instead. It serves a handler and any other thread, over every version, and is right for every length: a short body
is copied all the same, for that is cheaper, and is given back before the call returns.

On one core of a Xeon E5-2690 v2, in processor time beside the same answer copied: 64 KiB 0.61 over HTTP/1.1 and 0.49 over HTTP/2 where another thread answers, 0.86 and 0.78 where the handler does; 1 MiB 0.55 and 0.44, 0.74 and 0.71.

### Changed: the ASP.NET Core server sends larger answers from where the application wrote them (2026-12-30)

An application's answer is gathered until it is complete. It was then copied twice, by the thread that answered and by the connection's worker. From 1 KiB on it is sent from where it lies now. In the default model, on one core, that takes 0.38 of the processor time over HTTP/2 for 16 KiB, 0.70 for 64 KiB and 0.45 for 1 MiB; over HTTP/1.1 0.87 for 64 KiB
and 0.40 for 1 MiB. Over HTTP/2 answers of 2 and 4 KB take 0.59 and 0.52 of it with 2,048 of them under way at once ([when, and why](docs/benchmarks/aspnetcore.md#larger-answers)). Small answers cost what they did.

What a client that reads slowly keeps of the server's memory is the application's own piece now, up to twice as large as the answer, where it had been a copy of just its length.

### Changed: answers of 1 to 4 KiB that another thread gives over HTTP/2 need no memory of their own (2026-12-30)

They had found no room beside their request, so each took a block that one thread allocated and another one freed. Once there is such an answer, the streams that begin have a larger block, until 32 answers in a row did not need it. A program that gives no longer ones takes 0.89 of the processor time for 1.5 KiB, 0.83 for 2 and 0.80 for 3.

### Fixed: HTTP/2 clients that were left waiting, or were not told (2026-12-30)

- A client that asks for much in one piece and reads slowly could be left without the rest of its answers. Where the end of a timeout, or a stop's first word, happened to send the last of the output, nobody went on with the requests that had waited behind it, and the connection stood still until it was cut. It is so in 0.1.0-prerelease1.
- Over HTTPS a client that had ended its side of the connection got no GOAWAY behind its last answer, as it does in the clear.
- `httpasm_exchange_respond` from another thread took a 205 with a body and returned 0, and the client got a reset stream. It refuses it now (`-(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS)`), as a handler's always was.
- On io_uring (`HTTPASM_SERVER_URING`) an output of which just 4 GiB were left was taken for an empty one.

### Fixed: an ASP.NET Core application gets the requests that browsers send with characters no URI may hold (2026-12-30)

`fetch("/search?tags=a|b")` got 400, and the application never heard of it. Browsers leave `|`, `{`, `}`, `^`, `` ` ``, `\` and a bare `%` in a query as a script wrote them, and a bare `%` in a path, Firefox a `|` there too. Kestrel answers such requests, and this server does now, over HTTP/1.1 and HTTP/2: path, query and raw target read as on
Kestrel. Control characters, spaces, `#` and octets beyond ASCII get 400 as before.

### Added: `HTTPASM_H1_RAW_TARGETS`, for a server that is to take what browsers send (2026-12-30)

With `options.limits.flags = HTTPASM_H1_RAW_TARGETS` a server gives its handler a target with any visible ASCII character but `#`, and with a `%` that begins no escape, as it came, over every version; `httpasm_h1_parse_request` takes the same flag in its limits. Without it such a request gets 400, as before and as RFC 9112 3.2 advises. The request says that it
has such a target (`HTTPASM_REQUEST_RAW_TARGET`). An authority holds none of these characters in any case, nor does a URI of a scheme other than http and https.

Whoever passes a request on: the proxy module sends the target on as it came. A request that a program writes, sends or posts itself needs `HTTPASM_REQUEST_RAW_TARGET` in its own flags, or it is refused, as before (`-HTTPASM_ERROR_TARGET`).

**What a program has to change:**

| | Before | Now |
|---|---|---|
| `httpasm_h2_request`, `httpasm_h3_request` | `(fields, count, request)` | `(fields, count, request, flags)`: `HTTPASM_H1_RAW_TARGETS`, or 0 |
| `limits.flags` in a server's options | read by nobody | `HTTPASM_H1_RAW_TARGETS`, or 0; anything else is `-EINVAL` |

### Changed: an HTTP/3 server asks new clients to prove their address by itself, once a worker is half full (2026-12-30)

A client's first QUIC packet needs no secret, so whoever sent 1,024 of them from invented addresses, 1.2 MB, held every place of a worker until `max_idle_timeout`, and the server refused everybody else. With a `token_key` in its configuration it answers with a Retry now once the handshakes in progress hold half of the places that its established
connections leave of `quic_connections`: a real client repeats the token, a round trip later, and gets in; an invented one never hears of it.

**What a program has to know:** `quic_retry_above` 0 had meant never. It is this rule now, and never has a name:

| To have | Before | Now |
|---|---|---|
| a Retry past a number of handshakes | `quic_retry_above = 512` | the same |
| a Retry for every client | `HTTPASM_SERVER_QUIC_RETRY` | the same |
| no Retry | `quic_retry_above = 0` | `quic_retry_above = HTTPASM_QUIC_RETRY_NEVER`, or no `token_key` |

### Security: a token that proves nothing no longer goes past an HTTP/3 server's Retry (2026-12-30)

A server that asks new clients to prove their address - all of them with `HTTPASM_SERVER_QUIC_RETRY`, or past `quic_retry_above` handshakes - let in whoever had put anything into the token field of the first packet, the address unproven; one octet was enough. So a flood from invented addresses took every place of a worker all the same. (It was no way to
have the server flood somebody else: three times what came is all that an unproven address is sent.) It is so in 0.1.0-prerelease1. The token has to hold now, be it a Retry's or that of an earlier connection from the same address; whoever brings another one is asked for a Retry, as a client without any.

**For a program that runs QUIC connections in a loop of its own:** it had the same hole and no way to see it, for `httpasm_quic_accept` serves such a client and says nothing. With the configuration's new flag `HTTPASM_QUIC_CF_RETRY` it answers -3 to every client whose address nothing has proven, and `httpasm_quic_send_retry` makes the datagram to send back.

### Security: what an ASP.NET Core application keeps of a request never reaches another one (2026-12-30)

The server used a request's `HttpContext` again for the next one of the same thread, whosever that was, and with it its features, the answer's stream and writer and the headers of both sides. So a task that an application had not awaited, and that went on with them behind its answer, wrote into another client's answer and read its headers; on
Kestrel it reaches the same connection's next requests. 0.1.0-prerelease1 says so on its page. How often it happens depends on the processors: in a shop with one forgotten `await`, 350 of 400 answers to another client began with the task's line on one processor, and 13 of 400 on sixteen.

All of it is one request's alone now, and ends with it: whoever goes on with any of it behind the request gets an `ObjectDisposedException`, or finds nothing there, whatever request comes next. With the smallest answers that there are, a request costs 3% more processor time for it over HTTP/2 in the default model and 4% more pipelined, and no more that shows over HTTP/1.1 or in `Inlined`: the `HttpContext` is the server's own, 128 octets with its request,
its response and the answer's writer, where one of .NET's made anew would take 520, and up to 18% more time. An application that wants the values of a request behind its answer takes them along, as before.

**What an application may notice:** `HttpContext` is no `DefaultHttpContext` on this server, so a cast to that class fails. An application that registers an `IHttpContextFactory` of its own gets what that one makes, as before.

### Fixed: traces, logs and callbacks of ASP.NET Core requests whose handler only passes a task on (2026-12-29)

What goes on behind an application's task - the callbacks of its answer, hosting's telemetry, its line for the finished request - has to run in the request's own flow (its `ExecutionContext`): OpenTelemetry finds the request's activity by it, a log its scope, and `IHttpContextAccessor` the `HttpContext`. The server went on in whatever flow the
task had been completed. That is the request's own where an `async` method of the application's completes it, and nobody's where the application passes somebody else's task on: `() => Task.Delay(2)`, `Task.Run`, a driver's. With the log levels that the project templates set, none of 2,000 such requests had a status or a route in its trace, and a callback that
asked `IHttpContextAccessor` as the answer started got null each time; with an `async` handler that is over at once it was 2 of 2,000. (Where ASP.NET Core logs at `Information`, it awaits each handler by itself, and nothing was lost.) And a task that outlived such a request still found the `HttpContext` there, which is another client's by then.

The request's flow is kept while a task is awaited now, as on Kestrel, and what a callback changes in it stays with the callbacks. It was so since the server exists (2026-12-05).

### Fixed: a stop of the ASP.NET Core server waits for what applications do behind their answers (2026-12-29)

`StopAsync` was over as soon as the last answer had left. An `OnCompleted` callback that still wrote an audit entry, and hosting's own end of the request, went on while hosting took the application's services down, and ended where the process did. A stop is over when every request is now, as on Kestrel, or when hosting's `ShutdownTimeout` is.
So a request that never ends holds a stop for as long as that timeout says, 30 seconds unless it is set, where it had been 5.

### Changed: a worker reads from several connections, serves them, and then sends (2026-12-29)

Under epoll a worker read one connection, called its handler and sent its answer before it turned to the next one, and the kernel's memory and the program's put each other out of the caches with every request. It takes several connections that are ready at a time
now: their requests are read, then served, then answered. On one core an ASP.NET Core application in the `Inlined` model takes 1.28 times fewer cycles over HTTP/1.1, 1.45 times for a JSON answer, 1.27 pipelined and 1.11 over HTTP/2, and comes close to the default model with that. A short handler
in C takes 5% fewer over HTTP/1.1. See [What a turn's order is worth](https://asmfoundation.github.io/HttpAsm/benchmarks/http.html#what-a-turns-order-is-worth).

**What a program may notice:** an answer that was given may wait for the handlers of requests that came at the same time over other connections. How many these are follows from how long requests took lately, so that on the whole nobody waits longer than before: where
handlers take their time, from some 50 µs on, each connection's answers leave before the next one's handler runs. A handler that blocks its worker holds up these answers as well now; it always held up every other connection.

### Added: a program that keeps a virtual machine's processors awake while something is measured (2026-12-29)

`benchmarks/awake.c`: with both ends of a benchmark on one virtual machine, whoever is measured pays for waking the other one, under WSL2 more than a small request takes by itself. Its head says how much that was, and where the program does harm.

### Added: two measurements (2026-12-29)

`benchmarks/server/server.sh latency`: how long requests take that come at a rate of their own, to handlers that are quick, slow or both, at several builds of the library in turn. And `benchmarks/aspnetcore/starts.py`: what a request costs one build of the ASP.NET Core server beside
another, over many starts of both, for one start of a .NET server lies up to a tenth off either way.

### Fixed: an ASP.NET Core application reads headers and paths as it does on Kestrel (2026-12-28)

- **A header's value is UTF-8.** Each of its octets was a letter of its own before, so that a name with an accent, as a proxy sends it that has logged somebody in, arrived as `ZoÃ«` for `Zoë`. A request with a value that is no UTF-8 gets 400, as on Kestrel, and never reaches the application.
- **One bad escape no longer spoils a path.** Escapes that are no UTF-8 stay as the client wrote them (`/caf%E9`), and the rest of the path reads as it should. Before, all of a path with such a one was read as Latin-1.
- **`%00` in a path gets 400.** The application got a zero there, and what stands behind a zero a file system does not see.

### Fixed: `httpasm_zstd_decompress` asked for more room in vain (2026-12-28)

A block that gives more than any block may (`Block_Maximum_Size`) was answered with -2, "no room", where the room ended first. No room helps there: it is -1 now, as with room enough. -2 says that more room might help.

### Changed: a release has notes of its own, and the packages lead to them (2026-12-28)

A version's page at GitHub is written for it: `docs/releases/RELEASE_<version>.md`, with the commands that install its packages behind it. 0.1.0-prerelease1's was cut out of this file at first, and has notes of its own since that evening. The release notes that nuget.org shows of a package lead to that page, and no longer to this file: nuget.org keeps a package as it is, and the
page can still be mended.

## [0.1.0-prerelease1] - 2026-12-28

HttpAsm's first packages, on nuget.org:

| Package | What it is |
|---|---|
| [HttpAsm.Net.Http](https://www.nuget.org/packages/HttpAsm.Net.Http/0.1.0-prerelease1) | `HttpAsmHandler`: an `HttpClient` over HTTP/1.1, HTTP/2 and HTTP/3, in place of .NET's own handler |
| [HttpAsm.Extensions.Http](https://www.nuget.org/packages/HttpAsm.Extensions.Http/0.1.0-prerelease1) | the same under `IHttpClientFactory` |
| [HttpAsm.AspNetCore.Kestrel](https://www.nuget.org/packages/HttpAsm.AspNetCore.Kestrel/0.1.0-prerelease1) | an ASP.NET Core server in Kestrel's place. Its first phase: HTTP/1.1 and HTTP/2 in the clear on one IPv4 endpoint, bodies whole, no HTTPS yet |
| [HttpAsm](https://www.nuget.org/packages/HttpAsm/0.1.0-prerelease1) | what the three stand on, and what a program in C or in assembly takes: `libhttpasm.so`, the C header and the NASM include. Servers and clients for the three versions, with QUIC, TLS 1.3 and 1.2, certificates, cryptography and content codings of its own |

They run on Linux x64, with glibc or with musl (Alpine), the .NET ones on .NET 10 or later. This is a prerelease: any later version may change the C ABI and the .NET API, so each package asks for the others at exactly its own version.

[Getting started](https://asmfoundation.github.io/HttpAsm/guide/getting-started.html), and [what the handler does not have yet](https://asmfoundation.github.io/HttpAsm/guide/httpclient-moving.html#what-is-not-there-yet) beside .NET's.

### Added: packages (2026-12-28)

- **The library in a package has no symbols:** 3.3 MB where a build's has 27.7, and one commit gives one file wherever it is built. A Release build of the same version is its symbols: the code and the data are the same octets at the same addresses.
- **`THIRD-PARTY-NOTICES.txt` names all that the binaries hold of others:** beside .NET's files BearSSL's forms of AES and GHASH, the tables of RFCs, and what comes of the Unicode Character Database, each with its license.
- **The three .NET assemblies are fit for applications that are trimmed or compiled ahead of time:** .NET's analyzers judge every build of them for both.

### Fixed: a trimmed application could not make a handler (2026-12-28)

`new HttpAsmHandler()` threw a `TypeLoadException` in an application published with `PublishTrimmed`. .NET 10's trimmer keeps `X509Certificate2Collection` of a program that never makes one, but not the method by which LINQ enumerates it, and the handler asked for that one whether it was given roots of its own or not. It reads
the collection by index now. Compiled ahead of time it had worked.

### Fixed: on Alpine a worker had 128 KiB of stack (2026-12-28)

How large a thread's stack is by itself the C library decides, and musl gives it 128 KiB where glibc has 8 MiB. The library needs no more than 62 KiB, but its workers call the program: in the `Inlined` model an ASP.NET Core application runs there until its first `await`, and one that went deep ended the process. A worker has 1.5 MiB
at least now, and more where the default is more.

### Fixed: on Windows and macOS an ASP.NET Core application heard of a missing library (2026-12-28)

`HttpAsm.AspNetCore.Kestrel` runs on Linux x64, and its page promises a `PlatformNotSupportedException` anywhere else. The start threw a `DllNotFoundException`: in one method with the check stood a native call that .NET binds as it compiles that method. It names the platform now, and what to do there. An application builds on both systems, and is published for Linux from them.

### Changed: built with AsmFoundation.Sdk 0.5.0 (2026-12-28)

It was 0.3.0, whose packages the AsmSdk projects of today refuse (`ASM0109`). No octet of the library's code or data changed with it. A program that references the project finds the library beside itself now, without `LD_LIBRARY_PATH`.

### Security: an ASP.NET Core application believed whoever called itself another (2026-12-28)

`HttpAsm.AspNetCore.Kestrel` did not tell its application who a client is: `HttpContext.Connection.RemoteIpAddress` was null. ASP.NET Core takes a client without an address for one of a server without a network, a test's, and does not ask then whether it is a proxy that the application knows. So `UseForwardedHeaders` believed the
`X-Forwarded-For`, `X-Forwarded-Proto` and `X-Forwarded-Host` of every client that could reach the server itself: each could pass for any address, for HTTPS and for any host. Where only the application's own proxy reaches the server, nobody else could. A check that takes a client without an address for a local one said yes to all, and a
limit by address was one for all. It was so since the server exists (2026-12-05).

An application is told both ends of the connection now, addresses and ports, and an id: before its answer, behind it, and with what it put in their place for as long as its request lasts, as on Kestrel. [ASP.NET Core](docs/guide/aspnetcore.md) has the two things that differ.

### Security: what an ASP.NET Core application wrote could show the process's memory, or end it (2026-12-28)

An application on `HttpAsm.AspNetCore.Kestrel` that counted more octets than its `BodyWriter` had given it (`Advance`) sent what lay behind that memory, a mebibyte of the process's own in the test. An `OnStarting` callback that wrote to the answer ran itself again until the stack ended, and the process with it. What a
task that nobody awaited wrote behind its answer stood at the front of the next request's, which may be any client's. And where such a task was in the middle of a large write as its answer left, the process ended: the next answer had that write's length, and no content to send. It was so since the server exists (2026-12-05).

`Advance` refuses what was not given, as on Kestrel. A callback runs once, and what it writes comes before what the application writes. An answer waits for a write that is under way, and has it. Behind its answer an application's stream and writer refuse everything until the server uses them for a later request, and memory that it asked for and never counted is not used for another answer. A task that goes on with the `HttpContext` of a request that is over can still write into that later one, which here may be any client's; on Kestrel it is one of the same connection.

### Fixed: an ASP.NET Core application's answer is a whole one or an error (2026-12-28)

Its client could not tell when it was neither. Where an application failed after its first write, where its task was cancelled, or where it wrote less than it had announced, what there was left as a whole answer, with a length that fitted; for a cancelled one that was a 200 with nothing. The client gets a 500 in its place now. Nothing of
the answer has left before the application is done, so that is possible also where it had begun to write; Kestrel, which sends as the application writes, cuts the connection there.

And these are as on Kestrel now:

- **An answer to HEAD** says how long GET's would be, if the application announces or writes it, and nothing of it otherwise. It had said 0, for static files as well.
- **What comes too late or is too much is refused at the call:** more than was announced, content where the status has none, anything behind `CompleteAsync`.
- **A `BadHttpRequestException`** answers with the status that it has, 413 say, and not with 500.
- **A header that nobody could send** is refused where the application sets it: with the end of a line in it, or a letter beyond ASCII, which had been sent as a question mark. Spaces around a value are left out. They had made a 500 of the answer, as a `Proxy-Connection` had, and an `Upgrade` over HTTP/2.
- **The application's own `Date`** is sent.
- **A callback that another one registers** runs too, `OnStarting`'s and `OnCompleted`'s.
- **A status below 200** is a 500, as one beyond 599 was: behind it a client had waited for the answer itself.
- **A log that fails,** on a full disk say, costs nobody an answer. It had ended the process at the first application that failed behind an `await`.

[ASP.NET Core](docs/guide/aspnetcore.md) lists what an application still finds different.

### Fixed: how long the answer to a HEAD says that GET's is (2026-12-28)

- **A reverse proxy** passed on a length of 0 where its upstream's answer had none, as one has whose GET would come in chunks. Nothing is said of it now.
- **`HTTPASM_LENGTH_UNKNOWN`** is new for this: `httpasm_exchange_respond` takes it as the length of the answer to a HEAD, and to no other method, and writes no Content-Length then.
- **Over HTTP/3 a HEAD could end the server's process.** An answer without a content - a HEAD's, a 204, a 304 - may come with a length and no octets (`httpasm.h`), and where another thread gave it, those octets were copied all the same. It was so since the server has HTTP/3 (2026-12-08); the reverse proxy does not speak HTTP/3 yet.

### Security: what an ASP.NET Core application read behind its answer could be another request's (2026-12-28)

In `HttpAsm.AspNetCore.Kestrel` a request's content and its headers lie in memory of the worker's, which is another request's once the answer has left. An application that read on behind its answer read what lay there then: after `EnableBuffering`, which took a stream that could seek for one that needs no copy; from a
task that nobody awaited; and in headers that nothing had asked for before. It was so since the server exists (2026-12-05). The content is read once and forwards now, as Kestrel's is, so that `EnableBuffering` keeps its copy; behind the answer a read throws an `ObjectDisposedException`, and an answer waits for a copy that is
under way. The headers are a copy of the application's own.

### Fixed: three more ways in which the ASP.NET Core server differed from Kestrel (2026-12-28)

- A header line that a client had sent empty was not there.
- The `OnStarting` callbacks of an application that failed ran for its bare 500, and put their headers into it; and the status could still be set once the answer had started.
- A target that is a whole URI names the host, whatever the `Host` line says (RFC 9112 3.2.2). The application was shown the line, where the library goes by the target: two servers in a row that disagree on the host are how a request gets past the rules of the first.

### Changed: requests that another thread answers cost less, and pipelined ones reach it together (2026-12-28)

- **Requests that a client pipelines** go to the other thread together where they may be worked on side by side: those with a safe method and no content (RFC 9112 9.3.2). Their answers leave in the requests' order, whatever order they are given in. Each had waited for the answer to the one before it, so pipelined HTTP/1.1 was the one
  scenario in which `HttpAsm.AspNetCore.Kestrel`'s default model cost more than Kestrel; it is none now. For a program with a ring of its own: a batch may hold several requests of one HTTP/1.1 connection.
- **A client that waits for its answer** costs a worker two system calls and not four, and a short answer lies in the memory that its request has left, which takes neither an allocation nor a lock.
- **Between the library and an ASP.NET Core application** what a request needs is made once it is asked for, and kept for the next one that needs the same: its headers' strings, its target's, the records of its answer's fields.

  So on one core ASP.NET Core costs less than on Kestrel in every model, pipelined requests included. (On four it does too, but for pipelined requests with `OffloadToThreadPool`: 0.97.) On a Xeon E5-2690 v2, the CPU time for a request of a minimal API, and how many times as much it was a day before:

  | | `SinglethreadDecoupled` | with `OffloadToThreadPool` | `Inlined` | Kestrel |
  |---|---:|---:|---:|---:|
  | HTTP/1.1 | 14.6 µs (1.25) | 16.4 µs (1.13) | 24.3 µs (1.20) | 30.6 µs |
  | HTTP/1.1, a JSON answer | 14.6 µs (1.27) | 17.7 µs (1.16) | 26.8 µs (1.04) | 29.5 µs |
  | HTTP/2, 32 requests in flight a connection | 2.44 µs (1.89) | 3.48 µs (1.26) | 2.92 µs (1.60) | 6.41 µs |
  | HTTP/1.1, 16 pipelined | 2.29 µs (7.03) | 3.36 µs (5.43) | 2.90 µs (1.58) | 4.56 µs |

  One core answers 415,976 requests a second over HTTP/2 in the default model (Kestrel: 159,159), four 1,432,320 (551,578). A C program that answers from another thread serves 10.30 times as many pipelined requests as it did.

### Security: a server could send the rest of an HTTPS answer unencrypted as it closed the connection (2026-12-27)

A server that ends an HTTP/2 connection says GOAWAY first, and sends with it what waits in the connection's output. Over TLS that output is plaintext which waits to be encrypted, and it left as it was. A client that was still reading an answer when a stop's grace of five seconds ended, or its
window, got what was left of the answer in the clear, as much as the socket had room for: in a test 913,250 octets of a download of 64 MiB on epoll, 337,112 on io_uring. An idle client got a GOAWAY of 17 octets that way, at which its TLS failed. It was so since the server has HTTPS (2026-12-01),
on both backends; HTTP/1.1 and HTTP/3 never sent plaintext. Whoever runs a build from before this should stop its servers only once their HTTPS/2 clients are done, or update.

What is left goes out as records now, as far as one send takes it, with a `close_notify` behind it. Where an answer is cut there is none, so that its client can tell. HTTP/1.1's connections get it as well when the server ends them, an idle one or at a stop: they had ended with a bare FIN, against RFC 9846 6.1.

### Security: noise could take every client's place at an HTTP/3 server (2026-12-28)

A datagram of 1,200 octets that began like a client's first packet and held noise behind that started a connection. It took one of its worker's `quic_connections` places (1,024 unless said) and 290 KiB until the configuration's `max_idle_timeout`, for good where it names none. So 1.2 MB for each worker, from addresses that need not exist,
kept every other client away for half a minute: each was told CONNECTION_REFUSED. It was so since the server has QUIC (2026-12-08). The packet has to open now, as RFC 9000 5.2.2 asks, or nothing is kept of it: `httpasm_quic_accept` answers -1.

It keeps noise away, and not whoever means harm: a first packet that opens needs no secret, for its keys come from its own header. Against those there is `quic_retry_above`, past which a new client proves its address first. And `httpasm_quic_set_token` refuses a connection that has ended; behind
`httpasm_quic_wipe` it had written to address 0.

### Changed: an idle connection costs a server next to nothing (2026-12-27)

A connection had buffers of its own from its accept to its close, HTTP/2's streams and HPACK tables, and over TLS its handshake's memory; what had grown for one large message stayed. A worker owns all of that now and lends it for as long as something is in it. With 5,000 idle connections on one worker, in the
server's resident memory for each:

| | before | now |
|---|---:|---:|
| HTTP/1.1 | 12.7 KiB | 0.5 KiB |
| HTTP/2 | 25.8 KiB | 1.6 KiB |
| HTTP/1.1 and TLS 1.3 | 35.2 KiB | 4.8 KiB |
| HTTP/2 and TLS 1.3 | 48.5 KiB | 5.8 KiB |
| HTTP/3 (of 1,000) | 197.0 KiB | 48.9 KiB |

- **A connection that once carried a large message** is as small as any other afterwards: one of 1 MiB had left it with 1 MiB until it closed. What no connection needed for a second goes back to the allocator and its pages to the kernel, so a server is as large as what it does, not as its busiest moment was.
- **It costs no speed.** A small answer takes the CPU cycles that it took, 0.96 to 1.01 times over HTTP/1.1 and HTTP/2, in the clear and over TLS.
- **What a client can notice:** a HEADERS frame on a stream that had ended before its connection was quiet for a second or more is answered with a connection error `PROTOCOL_ERROR` and no longer `STREAM_CLOSED`.
- **Over HTTP/3** a connection does what the kernel does for the others, and has memory of its own for that: 190 KiB at the most with `httpasm-serve`'s limits, 290 before, of which an idle one has written a quarter. The handshake's third of it is lent for a round trip or two. A visit - a client that
  connects, asks once and leaves - costs 8.5% fewer cycles by it.
- **`httpasm_quic_wipe` zeroes what may hold a secret or somebody's octets,** and no longer the whole of `config.memory`. Numbers and pointers stay behind.
- **What does not change:** a TLS connection whose client gave a certificate, or which speaks TLS 1.2, keeps its configuration's memory. The clients' connections keep theirs.

### Changed: ASP.NET Core over HTTP/2 costs 2.4 times less in the default model, and less than on Kestrel (2026-12-27)

An answer from another thread than the worker's cost two system calls: one to wake the worker, also where it had been woken before and only waited for its processor, and one to send this answer alone, though over HTTP/2 dozens of a connection's streams are answered at once. The first two wake it
for all that come until it runs now, and what it finds then leaves in one send a connection, 64 KiB of them at a time. It is so for whoever defers an exchange, and for the rings, on which `HttpAsm.AspNetCore.Kestrel` runs by default (`SinglethreadDecoupled`): there a small answer over HTTP/2 had
taken twice the CPU that Kestrel takes. On one core of a Xeon E5-2690 v2, the CPU time for a request of a minimal API:

| over HTTP/2, 32 requests in flight a connection | before | now | Kestrel |
|---|---:|---:|---:|
| `SinglethreadDecoupled` | 11.3 µs | 4.7 µs | 6.4 µs |
| with `OffloadToThreadPool` | 12.0 µs | 4.1 µs | 6.4 µs |
| `Inlined` | 4.4 µs | 4.4 µs | 6.4 µs |

One core answers 215,000 such requests a second instead of 89,000 (Kestrel: 159,000). A C program that answers from another thread gets 5.6 times as many. HTTP/1.1, which has one answer at a time under way on a connection, is as it was: 1.5 times less CPU than on Kestrel.

### Fixed: under a low limit on connections every request waited behind one long answer, once the server had retired its connection (2026-12-27)

A server sends an HTTP/2 or HTTP/3 connection away (`GOAWAY`) before it restarts, or after so many requests (nginx: a thousand). What is under way there goes on, and the next request takes another connection. The C client and `HttpAsmHandler` counted the old one for as long as it was open. So
where that reached `MaxConnectionsPerOrigin` (`max_connections`), as it does at once with a limit of 1, every request waited for the last answer on the old connection, and for ever where that was an event stream's. What counts now are the connections that take requests, so another opens at once,
as with .NET's handler, whose limit counts HTTP/1.1's connections alone, and as with ours where a connection's lifetime had ended. A server may see one connection more than the limit for as long as such an answer lasts; of those that take requests there are never more. Over HTTP/1.1, whose
connections take the next request behind their answer, nothing changes.

### Fixed: inside a gVisor sandbox an HTTP/3 server answered nobody (2026-12-27)

The server sends several datagrams in one call where the kernel can cut them (`UDP_SEGMENT`). gVisor, the sandbox in which some platforms run containers, refuses such a call with `EINVAL`. The server knew `EIO` alone for a refusal of that kind and dropped those datagrams each time, so its
handshakes had no end. They go one at a time there now, as the clients' did already. One thing has to be known there: a server on `0.0.0.0` answers QUIC from the address that gVisor picks for the route, not from the one its client used, so name the address where a container has several.

The C client's workers, `HttpAsmHandler`'s with them, took every `EINVAL` for such a kernel. Linux may say it of one train alone, whose datagrams no longer fit the link or whose address has gone: from such a change of network on a worker sent its datagrams one a call for as long as the program
ran. The kernel is asked now whether it knows the option.

### Fixed: inside a gVisor sandbox a content could lose its end over HTTP/2 when its answer came first (2026-12-27)

A server may answer a request before it has read the content, and read on. When such a connection ends, because its time is over, its server retires it or the client is disposed, the C client and `HttpAsmHandler` ask the kernel how much is still on its way, and wait for the server's close where
anything is. gVisor does not answer that question. Its silence counted as nothing and the connection closed at once: of a content of 1,000,000 octets 160,000 to 320,000 arrived in the test that stands in for such a kernel. The connection waits for its server's close there now, unless it sent no
more than 12,000 octets altogether, for so much leaves at once.

### Fixed: a slow but steady peer was cut, because our own kernel's count was taken for its pace (2026-12-27)

A server judged a client, and a client its server, by the octets that its own kernel had taken. A kernel takes up to 4 MiB at once and has room again only when a third of its buffer is free: at a few hundred thousand octets a second whole windows pass in which nothing moves by that count, though the other side reads all the time.

- **The server, over HTTP/1.1:** a client that read 500,000 octets a second was cut with `idle_timeout_ms` at one second, 2,083 times the pace that `min_data_rate` asks of it. HTTPS had the same fault. And a connection whose last answer the server's kernel had whole passed for idle, over HTTP/2 too: it was closed with the answer on its way, and whatever the client said next cost it the rest.
- **The C client and the proxy module:** a request whose content the server read at 50,000 to 500,000 octets a second failed with `-ETIMEDOUT` where `response_timeout_ms` was one second, over HTTP/2 with every other request of its connection. Over HTTP/1.1 so did one whose server had begun its answer and still read the request. A content behind an early answer was given up once the keep-alive's time, five seconds at the least, went by without such a gulp. (`HttpAsmHandler` sets no `response_timeout_ms`.)

Both ask their kernel, as a window ends, what the other side's has acknowledged (`TCP_INFO`); no request pays for it.

### Fixed: over HTTP/3 a busy machine could cost a server the content behind an early answer (2026-12-27)

The client stops waiting for such a content once the server's port has refused two probes (ICMP), and told two probes from one burst by the 20 ms between the readings of their refusals. A worker that the machine holds up for so long reads those of one burst that far apart. What counts is when the refused datagram left now.

### Fixed: a client that a full QUIC server had refused could take a connection's place all the same (2026-12-27)

A worker that holds `quic_connections` refuses the next client with CONNECTION_REFUSED. A client's hello takes two datagrams with a post-quantum key share, and where a connection ended between the two, the second began one: for a client that was gone, until the configuration's idle timeout
(`max_idle_timeout`), and for good where it names none. What else comes of a refused hello is refused with it now, for half a second.

### Fixed: a process at its limit of open files was told that the server refused it (2026-12-27)

A request for which there was no descriptor for a connection (`EMFILE`, `ENFILE`), no buffer (`ENOBUFS`) or no memory (`ENOMEM`) waited for five seconds and failed then with `ECONNREFUSED`: "connection refused", over `HttpAsmHandler`. Nobody had been asked. It fails at once now, as over .NET's handler, and says
what was missing: "this process has as many files and sockets open as it may (EMFILE; ulimit -n)", a `ConnectionError` with `SocketError.TooManyOpenSockets` inside. (The `Blocking` engine had told the number alone.) In the C ABI it is the errno with `HTTPASM_ERROR_CONNECT`. An upstream without
`HTTPASM_UPSTREAM_FAIL_FAST`, such as a reverse proxy's, still tries for `try_duration_ms`, for a descriptor may be there again soon; then the request hears the same, and the proxy answers 503 where it had answered 502.

### Fixed: a reverse proxy without memory left its client waiting (2026-12-26)

`httpasm_proxy_handler` answers its client once the upstream has answered or failed. Where there was no memory for that answer, and none for the 502 in its place, nobody answered: the client waited for as long as it cared to. The proxy says 503 there now, for which each worker keeps room, and where the connection's output cannot take even that, the
stream is reset or the connection closes. It is so for every program that sends exchanges on: in a `done()`, an answer without fields that sends no content never gets `-ENOMEM` from `httpasm_exchange_respond`.

### Fixed: a handler that nobody disposed held what its program gave it until its engine had ended (2026-12-26)

An `HttpAsmHandler` that a program lets go of without disposing it ends by itself, once the garbage collector has found it. That end can take five seconds, the time that a server has to take a content whose answer came first, and for as long the handler was kept, with the proxy, the credentials and whatever else the program had
given it. It is let go of at once now; the content gets there as before.

### Changed: a request that its server refuses a second time goes again after a pause (2026-12-26)

Over HTTP/2 and HTTP/3 a server may say that it did not process a request (REFUSED_STREAM, H3_REQUEST_REJECTED), and the asynchronous client, `HttpAsmHandler` with it, sends it again, three times at the most. All three went at once. A server that had
retired the connection was asked for the fourth time before its GOAWAY, whose datagram was lost, could come again, and the request failed. Now the first repeat goes at once as it did, the second 40 ms behind the server's word and the third 160 ms. A
connection that goes meanwhile, by its GOAWAY or its end, ends the pause, for the request goes over another then.

### Fixed: a cancel did not find every request that waited for a connection (2026-12-26)

A posted request waits where its upstream has `max_connections` open. `httpasm_upstream_cancel` found it there if its worker had one upstream with such a wait; of several it missed whoever waited in one that was made after the first it looked at, and the request
went on to its answer or to the end of its time. In `HttpAsmHandler` that took a program's limit reached at two servers at once. It was so since 2026-12-25.

### Fixed: a keep-alive PING behind an upload over a slow line (2026-12-26)

With `ping_delay_ms` set (`KeepAlivePingDelay`), an HTTP/2 connection that hears nothing for so long sends a PING, whose answer has `ping_timeout_ms` (`KeepAlivePingTimeout`): 20 seconds, if nobody says otherwise. The PING goes behind what waits to be
sent, up to 1 MiB of an upload and whatever the socket holds. To a server that lets its client send without a word of its own, a line of 50 KB a second needs longer than that, so the upload failed at the same place each time, though the server read it. The time
begins anew now for as long as the server takes something. One that is gone is found as soon as before.

### Added: redirects, cookies, credentials, proxies and content codings in the `HttpClient` handler (2026-12-25)

`HttpAsmHandler` does above the connection what an application expects of .NET's handler. Each part began as .NET's own code (dotnet/runtime v10.0.16, MIT: `THIRD-PARTY-NOTICES.txt`); what computes in it is the
library's now, and tests run .NET's handler beside this one. Where the two differ, [Coming from SocketsHttpHandler](docs/guide/httpclient-moving.md) says how, and why, and what is not there yet.

- **Compressed answers are read as text:** gzip, deflate, Brotli and Zstandard, asked for and undone where nobody says otherwise (.NET's handler does so once it is told). A request that names its own
  `Accept-Encoding` gets its answer as it came. `HttpAsmClientOptions.Decompression` sets the codings, and .NET's rule with them.
- **Redirects are followed,** 50 at the most (`MaxRedirects`; 0: none). A `Host`, `Cookie`, `Referer` or `Origin` that the program wrote stays at its origin, and a Location with a user before its host is the program's
  to judge.
- **Cookies are kept and sent,** in a store of its own: `HttpAsmCookies`, a collection of `HttpAsmCookie` records that a program reads by URI (`cookies[uri, "sid"]`), changes from any thread, and saves with
  `JsonSerializer`. `Cookies = null` keeps none.
- **A server that asks who is there is answered** (`Credentials`, `PreAuthenticate`): Basic, Digest with MD5, SHA-256 and SHA-512/256, NTLM and Negotiate. With `PreAuthenticate` a Digest session goes on, where .NET's
  handler is refused before every request. NTLM and Negotiate take HTTP/1.1: a request of a higher version is answered by Digest or Basic beside them, or asked again over HTTP/1.1 where its version policy allows that. Kerberos needs the machine's
  GSS-API library, NTLM `gss-ntlmssp` or .NET's switch `System.Net.Security.UseManagedNtlm`. No credentials show in the program's request, and the handler keeps no copy of a password while an answer is waited for. (A Digest session kept with
  `PreAuthenticate` is as good as the password at its server; it is wiped when another takes its place, or with the handler.)
- **Proxies are gone through:** the one that the machine's settings name (`http_proxy` and its like), or `Proxy`, in HTTP, HTTPS, SOCKS 4, 4a or 5 (`socks5h://` is `socks5://`, by curl's name for it: the proxy looks the server's name up). An HTTP
  proxy reads `http` requests and passes them on; every other one goes through a tunnel, over HTTP/2 too. A proxy that asks who is there is answered (`IWebProxy.Credentials`, `DefaultProxyCredentials`). HTTP/3 goes through none, and neither does
  `HttpAsmClientEngine.Blocking`, which refuses a request that has one before it.
- `SocketsHttpHandlerOptions` has the same settings under .NET's names and with .NET's defaults, for an application that moves over: `new HttpAsmHandler(new SocketsHttpHandlerOptions { AllowAutoRedirect = false })`.
- **An application that moves up** sees four defaults change with this: redirects are followed, cookies are kept, compressed answers come decoded, and the machine's proxy is gone through. `MaxRedirects = 0`,
  `Cookies = null`, `Decompression = DecompressionMethods.None` and `Proxy = null` are what was.

### Added: what computes them, in the library's C ABI (2026-12-25)

- **Content codings, decoded in pieces** of any size on either side: `httpasm_decoder_init`, `_decode`, `_room`, `_wanted`, `_move` over gzip, zlib and raw DEFLATE, Brotli and Zstandard; `httpasm_coding` reads a
  coding's name, `httpasm_crc32` is gzip's checksum.
- **References and redirects:** `httpasm_uri_resolve` (RFC 3986 5.2), `httpasm_redirect_next` and `httpasm_redirect_keeps` (RFC 9110 15.4: what the next request is, and which fields go along).
- **Cookies** (RFC 6265): the store, `httpasm_cookies_*`, which any number of threads read without a lock; a Set-Cookie value read by itself, `httpasm_cookie_read`, and the rules it stands on. No list of public
  suffixes comes along: a program that lets strangers' servers set cookies names its own in `httpasm_cookies_options.public_suffix`, or a server at `shop.co.uk` can set one for all of `co.uk`.
- **HTTP authentication:** challenges read and the strongest chosen (`httpasm_challenge_next`, `httpasm_auth_choose`), Basic (RFC 7617) and Digest (RFC 7616) with sessions that many threads count on in, and MD5.
- **A connection that a request can keep,** for the schemes that authenticate one: `HTTPASM_REQUEST_PIN`, `httpasm_upstream_unpin` and `_unpin_close`; `httpasm_upstream_end_point` and `httpasm_tls_server_end_point`
  bind a token to its TLS connection (RFC 5929).
- **Upstreams behind a proxy:** an HTTP one, in the clear or over TLS, by CONNECT or in absolute-form (`HTTPASM_REQUEST_ABSOLUTE`), and SOCKS 4, 4a and 5, whose messages `httpasm_socks_write` and `_read` make and read without I/O. `on_tunnel` is
  asked before each CONNECT and told once how the way ended; `httpasm_upstream_tunnel_authorize` answers a proxy that asks who is there. `HTTPASM_ERROR_PROXY` in a code says that the way failed, and that the request may go another one, whatever its
  method. HTTP/3 goes through no proxy.
- **Names where reserved members were,** at their old places: `httpasm_response_head.idle_seconds`, how long a server's `Keep-Alive` says that it waits; `httpasm_h1_chunked.flags` (`HTTPASM_CHUNKED_PADDED`) and `httpasm_h1_limits.flags`
  (`HTTPASM_H1_JOIN_FOLDS`), with which a program that decodes an answer's chunks or parses its trailers by itself reads what servers send; without them it stays as strict as for a request.

### Added: an answer's trailer fields, and gRPC over `HttpAsmHandler` (2026-12-25)

- **`HttpResponseMessage.TrailingHeaders` holds the fields behind an answer's body** once a program has read the body to its end, over HTTP/1.1, HTTP/2 and HTTP/3. They had been left out. In the C ABI
  `httpasm_upstream_trailers` tells them of a streamed body, inside `on_body`'s call with status 1; an answer that comes whole has them in its response, as before.
- **gRPC's client for .NET** (`Grpc.Net.Client`) works over the handler, with calls that stream both ways: it says in the trailers, and nowhere else, whether a call succeeded.
- **`TE: trailers` goes out** in a request, over HTTP/1.1 with the `TE` option in `Connection` that belongs to it (`httpasm_h1_write_request`, and every client over it). It had been refused. Any other `TE` asks for a transfer
  coding that nothing here undoes: the writer refuses it, and the handler leaves it out.

### Changed: an answer whose trailers came with it is told whole (2026-12-25)

Over HTTP/2 and HTTP/3 an answer whose head, content and trailer fields come in one read reaches a streamed post's `head()` whole - no stream, no `on_body`, its trailers in the response -, as an answer without trailers does, and as HTTP/1.1's do. It had been
streamed. A server answers every unary gRPC call that way: over `HttpAsmHandler` one takes one hand-off between the worker and the program now where it took three, and 315,667 instructions of the
client's machine where it took 369,132 (.NET's handler: 340,919); with 32 calls at once 62,971 where it took 78,133 (74,430). An answer whose content came in more than one DATA frame, or whose trailers come later,
streams as before.

### Changed: a request over HTTP/2 or HTTP/3 tells which error code ended it, and whose it was (2026-12-25)

A break of the C ABI, without an alias. A request that failed there was "the connection ended", whatever the server had said. gRPC's clients make a call's status of the code - `CANCEL`, `REFUSED_STREAM`, `ENHANCE_YOUR_CALM` -, and any program can see
by it whether asking again makes sense.

| What ended the request | Before | Now |
|---|---|---|
| The server reset its stream (`RST_STREAM`, `RESET_STREAM`) | `-ECONNRESET` | `-(HTTPASM_ERROR_STREAM_RESET + the code)` |
| It ended the connection: a `GOAWAY` that the close followed, HTTP/3's `CONNECTION_CLOSE` | `-ECONNRESET`, `-EPIPE` | `-(HTTPASM_ERROR_CONNECTION_ENDED + the code)` |
| It broke a rule of the protocol's | `-EPROTO` | `-(HTTPASM_ERROR_PROTOCOL + the code that it was told)` |

- **What says what may be done keeps its number:** `-EAGAIN` (the server did not process the request, however often it was asked) and `-HTTPASM_ERROR_HTTP11_REQUIRED`. So do `-ECONNRESET` and `-EPIPE` for an end without a word, and `-ENOMEM`.
- **An upload whose pieces went back to its caller hears `-EAGAIN` too,** at the first such word, for only the caller can send it again; so does one that a `GOAWAY` leaves out. It had been the end of its connection (`-ECONNRESET`), which leaves open whether the
  server took the request.
- **In `HttpAsmHandler`** the `HttpRequestException` (`HttpProtocolError`) has .NET's `HttpProtocolException` inside, the code in its `ErrorCode`, and a content's read throws that one itself. A server that speaks no version which the request may go by
  is a `VersionNegotiationError`.
- **A request whose answer had begun goes again in no case.** One whose answer the library held whole did, when the server said behind it that it had processed nothing.
- **A read whose response is disposed on another thread** ends with an `IOException`, as with .NET's handler: a loop that reads has a catch for that. It was an `ObjectDisposedException`.

### Changed: a root beside the system's bundle is trusted (2026-12-25)

`httpasm_trust_store_load_system`, and with it `HttpAsmHandler`, trusts what the system's other programs trust: the distribution's bundle, and every root that lies in `/etc/ssl/certs` (or
`/etc/pki/tls/certs`) as a file of its own, as a container's mount leaves it. Until now the folder was read only where there was no bundle. What a program notices:

- **`SSL_CERT_FILE` adds to the folder's roots.** It had been the only file that was read. On Debian the public roots lie in the folder too, so a private root in `SSL_CERT_FILE` no longer means that root alone:
  `HttpAsmTlsOptions.TrustedRoots`, or both variables, say that.
- **`SSL_CERT_DIR` takes the folder's place,** and the bundle goes on counting, as it did: `SSL_CERT_DIR=/my/roots` trusts what is in that folder and in the bundle, and `SSL_CERT_DIR=/my/roots:/etc/ssl/certs` what lies beside
  the bundle too.
- **A variable that is set to nothing names nothing.** It had been as if it were not set.
- **No root at all is an error (-3),** which the handler tells with its first `https` request. An empty folder had made a store that trusted nobody, and every server was `unknown_ca`.
- **Nothing in a folder can hold a load up:** a pipe, a device and a file of more than 64 MiB are left out there. A pipe that nobody wrote to had held the first `https` request for good, and the others had failed it. The same
  goes for the folders that `httpasm_trust_store_load` is given, and for a pipe or a device in those of `httpasm_crl_store_load`.

What counts under which variable is .NET's handler's rule too, wherever OpenSSL's own `cert.pem` leads to the bundle, as on Debian 12 and 13, Ubuntu 24.04, Alpine and Fedora.

### Changed: requests that follow each other keep to one connection (2026-12-25)

With several workers each worker opened a connection of its own: sixteen handshakes for the first sixteen requests on sixteen CPUs, and one for nearly every request of a program that asks less often than its connections live. An HTTP/1.1 request goes
now to a worker where a connection to its origin idles, and to the next worker in turn only where none does. Requests one after the other keep to one connection, however many workers there are, and a program that asks in bursts keeps as many as its
largest burst had (16 at once over four workers had left 41).

- That is `HttpAsmHandler` (its default is one worker a CPU), and `httpasm_upstream_post`, `_post_borrowed`, `_post_streamed` and `_post_upload` of a server with several workers. Nothing in the interface changed.
- Servers that share one upstream share its count of idle connections: give each an upstream of its own.

### Changed: a disposal ends no request, and a server that nobody asks for is forgotten (2026-12-25)

- **`HttpAsmHandler.Dispose` returns at once,** and what is under way goes on for as long as it takes, as with .NET's handler: an answer that is read slowly, an upload, a redirect's next hop. New requests are refused, what idles closes, and the
  threads go with the last request. It had stopped the workers under the requests: an answer that was still read broke off, after five seconds of waiting, ten over HTTP/3. A program that stopped its requests by a disposal cancels them now.
- **A server that no request went to in a while is forgotten,** with all that was kept of it, once its connections are closed. A program that reaches many servers no longer grows by each of them, nor slows down: with 16,000 others known, a request
  had taken 860 microseconds where one without them took 135.
- **In the C ABI:** `httpasm_upstream_in_use` says whether anything beside its owner still holds an upstream, so a program knows when the TLS configuration that its options named may go; `httpasm_upstream_retire` closes what idles and lets what is
  under way end. A worker keeps nothing of an upstream that it has no connection to and no request for.

### Changed: a request waits for a name only where it opens a connection (2026-12-25)

A name is still looked up once a minute, now beside the requests, and the next one follows a server that moved. A request had waited for the name server once a minute, a quarter of a second at the most. A name whose answer has its addresses in another
order each time keeps to one of them while connections are open there, for `ConnectionLifetime` at the most: it had cost a new connection a minute. A name that is gone ends no connection. And a request that fails over a connection
has nobody else wait: each failure had sent all the others to the name server first, for 1.8 seconds where that was out.

### Changed: a program's limit on its connections holds, and nobody waits beside a connection that idles (2026-12-25)

- **`HttpAsmClientOptions.MaxConnectionsPerOrigin` counts the connections of all workers together,** as .NET's `MaxConnectionsPerServer` does. Each worker had had a share of it, at least one: a limit of 1 was 16 connections on a machine with 16 CPUs,
  and a request waited for its worker's connection, behind a long answer say, while another worker's idled. Requests over HTTP/1.1 that come past the limit wait in one row, in the order they came, and the end of an answer sends the next one.
- **Where the server chooses between HTTP/2 and HTTP/1.1,** a limit that gives each worker fewer than 64 connections, below 1,024 on a machine with 16 CPUs, has one worker carry the origin: enough for HTTP/2, and a ceiling where the server
  chooses HTTP/1.1.
- **In the C ABI:** `HTTPASM_UPSTREAM_ONE_WORKER` with a raced member spreads HTTP/1.1 requests over the workers only where `max_connections` gives each of them 64 or more. With fewer they stay on the one worker, whose limit is the whole one.

### Changed: a request that needs nothing of what was added costs less than before it (2026-12-25)

16,045 instructions a request over HTTP/1.1, where the handler took 16,831 before redirects, cookies, credentials, proxies and codings were there; 18,797 over HTTP/2, where it took 19,249. .NET's handler, set to decode as ours does, takes 22,499 and
29,319 ([how that was counted](docs/benchmarks/httpclient.md)).

### Fixed: what one answer or one request held went to another (2026-12-25)

Each of these takes a mistake of the program's, and was paid for by a request that made none.

- **An answer read by two at once.** A program that gives a read up without cancelling it (`stream.ReadAsync(...).WaitAsync(...)`) and then copies the rest had its buffer lent for the next answer too: each reader got octets that the other's server had
  sent. Whatever comes beside a read that waits is refused now with an `InvalidOperationException`, and touches nothing.
- **A content written by two at once** could end the process ("free(): double free detected"). A second write beside one that goes on is refused with an `InvalidOperationException`; a flush is none, and may come at any time.
- **A content that writes on behind its own end** - a task of its own that nobody waited for - hears an `ObjectDisposedException`, as with .NET's handler. The blocking engine had taken it into an array that was another request's by then.

### Fixed: one server could hold up the requests to all others (2026-12-25)

An asynchronous upstream read a connection until its socket was empty. An HTTP/2 server that never paused - DATA frames without content, PINGs, SETTINGS, frames of a kind nobody knows, nine octets each - kept its worker there: no other request on that
worker was answered, those to other servers among them, and none heard its timeout, for a cancel is a post to the same worker; of PINGs the client held gigabytes of acknowledgments besides. A TLS server could do the same with session tickets on a
connection that waited for its next request. A connection has sixteen reads a turn now, and the others go on in between; one that waits for its next request has sixteen for as long as it waits, and is closed behind them. `HttpAsmHandler` and the reverse proxy, both over this client, had
it too.

One `SETTINGS` frame may name the window of a stream 2,730 times, and each of them was carried to every request that was open on the connection: with a thousand of these a megabyte of such frames had the worker take some 175 million steps. A frame
goes through the open requests once now.

Every frame that names a stream was carried to it through a list of all that were open: 11 ns for the first of them, 130 for the last of a hundred, some 4,000 for the last of a thousand, at 13 octets of the server's a time. A connection has a table of them
now, and a frame takes 10 to 14 ns whichever stream it names, with a thousand open as with one. A small request among a hundred costs 200 instructions less for it.

### Fixed: behind a limit on connections the next request waited for a tick where a connection had failed (2026-12-26)

Past `max_connections` a request that waits takes the place of a connection that ends: at once behind an answer, but up to a quarter of a second later where the connection had been hung up on, reset, out of time, or answered in no HTTP. So a
server that hung up on every request got four a second for each connection it was allowed, however many waited. The next one goes at once in every case now. In the `HttpClient` handler this showed only under a limit that leaves each worker 64
connections or more.

### Fixed: what .NET's stress program found in the `HttpClient` handler (2026-12-26)

.NET's `HttpStress` sends fifteen kinds of request by lot, gives one in ten up at any moment, and looks at every answer (`tests/dotnet-suite/stress.sh`).

- **A request that was cancelled just as its answer's head came** could return that answer, though its content had been given up by then: `SendAsync` succeeded and the first read failed, for one of some 260 requests that were cancelled. It throws the cancel's
  exception now.
- **A content that flushes a few octets at a time** waited for the handler's worker with every fifth flush, which on a busy machine is milliseconds. A flush that finds three pieces on their way leaves its octets where the next ones are written, and they go together as soon
  as one of the three has gone. On one core, a content of a million octets flushed every hundred takes 31 to 64 times less processor time than over .NET's handler with HTTP/1.1, by the machine, and 50 times less with HTTP/2; it had taken 2.4 and 3.7 times more.

### Fixed: long answers over HTTP/1.1 in chunks, or over TLS, cost more than over .NET's handler (2026-12-26)

A program that reads a long answer as a stream (`ResponseHeadersRead`) took two to three times the processor time that .NET's handler takes, on one core, where the answer came in chunks over HTTP/1.1, and as much and more where it came over TLS: each record, and each receive's worth of chunks, was an answer of its own
to the reader. A read gets all that is there now. Over TLS such an answer takes 1.2 to 1.6 times less than over .NET's handler, in chunks over TLS 1.1 times less, and in chunks in the clear about as much. In the clear with a Content-Length, and over HTTP/2 and HTTP/3, it was so already.

- **In the C ABI** `httpasm_upstream_read` without `HTTPASM_UPSTREAM_READ_FILL` gathers what one turn of the connection brings, over HTTP/1.1 as over HTTP/2 and HTTP/3. What came before the connection broke is an answer with status 0, and the failure is the next read's.
- **Over HTTP/2** a server that sends a malformed answer and closes hears of it by a RST_STREAM. The connection used to close with that frame unsent.
- **Chunks are decoded up to 21 times faster on Intel's processors** (`httpasm_h1_chunked_decode`: chunks of 16 KiB) and by a quarter and more on AMD's, in the server's requests too. A chunk's data was moved to its place by an instruction that is slow there where the two places are near each other.

### Fixed: contents over TLS cost more than over .NET's handler (2026-12-26)

A request's content went over TLS in records of some 10 KiB with a send for each, over HTTP/1.1 and HTTP/2 and with both clients. 1 MiB took up to 1.9 times the processor time that .NET's handler takes for it over HTTP/1.1, on one core. It goes in whole records now, four to a send: 1 MiB takes 1.2 to 1.5 times less than
over .NET's handler over HTTP/1.1, by the machine, and 1.3 to 1.9 times less over HTTP/2; 16 KiB over HTTP/1.1 about half. A head leaves in one send with its small content, and a chunk with its size line, where these had taken two and three: 1 KiB costs 1.6 to 1.9 times less than over .NET's handler over HTTP/1.1, where it had been 1.1 to 1.4.

- **What it takes:** a connection has 64 KiB for it while a content is on its way, and gives them back before its answer is awaited, while an upload waits for its writer, and over HTTP/2 once no stream is open.

### Changed: an answer with a length and in chunks is its connection's last (2026-12-26)

Such an answer is read by its chunks, as before. Its connection was used again, by `HttpAsmHandler`, both clients and the reverse proxy; it closes now. Something between the client and the server may have gone by the length, and would hand on what lies behind the last chunk as the answer to
the next request, which over the connection of an HTTP proxy may be another server's. RFC 9112 (6.3) says that such a message "ought to be handled as an error". `httpasm_h1_parse_response` says it by leaving out `HTTPASM_RESPONSE_HEAD_KEEP_ALIVE`.

### Fixed: an answer that found no memory left a part of itself in its connection (2026-12-26)

A server's handler hears `-ENOMEM` when there is no memory for its answer, and may answer again, with less. What had been written of the refused answer could stay, and the client read it as a part of what came next:

- **Over HTTP/1.1** the head stayed whose content had no room, and took the next answer, the handler's second or the 500 for one that gave up, for its content. And where the server's own refusal found no memory either, the connection went on without an answer: the next request's answer was taken for this one's.
- **Over HTTP/2** a head without room had changed HPACK's table already, and the client read the connection's later answers with fields of others; a content without room left its head on the stream, where the next one's followed it.

An answer goes whole now, or nothing of it does: that is what `-ENOMEM` says, over every version. Where the server has no memory for a word of its own, HTTP/1.1's connection closes and HTTP/2's stream is reset with INTERNAL_ERROR. An HTTP/2 connection ends where a reset, a WINDOW_UPDATE
or an ACK finds no memory, for its client would wait for it. A deferred answer that finds none closes its HTTP/1.1 connection behind the answers before it, where some of these had been lost under io_uring; and an HTTP/2 connection that finds none as it begins is closed, where it had been
told so by an answer over HTTP/1.1.

### Fixed: what many uploads at once hold (2026-12-26)

- **A content that writes a little at a time holds 64 KiB, not 1 MiB.** Whatever came behind the first 64 KiB of a content took a buffer of 1 MiB until it had left, an octet as well: a gateway that passed on some hundred slow uploads held one for each.
- **Many uploads to a slow server no longer take a process's memory.** Each may have 4 MiB on its way, so a hundred of them could end a container of 512 MB. All of them together take an eighth of the memory now, and 256 MiB at the most; who comes later goes on with
  a quarter of a megabyte.

### Fixed: what grpc-dotnet's own tests found in the `HttpClient` handler (2026-12-25)

- **A message written as its call ended** came back to a gRPC program as an `ObjectDisposedException`, once in a while: the write of a content whose request is over threw that, whatever had ended it, and grpc-dotnet makes an `RpcException` of a
  cancel's exception alone. Such a write throws an `OperationCanceledException` now where the request was cancelled or answered, and an `IOException` where it failed, with the server's error code (`HttpProtocolException`) where there was one, as .NET's
  handler has it over HTTP/2 and HTTP/3.
- **Basic or Digest beside NTLM**, as IIS offers them: the answer to such a refusal could open a connection of its own while the refusal's was being given back. It goes over that one now. (.NET's own tests of its handler found this one.)

### Fixed: a new HTTP/2 connection was asked for more than its server allows (2026-12-25)

A server says how many requests it takes at a time in its first frame, and until that came every request went out at once. Of 201 requests at the same moment to a server that takes a hundred on a connection, the second connection got 101; nobody opened
the third, and the request that was refused waited in vain, or failed, where it was an upload that cannot go twice. A hundred go at first, as with .NET's handler, and the others where the server's word lets them.

Two more with `HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS` and `_HTTP3_`: an HTTP/3 server that allowed no request yet was dialled once more for each that came; and a request that waited behind a server which took no more of them stayed there until its
time passed, though another connection could have been made for it.

### Fixed: one request that was too large for its server ended the others on its connection (2026-12-25)

An HTTP/2 server may say how large a request's fields may be together (`SETTINGS_MAX_HEADER_LIST_SIZE`; Kestrel does, 32 KiB), and may end the connection for one past that, with every other request on it. The library sent it all the same. Such a request
fails alone now, and nothing of it is sent.

- **In the C ABI** it is `-(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT)`, over HTTP/3 too, where it was `HTTPASM_ERROR_HEAD_TOO_LARGE`, the error of an answer that is too large; `httpasm_upstream_field_limit` tells the server's limit.
- **In `HttpAsmHandler`** it is an `HttpRequestException` whose message has the number, as with .NET's handler.
- Over HTTP/2 what a server said holds for the first requests on its next connection as well, which leave before its own word comes.

### Fixed: an HTTP/2 server that reads nothing filled its client's memory (2026-12-25)

Each PING and each SETTINGS frame of a server's is answered. One that sends them without an end and reads none of the answers had the client hold them all (CVE-2019-9512 and CVE-2019-9515, against which the library's server was proof from the start).
Once a thousand answers wait behind one that cannot leave, the connection ends, with `ENHANCE_YOUR_CALM`. A server that reads may ping as often as it likes.

### Fixed: a connect that hangs held every later request to its server (2026-12-25)

HTTP/2's requests to a server wait for one connect, and it went on to the end of its window when the request that began it was cancelled. Where no window is set for a connect (`HttpAsmHandler` sets none by default, as .NET's handler), a server that
took the connection and then said nothing, or a proxy that said nothing to a CONNECT, held every later request to that server until its own timeout, for as long as the connection stood. Such a connect ends now five seconds after the request that
began it was cancelled, or was served by another connection, as with .NET's handler; the requests that wait for it begin another, and hear nothing of it. In the C ABI too, for HTTP/2 and HTTP/3 (`connect_timeout_ms`).

### Fixed: HTTP/3 connections that stood still for good (2026-12-25)

A QUIC connection could lose the place of a stream that was over. It took an acknowledgment that came late: the stream's last octets had been taken for lost and stood in line to go again. From then on a server allowed its client one request fewer
at a time, and a client had one stream fewer of its own. Of a connection that allows a hundred requests at a time one of the hundred was gone each time; one that allows a single request stood still, and every later one waited until its timeout.
It was so in everything here that speaks QUIC: the server, both HTTP/3 clients, and the core for whoever drives it. The place is free now when the call that tells the stream's end returns, wherever the stream stood in line.

### Fixed: a request's content and its answer waited for each other (2026-12-25)

- **A content goes on beside its answer.** Over HTTP/2 and HTTP/3 a server may answer while it still reads. An answer's head had ended the request's content, so a server that sends back what it reads waited for the rest of it for
  good. `SendAsync` completes at the head, as with .NET's handler, and .NET's own kinds of content are sent first, for a program disposes them once it has the answer.
- **A flush sends the request's head,** though nothing is written yet: who flushes then wants the server to speak first. It had sent nothing, and both sides waited.

### Fixed: a request whose content had begun to leave failed where its server had done nothing with it (2026-12-25)

A server over HTTP/2 or HTTP/3 that retires a connection leaves out by its `GOAWAY` what it did not take, and one with too much to do refuses a stream. `HttpAsmHandler` sent such a request again while it had the whole content still: one that is kept, or
that is written in less than 20 ms. Any other failed. Now the content is asked for the same once more, three times at the most, as by .NET's handler. One that cannot say it again fails the request with the refusal, where .NET's
handler sends what is left: a gRPC call that streams its messages reaches its service without them. A content that fails by itself fails the request with its own exception there too. (Until 2026-12-27 the program heard the refusal instead, where that had come between
the content's last octet and its failure.)

### Fixed: a request that had waited longer than five seconds was not sent again (2026-12-25)

What no server processed may go again whatever its method, and the library sends it again itself. The five seconds that it has for that (`try_duration_ms` in the C ABI) were counted from the moment a worker took the request, so its wait for a connection
or a stream used them up. Of a burst to a server that ends each connection after a number of requests, as nginx does after a thousand, every request that still waited after five seconds failed with the connection; and one that its server
refused after holding it that long was asked for once, where it is asked for up to four times. The time counts from the first attempt now, and a server's word that it processed nothing is counted, not timed. In `HttpAsmHandler` and the C ABI.

### Fixed: connections that closed in the middle of a request's content (2026-12-25)

A server may answer before it has read all of a request's content, and over HTTP/2 and HTTP/3 what the library has taken goes on to it. But from the answer on the connection counted as idle: at the end of its keep-alive or of its lifetime, or behind a
`GOAWAY`, it closed with the rest unsent, up to 1 MiB over HTTP/2 and as much as the server's window held back over HTTP/3. A server that answers first and reads on never had the request whole. The connection stays now until the content is with the
server. One that takes nothing more of it is left after five seconds.

What lay in the socket by then was lost as well, up to 4 MiB: the kernel answers what comes for a closed socket with a reset and drops what it still has to send, and a server says `WINDOW_UPDATE` while it reads. Such a connection closes in stages now: the
library's side first, the rest once the server has closed its own. So a content whose answer came first also arrives where the program disposes the handler, releases the upstream or stops the server right behind that answer; the disposal and the stop wait
for it, five seconds at the most, and neither for a server that is gone nor for a content whose request was cancelled or failed. (Until 2026-12-27 a server that was at the last of the content just then, in its socket and not read yet, could lose that all the
same, over HTTP/2.)

### Fixed: answers, contents and connections that the `HttpClient` handler lost (2026-12-25)

- **An answer that comes before the request's content has ended is kept.** Over HTTP/2 and HTTP/3 a server may answer whole and want no more of the content; Kestrel does wherever a handler returns without having read its request.
  A program that sent a `StreamContent` or a `MultipartContent` got an exception in the place of that 401, 413 or 200, which RFC 9113 8.1 forbids a client to throw away.
- **A connection that was refused, or broke, is told as that** while a content is on its way: `HttpRequestError.ConnectionError` or `ResponseEnded`, as from .NET's handler. By a race it had been "Error while copying content to a
  stream", which no retry policy knows. A server that takes a request over HTTP/1.1 alone gets it so now for the same reason.
- **A redirect to a host that has no name** (`http://a%EF%BC%8Fb.example/`, whose letter IDNA makes a slash of) leaves its 3xx answer to the program. It had ended the request with a `UriFormatException`.
- **A server that writes its own name in another form** - `http://bücher.example/` where the request said `xn--bcher-kva.example`, `http://127.1/` from `127.0.0.1` - is the same origin: the `Cookie`, `Host`, `Referer` and `Origin` that the
  program wrote go along, and a link-local address keeps its zone.
- **A server that breaks NTLM or Negotiate off** and offers another scheme has the program's `Credentials` asked once more. Where those throw at that question, the answer's connection stayed taken until the garbage collector came by; it is free at
  once now.
- **With `HttpAsmClientEngine.Blocking`:** a content that disposes the stream it writes to (a `GZipStream` or a `StreamWriter` that was not told to leave it open) goes out whole, where it had gone out empty and nobody was told; an answer that
  is disposed while a copy of it still runs keeps its array to itself, where the copy could end with another answer's octets in it; an answer that finds no memory ends its connection, which had stayed open for as long as the process; an answer
  that no array can hold is refused at its head, or where it passes 2 GB, with `HttpRequestError.ConfigurationLimitExceeded`, where the engine had read on for as long as the server sent; an `IdleTimeout` or `ConnectionLifetime` of less
  than a millisecond is a short one, where it had been none; a content that knows no cancellation token, as most programs' own, hears with its next write that its request was cancelled or timed out, where the request had waited until all of it
  was written; and a request that comes in the moment in which the engine looks through its idle connections, every few seconds, finds them there, where it had opened one more.

### Fixed: decoded contents and cookies, for whoever built `main` on 25 December (2026-12-25)

- **Some Zstandard bodies came out with other octets,** and nothing said so but the frame's checksum, where it has one: a small block that makes more than its window has free, repeats offsets, and lacks room at its very end. No body of an ordinary
  encoder was seen to meet it.
- **A Brotli body of 2,298 octets could keep a request at work for two minutes:** commands that give nothing were counted from two thousand millions, where RFC 7932 has 16,777,216 to a block. More is a fault of the body's now.
- **At an absolute name's host (`https://a.co.uk./`) a server could set a cookie for all of `co.uk.`:** the program was asked about "co.uk.", which no list of public suffixes has. It is asked about "co.uk".
- **A cookie whose path holds a ";"**, which a request to `/books;author=x/1` gives it, can be saved, loaded and removed like any other. `HttpAsmCookies.Add` had thrown for it, and `Remove` had found none.
- **A cookie for `127.1` or `a..b`** is kept under the name that a request there would have, or refused with a `CookieException`; it had been kept, and never sent.

### Fixed: what HTTP/1.1 servers really send is read (2026-12-25)

- **A field over several lines** among those that frame an answer (`Content-Length`, `Transfer-Encoding`, `Connection`) counts by all of its lines, as RFC 9112 5.2 has it; the answer had been refused with `HTTPASM_ERROR_OBS_FOLD`. So does one among an
  answer's trailers.
- **Blanks behind a chunk's size,** to which some servers pad it, are read, as .NET's handler, curl and browsers read them.
- **A server's `Keep-Alive: timeout=N` is heard,** by the upstream client, the blocking one, and `HttpAsmHandler` over either: a connection that idled for N-1 seconds is closed, or carries no further request, where a POST had met the server's close and
  failed. (`httpasm_client_send` answers `-ENOTCONN` for it.) `timeout=1`, `timeout=0` and `max=0` end the connection behind its answer.

A request with any of the first two is refused as before: there two readers of one message must not differ.

### Fixed: a client that sends on behind its last answer kept a server's worker (2026-12-25)

A server that has answered a connection's last request reads what its client still sends, for two seconds, so that the answer is not lost to a reset. Under epoll it read until nothing more was there: a client that sent as fast as it was read had the
worker for itself, its other connections waited, and those two seconds never ended. Sixteen reads are a turn now. Under io_uring each read was one from the start.

### Fixed: a request's content that took longer than a window (2026-12-25)

`httpasm.h` says of `response_timeout_ms` that a body must keep moving within it. Uploads in pieces kept to that; a content given whole did not:

- Over HTTP/1.1 it had what was left of the timer before it: the dial's (3 seconds by default), or the keep-alive's over a connection that had idled (5 seconds; a minute in `HttpAsmHandler`), and failed with `-ETIMEDOUT` in its middle. So a POST
  of 60 MB over a line of 5 Mbit/s failed over the very connection that a GET had just used.
- Over HTTP/2 a server that opens its windows wide at once says nothing before its answer, so a content that took longer to leave than one window failed, and every other request on the connection with it. (`HttpAsmHandler` sets no such window.)

Each now has the time it needs, as long as it moves.

### Fixed: what a proxy says while nobody asked it answered the next CONNECT (2026-12-25)

While `on_tunnel`'s answer is on its way - a ticket's, a password's that somebody types - the connection to the proxy waits. A proxy that lost its patience (`408`) had that taken for the answer to a CONNECT that had not left yet, for every
request that waited for the tunnel, and a `2xx` would have opened it. Now whatever came meanwhile moves the dial to a new connection, where the CONNECT goes at once (RFC 9112 9.2).

### Fixed: a body disposed between two reads seemed to have ended (2026-12-25)

A streamed answer that one thread disposed while another read it could say 0, the end of a body, in the middle of it, over HTTP/1.1 with the workers engine: the end of the worker's own drain of the rest was told to
the reader. It is an `ObjectDisposedException` now, as for every read after a disposal.

### Changed: a trailer section that speaks of the connection is refused (2026-12-25)

Over HTTP/2 and HTTP/3 a message with a connection-specific field (`Connection`, `Keep-Alive`, `Proxy-Connection`, `Transfer-Encoding`, `Upgrade`, a `TE` that is not `trailers`) is malformed wherever the field stands (RFC 9113
8.2.2, RFC 9114 4.2). Behind the body it had been let in. `httpasm_h2_trailers` and `httpasm_h3_trailers` answer `-HTTPASM_ERROR_H2_CONNECTION_FIELD` now: the server answers such a request as any malformed one, and an answer with
such a trailer fails. .NET's handler takes them.

### Added: a blocking client that another thread can stop (2026-12-24)

A call of the blocking client over TCP ended when its server answered, closed, or let the client's own time limits pass; nothing else could end it. `httpasm_client_cancel`, called from any
thread, ends whatever a call on that client waits for - a connect, a TLS handshake, room to send, the answer's next octet - with `-ECANCELED`, and every later call on it. The connection
closes with it; the server may have the request all the same.

- `httpasm_client_create` and `httpasm_client_open` make a client in two steps, so that there is one to cancel while it connects. `httpasm_client_connect` and `httpasm_client_connect_tls`
  are the two steps in one and keep their contracts.
- An HTTP/3 client answers `-EOPNOTSUPP`: `httpasm_client_limit` bounds its calls.

### Fixed: `HttpAsmHandler` over its blocking engine heard no cancel (2026-12-24)

With `HttpAsmClientEngine.Blocking` a request that had begun ended with its answer or not at all: neither its token nor `HttpClient.Timeout` reached it, and a server that never answered
held the request, a thread of the pool and one of the origin's connections. Both end it at once now, wherever it waits.

### Fixed: where `HttpAsmHandler` differed from .NET's handler without a reason (2026-12-25)

- A request whose token was cancelled before it was sent is not sent. The workers engine had sent it, and only the wait for its answer ended.
- An answer without a Content-Length shows none. One of our own making had stood beside the server's `Transfer-Encoding: chunked`.
- `ReasonPhrase` is the server's own over HTTP/1.1, empty where the server gave none.
- `HttpRequestException.HttpRequestError` says what failed (the name, the connection, TLS, a cut or a broken answer), with .NET's own exception inside; it had been `Unknown` for all of them.
- A copy of a content to a stream of the program's writes what came as it comes. It had gathered a megabyte first, so an event stream passed on stood still.
- A `User-Agent` of several products, as .NET's typed `UserAgent` property holds it, goes out with spaces between them. It had gone out with commas, "a/1, (b), c/2".
- A host name longer than any name is fails its request with an `HttpRequestException`. The resolver's `ArgumentOutOfRangeException` had come out.
- A field's value goes out without the blanks around it. A key that was read from a file with its blank had ended every request with an `HttpRequestException`.
- An answer that a program passes on as the content of a request over .NET's handler goes on as it comes. It had gathered a megabyte first, so an event stream passed on stood still.
- A request that expects a 100 (`ExpectContinue`) with a content that is empty, an empty file above all, goes at once. It had waited for a word that no server was asked for, until the program gave it up.
- An answer that waits for its server holds 16 to 64 KiB, where it does not say its length: an event stream, a gRPC call, in a coding or not. It had asked the heap for 256 KiB to 1 MiB, so some 400 of them ended a process whose container has 512 MB.
- What a content wrote leaves 20 ms after its first octet where the content then waits, and the request's head as long after the content began to wait. Up to a megabyte had been kept until the content was through, or flushed, and a content that waited
  for its server's first word waited for good.
- A content hears by its token that its request is over, and a write after that throws `ObjectDisposedException`. The send's own token, cancelled once the answer is there, no longer ends the content that goes on beside it.
- A read into an empty buffer waits until there is something to read, and takes nothing. It had been answered at once, so a proxy that waits that way asked again and again.
- A response's stream that was disposed says so in `CanRead` and `CanSeek`, and refuses a buffer or a target that is none.
- `TransferEncodingChunked = true` sends a content in chunks though it knows its length (`Workers`). It had gone with its `Content-Length`.
- A `Keep-Alive` or `Proxy-Connection` field of the program's is left out. Every request with one had been refused.
- A request that no rule allows fails with `HttpRequestError.Unknown` over the `Blocking` engine too: it had been `InvalidResponse`, as if the server were at fault.
- The message of a broken rule says which one it was in words, beside the library's number for it.
- A content of no octets goes with its length, whatever the method (an empty `StringContent` with a DELETE), and a request without content says `Content-Length: 0` where HTTP itself does not define its method
  (`PROPFIND`, `QUERY`, one of the program's own): a server that wants a length answers 411 to one without. It had been said of POST, PUT and PATCH alone. In the C ABI a caller says so with
  `HTTPASM_REQUEST_CONTENT_LENGTH` in the request's flags, to `httpasm_client_send` and to the upstream's posts.
- A method that HTTP knows goes out in capital letters, however a program wrote it: `new HttpMethod("post")` had gone out as `post`, which a server answers with 405 or 501. A Digest answer signs what goes out.
- A request of a version that is none of HTTP's is a `NotSupportedException` before anything else is looked at (it had gone out as the next version below), and `TransferEncodingChunked` without a content is an
  `HttpRequestException` (it had gone out without the field).
- `IdleTimeout`, `ConnectionLifetime`, `KeepAlivePingDelay` and `KeepAlivePingTimeout` take spans of any length, and one of more than 24 days has no end: `TimeSpan.MaxValue`, which programs write for "never", had been
  refused.
- What a request's content throws while it writes itself comes out as it was thrown, but for an `IOException` and an `InvalidOperationException`, which stand inside an `HttpRequestException`. The workers engine had put
  everything into one, so a program's own exception was not caught where it had been.

### Changed: a blocking client says when nothing was sent (2026-12-25)

`httpasm_client_send` looks at its connection before it sends anything, and told of one that the server had closed meanwhile with `-ECONNRESET`: the code of a connection that breaks under the request,
which the server may have acted on. It answers `-ENOTCONN` now, for a FIN, a reset and TLS's close_notify, and over HTTP/3 for the requests that never went out on a connection that ended.

- So `-ENOTCONN` and `-EPROTO` on a connection that had answered mean that a new one may have the request, whatever its method; `-ECONNRESET`, `-EPIPE` and a TLS failure mean that only a request that
  may be repeated goes again. A TLS failure met before a connection's first answer keeps its code: a server that refuses the client's certificate says so behind the handshake.
- `HttpAsmHandler` over `HttpAsmClientEngine.Blocking` passes over such connections now, as many as there are. It had failed a POST at the first connection that the server's own keep-alive timeout had
  closed, and a GET at the second. The workers engine never did.

### Changed: a failed dial says that it was one (2026-12-25)

An asynchronous upstream told its requests of a dial that failed with the errno alone, so `-ETIMEDOUT` was a connect that took too long as well as an answer, and `-ECONNRESET` a server that closed
inside the TLS handshake as well as one that closed under a request. A dial's errno has `HTTPASM_ERROR_CONNECT` added now, and nothing of the request was sent on it.

- `-ECONNREFUSED`, for a request no member could take in time, is `-(HTTPASM_ERROR_CONNECT + ECONNREFUSED)`. A TLS alert's code and a proxy's stay as they are, and so do the blocking client's connects.
- `HttpAsmHandler` tells such failures as .NET's handler does: `SecureConnectionError` for a server that closes inside the handshake, a `TaskCanceledException` with a `TimeoutException` inside once
  `ConnectTimeout` passed. They had been `ResponseEnded` and `ConnectionError`. A keep-alive ping that nobody answers is an `HttpProtocolError`; it had been a `ConnectionError`.
- `httpasm_client_timeout` gives a connected blocking client's waits a bound of their own. `HttpAsmHandler` over `HttpAsmClientEngine.Blocking` needed it: `ConnectTimeout` had bounded every wait for
  an answer too.

### Fixed: a server could keep a client asking, or reading, for as long as it liked (2026-12-25)

- **A request that no server processes ends.** Over HTTP/2 and HTTP/3 a server may say that it did not process a request (REFUSED_STREAM, a GOAWAY, H3_REQUEST_REJECTED), and the
  asynchronous client sends it again. One that said nothing else was asked thousands of times a second until `try_duration_ms` was over. Now the request goes again three times, as with .NET's
  handler, and then ends with `-EAGAIN`: it may safely be sent again. `HttpAsmHandler` tells `HttpProtocolError`, the reverse proxy answers 503. One that had gone
  again because its connection broke under it, as a `GET` may, ends with `-ECONNRESET` instead: the first server may have done what it asked for.
- **Interim answers (1xx) have a bound:** 64 KiB together before one final answer, a head's own limit, in the blocking and the asynchronous client, over HTTP/1.1, HTTP/2 and HTTP/3. Past it
  the request fails with `HTTPASM_ERROR_HEAD_TOO_LARGE`. A server that sent nothing else had been read at full speed for as long as the request had time.

### Changed: an upstream tells a broken rule apart from an errno (2026-12-24)

A request that the asynchronous upstream client refuses to write, and an HTTP/1.1 answer it cannot read, end with `-(HTTPASM_ERROR_RULE + rule)`, as `httpasm_client_send` has told them. They
had ended with the rule's bare number, so -12 was a control character in a field as well as `ENOMEM`. Who compares with `-HTTPASM_ERROR_*` there adds the base.

### Changed: a status line may end with its code (2026-12-24)

`HTTP/1.1 200` without the space that RFC 9112 4 asks of a server behind the code is read as an answer without a reason, by `httpasm_h1_parse_response` and by every client over it, as
browsers, curl and .NET's client read it. Any other octet in that place is refused as before.

### Fixed: the reverse proxy gave one client's authenticated connection to the next (2026-12-24)

NTLM and Negotiate prove who a client is for a whole connection, and `httpasm_proxy_*` gave the upstream connection that such credentials went over back to its pool: another client's
request that came over it was served as the first one's. An upstream connection ends now with the answer to a request whose `Authorization` names NTLM, Negotiate, Kerberos or CredSSP, or
cannot be read; every other scheme goes over shared connections as before.

- NTLM does not get through the proxy, for its messages need one connection; Negotiate with Kerberos does.

### Fixed: responses and handlers that nobody disposed (2026-12-24)

A response over `HttpAsmHandler` that a program neither read to its end nor disposed held its connection for good, and over HTTP/2 or HTTP/3 its stream: after 100 of them on one
connection, an origin's next request waited for ever. .NET's own handler gives such a place back once the garbage collector finds that nobody can read the answer any more, and lets go of
itself when nobody holds it. So does `HttpAsmHandler` now, over HTTP/1.1, HTTP/2 and HTTP/3: a response is given up as its disposal would give it up, and a handler ends with its workers'
threads and its connections, of either engine. A body lives on in the stream taken from it, and in a read or a copy under way, whatever else is gone.

- Dispose both all the same: the collector runs when memory asks for it, not when connections run out.

### Fixed: a cancelled HTTP/2 or HTTP/3 answer that nobody had read to its end (2026-12-24)

A streamed answer whose last octets came before its reader took them waits in the library for the reads that take them. `httpasm_upstream_cancel` found nothing
to end there, for the answer was whole: a caller that gave it up and waited for `on_body`'s final status waited for good, and the octets held stayed in memory. A cancel
ends such an answer now with `-ECANCELED`, as it does over HTTP/1.1.

- `HttpAsmHandler` leaked with it: a response over HTTP/2 or HTTP/3 disposed unread, with `MaxResponseDrainSize` or `ResponseDrainTimeout` at zero, kept what had come of its
  body - up to 64 KiB from a server nearby, up to 16 MiB from a far one - until the handler was disposed. With their defaults it did only where a disposal met a read on another
  thread.

### Added: large answers at the speed of their path, over HTTP/2 and HTTP/3 (2026-12-23)

An answer comes no faster than its stream's receive window a round trip, and a client's windows were fixed: 64 KiB over HTTP/2, 1 MiB over HTTP/3. From
far away a window doubles now while it is what the server waits for, to 16 MiB at most, and later streams of the connection take over what one came to.
Next to an HTTP/2 server a reader's read is its window: the server may send what it has room for, and 64 KiB past that. `HttpAsmHandler` and
`httpasm_upstream_*` do so over both protocols, `httpasm_client_*` over HTTP/3.

- `httpasm_quic_config.window_most`: what a QUIC stream's receive window may grow to. 0, the default, leaves windows as the transport parameters gave
  them, a server's too; `httpasm_quic_config_h3_client` sets 16 MiB. The structure grew to 496 octets.
- An HTTP/2 stream begins with 1 MiB where the server is a millisecond away or more, by the least round trip the kernel measured (`TCP_INFO`), else with 64 KiB
  as before.
- `httpasm_upstream_read` of an HTTP/2 or HTTP/3 answer gets everything that came in one turn of the connection, where it got the first frame's octets or the
  first datagram's. Lend large buffers.
- A stream that was read fast and then is not read at all may hold as much as its window came to, or as its last read had room for.

### Fixed: a client's requests waited for other programs on a busy host (2026-12-23)

Since C3e the workers behind `HttpAsmHandler` ran under Linux's `SCHED_BATCH`, which gathers requests into batches. On a CPU that another program
keeps busy it also held back every answer for that program's time slice, 3 ms or so: requests one at a time went at half of
`SocketsHttpHandler`'s rate, over HTTP/1.1 and HTTP/2 alike. A worker takes that policy now only while many requests come and it finds itself woken in time.
On a quiet CPU nothing is lost: small requests gather as before, over HTTP/1.1, HTTP/2 and HTTP/3.

- A worker keeps the scheduling policy its starter's thread has, when that is not the usual one (`HTTPASM_SERVER_NO_LISTEN`).

### Changed: QUIC's sockets ask for room, and its pacer reads the path's least RTT (2026-12-23)

- Every QUIC socket, a server's and a client's, asks for a receive buffer of 4 MiB (`SO_RCVBUF`), where the kernel's default dropped what came while a thread was off its
  CPU. The kernel grants `net.core.rmem_max` at most: raise it where clients upload over HTTP/3.
- The pacer sends trains of up to 64 KiB on paths whose least round trip is under 1 ms, not the smoothed one, which a queue at the receiver raises: a 1 MiB upload to
  the same host costs the client 19% less CPU.

### Fixed: one refused clock read could stop the blocking HTTP/3 client for hours (2026-12-23)

Where a seccomp filter refuses `clock_gettime`, the client over QUIC counts time by its own waits. A read refused once, between a deadline and
the wait for it, made that wait as long as the machine had been up. A refused read now repeats the last one. Found by the fault sweep, which
fails every read of that clock from now on.

### Fixed: a connection ended by its first datagram never told CLOSED (2026-12-23)

A client's first datagram may carry a CONNECTION_CLOSE. `httpasm_quic_accept` answered -2 as documented, but no later call told
`HTTPASM_QUIC_EVENT_CLOSED`, on which a program of the C API frees what it keeps for a connection. The next `httpasm_quic_receive` or `_expire`
tells it now, as it did where the server itself had closed. The library's own server ends such a connection by the answer and was not
affected. Found by fuzzing. An events array with no slot left keeps CLOSED for the next call too, whatever its size.

### Fixed: an HTTP/3 upload could stop for good after one lost packet (2026-12-23)

A server held 32 KiB of what came past a lost packet and dropped every later one, though its flow control had let megabytes come. A client that
sends new data before what it lost, as msquic does and so .NET's `HttpClient`, then never came to the packet the server waited for: uploads of
1 MiB, four at once, hung in seconds. Servers and clients now hold what their flow control lets come (RFC 9000 2.2), in memory taken as it is
needed and given back once nothing waits.

- `httpasm_quic_config.room` and `room_context`, an `httpasm_quic_room_fn`: that memory's source. The library's own servers and clients take
  `httpasm_quic_room`, the heap, where a configuration names none. A connection of the caller's own, with neither, holds
  `config.reassembly`'s octets as before.
- `httpasm_quic_config` grew to 488 octets and `HTTPASM_QUIC_CONNECTION_SIZE` to 9,024. `httpasm_quic_config_h3_client` keeps 32 KiB in each
  connection where it kept 1 MiB.

### Added: sessions resumed, and early data as an option, over HTTP/3 (2026-12-23)

M5's client, C4e, in the asynchronous upstream client and the .NET handler. A later HTTP/3 connection to a server resumes the TLS session an
earlier one was given, so that no certificate travels or is checked again, and brings the address token it was given (NEW_TOKEN).
Sessions and tokens stay in memory, eight of each a member at most, and each is used once.

- `HTTPASM_UPSTREAM_NO_RESUMPTION`, and in the handler `HttpAsmTlsOptions.AllowTlsResume`, .NET's name and default (true): each handshake a full
  one.
- `HTTPASM_UPSTREAM_EARLY_DATA`, and in the handler `HttpAsmClientOptions.EnableEarlyData`, off by default: the GET, HEAD, OPTIONS and TRACE
  requests without content that wait for a connection to resume go in its first packets (0-RTT), their answers a round trip sooner. **Footgun:**
  early data can be replayed by whoever watches the network. Early data a server does not take, a 425 (Too Early), a dial that fails or
  loses its race: the requests go again by themselves. A request that carries Early-Data, a proxy's, has its 425 handed on (RFC 8470
  5.2).

For any caller of the QUIC core: what `httpasm_quic_connect`'s TLS options point at - the server's name, the identity, the ECH configs - must stay
valid until the handshake ended, as the session's octets had to already (the next entry says why).

### Fixed: a QUIC client that a Version Negotiation sent to another version forgot the server's name (2026-12-23)

Its second attempt carried no server name and no identity, so a client with a trust store failed with an internal error, and one without
could be shown another site's certificate. It asks for the same server now, and leaves the first version's address token behind. Only servers
that do not speak QUIC version 1 answer so.

### Fixed: an HTTP/2 answer whose rest found no memory leaked, and left its client waiting (2026-12-23)

When a window opened for an answer that waited and the connection's output could not grow, the server lost the copy of its rest and sent
nothing more until the idle timeout. The stream is reset with INTERNAL_ERROR at once now, and its memory freed.

### Added: HTTP/3 in the `HttpClient` handler (2026-12-23)

M5's client, C4d. HttpAsm.Net.Http: `HttpAsmHandler` speaks HTTP/3 over https, for a request of version 3.0 under any policy
and for a lower one under `RequestVersionOrHigher`, as `SocketsHttpHandler` reads them; `HttpResponseMessage.Version` is 3.0
then.

- Where a lower version may carry the request too, HTTP/3 is raced against TCP from the first request on, and what an origin
  turned out to do is remembered; .NET's handler goes lower until an answer names HTTP/3.
- 3.0 with nothing lower allowed goes over HTTP/3 alone, no TCP connection made. In the clear it is refused with an
  `HttpRequestException` whose `HttpRequestError` is `VersionNegotiationError`, .NET's; it was a `NotSupportedException` before.
- Another host that an origin names for its HTTP/3 (Alt-Svc) is resolved as the origin's own is, and its certificate judged by the
  origin's name. A change of the machine's network ends what the last one taught.
- `EnableMultipleHttp3Connections`, .NET's, false by default: more connections past a server's streams.
- A QUIC handshake ends after ten seconds where `ConnectTimeout` is infinite, as .NET's does.

libhttpasm.so, for it:

- `HTTPASM_UPSTREAM_ONE_WORKER` with a raced member keeps the upstream on one worker while it speaks HTTP/2 or HTTP/3, and spreads it over
  all of them while its server speaks HTTP/1.1, each with its share of `max_connections`;
- when a raced member's HTTP/3 may be tried again, one dial finds out for every worker.

### Fixed: requests past a server's stream limit, in an upstream that may open more connections (2026-12-23)

`HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS`, and in rarer cases `_HTTP2_`. Requests that came before the first connection opened all
stayed on it, past the streams its server allows, though the flag asks for another connection: they go on to one now, one more
at a time, when each opens. And a connection more that cannot be had - refused, or not answered in time - no longer fails the
requests it was dialled for, or rests a member whose other connections serve: they wait for a stream there.

What waits past `max_connections` waited behind one connection's streams, whichever ended first elsewhere. The first stream that ends
on any of the member's connections takes the oldest request that waits, and one that closes makes room for another.

### Added: Alt-Svc in the asynchronous upstream client (2026-12-23)

M5's client, C4c's second half (RFC 7838). An origin says where its HTTP/3 is in its answers: Alt-Svc over any version, or
HTTP/2's ALTSVC frame. A raced member learns from both, on the worker that reads them and for all of them:

- another port of the origin's own host is dialled at once, in the background, and HTTP/3's requests move there when it opened,
  each with Alt-Used; `ma` counts less the answer's Age, 30 days at most. A place that failed is not tried again because the
  origin repeats itself; one it had not named before is;
- another host is the caller's to resolve: `on_alternative` in `httpasm_upstream_options` (now 112 octets) hears of it, and
  `httpasm_upstream_alternative` gives its address. TLS judges the certificate by the origin's name wherever the connection
  goes;
- `clear` ends HTTP/3 until the origin names it again. A 421 (Misdirected Request) over HTTP/3 forgets the alternative and sends
  its request again over TCP, whatever its method;
- `httpasm_upstream_network_changed` forgets what the machine's last network taught: alternatives that do not persist, and
  every failure;
- `httpasm_alt_svc_next` reads an Alt-Svc value one alternative at a time, for any program that wants to.

### Added: HTTP/3 raced against TCP in the asynchronous upstream client (2026-12-23)

M5's client, C4c's first half. A member marked `TLS | H3` (5) is spoken to in HTTP/3, or in what TLS over TCP chooses, HTTP/2
or HTTP/1.1; one marked `TLS | H2C | H3` (7) in HTTP/3 or HTTP/2, nothing lower. The first request finds out which, on one
address for TCP and UDP:

- both handshakes start at once, and TLS's ClientHello waits for QUIC's answer, which is due when TCP's own handshake is
  done: a quarter of the round trip that measured and 4 ms. An origin with HTTP/3 so answers a round trip sooner than over
  TCP and computes one handshake, not two; one without costs that first request these few milliseconds;
- what an upstream learned decides the next dials, on all its workers. Where HTTP/3 worked, QUIC dials alone, and TCP joins
  only when it takes half as long again as last time, after 250 ms at the latest. Where it failed, TCP carries everything for
  `quic_rest_ms` (new in `httpasm_upstream_options`, in the reserved word's place: 10 minutes by default, .NET's), then
  HTTP/3 is tried again in the background, no request waiting for it;
- an HTTP/3 connection that opens while TCP serves takes the requests from then on, and TCP's close as their streams end;
- HTTP/3's failure neither fails a request nor rests the member while TCP can carry it, nor TCP's while HTTP/3 does, and
  when both fail the error is TCP's. A request its server would serve over a lower version alone (H3_VERSION_FALLBACK) goes
  again over TCP.

`H2C | H3` without TLS is refused, as before.

### Fixed: a QUIC stream's last octets that waited for the idle timeout behind a lost probe (2026-12-23)

Both roles, on paths that lose many packets. Path MTU discovery sends a probe as large as the link may carry (RFC 8899). It
takes its octets of the congestion window as any packet does, but the probe timeout does not watch it, since its loss says
only that its size did not fit. With the window at its least, two datagrams, a lost probe left less room beside it than the
1,200 octets a sender waits for - and the acknowledgment it waited for could no longer come, everything else having been
acknowledged. A stream's last octets then stood until the idle timeout ended the connection. Now, with no acknowledgment on
its way, a datagram as large as the room goes, from 256 octets; with less room the data goes past the window on a probe
timeout, as RFC 9002 7.5 lets a probe go. Either one's acknowledgment finds the lost probe and gives its octets back. Of
144,000 simulated uploads with one datagram in three lost, 10 stood still before and none now.

### Added: HTTP/3 in the asynchronous upstream client (2026-12-23)

M5's client, C4a and C4b: `httpasm_upstream_*` speaks HTTP/3 (RFC 9114) over QUIC to a member marked
`HTTPASM_UPSTREAM_MEMBER_H3` (4) - by prior knowledge, its address's port UDP's -, inside a server's worker loops on epoll and
io_uring alike:

- each worker keeps one connection to the member, every request a stream on it; past the server's stream limit requests
  wait, or open more connections with `HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS` (16);
- answers whole or streamed, pushed or pulled; request bodies copied, lent, or uploaded in pieces of a known or unknown
  length; Expect: 100-continue; cancels, drains, response windows, retries of what the server did not process: each as
  over HTTP/2;
- a request's octets are read by QUIC where they lie until the server acknowledged them, not copied. An upload's piece so
  comes back an acknowledgment later than over HTTP/2, unless it is small (8 KiB at most), when it is copied and comes back at
  once (`httpasm_upstream_post_upload` says when).

`httpasm_upstream_options` gains `quic`, those members' QUIC configuration (96 octets now); `httpasm_quic_config_h3_client` fills
one with the library's own choices. For any caller of the QUIC core: `httpasm_quic_stream_detach` gives a lent buffer back
before its acknowledgment by moving what is unacknowledged to a copy, `httpasm_quic_streams_left` says how many streams may
open, `httpasm_quic_idle_timeout` the timeout in force; and a write whose octets lie in memory right behind the last write's
joins it, so many small writes from one buffer take one of `config.segments`.

### Fixed: a QUIC handshake that stood still behind its own data (2026-12-22)

Both roles, HTTP/3's clients above all. A client sends its Finished - the last message of the handshake - with a
congestion window of request data behind it, which the server can neither open nor acknowledge before it has that
message. Lost twice inside one recovery period, the Finished waited for room in a window that nothing could empty, with no timer
set, until the idle timeout ended the connection: the case RFC 9002's own pseudocode leaves without one. Now the probe
timeout covers it, and the probe passes the window (RFC 9002 7.5). A resuming client also keeps its timeout while only 0-RTT
packets are in flight, as RFC 9002 6.2.2.1 asks. Measured on 1,000 simulated connections that fill their window at once
and lose one datagram in seven each way: 10 of 500 full handshakes and 66 of 500 with 0-RTT stood still before, none
now.

### Added: `HttpAsmClientOptions.Http2ConnectionPerWorker` (2026-12-19)

The HTTP/2 connection model that lost the default in C3e's measurement (below), kept where it wins - the owner's pick,
"A public option": `true` gives every worker of the workers engine a connection of its own to an HTTP/2 origin, where
by default all of the origin's requests go to one worker's connection. Measured on four workers against
`SocketsHttpHandler`: 1 MiB answers 1.29 times faster (four threads read them, not one) at 20% more CPU an octet, and
more CPU a request than the default in every other scenario (1.59 times on small answers with many in flight). Default
`false`; no counterpart in `SocketsHttpHandler`. Footgun: an origin then sees one connection per worker, against RFC
9113 9.1's "SHOULD NOT open more than one".

### Changed: the client's HTTP/2, measured against .NET's (2026-12-19)

M5's client, C3e: `HttpAsmHandler` against `SocketsHttpHandler` over HTTP/2 found small requests (32 in flight)
costing 4.9 times .NET's CPU on one core - about a `sendto` and two context switches a request, where .NET's handler
writes about 25 requests' frames at once. Three changes, each measured, close it: small requests now cost 1.06 times
.NET's CPU on one core, and on four the new default 0.72 times it, where the old default cost 2.5 times:

| What | Where |
|---|---|
| A batch of posts settles each HTTP/2 connection it filled once - its HEADERS in one write, not one a request | the library |
| A client engine's workers (`HTTPASM_SERVER_NO_LISTEN`) run under `SCHED_BATCH`: a post's wake no longer preempts its poster | the library |
| A streamed post's HTTP/2 answer whose body came with its head - its stream's DATA right behind it in the same read, in one frame at most, the request's own content all gone - goes to `head()` whole, as an HTTP/1.1 answer does | the library |
| One HTTP/2 connection per origin by default (`HTTPASM_UPSTREAM_ONE_WORKER`): it cost less CPU than one per worker in every scenario measured on four workers (RFC 9113 9.1 asks it of a client) | HttpAsm.Net.Http |
| An origin carried on one worker holds `MaxConnectionsPerOrigin` whole there, not a worker's share | HttpAsm.Net.Http |
| An origin whose server chose HTTP/1.1 when offered h2 as well is spoken to in HTTP/1.1 from that answer on, offering `http/1.1` alone, as `SocketsHttpHandler` stops offering it h2 - its requests spread over the workers again | HttpAsm.Net.Http |

The per-worker model carried 1 MiB answers faster on four workers (four threads): the owner's pick made it a public
option, `HttpAsmClientOptions.Http2ConnectionPerWorker` (false by default; above).

### Changed: no post-handshake authentication on HTTP/2 (2026-12-19)

RFC 9113 9.2.3 in the TLS engine (M5's client, C3d step 1), both roles. A client refuses a post-handshake
CertificateRequest on a connection whose ALPN chose `h2` - `unexpected_message`, the connection failed - even
when its configuration offered `post_handshake_auth` (`HTTPASM_TLS_CLIENT_POST_AUTH`); after another protocol
it is answered as before. A server's `httpasm_tls13_request_certificate` refuses such a connection (-1,
nothing sent), as it refuses a QUIC one.

### Added: `HTTPASM_UPSTREAM_ONE_WORKER` (2026-12-19)

A new `httpasm_upstream_flags` member (M5's client, C3c step 3): every post of the upstream -
`httpasm_upstream_post`, `_post_borrowed`, `_post_streamed`, `_post_upload` - goes to one worker of the posting
server, a turn the upstream takes at its creation from a process-wide counter (upstreams made one after another land
on the workers in turn), modulo the server's worker count. An HTTP/2 member then sees one connection per upstream,
where without the flag each worker that posts keeps its own. `httpasm_exchange_send` stays on its exchange's worker.
HttpAsm.Net.Http sets it on its HTTP/2 upstreams by default since C3e's measurement (above).

### Added: the keep-alive PING, and .NET's HTTP/2 options in the `HttpClient` handler (2026-12-19)

An HTTP/2 upstream connection may ping (M5's client, C3c step 2): with `httpasm_upstream_options.ping_delay_ms` set,
one from which nothing came for that long sends a PING - while a stream is open, or always under the new flag
`HTTPASM_UPSTREAM_PING_ALWAYS` -, its payload a count (big-endian, 1 first), and one whose ACK does not come within
`ping_timeout_ms` (default 20000) breaks: its requests fail `-ETIMEDOUT`, or go again where a broken connection's
may (an idempotent request, no upload, whose answer had not begun, on a connection that had answered before). Only
the ping's own ACK ends the wait; a ping that went is awaited after the last stream ended too; pings never keep an
idle connection open. HTTP/1.1 connections never ping.

| `httpasm_upstream_options` before | Now |
|---|---|
| 80 octets, ending with `expect_timeout_ms` and `reserved` | 88 octets: `ping_delay_ms` and `ping_timeout_ms` between them (both 0: no pings) |

HttpAsm.Net.Http: .NET's HTTP/2 options, with .NET's names, defaults and checks, for the requests that may speak
HTTP/2:

| Option | Default | What it does |
|---|---|---|
| `HttpAsmClientOptions.EnableMultipleHttp2Connections` | false | opens more connections past the server's stream limit |
| `HttpAsmClientOptions.KeepAlivePingDelay` | infinite: no pings | the silence after which a connection pings (1 s or more) |
| `HttpAsmClientOptions.KeepAlivePingTimeout` | 20 s | how long a ping's ACK may take (1 s or more, or infinite) |
| `HttpAsmClientOptions.KeepAlivePingPolicy` | `Always` | whether idle connections ping too (`WithActiveRequests`: only those carrying a request) |

### Added: HTTP/2 in the `HttpClient` handler (2026-12-19)

`HttpAsmHandler`'s workers engine speaks HTTP/2 (M5's client, C3c step 1) for a request whose version and policy ask
for it, as .NET's `SocketsHttpHandler` reads them: over https for 2.0 under any policy, or 1.1 under
`RequestVersionOrHigher` - ALPN offering `h2` and `http/1.1` where a lower version is allowed, `h2` alone where it is
not -, and in the clear by prior knowledge for 2.0 under `RequestVersionExact` or `RequestVersionOrHigher`.
`HttpResponseMessage.Version` is the answer's own (2.0 over HTTP/2). An origin's requests of each kind (HTTP/1.1
alone, the server's choice, HTTP/2 alone) have connections of their own. A request for 3.0 is refused unless it may go
lower; the blocking engine sends a request that may go lower as HTTP/1.1 and refuses one that must be HTTP/2 (before
this every request above 1.1 that could not go lower was refused).

### Fixed: `:scheme` over TLS (2026-12-19)

An HTTP/2 request over TLS to an upstream member now carries `:scheme: https`; C3a step 4 sent `http` on every
connection, which Kestrel answers with RST_STREAM(PROTOCOL_ERROR) on every stream ("does not match the transport
scheme").

### Added: HTTP/2 to upstream members (2026-12-18)

A member marked `HTTPASM_UPSTREAM_MEMBER_H2C` (2) is spoken to in HTTP/2 in the clear by prior knowledge (httpasm.h,
"Upstreams"; M5's client, C3a step 1): each worker keeps one connection to it and sends every request for it as a
stream there - as many at once as the server's `MAX_CONCURRENT_STREAMS` allows, the rest waiting for a stream - its
head through HPACK, its content within the server's flow-control windows, its answer coming whole to `done()` at the
stream's end. Cancels reset the request's stream alone. Not yet: uploads and `CONNECT` (`-EOPNOTSUPP`), Expect:
100-continue waiting for the server, HTTP/2 over TLS (create refuses TLS with H2C).

(2026-12-19, C3a step 2) A streamed post's answer (`httpasm_upstream_post_streamed`) streams over HTTP/2 too:
`head()` names the stream at the answer's head, and the body comes from the stream's frames - pushed, or pulled
straight into the read waiting - with the same resumes, reads, fill reads, drains and cancels. The stream's window
(64 KiB) is granted back only as the reader takes octets, so a reader that waits holds its own stream's server alone,
and no response timeout. A body whose end or failure came while its reader waited keeps the octets held for it, then
the end. A drain resets the stream (RST_STREAM CANCEL) and gives status 1 at once, the connection kept.

(2026-12-19, C3a step 3) Each request's response timeout over HTTP/2 is its own, as over HTTP/1.1: a stream the
server stalls fails alone with `-ETIMEDOUT` (its stream reset with CANCEL) while the others go on, and a request
waiting for a stream fails `-ETIMEDOUT` once `response_timeout_ms` passed. A connection on which nothing at all came
for a stream's whole window is still taken for dead, whole. A new flag, `HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS`
(2, `httpasm_upstream_options.flags`; .NET's `EnableMultipleHttp2Connections`), opens another connection when every
one has its server's `MAX_CONCURRENT_STREAMS` open, within `max_connections` per member and worker; past that a
request waits on the shortest queue.

(2026-12-19, C3a step 4) HTTP/2 over TLS, its protocol chosen by ALPN. A member marked `HTTPASM_UPSTREAM_MEMBER_TLS`
speaks HTTP/2 when the upstream's TLS configuration offers `h2` and the server chooses it, HTTP/1.1 otherwise (.NET's
`RequestVersionOrLower` with 2.0); while the protocol is unknown its requests wait for one handshake rather than
dialling one each, and a server that chose HTTP/1.1 marks the member HTTP/1.1 on that worker. `TLS | H2C` (3), refused
by create until now, is HTTP/2 over TLS alone (`RequestVersionExact` 2.0): create takes it only when the
configuration offers `h2`, and a server that chooses anything else fails its requests with `-EPROTO`. Before this a
TLS member's server choosing `h2` failed the request with `-EPROTO`.

(2026-12-19, C3b) Request bodies over HTTP/2 beyond a whole one. An upload (`httpasm_upstream_post_upload`) to an
HTTP/2 member is a stream whose pieces go as DATA frames as they come: each copied into frames within the stream's
and the connection's windows and given back to `on_sent` once in them, the last piece's END_STREAM ending the body
(an empty DATA frame for an empty last piece). A known length goes as `content-length`; no `Transfer-Encoding` and
no chunked framing are sent. The answer may stream while its upload still goes; one that ends first resets the
stream with CANCEL and gives the pieces held back with `-ECANCELED`. A stream the server refused (REFUSED_STREAM,
or past GOAWAY's last stream id) goes again only while none of its pieces went back, else it fails `-ECONNRESET`.
Expect: 100-continue holds a whole body or an upload's pieces until the server's 100 or `expect_timeout_ms`; a
final answer first refuses the content, the stream reset with CANCEL at the answer's end and the connection kept,
where HTTP/1.1 closes it. Before this an upload to an HTTP/2 member failed with `-EOPNOTSUPP`, and an expectation's
content went at once.

### Added: streamed answers for posted requests (2026-12-18)

Six calls beside `httpasm_upstream_post` (httpasm.h, "Upstreams"; M5's client, phase C2):

| Call | What it does |
|---|---|
| `httpasm_upstream_post_streamed(server, upstream, request, body, length, flags, head, on_body, context)` | Posts a request whose answer streams: `head(context, stream, response, error)` on the worker as soon as the answer's head is whole - `stream` naming the body still on its way, or NULL when the whole answer came with its head (or the request failed) - then the body to `on_body(context, octets, length, status)`, status 0 more, 1 the end, below 0 the failure. `HTTPASM_UPSTREAM_STREAM_PULL` pulls the body read by read; without it the worker pushes it as it decodes it. `HTTPASM_UPSTREAM_STREAM_LENT` lends the request's body until the head instead of copying it. |
| `httpasm_upstream_resume(server, stream)` | A pushed body that `on_body` paused (a nonzero return) reads on. |
| `httpasm_upstream_read(server, stream, buffer, capacity, flags)` | Lends a buffer for a pulled body's next octets: a cleartext body of known length is read from the socket straight into it. With `HTTPASM_UPSTREAM_READ_FILL` the read is answered only once the buffer is full, the body ended or it failed: a body read whole into one buffer in one hand-off. |
| `httpasm_upstream_drain(server, stream, max, timeout_ms)` | Gives a body up before its end and keeps its connection when that is cheap: the worker reads the rest and drops it - no more than `max` of its octets, within `timeout_ms` - then returns the connection to its pool (`on_body`'s final status 1), or closes it: `-EMSGSIZE` past `max`, `-ECANCELED` for a body the close delimits, `-ETIMEDOUT` past the window. |
| `httpasm_upstream_post_upload(server, upstream, request, length, flags, head, on_body, on_sent, context, stream)` | Posts a request whose body follows it in pieces: framed by `length` (Content-Length; the pieces must add up to it, else `-EMSGSIZE`) or chunked for `HTTPASM_UPSTREAM_LENGTH_UNKNOWN`. `*stream` is the upload's handle at once, and the one `head()` names when the answer streams. The pieces are written in the order sent as they come, the connection waiting for nothing between them; the answer is read once the last one left. |
| `httpasm_upstream_send(server, stream, piece)` | Lends the upload's next piece - an `httpasm_upstream_piece` (`httpasm_struct_size` 104): its octets, length and `HTTPASM_UPSTREAM_PIECE_LAST` - from any thread, with no allocation; `on_sent(context, piece, status)` gives it back once its octets left, or with the upload's failure. |

A paused or idle stream reads nothing and looks at nothing: a reset that comes meanwhile is met when the caller reads
again, behind the octets the kernel holds. A cancel (`httpasm_upstream_cancel` with the same context) or the server's
stop ends a stream at once with that status in `on_body`. A streamed body is not bounded by the upstream's
`max_response`. No resume, read or drain may follow a stream's final status, and nothing may follow a drain.

HttpAsm.Net.Http: the workers engine hands a response over at its head and streams its body (the owner's pick of
2026-12-18, "Read-ahead + filled read", after measuring pushed and pulled bodies): the caller's reads go through a
256 KiB read-ahead, and HttpClient's own buffering (`GetByteArrayAsync`, `GetStringAsync`, a buffered `GetAsync`)
takes the body in fill reads of its length, up to 1 MiB each. A response disposed before its end is drained (the
owner's pick, "Drain, then reuse"), within two options of the handler's own with .NET's defaults:

| Option | Default | What it bounds |
|---|---|---|
| `HttpAsmClientOptions.MaxResponseDrainSize` | 1 MiB | the body's octets dropped to keep the connection; 0: none, the connection closed |
| `HttpAsmClientOptions.ResponseDrainTimeout` | 2 s | how long the drain may take, counted from the disposal |

HttpAsm.Net.Http: a request's content streams as it writes itself (the owner's pick of 2026-12-18, "The rest of C2")
- every content but `ByteArrayContent`, `StringContent`, `FormUrlEncodedContent` and `ReadOnlyMemoryContent`, whose
own memory is still lent whole. Its writes are gathered into pooled pieces lent to the worker, four out at most -
64 KiB at first, 1 MiB once the body outgrows that; a write of 1 MiB or more is lent as it is, from the writer's
memory, completing once the worker is done with
it; a content that ends inside its first piece, and the whole declared body written at once, go as one post. The
body is framed by the content's length, or chunked when it declares none; a content that writes other than its
declared length, or throws, fails its request with an `HttpRequestException`.

### Added: Expect: 100-continue for posted requests (2026-12-18)

A post whose request carries `HTTPASM_REQUEST_EXPECT_CONTINUE` and content - `httpasm_upstream_post`,
`_post_borrowed`, `_post_streamed`, `_post_upload` - sends its head alone, with `Expect: 100-continue`, and its body
once the server's 100 (Continue) came or the upstream's `expect_timeout_ms` passed (default 1000, as .NET's
`Expect100ContinueTimeout`). A final answer that comes first is the request's answer: the body is never sent, and the
connection closes after it. An upload hears when its body may come - `on_sent(context, NULL, 0)`, before any
piece's own - and, after a final answer first, gets its pieces back with `-ECANCELED`. Without content the flag is
dropped, as the request writer drops it; `httpasm_exchange_send` drops it always (an exchange's body is in hand).

| `httpasm_upstream_options` before | Now |
|---|---|
| 72 octets, ending with `lifetime_ms` and `flags` | 80 octets: `expect_timeout_ms` and `reserved` after them (`reserved` 0: create refuses anything else) |

HttpAsm.Net.Http: a request with `Headers.ExpectContinue` sends its head first under the workers engine, and its body
after the server's 100 or the handler's window - a content that is not one of the four kept types is serialized
only then, and never when the server answers first. The blocking engine sends no expectation.

| Option | Default | What it bounds |
|---|---|---|
| `HttpAsmClientOptions.Expect100ContinueTimeout` | 1 s | how long a request that expects 100 (Continue) holds its body for the server's word |

### Changed: one address type everywhere (2026-12-18)

The QUIC API's `httpasm_quic_address` is the library's one socket address, `httpasm_address`, and every API that
takes or reports where a peer is uses it: IPv6 beside IPv4 wherever only IPv4 was. A hard break, with no alias and
no old form; the layout of the address itself is unchanged.

| Before | Now |
|---|---|
| `httpasm_quic_address` | `httpasm_address`: 24 octets, `family` (2 `AF_INET`, 10 `AF_INET6`), `port` (host order), `scope_id`, `address[16]` (network order; an IPv4 address in the first four) |
| `httpasm_client_connect(uint32_t address, uint16_t port, uint32_t timeout_ms, int *error)` | `httpasm_client_connect(const httpasm_address *address, uint32_t timeout_ms, int *error)` |
| `httpasm_client_connect_tls(uint32_t address, uint16_t port, uint32_t timeout_ms, config, options, error)` | `httpasm_client_connect_tls(const httpasm_address *address, uint32_t timeout_ms, config, options, error)` |
| `httpasm_client_connect_quic(const httpasm_quic_address *address, ...)` | `httpasm_client_connect_quic(const httpasm_address *address, ...)` |
| `httpasm_quic_path`: `local`, `remote` of `httpasm_quic_address` | the same of `httpasm_address` |
| `httpasm_upstream_member`, 16 octets: `uint32_t address`, `uint16_t port`, `reserved0`, `flags`, `reserved1` | 32 octets: `httpasm_address address` (its port not 0), `flags`, `reserved` |
| `httpasm_exchange_peer(exchange, uint32_t *address, uint16_t *port)`: an IPv6 client -EAFNOSUPPORT, its address left out; either pointer may be NULL | `httpasm_exchange_peer(exchange, httpasm_address *peer)`: either family whole; a NULL `peer` is -EINVAL |
| `httpasm_tls_select_fn(void *context, uint32_t address, uint16_t port)`: IPv4 clients alone asked | `httpasm_tls_select_fn(void *context, const httpasm_address *peer)`: every client asked |
| `httpasm_proxy_tls_select(void *context, uint32_t address, uint16_t port)` | `httpasm_proxy_tls_select(void *context, const httpasm_address *peer)`: an IPv6 client fits no rule's IPv4 network, NULL |

A caller that connected to an IPv4 address:

```c
/* before */
httpasm_client *client = httpasm_client_connect(htonl(INADDR_LOOPBACK), 8080, 5000, &error);

/* now */
httpasm_address address;
memset(&address, 0, sizeof address);
address.family = AF_INET;                   /* or AF_INET6, the address's 16 octets and a link-local one's scope_id */
address.port = 8080;
uint32_t loopback = htonl(INADDR_LOOPBACK);
memcpy(address.address, &loopback, 4);
httpasm_client *client = httpasm_client_connect(&address, 5000, &error);
```

The connects and an upstream's create now refuse a family other than `AF_INET` and `AF_INET6` (-EAFNOSUPPORT,
-EINVAL) and a NULL address (-EINVAL). Unchanged, and not addresses of this kind: a server's listening addresses
(`address4`, `address6`, `scope_id`: two at once), a URL's IP literal (`httpasm_url`), the fetch's IPv4 policy and
answers (`httpasm_fetch_address_allowed`, `httpasm_fetch_result`), and a proxy access rule's network
(`httpasm_access_rule`, IPv4: an IPv6 client is still refused while any rule exists, and gets no X-Forwarded-For).

HttpAsm.Net.Http: `HttpAsmHandler` reaches IPv6 literals and names with IPv6 addresses only (it refused both before),
a name's IPv4 address still first when it has both.

### Fixed (2026-12-18)

- `httpasm_client_connect` called `calloc` and `malloc` with the stack 8 octets off the ABI's 16-octet alignment (its
  frame was five pushes and 40 octets); glibc's allocator never minded, a stricter one would. Its frame is checked at
  build time now, as the TLS connect's was.

### Added: `UseHttpAsm` (2026-12-18)

The package HttpAsm.Extensions.Http: `UseHttpAsm()`, `UseHttpAsm(Action<HttpAsmClientOptions>)` and
`UseHttpAsm(Action<HttpAsmClientOptions, IServiceProvider>)` on `IHttpClientBuilder`. A named or typed client's
primary handler becomes an `HttpAsmHandler`, one for the client's life (an infinite handler lifetime), disposed with
the service provider - IHttpClientFactory itself never disposes a handler it holds active.
