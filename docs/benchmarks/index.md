# Benchmarks

How HttpAsm is measured, and what the measurements say. Every figure here is dated, names what it was measured against,
and comes from a recorded run; the pages show where HttpAsm loses as well as where it wins.

## The machine

An Intel Core i9-13900K, under WSL2 (Ubuntu 24.04, Linux 5.15) on Windows 11: v3, with AES-NI, VAES, PCLMULQDQ,
VPCLMULQDQ, the SHA extensions and GFNI, without AVX-512. Its performance cores ran at 2.9 GHz in November 2026 and at
4.0 GHz on 2026-12-29. Microbenchmarks run on one thread pinned to one core; whole servers on 4 workers (HTTPS: one), the
load generators on other cores of the same host. The HttpClient handler, the content codings and much of the ASP.NET Core
server are measured on others, which their pages name, and C# and assembly on four cores on this one and on a Xeon of 2013.
Machines, kernels, clocks and loads move the numbers: compare figures within one run, never across runs. The same server
answers 1.5 million HTTP/1.1 requests a second on this machine and 306,000 on that Xeon:
[A rate belongs to its machine](four-cores.md#a-rate-belongs-to-its-machine).

## In one table

| Area | Against | Result (on the date of its run) |
|---|---|---|
| [C# and assembly on four cores](four-cores.md) | Kestrel, .NET's `SocketsHttpHandler` | requests a second, four cores for either side. On the Core i9 (2026-12-29): an ASP.NET Core application 1.5x to 2.8x; HttpAsm's own server 12.5x over HTTP/3, small answers; `HttpClient` 1.0x to 1.5x on small answers, 1.0x to 2.2x on uploads of 1 KiB, 0.7x to 2.2x on answers of 1 MiB, 0.9x to 2.2x on uploads of them. On a Xeon of 2013 (2026-12-28 and 29): 1.9x to 2.4x; 11.1x; 1.4x to 2.9x, 1.4x to 2.7x, 0.8x to 1.7x and 1.0x to 2.0x |
| [HTTP whole servers](http.md) | nginx 1.24, h2o 2.2.5 | CPU per request: nginx takes 1.8x as much over HTTP/1.1, 10.0x pipelined and 8.7x over HTTP/2; h2o 3.0x, 15.3x and 5.8x (2026-12-29) |
| [HTTP parsers](http.md#the-parsers) | picohttpparser, llhttp, nghttp2 | request heads: picohttpparser 1.03-1.58x faster (it checks almost nothing); response heads: level with it, 2.16x llhttp; HPACK decoding 2.23x nghttp2 (2026-11-26/27) |
| [HTTPS whole servers](tls.md#whole-servers) | nginx, h2o | CPU beside HttpAsm's: a full handshake 3.6x with nginx and 4.1x with h2o, HTTP/2 5.5x and 1.3x, answers of 1 MiB 2.2x and 1.7x (2026-12-29) |
| [TLS in process](tls.md) | OpenSSL 3.5.9 | handshakes 1.71-3.2x faster, records 1.17-1.72x (2026-12-01) |
| [QUIC](quic.md) | OpenSSL 3.5.9 | packet protection 1.23-8.2x; QUIC-mode handshakes 2.83-3.11x; HTTP/3's CPU per octet 1.70-2.06x HTTP/2's, the flagship goal not reached (2026-12-10); AF_XDP in copy mode 1.10x the kernel UDP's server CPU an octet, in a VM (2026-12-10) |
| [Cryptography](crypto.md) | OpenSSL 3.0.13, mlkem-native | most primitives faster; RSA-3072/4096 signing at parity (2026-11-27) |
| [Certificates](certificates.md) | OpenSSL 3.5.9 and 3.0.13 | path validation 2.1-3.5x, x509-limbo's whole suite 3.4x; a listed serial's CRL lookup 2.3x slower (2026-12-01/04) |
| [The HttpClient handler](httpclient.md) | .NET's `SocketsHttpHandler` | on one core, each on two machines: over TLS, HTTP/1.1 1.9-2.0x less CPU on small answers, 1.3-1.9x on contents and 3.4-3.7x with a connection for each request; HTTP/2 1.1-1.2x less on small answers, 1.6-2.8x on answers and contents of 1 MiB; HTTP/3 1.4-8.4x less, streamed answers about level; one request at a time up to 1.6x more, but over HTTP/3 (2026-12-28); redirects, cookies, credentials, codings and proxies 1.2-4.2x less (2026-12-26); large answers from far away three times as fast over HTTP/2, and up to 2.0 times over HTTP/3 (2026-12-24); a content flushed every 100 octets 31x to 64x less over HTTP/1.1, by the machine, and 50x over HTTP/2 (2026-12-26) |
| [Content codings](../architecture/codecs/content-codings.md#what-it-costs) | .NET's `GZipStream` and `BrotliStream`, libzstd | on one core of three processors with BMI2: gzip 1.4-1.8x less CPU on pages and 1.4-1.7x on small bodies; br 1.7-1.9x on both; zstd level with libzstd on pages (1.00-1.04x), 1.07-1.17x less on small bodies (2026-12-26); on one without BMI2 1.4x, 1.6x and 1.15x on pages (2026-12-25) |
| [What a connection holds](http.md#what-a-connection-holds) | the library before 2026-12-27 | of the server's memory for an idle one, 0.5 KiB over HTTP/1.1 to 5.8 over HTTP/2 and TLS; 12.7 to 48.5 before. Over HTTP/3 48.9, and 197.0 before (2026-12-28) |
| [What a turn's order is worth](http.md#what-a-turns-order-is-worth) | the library before 2026-12-29 | in the next version, on one core: an ASP.NET Core application in the `Inlined` model takes 1.11x to 1.45x fewer cycles per request, a short handler in C over HTTP/1.1 5% fewer, and requests wait no longer than before (2026-12-29) |
| [The ASP.NET Core server](aspnetcore.md) | Kestrel | in the default model, on one core, on a Core i9-13900K (2026-12-29) and a Xeon of 2013 (2026-12-28): HTTP/1.1 2.95x and 1.93x less CPU per request, HTTP/2 3.54x and 2.38x less, pipelined HTTP/1.1 1.36x and 1.58x less; in the next version, on the Xeon, 3.58x less over HTTPS with HTTP/1.1, 4.31x with HTTP/2, and 13.3x over HTTP/3 (2027-01-01) |

## What benchmarks are not

A benchmark says how fast, on one machine, under one load. It proves nothing about correctness - that is
[Proof](../proof/index.md)'s - and nothing about other machines. The figures here are the reasons decisions were made
(see [Decisions](../architecture/decisions.md)), and the [Method](method.md) says why each can be trusted.
