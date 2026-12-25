# Benchmarks

How HttpAsm is measured, and what the measurements say. Every figure here is dated, names what it was measured against,
and comes from a recorded run; the pages show where HttpAsm loses as well as where it wins.

## The machine

An Intel Core i9-13900K, under WSL2 (Ubuntu 24.04, Linux 5.15) on Windows 11, its performance cores at 2.9 GHz: v3,
with AES-NI, VAES, PCLMULQDQ, VPCLMULQDQ, the SHA extensions and GFNI, without AVX-512. Microbenchmarks run on one
thread pinned to one core; whole servers on 4 workers (HTTPS: one), the load generators on other cores of the same
host. Other machines, kernels and loads will move the numbers: compare figures within one run, never across runs.

## In one table

| Area | Against | Result (on the date of its run) |
|---|---|---|
| [HTTP whole servers](http.md) | nginx 1.24, h2o 2.2.5 | CPU per request: about half of nginx's over HTTP/1.1, a tenth pipelined, an eighth over HTTP/2 (2026-11-23) |
| [HTTP parsers](http.md#the-parsers) | picohttpparser, llhttp, nghttp2 | request heads: picohttpparser 1.03-1.58x faster (it checks almost nothing); response heads: level with it, 2.16x llhttp; HPACK decoding 2.23x nghttp2 (2026-11-26/27) |
| [HTTPS whole servers](tls.md#whole-servers) | nginx, h2o | full handshakes 3.56x less CPU than nginx; HTTP/2 3.80x nginx, 1.17x h2o (2026-12-01) |
| [TLS in process](tls.md) | OpenSSL 3.5.9 | handshakes 1.71-3.2x faster, records 1.17-1.72x (2026-12-01) |
| [QUIC](quic.md) | OpenSSL 3.5.9 | packet protection 1.23-8.2x; QUIC-mode handshakes 2.83-3.11x; HTTP/3's CPU per octet 1.70-2.06x HTTP/2's, the flagship goal not reached (2026-12-10); AF_XDP in copy mode 1.10x the kernel UDP's server CPU an octet, in a VM (2026-12-10) |
| [Cryptography](crypto.md) | OpenSSL 3.0.13, mlkem-native | most primitives faster; RSA-3072/4096 signing at parity (2026-11-27) |
| [Certificates](certificates.md) | OpenSSL 3.5.9 and 3.0.13 | path validation 2.1-3.5x, x509-limbo's whole suite 3.4x; a listed serial's CRL lookup 2.3x slower (2026-12-01/04) |
| [The HttpClient handler](httpclient.md) | .NET's `SocketsHttpHandler` | on one core, HTTP/3 1.2-6.8x less CPU per request, one long streamed answer 1.4x less on one machine and level on the other; HTTP/2 level on small answers, 1.5 and 1.4x less on large ones and 2.3 and 1.6x on uploads; HTTP/1.1 1.68x less on small ones (2026-12-23); large answers from far away three times as fast over HTTP/2, and up to 2.0 times over HTTP/3 (2026-12-24); a content flushed every 100 octets 31x to 64x less over HTTP/1.1, by the machine, and 50x over HTTP/2 (2026-12-26) |
| [Content codings](../architecture/codecs/content-codings.md#what-it-costs) | .NET's `GZipStream` and `BrotliStream`, libzstd | on one core of three processors with BMI2: gzip 1.4-1.8x less CPU on pages and 1.4-1.7x on small bodies; br 1.7-1.9x on both; zstd level with libzstd on pages (1.00-1.04x), 1.07-1.17x less on small bodies (2026-12-26); on one without BMI2 1.4x, 1.6x and 1.15x on pages (2026-12-25) |
| [The ASP.NET Core server](aspnetcore.md) | Kestrel | HTTP/1.1 3.07x less CPU per request; HTTP/2 and pipelined more than Kestrel in the default model (2026-12-05) |

## What benchmarks are not

A benchmark says how fast, on one machine, under one load. It proves nothing about correctness - that is
[Proof](../proof/index.md)'s - and nothing about other machines. The figures here are the reasons decisions were made
(see [Decisions](../architecture/decisions.md)), and the [Method](method.md) says why each can be trusted.
