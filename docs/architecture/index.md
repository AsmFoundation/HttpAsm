# Architecture

HttpAsm is three layers: a protocol core that does no I/O, drivers that feed it from sockets, and the
surfaces programs call it through. Every surface binds to one C ABI.

```text
 Surfaces    the C ABI (httpasm.h) · NASM (httpasm.inc) · .NET (an HttpClient handler, an ASP.NET Core server)
                 all bind to the one C ABI of libhttpasm.so
 Drivers     our per-core loops (epoll; io_uring on request)
             or none (the core called directly: tests, hosts that own their sockets)
             [planned: the host's loop driving ours through one waitable descriptor]
 Core        no I/O, no system calls, no allocation: bytes in, bytes and events out,
             in the caller's buffers -
             HTTP/1.1 · HTTP/2 + HPACK · HTTP/3 + QPACK · QUIC · TLS 1.3 and 1.2 ·
             certificates · cryptography · codecs
```

## The core

`src/HttpAsm.Core` is a freestanding project, which can refer to no C library code. A test reads its objects and its sources
besides: no object uses a name that the core does not define itself, and no source has a system call. Its state
lives in memory the caller provides, and its output goes into the caller's buffers. Each protocol is a
codec or an engine over byte buffers - a TLS connection, a QUIC connection, an HTTP/3 stream reader - so
the same code serves the library's own loops, a host's loop and a test that hands it bytes.

| Folder | What it holds |
|---|---|
| `semantics/` | HTTP's shared rules: field names and values, the known fields, URLs and where a redirect leads, IPv6 addresses, cookies, authentication, the tables computed from the grammar |
| `h1/`, `h2/`, `h3/` | Each HTTP version's framing: requests, responses, chunked bodies; HTTP/2's request view; HTTP/3's frames and request rules |
| `hpack/`, `qpack/` | Field compression for HTTP/2 and HTTP/3 |
| `quic/` | QUIC's transport: integers and packets, frames, the connection, streams and flow control, IDs and paths, loss recovery, congestion control, packet protection, the key update, the steering program |
| `tls/` | TLS 1.3 and 1.2: the record layers, the key schedules, the engines both ways, extensions, ECH, compression, delegated credentials, tickets and the replay filter, QUIC's mode |
| `asn1/` | ASN.1, DER and PEM, keys, X.509 and its extensions, names, signatures, CRLs, OCSP, trust and CRL stores, path building and validation, service identity, Certificate Transparency, PKCS #12 and PKCS #7 |
| `crypto/` | Hashes, MACs and KDFs, AES, GCM and CBC, ChaCha20-Poly1305, the curves, RSA, ML-KEM, HPKE, the legacy ciphers |
| `compress/` | DEFLATE and zlib, Brotli, Zstandard, the content codings' decoder, and their checksums |
| `net/` | The messages of a SOCKS handshake, and AF_XDP's frames and program |
| `cpu/` | The CPU detection behind every tier |

## The library

`src/HttpAsm` is `libhttpasm.so`. It holds the C ABI, the Linux drivers and everything that needs the
operating system: the server and its workers, the client, UDP and the io_uring backend, timers, the trust
stores' loading from files, fetching for revocation and online verification, randomness, the CPU tiers'
choice at load. A symbol map exports `httpasm_*` and nothing else; the core's internal symbols are `ha_*`
and hidden.

The core allocates nothing. The library's server and client do: a server its workers and their
connections, a client its connection's buffers - each sized by the options it was created with.

## The ways in

Who owns the loop decides how a program uses HttpAsm:

1. **Our loops call the program's handlers inline.** A server starts one worker per CPU, and each request
   reaches the handler on the worker that read it: no thread switch, no copy into another structure. The
   fastest path.
2. **The core with no loop at all.** A program, or a test, hands the codecs and engines bytes and takes
   bytes and events back: the HTTP/1.1 parser, HPACK and QPACK, the TLS engines (`httpasm_tls13_*`,
   `httpasm_tls12_*`), a QUIC connection (`httpasm_quic_*`), HTTP/3's stream reader. The program owns the
   sockets, the clock and the random source.

A third way, a host's own event loop driving ours through one waitable descriptor, is part of the design and
not built.

A server delivers its requests in one of two ways, chosen when it is created:

- **a handler**, called on the worker that read the request;
- **rings**: every request is deferred and published into its worker's ring at the end of the worker's turn,
  for one thread per worker to take in batches (`httpasm_ring_take`). The worker never calls the program,
  so nothing the program does (a garbage collection, a blocked thread) holds up accepting, handshakes,
  parsing or refusals. The ASP.NET Core server takes its requests this way (see
  [Workers](engine/workers.md)).

## The workers

- **One worker per CPU, sharing nothing.** A server starts as many workers as the CPUs its process may run
  on (its affinity mask), unless told a number. Each worker has its own listening sockets in the port's
  SO_REUSEPORT group, and owns its connections, timers and memory. The workers are not pinned: the kernel
  schedules them.
- **Idle means asleep.** A worker sleeps in the kernel until a completion arrives or its nearest timer falls
  due: no ticks, no spinning.
- **Answers now, or later from any thread.** A handler answers at once, or defers the request and answers it
  from any thread, which wakes the owning worker.
- **Each thing that a client is waited for has its time,** over HTTP/1.1 and HTTP/2: a handshake, the next request, the rest of
  a head, a content, that it takes its answer. A transfer that keeps its pace takes as long as it needs (see [Timers and timeouts](engine/timers.md)).

## The kernel

Linux 5.15 is the oldest kernel the whole suite runs on (WSL2's, where HttpAsm is developed and measured);
CI runs it on GitHub's Ubuntu runners, on a newer one. The io_uring backend needs 5.13, and a server falls
back to epoll, worker by worker, wherever the kernel refuses a ring. QUIC's datapath is the kernel's UDP,
batched (receives a batch of GRO messages at a time, sends each connection's burst as one GSO train), and
datagrams find their worker through a classic BPF program on the port's SO_REUSEPORT group, which needs no
privilege (see [The datapath](quic/datapath.md)). In a gVisor sandbox the same library runs over a kernel that does
less and says less ([The system](../guide/configuration.md#the-system)).

## The surfaces

- **C:** `httpasm.h`, every call documented with its contract (see [Reference](../reference/index.md)).
- **NASM:** `httpasm.inc`, the same calls for assembly programs.
- **.NET:** `HttpAsm.AspNetCore.Kestrel`, an ASP.NET Core server that replaces Kestrel and serves an app
  unchanged on HttpAsm's workers (see [ASP.NET Core](../guide/aspnetcore.md)), and `HttpAsm.Net.Http`, an
  `HttpClient` handler that carries an application's requests over them (see [HttpClient](../guide/httpclient.md)).
