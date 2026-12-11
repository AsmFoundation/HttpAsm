# Decisions

Every decision that shaped HttpAsm, by area, with its date. Where a measurement decided it, its numbers are
given; they were taken on one core of the development machine unless the row says otherwise (see
[Method](../benchmarks/method.md)).

## Scope

| Date | Decision |
|---|---|
| 2026-11-21 | **HTTP/1.1, HTTP/2 and HTTP/3**, as a complete HTTP networking library, client and server, with tests covering every requirement of their documents. |
| 2026-11-21 | **Each protocol to the fullest:** every feature the current documents specify, including those browsers dropped or never shipped - server push in HTTP/2 and HTTP/3, HTTP/1.1 pipelining. |
| 2026-11-21 | **TLS of its own, in assembly,** written from the RFCs and the X.509 and ASN.1 standards. |
| 2026-11-21 | **TLS 1.2 and 1.3, both roles,** within the bounds the documents set: RFC 8996 and RFC 9325 forbid 1.0 and 1.1, RFC 9325 requires 1.2 and prefers 1.3, RFC 9113 9.2 adds HTTP/2's rules for TLS 1.2, and QUIC is TLS 1.3 only (RFC 9001). |
| 2026-11-21 | **Maximum performance** is the guiding value. |
| 2026-11-23 | **Linux x64 only** until the protocols are complete. |
| 2026-11-23 | **Public from the first commit** at github.com/AsmFoundation/HttpAsm; nothing released (no tags, packages or releases) until decided. |
| 2026-11-26 | **TLS extensions beyond RFC 9846's own:** Encrypted Client Hello (RFC 9849, with HPKE, RFC 9180), ticket requests (RFC 9149), the key log (RFC 9850), certificate compression (RFC 8879: zlib, Brotli and Zstandard), delegated credentials (RFC 9345). |
| 2026-11-26 | **Revocation and transparency, the fullest option:** stapled OCSP and supplied CRLs; fetching by the library (CRL distribution points, OCSP, missing intermediates through AIA); Certificate Transparency (SCTs checked against a supplied log list and policy). |
| 2026-12-05 | **QUIC's extensions:** version 2 (RFC 9369) with compatible version negotiation (RFC 9368), greasing the QUIC bit (RFC 9287), unreliable datagrams (RFC 9221). Not now: multipath (RFC 10069) and HTTP/3's extensions (priorities, RFC 9218; ORIGIN, RFC 9412; WebSocket over HTTP/3, RFC 9220; HTTP datagrams, RFC 9297). |
| 2026-12-05 | **Congestion control: every RFC algorithm** - NewReno (RFC 9002), CUBIC (RFC 9438), HyStart++ (RFC 9406) and Careful Resume (RFC 9959) - with pacing and ECN, the default the one that measures best. BBR, an Internet-Draft, is not built. |

Open, not decided: where "complete" ends. The same documents define proxies, gateways and caches (all of
RFC 9111), and standards-track extensions surround them: WebSocket on all three versions, MASQUE,
priorities, ORIGIN, 103 Early Hints. Whether the fastest measured path wins when it is not HttpAsm's own
code (kTLS, a NIC's TLS offload) is open too.

## Documents

| Date | Decision |
|---|---|
| 2026-11-21 | **The official documents are the source of truth:** the RFC Editor's canonical files with their verified errata; ISO/IEC standards in their identical, free ITU-T editions (X.680 for ASN.1, X.690 for DER, X.509); NIST's FIPS for the cryptography. Only current documents count: obsoleted RFCs (7230 to 7235, 7540) are history. |
| 2026-11-25 | **TLS 1.3 is RFC 9846**, which obsoleted RFC 8446 in July 2026: the TLS 1.3 engine is written from it. |
| 2026-11-25 | **TLS 1.2 within today's bounds.** Its own documents are obsoleted, yet a current one requires it (RFC 9325 3.1.1: "Implementations MUST support TLS 1.2"). So TLS 1.2 is written from RFC 5246, 7627 and 8422 within RFC 9325 (as RFC 9852 updates it), RFC 10015 (no finite-field Diffie-Hellman or RSA key exchange), RFC 9155 (no MD5 or SHA-1 signatures) and RFC 9851 (TLS 1.2 is feature-frozen): ECDHE with AEAD cipher suites alone. |
| 2026-11-25 | **Post-quantum key exchange:** RFC 10024's X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 over ML-KEM (FIPS 203), and RFC 9963's code points for RSASSA-PKCS1-v1_5 in TLS 1.3. |

## Architecture

| Date | Decision |
|---|---|
| 2026-11-23 | **A sans-I/O core driven by per-core loops** (see [Architecture](index.md)). |
| 2026-11-23 | **Consumers: .NET's standard interfaces first** - an ASP.NET Core server (built) and an `HttpClient` handler (not built) - with C, Python and native consumers in mind: all bind to one C ABI. |
| 2026-11-23 | **Shared source, separate code** between the HTTP versions, kept because the measurement found no cost: 4.11 µs per HTTP/1.1 request built without HTTP/2, 4.13 with it, where the A/A control differs by more (see [Sharing](sharing.md)). |
| 2026-11-25 | **Harden and accelerate everything, then TLS and certificates to completion:** every requirement tested from every angle, security included; CPU tiers chosen at run time with a complete fallback (see [CPU tiers](cpu-tiers.md)). |
| 2026-11-26 | **Timeouts are windows**, judged when they end: nothing in progress closes; a transfer that keeps `min_data_rate` (240 octets a second, Kestrel's) gets another window; HTTP/2 streams are judged one by one (see [Timers and timeouts](engine/timers.md)). |
| 2026-11-23 | **epoll is the default backend, io_uring on request:** io_uring as built cost 5.10 to 5.46 µs of server CPU per HTTP/1.1 keep-alive request against epoll's 4.99, and was never cheaper in five interleaved rounds; pipelined and over HTTP/2 the two were within the noise (Linux 5.15). |
| 2026-12-07 | **Teardown is tested under glibc's checked allocator:** found by a double free the plain allocator let pass with the suite green. |
| 2026-12-07 | **The server listens on IPv6** beside IPv4. Which families listen: the flags when set; else each family whose address is set; else both, IPv6 left out only where the kernel has none - so a server told 127.0.0.1 never listens on every IPv6 interface. |
| 2026-12-07 | **A UDP socket leaves its SO_REUSEPORT group before it closes** (bound to an interface index no interface has), so a forked child holding a copy takes no share of the port's datagrams after the server stops. **Workers' structures are whole cache lines**, their array 64-aligned: odd workers once sat 4 octets off alignment, and their atomic operations split cache lines. |
| 2026-12-08 | **epoll stays the default with QUIC:** QUIC's small requests cost the same on both (1.04 µs against 1.08 and 1.02); its 1 MiB answers cost io_uring 7-12% less of the server's own work, and 21-25% less on loopback with a load that sleeps - most of that the load's wake-ups, which loopback charges to the sender - while TCP stays 6-9% cheaper on epoll (4.30 µs against 4.67 and 4.58). A server whose traffic is mostly large answers over QUIC asks for io_uring. io_uring with a receive operation kept armed on each slot lost by 38-47% and was not kept; multishot receives into provided buffers need Linux 6.0 and stay to be measured. |
| 2026-12-08 | **io_uring removes a connection's poll with an asynchronous cancel,** sent again when the kernel answers `-EALREADY`: the removal operation, its answer unread, left a writer's poll armed in 15 of 640 stress runs, keeping a closed connection's socket open. |
| 2026-12-09 | **A server never joins another socket's SO_REUSEPORT group on its UDP port.** A stopping server keeps its UDP sockets through its grace, and a new server on that port joined their group: the kernel handed a share of new clients' datagrams to the stopping one (4 of 8 handshakes unanswered). Each start now probes the port first; a port-0 start takes another port, a named port fails with `-EADDRINUSE` until the stop ends. |

## QUIC and HTTP/3

| Date | Decision |
|---|---|
| 2026-12-05 | **The datapath is the kernel's UDP, batched** - GSO and GRO, packet protection a burst at a time, pacing, ECN, DPLPMTUD - **then AF_XDP** as an opt-in path that needs root (built in milestone 4's step 11: the rows of 2026-12-10). The flagship goal: HTTP/3 at or below HTTP/2 over TLS's CPU per octet. |
| 2026-12-05 | **Datagrams find their worker by connection ID:** each ID names the worker that owns its connection, and a classic BPF program on the SO_REUSEPORT group steers by it - unprivileged, where eBPF would need root. A stray datagram goes to its owner through a per-worker ring. |
| 2026-12-05 | **The architecture of QUIC, HTTP/3 and push approved** after a design review of six pages: the stack, the transport, TLS inside QUIC, recovery and congestion control, the datapath, HTTP/3 with push and the client. |
| 2026-12-07 | **CUBIC with HyStart++ is the default congestion controller,** by "the default is the one that measures best": a deterministic network simulator ran every controller and slow start on 216 cells (rate, round trip, loss, queue depth, competition; 2,592 runs). CUBIC with HyStart++ reached 0.986 of each cell's best, NewReno 0.857. The same work made a connection's packets in flight the caller's to size (`config.flight`, 256 by default), once the simulator found the window held at 256 packets. |
| 2026-12-07 | **hq-interop is the server's first application over QUIC:** HTTP/0.9 over QUIC, through the same handlers, deferral and rings as HTTP/1.1 and HTTP/2. It proved the datapath end to end before HTTP/3, and it is what the QUIC interop runner speaks in its transport cases. |
| 2026-12-07 | **QUIC's server options need a QUIC configuration:** a Retry or a connection cap set without one fails create, rather than let a caller believe it is in force. |
| 2026-12-08 | **QPACK's encoder writes the static table alone by default:** every field section stands by itself and never blocks a stream. The dynamic table, Huffman strings and indexing rare fields are the caller's flags. **QPACK's decoder refuses what no correct encoder writes:** a Required Insert Count larger than its section needs (RFC 9204 2.2.1's MAY, taken); an integer past 62 bits in a section is a stream error of its own; a full decoder-stream queue refuses with nothing done, so no acknowledgment is ever dropped. |
| 2026-12-08 | **HTTP/3's stream reader reads a stream from its first octet,** a unidirectional stream's type included, so the codec itself judges a stream's header and its end. **HTTP/2's and HTTP/3's request rules are one text** (see [Sharing](sharing.md)). |
| 2026-12-08 | **A server advertises HTTP/3 once per HTTPS connection,** on its first final answer (`Alt-Svc: h3=":PORT"; ma=86400`): on every answer it cost each HTTPS answer 4-8% more server CPU; once per connection, nothing an A/A control tells apart. HTTP/2 sends the field, not RFC 7838's ALTSVC frame, since curl reads only the field. `HTTPASM_SERVER_NO_ALT_SVC` turns it off (see [Alt-Svc](http/alt-svc.md)). |
| 2026-12-09 | **From the second probe timeout in a row, a PTO's probes carry each stream's head of line.** Found as an HTTP/3 upload stall in CI (runs 48148525124, 48194778843, 48320160478; reproduced 23 times in about 250 local runs, then 0 in 400 after the fix): see [The HTTP/3 upload stall](../articles/upload-stall.md). |
| 2026-12-10 | **The pacer's bursts pass the initial window only on a path under 1 ms of smoothed RTT,** chosen from four measured options. There a burst may hold 1 ms of the pacing rate, 65,535 octets at most - Linux TCP's own burst size - as RFC 9002 7.7 lets a sender that knows the path can absorb it. On loopback (1 MiB answers, four workers) the server's CPU fell from 1.636 ns an octet to 0.861, its throughput rose from 1,625 to 3,486 MB/s, and HTTP/3's CPU against HTTP/2's from 3.72-3.93 times to 1.70-2.06. The same rule on every path took a simulated 1 Gbit/s, 20 ms path with a shallow queue from 891 Mbit/s to 231, so wide-area paths keep the initial window. |
| 2026-12-10 | **The receiver acknowledges every second ack-eliciting packet,** as RFC 9000 13.2.2 says it SHOULD: acknowledging every tenth measured nothing (1.008 and 0.983, inside the A/A control's spread), since a receiver that reads a GSO train whole already acknowledges once a read. |
| 2026-12-10 | **A send call's 1-RTT packets get their header protection a burst at a time:** each packet is sealed as it is written, and the call's end masks them all, eight samples side by side. A mask per packet cost 4.8% of a 1,445-octet seal, the batched masks 1%. `httpasm_quic_seals` gives callers the same. |
| 2026-12-10 | **QUIC's receive path opens length-obliviously** (RFC 9001 9.5): two passes, the tag first, then the decryption after the verdict, so no unauthenticated plaintext is ever written and the AEAD drivers TLS shares stay untouched. With each pass made fast, AES-128-GCM costs 302 ns against the earlier 249 at 1,200 octets, and 133 against 118 at 50 (OpenSSL 3.5.9's open: 378 and 173). ChaCha20-Poly1305's verifier cannot hide Poly1305 under ChaCha20's rounds, so its pass was latency-bound (1,466 ns against 1,149); Poly1305 four blocks a step in AVX2 made it 1,267 against 1,144 (OpenSSL: 1,412). The length-oblivious open beats OpenSSL's open in both suites. |
| 2026-12-10 | **AF_XDP is built whole, opt-in, for zero-copy NICs only** (the owner's pick of three after a prototype's measure): in copy mode, the only mode veth and virtio-net have, its sends cost 5.5 times the kernel UDP's CPU per octet (GSO's trains lost) and its receives 10% less. So a start on a NIC without zero-copy fails; copy mode is the tests' alone, behind a test-only flag; the speed with zero-copy stays unmeasured, and nothing is claimed. It is tested in a Debian VM on the worker machine, two network namespaces over veth, and on CI's runners. |
| 2026-12-10 | **On AF_XDP a connection is the worker's whose queue its first Initial came on**, not the worker its ID names: the NIC's hash keeps a flow on one queue, so the connection's datagrams come straight to its worker. Found by the first run with 8 workers on 4 queues: a connection named past the queues answered through the kernel's UDP, and three datagrams in four were copied from worker to worker. Only a peer that moves is handed over. |
| 2026-12-11 | **The QUIC client keeps preferring version 1:** it starts in version 1 and offers version 2, listing version 1 first. A server that follows the client's preference stays in version 1, so the QUIC interop runner's version 2 case fails against four servers; a caller setting to prefer version 2 was offered and not taken. |
| 2026-12-11 | **The interop image keeps the library's hybrid key share**, X25519MLKEM768 with X25519, whose ClientHello takes two datagrams, so the interop runner judges what HttpAsm ships; an image offering X25519 alone is measured beside it on the cases that failed under loss and in 0-RTT. Measured the same day: under the runner's loss and corruption, X25519 alone left 11 of 500 handshakes timed out and the hybrid 82, and in 0-RTT it passed against two of three servers where the hybrid passed against none (see [Interop](../proof/interop.md)). |
| 2026-12-10 | **AF_XDP takes only the frames to the server's own addresses:** its XDP program compares each frame's destination with the address the server listens on (32-bit compares: a 64-bit one would sign-extend the constant), and create refuses AF_XDP for a server on 0.0.0.0 or ::. Without that, a host that forwards traffic - a router, a container host - would hand the server others' datagrams to its port, and the server would answer them from those hosts' addresses. A frame to another station's MAC is refused as the kernel refuses it. |

## The ASP.NET Core server

| Date | Decision |
|---|---|
| 2026-12-05 | **An ASP.NET Core server that replaces Kestrel entirely, mimicking it,** with three execution models: SinglethreadDecoupled (the workers do the network side, .NET runs the app), Inlined (on the worker until the first `await`, then the thread pool, as under Kestrel) and Singlethread (every `await` back on the worker; not available yet). |
| 2026-12-05 | **Load is refused in assembly, before .NET sees the request:** HTTP/1.1 answers 503 (or 429 with Retry-After), an HTTP/2 stream is reset with REFUSED_STREAM. A route registry giving each route its model, limit and priority is planned. |
| 2026-12-05 | **Kestrel's settings, mirrored:** HttpAsm's own options class with Kestrel's names and defaults, reading the same configuration keys; where HttpAsm cannot serve, the start fails with an error naming the fix. |
| 2026-12-06 | **SinglethreadDecoupled runs on the library's rings,** decided by measurement among five hand-off designs (queues, the thread pool directly, the rings, a bounded channel, a semaphore with a counter), per request and in batches: each worker publishes its requests into its own ring and never calls .NET; one .NET thread per worker takes them and runs each until its first `await` - or the thread pool runs it, when the app asks (`OffloadToThreadPool`). On one core, Kestrel's CPU per HTTP/1.1 request is 3.07 times its (2.57 with `OffloadToThreadPool`); over HTTP/2 and pipelined HTTP/1.1 it costs more than Kestrel (Kestrel's is 0.88 and 0.41 times its), where Inlined is the cheaper model (1.69 and 0.97). Inlined stays beside it. |
