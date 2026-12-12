# HttpAsm design

HttpAsm is a complete HTTP networking library in x86-64 assembly: HTTP/1.1, HTTP/2 and HTTP/3,
with QUIC and TLS of its own, as both client and server. It is built from the official documents,
and maximum performance is its guiding value. It belongs to the AsmFoundation family, next to
KvAsm, GrpcAsm and AsmSdk, and builds with [AsmSdk](https://asmfoundation.github.io/AsmSdk/).

This file is the single plan: the decisions, the architecture and the milestones. It changes as
decisions are made. Evidence (measurements, test reports) lives next to the code that produced
it.

**Status (2026-12-11):** in development. M1 is complete, and so are phase H (M1's code hardened
and accelerated), M2 (crypto and TLS 1.3: the engine both ways, HTTPS on both backends, and
its proof - the registry gate, RFC 8448's traces, BoGo, tlsfuzzer, interop, the fuzzing
campaign, the benchmarks against OpenSSL, nginx and h2o), M3 (TLS 1.2 and certificates) and M4
(QUIC, HTTP/3, QPACK and server push, and its proof - the registry gate, h3spec, the QUIC interop
runner in both roles, browsers and curl over HTTP/3, the fuzzing campaign, the benchmarks against
nginx, h2o, quiche, ngtcp2, OpenSSL and msquic; section 7). By the owner's order the work pauses
after M4, as it did after M3. The ASP.NET Core server that
replaces Kestrel (`HttpAsm.AspNetCore.Kestrel`, M5's server) has its P0 done (section 7, "M5's
server, pulled forward"): built for whole bodies, measured on one core (Inlined and
SinglethreadDecoupled's rings 2.7-3.2x cheaper than Kestrel on HTTP/1.1), the owner's pick kept.
Working on Linux x64:
- the server: HTTP/1.1 and HTTP/2 (h2c with prior knowledge, h2spec 146/146) on one port, and
  HTTP/3 over QUIC on the same port's UDP (h3spec: 83 of its 86 cases run, none failing),
  per-core workers on epoll (io_uring on request; epoll measured as cheap or cheaper; AF_XDP for
  QUIC on request, on NICs with zero-copy), handlers that answer at once or later from any
  thread, server push on HTTP/2 and HTTP/3;
- the client: one blocking HTTP/1.1 connection, or one HTTP/3 connection over QUIC with many
  requests at once, sessions and 0-RTT;
- TLS 1.3 (M2) on our own cryptography: the engine as server and client (sans-I/O: the
  caller's memory, random source and clock), HTTPS in the server on both backends and in the
  client, resumption and 0-RTT, post-handshake authentication, ECH, certificate compression,
  delegated credentials, the post-quantum hybrid groups; whether a certificate is to be trusted
  is the caller's, or (M3) the engines' with a trust store in the configuration (path
  building, RFC 5280's validation and, on request, its profile, RFC 9525's identity: M3 steps 6f
  and 6g; revocation by the configuration's CRLs: 7a);
- M3 (section 7): TLS 1.2's PRF, 3DES and RC2 (PKCS #12's legacy files), the DER and PEM writers,
  certificates' names and extensions, CRLs, PKCS #12 files, signatures under X.509's algorithms,
  trust stores, path validation and building, service identity, the engines validating,
  x509-limbo's 9,807 cases with the differential against OpenSSL's verdicts, CRL stores with
  RFC 5280 6.3's revocation in path validation (7a), and OCSP - responses read and judged in path
  validation before the CRLs, requests written (RFC 6960, 9654, 9919: 7b);
- M4 (section 7): QUIC versions 1 and 2 (RFC 9000, 9001, 9002, 9368, 9369) as server and client -
  streams, flow control and DATAGRAM frames, connection IDs, migration and DPLPMTUD, loss
  recovery, congestion control (CUBIC with HyStart++ by default, NewReno, Careful Resume for a
  server's sending), ECN, key updates, 0-RTT, greasing the QUIC bit, and RFC 9001 9.5's
  length-oblivious open; HTTP/3 (RFC 9114) and QPACK (RFC 9204) both ways, and Alt-Svc
  advertising HTTP/3 on HTTPS connections;
- the codecs: HTTP/1.1 both ways, chunked bodies, HPACK, HTTP/2's request rules;
- `specs/` with the requirement registry and the tables generated from the RFC files;
- the C ABI and the .NET tests that trace requirements, with the registry gates of M1 to M4
  passing (every row of their documents proven or deferred with a reason); benchmarks against
  nginx and h2o, and over HTTP/3 against quiche, ngtcp2, OpenSSL and msquic too.

Nothing is released.

## 1. Decisions

The owner's decisions, from the brainstorm of 2026-11-21 to 2026-11-23:

| Date | Decision |
|---|---|
| 2026-11-21 | **Scope:** HTTP/1.1, HTTP/2 and HTTP/3, as a complete HTTP networking library, with tests covering every spec. |
| 2026-11-21 | **Each protocol to the fullest:** every feature the current documents specify, including the ones browsers dropped or never shipped (server push in HTTP/2 and HTTP/3, HTTP/1.1 pipelining). |
| 2026-11-21 | **The official documents are the source of truth:** the RFC Editor's canonical files with their verified errata; ISO/IEC standards where they apply (X.509 = ISO/IEC 9594-8, ASN.1 = ISO/IEC 8824-1, DER = ISO/IEC 8825-1, read in their identical, free ITU-T editions); NIST FIPS for the crypto. Only current documents count: obsoleted RFCs (7230-7235, 7540) are history, and what the current ones deprecate is handled as they say. |
| 2026-11-21 | **TLS of our own, in assembly,** written from RFC 8446 and the X.509/ASN.1 standards. |
| 2026-11-21 | **TLS compatibility: TLS 1.2 and 1.3,** client and server, within the bounds the documents set: RFC 9325 and RFC 8996 forbid 1.0 and 1.1, RFC 9325 requires 1.2 and prefers 1.3, RFC 9113 section 9.2 adds HTTP/2's TLS 1.2 rules, and QUIC is 1.3 only (RFC 9001). |
| 2026-11-21 | **Maximum ("ultra") performance** is the guiding value. The benchmarking suite that covers the field comes later. |
| 2026-11-23 | **Home:** github.com/AsmFoundation/HttpAsm, public from the first commit; commits go to main; no tags, packages or releases until the owner decides. |
| 2026-11-23 | **Platforms: Linux x64 only** until the protocols are complete. |
| 2026-11-23 | **Architecture: a sans-I/O core driven by per-core loops** (section 3). |
| 2026-11-23 | **Consumers: .NET's standard interfaces first** (an ASP.NET Core server, an `HttpClient` handler). The design must be ready for a C API, Python and native consumers too: all of them bind to one C ABI. |
| 2026-11-23 | **Shared source, separate code** between the HTTP versions (section 4). |
| 2026-11-23 | **Milestone 1: the shared semantics + HTTP/1.1 + HTTP/2** (section 7). |
| 2026-11-25 | **Next: harden and accelerate everything built so far, then M2 and M3 to full completion.** Every requirement is tested from every angle, security included; extreme single-thread performance through CPU acceleration (SIMD: SSE, AVX2, AVX-512, and the AES, carry-less multiply and SHA instructions), chosen at run time, with a complete fallback (section 7, phase H). |
| 2026-11-26 | **TLS extensions in M2/M3, beyond RFC 9846's own:** Encrypted Client Hello (RFC 9849, with HPKE, RFC 9180), ticket requests (RFC 9149), SSLKEYLOGFILE output (RFC 9850), certificate compression (RFC 8879: zlib, brotli and zstd), delegated credentials (RFC 9345). |
| 2026-11-26 | **Revocation and transparency, the fullest option:** stapled OCSP and supplied CRLs, fetching by the library (CRL distribution points, OCSP, missing intermediates through AIA), and Certificate Transparency (SCTs checked against a supplied log list and policy). |
| 2026-12-05 | **An ASP.NET Core server that replaces Kestrel entirely, mimicking it** (`src/HttpAsm.AspNetCore.Kestrel`; designed in a brainstorm, section 7, "M5's server, pulled forward"), with **three execution models:** **Singlethread** (the handler and every `await` on the asm worker that read the request), **SinglethreadDecoupled** (the workers do the network side, .NET's thread pool runs the app) and **Inlined** (inline on the worker until the first `await`, then the thread pool, as under Kestrel). |
| 2026-12-05 | **Refusing load, in assembly before .NET sees the request:** a count of requests in flight; past it, HTTP/1.1 is answered 503 (the default) or 429 with Retry-After, and an HTTP/2 stream is reset with REFUSED_STREAM. A **route registry** in the workers gives each route its model, limit and **priority lane**, answers fixed routes without .NET, and hands .NET its endpoint already matched. |
| 2026-12-05 | **SinglethreadDecoupled's hand-off is decided by measurement:** ConcurrentQueue pumps, the thread pool directly, native rings, a bounded `Channel<T>`, and a SemaphoreSlim coupled with an `Interlocked` count and a ConcurrentQueue "with large prefill", delivered per request or in batches per loop turn, built behind one interface and kept by paired rounds against Kestrel. |
| 2026-12-06 | **SinglethreadDecoupled runs on the native rings** (P0's measurements, section 7): each worker publishes its turn's requests into its own ring and never calls .NET, and **its taker thread runs each request until its first `await` by default**, the thread pool (Kestrel's semantics) when the app asks for it (`OffloadToThreadPool`, per route once the route registry comes); **Inlined stays beside it**. The per-request .NET hand-offs and batch delivery are deleted. Overload is refused with `httpasm_exchange_refuse`: HTTP/1.1 503 or 429 with Retry-After, HTTP/2 REFUSED_STREAM. |
| 2026-12-05 | **Kestrel's settings, mirrored:** HttpAsm's own options class, not sealed, with Kestrel's names and defaults, reading the same "Kestrel" configuration keys and honouring the public settings made through `ConfigureKestrel`; no Kestrel internal member is read. **Where HttpAsm cannot serve** (another OS or CPU, connection middleware, named pipes...), the start fails everywhere with an error naming the fix. |
| 2026-12-05 | **M4 next, the way M3 was done** (the owner: "Given how we did M3, lets continue to M4"): to full completion, every requirement tested from every angle, then a pause. |
| 2026-12-05 | **M4's QUIC extensions:** QUIC version 2 (RFC 9369) with compatible version negotiation (RFC 9368), greasing the QUIC bit (RFC 9287), unreliable datagrams (RFC 9221). Not in M4: multipath (RFC 10069, November 2026) and HTTP/3's extensions (priorities RFC 9218, ORIGIN RFC 9412, WebSocket over HTTP/3 RFC 9220, HTTP datagrams RFC 9297), which stay with M6's question. |
| 2026-12-05 | **Congestion control: every RFC algorithm** - NewReno (RFC 9002), CUBIC (RFC 9438), HyStart++ (RFC 9406) and Careful Resume (RFC 9959) - with pacing and ECN; **the default is the one that measures best**. BBR, an Internet-Draft, is not built (the official-documents rule). |
| 2026-12-05 | **The datapath: the kernel's UDP, batched** (GSO and GRO, packet protection a burst at a time, pacing, ECN, DPLPMTUD), **then AF_XDP as M4's last step**: an opt-in path that needs root, measured on the worker's NIC. The flagship goal: HTTP/3 at or below HTTP/2 over TLS's CPU per octet. |
| 2026-12-05 | **Datagrams find their worker by connection ID:** our CIDs name the worker that owns the connection, and a classic BPF program on the SO_REUSEPORT group steers by them (unprivileged; eBPF would need root); a stray goes to its owner through a per-worker ring. |
| 2026-12-05 | **M4's architecture approved** in a design review of six pages (the stack, the transport, TLS inside QUIC, recovery and congestion control, the datapath, HTTP/3 with push and the client): section 7, M4. |
| 2026-12-07 | **The default congestion controller is CUBIC with HyStart++**, by the rule "the default is the one that measures best": M4 step 5e's deterministic network simulator ran every controller and slow start on 216 cells (rate, round trip, loss, queue depth, competition; 2,592 runs) - CUBIC with HyStart++ 0.986 of each cell's best, NewReno 0.857 (section 7, 5e; `benchmarks/results/2026-12-07-1313-quic-cc.md`). The same step made a connection's packets in flight the caller's to size (`config.flight`, 256 by default) once the simulator found the window held at 256 packets. |
| 2026-12-08 | **epoll stays the default backend with QUIC** (M4 step 6c, by measurement: `benchmarks/quic.sh`, new; `benchmarks/results/2026-12-08-0335-quic-backends.md`): QUIC's small requests cost the same on epoll and io_uring; its 1 MiB answers cost io_uring 7-12% less of the server's own work (the load spinning) and 21-25% less on loopback with a load that sleeps - most of that the load's wake-ups, charged on loopback to the sender's system time (the load slept three times as often against epoll; all of the gap was system time, with the same system calls and the same datagrams sent) - while TCP stays 6-9% cheaper on epoll. A server whose traffic is mostly large answers over QUIC asks for io_uring. **io_uring with operations** (a RECVMSG kept armed on each receive slot, one system call a turn instead of three) **lost by 38-47%** - a submission and a completion a GRO message cost more than recvmmsg's batch - and was not kept; multishot receives into provided buffers need Linux 6.0, newer than the measuring machine's 5.15, and stay to be measured. |
| 2026-12-08 | **QPACK's encoder writes the static table alone by default** (M4 step 7a): every section stands by itself, never blocks a stream, and the encoder stream says nothing; the dynamic table (`HTTPASM_QPACK_DYNAMIC`, within the peer's settings), Huffman strings and indexing the fields that rarely repeat are the caller's flags. **QPACK's decoder refuses what no correct encoder writes**: a Required Insert Count larger than its section needs (RFC 9204 2.2.1's MAY, taken - nghttp3 does not), with the RFC's own refusals; a prefixed integer past 62 bits in a section is a stream error of its own (`QPACK_TOO_LARGE`: the stream reset, the decoder goes on). A full decoder-stream queue answers `QPACK_LIMIT` with nothing done, so no acknowledgment is ever dropped. |
| 2026-12-08 | **HTTP/3's stream reader reads a stream from its first octet** (M4 step 7b): a unidirectional stream's type too, then the rules of what it is (control, push, QPACK, an unknown type dropped), so the codec itself judges a stream's header and its end; its errors are the negated HTTP/3 codes, as QUIC's frame codec returns QUIC's. **HTTP/2's and HTTP/3's request rules are one text** (`include/semantics/request.inc`), each version assembling its own copy: HTTP/2's object code compared identical after the move, and RFC 9114 4.3.1's two rules (an http(s) request names its authority; a Host is never empty) assembled into HTTP/3's copy alone. |
| 2026-12-08 | **A server that serves HTTP/3 over QUIC and speaks TLS on TCP advertises it on each HTTPS connection's first final answer, by measurement** (M4 step 7d): `Alt-Svc: h3=":PORT"; ma=86400` on HTTP/1.1's and HTTP/2's (RFC 7838 3, RFC 9114 3.1.1); on every answer it cost each HTTPS answer 4-8% more server CPU (HTTP/2's share HPACK's dynamic-table search), once per connection nothing an A/A control tells apart - a client caches it for the origin. HTTP/2 sends the field, not RFC 7838's ALTSVC frame (3's SHOULD, deviated from: curl reads only the field). `HTTPASM_SERVER_NO_ALT_SVC` turns it off. |
| 2026-12-08 | **io_uring removes a connection's poll with an asynchronous cancel, and sends it again when the kernel answers -EALREADY** (found beside M4 step 7a, by measurement on a stress rig of 640 runs at a time, Linux 5.15.153): IORING_OP_POLL_REMOVE, its answer never read, gave up while a wakeup held a writer's multishot poll and left it armed - 15 of 640 runs then kept a closed connection's socket open with no FIN until the ring closed; with the answer read and the removal sent again, 20 such answers and no failure; IORING_OP_ASYNC_CANCEL, which marks the poll cancelled whoever holds it, never answered -EALREADY and no run failed. The cancel is used, the retry kept for a kernel whose cancel can still refuse. |
| 2026-12-07 | **hq-interop is the server's first application over QUIC** (M4 step 6b): a request "GET /path" on a client's bidirectional stream reaches the handler as HTTP/0.9 (version 9); a 2xx answer is its body and the stream's FIN, any other status the stream's reset with the status as its code. It proves the datapath end to end before HTTP/3 (step 7), through the same handler, deferral and ring delivery as HTTP/1.1 and HTTP/2, and it is what the QUIC interop runner speaks in every transport case but "http3" (step 12). |
| 2026-12-07 | **QUIC's server options need a QUIC configuration** (M4 step 6b): `HTTPASM_SERVER_QUIC_RETRY`, `quic_connections` and `quic_retry_above` without `options.quic` fail create with -EINVAL - ignored, they would let a caller believe a Retry or a cap is in force. A server created with port 0 whose start finds the kernel's TCP port taken on the UDP side (TCP's choice never looks at UDP) closes everything and starts again from port 0, up to 8 times; a port the caller named is never changed. |
| 2026-12-07 | **A UDP socket leaves its SO_REUSEPORT group before it closes** (M4 step 6b): bound to an interface index that does not exist (`SO_BINDTOIFINDEX`, unprivileged), it is rehashed out of the group and matches no datagram - a fork holding a copy of it would otherwise keep a share of the port's datagrams after the server stopped, and the next start's steering would name the wrong sockets. **The workers' structs are whole cache lines, their array 64-aligned**: at 1,100 octets the odd workers' qwords sat 4 off an 8-octet boundary (LeakSanitizer could not see their pointers; their `lock cmpxchg` split cache lines). |
| 2026-12-09 | **A server never joins another socket's SO_REUSEPORT group on its UDP port** (found by M4 step 9d's suite: a first connect's handshake unanswered for 5 s, "0 datagrams in"): a stopping server keeps its UDP sockets in their group through the stop's grace while its TCP listener closes at once, so a server starting on that port - the kernel's choice for port 0, or the same port named - joined the group under the same user, and the kernel's hash handed a share of new clients' datagrams to the stopping server, which takes no new connection (4 of 8 handshakes unanswered, both backends). The first worker's socket of each family now probes the port first (`udp.asm`'s `udp_port_taken`): a socket without SO_REUSEPORT, bound to the loopback device, binds the same address and port, which the kernel refuses for any live socket there bound to no device - and not for a stopped server's detached one (bound to an index no interface has). Taken, a port-0 start tries another port; a named port fails with -EADDRINUSE: a server started on the port of one still in its stop's grace fails until that stop ends, rather than leave a share of its new clients unanswered. |
| 2026-12-09 | **From the second probe timeout in a row, a PTO's probes carry each stream's head of line** (found as the HTTP/3 upload stall of CI runs 48148525124, 48194778843 and 48320160478; reproduced 23 times in about 250 runs of four stress loops on two CPUs): a receiver whose reassembly pool is full drops, unacknowledged, every packet past its gap (the pool's rule since step 4b), and a PTO's probes carry the oldest packets in flight, each reclaimed once (step 5a, msquic's way). When the gap's retransmission was lost too, every original after it went into the full pool and was dropped, no acknowledgment came to declare the retransmission lost, each PTO reclaimed the next oldest originals past the gap, and the stream stalled for good. Now `quic_flow.asm`'s `ha_quic_flow_heads` queues each stream's first unacknowledged octets (1,200 at most) into its recovery window at every Application PTO after the first: a receiver takes them whatever its pool holds, its acknowledgment restarts loss detection, and the rest follows (RFC 9002 6.2.4-4#3's freedom of a probe's content). The first PTO's probes stay the oldest packets' alone. Only a slot the stream index finds under its ID counts: a freed slot keeps its counters (its state alone is zeroed), and the first build that walked it crashed the suite. |
| 2026-12-10 | **The pacer's bursts pass the initial window only on a path under 1 ms of smoothed RTT** (M4 step 10; the owner's pick, "RTT-gated", of four measured options shown as pages: keep 10 datagrams; 1 ms of the rate, 64 KB at most, everywhere; that rule gated by the RTT; that rule by configuration, 10 by default). There a burst may hold 1 ms of the pacing rate, a GSO train (65,535 octets) at most - Linux TCP's own burst size (`tcp_tso_autosize`) - as RFC 9002 7.7-2#3's MAY lets "a sender with knowledge that the network path to the receiver can absorb larger bursts", the measured RTT standing for that knowledge; on every other path the initial window, 7.7-2#2's SHOULD, as before (`quic_cc.asm`'s `qc_bucket`). The numbers: on loopback (1 MiB answers, 4 workers, a paired A/B of 4 fresh process pairs whose slots swap) the server's CPU went from 1.636 ns an octet to 0.861 and its throughput from 1,625 to 3,486 MB/s, the flagship's h3/h2 from 3.72-3.93 to 1.70-2.06 (the 64 KB rule everywhere: 1.93-1.96); on the simulator's new grid set (`QuicNetGrid`'s `burst`: 100 Mbit/s and 1 Gbit/s; 0.2, 2 and 20 ms; a 16-datagram queue and one BDP; alone and in pairs) the 64 KB rule everywhere took a 1 Gbit/s, 20 ms path with the shallow queue from 891 Mbit/s to 231 (two flows: 766 to 445) and was harmless at 0.2 and 2 ms - the gated rule matches today's pacer in every cell at 2 and 20 ms and the 64 KB rule's goodput at 0.2 ms. Wide-area paths, fast ones included, keep today's bursts and their CPU cost. |
| 2026-12-10 | **The receiver's ACK rate stays RFC 9000 13.2.2's every second ack-eliciting packet** (M4 step 10, by measurement, the SHOULD kept): acknowledging every tenth instead - Chrome's decimation - measured nothing on the flagship (a paired A/B with each server loaded by its own build's receiver: couples 1.008 and 0.983, inside the A/A's spread), since a receiver that reads a GSO train whole (UDP_GRO) already acknowledges once a read, not once two packets. |
| 2026-12-10 | **A send call's 1-RTT packets get their header protection a burst at a time** (M4 step 10; the transport's approved shape, "header protection and the AEADs a burst at a time", whose masks routine step 2 built but the send path never used): `ha_quic_packet_out` seals each 1-RTT packet's AEAD (`ha_quic_seal_aead`) and lists it on `httpasm_quic_send`'s frame; the call's end - or a full list of 64 - masks them all in passes of eight samples side by side (`ha_quic_hp_apply`). Measured on its own (`sealbench.c`): a mask a packet is 4.8% of a 1,445-octet seal, the batched masks 1% (bursts of 10 and of 44 alike). `httpasm_quic_seals` gives callers the same (struct id 96, `httpasm_quic_seal_item`); the connection grew 16 octets to 8,976 for the list's place and count. |
| 2026-12-10 | **QUIC's receive path opens length-obliviously: two passes, the tag first, then the decryption** (M4 step 10e; RFC9001-9.5-1 is a MUST, so the question was only how): `httpasm_quic_unprotect_ct` keeps the packet number's length secret, and `httpasm_quic_open_ct` moves the ciphertext to the longest number's place, checks the tag with every count the longest number's and the uncertain blocks chosen by mask, and decrypts after the verdict over the region's public length. The other shape - a length-oblivious variant of each stitched AEAD driver, decrypting while it hashes and zeroing on a mismatch as `httpasm_quic_open` does - was weighed by measurement of the parts: the drivers TLS shares stay untouched, no unauthenticated plaintext is ever written, and with each pass made fast (GHASH in YMM pairs, GCM's counter mode alone, ChaCha20's one-time key beside block 1, the move two blocks a step) the pair costs AES-128-GCM 302 ns against the step-by-step 249 at 1,200 octets and 133 against 118 at 50 (`bench.sh`, v3, one core; OpenSSL 3.5.9's open 378 and 173). ChaCha20-Poly1305's 1,466 against 1,149 (OpenSSL 1,415) was Poly1305's latency-bound pass, which the verifier cannot hide under ChaCha20's rounds: four blocks a step in AVX2 (`cp_blocks_avx2`, v3, from 12 blocks by measurement) made it 1,267 against 1,144 (OpenSSL 1,412; `bench.sh ab`, three processes, 1.148-1.158x) - the length-oblivious open now beats OpenSSL's open in both suites (step 10e's record). |
| 2026-12-10 | **AF_XDP is built in M4 and measured in a VM of its own on worker2** (M4 step 11; the owner's pick of three shown as pages - a VM on worker2, a VM on worker1, deferring it past M4): the 2026-12-05 decision's "measured on the worker's NIC" met three facts - this PC's WSL2 kernel (5.15.153) has no AF_XDP (`CONFIG_XDP_SOCKETS` unset); worker1's four Broadcom BCM5719 ports (`tg3`) take generic XDP only, and the one cabled is its uplink; worker2's Mellanox (`mlx5`: native XDP, zero-copy) is on `nic0`, its only live port - its internet and its link home, with no console. So XDP attaches inside a Debian 13 VM on worker2 (its virtio-net NIC: native XDP), the server and the load in two namespaces over veth as the loopback flagship measures, and worker2's `nic0` is never touched; CI tests it on a veth pair (GitHub's runners: a stock kernel and sudo). |
| 2026-12-11 | **The QUIC client keeps preferring version 1** (M4 step 12c; the owner's pick of three shown as pages - keep it, a caller setting to prefer version 2, version 2 by default): the client starts in version 1 and offers version 2, listing [1, 2] (RFC 9368 3: descending preference). The interop runner's `v2` case fails against aioquic, picoquic, haproxy and kwik, which follow the client's preference; ngtcp2's interop client, set to prefer version 2 there, passes. Recorded as this choice, nothing changed. |
| 2026-12-11 | **The interop image keeps the library's hybrid key share, and X25519 alone is measured beside it** (M4 step 12c; the owner's pick of three - keep the hybrid default, X25519 alone in the image, measure X25519 beside it): the runner judges what HttpAsm ships, a two-datagram ClientHello (X25519MLKEM768 and X25519); a one-off image offering X25519 alone runs the handshake loss, corruption and 0-RTT cases that failed, so the hybrid hello's cost under loss is measured, not argued. Measured the same day (section 7, M4 step 12c, "The owner's two choices"): under loss and corruption X25519 alone left 11 of 500 handshakes timed out against the hybrid's 82 (5 cases of 10 passing against 4), and in 0-RTT it passed against haproxy and msquic, the hybrid against none of the three. |
| 2026-12-12 | **After M4: the open findings, then M5** (the owner's follow-up round, two AskUserHtmlQuestion rounds of options shown as pages: "The two open findings", "And then M5"): mvfst's transfer reset and the instrumented builds' rare wrong STREAM Length are chased first (section 7, "After M4"); M5, the .NET interfaces, follows. The key share stays the hybrid everywhere ("Keep the hybrid everywhere", the measured numbers shown). |
| 2026-12-12 | **A client's Initial probe pair carries a one-datagram ClientHello twice** (the owner's "Repeat the hello", of two - keep the PING): where a PTO's first Initial probe takes the whole recovery window (X25519 alone), the second carries it again instead of a PING (RFC 9002 6.2.4-4#2's MAY), at no extra octet; the measurement that showed the PING's cost (msquic acknowledging it under the client's own ID, then changing its Source ID) is in section 7, M4 step 12c. A server keeps the PING. Measured after it was built (section 7, "After M4"): with X25519 alone under the runner's loss and corruption, 3 of 1,000 handshakes timed out against 22 before, msquic's none against 11. |
| 2026-12-12 | **M5 is built whole in one session, the client first** (the owner's pick of three shown as pages - the client here and the server in the session that built P0, all here with the server first, all here with the client first): the `HttpClient` handler first (section 7, "M5's client"), then the owner's request of 2026-12-07 for the server - Kestrel's C# API gone over, its support fixed, much C# coverage - then P1 to P4. |
| 2026-12-12 | **The client handler: options of its own, three engines measured, all but callbacks in assembly, HTTP/1.1 whole first** (the owner's first round for the client, four questions shown as pages; section 7, "M5's client"): HttpAsm's own options object rather than `SocketsHttpHandler`'s 34 settings mirrored (the names shown as guesses on request, all open); C0 measures `SocketsHttpHandler`'s share of a request and three engines against it, the fastest the default and any other kept where it wins ("If any benefit to keeping others in addition to best that is default"); everything but the caller's callbacks, NTLM and Negotiate, and proxy selection in assembly - cookies, Basic and Digest, gzip, deflate, Brotli and Zstandard included, each measured against .NET's own; the phases C0 to C6, HTTP/1.1 made whole before HTTP/2 and HTTP/3. |
| 2026-12-10 | **AF_XDP is built whole, opt-in, for zero-copy NICs only** (M4 step 11; the owner's pick of three shown as pages after the prototype's measure - measured and not built, receive only, all for zero-copy NICs): in VM 920 AF_XDP could run in copy mode only (veth and virtio-net refuse `XDP_ZEROCOPY`), where its sends cost 5.5x the kernel UDP's CPU an octet (GSO's trains lost) and its receives 10% less (step 11's record). So the datapath refuses a NIC without zero-copy (a test-only switch lets the tests run it in copy mode), and its speed stays unmeasured - nothing claimed - until a zero-copy NIC on a spare port exists. |
| 2026-12-07 | **Teardown is tested under glibc's checked allocator** (M4 step 6b): `tests/run-linux.sh`'s `run_heap` runs the tests tagged `Heap=checked` - answers and zombie connections left to a stop, a restart or a destroy - again on both backends with `libc_malloc_debug.so` and `MALLOC_CHECK_=3`, where a double free aborts instead of corrupting the heap quietly. It was found by `drain_queues` freeing an HTTP/2 zombie at the first of its two queued answers, which the plain allocator let pass with the suite green. |
| 2026-12-07 | **The server listens on IPv6** (M4 step 6a; the architecture's "IPv6 for both listeners"): the options' IPv4-only `bind_address` became `address4` beside `address6` and `scope_id`, a hard break. **Which families listen**: the flags `HTTPASM_SERVER_IPV4` / `_IPV6` when either is set; else each family whose address is set; else both on their unspecified addresses, IPv6 left out only where the kernel has none - so a server told 127.0.0.1 never listens on every IPv6 interface, and one told nothing serves both. An unknown flag fails create. |

Documents that moved since the decisions above (RFC Editor, read 2026-11-25):
- **TLS 1.3 is RFC 9846** (July 2026). It obsoletes RFC 8446, so by the "current documents
  only" rule M2 is written from RFC 9846.
- **TLS 1.2's own documents are obsoleted** (RFC 5246 by RFC 8446 and 9846; RFC 7627 and 8422 by
  RFC 9846). A current document still requires TLS 1.2: BCP 195 (RFC 9325, section 3.1.1)
  says "Implementations MUST support TLS 1.2". Read with the owner's TLS 1.2 decision, M3
  implements TLS 1.2 from RFC 5246, 7627 and 8422 within the current documents' bounds:
  RFC 9325 (as updated by RFC 9852), RFC 10015 (no finite-field DH or RSA key exchange in TLS
  1.2), RFC 9155 (no MD5 or SHA-1 signatures) and RFC 9851 (TLS 1.2 is feature-frozen). That
  leaves ECDHE with AEAD cipher suites only.
- **Post-quantum key exchange is standard:** RFC 10024 (August 2026) defines X25519MLKEM768,
  SecP256r1MLKEM768 and SecP384r1MLKEM1024 over ML-KEM (FIPS 203). RFC 9963 (April 2026)
  defines the legacy RSASSA-PKCS1-v1_5 code points for TLS 1.3. Both are in M2.

- **A reverse proxy is in, as library API** (the owner, 2026-12-01; phase G in section 7):
  - **Upstream calls:** an asynchronous HTTP/1.1 upstream client that runs inside the
    server's own workers ("Async client in the event loop", reviewed with the owner and
    approved).
  - **Proxying:** a proxy module, `httpasm_proxy_*`, that any HttpAsm user can embed ("Library
    module + thin program").
  - **The gateway program:** an asmproj that consumes HttpAsm's NuGet package, outside this
    repository.

  It started from the homelab's request-cost map, where the owner picked "Assembly gateway
  (TLS + proxy)" with the comment "Use existing". A probe on this library's public API, beside
  Caddy 2.11.4 on the same CPU and upstream, measured:
  - a proxied request on a reused connection in 106-127 µs, against Caddy's 312-321;
  - a new HTTPS connection 0.5-0.7 ms sooner;
  - 20-25% more full handshakes (ContainersAsm's
    `benchmarks/results/2026-12-01-request-costs`).

Open, not decided yet:
- **Where "complete" ends.** The same documents define proxies, gateways and caches (all of
  RFC 9111). The reverse-proxy role is decided (above); caching is not. Standards-track extensions sit around them: WebSocket on all three versions,
  MASQUE (CONNECT-UDP, CONNECT-IP), datagrams, priorities, Alt-Svc, ORIGIN and 103 Early Hints.
- **The flagship goal** (decided for M4 on 2026-12-05, above): HTTP/3 without QUIC's CPU tax
  ("QUIC is not Quick Enough over Fast Internet", WWW '24, found up to 45.2% less throughput than
  HTTP/2 on fast links), measured as HTTP/3's CPU per octet against our own HTTP/2 over TLS; with
  "every requirement traced" as the assurance story.
- **Offloads:** whether the fastest measured path wins even when it isn't our assembly (kTLS,
  NIC TLS offload). Proposed: yes, with our code the default and the fallback. (M4's AF_XDP path,
  decided 2026-12-05, is our own code; kTLS and NIC TLS offload stay open.)
- **Client and server both** is assumed from "complete". M1 builds both directions of the
  HTTP/1.1 codec.

## 2. Principles

- **Measured, not argued.** A design with a rival is decided by a paired measurement, and every
  performance claim records its evidence and scope.
- **Touch each byte once, on the core that owns its connection.** That means SIMD parsing, crypto
  fused with the copy, no allocation per request, and no lock on a request's path.
- **Traceability.** Every MUST, SHOULD and MAY maps to code and to a test that names it
  (section 5).
- **Safety by proof.** Nothing checks assembly for us. We use requirement tests, guard pages
  around buffers, fuzzing, differential fuzzing against reference stacks, and constant-time
  checks for crypto.
- **Tested from every angle** (2026-11-25). Each requirement is tested for:
  - the rule kept, and each way to break it;
  - every limit and boundary, at the value and one past it;
  - every split of its input;
  - the published attacks on it (smuggling, floods, oracles, downgrades);
  - running out of memory and time;
  - both I/O backends, and every CPU tier.

  Around the requirement tests:
  - coverage-guided fuzzing of every parser and state machine;
  - differential fuzzing against reference stacks;
  - an instruction-coverage gate: every block of `libhttpasm.so` runs under the tests, or is
    listed with the reason it cannot;
  - constant-time checks wherever a secret is handled.
- **Fastest tier, every tier proven** (2026-11-25):
  - Each hot routine has a baseline x86-64 version and accelerated versions: SSSE3 and SSE4.2;
    AVX2; AVX-512; and the AES, carry-less multiply, SHA, GFNI, BMI2/ADX and IFMA instructions,
    each where it pays.
  - The version is chosen once, at load, from CPUID.
  - The tests force every tier, so the fallback is as proven as the fastest path.
  - An accelerated version stays only when a single-thread measurement shows it pays.

## 3. Architecture

```text
 Surfaces    .NET (ASP.NET Core IServer, HttpClient handler: first) · C ABI (httpasm.h) ·
             NASM macros (httpasm.inc) · Python (later)
                 all bind to the one C ABI of libhttpasm.so
 Drivers     our per-core loops (epoll; io_uring on request: section 7, step 4)
             or the host's loop (one waitable fd + process() + next_timeout())
             or none (the core called directly: tests, hosts that own their sockets)
 Core        no I/O, no system calls, no allocation; bytes in, bytes and events out,
 (HttpAsm.   in the caller's buffers:
  Core)        HTTP/1.1 · HTTP/2 + HPACK · HTTP/3 + QPACK · QUIC · TLS 1.2/1.3 · crypto
```

- **The core** is `src/HttpAsm.Core`: a freestanding project, so the build itself forbids C
  library calls. Its state lives in memory the caller provides, and its output goes into the
  caller's buffers. Event delivery (records in a caller-provided array, or callbacks) is settled
  in M1 with the first codec.
- **The library** is `src/HttpAsm` (`libhttpasm.so`, a `libc` project). It holds the C ABI and,
  from M1, the Linux driver. `httpasm.map` exports `httpasm_*` and nothing else.
- **Three ways for consumers in,** by who owns the loop:
  1. our loops call the consumer's handlers inline (GrpcAsm's model; the fastest);
  2. the host's loop drives ours through one waitable handle;
  3. the core with no loop at all.

  Events reach consumers as callbacks, as a pull queue (`next_event`), or through shared rings,
  io_uring-style, in batches.
- **The loops:**
  - **Concurrency:** one worker per core, sharing nothing (SO_REUSEPORT). Each worker owns its
    connections, timers and memory.
  - **Idle:** event-based, with no ticks and no spinning. A worker sleeps in the kernel until a
    completion arrives or its nearest timer falls due. Busy polling is an opt-in for latency
    (Linux 6.13's IRQ suspension polls while busy and returns to interrupts when idle).
  - **Timeouts** (phase H, 2026-11-26): the idle timeout is a window, judged when it ends
    (`ha_conn_expire`). Each window gets a verdict:
    - **Nothing in progress:** the connection closes. That covers HTTP/1.1 between requests or
      within a head (slowloris), and HTTP/2 with no active stream and nothing to send. PINGs
      and other control frames are not activity.
    - **A transfer in progress:** it gets another window if it moved at least
      `min_data_rate` octets a second (default 240, Kestrel's). That covers a body arriving or
      an answer leaving, so a transfer takes as long as it needs (RFC 9112 9.5), while
      RUDY-style slow bodies and slow reads close.
    - **HTTP/2 streams** are also judged one by one (`ha_h2_sweep`): one whose request stopped
      gets 408 (Request Timeout), and one whose answer stopped is reset with CANCEL.
    - **A deferred answer** holds its connection: the handler decides.

    Counting octets costs one add per send or read. New windows start at a request head
    (HTTP/1.1's body; HTTP/2's request) and at an answer queued.
  - **Async answers:** a handler may park a request and complete it from any thread, which wakes
    the owning worker with an event. In .NET, an `await` resumes on the same worker.
- **Kernel baseline:**
  - Linux 5.15, the WSL2 kernel tests run on here; the io_uring backend needs 5.13.
  - Newer io_uring features (buffer rings, zero-copy send, `MSG_RING`, DEFER_TASKRUN) are to be
    probed at startup and used when present: they are the levers that may make io_uring the
    default (section 7, step 4).
  - CI runs a newer kernel (7.0 on 2026-11-23), so the paths that need one run there.
- **CPU tiers** (section 2, "Fastest tier"; built in phase H, step H1):
  - **The levels:**
    - v1 is the baseline, any x86-64 (SSE2): every routine has a v1 version, and every
      routine that touches secrets has a constant-time one;
    - v2 adds SSSE3, SSE4.1/4.2 and POPCNT;
    - v3 adds AVX2, BMI1/2, FMA and MOVBE;
    - v4 adds AVX-512 F/BW/CD/DQ/VL.
  - **Instruction groups** are detected on their own: AES-NI, PCLMULQDQ, SHA-NI,
    VAES/VPCLMULQDQ, GFNI, ADX, AVX512-IFMA/VBMI/VBMI2.
  - **Choosing:** CPUID is read once, at load, and each routine's best version is chosen then.
    An environment variable caps the level and drops groups, for tests and measurements.
  - **This machine** is an i9-13900K: v3 with VAES, VPCLMULQDQ, SHA-NI and GFNI, and no
    AVX-512. The AVX-512 paths are proven under Intel SDE's emulation, and measured on CI
    hardware that has AVX-512.

## 4. Sharing between the HTTP versions

The three versions are not separate copies, and they do not share machine code where speed
lives:

| Part | How |
|---|---|
| Framing parsers and serializers | Separate per version: HTTP/1.1 text with SIMD; HTTP/2's 9-byte frames; HTTP/3's varint frames |
| Connection state, pools | Separate. An HTTP/1.1 connection stays small; HTTP/2 carries streams and HPACK tables; HTTP/3 carries QUIC state |
| Response encoders, pre-encoded caches | Separate: HTTP/1.1 text templates; HTTP/2 HPACK static indices; HTTP/3 QPACK |
| RFC 9110 rules | **One source**, written as NASM macros (`include/semantics/*.inc`) and assembled inline into each version's code: no call, no version check, no indirection |
| What handlers receive | One shape, built in place: known-field ids plus pointers into the received bytes. HTTP/1.1 finds ids with a perfect hash; HTTP/2 and HTTP/3 take them from the static-table index |
| Crypto, Huffman, integers, routing, timers, pools, loops | One shared copy: nothing version-specific in them |

HTTP/2 and HTTP/3 also share their stream logic: a request per stream, pseudo-header rules, push,
priorities and extended CONNECT. HPACK and QPACK share their prefix integers, the Huffman code
and their table bookkeeping. Sharing rules also guards security: HTTP/2-to-HTTP/1.1 request
smuggling feeds on versions that disagree about one message.

**Proof:** M1 measures HTTP/1.1 built this way against a hand-isolated HTTP/1.1. The design
stays only if the difference is within noise.

## 5. Requirements traceability (`specs/`)

- **`specs/documents.json`** pins the official files by SHA-256: the prepped RFCXML v3 for RFCs
  from 2019 on, the text for older ones.
  - Today: RFC 9110, 9111, 9112, 9113, 7541, 6585, 9000, 9001, 9002, 9114 and 9204 (M1, M4,
    open), M3's 31 (section 7), M4's 14 added at its step 1 (2026-12-05: RFC 8999, 9368, 9369,
    9287, 9221, 8899, 9438, 9406, 9959, 7838, and the catch-ups 9931, 5756, 8813, 9295), and
    M2's 22 (2026-11-27): TLS 1.3 itself, RFC 9846, in place of RFC 8446, which it
    obsoleted in July 2026; RFC 10024, 9963, 8449, 7301, 6066, 7919, 9849, 9180, 9149, 9850 and
    9345; certificate compression, RFC 8879, with its codecs' formats, RFC 1950, 1951, 7932 and
    8878; and RFC 7748, 8032, 8439, 5869 and 8017.
  - Each milestone adds its documents (section 7 lists M3's).
  - The codecs' formats hold no BCP 14 keyword and no grammar block, so they give no rows:
    like NIST's standards, they are proven by test data, their own and the reference
    implementations'.
  - NIST's standards and the ITU-T's X.680 and X.690 are published as PDF, not RFCXML. Their
    requirements enter as rows per algorithm, parameter set and direction, each proven by the
    official test vectors.
- **`specs/specs.cs`** (a .NET file-based app):
  - `fetch` downloads the files and checks their hashes;
  - `extract` writes `specs/requirements.tsv`;
  - `extract --check` (CI) fails when the committed registry differs from what the pinned files
    produce.
- **Row ids** come from the documents:
  - `RFC9112-6.3-2.1` is the paragraph the RFC Editor's XML numbers `section-6.3-2.1`, and its
    HTML anchors with the same name. Several keywords in one paragraph get `#1`, `#2`.
  - Text RFCs, which have no such numbers, get `RFC7541-5.1-p3` (the section's third paragraph).
  - Grammar blocks are rows with the keyword `ABNF`.
- **The registry today:** 3,089 BCP 14 requirements and 102 ABNF blocks in 29 documents (M2's
  documents hold 1,015 of the rows; RFC 9846 has 500, RFC 8446 had 480). The keyword
  boilerplate is excluded.
- **Tests name their rows:** `[Requirement("RFC9110-5.5-5#1")]`. The test project:
  - fails on a name that is not a row;
  - reports, per document, how many rows the tests prove.

  At M1's end the report becomes a gate for the M1 documents: every row proven, or deferred
  with a written reason.
- **Errata:** verified errata are recorded with the document they correct, when a milestone
  reaches it.

## 6. Code conventions

- **System V AMD64 throughout.** The core's internal symbols are `ha_*` and hidden; the C ABI's
  are `httpasm_*`.
- **Every function documents its contract:** inputs, outputs, clobbered registers, memory it
  reads, and the requirement rows it implements.
- **Tables are computed by NASM from the grammar** (`semantics/tables.asm`), or generated from
  the RFC text (HPACK's and QPACK's tables, the Huffman code), never typed in.
- **Every NASM and C# warning is an error.**
- **Tests:**
  - xunit v3 on Microsoft.Testing.Platform, calling the C ABI.
  - The native tests run on Linux x64, through `tests/run-linux.sh` in a container elsewhere.
  - `HTTPASM_REQUIRE_LINUX=1` turns a skip into a failure.
  - Buffers that end at an inaccessible page prove that nothing reads past its input.

## 7. Milestones

**M1: the shared semantics + HTTP/1.1 + HTTP/2** (complete, 2026-11-23):
1. *Scaffolding (done):* the repository, `specs/` and the registry, the core and library
   projects, the C ABI, the tests and CI.
2. *Shared rules (done):* tokens and field values (`httpasm_token_length`,
   `httpasm_field_value_scan`); field names per version (HTTP/2 adds lower case); the field-id
   perfect hash; the request view every version fills (`httpasm_request`); the event model:
   handlers called inline by the loops, answering at once or later from any thread.
3. *HTTP/1.1 (done),* RFC 9112 with the RFC 9110 semantics it needs, in both directions:
   - request and status lines (sections 3 and 4) and field lines (section 5);
   - body length with Content-Length and chunked, and the smuggling defenses of section 6.3;
   - persistence and pipelining (section 9);
   - SIMD parsing (SSE2: line ends, field values).
4. *The Linux driver (done):* per-core loops: accept with SO_REUSEPORT, timers as deadline
   lists, idle without polling, back-pressure, graceful stop, the server's and the client's
   calls in the C ABI. Two backends drive the same connection code, and the tests run in full
   on each (CI and `tests/run-linux.sh` run the suite twice):
   - **epoll, the default** (measured below). Every descriptor leaves the interest list by
     hand (EPOLL_CTL_DEL) before its close: a connection's and the listener's at a stop.
     close() takes a registration off only once every descriptor of its open file description
     is closed, and any fork of the process holds copies of all of them until its exec (they
     are CLOEXEC), a fork that never execs for its life. Counting on close() let a closed
     connection's level-triggered events go on coming with the pointer of its freed memory:
     a spinning worker, the next connection in that memory closed by the dead one's events,
     the memory freed twice (found 2026-11-28: the .NET suite's h2spec saw "Error: EOF" and
     the process aborted on "double free or corruption" once tests that start processes ran
     beside it; `tests/native/forks.c` reproduces both and holds the fix, on both backends).
     The cost: 90 to 146 ns per closed connection (a 2.2 µs close path, measured directly);
     nothing per request on a kept-alive connection;
   - **io_uring on request** (`HTTPASM_SERVER_URING`, `src/HttpAsm/uring.asm`): each worker
     on its own ring, or on epoll where the kernel refuses one (before 5.13, a seccomp
     profile such as Docker's, the memory budget below). Its design:
     - readiness stays level-triggered: one one-shot POLL_ADD per connection, armed with the
       events the connection wants; a change while it is armed removes it and arms it anew
       (updating an armed poll in place, IORING_POLL_UPDATE_EVENTS, left connections stalled
       under back-pressure in the tests on 5.15, so it is not used);
     - the I/O is batched: the turn's RECVs, SENDs and polls reach the kernel in the one
       `io_uring_enter` that then waits; every RECV and SEND carries MSG_DONTWAIT, so it
       completes inside that call and no buffer is lent to the kernel past it;
     - SQEs are written only right before `io_uring_enter`, from each connection's state
       then, so none names a descriptor number reused since; a closed connection is freed
       only when its last operation has completed (`conn.uops`);
     - the ring's memory budget: Linux 6.14 to 7.2 charge every page of a ring to the
       user's RLIMIT_MEMLOCK (8 MiB by default on Ubuntu 24.04, shared by all of the user's
       processes), unless the kernel carries upstream commit b59cabf9b4ac (2026-10-06). That
       commit calls the charge a 6.14 regression and reaches stable kernels as a backport, so
       CI's runners have shown both behaviors. Rings of 4096 SQEs and 16384 CQEs (132 pages)
       let 10 to 15 workers have one where rings are charged, and a CI runner put the rest on
       epoll; 256 and 4096 (21 pages) allow 57 to 97. `httpasm_server_io` says MIXED when
       only some workers got a ring.
   - **A stopped listener stops listening**, on both backends (2026-12-03): each worker shuts
     its listener (`shutdown(SHUT_RD)`) after its interest leaves and before its close, and a
     failed start shuts the listeners it opened. The same fork hazard as above, for the
     listening itself: a listener a fork holds stayed listening in the port's SO_REUSEPORT
     group, and the kernel queued a share of the port's connections on it - after a restart,
     beside the new listeners - nobody accepting them until the child's copy went and reset
     them (the .NET suite's `WaitsWithEpollUnlessAskedForIoUring` read "Connection reset by
     peer" on its first connection after a restart, once in ten whole runs: another test's
     Process.Start had forked across the stop). Linux's `inet_shutdown` makes a listener's
     shut read side a disconnect - out of the listening hash and its group at once, its queue
     reset as the close would reset it - whoever holds the socket; the interest leaves first,
     as the shut socket reports EPOLLHUP. `tests/native/forks.c`'s scenarios 2 to 4 hold it: a
     connection to a stopped listener's port refused while a child holds the listener, all 32
     connections to its restart served (a kept listener takes about half of them), and a
     start failed after its listeners listened (`pthread_create` interposed) leaving the port
     refusing; each fails without its shut (two mutations), and both backends pass.
   - **Why epoll is the default** (`benchmarks/README.md`, 2026-11-23, Linux 5.15): io_uring
     as built cost 5.10 to 5.46 µs of server CPU per HTTP/1.1 keep-alive request against
     epoll's 4.99, and was never cheaper than epoll in five interleaved rounds; pipelined and
     over HTTP/2 the two are within the noise. The likely cost is the one-shot poll armed
     again for every request, which epoll's lasting registration does not pay. io_uring
     becomes the default only when a design of it measures faster; the levers to measure are
     multishot polls, registered descriptors, and on newer kernels DEFER_TASKRUN, multishot
     receives into provided buffers and zero-copy sends.
     (M4 step 6c, 2026-12-08, the same machine and kernel, `benchmarks/quic.sh`.) With QUIC the
     choice was measured again and epoll kept: QUIC's small requests cost the same on both
     (1.04 µs against 1.08 and 1.02), its 1 MiB answers cost io_uring 7-12% less of the server's
     own work and 21-25% less on loopback with a load that sleeps - most of that the load's
     wake-ups, which loopback charges to the sender - while TCP stays 6-9% cheaper on epoll
     (4.30 µs against 4.67 and 4.58). io_uring with a RECVMSG operation kept armed on each
     receive slot lost by 38-47% (`benchmarks/results/2026-12-08-0335-quic-backends.md`).
5. *The isolation measurement (done, `benchmarks/`):* the same sources built without HTTP/2
   (the `H1Only` configuration) against the full build, with an A/A control (the full build
   twice) as the noise floor. On 2026-11-23 (f75c380): 4.11 and 4.13 µs of CPU per HTTP/1.1
   request, where the A/A pair differs by more (4.13 and 4.17); 0.55 for all three pipelined.
   No measurable cost, so the design stays. Against nginx 1.24 and h2o 2.2.5 too: see
   `benchmarks/README.md`.
6. *HTTP/2 (done):*
   - frames, stream states, flow control, SETTINGS (`src/HttpAsm/h2.asm`);
   - HPACK, with its static table and Huffman code generated from RFC 7541 (the encoder
     reproduces Appendix C octet for octet);
   - h2c with prior knowledge, on the same port as HTTP/1.1;
   - h2spec: 146/146, pinned and required in CI;
   - every frame the server sends is checked against RFC 9113's sending rules in every test;
     GOAWAY before every close, a graceful stop's two GOAWAYs (2^31 - 1, then the last stream),
     400 before the reset of a malformed request, the flood guards (rapid reset, CONTINUATION).
7. *The registry gate (done):* every row of RFC 9110, 9112, 9113, 7541 and 6585 is proven by a
   test that names it or deferred in `specs/deferred.tsv` with its milestone and a reason;
   `RegistryTests.AccountsForEveryM1Row` fails on a row that is neither and on a stale rule.
   On 2026-11-23: RFC 7541 20 of 20 proven; RFC 9113 184 of 302 (the rest: TLS, push, the
   HTTP/2 client, intermediaries, options); RFC 9112 112 of 160; RFC 9110 97 of 509 (most of
   the rest is the application's, the client's or an intermediary's).

*Exit:* every RFC 9112, RFC 9113 and RFC 7541 row proven, or deferred with a reason. The RFC
9110 rows M1 needs are proven; the others are deferred with reasons. h2spec 146/146,
request-smuggling cases, and recorded measurements.

**M1 is complete (2026-11-23):** the exit criteria hold. The registry gate passes (step 7),
h2spec runs its 146 cases in CI, the request-smuggling defenses of RFC 9112 section 6 are
tested end to end on both backends (`ServerTests.RefusesBadRequestsAndCloses`: Content-Length
with Transfer-Encoding in either order with a request hidden behind the body, two lengths,
chunked not last, Transfer-Encoding in HTTP/1.0, bare LF, obs-fold, two Hosts; and the
parser's own cases in `H1RequestTests`), and the measurements are recorded in
`benchmarks/results/` (the isolation question, step 5; io_uring against epoll, step 4).

**Then, to full completion (the owner, 2026-11-25): phase H, M2, M3.** Every step ends with
its tests from every angle (section 2), on every CPU tier and both backends, and with its
single-thread measurements recorded.

**Phase H: hardening and acceleration of M1's code** (HTTP/1.1, chunked bodies, HPACK,
HTTP/2, the drivers, the client):
1. *The CPU tier framework* (section 3, "CPU tiers"), done 2026-11-26:
   - `cpu/cpu.asm` reads CPUID and XGETBV. The library's constructor applies `HTTPASM_CPU`,
     and `httpasm_cpu_found`, `_features` and `_limit` are in the C ABI. Each multi-version
     routine reads one mask at its entry (`cpu.inc`).
   - The .NET suite runs at v1, v2, v3 (and v4 on AVX-512 hardware), each on both backends
     (`tests/run-linux.sh`, and CI through it).
   - Intel SDE hangs on the .NET runtime, but runs native programs in seconds. So
     `tests/native/tiers.c` runs every multi-version routine at every tier in one process,
     against an oracle and a guard page: natively, and under SDE as a Sapphire Rapids. The suite
     proves v1; identical results prove the rest. A planted AVX-512-only bug passed natively and
     failed under SDE, as it must.
   - The tiers are timed single-threaded by the benchmark framework (`benchmarks/bench.sh`,
     its tiers suite), every tier in one process, with an A/A control.
   - The pilot is `httpasm_field_value_scan`. Its AVX2 version is kept: 1.28x faster at 32
     octets, 1.8x at 64, 2.0-2.2x from 256 up; below 32, every tier runs the SSE2 code. Its
     AVX-512 version is proven equal, and waits for AVX-512 hardware to be timed
     (`benchmarks/README.md`).
2. *The instruments:*
   - **instruction coverage** of `libhttpasm.so` under the tests, and its gate: every block
     runs, or is listed with the reason it cannot. Built 2026-11-26 (`tests/coverage/`):
     - **How it works:** the Coverage configuration assembles each source through
       `instrument.cs`. That expands macros with NASM's `-E` and inserts a flag-neutral marker
       store at every block and on both edges of every conditional branch (the taken edge
       through a trampoline). It also marks code after `jmp`/`ret` that no label reaches.
       `coverage_rt.asm` writes the marks when a process exits.
     - **What runs:** `run.sh` runs everything `run-linux.sh` runs against that build, and
       `report.cs` merges the marks and gates against `unreachable.tsv`.
     - **The first measurement,** every tier, both backends, the native programs and SDE:
       4,022 markers; blocks 91.8%, branch edges 79.5%, no dead code; 678 markers not run, the
       work list of step 3. It found code no test reached, such as the default worker count,
       which every test sets explicitly. `semantics/tables.asm` is data only and cannot be
       preprocessed alone (an `%if` over symbols), so it is listed as not instrumented. A
       source the build cannot mark is assembled as it is, and the gate fails when its object
       holds instructions (`instrument.cs` counts them): `client.asm` once dropped out of
       sight that way, silently, through one `%if` over `equ` symbols.
   - **coverage-guided fuzzing** of every parser and state machine (HTTP/1.1 requests and
     responses, chunked bodies, HPACK, HTTP/2 frames and connections). Built 2026-11-26
     (`tests/fuzz/`), starting with HTTP/1.1 requests:
     - **How it steers:** assembly has no compiler instrumentation, so the Fuzz configuration
       reuses the coverage instrument: the same markers, placed in libFuzzer's
       `__libfuzzer_extra_counters` section (`instrument.cs --section`). libFuzzer then steers
       by the core's own 2,389 blocks and branch edges, not only by the C harness's. This
       replaces the first plan, AFL++ in binary-instrumentation mode: it needs no emulator and
       runs at native speed. libFuzzer cannot see what the assembly compares against, so each
       fuzzer has a dictionary of the words its parser compares (`<name>.dict`).
     - **What each fuzzer checks,** with clang's libFuzzer, AddressSanitizer and
       UndefinedBehaviorSanitizer: every input at every CPU tier, with identical results; the
       input against an inaccessible page, so a read past it crashes; the result's documented
       forms; every pointer returned lies inside the input; and the input arriving in two to
       five reads, cut where its hash says (a cut taken from its first octet fell near 28% of
       nearly every request), gives the one-shot result.
     - **The fuzzers:** `h1_request`; `h1_response` (also RFC 9112 6.3's framing outcome for
       the status and method); `chunked`, against an oracle written from the decoder's
       documented grammar, state for state, whole, in reads and one octet at a time, then the
       trailer section; `hpack`, block sequences sharing a table, with every fully decoded
       block encoded again and decoded by a peer, whose table must stay entry for entry the
       encoder's; `h2_request`, field lists through RFC 9113's request and trailer rules, with
       everything accepted checked apart from the library (pseudo-fields, names, values, the
       request record) and against HTTP/1.1's parser; `server`, whole connections (HTTP/1.1,
       or HTTP/2 after the preface) to a running server on loopback with its drivers linked
       in. The server must close after the client's FIN, and must answer the first request
       as `httpasm_h1_parse_request` judges it: the refusal's status, the handler's 200
       naming the same method, target and body length, or 413. A broken first request-line
       with no `HTTP/` in it gets the close alone, by design: it is no HTTP/1.x request,
       RFC 9112 2.2. HTTP/2 answers must be whole frames, SETTINGS first, and a plain GET on
       a new connection must still be answered after every input; `h1_write`, the HTTP/1.1
       writers, whose every accepted output must parse back with the caller's status, method,
       target, Host and fields, and the framing and persistence the writer reported. It found
       two places where HttpAsm wrote what its own parsers refuse:
       - a Content-Length past 2^63 - 1, now refused by both writers;
       - a request target whose form did not suit the method (`PO S HTTP/1.1`). The request
         writer now applies the parser's form rules (CONNECT's authority-form through the
         shared authority macros), and checks Host with `HA_URI_HOST`;

       and `client`, the HTTP/1.1 client against an in-process server that answers with the
       input. Every response the client returns must be what the parsers read in those
       octets: status, fields, the body by its framing, and trailers. It found
       `httpasm_client_connect` failing with -EINTR when a signal interrupted the connect;
       connect is never restarted. The client now waits for the attempt with `poll` against
       the timeout and reads `SO_ERROR`. `tests/native/signals` connects 2,000 times under a
       100 µs timer signal; it fails without the fix and passes with it.
     - **The first campaigns:** `h1_request`, 10.7 million inputs in 60 s; `chunked` 3.6
       million; `h1_response` 7.8 million; `hpack` 19.5 million in 300 s. Planted failures
       (in a check, and in the chunked oracle) were found within seconds and printed in base64.
     - **What they found** (each fixed, with a regression test and seed):
       - the response parser framed a 204 to CONNECT as a plain 204 and a 099 to CONNECT as a
         tunnel; every 2xx to CONNECT is a tunnel (RFC 9110 9.3.6), and an invalid code below
         100 is framed as a 5xx's (RFC 9110 15);
       - the field lookup folded every octet with `| 0x20`, which is exact only for tokens, but
         HPACK looks up names nobody has validated yet: the decoder gave `\x1apath` the id of
         `:path`, and the encoder would send `content\rlength` as the static table's
         `content-length`. Only letters fold now;
       - HTTP/2 accepted authorities HTTP/1.1 refuses, which an HTTP/2 front could pass to an
         HTTP/1.1 hop: CONNECT's `:authority` without a port (`example.c43`), `:authority` and
         Host with any octets but CTLs and `@`, and `[%:]`, which only HTTP/1.1's target scan
         caught. `h2_request` checks every accepted list against `httpasm_h1_parse_request`.
         Now one text, `include/semantics/authority.inc`, checks HTTP/1.1's Host, CONNECT
         target and http(s) absolute-form authority and HTTP/2's `:authority` and Host:
         `uri-host [ ":" port ]` with IP-literals held to IPv6's and IPvFuture's octets, and
         for CONNECT a port of 1 to 65535 (RFC 9110 9.3.6);
       - the HPACK encoder reused a dynamic entry's name by known-field id alone (CI's campaign,
         2026-11-27): a known name without a static entry, `connection`, after a field spelled
         `connectiOn`, came back from the peer as `connectiOn`, whose spelling the peer's entry
         keeps. Only a name with a static entry went in by that entry's index, with the static
         table's lower-case spelling on both sides; any other entry's name now serves only a
         name spelled the same, octet for octet. HttpAsm's own HTTP/2 answers lower-case their
         names first, so only a direct caller of `httpasm_hpack_encode` saw it;
       - the client returned a parser's status, -431 or -400, for a refused trailer section,
         where its contract promises -HTTPASM_ERROR_* (a 10-minute campaign of `client`,
         2026-11-27). The finding itself was the oracle's: it gave a response's trailers the
         head's 128 field records where the client gives them what its 256 leave
         (`HTTPASM_CLIENT_FIELDS`, now in `httpasm.h`), and it took any result below -37 for
         I/O, so no refusal of trailers was ever checked. The trailer parser now names its
         rule (in `edx`, which its C signature has no place for), the client returns it, and
         the oracle accepts nothing outside -HTTPASM_ERROR_* and -errno.
     - Seeds live in `tests/fuzz/seeds/<name>/`. Every finding becomes a seed and a regression
       test once fixed. CI runs each fuzzer for 30 s.
     - **Replay:** `run.sh merge` minimizes each fuzzer's corpus into `tests/fuzz/corpus/<name>/`,
       which is committed (2,940 inputs, 460 KB, on 2026-11-26). `replay.sh` builds each harness
       with `replay.c` instead of libFuzzer and runs it on the seeds and the corpus, with every
       check. `run-linux.sh` does this on every test run against the build's own objects, so
       the fuzzers' findings stay deterministic tests. In the coverage run it does the same
       against the Coverage objects, so what the fuzzers reached counts toward the gate.
       Adding the replay exposed a bug in the test runner: `run_native`'s status was its last
       command's, so on AVX-512 runners a failing tier or fallback program passed.
   - **differential fuzzing** against llhttp and picohttpparser (HTTP/1.1) and nghttp2 (HPACK,
     HTTP/2). Every difference in verdict or parsed fields is triaged against the RFC. Built
     2026-11-26, with the references pinned by SHA-256 in `tests/tools.sh` (nghttp2 1.71.0,
     llhttp 9.4.4, picohttpparser dd573d8) and compiled into the fuzzers only (`one.sh`):
     - `hpack_nghttp2`: block sequences through HttpAsm's decoder and nghttp2's inflater. Same
       verdict, same fields and never-indexed marks, same table size after every block.
       Limits under 4096 are left out on purpose: HttpAsm's decoder then starts at the limit,
       nghttp2's at 4096 waiting for a size update. 1.34 million inputs, no difference;
     - `h1_request_diff`: request heads through HttpAsm, llhttp (strict) and picohttpparser.
       Where two accept, everything both report must agree: head length, method, target,
       version, fields, and llhttp's framing. Where one refuses what the other accepts, the
       class must be listed in `h1_request_diff.triage` with its RFC reason. 38 classes
       triaged from surveys (`HTTPASM_FUZZ_SURVEY`) of 19 million inputs, then of about 190
       million (16 workers, 10 minutes); CI's own campaign found one more, which a gate that
       fails on unknown classes is for. They include HTTP/0.9 lines llhttp takes, bare LF, and
       the Host and framing rules the references leave to the application. It found one real
       difference: `Transfer-Encoding: chunked\xD8` (an obs-text
       octet after the token, or `chunked x`) was read as chunked, where llhttp reads another
       coding. A coding's token must now end its element (OWS, then `,`, `;` or the end).
   - **a single-thread benchmark harness:** each routine on fixed inputs, in nanoseconds per
     call and octets per nanosecond, paired with an A/A control, against picohttpparser,
     llhttp and nghttp2. Built 2026-11-26 as `benchmarks/rivals/` and `benchmarks/micro`, then
     the same day folded into one framework, `benchmarks/bench.sh` (`benchmarks/README.md`):
     tiers, parsers and rivals suites; verdicts from paired rounds with a bootstrap 95%
     interval against the A/A twin; an in-process A/B of two builds; exact instruction counts
     under Intel SDE; llvm-mca's loop predictions. Each instrument was validated before use
     (the README has the numbers). The rivals are compiled at their best (`-O3
     -march=native`), in one process on one core, interleaved. The first run is step 4's
     baseline:
     - picohttpparser parses request heads 2.1-2.3x faster than HttpAsm, while checking
       little beyond line structure;
     - llhttp is level with HttpAsm, or up to 1.34x slower;
     - HttpAsm decodes HPACK 1.48x faster than nghttp2;
     - HttpAsm's best tier equals its v1. Acceleration must reach the whole parse, not one
       routine;
   - **constant-time checks**, for M2: valgrind with secrets marked undefined (done 2026-11-27:
     `tests/ct/run.sh`, M2's proof below), and statistical timing tests (done 2026-11-28:
     `tests/ct/dudect.sh`, local only, the same bullet).
3. *Tests from every angle* for M1's rows: section 2's matrix for each proven row. Also the
   published attack corpora (request smuggling, HTTP/2 floods, HPACK bombs, slowloris on both
   versions), memory and connection exhaustion, and races between deferred answers and stops.
   The IP-literal's IPv6 structure was an open item (only its octets were checked): closed
   2026-11-26 by `semantics/ipv6.asm`. It enforces eight pieces, or seven at most with one
   "::", an IPv4 tail last, and dec-octets without a leading zero. `AuthorityTests` holds all
   eight entry points (HTTP/1.1's Host, absolute-form and CONNECT, parsed and written;
   HTTP/2's :authority and Host) to one RFC 3986 verdict on 78 vectors, RFC 4291 2.2's
   among them.

   Progress, 2026-11-26:
   - **Coverage:** the fuzz corpora replayed in the coverage run raised it to 94.2% of blocks
     and 88.0% of branch edges. Where coverage was thin, new fuzzers were written:
     - `h1_write`: the writers emitted a Content-Length and target forms that HttpAsm's own
       parsers refuse;
     - `client`: connect failed on EINTR;
     - `server` on io_uring too.
   - **Stops and races:** a graceful stop now waits for one measured round trip on every
     HTTP/2 connection, idle ones included. It sends GOAWAY(2^31 - 1), then a PING, and
     sends the final GOAWAY after the ACK. Closing idle connections at once refused requests
     already on their way, which CI's coverage run caught (`ShutsDownGracefully`). The
     client tests' fake server no longer races its own test's end.
   - **CPU detection:** `tests/native/cpu` checks `httpasm_cpu_found()` against an independent
     reading of CPUID and XGETBV, natively and under 13 of SDE's CPU models (from SSE3-only to
     AVX-512 with SHA512), each with the x86-64 level it must reach. All 22 models SDE offers
     matched when first run.
   - **Error paths:** `tests/native/faults` fails each allocation of a whole server's life in
     turn, by interposing malloc, calloc and realloc. It also fails 16 system calls, one each,
     through seccomp. Every case runs in a child that must end by itself: no crash, no hang.
     On the first run, 49 children ended by themselves. 23 of them saw the failure reported by
     an API (create, start, the client's connect or send), and 26 finished whole. None crashed
     or hung.
   - **Descriptor exhaustion:** when `accept4` failed with EMFILE (or ENFILE, ENOBUFS, ENOMEM),
     the worker returned to its wait. The connection it could not take stayed in the backlog,
     so the listener stayed readable, and both backends woke the worker again at once: a core
     at full CPU for as long as descriptors stayed short. The listener now rests 100 ms
     (`pause_accept`; nginx rests 500 ms), then takes the backlog. `tests/native/faults` checks
     it two ways. Every child must stay under 1.5 s of CPU: the one whose `accept4` always
     fails used 9.95 s before the fix and 0.01 s after. A server whose process may open only 4
     more descriptors gets 12 connections from another process, on each backend: it used
     1,088 ms of CPU in the second that followed before the fix and about 1 ms after. Once
     descriptors free, it answers the request that waited in the backlog.
   - **The attack corpora,** under way:
     - **HPACK bomb** (RFC 7541 7.3): past its output's limits, the decoder still copied every
       field it could fit, so each 1-octet reference to a 600-octet dynamic entry copied the
       entry again. Once the output is full it now writes nothing and only measures, at a
       constant cost per octet (`HpackTests.WritesNothingOnceTheOutputIsFull`: a canary
       after the records survives every kind of field; the old decoder overwrote it).
     - **The HTTP/2 floods** (RFC 9113 10.5). `tests/native/floods` runs 17 published floods
       against a server in its own process, on each backend, and checks three things. Each
       flood must be served or cut with ENHANCE_YOUR_CALM, as it should be. The server's CPU
       per octet must stay within 4x a PING flood's (an HPACK bomb within 4x a same-size block
       of static references). A client that never reads must not grow the heap (malloc is
       interposed). The before and after (fastest of 3 runs, WSL, i9-13900K):

       | Flood | Published as | Before | After |
       |---|---|---|---|
       | SETTINGS of 2,730 `INITIAL_WINDOW_SIZE` values, 100 streams open | RFC 9113 10.5 | 11.19x | 0.69x |
       | WINDOW_UPDATE on stream 0, 100 streams open | RFC 9113 10.5 | 10.61x | 0.53x |
       | empty SETTINGS | CVE-2019-9515 | 5.10x | 2.32x |
       | WINDOW_UPDATE on each of 100 streams | RFC 9113 10.5 | 3.20x | 1.37x |
       | 1-octet references to a 400-octet entry | RFC 7541 7.3 | 5.89x plain | 1.10x plain |
       | PRIORITY, empty DATA, unknown types | CVE-2019-9513, 9518 | served | cut |
       | resets the server is made to send | CVE-2025-8671 | served | cut |

       The fixes (src/HttpAsm/h2.asm):
       - **A glitch budget** (nghttp2 1.71's: 10,000 at once, 330 a second): PRIORITY, empty
         DATA without END_STREAM, unknown frame types, refusals, and every stream error the
         peer causes.
       - **Server-provoked resets count:** resets the peer makes the server send count for
         the rapid-reset rule like its own (CVE-2025-8671, "MadeYouReset").
       - **SETTINGS:** checks each `INITIAL_WINDOW_SIZE` in order, then applies the frame's
         net change in one walk over the streams.
       - **WINDOW_UPDATE on stream 0** walks the streams only when a body waits for the
         connection's window.
       - **Stream lookup:** a stream is found by four ids per SSE2 compare.
       - **Empty copies are skipped:** an empty `rep movsb` costs about 30 ns here, because
         FSRM's fast path starts at 1 octet. It made every empty SETTINGS frame's ACK cost
         2.3 times a PING's.
       A non-reading client never grew the heap: the server stops reading the moment its
       socket refuses output, before the 1 MiB mark. `Http2FrameTests` holds the protocol
       side: each glitch flood, the budget's refill, four ways to provoke resets, and
       `INITIAL_WINDOW_SIZE` repeated in one frame (in order, and only the net change applied).
     - **Slow clients, and the deadline that cut transfers.** The deadline was set when a head
       began (HTTP/1.1), when an answer was queued (HTTP/1.1), or when any frame arrived
       (HTTP/2), and expiring closed the connection whatever was in flight. That caused three
       bugs:
       - an answer or an upload that took longer than the idle timeout was cut. In the tests,
         an 8 MiB answer read at about 6 MB/s arrived with 4,453,647 of 8,388,608 octets;
       - an HTTP/2 connection that only sent PINGs stayed open forever;
       - a field block trickled one empty CONTINUATION at a time lived until the CONTINUATION
         limit.

       The idle timeout is now a window judged by progress (Architecture, "Timeouts"). Tests,
       each failing against the old library where it should:
       - `SendsAnswersLongerThanTheIdleTimeout` (both versions) and
         `TakesBodiesLongerThanTheIdleTimeout`;
       - `CutsSlowRequests`: slowloris and RUDY on HTTP/1.1, and slow headers and a slow body
         on HTTP/2;
       - `CutsSlowReaders`: 16 MiB read at 200 octets a second; what arrives is what the
         kernel buffered;
       - `ClosesIdleConnectionsThatOnlyPing`;
       - `AnswersStuckStreams408`: a stuck upload behind a stream of real requests.
     - **Request smuggling** (`SmugglingTests`). The two published mutation sets are
       reproduced octet for octet from their pinned sources (`SmugglingCorpus`):
       - defparam/smuggler's default and exhaustive configs, 750 mutations, UTF-8 as
         smuggler.py sends them;
       - PortSwigger's HTTP Request Smuggler, 94 HTTP/1 Transfer-Encoding and Content-Length
         permutations.

       Each case is judged twice: by `httpasm_h1_parse_request`, and by a strict RFC 9112
       head check written for the test alone. The two agree on all of them. Both tools send
       Content-Length with every mutation, so a server that refuses the two together never
       reads the mangled coding at all. Each Transfer-Encoding mutation therefore runs again
       without Content-Length (827 more), where the coding alone decides.

       Against the parser from before `2ce3f44`, 132 of those disagree (for example,
       `chunked X: X` taken as chunked). The published sets alone would not have caught it.
       PortSwigger's 12 HTTP/2 permutations (CR LF in values, names with spaces, stuffed
       pseudo-fields, `h2CL`) are each refused before any handler sees them.
   - **The coverage gate** (2026-11-26) is on in CI: every marker runs under the tests or is
     listed in `tests/coverage/unreachable.tsv` with its reason, and no listed marker runs.
     A reason is a proof (`unreachable:`), a named condition no test provokes yet (`rare:`),
     or an exemption from going stale: a race (`race:`, between threads or between the worker
     and the kernel's completions) or a kernel's behavior (`kernel:`, since the gate runs on
     WSL's 5.15 and on CI's runner kernel). The walk read every unrun marker, from 678 at the
     first measurement, and gave each a test or its entry. Reading why a branch never ran was
     a bug detector of its own; it found and fixed:
     - a remote heap overflow in the server's trailers, an out-of-bounds read in the client's
       trailers, and an allocation sized by an untrusted Content-Length;
     - a worker at 100% CPU, on both backends, for a client that half-closed and read nothing
       while its answer waited for the socket (epoll's EPOLLRDHUP asked for while output
       waited; io_uring's polls report POLLRDHUP to a poll for room on kernels before upstream
       74c1f1048e44, so a writer's poll is multishot now);
     - a stuck HTTP/2 stream's 408 or reset left unsent until the connection's next activity
       (the expiry now flushes what the sweep answered), the client writing a request into a
       CONNECT tunnel, a connect timeout reported as EINPROGRESS, and a server that could not
       answer during the epoch's first second;
     - a half-closed client losing answers: an HTTP/2 connection closed at the end of the
       stream without its deferred streams' answers, and a FIN seen while an HTTP/1.1
       exchange was deferred counted as the end read, so the requests sent before it were
       never read (the connection closed over them, a reset). Found when CI's gate saw
       markers run in one run and not the next: the faults scenario's deferred HTTP/2 answer
       was encoded only when its thread beat the client's FIN;
     - tests whose comments claimed paths they never reached (each made to reach it, or its
       claim corrected).
     Fault injection became deterministic on the way (`tests/native/faults`). On the
     scenario's own thread, an allocation is named by its ordinal. On the worker and the
     answering threads, it is named by the scenario's step (one connection each), its call
     site and which call of that site it is: an ordinal over threads that run at once named a
     different allocation from run to run, and the HTTP/2 answer's copy went unfailed in one
     coverage run. Every system call's k-th call fails through a seccomp supervisor. Three
     floods joined the corpus, each ending at a glitch site of its own.
4. *Acceleration:* SSE4.2, AVX2 and AVX-512 versions of the hot paths. These are line and
   field scanning, token and value validation, header-name lookup and case folding,
   chunk-size parsing, HPACK's Huffman code and integers, frame headers, and response writing.
   Each is measured against its v1 version and the rivals.
   - **How each change is chosen and proven** (the owner's decisions, 2026-11-26): the
     benchmark framework (`benchmarks/bench.sh`) profiles a routine exactly (SDE's
     instruction counts per function), the change is kept only when its tier verdict, or an
     A/B against the commit before it in 3 processes that agree, proves it faster. Nothing
     AVX-512 is written where it cannot be measured (this machine has none), so the versions
     are v2 (SSE4.2, SSSE3) and v3 (AVX2).
   - **The HTTP/1.1 field lines** (2026-11-26), the first: 55% of a browser request's
     instructions. `ha_h1_fields` scans each line 16 octets a step at v2: the name's octets
     classified as tchar by two pshufb lookups (tables computed from the RFC's definition and
     proven at assembly time for all 256 octets), the value's CR and its forbidden octets
     found in one pass. Request heads parse 1.10-1.18x faster than at v1; picohttpparser's
     lead fell from 2.5x to 1.8x, and llhttp is now slower on every head measured.
     `tests/native/tiers` compares every tier with v1 on 44,850 heads that end against an
     inaccessible page.
   - **The field-name lookup** (2026-11-26), 20% of the browser request's instructions after
     that. `ha_field_lookup` serves HTTP/1.1, HPACK and the writers. At v2 it compares a
     candidate 16 octets at a time against two generated rows per known name (lower case and
     upper case; an octet must equal one of them, which keeps the compare exact for any octet),
     with the key from two 16-bit loads. 1.42x faster than v1 in the same build; against the
     commit before, 1.43x on the lookup alone, 1.06x on HPACK encoding and 1.10x on the API
     POST head, while the browser head ran 10% fewer instructions in the same time: its lookups
     are not on the chain of line scans that sets its time. `tests/native/tiers` compares every
     tier on 279,050 names: every known one, in mixed case, with each octet replaced by near
     misses, against the guard page.
   - **The one-pass request head** (2026-11-26). The classic flow finds the head's end first
     (`ha_find_lf` line by line, every LF checked for its CR), then parses every line again: a
     second pass, 16% of the browser request's instructions, with a loop exit to predict per
     line. From v2 up, a head searched from its request-line (a message's first call) is read
     once: the method and the request-target 16 octets a step (`ha_target_lo`, the target
     class as a pshufb table, proven like tchar's), the HTTP-version and the target's form by
     the classic code, and the field lines by `ha_h1_fields_v2`, which finds the empty line on
     the way and applies the same rules (`H1_FIELD_RULES`, one source expanded in both
     routines). Every read stays below min(len, max_head), the bound no acceptable head
     crosses. The one-pass flow only ever accepts: a refusal, a cut head, a long method or a
     step near a page's end restarts the classic flow, which names the outcome, so the two
     flows cannot disagree (request.asm's `.one_pass` gives the argument). A resumed search
     keeps the classic flow, which scans only the new octets. The browser request now parses
     2.09x faster than at v1 and 1.70-1.72x faster than before (A/B, 3 processes, v1 unmoved),
     and picohttpparser's lead fell from 1.79x to 1.03x. `tests/native/tiers` adds 340,298
     parses: request-lines of every form and error, framing fields that pass and fail each
     rule, small limits, heads resumed after a cut, and every prefix of one head in 16, all
     against the guard page.
   - **HPACK's Huffman decoding** (2026-11-26). An HTTP/2 server decodes a header block on
     every request, and a browser request's block cost 2.3 us, 60% of it in the Huffman
     automaton: two dependent table loads per octet, about 10 cycles per symbol. From v2 up a
     table decoder takes the next 12 bits at a time from a 64-bit window: one lookup in
     `ha_huff_pair` (generated, 16 KiB) gives up to two symbols, their bits and their count;
     the bits sit in the dword's low byte, so the load feeds the window's shift directly; codes
     past 12 bits go to the canonical tables (`ha_huff_limit`, `_offset`, `_sorted`; the
     generator checks the code is canonical), and a string's last bits to `ha_huff_first_bits`
     (its last symbol and its padding, without a search). Errors, padding and the room are v1's
     exactly: `tests/native/tiers` compares every tier on 233,032 decodes of valid and arbitrary
     Huffman strings against the guard page, with the room from none to plenty. The block
     decodes 1.49x faster than at v1, and nghttp2 is now 2.2x slower than HttpAsm. At v3 the
     same decoder (one macro, `H2_DECODER`) shifts its window with BMI2's `shlx`, which
     touches no flags (`shl` by `cl` merges them, so each shift waited for the compare before
     it): 3.5-5% faster than v2 in the same build, two runs agreeing (`tiers/hpack_decode`).
   - **Whole-token checks and the response writer** (2026-11-27). `ha_token_length` scans a
     token 16 octets a step from v2 (the writers' field names, `httpasm_field_id`,
     `httpasm_token_length`: a 45-octet name 4.6x faster); the writer copies its pieces with
     moves sized to each (no `rep movsb`, whose start-up cost was most of each short copy) and
     makes its decimal digits by multiplication. A 200 with six fields is written 1.17x faster.
     `tests/native/tiers` checks the token scan at every tier on 206,680 inputs against the RFC.
   - **HPACK's Huffman encoding** (2026-11-27). The encoder summed each string's code
     lengths octet by octet, then wrote the codes an octet per flush (7 instructions an
     octet). The sum now takes four octets a step into two independent sums, and the codes go
     out 32 bits at a time (one byte-swapped store): the browser request's 18 fields encode
     1.67x faster at every tier, octet for octet the same block (60,000 blocks compared
     between the two builds).
   - **Chunk sizes** (2026-11-27). The chunked decoder is a state machine that keeps its
     state between calls, octet by octet: about 20 instructions per octet of framing, most of a
     small chunk's cost. At a chunk's first octet it now takes a whole chunk at once when the
     size line is plain and the chunk is all here (the size in registers, the data moved down
     by moves sized to it, both CRLFs checked before anything is written), and gives anything
     else (extensions, whitespace, a numeral the state machine refuses, a chunk not all here)
     back to the state machine at that octet, unchanged: 2.6x faster on 16-octet chunks, 1.04x
     on 1 KiB ones (the copy dominates). Serves every tier; the chunked fuzzer's oracle checks
     it whole, in reads and one octet at a time (4.5 million inputs, the corpus merged).
   - **The one-pass response head** (2026-11-27), the client's side of the same change. From
     v2 up, a response head searched from its start is read once: the status-line's 13 fixed
     octets by the classic checks, the reason-phrase 16 octets a step to its CR, and the field
     lines by `ha_h1_fields_v2` in the response mode (a second rule table, `h1_response_rule`:
     only the framing rules). The response parser rewrites an obs-fold in place, which only the
     classic flow does: the one-pass flow hands such a head back untouched, as it hands back a
     refusal, a cut head or a step near a page's end, so the two flows cannot disagree
     (response.asm's `.one_pass`). A typical 200 with twelve fields parses 2.16x faster than
     at v1 (186 ns) and 1.60-1.62x faster than before (A/B, 3 processes); picohttpparser's lead
     of 1.6x is gone (1.009x, noise), and llhttp takes 2.16x as long. `tests/native/tiers` adds
     330,147 response parses at every tier, each tier on a fresh copy of the input with the
     octets each parse leaves in the buffer compared too (the obs-fold rewrite), and a stale
     resume point past the data (now documented in `httpasm.h`: ignored, the search starts
     over), which the coverage gate found untested.
   - **HTTP/2's request rules** (2026-11-27). On the browser request's 18 fields
     `httpasm_h2_request` ran 5,133 instructions, 30% of them in `h2_name` (each name octet by
     octet) and 512 in the `:path`'s octet loop. From v2 both use `ha_span_v2`, one routine for
     every span of a nibble-table class (`ha_token_length`'s v2, made a routine: the table in
     `xmm3`): names with `ha_ltchar_lo` (a tchar but A-Z, proven like tchar's), the `:path` by
     runs of target octets between percent-encodings (`ha_target_lo`). Pseudo-field names are
     compared by two loads instead of `repe cmpsb`. 3,706 instructions; 1.13-1.16x faster
     (A/B, 3 processes). v1 measured 0.90-0.92x of itself before: its two loops had moved, and
     starting them on 32-octet windows brought it to 0.97x, the rest being the per-name tier
     test. `tests/native/tiers` compares every tier on 70,165 header lists, names and paths
     against the guard page.
   - **Frame headers and HPACK integers: measured, nothing to gain** (2026-11-27). The whole
     server under SDE (one worker, h2load, 20,000 HTTP/2 requests one at a time): 4,960
     user-space instructions a request, of which reading a frame's 9-octet header is about 20
     (0.4%) and writing the answer's frames about 105 (2%); a header block's integers are 2.9%
     of its decoding (6 instructions each on the one-octet path every index and length in a
     browser's block takes). Nothing there for vectors, and less than the A/A noise for scalar
     work. The same profile shows where an HTTP/2 request's instructions go instead: the request
     rules (about 20%, `:authority`'s octet-by-octet grammar the largest part on a short
     request), HPACK (18%), the allocator (11%: a stream and a head block per request, freed
     after), the head's copy into its stream (9%).
   - **AVX2 for the one-pass head: measured, not kept** (2026-11-26). 32-octet steps (with a
     VEX-encoded lookup) ran 13.5% fewer instructions and 1-2% more time than v2 in the same
     build (`tiers/h1_parse_request`, every tier): a head's time is the chain from one line's
     end to the next line's start, which wider steps do not shorten. v3 runs v2's code.

*H is done when:* the coverage gate passes; set-length fuzzing campaigns run clean (short ones
in CI); differential fuzzing has no untriaged difference; every row passes on every tier and
both backends; the measurements are recorded.

*The closing campaign* (2026-11-27, every fuzzer 600 s on one core each, every input at every
tier the CPU has, after step 4's last change): h1_request 85.2 million inputs, h1_request_diff
43.8 million (every difference from llhttp and picohttpparser in its triaged classes), h1_response
62.2 million, chunked 33.9 million, h2_request 104.2 million, hpack 46.3 million, hpack_nghttp2
2.0 million (no difference from nghttp2), h1_write 2.5 million, client 5.1 million, server 3.7
million: clean, once the campaign's one finding (the client's trailer refusals, above) was fixed.
CI's 30-second campaigns found the other (the HPACK encoder's names, above) the same day.

**M2: crypto in assembly + TLS 1.3 (RFC 9846)** (complete, 2026-12-01):
1. *Documents:*
   - re-pin RFC 9846 in place of RFC 8446;
   - TLS: RFC 10024, 9963, 8449, 7301, 6066, 7919, 9849 with 9180, 9149, 9850, 9345;
   - certificate compression: RFC 8879 with 1950, 1951, 7932 and 8878;
   - crypto standards: FIPS 180-4, 202, 197, 198-1, 186-5 and 203; SP 800-38D and 800-186;
     RFC 7748, 8032, 8439, 5869 and 8017;
   - their official test vectors (NIST CAVP/ACVP, the documents' own), and Project
     Wycheproof's.
2. *Crypto primitives,* each with a constant-time v1 version and accelerated tiers:
   - **hashes:** SHA-256, SHA-384/512, SHA-3 and SHAKE;
   - **MACs and KDFs:** HMAC, HKDF;
   - **AEADs:** AES-128/256-GCM (AES-NI, VAES and VPCLMULQDQ at 256 and 512 bits, a bitsliced
     fallback), ChaCha20-Poly1305;
   - **key exchange:** X25519, X448, ECDH on P-256/384/521, FFDHE 2048-8192, ML-KEM-768/1024,
     and RFC 10024's hybrids;
   - **signatures:** ECDSA P-256/384/521, Ed25519, Ed448, RSA-PSS and PKCS#1 v1.5
     (2048-8192 bits);
   - **randomness:** getrandom.

   Proof: every official vector and Wycheproof's, differential fuzzing against OpenSSL,
   constant-time checks, every tier. Measured single-threaded against OpenSSL, BoringSSL and
   AWS-LC.
   - **The vectors** are pinned in `tests/tools.sh` like the test tools: NIST's CAVP archives
     (from 2026-11-27, SHA-1/SHA-2's byte-oriented ShortMsg, LongMsg and Monte files), and
     Project Wycheproof's files at commit 65ca494 (2026-11-11) as each primitive needs them.
     `tests/run-linux.sh` names the directory in `HTTPASM_VECTORS` with
     `HTTPASM_REQUIRE_VECTORS=1`, so a vector test cannot skip there.
   - **Constant time** (2026-11-27), `tests/ct/run.sh` (CI runs it): every function of the C ABI
     that takes a secret runs under valgrind's memcheck with the secret marked undefined
     (`tests/native/ct.c`: hashes, HMAC and HKDF, AES and its GCM, ChaCha20, Poly1305 and their
     AEAD, X25519 and X448, P-256, P-384 and P-521's public keys, shared secrets and signatures,
     n - 18 among P-521's keys, Ed25519 and Ed448, ML-KEM's three sizes with a valid and a
     tampered ciphertext, FFDHE, RSA's prepared keys and both signatures at 1024 and 2048 bits),
     at every tier valgrind's CPU offers (v1, v2, v3). memcheck follows undefinedness bit by bit
     and reports a branch, a memory address or a system call argument it reaches; cmov, masks,
     adc of masks and table scans by mask are data flow, which it lets through, so the check
     sees exactly what constant time forbids. The library under it is the ConstantTime build
     (`Directory.Build.props`: `-DHTTPASM_CT`), which differs from Release in two ways:
     `HA_DECLASSIFY` (`httpasm_core.inc`) marks defined the few values computed from a secret
     whose outcome is public by design, each at its site with its reason (a private key refused
     as out of range, RFC 6979's redrawn candidate, r or s of 0, an AEAD tag's verdict, X25519's
     and X448's all-zero output, ML-KEM's rho and dk's embedded ek, an RSA prime's length and its
     key's checks); and its CPU detection takes ADX with BMI2, which valgrind's CPU executes but
     does not report, so the curves' and RSA's mulx/adcx/adox versions run too. A negative
     control (a branch on a secret octet) must be reported first. What memcheck cannot run is
     named in the script: the SHA extensions and VAES (valgrind raises SIGILL; the AES-NI and
     scalar versions run instead) and AVX-512, straight-line versions that tests/native/tiers
     proves equal to v1. *Its first run found* (all fixed in the same commit, each a site memcheck
     named): RSA's private numbers (p, q, dp, dq, q^-1) and signing's EM were loaded by
     rsa_load_be, which skips leading zero octets and so looked at secret ones (now
     `rsa_load_secret`: every octet placed by its position, the octets past the limbs ORed into
     one verdict); p q = n, the key's test signature and signing's fault check compared with
     `repe cmpsq`, which stops at the first differing limb of a secret value (now `rsa_differ`:
     an OR of XORs, one verdict); and RS_LEAVE wiped the 4 KiB under the frame below rsp, which
     the System V ABI does not lend beyond the red zone (now rsp moves down over them first). Its
     reports also showed the expected public-by-design sites above, and no finding in the curves,
     the Edwards and Montgomery code, ML-KEM, the AEADs or the hashes. The fixes cost nothing
     measurable: `bench.sh ab` against the commit before them (RSA signing at 2048, 3072 and
     4096 bits with both paddings, key preparation, verification, FFDHE2048) says "no
     difference" at the best tier and at v1, every process within 0.991x to 1.010x. Measured:
     under a minute with the build (the memcheck run itself about five seconds).
     *The server engine* (2026-11-28, `engine()` in `tests/native/ct.c`): 13 whole TLS 1.3
     handshakes against a client the check builds from the library's primitives (its own secrets
     unmarked; it reads the server's output only once that is marked public, so every report is
     the server's), with the server's key loaded from a PEM text whose base64 is secret and every
     octet its random source draws secret: every group's key exchange (ffdhe2048 for the five
     FFDHE groups, whose code is one; the three hybrids), each kind of server key (RSA, RSA-PSS,
     P-256, P-384, P-521, Ed25519, Ed448), the three suites, a HelloRetryRequest, middlebox
     compatibility, client authentication (P-256 and RSA clients, one declined, one required),
     post-handshake authentication answered and declined, KeyUpdates asked by each side,
     application data and close_notify each way, a forged Finished and a forged record. What the
     engine publishes by design is declassified where it is published, each site with its
     reason: the handshake messages it sends, once built (the ServerHello's random and share, the
     CertificateVerify's signature, the Finished's verify_data, a post-handshake request's
     context: they go to the peer and into the transcript, which signatures and verifications
     read); the handshake messages and alerts it receives, once opened (it parses them); an
     opened record's content type, beside its length; ECDSA's r and s before their DER; and a
     loaded key's public half (d G, an Edwards key's A). Application data stays secret both
     ways, and so does every key and the Finished compare's operands. *Its first run found*,
     beyond those policy sites: the key loader compared a file's EC and Ed25519 public key with
     the one it derives from the secret scalar or seed, and httpasm_private_key_matches compared
     a certificate's with it, both while that derived key was still secret (now it is
     declassified as it is made, and the Edwards compare reads the public copy); and the
     CertificateVerify's DER encoding of r and s branched on their leading octets, which made
     the message's length, and its record's, follow them (public, as the signature is: now
     declassified first). Two mutations prove the check sees the engine: a branch on received
     application data, and the Finished compare exiting at its first differing octet, each
     reported at its site (then reverted). Shipped code is unchanged but for the Edwards
     compare's source (the same octets). Measured: the memcheck run grew from about 5 to about
     10.5 seconds (WSL, all three tiers).
     *The client engine* (2026-11-30, `ct_client_handshake` in `tests/native/ct.c`): 13 whole
     handshakes of the client engine against the server engine, which holds nothing secret there
     (its keys loaded from their DER files unmarked, its draws unmarked, the client's output
     reaching it marked public: on the wire), so every report is the client's. The client's key is
     loaded from a PEM text whose base64 is secret, and every octet its random source draws is
     secret: the library's own offer (two shares, X25519MLKEM768's and x25519's, the one not taken
     wiped), every group's key exchange with one share, each kind of server key's
     CertificateVerify verified and each kind of client key signing its own (RSA, RSA-PSS, P-256,
     P-384, P-521, Ed25519, Ed448), the three suites, a HelloRetryRequest (a second share drawn),
     client authentication requested, required and declined, post-handshake requests answered and
     declined, KeyUpdates asked by each side, application data and close_notify each way, a
     forged record. What the client publishes by design is what the server does (the messages it
     sends once built, those it receives once opened, a record's content type, ECDSA's r and s),
     and its legacy_session_id once drawn. *Its first run found* one report: the ServerHello's
     legacy_session_id_echo compared with the connection's copy of our session id, which the
     engine had published only inside the hello it sent; public by design (it goes out in the
     hello's clear text), the copy is now declassified where it is drawn. No forged Finished: the
     server engine cannot be made to send one, and a bad Finished runs a good one's compare up to
     its verdict, which is public by design. A mutation proves the check sees the client: its
     Finished compare exiting at the first differing octet was reported at its site, 1,392 times
     over the three tiers (then reverted). *4f1 added* a 14th, a named hello (the server's SNI
     callback), both sides' protocol lists and both sides' key logs, whose callback copies each
     secret as a caller's log would; and to the resumption runs a named full handshake and a
     named 0-RTT resumption (the early secret logged on both sides): the engines hand the logs
     every secret by pointer and length, and nothing of theirs branched on one or addressed
     memory by it.
     *On the hardware,* `tests/ct/dudect.sh` (local only, like the benchmarks: a shared runner's
     timing is noise) applies dudect's method (Reparaz, Balasch and Verbauwhede, DATE 2017) to
     what memcheck cannot run or cannot see: the best tier's SHA-extension and VAES versions (and
     AVX-512's on a CPU that has it), and instructions whose latency follows their operands. A
     fixed secret chosen to be special (zero keys, d = 1, P-521's n - 18, a valid ML-KEM
     ciphertext, RSA's zero digest, FFDHE's exponent 2^255) and random ones are interleaved in a
     random order, each call timed with rdtscp between lfences, and Welch's t compares the classes
     over all times and below the 99th, 95th, 90th, 75th and 50th percentiles; |t| above 10
     fails, above 4.5 warns (dudect's thresholds). A negative control must fail first: a 64-octet
     compare that stops at its first differing octet (about 135 ticks a call) reached t = 339
     in 20,000 calls. On the i9-13900K (WSL, pinned to one performance core; 2026-11-28, scale 4:
     8,000 to 800,000 calls a line) all 22 lines, eleven functions at v1 and at the best tier
     (v3 with VAES and the SHA extensions; no AVX-512 there), pass: the largest |t| is 2.49.
     Median TSC ticks, v1 / best: AES-256-GCM sealing 1 KiB 28,786 / 612; ChaCha20-Poly1305
     3,814 / 2,564; HMAC-SHA256 of 64 octets 3,288 / 910; X25519 115,174 / 97,348; P-256 ECDH
     159,284 / 154,790 and signing 61,646 / 46,396; P-521 ECDH 1,300,968 / 769,164; Ed25519
     signing 36,046 / 30,530; ML-KEM-768 decapsulation 169,518 / 32,644 (valid and implicitly
     rejected ciphertexts alike); RSA-2048 PKCS#1 signing 3,856,596 / 1,684,814; FFDHE2048's
     public key from a 256-bit exponent 2,040,564 / 892,196. A pass bounds an effect (none this
     many calls could see), it does not prove there is none: memcheck's run is the proof, this
     the hardware's witness. Scale 1 takes 23 seconds with the build.
   - **SHA-256** (2026-11-27), `crypto/sha256.asm`: the running hash and the one-shot form of
     the C ABI (`httpasm_sha256_ctx`), over `ha_sha256_blocks` in two versions: v1 the 64
     rounds unrolled with the working variables renamed by the assembler (no moves between
     rounds), and the SHA extensions' (`sha256rnds2`, `sha256msg1/2`; with SSSE3 and SSE4.1).
     Constant time by construction: no branch or address depends on the data. `final` wipes
     the context and its stack pad. Proven by NIST's 65 short, 64 long and 100 Monte Carlo
     checkpoints at every tier, by .NET's SHA256 on every length to 1,000 octets fed in random
     pieces, and by `tests/native/tiers` against the guard page (15,903 digests). Against
     OpenSSL 3.0.13's `SHA256` on the i9-13900K: 4.38x faster on 64 octets (103.5 against
     453.5 ns: OpenSSL 3's one-shot fetches its provider per call), 1.44x on 1 KiB, level on
     16 KiB (1.41 against 1.37 octets/ns: both at the SHA extensions' own speed). v1 runs at
     0.22x of them. Next for CPUs without the SHA extensions (Intel's client cores before 2021):
     a v3 version with BMI2's `rorx` and an AVX2 message schedule, measured against v1 with the
     SHA bit capped off.
   - **HMAC-SHA256 and HKDF-SHA256** (2026-11-27), `crypto/hmac.asm`, over SHA-256's public
     functions (so SHA-384's versions will be the same code): the HMAC context holds both
     hashes already past their key blocks, the key itself is not kept, and a copy of a fresh
     context MACs under the same key without hashing it again, which HKDF-Expand does once per
     output block. K0, the pad blocks, the inner digest and HKDF's T(i) are wiped before each
     function returns. Proven by RFC 4231's seven examples, NIST's CAVP HMAC file (every
     SHA-256 record, truncated tags included), Wycheproof's 174 HMAC and 86 HKDF tests (the
     8,160-octet limit refused without a write), and .NET's HMACSHA256 and HKDF on random
     keys, messages and lengths, at every tier. Against OpenSSL 3.0.13's `HMAC()`: 6.0x faster
     on 64 octets (253 against 1,524 ns), 2.31x on 1 KiB; HKDF-Expand of one 32-octet key from
     a 32-octet secret takes 230 ns (four SHA-256 compressions), 3.83x v1's.
   - **SHA-512 and SHA-384** (2026-11-27), `crypto/sha512.asm`: one context
     (`httpasm_sha512_ctx`, 208 octets) and one update for both, two inits and two finals (the
     H(0) and the digest's length are all that differ), one-shot forms, over
     `ha_sha512_blocks` in two versions: v1 the 80 rounds unrolled as SHA-256's, with K(t) +
     W(t) added to h before anything that waits for e; v3 (AVX2 with BMI2) the message
     schedule of two blocks at once in YMM registers (one block a 128-bit lane, since
     `vpalignr` and the shifts work per lane; sigma0's ROTR8 as one `vpshufb`), stored as
     W + K while the first block's rounds run and read again by the second block's, and
     scalar rounds with `rorx` and `andn` in the arrangement of OpenSSL's "AVX2 + BMI" code
     (Ch and Maj summed into h piece by piece, a ^ b kept as the next b ^ c, Sigma0 added to
     the next a one round late); a lone last block runs in both lanes. Proven by NIST's
     129 short, 128 long and 100 Monte Carlo checkpoints of each, .NET's SHA512 and SHA384 on
     every length to 1,100 octets in random pieces, and `tests/native/tiers` against the guard
     page. The round sets the speed: alone it takes 6.9 cycles on this core where its
     dependencies allow 5.0 (a dataflow count over 400 rounds); 72 random valid reorderings of
     its 24 instructions, the r13-based LEAs as adds, and copies moved off the chain changed
     nothing beyond the noise, and Intel's arrangement (the Linux kernel's) runs 7.6. So bulk
     hashing is level with OpenSSL, which runs the same rounds; short messages are not.
     Against OpenSSL 3.0.13's `SHA512`/`SHA384`: 2.60x faster on 64 octets (241.5 against
     628.3 ns), 1.20x on 1 KiB, level on 16 KiB (0.61 octets/ns each); v3 is 1.26x v1. The
     SHA512 extensions (Arrow Lake and later) wait for a CPU that can measure them. Next for
     HMAC: the key setup's two compressions (K0 ^ ipad, K0 ^ opad) are independent, so one
     interleaved pass could take them at the cost of about one.
   - **HMAC-SHA384 and HKDF-SHA384** (2026-11-27), TLS_AES_256_GCM_SHA384's key schedule:
     `crypto/hmac.asm` now writes each hash's six functions from one macro (names, block and
     digest sizes, the context's size as literal move counts, so the coverage build's
     preprocessor can expand it); the SHA-256 instance is instruction for instruction the code
     it replaced (objdump compared). `httpasm_hmac_sha384_ctx` is two `httpasm_sha512_ctx`
     (416 octets); HKDF-Expand refuses past 255 * 48 = 12,240 octets. Proven by RFC 4231's
     seven SHA-384 examples, NIST's 300 [L=48] MACs (keys of 50 to 145 octets around the
     128-octet block, tags of 24 to 48), Wycheproof's 174 HMAC and 83 HKDF tests (pinned at
     65ca494 beside SHA-256's), and .NET's HMACSHA384 and HKDF to the limit, at every tier.
     Against OpenSSL 3.0.13's `HMAC()` with `EVP_sha384()`: 2.39x on 64 octets (941.7 against
     2,251 ns: four SHA-512 compressions), 1.50x on 1 KiB; HKDF-Expand of 48 octets from a
     48-octet secret 985 ns, 1.17x v1.
   - **HMAC-SHA512 and HKDF-SHA512** (2026-11-27), RFC 6979's HMAC at P-521 (its HMAC_DRBG
     runs on the digest's hash: ecdsa_secp521r1_sha512's nonces are HMAC-SHA512's): the macro's
     third instance (`crypto/hmac.asm`; SHA-512's start, final and one-shot hash declared there,
     as `crypto/ed25519.asm` and `crypto/rsa.asm` declare them). `httpasm_hmac_sha512_ctx` has
     SHA-384's layout (two `httpasm_sha512_ctx`, 416 octets, struct size 22); HKDF-Expand refuses
     past 255 * 64 = 16,320 octets. No TLS 1.3 cipher suite uses either; both are in the C ABI for
     a caller's protocol. Proven by RFC 4231's seven SHA-512 examples, NIST's 375 [L=64] MACs
     (keys of 100 to 142 octets around the 128-octet block, tags of 32 to 64), Wycheproof's 174
     HMAC and 83 HKDF tests (pinned at 65ca494), .NET's HMACSHA512 and HKDF to the limit, and the
     three HMACs told apart under one key, at every tier. Against OpenSSL 3.0.13's `HMAC()` with
     `EVP_sha512()` (41 rounds): 2.41x on 64 octets (961 against 2,315 ns), 1.51x on 1 KiB.
   - **The AES block cipher** (2026-11-27), `crypto/aes.asm`: AES-128 and AES-256 encryption
     (no AES-192: no TLS 1.3 or QUIC suite uses it; no decryption: GCM, CTR and QUIC's header
     protection never decrypt with the block cipher). Two versions: AES-NI (`aeskeygenassist`
     for the schedule), and v1, constant time without a table (a lookup indexed by key or data
     leaks them through the cache): eight blocks bitsliced over `xmm0-xmm7` with SSE2 only, each
     64-bit lane four blocks in the arrangement of BearSSL's `aes_ct64` (Thomas Pornin, MIT:
     interleave, ortho, ShiftRows and MixColumns as shifts inside a lane; MixColumns' rotations
     here one `pshuflw`/`pshufhw`/`pshufd` each), and the S-box as Boyar and Peralta's circuit
     (115 gates, `specs/circuits/aes_sbox.txt`). `specs/circuits.cs` (a new generator, checked
     in CI) proves that circuit on all 256 inputs against the S-box computed from FIPS 197's
     definition, allocates its values to the 16 XMM registers and 13 spill slots by Belady's
     farthest-next-use rule, runs the generated 192 instructions on all 256 inputs at once as
     bit planes, and only then writes `include/generated/aes_sbox.inc`. v1's key schedule
     computes SubWord with the same circuit. Every key holds both schedules (FIPS 197's round
     keys and v1's compressed ones), so a key made at one tier works at every other. Designed in
     a Python model first (scratchpad `ct64_model.py`: every piece against `cryptography`),
     then translated. Proven by FIPS 197 appendices A and C, NIST's AESAVS ECB known answers
     (GFSbox, KeySbox, VarKey, VarTxt: 568 AES-128 and 810 AES-256 records), .NET's AES on
     4,000 random keys and blocks (in place too), and `tests/native/tiers` (80,000 keys made
     and used at every pair of tiers). One chained block: AES-NI 12.8 ns (AES-128) and 16.9 ns
     (AES-256), level with OpenSSL 3.0.13's EVP; v1 544 and 728 ns, eight blocks' work for
     one, which counter mode fills.
   - **AES-GCM** (2026-11-27), `crypto/gcm.asm`, as TLS 1.3 and QUIC use it: 12-octet nonces,
     16-octet tags, `httpasm_aes_gcm_init`/`_seal`/`_open` over a 1024-octet key (the AES key,
     H, and H^16..H^1 reflected and twisted with their Karatsuba halves). Two versions: AES-NI
     with PCLMULQDQ (counter mode eight blocks at a time; GHASH eight blocks per reduction, each
     times its own power of H, OpenSSL's twisted-H arrangement with the two-phase shift
     reduction; round keys and powers copied to the stack because the legacy SSE forms need
     aligned memory and the key need not be aligned), and v1, constant time (counter mode by the
     bitsliced cipher, eight counters a call, J0 among the first eight; GHASH by integer
     multiplications of bit-spread operands, BearSSL's ghash_ctmul64 design). The init computes
     the powers with PCLMULQDQ where it can and with v1's multiplication otherwise: the same
     octets either way, so any tier uses any key. open hashes the ciphertext before writing over
     it (in place works), compares tags without data-dependent branches, and zeroes its output on
     a mismatch. SP 800-38D's limits (2^36 - 32 octets of text, 2^61 - 1 of AAD) are refused
     before anything is touched. Both GHASH arrangements were modeled in Python first (every
     operation as the instructions do it) against GHASH computed bit by bit from the standard.
     Proven by NIST's CAVP GCM files (all 96-bit-IV records of AES-128 and AES-256: 2,625
     encrypt and 2,625 decrypt each, every tag length, 1,363 and 1,317 marked FAIL), Wycheproof's
     133 tests, .NET's AesGcm on 3,000 random cases (in place, and forgeries in the tag, the
     ciphertext and the AAD refused with zeros), and `tests/native/tiers` (keys and seals equal at
     every tier, outputs fenced by canaries). Against OpenSSL 3.0.13's EVP (a TLS 1.3 shape: the
     key set once, a new IV and a 5-octet AAD per record): 2.6x faster on 64 octets, 1.29x on
     1 KiB, but 0.73x on 16 KiB (3.77 against 5.14 octets/ns): OpenSSL's code interleaves the
     AES rounds of the next blocks with the GHASH of the last ones, this version does one after
     the other. A third version followed the same day: VAES with VPCLMULQDQ (v3), sixteen
     blocks a step in eight YMM pairs, the GHASH of sixteen blocks interleaved with the AES
     rounds (one register pair after each of the first eight rounds; measured first: `vaesenc`
     ymm 2 a cycle, `vpclmulqdq` ymm 1 a cycle on another port, the two together 2.7 a cycle),
     seal hashing the previous step's output, open its own input; the last octets (under 256)
     one more step through a zeroed buffer and one aggregated GHASH. Its first build was right
     at every tier, and slow on 16-255-octet tails: 1,520 cycles against 254 for 1 octet,
     because `ha_copy_short`'s legacy SSE `movdqu` ran with the YMM upper halves live (the
     AVX-SSE transition); a VEX copy (`gcm_copy_vx`) brought them to 227-279. Measured against
     OpenSSL 3.0.13's EVP: 2.91x on 64 octets (76.7 against 223.0 ns), 2.69x on 1 KiB, 1.85x on
     16 KiB (9.51 against 5.15 octets/ns); AES-256-GCM 2.65x and 1.84x; the VAES version 2.06x
     and 2.50x the AES-NI one. Then the same interleaving for the AES-NI version (the path of
     CPUs without VAES: Intel's before Ice Lake, AMD's Zen 1 and 2): eight blocks a step, one
     GHASH block after each of AES rounds 1-8, the seal lagging a step, and the batched tail
     (one step through a zeroed buffer, one aggregated GHASH of up to eight blocks): 16 KiB 1.30x
     faster than before (3,350 against 4,358 ns, 4.89 octets/ns: level with OpenSSL's 5.14,
     whose AVX code is of the same kind), 1 KiB 1.21x (262 ns, 1.56x OpenSSL), 255 octets 173 to
     127 ns. Its legacy SSE forms need copies a VEX form would not: a VEX xmm version for CPUs
     with AVX but no VAES is the next lever there.
   - **ChaCha20-Poly1305** (2026-11-27), `crypto/chacha20_poly1305.asm`, RFC 8439 as TLS 1.3
     (TLS_CHACHA20_POLY1305_SHA256) and QUIC use it: `httpasm_chacha20` (the raw cipher, with
     its 32-bit block counter wrapping as RFC 8439 defines it; QUIC's header protection takes
     one block of it), `httpasm_poly1305` (the one-time authenticator alone),
     `httpasm_chacha20_poly1305_seal` and `_open` (12-octet nonces, 16-octet tags, keys as raw
     octets: ChaCha20 keeps no schedule and Poly1305's key is new for every message). ChaCha20
     in three versions: v1 (SSE2) and v2 (SSSE3's pshufb for the byte rotations) four blocks at
     once, each XMM register one state word of the four (OpenSSL's ChaCha20_4x arrangement:
     two words of the third row wait on the stack, swapped in pairs twice a double round); v3
     (AVX2) eight blocks in YMM registers the same way; and in every version, work of 128
     octets or less through two blocks side by side in the horizontal layout (a block's rows in
     four registers, its diagonals lined up by pshufd), whose time is one block's chain of
     dependent instructions. Poly1305 on 64-bit limbs (h0, h1 and a small h2; s1 = r1 + r1/4
     folds the products past 2^128 back as 2^130 = 5), mul at v1 and v2, mulx at v3; partial
     reduction after each block, one conditional subtraction (cmov) at the end. The AEAD
     interleaves the two, as BoringSSL's AVX2 code does: Poly1305 hashes one block after each
     pair of quarter rounds of every four- or eight-block step (20 or 40 slots for 16 or 32
     blocks made), on the integer units while the vector units run ChaCha20; seal hashes the
     ciphertext written in earlier steps, open its input ahead of the output (in place works).
     The one-time key is block 0, made with block 1 in the horizontal layout before anything
     else. Proven by every test vector of RFC 8439 itself, read from the pinned text (the block
     function, encryption, Poly1305 with the reduction's edge cases, key generation, the AEAD
     both ways), Wycheproof's 316 tests with 96-bit nonces (65ca494), .NET's ChaCha20Poly1305
     on 3,000 cases (every driver path's edge lengths, in place, forgeries refused with zeros),
     a BigInteger Poly1305 on 4,000 random and extreme keys and messages, a plain C# ChaCha20
     across the counter's wrap, every bit of the tag (RFC 8439 4: no truncation), and
     `tests/native/tiers` (4,000 rounds of cipher, MAC, seal and open equal at every tier, 16 KiB
     records against the guard page). Measured (benchmarks/bench.sh, 11 rounds, the TLS 1.3
     shape: a new nonce and a 5-octet AAD per record) against OpenSSL 3.0.13's EVP: 2.12x on
     64 octets (208.6 against 443.3 ns), 1.14x on 1 KiB, 1.14x on 16 KiB (1.89 against 1.66
     octets/ns); v3 is 1.84x v1 on 16 KiB, v2 1.17x. The stitching was proven by a build
     without it (Poly1305 after the cipher): 16 KiB took 1.50x as long at v3, 1.40x at v2,
     1.34x at v1. Alone, ChaCha20 runs at 1.11 cycles an octet and Poly1305 at 1.01 (its chain
     of about 15 cycles a block); together 1.44: the scalar Poly1305 uops the scheduler sends
     to ports 0, 1 and 5 take slots from ChaCha20's vector work. Measured and not kept: products
     reordered (2.5% slower: h1 s1 last delays the carry the chain waits for) and the fold's
     times 5 as one lea (3% slower Poly1305). Kept: a short record's driver wipes only the frame
     octets its path wrote (11% faster on 64 octets at v3).
   - **X25519** (2026-11-27), `crypto/x25519.asm` over `include/crypto/fe25519.inc` (the field,
     Ed25519's too): `httpasm_x25519` (the shared secret; -1, with the zeros written, when
     the result is all zeros, a small-order point that TLS 1.3 must refuse, RFC 9846 7.4.2)
     and `httpasm_x25519_public_key` (the scalar times u = 9). One Montgomery ladder, RFC 7748
     5's step for step (scalar clamped, u's bit 255 masked and non-canonical u taken modulo p,
     swaps by mask, x2 / z2 by Fermat with ref10's addition chain, until Ed25519 brought
     `ha_modinv256`, below), expanded over two fields:
     v3 (BMI2 and ADX) four 64-bit limbs kept below 2^256 (modulo 2^256 - 38 = 2p), sixteen
     mulx a product in two carry chains (adcx on CF, adox on OF; OpenSSL's fe64 arrangement),
     ten for a square; v1 five 51-bit limbs with mul, the 19-folded products summed per limb
     (curve25519-donna's arrangement). Measured on the parts first (latency through the frame,
     and four independent at once): a product 48 and 26 cycles, a square 40 and 22, an addition
     13; then the ladder in RFC 7748's order of operations took 128k cycles a call in either
     version, about 500 a step, where the parts allow about 300: only operations adjacent in
     the code overlap (the reorder buffer holds about five of them). With the independent ones
     side by side (the two products DA and CB with the two squares, then x2's product, E, the
     squarings and the multiplication by 121666) a call takes 97.5k cycles at v3 and 111k at
     v1. Proven by RFC 7748's vectors read from the pinned text (5.2's two and its iterations
     to 1,000, 6.1's Diffie-Hellman example), Wycheproof's 518 tests (65ca494: twist points,
     non-canonical and small-order public keys, the 31 zero results reported), the ladder in
     BigInteger on 300 random cases, the small-order points under random scalars, and
     `tests/native/tiers` (every tier equal to v1, inputs against the guard page). Measured
     (benchmarks/bench.sh, 9 rounds): 33.8 us a shared secret at v3, 1.20x v1, 1.18x OpenSSL
     3.0.13's EVP derive alone (40.2 us); a TLS 1.3 key share (the public key and the shared
     secret) 68.3 us, 1.28x OpenSSL's per-handshake EVP sequence (87.3 us). Then z2 inverted by
     safegcd (`ha_modinv256`, `crypto/inverse.asm`, on z2 fully reduced so a small-order point's
     0 still comes back 0) in place of the chain: 2.11 us against 3.76 at v3 and 4.03 at v1;
     `bench.sh ab` against 5348fb6, three processes: a shared secret 1.047-1.051x at v3 and
     1.055-1.057x at v1 (the tiers suite, proven at every tier), a key share 1.052-1.065x
     (proven); 32.3 us a shared secret at v3, 37.8 at v1. Then the public key from a
     precomputed table of base-point multiples, as this entry planned: Ed25519's fixed base
     (`ha_x25519_base_v` in `crypto/ed25519.asm`: k B on edwards25519 from its 43-window table,
     constant time, then u = (Z + Y) / (Z - Y) by RFC 7748 4.1's birational map, which takes B to
     u = 9), the ladder's octets on 2,062 scalars and every tier; `bench.sh ab` against 65fa415:
     a public key 3.65x, 3.57x, 3.64x (8.92 us against 32.5; OpenSSL 44.0: 4.9x), a key share
     1.540x, 1.538x, 1.535x at v3 and 1.56x at v1 (41.2 us; OpenSSL 87.0: 2.1x), all proven.
   - **Randomness** (2026-11-27), `src/HttpAsm/random.asm` (the OS-side library: the core makes
     no system call): `httpasm_random(buffer, length)`, getrandom(2) with no flags (the urandom
     source: it blocks only until the kernel's pool is first initialized, at boot). Short reads
     (past 32 MiB - 1, or a signal after some octets) and -EINTR (a signal before any) are
     continued until the buffer is full; a refusal (-ENOSYS, a seccomp filter's -EPERM,
     -EFAULT) is returned, with nothing weaker substituted; a filter that answers "error 0"
     (no octets, no error) is -EIO, not a spin. Proven by `tests/native/random` (every length
     to 4 KiB and 64 MiB, a 1 MiB histogram's chi-square, ten 64 MiB fills under a 50 us
     interval timer without SA_RESTART, about 37,000 signals, and the three refusals each in a
     forked child behind its own seccomp filter) and RandomTests (lengths 0-300 and to 1 MiB,
     nothing written past the end; 1,000 32-octet values all different; the histogram).
   - **P-256** (2026-11-27), `crypto/p256.asm` over `include/crypto/p256.inc`:
     `httpasm_p256_public_key`, `httpasm_p256_ecdh` (TLS 1.3's secp256r1 key share and the
     ECDH half of SecP256r1MLKEM768), `httpasm_p256_sign` and `httpasm_p256_verify` (ECDSA as
     ecdsa_secp256r1_sha256 and certificates use it). Keys are SEC 1's uncompressed points
     (04, x, y) and 32-octet scalars, signatures r || s. *The field:* Montgomery form, four
     64-bit limbs fully reduced, Gueron and Krasnov's reduction for this p (the quotient is the
     low limb, m p one product), in two versions: v3 mulx with adcx/adox, v1 mul. *Points* in
     Jacobian coordinates, infinity as all zeros: OpenSSL's doubling (4M + 4S), add-2007-bl and
     madd-2007-bl, an input at infinity replaced by mask after the addition. *Scalar
     multiplications,* constant time (every table entry read and masked, digits from public
     positions only): the variable base by 5-bit Booth digits over a table of 1P..16P (52
     windows, five doublings and one addition each), the fixed base by 7-bit Booth digits over
     37 tables of 64 affine points (151.5 KB, `include/generated/p256_table.inc`, written by
     `specs/p256.cs`, which proves the curve, every constant and every point by a second route
     first; CI checks it), one mixed addition a window. *No addition meets the doubling case*
     for a scalar k in [1, n - 1], so the formulas skip it: in the fixed base, the accumulator
     before window j is A G with A = (k mod 2^(7j)) - b 2^(7j) (Booth's digits telescope; b the
     bit below the window), |A| <= 2^(7j - 1), and the addend is d 2^(7j) G with 1 <= |d| <= 64,
     so A +- d 2^(7j) is nonzero and, below the top window, smaller than n; in the top window
     A + d 2^252 is k itself and A - d 2^252 = k - 2d 2^252 vanishes modulo n only for a k whose
     own top digit is not d (each d from 1 to 16 checked). In the variable base the
     accumulator before window j is B P with B a multiple of 32 and the addend d P with
     1 <= |d| <= 16, so B +- d is nonzero and below n except in window 0, where B + d = k and
     B - d = k - 2d is a multiple of n only for k = 2d or n + 2d, neither of which has d as its
     low digit (n = 17 mod 32). The accumulator is infinity exactly until the first nonzero
     digit, which the masks handle. *Inversions* (to affine, ECDSA's k^-1 and s^-1): Bernstein
     and Yang's divsteps in libsecp256k1's modinv64 arrangement (590 half-delta divsteps in 10
     batches of 59 on the low 62 bits, the 2x2 matrix then applied to f, g and the Bezout
     coefficients in signed 62-bit limbs), constant time, one routine for p and for n.
     *ECDSA:* the nonce is RFC 6979's (HMAC-SHA256: RFC 6979's own k for a SHA-256 digest),
     hedged with the caller's 32 octets of entropy as RFC 6979 3.6's extra input when given;
     a digest of any length counts by its leftmost 256 bits (FIPS 186-5 6.4.1). Verification
     (inputs public, so variable time) computes u1 G + u2 Q in one pass from the top (Straus):
     wNAF digits, u1's by 7 bits over G's odd multiples (the fixed-base table's window 0 holds
     1G..64G: no table of its own), u2's by 5 bits over 1Q..15Q built per call, the doublings
     shared, the additions branching on infinity and on equal and opposite points (a crafted key
     or signature can bring them about; the tests build one of each); then it compares x(R)
     with r in Jacobian coordinates (X = r Z^2, or (r + n) Z^2 when r + n < p) without an
     inversion. The first version (b436178) ran both constant-time multiplications: 65.1 us
     against 55.6 now. *Validation:* a public
     key must be 04 || x || y with x, y below p on the curve (RFC 9846 4.2.8.2; it also stops
     the invalid-curve attack); private keys, r and s must be in [1, n - 1]; every refusal
     writes zeros where there is an output. Proven by RFC 6979 A.2.5 read from the pinned text
     (pinned with this entry: the key pair, the two SHA-256 signatures exactly, all ten
     verified), NIST's CAVP P-256 records (KAS ECC CDH's 25; FIPS 186-4's KeyPair 10, PKV 12,
     SigGen 60 with each k's point checked, SigVer 75 with SHA-1 to SHA-512; SHA-224 by a
     managed implementation in the tests), Wycheproof's 355 ECDH tests on raw points (the 204
     EdgeCaseDoubling and the 16 invalid-curve points among them) and its ECDSA P1363 tests
     with SHA-256 (262) and SHA-512 (332) (point duplication, Shamir edge cases, r and s at
     every boundary), .NET's ECDiffieHellman and ECDsa on 150 random keys both ways, a
     BigInteger model on 200 scalars from the edges (1, n - 1, all-negative Booth digits) with
     digests of every length to 80 octets, RFC 6979's retry after a candidate k of n or more
     (one signature in about 2^32: a key, digest and entropy that take it were found by a
     search over 702 million draws, and the test checks the refusal against the reference; the
     retries after r = 0 or s = 0, about 2^-256 each, are listed as rare for the coverage gate;
     verification's refusal of R at infinity, which would otherwise pass X = r Z^2 as a
     forgery, is reached by the signatures built for the pass's edges), and
     `tests/native/tiers` (800 rounds of every
     function equal at every tier, inputs against the guard page, outputs fenced). *Measured*
     (benchmarks/README.md has the table and every experiment): against OpenSSL 3.0.13's EVP,
     a shared secret 1.37x (52.0 us), a public key 3.0x, a TLS 1.3 key share 2.7x, a signature
     1.72x (15.5 us), a verification 1.54x (55.6 us); v3 1.05x v1 on a shared secret and 1.31x
     on a signature. Why the gains are what they are: every carry instruction, cmov and shift
     runs on ports 0 and 6 only, which llvm-mca's model puts at 94% busy in a product (37 cycles
     a product apart, where the multiplier allows 20), so the products are near their bound
     and v3's mulx gains little over mul; what moved the needle was taking work off those ports
     (the reduction's shifts as one mulx: doubling 378 to 356 cycles), the 7-bit fixed-base
     window (11.85 against 13.3 us a public key at 5 bits) and the inversion (2.16 against
     Fermat's 4.1 us). Measured and not kept: the final subtraction by masks (14 cycles more
     latency a product), five doublings expanded in one routine (no change). Next levers: a
     variable-time inversion for verification's s^-1 (public: divsteps with early exit, about a
     third of the constant-time one's 2.16 us), the divsteps' 6-cycle step chain (both zeta
     outcomes computed ahead: about 4), and on CPUs with AVX-512 IFMA a 52-bit-limb field (no
     machine here to measure it on).
   - **RSA verification** (2026-11-27), `crypto/rsa.asm`: `httpasm_rsa_public_key_init`,
     `httpasm_rsa_verify_pkcs1` (RSASSA-PKCS1-v1_5: certificates' sha256WithRSAEncryption and
     its kin, SHA-1 and SHA-224 for legacy chains) and `httpasm_rsa_verify_pss` (RSASSA-PSS with
     MGF1 on the same hash, SHA-256, -384 or -512: TLS 1.3's rsa_pss_rsae_* and rsa_pss_pss_*),
     for moduli of 1024 to 8192 bits and odd exponents from 3 to 2^64 - 1. *The key*
     (`httpasm_rsa_public_key`, 2080 octets, struct size 16): n, R^2 mod n, -n^-1 mod 2^64, e,
     k and the bit length; a refused key is all zeros and fails every verification (a
     signature of length 0 too: its own octet count). *The arithmetic,* on k limbs (n's,
     rounded up to 8): the Montgomery product (CIOS), the square (the products above the
     diagonal once, eight rows at a time so each row's part past its block is whole 8-limb
     groups, a shared routine the carry chains run through, call and ret keeping the flags;
     then doubled with the squares added, then k reduction rows) and the reduction alone (out
     of Montgomery form), each in two versions: v3 mulx with adcx/adox, v1 mul (its square and
     reduction are products). All constant time, for the signing to share. The public
     operation: s R by the product with R^2, square-and-multiply from the top, the reduction
     at the end (65537: 16 squares, 2 products, 1 reduction). *R^2 mod n* by long division
     (Knuth's algorithm D on the single-bit dividend 2^(128k + s), mul only, variable time: n is
     public): 1.8 us at 2048 bits, where the first version's eleven squarings took 13.2; its
     rare paths (the clamped digit, the clamp whose remainder passes 2^64, one and two
     lowerings, a lowering stopped by the remainder, the add-back) each reached by a modulus
     a model of the division found (2^1024 - 2^64 + 1, 2^1024 - 2^128 + 1, 2^1024 - 2^65 + 1,
     2^1023 + 2^960 - 1, 2^1023 + 3, 2^1024 + 1). *The encodings:* RFC 8017 8.2.2 builds the
     expected EM (00 01 FF.. 00, the DigestInfo with its NULL, the digest) and compares it
     whole, so no BER variant, missing NULL or garbage after the digest passes (Bleichenbacher's
     2006 forgery against e = 3 fails); 8.1.2 and 9.1.2 step by step (the length, 0xbc, the top
     bits, MGF1's unmasking, the zero padding, the 01, H'). *Why the gains are where they are*
     (benchmarks/README.md has the probes): a multiply-accumulate costs about 1.4 cycles in
     every shape tried - rows, two rows interleaved 8 limbs at a time (slower: 3.3k^2 cycles a
     product against 2.85k^2), product scanning with one to three accumulators (1.4 to 1.7) -
     because two flag chains with mulx's ports 1 and 5 beside them cap at 1.5 a unit; so the
     time went into doing fewer: the square (1.28x the product at 2048 bits), the reduction
     alone, the division. *Proven by* FIPS 186-3's SigVer15 (270), SigVerPSS (270), SigGen15
     (80) and SigGenPSS (80), Wycheproof's RSASSA-PKCS1-v1_5 files at 2048 to 8192 bits
     (3,364 tests; the "acceptable" missing NULL refused) and its PSS files (1,411: the misc
     file's every hash pair, SHA-1 and MGF1-SHA1 refused), .NET's RSA on seven key sizes both
     ways, RFC 8017's DigestInfo prefixes read from the pinned text, a BigInteger model of the
     init (every field, 80 moduli at every 64- and 512-bit boundary and the division's shapes)
     and of the encodings (signed with d on prime moduli 2^1023 + 1155, 2^1024 + 643 and
     2^2048 + 3211, the last two with PSS's encoded message an octet short of the signature),
     encodings one detail off, signatures outside the rules, and `tests/native/tiers` (200
     rounds: keys and both verifications equal at every tier, n, e, the key, the digest and
     the signature each against the guard page). *Measured* against OpenSSL 3.0.13's EVP: a
     verification with the key kept 1.24x at 2048 bits (15.8 us), 1.27x at 3072, 1.25x at
     4096; with the key made from n and e each time (a TLS certificate's case: its key
     verifies one signature) 1.85x (17.7 us against 33.0), 1.52x and 1.39x; v3 2.38x v1. Next:
     signing (below), then on CPUs with AVX-512 IFMA 52-bit limbs.
   - **RSA signing** (2026-11-27), `crypto/rsa.asm`: `httpasm_rsa_private_key_init` (an
     RSAPrivateKey's numbers: n, e, p, q, dp, dq, q^-1; no d), `httpasm_rsa_sign_pkcs1` (every
     hash verification takes) and `httpasm_rsa_sign_pss` (SHA-256, -384, -512 with the caller's
     salt: TLS 1.3's CertificateVerify under an RSA certificate). *The key*
     (`httpasm_rsa_private_key`, 6720 octets, struct size 17): the public key first (the same
     octets: it verifies as one), then p, q, dp, dq, each prime's R^2 and R^3, q^-1 R mod p, the
     n0s and k, the larger prime's limbs rounded up to 8 (both primes run on it: their sizes need
     not match, as Wycheproof's e = 3 keys with primes of 681 and 343 bits show). The init
     refuses (zeros) a public part the verification refuses, a prime even, 1 or over 4096 bits,
     p q other than n, dp, dq or q^-1 not below its prime, and any key whose test signature (of
     2) does not verify under e; R^2 mod each prime in constant time (2^(bits - 1) doubled by
     masks to 2^c R, then squared: no division, which would branch on the secret prime).
     *Signing:* the encoding (RFC 8017 9.2's 00 01 FF.. 00 DigestInfo digest; 9.1.1's maskedDB,
     H and bc, the salt given), then CRT: per prime m R^-1 as the reduction of m's low k limbs
     plus its high k limbs (m < p q < p R keeps the high half below the prime), times R^3 into
     Montgomery form; the exponentiation by fixed windows over the exponent's whole width 64k,
     5 bits up to k = 16 and 6 above (width and positions depend on k alone), the table (32 or
     64 entries) built whatever the exponent, every window's entry read by a constant-time
     gather (every entry ANDed with a compare mask: v3 AVX2 sixteen limbs a pass, v1 SSE2
     eight); at k = 16 (RSA-2048's primes)
     v3 runs the power on a square and a product of its own, straight lines instead of a call per
     row and a loop per 8-limb group, with "almost Montgomery" results (below R, not below p: n
     subtracted once when t's top limb is set, so one masked pass ends each operation), which
     the reduction out of Montgomery form takes below p; Garner's recombination (s_q mod p, the
     difference mod p by masks, times q^-1 R, then h q + s_q, below n) runs on the generic
     product, whose results are below p. The result is verified under e before it
     leaves (s^e mod n = m, else -1 and zeros: one faulty half would hand out a prime, Boneh,
     DeMillo and Lipton's attack), and the stack the routine used, about 48 KiB with 4096 below
     its frame for the callees, is zeroed on return. Constant time in the key and the message
     (the hash's and the salt's lengths are public), with no blinding. *Proven by* FIPS 186-3's
     SigGen15 (80) and SigGenPSS (60 signed under the file's salts, the 20 with SHA-224
     refused) octet for octet, each key's primes recovered from n, e and d (SP 800-56B C.2: the
     files give no primes); Wycheproof's rsa_pkcs1_*_sig_gen files at 1024 to 4096 bits (158
     signatures exact, the unbalanced e = 3 keys among them); .NET's RSA on six key sizes (1024,
     1032, 2048, 2056, 3072, 4096: PKCS#1 v1.5 equal to .NET's, PSS verified by .NET and equal to
     the model's encoding signed with d); keys from chosen primes at 1025 and 2049 bits (24 limbs:
     a limb past 1024 bits) with e = 3 and 65537, every hash and salts of 0, 1, hLen and the
     largest that fits; twenty inconsistent keys refused, each of the init's checks in turn;
     calls outside the rules; one bit flipped in dp, dq, q^-1 R or R^3 after the init caught by
     the fault check; and `tests/native/tiers` (a 1024-bit key, 200 rounds, and a 2048-bit one,
     50, which takes v3's k = 16 path: each key equal at every tier with each of its seven
     numbers against the guard page, both signatures equal at every tier, verified, the octets
     after them untouched). *Measured* against OpenSSL 3.0.13's EVP (the key kept, the context
     made once; OpenSSL blinds and checks each result under e): PKCS#1 v1.5 at 2048 bits 611 us
     against OpenSSL's 693 (1.13x, 41 rounds), at 3072 2.10 ms and 4096 4.77 ms (parity); PSS
     613 against 701 us at 2048 bits (1.14x, a salt drawn with httpasm_random each call),
     parity above; v3 2.31x v1; the init 0.59 ms at 2048 bits (its test signature is most of
     it). The first
     version (the generic square and product in the power) took 743 us, 0.92x OpenSSL: at k = 16
     the calls per row and per group were a fifth of a square (705 cycles, now 573) and a tenth
     of a product (795, now 709), which now sit at the floor of about 1.4 cycles a
     multiply-accumulate; at 3072 and 4096 bits the rows are long enough that the generic ones
     sit there too, as OpenSSL's bn_power5 (mulx and adcx/adox, 5-bit windows) does. Measured and
     not kept: the k = 16 product in CIOS order (731 cycles against 709), two table entries a
     gather step, a window's squares in one call (OpenSSL's power5 way: 575 cycles a square
     against 568). 5-bit windows up to k = 16 (a 32-entry table: half the gather and half the
     table's operations for a fifth more products) took about 2% (`bench.sh ab`, 41 rounds,
     three processes: PSS 1.017-1.022x, proven; PKCS#1 1.014-1.023x); by the measured
     operations k = 24 would break even and k = 32 lose 35,000 cycles an exponentiation, so 6
     bits stay there. Weighed and not taken: the fault check per prime at k = 16 instead of
     under n at k = 32 (about 17,500 cycles, 1%, for a second check path in place of the public
     key's, which would also need s < n checked apart).
   - **P-384** (2026-11-27), `crypto/p384.asm` over `include/crypto/p384.inc`:
     `httpasm_p384_public_key`, `httpasm_p384_ecdh`, `httpasm_p384_sign`, `httpasm_p384_verify`
     (48-octet scalars, 97-octet SEC 1 points, 96-octet r || s): TLS 1.3's secp384r1 key share
     and ecdsa_secp384r1_sha384, and above all the WebPKI's P-384 chains (Let's Encrypt's E5-E9
     intermediates and ISRG Root X2 sign with P-384: a TLS client verifies those signatures in
     every such chain). P-256's design at six limbs, routine for routine: the same formulas
     (OpenSSL's doubling for a = -3, add-2007-bl, madd-2007-bl, infinity by masks), Booth
     recodings (5 bits for the variable base, 77 windows; 7 bits for the fixed base, 55 windows
     of 64 affine points: 337,920 octets in `include/generated/p384_table.inc`, written and
     proven by `specs/p384.cs`, which CI runs with --check), table scans (v3 AVX2, v1 SSE2),
     Straus verification with wNAF digits (u1 by 7 bits over the table's window 0, u2 by 5 over
     1Q..15Q), the x(R) check without an inversion, RFC 6979 nonces hedged with the caller's
     entropy (HMAC-SHA384: RFC 6979's own k for a SHA-384 digest) and the same validation.
     *The field:* one generic Montgomery product (CIOS over a modulus in memory and its n0, two
     carry chains at v3, mul at v1, the eight limbs of t turning through r8..r15) serves p and
     n; 130 cycles chained, 114 at throughput (scratchpad p384/f6.asm). p's own form (n0 =
     2^32 + 1; m p = m 2^384 - m (2^128 + 2^96 - 2^32 + 1)) was weighed and not taken: m by
     shl and add instead of imul measured no faster (131), and the special reduction trades six
     mulx for about fourteen carry instructions a step on ports 0 and 6, the ports the generic
     step already fills. *The inversion:* safegcd as P-256's but with original divsteps (eta =
     -delta from -1, the swap's eta -eta - 1): Bernstein and Yang's Theorem 11.2 bounds them at
     floor((49 384 + 57) / 17) = 1110 for any input below 2^384, so 18 batches of 62 on seven
     signed 62-bit limbs (the half-delta variant's tighter bound is a computation libsecp256k1
     made for 256 bits only). *Proven by* RFC 6979 A.2.6 read from the pinned text (the key
     pair, both SHA-384 signatures exactly, all ten verified, each k's point), NIST's CAVP P-384
     records (KAS ECC CDH 25; FIPS 186-4 KeyPair 10, PKV 12, SigGen 60 with each k's point, SigVer
     75), Wycheproof's ECDH tests on raw points (790: 771 valid, 16 invalid-curve points refused)
     and its ECDSA P1363 tests with SHA-384 (280) and SHA-512 (318), .NET's ECDiffieHellman and
     ECDsa on 60 random keys both ways, a BigInteger model (Jacobian, with RFC 6979 in C#) on 120
     scalars from the edges and digests of 0 to 100 octets, the verification's equal and
     opposite points reached on purpose, refusals of every invalid key, point and signature,
     and `tests/native/tiers` (800 rounds at every tier, inputs against the guard page). RFC
     6979's retry after a candidate of n or more has no test: P-384's n is within 2^190 of
     2^384, so no search finds such a seed (listed as a rare condition). *Measured* against
     OpenSSL 3.0.13's EVP, whose P-384 is its generic EC_GFp_mont_method (no assembly for this
     curve), 41 rounds: a shared secret 3.9x (209 us against 812), a public key 20x (37.4 us), a
     key share 8.1x (253 us), a signature 17.6x (47.5 us), a verification 3.3x (231 us); v3
     1.22x v1. Then v3's square of its own (the 15 products above the diagonal once, doubled
     with the six squares added, the low half reduced and the high half added: 21 + 36 mulx
     against the product's 72; about 15% under the product of a value with itself a call in
     the scratchpad): `bench.sh ab` against 1551e43, three processes, a shared secret, a
     verification and a key share 1.03x each (proven), a signature and a public key about 1.02x;
     less than the square's own gain because the doublings' and additions' small operations
     (adds, subtractions, halvings, the selections by mask) are a large part of them. Next: those
     small operations (fused into the products, or values kept in registers between them).
   - **Ed25519** (2026-11-27), `crypto/ed25519.asm` over `include/crypto/fe25519.inc` (X25519's
     field, both versions): `httpasm_ed25519_public_key` (the seed's A),
     `httpasm_ed25519_private_key_init` (a prepared key: a mod L, the prefix, A),
     `httpasm_ed25519_sign` (RFC 8032 5.1.6 over the message itself) and
     `httpasm_ed25519_verify` (5.1.7, cofactorless): TLS 1.3's ed25519 scheme and Ed25519
     certificates (RFC 8410). *The key:* signing takes only a prepared key whose A the library
     computed from the seed: r = SHA-512(prefix || M) does not depend on A, so one message signed
     under two public keys gives a = (S1 - S2) / (k1 - k2) mod L (the "double public key
     oracle" of libraries that take A from their caller; a test plants a wrong A in a prepared
     key and recovers a that way). *The group:* extended coordinates with dbl-2008-hwcd (4M +
     4S) and add-2008-hwcd-3 (8M, 7M against a precomputed (y + x, y - x, 2d x y) point), which
     are complete on edwards25519 (a = -1 a square, d not): no input is exceptional, so no
     masks. v1's additions stay uncarried as in X25519, and two values here are sums of three
     carried ones (G = 2Z + C, F' = 2Z^2 + G'), whose products stay below 77 * 3 * 2^103 < 2^111,
     the field's limit. *The fixed base* (public keys, R = r B), constant time: P-256's signed
     digits at 6 bits, 43 windows of m 2^(6i) B for m = 1..32 (132,096 octets in
     `include/generated/ed25519_table.inc`, written and proven by `specs/ed25519.cs`, which CI
     runs with --check), each window's entry scanned (v3 AVX2, v1 SSE2), negated by a swap and
     a masked negation, digit 0 the neutral (1, 1, 0); one mixed addition a window, no doubling.
     *Verification* (public inputs, variable time): S below L first (non-malleable); A decoded
     by RFC 8032 5.1.3 (y below p, x from the square root, x = 0 with the sign bit refused);
     [S]B + [k](-A) in one Straus pass, S's width-6 NAF over the table's window 0, k's width-5
     NAF over -A's odd multiples 1..15 (cached form, built per call), and doublings without T
     where no addition follows (dbl-2008-hwcd never reads T: one product fewer on about 175 of
     the 253); then the result's encoding compared with R octet for octet (a non-canonical R
     never matches). Small- and mixed-order public keys are not refused by policy (Wycheproof
     lets either policy pass them; the cofactorless equation decides). *Scalars modulo L:*
     four-limb Montgomery products with mul (a signature takes five): a 512-bit hash h1 R + h0
     reduces as REDC(REDC(h1, R^3) + REDC(h0, R^2), 1), S as REDC(REDC(k, a), R^2) + r. *The
     inversion* (each encoding): P-256's safegcd, moved to `crypto/inverse.asm` as
     `ha_modinv256` with 2^255 - 19's record (`fe25519.inc`'s FE25519_INVERSE_RECORD, which
     `specs/ed25519.cs` proves): 2.11 us where this field's Fermat chains (254 squarings, each
     waiting for the last) take 3.76 us at v3 and 4.03 us at v1 (scratchpad ed25519/inv.asm, the
     same inverses on 20,000 inputs). *Proven by* RFC 8032 7.1's five vectors read from the
     pinned text, Wycheproof's 210 verifications (65ca494: 117 valid pass, 64 invalid fail, the
     29 small- and mixed-order "acceptable" ones get the model's answer, which takes all 29), a
     BigInteger model of RFC 8032 (section 6's code in C#) on 120 seeds with messages across
     SHA-512's block edges up to 1 MiB (public keys, every part of the prepared key, signatures
     octet for octet), S's digits at their edges under the neutral, order-2 and order-4 keys
     (where [k]A cannot hide S), refusals of every non-canonical or off-curve key, x = 0 with the
     sign bit, S of L or more, a non-canonical R and single flipped bits, signatures into a
     buffer over the message, and `tests/native/tiers` (1,600 rounds over the four tiers, each
     input against the guard page in turn). A scratch run against Python's cryptography package
     agreed octet for octet at both versions. *Measured* against OpenSSL 3.0.13's EVP (its C
     curve25519.c; contexts made once, as 3.0.13 takes repeated one-shot calls), 41 rounds: a
     public key 9.17 us (4.9x), a signature of a 130-octet CertificateVerify content 10.27 us
     (4.3x), a verification 44.1 us (2.7x); v3 1.18x v1 on a signature, 1.10x on a
     verification. The first cut (Fermat's inversion, every doubling with T) took 10.85, 11.95
     and 47.3 us: the safegcd took 1.65 us from each encoding, the doublings without T about
     1.5 us more from a verification. X25519's public key now comes from this fixed base too
     (its entry: 8.92 us against the ladder's 32.5). Next: the field itself (four coordinates at
     once in AVX2 lanes, as curve25519-dalek's backend does, for verification's doublings).
   - **SHA-3 and SHAKE** (2026-11-27), `crypto/sha3.asm`: SHA3-224, SHA3-256, SHA3-384,
     SHA3-512, SHAKE128 and SHAKE256 (FIPS 202), ML-KEM's hashes and XOFs: one running context
     (`httpasm_sha3_ctx`, 216 octets, struct size 20) started by the kind's init, the shared
     `httpasm_sha3_update`, `httpasm_sha3_final` (wipes) and `httpasm_shake_squeeze` (the stream
     goes on across calls), and the one-shot forms; `ha_keccak_f1600_v` and `ha_keccak_absorb_v`
     hidden for ML-KEM. *The permutation*, Keccak-f[1600] in two versions chosen once a call:
     v3 rorx (rotations without copies or flags) and andn (chi's ~b & c), v1 rol and not + and.
     Each round: theta's column parities in five registers, D in five more, then each output
     row's five lanes read straight from their places before pi (pi's inverse gives them),
     rotated, through chi, stored, iota on lane (0, 0): 14 registers, nothing spilled; the state
     alternates between its home and a 200-octet stack copy (wiped after), one round each way.
     *No constant is typed in:* the round constants come from FIPS 202 Algorithm 5's LFSR and
     rho's offsets from section 3.2.2's walk, computed by NASM's preprocessor (equal to FIPS
     202's tables, checked when written; every vector depends on them). *The sponge:* the input
     is XORed into the state at once (a partial block's octets wait in the state, no buffer),
     the padding is the suffix (0x06 SHA-3, 0x1F SHAKE) and 0x80. *Proven by* NIST's
     byte-oriented SHA3VS files (sha-3bytetestvectors.zip and shakebytetestvectors.zip, pinned
     in `tests/tools.sh`): every ShortMsg and LongMsg record of all six (the padding at every
     place of every rate's block), SHAKE's VariableOut (1,126 and 1,246 output lengths), and the
     Monte Carlo tests (the SHAKE one: each message the last output's first 128 bits, zero-padded
     when shorter, its length drawn from the last output's final 16 bits); .NET's SHA3_256,
     SHA3_384, SHA3_512, Shake128 and Shake256 on every length to 700 octets and long ones, fed and
     squeezed in random pieces; forks by copy, wipes on final; `tests/native/tiers` (97,218
     outputs above v1, inputs against the guard page, outputs behind canaries). *Measured*
     against OpenSSL 3.0.13's EVP (keccak1600-x86_64; algorithm fetched once, context reused),
     41 rounds: SHA3-256 1.41x on 64 octets (305 ns against 421), 1.13x on 1 KiB, 1.09x on 16
     KiB; SHAKE128 1.47x, 1.12x, 1.08x; v3 1.23-1.25x v1. The permutation takes about 774 cycles
     (32 a round, against about 26 for its 130 ALU operations on five ports). *Four states at
     once* (`ha_keccak_f1600_x4_v3`, hidden, AVX2): a ymm register holds the same lane of four
     interleaved states (lane L of state i at 32 L + 8 i), the round the scalar one's lane by lane
     (C and D in registers, each output row read before pi, chi stored, the state alternating
     with an 800-octet stack copy, wiped after); rho by two shifts and an OR, but by vpshufb for
     the rotations by 8 and 56, and theta's rotation by 1 doubling with vpaddq (another port).
     1,720 cycles for four permutations against 812 for one: 1.89x the throughput (proven equal
     to v3's and v1's on 20,000 random state sets). For ML-KEM's matrix and noise.
   - **ML-KEM** (2026-11-27, first step: v1), `crypto/mlkem.asm`: ML-KEM-512, -768 and -1024
     (FIPS 203), for RFC 10024's X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024 and the
     pure ML-KEM groups: `httpasm_mlkem{512,768,1024}_keypair` (from a 64-octet seed d || z),
     `_encaps` (with the caller's 32-octet m; -1 and zeroed outputs when ek fails 7.2's modulus
     check, which TLS answers with illegal_parameter) and `_decaps` (-1 and a zeroed key when dk
     fails 7.3's hash check; a modified ciphertext gives J(z || c), implicit rejection). Every
     function deterministic: the caller draws the randomness, which makes them testable against
     fixed vectors. *v1, scalar*, the library's own reference: 16-bit coefficients modulo q = 3329
     with Montgomery products (R = 2^16) and Barrett reduction as in the CRYSTALS-Kyber reference
     code's design, written from FIPS 203's algorithms: the NTT and its inverse in FIPS 203's
     coefficient order (the inverse ends times 1441 = R^2 / 128, undoing the R^-1 the base-case
     products leave), base-case products summed over a vector in one pass, SampleNTT from
     SHAKE128 (three blocks, then one at a time), SamplePolyCBD for eta 2 and 3 by bit masks,
     Compress_d as ((2^d x + 1664) * 10321340) >> 35 (an exact division by q for every x below q
     at d = 1, 4, 5, 10, 11: checked exhaustively), Decompress_d as (q y + 2^(d - 1)) >> d. The
     zetas are computed by the preprocessor (17^BitRev7(i) R mod q); the hashes are
     `crypto/sha3.asm`'s; the matrix is sampled a row (key generation) or a column (encryption)
     at a time, never stored whole; constant time in every secret (the re-encryption compare by
     OR of XORs, K' or J(z || c) by mask); up to about 10 KiB of stack, wiped. *Proven by*
     Wycheproof's twelve ML-KEM files (65ca494, pinned): key generation from seeds (100 a set,
     FIPS 203's), encapsulation (133 valid a set exactly; 108, 112 and 116 invalid keys refused
     with zeros: FIPS 203's and CCTV's modulus overflows), decapsulation from seeds (160 to 162 a
     set: implicit rejection, CCTV's strcmp case, malleable ciphertexts) and from expanded keys
     (aws-lc's and reenc's: hash-check refusals); a model of FIPS 203 in C# (plain integers,
     .NET's SHA-3 and SHAKE) on 40 random seeds a set, each ciphertext also with a bit flipped and
     replaced by noise; the modulus check at every kind of place (q, q + 1, 4095 refused, q - 1
     accepted, both halves of a pair, first, middle and last polynomial); the hash check on the
     ek part and the stored hash; canaries after every output; `tests/native/tiers` (1,600 rounds,
     each input against the guard page in turn). A scratch Python reference of FIPS 203
     (scratchpad mlkem/mlkem_ref.py) passed all 2,268 Wycheproof cases first. *Measured* against
     mlkem-native 2.1.0 (pq-code-package's, its AVX2 backend and four-way Keccak; OpenSSL 3.0.13
     has no ML-KEM), 41 rounds: ML-KEM-768 key pair 31.3 us against 10.8, encapsulation 41.1
     against 12.3, decapsulation 56.8 against 16.3; ML-KEM-1024 48.3 / 60.6 / 81.1 against 15.6 /
     17.7 / 23.6: about 3x slower, as scalar against AVX2.
     *v3, AVX2* (2026-11-27, second step), sixteen 16-bit coefficients a register, every routine
     of v1 again: coefficients stay in FIPS 203's order except inside the NTT and its inverse,
     whose last three layers (lengths 8, 4, 2) pair lanes of the same register and so work on a
     shuffled order (two registers' 32 coefficients exchanged by vperm2i128, vpunpck{l,h}qdq and a
     dword blend, each its own inverse) and shuffle back before storing. Butterflies are the
     Kyber reference's Montgomery products in three multiplications (zeta's q^-1 multiple
     precomputed); the forward NTT is v1's exactly, lane for lane (same butterflies, same
     Barrett: vpmulhw by 20159, then vpmulhrsw by 32 is floor((h + 512) / 1024)); the inverse
     Barrett-reduces only its third and sixth layers' sums (the peak stays below 4q). Base-case
     products: each second factor's cache once ([b0, b1 gamma] and [b1, b0] pairs), then two
     vpmaddwd a register give a0 b0 + a1 b1 gamma and a0 b1 + a1 b0 exactly in 32 bits, summed
     over the vector and Montgomery-reduced once from 32 bits. Compress_d for every d by one
     formula on anything in (-2q, 2q) (no reduction before it): x + 2q, the quotient estimate
     vpmulhrsw(x, floor(2^(15+d) / q)) (the quotient or one less), the exact remainder in 16 bits
     decides; Decompress_d is vpmulhrsw(y << (15 - d), q); the encodings by vpmaddwd, vpshufb,
     vpsllvd / vpsrlvq and lane joins, every load and store kept inside its buffer;
     SamplePolyCBD by bit sums in octets (eta 2) and in 24-bit groups (eta 3); SampleNTT's
     rejection 16 candidates at a time through a 256-entry compaction table (popcnt). Every
     formula was proven before the assembly: a register simulation of the shuffled layout (0
     mismatches against FIPS 203's NTT, inverse and products) and an emulation of each
     instruction sequence with exact 16- and 32-bit wrapping (Compress and Decompress on every
     input, the inverse's and the products' bounds); then a harness against v1's routines on
     random inputs (0 mismatches; NTT 3,458 -> 280 cycles, inverse 5,502 -> 286, a k = 3 product
     6,556 -> 198 + 62 for the cache, the compressions 13-29x). *The hashes became the cost*
     (44 Keccak permutations in a 768 encapsulation, about 86% of v3's time with one state at a
     time), so the matrix (k^2 SHAKE128 runs) and the noise (2k or 2k + 1 SHAKE256 runs) are
     sampled four at a time through `ha_keccak_f1600_x4_v3` (a lone last run alone); the matrix
     is stored whole for k = 2, 3 (the entries are public: above the wiped part of the frame), a
     row or column at a time for k = 4. A call goes up to 20,800 octets deep (ML-KEM-1024; 11,048
     at v1), so both versions now touch the stack every 4032 octets on the way down: a nearly
     spent thread faults on its guard page instead of the frame stepping over it into whatever
     lies below (a stack clash). `tests/native/stack` proves it for every function at v1 and at
     the best tier: the depth measured on a painted stack, then 254 runs in forked children on
     stacks too small by 64 octets to all but 1 KiB, each above a PROT_NONE guard and a 64 KiB
     shared sentinel: every one faults inside its guard page with the sentinel intact, and each
     function on its depth + 1 KiB returns the main stack's octets; a control (an unprobed
     20,000-octet frame) is caught stepping over. *Proven by* the same tests at v3 and v1
     (MlKemTests, `tests/native/tiers`: 1,600 rounds at every tier equal to v1's).
     *Measured* (41 rounds, paired): ML-KEM-768 key pair 10.58 us against mlkem-native's 10.87
     (1.04x), encapsulation 10.92 against 11.79 (1.08x), decapsulation 14.38 against 15.17
     (1.08x); ML-KEM-1024 14.25 / 14.96 / 20.02 against 15.68 / 17.17 / 22.41 (1.10x, 1.15x,
     1.12x); v3 is 3.3-4.2x v1. With the arithmetic in AVX2 but one Keccak state at a time it
     was 14.25 / 15.59 / 18.85 (mlkem-native 1.19-1.44x ahead): the four-way permutation is what
     passed it.
     *The pool* (2026-11-27, third step): what one state at a time still ran was hashing, H(ek)
     in an encapsulation (9 to 12 blocks) and H(ek) and J(z || c) in a decapsulation, long
     absorptions beside the matrix's short squeezes. `mk_pool_v3` runs different sponges in the
     four lanes of the same permutations: a hash lane absorbs a block per permutation (its input
     XORed in qword by qword at its lane's place; then the suffix and 0x80, and after the next
     permutation its 32 octets out), a matrix lane squeezes 168 octets a permutation into its
     buffer and rejection-samples after the third (a fourth block on its own when needed), and
     a lane that finishes takes the queue's next entry. An encapsulation runs H(ek) in lane 0
     and the k^2 entries of A transposed in the others (at ML-KEM-768 9 permutations for H and
     all 9 entries); a decapsulation H(dk's ek) in lane 0 and J(z || c) in lane 1 (z absorbed as
     the first 4 qwords) beside the entries, then the hash check (refused as before: the work
     before it touched only public data and z, all wiped). So the matrix is now sampled whole
     before the products, at k = 4 too (8 KiB more stack: 27,232 octets deep at most, still
     proven by `tests/native/stack`: 278 runs). *Proven faster* by `bench.sh ab 957bf1d`, three
     processes unanimous: ML-KEM-768 encapsulation 1.19x, decapsulation 1.21-1.24x; ML-KEM-1024
     1.13x and 1.20x; key generation (no hash to pool) and every v1 row (the layout control)
     unchanged. Now: ML-KEM-768 key pair 9.92 us against mlkem-native's 10.91 (1.10x),
     encapsulation 8.60 against 11.99 (1.40x), decapsulation 11.12 against 15.40 (1.39x);
     ML-KEM-1024 14.19 / 13.39 / 16.63 against 15.70 / 17.16 / 22.06 (1.10x, 1.29x, 1.34x); v3
     3.5-5.2x v1.
   - **Stack clash** (2026-11-27, hardening found while sizing ML-KEM's frames): a function that
     takes more than a page of stack in one subtraction and then writes below it can step over a
     thread's guard page (one page: glibc's pthreads default) into whatever is mapped below, when
     that thread's stack is nearly spent (CVE-2017-1000364's class; compilers probe for it with
     -fstack-clash-protection). A listing of every single subtraction from rsp in the .so found
     four such frames besides ML-KEM's: P-384's (5,056 octets), RSA's verification and key
     setup (6,464), its signing and private-key setup (43,968) and rsa_rr_div (4,184). Each now
     takes its frame through `HA_STACK_DOWN` (httpasm_core.inc: a touch every 4032 octets on the
     way down, a loop whose test sits at the top so its edges run for any count; ML-KEM's MK_ENTER
     does the same by %rep), and no function of the library subtracts more than 4032 octets at
     once. `tests/native/stack` proves it for 29 functions at v1 and at the best tier (ML-KEM,
     P-256, P-384, Ed25519, X25519, RSA's six): the depth measured on a painted stack (RSA's
     private-key setup goes 54,992 octets deep, its signing 48,192, ML-KEM-1024 at v3 27,232),
     then on stacks too small by 64 octets to all but 1 KiB, each above a PROT_NONE guard and a
     64 KiB shared sentinel in a forked child: 781 runs, every one faulting inside its guard with
     the sentinel intact, and each function on its depth + 1 KiB leaving the main stack's outputs.
     Its negative control is real: built from the sources before the fix, RSA's public-key setup
     at v1 on a 3,872-octet stack did not fault and wrote into the sentinel below the guard.
   - **FFDHE** (2026-11-27), RFC 7919's five groups (TLS 1.3's ffdhe2048 .. ffdhe8192, by their
     NamedGroup codes; generator 2): `httpasm_ffdhe_size`, `httpasm_ffdhe_public_key` (2^x mod p)
     and `httpasm_ffdhe_shared` (Y^x mod p after RFC 7919 5.1's check 1 < Y < p - 1), outputs p's
     size in octets, left-padded (RFC 9846 4.2.8.1, 7.4.1). *The primes* come from
     `specs/ffdhe.cs` (CI --check), which rebuilds each from Appendix A's formula with Euler's
     number summed exactly (floor(2^(b-130) e) from the series with 128 guard bits, accepted only
     when the guard settles the floor), checks it equal to the pinned text's hex p and q, both
     prime (Miller-Rabin, 32 bases), 2 of order q, and writes the limbs, R^2 mod p and n0. *The
     exponentiation* is RSA signing's (crypto/rsa.asm's last section shares its frame and
     rsa_power: table, gather, windows, the CPU's Montgomery operations), so the exponent meets
     only constant-time code; what changed for it: rsa_power scans RS_EBITS bits (RSA keeps 64k,
     its exponents' lengths secret; FFDHE gives 8 times its exponent's length, which the caller
     chooses and is public: Appendix A's advised minimum, 225 to 400 bits, up to p's size, which
     the functions enforce), 5-bit windows at every size (32 entries of 128 limbs fill the 32 KiB
     table; short exponents favour the smaller table), three of the frame's slots grown to 128
     limbs, and the exponent loaded by position alone (rsa_load_be's skipping of leading zero
     octets would have looked at a secret). *Proven by* FfdheTests (ModPow over the primes read
     from the pinned RFC text at every group and every kind of exponent length, random peer keys,
     the range check's both ends and every refusal writing nothing, canaries),
     `tests/native/tiers` (50 rounds over the five groups at every tier equal to v1's, inputs
     against the guard page), `tests/native/stack` (49,792 octets deep: signing's frame).
     *Measured* against OpenSSL 3.0.13's own named-group path (DH_new_by_nid, our exponent as its
     private key, DH_generate_key / DH_compute_key_padded), the advised minimum exponents (its
     defaults too), 41 rounds: ffdhe2048 public key 270 us against 330 (1.21x), shared secret 288
     against 352 (1.23x); ffdhe3072 697 / 739 against 843 / 898 (1.21x); ffdhe4096 1.43 / 1.52 ms
     against 1.77 / 1.88 (1.24x); v3 2.3-2.5x v1.
   - **X448** (2026-11-27), `crypto/x448.asm`: `httpasm_x448` (the shared secret; -1, the zeros
     written, for a small-order point) and `httpasm_x448_public_key` (X448(k, 5); -1 for the one
     clamped scalar whose key is zero: 4q, which X448's clamped range holds, unlike X25519's).
     *The field*, at both versions: eight 56-bit limbs, Karatsuba over phi = 2^224 (phi^2 = phi
     + 1 folds whole limbs): a product is 48 multiplications in OpenSSL's arch_64 column form
     (from libdecaf), a square three 4-limb squares (30); sums and differences stay uncarried (a -
     b is a + 2p - b); v3 multiplies with mulx, v1 with mul. Seven 64-bit limbs were weighed and
     left: as many products, but 2^224 falls mid-limb (every reduction shifts by 32) and every
     sum needs carries. A scratchpad model (x448/model.py) ran this arithmetic step for step
     over RFC 7748's vectors and iterations, Wycheproof and random cases, checking every column
     sum (below 2^120: a column's carry fits a qword) before the assembly, which then passed
     everything on its first run. *Speed, measured on the way* (TSC ticks): a product chained to
     the next took 105 ticks while the products' sums were vector loads of qword-stored outputs
     (a load spanning several stores waits for them to reach the cache; 89 with qword loads, 113
     with the outputs packed into vectors instead, which costs port 5 that mulx already fills),
     so elements move as qwords only. Unchained, a product still costs ~89 ticks where its 48
     multiplications alone take 51 (one mulx a cycle): llvm-mca's Golden Cove model puts the
     product at 438 micro-operations, dispatch-bound; its sums, column ends and final carries
     cost ~40 ticks (each part measured by leaving it out). The ladder computes its products in
     pairs interleaved column by column (FE448_MUL2, FE448_SQR2: no pointer registers, frame
     offsets), so one chain fills the other's waits: 81.6 ticks a product paired against 90.5
     alone, the whole function 405k ticks to 372k. Constant time: cmov swaps, the scalar's qword
     following the public bit number; z2^(p - 2) by a 453-squaring chain. *Proven by* X448Tests
     (RFC 7748 5.2's vectors and its 1 and 1,000 iterations, 6.2's keys and secret, Wycheproof's
     498 tests that fit 56 octets with its 11 zero secrets, a BigInteger ladder on 120 random
     and non-canonical cases, the public key against the ladder at u = 5 on 324 scalars, small-
     order points, the zero public key of 4q, inputs against guard pages, outputs exactly 56
     octets, in place), `tests/native/tiers` (400 runs at every tier equal to v1's),
     `tests/native/stack` (2,248 octets deep). *Measured* against OpenSSL 3.0.13 (EVP_PKEY_X448,
     41 rounds): shared secret 124.6 us against 204.7 (1.64x), public key 115.7 against 187.0
     (1.62x), a key share 241 against 390 (1.62x); v3 and v1 equal (mul and mulx cost the same
     here). Since Ed448 (below), the public key comes from its fixed base: 38.4 us (4.9x
     OpenSSL), a key share 165 us (2.4x).
   - **Ed448** (2026-11-27), `crypto/ed448.asm` over `include/crypto/fe448.inc` (X448's field,
     moved there to be shared): `httpasm_ed448_public_key`, `httpasm_ed448_private_key_init` (a
     176-octet prepared key: s, the prefix, A, all from the seed; struct size 21),
     `httpasm_ed448_sign` and `httpasm_ed448_verify` (RFC 8032 5.2: pure Ed448, SHAKE256 with
     dom4, any context of 0 to 255 octets - TLS 1.3 uses none - longer refused). *The group:*
     extended coordinates on edwards448 (a = 1), dbl-2008-hwcd and add-2008-hwcd with H = B - A,
     complete (d is not a square); their products in X448's interleaved pairs (a mixed addition
     four pairs, a doubling two pairs of squares and two of products). *Fixed base* (public keys,
     R, and now X448's public keys), constant time: signed 5-bit digits over 90 windows (450 bits:
     any scalar below 2^448 goes in unreduced, since s B = (s mod L) B), each window's 16 points
     (x, y, d x y) in `include/generated/ed448_table.inc` (276,480 octets), written and proven by
     `specs/ed448.cs` (built by affine additions, each point checked by double-and-add in extended
     coordinates; the primes; d not a square; and the 4-isogeny taking B to u = 5, which lets X448
     take this table: X448(k, 5) = (y / x)^2 of k B for every clamped k, 4q giving the neutral
     point and 0); a scan reading all 16 entries a window (AVX2 at v3, SSE2 at v1), a negative
     digit taking 2p - x and 2p - d x y; one mixed addition a window. *Verification*, variable
     time: Straus over width-5 NAFs, S's from window 0's entries, k's from -A's odd multiples, the
     doublings shared; cofactorless, R compared octet for octet with [S]B - [k]A's encoding (a
     non-canonical R never passes). *Decoding*: x = u^3 v (u^5 v^3)^((p - 3) / 4), which is the
     inverse's chain stopped two squarings early: fe448's power routine now has both entries
     (ha_fe448_pow_p34, ha_fe448_invert). *Scalars* modulo L by Montgomery products on seven limbs
     (a 912-bit hash as REDC(REDC(h2 R^4) + REDC(h1 R^3) + REDC(h0 R^2))). Each comparison of a
     whole value is one decision (the OR of the differences, or a sub/sbb borrow): a branch per
     qword would leave edges no input reaches (a y of p or more always differs in its lowest
     limb; L's all-ones qwords can never be exceeded), which the coverage gate would rightly
     refuse. Designed in a Python model first (scratchpad ed448/model.py: RFC 8032 7.4's nine
     vectors and Wycheproof's 75 fitting tests). The assembly's first run had all keys and
     signatures right and every verification wrong: two bugs, each a lesson - `ED_COPY rbp +
     EF_ODD + q` inside a loop counting in q passes the inner macro's own %assign q (NASM resolves
     an argument's %assign names where the inner body uses them), and S was kept in a slot the
     hash's reduction uses as scratch. *Proven by* Ed448Tests (RFC 8032 7.4 with its context case,
     Wycheproof's 87 (12 of other lengths counted), a BigInteger model of RFC 8032 5.2 on seeds,
     message and context lengths across SHAKE256's block, the cofactorless edges under the neutral
     and small-order keys, refusals (non-canonical y, stray bits, x = 0 with the sign, S of L or
     more, a non-canonical R, flipped bits), contexts (dom4's length separation, 256 refused with
     nothing written), signing over the message, the double-public-key oracle shown on a planted
     key), `tests/native/tiers` (400 rounds at every tier equal to v1's, every input against the
     guard page in turn), `tests/native/stack` (6,472 octets deep). *Measured* against OpenSSL
     3.0.13 (EVP_PKEY_ED448, the 130-octet CertificateVerify content, 41 rounds): public key 39.2
     us against 191.6 (4.9x), signature 44.3 against 205.6 (4.6x), verification 176.6 against
     230.4 (1.30x: 446 doublings dominate it; next to try there: doublings without T when no
     addition follows).
   - **P-521** (2026-11-27), `crypto/p521.asm` over `include/crypto/p521.inc`:
     `httpasm_p521_public_key`, `httpasm_p521_ecdh`, `httpasm_p521_sign`, `httpasm_p521_verify`
     (66-octet scalars, 133-octet SEC 1 points, 132-octet r || s): TLS 1.3's secp521r1 key share
     and ecdsa_secp521r1_sha512, the last group and signature scheme of RFC 9846's lists that M2's
     primitives lacked. P-384's design (formulas, Booth recodings, table scans, Straus
     verification with wNAF digits, the x(R) check without an inversion, RFC 6979 nonces hedged
     with the caller's entropy, the validation) over a new field. *The field:* p = 2^521 - 1
     reduces a product by its form, and the values are plain (no Montgomery form: no conversion
     in or out, plain constants): the 1042-bit t splits at bit 521 (hi by nine shrd), w = hi + lo
     + 1, and one pass masks the top limb to 9 bits and adds c - 1 (c = w's bit 521: 0 or all
     ones), which gives the fully reduced value with no branch (hi + lo = 2p never occurs for a
     product of values below p). Sums take the same tail; a difference that borrows masks the top
     limb and subtracts 1; halving and doubling (4x, 8x too) are rotations of the 521-bit string
     (2^521 = 1 mod p), which keep values below p; negation is the complement, masked so that 0
     stays 0. A generic Montgomery product at nine limbs would add 81 multiplications. *The
     products are called routines* (p521_fmul_v3/_v1, p521_fsqr_v3/_v1, hidden globals): about
     300 instructions each, so the point formulas with every product written out would pass the
     L1 instruction and decoded-micro-op caches (P-384's object holds about 312 KB of code beside
     its table; P-521's 72 KB). v3: rows of mulx with adcx/adox over a window of ten limbs that
     turns through ten registers, the row's lowest limb retired to the frame's scratch (F9_SCR:
     nothing secret lands below the frame, which is wiped); squares by the triangle (36 products,
     t_k and t_(k+9) sharing a register, then one pass doubling on CF and adding the nine squares
     on OF: 45 mulx against 81). v1: mul, one carry chain, the row's multiplier a memory operand
     (the window, rax, rdx and the carry take all fourteen registers); squares through the
     product. Measured (TSC ticks a call; this host's core runs at about the TSC's rate, a chain
     of imuls shows): a product 117.5 at throughput and 153 chained, a square 95 and 126; v1's
     product 204; a sum 15, a rotation 10. The independent product is within about 5% of its
     port bound (81 mulx on port 1, about 190 adcx/adox/adc on ports 0 and 6). *Windows:* 5-bit
     Booth digits for the variable base (105 windows; the top one, bits 519..524, never
     negative), 6-bit for the fixed base (87 windows of 32 affine points: 400,896 octets in
     `include/generated/p521_table.inc`, written and proven by `specs/p521.cs`, which CI runs with
     --check; P-384's 7 bits would make 691,200). *The doubling case P-256 and P-384 never meet:*
     the variable base's last addition adds d0 P to (k - d0) P, equal when k = 2 d0 (mod n) with
     k - d0 a multiple of 32: for d0 < 0, k = n + 2 d0 with d0 = -n (mod 32). P-256's n gives
     d0 = -17 and P-384's -19, outside Booth's [-16, 16]; P-521's n is 9 mod 32, so d0 = -9 and
     the key n - 18 meets it (the Python model searched every digit: n - 18 is the only one).
     add-2007-bl gives garbage there (H = r = 0, Z3 = 0), so window 0's addition is
     p521_add_last: the sum by selection, then the addend doubled, and the double taken by mask
     when H = r = 0 with neither input at infinity (one doubling more a shared secret). The
     fixed base cannot meet it (below window 86 the partial sum is below 2^(6i - 1) in magnitude
     and the addend at least 2^(6i); at the top window it would need k above n). *Inversion:*
     P-384's divsteps at nine signed 62-bit limbs, 25 batches of 62 (Theorem 11.2's bound for
     inputs below 2^521: 1505 divsteps). *Scalars:* Montgomery products modulo n (CIOS with t in
     the frame, the window sliding a qword a round; R = 2^576; mul at both versions). *RFC 6979*
     with HMAC-SHA512 (the commit before this one added it): qlen = 521 > hlen = 512, so a
     candidate is two HMAC blocks, k their first 66 octets shifted right 7 (bits2int), as a
     digest of 66 octets or more is. Designed in a Python model first (scratchpad p521/model.py:
     the field's limb arithmetic, the divsteps at nine limbs, CIOS modulo n, the windows' digits
     and the scalar multiplications with these formulas and selections, which found n - 18, and
     RFC 6979 A.2.7's SHA-512 signature exactly), then the field checked alone (scratchpad
     p521/h: every routine at both versions, in place too, against Python integers) before the
     whole: the assembly passed every vector on its first run, and the one failing test had a
     wrong helper (a 66-octet digest is shifted by bits2int, so the equal-points test passes
     e << 7). *Proven by* P521Tests (11, at v3 and v1): the curve's constants against .NET's
     explicit nistP521; RFC 6979 A.2.7 read from the pinned text (values on three lines: the key
     pair, both SHA-512 signatures exactly, all ten verified, each k's point); NIST's CAVP P-521
     records (KAS ECC CDH 25; FIPS 186-4 KeyPair 10, PKV 12, SigGen 60 with each k's point,
     SigVer 75); Wycheproof's ECDH tests on raw points (661: 632 valid, 16 invalid-curve points
     refused with zeros, 13 compressed or empty encodings never valid) and its ECDSA P1363 tests
     with SHA-512 (318: 231 valid, 14 of other sizes), both pinned at 65ca494; .NET's
     ECDiffieHellman and ECDsa on 40 random keys both ways; a BigInteger model (Jacobian, RFC
     6979 with HMACSHA512) on 100 scalars from the edges (n - 18 among them) and digests of 0 to
     100 octets; the doubling case itself (the digit and the multiple checked, then ECDH at
     n - 18 and its neighbours against the model on eight peers and against .NET); the
     verification's equal and opposite points; refusals of every invalid key (0, n, 2^521, the 66
     octets all ones), point (x or y of p, 2^521, 2^528 - 1; off the curve; every first octet
     but 04) and signature. `tests/native/tiers`: 400 rounds at every tier equal to v1's, n - 18
     among the keys, each of the four inputs against the guard page in turn. `tests/native/stack`:
     10,112 octets deep (a signature at the best tier; 8,912 at v1). The coverage gate: crypto/p521.asm 128 of 131 markers and 148 of 154 branch sides ran (1,070 tests in each of the six suite runs), the rest signing's nine retry markers, listed as rare.
     RFC 6979's retry after a candidate of n or more has no test: P-521's n is within 2^261 of
     2^521 (a rare condition in the gate's list, with r = 0 and s = 0). *Measured* against OpenSSL
     3.0.13, whose P-521 is its dedicated 64-bit code (ecp_nistp521.c: faster than its generic
     P-384, 3,089 ECDH a second against 1,352), 41 rounds: a shared secret 262.7 us against 356.9
     (1.36x), a public key 57.5 against 201.3 (3.50x), a key share 325.6 against 873.3 (2.68x), a
     signature 70.6 against 297.3 (4.21x), a verification 290.3 against 570.0 (1.96x); v3 1.4x to
     1.7x v1. Next to try (the products being near their port bound, each a few percent): the
     doubling's serial tail (alpha, alpha^2, X3, alpha (4 beta - X3): three products and five
     small operations in a row) overlapped with the next doubling's independent start (Z3^2 as
     soon as Z3 is known); the variable base's table made affine by one batched inversion
     (mixed additions: five products fewer a window); dbl-2001-b's 3M + 5S.
3. *The DER reader* (M3 step 2, brought forward), and loading the server's own chain and key
   (PEM, PKCS#8), done 2026-11-28: a chain file is read a block at a time (`httpasm_pem_read`'s
   `end` says where the next one starts, each block's DER through `httpasm_certificate_read`);
   the C ABI that takes a whole configuration is step 5's. The coverage gate holds the four
   files: every block and branch side runs (pem.asm all 116 sides, keys.asm 379 of 380,
   x509.asm 358 of 360, asn1.asm 428 of 436) or is listed with its proof of unreachability (the
   checks a gather repeats after the segment walk made them, the SET OF comparison's padded
   tail no two readable encodings reach, a small INTEGER's sign after its first octet's check,
   the RDN walk's reads after `httpasm_asn1_check_set_of` read them).
   - **The documents** (2026-11-28): ITU-T X.690 (02/2021), the encoding rules, and RFC 7468
     (PEM), 5958 (OneAsymmetricKey), 5915 (ECPrivateKey), 5480 (EC public keys), 8410 (the
     Edwards and Montgomery keys), 4055 (RSASSA-PSS's parameters), all M2's, and RFC 5280, M3's,
     whose certificate structure this step reads. X.690 is the ITU's PDF, free to download but
     not to redistribute: `specs/documents.json` pins its SHA-256 (format "itu"), `specs.cs
     fetch` downloads it into `specs/itu/` (ignored by git) only to check the hash, and its 75
     rows are transcribed by hand, clause by clause in its words, in `specs/x690.tsv` (ids
     `X690-<clause>[letter]`), which `extract` reads instead (`ItuRows`).
   - **The ASN.1 reader** (2026-11-28), `asn1/asn1.asm`: `httpasm_asn1_read` reads one element
     under DER or BER, in place (nothing copied, nothing past the input read): the identifier
     (the high-tag form only above 30, without leading zero bits; numbers up to 2^28 - 1), the
     length (never 0xFF; BER's indefinite form only for a constructed encoding, its
     end-of-contents found by reading the nested elements; DER's definite form in the fewest
     octets), and for a universal tag its type's rules: BOOLEAN, INTEGER and ENUMERATED, BIT
     STRING (DER: unused bits zero), OCTET STRING, NULL, OBJECT IDENTIFIER, SEQUENCE and SET,
     the strings' character sets (PrintableString's table, NumericString, IA5String,
     VisibleString, UTF-8 in the fewest octets without surrogates, BMPString and
     UniversalString without surrogates; the ISO 2022 types as octets), UTCTime and
     GeneralizedTime in DER's form (Z, the seconds, no trailing fraction zero) and BER's
     (X.680's: optional seconds, differentials, local time, fractions), every field in range
     with leap years, and BER's constructed strings segment by segment (a constructed time
     gathered first, 64 characters at most). Universal types the library cannot check (REAL,
     the TIME types, ...) are refused, not passed through. The reader follows nesting itself
     only for indefinite lengths and segments, 32 levels at most (each takes under 100 octets of
     stack). `httpasm_asn1_check` applies a universal type's rules under an IMPLICIT tag,
     `httpasm_asn1_check_set_of` DER's SET OF order (11.6), `httpasm_asn1_octets` and
     `httpasm_asn1_bits` join BER's segments. Constant time: only INTEGER and OCTET STRING
     contents may hold a key's secrets (8.3.2's verdict on an INTEGER's first two octets is
     branch-free; an OCTET STRING's are never read); the rest is public by design and the
     ConstantTime build marks it so where it is loaded. Proven by `Asn1Tests` (every rule's
     keeping and breaking encodings under both rules, every prefix against a guard page, and a
     differential walk against .NET's System.Formats.Asn1 over 2,000 random structures and
     8,000 mutations, element by element, with no disagreement), and `tests/fuzz/asn1.c`
     (against an independent C model of the same rules, which checks a string's characters on
     its joined value where the assembly streams them through the segments; DER a profile of
     BER; 342,418 inputs in its first minute without a difference). Its first long run (15
     minutes beside the other three ASN.1 fuzzers) and the minute after its fix found two bugs,
     both fixed with their inputs kept as seeds: the reader was exponential in nested indefinite
     segments (it found a
     constructed string's end by reading every segment whole, then walked the segments again to
     check them, each pass re-reading the deeper levels whole: 26 levels of `23 80`, 107 octets,
     took 1.1 s, 32 would take 72 s, a denial of service in a few hundred octets of a key file or
     of any BER a caller reads; the segment walk now ends the string as it checks it, each
     segment's header read once, `AR_HEAD`/`AF_UNENDED`, 32 levels in under a microsecond:
     `Asn1Tests.ReadsDeepSegmentsInLinearTime`), and `httpasm_asn1_bits` lost the unused-bits
     count when an empty constructed segment followed the last primitive one (now or-ed: only the
     last primitive segment's can be non-zero). The model's own walk had the same doubling and
     now reads such contents structurally, so the two still reach their verdicts by different
     roads. The functions that take an element refuse a `flags` value the reader never returns
     (its internal mark of an unended string would make the walk write a const element). Then
     20 minutes of the four ASN.1 fuzzers side by side found nothing (asn1 5,906,454 inputs,
     pem 37,957,200, key 6,133,151, x509 68,208,138), and their corpora are minimized into
     `tests/fuzz/corpus/` (asn1 497 inputs, pem 163, key 216, x509 201), which the replay and the
     coverage gate run. A structural mutation test walks real files too (`DerMutations`: every
     element removed, doubled, trailed, replaced, retagged, made unreadable, its value changed,
     the DER an OCTET or BIT STRING holds entered): 788 mutations of seven key files and over
     800 of certificates and public key infos, each refused cleanly or still a key of its
     kind that works.
   - **PEM** (2026-11-28), `asn1/pem.asm`: `httpasm_pem_read` decodes the first block of a text
     whose BEGIN line starts the text or a line: exactly five hyphen-minuses, the ABNF's labels,
     RFC 7468's lax base64 (whitespace anywhere, VT and FF included, pads absent or right, a
     final quantum's pad bits zero), the END line's label the BEGIN line's, and the next block
     from where this one ended. Other characters refuse the block, against RFC 7468's SHOULD
     ignore them, as OpenSSL, BoringSSL, Go and .NET refuse them (a text whose characters a
     parser drops is ambiguous, its section 14). The base64 is decoded in constant time: each
     character's class (base64, whitespace, pad, the END line's hyphen) steers the decoder and
     is public by design (the layout and the length), its six bits never do. The output is
     written only once the block has been checked. Proven by `PemTests` (RFC 7468's and RFC
     8410's examples, the latter's six-dash END line refused, every length to 300 octets in nine
     layouts, every malformation, files of several blocks, -2 with the room needed) and a
     differential against .NET's PemEncoding over 12,000 texts (6,655 blocks read alike; the
     differences all triaged: unpadded quanta and VT/FF whitespace, which RFC 7468 allows and
     .NET does not, and a sixth hyphen-minus after an END line, which .NET does not look at),
     and `tests/fuzz/pem.c` (against a C model with a table-driven base64). Since 2026-12-02
     the reader has a vector version too (v2, SSSE3: sixteen characters a step, 11-14x v1; see
     M3 step 6b's lever).
   - **Private keys** (2026-11-28), `asn1/keys.asm`: `httpasm_private_key_load` takes PEM or
     DER, PKCS#8 (v1 and v2), PKCS#1 and SEC1, BER throughout (RFC 5958 2's MUST): RSA of two
     primes (rsaEncryption, and id-RSASSA-PSS unbound or bound to SHA-256/384/512 with MGF1 over
     the same hash: a key bound to SHA-1 is refused, as no TLS 1.3 signature could use it),
     P-256/384/521 on their named curves (a scalar shorter than the curve's, as OpenSSL before
     1.1.0 wrote one key in 256, padded; a public key given must be d G's, uncompressed or
     compressed), Ed25519 and Ed448; X25519 and X448 keys, other algorithms, multi-prime RSA
     and every inconsistency are refused with the key left all zeros, and "ENCRYPTED PRIVATE
     KEY" answers -2 (its decryption, PBES2, is M3's). Every buffer that held key material is
     wiped before it returns; the frame (33 KiB) is taken a page at a time. Constant time: the
     memcheck check loads keys whose whole PEM text is secret (RSA in PKCS#8 and PKCS#1, the
     three curves, both Edwards keys, a BER key), so everything decoded from it is too: the
     loader marks public what is public by design (the structure, the algorithm, the version, n
     and e) and nothing else steers it (its first run found one site, the DER-or-PEM test of
     the first octet, now marked). Proven by `KeyTests` (keys .NET makes of each kind, size and
     format, each then signing with the library under .NET's verification; RFC 8410's and RFC
     8032's Edwards keys by their public keys; BER rewrites; PSS parameters; combined files;
     every refusal; the 54 cases of RSASSA-PSS parameters both PSS readers are held to,
     `KeyTests.PssCases`) and `tests/fuzz/key.c` (every tier the same key; a loaded key holds
     together: d G recomputed, an RSA key's own signature verifying; DER and PEM alike;
     325,733 inputs in its first minute; 35 minutes in two long runs without a finding).
   - **Certificates** (2026-11-28), `asn1/x509.asm`: `httpasm_certificate_read` reads a
     certificate's DER (RFC 5280 4.1) in place, every part a pointer into it: the TBS's fields
     in order (the version present only as v2 or v3, DER's omission of v1; the inner signature
     algorithm the outer one's octets exactly, 4.1.1.2; issuer and subject as RDNSequences of
     non-empty SETs in DER's order of { type, value }; the validity's two times as seconds
     since 1970, UTCTime's YY as 1950-2049, GeneralizedTime without fractions; the unique
     identifiers in v2 and v3 only, in order, once each; the extensions in v3 only, one at
     least, each { extnID, critical TRUE or absent, extnValue }), the signature whole octets,
     nothing after. `httpasm_public_key_read` takes a SubjectPublicKeyInfo: rsaEncryption
     (parameters NULL, RFC 4055 1.2) and id-RSASSA-PSS (the private keys' parameter rules) with
     RSAPublicKey prepared for verification; id-ecPublicKey on P-256/384/521 with an
     uncompressed point; Ed25519's and Ed448's keys, parameters absent; anything else refused
     with the key all zeros. `httpasm_private_key_matches` pairs a private key with a
     certificate's (either RSA identifier with either: TLS picks the schemes by the
     certificate). Chain validation (names, constraints, the extensions' meanings and
     uniqueness, revocation, time) is M3's. RFC 8410's example certificate encodes critical
     FALSE, the DEFAULT DER omits, and is refused: a strictness to weigh against x509-limbo's
     cases in M3. Proven by `CertificateTests` (.NET's certificates of each kind, validities on
     both sides of 2050 and before 1970, with and without extensions, read field for field as
     X509Certificate2 reads them and their TBS verifying under .NET's key; public key infos of
     every kind, RSA keys verifying .NET's signatures; the PSS table; every pairing of six keys
     and the structures the library never fills; unique identifiers; 77 certificates and 53
     public key infos that each break one rule) and `tests/fuzz/x509.c` (every tier the same;
     every part inside the input and in its place; the validity against a model of the
     calendar by another algorithm, Hinnant's days_from_civil; an RSA key against
     `httpasm_rsa_public_key_init` of the n and e a model walks to; a pairing only of one key's
     halves; 6,362,114 inputs in two minutes, then 15 and 20 minutes, 68,208,138 inputs in
     the last, without a finding).
4. *The TLS 1.3 engine*, sans-I/O in the core, server and client:
   - the record layer, the handshake and its key schedule, HelloRetryRequest;
   - PSK resumption, tickets and ticket requests; 0-RTT with anti-replay;
   - KeyUpdate and post-handshake authentication;
   - every group and signature scheme of RFC 9846, and the post-quantum hybrids;
   - SNI, ALPN, record size limit, delegated credentials, ECH (HPKE), the key log;
   - certificate compression, with zlib, brotli and zstd codecs in assembly.

   Built bottom up, each part proven before the next uses it (2026-11-28):
   - **4a, the key schedule and record protection** (2026-11-28, `tls/schedule.asm`,
     `tls/record.asm`): `httpasm_tls13_extract` (TLS's "0" for an absent IKM),
     `_expand_label`, `_derive_secret` (a NULL transcript hash is Hash("")), `_finished`,
     `_update_secret` and `_export` (RFC 9846 7.1-7.5, 4.5.3) over SHA-256 and SHA-384, each
     refusing what HkdfLabel cannot hold; `httpasm_tls_record_length` framing what a
     connection reads (2^14 octets, 2^14 + 256 for application_data); a record key per
     traffic secret (`httpasm_tls13_record_key_init`: 7.3's key and IV, sequence 0, a limit of
     2^14 + 1 octets of TLSInnerPlaintext that record_size_limit lowers) sealing and opening
     in place with the three suites of 9.1 (TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384,
     TLS_CHACHA20_POLY1305_SHA256; the CCM suites, which no browser offers, are not built). The
     sealer pads with zeros, refuses a content type of 0 and anything over the limits, and stops
     at AES-GCM's 2^24.5 records under one key (5.5: a KeyUpdate first) or before the sequence
     number wraps; the opener answers minus the alert each failure calls for (bad_record_mac,
     the fragment then zeros; record_overflow; unexpected_message for a plaintext of zeros or
     another outer type; decode_error; internal_error before a wrap), ignores the legacy
     version, enforces no AEAD limit on what it receives (5.5's SHOULD NOT), and finds the
     content type by one constant-time pass over the plaintext (its result, the content's
     length, public by design). RFC 8448 (TLS 1.3's example traces) is pinned for this:
     `Rfc8448.cs` reads its five traces from the RFC's text, and every secret, traffic key and
     IV, Finished value and PSK binder of them (HelloRetryRequest's message_hash transcript
     included) is derived, and every one of their 27 protected records sealed octet for octet
     from the trace's own secrets and opened back (`TlsScheduleTests`, `TlsRecordTests`); .NET's
     HKDF, HMAC, AesGcm and ChaCha20Poly1305 are the independent model over random secrets,
     labels, contexts, lengths, contents, paddings and sequence numbers; every limit and
     refusal has its test; `tests/fuzz/tls_record.c` frames and opens hostile records and
     round-trips and forges sealed ones (741,440 inputs in its first minute); the
     constant-time check covers every derivation and the three suites' records.
   - **4b, the handshake messages** (2026-11-28, `tls/messages.asm`, `tls/extensions.asm`):
     each message read strictly (every length, duplicate, order and value rule) and in place
     (pointers into the octets read, nothing copied), each refusal answered as minus its alert
     (decode_error, illegal_parameter, missing_extension):
     - `httpasm_tls_message` frames a handshake message (its type and 24-bit length; 0 while
       octets are missing: a message may span records and a record hold several, and the
       reassembly, with its bound on a message's length, is the engine's);
     - `httpasm_tls_extensions_read` walks an extension block (4.3) into
       `httpasm_tls_extensions` (400 octets: each of the 38 known extensions' data by index,
       the block's count and its last type): every extension inside the block; no type twice,
       for all 65,536 types, by an 8 KiB bitmap on the stack (taken a page at a time), so a
       block of 16,000 extensions costs linear time and not its square; each known type only
       in the messages RFC 9846's table and the IANA registry's TLS 1.3 column name
       (illegal_parameter elsewhere), TLS 1.2's own known too and allowed in a ClientHello
       only, so a TLS 1.3 answer carrying one is refused; pre_shared_key last in a ClientHello;
       unknown types, GREASE among them, counted and passed over;
     - the readers: `httpasm_tls13_hello_read` (ClientHello and ServerHello into
       `httpasm_tls13_hello`, 464 octets; a HelloRetryRequest told apart by its random and
       judged by its own column; a ClientHello offering TLS 1.3 carries compression method 0
       alone and a ServerHello's is 0; the blocks' least lengths RFC 9846's, 7 and 6),
       `_extensions_message_read` (EncryptedExtensions), `_certificate_request_read`
       (signature_algorithms required: missing_extension), `_certificate_read` and
       `_certificate_entry` (each cert_data at least one octet, each entry's extensions judged
       as a Certificate's; the entry reader reads a list wherever its caller keeps it),
       `_certificate_verify_read`, `_new_session_ticket_read` (a ticket of one octet at least,
       extensions of 2^16-2 at most) and `_key_update_read` (0 or 1, else illegal_parameter);
       Finished (the hash's length, which the engine compares) and EndOfEarlyData (empty) need
       none;
     - the syntax of the 17 extensions the engine reads, by the message each is in, whole and
       nothing after it (decode_error): server_name, supported_groups,
       signature_algorithms(_cert), ALPN (one name in EncryptedExtensions),
       compress_certificate, record_size_limit (64 at least), pre_shared_key (as many binders
       as identities), early_data (empty, or a NewSessionTicket's uint32), supported_versions
       (a list, or the one selected), cookie, psk_key_exchange_modes, certificate_authorities,
       oid_filters, post_handshake_auth, key_share (a ClientHello's shares with no group twice,
       by a bitmap again; a ServerHello's one share; a HelloRetryRequest's group) and
       ticket_request; the others are passed over (4.3 binds a receiver to the trailing-data
       rule only for what it implements; padding's zeros are its sender's MUST, RFC 7685);
     - the writers the engine builds its messages with come with the engine (4c, 4d).
     Proven by every handshake message of RFC 8448's five traces, read as `TlsModel` (the
     tests' reader, written apart from the assembly) reads it; by every one-octet change (+1,
     -1, xor 0x80), truncation and inserted zero of each of them, hellos and the others, over
     10,000 cases each, and every extension of each hello removed, doubled, moved last and
     retyped as each known type, the library answering and reading what the model does; by
     every known extension in every message that may carry it, alone in a block, from samples
     at and past each bound of its syntax, each cut at every length, extended by an octet and
     changed octet by octet (4,346 cases, the same agreement); by 4,000 random hellos; by each
     rule by name (a hello reader asked for another type answering -1, the caller's error);
     by the duplicate checks' linear time (16,000
     extensions and 13,000 key shares, each read well within a second); by each Certificate's
     list read at a page's first octet with the page before it inaccessible, and entries read
     where none is (each answered, none trusted); by `tests/native/stack` (the bitmaps' frames,
     8,288 to 8,832 octets deep, taken a page at a time: every smaller stack faults in its
     guard); and by
     `tests/fuzz/tls_messages.c` (every reader at every tier, every pointer inside its input and
     in its place, every block as a model of the walk in C finds it; 13,741,594 inputs in its
     first minute, then 139,553,787 in ten minutes, without a finding); every block and branch
     edge of both files runs under the tests (106 blocks, 396 edges, none listed unreachable).
     The entry reader's first version loaded each uint24 length as a dword from the octet
     before it, for the first entry the octet before the caller's list; found while the
     fuzzer's invariants were written, it now reads within the length's three octets.
   - **4c, the server** (planned 2026-11-28; `tls/engine.asm` for what both sides share,
     `tls/server.asm`, `tls/kex.asm`, `tls/sign.asm`, `tls/config.asm`): the server's state
     machine of RFC 9846 Appendix A.2, sans-I/O like every codec of the core. Decisions, each
     forced by the architecture (section 3) or by a document:
     - **Memory and randomness are the caller's.** A configuration (`httpasm_tls13_server_
       config`: the certificate chain, built once into the Certificate message's body in a
       buffer the caller gives; the private key, matched to the leaf's public key and mapped
       to the signature schemes it can make; groups and suites in preference order; client
       authentication's mode; the largest handshake message accepted) is shared, read-only, by
       every connection. A connection (`httpasm_tls13_connection`, its size by struct id) lives
       in the caller's memory with a span for reassembling handshake messages and a span for
       output. The core makes no system calls, so the configuration carries the random source
       as a callback (`int (*)(void *context, uint8_t *out, size_t n)`; the library's
       `httpasm_tls_random` draws from getrandom), drawn in a documented order (the server
       random, the ephemeral keys, then the signature's salt or nonce) so that tests can replay
       a trace's randomness.
     - **Bytes in, bytes out, one record a call.** `httpasm_tls13_receive` takes what arrived
       and consumes one record (0: a record is not whole yet), opened in place in the caller's
       buffer: application data is returned as a span of that buffer (no copy), a handshake
       message whole in its record is read in place, and only a message spanning records is
       copied, into the reassembly span. Every answer the engine owes (the server's flight, a
       KeyUpdate's answer, an alert) is sealed at once into the output span, which the caller
       drains (`httpasm_tls13_output`, `_output_done`), so the flight's handshake keys are never
       needed after the step that made it; the output span's size is checked at init against
       the flight's largest size for the configuration (the chain's length, the largest key
       share, signature and record overhead). Application data goes out through
       `httpasm_tls13_send`, sealed into the same span; `_close` queues close_notify and
       `_key_update` a KeyUpdate. Events (connected, data, the peer's close_notify, the peer's
       certificate) come back in a caller's `httpasm_tls13_event`. A fatal alert is sealed
       into the output and leaves the connection failed: every later call answers it again.
     - **Negotiation:** TLS 1.3 only until M3 (no 0x0304 in supported_versions: protocol_
       version); the suite by the server's order among the client's (none in common:
       handshake_failure); the group by the server's order among those the client sent a
       share for, else a HelloRetryRequest for the server's first group among the client's
       supported_groups (none: handshake_failure); a share for a group outside the client's
       own supported_groups refused (illegal_parameter, 4.3.8's MAY, as OpenSSL does); the
       signature scheme by the client's order among those the key can make (none:
       handshake_failure); signature_algorithms and supported_groups required without PSK
       (missing_extension, 9.2). The second ClientHello is held to 4.2.2: the same suite
       offered, the one share of the retry's group, no early_data, the same legacy_session_id.
       PSKs offered before 4e are passed over (a full handshake), and early data offered is
       skipped as 4.3.10 says: records that fail to open under the handshake key are dropped,
       16 KiB of them at most (4e: their content counted, against the larger of 16 KiB and the
       configuration's max_early_data).
     - **Every group of RFC 9846 and RFC 10024:** x25519, x448, secp256r1/384r1/521r1 (points
       checked by the curves' own ECDH), ffdhe2048-8192 (the peer's value checked, the secret
       padded to the prime's length, 7.4.1), and X25519MLKEM768, SecP256r1MLKEM768,
       SecP384r1MLKEM1024 (the encapsulation key checked, FIPS 203 7.2: illegal_parameter; the
       shares and secrets in RFC 10024's orders, ML-KEM first in X25519MLKEM768 only).
       **Every signature scheme** a server key makes: rsa_pss_rsae_sha256/384/512, rsa_pss_
       pss_* (an RSASSA-PSS key), ecdsa_secp256r1_sha256/secp384r1_sha384/secp521r1_sha512
       (DER signatures), ed25519, ed448; RFC 9963's legacy PKCS#1 v1.5 points only where it
       allows them (a client's CertificateVerify, verified, when configured).
     - **Middlebox compatibility** (Appendix E.4): a client's legacy_session_id echoed, and
       then one change_cipher_spec record after the server's first handshake message; the
       peer's 0x01 change_cipher_spec records dropped until its Finished (32 ignored records in
       a row at most, then unexpected_message); handshake messages may not span a key change
       (5.1: unexpected_message); records of other types may not interleave a message.
     Sub-steps, each proven before the next:
     - 4c1: the configuration, the connection, the records in and out (plaintext and protected,
       alerts, change_cipher_spec), reassembly, the transcript, the alert discipline;
     - 4c2: ClientHello to ServerHello and HelloRetryRequest, with every group's key exchange;
     - 4c3: EncryptedExtensions, Certificate, CertificateVerify for every key type, Finished;
       the client's Finished verified in constant time; the application, exporter and
       resumption secrets;
     - 4c4: client authentication (CertificateRequest; the client's Certificate, empty allowed
       or certificate_required by mode, and its CertificateVerify against its leaf's key; the
       chain handed to the caller: validation is M3's);
     - 4c5: after the handshake: application data both ways, KeyUpdate (an update_requested
       answered once), post-handshake authentication (only after the client's
       post_handshake_auth), close_notify, AES-GCM's record limit met by a KeyUpdate first.
     Proof plan: RFC 8448's server flights of sections 3 (1-RTT), 5 (HelloRetryRequest) and 6
     (client authentication) reproduced octet for octet from the trace's ClientHellos with the
     trace's randomness replayed (the server random and ephemeral X25519 key are in the trace;
     the RSA-PSS salt is recovered by the test from the trace's CertificateVerify with the
     trace's RSA key: s^e mod n, then the salt is the end of the unmasked DB), then the
     client's flight and its application data accepted; .NET's SslStream (OpenSSL 3 on Linux)
     as the client over an in-memory pipe, each suite forced; `openssl s_client` in WSL over a
     socket for every group and signature scheme it has (and every key type), HelloRetryRequest
     forced by its group order; a model of the state machine in the tests, every message type
     sent in every state (unexpected_message), every alert path, flights cut, doubled and
     reordered; a fuzzer driving a server from hostile ClientHellos and flights (every tier the
     same transcript, only the allowed answers); the constant-time check over the engine's
     secret handling.
     State (2026-11-28): 4c1-4c5 done, and the engine's constant-time check (M2's proof below:
     13 whole handshakes under memcheck); 4d followed (below).
     Post-handshake authentication (4c5, 4.7.2): `httpasm_tls13_request_certificate` queues a
     CertificateRequest with 16 random octets of context (one record of 52 octets: the smallest
     record_size_limit holds it) when the client offered post_handshake_auth and the connection
     has the peer-chain span (client authentication configured); one request at a time. The
     client's answer is judged as in the handshake (the context its request's), over ClientHello
     .. client Finished + the request (the handshake's transcript kept aside in .auth_base, so
     each exchange starts from it, 4.4), its Finished under the client's current application
     secret (after its KeyUpdates too); application data and KeyUpdates may come before the answer
     begins and not between its messages (4.7.2-1#5); the end is the event AUTHENTICATED (the
     chain through `httpasm_tls13_peer_certificates`; 0 entries: declined, the caller's to
     judge). The connection grew to 3008 octets. Proven by the tests' client (three key kinds,
     two exchanges in a row and one after a KeyUpdate, every refusal of the call and of the
     answer) and by `openssl s_client -enable_pha`, which answers on its own.
     Client authentication (4c4): HTTPASM_TLS_CLIENT_AUTH_REQUEST puts a CertificateRequest after
     EncryptedExtensions (an empty context; signature_algorithms naming the 11 schemes the engine
     verifies: ecdsa_secp256r1_sha256, ed25519, ecdsa_secp384r1_sha384, ed448, ecdsa_secp521r1_
     sha512, rsa_pss_rsae_*, rsa_pss_pss_*; no PKCS#1 v1.5, no SHA-1), _REQUIRE refuses an empty
     answer (certificate_required). The client's Certificate is held to the request (its
     context; no extension in any entry, none having been asked for: unsupported_extension;
     every cert_data a certificate: bad_certificate; the leaf's key one the engine verifies:
     unsupported_certificate) and kept whole in a third span of the connection's memory
     (max_message more with either flag), so the CertificateVerify can be checked against the
     leaf and the caller can read the chain (`httpasm_tls13_peer_certificates`) for as long as
     the connection lives. The CertificateVerify's scheme must be one the request listed and
     one the leaf's key makes (the curve's for ECDSA, rsae for rsaEncryption, pss for RSASSA-PSS
     within its parameters' hash and salt), its ECDSA DER strict, its signature valid
     (decrypt_error otherwise). Proving possession of the leaf's key is all the engine does: the
     chain's trust (issuers, names, dates, revocation) is the caller's until M3's validation.
     Proven by the tests' client with every key kind (ECDSA on the three curves, RSA-PSS both
     ways, Ed25519, Ed448) and 48 refusals, by SslStream's client certificates (RSA, P-256,
     P-384, P-521; none under REQUEST and REQUIRE) and by `openssl s_client -cert` with all seven
     kinds; the connection grew to 2784 octets (the peer span's pointers, after the record keys).
     RFC 8448's sections 3 and 7 reproduced octet for octet (section 5's retry carries a cookie,
     which this server, keeping its state, never sends); 17 SslStream handshakes (every suite
     and key kind, the retry forced) and 22 with `openssl s_client` (every group and scheme it
     has, its KeyUpdate); the tests' own client (`TlsTestClient`, written apart from the engine)
     in every group, the post-quantum hybrids among them (OpenSSL 3.0 has none: their first
     peer), and every rule of the state machine, the records and the hellos; and the edges
     (`TlsServerEdgeTests`): the random source failing at each draw of every group and key kind,
     ECDH scalars out of range drawn again, the output span full, partly taken and at AES-GCM's
     limit, a configuration edited after init, the peer's record_size_limit down to 64 and a
     record filled to the octet. The fuzzer `tests/fuzz/tls_server.c` drives hostile client
     streams at every tier (its spans between guard pages); `tests/native/stack.c` runs a
     ClientHello through the flight on stacks too small (23,904 octets deep at v3: every
     smaller stack faults in its guard). Found on the way: `ha_tls_draw` answered its failure in
     eax only, and the key exchange handed that on as a 64-bit answer the server read as a
     share 2^32 - 80 octets long, written past the output span: a random source failing at a
     key-exchange draw corrupted the caller's memory (now the whole of rax); and
     `httpasm_tls13_server_init` checks again the configuration's bounds that keep a connection
     inside its memory (a caller may edit a configuration after init).
   - **4d, the client** (planned 2026-11-28; `tls/client.asm`, with `tls/engine.asm`,
     `tls/kex.asm`, `tls/sign.asm` and `tls/config.asm` shared with the server): the client's
     state machine of RFC 9846 Appendix A.1 on the same engine, against the 4c server and against
     OpenSSL, BoringSSL-style servers and .NET. Decisions:
     - **The configuration** (`httpasm_tls13_client_config`, 152 octets) has the server
       configuration's layout for the fields both read (the key, the random source, groups,
       suites, flags, max_message, the Certificate message built from a chain, the key's
       schemes, output_min, memory), so the engine's shared routines take either, and adds
       `share_count`: the first ClientHello carries shares for the list's first share_count
       groups (1 to 4; 0: two, X25519MLKEM768 and x25519 in the library's order, as Chrome and
       Firefox send). A key and a chain are optional (client authentication: without them a
       CertificateRequest is answered with an empty Certificate, 4.5.1-3#2). The one flag is
       `HTTPASM_TLS_CLIENT_POST_AUTH` (post_handshake_auth offered; a request is then answered
       with the configured certificate, or declined).
     - **Memory and randomness are the caller's**, as the server's: the reassembly span, the
       peer-chain span (the server's certificate_list, kept for the caller), the output span.
       Before the ServerHello the peer-chain span holds the shares' private parts (an ML-KEM
       decapsulation key is 2,400 or 3,168 octets: too large for the connection, and the chain
       comes only after them), so the configuration's check requires max_message to hold the
       first hello's private parts together and any one group's alone (a retry may name any).
       The random source is drawn in a documented order: the client random, the
       legacy_session_id, each share's private parts in the hello's order, a retry's share,
       then a CertificateVerify's salt or hedge.
     - **The first ClientHello** is queued by `httpasm_tls13_client_init`: TLS 1.3 alone in
       supported_versions (until M3), the configured suites and groups, the shares, the 11
       signature schemes the engine verifies (the CertificateRequest's list: the offer and the
       check cannot disagree), post_handshake_auth when configured, and a 32-octet
       legacy_session_id with one change_cipher_spec before the second flight (middlebox
       compatibility, Appendix E.4, as OpenSSL, BoringSSL and Go always do). Its transcript runs
       under both hashes until the ServerHello names the suite (the second context is the one
       post-handshake authentication uses later).
     - **The ServerHello** (4.2.3, 4.3.1, 4.3.8): legacy_version 0x0303 (protocol_version
       otherwise, 4.2.3-4.2.1#2); supported_versions present (TLS 1.2 and older are M3's:
       protocol_version) and 0x0304 (illegal_parameter otherwise); our legacy_session_id echoed,
       a suite we offered, compression 0 (illegal_parameter each); its share in a group we sent a
       share for (after a retry, the retry's group: illegal_parameter), checked by the group's own
       code (a point off the curve, X25519's zero, an FFDHE value outside 1 < Y < p - 1, an
       ML-KEM ciphertext's length: illegal_parameter). **A HelloRetryRequest** (4.2.4) once only
       (a second: unexpected_message), its selected_group one of our supported_groups without a
       share in the first hello (illegal_parameter), a change in the hello required
       (illegal_parameter), its cookie echoed (TE_COOKIE_MAX octets at most: our bound); the
       ServerHello after it keeps its suite and version (illegal_parameter).
     - **The server's flight**: EncryptedExtensions with nothing we did not offer
       (unsupported_extension; supported_groups is the server's information and taken), a
       CertificateRequest with an empty context (illegal_parameter), its unknown extensions
       ignored (4.4.2-4.4.1#2), a Certificate with an empty context and at least one entry
       (decode_error, 4.5.1.3-2), entries without extensions (we offer none in 4d), the leaf's
       key one the engine verifies (unsupported_certificate), the CertificateVerify under a
       scheme we offered and the leaf's kind, verified (decrypt_error, 4.5.2-19), and Finished
       compared in constant time (decrypt_error). **What the engine proves is that the server
       holds its leaf's key; whether the chain is trusted and names the server is the caller's
       until M3's validation** (`httpasm_tls13_peer_certificates` hands the chain over before
       any application data is sent or taken: the CONNECTED event).
     - **The client's flight**: change_cipher_spec (once), our Certificate and CertificateVerify
       when asked (the scheme by the server's order among our key's), Finished; then the
       application, exporter and resumption secrets (4e's tickets use the last).
     - **After the handshake**: NewSessionTicket is ignored until 4e (4.7.1-2#2; from 4e, by a
       client without a clock only), a
       CertificateRequest is answered when post_handshake_auth was offered (unexpected_message
       otherwise), and KeyUpdate, data and close_notify are the engine's, shared with the server.
     - **Proof**: the 4c server engine as the peer (every group, suite, key kind, retry, client
       authentication both ways and after the handshake); .NET's SslStream and `openssl
       s_server` as the peers; a scripted server in the tests that breaks each rule above in
       turn; a fuzzer of hostile server flights (`tests/fuzz/tls_client.c`); the constant-time
       check with the engine's client against its server (the client's secrets marked, the
       server holding none, so every report is the client's); the stack check; the coverage
       gate.
     State (2026-11-30): 4d done. `httpasm_tls13_client_config_init` and
     `httpasm_tls13_client_init` (the connection grew to 3040 octets: .client_random for a second
     hello, .own_scheme from a request to our flight), proven by the 4c server as the peer
     (`TlsClientTests`, 35 cases at v1 and v3: every group, suite and server key kind, a retry,
     client authentication with each kind of client key and declined, post-handshake requests,
     KeyUpdates, data and close_notify both ways); by SslStream and `openssl s_server` over
     loopback TCP (`TlsClientInteropTests`, 35: every suite with RSA and the three curves under
     SslStream and its client-certificate requests; each of s_server's 10 groups, each server key
     kind it makes, its retry for X448, `-Verify` with all 7 client key kinds, its KeyUpdates and
     post-handshake request, its tickets dropped); by a scripted server of the tests' own that
     breaks one rule at a time (`TlsClientRulesTests`, 57: 51 refusals with their alerts, a
     cookie-only retry, every correct flight shape, tickets dropped and a flood of them refused, a
     server's KeyUpdate, post-handshake requests answered and declined); by the edges
     (`TlsClientEdgeTests`, 46: a configuration edited past each bound client_init checks
     again, and to a group the engine lacks; the random source failing at every draw of every
     group, of a retry, of our CertificateVerify in the handshake and after it; ECDH scalars out
     of range drawn again, eight in a row refused; a cookie-only retry rebuilding every group's
     share octet for octet, nothing drawn; every group's checks of the server's share; the
     scheme by the request's order; an output_min that lies met at every point the client
     writes, inside its spans; AES-GCM's record limit before a post-handshake answer); by the fuzzer
     `tests/fuzz/tls_client.c` (hostile servers before anything is authenticated, at every tier,
     the spans between guard pages: 336,774 inputs in its first minute, nothing found); by
     `tests/native/stack.c` (init 20,832 octets deep at the best tier and 9,192 at v1; a server's
     whole flight through the client's own 23,776 and 14,784: every smaller stack faults in its
     guard); by the constant-time check's 13 client handshakes (M2's proof above: its one report,
     the legacy_session_id compared while still marked secret, is public by design and now
     declassified where it is drawn); and by the coverage gate. Found by the edges: a
     post-handshake answer goes under our application key, which httpasm_tls13_send keeps two
     records short of AES-GCM's 2^24.5-record limit with a KeyUpdate of its own, while an answer
     may take more records than two (its chain in 63-octet records under a record_size_limit of
     64): a client that had sent close to the limit would have failed its answer with
     internal_error. The answer now goes after a KeyUpdate when its records could pass the limit
     (`.answer_room`; the server takes a KeyUpdate before an answer begins, 4.7.2).
   - **4e, resumption and 0-RTT** (planned and built 2026-11-30; RFC 9846 2.2, 2.3, 4.3.9-4.3.11, 4.6,
     4.7.1, 7.1, 8 and RFC 9149; `tls/ticket.asm` and `tls/replay.asm` new, the server, the
     client and the schedule extended). Decisions:
     - **Time is the caller's**, as randomness is: `httpasm_tls_time_fn` (milliseconds of wall
       clock; `httpasm_tls_time` is CLOCK_REALTIME's) in both configurations. Tickets outlive
       processes, so their times are wall-clock times; the engine reads the clock only when a
       ticket is made or judged.
     - **psk_dhe_ke only.** Resumption always runs a fresh (EC)DHE or hybrid exchange beside the
       PSK (forward secrecy; BoringSSL's choice); a client offering psk_ke alone gets a full
       handshake, never a PSK-only one. A pre_shared_key without psk_key_exchange_modes is
       refused (missing_extension, 4.3.9-2#2).
     - **The server's tickets** are self-encrypted (stateless), 176 octets: a 16-octet key name,
       a 16-octet salt, then the session's state (128 octets) sealed by ChaCha20-Poly1305 under a
       key of that ticket's own, HMAC-SHA256(the key's secret, "httpasm ticket" || salt), with a
       zero nonce (each ticket's key seals once: no nonce repeats however many tickets one secret
       seals; ChaCha20 has no key schedule, so a key per ticket costs one HMAC; AES-256-GCM, the
       plan's first choice, would have paid an expansion per ticket for nothing), the name and
       salt as associated data, then the tag. The state: the
       suite, the PSK (HKDF-Expand-Label(resumption_secret, "resumption", ticket_nonce)), the
       ticket_age_add, the creation time, the lifetime, the early-data allowance and, when the
       client authenticated, its leaf certificate's SHA-256 (a resumed connection has no chain:
       `httpasm_tls13_resumed` reports that hash, and whether to trust it again is the caller's).
       The keys are the caller's (`httpasm_tls13_ticket_keys`, shared by connections and
       threads): adding a key makes it current and keeps the one before for opening only, under
       a sequence lock so a rotation never stops the workers; processes that share keys resume
       each other's tickets. No keys: no tickets and no resumption. Alternatively the caller's
       own store (`ticket_store` / `ticket_take` callbacks: the identity a lookup key, the state
       kept by the caller), for single-use tickets (RFC 9846 8.1) and stores shared across
       machines; the state's layout is then ABI (`httpasm_tls13_ticket_state`).
     - **Tickets sent**: after the client's Finished, `tickets` of them on a full handshake
       (default 2) and `tickets_resumed` on a resumed one (default 1), each fewer when the
       client's ticket_request (RFC 9149) asks for fewer, its ServerTicketRequestHint in
       EncryptedExtensions then saying how many will come; `ticket_lifetime` (default 7,200 s, at
       most 604,800); a fresh ticket_age_add and salt drawn for each; ticket_nonce a counter.
     - **A PSK taken by the server**: the suite chosen first, then the first identity that opens
       (its key name known, its tag verified), whose state parses, whose hash is the suite's,
       which has not expired (by the server's clock and by the client's age) and, when the
       configuration requires client authentication, which records a client certificate; the
       others are passed over unopened beyond that (unknown identities SHOULD be ignored). Only
       that identity's binder is computed and compared, in constant time (decrypt_error, 4.3.11-
       11#2). The ServerHello carries pre_shared_key and key_share; the flight has no
       CertificateRequest, Certificate or CertificateVerify. After a HelloRetryRequest the
       choice is made on the second hello, whose binder covers the first hello's hash and the
       retry.
     - **0-RTT on the server**: only with `max_early_data` set and a replay filter given; only
       for the first identity, a ticket issued with early data, the same suite (and the same
       ALPN: 4f1), no retry, a ClientHello fresh (its expected arrival, the ticket's creation time
       plus the client's age, within the filter's tolerance of now) and not seen before. Then
       early_data in EncryptedExtensions, the client's early records opened under its early
       traffic key and delivered as the event EARLY_DATA (not DATA: the caller must treat them as
       replayable, RFC 8470 in step 5), more than max_early_data unexpected_message, then
       EndOfEarlyData under that key. Rejected 0-RTT is skipped as 4c already skips it.
     - **The replay filter** (`httpasm_tls13_replay`, the caller's memory, one per process and
       shared by its threads; RFC 9846 8.2 and 8.3): 64-bit slots, each a validated binder's
       first 48 bits beside a 16-bit generation (a generation is twice the tolerance, so a
       ClientHello's record outlives every time its replay could pass the freshness check); a
       lookup and insert in one cache line of 8 slots, by compare-and-swap against the value the
       scan judged free, a second scan after an insert making two racing inserters both see a
       replay; the generations before, of and after a check's own counted live (a thread whose
       clock read a moment later may have recorded under the next). A replay, a line without a
       free slot and the first generation after init (two tolerances: 8.2, a fresh start may not
       know what came before, and a hello accepted just before it stays fresh that long) all
       reject 0-RTT, never the handshake: false positives are allowed only so.
     - **The client's tickets**: NewSessionTicket read (a lifetime over 604,800 is
       illegal_parameter, Go's choice; 0 drops the ticket; unknown extensions ignored), then the
       event TICKET, during which `httpasm_tls13_session_save` writes the session (the ticket,
       the PSK, the suite, the times, the early-data allowance, the server leaf's SHA-256) into
       the caller's memory: it holds a secret, and storing it is the caller's.
     - **Resumption on the client**: `httpasm_tls13_client_init` takes a session (and the flag
       for early data); the hello offers it as its one identity (psk_key_exchange_modes
       psk_dhe_ke, the age obfuscated, the binder over the truncated hello, pre_shared_key last),
       still with key shares; a session expired or without a configured suite of its hash is
       refused by init. The ServerHello's pre_shared_key: identity 0, a suite of the session's
       hash, a key_share (illegal_parameter each); the flight then without Certificate,
       CertificateVerify or CertificateRequest (unexpected_message). A retry keeps the PSK when
       its suite has the session's hash (the binder recomputed), else drops it.
     - **0-RTT on the client**: with a session allowing it, the hello carries early_data,
       change_cipher_spec follows the hello at once (Appendix E.4), and `httpasm_tls13_send`
       seals early data under the client's early traffic key, up to max_early_data, until the
       server's Finished; accepted (early_data in EncryptedExtensions), EndOfEarlyData goes
       before our flight; rejected (no early_data, or a retry), CONNECTED says so
       (EARLY_REJECTED) and resending is the caller's (4.3.10: an implementation SHOULD NOT
       resend on its own).
     - **A chain of resumptions lasts seven days** (decided while building: 4.7.1-15 RECOMMENDS a
       limit on the keying material's total lifetime, counted from the peer's online signature;
       BoringSSL's bound). Every ticket state and every client session carries `authenticated`,
       the time of the full handshake behind it, copied on through resumptions; the server passes
       over a ticket whose authentication is more than seven days old and cuts a new ticket's
       lifetime to what is left (none left: no ticket), and the client refuses (-2) such a
       session whatever its lifetime says. Without it a client resuming every few hours could keep
       one authentication of the server - or the server one of the client's certificate - alive
       forever, past a revocation the full handshake would have noticed.
     - **Proof**: RFC 8448 section 4 (a resumed 0-RTT handshake) reproduced octet for octet by
       the server (`ticket_take` returning the trace's state, the trace's randomness and clock
       replayed: its ServerHello and flight, the early data, EndOfEarlyData, the client's
       Finished); the client's side of the trace where a different ClientHello allows it (the
       trace's client is NSS, whose hello ours does not copy): its binder and early keys from the
       trace's PSK (`httpasm_tls13_binder`, public like the rest of the schedule); the engines
       against each other
       (every suite and hash, retries with a PSK, client authentication carried over, early data
       accepted and each rejection's reason, ticket requests, key rotation, expiry); OpenSSL's
       `-sess_out`/`-sess_in` and `-early_data` both ways; the scripted server and the tests'
       client breaking each rule; the replay filter under threads racing on the same and on
       different binders, across generations; the fuzzers given tickets, PSKs and early data;
       the constant-time check (the PSK, the ticket keys and the binder compare secret); the
       stack check; the coverage gate.
     State (2026-11-30): 4e done. The server issues and takes tickets (`tls/ticket.asm`: sealed
     ones under the caller's rotating keys, or the caller's store), resumes with psk_dhe_ke,
     takes 0-RTT behind the replay filter (`tls/replay.asm`) or a single-use store; the client
     saves sessions from its TICKET events and resumes them, 0-RTT included; both keep a chain
     of resumptions within seven days of its full handshake. The configurations grew to 256
     octets, the connection to 3,496, a session's header is 122 octets, a ticket 176. Proven by
     `TlsTicketTests` (13: the keys' rotation; the filter's sizing, freshness at its edges, first
     generation, expiry, full lines, collisions, the tags' wraps, eight threads racing across a
     boundary; RFC 8448 section 4's binder and a .NET model's), `TlsResumptionTests` (37: every
     suite, the sealed state opened by .NET, retries under both hashes, a retry naming another
     hash, a suite of the ticket's hash, every session the client refuses or cannot judge, the
     server's lifetime, rotation, names matched whole, a reader waiting out a key being added,
     foreign and forged tickets, empty keys, client certificates carried, declined and required,
     ticket counts and ticket_request, 0-RTT accepted under both hashes and rejected for each
     reason, its allowance, its skip budget, its record limit, the output room at its
     change_cipher_spec and its EndOfEarlyData, the random source failing at a ticket, tickets
     without room, the caller's store, no clock, the configurations refused, the seven-day chain,
     and RFC 8448 section 4 reproduced by the server octet for octet), `TlsServerPskTests` (14)
     and `TlsClientPskTests` (5) against the tests' own client and server (their binders, PSK
     schedules and 0-RTT records written apart from the engine: each rule by its alert),
     `TlsResumptionInteropTests` (2: openssl s_server's tickets resumed with 0-RTT, openssl
     s_client -sess_out / -sess_in / -early_data resumed and its 0-RTT taken); the fuzzers (the
     server given a 0-RTT resumption and a plain one to fuzz behind, its PSK walk and ticket
     opening reached by raw hellos; the client offering a session and 0-RTT: 165,856 and 452,590 inputs in 90 s each, every one at every tier, nothing found); the stack
     check (the server sealing tickets 24,096 octets deep at the best tier, taking a 0-RTT hello
     24,032; the client's resumed hello 21,152, its resumed flight 23,840); the constant-time
     check (both engines with the ticket keys, the sessions' PSKs, every draw and the early data
     secret: tickets, 0-RTT accepted and rejected, a retry, a forged binder - no report); and the
     coverage gate (every block of `tls/ticket.asm`, `tls/replay.asm` and `tls/client.asm` run, the library at 99.5% of its blocks and 97.9% of its branch edges, each edge not run listed with its proof or its race). Found by this step's tests and review, all fixed: the replay filter
     took a slot another thread had just recorded under the next generation's tag for free (two
     threads straddling a generation's boundary both accepted one hello), and its
     compare-and-swap expected a value read again after the slot was judged free (17 of 4,096
     racing keys accepted twice in the thread test); a client writing 0-RTT at AES-GCM's record
     limit would have queued a KeyUpdate under the early key; a server rejecting 0-RTT counted
     whole records against 16 KiB, aborting a client that used a larger allowance; a ticket state
     of another version opened under our key was left in the caller's memory; client_init,
     failing at 0-RTT's change_cipher_spec (an output span edited below its measure), left its
     hello queued on the failed connection.
   - **4f, the extensions** of the other documents (SNI, ALPN, record size limit, delegated
     credentials, ECH with HPKE, the key log), and **4g, certificate compression**. Built in
     parts, each proven before the next (2026-11-30):
     - **4f1, names, protocols, record limits and the key log** (`tls/names.asm`,
       `tls/keylog.asm`, the engines):
       - **The client's options** (`httpasm_tls13_client_options`, 64 octets, client_init's
         last argument, NULL for none; 4e's session, length and flags arguments moved into it,
         no compatibility kept): a session, its flags, and a server_name - a DNS host name (RFC
         6066 3: ASCII letters, digits, hyphens and underscores in labels of 1 to 63 octets, 253
         at most, no trailing dot, a last label not all digits: no IP address), else -3 with
         nothing written, as for a reserved field set or a flag unknown. The name is kept in the
         connection (the options need not outlive init) and goes first in every hello.
       - **The server name on the server**: the first hello's host_name (255 octets at most and
         no NUL octet: illegal_parameter - a callback reading it as a C string would read
         another name) kept for `httpasm_tls13_server_name` (a resumption's own: RFC 9846
         4.7.1-6) and handed to the configuration's SNI callback, which answers 0 to go on -
         with the configuration as it is, or another one, which the connection switches to when
         it fits the memory the first one split (initialized, its lists within bounds, its
         max_message and output_min within the spans, a peer-chain span when it asks for client
         certificates: a configuration with an SNI callback always keeps that span) - or an alert
         to end with (unrecognized_name, RFC 6066 3; missing_extension for a server that requires
         a name, RFC 9846 9.2); anything else, and a configuration that does not fit, is
         internal_error. A second hello must name the same server (illegal_parameter: the
         configuration was chosen by the first). EncryptedExtensions acknowledges the name with
         an empty server_name on every full handshake, and not on a resumption (RFC 6066 3:
         "When resuming a session, the server MUST NOT include a server_name extension in the
         server hello" - TLS 1.3 moved the acknowledgment to EncryptedExtensions; BoringSSL and
         rustls send none when resuming and BoGo's runner refuses one). Until M2 step 6c it went
         on resumptions too, as RFC 8448's resumed trace and OpenSSL do (the rule read as TLS
         1.2's ServerHello alone); BoGo's resumption tests all failed on it.
       - **The protocol** (RFC 7301): both configurations list protocols (a ProtocolNameList's
         contents, kept by pointer, checked at init: names of 1 to 255 octets, 2 to 65,535
         octets in all; a client's list must leave its largest ClientHello within one record).
         The server chooses its first protocol the client offers (its own preference, 3.2's
         SHOULD), from each hello (a retry's second hello decides), before the PSK is judged;
         none in common is no_application_protocol; no list on either side, no protocol. The
         client holds the answer to its offer (illegal_parameter for another name; the reader's
         decode_error for two). `httpasm_tls13_alpn` reports it, inside the configuration's list.
       - **record_size_limit on the client** (RFC 8449): every hello sends 2^14 + 1 (4's SHOULD:
         we take whole records). The server's value (64 at least: the reader's illegal_parameter;
         over 2^14 + 1: illegal_parameter, 4's MAY) bounds every record we protect under this
         handshake's keys, the handshake key set before EncryptedExtensions included; 0-RTT goes
         under the session's handshake's limit (4: records keep the limits of the handshake that
         made their keys), which the session records. max_fragment_length is never sent (an
         answer carrying it is an extension we did not offer: unsupported_extension; a server
         ignores a hello's beside record_size_limit, 5).
       - **Bindings**: the connection keeps SHA-256 of the server name (ASCII letters lowered:
         DNS names compare so) and of the protocol (zeros for none). A ticket's state carries
         both (the state grows to 192 octets, version 2, a sealed ticket to 240), and the server
         takes a ticket only under its own name (RFC 6066 3: a server MUST NOT resume under
         another; servers whose names share ticket keys would otherwise let a ticket authenticate
         a client of another name) and its 0-RTT only under its own protocol (RFC 9846 4.3.10).
         A client's session carries both and the server's record limit (its header grows to 186
         octets, version 2): it is offered only under its own name (4.7.1-5, 4.3.11-6: -2
         otherwise), its 0-RTT only when its protocol is none or one the configuration offers
         again, and a server accepting 0-RTT under another protocol is illegal_parameter
         (BoringSSL's check).
       - **The key log** (RFC 9850): a keylog callback in either configuration gets each secret as
         it is made - CLIENT_EARLY_TRAFFIC_SECRET (the client's when it offers 0-RTT, the
         server's only when it accepts: 2.1), the handshake and application traffic secrets, the
         exporter secret - with the label and the connection's client random (the server keeps
         the hello's). 9850 1.1: "MUST NOT be used in a production system", and conditional
         compilation is "the best way": the hook is installed in code only (no environment
         variable is read), and a build with HttpAsmNoKeyLog=true (the NoKeyLog configuration)
         has none - its inits refuse a keylog callback.
       - **Configurations grow to 320 octets** (the SNI callback, the key log and the protocols;
         room for the delegated credential and the ECH keys), their reserved fields refused
         unless zero; the connection to 3,824.
       - **Proof**: `TlsNamesTests` (17: the name end to end and its acknowledgment; the
         callback's switch to configurations of other keys, client authentication included, and
         its refusals - alerts, answers that are not alerts, configurations that do not fit; the
         host names a server keeps; a second hello's name; what a client offers, resumptions
         included; every name client_init refuses and every option; the server's record limit on
         every record, after a KeyUpdate, and the session's on 0-RTT; the protocol's choice, each
         side's refusals, the lists both inits refuse; resumption under the same name alone, a
         name's case aside; the hashes .NET recomputes; 0-RTT under the ticket's protocol alone;
         the key log on both sides, with 0-RTT accepted and rejected), `TlsNamesInteropTests`
         (OpenSSL: s_server's -servername with -cert2 and -servername_fatal, its -alpn, s_client's
         -servername and -alpn, no_application_protocol both ways, and both tools' -keylogfile
         against our key log line for line), the key log against RFC 8448 sections 3 and 4 (every
         logged secret the trace's own), TlsClientPskTests' refusal of 0-RTT accepted under
         another protocol, TlsClientRulesTests' record limits, `tests/native/keylog` (on: both
         sides log; off: the NoKeyLog build refuses), the stack check (a named hello through the
         callback's switch, ALPN and the key log), both fuzzers taught names, protocols and the
         key log (90 s each: the server's 181,904 inputs, the client's 441,817, nothing found),
         the constant-time check (its handshakes now named, with protocols and the key log: no
         secret reached a branch), and the coverage gate, whose first run named three markers no test ran: a
         client with no protocol list resuming a session got under one (no 0-RTT: a test case),
         a configuration chosen by a callback put on its first configuration after
         server_init, asking for client certificates with no span kept for one (internal_error:
         a test case), and the switch's check of the peer-chain span's size, which nothing
         reaches (both spans are server_init's max_message: proven in `unreachable.tsv`).
     - **4f2, RFC 9963's legacy RSASSA-PKCS1-v1_5 code points** (`tls/sign.asm`,
       `tls/server.asm`): rsa_pkcs1_sha256_legacy (0x0420), _sha384_legacy (0x0520) and
       _sha512_legacy (0x0620), for the client's CertificateVerify alone, behind a server flag,
       `HTTPASM_TLS_LEGACY_PKCS1` (off by default: 9963 3's SHOULD). With it, every
       CertificateRequest - the handshake's and a post-handshake one - lists the three after the
       11 schemes (last: a client that can sign better picks that), and a client's signature
       under one is verified as RSASSA-PKCS1-v1_5 (RFC 8017 8.2.2: the DigestInfo compared whole,
       its NULL parameter and DER included, 9963 4.2), the hash by the code point's high octet,
       for an rsaEncryption leaf alone (an RSASSA-PSS key makes PSS only, RFC 4055). Without
       the flag a client signing under one gets illegal_parameter (a scheme we did not list,
       9963 3's MUST NOT). The client never lists them and refuses a server's CertificateVerify
       under one (illegal_parameter: 9963 3), and never signs with them (our RSA keys make PSS,
       so a request listing only the legacy points is declined with an empty Certificate).
       **Proof**: `TlsLegacyPkcs1Tests` (7: each code point taken when configured, .NET's
       PKCS#1 v1.5 signing; refused without the flag; a DigestInfo without its NULL, another
       hash's, a PSS signature and one of other content refused, a hand-made well-formed one
       the control; an RSASSA-PSS key's certificate refused; a post-handshake request and its
       answer; the client's three refusals), the stack check (the post-handshake request's frame
       grew by 16 octets), the coverage gate.
     - **4f3, delegated credentials (RFC 9345)** (`tls/delegated.asm`, `tls/sign.asm`,
       `tls/config.asm`, the engines, `asn1/x509.asm`'s `httpasm_certificate_extension`): a
       short-lived key a certificate's owner delegates TLS authentication to (a front end
       serving with a key that expires within days, the certificate's key kept by its owner).
       - **Signatures over parts.** A delegation signs 64 spaces, the role's context ("TLS,
         server delegated credentials" or "TLS, client delegated credentials"), 0, the whole
         delegating certificate and the credential: tens of kilobytes that are never copied
         together. `tls/sign.asm`'s work moved under jobs (`ha_tls_sign_parts`,
         `ha_tls_verify_parts`: the key, the scheme, the content as {address, length} parts, the
         signature, the random source), ECDSA and RSASSA-PSS hashing the parts in turn
         (`ha_tls_hash_parts`), Ed25519 and Ed448 hashing them inside their own passes (hidden
         `_parts` entries: a frame flag the public entries clear); the CertificateVerify is one
         part, so every handshake runs the same code the delegation does.
       - **The maker**, `httpasm_tls_delegated_credential_make(out, capacity, delegation)`: checks
         everything before it signs (the certificate reads and is the key's; its DelegationUsage,
         1.3.6.1.4.1.44363.44 NULL not critical, and keyUsage's digitalSignature, 4.2; algorithm a
         scheme the certificate's key makes among the 11; dc_cert_verify_algorithm one the
         credential's key makes, never rsa_pss_rsae_* and never an rsaEncryption key, 4; the
         expiry before the certificate's notAfter, and with `now` neither passed nor more than
         seven days ahead, 3-6), then checks its result as a peer would; -1, -2 (room), -3 (the
         random source or the signer).
       - **The check**, `ha_tls_dc_check` (4.1.3): the credential read whole (decode_error
         otherwise), its schemes ours (ha_tls_dc_offer's 8 for the credential, ha_tls_request's
         11 for the delegation), its key not rsaEncryption, its expiry (the leaf's notBefore +
         valid_time) under the leaf's notAfter and - against the clock - not passed and within
         seven days, the leaf's DelegationUsage and digitalSignature (each present once:
         `httpasm_certificate_extension`, 0/1/2/-1 for none, one, one critical, two), the
         delegation verified with the leaf's key; every failure illegal_parameter.
       - **Configurations** (both roles, the same offsets): `dc`, `dc_length`, `dc_key` in;
         `dc_expiry` and `dc_schemes` out. Init checks the credential as a peer would (the clock
         aside), its key `dc_key`'s half and a maker of its scheme, and builds a second
         Certificate message right after the first, the leaf's entry carrying
         delegated_credential (4.1.1-5#1); its sizes count the larger message and signature.
         `HTTPASM_TLS_DELEGATED_CREDENTIALS` (a server's) and
         `HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS` (a client's) take the peer's credential and
         need a clock. Fields 256-279 of both configurations; five reserved qwords left for ECH.
       - **The server** chooses its credential at each hello (TF_OWN_DC, `.dc_choose`) when the
         client offered delegated_credential listing its scheme, the client's
         signature_algorithms list the delegation's, and by its clock (when it has one) the
         credential is neither expired nor more than seven days ahead - else its leaf's key, as
         4.1.1-4#1 allows; its CertificateVerify is then the credential key's under its scheme.
         With the flag, every CertificateRequest carries delegated_credential (4.1.2-1#1), the
         post-handshake one in as many records as the client's record_size_limit needs
         (`ha_tls_out_handshake`: 73 or 79 octets against 63 a record at a limit of 64; under
         AES-GCM a KeyUpdate first when the records would eat the two `send` keeps).
       - **The client** offers delegated_credential with the flag (the hello's size counts it);
         a credential not asked for is unexpected_message (4.1.1-3, 4.1.2-1#2); one on an entry
         past the leaf's is ignored (4.1.1-5#3); two in an entry are the reader's
         illegal_parameter (4.1.1-5#5); the leaf's is checked when the Certificate comes
         (ha_tls_peer_leaf, against the clock: TF_PEER_DC), and the CertificateVerify must then
         be under its scheme and verify with its key. Answering a request that asks, it sends its
         own credential the same way (TF_OWN_DC per request). `httpasm_tls13_peer_delegated`
         reports the peer's.
       - **Not done, on purpose**: RFC 9345 7.4's re-validation on resumption applies to a peer
         that caches and re-validates chains; ours keeps the leaf's hash for the caller and
         validates nothing on resumption, so there is nothing to re-validate.
       - **Proof**: `TlsDelegatedTests` (31: the maker for every kind of delegating key and both
         roles, OpenSSL's pkeyutl verifying each signature and refusing the other role's
         context; EdDSA over parts equal to the one-shot signature of the concatenation; 37
         refusals of the maker - every field, the leaf's DelegationUsage and keyUsage values
         broken eleven ways, RSASSA-PSS parameters; the extension finder, and over Extensions
         that do not read; a server's credential for every kind of credential key; the leaf's key
         where a credential would not be taken (an RSA leaf for signature_algorithms without the
         delegation's, a clock that gives no reading); our client's key where its own would not
         be taken; 25 refusals by the client, each against a scripted server breaking one rule;
         client authentication with a credential, in the handshake and after it; the requests'
         extension, the two-record post-handshake request, and one at AES-GCM's limit (a
         KeyUpdate first); the configurations' rules, a second message past a uint24 among them;
         credentials made by OpenSSL taken by both engines), the C# extension model (`TlsModel`), the stack check (the maker, a
         configuration's init, the server and the client with a credential: 2,230 sized runs),
         the constant-time check (the maker with the leaf's key secret, both engines with the
         credential's key secret; its first run found the maker's own check reading its new
         signature before the signature was declassified - public by design, now marked so),
         the new `delegated` fuzzer (its input as a credential, or written over a valid one, for
         both inits: 512,325 inputs, its corpus merged), the x509 fuzzer checking the extension
         finder against a model (4,591,634 inputs), the client fuzzer offering credentials, the
         coverage gate (its first run: 73 markers no test ran - 54 then reached by the tests
         above, 13 proven unreachable in `unreachable.tsv` (re-reads of octets the same call had
         read, the maker's room counted for the largest signature, ha_tls_out_handshake's room
         and key limit counted), and ha_tls_sign's six entries moved with its body to
         ha_tls_sign_parts; its second run clean: 243 markers not run, all listed).
     - **4f4, HPKE (RFC 9180)** (`crypto/hpke.asm`): the base of ECH (4f5), and a public API of
       its own. Every suite RFC 9180 7 registers but none: DHKEM(P-256, HKDF-SHA256),
       DHKEM(P-384, HKDF-SHA384), DHKEM(P-521, HKDF-SHA512), DHKEM(X25519, HKDF-SHA256),
       DHKEM(X448, HKDF-SHA512); HKDF-SHA256/384/512; AES-128-GCM, AES-256-GCM,
       ChaCha20Poly1305 and export-only; base, psk, auth and auth_psk with every KEM.
       - **Streamed labels.** LabeledExtract and LabeledExpand run the library's HMACs over
         parts ("HPKE-v1", the suite_id, the label, then the inputs as they lie), so info, the
         PSK, its id and an exporter's context are never copied together and have no length
         limit but HMAC's own; the KEM's steps run on its own KDF with "KEM" || kem_id, the
         schedule's on the suite's KDF with "HPKE" || the three ids (4-11, 4.1-7).
       - **The API**: `httpasm_hpke_setup_sender` (enc out; the ephemeral key DeriveKeyPair's
         of the caller's ikm, or of Nsk octets from the random source), `_setup_receiver`,
         `_seal`, `_open`, `_export`, `_derive_key_pair`, `_wipe`; `httpasm_hpke_params` (136
         octets: the ids, the mode, every input as pointer and length, the random source) and
         `httpasm_hpke_context` (1160: the suite, the role, Nk and Nh, the sequence, base_nonce,
         the key, exporter_secret, AES-GCM's prepared key), struct sizes 40 and 41.
       - **The rules held**: 5.1.2's VerifyPSKInputs and a PSK of 32 octets at least; a field
         the role or the mode does not read must be empty; an ikm of Nsk octets at least
         (7.1.3-1's SHOULD, held as a rule); 7.1.4's validation (a NIST key on its curve, an
         X25519/X448 secret not all zeros; a private key in range); a recipient's context never
         seals and a sender's never opens (5.2-13); the sequence stops at 2^64 - 1 (5.2-14: the
         count kept in 64 bits); Open moves it on success alone and zeroes what it wrote on a
         failed tag (9.7.1: the right message still opens next); Export up to 255 Nh.
       - **Constant time**: every secret through the constant-time curves, HMACs and AEADs; the
         branches on secret-derived values are verdicts public by design, declassified where
         taken (HP_VERDICT: a NIST candidate refused, a key or a DH refused; the AEAD's tag).
         The frame's copies of secrets are wiped before every return; a failed setup zeroes the
         context.
       - **Proof**: `HpkeTests` (11: the CFRG's 128 vectors - tests/tools.sh pins the file of
         cfrg/draft-irtf-cfrg-hpke at 5f503c5 by SHA-256 - octet for octet: every key pair
         DeriveKeyPair makes, enc, key, base_nonce, exporter_secret, the 24,672 messages sealed
         and opened at their sequence numbers, the 384 exports from both sides; a reference
         written apart from the library, `HpkeReference` (RFC 9180's pseudocode over .NET's HMAC,
         HKDF, ECDH and AEADs; X25519 and X448 the library's, Wycheproof-proven), held to the same
         vectors, then run against the library in all 240 suites and modes - DHKEM(P-384) and
         HKDF-SHA384, which the vectors lack, among them; the drawn ephemeral key; 36 parameter
         refusals; 7.1.4's key refusals for each KEM; Seal, Open and Export by their rules,
         sequence ends, a plaintext past each AEAD's limit, tags that fail, in place;
         DeriveKeyPair's bounds; the wipe), the stack check (seven HPKE calls: a P-521 sender's
         setup in auth_psk mode the deepest at 10,432 octets; 2,337 sized runs), the
         constant-time check (every KEM in base and auth_psk mode, the AEADs in turn, all four
         keys, the PSK and the plaintext secret: no secret reached a branch at v1, v2 and v3),
         the new `hpke` fuzzer (the parameters, enc and ciphertexts mutated, every answer held to
         a model of the rules written apart: 42,035 inputs, nothing found, its corpus merged), and
         the coverage gate (its first run: 6 markers no test reached, all DeriveKeyPair's
         candidate retries - about once in 2^32 derivations at P-256 - the errors after them, and
         the auth sender's second DH, proven unreachable in `unreachable.tsv`; and the struct
         size table's end, which TlsServerTests asserted at 40, moved to 42).
     - **4f5, Encrypted Client Hello (RFC 9849)** (`tls/ech.asm`, the engines, `tls/config.asm`,
       `tls/engine.asm`'s `ha_tls_out_split`): a shared-mode server (client-facing and backend in
       one engine), a client offering real ECH or GREASE, on every HPKE suite of 4f4 but
       export-only (ECH seals), configs of version 0xfe0d.
       - **Configs.** `httpasm_tls_ech_config_make` writes an ECHConfig from a private key (the
         public key derived: the pair always matches), config_id, the suites (1 to 16,383),
         maximum_name_length, a public_name of 6.1.7's syntax (LDH labels of 1 to 63 octets not
         beginning or ending with a hyphen, 1 to 253 octets, the last label no IPv4 literal: all
         digits, or 0x with hex digits) and extensions (whole, no type twice: 4.2). Readers
         (`ha_tls_ech_config_read`) frame every version, read 0xfe0d's contents exactly, and say
         why a client ignores one (another version, a KEM or key length, no suite of ours, the
         name, a mandatory extension).
       - **The server** (`ech_keys`, `ech_key_count`, `ech_retry`, `ech_retry_length` in its
         configuration: up to 16 keys, each a config and its private key, checked by init - the
         key the config's public key's half - and the retry ECHConfigList). An outer hello's
         payload is opened by each key naming its config_id whose config lists the client's
         suite (7.1's first method; no trial decryption), SetupBaseR with "tls ech" || 0 ||
         ECHConfig as info, the hello with its payload zeroed as AAD; ClientHelloInner rebuilt
         from EncodedClientHelloInner (`ha_tls_ech_inner`: linear, 5.1's every refusal - a
         padding octet not zero, a session id, ech_outer_extensions naming
         encrypted_client_hello, a missing, repeated or reordered extension, a list of the wrong
         shape) and read in the outer's place, held to 7.1's rules (its own extension of type
         inner, no TLS 1.2 or older), answered, its acceptance confirmed in the ServerHello's
         random (7.2) - and in a HelloRetryRequest's extension (7.2.1), the second hello then
         opened under the first's context with enc empty (7.1.1: missing_extension,
         illegal_parameter, decrypt_error). An outer hello no key opens - GREASE among them - is
         answered as it is, retry_configs in EncryptedExtensions (7.1-14); a HelloRetryRequest to
         it carries encrypted_client_hello with 8 random octets (7.1's MAY, so that, as 10.10.4
         asks, a retry does not tell acceptance from rejection or GREASE: they are the server's
         first draw). An inner hello off the network is illegal_parameter (7-5).
         `httpasm_tls13_ech` reports none, accepted, rejected. The connection memory grows by the
         ECH span: the HPKE context and two max_message areas.
       - **The client** (`HTTPASM_TLS_CLIENT_ECH` in its configuration; the options'
         `ech_configs`, an ECHConfigList read during client_init alone, or
         `HTTPASM_TLS_GREASE_ECH`). The list's first usable config is offered (`ha_tls_ech_choose`;
         one whose HPKE info would not fit its area is skipped; none usable: GREASE, 6.1). The
         hello built is ClientHelloInner (in the ECH span, its encrypted_client_hello of type
         inner right after server_name); what goes out is ClientHelloOuter (`ha_tls_ech_outer`):
         its own random, the inner's session id and suites, the public_name, the inner's
         extensions in its order but the name, its ECH, ALPN, the PSK and early_data; early_data
         again when the inner has it; the outer encrypted_client_hello; a GREASE pre_shared_key
         last when the inner offers a PSK (6.1.2). EncodedClientHelloInner compresses
         supported_versions, supported_groups, key_share and signature_algorithms into one
         ech_outer_extensions and pads as 6.1.3 recommends (max(0, M - D) for the name, then to
         32); it is sealed in place and copied into the payload. A config whose key HPKE's Encap
         refuses (an all-zero X25519 shared secret, a point off its curve) fails client_init with
         internal_error: no hello goes that would hide nothing. The first answer settles
         acceptance by its confirmation (`.ech_settle`, the verdict alone declassified; a retry's
         8 octets that do not confirm are a rejection, 6.1.4): the transcript the inner hellos'
         (accepted) or the outer's (rejected: both hashes kept until the suite is known); after
         an accepting retry the ServerHello must confirm too (illegal_parameter); rejected, a
         ServerHello taking a PSK is illegal_parameter (6.1.2), retry_configs are kept from
         EncryptedExtensions (`ES_RETRY`) and handed over only once the server's Finished
         verified (6.1.6: never a failed handshake's), the handshake ending there with
         ech_required (121), `httpasm_tls13_ech` giving the retry configs to the caller (who
         checks the chain for the public_name: 6.1.7). Accepted, an ECH extension in
         EncryptedExtensions is unsupported_extension (5). GREASE (6.2.1): HKDF-SHA256 with
         AES-128-GCM, a random config_id, an X25519 key of a random scalar as enc, a payload as
         long as a real one, repeated whole by a second hello; its answers read for syntax and
         ignored. 0-RTT inside ECH is keyed from the inner hello.
       - **Hellos past one record.** A large inner hello (a 4 KiB ticket and cookie, a long ALPN
         list) makes an outer hello of up to twice its size: `ha_tls_out_split` sends a handshake
         message in records of 2^14 (RFC 9846 5.1); a client configuration with ECH counts the
         outer hello (twice the inner and 1,024 octets, in records) in output_min, and its memory
         the ECH span (1,936 octets and three max_message areas: the inner hello, its encoding,
         the first extension). Found on the way: two ECH frames misaligned for their calls (an ECH
         acceptance crashed in SHA-256's aligned stores until fixed), client_init's choice slot
         read uninitialized when no options came, and the public_name check taking labels that
         begin or end with a hyphen.
       - **Proof**: `TlsEchServerTests` (141: the maker against the reference encoding for every
         KEM and its 31 name cases and 24 refusals; HPKE's public key refusals; 40 init refusals
         - every way a config's contents fail to read among them - and the sizes; ECH accepted
         under all 45 suites; rejected six ways with retry_configs; no role without keys; the
         extension's syntax and type (12); 18 EncodedClientHelloInner violations by alert; the
         inner hello's rules (6); through a retry accepted and rejected; a rejecting retry's 8
         octets the server's first draw, real ECH and GREASE, and that draw refused; the output
         check at retry_configs; a second hello leaving the first's ECH (5); every candidate key
         tried; the name answered; PSK and 0-RTT inside ECH), `TlsEchClientTests` (55, against the
         tests' own shared-mode server written apart - `EchReference` and `HpkeReference` - and
         against the engine's server: accepted under 15 suites; the outer hello and
         EncodedClientHelloInner octet for octet the reference's, the name's padding three ways;
         rejected three ways ending in ech_required with the retry configs; none handed over from
         a failed handshake; through a retry three ways (a rejecting retry's random octets among
         them); 10 rules held by their alerts; GREASE four ways; the config chosen past six
         unusable; client_init's 22 refusals and config init's 2; the sizes; the draws and a
         failure at each, the GREASE PSK's two among them; the output checks at both outer
         hellos; hellos past 2^14 octets in records, real and GREASE; keys HPKE refuses; engine
         to engine both ways, directly and through a retry; 0-RTT inside ECH),
         `TlsEchInteropTests` (12, Go 1.24.4's crypto/tls built from tests/interop/echpeer by
         tests/run-linux.sh: Go's client accepted by our server under each AEAD and given our
         retry configs octet for octet; our client accepted by Go's server under each AEAD and
         taking Go's retry configs; each side through the other's HelloRetryRequest, accepted and
         rejected - Go taking our rejecting retry's random octets as 7.1 means them), the stack
         check (P-521 ECH: the maker, the client's outer hello, the server's opening and flight,
         the client's confirmation: 2,472 sized runs, the deepest 24,352 octets), the
         constant-time check (ECH keys from secret ikm, X25519 and P-256: accepted, rejected and
         GREASE handshakes of both engines, accepted and rejected again through a retry), the
         new `ech` fuzzer (inputs sealed into an outer hello so they reach the decoder: 1,445,562
         runs, nothing found, its corpus merged), the server fuzzer's configuration holding an
         ECH key and the client fuzzer's offering ECH and GREASE, and the coverage gate
         (its first run: 43 markers no test ran - 34 then reached by the tests above, 9 proven
         unreachable in `unreachable.tsv`: the inner hello's five room checks, as it is never longer
         than the outer hello max_message bounds, the KEM size of a KEM no caller passes, a seal on
         a sender's context that cannot fail, `ha_tls_out_split`'s records that always fit, and
         ech_outer_extensions' check that always refuses; its second run clean: 260 markers not
         run, all listed; 2,147 tests at v1, v2 and v3, servers on epoll and io_uring).
   - **4g, certificate compression (RFC 8879)** (built 2026-11-30; `compress/*.asm`: zlib,
     Brotli and Zstandard, each an encoder and a decoder of the library's own; `tls/compression.asm`
     and the engines): RFC 1950/1951 (ZLIB over DEFLATE), RFC 7932 (Brotli) and RFC 8878
     (Zstandard) one-shot over the caller's memory, nothing allocated, no constant-time promise
     (a certificate is public), and RFC 8879 in both roles.
     - **The decoders**, RFC-strict and held by differential fuzzers to their reference libraries
       (zlib 1.3.1, Brotli 1.1.0, zstd 1.5.7, pinned in `tests/tools.sh` and compiled into the
       fuzzers: whatever ours takes the reference takes with the same output, every stream the
       reference writes ours takes), each bounded by its output: capacity = the length announced,
       never a write past it (-2), `httpasm_zlib_decompress` (inflate: stored, fixed and dynamic
       codes, the window to 32 KiB, its Adler-32 and nothing after; 4 KiB of stack, the copies
       SSE2/AVX2), `httpasm_brotli_decompress` (every meta-block kind, block switches, both context
       maps, every prefix code form, the static dictionary under its 121 transforms - its tables
       generated and proven by `specs/brotli.cs` from the pinned RFC 7932's CRC-32 check values;
       the codes held to a 56 KiB arena on the stack, -3 past it: RFC 8879 5's bounded memory;
       60 KiB of stack), `httpasm_zstd_decompress` (frames back to back, skippable frames, raw,
       RLE and compressed blocks, Huffman literals in one or four streams, FSE tables
       predefined, RLE, described or repeated, the bitstream read to its first bit exactly, the
       XXH64 checksum: `httpasm_xxh64`; where zstd 1.5.7's one-shot mode is laxer than the RFC -
       raw and RLE blocks past Block_Maximum_Size, its FSE description reader wrapping at its
       buffer's end, an empty input as 0 octets - the RFC holds; 21 KiB of stack). The fuzzers'
       findings, all fixed before this record: Brotli refusing a stream that would pass the
       room at the first write that would (the reference's ring makes faults ahead of output
       wait), zlib given every octet after its header so a stream short of room answers -2 not
       -1, zstd's RLE block checked in the reference's order (its octet, the room, then
       Block_Maximum_Size).
     - **The encoders**, ratio before speed (a configuration compresses once, at init) and
       deterministic: `httpasm_zlib_compress` (one DEFLATE block - dynamic, fixed or stored,
       the smallest - an 8 KiB window, hash chains and lazy matching; 29 KiB of stack),
       `httpasm_brotli_compress` (one meta-block of one block type each, one literal and one
       distance code, no dictionary word and no literal context - so its meta-blocks stay valid
       after octets framed before them - or uncompressed meta-blocks; 39 KiB),
       `httpasm_zstd_compress` (a single segment to 2^27 octets, blocks of 16 KiB of input
       ending early at 2,048 sequences, matches chosen by gain - 4 x the length less the
       offset's bits, the three repeat offsets first - with lazy matching, literals raw, RLE or
       Huffman in one or four streams with FSE-coded or direct weights, each sequence table
       predefined, RLE or FSE-described by an estimate in 1/256 bits, RLE blocks extended, raw
       blocks merged; 85 KiB): within 0.1% of `zstd -19` on certificate chains (659 octets
       against 659, 1,809 against 1,811), smaller on runs and small alphabets. Each has a bound,
       `httpasm_*_compress_bound`, its stored, uncompressed or raw form's size, which it never
       passes (the codes are taken only when smaller). Found writing them: zstd's documented
       "3 octets per 16 KiB block" was wrong - a block of 2,048 short matches ends at 6 KiB of
       input - and its bound is now 3 per 6,144 octets, proven by the argument in its comment
       and by inputs of short matches. Found by the coverage gate: the zstd encoder composed the
       5-octet literals header (Size_Format 3, 18-bit sizes: a 16 KiB block of 16,384 literals
       that Huffman-codes smaller) in rax and set its format bits with a 32-bit `or eax`, which
       cleared Compressed_Size's top 8 bits - a frame zstd and our own decoder refused. The
       fuzzer's round trip never met such a block (16 KiB with no 3-octet repeat); a de Bruijn
       sequence in `ZstdTests` and a fuzz seed hold it now.
     - **RFC 8879 in the engines.** Both configurations take `compression`
       (`HTTPASM_TLS_COMPRESS_ZLIB`, `_BROTLI`, `_ZSTD`; another bit: -1) and grow to 352 octets:
       init precompresses each Certificate message it built - the plain one and, with a
       delegated credential, the credential's - in each algorithm into the caller's buffer
       after them (`compressed`, `compressed_lengths`: six slots, variant x algorithm), keeping
       a CompressedCertificate only when it is smaller than the message it stands for; its -3
       counts each encoder's bound, so the buffer it asks for always suffices. A client offers
       compress_certificate in its ClientHello (zstd, brotli, zlib of those enabled; the outer
       hello copies it under ECH), a server in every CertificateRequest, the handshake's and a
       post-handshake one's. A sender puts the smallest message init made in an algorithm the
       peer listed in its Certificate's place (ties to zstd, then brotli), else the Certificate
       as it is; the messages carry the handshake's empty context, so a post-handshake answer to
       a request with a context of its own goes as it is (4's MAY), one to an empty context
       compressed. A receiver takes a CompressedCertificate only where it offered one
       (unexpected_message otherwise): its fields whole (decode_error), its algorithm one it
       listed (illegal_parameter), its uncompressed_length within max_message less the header
       (bad_certificate: 5's same limit as without compression, before any decoding - a message
       that cannot be decompressed within it, 4's alert, as OpenSSL answers; illegal_parameter
       until M2 step 6d's tlsfuzzer run), its
       data decoded into the peer-chain span with exactly that room - a stream that does not
       decode, would pass it or ends short of it is bad_certificate (4's MUSTs) - and the body
       then read as the Certificate (5: its rules, its alerts), while the transcript hashes the
       message as it came. The span's earlier chain is given up when decoding begins (a failed
       answer leaves no chain its lengths no longer describe). `httpasm_tls13_compression`
       reports the peer's offer and the algorithms each side's last Certificate went in.
     - **Proof**: `ZlibTests`, `BrotliTests` and `ZstdTests` (391: every reference
       setting's streams decoded, crafted streams for every rule and every refusal - Brotli's
       working memory included - the encoders' outputs read back by the references, every
       truncation, every capacity below a stream's content writing nothing past it - for the
       encoders every capacity one by one, over deterministic inputs, two of them chosen by their
       streams' layout so a field ends a 32-bit word; 4 GiB of zero pages for zstd's 8-octet
       content size, read back by zstd without decompressing; literals counted as Fibonacci
       numbers so the 11-bit limit folds a 13-deep code; streams cut inside 15-bit codes; chain
       links exactly 65,536 back; 2^24 + 1 octets through Brotli; hand-built Brotli streams
       switching block types at every symbol in twelve bit alignments, wrapping and named type
       codes, uppercase dictionary words across 3-octet UTF-8 - all of them, and every prefix,
       read alike by the reference), `TlsCompressionTests`
       (33: the bounds' formulas and every input within them, zlib's and Brotli's met exactly;
       init's messages read back by .NET's zlib and Brotli and the system's libzstd, its buffer
       measure, its refusals, a chain zlib and Brotli cannot shrink - zstd held to its own
       output: on 32 KiB of random octets it gains a few octets about half the time, which made
       the test's first form flaky under the coverage run; the server's choice for eight offers
       and through a HelloRetryRequest, the list's syntax, TLS 1.2's hello; the client taking
       each algorithm and 27 refusals by their alerts; client authentication engine to engine,
       with delegated credentials, after the handshake, empty and own contexts; the server's
       seven refusals and the chain it keeps; a compressed answer meeting a full output, a
       CompressedCertificate out of its turn), `TlsCompressionInteropTests` (8, OpenSSL 3.5.9
       built by `tests/interop/openssl/build.sh` with the three codecs from the pinned archives:
       our server's certificate in each algorithm taken by s_client, s_server's (-cert_comp)
       taken by our client in each, s_client's compressed client certificate taken by our
       server, ours by s_server - a third-party proof of the framing and the transcript), the
       `zlib`, `brotli` and `zstd` differential fuzzers (three passes, the last 120 s each:
       94,714, 125,793 and 7,856 runs, nothing found) and the new `certcomp` fuzzer (its input
       written into the sender's precompressed slot, so the library seals it into a real flight
       and the other engine decodes it, both directions: 70,906 runs in 90 s, nothing found),
       `tls_server` and `tls_client` taught compress_certificate (178,022 and 421,615 runs), the
       stack check (each encoder and decoder, an init with all three - 89,840 octets - and both
       engines decoding Brotli under their message frames - 62,648 and 63,144), the
       constant-time check (both engines compressing every algorithm, then post-handshake
       requests: no report), and the coverage gate: of the 138 markers its first run found unrun
       and unlisted, 66 are tested now, 71 proven unreachable in `tests/coverage/unreachable.tsv`
       (the encoders never pass their bounds; the peer-chain span is always there and
       max_message long; Brotli's arena cannot fill before its trees, whose room is checked
       whole; complete prefix codes end every walk; Kraft's inequality; the zstd tables'
       description buffers hold their worst cases) and 1 rare (zstd's FSE-coded weights past 127
       octets: Kraft's sum keeps them near 92); its second run left one more (a raw block joined
       to the one before it, short of room), tested since - 19,108 markers, blocks 99.45%,
       branch edges 97.77%, 2,579 tests a suite run at v1-v3 on both backends.
5. *HTTPS* (built 2026-12-01; `src/HttpAsm/tls.asm`, the drivers, `client.asm`'s TLS layer,
   `asn1/pem.asm`'s chain reader):
   - **TLS in the drivers, both backends.** `httpasm_server_options.tls` (the options grow to 72
     octets) points at a configuration `httpasm_tls13_server_config_init` filled - create refuses
     one whose memory is 0 (-EINVAL) - kept by pointer: every connection then speaks TLS 1.3
     under it. A connection's TLS layer is one allocation (posix_memalign, 64-aligned: the
     engine's connection, its memory, 17 KiB of records in, 17 KiB out - about 34 KiB besides the
     configuration's memory), wiped (`httpasm_tls13_wipe`) and freed with the connection. The
     HTTP layers do not change: plaintext stays in the input and output buffers. The socket's
     octets land in the block's tin, and `ha_tls_read` takes whole records from it (opened in
     place) into the input's room as a recv would - a full input stops it, so the heads' and
     bodies' limits and the back-pressure hold as in the clear, and a record's plaintext the
     input cannot take whole waits in the block until it can. Sending seals the output's
     plaintext into records as the engine's output takes it (`httpasm_tls13_send`) and copies
     them into tout, which io_uring's SEND reads in place: nothing moves tout while a SEND is
     out (records are appended after it, and it starts over only once all of it went). The
     protocol is ALPN's: "h2" chosen makes HTTP/2, the connection then opening with HTTP/2's
     preface (RFC 9113 3.4: anything else closes it); "http/1.1" or none makes HTTP/1.1 (RFC 9113
     3.3: no HTTP/2 over TLS without ALPN). A closing response sends close_notify before the FIN
     (RFC 9846 6.1, RFC 9112 9.8); the client's close_notify ends the input as a FIN does; a TLS
     failure sends the engine's alert, then the connection closes. 0-RTT, when the configuration
     takes it (max_early_data, tickets, a replay filter shared by the workers), reaches the HTTP
     layers before the handshake ends, and each request whose head began in it carries
     `HTTPASM_REQUEST_EARLY_DATA` - an HTTP/1.1 head at the input's start, an HTTP/2 HEADERS
     frame's offset: the block's early_end marks the input's early octets and moves down as
     messages leave it - so RFC 8470's 425 is the handler's call (httpasm.h says when to make
     it). A handshake counts as a request head against the idle timeout (slowloris). Handlers
     read the connection's TLS state through `httpasm_exchange_tls` (the client's certificates
     under client authentication, the protocol, the suite). Found on the way, in the engine: a
     peer that does not speak TLS - an HTTP request in the clear on the HTTPS port, whose
     "GET /" reads as a record of 8,239 octets - was answered only after 8 KiB more had come;
     an unknown content type is refused at the record's first octet now (unexpected_message).
   - **TLS in the C ABI client.** `httpasm_client_connect_tls` connects and completes the
     handshake before it returns (the configuration kept by pointer; the options read during the
     call; a session the engine cannot offer dropped for a full handshake; 0-RTT refused, -EINVAL:
     no request precedes the handshake's end); `httpasm_client_send` and `httpasm_client_close`
     keep their contracts over records (`ct_*` in `client.asm`: the plaintext copied into the
     client's input as a recv would put it, so the response parser and every pointer rule stay as
     they are). The idle check before a request reads records instead of peeking at octets:
     NewSessionTicket (the newest saved, wiped when replaced: `httpasm_client_session`) and
     KeyUpdate are the server's to send while idle; application data is -EPROTO; close_notify or
     a FIN is -ECONNRESET, the request unsent. A body delimited by the close ends only at
     close_notify: a FIN without it is a truncation, -ECONNRESET (RFC 9112 9.8); a framed answer
     followed by a FIN alone is whole (9.8-4). Records without plaintext met while waiting for an
     answer (a post-handshake CertificateRequest) have the engine's answers sent at once. TLS
     failures have codes of their own: -(`HTTPASM_ERROR_TLS_ALERT` + alert
     [+ `HTTPASM_ERROR_TLS_PEER`]). The protocol must be http/1.1 or none (another: close_notify
     and -EPROTO). `httpasm_client_tls` exposes the handshake's results; whether the server's
     certificate is to be trusted stays the caller's until M3.
   - **The C ABI for certificates, keys and configurations.** Keys load from PEM or DER
     (`httpasm_private_key_load`, step 3); `httpasm_pem_certificates` reads a fullchain file's
     CERTIFICATE blocks into one buffer, in order, for the configurations' inits, skipping the
     rest without decoding it - each block is measured first: `httpasm_pem_read` reports a
     block's label and end on -2 too, so a capacity of 0 measures a block, and a private key in
     the same file never lands in the caller's buffer; a two-call sizing (-2 with the octets and
     entries needed).
   - **Proof**: `HttpsServerTests` (9: HttpClient over HTTP/1.1 and HTTP/2 - answers to 3 MiB,
     uploads to 2 MiB, 32 streams at once -, what ALPN chose, a cleartext request answered with
     an alert, client certificates read by the handler over both versions, the cleartext server's
     NULL and the empty configuration's refusal, 64 connections carrying 640 requests, a server
     set up from PEM files whose chain the client receives as written, a configuration edited
     after create: its connections closed without a word), `HttpsWireTests` (10, our
     engine as the client over a socket, `HttpsWire`: close_notify before the FIN however the
     connection ends, records cut 7 octets a segment, a request one octet a record, 1,800
     pipelined requests in and across records, KeyUpdates both ways seen by the read sequence,
     0-RTT requests flagged on HTTP/1.1 and HTTP/2, a replayed first flight never reaching the
     handler, back-pressure with 13 MiB of answers waiting, no_application_protocol,
     bad_record_mac and decode_error alerts before the close, stalled handshakes closed within two
     idle windows, 600 early GETs past the input's room, "h3" chosen and served as HTTP/1.1),
     `HttpsClientTests` (12: against our server, Kestrel's HTTPS and our engine as
     a scripted server, `EngineTlsServer`: KeyUpdates, a post-handshake CertificateRequest, the
     close with and without close_notify, the idle connection's records, sessions saved and
     resumed, an upload cut off, an answer that stops, and every refusal by its code), `PemTests`' chain reader (3), h2spec over TLS (146
     of 146 on both backends; h2spec 2.6.0 is built with Go 1.12, whose TLS 1.3 needs
     GODEBUG=tls13=1), each test run on epoll and io_uring; three mutations (no close_notify, no
     early flag on either version) each failed by the tests meant to catch it; the faults
     scenario's HTTPS half (141 allocations a run from 98 call sites of 19 steps, each failed in
     turn, 17 system calls failed for good and 43 one call at a time - 1,130 runs, the HTTPS
     steps first where a call's first 48 would miss them, `getrandom` among them: every child
     ended by itself, 170 of them inside the HTTPS steps' API calls); the `server_tls` and `client_tls` fuzzers (`server.c` and `client.c` compiled with
     `FUZZ_TLS`, `tls_peer.h` the engine's side: 1.37 and 1.75 million runs, nothing found in
     the library; their first runs found the harness's own blocking connect interrupted by
     libFuzzer's timer, made non-blocking); and
     the coverage gate: of the 352 markers its run left unrun (19,561 markers; blocks 99.4%,
     branch edges 97.7%; 2,610 tests a suite run, v1 to v3 on both backends), 22 were new and
     unlisted - 7 tested since (a receive of no octets, an upload the server cuts off, a FIN
     alone while idle, a configuration edited after create, a two-octet protocol other than h2,
     early records past the input's room, sent together), 11 proven unreachable in
     `tests/coverage/unreachable.tsv` (the engine's last type compare now that unknown types are
     refused at their first octet, the client's send never refused while open, nothing read
     after close_notify, a full tin under back-pressure, the engine always taking plaintext once
     its output is empty), 2 rare (the socket refusing a post-handshake CertificateRequest's
     answer) and 2 races (io_uring's readable poll on a full tin).
6. *Proof:*
   - the registry gate for M2's documents;
   - RFC 8448's example handshakes, where they still hold under RFC 9846;
   - BoringSSL's test runner (BoGo) through a shim; tlsfuzzer;
   - interop with OpenSSL, BoringSSL, GnuTLS, rustls, .NET's SslStream, curl, and Chrome and
     Firefox on claude-desktops;
   - h2spec over TLS; fuzzing of every TLS parser;
   - handshakes per second and bulk throughput, single-threaded, against OpenSSL (alone and
     in nginx and h2o).
   - **6a, the registry gate for M2's documents** (done 2026-12-01).
     `RegistryTests.AccountsForEveryM2Row` holds every row of M2's 26 documents in
     `specs/requirements.tsv` - 1,289 - to a test that names it (`[Requirement]`: 745 rows) or to
     a rule of `specs/deferred-m2.tsv` (343 rules for 544 rows: M3 - TLS 1.2, certificate
     validation and selection, revocation, the DER and PEM writers -, option - what the library
     does not take, each rule saying what it does instead -, design - what holds by
     construction -, spec - addressed to specification authors -, app - the caller's -, and M6 for
     proxy and middlebox roles), under the M1 gate's rules: the first matching rule speaks, a rule
     naming an exact id a test proves fails the gate, and so does one that defers no row. The
     review of each row against the code found what it did not do, each fixed with its tests:
     - **The wipe passed the ECH span over.** `httpasm_tls13_wipe` zeroed the reassembly,
       peer-chain and output spans, not the ECH span between them: its HPKE context's secrets and
       the inner hello (the true server name) stayed in the caller's memory. It is wiped with the
       others (`TlsEchClientTests.WipesTheEchSpanWithTheRest`: every octet of both engines'
       connections and memory zero after an ECH handshake, accepted and rejected).
     - **A failed connection kept its secrets** until its caller wiped it (RFC 9846 6: "MUST
       forget the secret values and keys established in failed connections"). `ha_tls_forget`
       zeroes, at the failure itself - our alert (sealed first), the peer's alert, client_init's
       refusal - the key schedule's secrets, both record keys, a client's session PSK and pending
       tickets, the ECH span's HPKE context and a client's shares' private parts; what the caller
       may still read (the alert, the output, the peer's chain, a rejected ECH's retry configs)
       stays.
     - **ECH rejected: the client's flight.** It sent ech_required as soon as the server's
       Finished verified, its own flight unsent. It now completes the outer handshake - an empty
       Certificate when the server asked, though it holds a key (RFC 9849 6.1.7), no
       CertificateVerify, its Finished - and sends ech_required after it, under its application
       key (6.1.6: "when the handshake completes successfully"); BoGo's
       ECH-Client-Reject-NoClientCertificate-TLS13 expects as much. Go's server now completes the
       outer handshake and reads the alert where it waits for data (the echpeer prints that read's
       error).
     - **ECH rejected: the key log** named the handshake by the inner hello's random; RFC 9850 2.1
       wants the outer's then (the client takes ES_RANDOM into .client_random at the rejection).
     - **GREASE ECH's suite** was HKDF-SHA256 with AES-128-GCM always; its AEAD is drawn among RFC
       9180's three (RFC 9849 6.2.1: "The selection SHOULD vary"): the config_id's draw is two
       octets, the second the AEAD's selector.
     - **A group twice.** A configuration could list one (supported_groups then names it twice:
       RFC 9846 4.3.7's MUST NOT, and a client sharing it twice sends key_share entries a server
       must refuse); config init refuses it in both roles.
     - **KeyUpdate's sender rules** (4.7.3). A second update_requested could go while the first
       was unanswered: it goes as update_not_requested until the peer's KeyUpdate
       (TF_UPDATE_ASKED). The epoch had no bound: a connection sends 2^48 - 1 KeyUpdates at most
       (`.write_epoch`, the connection's new last field - httpasm_tls13_connection grows from
       3,856 to 3,864 octets), the peer's update_requested ignored past it.
     - **The initial ClientHello's records** said 0x0303; they say 0x0301 (5.1's SHOULD: old
       servers read it as the client's highest version), a second hello's 0x0303 (its MUST).
     - **An alert record of no octets** was decode_error; it is unexpected_message (5.4, as an
       empty handshake record).
     - **The exporter** had no connection-level call: `httpasm_tls13_exporter` (TLS-Exporter,
       7.5, from the connection's exporter_master_secret once connected, until it fails; no early
       exporter), tested against .NET's HKDF over the EXPORTER_SECRET both sides log.
     Tests written for rows no test proved: the server ignoring suites, groups, schemes, versions
     and an extension it does not know, and status_request_v2 (4.2.2, 4.3.1, 9.3, 4.5.1.1); an
     empty key_share's HelloRetryRequest of key_share and supported_versions alone (4.2.4,
     4.3.8); a client holding a retry's selected_version (4.2.4); SHA-1's schemes refused both
     ways (4.5.2) and PSS salts not of the hash's length (4.3.3, signed by hand over RFC 8017's
     encoding); error alerts at warning level and unknown alerts (6); post-handshake
     authentication after a resumption (4.4.2); the server's checks of a client's delegated
     credential (RFC 9345 4.1.2: two in an entry, schemes not offered, credentials not valid, one
     on a non-leaf entry ignored); auth_psk's PSK length (RFC 9180 5.1.4); a PEM public key read as
     the SubjectPublicKeyInfo .NET reads (RFC 7468 13). Some tags were corrected on the way: one
     claimed the client checks the certificate for ECH's public_name (M3's), one the integer value
     rule of X.690 for a test that only judges encodings.
     The faults program meets what the step 5 CI run showed: two sweep runs hung there ("recvfrom
     EINTR (HTTPS first, io_uring)", calls 11 and 16) that this desktop runs whole, again and
     again. `faults call NAME K` repeats one sweep run alone (the reports print it), and a hung
     child now writes its step and each thread's system call and wait channel before its alarm
     ends it, so the CI names the place.
     The gates of the change: the whole suite on both backends at v3 (2,633 tests; the 8 that
     need OpenSSL 3.5 run with its build too), the faults program whole (1,130 one-call runs
     among its runs, every child ending by itself), and the TLS fuzzers.
   - **6b, RFC 8448's traces where they still hold** (done 2026-12-01). Sections 3, 4 and 7 were
     reproduced by the server octet for octet in step 4 (`ReproducesRfc8448sSimpleHandshake`,
     `ReproducesRfc8448sResumedHandshake`, `ReproducesRfc8448sCompatibilityMode`); every
     secret, binder and protected record of all five sections by the schedule and the records
     (`TlsScheduleTests`, `TlsRecordTests`), and every message by the reader (`TlsMessageTests`).
     Sections 5 and 6 cannot be replayed whole by any server like ours, and the tests say where
     they stop and why:
     - **Section 5, the HelloRetryRequest.** The trace's server is stateless across its retry:
       the retry carries a cookie of 114 octets (RFC 9846 4.2.2's MAY), and ours keeps its state
       and sends none, so the retry - and every secret hashed over it - differs by the cookie
       alone. `ReproducesRfc8448sHelloRetryRequestWhereItHolds`: with the server's order ruling
       (P-256, P-384, X25519, as the trace's EncryptedExtensions lists them) our retry is the
       trace's octet for octet with its cookie extension taken out; the trace's second hello (the
       cookie echoed, passed over) gets the trace's ServerHello octet for octet and a flight that
       opens under keys the test derives itself (.NET's HKDF) from the trace's handshake secret
       over our transcript - the trace's EncryptedExtensions and Certificate octet for octet, a
       CertificateVerify the trace's key verifies with the trace's salt, our transcript's
       Finished; a client Finished over our transcript connects, data and close_notify go both
       ways under the trace's master secret's keys over our transcript, and the trace's own
       client Finished, sealed under a key hashed over the cookie, is bad_record_mac.
     - **Section 6, client authentication.** The trace's server signs with an ECDSA key the RFC
       does not give, and its CertificateRequest lists SHA-1's and DSA's schemes beside those it
       verifies (4.3.3's TLS 1.2 compatibility), where ours lists what it verifies.
       `ReproducesRfc8448sClientAuthenticationWhereItHolds` (section 3's RSA key in the trace's
       ECDSA key's place): the trace's ServerHello octet for octet, the flight under the trace's
       server handshake key starting with the trace's EncryptedExtensions, then our request (an
       empty context, no SHA-1 or DSA scheme); the trace's client flight opens under the trace's
       client handshake key, its Certificate is read and kept (the trace's RSA client
       certificate), and its CertificateVerify, made over the trace's transcript, is decrypt_error.
     - **No section replays from the client's side**: the traces' ClientHellos are NSS's
       (renegotiation_info and session_ticket in a TLS 1.3-only hello, DSA's schemes, ecdsa_sha1
       before the RSA-PSS schemes - against 4.3.3's lowest-priority MUST), so a client of ours
       makes another hello and every key after it differs; the client's reading of each message
       is proven by the C# server (`TlsTestServer`) and interop instead.
     Found on the way: the C header's `httpasm_tls13_negotiated` said 0 "before a ServerHello"
     without the server's retry; the engine answers 1 once a server sent its retry, with the
     scheme it chose from the first hello (tls/engine.asm said so; the header says so now).
   - **6c, BoGo** (done 2026-12-01). BoringSSL's TLS test runner - ssl/test/runner, a TLS stack
     in Go with fault injection, pinned at e9c7cc6 (2026-11-30): 8,118 cases - drives
     `tests/bogo/shim.c`, the engine behind the runner's shim protocol (ssl/test/PORTING.md:
     connect, the shim ID, a handshake as client or server under the test's flags, checks of
     what the flags expect, the echo of every read inverted, resumptions, exit 89 for
     "unimplemented"); `tests/bogo/run.sh` builds and runs it, and CI runs it after the tests.
     The result: **658 pass, none fails**; 7,381 are unimplemented here (TLS 1.2 and older -
     a runner offering no TLS 1.3, or refusing our hello with protocol_version, is one of those -
     DTLS, QUIC, OCSP and SCTs, RFC 8701 GREASE, Channel ID, ALPS, raw public keys, PAKEs,
     certificate selection among credentials, BoringSSL's callbacks and split handshakes); 79
     are disabled in `tests/bogo/config.json`, each with its reason: RFC 9846's own rule where
     BoringSSL's differs (a ClientHello legacy_version other than 0x0303 refused, 4.2.2's new
     MUST; legacy_record_version ignored, 5.1; warning-level and unknown alerts taken as the
     peer's failure, 6; illegal_parameter for duplicate extensions and an extension in the wrong
     message, 4.2; early_data in a second hello refused at once), our defaults (the 11 schemes we
     verify, our suite order, a session resumed under another suite of its hash, GREASE ECH with
     no usable config as RFC 9849 6.1 advises, a CertificateRequest we cannot sign for declined
     with an empty Certificate, change_cipher_spec only after a non-empty session id as RFC
     8448's server), extensions not implemented (trust anchor IDs, tlsflags, PAKE: ignored as
     unknown), and M3's (TLS 1.2 downgrades, the leaf's keyUsage). The shim configures the
     engine as BoringSSL's shim configures BoringSSL - the server's own group order
     (HTTPASM_TLS_SERVER_GROUP_ORDER), 100 KiB messages (BoringSSL's certificate-list bound),
     0-RTT on a single-use ticket store - and reads off the wire what the engine does not report
     (a HelloRetryRequest; a hello's versions, gathered across split records). What the runner
     found, fixed, each with its tests:
     - **The client's change_cipher_spec before its first protected record, alerts included**
       (Appendix E.4). A client failing between the ServerHello and its second flight sealed its
       alert under the handshake key (A.1's SHOULD) with its change_cipher_spec still unsent; a
       compatibility-mode server that reads none before it (the runner's) took the alert for a
       bad change_cipher_spec. `ha_tls_fail` sends the change_cipher_spec first.
       `TlsClientRulesTests.RefusesWhatAServerMayNotSend` checks the order on all its cases (the
       scripted server's `Taken`); removing the fix fails 28 of them.
     - **An older version's ServerHello gets protocol_version** (Appendix E.1's MUST). The
       TLS 1.3 rules judged the hello first and refused a TLS 1.2 hello's renegotiation_info or a
       TLS 1.0 hello's missing extensions block with other alerts (the runner's
       MinimumVersion-Client tests met decode_error); a loose walk of its extensions now finds
       supported_versions first. Two new rules cases; removing the walk fails both.
     - **No server_name acknowledgment on a resumption** (RFC 6066 3: "When resuming a session,
       the server MUST NOT include a server_name extension"). Our server acknowledged it on every
       handshake, reading the rule as TLS 1.2's ServerHello's, as RFC 8448's resumed trace and
       OpenSSL do; BoringSSL and rustls send none, and the runner refused every resumption of
       ours. `ReproducesRfc8448sResumedHandshake` now replays section 4 where it holds: the
       trace's EncryptedExtensions without the acknowledgment, our Finished, the client's
       Finished and the application keys derived by the test over our transcript.
     - **Tickets packed** four to a record (HTTPASM_TLS_TICKETS_PENDING, what a client of ours
       keeps from one record), not one record each: fewer records and AEAD operations, and the
       runner's packing check passes. `PacksItsTicketsFourToARecord` (2, 5 and 8 tickets).
     - **Freshness with a single-use store** (8.3). A server whose single-use store stands for
       the replay filter took 0-RTT whatever the ticket's age said (the runner sent an hour's
       skew); the expected arrival must now lie within 10 s of now either way (TE_FRESHNESS,
       8.3's figure), or the handshake goes on at 1-RTT. `UsesTheCallersStore`'s new cases
       (10,001 ms either way refused, 10,000 taken); removing the check fails it.
   - **6d, tlsfuzzer** (done 2026-12-01). tlsfuzzer - Red Hat's TLS suite of scripted probes,
     each probe one connection whose every message the script writes and whose every answer it
     checks, over tlslite-ng - pinned at 51aad6e (2026-11-18) with tlslite-ng 7e95ea1
     (2026-08-03): `tests/tlsfuzzer/run.sh` builds httpasm-serve (`tests/interop/serve.c`:
     HttpAsm's server as a program - HTTP over TLS, or an echo server on the engine itself for
     the record-length, post-handshake-authentication and KeyUpdate scripts), makes a venv of
     pinned packages (ecdsa; brotli, zstandard and zstd for certificate compression; kyber-py for
     ML-KEM) and runs tlsfuzzer's scripts_retention.py over `tests/tlsfuzzer/httpasm.json`:
     twelve server configurations (the RSA certificate with the defaults and with max_message
     131,396 for the hellos of 64 KiB and more; certificate compression, without and with client
     authentication; client authentication with every key kind as the client's; RSASSA-PSS,
     ECDSA on three curves, Ed25519 and Ed448 certificates; the echo server), 59 script runs,
     18,400 to 20,500 probes a run (the length and fuzzing scripts draw cases afresh) in 6
     minutes. CI runs it after BoGo. The result: **every script
     passes**; 60 probes are expected failures and 390 are excluded, each kind explained in the
     configuration: TLS 1.2 and the CCM suites are not served; an empty key_exchange is
     decode_error (its syntax, key_exchange<1..2^16-1>), where tlsfuzzer expects
     illegal_parameter; every change_cipher_spec before the peer's Finished is dropped (RFC 9846
     5's MUST), where tlsfuzzer refuses a second; a Finished past max_message is refused at its
     header (illegal_parameter, as OpenSSL and BoringSSL answer a message past their bounds); a
     second ClientHello with its extensions reordered is taken, as OpenSSL 3.5 takes it (4.1.2
     binds the client; the server checks what the negotiation rests on); one certificate per
     configuration (choosing among several by the client's schemes is M3's); no ticket for a
     hello without psk_key_exchange_modes (4.2.9's SHOULD NOT). Not run: the brainpool and ML-DSA
     scripts (not built), the external-PSK ones (not in the API), non-support (for servers
     without TLS 1.3) and minerva (a timing campaign of its own; tests/ct covers the signing).
     What the scripts found, fixed, each with its tests:
     - **The second ClientHello ended the skipping of early data.** After a HelloRetryRequest
       the server went on skipping records that failed to open (TF_SKIP_EARLY) past the second
       hello, so a bad record after it - which the client never sends as early data - spent the
       first hello's 16 KiB budget and became unexpected_message instead of bad_record_mac.
       `.second` clears it. `TlsServerEdgeTests.EndsTheSkippingAtTheSecondHello` (4 octets and
       16,000 skipped before); removing the fix fails both.
     - **A KeyUpdate request answered as it is read** (the design above said "sealed at once";
       the engine had owed it to our next application data). A client that sends half a
       request, then a KeyUpdate asking for ours, and waits for it, waited forever on a server
       waiting for the rest. The receive queues our answer now; the requests read while we send
       no data share it (4.7.3: several received while silent get a single update - BoGo's
       KeyUpdate-Requested refuses a second); an output without room keeps it owed for the next
       send. `AnswersAKeyUpdateRequestAtOnce` (engine) and
       `AnswersAKeyUpdateRequestBeforeTheRequestIsWhole` (the HTTPS server); removing the
       answer fails both.
     - **A CompressedCertificate whose uncompressed_length passes the limit is
       bad_certificate** (RFC 8879 4's alert for a certificate that cannot be decompressed, and
       OpenSSL 3.5's answer to tlsfuzzer's probe), not illegal_parameter; the limit is still 5's,
       the one an uncompressed Certificate meets.
     - **Post-handshake authentication alone**: HTTPASM_TLS_CLIENT_AUTH_POST keeps the chain's
       span without asking in the handshake, so `httpasm_tls13_request_certificate` can ask a
       client that offered post_handshake_auth later - what a server that authenticates some
       resources only wants, and what tlsfuzzer's script expects (no request in the handshake).
       `AsksOnlyAfterTheHandshakeUnderThePostFlag`; the script passes with RSA, P-256, Ed25519
       and RSA-PSS clients, its KeyUpdate and declining variants included.
     - **Tested since**: a deferred HTTP/2 answer that arrives after the TLS layer failed is
       dropped, never sealed (`DropsAnAnswerThatComesAfterTheFailure`: the tls.asm markers only
       a race had taken); a handshake kept busy by change_cipher_spec records every 100 ms still
       ends within its idle windows (`ClosesAHandshakeKeptBusyByDroppedRecords`: dropped records
       hold no connection open).
     - **BoGo's shim keeps a held clock** (the wall clock's first reading, moved by
       -resumption-delay alone, as BoringSSL's shim): TLS13-TestValidTicketAge checks the age
       exactly, and the running clock added the milliseconds between the ticket and the next
       hello under load.
   - **6e, interop** (done 2026-12-01). `tests/interop/run.sh` puts our two programs against
     implementations written apart from ours, over loopback TCP: httpasm-serve (the server)
     against curl, OpenSSL's s_client (the system's 3.0 and the pinned 3.5.9), GnuTLS's
     gnutls-cli, BoringSSL's bssl client, rustls's tlsclient-mio and the browsers' engines -
     Chromium (BoringSSL) and Firefox (NSS) through Playwright, headless; httpasm-peer
     (`tests/interop/peer.c`: the engine as a client over a socket, its account as KEY=VALUE
     lines) against OpenSSL's s_server, gnutls-serv, bssl server, tlsserver-mio, nginx and h2o.
     Each case is one choice - a group, a suite, a key kind, client authentication,
     resumption, 0-RTT, a KeyUpdate, post-handshake authentication, ALPN, ECH - checked from
     both sides where both report (httpasm-serve's page names what its connection chose). The
     peers are pinned: BoringSSL at the BoGo pin (bssl built with cmake and ninja), rustls
     v/0.23.46's examples (cargo), Playwright 1.56.0 (Chromium 141, Firefox 142); the system's
     curl 8.5, OpenSSL 3.0.13, GnuTLS 3.8.3, nginx 1.24 and h2o 2.2.5 as they are. The test PKI
     is a CA and the leaves it issued (the CA is what makes every peer judge alike: rustls's
     webpki refused a self-signed leaf with CA:TRUE as an end entity). The result: **117 cases,
     all passing** - every group each peer has (the finite fields, X448, and the ML-KEM hybrids
     with OpenSSL 3.5, BoringSSL, rustls and both browsers, which choose X25519MLKEM768 on their
     own), every suite, RSA, ECDSA and Ed25519 certificates both ways, client authentication
     both ways, resumption and 0-RTT both ways (gnutls-cli, OpenSSL 3.5, bssl, rustls and nginx
     accept ours; gnutls-cli's 0-RTT reaches our handler flagged early), KeyUpdates both ways,
     post-handshake authentication answered by gnutls-cli, Encrypted Client Hello both ways
     with BoringSSL (on `bssl generate-ech`'s configs), and HTTP/2 to Chromium and Firefox. What
     it found was in the harness alone: gnutls-cli ends its writing at its input's end (a
     post-handshake request after it fails as "session invalidated": the input is held open),
     OpenSSL 3.0's s_server refuses -early_data beside -www (its resumption goes without
     0-RTT), bssl server answers a 0-RTT request and closes (httpasm-peer keeps reading after a
     refused send), Playwright's downloader stalls in WSL without IPv4 first. The browsers on
     claude-desktops (the plan's route) were unreachable; Playwright's builds are the same
     engines, headless. SslStream's cases stay in the .NET suite (`TlsInteropTests`,
     `TlsClientInteropTests`), Go's in `TlsEchInteropTests`. CI's first run found one more
     harness matter: rustls's tlsclient-mio connects to the first address a name resolves to,
     and the runner's "localhost" is ::1 first (WSL's is 127.0.0.1); it is given 127.0.0.1, as
     httpasm-serve listens on IPv4 (the library has no IPv6 yet).
     - **The client's ticket age** (found by CI during M3, 2026-12-01): "gnutls: httpasm-peer
       resumes with it, 0-RTT accepted" failed twice in a row as early=rejected - a bug in the
       library, not the harness. The client offered D = now - received, two readings of a
       clock in floored milliseconds, which runs up to 1 ms over the true age; GnuTLS's
       anti-replay check (lib/tls13/anti_replay.c) refuses early data whenever the client's age
       exceeds its own view (a precise span, truncated). `tls/client.asm` offers D - 1 (0 for
       D 0, or a clock gone back): under the true age, so under every server's view, and a
       millisecond is nothing to a freshness window. Measured against gnutls-serv 3.8.3: 3
       runs in 20 failed before, 0 in 60 after. CI's next run showed the rule's other side:
       BoGo's TLS13-TestValidTicketAge-Client holds the client's age to the runner's exactly
       (10,000 ms on the shim's clock, which the runner sets and holds: readings of a simulated
       clock are exact, D is the true age, and D - 1 a millisecond under it). So the rule
       follows the clock: `HTTPASM_TLS_CLIENT_EXACT_CLOCK`, a client configuration flag,
       declares the clock exact and the age offered is then D itself; without it, D - 1. The
       BoGo shim sets it, as the .NET tests' simulated clocks do (`TlsResumptionHarness`);
       httpasm_tls_time's real clock, floored, leaves it clear (the header names the footgun:
       the flag on a floored clock fails 0-RTT to GnuTLS at random).
       `TlsResumptionTests.OffersATicketAgeNeverOverTheTrueAge` holds both clocks' edges -
       moved 0, 1, 2 and 5,000 ms and back, floored 0, 0, 1, 4,999 and 0, exact 0, 1, 2, 5,000
       and 0 - the boundary tests keep their exact values, and `tests/fuzz/tls_session.c`'s
       model (no flag) offers D - 1.
   - **6f, fuzzing of every TLS parser** (done 2026-12-01). A campaign first: the 17 fuzzers
     that reach TLS's parsers - `tls_server`, `tls_client`, `tls_messages`, `tls_record`,
     `certcomp`, `ech`, `hpke`, `delegated`, `x509`, `asn1`, `pem`, `key`, the HTTPS drivers'
     `server_tls` and `client_tls`, and certificate compression's decoders `brotli`, `zlib`
     and `zstd` - each 10 minutes on one thread, every input at the four CPU tiers (four
     fuzzers at a time, `tests/fuzz/one.sh` under one stamp): 104.7 million inputs, from 15,823
     (Brotli's differential decoding, a megabyte of output an input) to 51.3 million
     (`tls_messages`), and no finding. Then a review of what those fuzzers reach found three
     surfaces none did, now each a fuzzer's:
     - **What comes after the handshake** (`tests/fuzz/tls_post.c`). Random octets never open
       under a connection's keys, so `tls_server` and `tls_client` stop at the encryption, and
       the HTTPS fuzzers' peer only sends well-formed records; yet any client may complete a
       handshake with a server, and a client meets whatever server it is pointed at. The
       harness handshakes a server and a client of the library's own once per tier and suite
       (one suite each, so all three are fuzzed), saves both connections and their memories,
       and restores one for each input; the key log hands it the peer's application traffic
       secret, and the input's records - any inner type, content and padding - are sealed under
       it (following the harness's own KeyUpdates as a peer does) and fed to the receiver cut
       where the hash says. A model of the receiving rules, written apart from the assembly,
       says per record what must happen: application data with its exact content in place
       (outside a handshake message; 5.1 forbids interleaving), close_notify CLOSED,
       user_canceled nothing, any other alert the peer's failure, and the failure at that very
       record for an empty handshake record, a protected change_cipher_spec, an unknown type, an
       alert not two octets long, application data inside a handshake message, or a KeyUpdate
       that is malformed or does not end its record; never bad_record_mac of the receiver's own
       (a receiver moving its read key anywhere but after a KeyUpdate at a record's end would
       fail this) nor internal_error. A client receiving NewSessionTickets saves each session
       and offers it to a new client_init, which takes it - its ticket then the hello's PSK
       identity - or refuses it with -2. The receiver's own output is opened under its write
       key and held to what its role may send after the handshake. The templates of valid
       traffic the input may be written over (two tickets, a KeyUpdate request and data for a
       client; the library client's answer to a post-handshake CertificateRequest for a server)
       must come through whole.
     - **What callers and DNS hand the engines** (`tests/fuzz/tls_session.c`): a client's
       saved session (`options.session`: wherever the caller keeps sessions), an
       ECHConfigList (`options.ech_configs`: from DNS, which anyone on an unauthenticated path
       may write), and the server's ticket state - what its own sealed ticket opens to (the
       harness seals any state under the server's ticket key as tls/ticket.asm does) or what
       the caller's store hands back. Each has an exact model written from the assembly's
       stated rules, held both ways: a session is taken (0) exactly when the model takes it,
       else -2 with nothing written at all (the connection and its memory keep the pattern
       they held), and a taken session's hello carries its ticket as the one identity, its
       obfuscated age (the session's age by the clock less 1 ms - see below - plus
       ticket_age_add) and the binder RFC
       9846 4.3.11.2 makes from its PSK (computed by the harness with
       `httpasm_tls13_binder`), with early_data and change_cipher_spec exactly when 0-RTT is
       allowed; a list is refused (-3, nothing written) exactly when it does not read, else its
       first config a client may use is the one on the wire (its config_id, first usable
       suite, an enc of its KEM's length, its public_name as the outer server_name), GREASE
       when none is; a ticket's state is resumed exactly when the model takes it and its PSK is
       the session's (resumed 2 with a client certificate behind it, 1 without), decrypt_error
       when the model takes it with another PSK, a full handshake when the model passes it
       over.
     What they found, fixed, each with its tests:
     - **An error alert after our own close_notify.** RFC 9846 6.1's close_notify tells the
       peer "the sender will not send any more messages on this connection", and the engine
       kept that for data, KeyUpdate answers and post-handshake answers - but a failure after it
       (the peer's records still read: 6.1 closes one direction) sealed and queued its error
       alert. `ha_tls_fail` now sends nothing after our close_notify; the failure is reported
       by the receive as before. `TlsServerEdgeTests.SendsNothingAfterItsCloseNotify` and
       `TlsClientRulesTests.SendsNothingAfterItsCloseNotify` (data and a KeyUpdate request
       still read after the close, the request unanswered, an unknown type or a protected
       change_cipher_spec failing with nothing queued); without the check both fail - the
       client's with exactly one sealed alert record (24 octets) queued. `tls_post` found it in
       its first seven inputs.
     - **An ECHConfigList taken before it was read whole.** `ha_tls_ech_choose` returned at
       the first config a client may use, so a list whose later config does not read was taken
       - against the C header's promise (-3 for a list that does not read) and against
       BoringSSL and rustls, which refuse a malformed list whole. It now reads every config,
       chooses the first usable one, and reads that one's fields again at the end (the later
       reads wrote theirs over them). `RefusesEchOptionsItCannotHonor` gains a usable config
       before each malformed one (and before one past the list), and
       `ChoosesTheFirstConfigItCanUse` a usable config after the chosen one; stopping at the
       choice fails the first.
     The new fuzzers' own campaign: `tls_post` 4.34 million and `tls_session`
     303,551 inputs in 10 minutes each, at the four tiers, no finding. Their seeds
     (`tests/fuzz/seeds/tls_post/`: each record kind, KeyUpdates whole, split and not last,
     tickets, interleaving) and the campaign's corpora, merged (`tests/fuzz/run.sh merge`),
     are replayed by every test run (`tests/fuzz/replay.sh`).
   - **6g, handshakes and throughput against OpenSSL** (done 2026-12-01). Single-threaded, on
     this desktop (benchmarks/README.md has every row, its method and its controls). In
     process (`benchmarks/bench.sh --suite tls`, new: the library's server and client through
     memory beside OpenSSL's libssl through memory BIOs - the protocol's work alone; 41 paired
     rounds, A/A controls within 0.5%), against the pinned OpenSSL 3.5.9 (built shared by the
     new `benchmarks/openssl.sh`) and the machine's 3.0.13: a full handshake with X25519 and an
     ECDSA P-256 key takes 191 us against 3.5.9's 577 (3.0x; 3.0.13's 756), with
     X25519MLKEM768 227 against 732 (3.2x; 3.0 has no ML-KEM), with RSA-2048 707 against 1,213
     (1.71x), a resumption 114 against 569 (5.0x); even v1, the constant-time baseline, beats
     3.5.9 at every handshake but RSA's. 64 KiB of records each way take 19.1 us under
     AES-128-GCM against 32.8 (1.72x), 21.7 under AES-256-GCM against 37.3 (1.72x), 76.5 under
     ChaCha20-Poly1305 against 89.6 (1.17x). The AEAD opens got cases of their own beside the
     seals (`rivals/*_open/*`): 1.86x OpenSSL at 16 KiB under AES-128-GCM, 1.16x under
     ChaCha20-Poly1305. Whole servers over HTTPS (`benchmarks/tls.sh`, new: one worker each,
     against nginx 1.24 and h2o 2.2.5 on OpenSSL 3.0.13, the server's CPU time per request, 5
     rounds of 10 s): a full handshake costs the server 83 us of CPU against nginx's 294 and
     h2o's 331 (3.6x nginx: 12,800 handshakes a second from one worker); a keep-alive HTTP/1.1
     request 12.6 us against 20.5 (1.6x); an HTTP/2 request 1.81 against 6.88 and h2o's 2.12
     (3.8x nginx, 1.17x h2o); a MiB of a 1 MiB answer 407 us against 776 and h2o's 586 (1.91x
     nginx, 1.44x h2o: 2.58 GB for each second of the worker's CPU). What the measurement
     found, each fixed and proven by its numbers:
     - **The record opener's content-type scan.** The suite's first run had OpenSSL 1.84x
       faster at records though the library's AEADs outrun OpenSSL's; timing one 16 KiB
       record's layers apart put 10.2 of `httpasm_tls13_open`'s 11.7 us in the content-type
       scan (5.4: the last non-zero octet), octet by octet with a cmov each to keep the
       padding out of the timing. It is now 64 octets a step - SSE2's zero masks gathered,
       bsr, cmov - and two YMM compares a step at v3, still steered by the record's length
       alone (valgrind's constant-time check holds it to that): 0.3 us, the record opened in
       1.91 (OpenSSL 2.84). `TlsRecordTests.FindsTheContentTypeAtEveryStepEdge` puts the type
       at each 16- and 64-octet edge with paddings across them in all three suites, and
       zeros-only plaintexts of every edge length (never the tag's octets taken for a type).
     - **The HTTPS driver's bulk path: small records and 17 KiB sends.** A connection's engine
       got the configuration's memory alone, whose output span is sized for the handshake's
       flight (about 2.7 KiB), so every response went in records of that size, each copied into
       tout and sent 17 KiB at a time. Measured apart (`tls.sh`'s new `LIB_B`, a baseline served
       beside the tree in the same rounds; 5 rounds of 10 s, the server's CPU per MiB of a 1 MiB
       answer): one record's room more for the engine alone (16 KiB a connection) was not
       proven (ratios 0.991 to 1.037: the copy is cheap, the receiver's per-record work is not
       the server's); a 64 KiB tout alone, 1.117 (every round, 1.105 to 1.151: a MiB in sixteen
       sends instead of about sixty); both, 1.207 (1.195 to 1.255). Both, then, without making
       every connection pay
       64 KiB: the engine seals straight into the driver's buffer -
       `httpasm_tls13_send_to`, new in the C ABI: send's records into the caller's buffer, only
       behind an empty output (what it queued goes first; a KeyUpdate the call queues ends it),
       whole records and no copy - and tout becomes a bulk buffer of four records
       (`TLS_OUT_BULK`, `tls_bulk`) while an answer larger than 17 KiB waits, freed when it went
       (`tls_unbulk`). Against the tree before it, in the same rounds: a MiB costs 407 us
       against 505 - 1.267, every round between 1.151 and 1.283 - and nothing else moved
       (h2 1.012 and h1 0.959 with rounds on both sides of 1, handshakes 1.043 with none
       below; nine rounds of h1 alone then gave 1.056, 0.926 to 1.111: the five rounds' median
       was that scenario's noise).
       `TlsServerEdgeTests.SealsIntoTheCallersBuffer` (records as
       large as the buffer, nothing written past them, nothing behind a queued KeyUpdate, an
       owed KeyUpdate and AES-GCM's limit queued first), and
       `HttpsWireTests.SealsLargeAnswersInWholeRecords` (a 1 MiB answer in at most 70 records,
       most of them whole, then a small answer in one record: the bulk buffer freed between), on
       both backends.

**M3: TLS 1.2 + certificates** (complete, 2026-12-05):
1. *Documents:*
   - certificates: RFC 5280 with its updates; X.680 and X.690 (ITU-T); RFC 5480, 4055,
     8410, 9525, 5958, 7468; RFC 7292 with 9579 and 9879; RFC 8018;
   - revocation and transparency: RFC 6960 with 8954 and 9654; RFC 6962 and 9162;
   - TLS 1.2: RFC 5246, 7627, 8422, 5288, 5289, 7905, 5746, 9325, 10015, 9155, 9851, 9852.

   Pinned at M3 step 1 (2026-12-01; `specs/documents.json`, milestone M3), after the RFC
   Editor's index (`rfc<n>.json`: updated_by, obsoleted_by) was read for each: of a document and
   the one that obsoletes it, the newer is pinned - M2's rule, which pinned RFC 9846 and not
   8446 - unless the older defines what is deployed. So RFC 9879 stands for 9579 (it obsoletes
   it), RFC 9654 for 8954, and RFC 9919 (July 2026) for 5019, the OCSP profile CAs serve; RFC
   9162 obsoletes 6962, but 6962's version-1 SCTs are what certificates carry and 9162 is
   experimental, so both are pinned. "RFC 5280 with its updates" is RFC 6818, 9549 (for 8399),
   9598 (for 8398), 9608 (noRevAvail), 9618 (the policy graph that replaces section 6.1's
   tree), 9925 (unsigned certificates, February 2026) and 10007 (keyUsage in CRL validation,
   June 2026). TLS 1.2 adds BCP 195's RFC 8996 (TLS 1.0 and 1.1 deprecated; it obsoletes the
   fallback SCSV of RFC 7507 and updates 8422) and RFC 7685 (the padding extension, TLS 1.3's
   too); RFC 2268 (RC2) joins for older .pfx files' cipher. Not pinned: RFC 6176, 7465 and 7568
   (SSL 2.0, RC4 and SSL 3.0 prohibited: BCP 195's RFC 9325 restates each, and its rows prove
   them), 8447 and 9847 (IANA registries), 5878 (experimental), 6961 (obsoleted by 8446). 31
   documents, 1,113 rows; RFC 2268, 7905 and 9851 have no BCP 14 keyword (their content is
   cited by the code that follows it). Open for steps 4 and 6: RFC 5280 7.1 compares
   DirectoryStrings after RFC 4518's string preparation (Unicode 3.2's NFKC and RFC 3454's
   case folding) - whether RFC 4518 and 3454, with Unicode 3.2's data, and X.680 (the string
   types' alphabets) join is decided there.
2. *Encodings* (the reader, BER's and DER's, the certificates' structure, PEM and PKCS#8 were
   brought forward to M2 step 3, done 2026-11-28):
   - ASN.1 DER: a strict reader and a writer;
   - X.509 certificates and CRLs;
   - PEM and PKCS#8;
   - PKCS#12, with PBES2, PBKDF2 and PBMAC1, and decryption of the legacy 3DES and RC2
     encryption of older .pfx files.
3. *Verification:*
   - path building and validation (RFC 5280 section 6: name constraints, policies, key
     usage), service identity (RFC 9525), the system trust store;
   - revocation: stapled OCSP, supplied CRLs, and the library's own fetching (CRL
     distribution points, OCSP, AIA intermediates) through our client, with a cache and a
     policy;
   - Certificate Transparency: SCTs from the certificate, the TLS extension or OCSP, checked
     against a supplied log list and policy.
4. *TLS 1.2,* server and client:
   - ECDHE (X25519, X448, P-256/384/521) with AES-GCM and ChaCha20-Poly1305 only;
   - extended master secret required; renegotiation_info without renegotiation;
   - session resumption, OCSP stapling, SCTs;
   - RFC 9113 section 9.2's rules for HTTP/2.
5. *Proof:*
   - the registry gate for M3's documents;
   - x509-limbo, Wycheproof, and BoGo's and tlsfuzzer's TLS 1.2 tests;
   - interop with Windows' SChannel (claude-desktops) and the rest;
   - fuzzing of the DER, X.509, PKCS#12, OCSP and CRL parsers;
   - differential verification against OpenSSL.
6. *Steps* (2026-12-01; in this order, each with its tests, fuzzers where it parses, and the
   coverage gate before its commit; the owner's standing order holds: every requirement tested
   from every angle, security included, the CPU tiers with a complete constant-time fallback,
   single-thread performance measured against the rivals):
   1. **The registry** (done 2026-12-01): the 31 documents of item 1 pinned, fetched and
      extracted (`specs/requirements.tsv`, 5,008 rows), so every test of M3 names its rows from
      the start. The rows `specs/deferred-m2.tsv` defers to M3 (94 rules: TLS 1.2, validation,
      selection, revocation, the writers) leave it as the steps prove them: a rule that no longer
      defers a row fails M2's gate, so the file says what is still owed.
   2. **The primitives M3 adds** (done 2026-12-01). SHA-1 (PKCS#12's legacy KDF and MAC, OCSP's CertID, TLS 1.2's
      ECDSA-SHA1 recognized and refused: RFC 9155) with the SHA extensions and a v1; HMAC-SHA-1;
      AES-192 (PBES2's aes192-CBC-Pad, RFC 8018 B.2.5) and AES decryption at every key size
      (AES-NI's AESDEC with the equivalent inverse cipher's keys; the bitsliced v1 through the
      forward S-box between the inverse affine maps), CBC both ways with PKCS #7 padding; DES
      and 3DES and RC2 (RFC 2268), decryption only, for older .pfx files; PBKDF2 (RFC 8018,
      HMAC-SHA-1/256/384/512); TLS 1.2's PRF (RFC 5246 5, SHA-256 and SHA-384). Each against
      NIST's and Wycheproof's vectors, with the CPU tiers and constant-time checks of M2's
      primitives, and against OpenSSL in the benchmarks. RFC 8018 B.1.2 names three more PRFs
      PBES2 may carry - HMAC over SHA-224, SHA-512/224 and SHA-512/256 - and Wycheproof tests
      PBES2 under them: they join (SHA-256's and SHA-512's compressions with their own H(0) and
      a shorter digest), so a .pfx under any of RFC 8018's PRFs opens.
      - **SHA-1** (done 2026-12-01): `crypto/sha1.asm`, v1's 80 rounds unrolled with the five
        working variables renamed by the assembler, and the SHA extensions' version (sha1rnds4,
        sha1nexte, sha1msg1/2: 2.8x v1 on 64 octets, 3.4x on 16 KiB - kept); the running hash in
        SHA-256's context layout (112 octets, struct id 44), HMAC-SHA-1 and HKDF-SHA-1 by
        `crypto/hmac.asm`'s macro (224 octets, id 45). NIST's ShortMsg, LongMsg and Monte Carlo
        files, HMAC.rsp's 300 SHA-1 MACs, RFC 2202, Wycheproof's HMAC and HKDF files (RFC 5869's
        SHA-1 cases among them), .NET on random messages, `tests/native/tiers` (every tier equal
        to v1 against the guard page) and `ct.c` (passwords and keys under memcheck). Against
        OpenSSL 3.0.13: 4.4x on 64 octets, 1.45x on 1 KiB, parity on 16 KiB (both at
        sha1rnds4's latency); HMAC-SHA-1 5.8x and 2.7x. On the way, `httpasm_aes_init` writes
        every octet of the key now: AES-128's four unused round-key slots are zeroed in both
        schedules (a struct that held an AES-256 key kept its last round keys; tests/native/tiers
        compares keys made at every tier octet for octet and met stale stack octets there once
        the SHA-1 check ran before it) - `AesTests.WritesEveryOctetOfTheKey`, mutation-checked.
      - **SHA-224 and the SHA-512/t** (done 2026-12-01): SHA-256's and SHA-512's compressions
        (every tier of each) under their own H(0), FIPS 180-4 5.3.2 and 5.3.6; the finals share
        `sha256_finish` and `sha512_finish` with the digest's length as a parameter (SHA-512/224's
        28 octets end in half a word), and HMAC over each by `crypto/hmac.asm`'s macro without
        HKDF (no protocol of the library derives keys with them). `Sha2Model` writes FIPS 180-4
        out in C# - .NET has none of the three - and is held to .NET's SHA-256 and SHA-512, the
        standard's examples, and the SHA-512/t IV generation function, which prints the IVs the
        assembly carries. NIST's ShortMsg, LongMsg and Monte Carlo files for each, HMAC.rsp's
        SHA-224 MACs, Wycheproof's three HMAC files (66 valid tags each, 106 to 109 invalid),
        random messages against the model; `ct.c` covers the six functions, and
        `tests/native/tiers` reaches their compressions at every tier through PBKDF2's PRFs.
      - **AES-192, the decryption, CBC** (done 2026-12-01): `httpasm_aes_init` takes 24 octets
        (twelve rounds; its schedule is v1's at every tier, a key being set up once per bag),
        while `httpasm_aes_gcm_init` still refuses them before it calls it (no TLS or QUIC suite
        has AES-192). `httpasm_aes_decrypt_block`: AES-NI's AESDEC over the equivalent inverse
        cipher's keys (AESIMC of the middle ones, FIPS 197 5.3.5), and v1's
        `ha_aes_ct_decrypt8`, eight blocks bitsliced: InvShiftRows as ShiftRows three times and
        InvMixColumns as MixColumns three times (both have order 4), and the inverse S-box as
        L(S(L(y))) with L the inverse affine map's linear part - the forward S-box's 115 gates
        between two linear layers, proven by `specs/circuits.cs` on all 256 values and as the
        whole emitted program (the S-box's 192 instructions and 13 spill slots, a linear layer on
        each side). `crypto/cbc.asm`: CBC both
        ways (NIST SP 800-38A 6.2; whole blocks, -1 otherwise, in place allowed), decryption
        eight independent blocks at a time with the chain XORed in after, and
        `httpasm_pkcs7_unpad` (RFC 5652 6.3, RFC 8018 6.1.1 step 4; blocks of 16, and of 8 for
        DES and RC2) checking the pad in constant time - every octet of the last block read and
        compared under a mask, the verdict made without a branch, so a forged pad's nearness to a
        valid one does not show (a padding oracle's signal). FIPS 197 C.1-C.3 both ways and A.2's expansion; AESAVS's ECB
        known answers both ways and CBC's (GFSbox, KeySbox, VarKey, VarTxt) at all three sizes;
        Wycheproof's aes_cbc_pkcs5 (72 valid, 144 invalid: each refused by the length check or
        the unpad); .NET's AES on random keys, IVs and messages, in place too. Against OpenSSL
        3.0.13: 1.93x on AES-128-CBC decryption of 1 KiB, 1.66x AES-256; parity at 16 KiB (both
        at AESDEC's throughput: VAES would double it, not taken - CBC serves 1-3 KiB bags);
        encryption 1.20x (`benchmarks/README.md`).
      - **PBKDF2** (done 2026-12-01): `crypto/pbkdf2.asm`, `httpasm_pbkdf2` under RFC 8018 B.1's
        seven PRFs (HTTPASM_PRF_HMAC_SHA1 to _SHA512_256), one macro instance each: the
        password's inner and outer states keyed once, and each iteration two compressions on
        blocks padded once (only U itself is rewritten). It refuses an unknown PRF, no
        iterations, no length, and a length past (2^32 - 1) hLen, writing nothing. RFC 6070's and
        RFC 7914's derivations, Wycheproof's five PBKDF2 files (16,777,216 iterations among them)
        and its fifteen PBES2 files - 1,260 tests of the derivation composed with AES-CBC and the
        unpad, both ways, as step 5's PKCS#12 composes them - .NET's Rfc2898DeriveBytes on
        random inputs, the model for the three PRFs .NET lacks. 2.69x OpenSSL on 2,048
        iterations of HMAC-SHA256, 2.55x HMAC-SHA1 (whose two 20-octet blocks are independent
        chains: interleaving them is the lever left).
      - **TLS 1.2's PRF** (done 2026-12-01): `httpasm_tls12_prf_sha256` and `_sha384`, a 13th
        parameter of `crypto/hmac.asm`'s macro (the two hashes TLS 1.2's AEAD suites name):
        P_hash with the secret's HMAC keyed once and copied for each of the 2n HMACs, label and
        seed passed apart and fed in turn (the RFC's label || seed never built), no A(n + 1)
        after the last block. NIST's SP 800-135 TLS vectors (tls.rsp's TLS 1.2 sections for
        SHA-256 and SHA-384: master secrets from pre-master secrets, key blocks from them), RFC
        5246 5 in C# over .NET's HMAC on random secrets (empty, past the block), labels, seeds
        and lengths, one output however the string is split between label and seed, nothing
        written past the length, an output written over its own secret, `ct.c`. 3.59x OpenSSL
        3.0.13's TLS1-PRF KDF on a master secret (841 ns), 1.82x over SHA-384.
      - **RC2** (done 2026-12-01): `crypto/rc2.asm`, `httpasm_rc2_cbc_decrypt` (RFC 2268; key of
        1 to 128 octets, 1 to 1,024 effective bits), constant time: every PITABLE lookup of the
        key expansion reads the whole table under masks, and the blocks run eight at a time in
        16-bit lanes, the data-chosen key words of the r-mash found among all 64 - v1 (SSE2)
        compares each with the eight indices, v2 (SSSE3) picks them with pshufb (2.15x v1 on 16
        KiB). RFC 2268's eight vectors read from the pinned RFC, RFC 2268 in C# (`Rc2Model`, its
        PITABLE read from the RFC too) at every key length and effective size, .NET's RC2
        (OpenSSL's legacy cipher) at 40 to 128 bits, every block count across the passes, in
        place, the refusals; `tests/native/tiers` (v2 against v1), `ct.c`. 2.16x OpenSSL 3.0.13's
        legacy RC2-40 on a 1 KiB bag (5.28 us, the key expansion included), 5.1x on 16 KiB.
      - **3DES** (done 2026-12-01): `crypto/des.asm`, `httpasm_des_ede3_cbc_decrypt` (K1 K2 K3;
        two-key and single DES by repeating keys), bitsliced: 128 blocks a pass as 64 planes,
        the S-boxes as gates - Roman Rusakov's circuits from John the Ripper (353 gates, free for
        reuse; `specs/circuits/des_sboxes.txt`, the SSE2 variants its preprocessor selects) - so
        no table is indexed by key or data. `specs/des.cs` proves FIPS 46-3's tables against
        .NET's DES, each circuit on all 64 inputs, and its allocated round (623 instructions, 2
        spill slots) as whole DES and 3DES operations run by a model of the registers and
        planes; it also emits the permutations folded into the transpositions (pmovmskb takes a
        bit of 16 octets at once) and the key schedule as a choice of bit planes. The frame (40
        KiB: three keys' round planes) is taken a page at a time (`tests/native/stack`). NIST's
        TDESAVS files: every CBC known answer, the multi-block messages under two and three keys,
        the Monte Carlo test's first records (10,000 chained decryptions each); .NET's TripleDES
        and DES, in place, every block count across the passes; `ct.c`. 8.2x OpenSSL 3.0.13 on a
        1 KiB bag (4.77 us, the key planes included), 11.5x on 16 KiB (3.3 ns an octet).
   3. **The DER and PEM writers** (done 2026-12-01). A builder that writes TLV with definite lengths into the
      caller's buffer, DER's rules held (minimal INTEGERs, SET OF sorted: X.690 11.6, the times'
      forms); PEM from DER (RFC 7468). Used by the OCSP requests of step 7 and by the tests'
      certificate factory.
      - **The DER writer:** `asn1/der.asm`, `httpasm_der` (32 octets, struct id 46). Back to
        front in the caller's buffer - contents first, then the length and identifier in front -
        so every length is known when written and nothing moves (a structure's last element is
        written first); a sticky failure, so a whole structure is written and checked once
        (`httpasm_der_result`). DER is held, not trusted: every `httpasm_der_wrap` reads its
        element back with `httpasm_asn1_read` under DER, so a universal type's rules (an
        INTEGER's fewest octets, BOOLEAN's 0xFF, a BIT STRING's zero unused bits, a string's
        characters, the times' forms) refuse a bad element; the typed writers make those forms
        themselves (`_integer` from a magnitude, `_int64`, `_boolean`, `_null`, `_octet_string`,
        `_bit_string`, `_oid` from arcs, `_string`, `_time` with RFC 5280 4.1.2.5's choice of
        UTCTime or GeneralizedTime by Howard Hinnant's civil-from-days, `_generalized_time`).
        `httpasm_der_sort` puts a SET OF's components in 11.6's order in place (a bubble sort by
        three-reversal rotations: no copy, for the handful a SET OF holds). Held to .NET's
        AsnWriter octet for octet (every type, random values, lengths across every form, tags to
        2^28 - 1, 500 random trees of SEQUENCEs, SET OFs and explicit and implicit tags), the sort
        to X.690 11.6 in C#, every refusal and every short capacity (nothing written outside the
        buffer; the failure sticks).
      - **The PEM writer:** `httpasm_pem_write` and `httpasm_pem_text_length` in `asn1/pem.asm`:
        RFC 7468's strict form (64-character lines, LF, the same label on both lines), the label
        held to section 3's ABNF and RFC 7468 5.1's forbidden "X509 CERTIFICATE" and "X.509
        CERTIFICATE" refused; constant time in the DER (a private key's): v1's base64 by masks,
        v2 (SSSE3) twelve octets a step by Mula and Lemire's shuffle-and-multiply. Held to .NET's
        PemEncoding.Write octet for octet (every length 0-300 and large ones), to the strict ABNF
        as an expression, to the reader (round trips), to its length function at every capacity;
        OpenSSL's PEM_write_bio writes the same octets; `tests/native/tiers` (v2 against v1),
        `ct.c`. 6.7x OpenSSL 3.0.13 on 1 KiB of DER, 5.4x on 16 KiB; v1 (a group's four values
        mapped in one register, 2.1x its first form) level with OpenSSL on 1 KiB. The registry's RFC 7468 generator rows and X.690 8.10.3 are proven by these
        tests now; RFC 7468 5.2's explanatory text is "design" (none is written).
      - Its users come with their steps: step 4's tests build certificates carrying every
        extension (the extensions' DER by this writer, signed by .NET), step 7 its OCSP requests.
   4. **X.509 whole.** Every extension of RFC 5280 4.2 read and checked for its syntax and
      criticality (basicConstraints, keyUsage, extKeyUsage, subjectAltName and issuerAltName in
      every GeneralName form - RFC 9549's and 9598's internationalized names included -
      nameConstraints, certificatePolicies, policyMappings, policyConstraints,
      inhibitAnyPolicy, the key identifiers, cRLDistributionPoints, authorityInfoAccess, the
      SCT list, noRevAvail: RFC 9608), RFC 9925's unsigned certificates, names and their
      comparison (7.1), and CRLs (5: the list, its entries, its and their extensions). A fuzzer
      per parser.
      - **4a, names** (done 2026-12-01): `asn1/x500.asm`. RFC 5280 7.1 has DirectoryString
        values compared by RFC 4518's LDAP StringPrep - a MUST, done in full rather than the
        ASCII-only folding OpenSSL and Chromium settle for: `httpasm_x500_prepare` runs its six
        steps (transcode: PrintableString, IA5String, UTF8String, BMPString, UniversalString,
        and TeletexString as ISO 8859-1, the RFC leaving it local; Map with RFC 3454 B.2's case
        folding; NFKC over Unicode 3.2; Prohibit: A.1, C.3, C.4, C.5, C.8, U+FFFD; bidi
        ignored; 2.6.1's insignificant spaces). NFKC by segments - each ends before a starter
        that is no pair's second, then canonical order by insertion and UAX #15's composition,
        Hangul by arithmetic - and an all-ASCII value (SSE2 finds one) mapped octet by octet,
        the generator having proven that shortcut exact. `httpasm_name_equal` compares Names RDN
        by RDN, an RDN's attributes as a set, values by their preparations (different string
        types alike), domainComponent by 7.3's ASCII-case-insensitive match (IA5String only:
        another encoding matches its own octets), identical octets at once;
        `httpasm_name_canonical` writes a DER Name whose octets are equal exactly for matching
        names (the trust store's index of step 6). Bounds, documented: 4,096 octets of a
        value's preparation (past it, or Undefined, a value matches its own octets - in both
        functions alike), 255 combining marks after a base, 64 RDNs and 64 attributes to an
        RDN in the canonical form.
        - The tables (`include/generated/ldapprep.inc`, 119 KB: two two-stage tries, the mapped
          sequences, the composition pairs, the ASCII map) are written by `specs/ldapprep.cs`
          from the pinned UnicodeData-3.2.0 and CompositionExclusions-3.2.0 (registry
          documents of a new kind, "data": pinned, no rows) and RFC 3454's own listings, which
          the registry now holds with RFC 4518 (50 rows; specs.cs's text extractor learned to
          start at section 1.1 when section 1 holds no paragraph). Proven before writing: RFC
          3454 A.1 is exactly Unicode 3.2's unassigned code points less the non-characters; RFC
          4518 2.2's lists are exactly 3.2's Cc and Cf, and Zs, Zl and Zp (ZERO WIDTH SPACE is
          Zs in 3.2: named apart), errata 860's FE00-FE0F applied; every code point reads back
          from the tables; NFKC by the tables equals .NET's on 200,000 strings over 3.2's
          repertoire (the five ideographs Unicode 4.0's Corrigendum #4 changed left out). CI
          runs `--check`.
        - Held to `tests/oracles/ldapprep.py`, RFC 4518 written again in Python over Python's
          own Unicode 3.2 (`unicodedata.ucd_3_2_0`) and stringprep tables: every code point
          below U+30000 and every 97th above (206,165 values), 44,000 random values in all six
          types, random octets, byte for byte. Two findings on the way: Python's
          `stringprep.map_table_b2` is not RFC 3454's B.2 - it derives B.3 from `str.lower()`
          of Python's current Unicode, case-mapping code points 3.2 left unassigned (U+023D)
          and to partners added later (U+10A0 to U+2D00) - so the oracle reads B.2 from the RFC;
          and a defect of ours, a SPACE before a combining mark (U+00B8's NFKC) parked its mark
          in the frame slot that held the next code point across a flush (its own slot now).
          `NameTests`: RFC 4518's examples, every refusal, every capacity, the segment bound;
          names against a model of 7.1 built on the oracle's answers (3,000 random near pairs:
          re-typed, re-cased, re-spaced, composed or decomposed, re-sorted, an RDN dropped),
          canonical forms equal exactly when the model matches, certificates .NET makes chained
          by issuer and subject (re-encoded too), every attribute type 4.1.2.4 names. 12
          mutations caught. `tests/fuzz/x500.c` (preparation in six types, two pairs of names
          per input) found in its first minute that RFC 4518's steps are not idempotent: U+0301
          "u" prepares to " " U+0301 "u ", and that SPACE, followed by a mark, is a character
          the second time - so the canonical form stores each preparation less its first and
          last SPACE, which prepares back to it exactly (the fuzzer checks that, and that every
          form is a name equal to its original); then 11.1 million inputs clean.
        - Against OpenSSL 3.0.13 from the octets to the verdict (`d2i_X509_NAME` twice, which
          canonicalizes, `X509_NAME_cmp`, two frees), 41 rounds: identical names 178 ns (44x),
          case and spaces 983 ns (8.1x), different names 856 ns (9.3x), non-ASCII 1.60 us (4.8x;
          ours matches them, OpenSSL's ASCII folding does not).
      - **4b, extensions** (done 2026-12-01): `asn1/x509ext.asm` (named apart from
        `tls/extensions.asm`: two `extensions.o` in one link). `httpasm_certificate_extensions`
        reads every extension RFC 5280 4.2 defines - the key identifiers, keyUsage,
        certificatePolicies, policyMappings, subjectAltName and issuerAltName,
        subjectDirectoryAttributes, basicConstraints, nameConstraints, policyConstraints,
        extKeyUsage, cRLDistributionPoints, inhibitAnyPolicy, freshestCRL, authorityInfoAccess,
        subjectInfoAccess - and the SCT list (RFC 6962 3.3), noRevAvail (RFC 9608), DelegationUsage
        (RFC 9345) and ocsp-nocheck (RFC 6960) into `httpasm_x509_extensions` (320 octets, struct
        id 47): which are present and which critical, the unknown ones counted and their critical
        ones apart (RFC 5280 4.2's reject is validation's, step 6), the values of basicConstraints,
        keyUsage, extKeyUsage's known purposes, policyConstraints and inhibitAnyPolicy, and where
        every other structure lies. Six readers walk those structures for steps 6 and 7 (ids 48-52):
        GeneralName in every form (RFC 9598's SmtpUTF8Mailbox a non-empty UTF8String; x400Address
        an ORAddress's shape; a name constraint's base may be an empty IA5 form, which admits every
        name of its form, as OpenSSL and Go read 4.2.1.10), GeneralSubtree (minimum and maximum
        refused), PolicyInformation (CPS and user notices checked to the last DisplayText, other
        qualifiers counted), PolicyMapping (anyPolicy refused), DistributionPoint (fields in order;
        not reasons alone; a relative name only without a cRLIssuer or with one of exactly one
        DN), AccessDescription. Refused besides what is not its syntax: every SEQUENCE OF the
        profile sizes 1..MAX left empty, an extension or a policy twice, keyUsage of no named bit,
        negative counts, anyPolicy with another qualifier, a critical certificatePolicies with a
        qualifier the library cannot interpret, RFC 9608's noRevAvail beside cA, CRL points, the
        freshest CRL or an OCSP responder (9608 3: the relying party MUST consider the
        certificate invalid). A named bit list keeping trailing zero bits (X.690 11.2.2 has DER
        drop them) is taken: CAs long wrote them, and trust stores carry such roots. Bounds,
        documented: twins are found by holding each identifier seen in the frame, so the work stays
        linear - 64 unknown extensions and 64 policies at most (a pairwise search over re-read
        elements, the draft's, would let a 16 MiB certificate of tiny extensions take hours).
        `asn1/x509.asm`: RFC 9925's unsigned certificates read with `HTTPASM_CERTIFICATE_UNSIGNED`
        in the certificate's new `flags` (its reserved field), id-alg-unsigned with parameters or
        a signature refused (9925 3.1's MUSTs); an empty issuer refused (RFC 5280 4.1.2.4).
        - `CertificateExtensionsTests` (13): what .NET's CertificateRequest writes (a CA and a leaf
          with every SAN form its builder makes) read to .NET's own decoding; each extension's
          content into its fields; every rule the profile refuses; every malformed part of every
          reader and every extension's parser, each one part away from a structure that reads;
          hand-made certificate structs (the function takes its certificate as untrusted too);
          twins, known and unknown; the bounds, with 2,000 extensions refused at the 65th; RFC
          9608's rules; RFC 9925's certificates; and the machine's trust store (Ubuntu's 140-odd
          roots) read and held to .NET's decoding of basicConstraints, keyUsage, the key
          identifier and extKeyUsage. 32 mutations caught. Found in review before the first run:
          the policy reader answered with the last notice number's length when a user notice
          carried a reference (its slot was reused: the length is kept apart now), and the twin
          searches.
        - `tests/fuzz/x509ext.c`: the extensions of every certificate the reader takes (every
          pointer inside the input, the counts and bits coherent, every recorded structure walked
          whole by its reader, RFC 9608's rules held) and every reader on the raw input, at every
          tier alike; seeded with every extension's shapes, RFC 9925's certificate and trust-store
          roots; 159 million inputs clean (a 30-minute campaign), 355 kept.
        - Against OpenSSL from the octets to the extensions known, 41 rounds: OpenSSL's
          `d2i_X509` (which decodes the key: in 3.0 through the provider decoders),
          `X509_get_extension_flags` (its cache: SHA-1 fingerprint, the main extensions decoded,
          subject against issuer) and `X509_free`; ours the same work (the certificate, its key,
          every extension, SHA-1 of the DER, the names compared). A TLS leaf 3.36 us (9.5x OpenSSL
          3.5.9, 43x 3.0.13), an intermediate CA 2.34 us (13.8x, 63x), a leaf of 100 DNS names
          8.11 us (7.3x, 22x), a root 1.57 us (18x, 90x). Measured on the way: a SAN dNSName's
          30 ns were 24 ns of the ASN.1 reader's IA5 check, octet by octet - the next commit's
          work.
        - **The reader's strings, 16 octets at a time** (the commit after 4b, `asn1/asn1.asm`'s
          `ha_asn1_chars`): the single-octet sets - IA5String, VisibleString, NumericString,
          PrintableString - decided by SSE2's signed compares per lane (an octet past 0x7F is
          negative, outside every range; PrintableString's letters folded onto a-z by OR 0x20,
          which lands nothing else there), whole vectors and then the string's last 16
          overlapping, a string under 16 as two overlapping halves of 8 or 4, or its first,
          middle and last octet under 4: no octet outside the string is read, so the guard-page
          promise holds. SSE2 is every tier's baseline, so one version serves all. UTF-8 passes
          its ASCII runs 16 or 8 octets at a time from a character's start (never while a
          continuation is due). Tests: every set at every length 1-48 with every edge octet of
          its ranges at every position (every value at the first, middle and last), 6,000
          random UTF-8 strings against .NET's strict decoder under DER and as BER segments, a
          character cut short by an ASCII run of every length; 12 mutations caught. A/B against
          4b over 3 processes, 41 rounds: the leaf of 100 DNS names 1.33x (6.14 us), the TLS
          leaf 1.05x, the intermediate CA 1.06x; name comparison 1.10-1.13x where values differ;
          non-ASCII names unchanged.
      - **4c, CRLs** (done 2026-12-01): `asn1/crl.asm`, and the CRL extensions in
        `asn1/x509ext.asm`. `httpasm_crl_read` checks a CRL whole in one pass - a lookup stops at
        its match, and must not answer from a list whose later entries are malformed:
        CertificateList and TBSCertList in order (version present only as v2; the inner
        algorithm the outer's octets, 5.1.1.2; a non-empty issuer Name, 5.1.2.3; thisUpdate,
        nextUpdate optional, by a certificate's Time rules through `ha_x509_time`, the certificate
        reader's time code made a shared function; revokedCertificates absent rather than empty,
        5.1.2.6; crlExtensions of one extension at least; extensions of a v2 CRL only), and every
        entry with its extensions: reasonCode a CRLReason of 0-10 but 7, invalidityDate a
        GeneralizedTime (never UTCTime: 5.3.2), certificateIssuer GeneralNames, each once; others
        counted, critical ones apart (5.3: such a CRL MUST NOT be used - the caller's decision, as
        the count says); 16 others an entry at most, twins found by holding identifiers.
        `httpasm_crl_cursor_init` and `httpasm_crl_next` walk the entries, each with its
        certificate issuer carried as 5.3.3 has an indirect CRL's (its own certificateIssuer, else
        the one before it, else the CRL's issuer). `httpasm_crl_extensions` reads
        authorityKeyIdentifier (the certificate's parser, its fields addressed from a base),
        issuerAltName, cRLNumber and deltaCRLIndicator's base (non-negative; 21 octets taken),
        issuingDistributionPoint (fields in order, BOOLEANs only as TRUE, at most one of its three
        scopes, not empty: 5.2.5), freshestCRL (no reasons or cRLIssuer, and none in a delta CRL:
        5.2.6), authorityInfoAccess (id-ad-caIssuers alone: 5.2.7), and refuses entries naming a
        certificate issuer in a CRL that is not indirect (5.2.5, 5.3.3). The distribution point
        name is one helper now (`ex_dp_name`), the certificate's DistributionPoint and the CRL's
        IssuingDistributionPoint reading it alike. Struct ids 53-56; the extensions' struct is
        `httpasm_x509_crl_extensions` (NASM's struc names are labels, and C's typedef names share
        the ordinary namespace: `httpasm_crl_extensions` is the function).
        - `CrlTests` (7): what .NET's CertificateRevocationListBuilder writes (an ECDSA CA's CRL:
          its key identifier, CRL number, times, five entries of four reasons) read to what was
          built; every shape (v1, no entries, no nextUpdate, 2050+ GeneralizedTimes, every
          CRLReason, invalidity dates, unknown entry extensions, serials of any sign, a 21-octet
          number); every refusal of the structure and of the CRL extensions; an indirect CRL's
          issuers carried through five entries, refused without the indirect scope; a 20,000-entry
          CRL walked; a hand-made CRL struct's extensions field taken as untrusted. 24 mutations
          caught (one survivor on the first run showed a vector refused for another reason: a
          distribution point of two empty names - now two names, the first good).
        - `tests/fuzz/crl.c`: the read at every tier alike, every pointer inside the input, the
          walk exactly the entries counted with the issuer carried, the extensions' rules held,
          and a cursor over the raw input; seeded with every shape and .NET's output.
        - Against OpenSSL from the octets to one serial's answer (`d2i_X509_CRL`,
          `X509_CRL_get0_by_serial`, which sorts on its first lookup; ours reads the whole CRL and
          walks to the last entry, its worst case), 41 rounds: 1,000 entries 212 us (4.8x OpenSSL
          3.5.9, 5.0x 3.0.13), 100,000 entries 21.4 ms (8.4x, 8.5x).
        - **No division left** (the commit after 4c): `ha_x509_time`'s leap days before a year,
          floor((y-1)/4) - floor((y-1)/100) + floor((y-1)/400), and this year's century test take
          reciprocal multiplications - (x * 5243) >> 19 and >> 21, exact for x = y - 1 in [-1,
          9998] (5243 / 2^19 overshoots 1/100 by 12 / (100 * 2^19): at most 0.0023 on x / 100,
          under the 0.01 a quotient's fraction leaves; year 0's floors of -1 give the days the
          truncating division gave) - where two idiv and a div stood, two times an entry; the
          reader's February-29th check decides a GeneralizedTime's leap year from its digit pairs
          (YY when not 00, else CC: 4 divides 100), no division, no branch; `cr_entry` zeroes its
          struct with five stores (an assembly-time assertion holds them to its 72 octets) rather
          than `rep stosq`'s microcoded start. `CrlTests.ReadsTheDatesOfEveryYear` reads every
          year 0000-9999 to the second against .NET's calendar (January's 1st, March's 1st,
          December's 31st, February's 29th in leap years: 32,425 entries, both Time types), and
          `Asn1Tests.TakesFebruaryTheTwentyNinthInLeapYearsOnly` the reader's leap rule for every
          year; 12 mutations caught - two only once `CrlTests.FillsEveryFieldOfTheEntryWhateverTheStructHeld`
          existed (the entry's dates, and its certificate issuer, left unzeroed: no test had
          handed `httpasm_crl_next` a struct of junk, which a stale issuer pointer then reads as
          the entry's own). `bench.sh ab b193fc47`, 3 processes: 1.11x at 1,000 and at
          100,000 entries (190.5 us and 19.5 ms: 5.4x and 9.8x OpenSSL 3.5.9); certificates
          unchanged. Still each entry read twice through the general reader (about 865 cycles an
          entry): an entry-shaped fast path and the lookup by serial are step 7's.
   5. **PKCS#12** (done 2026-12-01). RFC 7292's PFX and RFC 5958 3's encrypted keys, opened with a
      password and handed over as PEM's are (the key as `httpasm_private_key_load` prepares one, the
      certificates' DER leaf first as `httpasm_pem_certificates` lists a fullchain.pem's), for any
      configuration's init. Three files:
      - `crypto/pkcs12kdf.asm`: Appendix B's KDF under its seven hashes (SHA-1, SHA-224, SHA-256,
        SHA-384, SHA-512, SHA-512/224, SHA-512/256: `httpasm_pkcs12_kdf`), one instance a hash by
        macro so every move unrolls; the first hash is D || I's whole blocks and one constant padding
        block, every later one a single compression of the digest in its padded block (PBKDF2's
        way, from the hash's own initial state), I's update one adc chain a block; and PBKDF1 under
        SHA-1 for PBES1 (`httpasm_pbkdf1_sha1`). Constant time in the password and salt.
      - `asn1/pbe.asm`: the password's two forms - its UTF-8 octets for PBES2, PBES1 and PBMAC1
        (RFC 9879 6), RFC 7292 B.1's BMPString for Appendix B (`httpasm_pkcs12_password`: UTF-16BE
        and 00 00, a surrogate pair past U+FFFF, every text that is not UTF-8 refused and the output
        wiped; branches only on the characters' lengths) - and an empty password tried as the
        terminator, then as no octets (OpenSSL's NULL password); MacData verified before anything is
        decrypted: RFC 7292's HMAC under Appendix B's key, or PBMAC1 (keyLength required, 20 to 64
        octets; macSalt and MacData's iterations ignored, 4-2.1.3/4); every scheme writers used:
        PBES2 (PBKDF2 under RFC 8018's seven PRFs with AES-128/192/256-CBC, 3DES, DES or RC2 by its
        RC2ParameterVersion), RFC 7292 C's PBEs (3DES of three keys or two, RC2-128 and -40), PBES1
        under SHA-1 (DES, RC2-64); RC4, PBES1 over MD2 or MD5, scrypt, RC5, an otherSource salt and
        the public-key modes answer -4. The work a file may ask for is bounded: each derivation adds
        iterations x output blocks, refused (-5) before the excess is spent (default 4,000,000), and
        a product or total past 2^64 is refused, never wrapped (a hostile file names its own counts).
        `httpasm_private_key_load_encrypted` opens an EncryptedPrivateKeyInfo, DER or PEM (other
        blocks before it passed over), and loads an unencrypted key as the loader does.
      - `asn1/pkcs12.asm`: `httpasm_pkcs12_load` reads the PFX in BER (Windows, macOS and Java
        write indefinite lengths and constructed strings), the AuthenticatedSafe's data and
        encryptedData (RFC 5652 8's versions, unprotectedAttrs), every bag - keyBag and
        pkcs8ShroudedKeyBag (the first key loaded, later ones counted), certBag's X.509 certificates
        (copied into the caller's room), CRL, secret, SDSI and unknown bags skipped and counted,
        safeContentsBag followed four levels deep - and orders the certificates key-first: the leaf
        (its public key the key's, a localKeyId match preferred), its issuers by RFC 5280 7.1's name
        comparison (16 at most), then the rest in the file's order. The room (3 x the file) holds the
        certificates and two work areas; both areas, the context and the frame's key room are wiped
        before it returns, whatever it answers.
      - `Pkcs12Tests` (26): the KDF against OpenSSL's own outputs (11 vectors) and a model of the
        RFC (700 random cases, and I of no blocks under every hash past its first round), PBKDF1,
        the BMPString of all 1,112,064 scalars and every form of text that is not UTF-8; what .NET
        exports; every scheme in DER and BER; every MAC (RFC 9879's rows proven, including a macSalt
        other than the KDF's or empty, MacData counts of 0 and 2^31 - 1, and SHA-3, scrypt, MD5 and
        RIPEMD-160 refused); RFC 9879 Appendix A's six files read from the pinned RFC; 22 files
        OpenSSL 3.0 and 3.5, Windows and Java wrote; the chain's order; every bag; the work bound;
        the MAC's requirement; both empty-password forms; the room and arrays; encrypted keys of
        .NET, OpenSSL and every scheme; and three structure-aware sweeps (`DerMutations`, M2's
        mutator, given an extended mode: each element also retagged, cut, grown or emptied, an
        INTEGER at the edges the parsers judge, an OCTET STRING past every bound or in BER's
        constructed form, an identifier swapped for each one the reader knows) - 10,348 mutants of
        what the MAC covers (each MACed as it is, so the refusals are the structure's), 4,220 of the
        MacData and the whole file, 4,254 of encrypted keys under every scheme: every answer one the
        header documents, the key zeroed on every refusal, each mutant before a guard page. 29
        mutations caught. Found on the way: an indefinite-length element's start was off by its two
        end-of-contents octets (`P12_WHOLE`, `PB_WHOLE`); BER's constructed OCTET STRINGs were refused
        at seven sites; a SafeContents' start was compared with a register the reader had clobbered;
        and lld refused a table of function addresses in a shared library's read-only data (the KDF
        dispatches by a compare chain, the HMACs by direct calls).
      - Constant time (`tests/native/ct.c`'s `pkcs12()`): the password's forms over every shape of
        text, the KDF under every hash and purpose, PBKDF1, and both loaders over every fixture with
        the password alone secret (so the MAC's key, every decryption's key and IV, every plaintext
        and the key loaded are too) - clean at every tier. Two declassifications in
        `asn1/pkcs12.asm`, each shown needed (without them memcheck reports the certificate reader
        and the localKeyId comparison): a certificate bag's DER (a certificate goes to every peer)
        and a bag's localKeyId (a label pairing a certificate with its key).
      - `tests/fuzz/pkcs12.c`: both loaders at every tier on the input's file, its first octet
        choosing one of eight passwords and the no-MAC flag, and `httpasm_pkcs12_password` over the
        input against a reference; 108 seeds (the fixtures, RFC 9879's vectors, the factory's every
        scheme, MAC, bag and encoding at one iteration); 3.3 million inputs in 30 minutes, no
        finding, 459 kept as the corpus.
      - The coverage gate: closed by the sweeps (byte flips had left every refusal behind the MAC
        unreached); 13 markers listed unreachable, each with its proof (the primitives' refusals
        the callers' checks exclude, the PEM walk the key loader already made, the records' bound).
        It also showed step 4c's CRL code short of its gate (17 markers): `CrlTests.RefusesEveryMalformedElement`
        (5,638 mutants of three CRLs and of a struct's extensions field; a CRL that reads never
        fails its walk) and the unknown-extension bound (64 read, the 65th refused) close it.
      - Against OpenSSL from a file's octets to its key and certificates (`d2i_PKCS12`,
        `PKCS12_parse`), 41 rounds: OpenSSL 3's default file (AES-256, a SHA-256 MAC, 2,048
        iterations, three certificates) 657 us - 1.58x OpenSSL 3.5.9, 3.66x 3.0.13; 1.1's legacy
        file (3DES, RC2-40, SHA-1) 771 us (1.73x, 3.24x); Windows' (3DES, SHA-1, 2,000) 866 us
        (1.65x, 2.77x); PBMAC1's 782 us (1.57x; 3.0 has no PBMAC1); Appendix B's KDF alone (SHA-1,
        2,048 iterations, 24 octets) 240 us (1.51x, 2.00x); an encrypted PEM key (PBES2, AES-256,
        HMAC-SHA512) 1.01 ms (1.25x, 2.01x). The best tier's lead over v1 - 3.5x on SHA-256's
        files, 2.3x on SHA-1's - is the SHA extensions'; SHA-512 has none on this CPU (1.16x). Each
        derivation is one serial chain of compressions (about 64 ns a SHA-256 compression with
        PBKDF2's bookkeeping): the next lever is a file's independent derivations - its MAC's and
        each encryption's - run interleaved, two or three chains in flight on one core.
   6. **Validation.** RFC 5280 6's path validation (signatures under every scheme the engine
      verifies, validity, basicConstraints and pathLen, keyUsage, name constraints in every
      form, policies by RFC 9618's graph with mappings and inhibits, extKeyUsage), path building
      from what the peer sent and the trust anchors (AKI/SKI and names, several candidates,
      loops refused), RFC 9525's service identity (DNS-IDs with its wildcard rule, IP-IDs; no
      CN), and the trust store (PEM bundles, the system's: /etc/ssl/certs and its kin). The
      engines validate when the caller asks (a configuration's trust store): the caller's
      decision of M2 becomes the library's. In seven parts, each committed behind its gates:
      6a the signatures, 6b the trust store, 6c path validation, 6d path building, 6e service
      identity, 6f the engines validating (with their alerts), 6g x509-limbo and the differential
      against OpenSSL's `verify`.
      - **6a: signatures** (done 2026-12-01). `asn1/certsig.asm`: `httpasm_signature_verify` (any
        structure signed under an X.509 AlgorithmIdentifier - a certificate, a CRL, step 7's OCSP
        responses - by a key `httpasm_public_key_read` prepared) and `httpasm_certificate_verify`
        (a certificate's signatureAlgorithm over its tbsCertificate; an RFC 9925 unsigned
        certificate answers -1: never in a path). ECDSA under any curve with any SHA-2 hash (X.509
        pairs them freely: a P-384 CA signing with SHA-256 verifies), parameters absent (RFC 5758
        3.2), the ECDSA-Sig-Value read strictly in DER into r || s; PKCS #1 v1.5 under SHA-256,
        -384 and -512 with NULL or absent parameters (RFC 4055 5: both accepted), its DigestInfo
        compared whole, under an rsaEncryption key only (an id-RSASSA-PSS key signs PSS alone,
        4055 1.2); RSASSA-PSS with its parameters required and read whole in DER - each field at
        most once and in order, every default recognized written out or left out, SHA-256/384/512
        with MGF1 over the same hash, any salt the modulus holds, trailerField 1 - and an
        id-RSASSA-PSS key's parameters binding the signature's (RFC 9846 4.3.3: the identical hash
        and salt length; a key without parameters takes any); Ed25519 and Ed448 (parameters
        absent: RFC 8410 6). SHA-1 in any role (sha1WithRSAEncryption, ecdsa-with-SHA1, PSS's
        defaults), MD2, MD5, SHA-224, the SHA-512 truncations, SHA-3's, DSA, MGF1 over another
        hash and every unknown identifier answer -4, "not verified", apart from -1's "invalid":
        RFC 9155 and RFC 9846 4.2.3 retire SHA-1 signatures, and a chosen-prefix collision forges
        a certificate's (RFC 4055 3's MUST that a PSS validator take SHA-1 is the one row this
        departs from: `specs/deferred-m2.tsv` records it as a design choice). Signatures and keys
        are public: no constant-time requirement, and none of the code holds a secret.
      - `CertificateVerifyTests` (8 tests, one a theory over 16 Wycheproof files): what .NET signs
        (ECDSA on P-256, P-384 and P-521 under each SHA-2 hash, PKCS #1 and PSS under each)
        verified under the issuer's key, refused under another and with one bit of the TBS or the
        signature changed; 15 certificates OpenSSL 3 signed (`data/certsig/make-openssl.sh`: the
        curves with their own hashes and crossed ones, RSA of 2,048 to 4,096 bits, PSS with salts
        of 0, 32 and 64 octets and under an RSA-PSS key, Ed25519, Ed448, and a SHA-1 one that
        answers -4); the library's own EdDSA signatures; Wycheproof's 5,038 ECDSA, PKCS #1 and PSS
        tests read through AlgorithmIdentifiers (rsa_pss_misc's SHA-1, SHA-224 and mixed pairings
        answer -4, valid ones included); every PSS parameter set (salts from 0 to the longest the
        modulus holds, defaults written out, hashes without NULL, keys with and without
        parameters); 22 algorithms refused as not verified and 49 rule breaks refused one by one
        (parameters an algorithm forbids or lacks, BER, PSS fields out of order, twice, malformed
        or followed by more, a negative or nine-octet salt, trailerFields 0, 2 and 256, keys of
        another kind, ECDSA-Sig-Values that are not DER); two structure-aware sweeps
        (`DerMutations`: 458 mutants of an ECDSA signature and of a PSS AlgorithmIdentifier - no
        mutant verifies unless .NET's reader reads it as the same parameters); and the machine's
        trust store, every self-signed root verifying under its own key (117) or naming SHA-1 (3).
        40 rows of RFC 8017, 4055, 8410, 9155, 9846 and 9925 proven; the 11 rules of
        `deferred-m2.tsv` they settle left it (75 rules still defer to M3), and RFC 4055 3's CA
        issuance rules became the caller's (the library issues no certificates).
      - Mutation testing (`certsig.asm`, each check removed or inverted): 17 mutations, all
        caught - one, the PSS key's hash compare, only after a case was added in which a
        signature's salt matches the key's and its hash does not (the salt compare had masked it).
      - `tests/fuzz/certsig.c`: a SubjectPublicKeyInfo, an AlgorithmIdentifier, a signature and
        the signed octets cut from the input, each before a guard page, at every tier (every
        tier's answer the same, and only 0, -1 or -4), and `httpasm_certificate_verify` on the
        signed octets when they read as a certificate; 79 seeds (`WritesTheFuzzersSeeds`: each
        algorithm's valid signatures and their refusals); 7.4 million inputs in 30 minutes, no
        finding, 321 kept as the corpus.
      - The coverage gate: every block, and every branch edge but one - a PSS hash numbered past
        SHA-512, which the hash recognizer never answers (listed unreachable: the compare keeps
        the range closed for a recognizer that grows, since the digest routine would take an
        unknown code for SHA-256's).
      - Against OpenSSL (`rivals/certificate_verify/*`, 41 rounds; its `X509_verify` on the
        `d2i_X509` object under `X509_get0_pubkey`'s key, ours on a read certificate and key,
        both hashing the TBS each call): ECDSA P-256 57.5 us (1.54x OpenSSL 3.5.9, 1.72x 3.0.13),
        P-384 231 us (3.50x, 3.32x), P-521 315 us (5.92x, 2.16x), RSA-2048 PKCS #1 17.1 us
        (1.42x, 2.02x), RSA-4096 74.9 us (1.20x, 1.38x), RSA-2048 PSS 28.6 us (1.46x, 1.92x),
        Ed25519 44.9 us (2.67x, 2.99x), Ed448 188 us (1.27x, 1.37x). The best tier's lead over v1
        (paired): RSA's 2.3-2.4x (v3's Montgomery loops, mulx on two carry chains), P-521's 1.8x,
        P-384's 1.3x, Ed25519's 1.1x; P-256 and Ed448 within the noise of v1.
      - **6b: the trust store** (done 2026-12-01). `asn1/store.asm`: a store in the caller's room
        (`httpasm_trust_store_room` sizes it exactly for n anchors of d octets of DER: 2,816 octets
        an anchor, the DER, an index of one bucket per 4 KiB of room, the alignments), each anchor
        read and prepared once when added - the certificate read, its extensions read, its key
        prepared, so path validation never parses an anchor again - and indexed by the XXH64 of
        its subject's canonical form (`httpasm_name_canonical`, step 4a). A search
        (`httpasm_trust_store_query`, `_next`) hashes the issuer name's form once and compares
        the bucket's anchors of the same hash by their octets (identical ones are the same Name),
        else by `httpasm_name_equal`: another string type, case or spacing finds the same
        anchors, and a hash collision never answers. `_add` copies one certificate (1 added; 0
        held already; -1 no anchor - it does not read, an extension breaks its syntax, its key is
        of no kind the library verifies with, its subject's canonical form passes 8 KiB; -2 the
        room is full). `_add_pem` takes a bundle all or nothing: each block is measured first and
        only a certificate's decoded, straight into the room, so a private key in the same text
        never lands there; "TRUSTED CERTIFICATE" blocks (OpenSSL's trust settings ride after the
        certificate: taking it without them could trust what they forbid) and certificates that
        are no anchor are counted in `skipped`; a malformed block or a room that runs out unlinks
        what the call added, last first, and restores the counts. An RFC 9925 unsigned
        certificate is an anchor: an anchor's own signature is never checked (9925 5). Searches
        run on any threads at once, adds alone. `trust.asm` (the outer library): stores read from
        files, allocated to fit them in one malloc - `httpasm_trust_store_load` (PEM files and
        directories: a directory's entries read as files, its hidden files, links to directories,
        unreadable or malformed files and paths past 4,095 octets left out, a named file that
        does not read or is malformed failing the load), `_load_first` (SSL_CERT_FILE, else the
        first of a list of bundles that reads; then SSL_CERT_DIR's directories, else - only
        without a bundle - the first of a list of directories that opens; secure_getenv, so a
        setuid program ignores them; a malformed bundle trusts nothing) and `_load_system`
        (`_load_first` over Go's list: Debian's, Fedora's, openSUSE's, OpenELEC's, CentOS's and
        Alpine's bundles, then /etc/ssl/certs and /etc/pki/tls/certs). Each file is measured as it
        lands, so the store's room is exact and the text is bounded (64 MiB: past it -5).
      - `TrustStoreTests` (11): the structures' sizes (struct ids 58-60); the room at every
        alignment (n of 0, 1, 3, 40 anchors exactly, then -2; a slot without room for the DER and
        no slot at all; each of the size's five additions overflowing to SIZE_MAX); init's
        refusals; every key kind an anchor (.NET's RSA and curves, OpenSSL's PSS and Edwards
        fixtures, an unsigned certificate, a broken self-signature), the DER the store's own copy,
        the anchor's key verifying a child; every refusal leaving nothing (no certificate, a cut
        one, basicConstraints twice, brainpoolP256r1, a 9,000-character subject, 65 RDNs);
        add_pem's all or nothing (a malformed block, a room run out: the store's fields and the
        octets of its index, DER and anchors compared before and after), its labels (a private
        key's octets nowhere in the room, CRLs, certificate requests, TRUSTED CERTIFICATE); the
        search (the same octets, another string type, case and spacing, the same length with other
        octets, two anchors of one subject, none, not a Name, a name past 8 KiB); 300 anchors in
        256 buckets, each found by its own subject, and two certificates differing only in their
        serial; the loaders over files, directories, links, odd paths and a 64 MiB file; load_first
        over its lists and both variables; and the machine's bundle (every certificate an anchor,
        none skipped, each found by its subject). tests/native/faults.c gained the trust stores'
        loads as a step of its scenario: every allocation failed in turn, and openat, read and
        getdents64 failed for good and one call at a time (EINTR's retries among them).
        Mutation testing: 14 mutations of store.asm and trust.asm, 13 caught - one, add_pem's
        refusal restoring the skipped count, only after the test held a TRUSTED CERTIFICATE
        before the damage - and one equivalent (a query past 8 KiB hashed anyway finds
        nothing, as it must). The coverage gate: store.asm and trust.asm whole but four
        listed markers - the decode of a block the same pass measured, add_pem's refusal over a
        text whose every file was measured, and a 64-bit hash collision (rare).
      - `tests/fuzz/store.c`: the input a PEM text in a room of its first octet's pages (so small
        rooms run out mid-text), added twice (the second adds nothing), then as one DER; on every
        refusal the store's fields and room exactly as before; every anchor found by its subject
        and every answer matching; every tier's anchors the same. 12 seeds; 7.7 million inputs
        in 30 minutes, no finding, 356 kept as the corpus.
      - Against OpenSSL (`rivals/trust_store_load`, `_find`, 41 rounds, the system bundle of 120
        certificates): the load 5.67 ms (1.41x OpenSSL 3.5.9, 5.49x 3.0.13), a search 922 ns
        (5.8x 3.5.9's decode and search from the same DER, 6.5x 3.0.13's). The load's time is the PEM reader's (73%: each block measured,
        then decoded, by the constant-time base64 decoder at about 80-150 MB/s): the next lever is
        that decoder vectorized; a search is mostly the issuer name's canonical form (1.2 us of
        it, where OpenSSL's decode makes its canonical encoding).
      - **6b's lever: the PEM reader vectorized** (done 2026-12-02). `asn1/pem.asm`'s two passes
        over the base64 text have a second version, v2 (SSSE3, POPCNT), picked once per call:
        sixteen characters a step while every one is base64 or whitespace, their classes by
        signed compares of the ranges (two 16-bit masks: the layout, public by design). Pass 1
        counts the base64 ones (popcnt) and keeps the last one's offset, whose six bits the pad
        bits' check needs (taken once, by v1's PEM_CLASS). Pass 2 takes every character's six
        bits at once (Mula and Lemire's offsets by the high nibble, '/' moved to an index of its
        own), moves each half's base64 values to its start by pshufb with indexes from a table
        read at the half's mask (256 rows of 8: an address from the public layout, never from a
        value), stages them in order in the frame, and turns every sixteen staged values into
        twelve octets (pmaddubsw, pmaddwd, pshufb). A step holding a pad, the END line's "-" or
        any other octet, and the last fifteen characters, are v1's from the step's start: the
        counts, the pads' rules and the final quantum stay in one place. The stage (a key's
        six-bit values) and xmm0-4 are wiped on every way out. *Proven by*
        `PemTests.JudgesEveryOffsetOfALongBody` (a 200-octet block with damage at every offset -
        octets outside every class, the octet just past each bound of v2's ranges, a lone "-", a
        pad before more base64 - refused, and whitespace of each kind there decoded) with the
        reader's other tests at v1, v2 and v3; `tests/native/tiers`'s new pem_read (2,000 texts
        of 0 to 3,000 octets in every layout - lines of 1 to 80 characters, LF or CRLF, runs of
        whitespace anywhere, pads or none, no break before the END line - a quarter of them
        damaged at the classes' edges, each against the guard page and read with four rooms:
        every tier's answer, block and octets v1's, the undamaged ones' octets their DER);
        `tests/native/stack.c`'s new residue check (the RSA key's PEM read on a painted stack at
        v1 and the best tier: none of its 1,454 six-bit values left in eight in a row; a control
        that leaves 32 is seen); the constant-time check (v1, v2, v3: no secret reached a branch,
        an address or a system call); `tests/fuzz/pem.c` (38.4 million inputs in 30 minutes, its
        model at every tier: no finding; 168 kept as the corpus); mutation testing (16 mutations
        of the v2 code, all caught - two only once `JudgesPadBitsInAStepTakenWhole` and the
        in-place damage existed: the last character's value never taken from v2's steps, and the
        'Z' bound taking '[' to '_' in, which an inserted octet's count refused anyway); and the
        coverage gate (v2's every block and branch side, the step of whitespace alone once the
        long-body test inserted a 20-character run). Against OpenSSL's
        PEM_read_bio (41 rounds): a certificate (the bundle's first) 3.78 us, 5.0x 3.5.9 and 5.2x
        3.0.13; an RSA-2048 key 2.07 us, 5.1x and 5.6x - 11-14x v1, which is unchanged (the A/B
        against the commit before, three processes unanimous). The trust store's load of the
        system bundle follows: 1.48 ms, 5.4x 3.5.9 (it was 1.41x) and 21.7x 3.0.13, 3.6-3.7x the
        commit before; its largest part is now the anchors' RSA keys' preparation (0.8 ms).
      - **6c: path validation** (done 2026-12-02). `asn1/path.asm`: `httpasm_path_validate`
        (RFC 5280 6.1 over a path from a trust store's anchor: the certificates in TLS's order,
        options of a time, initial-explicit-policy, -policy-mapping-inhibit and -any-policy-inhibit,
        a purpose and a user-initial-policy-set; the answer an error of twenty and the certificate
        it names, and on success the user-constrained policy set) and `httpasm_path_work` (the
        caller's room: 70,720 octets and 512 a certificate - nothing allocated). Each certificate
        is read, its issuer compared with the name above (7.1), its signature verified by the key
        above (6a: SHA-1 and the rest refused as ALGORITHM, not SIGNATURE), its validity held; a
        critical extension the library does not process refuses it; every certificate that issues
        another must be a v3 CA by basicConstraints, keyCertSign where it has keyUsage, within every
        pathLenConstraint (self-issued CAs not counted); and the purpose asked holds of the end
        entity's extKeyUsage and every CA's that has one. Name constraints are held CA by CA -
        each certificate's names against each CA above it, which gives RFC 5280's intersection of
        permitted and union of excluded subtrees without building a set - over dNSName (labels on
        the left, a leading "." for below only), rfc822Name (mailbox, host, domain), the URI's host
        (a URI whose host is no domain name refusing its certificate under URI constraints, as
        4.2.1.10 says), iPAddress (address and mask, one family) and directoryName (the base's RDNs
        beginning the name's, compared as canonical forms), the subject's emailAddress when there is
        no subjectAltName; the forms it cannot compare refuse the path where a CA constrains them
        (NAME_FORM). Policies are RFC 9618's graph: a node is its valid_policy and flags, its
        expected_policy_set computed from its certificate's mappings when asked, its parents never
        stored (a node made through the anyPolicy node above says so; every other node's parents
        are the nodes expecting its policy), each depth a contiguous range of the pool - so the
        graph is linear, mappings, deletion, pruning and the three inhibitors included, and the
        output is the set alone (9618 4.2). Beyond 6.1, as validators practice it: the anchor's
        own validity, basicConstraints, keyUsage, name constraints, extKeyUsage and critical
        extensions held (HTTPASM_PATH_ANCHOR_AS_GIVEN reads 6.1 to the letter), a CA's extKeyUsage
        restricting the purpose, a certificate twice refused (6.1's MUST NOT). Bounds: 32
        certificates, 2^20 name comparisons, 1,024 policy nodes, 8 KiB canonical names - WORK past
        any, never a guess. *Proven by* `PathTests` (33: every rule broken and kept, each error
        named by its certificate; name constraints in every form, list and position - the anchor's,
        a CA's own names, self-issued CAs, the comparison bound; policies by hand-computed RFC 9618
        graphs - assertions, anyPolicy, the user's set, mappings through a node and through the
        anyPolicy node, inhibited mappings, requireExplicitPolicy at each distance, inhibitAnyPolicy
        and self-issued CAs, the graph's bound while it grows, expands and maps; built by `Pki`, a
        test PKI over .NET's CertificateRequest with raw DER for the extensions .NET lacks);
        the coverage gate (PathTests at v1-v3: every block of `path.asm`, every branch edge but 18
        listed - re-reads of DER a reader checked before, a length guard its callers keep, the
        set's entries that the node bound keeps from filling); mutation testing (39 mutations: 38
        caught - one only once a dNSName equal to a leading-dot base was tested, one by the test
        host's crash when a loop ran past its first slot - and one equivalent, the v3 check before
        cA, which only a v3 certificate can carry); `tests/fuzz/path.c` (new: the input's
        TBSCertificates signed by the harness under one Ed25519 key, so mutations reach past the
        signatures to the names, constraints and policies; every tier's verdict the same, a valid
        path still valid with the anchor as given: 23.2 million inputs in 30 minutes, no finding,
        376 kept as the corpus);
        `tests/native/stack.c` (9,096 octets deep: every smaller stack faults in its guard).
        Against OpenSSL's `X509_verify_cert` from the same DER (41 rounds): an ECDSA chain (P-256
        leaf and CA under a P-384 root) 439 us, 3.5x 3.5.9 and 4.6x 3.0.13; an RSA chain (2048-bit
        under a 4096-bit root) 135 us, 2.1x and 5.4x - the two signatures are nearly all of it.
      - **6d: path building** (done 2026-12-02). `asn1/chain.asm`: `httpasm_chain_verify` (from a
        certificate_list as TLS delivers it - the end entity first, the rest in any order,
        extraneous ones among them: RFC 9846 4.5.1 - to an anchor of a trust store, every
        prospective path validated by 6c under the caller's options; the answer the path found -
        its received indices from the end entity up, its anchor, the validation's policy set - or
        why none is valid) and `httpasm_chain_work` (the caller's room: 71,808 octets and 1,664 a
        certificate up to 32, 512 a certificate past it - nothing allocated). RFC 4158's forward
        search, depth-first: at each top the store's anchors of its issuer's name first, then the
        received certificates of that subject, each searched above before the next. Candidates
        are sorted by 4158 3.5 - key identifiers (equal, unknown, different: they sort, never rule
        out, 3.5.12's NOTE), the time within the validity, the ability to issue (a v3 cA,
        keyCertSign, no unknown critical extension, the purpose; for an anchor its own checks,
        none when taken as given) - so the first path that reaches an anchor is the most plausible,
        and a candidate that cannot be valid is tried last: its error is the answer when nothing is
        valid (3.5.4's NOTE); else LENGTH when a path was cut, else UNTRUSTED naming the
        certificate whose issuer was found nowhere, at the deepest place. Loops by 4158 5.2's pair -
        the subject (7.1), subjectAltName and key - the anchor's included; a repeated DER passed
        over; unreadable and RFC 9925 unsigned extras extraneous; the end entity's own DER in the
        store trusted as itself (validated as given: OpenSSL's and Go's chain of one, checked as an
        end entity). Each received name is canonicalized and hashed once, with the store's index
        hash (`ha_trust_store_seek` searches the store by it), so a step costs a 64-bit comparison
        a certificate. Bounds: 64 certificates a list (x509-limbo's BetterTLS path building sends
        36: a first bound of 32 would have refused its valid cases), 32 a path (6c's; a candidate
        that would make a longer one is cut), 128 certificates in the paths validated (a signature
        each at most: the search's dominant cost), 1,024 steps - WORK past either. *Proven by*
        `ChainTests` (24: every order of a list, every length to 32 and a path of 34 cut - with and
        without a shorter way -, the answer when nothing is valid, backtracking through
        cross-certificates and Let's Encrypt's 2021 shape, each sorting rule proven by the
        validations a search makes, loops by each field of the pair, the end entity trusted as
        itself, extraneous certificates, names by 7.1 and past 8 KiB, the options each validation
        takes, both bounds exactly at and one past their limits, anchors of one name past a chunk,
        a room at any alignment, one store searched from eight threads); the coverage gate (every
        block of `chain.asm`, every branch edge but 3 listed: an XXH64 collision, and the
        validation's -2 twice, which the arguments' checks keep unreachable); mutation testing (49
        mutations of `chain.asm` and the seek, every rule broken in turn: all caught - three tests
        were added on the way, for the subjectAltName in the pair, a failing CA's repeats and the
        anchor's index in a list with extras); `tests/fuzz/chain.c` (new: the harness signs, as
        path.c; every tier's answer the same, the path found valid again by 6c directly, and
        whether a path exists the same with the list reversed: 25 million inputs in 17 minutes -
        counted, since WSL's wall clock stepped back and ended timed runs early - no finding, 354
        kept as the corpus; its first run found a bug in the harness itself, a list past its
        arrays); `tests/native/stack.c` (9,240 octets deep); and x509-limbo's path building cases
        run through it before the commit (bettertls::pathbuilding, pathological, pathlen, cve,
        rfc5280::chain: all 56 valid ones build their path - the 64-certificate bound came from
        there - and the 4 invalid ones that pass, none for path building, are 6g's list). Against
        OpenSSL's `X509_verify_cert` over the same list - its own chain building - (41 rounds): the
        ECDSA chain 288 us, 3.1x 3.5.9 and 4.0x 3.0.13; the RSA chain 94.6 us, 1.9x and 4.5x -
        about 5 us over the validation (282 us and 88.8 us in the same runs).
      - **6e: service identity** (done 2026-12-02). `asn1/identity.asm`: whether the end entity
        names the server the client meant to reach (RFC 9525). `httpasm_identity_dns` (a DNS-ID
        against subjectAltName's dNSNames: label by label, ASCII case ignored, an absolute name's
        trailing "." left out on either side; the wildcard as 9525 6.3 has it - "*" the whole of
        the left-most label, once, standing for exactly one label - and nothing else: a partial
        label ("ba*.example.com"), a "*" further right or inside an A-label make the dNSName
        invalid, ignored; a wildcard over a single label ("*.com") is refused, as no CA may issue
        one; a reference must be a name in RFC 1123's preferred syntax - LDH labels of 1 to 63
        octets, 253 in all, the last not all digits, so "8.8.8.8" is never a host name - its
        U-labels the caller's to turn into A-labels), `httpasm_identity_ip` (an IP-ID octet for
        octet: no network matching; an IPv4-mapped address is another address),
        `httpasm_identity_host` (RFC 9110 4.3.4's choice from a URI's host: a literal IPv4 or IPv6
        address - bare, or in brackets - is an IP-ID, any other host a DNS-ID) and
        `httpasm_ip_parse` (RFC 3986's IPv4address and IPv6address: no leading zeros, no
        inet_aton shorthands, no zones; never a write past the address's 16 octets). The subject's
        common name is never read (9525 2, 9110 4.3.4: a CN-ID MUST NOT be used): a certificate
        without subjectAltName names no service. And a fix to 6c that the identity work found:
        CVE-2025-61727's shape (x509-limbo's cve::cve-2025-61727 - a CA excluding
        bar.example.com, an end entity for *.example.com, the client asking for bar.example.com -
        which 6c had validated): a wildcard dNSName is now held to every excluded subtree it may
        stand for (an excluded base one label longer than the wildcard's rest), as Go's fix
        holds it; RFC 5280 and RFC 9525 together leave the case open, and the defensive reading
        refuses. *Proven by* `IdentityTests` (7: names label by label in every case, the
        wildcard rule's every position and count, the common name never used, references that
        are no names, addresses octet for octet, the address parser against .NET's - 19 texts
        taken, 37 refused, 16 canary octets past the address checked on every call - and the
        host's choice) and `PathTests`' wildcard-under-exclusion test (16 cases); the coverage
        gate (every block and branch edge of `identity.asm` but 1 listed, an empty name no caller
        passes - names that do not read, which `httpasm_certificate_extensions` never hands over,
        end the search: the fuzzer reaches them and a test does, after CI run 46808811436 found
        them listed as unreachable);
        mutation testing (36 mutations, 31 of `identity.asm` and 5 of the 6c fix: all caught - two
        after tests were added, the address parser's room check, whose loss wrote two octets
        past the address while the answer still said -1, and the fix's wildcard check);
        `tests/fuzz/identity.c` (new: every tier's answers the same, case and an absolute name's
        dot changing nothing, a match only where the rule allows one, the IP-ID computed apart,
        the address parser against glibc's inet_pton on both families - glibc refuses an IPv4
        octet's leading zero too - and the host's choice: 100 million inputs in 14 minutes,
        counted, no finding, 323 kept as the corpus); and x509-limbo with every case's expected_peer_name checked
        through `httpasm_identity_host` after the path: all 932 valid cases' names match, and the
        check turns 2,814 invalid cases that 6d's probe let through (BetterTLS's name constraint
        cases, webpki's SAN mismatches and wildcard rules, RFC 5280's underscore and an address in
        a dNSName) into failures; 65 remain, none of them identity's - 15 CRLs (step 7), 27 CA/Browser
        Forum profile rules (the common name's consistency with the SANs, key sizes, EKU
        pedantry, a CA certificate as the leaf), 21 pedantic RFC 5280 rules, 2 maximum depths:
        6g's list. Against OpenSSL's `X509_check_host` and `X509_check_ip_asc` over the same
        leaf (41 rounds; a leaf of two dNSNames): a name it holds 146 ns, 4.1x 3.5.9 and 4.4x
        3.0.13; a name it does not hold 117 ns, 5.0x and 5.2x; an IPv6 literal 71 ns, 8.4x and
        8.8x - the same code at every tier (names of 11 to 17 octets: nothing to vectorize). The
        next lever, if one is ever wanted (a handshake costs 2,000 times more): a presented name
        compared before it is checked for syntax - equal to a reference already checked, it is a
        name.
      - **6f: the engines validating** (done 2026-12-02). `tls/verify.asm` (new), with the
        configurations', the options', the connection's and the sessions' fields: a configuration
        holding a trust store (`trust`, at one offset in both roles' configurations) makes the
        engine judge the peer's certificate_list itself when its Certificate comes - before its
        CertificateVerify, as OpenSSL, BoringSSL and Go judge it - through 6d's
        `httpasm_chain_verify` (a path to one of the store's anchors, valid by 6c at the clock's
        time, for the peer's role's purpose: serverAuth for a server's chain, clientAuth for a
        client's; under the configuration's `verify_flags` and `policies`, httpasm_path_options'
        four flags and user-initial-policy-set) and, for a client, 6e's check of the path's end
        entity against the connection's reference identity: the options' new `identity` (a name,
        or an IPv4 or IPv6 address, bare or in brackets - `httpasm_identity_host`'s choice), else
        the server_name, and with ECH rejected the offered config's public_name (RFC 9849 6.1.7)
        before ech_required. The end entity's keyUsage, when present, must allow
        digitalSignature (RFC 9846 4.5.1.2: TLS 1.3 authenticates by its CertificateVerify). A
        chain that fails ends the handshake with its reason's alert (RFC 9846 6.2; `vp_alerts`,
        chosen as OpenSSL's ssl_x509err2alert and Go choose where 6.2 leaves room): unknown_ca for
        no path to an anchor (UNTRUSTED; LENGTH, none within a path's bound); certificate_expired
        for a certificate outside its validity either way; unsupported_certificate for a key, a
        critical extension or a constrained name form the library does not take, an extKeyUsage
        without the role's purpose and a keyUsage without digitalSignature; bad_certificate for a
        certificate that does not read or verify or that breaks a rule of the path - MD5's and
        SHA-1's signatures among them, as 4.5.1.3-4 names them - and for an end entity that does
        not name the reference (RFC 9525 6.6); certificate_unknown for a list longer than
        `chain_max` or a search past its bounds; internal_error for a clock that reads nothing.
        A server validates every client chain that is not empty (REQUEST, REQUIRE and POST, the
        post-handshake answers too: AUTHENTICATED) and checks no identity - which client it is
        stays the application's to decide from the validated chain. Decisions: the room the
        search needs comes from the connection's memory - with a store, a configuration's
        `memory` grows by 360 + 16 chain_max + httpasm_chain_work(chain_max) octets rounded up to
        64 (99,072 at the default, 142,848 at HTTPASM_CHAIN_MAX), carved by client_init and
        server_init after the other spans - so nothing is allocated and no validation fails for
        want of memory; rejected: a callback allocator (a failure mid-handshake, a second
        ownership model), a room shared by connections (their handshakes serialized, or racing),
        the stack (frames of 140 KiB). `chain_max` (1 to 64; 0 is HTTPASM_TLS_CHAIN_DEFAULT, 16)
        bounds the list a peer may send to be validated: memory against length, the caller's
        choice. Init holds the fields together: a store needs a clock (validity is judged at its
        time) and a server's needs client authentication's flags; unknown verify_flags, a
        chain_max past 64, policies that are no OBJECT IDENTIFIERs (or a pointer and a length
        apart), and any of these fields without a store, are refused (-1: a caller who set them
        meant the engine to validate); a validating client needs a reference identity (-3
        without one, and for an identity without a store or one that is no reference identity).
        Resumption carries the validation: a client's session (version 3, a header of 218
        octets) records HTTPASM_TLS_TICKET_VERIFIED and the SHA-256 of the reference identity's
        kind and canonical octets, and a validating client offers only a validated session for
        the same reference (-2 otherwise - a session whose flag was cleared too, though its hash
        matches); a validating server takes a ticket with a client certificate behind it only
        when the engine validated that chain (the ticket state's flag); a resumed handshake
        reports the validation behind it. A ticket records that a chain was validated, not under
        which store, flags or policies - as sessions do elsewhere - so configurations that share
        ticket keys must share their validation too (the header's footgun). CONNECTED's and AUTHENTICATED's flags carry
        HTTPASM_TLS_EVENT_VERIFIED, and `httpasm_tls13_peer_verified` answers 1 with the path
        (the `httpasm_chain_result`: the anchor, the received indices, the policy set), 2 for a
        resumption over a validated handshake, 0 otherwise. An SNI callback's configuration is
        switched to only within the room the started configuration made (its bound no smaller
        than the switched one's chain_max; internal_error otherwise). The HTTPS client passes the
        options' identity (the URI's host) and fails a connect with the alert's code; the interop
        programs gained `--trust` and `--identity` (httpasm-peer) and `--client-trust`
        (httpasm-serve). The registry's deferred rows this proves are closed (RFC 9846
        4.5.1.2-2.2.1#2, 4.5.1.3-3#2, 4.5.1.3-4, 4.5.1.3-6; RFC 9849 6.1.7-2.1.1, 6.1.7-3#1);
        4.5.1.3-5, a recommendation to deployments, is design now: SHA-1 is refused outright.
        BoGo's four key-usage tests stay disabled with the reason restated: BoringSSL enforces
        the bit apart from verification and the runner gives no trust anchor, while without a
        store this engine judges no certificate's contents (the caller's, as in M2). *Proven by*
        `TlsValidationTests` (46: 14 tests and 32 cases - each reason's alert, each rule of the
        path, the reference identity in every form - names, wildcards, addresses bare and
        bracketed, absolute names, case - the init refusals, the room counted exactly, sessions
        and tickets validated or refused, post-handshake answers, a configured policy set, ECH's
        public_name, the SNI switch's room, the HTTPS client, a chain whose leaf entry carries a
        delegated credential, a clock that reads nothing and a store set after the start); the
        full suite (3,043 tests at v1, v2 and v3 on epoll and at v3 on io_uring; at v3 on epoll
        one timing test, Http2FrameTests.SendsAnswersLongerThanTheIdleTimeout, failed once while
        some 220 openssl processes ran beside it - its reader starved past the 1 s window the
        slow-read rule allows - and passed 5 runs of 5 alone); the coverage gate (every block of `verify.asm`, every
        branch edge but 3 listed - httpasm_chain_verify's -2, which this file's own arguments rule
        out, a verdict past the table, and a client without a reference, which init refuses -
        and every line 6f changed in the engines reached); mutation testing (66 mutations: 42 of
        `verify.asm`, 10 of `client.asm`, 8 of `server.asm`, 2 each of `config.asm` and
        `engine.asm`, 1 each of `ticket.asm` and `chain.asm`'s helpers - 63 caught at once, two of
        them by a write past the connection's memory that killed the test host; 2 after tests were
        added, for an entry's extensions passed over - only a delegated credential's entry
        carries any - and for a session's flag; 1 equivalent, a store without a name, which
        ha_tls_verify_reference refuses the same way); fuzzing (`tls_post` with a trust store on
        suite 0's server, so a hostile client's Certificate under real keys reaches the
        validation at every tier, and tls_client, tls_session, tls_server, client_tls and
        server_tls for the layouts 6f moved: 18 million inputs in about 40 minutes, the six in
        parallel - tls_post 8 million, tls_client 5, tls_server 2, client_tls 1.5, server_tls 0.8,
        tls_session 0.7 - counted, as WSL's clock steps back; no finding (four "slow" inputs
        reported in the same instant were that clock's step: each runs in under 10 ms); their
        corpora merged, tls_post's from 351 inputs to 413 - and the replay found tls_client's own
        session builder still writing the version-2 layout); interop (29 cases: httpasm-peer validating
        OpenSSL's s_server - the system's and 3.5.9 - for each key kind, by name and for
        127.0.0.1, and GnuTLS's, BoringSSL's, rustls's, nginx's and h2o's chains, refusing a chain
        for another name, bad_certificate, and one under no anchor it holds, unknown_ca;
        httpasm-serve validating s_client's certificate and refusing a server-purpose one,
        unsupported_certificate); and no new stack case (6f's frames are 64 to about 500 octets;
        6d's search has its own, and the engine's 64 KiB holds). Against OpenSSL's client with
        SSL_VERIFY_PEER, the root as its CA file and SSL_set1_host, in the tls suite's whole
        in-memory handshake (`tls/handshake/X25519, ECDSA P-256 chain, validated`, new: a P-256
        leaf and CA under a P-384 root; 41 rounds): 776 us, 3.2x OpenSSL 3.5.9's 2,627 us and
        4.0x 3.0.13's 2,824 us; the same chain as received 264 us (3.9x and 5.6x) - validating
        adds about 0.5 ms to our handshake and 1.2 to 1.6 ms to OpenSSL's. An A/B against
        0eb6f2cc (three processes) moved no handshake without a store, and found a gap in the
        benchmark framework: a build that cannot run a case was timed as if it had (its batch
        returned at once: "SLOWER (proven), 0.005x") - such a build now has no row. In a
        handshake the search costs about 1.7 times what 6d measured hot (its 98 KiB room and the
        certificates are cold after the key exchange and the signatures): the next lever.
      - **6g: x509-limbo and the differential against OpenSSL** (done 2026-12-02). C2SP's
        x509-limbo, pinned at b1242378 (9,807 cases; tests/tools.sh fetches its 41.8 MB
        limbo.json by commit and SHA-256), runs in the suite: `LimboTests` puts every case to the
        library as a TLS client meets a chain, in the engines' order - the trusted certificates in
        a store (anchors, self-signed or not, as limbo means them; one the store refuses left out),
        the peer and the untrusted intermediates as the received list; the end entity's name
        first, through 6e's identity functions; then `httpasm_chain_verify` at the case's time (the
        pin's, 2026-11-17T15:57:29Z, when it gives none: limbo's "now" would move the verdicts with
        the calendar) for the purpose it names or the engines' (serverAuth for a server's chain,
        clientAuth for a client's), under HTTPASM_PATH_STRICT (limbo's own OpenSSL harness runs
        X509_V_FLAG_X509_STRICT) and its max_chain_depth as HTTPASM_PATH_DEPTH; then the end
        entity's keyUsage against the usages asked.
        Each verdict must be limbo's, or the case listed in `data/limbo/deviations.tsv` with the
        verdict the library gives and the decision behind it; a listed case whose verdict moved,
        or that now agrees (a stale line), fails too. 9,763 cases agree; the 44 listed: 16 CRL
        cases (15 taken until step 7 reads CRLs, which takes their lines away; one refused because
        STRICT holds the CRL issuer to keyUsage), 3 valid ML-DSA chains (FIPS 204 is not in M3's
        list), 24 CA/Browser Forum rules beyond RFC 5280 (the common name's consistency with the
        SANs, extKeyUsage pedantry, public suffixes, root AKI fields, RSA moduli not a multiple of
        8, an end entity with cA, a CA as the leaf; and the one case where webpki's reading
        conflicts with RFC 5280's, a non-critical nameConstraints: RFC 5280 wins) and 1 RFC 5280
        case (a cross-signed anchor without an AKI, which RFC 5280 6.1.1 (d) trusts as given).
        What the library gained from limbo's cases:
        - **HTTPASM_PATH_STRICT** (16): RFC 5280's profile on every certificate of the path and on
          the anchor - each a MUST of a conforming CA that a validator can see on the certificate
          alone: a serialNumber positive, not zero, at most 20 octets (4.1.2.2); a subject
          populated in a CA, empty only beside a critical subjectAltName (4.1.2.6, 4.2.1.6);
          authorityKeyIdentifier, subjectKeyIdentifier, subjectDirectoryAttributes, freshestCRL,
          authorityInfoAccess and subjectInfoAccess never critical; authorityKeyIdentifier's
          keyIdentifier in every certificate but a self-issued one (4.2.1.1); subjectKeyIdentifier
          in every CA (4.2.1.2); keyUsage in every certificate that issues, keyCertSign only with
          cA (4.2.1.3, 4.2.1.9); basicConstraints critical in an issuer, a pathLenConstraint only
          with cA and keyCertSign (4.2.1.9); policyConstraints and inhibitAnyPolicy critical
          (4.2.1.11, 4.2.1.14); nameConstraints only in a CA, critical, its dNSName bases domain
          names - no leading or trailing "." (4.2.1.10). A break is HTTPASM_PATH_ERROR_PROFILE
          (21), bad_certificate in the engines (verify_flags takes the flag). The anchor's
          serialNumber and authorityKeyIdentifier are not judged - an anchor is trusted as given
          (6.1.1 (d)) and revoked by its removal: Starfield's, Go Daddy's, SECOM's and HARICA's
          roots have serial 0, and cve-2024-0567's cross-signed anchor has no AKI. Opt-in, as
          OpenSSL's X509_STRICT is: Ubuntu's bundle holds roots that break it (TWCA Global Root
          CA has no subjectKeyIdentifier), and a strictness that refused real chains could not be
          the default - `PublicChainTests` holds twenty public servers' chains under it.
        - **HTTPASM_PATH_DEPTH** (32) with `httpasm_path_options.depth` (the reserved field's
          first half): at most that many logical intermediates, a key rollover's self-issued
          certificate none (limbo's max-chain-depth-1-self-issued); a deeper path is LENGTH for
          the path (index -1), and path building goes on to the paths within the bound
          (OpenSSL's verify depth, which counts every certificate).
        - **Always**: no RSA key under 2048 bits serves a path - the anchor's, a CA's, the end
          entity's (KEY: NIST SP 800-131A has disallowed 1024-bit RSA signatures since 2014; no
          root of the bundle holds one), and the end entity's key must be of a kind the library
          reads (it is what the peer's CertificateVerify is checked with). Under name constraints
          of their form, a dNSName and an rfc822Name must be names of that form - RFC 1123's
          preferred syntax with 6e's wildcard, RFC 5321's Mailbox (a Dot-string or a
          Quoted-string of at most 64 octets, then a domain or an address-literal) - or the path
          is NAME: no subtree can say where a non-name lies, and a dNSName read another way could
          stand inside an excluded subtree. That closed a bypass: "bar.example.com." stood outside
          an excluded "bar.example.com" yet matched it as an identity; an absolute name's dot, and
          a base's, are now left out on both sides.
        - **The anchor's own certificate unverified** (found by `PublicChainTests` on the system
          bundle): a top of the path that is octet for octet the anchor's DER - the end entity
          trusted as itself, or a root a caller put above its path - is not checked against the
          anchor's key: its signature begins the path rather than continuing it (RFC 9846 4.5.1.2:
          certificates that are trust anchors are not validated as part of the chain and may be
          signed with any algorithm; OpenSSL and Go never check it). Three of Ubuntu's 112 roots
          (ACCVRAIZ1, Certum Trusted Network CA, TWCA Root Certification Authority), self-signed
          under SHA-1, were refused as chains of one (ALGORITHM) until then. RFC 9846
          4.5.1.2-7#2 is proven; #1, the sender's chain selection, stays deferred to M3.
        - **The name constraints' walk charged before it runs** (found by the x509_limbo
          benchmark: OpenSSL 3.5.9 was 2.3 times faster on limbo's pathological cases): before a
          certificate's names are held to a CA's constraints, the pair is charged the
          certificate's names (pv_name_count: its subject, each of the subject's attributes, each
          subjectAltName entry) times the CA's subtrees (permitted and excluded), summed over the
          path; past 2^20 the path is WORK at once - OpenSSL's NAME_CONSTRAINTS_check rule and
          bound. It replaces a million comparisons (28.8 ms for nc-dos-1 and nc-dos-2, which the
          rule refuses after counting) with a count, and bounds what 6c's count of comparisons
          never did: the walk, in which each name reads every subtree of its lists, compared or
          not - a dNSName under one dNSName base among a thousand URI ones read them all and
          counted one comparison. The comparisons are still counted against the same bound (the
          charges keep them from passing it).
        - **The engines judge the name first** (the same benchmark: OpenSSL refuses 5,835 of
          limbo's 9,807 cases on the name, before any signature - its verify_chain checks the host
          before them, Go's Verify before it builds a chain - where the library verified three
          P-256 signatures for each): a client holds the list's first certificate - the end entity
          of every path the search can build - to its reference identity before
          `httpasm_chain_verify` runs. A chain for another name is bad_certificate after one
          certificate's read, whatever else is wrong with it (one under no anchor of the store was
          unknown_ca before); one whose extensions do not read is bad_certificate before the
          search reads it. The verdicts are the same - every check must pass - and the first that
          fails gives the alert.
        **The differential.** `tests/limbo/openssl.py` runs OpenSSL 3.5.9's `openssl verify` on
        every case as the library is asked (-x509_strict, -partial_chain, -attime, the purpose,
        -verify_hostname / -verify_ip / -verify_email, -verify_depth, and the CRLs it is given:
        43 s on 8 threads) into `data/limbo/openssl-3.5.9.tsv`;
        `LimboTests.AgreesWithOpenSslWhereLimboSidesWithIt` holds every difference to limbo's
        verdict: OpenSSL's own deviation (the library agrees with limbo), or one of
        deviations.tsv's. 9,568 cases agree with OpenSSL; of the 239 that differ, 18 are the
        library's listed ones (13 CRL cases, 3 ML-DSA chains, 2 webpki rules) and 221 are
        OpenSSL's: 90 BetterTLS cases where it holds a hostname-like common name to DNS name
        constraints (`NAME_CONSTRAINTS_check_CN`) and 68 where `-verify_hostname` falls back to
        the common name, both of which RFC 9525 forbids; 24 where its path building does not
        backtrack (22 BetterTLS path building cases, nc-forbids-alternate-chain-ica and
        nc-forbids-same-chain-ica); 3 intermediates signed under ecdsa-with-SHA1 it accepts; 15
        RFC 5280 profile rules and 14 CA/B Forum rules -x509_strict does not hold (non-critical
        or empty name constraints, invalid names under permitting ones, serials of 0, negative or
        past 20 octets, P-192 and DSA keys, weak RSA, v1 certificates, root AKI fields, a
        wildcard SAN under an excluded subtree - CVE-2025-61727's shape); 2 ML-DSA keyUsages it
        does not check; 2 where it takes notAfter as exclusive; 2 CA certificates as leaves its
        purpose check refuses; 1 depth that counts a self-issued certificate. Where both refuse
        (8,732 cases), the two reasons fall in the same coarse class (names, path, time,
        signature, CA, purpose, critical, profile, policy, work) in 8,137 (93.2%): 555 of the rest
        are certificates that do not read - 550 BetterTLS leaves whose subjectAltName holds
        GeneralNames that do not exist ([9] to [15]) or must be constructed and are not ([0],
        [3], [4], [5]): MALFORMED here, while OpenSSL marks them invalid and then reports no
        issuer, or a name mismatch - and 40 are OpenSSL reporting "unable to get local issuer
        certificate" where its path building passed over the one candidate whose own failure
        the library reports (RFC 4158 3.5.4's meaningful error), or "invalid CA certificate" for
        a profile rule. **Public chains** (`PublicChainTests`): twenty certificate_lists captured
        from public servers as they sent them (Google's and Cloudflare's under ECDSA and RSA,
        GitHub's, Let's Encrypt's, Wikipedia's, Mozilla's, Microsoft's, Apple's, Amazon's,
        DigiCert's, GlobalSign's, Sectigo's, SSL.com's, Go Daddy's, IdenTrust's, Cisco's, the
        BBC's, GOV.UK's; fourteen roots), each beside the bundle's anchors for its issuers, with
        OpenSSL 3.5.9's -x509_strict verdict recorded (it takes all twenty): each validates at
        its capture time under the default rules and STRICT, names its host and no other, takes
        exactly its depth and refuses one fewer, is EXPIRED a second past its leaf's notAfter,
        UNTRUSTED under no anchor of its own, and builds the same path from its intermediates
        reversed; and every root of the system bundle validates as itself (112 on Ubuntu 24.04;
        under STRICT 7 refused, all for PROFILE as end entities of a chain of one: six with
        serial 0 and TWCA Global Root CA). *Proven by* `LimboTests` (the two gates, and an
        explicit writer of the differences with limbo, with OpenSSL and of every case's two
        reasons), `PathProfileTests` (10: each profile rule broken by the end entity, a CA or the
        anchor and taken without the flag, the names, the serial, the anchor taken as given, RSA
        keys of both kinds, domain names and mailboxes under constraints - every octet past
        ASCII in either kind of local part refused by the readers first -, the walk charged
        before it runs - exactly 2^20 pairs taken, one subtree more refused, either list, the
        charges added up over two CAs -, the depth bound in validation and in path building),
        `PublicChainTests` (21: the twenty chains and the bundle),
        `ChainTests.TakesTheAnchorsOwnCertificateUnverified` (a chain of one under
        ecdsa-with-SHA1 and an unknown algorithm, the variant refused, the rule held to the top
        alone) and 6g's cases in `PathTests` and `TlsValidationTests` (STRICT through the
        engines: bad_certificate; verify_flags 16 taken, 32 and 64 refused; the name judged
        first: a chain for another name under no anchor of the store bad_certificate, an end
        entity whose extensions do not read too); the full suite (3,081 tests at v1, v2 and v3
        on epoll and at v3 on io_uring, every one passing on a quiet machine; an earlier run at
        v2 and v3 on epoll, with bench.sh compiling its runner and OpenSSL judging limbo's cases
        beside it, failed idle-timeout tests - Http2FrameTests.SendsAnswersLongerThanTheIdleTimeout
        at both, ServerTests.ClosesIdleConnections at v3 - which passed run again alone, the
        whole suites and the two tests 5 runs of 5 at each tier); the coverage gate (every block
        of path.asm, chain.asm, identity.asm and verify.asm, every branch edge but those listed -
        ten new: pv_dns_bases' re-read of the subtrees the extensions reader read, a dNSName of
        no octets, which the subjectAltName reader refuses, an octet past ASCII in a Dot-string,
        which the readers refuse in every IA5String, pv_mail_match's name without "@", which
        6g's own Mailbox rule refuses first, pv_name_count's four re-reads, pv_subtrees_match's
        count of comparisons, which the charges keep under the bound, and tls/verify.asm's read
        of an end entity that ha_tls_peer_leaf read when the Certificate came; five more edges
        reached by tests added on the way - a CA's certificate as the end entity with a
        pathLenConstraint and no keyUsage, an empty dNSName base, an empty emailAddress,
        Quoted-strings that end on a backslash or at their closing quote - and the excluded
        list's WORK, which the comparisons' count reached before the charge, reached again by a
        directoryName base too long to compare); mutation testing (66 mutations of 6g's code -
        path.asm's key sizes, the depth bound, STRICT's plumbing and each of its rules, the name
        and Mailbox syntax, the anchor's
        own certificate; verify.asm's flag and alert - 58 caught at once, 6 after tests were
        added: an id-RSASSA-PSS key of 1024 bits, a CA's empty subject beside a critical
        subjectAltName - which the next rule masked -, a control octet or DEL in a Quoted-string,
        octets after its closing quote with no "@", an empty address-literal and one without its
        "]"; 1 equivalent, a wildcard allowed in a mailbox's domain, whose answer from
        ha_identity_name, 1, pv_mailbox's callers refuse as they refuse -1; and 1 unreachable,
        the Dot-string's ASCII check, since the readers keep every IA5String ASCII; then 14 of the
        two changes the benchmark led to - the walk's charge, its bound, its sum over the path,
        each of its counts and its start, and the engines' order - 13 caught, 1 equivalent:
        extensions that do not read used for the name anyway, which a reader that zeroes its
        struct first leaves to fail the name check or the search's own read, bad_certificate
        either way); fuzzing (`path.c` and `chain.c` under STRICT and DEPTH - the fuzz hash's
        bits - with their oracles: PROFILE only under STRICT, LENGTH only under DEPTH, a path
        valid under them valid without; two new seeds, the anchor's own certificate above a path
        and alone; and
        `identity`, `tls_post` through the engines: 128 million inputs in about 36 minutes, the
        four in parallel - path 35 million, chain 25, identity 60, tls_post 8 - counted, no
        finding; then, after the two changes the benchmark led to, path 13 million, chain 11 and
        tls_post 3.5 in about 12 minutes, no finding; their corpora merged, path 376 to 416
        inputs, chain 354 to 412, identity 323 to 344, tls_post 413 to 423, and replayed at every
        tier); and no new stack case (pv_strict has no frame; pv_dns_bases, pv_name_form,
        pv_mailbox and pv_name_count frames of 128 octets at most; ha_tls_peer_validate's grew by
        480 octets, the end entity it reads, inside the engine's 64 KiB).
        Against OpenSSL's `X509_verify_cert` over x509-limbo itself (`rivals/x509_limbo/*`, new,
        opt-in with HTTPASM_BENCH_LIMBO=1: `benchmarks/bench/limbo.py` packs the pinned suite;
        one call a pass over a group of cases, each case's store made once and the received DER
        read on every call, every verdict checked against LimboTests' before any timing; OpenSSL
        set up as tests/limbo/openssl.py's verify, without the CRLs; 21 rounds, the 3.5.9 and
        3.0.13 rows two runs): every case 701 ms, 3.4x OpenSSL 3.5.9's 2,407 ms and 10.7x
        3.0.13's 7,685 ms; BetterTLS's path building cases 16.0 ms, 3.0x and 11.8x; the
        pathological ones 1.65 ms, 15x and 43x; the rest 17.6 ms, 2.8x and 5.1x. The first run of
        these rows, before the two changes above, read 2,203 ms for every case - 1.12x 3.5.9 - and
        62.8 ms for the pathological cases, OpenSSL 3.5.9 2.3 times faster: timed alone, nc-dos-1
        and nc-dos-2 spent the bound's million comparisons (28.8 ms each) where OpenSSL's count
        refuses them in its parse's time (1.3 and 4.1 ms), and 5,835 cases OpenSSL refuses on the
        name before a signature cost the library three P-256 verifications each. The framework
        gained a case's fixed batch (`bench_case.calls`): a pass of seconds under the runner's
        16-call floor made each sample 16 passes, the first run 35 minutes. `bench.sh ab
        1f6e0660` (three processes): path_validate and chain_verify at the best tier and v1, and
        every TLS handshake case, no difference - the end entity's second read, for its name,
        costs nothing measurable in a validated handshake (chain_verify's ECDSA row at v1, which
        three processes left undecided, gave no difference in five). The next levers,
        measured: in a full validation the signatures are three quarters of the cost (three P-256
        verifications, 57.5 us each, in each BetterTLS case) - verifying them last, after every
        cheaper rule of the path (6.1's verdict is the same in any order), would spare them on
        the 2,135 cases now refused for a name constraint after them (6,039 are refused on the
        name before any search); and a fuzzer for a validating client under a
        hostile server's Certificate (tls_post's twin: no fuzzer can reach a client's validation
        today, as no input knows a handshake's keys - its parts are fuzzed one by one).
   7. **Revocation.** OCSP (RFC 6960: the response read and verified - the responder's
      authority, CA or delegated, its freshness, a nonce: RFC 9654; RFC 9919's profile), stapled
      or fetched; CRLs, supplied or fetched (their scope, freshness, delta CRLs; RFC 10007's
      keyUsage); the fetching through our own client (CRL distribution points, OCSP, AIA's
      caIssuers for a missing intermediate) behind a cache and a policy (soft or hard failure).
      In four parts, each committed behind its gates: 7a CRLs and revocation in path validation,
      7b OCSP (its responses read, verified and judged), 7c the engines (status_request: a
      server staples, a client asks and judges, with their alerts), 7d fetching (CRL
      distribution points, OCSP and AIA's caIssuers through the library's own client) behind a
      cache and a policy.
      - **7a: CRLs, and revocation in path validation** (done 2026-12-02). RFC 5280 6.3's CRL
        processing, with RFC 10007's update of 6.3.3 (f) and RFC 9608 4's exemptions, inside path
        validation, over CRLs a caller holds in a store; the engines judge every peer chain by them.
        - **The store** (asn1/crlstore.asm, `httpasm_crl_store`): the trust store's twin - the
          caller's room (`httpasm_crl_store_room(crls, entries, der)`: 384 octets a CRL, 32 an
          entry, the DER, the buckets), CRLs copied in, indexed by their issuer's canonical form
          (one hash and a comparison find an issuer's CRLs, newest added first). Each CRL is read
          whole and its extensions read when added, and refused (-3) when RFC 5280 forbids its use
          for any certificate's status: a v2 CRL without cRLNumber or with a critical one (5.2.3;
          x509-limbo's crlnumber-missing and -critical), no nextUpdate (5.1.2.5), an unknown
          critical CRL or entry extension (5.2, 5.3), onlyContainsAttributeCerts, one serial listed
          twice for one certificate issuer (x509-limbo's crl-duplicate-revoked-serial; CA/Browser
          Forum servercert#589) or for more than 64 issuers (the bound a lookup's walk keeps). A v1
          CRL is taken (5's p10: applications process v1 complete CRLs). Its entries are indexed -
          32 octets each: the serial's first eight octets as a number, where the serial, the entry
          and its certificate issuer lie - and sorted by heapsort (n log n in any order: CRLs are
          commonly in revocation order, a quicksort's worst case), serial then certificate issuer,
          so a lookup is a binary search and twins are neighbours. A CRL that breaks a MUST a
          validator can tolerate - v1, no authorityKeyIdentifier's keyIdentifier, a cRLNumber past
          20 octets, a deltaCRLIndicator or issuingDistributionPoint not critical, freshestCRL or
          AIA critical, an entry's certificateIssuer not critical, removeFromCRL in a complete CRL
          - is held, flagged HTTPASM_CRL_RECORD_PROFILE: HTTPASM_PATH_STRICT does not consult it.
          The signature is not checked when added: in each validation, by the key the
          certificate's own path proves for the CRL's issuer. `httpasm_crl_store_add_pem` is all
          or nothing, as the trust store's; `httpasm_crl_record_find` is the lookup for callers.
        - **The algorithm** (asn1/revocation.asm, `options.revocation`, `httpasm_revocation`:
          the store, HTTPASM_REVOCATION_END_ENTITY for the end entity alone - OpenSSL's CRL_CHECK;
          without it every certificate but the anchor's own, CRL_CHECK_ALL and webpki's Chain - and
          _SOFT). A CA is judged while its issuer's key is still the working key (path.asm, before
          6.1.4 replaces it): the CRLs its issuer signed verify with the key this very path proves,
          so 6.3.3 (f)'s "the same trust anchor" holds by construction; the end entity after its
          other checks. For each of the certificate's distribution points, then 6.3.3's last step
          (the issuer as the point's name, with its issuerAltName): the CRLs of the point's CRL
          issuer - the certificate's issuer, or a cRLIssuer's directoryName that is a CA of the path
          above the certificate or the anchor (its key the working key, the anchor's, or read again
          into a third key slot; any other signer is WHY_ISSUER: its own path is not this one) and
          then only indirect CRLs; each covering the certificate - the issuing distribution point's
          name meeting the point's by RFC 5280 7's comparisons (directoryNames by 7.1; dNSNames and
          hosts without regard to case; URIs as 7.4 prepares them - M3 step 10a's httpasm_uri_equal:
          case, percent-encoding, dot segments, default ports -; a mailbox's local part exactly, 7.5; nameRelativeToCRLIssuer completed under
          its CRL issuer), onlyContainsUserCerts and onlyContainsCACerts against cA, the reasons of
          onlySomeReasons and the point's, something not yet covered (6.3.3 (e)); RFC 10007: the
          issuer's v3 certificate carries keyUsage with cRLSign (an anchor as given is a name and a
          key: not judged). Two walks of the CRL issuer's CRLs, so that the answer never depends
          on the order they were added in. First every one is searched for the certificate (a
          binary search), current or not: listed for a reason other than certificateHold or
          removeFromCRL in any authentic one (its signature verified then), the certificate is
          REVOKED - revocation is permanent, so neither an attacker who withholds newer CRLs nor an
          older CRL added after a newer one (a cache refilled, a CRL replayed while still current)
          takes a revocation back; a CRL not current is otherwise passed over unverified (the
          costliest step spared). Then the current ones, newest thisUpdate first (OpenSSL's
          get_crl_sk's choice; of a tie, the one added last), a round each until every reason is
          covered: its signature verified; the newest current delta CRL of its scope searched
          first (5.2.4's conditions: the same issuing distribution point and authority key
          identifier, base <= the complete CRL's number < the delta's; the latest thisUpdate, of a
          tie the one added last; a forged newest delta gives way to the next); removeFromCRL
          releases, certificateHold revokes while the newest CRL lists it; reasons added; every
          reason covered: UNREVOKED. A forged or out-of-scope newest CRL gives way to the next
          newest; with k current CRLs of an issuer, k + 2 walks at most (two when the newest
          decides). Undetermined is
          HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN (23) unless soft, its reason the most specific a CRL
          was passed over for (WHY_NONE ... WHY_SIGNATURE); REVOKED is 22, its reason the
          CRLReason; both in `httpasm_path_result.reason`, carried through path building (a revoked
          intermediate is passed over for another path). Not judged: noRevAvail or ocsp-nocheck
          (RFC 9608 4), and the anchor's own certificate at a path's top. One departure, on the side
          of revocation: a complete CRL's permanent listing stands against a delta's removeFromCRL,
          which 5.2.4 allows only for a hold released - a CRL issuer's error the letter would turn
          into acceptance.
        - **The engines** (tls/verify.asm): a configuration's `crls` (with its trust store) and
          `revocation` flags (END_ENTITY, SOFT; refused apart, as 6f's fields): a revoked
          certificate ends the handshake with certificate_revoked, an undetermined one with
          certificate_unknown (6.2's "some other issue"; OpenSSL's UNABLE_TO_GET_CRL answers
          unknown_ca, which would say no anchor was found). Both configurations grew to 400 octets.
        - **x509-limbo**: LimboTests hands every case's CRLs to a store and judges every
          certificate, hard (limbo's harnesses check the chain); the 15 CRL lines of
          deviations.tsv are gone - 9,778 cases agree, 29 listed. crl::issuer-no-keyusage-extension
          stays a FAILURE, its reason rewritten: RFC 10007 requires the v3 CRL issuer's keyUsage
          that limbo reads 6.3.3 (f) as optional. The OpenSSL differential (its verdicts were
          always taken with the CRLs: -crl_check_all) agrees on every CRL case where limbo sides
          with it: OpenSSL 3.5.9 takes the CRL without cRLNumber and the CRL listing a serial twice
          (its own deviations), and refuses issuer-no-keyusage-extension as the library does.
        - **Decisions**: CRLs in a store the caller builds and swaps (adds alone, as the trust
          store; searches safe on any threads); a listing in an authentic CRL revokes whatever its
          freshness; the answer independent of the order CRLs were added in (mutation testing
          found the first design's dependence: its one walk took the newest added CRL that covered
          every reason, so a newer CRL's revocation hid behind an older one added after it - the
          two walks above replaced it); indirect CRLs only from a CA of the path or its anchor (a
          delegated signer's certificate would need a path of its own, 6.3.3 (f) - webpki takes
          none, OpenSSL only with EXTENDED_CRL_SUPPORT); the issuer's key must have signed the CRL
          (a rollover's new key signing for certificates of the old is not taken, as OpenSSL by
          default); hard by default. Files and fetching are 7d's.
        - **Proof**: `RevocationTests` (86 cases: every verdict, index and reason held to the
          RFC's - listings and reasons, the CA and the end entity alone, soft and hard, freshness,
          forged and SHA-1 CRLs, holds, RFC 10007, the exemptions, the anchor's own certificate
          (its own CRL listing it), partitions by reasons and points, the user and CA scopes, the
          implicit point and issuerAltName, relative names completed under names of every DER
          length, 34 name pairs of every GeneralName form, indirect CRLs of every CA above and of
          an anchor as given, deltas - their numbers, scopes, authority keys, ties, a forged newest
          one, STRICT -, the reason kept across CRLs and points, path building around a revoked
          intermediate, and the walks' order: a newer CRL's listing behind an older one added
          after it, a stale listing beside a current CRL, holds put and released by the newer of
          two, a forged or out-of-scope newest CRL, ties, complete CRLs whose numbers disagree
          with their times - each in both orders of adding; and two explicit writers, the
          fuzzer's seeds and the benchmarks' fixtures), `CrlStoreTests` (44: the room's formula
          and its overflow, every refusal of init and add, the profile's 14 flags, lookups over
          10,000 entries in three orders, indirect runs of 64 and 65 issuers, buckets shared by 40
          issuers, PEM all or nothing - every room that holds a block short -, and the benchmarks'
          committed fixtures held valid), `TlsRevocationTests`
          (9: the configurations' fields refused apart, a server's and a client's chain revoked,
          undetermined and soft through the engines, with their alerts) and LimboTests' two gates
          with every case's CRLs; the full suite (3,224 tests at v1, v2 and v3 on epoll and at v3
          on io_uring - v2's one failure, Http2FrameTests.SendsAnswersLongerThanTheIdleTimeout,
          load-sensitive by its own remarks, passed 5 runs of 5 alone and the whole suite again);
          the coverage gate (every block of crlstore.asm and
          revocation.asm, 96 and 134, and every branch edge but 12 listed: crlstore's CRL of 4 GiB
          or more, a PEM block whose decode fails after its measure, an XXH64 collision and an
          indirect entry's issuer re-read; revocation's re-reads of what the extension readers
          read - a distribution point, a cRLIssuer name, a CA's key, either side of a name
          comparison -, a URI of no octets, and the two walks' ties, which the bucket's
          newest-added-first order decides before the comparison); mutation testing (138 in two
          batches: the first's 111 - the store's room, index, sort, twins, refusals, profile
          flags, bucket links, PEM's all or nothing and lookup; the exemptions, points, scopes,
          reasons, RFC 10007, freshness, authenticity, holds, deltas with their scopes and
          numbers, indirect CRLs, the names' comparisons and completions; path.asm's and
          chain.asm's hooks; verify.asm's configuration and alerts - 103 caught at once, 3
          equivalent (a v1 CRL's own profile check, which the missing authorityKeyIdentifier's
          flags anyway, as the reader refuses a v1 CRL's extensions; the direct CRL's issuer
          shortcut, whose name comparison answers the same; the IDP name forms' comparison, which
          the names' first octets make already - a context tag against a SEQUENCE's), and 5 with
          a test missing: a v1 CRL updated by a delta of its very scope, STRICT taking a
          profile-breaking delta of the complete CRL's scope, the anchor's own certificate judged
          (two), and a complete CRL taken for a delta - whose test showed the add order deciding
          which CRL answered, and the two walks replaced the one; the second batch's 27 of the
          walks and passes, with those five again and their tests - all caught, two by the
          timeout (a bound that never moves loops)); fuzzing (`revocation.c`, new: the input's
          TBSCertLists and TBSCertificates signed by one Ed25519 key, so every CRL its CAs issue
          verifies and the scopes, names, deltas and listings behind the signatures are reached -
          its oracles each add's answer, the verdict's shape, every tier's the same, revocation
          only refusing (valid with it, valid without it, soft and for the end entity alone), and
          the CRLs added in reverse giving the same verdict whenever no two share a thisUpdate; 14
          seeds; `crl.c` with the store's add and lookups beside the reader, every listing found
          and every twin refused; and `path`, `chain`, `tls_post`: 143 million inputs in about
          24 minutes, the five in parallel - revocation 15 million, crl 80, path 25, chain 18,
          tls_post 5 - no finding); tests/native/stack's four cases (13,624 octets for an add and
          for a query - the issuer's canonical form -, 9,832 for a validation with revocation and
          9,976 for chain_verify with it, at v1 and the best tier: the header's "about 14 KiB" and
          "about 10 KiB"); and 17 registry rows proven by name: RFC5280-6.3-p1, 6.3.3-p25,
          5-p10#2, 5.1.2.5-p2#1, 5.2-p1, 5.3-p1, 5.2.1-p2#1, 5.2.3-p1#1 and #2, 5.2.4-p7, p23#1 and
          #3, 5.2.5-p3#1, #2, p8#1 and #2, and RFC10007-4-5.1.
        - **Benchmarks** (`rivals/crl_store_add`, `crl_find`, and `path_validate` and
          `chain_verify` with revocation, new; the committed fixtures of
          tests/HttpAsm.Tests/data/revocation - a web PKI's three certificates, the CA's CRL of
          10,000 entries, 397 KB - written by RevocationTests.WritesTheBenchmarksCrls): a CRL added
          in 2.43 ms, 3.7x OpenSSL 3.5.9's d2i_X509_CRL and the sort its first lookup makes (3.9x
          3.0.13's); a path validated with both CRLs consulted for every certificate in 556 us,
          1.63x OpenSSL 3.5.9's X509_verify_cert under CRL_CHECK_ALL (2.3x 3.0.13's), built from
          the list in 532 us (1.68x, 2.3x). The C ABI's lookup is slower: a listed serial 239 ns
          against OpenSSL's 68 - the given issuer's Name checked in full before its octets are
          found identical, and the entry read again from the DER, where OpenSSL returns what its
          load decoded - and one not listed 45 ns against 39; path validation's own lookup reads
          the index's reason after the binary search and decodes nothing. `bench.sh ab 36726ae1`:
          no difference on path_validate and chain_verify without revocation and on the whole tls
          suite - the hooks cost nothing when no revocation is asked. x509-limbo's opt-in rows now
          give each case its CRLs on both sides (bench/limbo.py's format 2: the library's CRL
          store and options.revocation, OpenSSL's store under CRL_CHECK_ALL - which then gives its
          recorded verdict on every case; without them the tree's build would have aborted, its
          verdicts no longer LimboTests'): every case 621 ms, 3.4x OpenSSL 3.5.9's 2,141 ms; the
          CRL cases' group, the rest, 17.2 ms, 2.6x. The next levers, measured: more than half of a
          validation's 556 us is the SHA-256 of the CA's 397 KB TBSCertList, which both libraries
          verify in every validation - its digest made once, when the CRL is added, would spare
          it; and for the lookups a branch-free lower bound and the identical issuer's shortcut.
      - **7a's first lever: the lookups** (done 2026-12-02). `ha_crl_find`'s binary search
        branch-free (Khuong and Morin's: the base moves by `cmovc`, so the path through the index
        costs no misprediction): a probe's (length, prefix) compared with the serial's as one
        96-bit number - `cmp` of the prefixes, then `sbb` of the lengths, the borrow out saying
        "below" - and its tail only when both are equal (rare among random serials, constant
        where serials share their first eight octets: that branch is predicted either way), the
        bound's last step `shr` of the sign. `httpasm_crl_record_find` takes an issuer of the CRL
        issuer's very octets for the CRL's own at once (eight octets a step, then one), where
        before it had `httpasm_name_equal` check both Names (about 70 ns) to find them identical;
        any other issuer is compared by name as before. `bench.sh ab 820d5c08`, three processes:
        a listed serial 1.48x faster at the best tier and 1.50x at v1 (244 to 166 ns), one not
        listed 1.23x (45.3 to 36.5 ns: now 1.22x OpenSSL 3.0.13's 44.5); adding a CRL and the
        4c walks no difference. OpenSSL still answers a listed serial in 71 ns: the library reads
        the entry again from the CRL's DER through the general reader (about 100 ns), where
        OpenSSL returns what its load decoded - 4c's entry-shaped fast path, still to come.
        *Proven by* `CrlStoreTests.ComparesIssuersOfTheSameLengthOctetByOctet` (an issuer of
        the CRL's length differing in an early octet, in its last, its octets but the last, and
        one retyped - PrintableString for UTF8String - that names the same: found) and
        `FindsSerialsOfOnePrefixAndOtherLengths` (0x12, 0x1200, 0x120000 and two long serials of
        one eight-octet start, each found; two more lengths not), the coverage gate (crlstore.asm
        every block, every edge but its four listed), and 9 mutations - 8 caught; 1 equivalent:
        the tail's sign read from bit 30 instead of 31, which agree for every difference
        `.key_compare` answers (-255 to 255).
      - **7a's second lever: a CRL's digest made once** (done 2026-12-02). Every validation verified
        each CRL's signature over its TBSCertList, hashing the whole list - more than half of the
        512 us a path with the 10,000-entry fixture took (OpenSSL pays it too: its check_crl calls
        X509_CRL_verify each time). The store now makes the digest when it adds the CRL
        (`httpasm_crl_record` grows to 456 octets: `digest_hash`, `digest_length`, `digest`), by
        `ha_signature_digest` - `httpasm_signature_verify`'s very body in a mode with no key and no
        signature, so the AlgorithmIdentifier is read exactly as a verification reads it and the
        digest is always the one it takes: SHA-256, -384 or -512 for ECDSA, PKCS #1 v1.5 and
        RSASSA-PSS (the hash its parameters name); none for pure EdDSA (it signs the list itself),
        an algorithm the library does not verify, or a malformed one. `rv_verify` then calls
        `ha_signature_verify_given`, the same body again with the block given: its `.digest` takes
        the block when its hash is the algorithm's (never otherwise: listed unreachable, the block
        was made for this algorithm) and copies the hash's own octet count - 32, 48 or 64, never
        the block's length field, so a record in the caller's memory cannot make the copy overrun
        the frame. A CRL without a digest is verified over its list as before. The trade: an add
        hashes the list once (about 300 us for the fixture: 2.39 to 2.71 ms at the best tier, 1.57x
        slower at v1, where SHA-256 has no SHA extensions), and each validation is spared it (512
        to 224 us with both CRLs). `bench.sh ab af6c0277`, three processes: path_validate with
        both CRLs 2.30x faster at the best tier and 6.6x at v1, chain_verify 2.27x and 6.5x -
        about 4.0x OpenSSL 3.5.9 now, 4.9x 3.0.13 -; crl_store_add 1.13x and 1.57x slower;
        path_validate and chain_verify without revocation, every TLS handshake (certificate
        signatures go through the same body) and crl_find, no difference. *Proven by*
        `CrlStoreTests.MakesEachCrlsDigestOnceWhenAdded` (the digest of each algorithm against
        .NET's SHA-2 of the TBSCertList - ECDSA under each hash, PKCS #1 under SHA-256 and SHA-512,
        RSASSA-PSS under SHA-384 -, the octets past it zeros, and none for Ed25519, Ed448,
        ecdsa-with-SHA1 and ECDSA with parameters), and
        `RevocationTests.VerifiesEachCrlByTheDigestMadeWhenAdded` (the CA's CRLs under each ECDSA
        hash validate and their forged twins are WHY_SIGNATURE; one octet of a record's digest
        changed after the add - RevocationSpec's Tamper hook, writing what a caller must not - and
        the authentic CRL fails its signature: the stored digest is what is verified); the
        coverage gate (certsig.asm, crlstore.asm and revocation.asm every block; one edge listed);
        13 mutations, all caught (six by a crash: a digest scheme's exit or EdDSA's lost, the
        mode or the block not kept - the body then reads a key that is not there); the stack
        check, unchanged (13,624 octets for an add - the digest's frames lie beside the canonical
        form's, not under them - and 9,832 for a validation with revocation).
      - **7b: OCSP** (done 2026-12-02). RFC 6960's responses read, verified and judged in path
        validation, with RFC 9654's nonce and RFC 9919's lightweight profile, and the request
        RFC 9919 3.1 profiles written.
        - **The reader** (asn1/ocsp.asm, `httpasm_ocsp_response_read`, 160 octets): the whole
          response checked in one pass, as a CRL is - OCSPResponse's status (0-3, 5, 6) with
          responseBytes for a success alone, id-pkix-ocsp-basic alone, the BasicOCSPResponse the
          OCTET STRING's one element, ResponseData's version absent (v1, its DEFAULT, the only one),
          byName a Name by x500.asm's rules or byKey 20 octets, the times GeneralizedTimes in RFC 9919
          3.2.4's form (Zulu, seconds, no fraction), every SingleResponse read, certs' certificates
          each read whole, the Extensions of both levels with no twin, FALSE not written out, 16
          unknown identifiers at most; the nonce read (1 to 128 octets, RFC 9654 2.1), every other
          extension counted with its critical ones apart. `httpasm_ocsp_cursor_init` and
          `httpasm_ocsp_next` walk the single responses (96 octets each): CertID's hash named
          (SHA-1, SHA-256/384/512 by certsig's own recognizer, `ha_hash_algorithm`; SHA-224 and any
          other 0), the status, the revocation's time and reason (0-10 but 7), nextUpdate.
        - **The request** (`httpasm_ocsp_request_write`): one Request, unsigned, no requestorName,
          no singleRequestExtensions, requestExtensions the nonce alone when given - written back to
          front by asn1/der.asm's writer (every element read back under DER), SHA-256 or SHA-1
          CertIDs with NULL parameters, as OpenSSL and Go write them: `openssl ocsp -reqout`'s
          request is ours octet for octet (OcspInteropTests, OpenSSL 3.0 and 3.5.9).
        - **The judgment** (asn1/revocation.asm's `rv_ocsp`, before the CRLs; `httpasm_revocation`'s
          `ocsp`, `ocsp_lengths`, `ocsp_count` - at most 64, a count without its arrays an argument
          refused, -2): every response read; a successful one without a critical extension the library
          does not understand walked; each single response of the certificate's CertID - its hash
          SHA-1 or SHA-2's, issuerNameHash that hash of the certificate's issuer field (6960 4.1.1)
          or of the issuer certificate's subject (OpenSSL's and Go's CertIDs hash the subject: the
          same octets but where a CA writes its name otherwise there, and either names the CA the
          path chains to), issuerKeyHash of the issuer key's bits, the serial - judged. Revoked for a
          reason other than certificateHold (or none): REVOKED once the response is authentic, current
          or not (7a's rule for a listing: revocation is permanent). Good, on hold, unknown: current
          alone (RFC 9919 5: nextUpdate present, thisUpdate <= time <= nextUpdate), the newest
          thisUpdate of the authentic ones having the word, of a tie a hold before good before
          unknown, so the answer never depends on the responses' order; a single response the best
          so far outranks is not even verified. Good determines UNREVOKED, though every CRL of the
          certificate's scope is still searched for a listing, which revokes (a permanent revocation
          an authentic CRL states outweighs a responder's good, which may be older); a hold is
          REVOKED (certificateHold); unknown leaves the status to the CRLs (WHY_UNKNOWN, 9, when they
          do not decide). Authentic (6960 4.2.2.2): signed by the issuer's own key - the responderID
          naming it, byKey or byName - or by a delegated responder among the response's certs, the
          responderID naming it: issued by the issuer's very key (a delegation under another key of
          the issuer's name does not count: 4.2.2.2's "signed by the same key"), under the
          certificate's issuer name, extKeyUsage id-kp-OCSPSigning itself (anyExtendedKeyUsage
          designates none), keyUsage - when present - digitalSignature or nonRepudiation (5280
          4.2.1.12), no critical extension the library does not process, current, and not revoked:
          id-pkix-ocsp-nocheck, or the store's CRLs judging it as any certificate of its issuer (a
          nested check on a copy of the context, OCSP left out - so a responder can neither vouch
          for itself nor revoke itself into a loop), undetermined passing under the soft policy
          alone. A response is judged once for all its single responses. The reasons a response was
          passed over join 7a's: WHY_ISSUER, WHY_KEY_USAGE, WHY_STALE, WHY_NOT_YET_VALID,
          WHY_ALGORITHM, WHY_SIGNATURE, WHY_UNKNOWN - the most specific kept, whatever the order.
        - **Decisions**: the responses are the caller's (a stapled one is 7c's, fetched ones 7d's),
          judged in path validation, as the CRLs are; a nonce is the requester's to check (RFC 9919
          5: a client that sent none ignores one); RFC 9919's profile for times (no fraction);
          SHA-1 signatures refused (as everywhere: RFC 6960 4.3's SHOULD for sha1WithRSA is
          RFC 9155's no); one interop rule beyond 6960 4.1.1's letter (either name encoding).
        - **Proof**: `OcspTests` (75 cases: the structures' sizes; a full response read field by
          field - .NET verifying the signature read over the tbs read; both responder ids and ten
          other ResponderIDs refused; the error statuses alone, and refused with responseBytes;
          statuses out of range; four other responseTypes; octets past every structure; a version
          written out; Zulu GeneralizedTimes with seconds alone, in all four places; a signature of
          unused bits; certs absent, empty, of two, broken; the nonce at 1, 32 and 128 octets,
          refused at 0, 129 and every other shape; both levels' extensions counted, their bound,
          twins and FALSE; each CertID hash with and without NULL, SHA-224 and MD5 as none; every
          reason; certStatus' and nextUpdate's shapes; the CertID's fields; a negative serial;
          `RefusesABreakAtEveryPosition` - every position of every structure the reader parses, cut
          short or of the wrong type, in two full responses, each refused; the cursor's walk, end and
          garbage; the request writer octet for octet against .NET's own writing, SHA-256 and SHA-1,
          nonces of 1, 32 and 128 octets, a negative serial kept, every refused argument and every
          capacity short), `OcspValidationTests` (31 cases and two explicit writers - the fuzzers'
          seeds, the benchmarks' fixtures: the issuer's own responses; revoked with each reason,
          permanent whatever its freshness; holds current and not; freshness at its bounds and a
          second past them, a response without nextUpdate refused before 1970 too; unknown left to
          the CRLs; the issuer's signature byKey and byName, forged, SHA-1, SHA-384, SHA-512;
          delegated responders - carried, among others, byName, not carried - and every refusal of
          4.2.2.2 (no EKU, anyExtendedKeyUsage, serverAuth, issued by the root, by a CA's namesake
          under another key, by the CA's key under another name, expired, early, a critical
          extension, keyUsage keyCertSign alone; nonRepudiation alone taken), a responder's key no
          library verifies, a namesake of the issuer, responders without nocheck judged by the CRLs
          hard and soft, revoked, and its own responses about itself not consulted; the CertID under
          each hash, of other serials, names, keys and lengths, both name encodings (the issuer
          field's and the subject's, a CA's and an anchor's, as given too); the newest authentic word
          in both orders of every pair; a listing after a good; responses it cannot use passed over,
          a nonce ignored; the exemptions, an expired and a forged certificate refused before any
          status; path building around a revoked CA; the OCSP block's arguments; the reasons kept
          across responses; one judgment for all the singles of a response; the committed fixtures
          held), `OcspInteropTests` (5: OpenSSL's request octet for octet, with and without its
          nonce, SHA-256 and SHA-1; OpenSSL's responder's good, revoked and unknown, byName and
          byKey; its delegated responder's - OpenSSL 3.0.13 and 3.5.9); 100 registry rows named
          (RFC 6960: 59 of 131; RFC 9654: 2 of 6; RFC 9919: 39 of 92 - the rest the responder's, or
          7c's and 7d's); the full suite (3,343 tests at v1, v2 and v3 on epoll and at v3 on
          io_uring, all passing; on the way ServerTests.WaitsWithEpollUnlessAskedForIoUring once
          read a reset after a restart - a forked child's copy of the stopped listener, fixed in a
          commit of its own (c5f07a7c: M1 step 4's "a stopped listener stops listening") - and
          RestingWorkerTests went over its quiet second's budget in two whole runs at v3 on epoll,
          335 ms of 250, and in none of the 14 runs since: its failure now names the busy threads
          and the collector's work, 79e2fe36); the coverage gate (the whole suite at every
          tier, 3,343 tests: ocsp.asm and revocation.asm every block, every edge but five listed -
          ha_ocsp_digest's unknown hash code, the issuer's key bits path validation read already, the
          WHY_UNKNOWN raise kept, a certificate of certs that reads no more; run again with the
          listener's fix, the gate held, two of its runs failing one load-sensitive test each -
          TlsResumptionInteropTests at v1 and Http2FrameTests' idle timeout at v2, on io_uring -,
          each passing 5 runs of 5 alone); mutation testing (97:
          94 caught - one only once its text was fixed, one once a test was added for an anchor
          whose subject encodes its name otherwise -, 3 equivalent: the version tag, which the
          responderID's dispatch refuses as well; rv_responder's own nocheck skip, which the nested
          check makes again (RFC 9608 4); chain_verify's argument check, whose validation's -2
          propagates to the same answer); fuzzing (`ocsp.c`, new: the reader on any octets - its
          answer and fields the same at every tier, every pointer inside the input, the flags,
          the nonce's bounds, the certificates' count a walk of certs reads -, a walk of the
          single responses it counted, a cursor over the raw input, and the request for the
          response's first certificate under SHA-256 and SHA-1, read back as one DER SEQUENCE
          whose CertID hashes are httpasm_sha256's and httpasm_sha1's, -2 one octet short;
          `ocsp_path.c`, new: path validation judged by the input's responses, responder
          certificates and CRLs, each signed by one Ed25519 key so that the authorization,
          freshness and ordering rules behind the signatures are reached - its oracles every
          tier's verdict the same, revocation only refusing (valid with it, valid without it;
          hard, soft; every certificate, the end entity alone), and the responses reversed
          giving the same verdict; 8 and 15 seeds, OcspValidationTests' writer; and `revocation`,
          `path`, `chain`, `tls_post`: 161 million inputs, the six in parallel - ocsp 100
          million, ocsp_path 15, path 18, chain 13, revocation 10, tls_post 5 - no finding but a
          slow-unit artifact each, five written in the same second and the sixth 33 s later: a
          stall of the whole machine, each input running in milliseconds alone); tests/native/stack's two new cases (a
          delegated responder named byName and judged by the CRL: 12,488 octets for a validation,
          12,632 for chain_verify, at v1 and the best tier - the header's "about 12.5 KiB").
        - **Benchmarks** (`rivals/ocsp_response_read` and `path_validate` with OCSP, new; the
          committed fixtures of tests/HttpAsm.Tests/data/ocsp, written by
          OcspValidationTests.WritesTheBenchmarksOcsp): a response read in 339 ns, 8.0x OpenSSL
          3.5.9's d2i_OCSP_RESPONSE with OCSP_response_get1_basic (8.2x 3.0.13's); a path validated
          with the leaf's response in 167 us, 2.6x a stapling client's flow in OpenSSL 3.5.9 -
          X509_verify_cert, then OCSP_basic_verify, OCSP_resp_find_status and OCSP_check_validity -
          (4.2x 3.0.13's), with both responses in 224 us (2.3x, 3.6x), with a delegated
          responder's in 223 us (2.5x, 4.1x): P-256 signatures, about 56 us each, are nearly all
          of it. `bench.sh ab 8930db57`, three processes: path_validate and chain_verify with and
          without the CRLs, and every TLS handshake, no difference - the OCSP step costs nothing
          when no response is given; the CRL rows 1 to 4% slower with none of their code changed:
          the same instructions per call under SDE in both builds, the functions moved by 368
          octets, and a control moving them 16 octets back moved those verdicts by 2% either way
          (benchmarks/README.md): layout, not work.
      - **7c: OCSP stapling in the engines** (done 2026-12-03). RFC 6066 8's status_request as RFC
        9846 4.5.1.1 carries it in TLS 1.3, in both roles and both directions: a configuration's
        responses stapled to a peer that asks, a peer's staples asked for and judged in the
        validation.
        - **The flag**: HTTPASM_TLS_STATUS_REQUEST (either configuration; the trust store required:
          init's -1) asks the peer for its certificates' status - a client's ClientHello offers
          status_request (ocsp, empty responder_id_list and request_extensions: 01 0000 0000), a
          server's CertificateRequests, the handshake's and every post-handshake one, carry it
          empty (4.5.1.1-3) - and has the validation judge what comes; revocation flags are taken
          beside it without CRLs. Footgun, documented: the default flags judge every certificate,
          and a server staples its leaf's response alone.
        - **Our staples**: a configuration's ocsp and ocsp_lengths (one OCSPResponse a chain
          certificate, the leaf's first, NULL for none) read at init - each a successful
          OCSPResponse (httpasm_ocsp_response_read; -2 otherwise), 1 to HTTPASM_TLS_STAPLE_MAX
          (65,527) octets, the leaf's beside a delegated credential within its entry's uint16 -
          and copied into stapled twins of the Certificate message built at init (variant 2, and 3
          for the credential's: ha_tls_config_variant places all four; .stapled the octets the
          twins add; compressed in slots 6 to 8 under 4g's encoders), so nothing is kept by
          pointer and a handshake picks a message, never builds one. A server sends the twin to
          a ClientHello whose status_request names ocsp (another status_type, or
          status_request_v2 alone, gets the plain message: RFC 6066 8 MUST NOT otherwise); a
          client to a CertificateRequest that carries status_request; a client without a key
          refuses staples (-1).
        - **The peer's**: ha_tls_peer_leaf takes status_request in any CertificateEntry only when
          we asked (TS_ASKED; else unsupported_extension, as OpenSSL answers an unasked one) and
          marks the leaf's (TS_PEER_LEAF, cleared for each Certificate); xc_status checks the
          extension's syntax in each message (a ClientHello's CertificateStatusRequest -
          ResponderIDs of 1 octet at least, request_extensions filling the rest; a
          CertificateRequest's, empty; a CertificateEntry's CertificateStatus - ocsp, else
          illegal_parameter, and its OCSPResponse<1..2^24-1> filling the rest); verify.asm keeps
          each entry's response (the validation's room grows by 16 octets an entry: 360 + 32
          chain_max + the work) and hands them with the CRLs to path validation, which judges each
          as evidence for the certificate its CertID names by 7b's rules. RFC 6066 8's
          "satisfactory": the end entity's own staple must be the response whose word its status
          took (the path result's new ocsp field: 0) - one unknown, stale, not yet valid, not
          authentic, about another certificate, or outweighed by a CRL ends the handshake
          bad_certificate_status_response (113), as does an end entity left undetermined with its
          own staple; a CA's undetermined status is certificate_unknown, a revocation
          certificate_revoked; a peer that staples nothing is judged by the CRLs alone. An end
          entity nobody judges - not asked by the flags, exempt by noRevAvail, or trusted as
          itself (an anchor is trusted as given) - leaves its staple unjudged.
        - **httpasm_path_result.ocsp** (the reserved word's place): the index of the response whose
          word the end entity's status took - an authentic revocation, or the newest current
          authentic hold or good -; -1 judged with none (unknown, none authentic and current, a
          CRL's listing overruling a good); -2 not judged (no revocation asked, exempt, the
          anchor's own certificate, a path that failed before it).
        - **Decisions**: the responses are the caller's, refreshed by a new configuration (as a new
          certificate is: a stale staple ends clients' handshakes - the footgun says so); the
          server queries no responder, so a ClientHello's responder_id_list and request_extensions
          are read and not used (RFC 6066 8-p10's SHOULDs deferred as an option: the response is
          prepared ahead, as OpenSSL's and Go's servers staple); must-staple (RFC 7633) is not
          read - a client that wants every server's status known sets END_ENTITY without SOFT; TLS
          1.2's CertificateStatus message is M3 step 9's.
        - **Proof**: `TlsStaplingTests` (23 cases, both engines in one process over
          ValidationPki's certificates: the server's staple judged - good VERIFIED with path.ocsp
          0, revoked and held 44, unknown, stale, not yet valid, forged and another certificate's
          113 -, beside the CRLs - a listing after a good 44, an unknown beside covering CRLs 113,
          the CA by its CRL and the leaf by its staple VERIFIED -, without one - hard 46, soft and
          with covering CRLs VERIFIED -, each certificate's own - both, the leaf's alone 46, the
          CA's revoked 44, the CA's alone 46 -, only for a client that asks; a client's staple
          judged by a server that asks (good, revoked, unknown, none, not asked); each Certificate
          of a connection judged anew (a scripted client staples in the handshake, not after it);
          every handshake shape - a retry, compressed in slots 6 to 8, post-handshake
          authentication, a resumption carrying the verdict -; the server's answer to every
          status_request a scripted hello sends (ocsp as ours, naming a responder with a nonce,
          another type, status_request_v2 alone and beside it, a list past its data), and its
          choice per hello after a HelloRetryRequest that drops or adds the ask; our hello's offer
          octet for octet and the 9 octets init sizes it with (the longest protocol list a hello
          sends in one record, 9 shorter with the flag); the client's choice per post-handshake
          request against a scripted server; the stapled twins built octet for octet, output_min's
          growth, every refusal (-1, -2, -3) and every bound (HTTPASM_TLS_STAPLE_MAX, beside a
          credential, and a stapled message's uint24 body - a chain of 16 MiB, its twin one octet
          past refused and exactly at it taken, the credential's twin too); the credential's stapled twin; the unjudged leaves - noRevAvail, and trusted
          as itself with a good, a revoked and an unknown staple), `TlsStaplingInteropTests` (20:
          OpenSSL 3.0.13 and 3.5.9 each - our client judging `s_server -status_file`'s staple, good
          VERIFIED and path.ocsp 0, revoked 44, unknown 113, each alert in s_server's errors;
          `s_client -status` printing our server's staple - the leaf's, once, though we staple the
          CA's too -, a revoked one, "no response sent", nothing when not asked; s_client passing
          over our CertificateRequest's ask, soft VERIFIED; our client stapling nothing s_server's
          request did not ask for), `OcspValidationTests.NamesTheResponseWhoseWordTheEndEntitysStatusTook`
          (path.ocsp in path validation and building), `TlsMessageTests` (the extension's samples
          in every message - a ClientHello's, a CertificateRequest's, a Certificate entry's - beside
          the model, with every truncation and changed octet),
          and TlsClientRulesTests' unasked staple (unsupported_extension); 13 registry rows named
          (RFC 6066 8 and 11.6: 8 of 11 - p10#2 and #3 deferred as an option, p11 to M3 step 9's
          TLS 1.2; RFC 9846 4.5.1.1: 5 more, 7 of 9 - its SCT rows are step 8's); mutation testing
          (73: 72 caught - 7 once their tests were written: the samples filed under swapped
          message bits, the choice per hello and per request, the hello's 9 octets -, 1
          equivalent: a CertificateStatus's empty response, which the length's equality refuses
          too); fuzzing (`tls_server`'s configuration [0] staples; `tls_post`'s client carries a
          leaf the fuzz certificate issued and its staple, suite 0's server asking and judging -
          an end entity trusted as itself would never be judged; `ocsp_path`, `revocation`,
          `chain` and `path` check path.ocsp - its range, every tier's, -2 without revocation, the
          same soft and for the end entity alone, the same kind in reverse; 5 new seeds:
          222.5 million inputs, the seven in parallel, and tls_post 4 million more, no finding
          but slow-unit artifacts of WSL's clock steps, each input milliseconds alone; the
          deterministic replay then caught a harness bug the campaign could not: tls_post's staple
          arrays one entry short of its client's new two-certificate chain - init read past them,
          into the ASan build's zeroed redzone, and in the replay's build into the next object, a
          staple it refused -, fixed, every fuzzer's seeds and corpus replaying clean);
          tests/native/stack unchanged (no frame near a page: init with the three encoders 90,000
          octets, the header's "about 88 KiB"); the full suite (3,387 tests at v1, v2 and v3 on epoll and at v3 on io_uring, all
          passing - 3,388 with the boundary test, in the coverage gate's six runs; its first run
          failed BuildsTheStapledMessages once, at v3 on io_uring - the test's own bound on
          output_min's growth, which left out the rounding to 64 that a staple's ECDSA signature
          length, 70 to 72 octets, can cross: the interval made exact, 30 fresh runs clean); the coverage gate (the whole suite at every tier and every fuzzer's replay: every block
          and edge 7c added ran but one, listed - ha_tls_config_variant's no-chain exit, which no
          caller reaches, each holding a chain; the stapled messages' uint24 bounds, which its first
          run found unrun, reached by RefusesStapledMessagesPastAUint24, written for them).
        - **Benchmarks** (`tls/handshake/X25519, ECDSA P-256 chain, validated, stapled`, new: both
          servers staple the CA's response about the leaf, which bench.sh makes afresh each run,
          both clients ask and judge it - ours by 7b's rules inside the validation, OpenSSL's
          status callback in the stapling client's flow): 555 us at the best tier, 4.5x OpenSSL
          3.5.9's 2,437 us and 5.0x 3.0.13's 2,792; stapling adds about 60 us to our validated
          handshake (one P-256 signature and the read) and about 900 us to OpenSSL's
          (OCSP_basic_verify verifies the signer's chain again). `bench.sh ab b209437f`, three
          processes: every handshake both builds run, path_validate and chain_verify with and
          without revocation and the OCSP read, no difference (two rows undecided, their
          processes disagreeing); the validated cases have no row for b209437f, whose
          configurations end 40 octets sooner (benchmarks/README.md).
      - **7d: fetching** (first part done 2026-12-03: the transport; the second part's first
        half - two CRL stores, the path a verdict concerns, certs-only CMS - done 2026-12-03; its
        second half - the cache and the online verification - done 2026-12-03; the engines' search
        - 7d3a - done 2026-12-03; a server's staple from the online object - 7d3b - done
        2026-12-04: step 7 complete). What certificates name, fetched by the library
        itself - a CRL distribution point's CRL, an AIA's OCSP responder and caIssuers - under a
        policy for what may be reached and bounds on what it costs.
        - **CRL files** (trust.asm, `httpasm_crl_store_load` / `_free`): the trust store loader's
          twin over the same reading (files, directories, 64 MiB at most) - each file turned into
          records as it lands (a DER CRL whole when its first octet is a SEQUENCE's, else a PEM
          text's "X509 CRL" blocks), then one malloc holding the store and the room
          `httpasm_crl_store_room` sizes for them; refused CRLs counted in `skipped`.
        - **The URI** (semantics/url.asm, `httpasm_url_read`, 32 octets): an http URI read as RFC
          3986 has it - the scheme case-insensitively, "//", the authority by HA_URI_HOST (the
          rule every entry point shares: no userinfo, RFC 9110 4.2.4), a port of 1 to 65535 (empty:
          80), the path and query (no "[" or "]"), the fragment checked and dropped, nothing
          decoded; a dotted quad by the grammar flagged with its address. -2 for what the library
          does not fetch: another scheme (https needs a validation of its own: RFC 5280's http
          avoids the chicken and egg), an IP-literal, a pct-encoded name (a resolver takes names;
          IDNA is not made) - after every part is checked, so -1 always means malformed.
        - **The client's bounds** (client.asm, `httpasm_client_limit`): a response's octets
          (-EMSGSIZE: a Content-Length past them at the head, before any body is waited for; a TLS
          record whose plaintext would pass them, nothing of it copied) and a send's whole time (a
          deadline each wait polls against, the connect's own timeout still bounding each wait; sends
          that never block under it; a call interrupted, or finding nothing after its poll, made
          again - only the time ends a send). Without them a server set the cost: the input grew as
          long as octets came, and one octet per timeout held a send for ever.
        - **The fetch** (fetch.asm, `httpasm_fetch`, `httpasm_ocsp_fetch`, `httpasm_resolve`): the
          URI read, its name resolved (getaddrinfo by default; the caller's resolver plugs in),
          each address judged by the policy and the first allowed one connected to, one request with
          Host the URI's authority octet for octet (RFC 9112 3.2) and Connection: close, a 200's body
          copied into the caller's room - no redirect followed, no proxy. OCSP (RFC 6960 A.1 as RFC
          9919 6 has it): GET when the whole URL - the URI's start as written, the path, a "/", the
          request's base64 with "+", "/" and "=" percent-encoded - is 255 octets or fewer, POST with
          application/ocsp-request otherwise or to a URI with a query. Cache-Control and Age read
          as RFC 9111 has them (the first max-age, an invalid one stale, 2^31 at most, the first
          valid Age; no-store, no-cache): guidance for 7d's cache, the response's own nextUpdate
          deciding (RFC 9919 8.5).
        - **The policy** (`httpasm_fetch_address_allowed`): the URI is the certificate's, and anyone
          writes certificates - a peer's chain chooses what gets fetched. By default only what IANA's
          IPv4 Special-Purpose Address Registry (RFC 6890) calls globally reachable;
          HTTPASM_FETCH_ALLOW_LOOPBACK, _PRIVATE (RFC 1918, 6598, the documentation and benchmarking
          nets) and _LINK_LOCAL (where clouds' metadata services answer) open the rest; 0.0.0.0/8
          (which reaches the local host), multicast and 240/4 never. The address judged is the one
          connected to, after resolution: "localhost", "2130706433" and "0x7f.1" are all loopback,
          and a name's addresses are tried in turn, the refused ones skipped.
        - **Decisions**: http alone (https and LDAP passed over as RFC 5280 expects); IPv4 alone
          (the client's); no redirects, no proxies; the body's syntax is its reader's to judge;
          getaddrinfo has no timeout of its own - resolv.conf bounds it, a caller's resolver can
          bound it harder (the footgun is in the header); -2 from the reader is a URI to pass over,
          never an error to fail a verification with.
        - **Found on the way**: the M1 client's input grew without a bound and its timeout bounded
          each wait, not their sum (the client's bounds above); the first fetch rebuilt Host
          from the port it read, dropping a ":80" or a leading zero, against RFC 9112 3.2's
          "identical" (found while writing its mutations: Host is now the URI's own octets); under
          a deadline a read's EAGAIN was a timeout while a send's polled again (both poll again
          now: only the time ends a send); and three paths no test had reached, each now with the
          test that does - the loaders' directory loop failing a load on memory (a take grows the
          text only for a file past the room its reads left: faults.c's CRL directory holds 190 KiB
          and every load is judged whole under allocation failures), a send's "poll again" after
          EAGAIN (seccomp fails it in tests/native/deadline.c), and the fetch's request-target
          built flush against its frame's top (an octet past it lands on a saved register:
          tests/native/registers.c). Fixed after it in a commit of its own: the client's
          -HTTPASM_ERROR_* rule codes (1 to 37) shared their numbers with errno's (-12 was
          FIELD_VALUE and ENOMEM, -32 a rule and EPIPE) - the clients now answer a broken rule
          -(HTTPASM_ERROR_RULE + rule), HTTPASM_ERROR_RULE 0x3000: above every errno (Linux's stay
          below 4096), apart from the TLS codes (0x1000) and the fetch's (0x2001).
        - **Proof**: `UrlTests` (7: the structure; 43 http URIs into their parts, 69 refusals, 22
          passed over - each also the reference's -; every octet in ten places; 20,000 mutated URIs
          against a reference written from RFC 3986's ABNF as regular expressions; reads at a guard
          page's end, a length past 4 GiB refused before any octet is read), `AuthorityTests` (the
          reader as the authority rule's ninth entry point: every vector), `FetchTests` (28 tests over
          a scripted loopback server keeping every request: GETs and their targets, framings,
          statuses and redirects, the bounds in octets and time, the policy at every RFC 6890
          range's edges and on 100,000 random addresses against a C# table of the registry, names
          judged by their address, several addresses in turn, resolvers slow and refused, the
          defaults, Cache-Control and Age in 40 shapes, OCSP's GET line octet for octet at its 255 -
          its encoding ending in a plain character, in "%3D" and in "%3D%3D" -, POST, no-cache, and
          OpenSSL 3.0.13's and 3.5.9's own responder answering our request by GET and by POST),
          `ClientTests` (BoundsAResponseInOctets, BoundsASendInTime), `HttpsClientTests`
          (BoundsASendOverTls; BoundsTlsReadsInOctetsAndTime: a chunked answer whole in one record
          past the bound, a silent server under the total), `CrlStoreTests` (the loader, its DER
          file's CRL listing 64 certificates: the room is sized from the counts); tests/native's
          `resolve` (getaddrinfo interposed), `deadline` (new: EINTR and EAGAIN failed once at
          every call of ten entries - sendmsg, sendto, recvfrom, poll, cleartext and TLS - by
          seccomp's user notification, 581 runs, each answer whole; a stopped server under an 8 KiB
          send buffer, each request ended at its 400 ms total, not the connect's 3 s), `registers`
          (new: sentinels in rbx, rbp and r12-r15 around 48 calls of the fetch's entry points,
          targets at the frame's top among them), `faults` (the CRL loads and five fetches under
          every allocation and system call failed in turn - 1,600 whole scenarios, 24 CRL loads and
          88 fetches refused - each directory loaded alone too, every load that succeeds judged
          whole while only allocations fail); mutation testing (104: url.asm's 24, fetch.asm's 53,
          client.asm's 14 and trust.asm's 10, then f23b, r1 and r2 - 87 caught at first, each of the
          14 survivors then taken by a test written for it: u22 (a 4 GiB length at a guard page's
          end), f19 (the 255 line on a percent-encoding), f29 (a slow resolver of refused
          addresses), c9 and c14 (BoundsTlsReadsInOctetsAndTime), t4 (a DER CRL with entries), f50
          and f52 (resolve), c8 and c11 (deadline's EAGAIN), f23 (its bound made exact and its
          buffer moved flush to the frame's top, then f23b: registers), t7 (faults' 190 KiB
          directory) - but two equivalent: c2, the input's growth past the bound, which no read
          fills; c10, a TLS send without MSG_DONTWAIT - one record a send, which Linux queues whole
          without waiting for room on any GSO path (deadline.c says why); the new read rule's r1 and
          r2 caught by deadline); fuzzing (`url`, `fetch` and `crl_load` new - the reader against a
          C reference of the grammar with inet_pton for IPv6; the fetcher against a server thread
          answering the input, with client.c's oracle, its own reading of Cache-Control and Age and
          the OCSP request's form and line; the loader against the store's own DER and PEM adders -
          and `client`, `client_tls`, whose code changed: 71.3 million inputs, the five in parallel
          - url 60 million, fetch 3.5, crl_load 3, client 3, client_tls 1.8 - no finding but
          slow-unit artifacts of WSL's clock steps, each input about 20 ms alone; the corpora merged:
          url 438, fetch 534, crl_load 237, client 129 -> 184, client_tls 201 -> 202); the coverage
          gate (the whole suite at every tier on both backends, the natives and the replays: url.asm
          every block and edge, fetch.asm every block and every edge but one race; first run, 14
          markers unrun - deadline.c's runs ended by _exit, which never wrote their marks; a client
          connected with no timeout of its own under a total; a TLS input growing under a bound (a
          Content-Length body's input is sized at the head); an OCSP fetch's NULL result; a room as
          large as size_t counts - each now run; 7 listed: five edges of HA_URI_HOST's expansion in
          httpasm_url_read that its authority's end excludes ('/', '?', the empty host), the fetch's
          race between two checks of the time left, a DER take's growth the reads' 64 KiB of slack
          rules out; the idle peek's EINTR retired from the list, deadline.c injecting it; and a
          clock step's "certificate is not yet valid" in TlsClientInteropTests, the credentials
          openssl makes now dated a day back by `ca -selfsign`; then 7,925 of 7,962 blocks and
          19,802 of 20,200 edges run, the rest listed); the full suite (3,652 tests at v1, v2 and v3
          on epoll and at v3 on io_uring, all passing; on the way two tests that failed by their own
          design, each fixed in it: RestingWorkerTests judged the whole process's CPU over its quiet
          second, and the runtime's tiered compiler working through one (290 ms, every worker idle)
          failed it twice - it now judges the threads the server started, which no name picks out
          (the old epoll spin put back showed its worker named ".NET TP Worker", its creator's), the
          spin still caught at 1,090 ms; and ChainTests.TrustsTheEndEntityAsItself made anchors
          until one matched a first one's DER length, which 200 tries missed once - a pair of one
          length is now taken from a pool).
        - **Benchmarks** (`rivals/url_read` and `rivals/fetch`, new; benchmarks/README.md has the
          table): a URI a certificate names read into its parts in 68 to 140 ns, 2.3x to 6.7x
          OpenSSL's `OSSL_HTTP_parse_url` (3.0.13 and 3.5.9: it copies each part into memory it
          allocates), no tier differing (no vector code: a URI is tens of octets); a 2 KiB body
          fetched by GET on loopback, one connection a call, in 72 us against `OSSL_HTTP_get`'s
          132 us (1.8x both versions' - the kernel's connect, sends, reads and closes are most of
          either); `bench.sh ab 166da71d` on `rivals/trust_store_load`, its loader now serving CRL
          files too: no difference at either tier in three runs of three processes.
        - **What the online verification stands on** (the second part's first half, done
          2026-12-03 - each piece usable alone):
          - **Two CRL stores** (revocation.asm, `httpasm_revocation.more_crls`): a verification
            that fetches keeps what it fetched in a store of its own (the cache), while the
            engines' configurations and the caller hold theirs - one verdict must consult both,
            and never depend on how the CRLs are split between them. The two are searched as one
            store whose more_crls CRLs were all added after its crls ones. Every walk of an
            issuer's CRLs - the listing, the coverage's rounds, a delta's - goes through
            more_crls, then crls (rv_seek, rv_next: one store's walk goes from the CRL added last
            to the first, so the walk across both meets them in the one store's order, and the
            listing's first met - whose CRLReason answers when two listings of a certificate
            disagree - is the one store's); "of a tie the one added last" compares ranks (rv_rank:
            within a store the lower record was added later - records grow down from the room's
            top - and every more_crls record ranks above every crls one: the address's
            complement halved, bit 63 for more_crls's room - a total order across both with no
            counter in the records). No store is "neither".
          - **The path a verdict concerns** (chain.asm): a -1 whose verdict a path that reached
            an anchor gave (REVOKED, REVOCATION_UNKNOWN, an expired CA, ...) now carries that path
            - result.anchor, order and length, as a valid path's are - copied when the search
            keeps the verdict (32 indices, the anchor, the length: the work room 128 octets
            larger, 74,240 octets and 1,664 a certificate). Whoever acts on the verdict names a
            certificate's issuer without searching again: the next index up, or the anchor past
            the path's end - an OCSP request for a CA's status needs its issuer's name and key.
            The first such path's, as the verdict is; a -1 no path reaching an anchor gave
            (UNTRUSTED, a cut, WORK) and a -2 carry none.
          - **Certs-only CMS** (asn1/pkcs7.asm, `httpasm_pkcs7_certificates`): what an AIA's
            caIssuers may hold besides one DER certificate (RFC 5280 4.2.2.1: "a collection of
            certificates in a BER or DER encoded 'certs-only' CMS message") - a ".p7c". One
            ContentInfo exactly, BER as the sender chose it (indefinite lengths too):
            id-signedData; SignedData's version an INTEGER of 0 to 5, digestAlgorithms and
            signerInfos SETs (their members not read: nothing verifies a signature here - a
            certs-only message has none - and every certificate is judged where a path uses it),
            encapContentInfo a SEQUENCE starting with an OBJECT IDENTIFIER, certificates [0] and
            crls [1] in their order, nothing after signerInfos, after SignedData or after content
            [0]. Every member of the set must be an element; each Certificate that reads whole as
            DER is one of the answer's, in the set's order (pointers into the message: nothing
            allocated), attribute certificates and other choices passed over; nothing written on
            -1 (the structure and every member read first).
          - **Decisions**: a second store, not one store the online verification owns (its first
            draft made the caller's crls NULL and copied every local CRL in): the engines' CRLs
            stay where their configurations hold them, nothing copied, no lock over a caller's
            store; ranks by address (httpasm_crl_record unchanged); the kept path in the
            result's own fields (no new output); a .p7c's certificates must be DER (a signature
            covers DER octets: one encoded otherwise could never be validated), the message
            around them BER.
          - **Proof**: Pki.Validate and Pki.Build run every revocation case three ways unless a
            test's hook edits the one store or its block - every CRL in crls, every one in
            more_crls (crls NULL), split in halves in their order (the first half in crls) - each
            verdict the first's (status, error, index, reason, the response taken): every
            revocation case of RevocationTests, OcspValidationTests, CrlStoreTests and ChainTests
            is a differential of the two-store walk (a mutation that never walked the second store
            failed dozens); RevocationTests.CountsTheSecondStoresCrlsAsAddedLast (two CRLs of one
            thisUpdate - a hold and its release - in two stores whose rooms are one block's
            halves, more_crls's above and below: more_crls's decides either way);
            ChainTests.AnswersThePathItsVerdictConcerns (a CA's verdict with the anchor past the
            path's end, the end entity's with its issuer next, the second of two anchors,
            UNTRUSTED with none) and Pki.Build's shape on every answer (a kept path whole, no
            other refusal carrying any); `Pkcs7Tests` (7: one, three and no certificates beside
            crls under every CMSVersion; every refusal by shape and every truncation;
            RefusesEachFieldOutOfPlace's 20 messages built field by field, each one field out of
            place from one that reads; members passed over; the room, a canary after it; BER's
            indefinite lengths; OpenSSL's `crl2pkcs7 -nocrl` message - each at a guard page's end,
            each refusal writing nothing); mutation testing (37: the walk and its ranks 13, the
            kept path 4, the reader 20 - 36 caught, k2 by an abort, p5 by the count call's NULL
            arrays, s4 by a hang; one equivalent, s10: the first round's rank bound 0 instead of
            -1, read only at a thisUpdate of INT64_MAX, which no time reaches; p11, an element
            after content [0] taken, survived the first round - RefusesEachFieldOutOfPlace was
            written for it, and the eight checks it covers, then mutated, were all caught);
            fuzzing (`pkcs7`, new: the reader at every tier against canaries - nothing written on
            -1, nothing past the room, the count the same with no room, each certificate inside
            the message after the one before and reading whole; 17 seeds; `revocation` with the
            CRLs also split across the two stores at a point the input's hash picks - the one
            store's verdict exactly; `chain` with its oracle made whole - a refusal carries no
            path, or the kept one, which validated again directly gives the same refusal at the
            same place; and `path`, `ocsp_path`: 245 million inputs, the five in parallel - pkcs7
            150 million, path 35, revocation 25, ocsp_path 25, chain 10 - no finding but a
            slow-unit artifact each, all five written in the same 11-second stall, each input 20
            to 30 ms alone; the corpora merged: pkcs7 217, revocation 445 -> 464, chain 438 ->
            448, path 421 -> 429, ocsp_path 504 -> 516); the coverage gate (the whole suite at
            every tier on both backends, the natives and the replays: pkcs7.asm, revocation.asm
            and chain.asm every block; first run, the chain replay stopped (below) and five
            markers unrun, each listed - rv_seek's and rv_next's guards for no store at all (the
            walks run only after .crls found one), pkcs7.asm's second read of a set's member
            (.check read every one first), and the rounds' tie of a rank above the best's in
            rv_crls and rv_delta (the walk across both stores meets an issuer's CRLs in falling
            rank, so of a tie the first met is already the one added last: 7a's two entries for
            the address comparison the rank replaced, moved to it); then 7,945 of 7,982 blocks and
            19,891 of 20,292 edges run, the rest listed); tests/native/stack's revocation cases 16
            to 32 octets deeper (rv_next's frame under the walks: 9,912 and 10,056 octets with
            CRLs, 12,520 and 12,664 with OCSP - the header's "about 10 KiB" and "about 12.5 KiB"
            stand); the full suite (3,663 tests at v1, v2 and v3 on epoll and at v3 on io_uring,
            all passing).
          - **Found on the way**: the chain fuzzer's oracle still required every refusal to
            carry no path - the coverage gate's replay stopped on its seed-003, a kept verdict;
            and its direct validation's room was 6c's path work (70,720 octets and 512 a
            certificate), short for a path of 28 certificates or more since the work grew to
            73,024 - sized for the longest path now, checked when the fuzzer starts.
          - **Benchmarks** (`rivals/pkcs7_certificates`, new; benchmarks/README.md has the
            table): a CA's certs-only .p7c (the revocation fixtures' CA and root, as `openssl
            crl2pkcs7 -nocrl` writes one) read into its two certificates in 1.37 us, the best tier
            and v1 alike (no vector code: the message is a few elements, each certificate's own
            read the cost), against OpenSSL's `d2i_PKCS7` in 291 us (3.0.13) and 53.5 us (3.5.9) -
            212x and 39x: OpenSSL decodes every certificate whole into an X509 it allocates, its
            public key included, where ours reads each certificate's structure and leaves its key
            to the path that uses it. `bench.sh ab d0d55eeb` (three processes, every verdict
            unanimous): `path_validate` and `chain_verify` without revocation, with both CRLs and
            with the OCSP responses, and the handshakes over the ECDSA chain - as received,
            validated, validated and stapled - no difference at the best tier or at v1 (0.973x to
            1.046x across the processes): the walk across two stores and the kept path cost
            nothing measurable.
        - **The online verification** (the second part's second half, done 2026-12-03):
          `httpasm_chain_verify_online` over an online object (online.asm, outer library:
          `httpasm_online_create` / `_destroy` / `_stats_get`, `httpasm_online_work`; struct ids 75,
          76). httpasm_chain_verify answers from what it is given; this one, while the verdict is one
          a fetch could change, fetches that and searches again - REVOCATION_UNKNOWN at a
          certificate: its OCSP responder first (the request built for the issuer the kept path
          names - 7d2a's - a SHA-256 CertID, no nonce), then its distribution points' CRLs (each
          fullName's http URIs, then freshestCRL's); UNTRUSTED at a certificate (the deepest dead
          branch's top): its caIssuers' certificates (one DER certificate or a certs-only message:
          7d2a's reader), copied into the work room and added to the list (HTTPASM_ONLINE_ISSUERS,
          4, at most; 16 KiB each) - until the verdict stands, nothing is left to try (each key
          tried once a verification, 64 keys at most) or max_fetches is spent.
          - **The cache**: a reader-writer lock (searches read it, adds write it, no lock is held
            while fetching); entries keyed by SHA-256 - of the OCSP request, or of the kind's octet
            and the URI (one URI named as a caIssuers and as a distribution point is two keys) -
            each with its expiry and fetch order; the CRLs in one httpasm_crl_store the object
            owns, every verification's more_crls (7d2a's second store), added in place while its
            room holds them, else rebuilt into a room twice their size (1 MiB at least) with the
            live CRLs added again in their order, so rv_rank's "added later" keeps its meaning (the
            records renumbered only once every one is in); a store left with no CRL keeps no room.
            Fresh means fresh at the verification's own time (options->time: deterministic tests,
            and a verification about another moment judges the cache as of that moment); expiry
            is a CRL's nextUpdate, the responses' earliest nextUpdate (a response without one is
            never kept: RFC 9919 5), a day for a caIssuers body - each capped by Cache-Control's
            max-age (RFC 9919 7.1); a stale entry is fetched again with no-cache (7.2). Past
            max_octets the entries fetched longest ago go first; a CRL leaving rebuilds the store,
            so no CRL stays consulted that no entry lists. A CRL in the store is consulted until
            its own nextUpdate: its entry's max-age governs only fetching it again when its URI is
            needed (the header's footgun).
          - **The trial**: the fetches are plain http, and anyone on the path can answer them. A
            forged answer cannot make a verdict wrong (path validation verifies every signature)
            but, kept as fresh, it would shut the genuine one out of the cache for every
            verification for as long as it claimed. So the entry a verification took for a
            certificate - fetched or found in the cache - is dropped when the search after it is
            still the same verdict at the same certificate: it decided nothing (forged,
            unauthorized, out of scope, "unknown").
          - **Soft**: the searches judge hard - an undetermined status is what a fetch is for - and
            one more judges soft only when the last verdict is REVOCATION_UNKNOWN. Stricter than
            httpasm_chain_verify under SOFT, which judges every path soft: a determined failure
            (the first path to reach an anchor REVOKED) stands even beside a path whose status is
            only undetermined - the header's footgun.
          - **Lifetimes**: a CRL or a response is read under the read lock only (the result keeps
            an index, path.ocsp, never a pointer: past the caller's ocsp_count it names one the
            cache held); a fetched issuer is copied into the work room (a valid path's policy set
            points into its certificates). The work room: httpasm_chain_work for count + 4, the
            state (64-aligned inside it) and four 16 KiB copies.
          - **What it says it did** (httpasm_online_stats, 56 octets): entries, their octets,
            fetches, dropped, searches (each one httpasm_chain_verify: a verification's cost),
            the store's CRLs and its room (malloc'd beside the bodies, not bounded by max_octets).
          - **Decisions**: OCSP first (RFC 9919 4.1), one responder's answer judged per
            certificate (a refused or stale one: the CRLs next, the other responders not asked -
            they answer for the same CA alike); http alone (https, ldap: passed over, no fetch
            counted); a request past 512 octets - a serial number far past RFC 5280's 20 - asks no
            responder; a body too large for the cache serves the verification (an issuer's copy)
            and is not kept; a refusal is httpasm_chain_verify's own (asked with no room, so the
            result has its shape exactly), and a count of 0 or past 64 is its LENGTH before
            anything else is read - a room claimed as SIZE_MAX included.
          - **Proof**: `OnlineTests` (44, against a loopback responder the test PKI's certificates
            name: the responders asked and their answers kept, the CRLs when they fail, the trial
            dropping a forged response and a forged CRL, a missing issuer from caIssuers as DER and
            as a message, the bounds and flags, soft only at the end and stricter than
            httpasm_chain_verify's, the caller's refusals - a NULL each, a room one octet short, a
            stapled count of 2^40 over arrays of one -, expiry and no-cache, max-age on responses
            and CRLs, eviction past max_octets (an exact fit kept), the store rebuilt around the
            CRLs that stay and renumbered, rebuilt larger when full (its room checked against
            httpasm_crl_store_room), 40 entries, 64 verifications on 8 threads at once, the
            AIA's and distribution points' grammar, each request's CertID decoded from the GET,
            a 600-octet serial's request past its room); the natives - registers (every argument
            register and the callee-saved ones across each entry point), faults (78 children's
            online verifications through every allocation's and system call's failure: 0 children
            that did not end), stack (14,552 octets at best: a fetched CRL added to the store,
            httpasm_crl_store_add under this function's frames; 3,698 sized runs); mutation
            testing (86: 81 caught, 5 equivalent - an expired response judged too (a verification's
            keys were taken fresh at its own time, which does not move), an unsuccessful response
            and one without nextUpdate kept (the reader refuses responseBytes after an error
            status; a missing nextUpdate reads 0, stale at once), a relative name read as a
            fullName (no GeneralName starts 0x30), the message cap of four removed (the state's
            layout makes the overread land on pointers past 16 KiB and on the list's own
            certificates); 20 survived the first round - each with its test now: the canary as
            large as any room, the URI's kind, the CertID, a day's life, the store's CRLs and room,
            an exact fit, 40 entries, renumbering, max-age on a CRL); fuzzing (`online`, new: each
            fetch answered by the PKI or by the input's next body, the answers checked - 0 or -1
            with a path error, the fetches and the octets within their bounds, the store's CRLs
            within the entries and a room exactly while it holds one, and a second verification
            with every answer genuine valid: nothing the first kept shut the genuine out - 4
            million inputs in 2,435 s and 228,000 more after the store's oracles were added, no
            finding but a "slow unit" of 12 s early in each run, an artifact: the input runs in 20
            ms alone, and a run of 20,000 inputs that reported one took 13.7 s by the monotonic
            clock; the corpus merged: 162 inputs); the coverage gate (passed on its first run: 8,100
            of 8,141 blocks and 20,232 of 20,658 edges, each of the 467 unrun markers listed -
            online.asm 155 of 159 blocks and 341 of 366 edges, its 29 unrun listed with their
            reasons: glibc's rwlock init, ov_drop_pending's race, the readers' checks the extension
            reader and path validation made first, the sizes no process holds, a slot that cannot
            be short once an entry left); the full suite (3,707 tests at v1, v2 and v3 on epoll and
            at v3 on io_uring, all passing).
          - **Found on the way**: a responder's URI went to the fetch unread - an https or ldap one
            counted a fetch (now read first, as the distribution points' are); a refused first CRL
            left the store an empty room of 1 MiB (now freed); the request-past-its-room branch,
            thought unreachable, is a long serial's.
          - **Benchmarks** (`rivals/chain_verify` and `rivals/chain_verify_online` over online_pki.h's
            Ed25519 PKI, new; benchmarks/README.md has the table): [leaf, CA], every status judged
            hard, in 181 us with its two CRLs given and in 181 us with them in the cache (the read
            lock, the state and the list: under half a microsecond more) - OpenSSL's
            X509_verify_cert with the same CRLs 802 us (3.0.13) and 609 us (3.5.9): 4.4x and 3.4x;
            with its two OCSP responses given 184 us, in the cache 374 us - a response joins a search
            only once its certificate's status is the verdict, three searches (the next change takes
            the cache's responses before the first). `bench.sh ab 25018ab4` (three processes):
            path_validate, chain_verify and the validated handshakes no different at either tier
            (0.996x to 1.008x).
        - **The cache's answers before the first search** (done 2026-12-03, after the online
          verification's benchmark): a response joined a search only once its certificate's
          status was the verdict, so a verification whose responses the cache held searched once a
          certificate and once more (374 us for [leaf, CA], against 184 with the pair given). Now,
          before the first search, each received certificate's response is looked up under the
          issuer it most likely has - the next certificate in the list when that one's subject is
          its issuer name, octet for octet (RFC 9846 4.4.2: each certificate should certify the
          one before it), and the trust store's anchors of that name (httpasm_trust_store_query) -
          and a fresh one joins the responses judged, its key tried (ov_speculate, ov_cached).
          - **Decisions**: the next certificate alone, never a search of the list (a peer's 64
            certificates cost 64 reads, not 64 squared); a wrong guess costs a request and a
            lookup (its key is no response's); skipped with NO_OCSP or an empty cache; nothing is
            fetched and nothing taken this way is on trial (each entry was, in the verification
            that fetched it) - one that decides nothing at this moment (its thisUpdate ahead) is
            tried, so its certificate's verdict goes to the CRLs, and it stays kept. A list in
            another order costs a search more each certificate whose issuer is not next to it.
            The stack: httpasm_trust_store_query's canonical form under the online frames - the
            header's "about 20.5 KiB" (14,088 octets measured with the fixtures' short names).
          - **Proof**: OnlineTests.TakesTheCachesAnswersBeforeTheFirstSearch ([leaf, CA] and
            [leaf, sub-CA, CA] in one search from the cache, by httpasm_online_stats' searches;
            lists in other orders - a stranger of another name length, one of the same length, the
            root itself in the list (one key found twice, taken once), octets that are no
            certificate; a cached response not yet valid: tried, not asked again, kept), the room
            found full at a next certificate and at an anchor (64 stapled), a long serial's
            request past its room; registers and stack natives (a second online case: the
            responses cached); mutation testing (9: 8 caught, 1 equivalent - the names compared by
            length alone, a wrong issuer's key being no response's); online.asm's two new unrun
            markers listed (the tried list cannot fill before the list of responses; a read
            certificate's issuer is always a Name to the trust store's query); the online fuzzer
            (390,558 inputs, no finding); the coverage gate (first run: 8,110 of 8,151 blocks,
            20,264 of 20,692 edges, each of the 469 unrun markers listed); the full suite (3,708
            tests at every tier on both backends, all passing).
          - **Benchmarks**: `bench.sh ab 600c8312` (the online verification's commit; three
            processes): `rivals/chain_verify_online`, its two OCSP responses in the cache, 2.00x
            faster at the best tier and at v1 in every process - 373.6 us to 186.3 us, the pair
            given costing 183.6: about 3 us of lookups where two searches were; the CRL rows and
            the given ones no different (0.997x to 1.006x).
        - **The engines' search** (7d3a, done 2026-12-03): a TLS configuration's `verify` - an
          `httpasm_chain_verify_fn`, httpasm_chain_verify's contract with a context first - with
          `verify_context` and `verify_room` (both roles, beside the validation fields: config.asm
          asserts their offsets agree; 464 octets each now). The engine calls it where it would
          call httpasm_chain_verify, in a room sized by the larger of httpasm_chain_work(chain_max)
          and verify_room - counted in the connection's memory at init (360 + 32 chain_max + that,
          rounded up to 64), nothing allocated per handshake. `httpasm_online_verify` (outer
          library) is httpasm_chain_verify_online in that shape - two instructions: the first two
          arguments swapped, a jump - so `verify = httpasm_online_verify`, an online object as the
          context and `httpasm_online_work(chain_max)` as the room make a client, or a server
          judging client certificates, fetch what its verdict on the peer's chain lacks: OCSP
          responses, CRLs, a missing issuer.
          - **Decisions**: init refuses a context or a room without a verify, a room past
            HTTPASM_TLS_VERIFY_ROOM_MAX (16 MiB: the memory's sums stay far from a carry) and a
            verify without a trust store; client_init and server_init refuse a room edited past its
            most after init (a sum that would wrap); a configuration the SNI callback switches to
            (4f) may search only within the room the started one made (its verify_room no larger,
            or none); the engine trusts the search's answer and result alone - any answer but 0 and
            -1, or a -1 whose error the alert table does not know (NONE included), is
            internal_error, and after a 0 the end entity's extensions are the engine's own reading
            (a client's, read for its name before the search; a server's, read then), never the
            search's room; the search runs inside httpasm_tls13_receive, on its caller's thread and
            stack - a fetching one blocks for the network's time (an event loop's object is
            HTTPASM_ONLINE_CACHED, its cache filled by a thread of its own): the header's footguns.
          - **The staple keeps its word**: with the peer's staples (HTTPASM_TLS_STATUS_REQUEST),
            the end entity's own staple must be the response whose word its status took (7c: RFC
            6066 8's "satisfactory", path.ocsp 0). The online verification puts the caller's
            responses first and its own after them, but its speculation (the cache's answers before
            the first search) took the end entity's cached response too - and a newer one outranks
            a current staple (the newest authentic word wins), so a valid handshake ended
            bad_certificate_status_response. Now the end entity is left to the caller's responses
            when it gave any: the cache's joins only when they leave its status undetermined - a
            stale staple is then still unsatisfactory, as it is without a search of the
            configuration's.
          - **Found on the way** (a review of the step before its gates): the engine read the end
            entity's extensions out of the search's room (ha_chain_leaf: httpasm_chain_verify's
            slot layout), which httpasm_chain_verify_fn never promised - a search that judged
            another way would have handed the engine a pointer of whatever its room held (the
            mutant that reads the room again crashes the test host under a search that fills it
            with 0xA5); and the staple above.
          - **Proof**: OnlineTests (the TLS cases, handshakes in memory over the loopback PKI: a
            client fetching what a server's chain lacks, a second connection taking both answers
            from the cache in one search; certificate_revoked, and every responder down -
            certificate_unknown hard, VERIFIED soft; a server judging a client's chain; a server
            sending its leaf alone, the CA fetched by caIssuers and the path naming index 1; the
            fields as init and the connections' inits judge them and the memory they count; what
            the engine hands a search of the caller's; the staple's word over the cache's newer
            response and a stale staple still unsatisfactory - in a handshake and directly),
            TlsValidationTests (an SNI switch only to a search its room holds; a forging search
            that fills its room with 0xA5 and answers anything: keyUsage by the engine's own
            reading on both sides, bad_certificate for a client leaf whose extensions do not read,
            internal_error for each answer it has no business giving, unknown_ca for its
            UNTRUSTED); the natives - registers (httpasm_online_verify from the cache: every
            callee-saved register kept, the swap reaching the verification), stack (a server
            judging a client's chain through httpasm_online_verify, both CRLs fetched and added
            under the engine's frames: 24,544 octets at best - the header's figure); mutation
            testing (18, all caught: 13 for the hook - 4 of them survivors of the first round,
            each with its test now: the room counted in the memory, a verify alone without a
            store, a room edited past its most after init on each side - and 5 for the two
            fixes); the coverage gate (passed on its first run: 8,118 of 8,159 blocks and 20,288 of
            20,716 edges, each of the 469 unrun markers listed - tls/verify.asm 49 of 49 blocks and
            125 of 128 edges, its three unrun listed: two certificate reads ha_tls_peer_leaf made
            first, a client's room always holding a reference; the two entries a search made
            reachable - an answer of -2, an error past the table - removed); the online fuzzer (400,000
            inputs, no finding); the full suite (3,717 tests at v1, v2 and v3 on epoll and at v3 on
            io_uring, all passing).
          - **Benchmarks**: `bench.sh ab aa1289d0` (three processes): the handshakes over the ECDSA
            chain - as received, validated, validated and stapled - and the online verification's
            rows (its CRLs, its responses in the cache) no different at the best tier or at v1
            (0.991x to 1.005x): a configuration without a search costs what it cost.
        - **A server's staple** (7d3b, done 2026-12-04): `httpasm_online_staple` (outer library) -
          the OCSP response a server staples for its own certificate (RFC 6066 8; a configuration's
          ocsp[0], 7c), fetched through the online object. Its chain is judged by
          httpasm_chain_verify_online at the time given, the end entity's status alone and hard
          (END_ENTITY; no purpose, flags or policies: the staple concerns the status, not the
          role), so the leaf's responder is asked - the cache's fresh answer first - and the
          response whose word that status took is copied into the caller's room by the search that
          decided, under the cache's read lock (ov_pass's ov_staple_copy): once the verification
          returns, another thread's add may evict the entry, and a copy made then could read freed
          memory. Its expiry comes with it - the entry's: nextUpdate, or sooner under the
          responder's max-age - the moment to ask again.
          - **Decisions**: the store may hold the server's root or its issuer alone (the end
            entity's status is judged under an anchor's certificate as under a received
            issuer's); -1 for nothing to staple - a chain not valid (REVOKED: not a certificate to
            serve) or valid with no response deciding (a CRL did, or noRevAvail) - and -EMSGSIZE for
            a room too small, nothing copied; the refresh is the server's (a new configuration with
            the new response before the old one's nextUpdate: the header's footgun). The state's
            staple request is its last field (no field before it moved); the verification's frame
            grew 16 octets for it (the header's stack figures now 14,568 and 14,104).
          - **Proof**: OnlineTests (the staple fetched once - the leaf's responder asked, the CA's
            never - and copied whole, its expiry the nextUpdate; from the cache next time and under
            the issuer alone as the anchor; served by a configuration to a validating client asking
            for staples: VERIFIED, path.ocsp 0; nothing for a revoked leaf, a failing responder, an
            object of CRLs alone or an untrusted chain, the room untouched; the room's bounds - one
            octet short -EMSGSIZE, the exact size, a NULL room without and with a capacity (the
            latter -2 before any request), max-age's expiry; the refusals; the expiry of the
            deciding response wherever it stands among the cache's, and past a key whose entry an
            add evicted - every work room filled with 0xA5 first, the verification's included: it
            reads nothing it did not write); the natives - registers (kept_call widened to twelve
            arguments, six on the stack: the staple from the cache, its octets and expiry checked),
            stack (14,216 octets: the leaf's response fetched, then copied); the online fuzzer's
            new oracle (each input's object staples the leaf - -1, or a response someone served
            copied whole, its expiry, -EMSGSIZE one octet short: 400,000 inputs, no finding, its
            counters 85 -> 91); mutation testing (17: 16 caught, 1 equivalent - a copy after a
            search that answered -1, whose path.ocsp chain.asm leaves -2; the index's bound survived
            the first round only because the tests' rooms were fresh zeros: filled with 0xA5 now);
            the coverage gate (8,129 of 8,170 blocks and 20,313 of 20,742 edges, each of the 470
            unrun markers listed - online.asm 177 of 181 and 398 of 426, its one new unrun the walk's
            "the keys ran out", listed; its first run lost a faults child that hung 20 s under the
            scenario where shutdown fails, in a step that does not call it - not seen again in three
            runs - and with it 17 markers of other files); the full suite (3,723 tests at v1, v2 and
            v3 on epoll and at v3 on io_uring, all passing).
   8. **Certificate Transparency.** SCTs from the certificate, the TLS extension and OCSP
      (RFC 6962; RFC 9162's version 2 read), their signatures checked against a supplied log
      list, and a policy (how many, from which logs, by the certificate's lifetime). In three
      parts (planned 2026-12-04):
      - **8a, the judgment** (Core: asn1/ct.asm): a SignedCertificateTimestampList walked
        (RFC 6962 3.3: SerializedSCT<1..2^16-1> each) and each SCT read - v1's (version 0, the
        log's 32-octet id, the timestamp in ms, its extensions, the digitally-signed's hash and
        signature algorithms and signature) and v2's TransItems (RFC 9162 4.5: x509_sct_v2 and
        precert_sct_v2 - the log id an OID, read; judged only when its log is a v2 log of the
        list); each verified by its log's key (an SPKI: P-256 or RSA of 2,048 bits at least
        under SHA-256 for v1, Ed25519 too for v2) over the signed structure rebuilt - an
        x509_entry over the end entity's DER, a precert_entry over the issuer's SPKI hash and the
        end entity's TBSCertificate re-encoded without its SCT list extension (the [3] wrapper
        dropped when it was the only one); a timestamp past the time given is refused (6962
        5.2). The log list is the caller's (an array: each log's SPKI, operator, state - usable,
        qualified, read-only, retired since a moment, pending, rejected - and the notAfter
        interval it accepts), its ids computed at init and searched in its order; the policy's numbers
        (Chrome's and Apple's by default: embedded SCTs 2 for a lifetime of 180 days or less and
        3 above it, delivered ones 2, from two operators at least, one from a log usable now)
        are fields a caller may change. The verdict: compliant or not, and each SCT's why.
        - **The judgment** (8a, done 2026-12-04): asn1/ct.asm (Core) - httpasm_sct_list_init and
          httpasm_sct_next (one walk for both lists: an item's first octet 0 a v1 SCT, 01 02 and 01 03
          the v2 TransItems, anything else passed over), httpasm_ct_log_init, httpasm_sct_verify (one
          SCT: its log, algorithm, timestamp, its log's state and notAfter interval, then its
          signature) and httpasm_ct_check (every source, then the policy); asn1/ocsp.asm keeps a single
          response's SCT list (1.3.6.1.4.1.11129.2.4.5: httpasm_ocsp_single.sct_list, 112 octets now).
          - **Decisions**: the entry an SCT stands for is never built - its octets are parts (the
            certificate's own as they lie; only the entry's head, the re-encoded DER lengths of the
            TBSCertificate, its [3] and its Extensions, and the extensions' length written in the
            frame) fed to tls/sign.asm's ha_tls_verify_parts: no allocation, no copy of a certificate
            per SCT (9,280 octets of stack, measured); a v1 RSA log verified under RFC 9963's
            rsa_pkcs1_sha256_legacy code point, a v2 log under its key's kind; logs searched in the
            caller's order, the first of an id, a v1 SCT never finding a v2 log; at most HTTPASM_CT_MAX
            (32) records, nothing read past them (a peer's lists cannot make a client verify more than
            32 signatures); CT data are public: nothing constant time. Refused, not judged (found while
            writing the fuzzer's model, before anything shipped): a time before 1970 or past
            (2^63 - 1) / 1000 seconds - its milliseconds, compared unsigned with an SCT's timestamp,
            would wrap and put no SCT in the future - and a log's state_since out of that range (a
            retired log's SCTs would all count); and httpasm_sct_next writes the SCT only for a 1, as
            its contract said (it wrote some fields before checking the last lengths).
          - **Proof**: CtTests (31: the twenty public chains' SCTs against Chrome's list as captured,
            each failing flipped, as a TLS SCT and before its stamp; the walk's every malformed shape
            against a guard page, the SCT untouched; the log inits and their refusals; each entry kind
            rebuilt and verified - v1 x509 by TLS and OCSP from P-256 and RSA logs, v1 precert with the
            SCT list first, in the middle, last and alone, v2 x509 and precert from P-256 and Ed25519
            logs; the three rewritten lengths and the certificate's own [3] at 127, 128, 255, 256,
            65,535 and 65,536 octets; the log found by its whole name; the cheap verdicts at their
            edges; the policy's rules; the staple's SCT list; the cap; certificates of 2^24 - 1 and 2^24
            octets; the refusals); the natives - registers (every entry point, and one SCT judged twice
            at one depth, with the issuer's key and without it: never VALID from the hash the first call
            left in the frame), stack (9,280 octets); the fuzzer tests/fuzz/transparency.c (new: a model
            of its own - the walk, the entries, the precertificate's re-encoding, the judgment through
            httpasm_signature_verify's X.509 route, the policy - the harness four logs signing over
            entries it builds, on fixture, raw and constructed certificates whose paddings cross every
            DER length size: 1,500,000 inputs, no finding; 449 inputs merged); mutation testing (87,
            then the first round's 8 survivors with their tests: all caught but one equivalent, a v1 log
            searched by OID that its zero oid_length passes over first); the coverage gate (8,230 of 8,271 blocks and 20,584 of 21,016 edges, each of the 473 unrun markers listed - ct.asm 100 of 100 blocks and 257 of 260 edges, its three unrun CT_RECORD's room check where the walk checked first; ocsp.asm's os_extensions mode 0, which no caller asks any more, listed);
            the full suite (3,756 tests at v1, v2 and v3 on epoll and at v3 on io_uring, all passing).
          - **Benchmarks**: rivals/ct_check (new rows): the Let's Encrypt end entity from its DER to the verdict - two embedded P-256 SCTs in 112 us (3.98x OpenSSL 3.5.9's d2i_X509 and SCT_LIST_validate, 13.2x 3.0.13's), with an RSA log's TLS SCT 130 us (4.13x, 14.5x): ours costs its two verifications, OpenSSL about 134 us more an SCT (3.0.13: 630) for the precertificate it re-encodes and the contexts it sets up
      - **8b, the client** (both engines' validation, tls/verify.asm): a configuration's log list
        and policy make the client offer signed_certificate_timestamp (18) and take it in the end
        entity's CertificateEntry (RFC 9846 4.5.1, 4.5.1.1), and judge, once the path is valid, the SCTs
        of all three sources - the certificate's extension, the entry's, and the staple's single
        response (1.3.6.1.4.1.11129.2.4.5: the OCSP reader keeps it) - against the policy; a
        chain that does not comply ends the handshake certificate_unknown.
      - **8c, the server**: a configuration's SignedCertificateTimestampList sent in the end
        entity's CertificateEntry to a client that offered the extension (RFC 6962 3.3.1: only to
        those), as SCT twins of the variants init makes (the plan said spliced into the variant
        sent: a CompressedCertificate is made at init and cannot be spliced, and Chrome offers
        both).
        - **In the engines** (8b and 8c, done 2026-12-04): both configurations (552 octets, CF_SAME's
          layout) take ct_logs, ct_log_count and ct_policy - the logs (each httpasm_ct_log_init's) and
          the policy a peer's chain's SCTs are judged by, a trust store needed beside them - and scts,
          scts_length - our own list; HTTPASM_TLS_CT_SOFT records a chain that does not comply instead
          of refusing it; httpasm_tls13_peer_ct reports the verdict (0 none, 1 judged here, 2 resumed
          from a session or ticket judged compliant). A client with logs offers signed_certificate_timestamp,
          empty, in every ClientHello (a retry's, a resumption's, ECH's inner and outer); a server with
          logs asks in its CertificateRequests, the handshake's and a post-handshake one's (RFC 9846's
          table puts the extension in CR). An entry may carry a list only when asked
          (unsupported_extension), on any entry, the leaf's alone read; its shape is TLS's (xc_sct:
          a 2-octet length the data's rest, one SerializedSCT at least, each of one octet at least and
          within it - decode_error), the SCTs inside CT's. Once the path is valid and its staple
          satisfactory, tls/verify.asm judges the end entity's SCTs from RFC 6962 3.3's three sources -
          the certificate's own list, the entry's, and the single response about it in its staple
          (asn1/ct.asm's ha_ct_staple_list: the first that names the certificate's serial and its
          issuer key's hash under the single's own algorithm and carries a list) - by httpasm_ct_check
          at the validation's time, the result kept in the validation room (VS_CT; the room's head
          464 octets now) for peer_ct; a chain that does not comply ends the handshake
          certificate_unknown. A server's SCT twins - each variant made (the plain message, the
          credential's, their stapled twins) again with the list's extension last in the leaf's
          entry, variants 4 to 7 of ha_tls_config_variant, compressed in each algorithm (24 slots) -
          go to a hello that offered the extension, chosen per hello as the staple is; a client's go
          to a request that asked. Sessions and tickets carry HTTPASM_TLS_TICKET_CT beside VERIFIED
          when the engine judged the peer's SCTs compliant (here, or behind the one resumed): a
          configuration with logs offers or takes only such.
          - **Decisions**: twins, not a splice (above); the issuer's key for a precertificate's SCTs
            is the path's - the received certificate after the end entity in its order, or the
            anchor's for a path of one - and a configuration's own search's answer is taken only where
            the engine can vouch for it (the order inside the work room with an index among the
            received certificates, the anchor one of the store's on its boundary): otherwise no key,
            and the embedded SCTs answer SIGNATURE - the judgment fails closed (a search that fetched
            the issuer gives no key: the footgun is documented); a ClientHello's and a request's
            extension is the ask alone (3.3.1 SHOULDs it empty: any data taken), an entry's held to
            the list's shape; a session or ticket records compliance alone, not the verdict's
            detail, so under CT_SOFT one whose SCTs did not comply resumes under no configuration
            with logs (its next handshake is full, and judged again); peer_ct's 2 means "compliant
            behind it". RFC 9162's TLS carriage (transparency_info, TransItemLists of version 2) is
            not built: no client, server or log deployed speaks it (6962's extension carries v1 SCTs,
            which every log issues); step 10's gate defers its rows with that reason.
          - **Found by the new tests, before anything shipped**: the SCT twins went unwritten when a
            configuration had no staples (the chain builder jumped from the stapled twins' place
            straight to compression, so the server sent the buffer's old octets: unexpected_message);
            a server whose only CertificateRequest extension beyond signature_algorithms was the SCT
            ask sent the request without it; output_min left the SCT twin out of the flight's
            octets; a resumed connection answered peer_ct 2 though no compliant verdict stood behind
            it (TICKET_CT added); a post-handshake decline left the last verdict standing (cleared now,
            as peer_verified's).
          - **Proof**: TlsCtTests (40: each source and all three at once, each way a chain fails,
            softly and not; the asks; what a server sends per hello and after a retry; what a client
            reads - the leaf's list alone, the list's shapes; the eight variants' octets, compressed
            and taken, and an init into exactly the room it measured; init's refusals and bounds -
            65,531 octets of list alone, less beside a staple or a credential, a twin past a uint24;
            a client's SCTs, its staple's, post-handshake answers; resumption both ways; the
            issuer's key from the anchor; every answer of a search the engine cannot vouch for, an
            earlier answer's entry among them; the staple's list of the end entity alone, and of a
            staple that reads alone), TlsCtInteropTests (14: OpenSSL 3.0.13 and 3.5.9's s_client -ct
            validating our SCTs from each source - and naming a forged one invalid, an unknown log's
            unknown - our client judging s_server's -serverinfo and -status_file SCTs, s_client
            taking our request's ask), the rules tables' rows; the natives - registers (a client's
            handshake judging an RSA log's and a P-256 log's SCTs, each receive under kept_call, and
            peer_ct), stack (that handshake, 14,864 octets deep); the fuzzers - tls_post's
            validating server now judging softly (every AUTHENTICATED's peer_ct, the template's
            verdict, the same at every tier), tls_messages' entries reaching xc_sct (5,634,522
            inputs of tls_post and 131,913,219 of tls_messages, no finding; the corpora merged after
            it - tls_post's to 521 inputs, 226 new and 203 replaced, its features 5,057 to 5,308;
            tls_messages' to 185, 18 new and 11 replaced, 801 to 822); mutation testing (77: the
            judgment's every branch and bound, the asks, the twins and their builder's checks, the
            sessions and tickets, the compressed twins; the first round's 8 survivors with new tests -
            an index past this answer's list over an earlier answer's entry still in the arrays,
            an order straddling the room's end, fake anchors at the store's top and one slot below
            its anchors, two one-octet over-reads of an entry's list at a guard page, the
            credential's octets in the list's bound, the compressed room measured exactly against a
            guard page - all 77 caught); the coverage gate (8,289 of 8,331 blocks and 20,796 of
            21,232 edges, each of the 478 unrun markers listed - ct.asm 104 of 104 blocks and 276 of
            280 edges, verify.asm 63 of 63 and 185 of 192; its first run found nine reachable
            branches no test reached (six tests reach them now) and two races (a freed port a
            parallel test took, now held by a bound socket; a line written to an s_client that had
            ended), its second the one stale entry the new staple search made (ha_ocsp_digest's fall
            past SHA-512, now reached by an MD5 CertID)); the full suite (3,813 tests at v1, v2 and
            v3 on epoll and at v3 on io_uring, all passing).
          - **Benchmarks**: `bench.sh ab 75039a6a` (8a; three processes): the handshakes - X25519
            and X25519MLKEM768 over ECDSA P-256, X25519 over RSA-2048, a resumption, X25519 over the
            ECDSA chain as received - no different at the best tier or at v1 in any process (0.994x
            to 1.003x): a configuration without logs or SCTs costs what it cost. The validated rows
            are this tree's alone (a build before 8b keeps the fields after compressed_lengths 48
            octets sooner, so its state is refused): the chain validated in 466 us and validated and
            stapled in 521 us median at best, 3.56x and 4.74x OpenSSL 3.0.13's; what the judgment
            itself costs is 8a's rivals/ct_check rows.
   9. **TLS 1.2.** Server and client on the same engine (RFC 5246 with 7627's extended master
      secret required, 8422's ECDHE - X25519, X448, P-256, P-384, P-521 - and AEAD suites alone:
      5288, 5289, 7905; 5746's renegotiation_info and no renegotiation; 9325's recommendations,
      8996's floor, 9155's hashes, 10015's deprecations, 7685's padding); TLS 1.3 preferred,
      downgrade protection (RFC 9846's sentinel in the random); resumption by tickets and by
      session id; OCSP stapling and SCTs; RFC 9113 9.2's rules for HTTP/2 over it. In four parts
      (planned 2026-12-04):
      - **Decisions** (the plan's; each part's record says what held):
        - On by default, both roles (BCP 195: "Implementations MUST support TLS 1.2", and a server
          that refused it would turn away every client without TLS 1.3); HTTPASM_TLS_TLS13_ONLY in
          either configuration's flags refuses it (protocol_version, as M2 answered). TLS 1.3 is
          preferred whenever both offer it (9325 3.1.1-2.6.1#2).
        - The suites follow the configuration's TLS 1.3 list: each AEAD there (AES-128-GCM,
          AES-256-GCM, ChaCha20-Poly1305, in that list's order) stands for its two ECDHE suites
          (5289's and 7905's): ECDHE_ECDSA (an EC or EdDSA key: RFC 8422 5.1.2) and ECDHE_RSA (an
          RSA key). A server chooses by its key's kind; a client offers both, the AEADs in its
          order. Nothing else: no CBC, no RSA or finite-field key exchange (RFC 10015), no NULL, no
          suite under 128 bits (9325 4.1), no SHA-1 or MD5 signature (RFC 9155).
        - The groups: the configuration's list less the hybrids (TLS 1.3's alone): X25519, X448,
          secp256r1, secp384r1, secp521r1 in ServerKeyExchange's ECParameters (named_curve);
          ec_point_formats uncompressed alone (8422 5.1.2, 9325 4.2.1).
        - The signature schemes: TLS 1.3's code points as TLS 1.2's SignatureAndHashAlgorithm
          (RFC 9846 4.2.3's compatibility; 8422 adds ed25519 and ed448), rsa_pkcs1_sha256/384/512
          among them (TLS 1.2's own, not RFC 9963's legacy points); never SHA-1.
        - extended_master_secret required both ways (RFC 7627 5.3's SHOULD abort, which 9325 3.5
          raises: handshake_failure); renegotiation_info empty in both hellos, a renegotiation
          refused (no_renegotiation, a warning: RFC 5746 4.2's choice; a HelloRequest ignored).
        - The downgrade sentinel: a server that also speaks TLS 1.3 writes DOWNGRD\x01 into its
          random's last 8 octets when it negotiates TLS 1.2; a client that offered 1.3 and gets 1.2
          with it ends the handshake illegal_parameter (RFC 9846 4.1.3).
        - Resumption: tickets sealed as TLS 1.3's are (the same keys; the state's TLS 1.2 flag and
          the master secret in its PSK's place) and session ids through the configuration's ticket
          store (its callbacks keyed by the session id); a client's session from TLS 1.2 is offered
          to TLS 1.2 alone (RFC 9846 E.1, RFC 9849 6.1-3.2.1 forbids it under ECH).
        - Stapling and SCTs as TLS 1.2 has them: the server's status_request empty in its
          ServerHello and the leaf's response in a CertificateStatus message after its Certificate
          (RFC 6066 8), its SCT list in the ServerHello's signed_certificate_timestamp; the
          client's judgment as in TLS 1.3 (7c's, 8b's).
        - Not in TLS 1.2: certificate compression (RFC 8879 is TLS 1.3's), delegated credentials
          (RFC 9345 4.1.1-4#3), ECH's inner hello (TLS 1.3 alone: 9849 7.1), post-handshake
          authentication (renegotiation's, refused), exporters (RFC 5705 is not among M3's
          documents: refused), 0-RTT, KeyUpdate. A record limit of 2^24.5 records under one key
          (RFC 9325 4.4-6): reached, the connection closes - TLS 1.2 cannot rekey without
          renegotiation.
        - API: the httpasm_tls13_* calls serve both versions (their names stay: the engine is one);
          httpasm_tls13_version answers the version negotiated; the key log writes CLIENT_RANDOM
          lines (RFC 9850's TLS 1.2 label) with the master secret.
      - **9a, the record layer and the key schedule** (Core): a TLS 1.2 record key - AES-GCM's
        implicit 4-octet salt with the explicit 8-octet nonce each record carries (5288 3: our
        sequence number), ChaCha20-Poly1305's 12-octet IV xored with the sequence (7905 2) - and
        sealing and opening with 5246 6.2.3.3's additional data (the sequence, the type, the
        version, the plaintext's length); the master secret by 7627 4 (the session hash through
        ClientKeyExchange), the key block (5246 6.3), Finished's verify_data (5246 7.4.9). Known
        answers from an implementation apart from ours (the tests' own, over .NET's AEADs and an
        HMAC PRF of their own), every tier.
        - **Done 2026-12-04** (Core: tls/record12.asm, tls/schedule12.asm):
          httpasm_tls12_record_length (2^14 + 2048 octets of any type, 5246 6.2.3),
          httpasm_tls12_record_key_init, httpasm_tls12_seal and httpasm_tls12_open (in place, the
          plaintext's address given back; the type and version outside the AEAD, in its additional
          data as the record has them), httpasm_tls12_master_secret (7627 4), httpasm_tls12_finished
          (7.4.9) and httpasm_tls12_record_keys (6.3: both directions' keys from one key block, the
          block wiped) - the six suites' shapes in one table (ha_tls12_suite, which the key block's
          cut reads too). The key is TLS 1.3's structure: .iv AES-GCM's salt or ChaCha20-Poly1305's
          IV, .limit the plaintext's octets (2^14, and RFC 8449 4's TLS 1.2 count for a peer's
          record_size_limit). TLS 1.2 cannot rekey without renegotiation, so AES-GCM's 2^24.5th
          record (RFC 9325 4.4) and ChaCha20-Poly1305's last sequence number end what a key seals
          (-2: the engine ends the connection there).
          - **Decisions**: AES-GCM's explicit nonce is the sequence number (5288 3's MAY: a key
            never repeats one), and a peer's own explicit nonces are taken as they come; the
            framing bound stands whatever limit a caller sets (a fragment past 2^14 + 2048 is
            record_overflow, never opened), as the sealer's 2^14 does; RFC 5246 8.1's master secret
            over the randoms is not offered - the engine requires the extended one both ways.
          - **Proof**: NIST's ACVP vectors for RFC 7627 (TLS-v1.2-KDF-RFC7627, usnistgov/ACVP-Server
            f94e88b, pinned by tests/tools.sh: its SHA2-256 and SHA2-384 groups - every master secret
            octet for octet, and each suite's keys, made from it and the randoms, sealing what .NET
            seals under the vector's own key block); Tls12RecordTests (46: RFC 5288's and 7905's
            records written out over .NET's AesGcm and ChaCha20Poly1305 against the library's both
            ways for every suite - types, contents to 2^14, sequence numbers to each AEAD's last;
            built in place; a peer's own explicit nonces; every change the tag covers refused
            bad_record_mac with the plaintext zeroed and the sequence unmoved; every framing and
            limit refusal; Finished's and the extended master secret's PRF against the C# model;
            what the schedule refuses; the key's layout); the new fuzzer tls12_record (its model's
            framing, wire records opened, sealed records opened back, one octet forged, the same at
            every tier: 15,053,343 inputs, no finding; its corpus 36 inputs, 795 features); the
            natives (stack: httpasm_tls12_record_keys 3,008 octets deep, a 16 KiB record sealed and
            opened 632; and a new residue check - none of the key block's octets left on the stack
            at v1 and the best tier, a control that leaves 32 of them seen); mutation testing (78:
            73 caught at once; then a header of four octets at a guard page, an AES-GCM IV given in a
            12-octet buffer, a key of no suite with its limit set, and a fragment past 2^14 + 2048
            under a caller's raised limit, each with a test of its own, and the key block left on
            the stack, which only the native residue check sees - all 78 caught); the full suite
            (3,860 tests at v1, v2 and v3 on epoll and at v3 on io_uring, all passing).
          - **Benchmarks**: none of their own - no existing path changed (A/B moot), and a TLS 1.2
            record's cost is its AEAD's (rivals/aes_gcm and chacha20_poly1305 already measure them
            against OpenSSL); TLS 1.2's records and handshakes are measured through the engines in
            9d.
      - **9b, the server**: version selection, the ServerHello (sentinel, extensions), Certificate,
        CertificateStatus, ServerKeyExchange (signed over both randoms and the parameters),
        CertificateRequest (the 1.2 shape), ServerHelloDone, the client's flight (Certificate,
        ClientKeyExchange, CertificateVerify over the handshake's messages, ChangeCipherSpec,
        Finished), tickets (NewSessionTicket before its ChangeCipherSpec), the abbreviated
        handshake for a session id or a ticket, the validation of a client's chain (6f's, 7c's,
        8b's: the TLS source an absent extension here), renegotiation refused.
        - **Done 2026-12-04** (with 9c, one commit: the engine's paths are both roles'; Core:
          tls/server12.asm, and TLS 1.2's paths in tls/engine.asm, server.asm, sign.asm, config.asm,
          extensions.asm, keylog.asm): the version from the hello - supported_versions naming 0x0304
          is TLS 1.3, 0x0303 without it (or a hello of legacy_version 0x0303 without the extension)
          TLS 1.2, older versions alone protocol_version (RFC 8996); TLS 1.2 refused under
          HTTPASM_TLS_TLS13_ONLY (protocol_version) and in a second hello (a retry settled 1.3).
          ha_tls12_server_hello: null compression among the offers, TLS_FALLBACK_SCSV
          (inappropriate_fallback: RFC 7507), renegotiation_info empty or its SCSV
          (handshake_failure for a named connection), extended_master_secret required
          (handshake_failure), a ticket judged, the suite by our TLS 1.3 list's AEADs as our key's
          twin, the ECDHE group in our order (supported_groups required), ec_point_formats
          (uncompressed among them), the scheme in the client's order among what our key makes in
          TLS 1.2's terms (signature_algorithms required: RFC 9155), the protocol, the staple and
          SCTs, the request; then one plaintext flight - ServerHello (DOWNGRD\x01 at its random's
          end; renegotiation_info, extended_master_secret, ec_point_formats, server_name, ALPN,
          status_request, the SCT list, record_size_limit at 2^14, session_ticket as owed),
          Certificate (TLS 1.2's form of the plain message), CertificateStatus (the stapled
          variant's response), ServerKeyExchange (signed over both randoms and the parameters),
          CertificateRequest (rsa_sign and ecdsa_sign; the 8 SHA-256 and SHA-384 schemes a client's
          CertificateVerify may use with us), ServerHelloDone. ha_tls12_server_message: the
          client's Certificate (kept in TLS 1.3's entry form in the peer-chain span, so the
          engine's leaf, chain and CT judgment read it as TLS 1.3's; an empty one declines -
          handshake_failure under REQUIRE), ClientKeyExchange (the group's own checks of the
          point; the extended master secret, both record keys, the key log's CLIENT_RANDOM line;
          our private parts wiped whatever the outcome), CertificateVerify (over the handshake's
          messages under its scheme's hash), Finished (12 octets, compared in constant time), then
          the ticket, our ChangeCipherSpec and Finished; after the handshake a ClientHello is
          answered by a warning no_renegotiation (counted) and reported - NONE's
          HTTPASM_TLS_EVENT_RENEGOTIATION, for a protocol to which a renegotiation is an error
          (HTTP/2: RFC 9113 9.2.1; 9d's driver) - anything else is unexpected_message.
          The abbreviated handshake: ServerHello echoing the session id, a renewed ticket,
          ChangeCipherSpec and Finished first, then the client's. Tickets as RFC 5077 has them:
          announced in the ServerHello, the NewSessionTicket before our ChangeCipherSpec - the
          session's state (HTTPASM_TLS_TICKET_TLS12, the master secret in the PSK's place) sealed
          under the configuration's keys, or kept by its store (whose identity wins, as TLS 1.3's);
          taken back when it is ours, a TLS 1.2 session's, of a suite the hello offers and an AEAD
          we still list, under the hello's server_name, within its lifetime and its chain's seven
          days, its client certificate validated (and its SCTs judged) when the configuration
          validates, one there when the configuration requires one. The engine: TLS 1.2's records
          once a key is on (httpasm_tls12_open and _seal: the type outside the AEAD; framing to
          2^14 + 2048), ChangeCipherSpec as the message that turns the peer's key on where the role
          waits for it (else unexpected_message), warning alerts taken as records that bring
          nothing, two transcripts while a CertificateVerify may sign under either hash
          (T2_TWO_HASHES: the messages are not kept to hash again), data sent only once both
          Finished messages verified (RFC 5246 7.3: a resumed server's Finished goes first),
          AES-GCM's last record but one ending the data (no rekeying without renegotiation), and
          KeyUpdate, the exporter and post-handshake authentication refused (-1);
          httpasm_tls13_version answers 0x0303.
          - **Decisions**: no session ids (the plan said both): a cache keyed by an id the client
            names is server state the ticket store already keeps by its identity, so our full
            handshakes' ServerHellos carry no id and RFC 5077's tickets alone resume (a hello's id
            alone resumes nothing: 5077 3.4's full handshake). The CertificateRequest lists SHA-256
            and SHA-384 schemes alone and no EdDSA: a TLS 1.2 CertificateVerify signs a hash of
            the messages, which the engine has under those two hashes only (both run from the
            ClientHello while a client may answer), and PureEdDSA would need the messages
            themselves. A client's warning alerts are taken (TLS 1.2's levels mean something,
            unlike TLS 1.3's), counted with the other records that bring nothing.
      - **9c, the client**: both versions offered; a TLS 1.2 ServerHello taken (the sentinel
        checked), the server's flight - its chain validated with its staple and SCTs, its key
        exchange's signature verified under a scheme we offered, its curve one of ours - our
        flight, the server's tickets and Finished; sessions offered to TLS 1.2; a HelloRequest
        ignored.
        - **Done 2026-12-04** (with 9b; Core: tls/client12.asm, and tls/client.asm's offer): every
          hello offers TLS 1.2 beside 1.3 - each TLS 1.3 suite's two twins after the TLS 1.3 suites
          (ECDHE_RSA first, RFC 9325 4.2.1's order), supported_versions 0x0304 and 0x0303,
          ec_point_formats (uncompressed), extended_master_secret, renegotiation_info (empty),
          session_ticket (empty, or a TLS 1.2 session's ticket), signature_algorithms' 11 and
          rsa_pkcs1_sha256/384/512 - unless the configuration speaks 1.3 alone
          (HTTPASM_TLS_TLS13_ONLY) or the hello offers ECH (RFC 9849 6.1; GREASE is no offer). A
          ServerHello without supported_versions is TLS 1.2's (ha_tls12_client_hello): 0x0303,
          neither downgrade sentinel (illegal_parameter: RFC 9846 4.2.3), a twin of ours, null
          compression, every extension one we sent (unsupported_extension), extended_master_secret
          and renegotiation_info required (handshake_failure), the point formats, the protocol,
          record_size_limit (2^14 at most: TLS 1.2 counts no type octet), a session resumed by our
          id echoed under its own suite; refused after a retry (it settled 1.3) and after offering
          0-RTT (protocol_version: 9846 E.3). ha_tls12_client_message: the server's Certificate
          (kept in TLS 1.3's entry form, the ServerHello's SCT list in the leaf's entry and a
          CertificateStatus put in as the leaf's status_request - so TLS 1.3's leaf, chain, staple
          and CT judgment apply unchanged), CertificateStatus (optional though announced: RFC 6066
          8), ServerKeyExchange (named_curve, an ECDHE group of ours, the point's length, a scheme
          we offered, verified over both randoms and the parameters by the leaf's key - of the
          suite's kind, else unsupported_certificate), CertificateRequest (our scheme the first of
          its list our key makes under SHA-256 or SHA-384, our type among its; else we decline:
          an empty Certificate), ServerHelloDone, our flight (Certificate, ClientKeyExchange,
          CertificateVerify, ChangeCipherSpec, Finished; our share's private parts and the
          pre-master secret wiped at once), the ticket, the server's Finished - CONNECTED, with
          SESSION (HTTPASM_TLS_EVENT_SESSION) when its ticket made one; the abbreviated handshake
          (the server's ChangeCipherSpec and Finished first, then ours); a HelloRequest ignored
          inside the handshake (before the ServerHello too, while TLS 1.2 is possible) and
          refused after it by a warning no_renegotiation (reported as the server's refusal is:
          HTTPASM_TLS_EVENT_RENEGOTIATION). A TLS 1.2 session
          (HTTPASM_TLS_TICKET_TLS12: the master secret its 48-octet PSK) is offered to TLS 1.2
          alone - in session_ticket, no PSK extension, no 0-RTT - under a configuration that still
          offers its suite's AEAD and TLS 1.2, never beside ECH (-2: 9849 6.1).
          HTTPASM_TLS_TLS12_ONLY, a server's: TLS 1.2 alone - no sentinel, all 32 random octets
          drawn - refused beside TLS13_ONLY, beside ECH keys and on a client; it lets both engines
          meet in TLS 1.2 (the tests' engine-to-engine handshakes).
          - **Decisions**: TLS 1.2 offered by default (BCP 195); the server's chain carried in TLS
            1.3's form rather than judged by a second reader (one judgment of the staple, the SCTs
            and the chain for both versions); no False Start (RFC 7918: our data waits for the
            server's Finished); our CertificateVerify never EdDSA (as the server's request); a
            ticket kept in the peer-chain span's tail after the chain (no room, or past 4,096
            octets: dropped - a ticket is an offer).
          - **Proof** (9b and 9c): the whole suite at v3 on epoll and io_uring (4,326 cases), and
            CI's every tier and backend. Mutation: 293 mutants over the nine files, 260 caught in
            the batch; of the 33 survivors, 15 are equivalent - a guard its dispatch makes
            unreachable (a protected ChangeCipherSpec, TLS 1.2 behind an accepted ECH: both in
            tests/coverage/unreachable.tsv) or a refusal another check makes with the same alert at
            the same message (13) - 2 were caught by a class outside their batch's filter
            (TlsCtTests, rerun), and 16 by tests written for them, each rerun against its mutant
            (among them: no engine-level test had sent a TLS 1.2 record that does not open, a
            malformed SCT list in a TLS 1.2 ServerHello was refused only at the Certificate, the
            client's hello room was measured loosely). Fuzzing: tls_client and tls_server 15
            minutes each with the TLS 1.2 seeds (3,945,636 and 1,521,383 inputs, no finding). The
            coverage gate: every TLS 1.2 marker run or listed, 54 entries with their reasons.
          - **Benchmarks**: `bench.sh ab 1726d45b --suite tls` (three processes, a verdict only when
            all agree): every TLS 1.3 handshake row (X25519 and X25519MLKEM768 with P-256, RSA-2048,
            resumption, the chain plain, validated and stapled) and every record row no difference,
            at best and at v1 - the client's hello, longer by TLS 1.2's twins and five extensions,
            costs nothing measurable. `tls/records/TLS_AES_128_GCM_SHA256, minimum memory` at best
            1.116x faster (1.112x, 1.141x, 1.116x: proven), not by the record path: that
            configuration (X25519 alone, a P-256 key) has small TLS 1.3 peaks, so its output_min
            grew to hold TLS 1.2's flights (TlsConfigTests.SizesTheOutputForTls12Flights), and the
            larger output span seals larger records - its connections' memory grew by as much
            (HTTPASM_TLS_TLS13_ONLY keeps TLS 1.3's measure).
      - **9d, proof and the protocols over it**: the HTTPS server and client over TLS 1.2 (HTTP/2
        under RFC 9113 9.2: TLS 1.2 with SNI, no compression or renegotiation, AEAD with ECDHE
        only - true by construction, shown), the key log, interop with OpenSSL 3.0.13 and 3.5.9
        each way, BoGo's TLS 1.2 tests through the shim (M2's), tlsfuzzer's TLS 1.2 scripts, the
        fuzzers (tls_server, tls_client and tls_messages with TLS 1.2's messages; tls_post with a
        TLS 1.2 connection), the benchmarks (handshakes and records against OpenSSL), and the
        registry rows of the TLS 1.2 documents (step 10's gate counts them).
        - **Done 2026-12-04, the protocols (9d's first part)**: the driver's TLS layer
          (src/HttpAsm/tls.asm) takes TLS 1.2 as TLS 1.2 frames it. tin holds a record at TLS
          1.2's framing bound (TLS_IN_SIZE 19,456: 2^14 + 2048 octets of fragment, RFC 5246
          6.2.3), which must come whole to be judged - a tin sized for TLS 1.3's records waited
          forever for room. tls_fill measures a record by the larger overhead (TLS_RECORD_MAX:
          TLS 1.2's explicit nonce and tag), so a TLS 1.2 record carries its 2^14 octets whole -
          measured by TLS 1.3's, each was cut 7 octets short and every answer's last 7 octets
          waited forever (any answer over TLS 1.2 stalled). A write key at AES-GCM's record bound
          (TLS 1.2 cannot rekey: RFC 9325 4.4) closes the connection - close_notify, the
          plaintext left dropped, the FIN - instead of stalling. A renegotiation the engine
          refused (HTTPASM_TLS_EVENT_RENEGOTIATION, 9b's flag) is HTTP/2's connection error (RFC
          9113 9.2.1: GOAWAY with PROTOCOL_ERROR, h2.asm's ha_h2_renegotiation; before the
          client's preface a close with nothing said, nothing coming before the server's
          SETTINGS) and nothing more under HTTP/1.1 (RFC 5746 4.4). The C client
          (src/HttpAsm/client.asm) reads TLS 1.2's records whole as the server does and saves a
          TLS 1.2 session at CONNECTED (its ticket comes inside the handshake:
          HTTPASM_TLS_EVENT_SESSION), so httpasm_client_session holds it once the connect
          returns. specs/deferred.tsv accounts for RFC 9113 9.2.1, 9.2.2 and Appendix A:
          proven by HttpsTls12Tests (TLS below 1.2 refused, no compression, renegotiation a
          connection error, ECDHE of 224 bits or more, no prohibited suite, every allowed suite
          serving HTTP/2, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 over P-256), each other row with
          its reason (the MAYs no connection reaches; our clients offering no DHE and never
          renegotiating).
          - **Decisions**: the GCM bound closes rather than waits (a TLS 1.2 key cannot be
            renewed: nothing else would ever send the rest; an answer cut short shows by its
            Content-Length or its chunked end); close_notify then, as any close (the cut answer
            is the HTTP layer's to read, not a truncation TLS hides); a renegotiation before
            HTTP/2's preface closes without a GOAWAY (RFC 9113 3.4: the server's SETTINGS must
            come first).
          - **Proof** (the first part): HttpsTls12Tests (16, on epoll and io_uring); mutation (18
            mutants over tls.asm, h2.asm, driver.inc, client.asm and the flag's three files: 15
            caught, d12 - tin sized for TLS 1.3's records - refused by the build's own static
            assert, two equivalent: a close on -1 before CONNECTED, where the server driver has no
            plaintext to send, and records read on after the renegotiation's connection error,
            which H2F_CLOSING ignores and C_CLOSE_AFTER closes); the whole suite with the second
            part's (below).
          - **Benchmarks**: benchmarks/tls.sh against 946bc8c8's build (9b and 9c), three rounds beside nginx
            1.24 and h2o 2.2.5 (benchmarks/results/2026-12-04-2243-tls.md; TLS 1.3, X25519, ECDSA P-256 - the
            driver's TLS 1.2 changes sit on paths every connection crosses): the CPU per request of the build before
            over this one's, round by round - handshakes 1.034, 1.017, 1.004; HTTP/1.1 1.001, 1.035, 0.999; HTTP/2
            1.059, 1.030, 1.046; 1 MiB bulk 1.015, 1.010, 0.996 - nothing dearer, HTTP/2 cheaper in every round. Beside
            the rivals the same report: 81.9 µs a handshake (nginx 285.0, h2o 317.5: 3.48x less than nginx), 10.43 µs
            an HTTP/1.1 request (19.69, 18.41), 1.69 µs an HTTP/2 request (6.81, 2.15), 382.7 µs a MiB (719.0, 574.4).
        - **Done 2026-12-04, the conformance (9d's second part)**: BoGo's TLS 1.2 tests run
          through the shim (tests/bogo/shim.c now offers and serves TLS 1.2: -max-version, the TLS
          1.2 suites as their TLS 1.3 twins, a TLS 1.2 handshake's session at CONNECTED counted as
          a ticket, a TLS 1.0 or 1.1 server's refusal of our hello answered as unimplemented, and
          application data after its own close_notify refused as BoringSSL's SSL_shutdown does):
          1,079 pass, none fails, 6,862 skipped (DTLS, QUIC, what the engine does not build), with
          config.json's 95 new entries (116 tests, three globs) each giving its reason - the RSA
          key exchange and CBC (RFC 10015, 9325 4.2), session ids (9b's decision), the extended
          master secret required (RFC 7627 5.3), SHA-1 (RFC 9155), TLS 1.0 and 1.1 (RFC 8996),
          our TLS 1.2 CertificateVerify under SHA-256 and SHA-384 alone, no_renegotiation a
          warning (RFC 5246 7.2.2), a HelloRequest inside the handshake ignored (7.4.1.1), BoGo's
          own JDK 11 sentinel, and the TLS 1.3 entries' reasons where the TLS 1.2 test is their
          twin. What BoGo, tlsfuzzer and the new fuzzer's model found, now fixed in the engine:
          - a warning-level alert before the ServerHello, while our hello offered TLS 1.2 and no
            retry settled 1.3, is taken as TLS 1.2 takes one (a server's unrecognized_name, which
            RFC 6066 3 lets it send before continuing; tls/engine.asm's comment said so, its code
            held TLS 1.3's rule there) - TLS 1.3 alone, ECH, a retry or a TLS 1.3 ServerHello keep
            the error rule;
          - an ECDSA key's curve must be among the peer's supported_groups both ways (RFC 8422
            2.1, 5.3: handshake_failure at the server, illegal_parameter at the client's
            ServerKeyExchange) - RSA and EdDSA keys hold no curve;
          - TLS_FALLBACK_SCSV is taken by a server of TLS 1.2 alone (RFC 7507 3: its highest is
            then the hello's);
          - a TLS 1.2 ClientHello, the client's Finished, the ServerHelloDone and the server's
            Finished each end their record (octets after them unexpected_message, as BoringSSL's
            EXCESS_HANDSHAKE_DATA);
          - supported_groups in a TLS 1.2 ServerHello is tolerated (no document puts it there;
            servers send it, BoringSSL takes it) - its syntax still judged;
          - a ClientHello's extension block shorter than TLS 1.3's 7 octets is read as the TLS 1.2
            hello it is (RFC 5246 7.4.1.2's extensions<0..2^16-1>; RFC 9846 4.2.1 has a TLS 1.2
            server negotiate it by 5246) - TLS 1.3's syntax answered decode_error where its missing
            extended master secret is handshake_failure (tlsfuzzer's export-cipher probes);
          - after our own close_notify a renegotiation request is refused unanswered (it promised
            "the sender will not send any more messages": RFC 9846 6.1, 5246 7.2.1) - the warning
            no_renegotiation went after it (found writing tls12_post's model).
          tlsfuzzer: its TLS 1.2 scripts run where their options point them at what our TLS 1.2
          serves (-C an ECDHE AEAD suite, -M the extended master secret): 27 script runs in four
          new configurations (the defaults, max_message 131,396, the echo server, a client's
          certificate requested), the TLS 1.3 scripts' TLS 1.2 probes in theirs; the rest listed in
          tests/tlsfuzzer/run.sh's header with why (no -M, CBC suites alone, the RSA key exchange,
          FFDHE, SSL and TLS 1.0-1.1, renegotiation, three script bugs at the pinned commit). Interop:
          OpenSSL's s_client -tls1_2, 3.0.13 and 3.5.9, against our server in each ECDHE group and
          under each signature scheme (Tls12InteropTests), beside 9c's s_server runs. Fuzzers:
          tls_messages' model gains the TLS 1.2 ServerHello's column (HTTPASM_TLS_IN_SH12, the
          walk's eighth message), and the new tls12_post fuzzes a TLS 1.2 connection after its
          handshake - records sealed under its real keys (the key log's master secret, the
          ServerHello's random, httpasm_tls12_record_keys), a model that predicts every record's
          event exactly (TLS 1.2's rules leave nothing open), the receiver's output opened and
          held to it (tls_post is TLS 1.3's). The benchmarks' rival (benchmarks/bench/suite_tls.c):
          TLS 1.2 cases, and OpenSSL's resumption that never resumed - its SSL freed without the
          shutdown flags marks the session not resumable, so the row timed full handshakes (the
          published 5.0x was against those) - now with them set, and the session's reuse checked
          once before a row is timed.
          - **Decisions**: the engine's TLS 1.2 rules hold where BoringSSL differs and RFC 5246
            or a current document says otherwise or lets either be (BoGo's reasons); a TLS 1.2
            script that cannot be pointed at an AEAD suite with the extended master secret is not
            run, not patched (the pins stay upstream's).
          - **Proof**: BoGo 1,079 pass, none fails (the final library); tlsfuzzer 86 of 86 scripts (46,088 cases, none
            failing: 45,637 pass, 62 expected failures, 389 skipped by the scripts' own options); OpenSSL interop each
            way under each group and scheme; mutation - 31 mutants over the engine's conformance fixes (make-9dx.py:
            the fallback under TLS12_ONLY, the key's curve both ways, each record boundary, supported_groups
            tolerated, the pre-ServerHello warning, the extension block's minimum, the renegotiation request after our
            close_notify), all caught - x07 and x15 (every key checked as P-521, the default test groups listing it)
            only once the X25519-only rows came; fuzzing - tls12_post 15 minutes (10,518,395 inputs, no failure: 117
            inputs kept, 3,626 features, 275 coverage edges), tls_messages, tls_client and tls_server merged again after
            the model's SH12 column and the campaigns (184, 358 and 248 inputs; tls_server's reaching 6,740 features);
            the whole suite (4,388 tests) at v1, v2 and v3 on epoll and v3 on io_uring.
          - **Benchmarks**: `bench.sh ab 946bc8c8 --suite tls` over three processes: no difference in any of the 34
            rows (TLS 1.3's and 1.2's handshakes and records, best and v1), one "not proven" (ECDHE_ECDSA
            ChaCha20's records at best: 0.991x, 1.002x, 0.997x - the processes on either side of 1) - the conformance
            fixes cost nothing measurable. The rival, corrected (OpenSSL's sessions now resumed), and TLS 1.2's rows
            first measured, against OpenSSL 3.0.13 and the pinned 3.5.9: TLS 1.2 handshakes - X25519 with ECDSA
            P-256 181.8 µs (625.7: 3.44x; 461.4: 2.54x), X25519 with RSA-2048 690.7 µs (1,210.7: 1.75x; 1,046.1:
            1.51x), resumption 23.5 µs (112.3: 4.78x; 105.0: 4.46x); TLS 1.3's resumption 112.2 µs against
            377.3 (3.36x) and 326.1 (2.89x) - the published 5.0x had timed OpenSSL's full handshakes; TLS 1.2's
            records (64 KiB in 16 KiB records) - AES-128-GCM 17.4 µs (32.3: 1.85x; 31.6: 1.81x), AES-256-GCM 19.6 µs (36.1: 1.84x;
            35.7: 1.82x), ChaCha20-Poly1305 74.0 µs (85.4: 1.15x; 84.8: 1.15x).
        - **Done 2026-12-04, the registry (9d's third part)**: the TLS 1.2 documents' 498 rows accounted for,
          RegistryTests.AccountsForEveryTls12Row their gate (step 10a's AccountsForEveryM3Row replaced it): 274 proven
          by tests that name them (142 before), 224 deferred in specs/deferred-m3.tsv with a reason each - option 106
          (what is not built: CBC, the RSA key exchange, static and ephemeral finite-field DH, DSA, SSL 2.0 and 3.0,
          session ids, renegotiation, padding), spec 50 (to specification authors, summaries of other sections),
          design 45 (met by construction: the record types written, the keys drawn per handshake, the sessions that
          all used the extended master secret), app 18 (the caller's: its chain, its ticket keys' rotation, its
          2048-bit RSA key, HSTS's header, 0-RTT), M6 4 (choosing among chains by the peer's lists: certificate
          selection, which RFC 9846's M2 rows await too) and M5 1 (HSTS's policy: the full client's). The rows read
          closely found three departures, now fixed:
          - RFC 5246 4.7: TLS 1.2's RSASSA-PKCS1-v1_5 verification "MUST accept both without parameters and with
            NULL parameters" in the DigestInfo; it took the NULL form alone. ha_rsa_verify_pkcs1_either
            (crypto/rsa.asm) compares the second fixed encoding when the first differs - nothing parsed, the public
            operation done once - for TLS 1.2's digitally-signed alone (tls/sign.asm): httpasm_rsa_verify_pkcs1 keeps
            RFC 8017's NULL form (Wycheproof's MissingNull refused) for certificates, OCSP and TLS 1.3's legacy code
            points (RFC 9963 4.2).
          - RFC 5246 7.2 and 7.2.2: "any connection terminated with a fatal alert MUST NOT be resumed". The engine
            forgot its copy at the failure already; the C client kept the session it saved, so a later connect could
            resume it. Now ct_record's failure path drops it (zeroed, freed: httpasm_client_session answers 0), for
            TLS 1.3's tickets too (RFC 9846 6: their PSKs "SHOULD be discarded"); a close without an alert keeps it
            (7.2.1). httpasm.h tells the engine's own callers the same of the sessions they save.
          - RFC 5246 7.2.1: "The other party MUST respond with a close_notify alert of its own and close down the
            connection immediately, discarding any pending writes". The server driver took TLS 1.2's close_notify
            as TLS 1.3's half-close, answering the requests read before it. Now under TLS 1.2 ha_tls_read queues our
            close_notify at once, drops the plaintext not yet sealed (TC_CLOSING) and stops the HTTP layers
            (C_CLOSE_AFTER): the requests read before it never reach the handler. TLS 1.3 keeps its half-close (RFC
            9846 6.1 names the change).
          New tests where no test spoke for a row: the hello refusals widened (SSL 3.0; every suite family RFC 9325
          4.1 and RFC 10015 retire, offered alone; curves under 224 bits), suites passed over wherever they stand,
          the ServerHello answering only what the hello asked (padding, truncated_hmac and the rest ignored and never
          echoed; extensions in reverse order), SSL 2.0's CLIENT-HELLO refused, a name the SNI callback does not serve
          refused unrecognized_name over TLS 1.2, our PKCS#1 v1.5 signatures carrying the NULL parameters, both
          DigestInfo forms taken both ways, the leaf held to its keyUsage over TLS 1.2 both ways, TLS 1.3 preferred,
          the C client forgetting a failed connection's session, the server answering TLS 1.2's close_notify at once.
          - **Decisions**: a deviation from a SHOULD stays where its reason holds and the caller can choose otherwise
            (AES-128-GCM first in the library's order, faster at RFC 9325's 128-bit floor; a configuration's list
            puts AES-256-GCM first); the server's 2048-bit RSA floor is the deployment's (our validating clients
            enforce it); certificate selection among chains waits with RFC 9846's own rows.
          - **Proof**: the whole suite at v1, v2 and v3 on epoll and v3 on io_uring (4,388 tests, then the last ones
            added: Tls12 and HTTPS classes again); BoGo 1,079 pass, none fails, and tlsfuzzer 86 of 86 script runs
            (43,317 cases, none failing: the scripts' random samples differ from run to run) on the final library -
            the close_notify answered at once broke no script's ending; the registry gates - M1's, M2's (RFC 9846 6-3#4 now proven by the C client's TLS 1.3 test,
            HttpsClientTests.ForgetsTheSessionOfAFailedConnection: its deferral gone) and TLS 1.2's; mutation - 16
            mutants over the three fixes (make-9dy.py), 14 caught - one by its crash (a session's length kept past
            its free), one by the timeout (both DigestInfo forms failing in a loop), y06 (TLS 1.3's close_notify
            answered at once too) only once AnswersCloseNotifyAtOnce gained its TLS 1.3 control with the request and
            the close_notify in one write (the wire test's two writes left it to timing), the C client's forgetting
            caught by the TLS 1.3 test alone as well - and two that cannot be told apart: y04 (the session freed
            without its octets zeroed: unobservable once freed, the block malloc's) and y08 (TC_CLOSING unset at the
            close_notify: the engine takes no plaintext after our own close_notify, and tls_fill then sets the flag
            itself).
   10. **Proof.** The registry gate for M3's documents; x509-limbo (validation) and Wycheproof
      (the new primitives); BoGo's and tlsfuzzer's TLS 1.2 tests (step 9d's); interop - Windows'
      SChannel on claude-desktops, and the M2 peers over TLS 1.2; a fuzzing campaign over the DER,
      X.509, PKCS#12, OCSP and CRL parsers; validation differential against OpenSSL (`openssl
      verify` on the same chains, every verdict difference triaged). In five parts, each committed
      behind its gates:
      - **10a, the registry gate for M3's documents**: RegistryTests.AccountsForEveryM3Row over
        every document documents.json assigns to M3 (it replaces step 9d's gate of the TLS 1.2
        documents alone, whose staleness check reads the whole deferral file); tags on the tests that
        prove the rows (each test's assertions read, a citation in its comment never taken for proof),
        new tests where a MUST implemented had none, deferrals with their reasons; and the 30 rules of
        deferred-m2.tsv that named M3 resolved - proven now, or deferred again for M3's own reason.
      - **10b, the vectors**: every Wycheproof file pinned for M3's primitives used by a test (PBKDF2,
        PBES2, HMAC-SHA1, AES-CBC, RSA PKCS #1 and PSS, ECDSA); x509-limbo on the final library.
      - **10c, interop**: the M2 peers over TLS 1.2 (tests/interop/run.sh), both directions;
        Windows' SChannel on a claude desktop (curl.exe and SslStream against our server, our client
        against SslStream's), TLS 1.3 and 1.2.
      - **10d, the parsers' fuzzing campaign**: DER, X.509, PKCS #12, OCSP and CRL fuzzers, a long
        run each, corpora merged.
      - **10e, the differential**: openssl verify on the same chains as the engine's validation
        (6g's harness), every verdict difference triaged, on the final library.
      - **Done 2026-12-05, 10a**: the gate over 31 documents' 1,695 rows - 834 proven by tests that name
        them (560 outside TLS 1.2, of which 175 named in this step), 861 deferred in specs/deferred-m3.tsv
        with a reason each: option 425 (what is not built or not taken: OCSP responders, CT logs and CT
        v2, LDAP and FTP fetches, x400Address and ediPartyName's insides, SRV-IDs and URI-IDs, signed
        OCSP requests, keys of RSAES-OAEP, id-ecDH and id-ecMQV - besides TLS 1.2's), app 274 (a
        certificate's, CRL's or response's issuer's rules - this library issues none of them - and the
        caller's: its clock, its nonces, its user interface), spec 88, design 69, M6 4 and M5 1. RFC 5280's
        532 rows: 298 proven (180 before), 162 its issuers', 61 options, 10 by design, 1 to specification
        authors. Two rows read closely were departures, now fixed:
        - RFC 5280 7.4: URIs "MUST" be prepared by RFC 3987's syntax-based and scheme-based normalizations
          before they are compared; revocation's distribution point names folded the scheme's and host's
          case alone. asn1/uri.asm's httpasm_uri_equal (public: callers comparing a certificate's URIs
          get the same) prepares each part as it compares it, nothing copied: percent-encoding normalized
          ("%7E" is "~", "%2f" is "%2F" and never a '/'), dot segments removed from a path from "/" (RFC
          3986 5.2.4 read backwards, segment against segment: "%2E%2E" a ".." too), and for http, https,
          ftp and ldap the default port of an empty or absent one, a port compared as a number, an empty
          path "/" - none of that for another scheme. UriTests holds it to 82 written pairs, both ways, and
          to 40,000 random pairs against a C# model of RFC 3986's own algorithms (Appendix B's regular
          expression, 5.2.4 forwards over a list), every URI at a guard page; a new fuzzer, tests/fuzz/uri.c,
          holds it on three URIs an input makes - every answer 0 or 1, the relation reflexive, symmetric
          and transitive, octet-equal URIs equal, and equality kept through a scheme's case flipped and an
          unreserved character of the query or fragment percent-encoded - each URI at its own guard page.
        - RFC 9598 6: an SmtpUTF8Mailbox "MUST" be held to rfc822Name name constraints by its domain;
          path validation refused it under them as a form it could not compare. Now its domain - after
          its last '@', A-labels and NR-LDH labels - meets each rfc822Name base's (the base's local part
          stripped, as 9598's setup strips both): a base from "." its suffix, another that domain alone,
          ASCII case ignored, no character a wildcard (9598 5); a mailbox without '@' or whose domain is
          no such name (a U-label 9598 3 forbids there) refuses the path, as an rfc822Name that is no
          mailbox does (PathTests.HoldsSmtpUtf8MailboxesToRfc822Constraints).
        New tests where a row had none: every certificate version with its OPTIONAL fields present and
        absent (CertificateTests.ReadsEveryVersion), subjectUniqueID in a v1 certificate refused, a CRL
        whose authorityInfoAccess is critical flagged against the profile (5.2.7), a 20-arc OID of
        2^28 - 1 arcs read (RFC 5280 B), the keys of RSAES-OAEP, id-ecDH and id-ecMQV refused, a "CRL"
        PEM block passed over (RFC 7468 6), and no responder asked about a certificate whose signature
        does not verify (RFC 9919 4.2: OnlineTests.AsksNoResponderForAChainItCannotVerify). In
        deferred-m2.tsv, 7 rules went (their rows proven now: PKCS #1's signature and digest OIDs, the
        hash parameters' NULL, RFC 5958's encrypted keys by PKCS #12's loader, RFC 9846's path
        signatures and mandatory algorithms, TLS 1.2's validation as TLS 1.3's) and 23 were deferred
        again - M6 for certificate selection, a kind for the rest (no key writer, no OAEP key, the CAs'
        keyUsage bits) - so no rule names M3.
        - **Proof**: the whole suite at v1, v2 and v3 on epoll and v3 on io_uring (4,481 tests, none
          failing), the registry gates among them; the coverage gate - uri.asm's every block and edge
          runs, one entry more (pv_names' re-read of an SmtpUTF8Mailbox's UTF8String, which
          httpasm_general_name_read read under DER before) and rv_uri_equal's gone; mutation - 36
          mutants over uri.asm and the SmtpUTF8Mailbox code, 35 caught (one by its crash), s02 (a base
          ending in '@' passed on empty, not refused) beyond telling apart: it reads the octet after
          the base, in a certificate always the next element's tag, never '.', and so admits nothing
          either; the uri fuzzer 29.9 million runs clean; constant time unchanged (0 errors).
      - **Done 2026-12-05, 10b**: the vectors. Every one of the 62 Wycheproof files tests/tools.sh pins
        (C2SP/wycheproof 65ca494) is read by a test - 39 by name, 23 through their family's theory:
        PBKDF2's five PRFs (Pbkdf2Tests.PassesWycheproofsPbkdf2Tests), PBES2's fifteen PRF and
        key-size pairs (DecryptsWycheproofsPbes2Tests), HMAC over SHA-224, SHA-512/224 and
        SHA-512/256 (Sha2TruncatedTests.PassesWycheproofsHmacTests). M3's primitives among them:
        PBKDF2 and PBES2 (20 files), HMAC and HKDF over SHA-1, AES-CBC with PKCS #5's padding, and
        RSA's PKCS #1 v1.5 (5 files) and PSS (5) and ECDSA in DER (6) under X.509's
        AlgorithmIdentifiers (CertificateVerifyTests). x509-limbo's 9,807 cases on the library as 10a
        left it (LimboTests.AgreesWithLimboOrSaysWhy): each agrees with limbo or is one of
        data/limbo/deviations.tsv's 29, its verdict unmoved; 10e runs it again on the final library
        with the OpenSSL differential.
      - **Done 2026-12-05, 10c**: interop over TLS 1.2, both ways, and Windows' SChannel. Each M2 peer's
        tls12_* function in tests/interop/run.sh (HTTPASM_INTEROP_TLS picks the versions): the clients
        held to TLS 1.2 by their own options against httpasm-serve offering both (its ServerHello's
        random then ending in the DOWNGRD sentinel, which a client held to 1.2 does not check), the
        1.3-capable ones - curl, s_client, gnutls-cli, bssl, rustls, Chromium (no switch holds it to
        1.2 any more: Playwright 1.56's ignores --ssl-version-max) and Firefox - against httpasm-serve
        held to TLS 1.2 (serve.c's new --versions 1.2: HTTPASM_TLS_TLS12_ONLY, no sentinel, which
        each of them checks), and one held to TLS 1.3 refused by it (protocol_version); the servers
        held to TLS 1.2 - s_server, gnutls-serv, bssl server, tlsserver-mio, nginx, and h2o through
        OpenSSL's MaxProtocol (h2o 2.2.5's own max-version left it on TLS 1.3) - against
        httpasm-peer, which offers both (peer.c now saves TLS 1.2's session, which comes with
        CONNECTED). The cases check what TLS 1.2 changes: its suites by key kind (Ed25519 under
        ECDHE_ECDSA's, RFC 8422), its curves, resumption by RFC 5077 tickets both ways, client
        authentication through its CertificateRequest (an empty certificate refused with
        handshake_failure both ways), the validation both ways, HTTP/2 over it (curl, nginx, h2o, the
        browsers); and its refusals: the extended master secret required both ways (OpenSSL 3.5.9's
        -no_ems, GnuTLS's %NO_SESSION_HASH: handshake_failure), the suites RFC 9325 retires (static
        RSA, DHE, CBC), renegotiation refused with a warning beside renegotiation_info (OpenSSL's R:
        "Secure Renegotiation IS supported", then the warning, which OpenSSL takes as fatal by its own
        policy; GnuTLS takes it as a warning and renegotiates again on the same connection until its
        16 epochs run out). Windows' SChannel is the opt-in peer "schannel" (it needs WSL on Windows):
        Windows' own curl.exe and .NET's SslStream (tests/interop/schannel.cs, run by dotnet.exe
        through WSL's interop) against httpasm-serve - WSL forwards Windows' loopback to it - and
        httpasm-peer against SslStream's server, which connects out to a socat relay in WSL (WSL in
        NAT mode reaches Windows only at an address Windows' firewall guards with a question to a
        person): TLS 1.3 and 1.2, RSA and ECDSA keys, each chain validated by the other side's
        engine (Windows' chain engine under the test CA alone), resumption both versions, client
        certificates both ways, SslStream offering both against httpasm-serve held to TLS 1.2 (no
        sentinel: SChannel checks it), held to TLS 1.3 refused; and the controls - Windows refusing
        our chain under an anchor that did not issue it, ours refusing SChannel's (unknown_ca), and
        SChannel refusing our server-purpose certificate offered as a client's (alert 48 after its
        Finished: .NET judges the client's chain once SChannel completed the handshake). The plan
        named a claude desktop for SChannel; a desktop cannot reach WSL's loopback (M2 found them
        unreachable as well), and this PC's Windows 11 is the same SChannel, its programs console
        ones on loopback alone. What the cases found was the harnesses': gnutls-cli sends
        close_notify at its input's end, and over TLS 1.2 our server answers one at once and drops
        the requests it has not answered (RFC 5246 7.2.1, step 9d), so its input is held open a
        second; a curl that failed could pass on an earlier case's page (run.sh's curl_page removes
        it first, the TLS 1.3 cases' too); WSL's forwarding missed a new listener once in 80 cases
        (schannel.cs's connect retried once more). Proof: 357 cases - every default peer over TLS
        1.3 and 1.2, and SChannel's 40 - pass, none skipped; the SChannel set three times over.
      - **Done 2026-12-05, 10d**: the parsers' fuzzing campaign. 24 fuzzers 30 minutes each, twelve at a
        time (tests/fuzz/run.sh built the Fuzz configuration once, then tests/fuzz/one.sh ran each:
        run.sh rebuilds it from clean on every call, so two run.sh calls at once would trample each
        other's objects): DER (asn1), X.509 (x509, x509ext, x500, certsig, pem, key, identity),
        PKCS #12 (pkcs12, pkcs7), OCSP (ocsp, ocsp_path, online, fetch, url), CRLs (crl, crl_load,
        revocation), and what reads them (path, chain, store, transparency, uri, delegated) - 1.36
        billion inputs at every CPU tier in the 23 that ran their time, from pkcs12's 3.3 million
        to url's 177 million. And the TLS fuzzers step 9 had not touched, whose models might still
        predate TLS 1.2 - client_tls, server_tls, tls_post, ech, 15 minutes each (14.7 million) -
        after CI's 30 s found tls_session's. Two findings, both in harnesses' models, none in the
        library:
        - tls_session (CI run 47446356641): a ticket state flagged HTTPASM_TLS_TICKET_TLS12 taken
          by the model for a TLS 1.3 PSK - the engine passes it over (RFC 9846 E.1), as step 9 made
          it and Tls12ResumptionTests prove; the model, M2's, knew no TLS 1.2. Its models now hold
          TLS 1.2's rules both ways (a TLS 1.2 session's 48-octet master secret, its six suites,
          its ticket in session_ticket and no PSK or 0-RTT in the hello), and mode 0 fuzzes a real
          TLS 1.2 session too: a third server held to TLS 1.2 gives one at setup (2e0e37d1).
        - delegated (the campaign, at 917,315 inputs): a 1,342-octet credential whose two
          Certificate messages outgrow the 2,048 octets the harness gave init, which answered -3
          as httpasm.h documents; the harness now follows the two-call protocol - the need must
          pass the capacity refused, and the call again in exactly that room is judged (6f35ecb0).
        Each finding is a seed now. The 29 corpora merged after it (tests/fuzz/run.sh merge): 9,426
        inputs, 2,723 of them new and 2,342 gone (what they reached, the new reach too); the coverage
        gate ran again on them (CI's replays every corpus against its invariants).
      - **Done 2026-12-05, 10e**: the differential on the final library (as 10a left it: 10b-10d changed
        tests, harnesses and corpora alone). tests/limbo/openssl.py, run again with OpenSSL 3.5.9 over
        limbo's 9,807 cases (41 s on 8 threads), wrote data/limbo/openssl-3.5.9.tsv byte for byte as
        committed (942 SUCCESS, 8,865 FAILURE). LimboTests on the library (and WritesTheDifferences'
        record): 9,778 cases agree with limbo and 29 are deviations.tsv's, each verdict unmoved;
        against OpenSSL 9,579 agree and 228 differ - 223 where OpenSSL deviates from limbo and the
        library does not (6g's 221: hostname-like common names held to DNS constraints and taken
        for names, path building without backtracking, SHA-1 intermediates, the profile and CA/B
        Forum rules -x509_strict leaves out, notAfter as exclusive, a self-issued certificate's
        depth; and the two CRLs 7a met, one without cRLNumber and one listing a serial twice, which
        OpenSSL takes), and 5 of the library's own deviations where OpenSSL sides with limbo: the
        three ML-DSA chains (no ML-DSA verification: RFC 9881's certificates), a nameConstraints
        not critical refused under RFC 5280's profile (4.2.1.10's MUST; limbo lists the case as
        conflicting with its RFC 5280 twin), a CA's certificate taken as a path's end entity (RFC
        5280 allows it; the CA/Browser Forum's rule is the BRs'). 6g's 13 CRL deviations agree
        since 7a. No difference is unexplained (AgreesWithOpenSslWhereLimboSidesWithIt passes).

**M3 is complete (2026-12-05):** its proof (item 5 above) holds. The registry gate for M3's
documents (10a: 1,695 rows of 31 documents, 834 proven by the tests that name them and 861
deferred, each with its reason - RegistryTests.AccountsForEveryM3Row); x509-limbo (9,807 cases,
each agreeing or one of 29 documented deviations) and Wycheproof (all 62 pinned files read) on the
final library (10b); BoGo's and tlsfuzzer's TLS 1.2 tests (9d: BoGo 1,079 passing and none failing,
tlsfuzzer's 86 script runs); interop with Windows' SChannel and the M2 peers over TLS 1.2 both ways
(10c: 357 cases); the parsers' fuzzing campaign (10d: 1.36 billion inputs, two harnesses' models
brought up to date, no defect in the library); the differential against OpenSSL (10e: 228
differences, each OpenSSL's own deviation from limbo or one of the library's documented ones).
Every step of CI passes on it before main moves (the project's rule: ci-tiers first). By the
owner's order the work pauses here; M4 (QUIC, HTTP/3, QPACK) is next when they decide.

**M4: QUIC + HTTP/3 + QPACK, and server push** (complete, 2026-12-11; begun 2026-12-05 on the owner's
picks and the approved architecture review of that day, section 1):
1. *Documents:*
   - QUIC: RFC 9000, 9001 and 9002 (pinned since M1), RFC 8999 (the version-independent
     properties, as updated by RFC 9368), QUIC version 2 (RFC 9369) with compatible version
     negotiation (RFC 9368), greasing the QUIC bit (RFC 9287), DATAGRAM frames (RFC 9221),
     DPLPMTUD (RFC 8899, which RFC 9000 14.3 names);
   - congestion control beyond RFC 9002's own: CUBIC (RFC 9438), HyStart++ (RFC 9406), Careful
     Resume (RFC 9959, May 2026);
   - HTTP/3: RFC 9114 and QPACK, RFC 9204 (pinned since M1), and Alt-Svc (RFC 7838), how a
     client learns that a server speaks HTTP/3 (RFC 9114 3.1.1);
   - caught up at step 1, read from the RFC Editor's index (updated_by) for every pinned
     document: RFC 9931 (March 2026, an update to RFC 9112 that M1 never pinned), and three
     clarifications of M2's certificate-algorithm documents: RFC 5756 (for RFC 4055), RFC 8813
     (for RFC 5480) and RFC 9295 (for RFC 8410). Their rows join M4's gate.
   - Not pinned: RFC 3168 and 8311 (ECN for IP and TCP; RFC 9000 13.4 restates what a QUIC
     endpoint does), RFC 8085 (UDP's general guidelines), RFC 9308 and 9312 (informational, no
     BCP 14 keyword), RFC 10055 (October 2026, setting ECN on UDP sockets per platform:
     informational with no keyword, the datapath's reference), RFC 9841 and 9659 (Shared
     Brotli; zstd's window in HTTP content coding: neither is what RFC 8879 compresses with).
2. *Architecture* (the design review the owner approved on 2026-12-05):
   - **Where it lives.** The core (sans-I/O) gains the QUIC transport (`quic/quic_*.asm`:
     packets, frames, transport parameters, the connection, streams, connection IDs, paths,
     recovery, the four congestion controllers, the pacer, tokens, versions, datagrams, packet
     protection), TLS 1.3's QUIC mode (`tls/tls_quic.asm`), QPACK (`qpack/qpack.asm`) and
     HTTP/3's frames and request rules (`h3/`). The library gains the UDP datapath (`udp.asm`),
     the QUIC driver (`quic_driver.asm`: the CID table, stateless replies), a timer heap
     (`timers.asm`), the HTTP/3 engine (`h3.asm` beside `h2.asm`), server push in both engines,
     HTTP/3 in the client, and AF_XDP last (`xdp.asm`). File names stay unique across folders
     (AsmSdk flattens objects by name: a second `path.asm` would collide with M3's).
   - **The transport's shape:** datagrams in (`httpasm_quic_receive`, opened in place), a burst
     of equal-sized packets out (`httpasm_quic_send`, one GSO send), one deadline per connection
     (`httpasm_quic_deadline`); events for stream data (in place), streams opened, resets,
     acknowledged octets, datagrams, paths, tokens, sessions and the close. The core never
     allocates: a connection's memory is sized by its configuration. Data received in order is
     handed over inside the datagram; out-of-order data waits in a bounded reassembly area,
     and past it the packet is dropped for the peer to retransmit (RFC 9000 2.2). Data to send
     stays in the caller's buffer until acknowledged, read by the AEAD straight into the
     datagram: each octet touched once.
   - **TLS inside QUIC (RFC 9001):** M2's engine without records - handshake messages per
     encryption level in CRYPTO frames, secrets handed to QUIC per level, the
     `quic_transport_parameters` extension, no ChangeCipherSpec, empty legacy_session_id, no
     EndOfEarlyData or KeyUpdate message, ALPN required, alerts as CRYPTO_ERROR. Packet
     protection per version (v1's and v2's salts, labels, Retry keys and type codes), header
     protection and the AEADs a burst at a time: N packets sealed in one interleaved pass, N
     header-protection masks in one pipelined pass.
   - **Recovery and congestion control:** RFC 9002 per packet number space (sent packets in a
     ring, retransmission by frame); NewReno, CUBIC, HyStart++ and Careful Resume behind one
     interface; pacing at 1.25 x window / smoothed RTT through the timer heap; ECN with
     validation; DPLPMTUD per path. A deterministic network simulator (virtual clock, a seed:
     loss, reordering, duplication, corruption, bandwidth, NAT rebinding, MTU black holes) tests
     it all and measures the controllers; the default is the best across the grid of bandwidth,
     round trip, loss and competing traffic.
   - **The datapath:** a UDP socket per worker and address family beside its TCP listener, on the
     same port; our 8-octet CIDs carry the worker hidden by a per-start secret odd multiplier
     (RFC 9000 9.5: no observer may link a connection's CIDs), and a classic BPF program on each
     SO_REUSEPORT group maps them back to the worker; a client's first packets go by the
     kernel's hash; strays through a per-worker ring. recvmmsg with UDP_GRO and the ECN and
     local-address cmsgs; sendmsg with UDP_SEGMENT; epoll or io_uring by measurement. QUIC's
     timers in a per-worker min-heap on a microsecond clock, waited on with epoll_pwait2 or an
     io_uring timeout. IPv6 for both listeners (the options' IPv4-only address is a hard break).
   - **HTTP/3:** the engine beside HTTP/2's, requests through the same handler and exchange
     (`version = 30`), HTTP/2's request rules shared as one include; QPACK's static table
     generated from RFC 9204 Appendix A, its Huffman code and integers HPACK's; Alt-Svc on
     HTTP/1.1 and HTTP/2 answers; server push for both versions through
     `httpasm_exchange_push`; the client: `httpasm_client_connect_quic` and concurrent requests.
3. *Steps* (in this order, each with its tests, fuzzers where it parses, the coverage gate, CI on
   a temporary branch before main; the standing order holds: every requirement tested from
   every angle, security included, every CPU tier with a complete constant-time fallback,
   single-thread performance measured against the rivals):
   1. **The documents** (done 2026-12-05): the 14 of item 1 pinned, fetched and extracted, so
      every test of M4 names its rows from the start. `specs.cs fetch` first checked the 78
      documents already pinned (all unchanged); the registry gained 321 rows and changed none:
      5,379 rows in all, M4's 1,386 across 19 documents (RFC 9000 545, 9114 260, 9001 127, 8899
      87, 9002 85, 9368 52, 9204 48, 7838 38, 9438 25, 9221 23, 9959 19, 5756 17, 9369 16, 9295
      10, 9931 9, 9406 9, 9287 9, 8999 5, 8813 2).
   2. **Protection** (done 2026-12-06). `quic/quic_wire.asm`: variable-length integers (RFC 9000
      16: `httpasm_quic_varint_read`, `_size`, `_write`) and packet numbers - `httpasm_quic_pn_length`
      (17.1's "more than twice as large a range": the difference's bit length + 1, which A.2's
      sample rounds differently when the difference is a power of two; the whole number before
      any acknowledgment) and `httpasm_quic_pn_decode` (A.3, branch-free). `quic/quic_protect.asm`:
      the Initial secrets of v1 and v2 (`httpasm_quic_initial_secrets`); a level's keys from a TLS
      secret per version and suite (`httpasm_quic_key_init`: the AEAD key, the IV and the header
      protection key in one `httpasm_quic_key`, 1,568 octets, struct id 83); the key update
      (`_key_update`: the hp key kept, RFC9001-6-5; the forged count carried across keys); header
      protection one sample and a burst at a time (`_hp_mask`, `_hp_masks`); sealing in place
      (`_seal`: the AEAD, then header protection over all four octets after the number's start under
      a length mask, RFC9001-9.5-2; -2 at AES-GCM's 2^23 packets, RFC 9001 6.6); removing header
      protection with the number recovered (`_unprotect`) and opening (`_open`, failures counted for
      the integrity limit); the Retry Integrity Tag (`_retry_tag`, `_retry_verify`, compared in
      constant time); stateless reset tokens (`_reset_token`: HMAC-SHA-256 of the CID under a static
      key, its first 16 octets; `_reset_token_equal`, constant time); address-validation tokens
      (`_token_seal`, `_token_open`: AES-GCM with the client's address as the associated data, so a
      token proves itself only from where it was given).
      - **One rule past A.3** (found by the fuzzer): at largest = 2^62 - 1, the space's last
        number, A.3's pseudocode can answer 2^62 or more, which no packet number is (RFC 9000
        12.3); such an answer steps down a window, to the one number in reach that can exist. A.3's
        own "candidate < 2^62 - win" guard is then redundant, and kept so the code reads as A.3.
      - **RFC 9001 9.5's residual:** removing header protection and recovering the packet number
        take no branch and no address from the mask, the number's length or its value; the header
        length they return then sets the AEAD's lengths, so `_open`'s time follows the number's
        length at the AEAD's block granularity (RFC9001-9.5-1 asks for none). Declassified there
        for the constant-time check and recorded in the source's header: a length-oblivious open
        is designed and measured against this one at step 10. *Resolved at step 10e* (below): the
        receive path takes `_unprotect_ct` and `_open_ct`, which leave no residual.
      - **Two levers** (`benchmarks/README.md`, 2026-12-06), found when the first forms lost to
        OpenSSL on single masks and on every ChaCha20 mask: AES-NI's masks with no frame (eight
        samples straight into registers: one mask 74 to 14.3 ns, OpenSSL 17.0); ChaCha20's masks
        one block per packet in `ha_chacha20_masks`, beside M2's cipher - vertical steps of eight
        (AVX2) or four (SSE) whose lanes are different packets, and the last one or two as two
        horizontal blocks side by side, their diagonals lined up off the dependency chain (one mask
        214 to 135 ns, OpenSSL 139; eight 1,390 to 210, OpenSSL 1,118). `CC4_STEP` and `CC8_STEP`
        were split into their rounds and their output for it, M2's machine code byte for byte as it
        was.
      - *Proven by* `QuicWireTests` (13: RFC 9000 Appendix A's examples read from the pinned XML's
        prose; every length's boundaries; reads ending at a guard page; C# models on random values;
        the answers documented outside 17.1's rule; the top of the number space) and
        `QuicProtectTests` (19, and the explicit one that writes the fuzzer's seeds: RFC 9001's
        and RFC 9369's Appendix A byte for byte both ways - the keys, the client's and the
        server's Initial packets, the Retry, the ChaCha20 short header packet and its key
        update; a C# model on .NET's HKDF, AES, AesGcm and ChaCha20Poly1305 for
        random packets of every header form, packet-number length, suite and version; bursts of
        every count to 20 and of 24, 25, 40, 64 and 65 against single masks and the model; every
        octet altered; the AEAD limits; every refusal - no sample, no room for the tag, an unknown
        version or suite, a key update from a key the library could not have made, Retries past
        their limits, a refused Retry right after a valid one; reset and address tokens); the
        coverage gate (every block and edge of `quic_wire.asm`, `quic_protect.asm` and
        `chacha20_poly1305.asm`, the new mask routines included, none listed); mutation testing (57
        mutants: 55 caught - two only once tests for a packet with no room for its tag and for a
        stale tag slot were written - and two equivalent: A.3's own 2^62 guard, which the
        step-down makes redundant, and the too-high test's candidate >= win, which differs from >
        win only at candidate == win, where the test's other half never holds);
        `tests/native/tiers.c` (every tier against v1: 6,000 random bursts and packets,
        the last sample's end against a guard page; 300 under SDE as Sapphire Rapids);
        `tests/native/ct.c` (every function with its secrets marked, bursts reaching every mask
        path, at v1, v2 and v3: no secret reached a branch, an address or a system call);
        `tests/native/stack.c` (the Retry tag 7,776 octets deep at v1 and 5,688 at the best tier;
        a burst of masks with its key's making 2,528 and 1,576 under AES, 1,704 and 1,600 under
        ChaCha20: every smaller stack faults in its guard); `tests/fuzz/quic_protect.c` (new:
        varints at every offset, unprotect and open of arbitrary packets at every tier against
        v1, seal round trips: 18.9 million inputs in 10 minutes, then 14.3 million in 5 after the
        levers, no finding; the one finding of the first fixed and kept as a seed; 62 inputs kept
        as the corpus, all 111 with the seeds replayed by `tests/fuzz/replay.sh`).
      - Against OpenSSL 3.5.9 doing the same work as QUIC stacks on libcrypto do, one core: AES-128
        masks 1.19x for one packet, 7.4x for 8, 8.2x for 64; AES-128-GCM packets sealed 1.77x and
        opened 1.55x at 50 octets, 1.70x and 1.54x at 1,200 (237 ns, 5.06 octets/ns); ChaCha20
        masks 1.03x, 5.3x and 5.6x; ChaCha20-Poly1305 packets 1.49x and 1.54x at 50 octets, 1.25x
        and 1.23x at 1,200.
   3. **TLS's QUIC mode,** both roles: levels, secrets, transport parameters, 0-RTT (done
      2026-12-06). M2's engine behind RFC 9001 4.1's interface, its roles' code kept: the
      engine's few output and key routines change behaviour in QUIC mode, and the roles add what
      QUIC changes in the handshake. As built:
      - **The mode.** A configuration flag of either role, `HTTPASM_TLS_QUIC`: TLS 1.3 alone (4.2:
        TLS 1.2 is never offered nor answered), protocols required (8.1: config_init's -1 without
        any), and in each connection's memory a QUIC span (`.quic`, as ECH's `.ech`: the secrets by
        level and direction with their suites, the levels in use, our transport parameters' place,
        the peer's copied, the server's early-data context's hash). The connection grows by the
        span's pointer (3,992 octets). The record calls refuse a QUIC connection and the QUIC calls
        a record one (internal_error).
      - **Init.** `httpasm_tls13_quic_server_init(c, config, memory, length, params, params_length,
        context, context_length)` and `httpasm_tls13_quic_client_init(c, config, memory, length,
        options, params, params_length)`: our transport parameters (RFC 9000 18), kept by pointer
        until the handshake completes (a client's second hello after a HelloRetryRequest repeats
        them); a server's early-data context, whose hash its tickets carry.
      - **I/O by encryption level** (4.1.3; levels 0 Initial, 1 0-RTT, 2 Handshake, 3 1-RTT).
        `httpasm_tls13_quic_receive(c, level, data, length, event)` takes CRYPTO data, in order, at
        the current receiving level, through the engine's reassembly (a message across calls
        gathered in the span, one event a call as `httpasm_tls13_receive`'s); data at another
        level, or left over in a call after a message that moved the level on, is PROTOCOL_VIOLATION
        (4.1.3-10.2, -10.3: the record layer's "a key change ends its record", 5.1). Our handshake
        bytes go out through `httpasm_tls13_quic_output(c, &level, &out)` and `_output_done(c, n)`,
        level by level in order: the flights are built in place as before, each "record" a 5-octet
        chunk header (the level, its octets) and the messages unprotected (QUIC protects the
        packets that carry them).
      - **Secrets** (4.1.4). Each one the role installs is kept for its level and direction, with
        its suite, for `httpasm_tls13_quic_secret(c, level, write, secret, &suite)`; 0-RTT's (a
        client's at init, a server's when it accepts), Handshake's both at the ServerHello - a
        client's write key at once, even while its 0-RTT flows, since QUIC acknowledges Handshake
        packets before it sends its Finished (4.1.4's last paragraph) - and 1-RTT's.
        `httpasm_tls13_quic_discard(c, level)` wipes a level's (4.9).
      - **Transport parameters** (8.2). Ours in the ClientHello or EncryptedExtensions, the peer's
        copied for `httpasm_tls13_quic_params(c, &params, &length)` (HTTPASM_TLS_QUIC_PARAMS_MAX
        octets at most: past it, TRANSPORT_PARAMETER_ERROR); their absence missing_extension (0x016d).
        Over TCP the extension is refused, unsupported_extension (8.2-7#2): a server reading it in a
        ClientHello (a client never offers it, so an EncryptedExtensions carrying it is unsolicited
        as before).
      - **What QUIC removes** (8.3, 8.4, 6, 4.4): no change_cipher_spec; an empty legacy_session_id
        (a server reading a non-empty one: PROTOCOL_VIOLATION); no EndOfEarlyData, nor its entry in
        the transcript; no KeyUpdate (received: unexpected_message, 0x010a); no post-handshake
        CertificateRequest (`httpasm_tls13_request_certificate` refuses; a client receiving one:
        PROTOCOL_VIOLATION); a ticket's max_early_data_size 0xffffffff (a client reading another:
        PROTOCOL_VIOLATION); ALPN negotiated or no_application_protocol (0x0178), both roles; no
        record_size_limit offered. Alerts are never sent: a failure's event names the QUIC error
        to close with - CRYPTO_ERROR (0x0100 + the alert) or PROTOCOL_VIOLATION (4.8).
      - **0-RTT** (4.6). A server accepts it only with a ticket issued over QUIC
        (HTTPASM_TLS_TICKET_QUIC) under the same early-data context, whose SHA-256's first 16 octets
        the ticket state's reserved octets now hold: the context is where the server puts what 0-RTT
        relies on - its transport parameters' limits and its application settings (RFC 9000 7.4.1,
        RFC 9001 4.6.2-4.6.3). The ticket's format and length do not change.
      - **Guards and measures.** `ha_tls_out_record` and `ha_tls_out_handshake` refuse a QUIC
        connection (-1, nothing queued) though no caller reaches them on QUIC (their entries in
        `tests/coverage/unreachable.tsv` give the proofs): a QUIC connection's TF_WRITE_KEY marks a
        QUIC secret, not a record key. config_init counts the span (2,400 octets) in the memory and
        the parameters' extension at its largest in output_min (a server's by TCP's flight measure,
        records of 63 octets and all: a few hundred octets more than QUIC's chunks need).
      - **Found on the way:** a fault of M2's client, from step 4e: its mask of what an
        EncryptedExtensions may carry is 64 bits wide (ticket_request is bit 34), but the server
        name's, the protocols' and early_data's bits went in by 32-bit ORs, which zero a register's
        high half - so a server's answer to our own ticket_request was refused as
        unsupported_extension whenever we also offered a server name or protocols. QUIC's
        parameters (bit 33) met it at once; every OR is 64 bits wide now, and TlsResumptionTests'
        TakesTicketRequestsAnswerBesideANameAndProtocols fails on the old code. Two of the mode's
        own: the wipe passed the QUIC span over, and a failed QUIC connection kept a flight it had
        queued before the failure was found (now dropped: CONNECTION_CLOSE alone goes).
      - **Proven by** `TlsQuicTests` (at every tier: the hellos and flights at their levels, whole
        messages and nothing else at each; each level's secrets equal across and the key log's; the
        parameters both ways from none to the most we take; slices of every size from one octet;
        HelloRetryRequest; client authentication; 0-RTT accepted under the same context, refused
        under another, for a forged ticket of the same context not issued over QUIC, from a TCP
        ticket and over TCP; ECH accepted with ALPN and the parameters in the outer hello, and
        rejected; a large flight in chunks; every refusal of this list, each failure's QUIC error
        with nothing queued and every secret forgotten - searched for in the span itself, after a
        discard too; the record and QUIC calls kept apart; an output that lies, every capacity
        under the flight's walked; the configurations' measures); OpenSSL 3.5.9's interface for
        QUIC stacks as the peer in both roles (`tests/interop/quictls.c`, the peer "quictls" of
        `tests/interop/run.sh`: 17 cases - each suite and kind of group, a HelloRetryRequest,
        client authentication and 0-RTT each way, post-handshake authentication offered by
        OpenSSL's client and not used, two refusals - every secret OpenSSL yielded equal to ours);
        `tests/fuzz/tls_quic.c` (new: both roles after eight prefixes of a recorded handshake, the
        peer's CRYPTO data by level, "the recorded peer's next chunk" a one-octet segment that
        reaches past any Finished; 2.72 million inputs over two 10-minute runs, no finding, 120
        kept as its corpus); the coverage gate (every block and edge of the
        step's lines but four guards' six markers, listed with their proofs); mutation testing (82
        mutants: 79 caught - two after the tests for a forged non-QUIC ticket and for the
        configurations' measures were written - and three equivalent: a discarded level's suites,
        read only under its bits; a slot's tail, which no slot ever needs zeroed again, every slot
        taking secrets of one length; and request_certificate's QUIC check, refused one level down
        by ha_tls_out_handshake's guard - the interop's post-handshake case shows both layers);
        `tests/native/ct.c` (both engines in QUIC mode under memcheck - a full handshake with its
        tickets, a 0-RTT resumption, a HelloRetryRequest, a discard, a forged Finished - every draw
        and the server's key secret undefined: none reached a branch, an address or a system call,
        at v1, v2 and v3); `tests/native/stack.c` (a QUIC server's init and
        hello through its flight, 12,712 octets deep at v1 and 24,288 at the best tier; the client
        through its Finished, 14,656 and 23,776: every smaller stack faults in its guard).
      - **Measured** (`benchmarks/README.md`, 2026-12-06), one core against OpenSSL 3.5.9's QUIC
        TLS, whole handshakes both sides: X25519 with P-256 2.83x (179 against 508 us),
        X25519MLKEM768 3.11x, a resumption 3.03x. The record paths the mode touched (a QUIC check
        at the entries of the record calls and of the output routines): no difference over TCP,
        three processes against step 2 (`bench.sh ab 15c8408a --suite tls`: 29 of the 34 rows,
        handshakes and records at the best tier and v1; the other five undecided, 0.982x to 1.011x).
   4. **The transport:** (a) packets, frames, transport parameters, the handshake, Retry,
      Version Negotiation, v2 with compatible negotiation, stateless resets; (b) streams, flow
      control, datagrams, the greased bit; (c) paths: validation, migration, the preferred
      address, NAT rebinding, DPLPMTUD; (d) idle timeout, closing, draining, key update. Built
      in sub-steps, each its own commit and CI run: 4a-1 the codecs, 4a-2 the connection's
      handshake, then (b), (c), (d).
      - **4a-1, the codecs** (done 2026-12-06). Stateless, usable alone (a datapath routing
        datagrams, tests, another stack), and what the connection reads and writes through:
        - *Frames* (`quic/quic_frame.asm`): `httpasm_quic_frame_read(in, length, level, frame)`
          reads one frame of a payload into a view (`httpasm_quic_frame`, 80 octets: the type,
          its integers v1..v4 in the frame's order, its octets field pointing into the packet,
          ACK_ECN's counts; a PADDING run is one view) and judges what a frame itself can be
          judged for: the packet type's permission (Table 3 and 12.5, from the type alone, before
          the fields; 0-RTT refusing RETIRE_CONNECTION_ID too, 12.5-3's MAY - quiche, ngtcp2 and
          msquic do), the type's one-octet encoding (12.4-18's MAY: a known type in more octets is
          PROTOCOL_VIOLATION; an unknown one FRAME_ENCODING_ERROR in any length, 12.4-16's MUST),
          and section 19's own rules (ACK ranges at or above packet 0 - a Range Count the payload
          cannot hold refused at once -, CRYPTO and STREAM within 2^62 - 1, NEW_TOKEN not empty,
          stream counts within 2^60, NEW_CONNECTION_ID's 1-20 octets and retire point), all
          FRAME_ENCODING_ERROR where 19 offers a choice of codes. Who may send what is the
          connection's. `httpasm_quic_frame_write` is the inverse, integers in their shortest
          encodings.
        - *Transport parameters* (`quic/quic_params.asm`): `httpasm_quic_params_read(in, length,
          from_server, params)` into `httpasm_quic_params` (272 octets: the integers with their
          defaults, a present bit per parameter, the connection IDs, the reset token, the preferred
          address, version_information's chosen version and its Available Versions left in the
          input), every rule of 7.4 and 18.2 (a repeat, a server-only parameter from a client,
          each bound, each length), RFC 9287's empty grease_quic_bit, and RFC 9368 4's parse
          failures, each TRANSPORT_PARAMETER_ERROR; unknown parameters skipped.
          `httpasm_quic_params_write` sends what the present bits say, refusing anything the
          reader would refuse from that sender, and a reserved parameter (31N + 27) on request.
        - *Headers and the stateless packets* (`quic/quic_packet.asm`): `httpasm_quic_header`
          reads a packet's unprotected fields into `httpasm_quic_header_view` (56 octets) -
          versions 1 and 2 whole (RFC 9369's type bits mapped onto one numbering, the four
          frame-carrying kinds numbered as their encryption levels), any other version to RFC
          8999's invariants (IDs up to 255 octets, so a server can answer it), each packet's
          length so the coalesced ones are walked. `httpasm_quic_version_negotiation` (unknown
          versions alone, datagrams of 1,200 octets or more: 5.2.2's MUST; a reserved version
          offered too), `httpasm_quic_retry` (RFC 9001 A.4's and RFC 9369 A.4's Retries octet for
          octet: the four unused bits set as the examples set them), `httpasm_quic_stateless_reset`
          (always smaller than what it answers, one octet smaller up to 43, a random size above).
        - *Found on the way:* writing the fuzzer's invariants showed the header reader answering a
          long header for a connection-ID length over 20 while refusing a short one (the model
          refused both): it refuses every packet now. Mutation testing found two length checks
          that `.octets` repeated for every octets field: removed.
        - *Proven by* `QuicFrameTests`, `QuicParamsTests` and `QuicPacketTests` (39 cases, at
          every tier) against `QuicModel`, an independent C# reading of the three codecs written
          from the RFCs' text: RFC 9001's and RFC 9369's Appendix A payloads and packets read and
          rebuilt; every frame type and parameter with random values in randomly longer encodings
          than needed; the permission matrix; every frame cut at every length; each rule at its
          boundary (the varint's length boundaries among them); 20,000 mutated payloads, 20,000
          mutated parameter sets and 20,000 headers judged alike by the library and the model;
          every input against a guard page. `tests/fuzz/quic_codec.c` (new: frames read, written
          back and read back; parameters likewise; headers walked across coalesced packets, and
          the three stateless packets built from what was read and read back; 86 million inputs,
          no finding, 332 kept as its corpus);
          coverage (every block and edge of the three files but one guard of the varint writer,
          listed with its proof); mutation testing (119 mutants: 116 caught - four after tests
          written for the gaps they showed: the varint value 64, exactly 256 offered versions, a
          20-octet Retry SCID, a random source failing only its first draw - two equivalent,
          documented in the source: the four-octet varint's mask, whose bit 30 the prefix already
          clears, and the Initial token's bound, a token reaching the datagram's end leaving no
          room for the Length whose read then drops it; one retired with the redundant check it
          mutated); `tests/native/stack.c` (the Retry builder 7,920 octets deep at v1, 5,832 at the
          best tier). The codecs are measured inside the transport's packet processing at step 10,
          against the rivals' whole stacks.
      - **4a-2, the connection's handshake** (done 2026-12-06). Sans-I/O like the TLS engine: datagrams in
        (`httpasm_quic_receive`, opened in place), packets out (`httpasm_quic_send`, a UDP_SEGMENT-shaped burst),
        one deadline (`httpasm_quic_deadline` / `_expire`); memory, randomness and time are the caller's, and a
        connection's memory is carved once from `config->memory`. The handshake both ways, versions 1 and 2 with
        compatible negotiation (RFC 9368, 9369) and Version Negotiation followed, Retry and NEW_TOKEN address
        tokens (bound to the client's address, sealed under the server's token key), the greased QUIC bit (RFC
        9287), held packets, closing and draining (10.2), stateless resets. Streams, flow control, paths, the idle
        timeout and key updates are 4b-4d, retransmission step 5.
        - *The API* (`httpasm.h`, "The QUIC connection"; struct ids 87-92): `httpasm_quic_config_init`,
          `_connect`, `_accept`, `_receive`, `_send`, `_deadline`, `_expire`, `_close`, `_state`, `_scid`,
          `_session_save`, `_send_retry`, `_set_token`, `_wipe`; the connection opaque, 5,424 octets
          (`HTTPASM_QUIC_CONNECTION_SIZE`, held to `include/quic/conn.inc`'s layout by the build); a call gives each
          event kind once at most (`HTTPASM_QUIC_EVENTS_MIN`, 4). TLS's tickets carry the QUIC version they were
          issued under (`httpasm_tls13_quic_version`; RFC9369-5-2).
        - *The files* (`src/HttpAsm.Core/quic/`): `quic_conn.asm` (the calls, the configuration, the memory walk
          shared by measure and carve, tokens, the peer's parameters' checks - 7.3 and RFC 9368 4's downgrade check
          after a Version Negotiation - close, drain, sessions); `quic_recv.asm` (the datagram walk, Version
          Negotiation and Retry for a client, each packet checked, opened and its frames taken; packets whose keys
          are not there yet held in four slots, RFC 9001 4.1.4 - without them the first handshake stalled, an
          ML-KEM ServerHello spanning two datagrams with the Handshake packet behind its first half; while closing,
          the CONNECTION_CLOSE answering the 1st, 2nd, 4th ... datagram); `quic_send.asm` (bursts of datagrams of
          1,200 octets at most coalescing a packet per space, each earlier packet leaving 96 octets per later one;
          a client's Initial datagram padded to 1,200; the amplification limit; the short header's minimum; closing
          frames by 10.2.3; nothing sent under an AES-GCM key past its 2^23 packets, RFC 9001 6.6); `quic_ack.asm`
          (ACKs both ways with 32 ranges and a floor, the sent records, RTT by RFC 9002 5); `quic_crypto.asm` (the
          CRYPTO streams and their rings, a server's ClientHello held whole before TLS takes it and its
          version_information read first, the TLS pump, keys and discards).
        - *Found on the way* (each fixed with the test that showed it): the server never checked the client's
          transport parameters; a NEW_TOKEN token from another version closed the connection (it only leaves the
          client unvalidated); `httpasm_quic_session_save` took TLS's "no such ticket" for a session; the close's
          reason was never kept; a server of IDs under 8 octets refused the client's Initial after its own Retry;
          a DATAGRAM frame past `max_datagram_frame_size` was taken; ACK Delay scaled by exponent 0 before the
          peer's parameters came (RFC 9000 18.2's default is 3); the 1-RTT CRYPTO room (4,096 octets) overflowed
          with eight tickets of a ticket store's longest identities (INTERNAL_ERROR after the handshake: now the
          room of eight); `config_init` judged the parameters within 2,048 octets while accept writes them as the
          0-RTT context's start in 2,032 (such a server refused every client: now judged within 2,032). And outside
          M4, CI's fuzzing found the zlib decoder answering -1 where zlib's order gives -2 (a stored block cut short
          and larger than the room: the room ends first).
        - *Proven by* `QuicConnTests`, `QuicConnRulesTests`, `QuicConnEdgeTests`, `QuicConnPeerTests`,
          `QuicConnFrameTests`, `QuicConnPathTests` and `QuicConnHelloTests` (at every tier), every datagram of an
          exchange opened with the tests' own keys (`QuicWire`: .NET's HKDF and AEADs, the step 2 model's header
          protection, the 4a-1 model's frames) and judged; a forged peer for every receive rule; a forged server
          (step 3's TLS server behind packets the tests seal) for every check a client makes of a server's
          parameters and for the paths only a server choosing its own packet numbers reaches (full ranges and the
          floor, the record ring, RTT samples, held packets, the CRYPTO ring's gaps and wraps); hellos the tests
          rewrite for a server's own read of the ClientHello; failure injection at every random draw; crafted
          tokens under the server's own key for every rule a token is judged by; white-box (guarded) four-octet
          packet numbers and AES-GCM's limit. Coverage: every block and edge of the five files run or listed in
          `tests/coverage/unreachable.tsv` with its proof (63) or its named condition (19: rooms of a few octets
          that only an amplification-limited datagram makes). Mutation testing (103 mutants): 84 caught - 21 of them by tests
          written for them - and 19 explained (equivalent, unreachable with a compliant client, a rare entry's
          condition, or waiting for step 5's later samples); the one survivor that showed a fault was a reordered ACK
          left without its RTT sample (RFC 9002 5.1: the frame's own Largest Acknowledged newly acknowledged is enough),
          fixed. `tests/fuzz/quic_conn.c`
          (new: six modes from a connection recorded between our own client and server, then datagrams raw or
          sealed under the peer's real keys): 733,751 inputs in 10 minutes at every tier, no finding, 225 kept as its
          corpus. Interop (`tests/interop/quicossl.c`, the peer "quicossl"): OpenSSL 3.5.9's own QUIC stack
          both ways over a datagram pair - handshakes, a Retry from each side, and our client following OpenSSL's
          Version Negotiation and then refusing its parameters, which carry no version_information (RFC 9368 4-7#2).
          `tests/native/stack.c`: a server's accept through its flight 13,416 octets deep at v1, a client's receive of
          it through its Finished 15,472.
      - **4b, streams, flow control and datagrams** (done 2026-12-06). Both kinds of stream both ways, opened by
        either side (a peer's opening every lower one of its kind, RFC 9000 3.2-6), flow control both ways at the
        stream and the connection (credit opened as the caller consumes, never as data merely arrives), stream
        limits that rise as streams end, RESET_STREAM and STOP_SENDING both ways with the final size's rules (4.5),
        DATAGRAM frames (RFC 9221), RFC 9218's eight urgencies, and a client's 0-RTT for all of it. Lost frames are
        resent at step 5: 4b records every frame sent so that it can.
        - *The API* (`httpasm.h`): `httpasm_quic_stream_open`, `_write` (the caller's octets referenced, never copied,
          in a ring of `config.segments` writes per stream, until an ACKED event's count passes them), `_consumed`,
          `_reset`, `_stop`, `_priority`, `httpasm_quic_datagram_send` (copied into a queue of
          `config.datagram_room` octets); the events STREAM (the octets in place in the datagram, or in the pool),
          STREAM_RESET, STOP_SENDING, ACKED, STREAMS (the peer raised our limits) and DATAGRAM, EF_FIN, EF_OPENED and
          EF_EARLY (octets that came in 0-RTT, kept through the pool) on them; `HTTPASM_QUIC_EVENTS_MIN` 8, of which
          `HTTPASM_QUIC_EVENTS_RESERVE` (4) are kept for the kinds a call gives once, so CLOSED always fits behind any
          data; `config.streams` (ours open at once), `config.reassembly` (the pool); a connection 5,848 octets.
        - *The files*: `quic/quic_stream.asm` - the stream slots (the peer's from what our parameters let it open,
          ours from the configuration: every slot is carved at the start, nothing is allocated later) found by ID
          through an index of open addressing with backward-shift deletes (no tombstones, at most half full) whose
          homes are the ID times the golden ratio - the product's bits 32 and up for an index of up to 8,192 entries
          (a kind's sequential IDs land in distinct entries: 1.00 probes a lookup at the default 256), its top bits
          above, where bits 32 and up cluster (measured for windows of sequential IDs at half load: 1.14, 1.68, 2.78
          and 5.01 probes a lookup from 16,384 to 131,072 entries against the top bits' 1.00-1.35); the
          receive side (a frame's stream by RFC 9000 2.1/3.2/4.6's rules, the final size's and flow control's checks,
          octets told in place or held in the pool, the report pass that tells what waited); the calls.
          `quic/quic_flow.asm` - the send side: the streams listed by urgency (round robin within one), the control
          frames each stream owes, the connection's, DATAGRAM frames at their own urgency, STREAM frames packed to a
          packet's last octet, each frame recorded (a ring of 512) for its acknowledgment; acknowledgments (a stream's
          acknowledged prefix and four ranges above it, the caller's writes released as the prefix passes them);
          0-RTT's remembered limits, their check (a server that lowers one is a PROTOCOL_VIOLATION, 7.4.1-6, RFC 9221
          3-6) and a refusal's reset (every stream, the pool, the queue and the counters as at the start, RFC 9001
          4.6.2).
        - *The pool* (`config.reassembly`, 32 KiB by default, in 256-octet blocks): octets past a gap and octets that
          found no event wait there, a block per chunk, taken lowest first from a free map so that a frame's blocks
          lie side by side - and are told as one event while they follow on. A packet whose octets find no room in it
          is dropped unacknowledged (the peer resends it), never half taken. Blocks are freed at the next call: an
          event's octets stay valid until then.
        - *Found on the way* (each fixed with the test that showed it): DATA_BLOCKED was never sent when the
          connection's credit ran out with no stream left that could send a FIN alone - nothing woke the send path
          that owes it; an ACK-only packet of the handshake at the head of the Application ring kept every later
          record - and the frame records - forever (such a record now leaves once a later packet is acknowledged:
          RFC 9000 13.2.1 asks no acknowledgment of it); the pool's first form, 1 KiB blocks, held small frames at a
          quarter of its room (now 256-octet blocks with the free map); a FIN acknowledged before its data told an
          ACKED of an unchanged count; the caller's consumption of octets told just before a reset or a stop - a
          receive takes the reset before the caller sees the octets' event - answered -1, the reset having counted
          them consumed already (found writing the fuzzer's application: now accepted, changing nothing); and the
          index's homes clustered in large indexes (the measurement above).
        - *Proven by* `QuicStreamTests`, `QuicStreamRulesTests` and `QuicStreamEdgeTests` (145 cases at every tier),
          every packet of an exchange opened with the tests' own keys and judged; a forged server for what only a peer
          choosing its own frames reaches (acknowledgments out of order, the frame records' ring and the Application
          ring filled, FINs before their octets, resets and data in one packet, 0-RTT accepted with larger limits,
          lowered ones, or none remembered); a sweep that cuts every kind of frame the client owes at every place by a
          packet's end; a packing scan of STREAM frames through every room octet by octet; the stream index under churn
          (119 entries of 256 removed in shuffled orders; an index of 8 with streams chosen by their homes to wrap,
          collide and shift back every way; an index of 32,768 on its top bits). Coverage: every block and edge of the
          two files and of 4b's parts of the others run or listed in `tests/coverage/unreachable.tsv` with its proof
          (19) or its named condition (8: rooms of a few octets that only a packet's earlier frames could leave, IDs and
          offsets past 2^30, a run of blocks crossing from 0-RTT to 1-RTT octets). Mutation testing (149 mutants): 135
          caught - 31 of them by tests written for them, 4 by hanging (a stream index filled with stale entries, a
          round robin that never ends) - and 14 explained: 11 equivalent, 2 that only change how DATAGRAM frames pack
          (a frame measured one octet larger, never smaller), 1 the run of blocks across 0-RTT and 1-RTT above.
          `tests/fuzz/quic_conn.c` extended: the stream events' rules checked at every call (offsets, FINs,
          directions, ACKED counts), an application that consumes, echoes and requests, events arrays of 8 to 16;
          745,227 inputs in 10 minutes at every tier, no finding, 316 kept as its corpus. Interop (`quicossl`, 6 of
          6): 3 MiB echoed on a stream each way with OpenSSL 3.5.9's QUIC stack,
          through both sides' flow control. `tests/native/stack.c`: a connected server taking stream datagrams last
          first and answering 13,928 octets deep at v1, a connected client opening streams and sending 15,728.
      - **4c, connection IDs, paths, migration and DPLPMTUD** (done 2026-12-06). Each side issues and retires connection
        IDs as RFC 9000 5.1 has them, keeps up to four paths with one active (no multipath), validates every path it
        sends on (8.2), follows a NAT rebinding or a client's move as a server, probes and moves as a client - the
        server's preferred address included (9.6) - starts its RTT estimate again on a move (9.4), gives each IPv6 path
        an unrelated flow label (9.7), and searches the active path's datagram size with DPLPMTUD (RFC 8899 as RFC 9000
        14.3 adapts it).
        - *The API* (`httpasm.h`): `httpasm_quic_probe(c, path, now)` and `httpasm_quic_migrate(c, path, now)` (a
          client's: validate a path without moving to it, or move; -1 for what RFC 9000 9-2, 9-3, 9.5-3 and 9.5-7
          refuse, and for a random source that fails, which leaves the connection as it was),
          `httpasm_quic_max_datagram` (the active path's PLPMTU); every datagram names the path it came on (a local
          address of family 0 matches any) and every burst the path it goes on, with an IPv6 path's flow label; the
          events NEW_ID and RETIRED_ID (each told before its frame goes), PATH_VALIDATED (EF_FAILED) and MIGRATED
          (EF_PEER, EF_REVERTED, EF_PREFERRED); `config.ids` (ours in use at once, 1-8, default 4, never past the peer's
          limit), `config.mtu` (the link's, 1,228-65,535, default 1,500), worker steering (`steer`, `steer_shift`,
          `worker`: IDs whose first four octets name the worker to a cBPF program's multiply and shift, the inverse made
          by config_init), and `HTTPASM_QUIC_CF_PREFERRED`; a connection 8,088 octets.
        - *The files*: `quic/quic_cid.asm` - our IDs (an 8-entry table: sequence 0 the handshake's, 1 a server's
          preferred address's; more issued once the handshake is confirmed, up to the target; a reset token each,
          HMAC-SHA-256 under the static key), the peer's (three times our limit: the active ones and twice as many
          retiring; the numbers seen in a 64-bit window, so a late repeat of a retired ID's frame brings nothing back),
          NEW_CONNECTION_ID's and RETIRE_CONNECTION_ID's rules both ways, stateless resets matched in constant time
          against the tokens of IDs we sent with alone. `quic/quic_path.asm` - the four slots; validation (a fresh
          challenge in every PATH_CHALLENGE sent, the one before it still answerable; an answer proves its own
          datagram's size; validated in full is the address and 1,200 octets, a small first validation followed by an
          expanded one); the moves (a server's on the highest-numbered non-probing packet, a client's by its calls and
          the preferred address); the way back (PF_OLD), a way back let go that still owes answers (PF_LEAVING: sent
          before its ID's retirement), an address left by a preferred-address move kept receive-only (PF_ABANDONED: a
          server drops what comes there newer than the move, a client takes what the server still sends from there);
          DPLPMTUD; the flow labels. 4c's parts of `quic_send.asm` (another path's probing frames first, their own
          burst, expanded within its amplification limit; the active path's datagrams of its PLPMTU within its limit; a
          probe only in a call that had nothing else), `quic_recv.asm` (a datagram's path before its packets; probing
          frames told apart; a held packet's ID looked up again as it is taken), `quic_ack.asm` (RTT samples of the
          active path's generation alone; a probe's acknowledgment, matched by its slot's epoch), `quic_flow.asm` (the
          ID frames first; a DATAGRAM too large for a new path's PLPMTU dropped unsent).
        - *DPLPMTUD as built*: BASE_PLPMTU 1,200, confirmed by the handshake's datagrams or an expanded validation;
          MAX_PLPMTU the link MTU less IPv4's 28 or IPv6's 48 octets, no more than the peer's max_udp_payload_size; the
          first probe tries MAX_PLPMTU, then a binary search below each failure; PROBE_TIMER the larger of 1 second and
          three PTOs (8899 5.1.1's MUST kept; its SHOULD of more than 15 seconds not taken: QUIC's acknowledgments
          answer a probe within a PTO, and 15 seconds would hold each failed size that long - the step 12 registry gate
          records the deviation); MAX_PROBES 3 in a row; a range under 20 octets ends the search; PMTU_RAISE_TIMER 600
          s; a probe only when data went since the last (4.3-6's MAY); DATAGRAM frames capped by the PLPMTU (the frame
          at the PLPMTU less 41: payloads of 1,156 at 1,200 and 1,428 at 1,472).
        - *Found on the way* (each with the test that showed it): the server's first path did not know which of its IDs
          the handshake addressed, so a NAT rebinding before the client's first 1-RTT packet could not share the
          client's ID (9.5-4#2) and the server fell silent there, waiting for an ID the client issues only once a
          HANDSHAKE_DONE that went to the old port confirms it (found by the stack check's new case; now sequence 0 from
          the start); a 1-RTT packet held for its key was taken naming no ID of ours, so a RETIRE_CONNECTION_ID in it
          could retire the very ID it was sent to (now looked up again: PROTOCOL_VIOLATION, 19.16-8#2); the report
          pass's path and ID parts lost their "array full" answer to an `add rsp` after `stc`, so the pass went on past
          a full array (now `lea`); a probe or move whose draw failed after making again a path left receive-only freed
          it (now receive-only again); the deadline answered an ACK made due while the active path waited for an ID - a
          caller expiring at it again and again; a switch's failed draw was swallowed by its caller; probe and migrate
          dated their validation from the connection's last call (now their own `now`). And in the tests' harness: a
          datagram forged without a path came on the path a connection started on, so after a migration the forged
          packets of two tests went unseen (9-6 drops them) and the tests passed without testing - now the active path,
          and the tests that meant the old one name it. Mutation testing found two more tests short of their word (a
          probe due during the loop that filled the records, where one sent without a record went unseen; a steering
          multiplier that needed three of Newton's four steps). And the interop found that OpenSSL 3.5.9's QUIC migrates
          nowhere - disable_active_migration and max_udp_payload_size 1,200 in both roles - so its case became OpenSSL's
          client NAT-rebound, and our client refusing the moves RFC 9000 9-3#1 forbids it.
        - *Proven by* `QuicIdTests`, `QuicMigrationTests`, `QuicPmtuTests` and `QuicPathEdgeTests` (161 cases at every
          tier): each datagram crossing a simulated network (a NAT that rebinds, a path MTU that drops larger datagrams)
          or forged under the peer's real keys, every packet read back - and the paths' corners: four slots taken, a way
          back that still owes answers, every slot held while path news waits for room, a random source failing at every
          draw a path makes, late answers to probes of a path left, acknowledgments of a slot's former path. Coverage:
          every block and edge of the two files and of 4c's parts of the others run or listed in
          `tests/coverage/unreachable.tsv` with its proof (20) or its named condition (10: rooms of a few octets that an
          amplification limit or a packet's earlier frames leave, a client of zero-length IDs, a server's Initial under
          its allowance). Mutation testing (286 mutants): 269 caught - 48 of them only once the tests the first run
          asked for were written (among them a steering multiplier of 3, whose inverse needs all four of Newton's steps;
          a DATAGRAM one octet past what the new path's packets hold at the longest packet number; a validation's timers
          run twice before its challenge went; the amplification limit lifted with the address's validation; a poke of
          the way back kept through another move; a challenge to the address a server left queuing no answer;
          NEW_CONNECTION_ID as a probing frame; a peer's CONNECTION_CLOSE from a new address moving nothing; a probe
          never sent without a record) -, 11 equivalent, each documented in the source (the numbers window's edge, where
          `bt`'s offset wraps to the largest's bit, always set; the ID target's closing test, which no caller reaches; a
          retirement still to tell, which the count answers for too; the validation start's mask, whose flags every
          caller finds clear; flags cleared where nothing reads them - PF_MIGRATING on the way back, PF_OLD on the
          active path, twice; the PF_OLD test on a path never the way back; the search's top kept above a late answer; a
          released packet's path set as it was), and 6 that need a state the tests cannot make (a packet one octet short
          of a NEW_CONNECTION_ID's, a RETIRE_CONNECTION_ID's or a PATH_RESPONSE's room; a client of zero-length IDs; two
          releases of a peer's ID that only a path let go with a shared ID reaches). `tests/fuzz/quic_conn.c` extended:
          every datagram on one of four paths per role (a NAT rebinding, a new address, IPv6, no local address), a
          client's application probing and moving, sealed packets to the newest ID told, the ID and path events' rules,
          bursts judged against DPLPMTUD's sizes and their flow labels; 643,995 inputs in ten minutes, no finding, the
          corpus merged to 392 inputs. Interop (`quicossl`), 8 of 8 against OpenSSL 3.5.9's QUIC stack, which migrates
          nowhere itself (it sends disable_active_migration and max_udp_payload_size 1,200 in both roles, so our PLPMTU
          stays 1,200 there): its client NAT-rebound mid-transfer, which our server follows and validates by OpenSSL's
          PATH_RESPONSE, and our client refusing every move RFC 9000 9-3#1 forbids it. `tests/native/stack.c`: a
          connected server taking its client's stream datagrams from another port (the move, two challenges, a datagram
          on each path), 13,928 octets deep at v1 and 25,504 at the best tier. `tests/native/ct.c`: a stateless Retry's
          steered ID drawn under the secret multiplier's inverse, memcheck clean at v1, v2 and v3 - its first run found
          the Retry comparing the new ID with the client's original one, a branch on an ID, which is public by design:
          declassified where it is made (`HA_DECLASSIFY_MEM`, nothing outside the ConstantTime build).
      - **4d, the idle timeout, closing and draining, the key update** (done 2026-12-06). Each side updates its 1-RTT
        keys on request, before AES-GCM's confidentiality limit, and as the peer's update asks - both directions moving
        together, the next generation made ahead and the one before kept three PTOs -, counts every failed open toward
        the integrity limit, keeps the closing and draining periods whole, and ends a connection the idle timeout ran
        out on silently.
        - *The API* (`httpasm.h`): `httpasm_quic_update_keys(c, now)` (our update: 0, or -1 before confirmation (RFC
          9001 6.1-5#1), with the current generation unacknowledged (6.1-5#2), within three PTOs of the acknowledgment
          that confirmed the last (6.5-6), while the previous read generation is kept - one update in flight -, and when
          not connected); `httpasm_quic_ping(c)` (a PING owed in the next 1-RTT packet: RFC 9000 10.1.1, 10.1.2);
          `HTTPASM_QUIC_EF_IDLE` on CLOSED (the idle timeout's silent close: no error, no frame type);
          `httpasm_quic_expire` runs the idle timeout and the previous generation's end, `httpasm_quic_deadline` names
          them; `httpasm_quic_send` has no events array and says so - a close it makes (the AEAD limit) is CLOSED owed
          to the next call, the deadline 0 until told; a connection 8,352 octets.
        - *The files*: `quic/quic_rekey.asm` - the generations (each direction's current key with its secret, the next
          one made ahead from it, the read side's previous one kept three PTOs: 6.1-8, 6.5-7, 9.5-3), the peer's update
          followed (the read side moves on, and when the peer began it the write side too, before the packet's frames
          are taken: 6.2-2), our update and when it may go, our generation's acknowledgment (6.1-5#2, 6.5-6), the checks
          RFC 9001's MAYs offer, both taken (a peer's second update before any ACK of ours named the packet that began
          its first: 6.2-3; an ACK under the previous read keys naming a packet of our current write generation: 6.2-4 -
          KEY_UPDATE_ERROR each), AES-GCM's confidentiality limit (our update from 2^23 - 2^16 packets on, the MUST of
          6.6-4#3 before 6.5-6's wait and a kept previous generation dropped first; with none possible,
          AEAD_LIMIT_REACHED at 2^23 - 64: 6.6-4#4, #5) and the integrity limit across every key (2^52 failed opens
          under AES-GCM, 2^36 under ChaCha20-Poly1305: 6.6-6). 4d's parts of `quic_recv.asm` (the read key chosen by the
          Key Phase bit and the number without a branch - one open whatever the bits say: below the current generation's
          first packet with the previous generation gone, the next key all the same, and one that opens there is
          KEY_UPDATE_ERROR, 6.4-2#1; the idle timer restarted by every packet taken; each failed open counted),
          `quic_send.asm` (the Key Phase bit; PING; the idle timer restarted by the first ack-eliciting packet after one
          taken; the limit judged before anything is sealed; the last 64 packets under an AES-GCM key a
          CONNECTION_CLOSE's alone; the events array cleared), `quic_ack.asm` (the largest number an ACK of ours named;
          our generation's acknowledgment and 6.2-4), `quic_conn.asm` (the idle timeout; PING; a deferred CLOSED),
          `quic_stream.asm` (the report pass tells it first), `quic_crypto.asm` (the 1-RTT secrets kept as the keys are
          installed: TLS discards its own).
        - *The idle timeout as built* (RFC 9000 10.1): the smaller of the two sides' non-zero max_idle_timeout (ours
          alone until the peer's parameters come; none when both are 0; held at 2^50 milliseconds, so the microseconds
          never wrap), raised to three PTOs at each use (10.1-4: the PTO moves); restarted by every packet taken and by
          the first ack-eliciting packet sent after one (10.1-2); at its end the connection is CLOSED at once - no
          CONNECTION_CLOSE, no closing or draining period - and CLOSED told with EF_IDLE. A handshake that never answers
          ends the same way.
        - *Closing and draining* (what 4a-2 left): the rows the code kept already, named by tests - a close before
          confirmation in every packet type a side can write (10.2.3-1#2, 10.2.3-2.1, 10.2.3-2.3), a closing server's
          answers to an address it has not validated held to three times what came (10.2.1-7) and a new address's
          datagrams discarded, both periods kept whole (10.2-5, 10.2-6#2), a fatal error told in a CONNECTION_CLOSE
          (10.3-2), a stateless reset whatever its first octet says (10.3-15#2) but never in a datagram one of whose
          packets opened (10.3.1-2#1), the short header's QUIC bit and reserved bits (17.3.1-4.4.1, 4.8.1).
        - *Decided, not taken* (the step 12 registry gate records each): ending the closing or draining state early
          (10.2-6#1: the library owns no socket); identifying a closing connection's packets without opening them and
          dropping keys while closing (10.2.1-4#1, 10.2.1-5#1 - 10.2.1-4#2 taken instead, so 10.2.1-5#2 binds nothing);
          a CONNECTION_CLOSE sent back before draining (10.2.2-2#1); discarding errors in unauthenticated packets rather
          than closing (10.2.3-5: whoever can forge such a packet can forge an Initial CONNECTION_CLOSE, which must be
          acted on); generating keys during packet processing or deferring the next ones (RFC 9001 6.3-2, 6.3-3,
          6.5-5#2: the next generation is made ahead at once); higher limits for small packets (6.6-8). Left to their
          steps: stateless resets after a connection is gone and in answer to long headers, and the reset key's
          connection IDs (10.2-7#2, 10.3-16, 10.3.2-4, 10.3.2-5: step 6's datapath answers stray datagrams); guidance on
          deferring the idle timeout (10.1.2-3: HTTP/3, step 7); 13.2.1's acknowledgment generation (step 5, with ECN's
          CE marks: 13.2.1-9); RFC 9001 9.5's residual - the open's time following the header's length, step 2's record
          - stays for step 10's length-oblivious open (4d's key choice adds nothing to it: no branch).
        - *Found on the way* (each with the test or check that showed it): a packet of the old Key Phase numbered below
          the current generation's first, its previous generation gone, was dropped without an open - every other case
          costs one AEAD open, so the time told the bit and where the generation began (RFC 9001 6.3-1): it is now tried
          under the next key, KEY_UPDATE_ERROR if that opens (6.4-2#1), and the key chosen with cmov alone
          (RefusesNewerKeysBelowTheCurrentGeneration, FollowsThePeersUpdateAndReadsAroundIt's forgery count); the
          confidentiality limit was judged once a send call while data could seal on to the limit itself, so a large
          call could spend the 64 packets a connection no update can save keeps for its AEAD_LIMIT_REACHED close - data
          now stops at the reserve (KeepsTheLastPacketsForTheClose: 17 packets of data sealed in one call before); a
          close made inside httpasm_quic_send (the AEAD limit), which has no events array, wrote its CLOSED into the
          array of the call before - send now clears it and the CLOSED is owed to the next call (mutant SE10 crashed the
          tests); an `%if` over equ symbols in quic_recv.asm made the coverage build assemble it without its markers
          (the report's "1 source not instrumented", and every listed entry of the file read as stale) - a TIMES check
          now; the tests' wire reader took any generation that opened a 1-RTT packet, so a write side that kept its
          secret from the update before could pass - it takes only the generation the Key Phase bit names (mutant RK18,
          caught since). The interop showed OpenSSL 3.5.9's SSL_key_update starting an update while its own receive side
          is still in the PTO after the peer's last one, during which it takes the other Key Phase for the old
          generation (ssl/quic/quic_record_rx.c's UPDATING state; its spontaneous updates wait three PTOs, the requested
          ones only for the last one's acknowledgment): our answer, sent at once as 6.2-2 has it, failed to open there
          and was lost, and until step 5 nothing sends it again - the interop's key update cases space their updates 250
          ms apart (step 5's recovery is to carry such losses). And 4c's CI run failed in the coverage gate alone: the
          step's coverage loop had not replayed the fuzzers' corpora, which the merged corpus made reach nine markers
          listed rare or (one wrongly) unreachable, and it missed a client refusal 4c added (22a28bcc); 4d's loop
          replays the QUIC fuzzers' corpora against the Coverage objects.
        - *Proven by* `QuicKeyUpdateTests` (21 cases), `QuicIdleTests` (12), `QuicCloseTests` (8) and three short header
          rules in `QuicConnRulesTests`, at every tier - each packet read back from the wire by the tests' own HKDF and
          model, or forged under the peer's real secrets of the generation a test names - the QUIC classes 650 cases. 70
          of the 99 rows in 4d's sections (RFC 9000 10.1-10.3, 13.2.1, 17.3.1; RFC 9001 6, 9.5) named by tests, the
          other 29 decided above. Coverage: every block and edge of `quic_rekey.asm` and of 4d's parts of the others run
          or listed in `tests/coverage/unreachable.tsv` (9 entries: 8 proofs, each a call that cannot fail or a limit
          4d's own update keeps out of reach; 1 rare, a PING with no room after its ACK), the QUIC fuzzers' corpora
          replayed. Mutation testing (104 mutants): 98 caught - 13 of them only once the tests the first run asked for
          were written (a key update under SHA-384, read back; the consecutive-update check at its edge; the previous
          generation's end and the deadline naming it; our next update's time from the first acknowledgment alone; one
          update in flight; the previous key wiped; no update while closing; the stale route's own error; the idle timer
          restarted by a packet whose data found no room; the timer started before anything is sent) -, 5 equivalent,
          each documented in the source (a generation already dropped; a probe's limit 4d made unreachable; the largest
          number an ACK names, which never goes down; 0-RTT records, always below the first update; the idle close's
          flags), 1 rare (the Application space's check on our ACKs' largest number: a peer updating twice on its first
          few 1-RTT packets). `tests/fuzz/quic_conn.c` extended: either role's key update, PING, 31 seconds of silence
          and silence until the deadline as the application's acts, the forged peer's 1-RTT packets under a later key
          generation with its Key Phase bit, the idle CLOSED's form and no connection closed before CLOSED was told as
          new checks; 652,724 inputs in ten minutes, no finding, the corpus merged to 414 inputs. Interop (`quicossl`),
          10 of 10 against OpenSSL 3.5.9's QUIC: its client updating twice and our server once mid-transfer, and our
          client twice and its server once, the 3 MiB echoed whole. `tests/native/stack.c`: a server taking a client's
          key update (the next generation made for both directions inside one receive), 13,992 octets deep at v1 and
          25,568 at the best tier. `tests/native/ct.c`: the key update chained to generation 2 and a packet sealed and
          opened under it, memcheck clean at v1, v2 and v3 (the connection's own key update code only copies its secrets
          and hands them to that update).
   5. **Recovery and congestion control,** the simulator, and the default measured. Built in sub-steps, each its own
      commit and CI run, as 4's: 5a recovery - loss detection, the probe timeout, retransmission by frame (RFC 9002 5-6
      and its appendix A; RFC 9000 13.3), with the acknowledgments we send named beside it (RFC 9000 13.2); 5b the
      controller interface, NewReno, pacing, ECN and persistent congestion (RFC 9002 7, RFC 9000 13.4); 5c CUBIC (RFC
      9438) and HyStart++ (RFC 9406); 5d Careful Resume (RFC 9959); 5e the simulator and the default measured.
      - **5a, recovery** (done 2026-12-06). Both roles declare packets lost by RFC 9002's two thresholds, probe on a
        timeout that doubles, send again what a lost or probed packet carried - frame by frame, each kind by its own
        rule - and forget the packets of a space whose keys go. Nothing waits on a congestion window yet (5b).
        - *The API* (`httpasm.h`): no new call. `httpasm_quic_deadline` names the loss detection timer too (a loss by
          time, or the probe timeout - a client's anti-deadlock one included), `httpasm_quic_expire` runs it, and
          `httpasm_quic_send` sends what is owed again before anything new and the probes a timeout owes; a connection
          8,488 octets (conn.inc's 5a tail); a stream's slot 512 octets (its recovery window: `config.memory` 256 octets
          more a stream).
        - *The files*: `quic/quic_loss.asm` - RFC 9002 appendix A routine by routine over 4a-2's sent records
          (OnPacketSent, OnAckReceived's end, DetectAndRemoveLostPackets, SetLossDetectionTimer, GetPtoTimeAndSpace,
          GetLossTimeAndSpace - A.8's pseudo-code takes a later space's unset time for an earlier one's: the earliest
          set one is what it means -, OnLossDetectionTimeout, OnPacketNumberSpaceDiscarded,
          PeerCompletedAddressValidation); one release path for every way a record leaves flight (acknowledged, lost,
          pushed out of a full ring, forgotten), so the bytes in flight and each space's ack-eliciting count stay exact
          whatever order things come in; the timer kept rather than recomputed at each deadline (A.8's anti-deadlock
          timeout counts from when it was armed); a backed-off period held at 2^62 microseconds, and a time past the
          clock's end none. 5a's parts of `quic_ack.asm` (each newly acknowledged record released through that path; the
          loss pass after an ACK frame that newly acknowledged something; a full Initial or Handshake ring's oldest
          record taken for lost - no ring would hold it again; a HANDSHAKE_DONE acknowledged), `quic_flow.asm`
          (`ha_quic_frames_lost`, each frame kind's rule; a stream's recovery window - two offsets, msquic's way - sent
          before anything new, past what was acknowledged since, asking no flow-control credit; a FIN owed again while
          unacknowledged), `quic_cid.asm` (`ha_quic_ids_lost`), `quic_send.asm` (CRYPTO's recovery window before new
          CRYPTO; a probe with nothing to carry a PING; probes counted down per ack-eliciting packet, DPLPMTUD's and
          another path's probing packets aside; a server's timer judged again once its datagrams are counted against the
          amplification limit), `quic_stream.asm` (the 512-octet slot; a reset stream's window emptied),
          `quic_crypto.asm` (a discarded space forgotten), `quic_recv.asm` (a Retry, a Version Negotiation and a refused
          0-RTT start recovery over; a server's timer armed again by a datagram that may lift its limit),
          `quic_conn.asm` (the timer in the deadline and the expiry).
        - *Recovery as built*: kPacketThreshold 3; kTimeThreshold 9/8 of the larger of the latest and smoothed RTT
          (kInitialRtt, 333 ms, before any sample), never under kGranularity, 1 ms; the PTO period smoothed + max(4
          rttvar, 1 ms), the peer's max_ack_delay in the Application space alone, doubled per timeout in a row; armed
          over the spaces with ack-eliciting packets in flight - the Application space once the handshake is confirmed
          -, none for a server at its amplification limit, and a client's anti-deadlock timeout with nothing in flight
          while it is unsure the server validated its address (no Handshake packet of its acknowledged, not confirmed);
          the backoff reset by an acknowledgment that newly acknowledges (a client's Initial one aside: A.7) and by keys
          discarded. At expiry two probes go in the space whose timeout ran out and one in each other space with packets
          in flight, each reclaiming the oldest packets not reclaimed yet - their content queued again, the packets left
          in flight (6.2-3: a timeout declares nothing lost); a probe with nothing to carry is a PING, a client's
          anti-deadlock probe a Handshake PING or a padded Initial. DPLPMTUD probes and another path's probing packets
          are in flight but outside the PTO's count (ngtcp2's way for the first: RFC 8899's PROBE_TIMER decides their
          fate; path validation times its own challenges).
        - *Retransmission by frame* (RFC 9000 13.3): CRYPTO octets into their space's recovery window, STREAM octets
          into their stream's (not once the sending part is reset or done; its FIN owed again unless acknowledged);
          RESET_STREAM unchanged until acknowledged; STOP_SENDING while the stream is stopped and its receiving part not
          over; MAX_STREAM_DATA, MAX_DATA and MAX_STREAMS when the lost value is still the newest (MAX_STREAM_DATA not
          once the size is known, the stream stopped or reset), the frame carrying the value as it stands; the BLOCKED
          frames while still blocked at that limit; NEW_CONNECTION_ID while the ID is ours and not retired;
          RETIRE_CONNECTION_ID until acknowledged; HANDSHAKE_DONE until a copy is acknowledged; NEW_TOKEN with a fresh
          token; never DATAGRAM, PING, PADDING, ACK, PATH_CHALLENGE, PATH_RESPONSE or CONNECTION_CLOSE. A reclaimed
          packet's later loss moves the streams' in-flight counts alone (the probe holds its content); a late
          acknowledgment of a packet declared lost is taken for nothing (its content went again: the spurious resend RFC
          9002 allows).
        - *The acknowledgments we send* (RFC 9000 13.2: 4a-2's rules, named with recovery): an ack-eliciting packet in
          order within our max_ack_delay, alone in an ACK-only packet once; out of order or after a gap, or a second
          ack-eliciting one, at once; several taken before a send in one frame, the newest its Largest Acknowledged;
          with other frames whenever there are any; never a packet of its own for packets that elicit nothing, which are
          still acknowledged at least once; each ACK in its own space, 0-RTT's in 1-RTT packets; ACK Delay the delay we
          control. And the RTT samples we take (RFC 9002 5): only from an ACK frame whose Largest Acknowledged is newly
          acknowledged and was ack-eliciting; the peer's max_ack_delay ignored until the handshake is confirmed.
        - *Decided, not taken* (the step 12 registry gate records each): RFC 9000 13.2.1-5#2 (an ACK goes with outgoing
          frames for packets that elicit nothing too: 13.2-2's SHOULD instead); 13.2.3-3 (acknowledged ranges kept: they
          are bounded, the lowest dropped into the floor - 12.3-11 - when the set fills); 13.2.3-4 (as many ranges as
          fit); 13.2.5-2#2 and RFC 9002 5.3-8 (a packet held for its keys - 4a-2's four slots - is taken in the call
          that brought them, its arrival time not kept: its ACK Delay and the sample its ACK gives count from then;
          keeping the time would mean taking it under a clock that went back, which every timer it arms reads); RFC 9002
          5.2-6#1, 5.3-4, 5.3-7.1, 6.1-5, 6.1.2-8 (no adaptive thresholds), 6.2.2-1#1 (5d's Careful Resume keeps what a
          resumption knows), 6.2.2-2#1 (6.2.2-2#2 met: samples come from ACK frames alone), 6.2.3-2, 6.2.4-4#1 and #3 (a
          probe carries the oldest unacknowledged packets' content first - 13.3-4's priority - and new data after it
          while room is left), 6.2.4-6, 6.3-3#1 and #2. Left to 5b: RFC 9000 13.3-7 and 13.2.1-9, RFC 9002 5.2-5, and
          the rest of 7 and of RFC 9000 13.4.
        - *Found on the way* (each with the test or check that showed it): DPLPMTUD probes and another path's probing
          packets first armed the PTO - an idle connection whose probe its size lost was probed for nothing, and a path
          validation's challenge sent again counted for the active path (the first build's twenty failing tests:
          QR_PROBE and QR_ALTERNATE now keep out of the count); a server's datagram is counted against the amplification
          limit after its packets are recorded, so the timer the records armed outlived the limit - judged again once
          the datagrams are counted (BreaksTheDeadlockWithAHandshakeProbe); the receive path judged the server's path
          after the datagram, when a Handshake packet had validated it already - now before (the same test); two of 4c's
          tests (IgnoresAnswersForAPathItLeft, the late answer after the search ended) kept passing for another reason
          once 5a declared their probes lost before the answers came - reworked so the answers come while the probes are
          in flight (a forged PATH_RESPONSE; a server silent from the search's last probe on), and the path-gone, epoch
          and search-ended checks are run again; a stream's turn in a packet is one STREAM frame, so with a PLPMTU past
          16 KB a packet carries at most 16,383 octets of one stream (SendsDataAgainInFramesTheLengthCanSay; the
          datapath's step to judge); a record of an ACK-only packet, which the ring drops once a later number is
          acknowledged (4a-2), can leave a loss time behind it - the detection runs before the compaction - for one
          timer run that declares nothing (SendsADueAcknowledgmentBesideALossTimer; 5b, which counts in-flight losses,
          decides such records' fate); the lossy tests' coverage moved from run to run - a hedged ECDSA signature's DER
          length moves the server's flight, and the loss pattern with it - so they draw from seeded generators now
          (`RandomScript.Seeded`: four markers had flipped between two coverage runs of the same tree), and a branch
          that only some runs had reached - a confirmed connection's close refusing an Initial space it still holds
          (`ha_quic_wants`) - has a deterministic test now
          (`QuicCloseTests.ClosesIn1RttAloneOnceConfirmedWithItsInitialKeyHeld`: a client confirmed by a forged server
          before its Finished went). Mutation testing's first run asked for the tests below.
        - *Proven by* `QuicRecoveryTests` (85 cases: thresholds, timers and backoff; the handshake's spaces and the
          anti-deadlock timeout; every frame kind lost and sent again, and every rule that makes one moot; a lossy link
          carrying 64 KB each way under five seeds; the acknowledgments we send; the edges mutation found), and 4b's and
          4c's tests restated where 5a changed what they saw, at every tier - each packet read back from the wire by the
          tests' own reader, or forged under the peer's real keys, the counts recovery keeps checked against its records
          whenever a call returns. 64 of the 86 rows in 5a's sections (RFC 9002 5-6, RFC 9000 13.2-13.3) named by tests,
          the other 22 decided above. Coverage: every block and edge of `quic_loss.asm` and of 5a's parts of the others
          run or listed in `tests/coverage/unreachable.tsv` (`quic_loss.asm`: 62 of its 63 blocks and 125 of its 128
          edges run, the rest listed; 5a's section of the list 11 entries, 8 proofs that no input reaches the branch and
          3 rare), and the test app's three runs at v1, v2 and v3, each drawing its own randoms, reaching the same
          markers; eight entries of earlier steps dropped - 5a's paths reaching seven, the quic_conn corpus merged in 5a
          the eighth (a NEW_CONNECTION_ID's room check) - and one restated (a RETIRE_CONNECTION_ID's room). Mutation
          testing (152 mutants): 127 caught by the first run; of the 25 left, 18 caught once the tests they asked for
          were written (a reclaimed packet's later loss owing nothing; HANDSHAKE_DONE acknowledged before its probe; the
          anti-deadlock timer stopped by an acknowledgment of packet 0; the PTO's base after a later acknowledgment; a
          discarded space's loss time; an ACK-only record leaving flight as the ring drops it; another path's challenge
          beside a timeout's probes; lost octets kept owed when the rest is acknowledged; the only MAX_DATA sent again;
          a BLOCKED frame for a new limit not doubled; the timer armed when a datagram lifts a server's limit; an ACK
          made due beside a loss timer; a lost copy of an acknowledged retirement; a wrapped backoff under 2^62; the
          earlier of two spaces' loss times; the probes a Retry forgets; CRYPTO's window widened downward), 5 equivalent
          and 2 rare, each documented in the source (the writer's own moot check for MAX_STREAM_DATA; the window's start
          moved past the prefix by its reader, twice; a reset stream's window, which no reader takes; a packet that
          elicits nothing in a probing space; the PING with no room; an ID retired in the call that loses its
          NEW_CONNECTION_ID, with the events array full). `tests/fuzz/quic_conn.c` extended: a recorded peer's datagram
          lost on the way as an act of its own, so the connection meets the peer's later datagrams across the gap and
          recovers, and after every call recovery's counts checked against its records - the bytes in flight, each
          space's ack-eliciting packets - white-box, the build stopping if the connection's layout moves; two lossy
          openings as seeds; 657,471 inputs in ten minutes, no finding, the corpus merged to 471 inputs. Interop
          (`quicossl`), 10 of 10 against OpenSSL 3.5.9's QUIC, its key update cases unspaced now: the 250 ms 4d put
          between updates are gone, recovery sending again whatever OpenSSL's early update makes it drop.
          `tests/native/stack.c`: a client taking acknowledgments past its lost first stream packet - the loss declared
          inside the receive, its frames queued again down to the stream's recovery window - and sending those octets
          again, 15,728 octets deep at v1 and 24,736 at the best tier (under 4b's and 4a-2's deepest).
          `tests/native/ct.c` unchanged - recovery handles no secret: its records hold numbers, sizes and times, and
          what it sends again goes through 4a-2's sealing - and memcheck clean over it at v1, v2 and v3, the negative
          control's secret branch reported as it must be. No benchmark row covers 5a's code: the quic suite times packet
          protection, which 5a leaves as it was (`quic_protect.asm` and `quic_wire.asm` untouched); the connection's
          paths are measured with the controllers in 5e's simulator and whole in step 10.
      - **5b, the controller, pacing and ECN** (done 2026-12-07). Both roles hold what they send to RFC 9002's NewReno
        window, pace it, and test and use ECN - the interface every controller answers to (CUBIC joins with 5c).
        - *The API* (`httpasm.h`): `config.cc` (`HTTPASM_QUIC_CC_*`: 0 the default, NewReno until 5e measures which the
          default should be; config_init writes the one it stands for and refuses one the library lacks); `burst.ecn`
          the codepoint to set (`HTTPASM_QUIC_ECN_*`: ECT(0) while the active path's ECN is tested or found capable);
          `httpasm_quic_receive`'s `ecn` read (its low two bits), and `httpasm_quic_accept` takes one too (the client's
          first datagram counts its mark); `httpasm_quic_deadline` names the pacer's time while it holds something back;
          `httpasm_quic_send` may answer less than is due, or 0 with data waiting. A connection 8,736 octets (conn.inc's
          5b tail).
        - *The files*: `quic/quic_cc.asm` - RFC 9002 appendix B routine by routine (OnCongestionEvent, OnPacketsAcked,
          the persistent congestion tail of OnPacketsLost), the gate every active-path datagram asks, the pacer's bucket
          and its time, and ECN (RFC 9000 13.4, A.4). 5b's parts of `quic_ack.asm` (each packet taken counts its
          datagram's mark in its space; a CE on an ack-eliciting packet makes the ACK due at once; ACK_ECN frames with
          the counts once any is non-zero, their octets kept out of the ranges' room; an ACK frame received feeds the
          controller in A.7's order - its ECN counts when it moved the largest acknowledged, its losses, then the growth
          by the recovery period those left; the first sample's time), `quic_loss.asm` (the bytes in flight the active
          path's; each loss pass's congestion event and persistent congestion; a marked packet of the test lost
          counted), `quic_send.asm` (the gate before each datagram, ACK frames alone when it holds; the
          application-limited state; DPLPMTUD probes gated; the burst's mark and each marked packet recorded and
          counted), `quic_conn.asm` (the controller chosen and started; the pacer in the deadline; accept's mark),
          `quic_recv.asm` (the datagram's mark kept for the call, and beside a held packet's octets), `quic_path.asm` (a
          move that starts the RTT estimate again starts the controller again, ECN's test with it).
        - *Congestion control as built*: the window in octets, max_datagram_size the active path's PLPMTU; ten datagrams
          at the start (held to max(14,720, two)), never under two at a reduction; slow start up to the threshold and
          congestion avoidance past it - one datagram for each window acknowledged, Appropriate Byte Counting, the
          octets that carry the window through the threshold split between the two; growth only while the window is used
          (a call that found nothing due with a datagram's room left marks the sender application-limited; one the
          window or the pacer held back clears it); a loss or a CE count grown starts a recovery period unless the
          packet was sent in the current one - the threshold half the window, the window that, at once, and one datagram
          past it in the send that follows; persistent congestion over runs of lost ack-eliciting packets sent after the
          first sample with nothing acknowledged between them in any space, spanning more than (smoothed + max(4 rttvar,
          1 ms) + max_ack_delay) x 3 - the window at its minimum, no recovery period, min_rtt the newest sample. The
          gate: the bytes in flight and the datagram within the window - the window's room when that is less but 1,200
          octets or more -, PTO probes, a close and acknowledgments alone past it. The pacer: a bucket filled at 1.25
          windows per smoothed RTT (kInitialRtt before a sample) up to the initial window, which every datagram that
          puts a packet in flight spends; a held one names when the bucket holds it, or 1 ms of the rate if that is more
          (the quantum, measured in 5e). ECN: each path's first ten packets marked ECT(0) (the burst that sends the
          tenth whole), then none until an ACK frame's counts validate a marked packet newly acknowledged - marking then
          goes on -, or fail (a frame without counts acknowledging a marked packet; a count that went down; ECT(1);
          ECT(0) past what we marked; ECT(0) and CE grown by less than the marked packets newly acknowledged) - marking
          ends on the path, as it does when every marked packet of the test is lost once it ended; only a frame that
          moves the largest acknowledged is judged. A move to another address (not a port alone) starts the controller
          and the test again, the old path's packets leaving the count without a word to the new path's controller.
        - *Decided, not taken* (the step 12 registry gate records each): RFC 9002 7-3 (NewReno is RFC 9002's own: 5c's
          CUBIC answers it); 7-4 (ACK-only packets' loss adjusts nothing); 7.2-2#1 (the initial window is computed from
          the PLPMTU whenever the controller starts; a live window never rises with the PLPMTU - RFC 8899 3-3.7#5's MUST
          NOT outranks the SHOULD); 7.2-2#2 (max_datagram_size never shrinks to complete a handshake: 1,200 from the
          start); 7.4-1#1 (no loss ignored, so 7.4-1#2 holds - named by a test); 7.6.2-5#2 (taken beyond what the rings
          hold: a record a ring already dropped is neither); 7.7-2#3 (no larger bursts - taken at step 10 on a path under
          1 ms of smoothed RTT, the owner's pick: the decision log's 2026-12-10 row); 7.8-3 (no RFC 7661 window
          validation); RFC 9000 13.4.2-6 (no other validation method), 13.4.2.2-2 (no revalidation on a path that
          failed); RFC 8899 3-3.7#2 (the probes are congestion controlled: #1 taken) and #6 (the window is in octets).
        - *Found on the way* (each with the test or check that showed it): the pacer's debit first took the change in
          the bytes in flight across a send, which a space's keys discarded inside the call (a client's first Handshake
          packet drops its Initial records) made negative - a datagram now pays its own octets, flagged by the in-flight
          record it made (CC_FLIGHT); the gate first asked for the burst's whole size, so a path whose PLPMTU grew past
          the window's room never sent again - the window's room goes as one datagram when it is 1,200 octets or more
          (NeverRaisesTheWindowWithThePlpmtu); B.6's max(ssthresh, kMinimumWindow) raised a 12,000-octet window to
          18,000 on a 9,000-octet PLPMTU - a reduction now never raises the window, persistent congestion neither
          (DeclaresPersistentCongestionPastThePeriod's jumbo cases); DPLPMTUD's probes, held to the window, stalled a
          search that starts at a jumbo link's MTU - a probe the window cannot hold whole goes at its room while that
          still probes a step past the PLPMTU (ProbesWithinTheWindow; 5a's 65,507-octet case sets its PLPMTU white-box
          now); the one datagram a recovery period's start allows was spent before the pacer was asked, so a pacer that
          held it lost it, and a send with nothing due kept it for whenever the application next filled the window - it
          is spent when it goes and given up when nothing is due (HoldsTheOneMoreDatagramForThePacer,
          GivesUpTheOneMoreDatagramWithNothingDue); a short datagram ends a burst (its datagrams share one size) but was
          taken for "nothing more due" - after a loss, the lost octets' tail made the first burst short, and the call
          marked the sender application-limited and gave up that datagram: the next call judges now
          (KeepsTheOneMoreDatagramAcrossAShortOne); ECN's test counted ten of the marked packets though the burst that
          sent the tenth marks its whole tail, so "every marked packet lost" could fail it with marked packets in flight
          (StopsMarkingWhenEveryTestPacketIsLost); the old path's packets stayed in the bytes in flight after a move,
          holding the new path's window - a challenge could wait behind a dead path's octets: B.3 starts the count at 0
          with the controller, the old generation's records leave without touching it, and the tests' and the fuzzer's
          record checks count alike (LeavesTheOldPathOutOfTheNewPathsController). 5a left the ACK-only records that can
          leave a loss time behind to 5b: their loss takes no congestion action (they are not in flight), so that stays
          one timer run that declares nothing. Earlier steps' tests restated: those that read ACK frames take ACK_ECN
          too (the link carries marks both ways); those whose subject is not congestion control but whose premise is a
          burst past the initial window move the window and the pacer out of the way for that instant (QuicCc.Unhold,
          white-box) - 4c's SendsNoProbeWhileItsRecordsAreFull kept passing for the window's reason until it did (the
          coverage gate showed its ring-full branch no longer run).
        - *Proven by* `QuicCongestionTests` (72 cases in five files - the window: its start, slow start, a recovery
          period once each and the one datagram its start allows, congestion avoidance and its count started again, the
          minimum, the threshold crossed in one acknowledgment, the application-limited state, PTO probes and a close
          past the window and the pacer, packets out of flight growing nothing; persistent congestion: the period
          exceeded or not, kGranularity's floor, an acknowledged packet between in this space or another, the first
          sample, the growth after it; the pacer: its rate and its quantum, kInitialRtt before a sample, an RTT of 0 and
          one past 2^40, a clock that went back, the bucket of a jumbo datagram, acknowledgments unpaced; ECN: the
          counts reported at every length, CE acknowledged at once, the first ten packets, validation and each way it
          fails, only frames that move the largest judged, a CE count's congestion event, the test's losses, each
          packet's own datagram's mark; the paths: a move's reset - the peer's, a port's, our own -, the old path's
          packets, the PLPMTU, DPLPMTUD's probes held to the window), and earlier steps' tests restated where 5b changed
          what they saw. 30 of the 40 rows in 5b's sections (RFC 9002 7, RFC 9000 13.4, and 5a's leftovers RFC 9000
          13.3-7 and 13.2.1-9, RFC 9002 5.2-5) named by tests, the other 10 decided above; RFC 9000 14.4-2 and RFC 8899
          3-3.7#1, #3, #4 and #5 named too. Coverage: every block and edge of `quic_cc.asm` and of 5b's parts of the
          others run or listed in `tests/coverage/unreachable.tsv` (`quic_cc.asm`: 46 of its 46 blocks and 82 of its 84
          edges run, the two listed; 5b's section 7 entries, all rare - an ACK frame's ECN counts cut short in a
          datagram of a few octets, a count past 2^30, the pacer's arithmetic at a window of petabytes or a clock near
          2^64, another space's acknowledged record kept past the run's last loss), and the test app's three runs at v1,
          v2 and v3 reaching the same markers; three entries of earlier steps dropped - the merged corpus and 5b's paths
          reach them (the ACK frame left out for its room, a stream's acknowledged ranges merging over a resent piece, a
          challenge finding its packet's room short) -, 4b's RollsBackAFrameThePacketCannotHold run over a link that
          carries no ECN marks (an ACK_ECN frame's counts moved every packet's end three octets from where its seeds put
          them). Mutation testing (196 mutants): 159 caught by the first run; of the 37 left, 15 caught once the tests
          they asked for were written (a move of our own starting the controller and the test again; the bucket of a
          jumbo datagram; kInitialRtt before a sample; an RTT of 0; the RTT held to 2^40; avoidance's count zeroed by an
          event; kGranularity's floor; a CE count going down alone; packets out of flight growing nothing; the pacer's
          time dropped when the window holds; an acknowledgment alone paying nothing; a probe a step past the PLPMTU at
          least, and its debit; a close past the window), 12 equivalent and 10 rare, each documented in the source.
          `tests/fuzz/quic_conn.c` extended: the datagrams' ECN marks recorded and replayed (a raw datagram's from its
          header octet), and after every call the controller's invariants checked white-box - the window never under two
          datagrams, the bucket never past the initial window, ECN's state, the validated counts within what was
          marked - and the bytes in flight counted over the current path generation's records; its seeds regenerated;
          625,863 inputs in ten minutes, no finding, the corpus merged to 491 inputs. Interop (`quicossl`), 10 of 10
          against OpenSSL 3.5.9's QUIC with the window and the pacer in force. `tests/native/stack.c`: the deepest QUIC
          paths unchanged at 15,744 octets at v1 and 25,184 at the best tier. `tests/native/ct.c` unchanged - congestion
          control handles no secret - and memcheck clean over it at v1, v2 and v3. No benchmark row covers 5b's code:
          the quic suite times packet protection; the controllers are measured in 5e's simulator, and the connection
          whole in step 10.
      - **5c, CUBIC and HyStart++** (done 2026-12-07). config.cc's second controller (RFC 9438) and config.slow_start's
        second slow start (RFC 9406), both roles, either with either; NewReno with RFC 9002's slow start stays the
        default until 5e measures.
        - *The API* (`httpasm.h`): `HTTPASM_QUIC_CC_CUBIC` (2); `config.slow_start` (`HTTPASM_QUIC_SLOW_START_*`: 0 the
          controller's own - HyStart++ under CUBIC, RFC 9438 4.10-1#2's SHOULD, RFC 9002 7.3.1's under NewReno -,
          `_STANDARD` 1, `_HYSTART` 2; config_init writes what 0 stands for and refuses a value past them). The
          configuration 424 octets; a connection 8,848 octets (conn.inc's 5c tail, `.cc_slow_start` in a pad octet of
          5b's).
        - *The files*: `quic/quic_cc.asm` - the interface's entry points dispatch by controller (`ha_quic_cc_acked`'s
          avoidance, `ha_quic_cc_congestion`'s cut) and by slow start (HyStart++ while the threshold is infinite);
          `qc_grow`, every controller's growth held to a ceiling of 2^48 octets; `qc_hystart`; CUBIC's `qc_cubic_acked`
          (W_est, the region, the step toward the target), `qc_cubic_epoch` (a stage's start), `qc_cubic_k` (K, bit by
          bit), `qc_cube` and `qc_cubic_w` (the curve), `qc_cubic_event` (the cut, fast convergence), `qc_ecn_hold`;
          `ha_quic_cc_limited` (new: the application-limited state's changes, timed); `qc_pto` (the probe timeout's
          base, now shared by the persistent congestion period and the ECN hold). 5c's parts of `quic_ack.asm` (an ACK
          frame tells the controller its space and whether it took an RTT sample), `quic_loss.asm` (the event's kind: a
          loss), `quic_send.asm` (the application-limited state through `ha_quic_cc_limited`) and `quic_conn.asm` (the
          slow start normalized and kept).
        - *CUBIC as built* (windows in octets, times in microseconds, a datagram the active path's PLPMTU, as 5b): a
          congestion event - after 5b's recovery period test - makes cwnd_prior the window and W_max the window, or 0.85
          of it when it had not regained the last W_max (fast convergence, 4.7-1); the threshold 0.7 of the window
          (beta_cubic: the window, not flight_size - RFC 9002 7.8's application-limited rule is the "other measures"
          4.6-3 and 4.6-4 ask for), two datagrams at least; the window the same product at once (4.6-1#1), two datagrams
          at least for a loss and one for an ECN-CE count (4.6-7#1), never raised. Congestion avoidance's stage begins
          with the first acknowledgment that may grow the window (Linux's epoch: outside the recovery period): t_epoch,
          cwnd_epoch the window, W_est the same, K = cbrt((W_max - cwnd_epoch) / C) by Figure 2 - signed: a stage that
          begins above W_max starts on the curve's convex side (Figure 2's cube root of a negative, as quiche reads it;
          Linux takes K 0 there) -, or K 0 and W_max the window after persistent congestion (4.8's timeout) and after
          HyStart++'s exit without a loss (4.10-3). Each acknowledgment of N octets then grows W_est by whole datagrams
          (alpha_cubic 9/17, then 1 once W_est reaches cwnd_prior: the octets counted x 9 or x 17 against 17 windows a
          datagram) and either takes the window to W_est where the curve lies below it (the Reno-friendly region, never
          lowering the window) or moves it N x (target - cwnd) / cwnd octets toward the target - W_cubic(t + smoothed
          RTT) held to [cwnd, 1.5 cwnd] and the ceiling -, the division's remainder kept, never past the target. The
          curve in integers: C = 0.4 datagrams / s^3 is 2 x mds x d^3 / (5 x 10^18) octets for d = |t - K| microseconds,
          d held below 2^32 (71 minutes; the term then past any window), t below 2^40; K the largest microsecond count
          with 2 x mds x K^3 <= 5 x 10^18 x |W_max - cwnd_epoch|, below 2^32, found bit by bit once a stage. The time
          the window went unused is left out of t (4.2-12): `ha_quic_cc_limited` stamps the application-limited state's
          start and, as it ends, moves t_epoch later by the stretch (never past now). At one datagram, ECN-CE persisting
          lowers the rate further (4.6-7#2, by RFC 3168 6.1.2's retransmission timer with exponential backoff): nothing
          new goes for a probe timeout's period (smoothed + max(4 rttvar, 1 ms) + the peer's max_ack_delay, held to 2^32
          us), doubled for each such event in a row (30 doublings at most), held in the gate as the pacer holds (PTO
          probes, a close and acknowledgments pass); any other event ends the run.
        - *HyStart++ as built*: for the initial slow start alone - while the threshold is infinite (4.3-11#1; a new
          path's slow start is an initial one again) -, under either controller. Rounds are the Application space's
          packet numbers: windowEnd the number sent next as a round starts, the round ending when the space's largest
          acknowledged reaches it; each ACK frame of the space that took an RTT sample gives one (latest_rtt, currRTT -
          frames without one count none: 4.3-6's "RTT samples"). A frame first grows the window by the state it found -
          every octet in slow start (L infinite: we pace, 4.3-9), a quarter in CSS (CSS_GROWTH_DIVISOR 4, 4.3-7), none
          while the window goes unused (RFC 9002 7.8) - then the watch: with eight samples or more (N_RTT_SAMPLE), slow
          start leaves for CSS once the round's least RTT reaches the last round's plus an eighth of it held to 4-16 ms
          (MIN_RTT_DIVISOR, MIN_RTT_THRESH, MAX_RTT_THRESH: 4.3-1's values; none in the first round, the last round's
          infinite), and CSS goes back to slow start when it falls below the baseline CSS began at. The frame that ends
          a round counts its sample in it (as Linux's and quiche's); CSS begun inside a round counts that round; the
          fifth CSS round ends slow start - the threshold the window, and CUBIC's cwnd_prior with it and its first stage
          restarted (4.10-3). A loss or a CE count ends HyStart++ through the controller's own cut (its threshold
          finite: 4.2's "ssthresh = cwnd" taken over by the lower one). The round is watched while the application
          leaves the window unused (4.3's last paragraph).
        - *Decided, not taken* (the step 12 registry gate records each): RFC 9438 4.7-5 (fast convergence stays on: a
          connection cannot tell that it is the only flow); 4.9.1-1#1 and #2 (QUIC has no spurious timeouts - 4.9's own
          words); 4.9.2-1, 4.9.2-3 and 4.9.2-5 (no spurious-loss restoration: a lost record is released and leaves its
          ring, so a late acknowledgment of it is not seen) and so 4.9.2-7 (nothing restored to keep); RFC 9406 4.3-3
          (the constants untuned: 5e's simulator may) and 4.3-11#2 (no HyStart++ after an idle period).
        - *Found on the way* (each with the test or check that showed it): the interop's key-update cases, whose updates
          lost packets on OpenSSL's side before 5a, lose none any more - a white-box look at the end of their transfers
          found every window still in slow start, no congestion event -, so the CUBIC cases lose one of our datagrams in
          50 on purpose and require that some were (and a white-box look at theirs found W_max set, the threshold
          finite, one stage running); the coverage gate found the saturation of t + RTT past 2^64 a branch only a clock
          near 2^64 takes - a saturating add now, as the hold's end; four tests the mutation run could not have told
          from their absence were folded before it (HyStart++'s explicit test of the first round's infinity - the
          threshold's sum carries for it -, K's shortcut for a zero difference - the search finds 0 -, the stage test
          before t_epoch moves - an unread t_epoch -, a push and pop around `qc_grow`, which keeps rdx); and the first
          mutation run's six survivors that wanted tests got them: a restarted stage's start where the curve and W_est
          meet (taken on the curve, StartsARestartedStageOnTheCurve), the target's ceiling (only a curve term past it
          shows it: K at -(2^32 - 1)), K's search keeping an exact cube (a 60-octet difference, K exactly 0.5 s), |t -
          K|'s hold in the cube (a 4 GB window, so the 1.5-window target no longer hides an unheld square's wrap), an
          event clearing a restart that persistent congestion left, and the ECN hold's period held to 2^32 us (an
          acknowledgment two hours late).
        - *Proven by* `QuicCongestionTests`' 5c files (`.Cubic.cs`, 20 tests; `.HyStart.cs`, 10; 71 cases with their
          theories' rows - CUBIC: the cut at once and its ratios, fast convergence, the floors for a loss and for
          ECN-CE, the hold at one datagram and its doublings and their cap, the climb along the curve's concave and
          convex sides and its plateau near K, C = 0.4, Reno's region and alpha's turn to 1, the application-limited
          stretches and a clock that went back, the start after persistent congestion and a restarted stage's start on
          the curve, a stage above W_max (K negative), the target's 1.5 windows, the curve's terms at their ranges'
          ends, the window's ceiling under every controller and slow start, a new path forgetting it all; HyStart++: the
          rounds and samples as the connection makes them, the delay threshold at 4, 8 and 16 ms and the first round's
          infinity, eight samples, the spurious exit, the quarter growth, five CSS rounds under both controllers, the
          initial slow start alone, the application-limited watch, the Application space's rounds alone, frames without
          a sample, the round's least RTT; the configuration's choices) with `CubicModel` (RFC 9438's formulas in the
          library's integer conventions: K by a floating-point cube root corrected to the exact integer, not the
          library's bit search; every field of the state asserted after each acknowledgment), and earlier steps' tests
          restated where 5c changed what they saw (the configuration's size, config.cc's 2 accepted). QUIC classes 883,
          the whole suite 5,466 at v1 and v3. RFC 9438's rows 18 of 25 named by tests, the other 7 decided above; RFC
          9406's 7 of 9, 2 decided. Coverage: every block and edge of 5c's code run - `quic_cc.asm` 89 of its 89 blocks
          and 166 of its 168 edges, the two 5b's listed entries -, no entry for 5c; eleven entries of earlier steps
          dropped, the merged corpus now reaching them (its CUBIC and HyStart++ inputs leave packets a few octets of
          room after their headers: an ACK frame's fields and counts cut, a connection-level frame's single write,
          HANDSHAKE_DONE's room, a probe's PING); the test app's three runs at v1, v2 and v3 reaching the same markers.
          Mutation testing (160 mutants): 148 caught by the first run; of the 12 left, 6 caught once the tests they
          asked for were written (above), 1 equivalent and 5 rare - each documented in the source.
          `tests/fuzz/quic_conn.c` extended: the connection under test on one of four controller and slow start pairs,
          picked by the input's first octet (the seeds' 0 the recording's NewReno and standard slow start, so every
          earlier input keeps its meaning), CUBIC-with-HyStart++ seeds for every mode, and 5c's invariants checked after
          every call (the window's floor by controller - one datagram under CUBIC - and its 2^48 ceiling, HyStart++'s
          state and CSS rounds, CUBIC's flags, |K| and W_est, the hold's doublings); 598,029 inputs in ten minutes, no
          finding, the corpus merged to 516 inputs. Interop (`quicossl`), 12 of 12 against OpenSSL 3.5.9's QUIC: our
          server and our client on CUBIC and HyStart++ over a pair that loses one of our datagrams in 50, the 3 MiB back
          whole. `tests/native/stack.c`: 5a's lossy client again on CUBIC and HyStart++ - 15,744 octets at v1 (16 deeper
          than NewReno's 15,728), 24,736 at the best tier; the deepest QUIC paths 15,744 and 25,568 as before.
          `tests/native/ct.c` unchanged - congestion control handles no secret -, and memcheck clean over it at v1, v2
          and v3. No benchmark row covers 5c's code: the controllers are measured in 5e's simulator.
      - **5d, Careful Resume** (done 2026-12-07). RFC 9959 for a server's sending: a returning client's connection
        starts near the rate an earlier connection to that client observed, safely - the architecture's "the saved
        capacity rides in the token or ticket", in the NEW_TOKEN token. Off unless configured; the client needs nothing
        (it keeps the newest token, as for address validation).
        - *The API* (`httpasm.h`): `HTTPASM_QUIC_CF_RESUME` (a server's: config_init refuses it for a client, without a
          token key or without a claims register); `config.resume_claims` (an `httpasm_tls13_replay` filter of the
          caller's, its clock the connections' in milliseconds: one connection at a time per client address and server
          address resumes, each claim held two to four of its tolerances - thread-safe across a process's workers);
          `config.resume_lifetime` (0: five minutes, written by config_init); `config.resume_max_jump` (0: none). A
          NEW_TOKEN token's content is 13 octets, or 47 with an observation - no other length is ours. The configuration
          448 octets; a connection 8,960 (conn.inc's 5d tail).
        - *The files*: `quic/quic_resume.asm` (new) - the arming at accept (`ha_quic_cr_arm`), the observation a token
          carries (`ha_quic_cr_token`), each packet sent (`ha_quic_cr_sent`), each ACK frame (`ha_quic_cr_acked`), a
          send that ended held (`ha_quic_cr_held`), a send call's first look (`ha_quic_cr_tick`), a congestion event
          (`ha_quic_cr_congestion`), HyStart++'s rise (`ha_quic_cr_stop`), and the phases' own moves (the jump, the
          Unvalidated Phase's end, the retreat, normal again). 5d's parts of `quic_cc.asm` (the pacer's rate by phase,
          `qc_gain`; the hooks in the controller's start, its congestion event, persistent congestion and HyStart++'s
          CSS entry; three helpers shared), `quic_send.asm` (the tick before the active path's datagrams; the hold,
          after which a jump sends on), `quic_loss.asm` (every in-flight packet), `quic_ack.asm` (every frame that newly
          acknowledged something, its losses acted on first; no growth in the Unvalidated and Safe Retreat Phases) and
          `quic_conn.asm` (config_init; a token's lengths and the arming; the observation in the tokens made).
        - *Observing* (3.1; phase none, with the flag): rounds of the Application space's packet numbers (one ends when
          the number sent next at its start is acknowledged, as HyStart++'s): what a round delivered becomes the
          observation when the window or the pacer held data back in it, and only raises it otherwise (4.1: rate-limited
          observations discounted; slow start's rounds deliver about half the window, 4.1's mitigation by itself). A
          NEW_TOKEN is owed each time the value a token would carry - the observation when four initial windows or more
          (3.1), else none - moved a quarter from what the last token carried (3.1-3.3.1#2: updated after a later
          observation); the token carries it, the least RTT (saved_rtt) and the server's own address, its time the
          observation's. The server keeps no set (3.1-3.3.1#1); a connection that resumes sends a plain token once
          confirmed, as any connection's first, so the set it used is replaced at the client at once.
        - *The phases as built* (3): armed at accept by a token with an observation, within the Lifetime (3.2-6.4.1),
          made from this server address (3.2-6.3.1: the Remote Endpoint's half the token's binding does not carry), and
          the claim free (3.2-6.2.1; asked last, so a set that fails another test takes none). Reconnaissance: normal CC
          from the initial window; the Application packets sent before the first Application acknowledgment are the
          initial data, whose acknowledgment confirms the path (3.2-9.1.1#1); the jump then waits for congestion control
          to hold data back - the window or the pacer (3.2-9.1.1#2). CR ends there, the controller's own reaction
          standing (3.2-6.1.1), on a congestion event, persistent congestion, a move to another address, or HyStart++
          seeing the round trip rise (4.2.1 asks designs to consider it: here the queue building ends it); and at the
          jump, judged once more, when the set passed its Lifetime, the least RTT is half saved_rtt or less (3.2-6.5.1)
          or more than ten times it (4.2.1), or the jump is no larger than the window. The jump (3.3-3.2.1):
          min(saved_cwnd / 2, max_jump, 2^48), PipeSize the flight; Unvalidated: paced at one window per smoothed RTT
          (3.3-5.1.1, 4.3.2's inter-packet time - not RFC 9002's 1.25), nothing grows, PipeSize adds every octet
          acknowledged; it retreats on congestion (3.3-7.2.1) or a sample putting the least RTT at half saved_rtt or
          below (3.3-7.1.1), and ends - the window's room under a datagram after a packet, the first unvalidated packet
          acknowledged, or a smoothed RTT gone (judged at each send call and acknowledgment) - with a flight under the
          initial window or no more than PipeSize making the window PipeSize, the initial window at least, and CR over;
          else the window the flight and Validating (3.3-10). Validating: normal growth; congestion retreats; the last
          unvalidated packet acknowledged ends CR. Safe Retreat: after the controller's cut, the window no more than
          PipeSize / 2, two datagrams at least (3.5-3.2.1 with the RFC's own note), never raised, never grown
          (3.5-5.2.1); the last packet of Unvalidated or Validating acknowledged ends it - the threshold PipeSize x Beta
          (3.5-6: NewReno's 0.5, CUBIC's 0.7), CUBIC's W_max and cwnd_prior PipeSize (the jump proved too large: the
          plateau is what it delivered). Persistent congestion (3.6) and a move (RFC 9000 9.4's reset: the new path at
          the initial window, the old one sent nothing more - more than a retreat would give it, 3.3-7.1.1) end it
          wherever it stands; the port alone keeps the controller and the Remote Endpoint with it.
        - *Decided, not taken* (the step 12 registry gate records it): RFC 9959 C.3-1 (BBR's Drain: no BBR - an
          Internet-Draft, the official-documents rule). Careful Resume for a client's own sending: not built (the
          approved design is the server's; the RFC is optional per sender). RFC 9002 6.2.2-1#1 stays 5a's.
        - *Found on the way*: the jump first waited for the window alone to hold data back - and a paced slow start is
          never held by its window (1.25 windows go each round trip while the window doubles), only by its pacer: the
          interop's returning OpenSSL client was armed and never jumped. The jump now comes at either hold
          (3.2-9.1.1#2's "more data ... than would have been normally permitted by the CC algorithm": the pacer's rate
          is the window's); the C# cases had filled the pacer's bucket white-box, so the window held first and hid it -
          the confirmation case now shows both holds. Over the interop's bare pair a round trip is one burst of the
          pacer's (the acknowledgment of a round's first packet comes back at once), so no round delivers past the
          initial window and no token carries an observation - right for a path of no round trip; the resume cases run
          over a 20 ms delay. The test link delivers a datagram a delay after it goes, so accept's clock is the link's
          plus the delay (the Lifetime's bound counts from there). The first coverage run left seven edges of
          `quic_resume.asm`: one was a dead guard (a hold with no verdict: `quic_send.asm` reports a hold only after the
          gate's, so the verdict argument went with it), the other six got cases (a frame without a sample, initial data
          alone before and after a round trip, a clock gone back, saved_rtt x 10 past 64 bits). Mutation planning asked
          for the bounds the first cases left open: a family that alone differs, a second server address's own claim,
          the jump's window spent to the octet, Validating's own packets extending the retreat, the observation started
          over by a move, a token's four initial windows and quarter exactly, the jump's Lifetime, half and ten times at
          their bounds, the pacer's fill and quantum at the jump's rate, a flight exactly PipeSize, under the initial
          window but past PipeSize, the retreat's floor and its never raising the window, a server without the flag
          observing nothing, and a client refused even with a token key. The run itself asked for four more: the
          handshake's own acknowledgments fixing nothing (K1: the Initial and Handshake ACK frames would have fixed the
          initial data's end before any Application packet went), the call that was held sending on under the jump (J20,
          S3: every other case sent with `SendAll`, whose next call hid a call that stopped at the jump), PipeSize held
          at the ceiling (K4), and a round the application left short after a held one (K33: the case that tells the
          observation cleared the held mark white-box, so a mark outliving its round went unseen - the new case's second
          round is limited by the client's stream credit). A test written for N1 found it equivalent instead: a lost
          Handshake packet is a congestion event (RFC 9002 counts every space) that ends Reconnaissance before the
          packet goes again, and a probe timeout's datagram carries the Initial, Handshake and Application probes
          together, the Application space's last, so no Initial or Handshake packet goes in flight after an Application
          one while Reconnaissance stands.
        - *Proven by* `QuicCongestionTests.Resume.cs` (25 tests, 67 cases with their theories' rows): the arming and
          every reason not to arm, one resume at a time per client and server address, the confirmation and the jump on
          either hold (the confirmation by the Application space alone; the held call sending on under the jump), the
          jump's size and its judging at every bound, PipeSize at the ceiling, Reconnaissance's ends, the pacing, the
          Unvalidated Phase's ends and what does not end it, the retreats (both controllers, a loss and an ECN-CE count,
          from either phase) and their exits, the path's change in the RTT, validation, persistent congestion, a move,
          HyStart++'s rise, the observation and its tokens at the rules' bounds (a round the application left short
          after a held one only raising it), a server without the flag, the Lifetime's default and the configuration's
          refusals - and, over `Flow` (a network of real delay: every datagram arrives a delay after it goes, each side
          sending whenever something arrives or its deadline passes), a server observing 2 MiB and telling the client,
          and a returning client's 2 MiB arriving sooner than a cold connection's. QUIC classes 952, the whole suite
          5,535 at v1 and v3. RFC 9959's rows 18 of 19 named by tests, the 19th decided (C.3-1). Coverage: clean -
          quic_resume.asm 41/41 blocks and 110/110 edges, every other QUIC file as at 5c, nothing added to
          unreachable.tsv and nothing stale; the three tiers' runs reach the same markers. Mutation testing (148
          mutants: 139 caught by the first run, 5 more by the four tests it asked for; 3 equivalent and 1 rare, each
          documented in the source: N1 - the Application space's test in `ha_quic_cr_sent` -, K7 - a frame without an
          RTT sample judged for the RTT's change: min_rtt moves only with samples while CR runs - and E4 - Validating's
          window held to the ceiling: no flight comes near it, the Application ring holding 256 records - equivalent;
          X9 - a plain token's content going on to the arming: the octets past it are its tag and the frame's stale
          ones - rare). `tests/fuzz/quic_conn.c` extended: the server's variants with Careful Resume (first octet / 24
          odd) - armed white-box at accept as a token with an observation would arm it (the token's own judging is the
          C# cases'), its application writing a 192 KiB response so its window fills and the jump comes -, resume seeds
          for the server modes, and 5d's invariants after every call (the phase and flags, nothing of it without the
          flag, the set kept, the jump's window, PipeSize's ceiling, Safe Retreat never raising the window, a token's
          value none or four initial windows); 818,131 inputs in fifteen minutes and 584,281 in ten more on the final
          code (the jump at the pacer's hold, the dead guard gone), no finding, the corpus merged to 532 inputs - and
          the coverage gate run again over it. Interop (`quicossl`), 14 of 14 against OpenSSL 3.5.9's QUIC: its client -
          whose SSL_CTX keeps the newest NEW_TOKEN per server address - echoes 3 MiB through our server twice over a 20
          ms path, the first connection's tokens carrying the observation (about 270 KB), the second brought back, armed
          at accept and jumping (Reconnaissance, Unvalidated, then normal: the echo is rate-limited after the jump, so
          the window becomes PipeSize). `tests/native/stack.c`: a server with Careful Resume accepting an Initial whose
          token carries an observation and taking the rest of the first flight - 13,672 octets at v1 (64 deeper than the
          plain accept's 13,608), 25,248 at the best tier. `tests/native/ct.c` unchanged - Careful Resume handles no
          secret: the claim's key is SHA-256 of addresses -, and memcheck clean over it at v1, v2 and v3. No benchmark
          row covers 5d's code: the controllers and the resume are measured in 5e's simulator.
      - **5e, the simulator and the default measured** (done 2026-12-07). The architecture's "a deterministic network
        simulator (virtual clock, a seed: loss, reordering, duplication, corruption, bandwidth, NAT rebinding, MTU black
        holes) tests it all and measures the controllers; the default is the best across the grid of bandwidth, round
        trip, loss and competing traffic" - built, run, and what it found fixed: DPLPMTUD's black hole (4c's step 5
        leftover), the window's ceiling of 256 packets (now `config.flight`); the default controller CUBIC by the rule
        fixed before the grid ran; the pacer's quantum measured and kept.
        - *The simulator* (`tests/HttpAsm.Tests/QuicNet.cs`): flows of the library's clients and servers on a dumbbell -
          one link each way, every flow's datagrams through it -, one event queue on a microsecond clock; a seed makes
          every draw (the network's from `System.Random`, each side's library draws from a seeded `RandomScript`), so a
          run is the same in every process: tests are fixed points and the controllers meet identical networks. A link:
          its MTU (settable mid-run: a black hole), a bottleneck's rate and drop-tail queue (CE marks above a depth),
          independent and Gilbert-Elliott burst losses, the propagation delay, reordering, duplication, a flipped bit.
          Endpoints run as an event loop would: at an arrival or a deadline the timers expire, then every burst goes
          onto the link, the next deadline an event of its own. Applications send a stream of a prime-period pattern
          (one native buffer written again and again, `QuicEndpoint.WriteNative`: no copy) and the receiver checks every
          octet and its offset in place (`KeepEvents` false, `Observe`: nothing kept), so a transfer of any size costs
          no memory. NAT rebinding is the address the server sees; a flow may share one server's configuration (a
          returning client's token is sealed under it) and name its host.
        - *Tests it all* (`QuicNetTests.cs`, 13 tests, 24 cases): a bottleneck's 4 MiB within a second of the link's
          rate, each controller; every impairment both ways, a download and an upload - 2% loss, bursts, 5% reordered
          past the packet threshold, 5% duplicated, 2% corrupted -, whole and in order, recovery's counts exact; a NAT
          rebinding mid-transfer followed; an MTU black hole survived; two flows sharing a bottleneck, neither under a
          fifth; a flight of 16 through 2% loss, its rings wrapping; Careful Resume's returning client beating a cold
          one over 20 Mbit/s and 80 ms; the same seed running the same.
        - *Found by it, fixed*: (1) DPLPMTUD's black hole - 4c left "black holes and the ERROR state need loss
          detection: step 5" and 5a-5d never took it; the simulator's download stalled at 2.2 of 8 MiB once the path's
          MTU fell under the PLPMTU (every datagram sized to it lost, every probe timeout's probes too). Now the second
          probe timeout in a row (`quic_loss.asm`, `QL_BLACK_HOLE` 2: the first is often a lost tail alone) returns an
          active path above BASE_PLPMTU to it before the probes owed are built (`quic_path.asm`'s
          `ha_quic_pmtu_black_hole`: RFC 8899 4.3's third indicator, 5.2's "black hole detected", 4.6.2-6.6.1.1's
          BASE_PLPMTU; 3-5.3), the search starting again below the size that vanished, its first probe a PROBE_TIMER
          away, a probe in flight forgotten as the search's; 5.2's ERROR state - BASE_PLPMTU itself gone - is a dead
          path the idle timeout ends. 4c's TakesAnAnswerAfterTheSearchEnded restated: its dead stretch is a black hole
          now (the PLPMTU ends at 1,200 before the late answer raises it to 1,353). (2) The ring of sent records, fixed
          at 256 for the Application space: no window passed 256 packets whatever the controller (307,200 octets: 30
          Mbit/s over 80 ms; the quick grid's 50 Mbit/s at 80 ms gave 29.5 Mbit/s to every controller, 48.2 once sized).
          Now `config.flight` (in the configuration's padding after `slow_start`: 448 octets still): the Application
          space's packets in flight - its sent records - 0 for 256, 16 to 65,536; the frame-record ring the next power
          of two at or above twice it, its mask `.sframe_mask` in 5d's spare octets (the connection 8,960 still), every
          index masked by it (`quic_flow.asm`, `quic_cid.asm`). Each packet costs a connection 64 octets and two frame
          records of 24.
        - *Found by it, recorded*: the reassembly pool's default of 32 KiB drops what arrives past a loss beyond it -
          the quick grid's overhead fell from 7-14% to 5% with 16 MiB; a memory-against-throughput default, left to step
          10 (the simulator's flows size it). HyStart++ under pacing sees a rise a round late (a paced round's least RTT
          comes before the queue builds), so with a queue of one BDP it saves less than with four.
        - *The measurement* (`QuicNetGrid.cs`, on demand: `HTTPASM_QUIC_GRID=<dir>`; report
          `benchmarks/results/2026-12-07-1313-quic-cc.md`): rate 5/20/100 Mbit/s x round trip 10/40/160 ms x loss
          0/0.1/1% x queue 1/4 BDP x competition (alone, a pair, against NewReno, against CUBIC), three seeds - 2,592
          runs in 527 s; flight 16,384, reassembly 16 MiB. The rule, fixed before the run (in the step's notes): the
          highest geometric mean of goodput relative to the cell's best, guarded by shares of 0.2-0.8 against either
          controller and pairs' fairness of 0.9; within 1% the queueing delay, then the overhead. Scores: CUBIC with
          HyStart++ 0.9858, CUBIC with the standard slow start 0.9846, NewReno 0.8574, NewReno with HyStart++ 0.8451;
          within 1%, the queue decided (55.0 ms against 58.4); shares 0.611 and 0.574, fairness 0.927. **`config.cc` 0
          is CUBIC**; `config.slow_start` 0 stays the controller's own (each measured best with its own). CUBIC's lead
          over NewReno grows with the rate (1.11-1.18x) and the round trip (1.07-1.28x), largest at 0.1% loss (1.28x);
          HyStart++ cut slow start's drops in deep queues by three quarters (CUBIC 855 a run to 179).
        - *The pacer's quantum* (5b: "measured in 5e"): libraries built with 0.2, 0.5, 1, 2 and 4 ms on the grid's
          pacing set (10 and 100 Mbit/s, 10 and 40 ms, a queue of 16 datagrams or one BDP, alone and in pairs): no score
          moved by more than 0.004 nor a queueing delay by more than 0.6 ms, and the sender's timer wakeups stayed at 33
          a second at most at any quantum - a bulk sender is acknowledgment-clocked. 1 ms stays.
        - *The tests the default moved*: 5b's NewReno cases name NewReno (`Connected`'s sides, and the sides five cases
          make themselves); the configuration cases state CUBIC for 0 (and HyStart++ for its slow start); the fuzzer's
          recording names NewReno and the standard slow start, so its corpus keeps its meaning.
        - *Proven by* QuicNetTests (13 tests, 24 cases), QuicPmtuTests' black-hole cases (FallsToBaseInABlackHole,
          KeepsOrRestartsTheSearchInABlackHole: two cases), QuicCongestionTests.Flight.cs (NormalizesAndBoundsTheFlight,
          KeepsTheFlightItWasGiven: three flights), QuicRecoveryTests' DropsAnAcknowledgedRangeThePrefixPassesWhole,
          QUIC classes 985, the whole suite 5,569 at v1 and v3. Coverage: clean - every QUIC file's markers run or
          listed; the black hole's PROBE_TIMER wait made a branch of ha_quic_pmtu_due listed unreachable reachable (its
          entry dropped), and 4b's acknowledged-range merge, which no lossy test's timing reached once CUBIC was the
          default, got QuicRecoveryTests' DropsAnAcknowledgedRangeThePrefixPassesWhole (a probe timeout's reclaimed
          octets acknowledged past a kept range); the three tiers' runs reach the same markers. Mutation testing
          (`mutants5e.py`, 33 mutants: 28 caught by the first run, 4 more by the tests it asked for - a packet's frame
          records walked past the ring's end when acknowledged and when lost (W6, W7:
          WalksAPacketsFramesAcrossTheRingsEnd), connection-ID frames in the ring's last record (C1, C2:
          SendsAnIdFrameInTheRingsLastRecord) -, 1 equivalent, documented in the source: W5, the ring's head stored
          unmasked - read only as head plus count under the mask). `tests/fuzz/quic_conn.c`: (first octet / 48) odd runs
          a flight of 16 (its rings full again and again), seeds for it; 581,444 inputs in ten minutes, no finding, the
          corpus merged to 542 inputs. Interop (`quicossl`), 14 of 14 against OpenSSL 3.5.9's QUIC, every case that
          names no controller now on CUBIC with HyStart++. `tests/native/stack.c`: the deepest QUIC paths unchanged,
          15,744 octets at v1 and 25,568 at the best tier. `tests/native/ct.c` unchanged - no secret in any of it -,
          memcheck clean over it at v1, v2 and v3.
   6. **The datapath:** UDP sockets, the BPF steering, GRO and GSO, the cmsgs, the timer heap, IPv6, both backends.
      Built in sub-steps, each its own commit and CI run, as 4's and 5's: 6a the listeners - IPv6 beside IPv4 for the TCP
      listeners (the options' IPv4-only address a hard break) and the steering program in the core, proven in the kernel;
      6b the QUIC server on epoll - the UDP sockets and their options, receiving and sending batched (recvmmsg with GRO
      and the ECN and local-address cmsgs, sendmsg with GSO, sendmmsg), the QUIC driver (the ID table, accepting,
      routing, the stateless replies, strays between workers), the timer heap, the stop, and the first application over
      QUIC; 6c io_uring for QUIC, and the default backend measured (as M1 measured it for TCP).
      - **6a, the listeners** (done 2026-12-07). The server listens on IPv6 beside IPv4, one listener per family per
        worker on the one port (each family its own SO_REUSEPORT group), and the core makes the steering program the
        UDP datapath attaches in 6b.
        - *The options' hard break:* `bind_address`, IPv4 alone, became `address4` beside `address6` and `scope_id`
          (`httpasm_server_options` 80 to 96 octets; `reserved` is `scope_id`). Which families listen - one rule
          (httpasm.h, `HTTPASM_SERVER_IPV4`'s): the flags `HTTPASM_SERVER_IPV4` / `_IPV6` when either is set; else each
          family whose address is set; else both on their unspecified addresses, IPv6 left out where the kernel has
          none (its socket refused with EAFNOSUPPORT) - so a server told 127.0.0.1 never listens on every IPv6
          interface, and a server told nothing serves both. Any other failure of a family fails the start (an address
          no interface holds, a port another socket holds), the families opened before it closed with it.
          `httpasm_server_listening` tells what listens (0 when not running). An unknown flag now fails create with
          -EINVAL (silently ignored, it would let a caller built against a later header believe the server does what
          it never will).
        - *The listeners:* `open_listener` opens either family's - IPv6's with IPV6_V6ONLY, so IPv4 never reaches it as
          a mapped address outside IPv4's group -, the first of a start with port 0 taking the kernel's choice for every
          later one (TCP's ports are one space for both families); `watch_fd` joins epoll under a tag
          (`HA_TAG_LISTENER6` beside `HA_TAG_LISTENER`); the pause (EMFILE, ENFILE, ENOBUFS, ENOMEM) rests every
          listener and its end watches every one again; the stop's deregistration, shutdown and close, and a failed
          start's, take both. Under io_uring each listener's poll is armed once at a time (`arm_listener`,
          `worker.listen_armed`): with two listeners a pause can begin on one while the other's poll stays armed, and
          the pause's end arming that one again would leave two polls on it for good, each completion arming one more.
        - *The steering program* (`quic/quic_steer.asm`, `httpasm_quic_steer_program`): the eleven classic BPF
          instructions of the architecture's review, M and S in their constants, written as Linux's struct sock_filter
          for SO_ATTACH_REUSEPORT_CBPF; refused (-1, nothing written) for an even M, an S outside 1-31 or no output.
          Public: a host that owns its sockets and drives the core needs it as the server does. Classic BPF ends a
          program whose load passes the datagram's end with 0, so a datagram under 5 octets (a long header's under 10)
          lands on the group's first socket - documented as the footgun it is (none is a QUIC packet).
        - *The Kestrel server* follows the break: an IPv4 endpoint sets `address4` and `HTTPASM_SERVER_IPV4` (its IPv6
          endpoints are its P1's); httpasm-serve's `--bind` takes an IPv6 address too.
        - *Proven by* `ListenerTests` (10 tests, 23 cases: every case of the rule, each family connected to and the others
          refused - the IPv6 listener taking no IPv4; HTTP/1.1, HTTP/2 with prior knowledge and HTTPS with both ALPN
          protocols over IPv6; one port for both families with port 0 across four workers, a stop and a restart; unknown
          flags; an address no interface holds; a default server whose IPv6 port another socket holds failing with
          -EADDRINUSE and leaving no IPv4 listener; `scope_id` reaching the bind - fe80::1 refused as not held by the
          loopback interface with its index, as naming no interface without), on both backends; `QuicSteerTests`
          (6 tests, 22 cases: the reviewed program byte for byte; its refusals; the program run by a classic BPF interpreter
          against the steering model on 20,000 random datagrams of every form and length; in the kernel, a real
          SO_REUSEPORT group of 2, 3, 4 and 8 UDP sockets on loopback, IPv4's and IPv6's - every ID that a server of
          each worker drew, in short and long headers, landing on that worker's socket; other ID lengths and an index
          past the group by the kernel's hash, one socket per 4-tuple; the shortest datagrams on the first socket);
          `tests/native/fallback.c` (a seccomp filter refusing socket(AF_INET6) with EAFNOSUPPORT: a server left to choose
          serves IPv4 alone and says so, one asked for IPv6 by the flag or by an address fails its start with
          -EAFNOSUPPORT, its IPv4 listener gone); `tests/native/faults.c` (the scenario's server on both families, so
          every allocation and system call failed in turn reaches the IPv6 listener's opening; the descriptor exhaustion
          again with both families on both backends - one listener meeting EMFILE while the other's poll stays armed;
          `faults exhaustion` runs that part alone); `tests/native/forks.c` (every listener check on both families: a
          stopped, a restarted and a failed start's listeners held by a child refusing on each, the restart's
          connections alternating). Coverage: clean - quic_steer.asm 2/2 blocks and 6/6 edges; server.asm nothing unlisted, one entry stale (the old listener check of worker_main's io_uring loop, arm_listener's now) and dropped from tests/coverage/unreachable.tsv. Mutation testing (`mutants6a.py`): 54 mutants - 45 caught by the first run, 5 more by the tests it asked for (BindsTheAddressesItIsGiven: ::1 bound as :: by a half of address6 never stored or read, C9 and W9; FailsOnAnAddressNoInterfaceHolds' 2001:db8::, an address judged set by its last eight octets alone, C5; forks.c judging the stop's IPv6 listener, L9; and R4 once the run's R2 and R3 had shown two clears of server.listening redundant beside httpasm_server_listening's started test - they went), 4 equivalent, documented in the source (arm_listener's two tests, L4 and L12; the stop's poll removal since the shutdown ends listening anyway, L11; listener_interest's test, L13).
          `tests/native/ct.c`: the steering program made from M secret but for its parity - memcheck clean at v1, v2 and
          v3. The whole suite 5,614 at v1 and v3 on both backends.
      - **6b, the QUIC server on epoll** (done 2026-12-08). A server given a QUIC configuration (`options.quic`) serves
        QUIC beside TCP on the same port: each worker opens a UDP socket per family beside its listeners, reads datagrams
        in batches, routes each to its connection by Destination Connection ID, starts connections, answers what belongs
        to none, keeps every connection's timers in one heap and sends each turn's output in batches - and runs the first
        application over QUIC, hq-interop, through the same handler, exchange, deferral and ring delivery as HTTP/1.1 and
        HTTP/2.
        - *The options:* `quic` (a `httpasm_quic_config` in the server role over a QUIC TLS configuration), `quic_connections`
          (each worker's cap, 0: 1,024), `quic_retry_above` (a Retry first once that many handshakes are in progress) and
          the flag `HTTPASM_SERVER_QUIC_RETRY` (a Retry first always); `httpasm_server_options` 96 to 112 octets. Create
          refuses (-EINVAL) any of the three without `quic`, and a configuration a server cannot run: a client's, one
          without its TLS configuration, IDs other than 8 octets (the steering reads 8; 0, the default, is 8), steering set
          by the caller, a Retry asked for without a token key, and one `httpasm_quic_config_init` refuses in a trial
          worker's copy. Each start copies it per worker with this start's steering (a new secret odd multiplier) and the
          worker's index, and draws each worker's ID-table key; a start whose random source fails or whose configuration
          was edited since create into one the core refuses fails with -EINVAL, nothing left open.
        - *The UDP sockets* (`udp.asm`): per worker and family, on the listeners' port, SO_REUSEPORT (one group per family),
          IPV6_V6ONLY, UDP_GRO, the ECN mark's and the local address's cmsgs, and DF with the kernel's path-MTU cache left
          out (IP_PMTUDISC_PROBE: DPLPMTUD sizes the datagrams); the steering program (6a) attached to worker 0's sockets once
          every worker's are bound. Receiving: recvmmsg into the worker's receive area (32 messages of 64 KiB), each GRO
          batch split at its segment size, the local address and ECN mark read from the cmsgs, up to 8 calls a readiness
          (the rest at the next wait: no family starves another). Sending: each burst the core writes (`httpasm_quic_send`)
          becomes one message of the worker's send area - UDP_SEGMENT when it holds several datagrams, the ECN codepoint,
          the source address - and one sendmmsg goes per run of one family. A full buffer (EAGAIN, ENOBUFS) drops the run's
          rest, as a network drops what its queue cannot hold (QUIC's recovery sends it again); a short count sends the rest
          again; a route that cannot segment (EIO) gets that message's datagrams one by one and the worker asks for no
          segmentation for the rest of the start (a burst is then one datagram's room); EMSGSIZE drops the one message (a
          DPLPMTUD probe past the link). A receive that fails past EAGAIN (ENOMEM) rests both sockets for 100 ms, as the
          listeners rest: watched again at once, they would wake the worker again and again.
        - *The driver* (`quic_driver.asm`): the ID table holds every ID of every connection the worker holds - its
          handshake ID, each one it issued (NEW_ID in, RETIRED_ID out), the client's original one until CONNECTED - keyed by
          SipHash-1-3 under the start's key (a client chooses its original ID), linear probing with backward-shift deletion,
          sized at create to twice what the cap can hold. A datagram for no connection: an 8-octet ID another worker's
          (this start's steering names it) is handed to that worker (a lock-free stack, at most 1,024 waiting, the owner
          woken; never handed on again); a version the configuration does not accept gets a Version Negotiation (from 1,200
          octets); a client's Initial of 1,200 octets starts a connection, or gets a Retry first; a short header whose ID
          one of the workers could have issued gets a stateless reset; Version Negotiations and resets come from a bucket
          (64, refilled at 1,000 a second), so the server is no amplifier; anything else is dropped. A turn's QUIC work is
          split around its TCP work: the clock, the handed-over datagrams and the due timers before ring delivery; the
          sends and the flush after the ring's answers. An ended connection is freed once its closing or draining period
          is over, or kept as a zombie while answers are owed.
        - *The timer heap* (`timers.asm`): a binary min-heap of connections by deadline, in microseconds, sized to the cap;
          the timer pass takes a due connection out before expiring it and only the send pass puts it back (a pacer's
          deadline at now means "send", which expire cannot do).
        - *The wait:* to the microsecond - epoll_pwait2's timespec (Linux 5.11), the earlier of TCP's deadline and the
          heap's top - falling back to epoll_wait in milliseconds, rounded up, when the kernel refuses it (ENOSYS, or EPERM
          from a seccomp filter); io_uring's wait takes the timespec as it is.
        - *The stop:* no new connection; one with no exchange in progress is closed at once (CONNECTION_CLOSE, NO_ERROR),
          the others when their exchanges end or at the grace's end; a closing connection is freed once its close went
          out. Each UDP socket leaves its SO_REUSEPORT group before its close (Decisions: a fork's copy would keep a share
          of the port's datagrams).
        - *hq-interop* (`hq.asm`, ALPN "hq-interop"): a request "GET /path" ending in CRLF or LF reaches the handler as
          version 9, answered at the line's end; a 2xx answer is its body and the stream's FIN, any other status resets the
          stream with the status as its code; a malformed or overlong line (past 8,200 octets) resets it with HQ_ERROR
          (0x100); a client's RESET_STREAM resets our side with HQ_CANCELLED (0x10c), a deferred answer then dropped when
          it comes; octets on any other stream are taken and ignored. A protocol the TLS configuration offers that the
          server does not run closes with CRYPTO_ERROR(no_application_protocol).
        - *Found on the way:* the workers' array (Decisions: 64-aligned); an ID table indexed by 32 for slots of 36 octets
          (now 40); a connection wiped after `httpasm_quic_accept` answered -1, which writes nothing (the QUIC fuzzer, in its
          first minutes); a client's reset leaving our side open - its stream credit and the answer's copy held for good;
          a burst of several datagrams that segmentation off would have sent as one datagram its peer cannot read (now
          never: one datagram's room a burst, and UDP_SEGMENT whatever the flag says); and in M1's `drain_queues`, an
          HTTP/2 zombie owed two answers after a stop freed at the first - the second read the freed connection and freed
          it again, silently under the plain allocator: fixed, and `run_heap` added (Decisions). The coverage gate found
          two more: a connection `httpasm_quic_accept` started already closing (-2: the client's first Initial refused,
          no cipher suite in common) was counted as a handshake, routed and kept for its whole closing period, about 3 s,
          holding a slot of the cap - the list's head had gone through the register that held accept's answer, so the
          test for -2 never held (now the next client of a cap of one is served within 600 ms); and a core branch listed
          as unreachable since 4b - an acknowledged RESET_STREAM whose stream is gone - is reached when a probe's copy
          of the frame is acknowledged after the first copy ended the stream (the code was right, the proof was not: a
          test of the core's now reaches it every run). And the QUIC server tests' clients now acknowledge what they took
          before they go: a stop otherwise waited its whole grace for the acknowledgment of an answer that never came -
          `QuicServerTests` ran in 36 s instead of about 200.
        - *Proven by* `QuicServerTests` (55 tests, 77 cases) and `QuicServerHeapTests` (2, run alone: their measure is
          the whole process's heap) over the core's own client on real UDP sockets
          (`QuicServerHarness`: clients that migrate, several connections on one socket, UDP_SEGMENT trains, raw datagrams)
          - requests answered, deferred, ring-delivered and refused; resets both ways; migration twice; versions 1 and 2
          and negotiation between them; Retry always and past a count of handshakes; the cap, and connections one after
          another in a 16-slot ID table; the reply bucket and its refill; datagrams for no connection, handed over or not;
          strays handed over and their bound; more requests in one datagram than a call reports; a request coalesced with
          the client's Finished; clients refused for no common protocol or suite, or for a protocol that only begins with
          "hq-interop"; the stop's three cases and the destroy; restarts and the port retry; IPv6 alone and both families
          in one send pass; every refusal of create and start; an answer posted before its handler returned; a ring's
          requests outliving their connection, its zombie holding a stop until the taker answers; a silent connection
          ended by its idle timeout, its cap slot free again; a socket drained of a full batch read on, not rested; every
          answer's copy freed (the heap's growth bounded over 100 answers of 256 KiB); and the idle worker asleep until
          its earliest timer, QUIC's or TCP's (its voluntary context switches counted: a unit a thousand times short in
          any of the wait's conversions wakes it hundreds of times); 64 zombie connections freed with their answers at
          destroy (the heap back where it was before the server) -, on both backends; `ServerTests`'s HTTP/2
          zombie under the checked allocator; `tests/native/forks.c` (a restart while a fork holds the UDP sockets: every
          connection served, both backends); `tests/native/fallback.c` (epoll_pwait2 refused: 1 MiB whole over QUIC, the
          idle worker's CPU under 60 ms in 300 ms); `tests/native/faults.c` (the scenario's QUIC requests over IPv4 and IPv6:
          every allocation and system call failed in turn reaches the datapath, and its transient failures must leave QUIC
          serving; its new part 5: a route that cannot segment - every GSO send refused with EIO by a supervisor that reads
          the messages -, a full send buffer and a partly taken run on it, and every deferred answer's first call refused
          for memory; the send-path children also read every message's ECN field: ECT(0) marked, never CE, ECT(1) or a
          DSCP bit); interop against OpenSSL 3.5.9's QUIC client (`hqossl`, 11 of 11: a request; 32 MiB on one
          stream, every octet checked, about 160 MB/s; 64 streams at once; statuses as resets; deferred answers; OpenSSL's
          key update in a 16 MiB transfer; a Retry followed; IPv6; 32 connections over four workers; a refused protocol;
          the stop's close); the fuzzers `quic_server` (raw
          datagrams and scripted clients against a real server: 7,876 inputs in 30 minutes, 140 kept, no finding) and
          `quic_heap` (the heap against a model: 259,728 inputs in two minutes) and `quic_table` (the ID table against a
          model after every insert, removal and lookup, through hidden test entry points, with two pairs no random pool
          holds: two 8-octet IDs whose keyed hashes agree in their low 32 bits, and a 7-octet ID and the 8-octet one it
          begins, hashes agreeing too - searched once offline, about 2^32 draws -, so the octet compare and the length
          compare each decide a probe: 4.2 million inputs in ten minutes, the last 1.9 million with the second pair, 80
          kept, no finding). Coverage: the gate clean for every file 6b touched (`quic_driver.asm` 157 of 160 blocks and
          281 of 302 branch edges, `udp.asm` 56/57 and 116/130, `hq.asm` 68/68 and 117/122, `timers.asm` all of them,
          `server.asm` 238/242 and 529/550, `uring.asm` 58/62 and 106/126): every marker run or listed - 54 entries,
          32 unreachable with their proofs, 11 rare with their odds or conditions, 11 races between threads. Mutation testing
          (`mutants6b.py`): 137 mutants, 119 caught - the 137th the accept regression below, put back and caught by
          its test. The first run's 45 survivors became 27 caught - by new tests (an
          answer posted before its handler returned; a ring's zombie holding a stop; the idle timeout freeing a cap's
          slot; a drained socket read on, not rested; every answer's copy freed; the worker's sleep counted; 64 zombies
          freed at destroy) and new cases (a protocol that begins with "hq-interop", a migration's retired IDs, a client's
          original ID forgotten, a third client past the handshakes allowed), the faults ECN rule, and the table fuzzer's
          two pairs - and 18 explained in the source: 9 equivalent, 4 a cost no test sees (the receive budget's fairness,
          the steering program's hand-overs, the fallback's rounding, the RTT samples' clock), 2 rare (a restart inside a
          rest's 100 ms; our ID drawn equal to the client's, about 2^-62) and 3 races (a hand-over between the turn's take
          and the sleep's announcement; strays handed over after a last turn; an owed answer in the turn whose timers end
          its connection). TCP unchanged by it (`benchmarks/ab.sh` against 6a, d0d0d6e5: four workers, five rounds of
          10 s, CPU µs a request, 6a then 6b): epoll 3.96 and 3.93 (keep-alive), 0.47 and 0.47 (pipelined), 17.22 and 17.06
          (a connection a request); io_uring 4.25 and 4.22, 0.50 and 0.49, 26.29 and 26.79 - whose rerun of eight rounds
          put 6b's second process at 26.76 beside 6a's 26.79 (its first at 27.37): the same build's two processes as far
          apart as the two builds, so nothing to credit to 6b. `tests/native/ct.c` (no secret reached a branch, an
          address or a system call at v1, v2 and v3) and `stack.c` (every depth as before: 6b adds no core entry point)
          clean. The whole suite, 5,694 tests, passed at v1 and v3 on both backends.
      - **6c, io_uring for QUIC and the default backend, measured** (done 2026-12-08). No load generator spoke the
        server's QUIC application, so the measurement brought its own: `benchmarks/quic/quicbench.c` - a server with
        `options.quic` answering every request with a fixed number of octets, and a load of the library's own QUIC
        client, threads holding connections with requests kept in flight - and `benchmarks/quic.sh`, `ab.sh`'s method
        over it (three servers interleaved, build B twice for the noise, the server's CPU a request from /proc, its sleeps
        and the load's). On 6b's build (Decisions, 2026-12-08; `benchmarks/results/2026-12-08-0335-quic-backends.md`):
        - *Small requests* cost the same on both backends: 1.04 µs on epoll against 1.08 and 1.02 on io_uring, 0.83
          against 0.84 and 0.83 with the load spinning.
        - *1 MiB answers* cost io_uring less: 1,505 and 1,441 µs against epoll's 1,914 with the load sleeping, 1,426 and
          1,429 against 1,533 with it spinning. The gap was all system time (epoll 1,296 µs, io_uring 896; user time
          alike), with the same system calls a request (strace: about 40 each of the wait, recvmmsg and sendmmsg) and the
          same datagrams sent (an instrumented build: 731 a 1 MiB answer, about 10 to a GSO message). What differed was
          the load: it slept 22 to 24 times a request against epoll and 8 to 9 against io_uring, and on loopback each of
          those sleeps is a wake-up the server's send pays for. Not the wait's precision: epoll builds waiting in
          milliseconds, or rounded up to 4 ms, kept their cost.
        - *io_uring with operations* - each of the receive area's 32 slots a RECVMSG kept armed (single-shot: multishot
          receives need Linux 6.0), one system call a turn instead of three - was prototyped outside the tree and lost
          by 38-47% (1,899 and 1,948 µs a 1 MiB answer against epoll's 1,294 in that run, 1.05 and 1.10 µs a small
          request against 0.76): a submission and a completion a GRO message cost more than recvmmsg's batch. Not kept;
          SENDMSG operations, a submission a message against sendmmsg's one call, were not built.
        - *TCP*, again on the same build: epoll 4.30 µs a keep-alive request against io_uring's 4.67 and 4.58, 0.53
          against 0.57 and 0.56 pipelined.

        **epoll stays the default**: it is the cheaper backend for TCP, the same for QUIC's small requests, and only
        bulk QUIC answers favor io_uring, by 7-12% of the server's own work. `uring.asm`'s header records the QUIC
        numbers beside M1's. Nothing in the library changed for it.
   7. **HTTP/3:** QPACK, HTTP/3's frames and rules, the engine, Alt-Svc. In four parts: 7a QPACK, 7b HTTP/3's frames
      and request rules (`h3/`), 7c the engine (`h3.asm` beside `h2.asm`), 7d Alt-Svc.
      - **7a, QPACK** (done 2026-12-08). `qpack/qpack.asm` (core, sans-I/O, about 2,650 lines): RFC 9204's decoder
        and encoder on HPACK's parts - the prefixed integers (widened to 62 bits), the Huffman code's tables
        (`ha_huff_code`, `ha_huff_length`, now shared) and its string reader (`ha_hpack_string_at`) - and the static
        table generated from Appendix A (`generated/qpack.inc`). Both live in the caller's memory, sized by their
        settings, and never allocate.
        - *The decoder* (`httpasm_qpack_decoder_*`; about 3.25 x capacity + 16 x blocked streams + 470 octets): the
          dynamic table a ring of entries; the encoder stream fed in any pieces, each instruction measured whole before
          any of it is decoded (`qf_whole`: one cut across feeds waits, its octets reported untaken, so a long one is
          never parsed twice), a string that could never fit refused before it comes; sections decoded into the
          caller's fields and space (past either, the rest only measured: the section still checked whole); blocked
          streams as records of (stream, Required Insert Count), counted only while they wait (a stream whose entries
          arrived is pruned when the next one blocks; one that blocks again waits for its newest section's count);
          what the decoder must say - Section Acknowledgment, Stream Cancellation, Insert Count Increment - queued, and
          drained by the caller onto its decoder stream by whole instructions.
        - *Its refusals:* RFC 9204 6's three codes as connection errors (QPACK_DECOMPRESSION_FAILED for a section, the
          encoder stream's and the decoder stream's errors); a Required Insert Count larger than the section needs
          (RFC9204-2.2.1-3#2's MAY, taken: a section that claims more than it references comes from a broken encoder
          or a probe; nghttp3 does not refuse it); a prefixed integer past 62 bits in a section is a stream error of its
          own (`QPACK_TOO_LARGE`: the stream reset, the decoder goes on, RFC9204-7.4-3); a section that would need an
          acknowledgment while the queue cannot take one returns `-QPACK_LIMIT` with nothing done (drain, then again).
        - *The encoder* (`httpasm_qpack_encoder_*`; about 4.25 x capacity + 24 x sections + 260 octets): **the static
          table by default** - every section stands by itself, never blocks a stream, and the encoder stream carries
          nothing; `HTTPASM_QPACK_DYNAMIC` a dynamic table within the peer's settings (RFC 9204 4.5.1.1's MaxEntries
          from the peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY), `HTTPASM_QPACK_HUFFMAN` Huffman strings unless longer,
          `HTTPASM_QPACK_INDEX_ALL` the fields that rarely repeat inserted too (HPACK's rule, as is "nothing over 3/4 of
          the table"). An entry is evicted only once acknowledged and referenced by no outstanding section (2.1.1); the
          sections that may block are counted by section, never more than the peer's SETTINGS_QPACK_BLOCKED_STREAMS
          (2.1.2: conservative - a stream with two such sections counts twice); outstanding sections in records of the
          caller's number (24 octets each; with every record taken a section references nothing dynamic); credentials
          (authorization, proxy-authorization, a cookie under 20 octets) and fields flagged never-indexed go as
          literals with the 'N' bit, NO_INDEX fields as literals, none inserted; the encoder stream drains by whole
          instructions within the room the caller gives - HTTP/3's flow-control credit (2.1.3).
        - *Tests:* `QpackDecoderTests` and `QpackEncoderTests` (157 cases): RFC 9204 Appendix B replayed both
          ways from the RFC's own text (the decoder through every block and box, B.4 delayed and cancelled; the encoder
          writes B.1 and B.2 octet for octet), every representation and instruction, refusal and limit, a model of the
          table, random connections end to end. `QpackInteropTests`: the qifs corpus (github.com/qpackers/qifs at
          da52cd9, pinned by `tests/tools.sh`) - six implementations' encoders (f5, ls-qpack, nghttp3, proxygen,
          qthingey, quinn), 528 files, 137,984 field sections, 3.37 MB of encoder streams - decoded to every QIF's
          lists exactly. Its files predate RFC 9204 3.2.2's "the initial capacity of the dynamic table is zero" (their
          encoders sent no Set Dynamic Table Capacity): each decoder is given one first. The corpus's draft examples are
          left out, their encoding and their QIF from different drafts.
        - *Fuzzing:* `qpack` (the decoder on any input at every CPU tier, and each section's fields through an encoder
          and a second decoder: 8,380,157 inputs in 15 minutes, no finding; 190 kept) and `qpack_nghttp3` (both ways
          against nghttp3 1.19.0, the HTTP/3 library of curl and ngtcp2: its encoder to both decoders, our decoder
          stream to its encoder, our encoder to a second nghttp3 decoder and its stream back: 1,964,504 inputs in 15
          minutes, no finding; 873 kept). Its two earlier findings were both the harness's use of nghttp3, each shown by
          nghttp3's own decoder refusing nghttp3's own encoder: a Huffman name longer than 160 octets passes nghttp3's
          decode estimate of 256 (names capped at 160), and nghttp3's encoder takes MaxEntries from the hard maximum it
          was created with, where RFC 9204 4.5.1.1 takes the decoder's setting (created now with the decoder's setting).
          The second is nghttp3's own: its HTTP/3 connection creates the encoder with its local
          `qpack_encoder_max_dtable_capacity` (4,096 by default) and only lowers the working capacity on the peer's
          SETTINGS, so against a decoder that advertises another non-zero capacity its Required Insert Count prefixes go
          wrong once insertions pass twice the smaller maximum / 32 - measured with nghttp3's public API alone: 4,096
          against a decoder's 16,384, nghttp3's own decoder refused the section with Required Insert Count 256; against
          2,048, at 128; equal settings, 600 sections decoded. Not reported upstream (the owner's call). For step 7c:
          advertising 4,096, nghttp3's default, or 0 keeps default nghttp3 clients - curl's HTTP/3 - correct.
        - *Coverage:* `qpack.asm` 230 of 230 blocks and 506 of 506 branch edges. *Mutation testing* (`mutants7a.py`, 173
          mutants judged by the two unit classes, both fuzzers' replays and the interop class): 168 caught, 5 equivalent.
          The first run caught 152; its 21 survivors became 16 caught by new tests and cases - the decoder stream's
          integers in their shortest form, the queue's last fitting instruction, the largest settings, a Delta Base
          equal to the count, a stream that blocks again, a closed output's untouched space, a reference at the count
          where nothing is inserted yet (it read a slot never written, and crashed), Huffman at equal length, the
          20-octet cookie, NO_INDEX, the 3/4 rule's boundary, the room left exactly, an evictable entry's whole size, a
          section known received, a known name's static spelling - and 5 equivalent, each explained in the source (an
          emptied table's data area starting over, a decoded stream's record removed before its pruning would, a
          refusal `.reference` repeats, two shortcuts).
        - RFC 9204's 48 rows: 32 proven by these tests; the other 16 are HTTP/3's - the encoder and decoder streams
          (4.2-*), a blocked stream's flow-control window (2.2.1-2), the 0-RTT setting (3.2.3-2#*), what an
          intermediary forwards (4.5.4-3#2, 7.1.3-3#*) and the limits HTTP/3 configures (7.4-2) - step 7c's.
      - **Found beside 7a: io_uring's poll removal that could not disarm its poll** (fixed 2026-12-08, `uring.asm`).
        `Http2FrameTests.ClosesAsTheLastDeferredAnswerLeavesAFullSocket` failed now and then on io_uring under load -
        CI on 2026-12-06 (v1, servers on uring), 2 of 5 local suite runs: every octet and the GOAWAY a close sends
        arrived, then no FIN within the client's 5 s. Sampling `ss` beside 640 stressed runs of it showed a failing
        run's server socket in CLOSE_WAIT with no descriptor left in any process until the test process exited: the
        close had run, and the kernel still held the socket's file. An instrumented build named the holder: the
        connection's writer poll (multishot, POLLOUT alone), whose removal - IORING_OP_POLL_REMOVE, its answer never
        read - had answered -EALREADY (a wakeup held the poll, so it could not be disarmed; a multishot poll stays armed
        then), after which the close took that removal as on its way and sent none: 15 of 640 runs failed so, each with
        one such answer. The removal is now an asynchronous cancel (IORING_OP_ASYNC_CANCEL), which marks the poll
        cancelled whoever holds it, and its completion comes back to the connection (`UT_UNPOLL`, counted in
        `conn.uops`): an -EALREADY answer sends another. On the same rig: POLL_REMOVE with the retry needed it 20 times
        and no run failed; the cancel never answered -EALREADY and no run failed; the final build, none of 640. The
        suite on both backends and its checked-allocator teardown pass unchanged; the coverage list names the retry's
        branches `kernel:`. epoll never had it: EPOLL_CTL_DEL is synchronous. Under the same load
        `SharesTheConnectionWindowBetweenWaitingAnswers` failed for a reason of its own - it counted the DATA that came
        before the first 300 ms of silence, and a server slowed past that sent nothing in time - and now waits for its
        octets first.
      - **7b, HTTP/3's frames and request rules** (done 2026-12-08). Two parts of the core, sans-I/O:
        - *The stream reader* (`h3/h3_frame.asm`, `include/h3/h3.inc`; `httpasm_h3_reader_init`, `httpasm_h3_read`,
          `httpasm_h3_reader_end`): one reader per stream, 48 octets of the caller's memory, fed the stream's octets
          in pieces of any size - as QUIC hands them over, a STREAM frame's new octets at a time, gone after the call -
          and reporting one event a call: FRAME (DATA's, HEADERS' and SETTINGS' payload length, PUSH_PROMISE's push ID
          and field section's length, CANCEL_PUSH's, GOAWAY's and MAX_PUSH_ID's one value), PAYLOAD (in place: nothing
          is copied but a header or a varint cut between pieces, kept inside the reader), END, SETTING (the three
          settings this side knows), STREAM (a unidirectional stream's type, and a push stream's push ID). It reads a
          stream from its first octet - a request stream, or a unidirectional one whose type it reads first
          (RFC9114-6.2-8) and then follows: the control stream's frames (SETTINGS first and once), a push stream's
          (after its push ID; only from a server, RFC9114-6.2.2-3), a QPACK stream's octets handed over, an unknown
          type's dropped without an error (RFC9114-6.2-7). Each frame type is placed by stream and side from one
          table of RFC 9114's Table 1 and its sections (H3_FRAME_UNEXPECTED decided from the header, before any
          payload); HTTP/2's reserved types and settings are refused, unknown and reserved ones ignored; a one-value
          frame is exactly its varint (H3_FRAME_ERROR as soon as it is not); a server's GOAWAY names a
          client-initiated bidirectional stream (H3_ID_ERROR). The stream's end is judged too: inside a frame
          H3_FRAME_ERROR (RFC9114-7.1-6), the control stream or a QPACK stream H3_CLOSED_CRITICAL_STREAM, before a
          unidirectional stream's header nothing (RFC9114-6.2-10). Errors come back as the negated HTTP/3 code, as
          QUIC's frame codec returns QUIC's, and every later call reports the error again. What needs the
          connection's state - push IDs allowed, GOAWAY's IDs only falling, one control stream per peer, the order of
          HEADERS and DATA in a message (4.1) - is 7c's.
        - *The writers* (`httpasm_h3_write_head`, `_value`, `_promise`, `_settings`): every integer in its shortest
          encoding; each refuses what the reader refuses - HTTP/2's reserved frame types and settings, an identifier
          given twice - so no frame this side writes is one its own reader would refuse.
        - *The request rules, one source* (`include/semantics/request.inc`; `h2/h2_request.asm` and `h3/h3_request.asm`
          each assemble their own copy; `httpasm_h3_request`, `httpasm_h3_trailers`): HTTP/2's rules moved whole into
          macros - its object code compared identical after the move, section for section and relocation for
          relocation - and HTTP/3's copy assembles version 30 and RFC 9114 4.3.1's two rules of its own, inside
          `%if` at assembly: an http(s) request names its authority (RFC9114-4.3.1-4#1), a Host present is not empty
          (RFC9114-4.3.1-4#2). The answers are HTTP/2's codes; each but EXPECT is H3_MESSAGE_ERROR (4.1.2).
        - *Tests:* `H3FrameTests` (292 cases): every frame type on every stream from each side, each refusal from its
          header alone, SETTINGS' known, unknown, reserved and repeated identifiers, every one-value frame at every
          varint length and every way its payload can disagree, PUSH_PROMISE, every unidirectional stream type, each
          stream's end, the writers against the tests' own encoder, random streams of every kind - and every stream fed
          every way QUIC could cut it (whole, an octet at a time, at every cut, in random pieces with empty calls),
          each piece in a buffer poisoned once its calls end: every way gives the same events. `H3RequestTests`:
          HTTP/3's answer held to HTTP/2's over a corpus of 18,526 requests (16,305 refused) that reaches every rule
          both ways, HTTP/3's two rules derived exactly (13 cases); `AuthorityTests` gains HTTP/3's three entry points and
          an authority whose pct-encoding's second octet is no HEXDIG (103 cases).
        - *Fuzzing:* `h3_frame` (the reader against a reference written in the harness from RFC 9114's text, whole and
          cut three ways at every CPU tier, and every frame written again by the writers, held to the reference's
          shortest encoding and read back: 1,414,221 inputs in 5 minutes, no finding; 194 kept) and `h3_request`
          (HTTP/3's answer held to HTTP/2's derived one, both trailers' checks alike: 21,922,527 inputs in 5 minutes, no
          finding; 181 kept).
        - *Coverage:* `h3_frame.asm` 77 of 77 blocks and 172 of 172 branch edges; `request.inc` 125 of 125 blocks and 378
          of 382 edges, the four listed - each copy's empty-name check and fold compare, which no caller can reach - and
          HTTP/3's two authority expansions four more (the empty range and '@' its own checks refused before).
        - *Mutation testing* (`mutants7b.py`: `h3_frame.asm`'s reader, gathering, placement table, end and writers,
          and HTTP/3's own rules in `request.inc`, judged by the unit classes then the fuzzers' replays): 109 mutants, 106
          caught in the first round. Of the three survivors, two became a test - a SETTINGS payload of 63 and of 64
          octets, the edge where its Length takes a second octet, written into exactly its room and refused one octet
          short - and one was dead code (the store of a kind no path read before a stream's type replaced it),
          removed: 108 of 108 caught. Two checks written first were redundant (a cap below 3 in `_value`, a push ID past
          2^62 - 1 in `_promise`: the varint writer refuses both) and were removed before the run.
      - **Found beside 7b: the test process's crash on CI** (fixed 2026-12-08, the test harness: bbde5d33). Since step 6b
        CI lost suite runs to a segmentation fault about 73 s in (two of eight in each of runs 47975165979 and
        47996798084; a glibc futex abort in 47967025909), with no failure printed; 18 diagnostic suite runs on CI and ten
        local ones never repeated it. Run again and again pinned to four CPUs, as CI's runner has, with .NET's crash
        report on, the 17th local suite crashed: dotnet-dump named the frame - a thread-pool worker in the harness's
        `TestServer.Stop`, inside its call of `httpasm_server_stop` - and gdb, through the signal frame, the fault: the
        function's first read of its argument, NULL. Sixteen tests began a stop with `Task.Run(server.Stop)`; on a pool
        whose threads other tests block, the stop waited seconds before it began, the test failed for want of it
        (`LetsAnExchangeInProgressFinishWhenStopping`'s newcomer answered; `ClosesAnIdleConnectionWhenStopping`'s stop
        "took 3793 ms"), disposed its server, and the stop then ran on the pointer the disposal had cleared - killing
        the process before xunit printed the failure. A diagnostic CI run (48002873665) caught it the same way, its
        crash report in `httpasm_server_stop`, the failure printed this time. The library was never at fault: the
        harness now begins such a stop on a thread of its own (`StopInBackground`), and a stop or start after the
        disposal refuses (ObjectDisposedException); with that guard taken out, its regression test kills the process
        exactly as CI saw.
      - **7c, the HTTP/3 engine** (done 2026-12-08). `h3.asm` (about 2,700 lines) beside `h2.asm` and `hq.asm`,
        opened when ALPN chooses "h3" (`qd_open_application`; `qconn.app_kind` says which application a connection runs,
        for every hook after). Requests reach the same handler, exchange and ring delivery as HTTP/1.1's and HTTP/2's
        (`httpasm_request.version` 30, exchange kind `EK_H3`), through HTTP/2's request rules (7b), their answers checked
        by the same field rules (`ha_check_fields`).
        - *The connection:* our control stream first, with SETTINGS - QPACK's table of 4,096 octets (nghttp3's default:
          7a's finding makes any other non-zero capacity wrong for default nghttp3 clients) and no blocked stream, the
          server's max_head as the field section's limit (as HTTP/2's MAX_HEADER_LIST_SIZE), one reserved setting of
          random identifier and value (RFC9114-7.2.4.1-3#1) - then our QPACK decoder stream. Our encoder uses the static
          table alone, so no encoder stream (RFC9204-4.2-5). A peer that allows fewer than our two unidirectional
          streams gets H3_GENERAL_PROTOCOL_ERROR (RFC9114-6.2-5#1 asks for three).
        - *The peer's streams:* read from their first octet by 7b's reader. The control stream's SETTINGS (the field
          section limit our answers keep - an answer past it is refused to the handler with HEAD_TOO_LARGE's rule code,
          RFC9114-4.2.2-2 - and our encoder's settings), GOAWAY never rising, MAX_PUSH_ID never falling, CANCEL_PUSH an
          error until push (step 8); the QPACK encoder stream fed to our decoder (an instruction not whole waits in a
          tail, which the decoder keeps small), its decoder stream to our encoder (one not whole in a 16-octet hold:
          an unfinished instruction is at most 10 octets). A second control or QPACK stream is H3_STREAM_CREATION_ERROR,
          a critical stream's FIN or reset H3_CLOSED_CRITICAL_STREAM, as is a STOP_SENDING on ours; a stream of an
          unknown or reserved type is stopped with H3_STREAM_CREATION_ERROR and forgotten.
        - *A request* is read whole before the handler runs, as HTTP/2's: its HEADERS' section gathered at its frame's
          length (past twice max_head: 431 unread - QPACK's state lives in the encoder stream, so unlike HPACK nothing
          falls out of step, and the stream is cancelled for the peer's encoder), decoded into the worker's scratch
          (shared with HTTP/2) and kept in the stream (`internal/keep.inc`: h2.asm's code moved into macros, HTTP/2's
          object identical, cookies joined for both); DATA within max_body and the declared content-length; trailers;
          then at the FIN the handler. Frames out of order are H3_FRAME_UNEXPECTED (4.1-7). Every octet is consumed at
          once: memory stays within max_head and max_body a stream.
        - *Refusals:* the server's own early answers (413, 417, 431) are whole answers, then the request's reading
          stopped with H3_NO_ERROR (4.1-15); a malformed head got 400 and its reading stopped with H3_MESSAGE_ERROR
          (4.1.2-5#1: a response, then closing - a reset would discard the 400) until step 12b, when h3spec showed that
          a request ending with its head then got no error at all: since then a malformed head, like a malformed body
          or trailers and a value QPACK cannot decode (RFC9204-7.4-3), resets the stream (H3_MESSAGE_ERROR for a
          malformed message, 4.1.2-4#2) and stops its reading; a stream ending before its
          head is reset H3_REQUEST_INCOMPLETE (4.1-14#2). A client's reset of a request being read gets ours with
          H3_REQUEST_REJECTED (4.1.1-5#2); its STOP_SENDING abandons the request's reading (H3_REQUEST_CANCELLED).
          httpasm_exchange_refuse resets our side H3_REQUEST_REJECTED, posted as HTTP/2's REFUSED_STREAM is.
        - *The answer* is one block written once with the FIN: HEADERS (:status, date, content-length, the caller's
          fields lower-cased, their flags kept) QPACK-encoded, then DATA; the core reads it until the FIN is
          acknowledged. 100 (Continue) for Expect: 100-continue before the body begins: a constant frame.
        - *Our decoder stream's writes* are kept until acknowledged (h3chunk); one the stream refuses (every segment in
          use) waits in a pending chunk, grown as more comes, and goes when an acknowledgment frees a segment.
        - *0-RTT under the same settings* (RFC9114-7.2.4.2-7; 8#2: an accepted 0-RTT's SETTINGS reduce no limit). The
          core's QUIC configuration takes an application context (`config.context`, `context_length`: 256 octets at
          most, a server's alone, its octets taken out of the parameters' room), which its accept appends to the
          parameters and versions it already hashes into every ticket; a ticket's 0-RTT is accepted only under the same
          hash. At create a server that offers "h3" writes HTTP/3's three settings (`ha_h3_context`: the same records
          its SETTINGS open with, the random reserved one left out) as every worker's context, so a server whose
          max_head changed across a restart under the same ticket keys refuses the early data its clients' remembered
          settings shaped (the client falls back to 1-RTT). A context of the caller's is refused there: the server sets
          it.
        - *Create's checks* (RFC9114-6.2-5#1, #2): a server that offers "h3" must let the client open its three
          unidirectional streams with 1,024 octets of credit each - both parameters sent, each at least that - or
          create refuses it (-EINVAL), rather than every connection idling out; the ALPN list is walked with its bounds
          checked ("h3" after another two-octet name counts, a draft's "h3-29" does not).
        - *Found by 7c's tests: a saved session's lifetime.* `httpasm_quic_session_save` reads the ticket where the
          datagram that carried it lies: saved after that datagram's memory went, the session's ticket was garbage, and
          the server refused its 0-RTT (`ha_tls_ticket_open` -1). Four core tests had saved sessions that way, reading
          freed memory; the harness now saves each session at its SESSION event, and both headers say when a session
          must be saved.
        - *Tests:* `H3ServerTests` (52 methods, 108 cases on each backend): every frame and stream rule above against
          the tests' own HTTP/3 client (`H3Client`: QPACK's encoder and decoder of 7a's tests, the dynamic table used), the
          answers' fields and limits, each refusal's codes on both sides of the stream, deferral, rings, the stop's GOAWAY
          and its acknowledgment, 0-RTT marked and refused under changed settings; the core's context tests
          (`BindsEarlyDataToTheApplicationsContext`, the configuration's refusals, the parameters' room).
        - *Interop:* `tests/interop/h3ossl.c` - our server in the program's process and nghttp3 1.19.0 over OpenSSL
          3.5.9's QUIC client, joined by the program's own non-blocking glue (OpenSSL's demo binding blocks on a stream
          with nothing to read, and never resumes one it blocked): a request, 16 MiB on one stream, 64 streams at once,
          3,000,000 octets uploaded (past the server's 1 MiB stream window) and echoed, nghttp3's encoder inserting into
          our table and referencing it (our
          decoder stream's Section Acknowledgments parsed), an answer's fields through nghttp3's decoder, 404 and 204,
          answers from another thread, the stop's GOAWAY and close.
        - *Fuzzing:* the QUIC server fuzzer speaks HTTP/3 when an input asks (its client's control stream, GETs of the
          static table, unidirectional streams the input writes; ten seeds).
        - *Faults:* the fault program's QUIC steps come before HTTP/2's, so HTTP/3's engine makes the worker's decoding
          scratch; a GET and a deferred POST with trailers fail every allocation of the engine in turn.
        - *Found beside 7c: the hq interop's hang.* CI run 48024418258 spent its job's last 75 minutes in `hqossl`:
          OpenSSL's blocking QUIC client runs a connection only inside its calls, so each of 32 connections read the
          server's acknowledgments seconds late, took that for its round-trip time, and closed after three PTOs of it.
          `finish()` now shuts down rapidly (every answer a case waits for has come), and `run.sh` kills a QUIC program
          that runs past `QUIC_PEER_SECONDS` (600), naming its last case.
        - *Mutation testing* (`mutants7c.py`: `h3.asm` whole, the driver's HTTP/3 hooks and create checks, the exchange's
          and the completions' EK_H3 paths, the core's application context; judged by `H3ServerTests`, the checked
          allocator's tests, the h3ossl interop, the fault program for the no-memory paths and the core's context
          tests): 263 mutants, 205 caught by the first run. Of the 58 survivors, 33 asked for tests - written, and each
          caught when run again (two more first thought to, E2 and DI7, proved equivalent on the re-run). What they found
          missing, by kind:
          - *streams left counted* - a refusal's, a reset's, a stopped one's, our side never marked done or the stream
            never settled (SF1, RR1, RR4, ST1, ST5, CM7): no test stopped the server after one, and a stop then waits
            out its grace; each such test now ends with a stop whose close must come within half the grace;
          - *QPACK's Stream Cancellations* when a request is refused past the GOAWAY, answered early or reset by the
            client (P7, SR2, RR2; RFC 9204 4.4.2), now read off the server's decoder stream; and the GOAWAY refusal's
            STOP_SENDING, which the core never sends for a request already whole (P6: the test's request now comes
            without its FIN);
          - *nothing dispatched after a connection error* - a request whose own trailers break the connection with its
            FIN in the same event (D3), and a whole request after the error in the same datagram;
          - *flow control*: no upload passed the server's windows (E1): a 1 MiB + 1 body now does, and h3ossl's echo;
          - *100 (Continue)*: once, and not after the body began, nor without the expectation (CO2, RF3, CO3) - the
            "body began" case had come with its FIN, which never reaches the judgement;
          - *the section's cap of twice max_head* (RF10, RF11): a hand-built section of exactly 4,096 octets (a '\'
            Huffman-coded is 19 bits) is decoded, 4,097 refused unread;
          - *the answer*: the server's own answers' content-type (ER1), a field name of every token character - both
            ends of A-Z lowered, '^' '_' '`' kept (AN13), NEVER_INDEXED kept as QPACK's 'N' bit (AN15), the client's
            field section limit at its edge, 154 taken and 153 refused by RFC 9114 4.2.2's count (AN16, AN23), a posted
            600 refused (PO1), a posted answer copied before it returns - the worker held while the test overwrites
            what it posted (PO5, PO6), an answer posted before its handler returns (DS4);
          - *detached streams*: a stopped stream's late answer while another request is being read (ST7, CM3: the
            mutants unlinked it twice, losing the list);
          - *an unknown stream type* with its octets and FIN in one event (UD3: read on after its free, freed twice);
          - *QPACK's decoder side*: an Insert Count Increment for insertions no request references (EI4); and
            decoder-stream errors cut across events, though their mutant (DI7) proved equivalent;
          - *a decoder stream chunk under loss* (A1): a chunk of 2,000 octets in two datagrams, the second dropped by the
            client (`QuicUdpClient.DropIncoming`) and the first acknowledged, sent again whole - run under
            `MALLOC_PERTURB_`, which `run_heap` now sets, so a chunk freed early would go out as 0xA5s;
          - *the body's and trailers' pointers* are never NULL on any version (DS1, DS2): httpasm.h now promises it and
            each version's GET test holds it.
          Seventeen survivors are equivalent and say why beside their code (O11, F3, L7, E2, E4, T1, D2, D6, AN17, AN20,
          CM4, UD8, UT7, DI3, DI7, EN3, GW4 - E2 because the request path's own checks stop a request after a failure,
          DI7 because the QPACK encoder keeps a refusal and refuses the next feed unread); six are rare - loss-only or no-memory-only orders no test can produce, said beside
          their code (O10, L5, SD13, SD14, GW3, QD18); two are memory errors no judge of the suite observes, said beside
          their code and open below (EN2, a leak; DS9, a write after free). The stores of H3Q_DISPATCHED, H3Q_ANSWERED
          and H3Q_REFUSED, which no rule reads, were left out (driver.inc says so).
        - *Open, from the mutation testing:* a leak judge - the fault program interposes the allocator by call site;
          counting what the library still holds after `httpasm_server_destroy` would see EN2's class and the frees
          mutation testing leaves out; and a memcheck judge - valgrind's memcheck sees reads and writes of freed memory in
          hand-written assembly (the ct program already runs under it): native HTTP/3 scenarios under it would see DS9,
          and the loss-only frees (O10, L5) in a scenario that loses packets.
        - *Found beside 7c, not 7c's:* HTTP/2 drops a caller's NEVER_INDEXED - `ha_h2_respond`'s field records write a
          dword of 0 over the id and the flags together - fixed in a commit of its own.
        - *Found by 7c's CI run, not 7c's: a whole flight lost hung the sender for good.* CI run 48102622921 hung 600 s in
          hqossl's "hq key update". OpenSSL 3.5.9's client takes its second key update as soon as the first one's packet
          is acknowledged, but takes the keys of a third generation only one PTO after it saw the second's (its RX key
          update state UPDATING); until then it drops what we send under them - our answer to its update, the whole
          flight. Here that was 256 packets, the Application ring's every record. The PTO's probes then went
          unrecorded (`ha_quic_sent`: the ring keeps every record it has), PINGs alone, and their acknowledgment counted
          for nothing: `ha_quic_ack_in` ran A.7's rest only for a record newly acknowledged, so no loss was ever
          declared, no record freed, and the backoff never reset - PINGs every 26 ms, 52, 104 ... 6.7 s while OpenSSL
          acknowledged each one and the connection never idled out. Any loss of a whole flight would have done the same.
          The fix: a frame that moves the Application space's largest acknowledged to a packet without a record newly
          acknowledged that packet (no record can have left that ring unreleased), so the losses, the backoff's reset
          and the timer follow, as RFC 9002 A.7 has them for every packet sent; no RTT sample (no send time). Reproduced
          here by bringing the second update closer (3 of 3 runs hung at gaps of 0 to 2 MiB; CI's runner had met it at
          the usual 8 MiB by chance); with the fix 300 of 300 cases passed at gaps of 0 to 8 MiB, the back-to-back
          ones in 120-140 ms (one PTO of loss and slow start again) against about 100. Proved by
          `QuicRecoveryTests.ResumesOnceAnUnrecordedProbeIsAcknowledged` (a flight of 16 lost, 1 or 3 PTOs, the
          probes acknowledged: the ring declared lost, the stream's octets sent again and acknowledged to the FIN; its
          backoff stays 1 and 3 on the old code) and hqossl's new "hq key updates back to back" (it stalls on the old
          code, then fails at its 20 s read deadline: no read in hqossl's key update cases waits longer now).
        - *Found beside 7c:* `httpasm_exchange_refuse` would have posted an HTTP/3 refusal through HTTP/2's path - which
          reads the worker at a TCP connection's offset - crashing at its first test; the refusal now names its kind
          and the worker by the connection's kind. `TriesAnotherPortWhenTheUdpSideIsTaken` (12645a97): a squatter's
          bind after a stop on io_uring - the stopped worker's UDP socket outlives its close until the kernel's
          asynchronous ring teardown cancels its receive.
        - *Seen once by CI run 48148525124, not reproduced:* `TakesABodyPastTheFlowControlWindows` (a 1 MiB + 1 upload
          over HTTP/3) stalled in one of eight suite runs (v2, epoll): connected, 202 of the server's datagrams taken -
          near the upload's end: a lossless one takes 235-273 - then nothing for 20 s. Not reproduced in 12 whole suites
          pinned to four CPUs as CI's runner is, nor in 140 runs of the test alone. The upload is proven through losses
          (`TakesABodyPastTheFlowControlWindowsThroughLosses`: every 2nd to 31st datagram either way or both;
          `...ThroughABurstOfLosses`: 4, 8 and 16 in a row); bursts of 40 and more stall by design - each probe timeout
          doubles (RFC 9002 6.2.1, no cap), and some 20 in a row push the next past half a minute. The pump's timeout
          now reports the client's recovery state (probe backoff, octets and packets in flight, the loss timer and the
          deadline it waited for), so a recurrence says where it stood.
      - **7d, Alt-Svc** (done 2026-12-08): how clients learn of HTTP/3 (RFC 9114 3.1.1, RFC 7838). A server that serves
        it - `options.quic` with "h3" among its QUIC TLS configuration's ALPN names - and speaks TLS on TCP advertises it
        on the first final answer of each of its HTTPS connections, HTTP/1.1's and HTTP/2's:
        `Alt-Svc: h3=":PORT"; ma=86400`.
        - *The value* (`server.alt_svc`, written by each start once every socket is bound, before any worker runs: a
          restart may bind another port): the server's own port - its UDP side shares it - always explicit (RFC
          9114 3.1-5), and RFC 7838's default lifetime written out (2-p18: every alternative has one). "h3" needs no
          percent-encoding (3-p5 to 3-p8 hold trivially).
        - *Once per connection, measured.* On every answer, the advertisement cost each HTTPS answer more server CPU
          (13-octet answers, h2load over TLS 1.3, 5 interleaved rounds with an A/A control; medians, us a request, on
          / off / A/A): HTTP/1.1 pipelined 0.605 / 0.577 / 0.604 (+4.9%), HTTP/2 0.890 / 0.826 / 0.869 (+5-8%); with 1
          KiB answers HTTP/1.1 one request at a time 5.548 / 5.490 / 5.506 (+1%, near the A/A gap) and HTTP/2 1.201 /
          1.155 / 1.193 (+4%, off cheaper in every round). HTTP/2's share is HPACK's: its encoder finds the indexed
          entry by searching the dynamic table with `repe cmpsb` (name and value: about 110 cycles). A client caches
          the advertisement for the origin (ma), so a connection's later answers need not repeat it: each connection's
          first final answer carries it (`conn.advertised`, a dword of its own that the worker and a deferred answer's
          thread only ever store 1 to; HTTP/2's `H2F_ADVERTISED`, the worker's alone). Then, the same runs again:
          13 octets HTTP/1.1 0.590 / 0.582 / 0.591 and HTTP/2 0.847 / 0.844 / 0.866, 1 KiB 5.618 / 5.644 / 5.554 and
          1.196 / 1.164 / 1.156 - nothing the A/A control tells apart: the A/A process (the round's last, advertising)
          against the one without differs by either sign from round to round in every scenario (HTTP/2's 1 KiB: -0.016
          to +0.007), and the gap of the round's first process (HTTP/2's 1 KiB: +3% on both others) is the order's, as
          its A/A twin shows. Footgun, documented: a connection that coalesces several origins advertises on its first
          answer only.
        - *Where:* HTTP/1.1's answers through the core writer (`httpasm_response.alt_svc`/`alt_svc_length`, which were
          `reserved2`/`reserved`: unreleased, a hard break), after the writer's own fields, on final responses alone;
          HTTP/2's as a field of `ha_h2_respond`'s list (indexable). Answers in the clear carry none (an http origin's:
          RFC 9114 3.1.2 - and curl, too, takes an advertisement over a secure transport alone), nor do HTTP/3's own.
        - *A handler's own Alt-Svc* (its alternatives, or "clear") goes alone: the field checker reports it as it
          reports a Date of the caller's, and the writers leave theirs out - one list holding "clear" and an
          alternative would be invalid (RFC 7838 3); on a connection's first answer it takes the advertisement's
          place, counting as the connection's.
        - *HTTP/2: the field, not RFC 7838 4's ALTSVC frame* - 3-p23's SHOULD, deviated from: every client of RFC 7838
          reads the field (section 3 is its mechanism), and curl reads nothing else (its `http2.c` takes no ALTSVC
          frame; its alt-svc cache, in the interop cases, holds the advertisement after either version's answer).
        - *`HTTPASM_SERVER_NO_ALT_SVC`* turns it off - a caller that advertises otherwise (another port, behind a
          balancer) or wants no client to move; refused (-EINVAL) where there is nothing to turn off (no QUIC, no
          "h3", or no TLS on TCP), as QUIC's options are without QUIC.
        - *Received ALTSVC frames* are ignored, as a server must (4-p13): the HTTP/2 server ignores unknown frame
          types, and a test sends it one on stream 0 and one on a request's stream, and the two shapes 4-p14 makes
          invalid (ignored all the more).
        - *Measured on the path every answer takes, the advertisement made nowhere* (cleartext, no QUIC):
          `benchmarks/ab.sh` against 13d7ac3b with its new `h2` scenario (HTTP/2 with prior knowledge, 64 connections
          of 32 streams: `SCENARIOS="h1 h1-pipelined h2"`), 5 rounds of 10 s with the A/A control, server CPU a request
          (before / 7d / A/A): HTTP/1.1 keep-alive 4.00 / 4.06 / 4.02, pipelined 0.48 / 0.49 / 0.48, HTTP/2 0.79 /
          0.80 / 0.79 - the A/A process within 0.02 of the old build in each, the rounds' differences of either sign:
          no difference; and the writer alone (`bench.sh ab 13d7ac3b`, parsers/h1_write_response, 6 fields): 0.970x /
          0.986x / 0.985x over three processes at the best tier, "not proven" (they disagree), no difference at v1 (its
          per-field compare for Alt-Svc beside Date's).
        - *Proved by:* `AltSvcTests` (9: HTTP/1.1's octets over TLS on one kept-alive connection - the first answer
          alone, a later deferred one without -, first answers that are a 404, deferred, or a handler's "clear" (the
          next one then without), a handler's 103 on the worker and deferred - HTTP/1.1's exchange lets a 1xx through
          - carrying none and leaving the advertisement to the connection's first final answer, both versions through
          HttpClient - which parses Alt-Svc itself, dropping the default lifetime -, a fresh connection whose first
          answer is the handler's; none on HTTP/3's own answers;
          none in the clear, over hq-interop alone, without QUIC or turned off; the flag refused where it would be
          ignored), `H1MessageTests` (the writer: placement, every final status, none on a 1xx, the caller's own
          standing, a bad value or a NULL refused before anything is written, every capacity up to the head's length
          on a guarded page), `Http2FrameTests.IgnoresAltSvcFrames`, the `h1_write` fuzzer (an Alt-Svc value of any
          octets, or NULL with a length: refused, or read back once on a final response whose caller gave none;
          177,311 inputs in 60 s, no finding), and interop: curl 8.5 (built with alt-svc) records the h3 alternative
          from an HTTP/1.1 answer and from an HTTP/2 answer of httpasm-serve (`--h3 on`: HTTP/3 beside TCP).
        - *Client side:* the Alt-Svc parser and cache (3-p25 to 3-p27, 3.1, 2.1 to 2.4, 6), Alt-Used (5), ALTSVC frames
          received (4-p4), 421 - the full client's, M5's: step 9 kept M4's client to what the interop runner and h3spec
          need (it connects where its caller says, HTTP/3 by `httpasm_client_connect_quic`), and step 12a's gate defers
          these rows there (`specs/deferred-m4.tsv`).
        - *For step 10 (the flagship):* HPACK's encoder compares names and values with `repe cmpsb` (dynamic table and
          static entries alike): every HTTP/2 answer's indexed fields pay it (the date's 29 octets each second's
          answers) - a vector compare is a measured candidate there. *Done at step 10f:* eight octets a compare
          (`ha_octets_equal`, in QPACK's encoder too), an answer's indexed fields 1.21-1.24x faster.
   8. **Server push,** HTTP/2 and HTTP/3: `httpasm_exchange_push`, the approved API (one call for both versions). In
      parts: 8a HTTP/2's (`h2.asm`), 8b HTTP/3's (`h3.asm`: push IDs under MAX_PUSH_ID, push streams, CANCEL_PUSH),
      8c the proof (the coverage gate and mutation testing over both, fuzzing campaigns, and what push's checks cost
      the paths every answer takes, measured). Each of 8a and 8b brought its own tests, fault steps, fuzzer routes
      and interop peer (nghttp for HTTP/2, aioquic for HTTP/3).
      - **8a, HTTP/2 push** (done 2026-12-08). `httpasm_exchange_push(exchange, promised)`, the approved API: a
        PUSH_PROMISE carrying the promised request goes out on the exchange's stream (RFC 9113 6.6, 8.4), and the
        promised exchange comes back to be answered like any other - its answer on the promised stream, a new even
        stream of the server's.
        - *The promised request* (`h2_push_stream`, on the calling thread): the four pseudo-fields in RFC 9113 8.3.1's
          order - :method (GET or HEAD: safe and cacheable, 8.4), :scheme and :authority the caller's or, when it names
          none, the request pushed on's (an authority the client itself took the server for, 8.4-8), :path - then the
          caller's fields with their names lower-cased, copied into one block and held to HTTP/2's own request rules
          (`httpasm_h2_request`: a promise is held to every rule a client's request is, 8.4.1-4) and to push's: no
          Content-Length, no Expect: 100-continue (a promised request has no content). The promised exchange's view is
          that request (version 20, `HTTPASM_REQUEST_PUSHED`, no body, no trailers).
        - *The promise* (`h2_promise`, on the worker): refused - nothing written - when the client disabled push
          (SETTINGS_ENABLE_PUSH 0, kept from the frame on: no PUSH_PROMISE ever follows the ACK of a 0), when a GOAWAY
          came or went or the server stops, when the stream promised on is gone, was itself promised, or saw our
          END_STREAM (6.6: "open" or "half-closed (remote)" alone), when the client's SETTINGS_MAX_CONCURRENT_STREAMS or
          this side's own limit (`HA_H2_PUSHES`, 32 promised streams a connection) is reached - promised streams not
          answered yet counted, since each turns half-closed at its HEADERS -, or when the even ids are spent. The
          output's room for every frame is reserved before the block is encoded: a refusal never leaves the HPACK
          encoder ahead of what the client saw. PUSH_PROMISE then CONTINUATIONs past the client's frame size; the
          promised stream "reserved (local)" under the next even id, its window the client's initial one.
        - *Threads, as httpasm_exchange_respond's:* in the handler the promise is written at once and the promised
          exchange is in the handler too until it returns (`h2.promises`, settled by `h2_settle` as `h2_dispatch`
          settles the exchange it ran: answered, deferred, or - left neither - cancelled with RST_STREAM CANCEL). After
          a defer, from any thread: the promise is posted (completion kind `EK_H2_PROMISE`, `ha_h2_promised` on the
          worker) in posting order, so it goes before any answer posted after it, the promised exchange's own and the
          page's included; the promised exchange comes back deferred; the worker cancels a promise the client refused
          meanwhile (its answer then dropped, as a reset stream's). The exchange pushed on is held `X_PUSHING` while its
          promise posts: an answer or another push racing it from a second thread fails instead of slipping in first -
          an answer posted before the promise could end and free the stream the promise names.
        - *The client's frames on promised streams* (RFC 9113 5.1): "reserved (local)" takes WINDOW_UPDATE, PRIORITY
          and RST_STREAM, DATA there is a connection error PROTOCOL_ERROR; once answered, DATA is a stream error
          STREAM_CLOSED; an even id at or past the next promise is idle (`h2_idle`: frames there but HEADERS and
          PRIORITY are connection errors - before push every even id below the client's last stream passed as
          "closed"). A client's RST_STREAM of a push is its refusal (8.4.2), no flood: the rapid-reset rule counts the
          client's own streams' resets alone. `httpasm_exchange_refuse` on a promised exchange cancels the push (CANCEL:
          REFUSED_STREAM's "send it again" means nothing for a request the client never sent).
        - *Room:* the stream table holds the client's 100 streams and 32 promised ones apart (`HA_H2_PUSHES`): a client
          within its own limit is never refused for a push's slot.
        - *At destroy* (`drain_queues`): a promise posted after the stop - an exchange deferred across it, pushed on
          then - waits in the stopped worker's queue with the answers posted after it. The drain now takes the queue in
          posting order, as `handle_completions` does, and a promise as `ha_h2_promised` takes a zombie's: its answer
          counted owed, its stream detached, so the answer frees it. Found while 8b traced the completion paths: the
          drain took the promise for an answer (one owed answer counted down too many: the zombie freed while two
          answers still waited, which read it and freed it again) and took the queue newest first (a promised answer
          before its promise). `H2PushTests.DrainsAPromiseMadeAfterTheStop` crashed a build without the fix under the
          checked allocator on both backends (exit 139) and passes with it.
        - *Proved by:* `H2PushTests` (31: the promise before the answer and its request octet for octet, ids even and
          rising, ENABLE_PUSH 0 from the start and mid-connection, the client's concurrency limit of 1 and 0, the own
          limit beside 100 client streams, the client's GOAWAY in the handler and from a thread, 17 refused promises and
          a HEAD taken, promises with no origin to borrow or records missing, the caller's authority and scheme, a
          promise answered from a thread, a push from a thread before the page's answer, an invalid promise from a
          thread, promises whose stream the client reset or whose client left, an unanswered promise cancelled,
          refusals in the handler and from a thread, the client's resets - 200 of them, no flood -, DATA on reserved and
          answering streams, frames on idle even streams, a pushed body under flow control, a promise in
          CONTINUATIONs, a client's PUSH_PROMISE, HTTP/1.1 and hq-interop without push, a promise drained at destroy);
          `H2Connection` holds every server frame to push's sending rules (a PUSH_PROMISE only on a client's stream the
          server has not ended, never after an acknowledged ENABLE_PUSH 0, its promised id even and rising; nothing but
          HEADERS on a reserved stream; pushed streams within the client's limit); h2spec on both backends; the fault
          program's push step (every allocation behind two promises in the handler, an 80 KB one and one posted from a
          thread failed in turn); the server fuzzer's "/p" targets; nghttp taking pushes over TLS 1.3, TLS 1.2 and in
          the clear (`tests/interop/run.sh`); the coverage gate (its local preview: every push edge run but the even
          ids' exhaustion, the encoder and framer failures the reserved room rules out, and three races - listed); the
          registry: the server's rows proven, the client's (M5), a cache's (M6) and a multi-tenant server's (app)
          deferred by name.
      - **8b, HTTP/3 push** (done 2026-12-09). The same call over HTTP/3 (RFC 9114 4.6): a PUSH_PROMISE with the next
        push ID on the exchange's request stream, the promised exchange answered on a push stream of its own (type 0x01,
        the push ID, then HEADERS and DATA with the FIN, one write).
        - *One promised request for both versions:* 8a's construction moved from `h2_push_stream` into exchange.asm's
          `ha_push_block` as it was - the pseudo-fields, the caller's or the request's origin, names lower-cased - and
          each version's push stream holds the block to its own request rules (`httpasm_h2_request`,
          `httpasm_h3_request`) and to push's (GET or HEAD, no content).
        - *The promise* (`h3_promise`): push IDs 0, 1, 2 ... (4.6-3#1), within the client's MAX_PUSH_ID (7.2.5-5#1), none
          before it came; refused - nothing written, no ID taken - after the client's GOAWAY (5.2-3#1) or our stop, on a
          request stream answered, reset, stopped or detached (a PUSH_PROMISE goes before the stream's FIN) or on a push
          stream, past `HA_H3_PUSHES` (32), past the client's SETTINGS_MAX_FIELD_SECTION_SIZE (4.2.2-2's SHOULD NOT,
          counted as an answer's), or when no push stream can open. The push stream opens at the promise
          (`httpasm_quic_stream_open`): the caller learns at once that the client's unidirectional streams (or
          `config.streams`) are taken, and a promise made always has its stream. The section comes from the
          connection's static-table QPACK encoder, which keeps no state per section, so a refused promise needs no undo.
        - *Where the PUSH_PROMISE goes - measured by segments, not time:* the frames gather in the request stream's
          `.promising` chunk and never take a write each - the answer carries them before its HEADERS (one write:
          4.6-12's order), or they go as one write when the handler returns deferred, or when posted; one such write in
          flight at a time (`.promise_out`, freed by its acknowledgment, which writes the next). So a request stream
          keeps three writes at most (100 Continue, promises, the answer) whatever `config.segments` allows -
          `H3PushTests.GathersPromisesWithinTwoWritesAStream` posts ten promises on a server of two segments a stream.
          (Under three segments a write can still find none free; 8c's mutation testing found the answer's refusal
          then read as a closing connection's and the answer lost - it now waits for the stream's next
          acknowledgment, as the chunks do: 8c.)
        - *Cancelling* (7.2.3): a promise the server will not keep - its handler left it neither answered nor deferred,
          `httpasm_exchange_refuse` on it, its answer failed, or its request stream's side ended unfinished - gets
          CANCEL_PUSH on our control stream (7.2.3-3) and its push stream reset with H3_REQUEST_CANCELLED (a stream that
          carried nothing yet is reset untyped, which 6.2-10 makes the client tolerate; the reset gives the slot back).
          CANCEL_PUSH frames gather as promises do (`.cancelling`, `.cancels`: one write in flight), so the control
          stream keeps three writes at most and the stop's GOAWAY always finds a segment once three are allowed (under
          three it waits for the control stream's next acknowledgment: 8c); the GOAWAY's end is now an
          offset past everything written there (`.control_sent`). The client's CANCEL_PUSH of an ID at or past the next
          one - past MAX_PUSH_ID (7.2.3-7) or never promised (7.2.3-8) - is H3_ID_ERROR; of a promised one it ends the
          push (our side reset unless over, 7.2.3-2#2/#3; its answer dropped); its STOP_SENDING on a push stream
          likewise (7.2.3-4#2); its GOAWAY rejects every push at or past its ID (5.2: reset, no CANCEL_PUSH).
        - *Events on our own streams* are told by ID: a push stream's by lookup once any push was promised (none
          paid on other connections), the control and decoder streams' by their IDs - no longer by elimination. An
          event of ours that is none of them belongs to a push stream an earlier event of the same batch freed (the
          core queues a batch's events before the engine reads any: an acknowledgment of a pushed answer can come
          behind the CANCEL_PUSH that ended it); taken for the control stream's, its count would have freed CANCEL_PUSH
          chunks or taken the GOAWAY for acknowledged against another stream's offsets. It is ignored. Found reviewing
          the event path after the tests passed.
        - *A request stream's pushes are tied to it* (`.parent`, `H3Q_PROMISED`) until its answer is acknowledged whole:
          a reset or stop of its side before then cancels them all - a written PUSH_PROMISE is not a delivered one (the
          reset abandons what was not acknowledged), and a client that stopped the request wants its pushes no more.
          Found while writing the test for a refused page: tying pushes only to unwritten frames left a push whose
          PUSH_PROMISE the reset abandoned in flight with no CANCEL_PUSH.
        - *Threads, as 8a's:* in the handler the promise is made at once and the promised exchange held there
          (`h3conn.promises`, `H3Q_IN_HANDLER`: never freed while the handler holds it, then settled as `h2_settle`
          settles: answered, deferred, or cancelled); from another thread after a defer the promise is posted
          (`EK_H3_PROMISE`, `ha_h3_promised`) behind X_PUSHING, in posting order; `h3_dispatch` takes X_PUSHING for
          deferred. At destroy `drain_queues` takes an HTTP/3 promise as a zombie's (counted, detached), as 8a's.
        - *Proved by:* `H3PushTests` (25 on each backend: the promise before the HEADERS in one write and its request
          field by field, push IDs from 0 across requests and each push stream naming its own, nothing before
          MAX_PUSH_ID or past it, nothing after the client's GOAWAY and pushes at or past it reset, an unanswered
          promise and a refused one cancelled (in the handler and from a thread), the client's CANCEL_PUSH of an owed
          push and of an answered one, CANCEL_PUSH of no promise H3_ID_ERROR, the client's STOP_SENDING on a push
          stream, the own limit of 32, the client's three unidirectional streams, 17 refused promises and a HEAD
          taken, the caller's authority, promises answered from a thread and pushes from a thread, promises written
          when the handler defers, the client's field section limit, the pushes of a refused and of a stopped request
          cancelled, a stopping server promising nothing, ten posted promises within two writes a stream, a promise
          drained at destroy - checked heap); the fault program's HTTP/3 push step (every allocation behind three
          promises in a handler and one posted, on clients that allow pushes: quic_peer.h's `qp_h3_push`); the QUIC
          server fuzzer's bit 5 (MAX_PUSH_ID 63; /100-/199 pushed, from /150 left for the library to cancel); interop:
          aioquic 1.7.2's HTTP/3 client - the last aioquic whose client takes pushes (1.8.0 removed them; nghttp3, the
          h3ossl peer's, removed push long before) - takes two pushes from httpasm-serve, its own HTTP/3 and QPACK
          reading every PUSH_PROMISE, push stream and pushed answer (`tests/interop/h3push.py`, run.sh's peer
          `aioquic`); every class beside on both backends, 14 tests under glibc's checked allocator.
      - **8c, the proof** (done 2026-12-09). Push held to the gates every step's code is held to, in two commits
        (7a2f146b: the coverage gate's answers; then mutation testing's and the fuzzing campaign's, and two bugs fixed).
        - *The coverage gate:* 8a's and 8b's CI runs passed every suite and failed only the gate - one marker of 7d's
          (the writer skips an empty Alt-Svc value before the field-value scan, so the scan's empty-value branch never
          runs there: listed, e3a81be4) and 23 HTTP/3 push markers. Every one a test can reach now runs - 13 HTTP/3 push
          tests more and 2 HTTP/2 ones - four of them built on `QuicUdpClient.TakeUntil`: the client takes the server's
          datagrams and sends nothing, so its next packet carries the acknowledgments it owes with the test's own frame,
          the ACK first (the core writes it first in every packet).
          - The late event of 8b's events-by-ID fix, which no test had run: one client packet acknowledges, in sending
            order, a request stream's posted PUSH_PROMISE and its push's whole answer, then stops the request. The core
            walks acknowledged packets in sending order and tells news per stream in the order streams joined its list,
            and the driver runs the engine after each datagram: the request's STOP_SENDING comes first and cancels the
            push (its parent ended unfinished; its stream freed), and the push's ACKED, queued before the engine read
            either, names nothing - ignored. Negative control: with the branch gone (the event taken for the control
            stream's, as 8b first read our streams' events), the test fails under the checked allocator on both backends
            - the CANCEL_PUSH chunk freed in flight goes again as MALLOC_PERTURB_'s 0xA5 octets once the test loses the
            server's datagrams for 20 ms - and passes under the plain one (the freed octets survive): hence
            Heap=checked, and mutation testing's heap judge for it.
          - `h3_stream_fail`'s push branches: a client limit of 190 octets (RFC 9114 4.2.2's count) admits a promise
            (176) and a small answer (154) but no 500 (209), so an answer and the 500 standing in for it both refused
            fail the stream - a request's pushes are cancelled with it, and a push fails as a request does, CANCEL_PUSH
            before its reset.
          - The writes the core refuses for want of a segment (`config.segments` 1): a posted promise behind an
            unacknowledged 100 Continue, a CANCEL_PUSH behind the stop's unacknowledged GOAWAY - each written by that
            acknowledgment.
          Three checks no caller can make true were removed (`h3_promise`'s empty stream list, `h3_promise_flush`'s and
          `h3_control_flush`'s empty chunk; each function states the precondition its callers keep). Listed: three races
          worded as their HTTP/2 twins (h3_dispatch's X_PUSHING, ha_h3_push's compare-exchange and queue retry - two of
          them ran on CI's runner and not locally), three rare (an acknowledgment ending inside the CANCEL_PUSH chunk in
          flight, a 2 GiB promise, the cancel chunk's realloc failure).
        - *Mutation testing* (`mutants8.py`; 161 mutants over 8a's and 8b's code - h2.asm's push, h3.asm's,
          exchange.asm's `httpasm_exchange_push` and `ha_push_block`, server.asm's completions and drain - each judged
          by the push tests on both backends, then the HTTP/2 or HTTP/3 suites, every Heap=checked test under the
          checked allocator, the fault program, nghttp2's and aioquic's clients): 125 caught at once. Of the 36 that
          survived, 19 were gaps that tests now close - among them a push that outlives its settled request stream, the
          GOAWAY sent again when only the CANCEL_PUSH chunk before it was acknowledged, 64 CANCEL_PUSH frames gathered
          behind one in flight (a latent overflow the checked allocator sees), the GOAWAY's segment with three allowed,
          HTTP/2's sweep of a stalled push, a FIN that closes a connection whose promises are answered, a push on a
          promised exchange from another thread; 11 are equivalent and 3 rare, each explained beside its code (HT4,
          PR14; X5, B1, B2, B4, B6, B11, B12; E4, CO1, QD3, QT6, QC1). Three (T1, QT5, QH7: a push stream's side ending
          inside its handler) led to a bug:
          - *An HTTP/3 answer refused for want of a segment was lost.* The core refuses a write with the same -1 on a
            connection closing and on a stream whose writes are all unacknowledged (`config.segments`, no minimum); 7c's
            `h3_answer` read every refusal as the first - the block freed, our side marked done, the client never
            answered. The default 8 never meets it (a request stream makes three writes at most); 1 or 2 did, behind an
            unacknowledged 100 Continue or PUSH_PROMISE chunk. The stop's GOAWAY had the same flaw behind a CANCEL_PUSH
            chunk: taken for "cannot go", never sent. Now the connection's state (`httpasm_quic_state`) tells them
            apart: an open connection's answer waits whole for the stream's next acknowledgment (`H3Q_ANSWER_WAITING`,
            `h3_answer_flush`), its GOAWAY for the control stream's (`H3C_GOAWAY_WAITING`, `h3_goaway_flush`, its end
            counted when it is written, before the CANCEL_PUSH frames gathered meanwhile); a closing connection's keeps
            7c's path. `H3PushTests.AnswersBehindItsContinueOnOneSegment`,
            `AnswersAPostedPageBehindItsPromiseOnOneSegment`
             and `SendsItsGoawayBehindACancelPushOnOneSegment` (one segment a stream, the client holding its
            acknowledgments) show each write waiting, then going - and the stream or the stop then settling at once.
          A second run took the 19 gaps' mutants, T1, QT5 and QH7, and 22 new ones over the fixes' own paths (W: the
          waiting answer; G2-G9: the waiting GOAWAY; H2E: HTTP/2's early answer, below). Eight survived tests that had
          missed their premise; the tests were strengthened until those mutants failed them:
          - *T2 and QR1* (a push keeping its settled request stream's address) show only when a later stream is made at
            that address. Streams are calloc'd, and glibc 2.39's calloc takes nothing from the thread cache: a freed
            stream is never the next one made while that cache has room. The test now runs 24 rounds, so seven frees
            fill the cache and later streams land where settled ones were
            (`KeepsEveryPushWhoseRequestSettledWhenLaterRequestsDropTheirOwn`).
          - *QF2* (a later PUSH_PROMISE chunk's end counted from 0) shows only when that chunk is acknowledged in parts;
            the congestion window the first chunk grew took the second whole. Its client now takes 16 KiB of a stream
            before it gives more credit.
          - *QT3 and QM1* (a deferred or posted push not counted as owed) took the owed-answer count below 0: the close
            stayed prompt, but the ended connection stayed a zombie no answer releases, and the stop waited out its 5 s
            grace for it. The stop's own time is measured now, and so is W4's (a written answer's flag left set: its
            FIN's acknowledgment went to write it again, and the stream never settled).
          - *H2E5 and H2E7* (an answered-early request's END_STREAM dropped) sent RST_STREAM NO_ERROR after the early
            answer's END_STREAM, a frame on a closed stream - which another stream's read had kept aside; it is read
            first now.
          The rest of the new ones change no run - W2 and G3 (a closing connection's refusal kept waiting: nothing
          acknowledges, its end frees all), W6 (a stopped stream's flag: it settles at once), G7 (the GOAWAY's end left
          in place: nothing passes the GOAWAY while it waits) equivalent, G5 rare (CO1's twin) - and T1, QT5 and QH7 are
          rare now: only a connection closing inside a handler ends a push's side there. Two more came with the early
          answer's glitch charge (below): H2E8 (the charge skipped) caught, H2E9 (going on after the spent budget's
          GOAWAY: a window a closing connection's peer cannot use) equivalent. In all, 185 mutants: 162 caught, 16
          equivalent, 7 rare - each of the 23 explained beside its code.
        - *Fuzzing* (two hours each at once on CPUs of their own, 2026-12-09): the server fuzzer (HTTP/2 push: its "/p"
          targets pushed, "/pu" left to cancel) ran 38.6 million inputs and ended with LeakSanitizer's report: 47,063
          objects of about 30 octets from `h2_send_out`'s copy of an answer's waiting body. One input of the 2,202 in
          its corpora leaked alone - SETTINGS_INITIAL_WINDOW_SIZE 1, then two field sections past max_head on one
          stream.
          - *M1's HTTP/2 answered a stream answered early again.* The first section gets 431 (an early answer: the
            request never reaches a handler), its body waiting on the window of 1; the second, on the same stream, is
            its trailer section - and a trailer section past max_head was answered 431 too: a second final HEADERS (RFC
            9113 8.1 allows one), its body replacing the first's waiting copy, which leaked. DATA did the same: past
            max_body a stream answered early (413, 417, 431) got 413 again, once a frame. Now such a stream takes the
            rest of its body unread - counted still against a declared content-length, past which it is malformed
            whoever answered (RFC9113-8.1.1-3) - and its trailers end it, or without END_STREAM break it
            (PROTOCOL_ERROR): never a second answer. Past max_body each such frame is a glitch, as its 413 was: a client
            that keeps sending a body it was told is too large - the early answer's own body held back by a window it
            never opens - ends its connection with ENHANCE_YOUR_CALM once the budget is spent
            (`Http2FrameTests.RefusesGlitchFloods`' "refused-body"), as it did before.
            `Http2FrameTests.AnswersAStreamAnsweredEarlyOnce` (trailers past the limit with and without END_STREAM, DATA
            past max_body, DATA past the content-length) failed in all three of its first cases before; the input is a
            seed (`tests/fuzz/seeds/server/h2-answered-early-twice`), and none of the 2,209 corpus inputs leaks now.
            HTTP/3 never had it: its early answer stops the request's reading.
          The QUIC server fuzzer (bit 5's MAX_PUSH_ID 63, /100-/199 pushed, from /150 left to cancel) ran 26,258
          connections - three a second, each a handshake and its exchanges on loopback - and found nothing. Both corpora
          minimized into the committed ones: the server's 300 inputs became 524, the QUIC server's 163 became 291.
        - *What push costs every answer, measured* (`benchmarks/ab.sh` and `benchmarks/quic.sh`, 2026-12-09: 006549ff -
          7d, the last commit before push touched the library - against 8c's first part; the server's CPU time a
          request, paired rounds of 10 s with the A/A twin, the new build's second process): HTTP/2 in the clear (h2load
          -c64 -m32), the path push changed for every answer, 0.77 µs against 0.80 before, the twin 0.79 - not dearer.
          HTTP/1.1 keep-alive, a path push never touched (the layout control), 3.94 against 3.90, the twin 3.96: the
          build's layout alone moves both of the new build's processes by about 1%. HTTP/3 13-octet answers (quicbench's
          new `QUICBENCH_H3=1` load: HTTP/3 instead of hq-interop) over ten more rounds 1.48 against 1.46, the twin 1.47
          - the twin as far from the old build as the new build is (per-round medians +1.0% and +0.7%, the twins' own
          rounds ±6% apart), the same shift as HTTP/1.1's. 1 MiB answers 1,815 against 1,767, the twin 1,669: an A/A gap
          of 9% hides any difference there. What push put on every answer's path is a handful of tests a request
          (`h3_answer`'s `.promising`, the acknowledgment's `promise_out` and `promising`, `h3_settle`'s PROMISED,
          `h3_unlink`'s PUSHED, `ha_h3_event`'s `next_push` on our own streams' events; HTTP/2's promise-list test after
          each handler) - some 0.1% of a request's 4,300 cycles, below what the machine resolves. The second part's
          fixes, measured the same way (`ab-8c2`/`quic-8c2`: 49a101a4 against them, the server's CPU time a request,
          medians, a b b2): HTTP/2 with a 1 KiB body on every request (`ab.sh`'s new h2-post scenario: one DATA frame
          each, the frame's new HSF_ANSWERED test) 1.39 µs in all three, five rounds; HTTP/2 without bodies 0.78 in all
          three; HTTP/3's 13-octet answers (each acknowledgment's two new flag tests) 1.465, 1.465 and 1.47 over ten
          rounds; HTTP/1.1 keep-alive, the layout control, 3.87, 3.82 and 3.83 - nothing to see.
   9. **The client:** QUIC and HTTP/3 in the C ABI client - concurrent requests, resumption,
      0-RTT. The approved API: `httpasm_client_connect_quic` and `httpasm_client_send_many`, with
      `httpasm_client_send` working over it too ("M4's client is what the interop runner and h3spec need; the full
      client - pools, redirects, retries - stays M5's"). In parts: 9a the connection and one request at a time, 9b
      `httpasm_client_send_many`, 9c resumption's 0-RTT, 9d the proof (the coverage gate, mutation testing, a client
      fuzzer, interop against other servers).
      - **9a, the connection and one request at a time** (2026-12-09). `src/HttpAsm/client_quic.asm`, beside the TCP
        client in `client.asm`, which hands a client whose `.quic` is set to it (`client` moved to
        `internal/driver.inc` for both files).
        - *The API as built:* `httpasm_client_connect_quic(address, timeout_ms, tls, server_name, session,
          session_length, int *error)`. The approved sketch named `httpasm_address`: the library's type is
          `httpasm_quic_address` (family, port in host order, scope, octets), so no new type. It had no error
          out-parameter: the trailing `int *error` is the family's convention (`httpasm_client_connect`,
          `_connect_tls`), the only way a NULL return can say why.
        - *Response rules first* (part 1, 23e36bab): `httpasm_h2_response` and `httpasm_h3_response`, the rules a
          client holds a response to, one text for both versions (`semantics/response.inc`, beside the request rules).
        - *The connection:* a connected UDP socket (the kernel filters other senders, and an ICMP port unreachable
          comes back as ECONNREFUSED, which fails a connect at once); QUIC v1 first with v2 offered (RFC 9368);
          the transport parameters a client needs (16 MiB connection window, 4 MiB a response, eight unidirectional
          streams of the server's, none bidirectional); the handshake complete before the call returns; ALPN "h3"
          required (another protocol the configuration offered closes with no_application_protocol, 0x0178: RFC
          9001 8.1); then our control stream with SETTINGS (the 64 KiB field section limit HTTP/1.1's client reads,
          and a reserved setting). No QPACK stream opens: our decoder's table is 0 octets and our encoder uses the
          static table alone (RFC 9204 4.2's MAYs), so neither stream would ever carry an instruction.
        - *The server's streams:* read by the core's reader from their first octet: SETTINGS kept (the request side
          keeps the field section limit, RFC 9114 4.2.2), GOAWAY's IDs never rising, a push stream, PUSH_PROMISE or
          CANCEL_PUSH an H3_ID_ERROR (no MAX_PUSH_ID is ever sent), the QPACK streams fed through a tail to our
          decoder (any insertion refused) and encoder (any acknowledgment refused), reserved stream types stopped.
        - *A request:* HEADERS from the request (`:scheme` https by default, `:authority` the request's or the
          connect's server name, names lower-cased) held to HTTP/1.1's writer's field rules, to HTTP/3's own request
          rules (`httpasm_h3_request`, the server's: nothing a server would refuse is sent) and to the server's
          field section limit; one block (head, DATA with the body copied, FIN) kept until its FIN is acknowledged.
          The response: interim answers dropped, the final head held to `httpasm_h3_response`, DATA within its
          content-length, trailers apart. A malformed response is the request's error alone (H3_MESSAGE_ERROR on
          the stream, -(HTTPASM_ERROR_RULE + rule) to the caller) and the connection goes on; frames out of order and
          broken critical streams close it with their codes (-EPROTO). H3_REQUEST_REJECTED and a GOAWAY past the
          request answer -EAGAIN: safe to retry.
        - *Time:* the connection's clock is CLOCK_MONOTONIC in microseconds; `timeout_ms` bounds the handshake and
          then each wait without a datagram from the server (as SO_RCVTIMEO bounds the TCP client's reads);
          `httpasm_client_limit` bounds a send whole and its answer's octets. A request either bound ends is
          cancelled and the connection goes on. Between calls nothing runs the connection (the C ABI client is
          blocking, with no thread of its own): a connection left idle past its idle timeout is found over at the
          next send, -ECONNRESET with nothing sent - documented as httpasm.h's footgun.
        - *Tests:* `H3ClientTests` (8, against our own server on both backends: sizes to 3 MiB both ways, HEAD,
          204/304, 100-continue, close, IPv6, authority, Retry, stop and GOAWAY, resumption, limits, every connect
          refusal) and `H3ClientRulesTests` (25, against `H3ScriptServer`, a scripted server on the library's QUIC
          connection over UDP: malformed heads and bodies, broken answers and streams of the server's, resets, an
          early answer, stream credit, the connection's end, field sections past the limits).
      - **9b, `httpasm_client_send_many`** (2026-12-09). The approved call: every request at once, one stream each,
        returning once every one settled.
        - *As built:* the approved signature carries no bodies, so every request goes without content (POST, PUT and
          PATCH with content-length 0, HTTP/1.1's framing); a request with a body is `httpasm_client_send`'s. Each
          request needs its own answer, so `httpasm_client_response.reserved` became `result` (int32): that request's
          answer, what `httpasm_client_send` would answer for it alone; the call returns 0 when every one was
          answered, else the first failure's answer in the requests' order. A hard rename (nothing is released). An
          HTTP/1.1 client answers -EOPNOTSUPP: it has no streams.
        - *One exchange for both calls:* `httpasm_client_send` became the exchange of one request with its body. A
          request opens its stream when the server's MAX_STREAMS and our slots (`config.streams` 128 now) allow, in
          order; the call's k-th stream is slot k (`qcslot`, found by arithmetic: the core gives a client's
          bidirectional streams in order and the client opens no others). Each slot reads its own response - its own
          reader, body buffer, and a block per field section (decoded in the client's scratch, then its records and
          strings copied out with their pointers moved) - so concurrent answers never share a buffer; the next call
          frees them (`qc_release`). A request that fails - malformed, rejected, reset, past `max_response` - fails
          alone; the time's end cancels every request still open and fails every one unopened (-ETIMEDOUT); a GOAWAY
          fails the requests at or past its ID (-EAGAIN), lets those below it finish, and the client closes the
          connection after the exchange; the connection's end answers every request left.
        - *A bug the tests found:* a request cancelled when the time ran out queued its STOP_SENDING and RESET_STREAM,
          and the call returned without sending them - the server went on working on it until the next call. Every
          exchange now flushes at its end.
        - *Tests:* `H3ClientTests.SendsManyAtOnce` (300 requests against our server, past its 100 streams and our
          127: every answer its own, all valid together; HEAD and POST among them; count 0, a NULL client, an
          HTTP/1.1 client), and against the scripted server `AnswersEachRequestOfMany` (every outcome in one call: an
          answer, a malformed head, a rejection, a reset, a refusal before sending, a request the time cancelled - its
          STOP_SENDING seen by the server), `LeavesWhatAGoawayPassesUnprocessed`, and five requests in one call on a
          server allowing one stream at a time.
      - **9c, resumption's 0-RTT** (2026-12-09). "A session from httpasm_client_session resumes it, with 0-RTT where the
        ticket allows."
        - *When:* a session is offered with early data (`HTTPASM_TLS_RESUME_EARLY_DATA`); the engine offers it only when
          the ticket allows. The connect's sign that 0-RTT is in force is the control stream opening before the
          handshake: only a 0-RTT session's remembered limits allow a stream then (RFC 9000 7.4.1). Then the connect
          returns as soon as its first flight and the control stream went.
        - *What goes in it:* the next call's safe requests (GET, HEAD, OPTIONS, TRACE). Any other method waits for the
          handshake (replayable data: RFC 8470's advice, which RFC 9114 10.9 makes HTTP/3's), as a request waits for a
          stream. An exchange made before the handshake completed skips the idle round: it would read the server's
          handshake first and send the requests in 1-RTT, 0-RTT's time lost (the test's first run found exactly that,
          by timing); no close or GOAWAY can have come before the handshake anyway.
        - *Refused:* CONNECTED with `EF_REJECTED` means the core reset every stream, numbering included (RFC 9001 4.6.2:
          "reset the state of all streams, including application state"). `qc_rejected` frees every request block,
          forgets the server's streams and the QPACK tails, and opens the control stream again with the same octets.
          The exchange in flight opens every request again in 1-RTT from the first (`qc_restart`). A 425 (Too Early) is
          the caller's to see: its retry goes in 1-RTT, the handshake being complete by then.
        - *The session is copied:* a HelloRetryRequest's second hello names it again, possibly after a 0-RTT connect
          returned. The copy is zeroed before it is freed.
        - *Tests:* `H3ClientTests.SendsSafeRequestsIn0Rtt`. The handler sees the GET marked
          `HTTPASM_REQUEST_EARLY_DATA` and the POST of the same call unmarked. A server of the same ticket keys without
          early data refuses the 0-RTT (the resumption stands): the request is sent over in 1-RTT and answered unmarked.
          It passed 20 runs on both backends beside two CPU hogs. A reused session is no replay to the server's filter
          (each ClientHello is fresh), so the refusal is made by configuration.
      - **9d, the proof** (2026-12-09). The coverage gate, a client fuzzer, interop against servers written apart from
        ours, the fault program's sweeps, mutation testing.
        - *A client fuzzer* (`tests/fuzz/quic_client.c`): a hostile server in the fuzzer's process - the library's own QUIC
          connection in the server's role on a UDP socket - completes the handshake with the real client, then runs the
          input's script on that connection: well-formed answers, any octets on any request stream, its own
          unidirectional streams of every type with any octets, resets, stops, pauses, GOAWAYs, a close. The input also
          picks the calls (send with a body, send_many of up to 8), each request's shape, the server's SETTINGS,
          resumption with 0-RTT accepted or refused, and the client's bounds. Its oracle: an answer 0 must agree with the
          octets the server wrote on that stream, read by the library's own reader, QPACK decoder and response rules in
          RFC 9114's order; every request the server saw must be one the harness asked for, once, valid, carrying what
          was asked; LeakSanitizer per input. 22,145 inputs in 22 minutes, no finding; corpus 256 inputs.
        - *Interop:* `tests/interop/h3get.c` (httpasm-h3get, the client as a program) against aioquic 1.7.2's HTTP/3
          server (`tests/interop/h3serve.py`: sizes to 3,000,000 octets, HEAD/204/trailers, 100 requests in one
          send_many, a 3,000,000-octet POST echoed, resumption with 0-RTT accepted: 5/5) and OpenSSL 3.5.9's own demo
          HTTP/3 server (OpenSSL's QUIC with nghttp3 1.19.0: 6/6). That demo serves one request per connection (a second
          hits its own assert) and answers HEAD with the file's octets, which our client refuses as malformed - a case of
          its own.
        - *The fault program* gained the client over HTTP/3 (step 19: a session the engine drops, the server's tickets
          saved, a POST, three requests at once, a list past the client's room), and sweeps of the client's own system
          calls with its step first (socket, setsockopt, connect, getsockname; poll, recvfrom and sendto interrupted or
          failing): no child failed to end by itself, and under the failures QUIC recovers from the step was answered.
        - *The edges the gate found* (`H3ClientEdgesTests`, 25 cases): request shapes the earlier tests never sent, the
          connect's edges, 0-RTT for each safe method, the server's own streams reset and its QPACK instructions in
          pieces, a HEADERS after the trailers, our control stream stopped, closes of every kind (a stateless reset and
          a Version Negotiation of no version in common among them), a server gone without a word, a slow answer within
          each wait's bound, places freed by streams that end, a session forgotten after an alert. What no test reaches
          is listed in `tests/coverage/unreachable.tsv` (M4 step 9's section) with its proof, or its condition named.
        - *A defect of step 4b's the client found:* its coverage run took a branch step 4b had listed as unreachable -
          a lost STREAMS_BLOCKED whose stream count was below the limit it named. The connection's DATA_BLOCKED and
          STREAMS_BLOCKED took their limit as their packet was written, not as the block happened, so a MAX_DATA or
          MAX_STREAMS read between the two had them name a limit the sender was not blocked at (RFC 9000 19.12-1,
          19.14-1; 13.3: "only while the sender is blocked"). STREAM_DATA_BLOCKED already dropped such a frame; now
          all three do (`quic_flow.asm`'s `.data_blocked_moot`, `.streams_blocked_moot`), and the listed proofs stand.
          `QuicStreamEdgeTests.DropsADataBlockedItsLimitOutgrew` and `DropsAStreamsBlockedItsLimitOutgrew` (both
          kinds) fail without the fix and pass with it.
        - *Mutation testing* (part 2): 138 mutants - the client (`client_quic.asm`, `client.asm`'s hand-overs) and the
          BLOCKED fix above (six) -, each judged by the client's xunit classes on both backends, the client fuzzer's
          replay, the whole fault program or the interop peers, in two worktrees side by side. 114 caught at once. Of
          the 24 that survived, 17 are caught by tests written for them: the client's offer of version 2 (by our server
          speaking version 2 alone, and one preferring it), a head as large as the client allows, the close a freed
          client and a request that asks to close each send at once, a refusal the read after the poll reports (a
          first flight of one datagram), the client's own system calls failing for good (three lasting entries of the
          fault program with its step first - the mutant spun 2.07 s of CPU against the child's 1.5 s), a request's
          block freed at its FIN's acknowledgment (`mallinfo2` over sixteen 2 MiB POSTs), the control stream opened
          again after a refused 0-RTT (the fuzzer's server now requires it once a request was answered), HTTP/3's
          closes as the application's, a reset stream's place freed, max_response for an answer without
          content-length and at a head whose content-length is past it, the call returning as its last answer comes,
          the moot BLOCKED frames' owed bits cleared (read white-box). Seven are explained beside their code: three
          equivalent (a drain loop's extra reads of nothing; reading on after our own failure; a bound check the
          one before already covers) and four rare (a CLOSED in the receive that failed; a refused 0-RTT on a
          connection's second exchange; a second ticket later in a connection - eight of ours fit one packet; a
          settled request's second event in one receive, which takes reordering).
        - *A defect the mutants led to:* chasing version 2's survivor through the tests' scripted server, the client's
          switch stalled whenever the server acknowledged the first datagram of the client's two-datagram first flight
          (the ClientHello's key shares pass 1,200 octets) before the second came - as a server over a real socket
          does, unable to choose a version before the whole ClientHello. The client took any server packet as
          settling the version (`QF_RECEIVED`) and dropped every version 2 packet after that acknowledgment; RFC 9369
          4 settles it only by "the first long header Version field that differs from the original version", or a
          CRYPTO frame in the original one. Fixed in `quic_recv.asm` (`QF_VERSION_SET`, set by the switch and by the
          server's CRYPTO data; the switch's keys from the ID the client's Initials' keys come from - its first
          Destination ID, or a Retry's - since the server's first packet replaced `.dcid`).
          `QuicConnTests.SwitchesVersionsWhenTheServerAnswersTheFirstDatagramAlone` fails without the fix (the wire:
          the client's version 1 Initials repeated under the server's version 2 ones) and passes with it, as
          `H3ClientEdgesTests.FollowsAServerThatSwitchesAfterAcknowledging` does over a socket;
          `QuicConnTests.KeepsTheVersionTheServersCryptoSettled` holds the rule's other half (a version 2 Initial after
          the server's CRYPTO frame in version 1 is dropped unopened). The in-memory link of the earlier version tests
          delivered both datagrams before the server sent anything, which hid it.
        - *The tests' harness, after part 1's CI run* (48292673837): a timing test raced a loaded runner (its pieces
          now timed from the moment the script took the request), and its failure crashed the whole test process - the
          test's `AsmClient` freed under a send still waiting on another thread; `AsmClient.Dispose` now waits for the
          calls in it. The scripted server parsed each request's octets again on every datagram (quadratic: a 2 MiB
          upload took seconds); and a test that measures the whole process's `malloc` runs in the serial collection.
        - *Found by part 2's suite:* a server that started on the port of one still in its stop's grace joined that
          one's UDP group, and a share of its new clients' handshakes went unanswered (the decision log's 2026-12-09
          row: the first worker's UDP socket now probes the port; `QuicServerTests.RefusesThePortOfAServerStillStopping`
          and `RefusesAPortAnotherServersUdpGroupHolds`).
        - *The HTTP/3 upload stall, found:* the deadlock of a receiver's full reassembly pool and the PTO's reclaim of
          the oldest packets (the decision log's second 2026-12-09 row): the probes now carry each stream's head of line
          from the second timeout in a row; `QuicRecoveryTests.ProbesTheHeadOfLineFromTheSecondTimeout`, and the
          white-box diagnostics that found it kept for the next stall (`QuicLoss.Describe`, `Pool`, `Sends`;
          `H3ScriptServer.Describe`).
   10. **The flagship:** the batched paths measured and tuned against our HTTP/2 over TLS. In parts: 10a the measure
      and the per-packet hints, 10b the pacer's burst limit (the owner's decision, measured), 10c the batched seal (the
      transport's approved shape: "header protection and the AEADs a burst at a time"), 10d a bulk path for full packets
      of one stream if the profile says it pays, 10e RFC 9001 9.5's length-oblivious open (RFC9001-9.5-1, a MUST: step
      2's residual, which no test names yet), 10f HPACK's vector compare (7d's note), 10g the numbers, one core and four.
      - **10a, the measure and the per-packet hints** (2026-12-09).
        - *The measure:* `benchmarks/flagship.sh` - one tree's quicbench server serving HTTP/2 over TLS and HTTP/3 from
          one process (`QUICBENCH_TLS=1`), h2load and quicbench's own HTTP/3 load (`QUICBENCH_GRO=1`: the load reads a GSO
          train whole, as TCP's receiving is coalesced), the server's CPU per octet of the answers, two servers as the
          A/A; the h3/h2 ratio within one server is the flagship's figure. `benchmarks/flagship-ab.sh` - two trees' servers
          in PAIRS of fresh processes, the builds trading slots pair to pair, each couple's geometric mean the verdict:
          one process is no proof - two servers of the same build measured 9-10% apart by slot (A/A runs: B/A 1.095 and
          1.098 for one pair), as `bench.sh`'s in-process A/B found for routines; with the pairs, the calm machine's A/A
          gave couples of 1.014 and 1.023. `LOADS=own` loads each server with its own build's receiver (a receiver's
          change, an ACK rate say, runs nowhere else); `WARMUP` was tried and is no cure for the slot.
        - *What it found first* (89e6b5eb, before any change): large answers cost HTTP/3 4.8 times HTTP/2's CPU an octet
          (2.35-2.58 against 0.49-0.54 ns), small ones 0.94-0.97 (requests are at parity); the system time 6-7 times
          HTTP/2's - a GSO train of ten datagrams a `sendmsg`, the load's wake charged to the sender on loopback - and
          the user time three times, callgrind's 6.74 instructions an octet (h2's 4.4): AES-GCM, the copies, and about
          2,400 instructions of bookkeeping a packet, the connection IDs' two scans the largest item.
        - *The hints* (quic_cid.asm, quic_flow.asm): `.ids_owed`, set beside every OI_OWED and PI_RETIRE (six sites,
          all in quic_cid.asm) and cleared by the scan that finds none, lets `ha_quic_ids_wants` and `ha_quic_ids_out`
          answer at once instead of walking both tables a packet; `ha_quic_flow_out` skips the six control-frame tests
          when `.conn_owed` is 0. No packet changes; callgrind counted 6.74 instructions an octet before and 6.52 after
          (-3.3%), and the time A/B found no difference beyond its noise (couples 1.068 and 0.974).
      - **10b, the pacer's burst limit** (2026-12-10): the owner's pick of four measured options - bursts pass the
        initial window only on a path under 1 ms of smoothed RTT (`qc_bucket`), the decision log's 2026-12-10 row has the
        numbers. `QuicNetGrid`'s `burst` set is the simulator's half of the evidence (run per library: one built with
        each rule). Tests: `QuicCongestionTests.BurstsATrainOnlyOnAPathUnderAMillisecond` (an 800 us path: 54 datagrams
        at once; 1.2 ms: ten), `GatesTheTrainAtOneMillisecondOfSmoothedRtt` (999 us and 1,000 us on one connection);
        `PacesOnARoundTripOfNoTime` now names the train's fill (5 us at its window) where the initial window's took 1.
        The ACK rate was measured beside it and stays RFC 9000's (the decision log's row).
      - **10c, the batched seal - its header protection half** (2026-12-10): the send call's 1-RTT packets are sealed
        but for their header protection and masked in passes at the call's end (the decision log's row);
        `httpasm_quic_seals` gives callers a burst at a time. Measured first, as a bound (`sealbench.c`, scratch, on the
        build's own routines): of a 1,445-octet packet's seal, the AEAD is 95.2%, the mask 4.8%; a masks pass makes the
        masks 1% - so the AEAD's fixed part (its J0 block, a 16-block tail step, the frame's wipe: about 40% of a seal of
        this size) is the other half's to take, a GCM over the burst in one pass, measured before it is kept. With 10a's
        hints, callgrind counts 6.714 instructions an HTTP/3 octet at 7b81fd90 and 6.379 with both (-5.0%). Tests:
        `QuicProtectTests` (every count from 0 to 20 and 63 to 130, every suite and version, octet for octet the single
        seals; a bad item refuses the whole burst; AES-GCM's limit for the burst as a whole; struct id 96),
        `QuicCongestionTests.MasksEveryPacketOfACallPastItsListsLength` (a call of more than 64 packets: the list masked
        mid-call and at its end, every packet opened); `tests/native/tiers.c` (bursts of 0 to 70 at every tier),
        `ct.c` (a burst of secret payloads), `stack.c` (66 packets: two passes).
      - *Mutation testing of 10a-c* (27 mutants, on 0ee1be11 in a worktree of its own: the hint's six sites and both
        its early exits, the control frames' exit, the gate's branch, boundary, cap, floor and both callers, the
        batched seal's checks, limit, count, gather and pass size, the send call's list, flush and its end): 26 caught,
        1 equivalent (S1: a 1-RTT packet sealed whole as well - the same octets; said beside its code). Two needed a
        test written for them: I2 (the hint beside an ID retired as it arrives, below the Retire Prior To taken -
        `QuicIdTests.RetiresAtOnceAnIdBelowRetirePriorToWhenNothingElseIsOwed`: its frame alone, nothing else owed) and
        B5 (the gate's floor of the initial window - `QuicCongestionTests.KeepsTheInitialWindowAsTheBucketsLeastOnAFastPath`:
        a two-datagram window on a 900 us path, where 1 ms of the rate is under the initial window); I4 and I5 (an ID
        frame owed again after a loss) were caught by `QuicRecoveryTests` once it judged them.
      - **10c, the other half - the AEAD's fixed part** (2026-12-10). Measured first (`gcmcurve.c`, scratch: one
        `httpasm_aes_gcm_seal` with 11 octets of AAD at each of 21 lengths, v3, one core, a least-squares line through
        the lengths from 256 up): 0.0908 ns an octet plus 54.6 ns a call. A 1,445-octet QUIC packet paid 204 ns where
        its octets alone are 131, and its last 165 octets 45 ns where a whole step of 256 costs 23: the ends of a call,
        not a burst's want of sharing, were most of the fixed part. The ends of both carry-less drivers changed
        (`gcm_crypt_vaes`, `gcm_crypt_ni`: TLS's records and QUIC's packets alike):
        - one GHASH batch where three reductions ran in a row: the lengths block lies right after the tail's blocks in
          the frame, and when no full step comes (a text under 256 octets, 128 for AES-NI) the AAD's last block waits
          right before them - the three go through GHASH together, one reduction's latency;
        - a seal's last full step is hashed during the tail's counter-mode rounds (the steps leave it, as each hashes
          the one before), where it ran alone afterwards, sixteen blocks one at a time; with no tail, in YMM pairs
          (`gcm_ghash_vy`, 10e's);
        - the tail's ciphertext is hashed from the buffer it was made in, its last block's octets past it (keystream
          over the zeros) masked off, where the buffer was zeroed again and the ciphertext copied back into it.

        | seal, ns (v3, VAES; `gcmcurve.c`) | 16 | 64 | 192 | 256 | 257 | 1,200 | 1,445 | 4,096 |
        |---|---:|---:|---:|---:|---:|---:|---:|---:|
        | before | 64.6 | 68.2 | 75.9 | 65.6 | 97.2 | 175.3 | 204.0 | 417.9 |
        | after | 40.5 | 40.3 | 47.8 | 56.7 | 70.2 | 145.2 | 171.0 | 414.0 |

        open (v3): 16 octets 55.9 to 36.4, 64: 58.6 to 40.8, 1,200: 162.1 to 151.3, 1,445: 190.2 to 175.4, the
        multiples of 256 unchanged. AES-NI (v2): seal 16 octets 61.7 to 51.1, 192: 97.4 to 81.9, 1,445: 343.1 to
        311.5; open 16: 66.1 to 50.3, 1,445: 320.7 to 310.6. At the multiples of 128 AES-NI's open measured 2-3 ns
        slower in this build (128: 64.5 to 67.0, 512: 132.5 to 134.5) where the old and new code do the same work there
        (no tail: the lengths block alone): the step loop's address moved (`.open_steps` 21 to 15 modulo 64), and no
        `bench.sh` row shows it. `bench.sh ab 83eed0d5` (three processes, OpenSSL 3.5.9 beside): `quic/seal_aes128`
        1.48x at 50 octets (120.7 to 81.4 ns at v3) and 1.11-1.12x at 1,200, at v2 1.50x and 1.07x; `quic/open_aes128`
        (the step-by-step open) 1.37-1.38x and 1.04x, at v2 1.31-1.34x and 1.04x; `rivals/aes_128_gcm_seal` 1.64-1.73x
        at 64 octets, `aes_128_gcm_open` 1.42-1.45x, `aes_256_gcm_seal` at 1 KiB 1.04x, `tiers/aes_128_gcm_seal` at
        1 KiB 1.04x at v3 - every other row no difference: 16 KiB, v1 (its driver untouched), and the controls whose
        code did not change (`quic/open_ct_aes128`, `quic/hp_mask_aes128`). The new line: 0.0925 ns an octet plus 39.4
        ns a call. A GCM over a whole burst (one pass over many packets' blocks) could still share the wipe,
        `vzeroall` and the J0 blocks between packets - the rest of those 39.4 ns, perhaps 10 a packet - for a driver of
        its own beside TLS's: measured, not built. *Proof:* the whole suite at v3, the AES-GCM, TLS, QUIC and HTTP/3
        classes at v2 and v1 (`AesGcmTests.MatchesDotNetAndRefusesForgeries`: .NET's AesGcm on 3,000 random keys, AAD
        of 0 to 300 octets on both sides of 16 and 128, texts of 0 to 2,100 octets, in place too, forgeries refused),
        `tiers.c`, `ct.c` (both drivers' AES-NI form under memcheck), the TLS and QUIC record fuzzers' corpora replayed.
        *Mutation testing* (18 mutants on d804651c with the change, in a worktree of its own: each driver's batch start
        and count, the AAD's wait threshold and its clearing, the stitched last step, the partial block's mask, the
        lengths block's place, the seal's last step without a tail, open's batch - VAES's judged at v3, AES-NI's at
        v2): all 18 caught, every one by `MatchesDotNetAndRefusesForgeries`.
      - **10e, the length-oblivious open** (2026-12-10; RFC9001-9.5-1, a MUST, step 2's residual): the receive path
        (quic_recv.asm) takes `httpasm_quic_unprotect_ct` and `httpasm_quic_open_ct`, and from the header protection's
        mask to the tag's verdict no branch, address or count follows the packet number's length or value.
        - *How:* `_unprotect_ct` is `_unprotect` without its declassification: the number's length stays secret and is
          handed over. `_open_ct` (quic_protect.asm) saves the tag; moves the ciphertext to where the longest number
          leaves it, pn_offset + 4 (`ha_quic_ct_move`: the shift by s = length - 1 made in registers - pshufb under masks
          from s at v2 and v3, two blocks a step in YMM at v3; v1's four candidates under masks - every load, store and
          count the longest number's, the s octets after the ciphertext zeroed, a block's second input carried in a
          register: a reload overlaps the store just made, which the CPU cannot forward); checks the tag with every
          count h0's (pn_offset + 1) and c_hi's (length - 16 - h0), the associated data's last one or two blocks and the
          ciphertext's last hashed whatever s is and kept or dropped by a mask, the lengths block from s
          (`ha_gcm_verify_ct`: three tiers - v3's bulk sixteen blocks a reduction in YMM pairs from the VAES driver's own
          GHASH steps, CLMUL's, v1's; `ha_chacha20_poly1305_verify_ct`); and only after a tag that verified decrypts
          the region over its public length (`ha_gcm_ctr`: GCM's counter mode alone, a routine per tier from each
          driver's own step; ChaCha20 from counter 1, its first 64 octets from block 1, which the verifier made beside
          the one-time key - `ha_chacha20_ct_decrypt`), makes the payload's length public and zeroes the s octets after
          it again. No unauthenticated plaintext is ever written; a refused packet's region is zeroed and counted
          (RFC 9001 6.6). Frames are read at pn_offset + 4 whatever the length.
        - *Measured part by part* (`partbench.c`, scratch: each part alone on the build's own routines, v3, one core, a
          1-RTT packet with an 8-octet DCID and a 2-octet number, ns, the packet's copy subtracted), each lever found by
          the measurement before it:

          | 1,200-octet payload | AES-128-GCM | ChaCha20-Poly1305 |
          |---|---:|---:|
          | the step-by-step pair (`_unprotect`, `_open`) | 223 | 1,032 |
          | the first form, whole (`bench.sh`'s row, the copy in it) | 1,012 | 2,069 |
          | ... the move reloading a block the store before it overlaps: carried in a register | 454 | 1,411 |
          | ... the tag check's GHASH in YMM pairs (v3), no table copied: 178 to 126 ns | | |
          | ... GCM's counter mode alone (`ha_gcm_ctr`) for `seal`'s with its tag discarded: 174 to 82 ns | 304 | |
          | ... ChaCha20's blocks 0 and 1 side by side (the one-time key's own call, 140 ns, gone) | | 1,357 |
          | ... the move two blocks a step in YMM (v3): 66 to 46 ns | 282 | 1,333 |
          | ... Poly1305 four blocks a step in AVX2 over the ciphertext's bulk (v3, `cp_blocks_avx2`): the verifier 575 to 403 ns | | 1,171 |

          At 50 octets: AES-128-GCM 133 against 105, ChaCha20-Poly1305 358 against 337 (its decryption is now a 10 ns
          xor with the verifier's block 1). `bench.sh`'s rows (`quic/open_ct_*`, new; 41 rounds, one core, the copy in
          each call; benchmarks/README.md): AES-128-GCM at v3 133 ns against the step-by-step 118 at 50 octets and 302
          against 249 at 1,200, OpenSSL 3.5.9's open 173 and 378; ChaCha20-Poly1305 384 against 365 and 1,466 against
          1,149, OpenSSL's 561 and 1,415. What was left at ChaCha20's 1,200 octets was Poly1305's own pass, latency bound
          at about 16 cycles a block: the verifier cannot hide it under ChaCha20's rounds as the stitched open does (it
          decrypts nothing before the verdict), and its 75 blocks were about 400 of its 575 ns.
        - *Poly1305 four blocks a step (v3):* the ciphertext's bulk goes through `cp_blocks_avx2`
          (chacha20_poly1305.asm; OpenSSL's arrangement, by Andy Polyakov: five 26-bit limbs a 64-bit lane, `vpmuludq`,
          the lazy carry in two interleaved chains, every lane multiplied by r^4 and the last group by r^4, r^2, r^3 and
          r - its lanes hold a group's blocks 0, 2, 1, 3, the order two plain loads and `vpunpck[lh]qdq` leave them in;
          r^2 to r^4 made by the scalar multiplication over a block of zeros, the first count mod 4 blocks through the
          scalar loop while that chain is in flight; the lanes' sums folded back into the scalar h, so the masked
          blocks and the lengths follow as before). About 7.5 cycles a block against 15.4: the verifier 575 to 403 ns,
          the pair 1,333 to 1,171 (the table's last row). Its threshold by measurement (`thresh.c`, scratch: the
          verifier alone at each count, a build with each threshold, three rounds, v3, one core): the scalar loop wins
          at 8 blocks (220 ns against 230), the two tie at 12 (241), the vector pass wins from 14 (243 against 251; 32
          blocks: 295 against 348) - CPV_MIN = 12. `bench.sh ab 83eed0d5` (three processes, each build at every tier
          interleaved in each, OpenSSL 3.5.9 beside): `quic/open_ct_chacha20` at 1,200 octets 1.154x, 1.158x and 1.148x
          faster at v3 (1,463 to 1,267 ns; the step-by-step open 1,144, OpenSSL's 1,412) and at v4; no difference at 50
          octets (3 blocks: the scalar loop), at v1 and v2, nor in the step-by-step open (the control: its code is
          untouched). Its bounds: a limb of h plus a block's stays below 2^28, inside
          `vpmuludq`'s 32 bits, every lane's sums below 2^58 and four lanes' below 2^60; r's powers are partially reduced
          (their top limb up to 2^27). Now left at 1,200 octets: ChaCha20's decryption (588 of the pair's ns: 1,136
          octets from counter 2), the one-time key's block (a block's chain of rounds, about 130 ns - as header
          protection's mask) and the vector pass's about 225 (the verifier less its other parts: 575 less the scalar
          loop's 75 x 5.3); the step-by-step open's stitched pass does the first and the last in one. At v1 the AES-GCM pair pays the bitsliced key schedule twice (E_K(J0) in the check, the counter
          mode after it: 2,090 ns against 1,515 at 50 octets); one batch for both, its keystream kept as ChaCha20's
          block 1 is, is v1's lever.
        - *Found on the way* (the fuzzers' replays, every tier compared): a frame type cut short (a two-octet type's
          first octet at the payload's end) left `httpasm_quic_frame_read`'s view type unwritten, and the connection put
          what the stack held there into its CONNECTION_CLOSE - 4 octets of whatever an earlier call left, sent to the
          peer. The quic_conn fuzzer's tiers disagreed on one corpus input once the open's tiers left different contents
          there. The reader's fresh view now zeroes the type too: 0, RFC 9000 19.19's frame type for an unknown one
          (`QuicFrameTests.LeavesTheTypeZeroWhenItIsCutShort`, a view filled with 0xA5 first - it failed without the fix;
          `QuicConnRulesTests.ClosesOnAFrameAnInitialMayNotCarry`'s new case).
        - *Proof:* `QuicProtectTests.OpensWithNothingFollowingTheNumbersLength` (both pairs from copies of random packets
          of every suite and version, either header form, offsets 1 to 80, numbers of 1 to 4 octets, payloads 0 to 300
          and around each multiple of 256: the same header, number, length and plaintext, the s octets after the
          payload zeros, the tag's last 13 octets and the next packet untouched), `RefusesWithNothingFollowingTheNumbersLength`
          (a bit flipped in the payload, the tag or the protected length bits: -1, the region zeros, a forgery counted),
          `UnprotectsAsTheStepByStepCallWithTheLengthKept`, `OpensChaCha20CiphertextsOfAllZerosAndAllOnes` (ciphertexts at
          Poly1305's extremes - each plaintext the keystream or its complement, so the seal writes all zeros or all ones
          - for every count of blocks from 0 to 94: the AVX2 pass's largest limbs, which random texts never come near)
          - each at v3, v2 and v1, and the whole suite with the receive path on the pair; `tests/native/ct.c` (memcheck:
          nothing declassified from the unmasking to the verdict, offsets reaching every public branch of the
          verifiers, forged payloads and length bits, payloads of 100 and 300 octets - the AVX2 pass's 18 blocks among
          them; v1, v2 and v3 - each verifier's every tier); `tiers.c` (the pair at every tier, the packet's last octet
          against a guard page: no read past it); `stack.c` (AES-GCM's pair 3,072 octets deep at v1 and 1,624 at the
          best tier, ChaCha20-Poly1305's 1,752 and 1,872 - unchanged by the AVX2 pass's 640-octet table: the decryption's
          ChaCha20 frames go deeper; the whole server's deepest unchanged); `tests/fuzz/quic_protect.c` (the pair beside
          the step-by-step one on hostile and sealed packets, against an inaccessible page: 15.6 million inputs in 10
          minutes, no finding), every QUIC fuzzer's corpus replayed.
        - *Mutation testing* (45 mutants on e0a3efe4 in a worktree of its own: the move's counts, masks and each
          tier's carry, unprotect's length, open's s, c_hi, refusal and re-zeroing, both verifiers' masks, gates,
          selects and lengths, the YMM bulk's stride and count, J0, each counter mode's first counter, stride and tail,
          ChaCha20's pair and decryption, the receive path's payload place and number length; code a single tier runs
          judged at that tier): all 45 caught, two by checks written for them. M10 (the move's tail buffer left
          unzeroed) survived every test because earlier calls' wipes left zeros where it sits -
          `QuicProtectTests.OpensWhateverTheStackHeld` fills the stack with 0xA5 by managed recursion right before the
          open. G11 (the YMM verifier's accumulator left unset) survived because earlier calls (GCM's drivers end with
          vzeroall) left xmm14 zero - `tests/native/tiers.c` now enters the pair with every vector register dirty
          (`dirty_vectors`), which no C# test can do. The AVX2 pass's own round (17 mutants on 83eed0d5 with it, judged
          by `QuicProtectTests` at v3, then `tiers.c`: a power's lane, R4's bits 128-130, the head's count, a block's
          2^128, a limb's shift, a product's multiplier, the stride, the lazy carry's times 5 and its last carry, the
          mask never loaded, one group too many, the last group by r^4, a lane left out of the sums, a split of the
          sums, a carry of the fold, the fold, h's bits 128-130): all 17 caught by `QuicProtectTests` at v3, the random
          texts' theories with them; `OpensChaCha20CiphertextsOfAllZerosAndAllOnes` failed for 16 - not for limb 3's
          shift by 15 instead of 14, which texts of all zeros or all ones cannot show (every limb the same either way).
          Not run, equivalent by construction: the threshold and the tier of the hook (the same tag, only the time
          moves) and the wipes.
      - **10f, the table compares** (2026-12-10; step 7d's note): HPACK's and QPACK's encoders compared a field's name
        and value with each table entry's of the same length by `repe cmpsb` - microcoded, a start-up of tens of cycles
        and a cycle or two an octet. `ha_octets_equal` (hpack/hpack.asm, the six call sites in hpack.asm and
        qpack.asm) gives the same flags eight octets a compare: qwords, the last one overlapping the qword before it,
        two dwords - the first four and the last four - under eight, octet by octet under four, nothing read before
        either start or past either end. Not a vector compare: a header field's name or value is short (the date's 29
        octets: four qword compares), so a few scalar loads, with no vector register to save, are the measure's
        candidate. It stops at the first qword that differs, as `repe cmpsb` stops at the first octet; the octets it
        compares are not the library's secrets in time (sensitive fields are never indexed, so never compared: RFC
        7541 7.1.3). Measured first on `parsers/hpack_encode/browser request's 18 fields`, the suite's case: no
        difference (0.996-1.004x) - its fields are NO_INDEX, so the dynamic table stays empty and the compares it
        reaches are a few static entries'. The compares' own case is an answer's fields in the dynamic table: a new
        case, `parsers/hpack_encode/an answer's 7 fields, indexed` (:status, date, content-type, server, cache-control,
        vary, content-encoding; each call finds every field there): `bench.sh ab 124fdda6`, three processes, 1.218x,
        1.237x, 1.209x faster at the best tier (104.7 to 86.4 ns a block), 1.064-1.088x at v1; the browser case no
        difference. *Proof:* `HpackTests.MatchesTableEntriesOctetForOctetAtEveryLength` and
        `QpackEncoderTests.MatchesTableEntriesOctetForOctetAtEveryLength` (lengths 1 to 3, 4 to 7, exactly 8 and 16,
        and the ones that end in an overlap: the same field found again - one octet, or no new insertion - and one
        octet off at the start, the middle or the end not taken for it, the first then found behind the new entry), the
        whole suite at v3, HPACK, QPACK, HTTP/2 and HTTP/3 at v1, the corpora of hpack, hpack_nghttp2, qpack,
        qpack_nghttp3, h2_request and h3_request replayed. *Mutation testing* (on 124fdda6 with the change, in a
        worktree of its own, judged by `HpackTests` and `QpackEncoderTests` at v3): the first round's nine - the stride,
        the exact end's exit, the loop's condition, the last qword's place, the first dword's compare, the last dword's
        place, the empty case, the octet loop's count, QPACK's value compare given the name's length - caught six; Q2
        (the exact end's exit removed) and Q3 (exactly 8 left taking the overlapping compare) are equivalent - the
        overlapping compare reads the same qword and answers the same - and are said beside the code; Q7 (the empty case
        sent into the octet loop, which then read on past both strings) survived because a missed match costs only a
        literal: the tests now ask both tables for an empty value's index (HPACK's static user-agent, 58; each dynamic
        table's own entry). The second round - Q2b (16 octets struck off a step), Q3b (the loop taken with 7 left) and
        Q7 - caught all three.
      - **10d, the bulk path - measured, not built** (2026-12-10): the profile it waited on (callgrind, the HTTP/3
        server answering 1 MiB answers, 24 s of load, scratch `profile-tree.sh` and `profile-top.sh` on 90c7e71f: 6.28
        instructions an octet, 151 thousand packets). Under valgrind the AEAD runs AES-NI's driver and `rep movsb` counts
        an instruction an octet, so its share overstates both: `gcm_crypt_ni` 40.7%, the stream data's copy into
        packets (`ha_quic_flow_out`'s) 17.4%, the answer body's copy (`h3_answer`) 15.9%. The rest, about 2,100
        instructions a packet, is the bookkeeping a bulk path would cut - and it is spread over some seventy routines,
        none above 234 a packet: `ha_quic_packet_out` 234, `ha_quic_flow_out` 158, `ha_quic_datagram_out` 124,
        `ha_quic_wants` 103, `ha_quic_ack_in` 84, `httpasm_quic_send` 76, `ha_quic_flow_wants` 63, `ha_quic_sent` 58,
        the header protection's two 104, then many under 40 (the loss timers, the paths, the IDs, the varints). A path
        for consecutive full packets of one stream could skip the general selection - `ha_quic_wants`,
        `ha_quic_datagram_out`, `ha_quic_packet_out` and `ha_quic_flow_out`'s choices, about 680 a packet, some 7.6% of
        the instructions an octet - at the price of a second send path every rule of the first must hold for (the loss
        records, the pacer's bucket, the window's flight, ECN, the key phase, a path's limits, the packet number's
        length). Not taken in M4: the measured ceiling is below the price; the hints of 10a (-3.3%) were the shape that
        paid for that profile, and the same kind - each routine's own work cut - stays open.
      - **10g, the numbers** (2026-12-10, 90c7e71f: step 10 whole): `flagship.sh`, QUICBENCH_GRO=1, the load on CPUs
        8-15, 3 rounds of 10 s, two servers of the build (s1, s2: the A/A), medians; the host's Windows side at about
        30% (other sessions), so the figures carry that load as the 10b row's calm window did not. Server CPU, ns an
        octet of the answers (user, system):

        | | HTTP/2 over TLS | HTTP/3 | h3/h2 an octet | h3/h2 a request |
        |---|---:|---:|---:|---:|
        | large (1 MiB), four workers on CPUs 0-3 | 0.469, 0.456 (0.29, 0.17) | 0.881, 0.906 (0.59-0.62, 0.28) | 1.878, 1.987 | |
        | large, one worker on CPU 0 | 0.393, 0.395 (0.24-0.25, 0.14-0.15) | 0.795, 0.798 (0.52-0.54, 0.28) | 2.023, 2.020 | |
        | small (13 octets), four workers | 128.7-134.9 ns a request octet | 34.4-34.9 | | 0.943, 1.000 |
        | small, one worker | 1.22-1.23 µs a request | 1.49-1.51 µs | | 1.221, 1.228 |

        Step 10 took large answers' h3/h2 from 4.8 (89e6b5eb, before it) to about 2: the pacer's trains (10b) were most
        of it, the hints, the masks pass, the AEAD's ends and the length-oblivious open's levers the rest. The goal -
        HTTP/3 at or below HTTP/2 over TLS's CPU an octet - is not reached: both halves are about twice TCP's, the
        system half (0.28 against 0.14-0.18: UDP's segments through the kernel, and on loopback the load's receiving
        charged to the sender) and the user half (0.52-0.62 against 0.24-0.29: about 2,100 instructions of
        bookkeeping a 1,445-octet packet, 10d's profile, and an AEAD call's 39 ns where TLS pays it a 16 KiB record).
        Small answers are at parity per request on four workers and 1.22x on one. Step 11's AF_XDP is the system
        half's lever; 10d's measured bulk path, the user half's.
   11. **AF_XDP:** the opt-in path - measured in a VM of its own on worker2 (the decision log's 2026-12-10 rows, the
       owner's picks: no worker has a spare port with native XDP, and this PC's WSL2 kernel has no AF_XDP), tested in CI
       on a veth pair.
      - **Measured before it was written** (2026-12-10, VM 920; a C prototype, scratch `xdpbench.c`, between two
        namespaces over veth, 8 s a run, two rounds): veth and the VM's virtio-net both refuse `XDP_ZEROCOPY`
        (EOPNOTSUPP), so AF_XDP ran in copy mode - a kernel buffer for every frame.

        | | the kernel's UDP | AF_XDP, copy mode | |
        |---|---:|---:|---|
        | send 1,400-octet datagrams: the sender's CPU an octet | 0.22 ns (GSO trains) | 1.22 ns | 5.5x |
        | send: the machine's CPU an octet (sender and sink) | 0.31 ns | 1.97 ns | 6.3x |
        | send rate, one core | 4,390-4,470 MB/s | 810-820 MB/s | 0.18x |
        | receive 64-octet datagrams: the receiver's CPU each | 1.21 us (GRO or not) | 1.09-1.10 us | -10% |
        | receive: the machine's CPU each | 3.24-3.30 us | 2.94-2.97 us | -9% |

        GSO's trains are the send side's win, and copy mode loses them; zero-copy needs a driver that has it (`mlx5`,
        `ice`, `i40e`) on a spare port with a peer, which no machine here has.
      - **The owner's pick, shown these numbers as pages** (measured and not built; receive only; all of it for
        zero-copy NICs): "All, for zero-copy NICs" - the whole datapath, opt-in, refusing a NIC without zero-copy;
        tested here in copy mode behind a test-only switch; its speed unmeasured until a zero-copy NIC exists, and
        nothing claimed for it.
      - **In four parts.** 11a the frame codec (below). 11b `xdp.asm`: the XDP program (raw eBPF, written by the
        library as the steering program is: the frames of the server's UDP port that the codec takes - IPv4 without
        options and not a fragment, IPv6 with UDP next - to the AF_XDP socket of the queue they came on, every other
        frame to the kernel), an AF_XDP socket and UMEM a worker on the queue of its index, zero-copy asked for and a
        NIC without it refused, every frame read into the QUIC driver (another worker's datagram handed over as the
        driver hands strays, copied), every datagram sent built into a frame for the MAC its peer's frames came from,
        the kernel's UDP sockets kept beside it (the frames the program leaves them, a peer whose MAC is not known
        yet). 11c the privileged tests (two namespaces over veth, in VM 920 and on CI's runners with sudo, copy mode
        behind the test-only switch). 11d copy mode's measure, documented; nothing claimed.
      - **11a, the frame codec** (2026-12-10; `net/xdp_frame.asm`: `httpasm_xdp_frame_parse` and
        `httpasm_xdp_frame_build`, struct id 97 `httpasm_xdp_frame_view`): an Ethernet frame carrying a UDP datagram
        over IPv4 or IPv6, read with every length, address and checksum checked, or its headers written with both
        checksums - the kernel's IP and UDP work, which AF_XDP leaves to the program that owns the frames. Sans-I/O, in
        the core, as every codec is.
        - **What it takes** is what the kernel would deliver to a UDP socket, narrowed to what 11b's XDP program hands
          over: untagged Ethernet II; IPv4 without options (IHL 5) and not a fragment, its header checksum holding; IPv6
          with UDP as the next header. Read against Linux's own receive path (`ip_rcv`, `__udp4_lib_rcv`, `ipv6_rcv`,
          `__udp6_lib_rcv`), the first draft changed three rules: a UDP length shorter than the IP payload is taken, as
          the kernel takes it (it trims the surplus: UDP options' area); what the kernel drops as a martian before any
          socket sees it is refused (IPv4's 0/8, 127/8, 224/4 and 255.255.255.255 sources; IPv6's multicast source and
          ::1) - AF_XDP passes the kernel's IP layer by, so those drops are the codec's now - and so is what no server
          answers from or to (IPv4's multicast and broadcast destinations, IPv6's multicast destinations, :: and
          ::ffff:0:0/96 either way); IPv4 options are left to the kernel rather than skipped (source routing among
          them). A subnet's directed broadcast looks unicast without the interface's prefix: the datapath checks the
          destination is one of its own.
        - **The checksum** (RFC 1071) is summed as little-endian qwords, every carry added back, 32 octets a step: RFC
          1071 2(B)'s byte-order independence makes that the byte-swapped sum, so folded, complemented and stored
          little-endian it lands in network order.
        - **Tested:** `XdpFrameTests` (164 cases). Fourteen frames Linux 6.12's own UDP stack built in VM 920 (both
          families, every ECN mark, odd lengths, an IPv4 datagram sent without a checksum, two whose checksums computed
          to 0 - `tests/HttpAsm.Tests/data/xdp/`, with the scripts that made them) read to what their senders sent, and
          built again to the kernel's octets but for IPv4's identification and IPv6's flow label (ours 0): every UDP
          checksum is the kernel's. A model written from RFC 791, 768, 8200 and 1071 at every payload length from 0 to
          300 octets and at the largest datagrams (65,507 and 65,527 octets). 66 refusals, one rule at a time, each
          frame otherwise sound with its checksums fixed after the change - where a rule could hide behind a checksum
          (a UDP length under 8, IPv6's zero checksum) the datagram is solved so its sum checks. 41 near misses the
          kernel takes. Every prefix of a frame, and frames too short whose own lengths say they fit, against a guard
          page. The fuzzer `xdp_frame` holds the parser to a C reference of its own and builds every frame it takes
          back (14.4 million inputs in two minutes, no finding; 77 inputs kept). Coverage: every block and branch edge
          (22 and 106). Mutation: 80 mutants (the sum's steps, tails and carries, the fold, every address rule, every
          length and protocol check, the view's fields, every header field the builder writes), 78 caught by
          `XdpFrameTests` alone; the two left are equivalent - the view's last qword (the payload's place and length)
          is written only once a frame is taken, so neither its clear at the start nor its wipe at a refusal can be
          missed - and the code says so beside both.
        - **Measured** (`quic/xdp_frame_*`, a 1,200-octet payload, one core, 41 rounds; benchmarks/README.md): a read
          60 ns in either family (20 octets a ns: the sum over the datagram is nearly all of it), a build 88.5 ns over
          IPv4 and 78.8 over IPv6 - its checksums read back as qwords the header fields it has just stored as dwords
          and words, which the store buffer cannot forward (three such loads over IPv4, one over IPv6).
        - **Its second part, the same day:** the builder sums its checksums from the registers that write the headers -
          IPv4's header as it is written, UDP's ports and length from their registers, the IPv6 addresses as they are
          copied - and reads only the payload. A/B against 11a (`bench.sh ab`, three processes): 88.5 to 56.4 ns over
          IPv4 and 78.8 to 55.2 over IPv6 (fastest; 1.57x and 1.43x), the old builder slower in every process, the
          parser's rows (unchanged) noise. The frames are the same octet for octet. A new test forces the sums' rare
          carries (random addresses meet one about once in 2^32 datagrams): IPv6 addresses whose qwords sum to the
          edge of 2^64, one of them solved so the builder's very last add is the one that carries. Mutation: 32 mutants
          of the new builder (each word it sums, each carry, the payload's start and length, the complement, the
          all-ones rule, and 11a's builder mutants on the text it kept), all caught - the three that drop a carry only
          by the forced carries.
        - **Its third part:** IPv6's flow label. The connection keys one per path for RFC 9000 9.7's SHOULD
          (`httpasm_quic_burst.flow_label`, 4c); the kernel's UDP path leaves the label to the kernel, which draws its
          own, but on AF_XDP the server writes the header, so the builder takes the label as a seventh argument (its low
          20 bits; IPv4 ignores it) - an API change before any release. The kernel's IPv6 frames are now rebuilt whole,
          the labels the kernel drew included; 8 cases more (176), 7 mutants all caught, and no measurable cost (`bench.sh ab`, three processes: noise).
      - **11b, the datapath** (2026-12-10; `xdp.asm`, `net/xdp_program.asm`, and the driver's, the UDP send path's and
        the server's parts; `httpasm_server_options.xdp_ifindex`, `HTTPASM_SERVER_XDP_COPY`, `httpasm_server_xdp_stats`
        with struct id 98, `httpasm_xdp_program`). Each start, once every UDP socket is bound: the interface's name, MAC
        and queues (`ETHTOOL_GCHANNELS`: the queues both directions have, the workers' count at most); AF_XDP itself
        probed; the neighbour table; the XSKMAP; the program loaded (`BPF_PROG_LOAD`, its name `httpasm_xdp`); each
        worker's socket on the queue of its index (a UMEM of 2,048-octet frames, 1,024 to receive and 1,024 to send;
        four rings of 1,024; bound with `XDP_ZEROCOPY | XDP_USE_NEED_WAKEUP`, copy mode only under the test flag) and its
        map entry; then the program attached through a BPF link in the driver's own mode, last, so frames reach the
        sockets only once every one is in the map; the stop undoes it all, the link first. Linux 5.9 or later.
        - **Built otherwise than planned, four times, each found by a test:**
          - *A connection is the worker's whose queue its first Initial came on* (`QD_XSK_BIT`: an Initial off an
            AF_XDP socket's ring starts its connection where it came, whatever its client-chosen ID names), not the
            worker its ID names with every datagram handed over. The first VM run, 8 workers on 4 queues: a connection
            named past the queues answered through the kernel's UDP (a worker there has no socket), and on 4 workers
            three datagrams in four were copied from worker to worker. The NIC's hash keeps a flow on one queue, so
            only a peer that moves is handed over now; `handed` counts them (0 in every case but `strays`).
          - *The program takes only the server's own addresses.* Planned as the codec's port filter alone; but a host
            that forwards - a router, a container host - sees others' datagrams to the port, and the datapath would
            have answered them from those hosts' addresses. The program compares each frame's destination with the
            address the server listens on (43 instructions where 33 were; `BPF_JMP32`'s 32-bit compares, since a
            64-bit compare sign-extends its constant and an address whose load has its top bit set would never
            match - the tests' addresses are chosen so), a family the server does not serve gets the unspecified
            address (whose frames the codec refuses), and create refuses AF_XDP for a server on `0.0.0.0` or `::`
            (-EINVAL). The receive path refuses a frame to another station's unicast MAC, as the kernel drops
            `PACKET_OTHERHOST`, and takes a group address's, as the kernel does.
          - *AF_XDP is probed before the map.* On WSL2's 5.15 (`CONFIG_XDP_SOCKETS` unset) the XSKMAP's creation
            answered only `-EINVAL`; a `socket(AF_XDP)` after the interface's checks (which need no privilege) now
            answers `-EAFNOSUPPORT` there and `-EPERM` without `CAP_NET_RAW`, as documented.
          - *A bind meeting a held queue tries again for a second.* The kernel lets go of a closed socket's queue only
            in deferred work (its buffer pool's release, a workqueue taking the RTNL): found when the restart test's
            `ethtool -L` right after a stop was refused for "existing zerocopy AF_XDP sockets" - and a start right
            after a stop could meet the same, as `EBUSY`. So `EBUSY` is tried again every millisecond for a second;
            a server started while another still holds the interface also takes it over when that one stops within
            the second (a blue-green restart), and one held past it fails the start with `-EBUSY`.
        - **Receiving:** up to 64 frames a readiness (epoll's, or io_uring's poll), each read by the codec and held to
          the MAC rule, its peer's MAC learnt, its datagram handed to the QUIC driver in place (IPv6's scopes named as
          the kernel's path names them: the interface for the local end, and for a link-local peer), then the frame
          back to the fill ring. **Sending:** a burst copied frame by frame after its headers' room, the headers built
          (the burst's ECN mark and flow label, to the MAC the peer's frames came from), the send ring's producer
          published; the send pass's flush wakes the kernel when the send ring's flags ask (`XDP_RING_NEED_WAKEUP`,
          which the kernel sets when it makes the ring and only a zero-copy driver clears: copy mode, whose frames go
          only in that call, 32 a call, is woken at every flush) and takes back the frames the NIC is done with. The kernel's UDP socket sends what the datapath cannot: a peer
          whose MAC is not known yet, a datagram larger than a frame (`fallbacks`). The neighbour table is the
          server's (4,096 entries, a seqlock each): the worker that answers a moved peer is not the one that learnt it.
      - **11c, the privileged tests** (2026-12-10; `tests/native/xdp.sh`, run by `tests/run-linux.sh` as root through
        sudo when sudo needs no password - CI with `HTTPASM_REQUIRE_XDP=1`, so it cannot pass by skipping). Two network
        namespaces over veth (4 queues each way), httpasm-serve with `--xdp` (copy mode) against httpasm-h3get, 23
        cases, under a minute in VM 920: both families and io_uring, each with a connection of 3 MB down and 2 MB echoed (more
        than a ring's 1,024 frames through one socket each way: every ring's index wraps); 8 workers on 4 queues; 2
        workers on 4 (a connection steered by XPS to a queue no socket holds goes through the kernel both ways, its
        answers fallbacks; one steered to a socket's queue goes through AF_XDP); asymmetric queues (4 receive, 2 send:
        2 sockets); a restart in one process (`serve --restart on`: the stop detaches the program while the process
        lives; the queues cut to 2 between the runs, the second start makes 2 sockets), and a start on a stop's heels
        (`--restart now`); a second server taking the interface over from a first stopped during its start; a link-local server and
        client; a client whose MAC changes; frames to another address (left to the kernel), under another station's
        MAC (refused) and under the broadcast MAC (taken); 100 datagrams waiting at one wakeup (the server stopped
        with SIGSTOP while they came); the receive ring full - 1,100 datagrams of 1,400 octets at a stopped server
        of one worker, the ring's 1,024 read (the rest the kernel's to drop), none overwritten by the stateless resets
        written while 960 still waited (refused 0), then 100 more taken (the fill ring's frames the kernel's again);
        an answer made 300 ms after its request by another thread (`serve`'s `/later/MS`, deferred), while the client
        waits in silence - only the flush's wake of the kernel sends it, copy mode sending nothing on its own but at a
        poll of the socket, which an arrival makes; a TAP device (its channels read 0) and a bridge (no channel query, no
        native XDP: -95); `--bind ::` and `0.0.0.0` refused; a server of one family whose options carry the other
        family's address too, its flag unset (`serve --other-address`), both ways - no frame to that address taken;
        stray datagrams handed to their named workers and
        answered by stateless resets through those workers' sockets, to the MAC another worker learnt; 4 frames with
        unfilled checksums refused; a NIC without zero-copy refused (-95); an interface held throughout (-16). Each
        serving case checks the program attached is the server's, in the driver's mode; every request answered; the
        stop's counts; the namespace's kernel UDP counters unmoved (a control case without AF_XDP shows them move);
        and in two cases the frames themselves, captured at the client's end: from the server's MAC to the client's,
        no bad checksum, ECT(0) marks, IPv6 flow labels. A server that does not stop within 20 s is a failure. The
        unprivileged parts are `XdpProgramTests`: the program in an interpreter of its eBPF (one that refuses what the
        verifier would) against a model, fifty thousand mutated frames, every family served or not, create's and
        start's refusals, the probe's answer on the machine's own Ethernet interface.
        - **What the tests found besides:** veth hands its peer frames with UDP's checksum unfilled while its send
          offload is on (`CHECKSUM_PARTIAL`, trusted by the receiving kernel), which the codec rightly refuses - the
          tests turn the client end's offload off, as a real NIC's wire always carries the sum; `grep -q` at a pipe's
          end under `pipefail` kills the grep feeding it, and the pipe's status then says the opposite (it failed the
          flow label check on frames that had labels, and could have passed the MAC check on a frame that had not);
          an `%if` over `equ` symbols in `quic_driver.asm` left the whole file unmarked in the coverage build, which
          preprocesses each source alone (an assembly-time check now).
        - **The coverage gate's new kind, `root:`:** a marker only the privileged tests reach is required where they
          ran (CI) and exempt where they cannot (WSL2's kernel has no AF_XDP) - `tests/coverage/report.cs`. A key may
          hold `root:` lines beside plain ones (one `js .failed` taken unprivileged, one only as root, one never).
          The step's entries: 236 - 186 `root:` (the datapath's markers only `xdp.sh` reaches: `xdp.asm`'s, the
          server's AF_XDP watch and dispatch, the UDP send path's branches, the driver's Initial-off-a-ring path,
          `COPY_OCTETS` in the commit) and 50 others (14 unreachable, 30 rare, 6 race), from a preview over the
          Coverage build: the step's classes at v1-v3, the native programs and replays in WSL, and `xdp.sh` as root
          in VM 920 against the instrumented library (`xdp.asm` 62 of 65 blocks, 131 of 174 edges; `xdp_program.asm`
          all). Run both ways - every process's marks (the privileged tests ran: the `root:` entries required) and
          the WSL processes' alone (exempt) - the step's files show nothing unlisted or stale. The preview also ran
          an entry of step 4b's (`quic_flow.asm`'s `ha_quic_stream_acked` `jbe .absorbed`, two acknowledged ranges
          overlapping) listed unreachable before step 5 made octets go twice: relisted `race:`, a timing the QUIC
          classes reach in some runs.
        - **Mutation testing** (147 mutants of `xdp.asm`, `xdp_program.asm` and the step's hooks in the driver, the
          UDP send path and the server, in the worktree `HttpAsm.wt-mut9b`; judged by `XdpProgramTests` at v3 and by
          `xdp.sh` as root in VM 920, which stops at its first failure under `HTTPASM_XDP_FAIL_FAST=1` - a broken
          datapath otherwise sat out every case's timeouts, up to ten minutes a mutant): 134 caught - 126 at once,
          8 by cases written for them -, 6 equivalent, 7 rare, 1 retired with the code it mutated. Each survivor is
          explained beside its code.
          - *What the first pass let through:* frames shared between the receive and the send half (O7, O10), and a
            fill ring whose producer lags the kernel's consumer (O8), passed every case - a frame overwritten while it
            waits, or a send frame overwritten before it went, is only a lost datagram to QUIC, which sends it again.
            The `full` case catches all three (27 and 53 frames refused; the second wave dropped).
          - *The flush's copy-mode exception, removed:* copy mode's frames go at a send call or at a poll of the
            socket, and an arriving datagram polls it - so every answer made on an arrival went out whether the flush
            woke the kernel or not, and under the exception the tests never read the send ring's flag at all: a wrong
            pointer to it (M3) passed every case, where a zero-copy NIC's sends would have waited. The flush now asks
            the flag in both modes - read on Linux 6.12 with a probe of the rings in copy mode: the send ring's flag
            set when the ring is made, after the bind and after a send; the fill ring's 0 throughout - and the `later`
            case sends an answer that only the flush's wake carries (M3, F1, F3 and U3 caught; O15, the exception's
            own store, retired with it).
          - *An address of a family the server does not listen on:* the program is written with the unspecified
            address for it, but no case filled one in, so the listening test before each address (X17, and its IPv4
            mirror X18 added for it) passed; the `family` case gives the options the other family's address too, with
            serve's new `--other-address`.
          - *Equivalent:* X10 (the program's expected attach type: the kernel checks only devmap's and cpumap's at a
            device), R12 and K1 (a chunk's start: the kernel takes a fill address as its chunk, and every send
            descriptor names one), F2 (the pending count left: a later flush for nothing), F6 (no taking back at the
            flush: the commit takes frames back when short), F7 (a wake at every flush: the flag never clears in copy
            mode).
          - *Rare:* X2 (the combined channels' add: veth reports receive and send counts, tun none - no test device has
            the combined channels real NICs report; netdevsim, which does, is not in VM 920's cloud kernel), R6 and R7 (IPv6 scopes: they matter only for a connection whose datagrams come both ways), R16 (the
            fill ring's wake: zero-copy drivers alone set its flag), C5 (a send pass past the free stack's 1,024
            frames), F5 (one send call a flush: what it leaves goes at the socket's next poll, which the peer's
            acknowledgments bring), U2 (a send pass that leaves one burst to the kernel's socket before another goes to
            the ring).
      - **11d, copy mode's measure** (2026-12-10; `benchmarks/xdp.sh`, `benchmarks/results/2026-12-10-1331-xdp-copy.md`;
        nothing claimed): the datapath as built, in VM 920, 4 workers serving 8 HTTP/3 loads of 4 x 16 MB over veth,
        15 paired rounds - copy mode 4.98 ns of server CPU an octet against the kernel UDP's 4.32 (paired median 1.10x,
        14 rounds of 15 above 1), 415 MB/s against 496. Two runs minutes before: 1.35x and 1.24x. A tenth to a third
        more, not the prototype's 5.5x: that measured bare sends, where here the QUIC stack's own work is most of an
        octet's cost either way.
   12. **Proof:** the registry gate (`specs/deferred-m4.tsv`); the QUIC interop runner's 18
       stacks in both roles; h3spec; Chromium and Firefox; curl; OpenSSL 3.5's QUIC; the fuzzing
       campaign; the benchmarks against quiche, ngtcp2, msquic, OpenSSL, nginx and h2o. Then the
       pause.
      - **12a, the registry gate** (begun 2026-12-10): M4's 19 documents hold 1,386 rows, of which 742 were named by
        tests when it began and 644 were open. Each open row is read against the code: proven by a test that names it
        (an existing one that shows it, or one written for it), or deferred in `specs/deferred-m4.tsv` with its reason
        (M3's kinds and rules: the first match speaks, stale and idle rules fail), or - where the row shows the code
        departing from it - the code fixed and a test that fails without the fix. RegistryTests' M4 gate comes with
        the last part, when no row is left open.
        - **The first part** (13 documents: RFC 8999, 9204, 9287, 9369, 9406, 9438, 9221, 9959, 9931, and the
          certificate profile updates RFC 5756, 8813, 9295; 768 rows proven, 51 deferred, 567 open - RFC 9000, 9114,
          8899, 9001, 7838, 9368 and 9002 left). Two departures, fixed:
          - *RFC 9931 8* (optimistic transitions in HTTP/1.1): a server rejecting a CONNECT MUST close the connection;
            ours answered every CONNECT with an error (a 2xx, a tunnel, is refused) and read on, so octets a client
            sent behind its CONNECT before any answer - a tunnel's - were read as the next request, a smuggled one past
            whatever forwarded the CONNECT. A CONNECT's connection never persists now (`h1/request.asm`'s persistence
            rule); `ServerTests.RefusesToStartATunnel`, which held the old behavior, now sends a request in the
            CONNECT's own write and sees it never answered, over HTTP/1.1 and over HTTP/1.0 asking keep-alive.
          - *RFC 9287 3.1* (greasing the QUIC bit): an endpoint that receives grease_quic_bit SHOULD send its QUIC
            bit unpredictable; ours did so only when its own configuration advertised the parameter too
            (`HTTPASM_QUIC_CF_GREASE_BIT`, which no default sets), so a peer that asked for greasing never got it.
            The peer's advertisement alone decides it now (`ha_quic_peer_params`); the flag is our own advertisement
            - taking the peer's bit at 0 - and nothing else. The greasing test covers all four advertisement pairs,
            and a new one shows a server's next connection, from a client that does not advertise, ungreased.
          - *Tests written for rows no test showed:* a Version Negotiation acted on whatever its seven unused bits
            hold (RFC 8999 6); a version switch after a Retry, the Retry's IDs still in the server's parameters (RFC
            9369 4.1-3); 0-RTT kept in the original version through a switch (4.1-9); a field decoded never-indexed and
            forwarded through QPACK and HPACK keeping a literal form (RFC 9204 4.5.4, 7.1.3); a DATAGRAM-only packet's
            acknowledgment delayed (RFC 9221 5.2), DATAGRAM frames past the event array dropped (5.3) and held by the
            congestion window (5.4); a lowered max_datagram_frame_size refusing 0-RTT (3-6#2).
        - **The second part** (RFC 9002, 9368, 7838 accounted for; RFC 9001 but for one row: 810 rows proven, 143
          deferred, 433 open - RFC 9000, 9114, 8899 and RFC 9001 9.5-2 left). Three departures, fixed:
          - *RFC 9002 5.3-8* (local delays left out of an RTT sample): a packet held for its keys (RFC 9001 4.1.4) gave
            its ACK frame's sample from when it was taken, not when it came - a client's 1-RTT packet that acknowledges
            its 0-RTT data waits for the handshake, and the wait went into the RTT. A held packet's slot keeps the time
            it came (its header 16 octets now, 1,520 for the packet), `ha_quic_release` sets the connection's
            `.rx_held` (in step 10's padding: the connection stays 8,976 octets) while it takes one, and the sample
            leaves that out. `QuicRecoveryTests.LeavesTheTimeAPacketWasHeldOutOfItsSample`: 40 ms, where 340 counted
            the wait.
          - *RFC 9368 8-1#1* (version 1 without version_information): after a Version Negotiation the server's
            version_information must come (4-7#2) - but a new attempt in version 1 goes on as if the server named
            version 1 alone, for servers of RFC 9000 alone; ours closed every such attempt with
            VERSION_NEGOTIATION_ERROR. `QuicConnPeerTests.JudgesTheServersVersionInformation`'s new case connects, and
            so does the interop case of OpenSSL 3.5.9's QUIC server (which sends no version_information) after its
            Version Negotiation - the case expected the refusal until part four, and CI's interop step failed on
            parts two and three until it was changed.
          - *RFC 9001 4.9.3* (discarding 0-RTT keys): a server MUST discard its 0-RTT keys within a short time of the
            client's first 1-RTT packet (3#3), a client SHOULD once it installs 1-RTT keys (4.9.3-2); ours kept both
            for the connection's life, the server opening any 0-RTT packet that came. `ha_quic_early_discard` wipes
            the key and TLS's secrets: a client's as its 1-RTT write key is installed, a server's at the first 1-RTT
            packet (3#1's MAY, which holds 3#3 to its earliest - a 0-RTT packet reordered past it costs its client a
            retransmission in 1-RTT). `QuicConnRulesTests.DiscardsTheZeroRttKeysOnce1RttRuns`: a 0-RTT packet held
            back until the handshake completed is dropped unopened, never acknowledged. The one window left for a 0-RTT
            packet to open - a server's completed handshake before the first 1-RTT packet - keeps the drop of a packet
            that opens on a new path but is no 1-RTT one reachable: `DropsAZeroRttPacketFromANewAddress`.
          - *Open, for a measured decision:* RFC 9001 9.5-2 asks that sending reveal neither the packet number nor
            its encoded size through side channels. Header protection already masks four octets whatever the length
            (`httpasm_quic_seal`), but the AEAD's associated data and payload split where the number ends, so a seal's
            time can follow the number's length at the AEAD's 16-octet block granularity - the residual the receive
            path had until step 10e. Two shapes to measure: every packet number sent in four octets (nothing left to
            reveal; up to three octets a packet), or a length-oblivious seal.
          - *Found, not changed:* a stream writes one frame a pass of a packet, so its recovery window's frame ends its
            turn: a probe that reclaims 100 octets goes as a datagram of 130, the new data behind it in the next
            (`QuicRecoveryTests.ProbesWithNewDataOnceWhatTheyReclaimedIsSent`). Correct - RFC 9002 6.2.4-4#3's
            alternative to new data first - and a candidate for the benchmarks' attention.
          - *Tests written for rows no test showed:* a path validation's round trip taken as no RTT sample (RFC 9002
            6.2.2-2#2); a client's Version Negotiation for its new attempt ignored (RFC 9368 4-2#2); Version
            Negotiation sent and taken one way alone (2.1-5); version 1 as the Original Version whatever the client
            prefers (2.5-1); octets at a level TLS moved past refused (RFC 9001 4.1.3-10.2#1); a ClientHello offering
            suites the server does not take answered all the same (5.3-3); 0-RTT used only when the application asks
            (5.6-2); and the rows RFC 7838 addresses to clients deferred to M5's full client, which M4's client - one
            the caller points at HTTP/3 itself - does not need.
        - **The third part** (RFC 9114 accounted for: 835 rows proven, 311 deferred, 240 open - RFC 9000 and RFC 9001
          9.5-2 left). No departure: every row is shown by a test (named now where one already showed it - frames on
          the wrong streams, the request corpus's names, values, Transfer-Encoding and empty :path, the client's
          cancellations, resets, early answers and connection ends, the server's SETTINGS and GOAWAY), met by
          construction, or not the M4 client's: it connects where its caller says and takes no push (it never sends
          MAX_PUSH_ID), so the rows of pushes received, connection pools, other origins, Alt-Svc and TCP fallback are the
          full client's (M5) or options not taken. One test case added: a reset with an error code HTTP/3 does not
          define is taken as one with H3_NO_ERROR (RFC 9114 8-5) - the request's end alone, the connection going on.
        - **The fourth part** (RFC 9000 accounted for: 943 rows proven, 442 deferred, 1 open - RFC 9001 9.5-2, kept for
          its measured decision). RFC 9000's 239 open rows: 131 deferred with their reasons (the options not taken, what
          is met by construction, the caller's, and what addresses specification authors or IANA), about 80 named on
          the tests that already showed them, nine shown by tests or test cases written for them - a reset before a
          stream's first octet (3.1-10), nothing sent from a terminal state (3.3-2#1), a STOP_SENDING answered with
          RESET_STREAM and never the lost data (3.5-4#3), no STOP_SENDING after the peer's reset (3.5-6), flow control
          kept for the direction still open (4.4-3), 0-RTT refused under any changed parameter (7.4.1-6#1, 7.4.1-10),
          CRYPTO past the room closing a connected client (7.5-4#2), a Retry token from another port (8.1.4-3), one
          Retry an attempt (17.2.5.2-1#1), and three wire rules every exchange the connection tests judge now holds
          to (7.2-3#2, 12.4-3#1, 17.2.2-4.2.1#1) - and eleven departures, fixed, each with a test that fails without
          it:
          - *4.1-10#2* (a sender blocked by flow control says so periodically, to keep the connection from its idle
            timeout): ours said it once per limit, so a peer that gave no credit let the connection idle out. Now a
            told BLOCKED frame (QF_BLOCKED_TOLD) arms a timer half the idle timeout after the timer's start while
            nothing ack-eliciting is in flight (`ha_quic_blocked_at`, in `httpasm_quic_deadline` and `_expire`; none
            with no idle timeout); it clears the flag and owes the frames again wherever the sender still waits at a
            limit (`ha_quic_blocked_again`, a walk of the slots only then) - each frame's writer sets the flag again as
            it tells it. `QuicIdleTests.KeepsABlockedConnectionWithItsBlockedFrames`: a minute past six idle timeouts,
            open.
          - *5.2.2-5* (a server refusing a new connection SHOULD say CONNECTION_REFUSED in an Initial): the driver
            dropped a first Initial past its cap, while stopping or with no memory, and the client sent it again into
            silence. `httpasm_quic_send_refusal` (a stateless Initial, 31 to 71 octets, under the client's Initial keys)
            now answers it from the stateless reply bucket.
          - *7.2-8#3* (later Initials from another Source ID discarded): the client held to it, the server did not;
            now the server drops a client Initial whose Source ID is not its first Initial's.
          - *8.1.4-5#3* (NEW_TOKEN tokens not accepted more than once): a token validated within its life however
            often it came. `config.token_claims`, an optional replay filter of the caller's, now claims each token's
            tag as of its making - a second use leaves its client unvalidated (`httpasm_quic_config` grows to 472
            octets).
          - *9.6.3-1* (a client that moves before it reached the preferred address validates both from the new
            address): our preferred validation went on from the address left, and its answer moved the client back
            there. `qp_preferred_follows` now makes that path again from where the client moved; answered, the client
            moves to the preferred address from there (9.6.3-2#1), unanswered it stays (9.6.3-2#2). A draw that fails
            gives the preferred address up and retires its ID, which the first challenges carried from the address
            left (9.5-3: no later path may carry it) - the mutation round found the first form untaking it instead,
            free for another path to take.
          - *12.3-10#2* (2^62 - 1 never sent; the connection closes silently): no check existed. A packet number space
            that reaches it now drains the connection, nothing sent, its CLOSED owed with INTERNAL_ERROR
            (`ha_quic_numbers_spent`) - or, closing already, only drains, its own error and closing period kept.
          - *13.2.3-3* (an acknowledged ACK frame's ranges no longer tracked): ranges stayed until the 32-range room
            pushed them out. Each packet's record now keeps its ACK frame's Largest Acknowledged (`.ack_named`, in the
            record's reserved octets), and its acknowledgment trims the space's ranges at or below it and raises the
            floor (`ha_quic_ack_trim`; 13.2.4's way).
          - *13.2.5-2#2* (ACK Delay counts a packet's wait for its keys): the delay ran from the packet's taking; it
            runs from its arrival now (`.rx_held`, part two's, taken off), the counterpart of 5.3-8's fix.
          - *17.2.3-5#1* (0-RTT data sent again after a Retry): the 0-RTT packets that went before a Retry reached no
            connection, and their data waited for loss recovery - in 1-RTT, after the handshake. A Retry now declares
            them lost without a congestion signal (`ha_quic_loss_requeue`), so the data goes again in 0-RTT packets to
            the Retry's ID (17.2.5.3-3), numbered on.
          - *17.4-5#3* (a disabled spin bit at random): ours was 0. Each short header's Spin bit is now one bit of the
            connection's xorshift state, a step a packet.
          - *21.5.6-2#2* (no migration to a loopback address offered from elsewhere): a loopback preferred address -
            127.0.0.0/8, ::1, ::ffff:127.0.0.0/104 - is never followed now (`qp_loopback`).

          The fixes of all four parts went through one mutation round (99 mutants, the classes holding each fix's tests
          as judges): 89 caught - after tests the survivors asked for: the keep-alive waits for nothing in flight and
          stops when nothing waits; an acknowledgment's largest named is the max, a later packet with no ACK frame
          naming 0; a closing period's end set; a token's age in the register's milliseconds; a frame record of the
          packets a Retry forgot never held; the preferred address's slot given back - 9 equivalent or out of a
          test's reach, each said so in the source (a check its writer repeats, a guard against no idle timeout, a
          malloc failure, Initials alone judged, any 16 octets of a sealed token, a validated preferred path never
          challenged again, a draining connection's debts, the 1-RTT read key made beside the write key), and one
          showed a check another routine makes (the refusal's 20-octet ID: the Initial secrets refuse it), removed.
          The coverage preview removed three guards no state reaches (the numbers' end in draining, the keep-alive's
          state and its told-at-this-limit test).
        - **The fifth part: RFC 9001 9.5-2, decided by measurement** (the last open row: 1,386 rows, 944 proven, 442
          deferred, none open). The row: "construction and protection of packet payloads and packet numbers MUST be free
          from side channels that would reveal the packet number or its encoded size". Ours chose each number's octets
          by its distance from the largest acknowledged (`httpasm_quic_pn_length`, 1 to 4), and that length moved the
          header's end, the payload's offset, the AEAD's split between associated data and ciphertext (GHASH's and
          Poly1305's padded blocks, the cipher's counter blocks) and a store loop - each a difference in time a sender
          shows. The rivals:
          - *A, every number in four octets* (`HA_QUIC_PN_OCTETS`, conn.inc): one length, one store, one split per
            path, whatever the number - nothing to reveal, by construction. Its price on the wire: 0 to 3 octets a
            packet over the shortest encoding (a flight's numbers took 1 or 2 octets: 0.1 to 0.3% of a full packet, 3
            to 6% of an ACK-sized one). Its price in time, measured (`benchmarks/flagship-ab.sh`, HTTP/3, the shortest
            encoding's build a5f89edd as A, four octets as B, pairs of fresh processes with their slots swapped): two
            runs, 4 then 8 pairs - large 0.464 / 0.481 ns an octet, then 0.507 / 0.514 (B/A 1.037, 1.013), small 18.60
            / 19.15, then 17.99 / 18.27 (1.030, 1.016) - and in every one of the twelve couples' sets the couples on
            both sides of 1 (large 1.006 0.982, then 1.002 1.032 0.983 1.014; small 0.993 1.016, then 0.973 1.058 0.993
            1.005): no verdict, nothing measurable.
          - *B, the shortest encoding sealed obliviously*: every seal path (AES-GCM and ChaCha20-Poly1305 at every
            tier, one packet and a burst) made to hash and encrypt the most blocks any length gives, the extra ones
            masked off, the header's end and the payload's offset moved into place without a length-timed copy, header
            protection masked over four octets. Not built: its floor is measured already - at least one block more of
            the AEAD a packet (`bench.sh`'s quic/seal cases at v3: AES-128-GCM 41.7 ns at 50 octets and 113.4 at 1,200,
            about 1 ns a 16-octet block; ChaCha20-Poly1305 195 and 669 ns, about 6.6 ns) - work A does not do, for the
            0 to 3 octets A spends.
          A was taken: nothing measurable in time against B's certain cost, and its proof is a property of every packet,
          not of every seal path's timing. `QuicConnTests`' wire judge holds every packet of either side to four
          octets in every exchange it reads (`CompletesAHandshake` and `SendsItsZeroRttDataAgainAfterARetry` name the
          row: every space, 0-RTT included). `httpasm_quic_pn_length` stays a public routine for callers that build
          their own packets. Four tests had leaned on the short numbers: each forged a peer's packet far past the
          peer's own numbers, whose acknowledgment closed the side that never sent it - unseen while that side's close,
          in one or two octets, was decoded wrong by the other and dropped; four octets decode whatever came last, so
          the tests now skip the numbers they forge (white-box) or lose the closing side's datagrams. 7 mutants: 6
          caught, 1 equivalent (no payload octet asked of the room: a room of a header and a tag alone takes no frame).
          Interop: every peer passes.
      - **12b, h3spec** (2026-12-11): Kazu Yamamoto's conformance tester for QUIC and HTTP/3 servers - its own QUIC
        stack sending what a server must refuse, each case judging the connection or stream error that comes back -
        release 0.1.15 (2026-11-06, BSD-3-Clause), pinned in `tests/tools.sh` by its release asset's SHA-256 and run by
        `H3ServerTests.PassesH3spec` against a server offering "h3" with 0-RTT; `tests/run-linux.sh` names it
        (`HTTPASM_H3SPEC`, `HTTPASM_REQUIRE_H3SPEC=1`), so CI runs it at every tier on both backends, and a missing
        binary fails. Its first run: 86 cases, 13 failures, 5 pending (0-RTT among them: the test's first server gave no
        tickets for it). The failures:
        - *Ten malformed requests* (a pseudo-field repeated, missing, unknown or after the fields; a request carrying
          connection, keep-alive, proxy-connection, transfer-encoding, upgrade or a TE other than "trailers"): RFC 9114
          4.1.2-4#2 makes each a stream error of type H3_MESSAGE_ERROR, and ours answered 400 with the FIN, stopping the
          reading with H3_MESSAGE_ERROR only while the client still sent (4.1.2-5#1's MAY: a response before closing) -
          so a request that ended with its head, as each of these did, got an answer and no error at all. A malformed
          head is now the stream error alone: the stream reset with H3_MESSAGE_ERROR, its reading stopped with it while
          the client sends (`h3_section_done`'s `.bad_request` falls into `.malformed`; `h3_bad_request` and
          `H3Q_MALFORMED` are gone). The MAY is deferred as not taken (`specs/deferred-m4.tsv`): a 400 before a reset
          could be dropped unsent with it (`httpasm_quic_stream_reset` gives the octets not sent back), and its client
          may discard what it has not read (RFC 9000 3.2). `H3ServerTests.ResetsAMalformedHead` (was
          `AnswersAMalformedHeadWith400`).
        - *A GOAWAY claiming 2^30 octets and sending none* ("MUST NOT buffer an over-long frame"): our reader waited for
          the varint the payload must hold, and the case timed out. CANCEL_PUSH's, GOAWAY's and MAX_PUSH_ID's payload is
          one varint, 8 octets at most, so a longer Length can only carry octets after it (7.1-5#2's H3_FRAME_ERROR),
          decided now at the frame's header (`h3_frame.asm`'s `.value_frame`). h3spec still counts that a failure - it
          accepts H3_EXCESSIVE_LOAD alone - so the case is skipped, as are two more where h3spec reads the RFCs another
          way:
        - *KeyUpdate after the client's Finished in the same Handshake CRYPTO data:* h3spec wants CRYPTO_ERROR with
          unexpected_message (RFC 9001 6-5#2); ours closes with PROTOCOL_VIOLATION first, 4.1.3-10.3's MUST - the
          Finished gives TLS the next level's keys with Handshake data left unconsumed, decided before TLS reads it.
        - *A repeated setting identifier the server does not know:* not a MUST (h3spec's own case); 7.2.4-6#2's MAY is
          taken for every identifier the server knows, and the unknown ones are ignored without a record that would grow
          with whatever a peer sends.

        After: 83 of the 86 cases (`-s` for the three), none failing, 4 pending - a second control, encoder or decoder
        stream and a client's push stream cannot be opened against a server that gives a client the three
        unidirectional streams it needs and no more, which h3spec itself reports as pending. The test pins all three
        counts with the binary, writes h3spec's whole report to its output, and keeps h3spec's 2-second case timeout
        (h2spec's too: each pending case waits it out, so `-t 10000` made a run 13.7 s -> 45.7 s). 6 mutants (the two
        fixes, and an early answer's stop code), judged by the H3 classes and then h3spec itself: all caught by the
        classes. The coverage preview (the instrumented library, h3spec at v1, v2 and v3, H3FrameTests and
        H3ServerTests at v3): no entry of `tests/coverage/unreachable.tsv` reached, so h3spec makes none stale, and every
        block and edge of `h3_frame.asm` run (77 blocks, 174 edges).
      - **12c, the QUIC interop runner** (begun 2026-12-11): quic-interop-runner at 6eefc1cd (2026-11-27), its 18
        implementations (15 in both roles, nginx and haproxy servers only, Chrome a client only) and 22 QUIC test cases,
        with HttpAsm as the implementation "httpasm":
        - *The endpoint* (`tests/interop/qns/`): `endpoint.c` (httpasm-qns) runs either role from the runner's
          environment - the server is the library's own, offering hq-interop and h3, serving `/www`, a Retry under
          `retry`, ChaCha20 alone under `chacha20`, version 2 preferred under `v2`, every ticket allowing 0-RTT; the
          client is the C client (`httpasm_client_connect_quic`), its downloads saved under `/downloads`, the runner's
          CA its one anchor. `Dockerfile` builds it on the runner's endpoint image, pinned by digest (Ubuntu 24.04,
          glibc 2.39, built 2026-11-25), compiling the program there and copying the library in; `build.sh` makes
          `httpasm-qns:latest`; `run.sh` runs the runner at its commit, our implementation added to its list, one role
          against every implementation of the other, with the images' digests written beside the results. Host: VM 920
          on worker2 (Debian 13), Docker 29.10.2 from Docker's own repository - the runner's compose file names its
          interfaces (`interface_name`), which Debian's Compose 2.26 refuses - with `"allow-direct-routing": true`:
          with the kernel's bridge netfilter on, Docker 28+'s direct-routing protection drops, in iptables' raw table,
          a client's datagrams for the server bridged to the simulator, and every case failed with nothing captured
          (quic-go against quic-go too) until it was set; and `"default-ulimits"` raising a container's open files:
          containerd 2.x (Docker 29's) gives a container a soft RLIMIT_NOFILE of 1,024, where the runner's CI (Docker
          28) gives far more, and the multiplexing case's clients keep a file open for each of their 1,999 downloads -
          quiche's and mvfst's stopped at 1,024 against our server ("Too many open files"), mvfst's connection then
          idling out and its next packet answered by a stateless reset. `run.sh` refuses both hosts.
        - *What the client lacked, which the runner needs* ("M4's client is what the interop runner and h3spec need"):
          hq-interop - every case but `http3` speaks it - selected by a configuration offering `hq-interop` alone
          (`QC_HQ`: no control or QPACK stream, the server allowed no unidirectional stream, each request `GET target
          CRLF` with the FIN, its answer the stream's octets as status 200 version 9, what the line cannot carry refused
          unsent, 0-RTT through the first request's own stream opened as the connect's probe); ECN in its datapath (the
          `ecn` case): its datagrams sent with the burst's codepoint (`qc_set_ecn`, the socket's IP_TOS / IPV6_TCLASS
          when it changes) and each received datagram's mark read (recvmsg with IP_RECVTOS / IPV6_RECVTCLASS) and given
          to the core - before, it sent Not-ECT and counted nothing, so its ECN test always failed; and
          `httpasm_client_update_keys` (the `keyupdate` case: the client must start a key update early in its
          transfer), which waits out the core's refusals - the handshake not yet confirmed, an earlier update settling -
          by running the connection in 10 ms rounds up to the connect's timeout. `HqClientTests`: 32 cases. 48
          mutants (hq-interop's choice, refusals, line and answer; ECN's options, marks and control-message walk; the
          update's waits; the server's early mark), judged by `HqClientTests` (and the HTTP/3 client's classes where
          the code is shared): 47 caught - 42 at once, five by the cases written for the first round's survivors (an
          ALPN list one octet off "hq-interop" either end, a 0-RTT probe stream, the request line's exact octets, a
          connect without a timeout) - and one equivalent: the control-message walk's CMSG_ALIGN step, never run
          because the client's socket asks for one receive option and the kernel writes one message. The fault
          sweep (`tests/native/faults.c`) injected the client's datagram reads as `recvfrom`, which 12c's ECN turned
          into `recvmsg`, so its EINTR and ENOMEM entries met nothing of the client's; they inject `recvmsg` now.
        - *Found on the way:* our server's hq-interop never marked a request that came in 0-RTT
          (HTTPASM_REQUEST_EARLY_DATA, which HTTP/3's handler gets): `hq.asm` now does (HQS_EARLY), so a handler can
          answer 425 to a replayable request over either protocol.
        - *Found by the runner - a flight before the packets that need it* (`quic_send.asm`): quic-go's client failed
          the `resumption` case against our server ("Didn't find a Certificate message in the first handshake"): under
          its hybrid key share the server's first datagram coalesced an Initial packet with the ServerHello's first
          1,150 octets (of 1,178) and a Handshake packet of 96 octets - the reserve an earlier packet leaves a later
          one - which nobody can open before the whole ServerHello: the runner's capture decoder could not, so the
          Handshake stream it read began past the Certificate, and a client can only hold such a packet or drop it (RFC
          9001 5.7). The same shape: a 1-RTT packet behind part of a Handshake flight (the client's 1-RTT keys need the
          server's Finished), a 0-RTT packet behind part of a ClientHello (the server's 0-RTT key needs it whole). The
          rule now: a packet of a level whose CRYPTO flight is owed, with later packets behind it, takes the datagram's
          rest when the flight would not end in it (PM_REST) - judged at its header (a room under the reserves too
          small for it, 0 when the amplification limit overdrew them) and at its CRYPTO frame (cut, not one octet
          fitting, or octets sent again with new ones behind them, one CRYPTO frame a packet) - and the later levels
          wait for the next datagram (PM_TOOK); closing and acknowledgment-only datagrams keep the reserves. Tests:
          `CoalescesItsFirstFlight` per share (X25519's whole flight in one datagram; the hybrid's Initial alone in
          the first, filling it, then the ServerHello's end and the Handshake flight), a server's 0.5-RTT data behind a
          Handshake flight longer than a datagram, an amplification allowance whose last datagram has every size
          from 0 to 300 octets around the reserve and the header, probes after a lost flight (the Handshake probe now
          the padded one), 0-RTT before and after a Retry, and closes under the limit (each answer's closes a tail of
          Initial, Handshake, 1-RTT); each reads the datagrams back through `QuicWire.FlightBeforeLaterPackets`.
          32 mutants, judged by the six in-process classes that hold the rule: 19 caught at once, 1 by the test written
          for it (the closing exemption removed: a server closing with its Handshake flight owed, its closes in
          datagrams the limit keeps short, now sent a Handshake close alone where the 1-RTT close fit -
          `KeepsItsClosesReservesWithItsFlightOwed`), 3 retired with the dead stores they mutated (the last space's
          index after a take, the header-stage fill - a header-stage take comes only in an unpadded datagram, every
          later packet of a padded one having 96 octets, which hold any later header - and the frame's end saved
          after a take, which nothing reads again), 4 equivalent and 5 rare, each said beside its code (the rare ones
          need a taker whose CRYPTO frame ends short of the rest in a padded datagram, or the window holding a datagram
          the amplification limit cut short at once).
        - *Our server against the runner's 16 clients* (2026-12-11; the failures run again on the image with the rule and
          the raised file limit, the timing-dependent ones three times more): every case passes against every client that
          takes it but four, the clients' own - mvfst's zerortt (no key log), handshakeloss and handshakecorruption (one
          connection where 50 are expected; it fails the same three against quic-go's server), and quinn's v2 (its client
          offers no version 2: no version_information, so no server can move it). connectionmigration: declined (one
          port, no preferred address). rebind-addr's "PATH_CHALLENGE without a PATH_RESPONSE" (neqo, quiche, xquic, mvfst
          once each): the first challenge on the new path, 243 octets or fewer under that path's amplification limit,
          dropped by the simulator's 25-packet queue while slow start filled it; the server's second challenge a second
          later is answered, but the runner judges the first; the same clients pass on other runs. s2n-quic's rebinds:
          the rebinding came 40 ms into its handshake, our HANDSHAKE_DONE went to the old port, and its client then sent
          only Handshake probes, which a server that discarded its Handshake keys on confirmation (RFC 9001 4.9.2)
          cannot read (a 1-RTT probe beside them, RFC 9002 6.2.4's SHOULD, would have shown the new address); ngtcp2's
          server fails the same two, quic-go's passes them, and ours passed both on the rerun.
        - *The QUIC fuzz campaign on the rule* (quic_conn, quic_server, quic_client, 40 minutes each, then quic_conn 20 more):
          quic_server and quic_client clean; the corpora merged (quic_conn 542 -> 553 inputs, quic_server 291 -> 310,
          quic_client 256 -> 282). quic_conn reported once that tier 3 observed otherwise than tier 0 on a 191-octet
          input (mode 4, a raw datagram of junk) that no replay reproduces - alone, after its whole working corpus in one
          process, under valgrind's memcheck. The harness now writes each tier's own pattern over the stack below it, the
          connection's memory and the sends' room before each tier's run (a stale read then fails at once wherever it
          runs), and HTTPASM_FUZZ_TRACE prints every observation it hashes, tier by tier, for a finding's diff; 257,000
          inputs on it found nothing more. The likeliest cause is the next item.
        - *Open: the instrumented builds corrupt a packet now and then.* RollsBackAFrameThePacketCannotHold over seeds
          201-3000 fails 0 to 25 times a run under the Coverage build's library - a STREAM frame's 2-octet Length sent
          as 00 xx instead of 40 xx, the frame's other octets right, the packet sealed with it (the AEAD opens it) - and
          never under Release's (11,200 seed runs, and 19,200 with the sends' room at each of 64 offsets). Release's
          tests over the instrumented library fail; the instrumented tests over Release's library do not. Not the seeds'
          randomness (seeded, the failing seeds still move run to run), not the room's alignment, not the tier. The
          markers write only their own octets (ids 0 to count - 1 in a region of count) and change no flag, and the
          instrumented length write reads as the source's. Not found yet; the Fuzz configuration carries the same
          markers, so quic_conn's unreproduced finding above is likely this. Every failure came while WSL held a process
          in uninterruptible sleep (the second fuzz run, stuck in its log's 9p write, ~03:50-06:00 UTC); once it was
          killed, the instrumented library failed none of 32 runs of seeds 201-3000 (89,600 seed runs: 26 quiet, 6
          beside 16 busy loops), so it may be that environment's rather than the instrumentation's - not settled. A
          bisection by source (the instrumenter limited to a pattern) found nothing to bisect: with every source
          instrumented it no longer failed. The test keeps its 24 seeds meanwhile: seeds 25-200 reach the two of
          ha_quic_flow_out's edges the four-octet packet numbers took from the first 24, but at the rate measured (about
          one seed run in 700) the coverage job's six runs of 200 would likely meet it.
        - *Not built:* the client does not follow a server's preferred address (the `connectionmigration` case's
          client side, which the runner gives "transfer" and expects to migrate on its own): its socket is connected to
          the server's address, so the kernel drops what comes from any other - following it needs an unconnected
          socket (which loses the connect's ICMP "nothing listens" answer) or a second socket on the same local port,
          and either would change every client's behaviour; and our server listens on one port, so it cannot offer a
          preferred address of its own (that case's server side answers "unsupported").
        - *Our client against the runner's 17 servers - the defect it found: a receiver's credit that could never go*
          (`quic_ack.asm`'s ha_quic_sent). The first run (2026-12-11, 05:44) failed transfer against eleven servers,
          blackhole against ten and the rebinds against nine, each the same way: the client stopped receiving at its
          5 MiB file's first 4 MiB (the stream window) and timed out 10 s later (-ETIMEDOUT). quic-go's qlog showed its
          STREAM_DATA_BLOCKED at 4,194,304 and no MAX_STREAM_DATA or MAX_DATA ever received; the client's decrypted
          capture, no ack-eliciting frame after its NEW_CONNECTION_IDs 0.86 s in - not even the NEW_CONNECTION_ID
          quic-go's RETIRE_CONNECTION_ID owed at 7.1 s. The six servers it passed against (quinn, picoquic, lsquic,
          s2n-quic, rama, msquic) all acknowledge a client's ACK-only packets in their own ACK frames; the eleven never
          do - RFC 9000 13.2.1 owes a packet that elicits nothing no acknowledgment. Every packet sent takes a record
          in its space's ring until it is acknowledged or lost, and the Application ring, unlike Initial's and
          Handshake's, never drops its oldest: its records point at frame records whose acknowledgment releases the
          caller's buffers. So a downloading client's ACK-only packets filled all 256 records (config.flight), and
          with the ring full ha_quic_flow_wants let nothing ack-eliciting go - the credit, the connection IDs - while
          nothing would ever release those records: their compaction needs a later packet acknowledged, and the peer
          acknowledges only what elicits it. Local runs never met it: our own server acknowledges ACK-only packets as
          quinn does. Now a packet that elicits nothing takes an Application record only while fewer than half the
          records are held; past that it goes unrecorded (as it did with the ring full), so the other half always
          holds what must be acknowledged, and the first such packet's acknowledgment releases the rest. A
          non-eliciting record serves the ACK frames' trimming (12a's `.ack_named`) and ECN's count, both fine with
          fewer. `QuicStreamEdgeTests.SendsCreditThoughItsAcknowledgmentsAreNeverAcknowledged` (RFC9000-4.2-5: 300
          forged packets each answered by an ACK alone, none acknowledged - the ring holds exactly 128 of them, and
          half a window consumed sends MAX_STREAM_DATA at once, the 129th record) failed first (256 records) and
          passes; the whole suite passes (6,920 tests). Mutation testing, 7 mutants of the rule - no half, the test's
          sense inverted, one record more, a quarter, the Initial ring's path, the Application test inverted - 6 caught
          by the test, 1 equivalent (QR_IN_FLIGHT in place of QR_ACK_ELICITING differs only for a 1-RTT ACK padded
          behind a client's Initial, which goes before anything but 0-RTT records could hold half the ring; said
          beside the code). The rule runs for every packet sent (ha_quic_sent: a branch, and in the Application space a
          flag test and a compare), so it was measured on the flagship (`flagship-ab.sh`, HTTP/3, LOADS=a, GRO on, 4
          pairs of 4 rounds of 10 s against 2687ced0 in a worktree of its own): large 1.007 (pairs 1.034, 1.071, 0.997,
          0.984; couples 1.052 and 0.991), small 1.023 (couples 1.028 and 1.009) - within the A/A's spread (1.014 and
          1.023), the couples apart on large: no cost measurable. (A first run read large at 1.060; a probe of mine had
          loaded the same CPUs meanwhile, so it was discarded and the A/B run again on a quiet machine.) Rerun with the
          fix (08:29) against the eleven: transfer, blackhole and both rebinds 37 of
          44. Six of the seven left are the rebinds against nginx, haproxy and go-x-net, which quic-go's and ngtcp2's
          clients fail the same (control runs): the servers'. The seventh, mvfst's transfer, failed the same way before
          the fix (-ECONNRESET, not the stall): mvfst reset the 5 MiB file's stream about 5 s in, with error 2^62 - 1,
          its log saying "Failed to unregister write callback during cleanup", while it was still sending it, nothing of
          the client's on that stream before it - and quic-go's and ngtcp2's clients pass it (their streams' windows
          512 KiB and 16 MiB, ours 4 MiB). (2026-12-12: found - the window after all, through proxygen's 5-second
          transaction timeout; "mvfst's transfer, explained" below.)
        - *Our client against the runner's 17 servers, the full run with the fix* (11:19-14:39 UTC; a 09:10 run died at
          its ninth server, VM 920's 40 GB disk filled with the cases' captures - 1.3 GB a server - as its ssh session
          ended: runs now start detached, a pruner beside them). Every case each server takes, 22 of them, and the two
          measurements: handshake, long round trip, multiplexing, blackhole, key update, transfer loss and corruption,
          IPv6 17 of 17; transfer 16 of 17; resumption 16 of the 16 taking it; ChaCha20, Retry and HTTP/3 15 of the 15
          taking them; the amplification limit 15 of 17; port rebinding 14, address rebinding 13; 0-RTT 12 of 15;
          handshake loss and corruption 11 of 16 each; ECN 7 of 7; version 2 5 of 9; connection migration 0 of 6.
          Goodput over the 10 Mbit/s link 8.7 to 9.6 Mbit/s against every server, and beside competing TCP 3.1 to 8.6.
          Each failure's cause, from its capture or the runner's own check, and control runs with quic-go's and ngtcp2's
          clients where they decide:
          - *The servers':* the rebinds against nginx, haproxy and go-x-net (the controls fail them alike); mvfst's
            address rebinding, on the runner's check of the server (its first packet on the new path carried no
            PATH_CHALLENGE; it passed at 08:29); the amplification limit against mvfst, which exceeds it (the controls
            fail it alike); and against msquic, the amplification limit and 19 and 15 of the 50 handshakes under loss and
            corruption: when a ClientHello's first datagram arrives alone, msquic acknowledges it under a Source
            Connection ID (the client's original Destination ID) and answers the whole hello under another, and
            RFC9000-7.2-7 makes the client discard every packet with the second - those handshakes never complete.
          - *Our choices:* connection migration (not built, above); version 2 against aioquic, picoquic, haproxy and kwik,
            which follow the client's preference, and the client prefers version 1 (`client_quic.asm`'s versions [1, 2];
            RFC 9368 3: descending preference) - ngtcp2's interop client, set to prefer version 2 in that case, passes;
            0-RTT against haproxy, msquic and rama, the runner allowing the client 1-RTT octets of half its requests'
            size: the first flight's 12,000-octet window holds the two-datagram hybrid ClientHello and 8 datagrams of
            0-RTT, the rest of the 40 requests (7 against haproxy) waiting for the handshake, and the client's DPLPMTUD
            probes (1,472 octets) in its first idle moments - quic-go's and ngtcp2's clients pass all three; and the
            handshakes under loss against quiche, kwik and neqo (one or two of 50 each) and lsquic (17 and 12), each a
            connection silent 10 s - the two-datagram hello needs both of an attempt's datagrams through, the backoff
            doubles from a second (RFC 9002 6.2.1), and in the first run's capture no datagram of lsquic's reached the
            client in 16 of its failed connections.
          - *Unexplained then:* mvfst's transfer, as above (explained on 2026-12-12, below).
          Not changed, each put to the owner: a setting for the client to prefer version 2, and the interop image
          offering X25519 alone (a one-datagram ClientHello) - the owner's choices are the next bullet but one.
        - *Our server against the runner's 16 clients again, with the fix* (14:39-17:38 UTC; the half-ring rule is the
          server's too, so every case again, and both measurements, a first in this role): handshake, transfer, long
          round trip, multiplexing, blackhole, the amplification limit, transfer loss and corruption, IPv6 15 of 15;
          ChaCha20 and key update 11 of 11; Retry and resumption 13 of 13; 0-RTT 12 of 13; HTTP/3 14 of 14; ECN 7 of 7;
          handshake loss and corruption 13 of 14 each; v2 8 of 9; address rebinding 14 of 15, port rebinding 13 of 15;
          connectionmigration declined (16). Goodput 9.2 to 9.4 Mbit/s against the 15 taking it; beside competing TCP
          3.0 to 6.8 against 13. mvfst's three and quinn's v2 fail as before; the rest:
          - *aioquic's two rebinds - a rebinding inside the handshake:* aioquic's client starts about 1 s into the
            simulation, when the simulator's first rebinding comes. rebind-addr: the ClientHello's two datagrams came
            from 193.167.0.100:57365 (1.028 s on the server's capture), the client's acknowledgment, Finished and
            request 33 ms later from 193.167.0.224:59022. rebind-port: the server's answer to the ClientHello (1.0014
            s) met the simulator's NAT after the rebinding ("unknown binding ... dropping packet"), and the client sent
            its ClientHello again from the new port. ha_quic_path_rx drops a server's datagram from a new address while
            the handshake is unconfirmed, so neither handshake could complete: in rebind-addr the server's probes went
            to the old address until the amplification limit (three times the hello's 2,400 octets) stopped them, and
            the client idled out at 30 s; in rebind-port the first connection idled out and the client's ClientHello at
            51 s began a new one, whose 10 MiB the case's 60 s did not leave room for. msquic's server does the same
            (`QuicConnGetPathForPacket`: "Ignore packets on any other paths until connected/confirmed"), and so does
            ngtcp2's (`ngtcp2_conn_read_pkt` in SERVER_INITIAL and SERVER_WAIT_HANDSHAKE: "ignore packet from unknown
            path during handshake"). Kept as designed: RFC 9000 9 builds the handshake on a stable address, and
            following one mid-handshake would send the handshake's replies to an address nothing has validated.
            Controls (18:25-18:33 UTC, both cases twice): our server failed all four runs again (the handshake
            stalled: aioquic's handshake retransmitted 8 times, "took longer than 60s", "Missing files", "only a single
            client IP address"); ngtcp2's server three of four the same way (rebind-port twice and rebind-addr once
            "took longer than 60s" after 8 retransmissions; the other rebind-addr passed, its rebinding after the
            handshake); msquic's server four of four, the file downloaded but "Expected exactly 1 handshake. Got: 2".
            The first full run (01:32) had passed both against ours: whether the rebinding lands in aioquic's
            handshake is the start's timing.
          - *neqo's port rebinding:* "PATH_CHALLENGE without a PATH_RESPONSE", the first challenge on a new path lost as
            in the first run (above): RFC 9000 13.3 gives every PATH_CHALLENGE sent a new payload, and the runner counts
            only the first one on each path.
          - *crosstraffic against xquic and msquic - the clients' own time limits:* the case downloads 25 MiB
            (26,214,400 octets) beside an iperf TCP flow. xquic's endpoint runs its client with `-K 30`: the run ended
            at 30 s (conn_persist 29,999,169 µs, no error) with 10,724,120 octets, 2.9 Mbit/s. msquic's runs its
            client with `-timeout:50000`: "Request closed incomplete" at 49,944 ms with 23,499,726 octets, 3.8 Mbit/s.
            Within those limits, 25 MiB needs 7.0 and 4.2 Mbit/s. Controls (18:15-18:24 UTC, the same clients against
            quic-go's and ngtcp2's servers): xquic's client failed against both alike (12,165,657 and 16,821,905 octets
            at its 30 s: 3.2 and 4.5 Mbit/s); msquic's client passed twice against quic-go's server (46.6 and 48.3 s:
            4.5 and 4.3 Mbit/s) and failed its third run ("Request closed incomplete" at 49,946 ms), and passed five of
            five against ngtcp2's at 5.4 Mbit/s (± 0.2). A server's share beside the TCP flow is its congestion
            controller's (ours CUBIC with HyStart++, the default 5e measured): recorded, not chased.
        - *The owner's two choices* (2026-12-11, each of three options shown as pages; the decision rows of section 1):
          the client keeps preferring version 1 - a caller setting to prefer version 2 was offered and not taken -, and
          the interop image keeps the library's hybrid key share, X25519 alone measured beside it. The measurement
          (17:39-18:14 UTC, VM 920): `endpoint.c`'s QNS_GROUPS names the client's groups in order, from the image's
          environment (`build.sh` passes it as a build argument: the runner gives its endpoints no environment of their
          own); an image built with 0x001d alone (X25519, a one-datagram ClientHello) ran handshakeloss and
          handshakecorruption against quiche, lsquic, kwik, msquic and neqo, and zerortt against haproxy, rama and
          msquic; the default image then ran the same, and was built again for the runner. Handshakes timed out of 50,
          loss / corruption: X25519 alone quiche 1/0, lsquic 0/1, kwik 1/0, msquic 4/4, neqo 0/0 - 11 of 500, 5 of the
          10 cases passing; the hybrid 0/0, 17/14, 5/3, 22/21, 0/0 - 82 of 500, 4 passing (one timeout fails a case).
          msquic's eight under X25519 have the hybrid's cause through another door: in each, the first datagram of the
          client's to reach msquic was the second of a probe timeout's pair - after a lost one-datagram hello the
          client's probes are the hello and a PING (ql_reclaim finds one record to send again, and a probe with nothing
          left to carry is a PING, RFC 9002 6.2.4-5) - and msquic acknowledged the PING under the client's original
          Destination ID, then answered the hello under its own, which RFC9000-7.2-7 makes the client discard. Not
          changed, a candidate for the owner: a pair carrying the hello twice (6.2.4-4#2: previously sent data MAY be
          sent) would close that door and give each round two chances under loss; the hybrid's pair already carries its
          two halves. 0-RTT, the 1-RTT octets of the 5,000 allowed: X25519 alone 4,874 (haproxy), 3,016 (msquic), 5,675
          (rama); the hybrid 5,904, 5,688, 5,699 - X25519 alone passes against haproxy and msquic, neither image
          against rama.
      - **12d, browsers and curl over HTTP/3** (2026-12-11; `tests/interop/run.sh`'s peers `browsers_h3` and `curl_h3`,
        in CI's interop step): the server's HTTP/3 against the clients people run, each verifying the chain as it
        would any site's. 35 cases, every one passing at its first run once the cases themselves were right - no
        departure of ours found.
        - *Chromium and Firefox* (`tests/interop/browser_h3.py`; Playwright 1.56.0's Chromium 141 and Firefox 142): the
          page, 1,000,000 octets, a 300,000-octet POST echoed and 200 requests at once (past the 128 streams
          httpasm-serve allows at a time), each over HTTP/3 by the server's page and by the browser's own
          nextHopProtocol ("h3"); both chose X25519MLKEM768. What reaching it took:
          - Neither engine's QUIC takes Playwright's ignore_https_errors: Chromium closed its handshake itself with
            "certificate unknown" (ERR_CERT_AUTHORITY_INVALID in its net log), Firefox its session with
            SEC_ERROR_UNKNOWN_ISSUER - while both took the same chain over TCP. Each now trusts the test CA through an
            NSS database made for the run (`nss_trusting`: certutil, libnss3-tools in CI) - Chromium's under the HOME
            it runs with, Firefox's its profile - so the chain is verified in full.
          - Chromium sent its QUIC for "localhost" to ::1 alone (its net log: UDP_CONNECT [::1]:PORT, the write refused,
            ERR_QUIC_HANDSHAKE_FAILED), where httpasm-serve does not listen, so its URL names 127.0.0.1; and it takes
            HTTP/3 from an Alt-Svc only for a chain under a root it ships (is_issued_by_known_root), so QUIC is forced
            for the origin (--origin-to-force-quic-on, which lifts that check for it too).
          - Firefox learns HTTP/3 from the first load's Alt-Svc (that load over HTTP/2, the next over HTTP/3), but only
            with network.http.http3.disable_when_third_party_roots_found off: on, its default, a root the user added -
            the test CA - turns its HTTP/3 off altogether (four loads stayed on HTTP/2). Its
            alt-svc-mapping-for-testing preference was not taken.
        - *curl 8.23.0* (`tests/interop/curl/build.sh`: ngtcp2 1.26.0's QUIC, its crypto on OpenSSL 3.5.9's QUIC
          interface, and nghttp3 1.19.0, every library static - curl's HTTP/3 that is not experimental; neither
          Ubuntu 24.04's curl nor CI's speaks HTTP/3. `tests/tools.sh` pins ngtcp2's tarball by its checksums.txt and
          curl's by the hash taken once its signature verified against Daniel Stenberg's release key; 8.24.0 was two
          days old): 26 cases - the page, 16 MiB, 5 MB echoed, 200 requests on one connection 50 at a time (a stream
          limit counts every stream ever opened, so MAX_STREAMS is what lets 129 to 200 open; all 200 at once is no
          test of it - curl opens a second connection for what a full one cannot take), HTTP/3 learned from an
          HTTP/1.1 answer's Alt-Svc, a saved session resumed, 0-RTT, a spent ticket offered again (the single-use
          store refuses it: a full handshake, the request answered all the same), every suite, 13 groups (the three
          hybrids and FFDHE up to 8,192 bits, whose shares make ClientHellos of two Initial packets) and the RSA and
          Ed25519 chains' schemes. curl keys the sessions it saves by its options, --tls-earlydata among them, so a
          session saved without it is never offered with it: the 0-RTT case's two runs both ask for early data.
        - *httpasm-serve's QUIC side gives tickets* (`tests/interop/serve.c`): --tickets and --early-data held for
          TCP alone, so no client could resume over HTTP/3 against it. QUIC's TLS configuration now takes the same
          ticket keys, or with --early-data the same single-use store, its 0-RTT allowance 0xFFFFFFFF (RFC 9001
          4.6.1) - safe to share: a ticket says it came over QUIC (HTTPASM_TLS_TICKET_QUIC), and neither transport
          takes 0-RTT with the other's.
        - *The coverage gate names lines* (`tests/coverage/report.cs`): an unlisted key's line now lists the lines of
          its markers that did not run, and a stale key's its listed count and the lines still unrun. One key's text is
          often several instructions' (ha_quic_flow_out has 15 `jc .done`), and a CI log shows only those lines.
        - *The coverage gate, whole again* (CI 12a5, 12b and 12c1 failed it, the rest of each run green). 12a5's
          four-octet packet numbers had moved every packet's end, so eight room edges the tests met by chance went
          unrun; 12c's merged corpora reached all but two of them again, and 12c1's gate named 20 markers more - 12c's
          own code - and three entries stale. Settled:
          - *By tests:* `HoldsControlFramesTheTicketsLeaveNoRoomFor` (above: the room before ha_quic_flow_out's frames
            set octet by octet by a server's tickets, so `.single`'s and `.pair`'s no-room edges, MAX_STREAMS' stop and
            RESET_STREAM's type check run by construction); `ClosesWithATlsAlertOnHeldCryptoData` (TLS's failure on CRYPTO
            data that waited in the ring: ha_quic_crypto_in's drain); `KeepsTheEarlyMarkOnHeld0RttData` corrected - it
            swapped the first flight's second and third datagrams, and under a hybrid key share the second now carries
            the ClientHello's end, so the third's 0-RTT came before any 0-RTT key and was lost and sent again, no octet
            ever waiting (the pool's 0-RTT mark unrun): it now swaps the first two datagrams of 0-RTT alone after the
            hello's last; `HqClientTests.WaitsForTheServersStreamCredit` (qc_open_hq finding no stream); the fault sweep's
            hq-interop half (`tests/native/faults.c`'s hq_client_steps, in HTTP/3's step: a key update whose rounds poll,
            a 256 KiB answer, two requests in one send_many - every allocation and system call failed in turn).
          - *By entries* (`tests/coverage/unreachable.tsv`, each with its reason): 11 unreachable - the client's
            control-message walk (one receive option asked, one control message written), its hq-interop protocol
            checks (TLS holds the server to the one protocol offered), qc_open_hq's refused first write (as qc_open's), and
            httpasm_client_update_keys' end with no error (every way a connection ends names one) - and 2 rare, the flight
            rule's F2 and its resend of part of a flight with later packets behind it.
          - *Dropped as stale:* the three 12c's allowance sweep runs, MAX_DATA's no-room stop (the tickets' test), and
            ha_quic_ack_write's Largest Acknowledged not fitting (the corpora).
          - *Found by the fault sweep's hq-interop half - a key update that never ended* (`client_quic.asm`): under a
            lasting clock_gettime failure (the sweep's "clock_gettime EINVAL", every call refused) the child hung in the
            client's step, the connect done and httpasm_client_update_keys never returning. qc_clock_us reads 0 when the
            kernel refuses - zeroed first, as the TCP client's ha_clock_ms, which relies on each wait's own poll timeout to
            end it - but the QUIC client's waits end by the clock alone: qc_run, after a poll that timed out, read the
            clock again, found the end not reached, and polled again; HTTP/3's exchanges had passed the same failure only
            because their answers came, ending each wait by a flag, and the update's rounds wait for no flag (nor would
            the core take the update while its own time stood still). Now the block keeps a floor (`clock_floor`):
            qc_clock_us never reads less, and a poll that timed out raises it to that wait's end (now + its timeout) - a
            clock that moves is past it already, since poll waited that long at least, so nothing changes where the
            kernel answers. Under the lasting failure the step now ends by itself, every call of it succeeding: the
            update, the 256 KiB answer, the two requests. Mutation testing, 4 mutants of the floor - not applied, never
            raised, raised by its milliseconds taken as microseconds, the smaller of clock and floor - all caught by
            `faults lasting "clock_gettime EINVAL"`; the third only once that entry's hq-interop half gained a wait only
            time ends (a second key update after the 256 KiB answer, refused until three PTOs after the first settled:
            `scenario_clock_wait`, that entry's alone, as everywhere else it would lengthen each of the sweep's thousands
            of children), every other wait there being ended by traffic. The whole sweep then: every allocation and
            system call failed in turn, lastingly and one call at a time, no child hung (227 s).
      - **12e, the fuzzing campaign** (begun 2026-12-11): each of M4's 13 fuzzers - QUIC's codec, protection,
        connection, both roles' datapaths, tables and heap, TLS's QUIC mode, HTTP/3's frames and requests, QPACK and its
        differential against nghttp3, AF_XDP's frames - for two hours at once in WSL, where CI gives each 30 s a tier;
        the corpora merged after.
        - *Found in its first minute:* h3_frame's reference model disagreed with the reader on a GOAWAY whose Length
          passes 8 - the reader refuses it at its header with H3_FRAME_ERROR since 12b (the h3spec case "MUST NOT buffer
          an over-long frame"), the model still read the varint first and, the payload absent, ended the stream as cut.
          The library was right; the model is now (`tests/fuzz/h3_frame.c`), and the 16-octet input a seed
          (`tests/fuzz/seeds/h3_frame/refuse-value-length-past-8`: the old model fails on it, the new one passes all 218
          inputs). CI never saw it: its fuzzing step comes after the coverage gate, which failed in every run since 12b.
        - *The campaign's result* (06:57-08:57 UTC; h3_frame again for two hours on its fixed model after): nothing
          found in the library - 3.40 billion inputs in all, from xdp_frame's 1.11 billion and quic_codec's 1.07 billion
          down to the whole-connection fuzzers, quic_client's 105,000 (14 a second) and quic_server's 27,000 (3 a
          second), whose two hours are what CI's 30 s cannot reach. Its merge was skipped (fuzz-12e.sh merges only when
          every fuzzer ended clean, and h3_frame's first run had not) and done by hand after: tests/fuzz/one.sh's merge
          over the committed corpus, the working one and the seeds, fuzzer by fuzzer - 3,318 inputs before, 3,812 after
          (qpack_nghttp3 873 -> 1,197, h3_frame 194 -> 237, quic_client 282 -> 321; quic_table 80 -> 78 and xdp_frame
          77 -> 72, a smaller set reaching at least what the old one did). Committed apart (6e0ecb9b), as a corpus
          refresh is.
      - **12f, the rivals** (2026-12-11; `benchmarks/h3.sh`, its rivals built by `benchmarks/h3/build.sh` from pinned
        sources): HttpAsm's server against nginx 1.30.8, h2o (master d3e43fcf), quiche 0.30.1, ngtcp2 1.26.0's
        osslserver and OpenSSL 3.5.9's demo HTTP/3 server over HTTP/3, and against msquic v2.6.4 over hq-interop (msquic
        has no HTTP/3), each server on one CPU (2), each a fresh process a run, rounds paired with the order alternating.
        The load is written apart from every server: h2load (nghttp2 1.71.0) with HTTP/3 on ngtcp2 1.26.0, nghttp3 1.19.0
        and OpenSSL 3.5.9, on CPUs 8-15; msquic's pair runs quicbench's hq-interop load against both of its servers. The
        figure is the server's CPU time (/proc, its threads included) per request, per octet of the answers or per
        connection, with its share of the run's wall time; every answer's octets are checked against the body asked
        for. What the method took (smoke runs, each a finding of its own):
        - *The path's MTU:* over WSL's loopback (MTU 65,536) nginx sent 1 MiB answers in UDP datagrams of 14,828 octets
          on average (h2load: 5.6 GB in 378,294 datagrams), its per-packet costs spread over ten times the octets -
          2.6 GB/s at 0.36 ns an octet - where HttpAsm's DPLPMTUD stops at its configured 1,500 (1,433 on average). No
          path between machines carries such datagrams, so the runs take a network namespace whose loopback has an
          Ethernet's MTU, 1,500 (`MTU`; the script uses sudo for it).
        - *The load's size:* 4 load threads, 16 connections x 16 streams, drove httpasm-serve to 208,000 requests/s at a
          third of its CPU and osslserver to 455,000 at all of it - the load was the limit, and a server that waits
          batches less, so its cost a request is the dearer for it; 8 threads, 32 x 32 drove them to 618,000 and
          470,000. Each run reports its server's CPU share, so a reader sees which side the load held.
        - *Connections at a rate:* 200 at once (h2load -c 200 -n 200) took a second whatever the server - the burst of
          two-datagram hybrid ClientHellos overflowed the server's socket and the lost ones waited out the client's
          probe timeout. The connect scenario creates 2,000 at 500 a second (h2load -r).
        - *nginx's keepalive_requests* (1,000 by default) ended each connection mid-run, and h2load counted the streams
          it cut as failed: unlimited here. *OpenSSL's demo server* holds one connection at a time (a second arriving
          closes the first): its pair runs 500 connections one after another. *msquic's quicinteropserver* returns at
          its stdin's first character or end (a FIFO that never brings either), and binds dual-stack IPv6 sockets.
        - *The run* (10:23 UTC, 5 rounds of 8 s each, MTU 1,500; `benchmarks/results/2026-12-11-1023-h3-rivals.md`):
          rival / HttpAsm, the geometric mean of the rounds' ratios (HttpAsm's median cost against the rival's):

          | Rival | small: us a request | large: ns an octet | connect: us a connection |
          |---|---|---|---|
          | nginx 1.30.8 | 3.85x (0.86 : 3.57) | 1.02x (0.489 : 0.512), rounds 0.90-1.15 | 2.30x (130 : 290) |
          | h2o d3e43fcf | 2.89x (0.95 : 2.69) | 1.91x (0.497 : 0.954) | 1.25x (125 : 155) |
          | quiche 0.30.1 | 18.3x (0.93 : 17.83) | 1.86x (0.507 : 0.952) | 1.74x (110 : 190) |
          | ngtcp2 1.26.0 | 1.91x (0.98 : 1.99) | 1.29x (0.465 : 0.656), rounds 1.00-1.47 | 2.54x (105 : 290) |
          | OpenSSL 3.5.9 | - | - | serial 2.93x (180 : 540) |
          | msquic v2.6.4, HTTP/0.9 | 8.67x (0.56 : 4.84) | 2.17x (0.637 : 1.426) | - |

          HttpAsm costs less in every pair and scenario but nginx's bulk path, a tie at this MTU (rounds on both sides of
          1); of the other pairs' 70 rounds one is not above 1 (ngtcp2's large, 0.999). The load was the limit in places:
          the rivals ran at 99-101% of their CPU but h2o's small (32-57%), HttpAsm at 37-100% in small and 82-99% in large
          under h2load (98-101% under quicbench), so its costs there are those of a server that waits and batches less.
          The msquic pair ran twice: the first run's large stopped on its octets' check, quicbench having opened 8
          connections where large asks for 4 (a thread a connection at most now); the pair then ran again whole, its first
          small at 8.80x. nginx's 0.36 ns an octet over the host's loopback is the one figure here that HttpAsm's bulk path
          does not reach - with datagrams ten times an Ethernet's, which HttpAsm's configured MTU (config.mtu, 1,500 by
          default) does not send: recorded, not chased (a caller may raise config.mtu on such a path).

**M4 is complete (2026-12-11):** its proof (step 12 above) holds. The registry gate for M4's documents (12a: 1,386
rows of 19 documents, 943 proven by the tests that name them and 443 deferred, each with its reason, none open -
RegistryTests.AccountsForEveryM4Row); h3spec 0.1.15, required in CI (12b: 83 of its 86 cases run, none failing, 4
pending by its own verdict, 3 skipped as other readings of the RFCs); the QUIC interop runner in both roles (12c: our
server against its 16 clients and our client against its 17 servers, every failure's cause found - the peer's own,
the simulator's timing, or a choice the owner made - and the one defect it showed in each role fixed); Chromium,
Firefox and curl over HTTP/3 (12d: 35 cases); the fuzzing campaign (12e: all 13 of M4's fuzzers two hours each, no
finding in the library); and the benchmarks against nginx, h2o, quiche, ngtcp2, OpenSSL and msquic (12f: HttpAsm
costs less in every pair and scenario but nginx's bulk path, a tie). Every step of CI passes on it before main moves.
Two things stay open, each recorded in 12c: mvfst's reset of the transfer case's stream (its cause in mvfst not
found), and the instrumented builds' rare STREAM Length written wrong (never under Release's library; not found).
Two candidates wait for the owner, both measured in 12c: a probe pair carrying a one-datagram ClientHello twice, and
the interop image's key share. By the owner's order the work pauses here; M5 (the .NET interfaces) is next when they
decide.

**After M4: the owner's follow-ups** (2026-12-12; two rounds of options shown as pages, AskUserHtmlQuestion):
- *The picks:* next, "The two open findings", "And then M5"; the probe after a lost one-datagram ClientHello, "Repeat the
  hello"; the key share, "Keep the hybrid everywhere"; the reports, the nghttp3 and OpenSSL-demo drafts, "Dont mention
  HttpAsm in any shape or form" (msquic's not posted); the website, "Ratio charts, one core", "Measure four cores and
  suggest them".
- *mvfst's transfer, explained.* Three runs of our client against mvfst's server in the transfer case (VM 920, the
  runner's own image) failed alike, each with mvfst's qlog and log kept: the case downloads 2, 3 and 5 MiB at once; mvfst
  sent the three streams round-robin, about 400 KB/s each; at 5,056 ms from its first event it sent RESET_STREAM on
  stream 8, the 5 MiB file, error 2^62 - 1 (mvfst's GenericApplicationErrorCode::UNKNOWN), final size 1,959,645 - the
  highest offset sent -, while nothing of ours had come on that stream since the request (34 ms) but acknowledgments; its
  log: "Failed to unregister write callback during cleanup", from QuicStreamAsyncTransport::closeNowImpl, which proxygen's
  session reaches by closeNow or closeWithReset. mvfst's interop server is proxygen's HQ sample, whose HQParams sets
  `txnTimeout{std::chrono::seconds(5)}`: a transaction without progress for 5 s is aborted. Our client gives each stream
  4 MiB (client_quic.asm's QC_STREAM_WINDOW) and sends MAX_STREAM_DATA once half is read (quic_flow.asm); so the 5 MiB
  answer's first 4 MiB went into mvfst's transport at once and its last megabyte waited for our credit, which came only
  after 2 MiB were read - about 5 s at a third of the link - and the transaction timed out first. Controls, the same
  server and case: quic-go's client (512 KiB windows, MAX_STREAM_DATA every ~330 ms; its 5 MiB stream lived 8.8 s) and
  ngtcp2's (a 16 MiB window, the whole file within it; no MAX_STREAM_DATA before 8,157 ms, its 5 MiB stream ~9 s) pass.
  Only the stream larger than our window was ever reset, in every run since 2026-12-11. Not changed: our credit policy is
  RFC 9000 4.2's (never waiting for a BLOCKED frame, the sender never blocked at the transport), and a window sized for
  one sample server's timeout is no reason of its own; recorded.
- *The instrumented builds' rare wrong STREAM Length: not reproduced.* 94c718a1's Coverage library under its Release
  tests (RollsBackAFrameThePacketCannotHold with the seeds 201-3000 the failures came in, a temporary edit of its Seeds
  not committed), in conditions not tried after the WSL D-state period: 383 runs of the 2,800 seeds with 8 processes at
  once on a quiet machine (1,072,400 seed runs) and 264 beside 16 busy loops and 12 GB of memory touched in a loop
  (739,200): all 1,811,600 passed, where the rate of 2026-12-11 (about one seed run in 700) predicts some 2,600 failures.
  The writer cannot produce 00 xx: quic_flow.asm sets the length's 0x4000 right before its 2-octet store, and the
  instrumentation's markers are RIP-relative byte stores into their own region, touching no register or flag (read in the
  instrumented source). Every failure came while WSL held a process in uninterruptible sleep (~03:50-06:00 UTC); closed as
  that environment's, the test kept as its detector at its 24 seeds.
- *Repeat the hello, built* (quic_loss.asm, quic_send.asm, conn.inc's .hello_again/.hello_len in .probes' padding - the
  connection's size unchanged): ha_quic_loss_expire writes the repeat at every PTO, after every space's probes are owed
  and reclaimed - 1 for a client's Initial PTO whose recovery window holds octets, else 0, the anti-deadlock PTO 0 (its
  probe a padded PING, 6.2.2.1-3) - branch-free (seta/setz and two ANDs: no edge to cover), with the window's length;
  quic_send.asm's .initial_hello, out of line on the Initial branch alone (every other level's path as it was), arms the
  window again below its end for an Initial packet that carries nothing ack-eliciting while a probe is owed, and the
  CRYPTO frame goes as any window's. The rule follows the window, not the records: at a second PTO the one-datagram
  hello's two copies are two records of one range, which a count of records would take for enough to fill the pair.
  `QuicRecoveryTests.RepeatsAOneDatagramClientHelloInBothProbes` (X25519 alone: both probes carry the hello whole, at
  backoffs 1 and 2, and the last pair's second datagram alone completes the handshake; the hybrid share: its two halves,
  one a probe, as before), `KeepsThePingInAServersSecondInitialProbe` (a server's X25519 flight: the second Initial probe
  still a PING), and `BreaksTheDeadlockWithAPaddedInitial` extended (the anti-deadlock probe lost, the next PTO's two
  probes PINGs, no CRYPTO frame). Mutation testing, 13 mutants of the change (`mut-hello`): 11 caught - the empty window
  counted, servers repeating, the length unstored, the anti-deadlock clear or the repeat's store left out, the eliciting
  test, the clear on taking, the window armed empty or one octet short, the branch to .initial_hello, the test inverted -
  and 2 equivalent, each said beside its code (the PTO's space untested: a client's Initial space is gone before another
  space's PTO; the count ANDed without setnz: only the pair's second probe, its count 1, reaches the repeat).
  *Measured* on VM 920 (17:06-17:48 UTC, the runner's own setup): the X25519-alone image (QNS_GROUPS=0x001d) built from
  this library and from 94c718a1's, in turn, twice - new, old, new, old, so drift hits both alike -, each run the
  handshake loss and corruption cases against quiche, lsquic, kwik, msquic and neqo, 50 handshakes a case, 500 a run.
  Handshakes not done within the client's 10 s: 2 and 1 of 500 with the change against 13 and 9 without - msquic 0 and
  0 against 6 and 5, lsquic 0 and 0 against 2 and 2, kwik 0 and 0 against 2 and 1, quiche 2 and 1 against 3 and 1,
  neqo none -, so 3 of 1,000 against 22; cases passed 8 and 9 of 10 against 4 and 4. Beyond msquic's trap, the pair
  brings the hello to any server with either datagram - by the cases' 30% a datagram, through 91% of the time against
  70% (arithmetic, not measured) -, so fewer handshakes run into the doubled timeouts. quiche's few come with both
  libraries: not this change's, not looked into further. The default image (the hybrid share) rebuilt from the new
  library afterwards.
- *The reports:* openssl/openssl#34387 (as Nucs; reproduced with curl 8.23.0's HTTP/3 alone on master's demo source -
  HEAD answered with 1,000 octets of content, curl's (56) ERR_CLOSING; a second request on one connection aborting the
  server in set_id_status's assert(0); the one-connection-at-a-time item dropped, the demo saying so of itself). nghttp3's
  not posted: fixed upstream by a0d859c9e4a6 (2026-11-13, "Fix QPACK encoder field section prefix" - max_ents from
  decoder_max_dtable_capacity, where 1.19.0 took ctx.hard_max_dtable_capacity), after 1.19.0 and not yet released.
- *The website:* the two one-core ratio charts on the Benchmarks page (AsmFoundation ad2250a). For four cores, `h3.sh`
  learned SERVER_WORKERS - each server's workers on SERVER_CPU's list; nginx's master and worker processes summed through
  /proc's children; quiche's, ngtcp2's and OpenSSL's one-thread examples refused, leaving nginx, h2o and msquic - and
  raises its open-files limit to the hard one (msquic's quicinteropserver opens the file asked for on every request, its
  InteropServer.cpp, and under 4,096 streams at once ran out of 1,024: 1,671,519 answers carried 89,337,264 octets where
  128 each were due). The first four-core run (19:12 and 19:21 local; four workers on CPUs 2, 4, 6, 8, 20 load threads
  on 10-31, 5 rounds of 8 s) is thrown away: Windows was 55-100% busy outside WSL all through it - another session's
  eight Python workers since 17:42, an Android emulator on 5-6 logical processors since 17:55, a game - which nothing
  inside WSL shows, and every server cost more a unit than on one core (HttpAsm's 128-octet request 2.16 µs against
  0.86, nginx's 6.51 against 3.57, msquic's 37.39 against 4.84). Its ratios are not published. It runs again once the PC
  is quiet - under 2 busy logical processors outside WSL and 0.5 inside, three minutes running - after a one-core
  control (nginx's pair, 3 rounds: HttpAsm's cost should be the one-core run's again), the host's load sampled every 2 s
  throughout; then the charts go to the owner.

**Phase G: the gateway's library parts** (approved by the owner 2026-12-01; built on branch
`gateway` in a worktree, merged after M3 lands - the owner's "now, on a separate branch"):

*Why.* On the homelab, a page proxied through Caddy costs 312-321 µs per request on a reused
connection, and 2.96-2.98 ms for a new HTTPS connection. A probe on this library's public API
(TLS 1.3 server, deferred answers, the blocking client) did the same in 106-127 µs and
2.26-2.30 ms, beside Caddy in the same container on the same CPU
(ContainersAsm `benchmarks/results/2026-12-01-request-costs`). The probe answered from threads
of its own: 17-35 µs of each request was the hand-off between threads. Phase G puts the
upstream calls inside the workers, where the hand-off disappears and a slow application never
stalls other clients.

*Scope, the owner's picks:*
- "Fast routes beside Caddy": a gateway on its own address takes the request/response
  applications first (weather, map, movietime); WebSocket and streaming applications stay
  on Caddy until tunnels and streamed answers exist.
- "Async client in the event loop": what follows.
- "Library module + thin program": this library holds the upstream client and the proxy
  module. The gateway is "a asmproj consuming HttpAsm nuget", outside this repository.

*Step G1: the asynchronous upstream client.* A second kind of connection in the same worker
loops:
- **Its connection.** An upstream connection is a `conn` with `C_UPSTREAM`, plus an extension
  after it (its pool, its member, the exchange it serves, the response's records). It is
  registered like any connection: epoll data or io_uring user_data is its pointer and tag, and
  `ha_interest_mask` gives its events from its state (connecting: OUT; sending: OUT; waiting
  for a response or idle: IN and RDHUP). Under io_uring it uses one-shot polls and the same
  non-blocking system calls as under epoll: one code path for both backends.
- **Its pools.** Each worker keeps one pool per upstream it serves (no locks): idle
  connections (newest first), a count of busy ones, and exchanges waiting for a connection
  past `max_connections`. A member that failed a dial rests `fail_duration`, kept as one
  shared atomic timestamp, so every worker skips it at once.
- **Its timers.** The worker's deadline list only stays ordered because every entry uses the
  server's idle timeout. Upstream connections carry several timeouts, each chosen per
  upstream (connect, response head, kept-alive idle), so they sit in a small per-worker
  min-heap. The worker waits until the earlier of the two.
- **Its codecs.** The request is written by `httpasm_h1_write_request`, and the response is read
  by `httpasm_h1_parse_response` and the chunked decoder: the codecs the blocking client
  already proves.
- **The answer stays on the worker.** When the response is complete, the worker calls the
  caller's `done(context, exchange, response, error)` with the exchange in a callback state.
  There, `httpasm_exchange_respond` applies the answer at once, by the same steps a posted
  completion takes (`handle_completions`), with no post, no eventfd and no thread switch. A
  `done` that does not answer leaves the exchange deferred, answerable later from any thread.
- **Fail-over, as Caddy is configured for these applications:**
  - policy first;
  - a failed dial rests the member 30 s (`fail_duration`);
  - members are tried for up to 5 s (`try_duration`: a fastrund restart).
  
  A request is retried on another connection only when it provably never left (the connect
  failed, or a kept-alive connection was found closed before the request went out: the
  blocking client's documented rule), or when it is idempotent (RFC 9110 9.2.2) and lost a
  reused connection before any octet of the answer came (RFC 9112 9.3.1 allows a user agent
  to retry those: the race of a request and an upstream's idle close). A retry starts no new
  dial once `try_duration` passed since the first try, as Caddy stops at `lb_try_duration`.
- **Kept-alive connections close after 5 s idle** (`keepalive_ms`). fastrun's activators count
  open connections to stop an idle application, which is why Caddy's configuration says
  `keepalive 5s`.
- **Answers are whole in G1.** `max_response` is configurable, with the owner's note: "if we can
  performantly expand buffer if >8mb surpassed". The input grows by doubling; past 1 MiB it
  moves once into a mapping of its own, which then grows with `mremap` (the kernel moves page
  tables, not octets) and is given back when the connection idles. glibc's `realloc` does so
  only above its dynamic mmap threshold, which rises as large blocks are freed, so it could not
  be counted on. Its default is 64 MiB, not the 8 MiB first proposed. Streamed answers come with
  incremental answers in the server API (head now, body later), in a later step.
- **Ends.** A client that closes while its request is upstream leaves a zombie (the server's
  rule): the upstream answer is read and dropped, and the upstream connection stays reusable.
  A stop closes idle upstream connections at once, and the rest with their exchanges.

*The API (C ABI and `httpasm.inc`):*
- `httpasm_upstream_create(options)` and `httpasm_upstream_destroy`:
  - the members (IPv4 and port);
  - the policy, an enum (the owner's "Enum");
  - the timeouts, `max_connections` and `max_response`.
- `httpasm_exchange_send(exchange, upstream, request, body, length, done, context)`, in a
  handler or in a `done`: it returns at once.
- `done(context, exchange, response, error)`: on the exchange's worker, with an
  `httpasm_client_response` (head, fields, decoded body, trailers) or an error:
  - `-ECONNREFUSED`: every member resting;
  - `-ETIMEDOUT`: connect or response head;
  - `-ECONNRESET`;
  - `-EMSGSIZE`: past `max_response`;
  - `-HTTPASM_ERROR_*`: an invalid response;
  - `-ENOMEM`.

*Step G2: the proxy module* (built 2026-12-01, `src/HttpAsm/proxy.asm`; httpasm.h "The proxy"):
- **The API.** `httpasm_proxy_create(options)` takes routes - an exact host compared without
  case and without the request's port, or the default route - each bound to an upstream, the
  access rules, the fingerprints and `certificate_tls`. `httpasm_proxy_handler` is an
  `httpasm_handler` (its context: the proxy): it routes by the request's authority and forwards
  with `httpasm_exchange_send`. `httpasm_proxy_update` swaps the whole set live;
  `httpasm_proxy_destroy` once no server runs it. A host with no route and no default gets 421
  (Misdirected Request), as does an HTTP/1.0 request that names none; CONNECT gets 501.
- **Forwarding.** The hop-by-hop fields stay behind both ways (RFC 9110 7.6.1: Connection and
  the fields it lists, Keep-Alive, Proxy-Connection, TE, Transfer-Encoding, Upgrade, Trailer,
  Proxy-Authenticate and -Authorization, as Go's httputil); so do the request's own framing
  (Content-Length, Host, Expect) and its trailers, and the answer's Content-Length and Date,
  which the server writes itself. HTTP/2's :authority becomes Host, and its split cookie fields
  are joined, "; " between them (RFC 9113 8.2.3). An absolute-form target goes on as
  origin-form. X-Forwarded-For, -Proto and -Host replace any the client sent; Early-Data: 1 is
  added for a request that came in 0-RTT data (RFC 8470 5.1). A HEAD's answer keeps the
  upstream's Content-Length: the response parser frames it as bodiless without reading the
  field, so the proxy reads it. Failures: 504 when the upstream timed out, 503 when the server
  stops or memory ran out, 502 for everything else (refused, reset, too large, invalid, or an
  answer the client's protocol cannot carry).
- **Access: more of the gate in this library** (the owner's note: "See if any additional
  developments are befitting HttpAsm library"). Rules by the client's network, the first that
  holds it deciding: ALLOW, DENY (403) and CERTIFICATE - served only over TLS with a client
  certificate whose leaf's SHA-256 is listed (a resumed session's leaf hash counts), 403
  otherwise. No rule holds the client: served. `httpasm_proxy_tls_select` gives `certificate_tls`
  (a configuration that asks for a certificate) to the clients a CERTIFICATE rule covers and the
  server's own to everyone else, so the LAN is never asked. Caddy's sysd gate is two rules: the
  VPN's address CERTIFICATE, everyone else ALLOW; over :80 the same rules answer the VPN 403.
- **New in the driver for it:**
  - `httpasm_exchange_peer`: the client's address, kept from accept4 (which writes it as part
    of the call: no getpeername);
  - the server options' `tls_select` (now 88 octets): a connection's TLS configuration chosen
    by its client's address before its handshake, its memory sized by the chosen one;
  - `httpasm_exchange_respond` never reads the body of an answer that sends none (HEAD, 1xx,
    204, 304), and makes no room for it in a deferred one: HEAD's length is its Content-Length.
- **The live swap.** A table is one block, read-only once published. The proxy keeps the
  current table, a version, and two reader counts on cache lines of their own. A reader (the
  handler, tls_select) counts itself under the version's parity and rechecks the version; an
  update publishes the new table, moves the version with `xchg` (a full barrier), and waits for
  the old parity's readers only - a handler's time - before releasing the old table. Readers
  that came later count under the other parity, so load never starves an update. The handler
  pays two locked instructions; proxy_done reads no table, so a swap never waits for upstreams.
  The TLS configurations swap through `certificate_tls` and the program's own SNI callback; a
  replaced configuration must outlive the connections that started under it.
- **References.** The swap needed one piece the design did not show: an upstream is referenced
  by its creator, by each table that routes to it, and by each worker's pool, which may still
  hold its connections. `upstream.refs` keeps the owners in its high half and the pools in its
  low half, and whoever takes it to zero frees it. A pool of an upstream no owner holds closes
  its idle connections at the end of its worker's turn and goes once empty.
  `httpasm_upstream_destroy` now releases the caller's reference: a program may release an
  upstream as soon as a proxy holds it.
- **Proven:** `PeerTests` (6) and `ProxyTests` (21) on both backends - routing, 421 and 501,
  every forwarding rule against a scripted upstream's raw head, the answer's fields, bodies by
  length and chunked, origin-form targets, HTTP/2 cookies, HEAD over HTTP/1.1 and HTTP/2, the
  failure statuses, the access rules, the certificate gate over TLS with listed, unlisted and
  no certificates, an update under load (every answer 200 from the old or the new upstream),
  refused updates, and a replaced upstream's idle connection closed at once rather than after
  its 30-second keep-alive; a request past the handler's own room (built on the heap), the
  Connection field's limit of sixteen options, clients bound to other loopback addresses
  (X-Forwarded-For's octets of every width, the rules' masks); h2spec's 146 cases with the proxy
  as the server's handler.
- **Measured** (`benchmarks/results/2026-12-01-1506-proxy.md`): in CT 104, paired with G1's
  probe handler over eight rounds, a proxied request on a reused HTTP/2 connection took 107 µs
  through the proxy module and 108 through the handler (the bar: 106-108); against Caddy, a new
  connection's first byte 2.27 ms against 2.95-2.99. On requests that never use an upstream, G1
  and G2 together cost nothing measurable on either backend (`ab.sh`: h1, h1-pipelined,
  h1-close, h2; io_uring's h1-close checked with the trees swapped).

*Step G3, outside this repository:* the gateway program, an asmproj on the HttpAsm package,
with these pieces:
- its configuration;
- :443 with TLS and :80 in the clear (Caddy serves these names over plain HTTP too);
- the gate;
- deployment beside Caddy in CT 104, on a second address.

Measured against Caddy per moved name; a name's rollback is its DNS record.

*Gates.* HttpAsm's own gates apply (where each stands after G2):
- every tier on both backends (G2: the suite at v3 on both; the other tiers before the merge);
- fault sweeps (refused, reset, slow, half-closed, oversized answers: G1's and G2's tests cover
  refused, reset, slow and oversized; half-closed is open);
- a differential against the blocking client (open);
- the proxy's header rules and smuggling cases (the rules: `ProxyTests`; smuggling rests on the
  server's parser, which refuses conflicting framing before any handler runs, and on the proxy
  re-framing every body by length; dedicated cases are open);
- h2spec through it (done: `ProxyTests.PassesH2specThroughTheProxy`);
- the probe's numbers as the bar on the homelab: a proxied request on a reused connection at or
  below 106-108 µs on CT 104 (met: 107 µs through the proxy module, paired with G1's 108).

*Merged into M5's branch* (2026-12-12, after M3 and M4 had landed on `main`: the merge the approval
named, made now because M5's client handler stands on G1's asynchronous client - "M5's client",
below). Phase G was written on M3's tree, before M4; what the two met at, and what was decided:
- **The exchange's states:** M4's `X_PUSHING` had taken 5, phase G's `X_UPSTREAM`'s number;
  `X_UPSTREAM` is 6 and `X_CALLBACK` 7 - every test of a state is an equality (read across the
  sources), so the numbers carry no order.
- **The ABI's struct ids:** phase G's five (44-48) follow M4's 98: `httpasm_upstream_member` 99,
  `_options` 100, `httpasm_proxy_route` 101, `httpasm_access_rule` 102, `httpasm_proxy_options` 103.
- **`httpasm_server_options`:** 136 octets, phase G's `tls_select` and its context after M4's
  fields (120 through `xdp_ifindex` and its padding: the "112" its comments still said was 6b's).
  The ASP.NET Core server's mirror and the tests' gained the two pointers.
- **The completions:** `handle_completions` keeps M4's dispatch by kind (QUIC, HTTP/3, the two
  promises) and hands a TCP exchange's answer (EK_TCP) to phase G's `ha_completion_apply`, the
  steps an answer given inside an upstream `done()` shares; the stop closes upstream connections
  (`ha_up_stop`) before QUIC's; the epoll dispatch keeps M4's tags and phase G's upstream events.
- **An IPv6 client fails closed** in phase G's IPv4-only interfaces (M4 6a's listener is
  `IPV6_V6ONLY`, so no IPv4 client comes through it mapped): `accept_all` takes either family's
  address (a 28-octet room) and keeps the family beside the port (`conn.peer_family`, the port's
  dword split in two); `httpasm_exchange_peer` answers -EAFNOSUPPORT with the address 0 and the
  port; `tls_select` is not asked (the options' configuration serves); the proxy refuses the
  client 403 while any access rule exists - an allow-all 0.0.0.0/0 included - and otherwise
  forwards it without X-Forwarded-For. IPv6 in these interfaces is open.
- **An exchange over QUIC is refused** by phase G, whose code reads `exchange.conn` as a TCP
  connection (over QUIC it is a qconn): `httpasm_exchange_peer` and `httpasm_exchange_send` answer
  -EOPNOTSUPP with nothing written or sent; the proxy answers an HTTP/3 request 501 before reading
  its connection. Upstreams for HTTP/3 exchanges are open.
- Tests: `PeerTests.ReportsNoIpv4AddressForAnIpv6Client`, `.DoesNotAskTlsSelectForAnIpv6Client`,
  `.RefusesThePeerOverQuic`; `ProxyTests.RefusesAnIpv6ClientUnderRules`,
  `.ForwardsAnIpv6ClientWithoutXForwardedFor`, `.AnswersHttp3With501`;
  `UpstreamTests.RefusesAnExchangeOverQuic` - both backends; the knowledge base's reference gained
  "Upstreams" and "The proxy" (`docs/reference.cs`'s sections).

**After M3, in order:**
- **M4:** QUIC + HTTP/3 + QPACK (RFC 9000, 9001, 9002, 9114, 9204), and server push, built
  once for HTTP/2 and HTTP/3 with the stream logic they share (section 4): complete, above.
- **M5:** the .NET standard interfaces (ASP.NET Core `IServer`, an `HttpClient` handler). The
  handler is the full client: HTTP/2, redirects, credentials, retries, pipelining; M1's C ABI
  client is one blocking HTTP/1.1 connection. (2026-12-12: built whole in one session, the client
  first - "M5's client", below the server's section - then the server.)
- **M6:** the extensions and roles that "complete" is decided to include.

Other platforms (Windows, macOS, ARM64), Python's ASGI and the benchmarking suite follow once
the protocols are complete.

**M5's server, pulled forward: `HttpAsm.AspNetCore.Kestrel`** (designed 2026-12-05 in a brainstorm
with the owner, three rounds of picks; P0 built and measured the same night, and the owner kept its
winner on 2026-12-06 - below). An ASP.NET Core `IServer` that replaces
Kestrel entirely, mimicking it: an ASP.NET Core app, its settings and its appsettings.json, served
by HttpAsm's workers. The project is `src/HttpAsm.AspNetCore.Kestrel`. The alias package the owner
asked for, `Microsoft.AspNetCore.Server.Kestrel.HttpAsm` (a project with no code that depends on
it), cannot be published on nuget.org: `Microsoft.*` is Microsoft's reserved prefix, and a push
under a reserved prefix is refused ("409 The package ID is reserved"; NuGet's documentation, "Package
ID prefix reservation"). The owner left its name open.

1. **Three execution models** (the owner's picks; the third was proposed in the brainstorm):
   - **Singlethread:** the handler starts inline on the asm worker that read the request, and every
     `await` resumes on that worker through a per-worker `SynchronizationContext` (section 3, "Async
     answers"). The best locality; a handler that blocks stalls every connection of its worker, and
     blocking on a task whose continuation was posted to the same worker (`.Result`) deadlocks.
   - **SinglethreadDecoupled:** the workers do the network side (TLS, parsing, framing, refusals) and
     never run app code; .NET's thread pool runs the app, as under Kestrel, and each answer is posted
     back to its worker. P0 changed how (2026-12-06, below): each worker's ring, and a single .NET
     thread per worker - its taker - running each request until its first `await`; the thread pool
     on request (`OffloadToThreadPool`).
   - **Inlined:** inline on the worker with no `SynchronizationContext`. A request that never awaits
     is answered there with no thread switch; after an `await` the rest runs on the thread pool, as
     under Kestrel, and the answer is posted back. Kestrel's nearest is its socket transport's
     `UnsafePreferInlineScheduling`, for everything or nothing. Endpoints known to block go to the
     pool before they start (`.OffloadToThreadPool()`), and a watchdog names routes that hold a worker.
2. **Refusing load, in assembly before .NET sees the request:** a count of requests in flight (an
   `Interlocked` counter, not `ConcurrentQueue.Count`, which computes a snapshot). Past the limit,
   HTTP/1.1 is answered 503 (the default: RFC 9110 15.6.4's temporary overload) or 429 (RFC 6585 4:
   one client asking too much) with Retry-After, and an HTTP/2 stream is reset with REFUSED_STREAM
   (RFC 9113 8.7: not processed, so clients may retry it, even a POST), with
   SETTINGS_MAX_CONCURRENT_STREAMS lowered while the overload lasts.
3. **A route registry in the workers** (the owner's "event registry", in this reading): at start, .NET
   registers the app's routes with every worker, each with its model, its limit and a priority lane
   (high lanes run first and low lanes are refused first, with a share kept for the low lane, as
   HAProxy's priority classes do). Fixed routes are answered in assembly, and .NET receives the
   endpoint already matched. Checked on ASP.NET Core 11.0.0: a request for `/a` whose endpoint the
   server had set to `/b`'s was answered by `/b`'s handler, because the routing middleware skips its
   matching when an endpoint is already set. Literal routes first, simple `{parameter}` segments
   next; constrained, host-bound and dynamic routes stay with .NET's routing.
4. **SinglethreadDecoupled's hand-off, decided by measurement** (the owner: build the rivals, keep the
   fastest; a combination may win). Behind one internal interface:
   - ConcurrentQueue pumps: Kestrel's own `IOQueue` shape (a `ConcurrentQueue`, an `Interlocked`
     flag, an `IThreadPoolWorkItem`); a request then passes two queues, since .NET 11's pool queues
     in a `ConcurrentQueue<object>` of its own;
   - the thread pool directly: the pooled request context is the `IThreadPoolWorkItem`, as Kestrel's
     `Http2Stream` is;
   - native rings: the worker writes a bounded ring in native memory and never runs .NET code, so a
     GC pause no longer stops accepting, handshakes, parsing or refusals; the ring's fill level is the
     count, and each side wakes the other only when that side sleeps;
   - a bounded `Channel<T>`: full means refused, and N consumers set how many requests run at once;
   - a SemaphoreSlim coupled with an `Interlocked` count and a ConcurrentQueue "with large prefill"
     (the owner's words; built as read: pre-sized at start - a `ConcurrentQueue` made from 65,536
     placeholders keeps that first segment - so a burst never allocates one).

   Each is delivered per request or in **batches per loop turn** (a turn's events cross into .NET in
   one call). The way back matters as much: until P0 an answer from another thread `malloc`ed a
   completion and wrote the worker's eventfd for every answer, awake or not; since P0 it rings only
   a sleeping worker (P0's measurements, below).
5. **Kestrel's settings, mirrored** (the owner's picks): HttpAsm's own options class, not sealed, with
   Kestrel's names and defaults, reading the same "Kestrel" configuration keys (Endpoints,
   EndpointDefaults, Certificates, Certificate, Url, Protocols, SslProtocols, ClientCertificateMode,
   Sni: every key ASP.NET Core 11's reader knows), and honouring the public settings made through
   `ConfigureKestrel` (limits, switches). No internal member of Kestrel is read. Inheriting
   `KestrelServerOptions` (not sealed, a public constructor) would need about eight of them, because
   none of its members are virtual and its endpoint lists and each listener's HTTPS settings are
   internal; so endpoints set through `ConfigureKestrel` do not carry over, and endpoints go on
   `UseHttpAsm` or in appsettings.json. A test is to compare the mirror with Kestrel's public members
   on every supported version.
6. **Where HttpAsm cannot serve, the start fails everywhere, naming the fix** (the owner's pick):
   another OS or CPU than Linux x64, connection middleware (`ListenOptions.Use`,
   `UseConnectionLogging`), named pipes, HTTP/3 until M4, asynchronous TLS callbacks until P4.
   `ISslStreamFeature`, `IConnectionSocketFeature` and `IConnectionTransportFeature` are absent at
   run time.

**The gap, setting by setting.** Kestrel was read from ASP.NET Core 11.0.0 by reflection and from a
running Kestrel on HTTP/1.1, h2c and HTTPS: 20 request features on HTTP/1.1 and 22 on HTTP/2, 10
connection features and 4 more over TLS, 9 metrics, 10 EventSource counters and 10 log categories
(the scripts and their output are in `specs/kestrel/`). HttpAsm already has the core: HTTP/1.1 with
pipelining and 100-continue, HTTP/2 over ALPN and h2c, the head limits, request trailers, and the TLS
that Kestrel's HTTPS options need (certificates, SNI, the four client-certificate modes, TLS 1.2 and
1.3, revocation; Kestrel's Delay mode renegotiates on TLS 1.2, which HttpAsm refuses). What the
server's C ABI lacks: a handler gets the whole request, buffered (`max_body`, 1 MiB by default;
Kestrel's MaxRequestBodySize is 30,000,000), and answers with one whole response. In order:

- **P0, measure:** Kestrel's share of a request (Kestrel against TestServer, the same app), and the
  hand-off rivals on a minimal server.
- **P1, apps with whole bodies:** the three models, the refusals and the route registry; several
  listeners per server with IPv6 (a server has one port and one address per family today: M4 step 6a
  gave the library IPv6, the server here still takes IPv4 endpoints alone), a protocol set
  per listener, the local address and a connection id, the Server field, HTTPS from certificates and
  files, the configuration reader, and every feature that needs no streaming.
- **P2, streaming:** request bodies as they arrive and answers in parts, with back-pressure
  (MaxRequestBufferSize, MaxResponseBufferSize) and 100-continue on the first read; answer trailers
  (gRPC); SendFileAsync; RequestAborted and close events; HTTP/2 resets both ways; per-request body
  size and data rates.
- **P3, upgrades:** HTTP/1.1 Upgrade and HTTP/2 extended CONNECT (WebSockets, SignalR), and
  MaxConcurrentUpgradedConnections.
- **P4, parity:** Unix sockets and adopted descriptors (systemd); the HTTP/2 settings at run time
  (fixed today: 100 streams, a 256 KiB stream window, a 16 MiB connection window; Kestrel's defaults
  are 100, 768 KiB and 1 MiB) and keep-alive PINGs; keep-alive, head and handshake timeouts apart (one
  60 s window today; Kestrel's 2 min 10 s, 30 s and 10 s); MaxConcurrentConnections; the listen
  backlog (4096, fixed; Kestrel's 512); certificate reload; asynchronous TLS callbacks; the ClientHello
  listener (new in ASP.NET Core 11); the `Microsoft.AspNetCore.Server.Kestrel` meter's 9 instruments,
  its EventSource and its log categories, under the same names.
- **With M4:** HTTP/3, QUIC's options, Alt-Svc, WebTransport.

**P0's measurements** (2026-12-05; `benchmarks/aspnetcore/`, whose README says how: the server on one
core, five interleaved rounds of 10 s, CPU per request from `/proc`, paired ratios against Kestrel on
the same app):

- **Kestrel's share of a request** (`benchmarks/results/2026-12-05-2225-aspnetcore.md`): the app
  driven in-process with no server costs 0.32 µs a request (`minimal`: routing and a string result);
  Kestrel serving it costs 24.2 µs on HTTP/1.1, 2.8 pipelined and 4.2 on h2, so 88-99% of its CPU
  is the server's. HttpAsm's network side (`samples/Hello`) plus the app alone is 3.4-4.0x cheaper:
  the ceiling of any HttpAsm server.
- **The models and the .NET hand-offs** (`benchmarks/results/2026-12-05-2250-aspnetcore.md`; Kestrel's
  CPU per request over HttpAsm's server's, paired, `minimal`): Inlined 3.40x on HTTP/1.1, 2.51x on
  h2, 2.28x on `/json`, 0.98x pipelined (16 requests a connection, which Kestrel's connection loop
  also runs back to back). SinglethreadDecoupled behind the per-request handler, with any of the four
  .NET hand-offs (the thread pool, pumps, `Channel<T>`, the SemaphoreSlim): 1.14-1.25x on HTTP/1.1,
  0.74-0.78x on h2, 0.09-0.11x pipelined, the four within each other's noise. The hand-off's shape
  does not matter; its round trip does - the defer, a pool thread woken on the server's one core,
  the answer posted back with an eventfd write and the worker woken: 12-15 µs a request above
  Inlined. Pipelining shows it worst, because HTTP/1.1 answers in order and each pipelined request
  waits for its predecessor's round trip.
- **Native rivals, built to cut that round trip:** an answer posted while its worker is busy rings
  no eventfd (the worker announces its sleep with an `xchg` and looks at its queue once more; the
  poster rings only a sleeping worker, and takes the queue at its turn's end otherwise); **batch
  delivery** (`batch_handler`: the worker defers every request itself and calls the caller once per
  turn with all of them); **ring delivery** (`ring_slots`: each worker publishes its turn's requests
  into a single-producer ring and never calls the caller; one thread per worker takes them with
  `httpasm_ring_take`, waiting on a futex that the worker wakes only while the taker sleeps; a full
  ring refuses at once). Measured (`benchmarks/results/2026-12-05-2341-aspnetcore.md`; Kestrel's CPU
  per request over each rival's, paired; HTTP/1.1, `/json`, h2, pipelined): **rings with the taker
  running the app until its first await** 3.07x, 3.20x, 0.88x, 0.41x; **rings with the pool running
  it** 2.57x, 2.63x, 0.76x, 0.36x; Inlined 2.67x, 3.09x, 1.69x, 0.97x; the per-request thread pool
  1.12x, 1.27x, 0.56x, 0.10x; batch delivery 1.19x, 1.18x, 0.51x, 0.12x (one transition a turn, but
  still a pool thread woken a request). The worker that never calls .NET is the win: on HTTP/1.1 the
  rings beat even Inlined. Pipelining stays one request a connection at a time for every decoupled
  rival (HTTP/1.1 answers in order). On the plain native path (`samples/Hello`, the tree's library
  against the one before these changes, interleaved): 1.01x, 1.02x and 0.98x - no cost measurable.
- **Refusing, as the owner picked:** `httpasm_exchange_refuse` answers HTTP/1.1 with 503 (or 429)
  and Retry-After, explained by its reason phrase as every refusal of the library is, and resets an
  HTTP/2 stream with REFUSED_STREAM (RFC 9113 8.7: the client may retry it). The caller vouches that
  nothing acted on the request; the server refuses before the app runs, and a full ring before .NET
  sees the request.
- **The owner's pick** (2026-12-06, from these numbers): **both rings, the taker by default** -
  SinglethreadDecoupled runs on the rings, its worker's taker running each request until its first
  `await` (the cheapest decoupled way on HTTP/1.1, `/json` and h2), and `OffloadToThreadPool` hands
  every request to the thread pool instead (Kestrel's semantics, for apps that block before their
  first `await`: a blocked request then holds a pool thread, not its worker's taker; per route once
  the route registry comes in P1) - **and Inlined beside it**, the cheapest on h2 and pipelining.
  Deleted: the four per-request .NET hand-offs and batch delivery, with the library's
  `batch_handler` (the options are 80 octets). Their code is commit 82fe3e19, the one the reports
  measured (rebased since onto M4's first steps, which change no path the reports measure). Open
  from the numbers: pipelined HTTP/1.1 under SinglethreadDecoupled (0.41x Kestrel)
  waits for parse-ahead - several requests of one connection in flight at once, answered in order.

HttpAsm keeps refusing bare LF line endings for now (RFC 9112 2.2 allows either; Kestrel 11 accepts
and counts them), to revisit in P4. Open: the alias package's name; the .NET target frameworks;
whether the C ABI's .NET bindings get a package of their own (M5's `HttpClient` handler needs them
too).

**M5's client: the `HttpClient` handler** (designed 2026-12-12 with the owner, one round of four
questions shown as pages, after the owner's "All of M5 here, client first"; built before the
server's next phases). A `System.Net.Http.HttpMessageHandler` whose connections, TLS, QUIC and
protocols are HttpAsm's, for any `HttpClient` and for `IHttpClientFactory`.

1. **Options of its own** (the owner's pick of three - `SocketsHttpHandler`'s settings mirrored and
   refused where not served, mirrored with a fallback to .NET's own handler, options of its own):
   not .NET's 34 names; code written for `SocketsHttpHandler` moves to HttpAsm's. Where HttpAsm
   cannot serve - another OS or CPU than Linux x64, a setting not built yet - the first request
   fails with an exception naming the fix. The names, shown as guesses when the owner asked ("Show
   me the guesses of the names"), all open: the package, project and namespace `HttpAsm.Net.Http`;
   `HttpAsmHandler : HttpMessageHandler` built from an `HttpAsmClientOptions` of about a dozen
   (`ConnectTimeout`, `IdleTimeout`, `ConnectionLifetime`, `MaxConnectionsPerOrigin`, `Tls`,
   `MaxRedirects`, `Decompression`, `Cookies`, `Credentials`, `Workers`, `IoBackend`,
   `MaxPipelinedRequests`); `UseHttpAsm` on `IHttpClientBuilder`. What callers set on
   `SocketsHttpHandler` today is read from the runtime itself, never from memory:
   `specs/httpclient/settings.cs` lists .NET 11.0.0's 34 settings with their defaults (and
   `HttpClientHandler`'s, `HttpClient`'s and `HttpRequestMessage`'s), each the ground an option is
   mapped from or a gap is named against.
2. **The engine is measured, the fastest the default** (the owner's pick of three - measure three
   and keep the fastest, HttpAsm's workers without measuring, blocking clients on the thread pool -
   with "If any benefit to keeping others in addition to best that is default"): C0 measures
   `SocketsHttpHandler`'s share of a request, then three engines built behind the handler against
   it, one core first, paired rounds, CPU per request, outputs verified, as P0 measured the server:
   - HttpAsm's own workers: event loops the handler starts, a request handed to a worker through a
     ring (the server's winner) and its answer handed back; phase G's asynchronous client (the
     branch `gateway`: pooled, kept-alive connections per worker, inside a server's workers, plain
     HTTP/1.1) is its start;
   - .NET's sockets with HttpAsm's protocols: .NET's `Socket` does the I/O on its thread pool,
     HttpAsm's code frames, parses, encrypts and decrypts each buffer;
   - blocking clients on the thread pool: the library's client of today (one blocking HTTP/1.1
     connection, or one HTTP/3 connection driven by its calling thread), one per request in flight.
   The fastest becomes the default; another stays selectable where it wins a case.
3. **All but callbacks in assembly** (the owner's pick of three - the wire alone, the wire with
   redirects and gzip/deflate, all but callbacks): connections, pooling, TLS, QUIC, HTTP/1.1, /2
   and /3, timeouts, keep-alive pings, 100-continue, redirects, cookies, Basic and Digest
   authentication, and gzip, deflate, Brotli and Zstandard decompression in assembly, each measured
   against .NET's own as every rival is; the caller's callbacks (certificate validation, a
   connection callback), NTLM and Negotiate (.NET's `NegotiateAuthentication`) and proxy selection
   (`IWebProxy`, `HttpClient.DefaultProxy`) stay .NET's.
4. **HTTP/1.1 whole, then each protocol** (the owner's pick of three - this, every protocol first
   with whole bodies, an application's everyday client first):
   - **C0, measure:** `SocketsHttpHandler`'s share of a request; the three engines.
   - **C1, HTTP/1.1 and TLS, whole bodies:** pooling, the options, timeouts.
   - **C2, streaming:** bodies both ways as they go, `Expect: 100-continue`, cancellation,
     draining an answer not read.
   - **C3, HTTP/2:** a client of its own in assembly (the library has none), multiplexing, pings,
     windows.
   - **C4, HTTP/3:** the library's QUIC client under the handler, Alt-Svc, the version policies
     (`HttpVersionPolicy`).
   - **C5, above the wire:** redirects, credentials, cookies, decompression, proxies (CONNECT,
     SOCKS).
   - **C6, parity:** telemetry (whether under .NET's own names - the `System.Net.Http` meter, its
     EventSource and Activity - is a question for then), the callbacks, header encodings.

What there is to build on: the library's client (one blocking HTTP/1.1 connection in the clear or
over TLS 1.3 or 1.2; one HTTP/3 connection over QUIC, M4 step 9); no HTTP/2 client; phase G's
upstream client, asynchronous but tied to a server's exchanges (`httpasm_exchange_send`) and plain
HTTP/1.1, not merged.
