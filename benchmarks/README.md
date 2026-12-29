# HttpAsm benchmarks

Two kinds of measurement, both local: benchmarks never run in CI (the owner's rule, 2026-11-26).
A change is measured on the developer's machine, against the commit before it, before it is
kept.

- **The framework, `bench.sh`:** single routines on one thread. It times every CPU tier of each
  multi-version routine, the parsers' whole routines, and the parsers beside picohttpparser,
  llhttp and nghttp2. This is where a change to the code is proven faster, or not.
- **Whole servers, `run.sh` and `ab.sh`:** HttpAsm against nginx and h2o, its HTTP/1.1-only
  build and its two backends; and what a change costs per request. `tls.sh` does the same over
  HTTPS, and `quic.sh` (M4 step 6c) over QUIC.
- **What the server costs by itself, [`server/`](server/README.md):** memory a connection, cycles and system calls a
  request, and answers from other threads, one commit's library beside another's.
- **The ASP.NET Core server, [`aspnetcore/`](aspnetcore/README.md),** against Kestrel, and
  the `HttpClient` handler, [`httpclient/`](httpclient/README.md), against .NET's.
- **In a virtual machine, `host-load.sh`** tells the last two groups how busy others keep the host, which no counter of the guest
  shows ([what that costs](server/README.md)).

## The framework: `bench.sh`

### What it measures

A case is one routine on one input. Every contender of a case runs once per round, round after
round, in one process pinned to one CPU, in a new random order each round. Four suites:

- **`tiers`:** each multi-version routine at v1, v2, v3 and v4, on inputs around the vector
  widths. A routine joins when it gets a version above v1; today that is
  `httpasm_field_value_scan`, and the whole routines whose versions sit inside them: the
  request parser (the rivals suite's three heads), the response parser and the HPACK decoder.
- **`parsers`:** the library's whole routines on realistic inputs, at the best tier the CPU has
  and at v1. The routines: response heads, chunked bodies (small and large chunks), field-name
  lookup, token validation, response writing, HPACK encoding, and HTTP/2's request rules. These
  are the hot paths of phase H step 4.
- **`rivals`:** the HTTP/1.1 request parser beside picohttpparser (h2o) and llhttp (Node.js) on
  three request heads, the response parser beside picohttpparser's and llhttp's on a typical
  response head, and the HPACK decoder beside nghttp2. The rivals are the sources
  `tests/tools.sh` pins, compiled with `-O3 -march=native`, their best (picohttpparser's and
  llhttp's SSE4.2 paths need it). Mind what each one does: picohttpparser splits a head into
  lines and checks almost nothing else; llhttp checks the grammar; HttpAsm also applies RFC
  9112's semantics (target and Host grammar, field names and values, every framing rule,
  known-field ids). The cryptography's cases race OpenSSL's libcrypto the same way - each AEAD
  sealed and, since M2 step 6g, opened. Since M3 step 6g, `x509_limbo`: x509-limbo's 9,807 cases
  judged by both libraries, a call a pass over a group of them - opt-in (`HTTPASM_BENCH_LIMBO=1`:
  a pass takes seconds, ours about 3 and OpenSSL's about 10, and bench.sh packs the suite with
  `bench/limbo.py` first). Since M3 step 7a, revocation (`BENCH_REVOCATION_DIR`: the committed
  fixtures of `tests/HttpAsm.Tests/data/revocation`, a web PKI's root, CA and leaf with a CRL of
  10,000 entries): `crl_store_add` (a CRL read, indexed and sorted - OpenSSL's decode and the sort
  its first lookup makes), `crl_find` (a listed serial and one not listed), and `path_validate`
  and `chain_verify` with both CRLs consulted for every certificate (OpenSSL's `X509_verify_cert`
  with `X509_V_FLAG_CRL_CHECK_ALL`).
  Since M3 step 7b, OCSP (`BENCH_OCSP_DIR`: the committed fixtures of
  `tests/HttpAsm.Tests/data/ocsp`, the same kind of PKI with the CA's response for the leaf, the
  root's for the CA and a delegated responder's for the leaf): `ocsp_response_read` (OpenSSL's
  `d2i_OCSP_RESPONSE` and `OCSP_response_get1_basic`) and `path_validate` with the responses judged
  - the leaf's alone, both, the delegated responder's - beside a stapling client's flow in OpenSSL
  (`X509_verify_cert`, then `OCSP_basic_verify`, `OCSP_resp_find_status` and `OCSP_check_validity`).
  Since M3 step 7d, fetching: `url_read` (a URI a certificate names - a public CA's CRL distribution
  point and OCSP responder, and one with a port, a deeper path and a query - read into its parts:
  OpenSSL's `OSSL_HTTP_parse_url`, which copies each part into memory it allocates) and `fetch` (a 2 KiB
  body by GET from a server thread of the runner on loopback, one connection a call: OpenSSL's
  `OSSL_HTTP_get` with no proxy, the body read out of the BIO it returns) - mostly the kernel's work
  (a connect, the sends, the reads, the closes), each side's own around it; and `pkcs7_certificates`
  (a CA's certs-only ".p7c", what an AIA's caIssuers may hold - built by the runner around the
  revocation fixtures' CA and root, as `openssl crl2pkcs7 -nocrl` writes one - read into its
  certificates, each read whole as DER and pointed at: OpenSSL's `d2i_PKCS7`, every certificate
  decoded into an `X509` it allocates, then `PKCS7_free`); and the online verification
  (`chain_verify_online`, the second part's second half): `tests/native/online_pki.h`'s Ed25519 PKI
  (a root, a CA and a leaf whose authority information access and distribution points name a server
  thread of the runner on loopback), verified once a first verification filled the object's cache -
  its two CRLs cached (an object made with NO_OCSP: one search, the cache's store its more_crls) and
  its two OCSP responses cached (NO_CRLS: a response joins a search once its certificate's status is
  the verdict - a search a certificate and a last one) - beside `chain_verify` with the same CRLs or
  responses given, the baseline, and for the CRL rows OpenSSL's `X509_verify_cert` with both CRLs in
  its store; each batch checks the objects fetched nothing (a fetch would time the network).
- **`tls`** (M2 step 6g): whole TLS 1.3 handshakes (X25519 or X25519MLKEM768 with an ECDSA
  P-256 key, X25519 with RSA-2048, a resumption, and since M3 step 6f a P-256 leaf sent with
  its CA under a P-384 root, as received and validated by both clients for its name - since 7c
  also with the leaf's OCSP response stapled by both servers and judged by both clients, the
  response `bench.sh` makes afresh each run) and 64 KiB
  of records each way under each suite - and since M3 step 9d the same over TLS 1.2 (a full
  handshake with an ECDSA P-256 or an RSA-2048 key, a resumption, the three ECDHE_ECDSA suites'
  records), both sides held to TLS 1.2 -, the library's client and server talking through memory,
  beside OpenSSL's libssl doing the same through memory BIOs - the protocol's work alone, no
  socket. It needs `BENCH_TLS_DIR`'s keys and the chain, which `bench.sh` makes. `HTTPASM_BENCH_OPENSSL=3.5.9` races
  `openssl.sh`'s shared build of the pinned OpenSSL 3.5.9 instead of the machine's 3.0.13 (3.0
  has no ML-KEM: that row then has no rival).

A contender is a build of the library at a tier, or a rival. The first contender runs a second
time as the A/A control: whatever separates the two is the run's noise. The library is loaded,
not linked (`dlopen`), so another build can run beside it: see `ab` below.

### How to run

```bash
dotnet build HttpAsm.slnx -c Release                # libhttpasm.so, which the runner loads
benchmarks/bench.sh                                 # every suite: 41 rounds of ~0.5 ms samples
benchmarks/bench.sh --quick --filter 'tiers/*'     # the development loop: 11 shorter rounds
benchmarks/bench.sh --list                          # the cases, as "suite/name/input"
benchmarks/bench.sh ab HEAD~1 --suite parsers       # a change against the commit before it
benchmarks/bench.sh icount --filter 'parsers/*'    # exact instructions per call (Intel SDE)
benchmarks/bench.sh mca field_value_scan            # llvm-mca on each version's loops
HTTPASM_BENCH_LIMBO=1 benchmarks/bench.sh --filter 'rivals/x509_limbo/*'   # x509-limbo's suite (opt-in)
benchmarks/bench.sh --filter 'rivals/crl_*'         # revocation: a CRL's store and its lookups
```

The options: `--suite`, `--filter` (a glob over "suite/name/input"), `--rounds`, `--sample-us`,
`--quick`, `--json PATH` (the whole record: every raw sample, the host, the builds and the
settings) and `--meta KEY=VALUE` (a fact to record with it). From Windows it runs in WSL. The
runner's sources are `bench/`: `bench.c` (the runner) and one `suite_*.c` per suite.

A build that cannot run a case - an A/B's older build without a routine the case needs, which
its suite says by refusing that build's state - has no row for it, as a rival that cannot run a
case has none; the runner says so on stderr. (Before M3 step 6f such a build's batch returned at
once and was timed: an A/B against a build that predates a case read "SLOWER (proven)".)

### How to read a verdict

Each row gives the contender's speed, then its comparison with the first row:
- **fastest and median ns per call**, and octets per ns at the fastest: what the routine costs;
- **the paired ratio:** each round gives the first row's time over this row's, both measured
  within milliseconds of each other. The row shows the median of those ratios with its
  bootstrap 95% interval. Above 1, this row is faster;
- **the verdict:** `faster` when the whole interval lies above both 1 and the A/A twin's
  interval, `slower` when it lies below both, and `noise` otherwise.

Why paired rounds decide (measured 2026-11-26, the same 41-round run judged three ways):
- **The fastest sample**, the rule the earlier harness used, called identical code faster four
  times and slower once. When the two fastest samples tie, the A/A gap reads 0, and any ratio
  counts.
- **Unpaired medians** gave the right verdicts, but the A/A interval spanned ±10% (0.91-1.10 at
  1024 octets). A real 8% gain would read as noise.
- **Paired rounds** gave the right verdicts with an A/A interval of about ±2% (0.99-1.03). The
  host's drift hits both sides of a round alike, so pairing cancels it.

### The instruments

- **A/B of two builds: `ab COMMIT`.** COMMIT's libhttpasm.so is built once, in a git worktree
  under `.ab/`, and loaded beside the tree's own (`dlopen`, `RTLD_LOCAL`, so neither build's
  calls reach the other). Both run interleaved at every tier, and each case ends with "speedup
  of current over COMMIT at TIER". The A/B runs in 3 processes (`--repeat N`), and a change is
  proven only when every process gives the same verdict. The reason: identical code at another
  address can run up to 12% faster or slower in one process, through branch-predictor and
  cache-set aliasing, and every process loads the builds at new random addresses.
- **Instruction counts: `icount`.** Each contender's batch runs once under Intel SDE (the
  version `tests/tools.sh` pins), between two marker instructions. SDE counts exactly the
  instructions executed per call, and the instruction classes that ran (SSE2, AVX2...), which
  shows that a tier runs its own version. The count is the same on every run. SDE presents
  this machine's CPU family: Alder Lake here, without AVX-512.
- **Loop analysis: `mca ROUTINE`.** Each version's loops, cut from the built library, go
  through llvm-mca (Alder Lake model by default). It gives the simulated cycles per iteration,
  the throughput bound, the IPC and the busiest execution ports. It models the core alone (no
  caches, frequency or memory), so it guides a loop's design and never proves anything.

### Why trust it: the validation of 2026-11-26

Each instrument had to be consistently and empirically valid before it was used (the owner's
condition). On the i9-13900K under WSL2:

| Check | Result |
|---|---|
| Paired verdicts with known answers: 5 runs of the tiers suite (41 rounds). Identical code must say noise: v2 everywhere, and every tier below 32 octets. The AVX2 version must say faster from 32 octets up | 165 of 165 right |
| One-process A/B against an identical copy of the build (5 runs, 220 comparisons) | 6 wrong (2.7%), in random directions, 5 of them at 63 octets |
| The same comparisons, requiring 3 processes to agree | 0 wrong |
| A/B against a build slowed by one extra uop per iteration of the AVX2 loop (about 11%), 3 processes | Proven slower at 256 and 4096 octets (3 of 3 processes). Not proven at 1024 (2 of 3). Not detectable at 100 octets and below (3 iterations or fewer: under 4%). Unchanged code was never proven different |
| SDE counts, repeated, and at 10,000 against 20,000 calls | Identical. The slowed build counted exactly one more instruction per iteration (1941 against 1813 at 4096 octets) |
| llvm-mca's simulated cycles against measurements | v3 over v1 per octet: 2.00x predicted, 1.99-2.10x measured. The extra uop: +11.0% predicted, +10.7-12.6% measured |

Two agreements are a start for llvm-mca, not a proof. Each loop of step 4 gets the same check
(prediction against measurement), recorded here, and llvm-mca is dropped if it stops agreeing.

**AVX-512** is not timed, counted or analyzed where the CPU lacks it (the owner's rule,
2026-11-26): the default SDE and llvm-mca models are this machine's. `tests/native/tiers` still
proves every AVX-512 version equal to v1 under SDE: a test, not a measurement.

## Whole servers: `run.sh` and `ab.sh`

`run.sh` measures HttpAsm against nginx and h2o, against its own HTTP/1.1-only build, and its
two backends against each other. The second comparison is the isolation measurement of
[docs/DESIGN.md](../docs/DESIGN.md) section 4: it checks whether building HTTP/1.1 from shared
source, next to HTTP/2, costs it anything. The third decides which backend is the default:
`httpasm` runs on epoll, the default, and `httpasm-uring` is the same build asking for
io_uring.

Every report it writes is kept in [results/](results/), named by date and time, with the machine,
the versions and the settings it ran with.

### What is measured


Every server answers `GET /` with `200 Hello, World!` (`text/plain`), the TechEmpower plaintext
shape, from code:
- HttpAsm: `samples/Hello`'s handler;
- nginx 1.24: `return 200`;
- h2o 2.2.5: an mruby handler.

Each server runs 4 workers pinned to CPUs 0-3. The load generators run on CPUs 8-15, twice as
many, so the servers should be the limit.

| Scenario | Load generator | What it shows |
|---|---|---|
| `h1` | `wrk -t8 -c256` | HTTP/1.1 keep-alive, one request at a time per connection |
| `h1-pipelined` | `h2load --h1 -c256 -m16` | HTTP/1.1, 16 requests in flight per connection |
| `h2` | `h2load -c64 -m32` | HTTP/2 over cleartext (h2c, prior knowledge), 32 streams per connection |

Each run records two numbers:
- **requests per second**;
- **the server's CPU time per request:** utime + stime of all its processes, read from `/proc`
  before and after the run.

The second number still means something when a run is limited by the load generator or by the
machine, which throughput alone would hide. It is the measure the isolation question is decided
on.

Each round runs every server once per scenario, interleaved, so drift (heat, the host's other
work) hits all of them alike. The table gives each pair's median over the rounds, the lowest
and highest CPU time per request any round measured, and every round's numbers below it.

**The noise floor.** `httpasm-control` is a second process of the very same full build (an A/A
control), run in the HTTP/1.1 scenarios. Whatever separates it from `httpasm` is noise, so the
isolation result (the full build against the HTTP/1.1-only build) counts only where it is
larger than that gap.

### How to run

On Linux x64 (WSL2 works), with nginx, h2o (with mruby), wrk and h2load (`nghttp2-client`)
installed:

```bash
dotnet build HttpAsm.slnx -c Release                 # samples/Hello and libhttpasm.so
dotnet build src/HttpAsm/HttpAsm.asmproj -c H1Only   # the isolation control
ROUNDS=5 benchmarks/run.sh 10                        # 5 rounds of 10 s per server and scenario
```

`SERVER_CPUS`, `CLIENT_CPUS` and `WORKERS` move the pinning. Nothing else may run on the machine
meanwhile: not even a build, which here once replaced `libhttpasm.so` under the running servers.

`ab.sh` answers a narrower question, whether a change made HttpAsm cheaper or dearer: two
builds of the Hello sample, interleaved, and the second one twice (its A/A control), in `h1`
and `h1-pipelined` - and, named in `SCENARIOS`, `h1-close` (a connection per request: accept,
registration, close) and `h2` (h2c, 32 streams on each of 64 connections, `run.sh`'s shape), for a
change to the paths those take:

```bash
git worktree add --detach ../before <commit>                    # the build to compare against
(cd ../before && dotnet build samples/Hello/Hello.asmproj -c Release)
dotnet build samples/Hello/Hello.asmproj -c Release             # the change
benchmarks/ab.sh ../before . 5 10                               # 5 rounds of 10 s
```

`HELLO_IO_A` and `HELLO_IO_B` choose each build's backend (`epoll`, the default, or `uring`).

Footgun, measured 2026-12-01 (phase G's A/B, `results/2026-12-01-1437-ab-epoll.md` and the two after
it): each round runs a, b and b2 in that order, and in `h1-close` a later position can cost more
whatever its build. On io_uring, b2 (b's own build) cost more than b in every round, and b more than
a in four of five, which read as the change's cost; with the trees swapped (`ab.sh <change>
<before>`) the change was dearer in two rounds and cheaper in two. (Why a position costs more was not
measured: each `h1-close` run leaves hundreds of thousands of closed connections in the kernel's
tables, one suspect.) Read `h1-close` from both orders: a difference that follows the position, not
the build, is the position's.

### HTTPS: `tls.sh`

`tls.sh` (M2 step 6g) is the same measurement over TLS 1.3, one worker a server, against nginx
1.24 and h2o 2.2.5 on the machine's OpenSSL 3.0.13: `tests/interop/serve.c` built against the
tree's Release library (`GET /` a small page, `GET /bytes/N` N octets from memory), nginx's
`return 200` and a 1 MiB file, h2o's file handler. All three serve the same ECDSA P-256
certificate, TLS 1.3 only, tickets on, each pinned to `SERVER_CPU` (0); the clients (wrk,
h2load: OpenSSL 3.0.13) run on `CLIENT_CPUS` (8-15) and choose X25519 and AES-128-GCM.

| Scenario | Load generator | What it shows |
|---|---|---|
| `handshakes` | `wrk -t8 -c64`, `Connection: close` | a full handshake a request (wrk keeps no session): what a handshake costs the server |
| `h1` | `wrk -t8 -c64` | HTTP/1.1 keep-alive over TLS, the small page |
| `h2` | `h2load -t8 -c32 -m16` | HTTP/2 over TLS (ALPN h2) |
| `bulk` | `h2load --h1 -t4 -c8 -m1` | 1 MiB responses: the record layer's throughput (CPU us per MiB) |

The same two numbers a run (requests per second; the server's CPU time per request), rounds
interleaved, medians and ranges. `LIB_B=dir` adds a fourth server, `httpasm-b`, the same program
linked against `dir/libhttpasm.so` (a copy of the library before a change): the report then
gives each round's CPU-per-request ratio of the two, measured in the same round - the paired
verdict on a change to the HTTPS layer.

```bash
dotnet build src/HttpAsm/HttpAsm.asmproj -c Release
ROUNDS=5 benchmarks/tls.sh 10                         # 5 rounds of 10 s
LIB_B=/path/to/before ROUNDS=5 benchmarks/tls.sh 10   # the A/B: the tree against another build
```

### QUIC: `quic.sh`

`quic.sh` (M4 step 6c) is `ab.sh`'s measurement over QUIC: three servers - build A, build B and build B again in another
process (the A/A control) - their CPU time per request read from /proc, rounds interleaved. No load generator speaks
the server's QUIC application yet (hq-interop until HTTP/3), so `quic/quicbench.c` is both ends: `quicbench serve` a
server with `options.quic` (tests/native/quic_peer.h's configuration) answering every request with a fixed number of
octets, and `quicbench load` threads of the library's own QUIC client, each holding connections with requests kept in
flight. `QUIC_IO_A` and `QUIC_IO_B` choose each build's backend.

| Scenario | Load | What it shows |
|---|---|---|
| `small` | 4 threads x 16 connections x 8 requests in flight, 13-octet answers | a request's own cost: packets in and out, the handler |
| `large` | 4 threads x 2 connections x 1 request, 1 MiB answers | an octet's cost: GSO trains, acknowledgments, the pacer and the window |

Each run also gives the server's sleeps a request (its threads' voluntary context switches) and the load's (from its
own rusage). Read them together: on loopback a send that wakes a sleeping receiver is paid in the sender's system time,
so how often the load sleeps moves the server's cost - `QUICBENCH_SPIN=1` makes the load never sleep, which takes that
coupling out and leaves the server's own work.

```bash
dotnet build src/HttpAsm/HttpAsm.asmproj -c Release
QUIC_IO_A=epoll QUIC_IO_B=uring benchmarks/quic.sh . . 5 10                   # the backends on one build
QUICBENCH_SPIN=1 QUIC_IO_A=epoll QUIC_IO_B=uring benchmarks/quic.sh . . 5 10  # the server's own work
benchmarks/quic.sh ../before . 5 10                                         # a change, against the commit before
```

### The flagship: `flagship.sh` and `flagship-ab.sh`

M4's flagship goal is HTTP/3 at or below HTTP/2 over TLS's CPU per octet (docs/DESIGN.md, section 1). `flagship.sh`
(M4 step 10) measures it on one tree: a quicbench server with `QUICBENCH_TLS=1` serves HTTPS over TCP (TLS 1.3, ALPN h2)
and HTTP/3 from one process; h2load (held to TLS_AES_128_GCM_SHA256, QUIC's suite) and quicbench's own HTTP/3 load
(`QUICBENCH_H3=1`; `QUICBENCH_GRO=1` lets it read a GSO train whole, as TCP's receive is coalesced) take turns on two
such servers (the A/A); the figure is each server's own h3/h2 ratio of CPU per octet - within one process, so the
process's layout cancels. Scenarios `large` (1 MiB answers on 8 connections) and `small` (13 octets, 64 x 8 in flight).

`flagship-ab.sh` compares two builds on that measure. One process a build is no proof: two servers of the same build
measured 9-10% apart by their slot (2026-12-09: B/A 1.095 and 1.098 in two A/A runs), as `bench.sh`'s in-process A/B
found for routines. So the servers run in `PAIRS` (4 by default) of fresh processes, the builds trading slots pair to
pair (start order and port), and the verdict is each couple of pairs' geometric mean - each build once in each slot.
`LOADS=own` loads each server with its own build's receiver (a receiver's change - an ACK rate - runs nowhere under the
default, which loads both with build A's); `WARMUP` adds an unmeasured run before each measured one.

```bash
QUICBENCH_GRO=1 SCENARIOS=large benchmarks/flagship.sh . 3 10                  # h3 against h2, one build
QUICBENCH_GRO=1 PAIRS=4 benchmarks/flagship-ab.sh ../before . 3 10             # a change, paired
```

### HTTP/3 against the rivals: `h3.sh`

HttpAsm's server against nginx, h2o, quiche, ngtcp2 and OpenSSL over HTTP/3, and against msquic over HTTP/0.9 on QUIC
(msquic has no HTTP/3), each server on one CPU (M4 step 12f). The load is written apart from every server: h2load with
HTTP/3 (nghttp2 1.71.0 on ngtcp2 1.26.0, nghttp3 1.19.0 and OpenSSL 3.5.9); msquic's pair runs quicbench's HTTP/0.9 load
against both of its servers. `h3/build.sh` builds every rival and the load from pinned sources into
`~/.cache/httpasm/h3rivals`. Rounds are paired, the order alternating; the figure is each server's CPU time (from
/proc, its threads included) per request, per octet of the answers or per connection, and its CPU share of the run, and
a pair's verdict is the geometric mean of its rounds' ratios. Scenarios: `small` (128-octet answers, 32 x 32 in
flight), `large` (1 MiB answers, 4 x 2), `connect` (2,000 connections of one request at 500 a second) and `serial`
(500 connections one after another, for OpenSSL's demo server, which holds one at a time). Every answer's octets are
checked against the body asked for: an error page is no measurement.

The runs take a network namespace whose loopback has an Ethernet's MTU (`MTU`, 1,500 by default; the script uses sudo
for it): Linux's own loopback carries 64 KiB datagrams, and nginx, which takes its path's MTU from the kernel, sent
1 MiB answers there in datagrams of 14,828 octets on average - no path between machines carries them.

Several cores: `SERVER_WORKERS` (default 1) gives each server that many workers on `SERVER_CPU`'s list - httpasm-serve's
and quicbench's workers, nginx's worker processes under its master (their CPU summed with the master's), h2o's threads,
msquic's workers by the affinity alone. quiche's, ngtcp2's and OpenSSL's servers run one thread, so the script refuses
them in `RIVALS` then. The load must grow with the servers (`CLIENT_CPUS`, `THREADS`, `CONNECTIONS`), and the CPU
column tells whether it did. The script raises its open-files limit to the hard one: msquic's interop server opens the
file asked for on every request, and 4,096 streams at once ran it out of 1,024. Four workers and a load of 20 threads
take 24 of a 32-thread machine: on Windows, nothing outside WSL may run meanwhile, which WSL cannot see - check the
host's own load (2026-12-12: a first four-core run met another job's eight busy processes and an emulator, and every
server cost more a unit than on one core - HttpAsm's 128-octet request 2.16 µs against 0.86, nginx's 6.51 against
3.57; it was thrown away).

C# beside assembly: `RIVALS=kestrel` is what .NET brings for HTTP/3, Kestrel's C# over msquic
(`aspnetcore-bench kestrel-h3`, in `aspnetcore/App`), and no application on either side. .NET compiles a method again
once it was called often, so its server has `WARMUP` seconds (8) of the same load before each run, which nobody measures.
It answers most small requests over a few connections, where HttpAsm's server still waits for the load:
`RIVAL_CONNECTIONS` gives its side of `small` a number of its own.
msquic's threads leave the processors that taskset gives them: the script puts Kestrel into a systemd scope with a CPU
set of its own, which takes root and cgroup v2, asks the scope how many processors it has, and refuses the pair where
that is not what `SERVER_CPU` says (WSL's scopes hold nothing: Kestrel had 21 processors there for the four it was
given). `HTTPASM_LIB` and `MEASURED` are for a published package's library, `QUIET` and its like (`quiet.sh`) for a
machine that others use too.

```bash
benchmarks/h3/build.sh                     # the rivals and h2load (after tests/interop's OpenSSL and curl builds)
benchmarks/h3.sh 5 8                       # 5 paired rounds of 8 s; RIVALS, SCENARIOS, MTU and more in its header
SERVER_CPU=2,4,6,8 SERVER_WORKERS=4 CLIENT_CPUS=10-31 THREADS=20 CONNECTIONS=128 LARGE_CONNECTIONS=16 \
  CONNECT_COUNT=4000 CONNECT_RATE=100 RIVALS="nginx h2o msquic" benchmarks/h3.sh 5 8   # four workers a server
sudo env HOME="$HOME" DOTNET="$(command -v dotnet)" MSQUIC=~/msquic RIVALS=kestrel SERVER_CPU=0-3 SERVER_WORKERS=4 \
  CLIENT_CPUS=4-13 THREADS=10 CONNECTIONS=32 RIVAL_CONNECTIONS=4 LARGE_CONNECTIONS=16 \
  benchmarks/h3.sh 5 5                                                                 # C# on four cores, assembly on four
```

### AF_XDP's copy mode: `xdp.sh`

What the library's own AF_XDP datapath costs in copy mode against the kernel's UDP (M4 step 11d). Copy mode is the
only mode veth and virtio-net have, and the tests' alone - a NIC without zero-copy is refused - so nothing is claimed
from it; it documents why copy mode stays a test switch. As root (namespaces, veth, the XDP program), in VM 920 and never
on a machine whose NIC carries its link: httpasm-serve serving HTTP/3 from one network namespace over a veth pair of 4
queues, with `--xdp --xdp-copy on` or without, to httpasm-h3get loads in another; rounds paired, the two modes' order
alternating; the server's CPU time from /proc per octet of the answers' bodies; the figure is the median of the rounds'
own ratios.

```bash
sudo benchmarks/xdp.sh tests/native/bin 15        # BIN holds serve and h3get (tests/native/build.sh)
```

### HTTP authentication against .NET's: `credentials.cs`

What a client's Basic and Digest cost beside the code of .NET's own handler for the same work, both called from C#, on one
core, in paired rounds; each case's two results are compared before it is timed (its head says what each case is and how to
run it). The run: [results/2026-12-24-1315-credentials.md](results/2026-12-24-1315-credentials.md).

### Cookies and redirects against .NET's: `cookies/cookies.sh`

What a client pays for the Cookie field of a request, for a Set-Cookie value and for finding out where a redirect leads, beside .NET's `CookieContainer` and `Uri`, all called from C#; and the cookie store built twice more, with
readers that take a lock. One thread and four, 21 paired rounds, every contender's answers compared before anything is timed ([cookies/README.md](cookies/README.md)). The run: [results/2026-12-25-0533-cookies.md](results/2026-12-25-0533-cookies.md).

### Content codings against .NET's: `codings.cs`

What undoing gzip, br and zstd costs a client beside what .NET's own handler puts around a body - `GZipStream` and
`BrotliStream`, with zlib-ng and Google's Brotli beneath them; for zstd, of which .NET 10 has no stream, the system's
libzstd -, both called from C#, on one core, in paired rounds, in the process's own CPU time. Whole files and sets of 64 small
pieces, compressed at the levels servers use, read into rooms of 16 KiB, of 64 KiB and of the whole content, HttpAsm at each of
the CPU tiers asked for. Both sides' contents are held to what was compressed before a case is timed (its head says how to run
it). The run: [results/2026-12-25-0839-codings.md](results/2026-12-25-0839-codings.md).

## Results

**2026-12-11: HTTP/3 against the rivals (M4 step 12f).** `h3.sh`, 5 paired rounds of 8 s, each server on one CPU of the
i9-13900K (WSL2), h2load's HTTP/3 as the load (quicbench's HTTP/0.9 for msquic's pair), loopback at MTU 1,500 in a
namespace. Each cell: HttpAsm's median cost against the rival's, and the pair's verdict - the geometric mean of the
rounds' rival / HttpAsm (above 1: HttpAsm cheaper). `results/2026-12-11-1023-h3-rivals.md` has every round.

| Rival | small (128 octets): µs a request | large (1 MiB): ns an octet | connect: µs a connection |
|---|---|---|---|
| nginx 1.30.8 | 0.86 against 3.57: **3.85x** | 0.489 against 0.512: **1.02x** (0.90-1.15) | 130 against 290: **2.30x** |
| h2o d3e43fcf | 0.95 against 2.69: **2.89x** | 0.497 against 0.954: **1.91x** | 125 against 155: **1.25x** |
| quiche 0.30.1 | 0.93 against 17.83: **18.3x** | 0.507 against 0.952: **1.86x** | 110 against 190: **1.74x** |
| ngtcp2 1.26.0 | 0.98 against 1.99: **1.91x** | 0.465 against 0.656: **1.29x** (1.00-1.47) | 105 against 290: **2.54x** |
| OpenSSL 3.5.9 | - | - | one at a time: 180 against 540: **2.93x** |
| msquic v2.6.4, HTTP/0.9 | 0.56 against 4.84: **8.67x** | 0.637 against 1.426: **2.17x** | - |

nginx's bulk path costs what HttpAsm's does at this MTU (rounds on both sides of 1); of the other pairs' 70 rounds, one
is not above 1 (ngtcp2's large, 0.999). The rivals ran at 99-101% of their CPU but h2o in small (32-57%); HttpAsm at 37-100% in small and 82-99% in
large under h2load - the load, not the server, the limit there. Over WSL's own loopback (MTU 65,536) nginx sent 1 MiB
answers in datagrams of 14,828 octets on average, 0.36 ns an octet: not a path between machines, hence the namespace.

**2026-12-10: AF_XDP's copy mode against the kernel's UDP (M4 step 11d).** `xdp.sh`, 15 paired rounds in VM 920
(kernel 6.12, 16 vCPUs): 4 workers serving 8 HTTP/3 loads of 4 x 16,000,000 octets over veth. Nothing claimed: copy
mode is the tests' alone.

| | the kernel's UDP | AF_XDP, copy mode | paired |
|---|---:|---:|---|
| server CPU, ns an octet (median) | 4.316 | 4.980 | 1.10x (rounds 0.89x-1.51x, 14 of 15 above 1) |
| throughput, MB/s (median) | 496 | 415 | 0.84x |

Two earlier runs minutes before (5 and 10 rounds) had paired medians of 1.35x and 1.24x. A tenth to a third more CPU an
octet, not step 11's prototype's 5.5x: that measured bare datagram sends, where here the QUIC stack's own work
(protection, framing, acknowledgments) is most of an octet's cost either way, and copy mode adds a copy and a send call
each 32 frames where the kernel's path sends a GSO train. The run: [results/2026-12-10-1331-xdp-copy.md](results/2026-12-10-1331-xdp-copy.md).

**2026-12-10: AF_XDP's frame builder sums from registers (M4 step 11a, its second part).** The builder's checksums are
summed from the registers that write the headers instead of read back from header fields just stored (the store
buffer cannot forward a load that spans several pending stores: the entry below). `bench.sh ab ba924416 --filter
'quic/xdp_frame*'`, three processes of 41 rounds, one thread pinned to CPU 26; the parser did not change, so its rows
are the controls. ns, fastest; paired, ba924416 against the tree (under 1: the old builder slower):

| Case, 1,200-octet payload | ba924416 | now | paired, the three processes |
|---|---:|---:|---|
| `xdp_frame_build`, IPv4 | 88.48 | 56.38 | 0.638x, 0.704x, 0.732x: slower |
| `xdp_frame_build`, IPv6 | 78.81 | 55.24 | 0.709x, 0.772x, 0.775x: slower |
| `xdp_frame_parse`, IPv4 (control) | 59.92 | 59.83 | 1.004x, 1.012x, 0.975x: noise |
| `xdp_frame_parse`, IPv6 (control) | 59.04 | 58.33 | 0.998x, 0.966x, 1.027x: noise |

The second and third processes ran on a busier machine (their medians 68-98 ns where the first's were 57-91), which
narrowed their ratios; every verdict agreed. The builder is now a little faster than the parser: it reads only the
payload, the parser the whole datagram, and the parser checks every field besides.

**2026-12-10: AF_XDP's frame codec (M4 step 11a).** `quic/xdp_frame_parse` and `quic/xdp_frame_build` (new in
`suite_quic.c`): a frame carrying a 1,200-octet UDP payload read by `httpasm_xdp_frame_parse` (every length and
address, IPv4's header checksum, UDP's over the whole datagram) and its headers written by `httpasm_xdp_frame_build`
(the same sum, and the headers) - the codec's share of the AF_XDP datapath's cost a datagram, which no zero-copy NIC
here can measure whole (DESIGN.md's step 11). `bench.sh run --filter 'quic/xdp_frame*'`, 41 rounds, one thread pinned
to CPU 26; the codec has one version, so `best` and `v1` are the same code (their rows agree: noise). ns:

| Case, 1,200-octet payload | fastest | median | octets/ns |
|---|---:|---:|---:|
| `xdp_frame_parse`, IPv4 | 59.84 | 67.05 | 20.05 |
| `xdp_frame_parse`, IPv6 | 60.18 | 67.24 | 19.94 |
| `xdp_frame_build`, IPv4 | 88.48 | 89.59 | 13.56 |
| `xdp_frame_build`, IPv6 | 78.81 | 80.70 | 15.23 |

The build costs more than the parse though both sum the same datagram: its checksums read back, a qword at a time,
the header fields it has just stored a dword or a word at a time, and a load spanning several pending stores cannot be
forwarded from them (IPv4 has three such loads, IPv6 one) - the next step measures summing them from registers.

**2026-12-10: the flagship after step 10 (M4 step 10g).** `flagship.sh` on 90c7e71f, `QUICBENCH_GRO=1`, the load on
CPUs 8-15, 3 rounds of 10 s, medians of each server (s1, s2); the Windows side at about 30% from other sessions. Server
CPU, ns an octet (user, system), and the h3/h2 ratio of each server:

| Scenario, workers | HTTP/2 over TLS | HTTP/3 | h3/h2 |
|---|---:|---:|---:|
| large (1 MiB answers), 4 on CPUs 0-3 | 0.469, 0.456 (0.29, 0.17) | 0.881, 0.906 (0.59-0.62, 0.28) | 1.878, 1.987 an octet |
| large, 1 on CPU 0 | 0.393, 0.395 (0.24-0.25, 0.14-0.15) | 0.795, 0.798 (0.52-0.54, 0.28) | 2.023, 2.020 an octet |
| small (13-octet answers), 4 | 1.75, 1.67 µs a request | 1.65, 1.67 µs | 0.943, 1.000 a request |
| small, 1 | 1.22, 1.23 µs a request | 1.49, 1.51 µs | 1.221, 1.228 a request |

Before step 10 (89e6b5eb) large answers cost HTTP/3 4.8 times HTTP/2's CPU an octet; now about 2. The goal - at or
below HTTP/2 - is not reached: HTTP/3's user and system halves are each about twice TCP's (DESIGN.md's step 10g record:
the system half is UDP's kernel path, AF_XDP's lever; the user half the per-packet bookkeeping, 10d's measured bulk
path).

**2026-12-10: HPACK's and QPACK's table compares (M4 step 10f).** `repe cmpsb` gave way to `ha_octets_equal`, eight
octets a compare. `parsers/hpack_encode/an answer's 7 fields, indexed` is new (`suite_parsers.c`: an HTTP/2 answer's
:status, date, content-type, server, cache-control, vary and content-encoding through a table that holds them after the
first call - the compares' own case; the browser request's case flags its fields NO_INDEX, so its dynamic table stays
empty). `bench.sh ab 124fdda6 --filter 'parsers/hpack_encode/*'`, 3 processes x 41 rounds:

| Case | 124fdda6, best | this build, best | the three processes (best) | v1 |
|---|---:|---:|---|---|
| an answer's 7 fields, indexed | 104.7 | 86.4 | 1.218x, 1.237x, 1.209x: faster | 1.068x, 1.088x, 1.064x: faster |
| browser request's 18 fields | 917.0 | 927.5 | 1.004x, 1.004x, 0.996x: no difference | 1.003x, 1.043x, 1.017x: not proven |

**2026-12-10: AES-GCM's ends (M4 step 10c).** One GHASH batch for the tail's blocks, the lengths block and (under one
step of text) the AAD's last block; a seal's last full step hashed during the tail's rounds; the tail hashed from its
own buffer - in both carry-less drivers. `bench.sh ab 83eed0d5 --filter '*aes_*_gcm_*'` and `--filter 'quic/*aes128*'`,
3 processes x 41 rounds, OpenSSL 3.5.9 beside. ns, fastest, process 1 (the ratios are each process's paired verdict):

| Case | 83eed0d5, v3 | this build, v3 | v3, the three processes | v2, the three processes |
|---|---:|---:|---|---|
| `quic/seal_aes128`, 50 octets | 120.7 | 81.4 | 1.482x, 1.489x, 1.480x | 1.509x, 1.498x, 1.505x |
| `quic/seal_aes128`, 1,200 octets | 235.9 | 211.1 | 1.114x, 1.119x, 1.124x | 1.072x, 1.070x, 1.071x |
| `quic/open_aes128`, 50 octets | 117.6 | 85.7 | 1.374x, 1.380x, 1.377x | 1.339x, 1.311x, 1.316x |
| `quic/open_aes128`, 1,200 octets | 244.5 | 233.7 | 1.044x, 1.037x, 1.041x | 1.035x, 1.038x, 1.036x |
| `rivals/aes_128_gcm_seal`, 64 octets (best) | 73.9 | 42.2 | 1.712x, 1.639x, 1.733x | |
| `rivals/aes_128_gcm_open`, 64 octets (best) | 66.9 | 46.0 | 1.448x, 1.417x, 1.441x | |
| `rivals/aes_256_gcm_seal`, 1 KiB (best) | 165.0 | 157.4 | 1.044x, 1.048x, 1.046x | |
| `tiers/aes_128_gcm_seal`, 1 KiB | 154.0 | 148.1 | 1.041x, 1.039x, 1.045x | no difference |

No difference: every 16 KiB row, every v1 row (the bitsliced driver is untouched), `rivals/aes_*_gcm_open` at 1 KiB,
and the controls whose code did not change - `quic/open_ct_aes128` (the length-oblivious pair has its own GCM
routines) and `quic/hp_mask_aes128`. (`rivals/aes_128_gcm_seal` at 1 KiB: 1.040x, 1.050x, 1.030x, "not proven".)
DESIGN.md's step 10c record has the cost curve before and after.

**2026-12-10: Poly1305 four blocks a step (M4 step 10e).** ChaCha20-Poly1305's length-oblivious verifier hashes the
ciphertext's bulk in AVX2 at v3 (`cp_blocks_avx2`, from 12 blocks): `bench.sh ab 83eed0d5 --filter
'quic/open*_chacha20/*'`, 3 processes x 41 rounds, one thread pinned to CPU 24, OpenSSL 3.5.9 beside. ns, fastest, the
packet's copy in each call:

| Case | 83eed0d5, v3 | this build, v3 | the three processes' verdicts | step by step, v3 | OpenSSL 3.5.9 |
|---|---:|---:|---|---:|---:|
| `open_ct_chacha20`, 1,200 octets | 1,463 | 1,267 | 1.154x, 1.158x, 1.148x: faster (v4 alike) | 1,144 | 1,412 |
| `open_ct_chacha20`, 50 octets | 384.2 | 385.1 | no difference (3 blocks: the scalar loop) | 365.0 | 556.3 |

v1 and v2 (the scalar loop) and the step-by-step open (untouched: the control) show no difference in any process. The
threshold is the verifier's own measurement (DESIGN.md's step 10e record): the scalar loop is faster at 8 blocks, the two
tie at 12, the vector pass is faster from 14.

**2026-12-10: the length-oblivious open (M4 step 10e).** `quic/open_ct_*` (new in `suite_quic.c`: the packet of
`quic/open_*` opened by `httpasm_quic_unprotect_ct` and `httpasm_quic_open_ct`, which the receive path takes since
this step - RFC9001-9.5-1, nothing following the packet number's length until the tag verified), 41 rounds, one
thread pinned to CPU 12, OpenSSL 3.5.9 beside (its open as for `quic/open_*`: it follows the length). The host's
Windows side was at about 53% (other sessions); every A/A control within 0.5%. ns, the packet's copy in each call:

| Case | step by step, v3 | length-oblivious, v3 | v2 | v1 | OpenSSL 3.5.9 |
|---|---:|---:|---:|---:|---:|
| AES-128-GCM, 50 octets | 117.6 | 132.7 | 138.2 | 2,090 | 173.5 |
| AES-128-GCM, 1,200 octets | 249.1 | 301.9 | 460.5 | 10,520 | 377.9 |
| ChaCha20-Poly1305, 50 octets | 365.0 | 384.3 | 387.2 | 437.2 | 560.7 |
| ChaCha20-Poly1305, 1,200 octets | 1,149 | 1,466 | 1,842 | 2,144 | 1,415 |

(The step-by-step pair at v2 and v1: 118.6 and 1,515; 351.2 and 9,721; 365.1 and 409.9; 1,447 and 1,672.) The parts,
timed apart by a scratch program linked with the build's objects (docs/DESIGN.md's step 10e record has its table), set
each lever in turn: the first form took 1,012 and 2,069 ns at 1,200 octets - its move reloaded a block the store before
it overlapped, a store-forwarding stall a block (carried in a register: 454 and 1,411), its tag check copied the GHASH
table and reduced every eight blocks in legacy SSE (YMM pairs, sixteen a reduction: 178 to 126 ns), its decryption was
`seal`'s pass with a GHASH nobody read (`ha_gcm_ctr`: 174 to 82 ns), ChaCha20's one-time key was a call of its own
(made beside block 1: 140 ns gone, and a short packet's decryption a 10 ns xor), and the move went two blocks a step in
YMM (66 to 46 ns). Left: ChaCha20-Poly1305's Poly1305 pass, latency bound - the next lever, a vectorized Poly1305
(done the same day: the entry above).

**2026-12-09/10: the flagship's first levers (M4 step 10a-c).** i9-13900K, WSL2, 4 workers on CPUs 0-3, the load on
8-15, `QUICBENCH_GRO=1`, 1 MiB answers. Another session's 12-core job loaded the machine until about 20:08 on 2026-12-09
(every figure then ~30% higher, rounds +-20%); the figures below are from the calm window after it, where the A/A of
`flagship-ab.sh` gave couples of 1.014 and 1.023.

| What | Before | After | Run |
|---|---:|---:|---|
| HTTP/3 large, server CPU ns/octet (user, sys): the pacer's bursts past the initial window under 1 ms of RTT (10b) | 1.636 (0.744, 0.891) | 0.861 (0.583, 0.278) | `flagship-ab.sh`, 4 pairs x 3 rounds; couples 0.545, 0.501 |
| HTTP/3 large, MB/s | 1,625 | 3,486 | the same runs |
| UDP datagrams a MiB (both ends) | 131-135 | 30.5 | counts over 10 s |
| Flagship h3/h2 CPU per octet, each server's own | 3.72, 3.93 | 1.70, 2.06 | `flagship.sh`, 3 rounds (h2: 0.41-0.48 ns/octet) |
| callgrind instructions an octet, HTTP/3 (10a's hints + 10c's masks pass) | 6.714 | 6.379 | one worker under valgrind, 24 s |
| The ACK rate: every 10th packet instead of every 2nd (not taken) | - | couples 1.008, 0.983 | `LOADS=own flagship-ab.sh` |
| A seal's header protection, 1,445-octet packets: a mask each, then one masks pass | 4.8% of the seal | 1.0% | scratch `sealbench.c`, bursts of 10 and 44 |

The simulator's half of the burst decision (not a timing; `QuicNetGrid`'s `burst` set, CUBIC with HyStart++, a
library built with each rule): the ungated 64 KB rule took a 1 Gbit/s, 20 ms path with a 16-datagram queue from 891 to
231 Mbit/s (two flows: 766 to 445) and was harmless at 0.2 and 2 ms; the rule kept - 64 KB only under 1 ms of smoothed
RTT - matches the old pacer in every cell at 2 and 20 ms. Before any change (89e6b5eb), large answers cost HTTP/3 4.8x
HTTP/2's CPU an octet (2.35-2.58 against 0.49-0.54 ns) and small ones 0.94-0.97x.

**2026-12-08: the QUIC server's backend (M4 step 6c).** Full report in
[results/2026-12-08-0335-quic-backends.md](results/2026-12-08-0335-quic-backends.md): `quic.sh` on 61d38523, 4 workers,
5 rounds of 10 s, i9-13900K under WSL2's Linux 5.15. Medians, CPU of the server a request:

| Scenario | epoll | io_uring (b, b2) | io_uring with RECVMSG operations (prototype) |
|---|---:|---:|---:|
| small, the load sleeping | 1.04 µs | 1.08, 1.02 µs | - |
| small, the load spinning | 0.83 µs | 0.84, 0.83 µs | 1.05, 1.10 µs (epoll 0.76 in that run) |
| large, the load sleeping | 1,914 µs | 1,505, 1,441 µs | - |
| large, the load spinning | 1,533 µs | 1,426, 1,429 µs | 1,899, 1,948 µs (epoll 1,294 in that run) |

**epoll stays the default.** QUIC's small requests cost the same on both; its bulk answers cost io_uring 7-12% less
of the server's own work and 21-25% less on loopback with a load that sleeps - against epoll the load slept about three
times as often (23.7 against 8.8 and 7.9 times a 1 MiB answer), and each sleep is a wake-up the server's send pays
for, all of the gap system time (epoll 1,296 µs, io_uring 896). TCP on the same build: epoll 6-9% cheaper (4.30 against
4.67 and 4.58 µs keep-alive, 0.53 against 0.57 and 0.56 pipelined), as M1 found. io_uring with a RECVMSG operation
armed on each receive slot - the design 6c set out to try, one system call a turn instead of three - lost by 38-47%: a
submission and a completion a GRO message cost more than recvmmsg's batch of 32. Not the wait's precision either:
epoll builds waiting in milliseconds, or rounded up to 4 ms, kept their cost.

**2026-12-07: the congestion controllers on the network simulator (M4 step 5e).** Not a timing: a decision's evidence,
from `tests/HttpAsm.Tests/QuicNetGrid.cs` on the deterministic simulator `QuicNet.cs` (virtual time, seeded draws - the
same build gives the same numbers on any machine), full report in
[results/2026-12-07-1313-quic-cc.md](results/2026-12-07-1313-quic-cc.md). Every pair of controller and slow start on
216 cells - rate 5 / 20 / 100 Mbit/s, round trip 10 / 40 / 160 ms, loss 0 / 0.1% / 1%, a drop-tail queue of 1 or 4
bandwidth-delay products, alone, in a pair, against NewReno, against CUBIC - three seeds each (2,592 runs, 527 s). The
score, fixed before the run: the geometric mean over the cells of the goodput relative to the cell's best:

| Configuration | Score | 1 MiB startup vs best | Fairness in a pair | Share vs NewReno | Share vs CUBIC | Queue delay | Overhead |
|---|---:|---:|---:|---:|---:|---:|---:|
| NewReno | 0.857 | 0.915 | 0.937 | 0.551 | 0.517 | 40.5 ms | 1.073 |
| NewReno + HyStart++ | 0.845 | 0.920 | 0.940 | 0.537 | 0.498 | 41.8 ms | 1.066 |
| CUBIC, standard slow start | 0.985 | 0.986 | 0.931 | 0.615 | 0.582 | 58.4 ms | 1.089 |
| **CUBIC + HyStart++** | **0.986** | **0.994** | 0.927 | 0.611 | 0.574 | 55.0 ms | 1.072 |

CUBIC with HyStart++ became the default (`config.cc` 0): the two CUBIC rows lie within 1% and the rule's tiebreak, the
queueing delay, chose HyStart++. CUBIC's lead over NewReno grows with the rate (1.11x at 5 Mbit/s, 1.18x at 100) and the
round trip (1.07x at 10 ms, 1.28x at 160), and is largest at 0.1% loss (1.28x). HyStart++ cut slow start's drops in deep
queues by three quarters (CUBIC: 855 a run to 179). The pacer's quantum, 0.2 to 4 ms, changed no score by more than
0.004: 1 ms stays. Before the grid could measure anything above 30 Mbit/s over 80 ms, the simulator found the ring of
sent records fixed at 256 packets (every controller held at 307,200 octets in flight): `config.flight` sizes it now.

**2026-12-06: TLS 1.3's QUIC mode (M4 step 3).** `tls/quic_handshake/*` (new in `suite_tls.c`), 41 rounds,
one thread pinned to one core: a whole QUIC handshake, client and server, as QUIC stacks drive TLS - our
`httpasm_tls13_quic_*` against the pinned OpenSSL 3.5.9's interface for third-party QUIC stacks
(`SSL_set_quic_tls_cbs`), each pair through memory: CRYPTO data handed over by level, every secret taken out
as it comes (ours by `httpasm_tls13_quic_secret` after each call, OpenSSL's by its yield callback), 26
octets of transport parameters each way, ALPN h3, the client taking the server's two tickets. The same
choices on both sides (the case's one group, AES-128-GCM, the P-256 key, no validation):

| Case | best | v1 | OpenSSL 3.5.9 | |
|---|---:|---:|---:|---|
| X25519, ECDSA P-256 | 179 us | 236 us | 508 us | 2.83x |
| X25519MLKEM768, ECDSA P-256 | 217 us | 411 us | 676 us | 3.11x |
| resumption, X25519 | 105 us | 157 us | 318 us | 3.03x |

`bench.sh ab 15c8408a --suite tls` (step 2's commit; three processes, a verdict only when all three give
it): every TCP case of the `tls` suite - the TLS 1.3 and TLS 1.2 handshakes, the resumptions, the
validated and stapled chains, the records of TLS 1.3's three suites and TLS 1.2's three, and the
minimum-memory records - at the best tier and v1, no difference on 29 of the 34 rows: the QUIC checks
step 3 put at the entries of the record calls and of the output routines cost nothing over TCP. Five
rows were left undecided by their processes, none of them slower in all three: the X25519 RSA-2048
handshake at v1 (0.998x, 1.011x and 1.000x), the TLS 1.3 resumption at the best tier (0.998x, 1.005x
and 0.999x), and at the best tier the records of AES-256-GCM (1.006x, 1.006x and 1.011x), of TLS 1.2's
ECDHE-ECDSA AES-128-GCM (1.008x, 1.007x and 0.994x) and of its AES-256-GCM (0.992x, 0.999x and 0.982x).

**2026-12-06: QUIC's packet protection (M4 step 2).** `quic/*` (the new suite, `suite_quic.c`), 41
rounds, one thread pinned to one core, against the pinned OpenSSL 3.5.9 doing the same work the way QUIC
stacks on libcrypto do (ngtcp2's and quiche's callbacks: one EVP call a packet for the header protection
mask, an EVP AEAD a packet), each rival's output checked octet for octet against ours before its row is
timed. A mask case is n packets of a GSO burst (samples 1,252 octets apart): ours one
`httpasm_quic_hp_masks` call; a seal is a 1-RTT packet (8-octet DCID, 2-octet packet number) sealed from
its plaintext - the AEAD, then the header protection; an open is `httpasm_quic_unprotect` and
`httpasm_quic_open`. The host's Windows side was at 30-34% of its CPUs (other sessions' work); every A/A
control within 0.5%:

| Case | v3 | v1 | OpenSSL 3.5.9 | |
|---|---:|---:|---:|---|
| AES-128 mask, 1 packet | 14.3 ns | 561 ns | 17.0 ns | 1.19x |
| AES-128 masks, 8 packets | 18.0 ns | 566 ns | 134 ns | 7.4x |
| AES-128 masks, 64 packets | 128 ns | 3,877 ns | 1,051 ns | 8.2x |
| seal, AES-128-GCM, 50 octets | 116 ns | 1,515 ns | 205 ns | 1.77x |
| open, AES-128-GCM, 50 octets | 115 ns | 1,513 ns | 174 ns | 1.55x |
| seal, AES-128-GCM, 1,200 octets | 237 ns (5.06 octets/ns) | 9,752 ns | 403 ns | 1.70x |
| open, AES-128-GCM, 1,200 octets | 246 ns (4.87) | 9,739 ns | 381 ns | 1.54x |
| ChaCha20 mask, 1 packet | 135 ns | 157 ns | 139 ns | 1.03x |
| ChaCha20 masks, 8 packets | 210 ns | 469 ns | 1,118 ns | 5.3x |
| ChaCha20 masks, 64 packets | 1,597 ns | 3,712 ns | 8,938 ns | 5.6x |
| seal, ChaCha20-Poly1305, 50 octets | 355 ns | 398 ns | 527 ns | 1.49x |
| open, ChaCha20-Poly1305, 50 octets | 365 ns | 410 ns | 559 ns | 1.54x |
| seal, ChaCha20-Poly1305, 1,200 octets | 1,129 ns (1.06) | 1,651 ns | 1,384 ns | 1.25x |
| open, ChaCha20-Poly1305, 1,200 octets | 1,147 ns (1.05) | 1,681 ns | 1,413 ns | 1.23x |

(The last column is the paired ratio of the two against v1, OpenSSL's over ours; v2 equals v3 on the
masks and the AES-NI seal, v3 being VAES's AES-GCM and AVX2's ChaCha20.)

Two levers, found by this suite's first run the same night: the first forms lost to OpenSSL on single
masks and on every ChaCha20 mask.
- *AES with AES-NI, frameless* (`qp_masks_ni`): the first form gathered the samples into a 2,056-octet
  frame (v1's bitsliced cipher reads blocks from memory) and wiped all of it on each call - 74 ns for one
  mask, 76 for eight, 212 for 64, against OpenSSL's 17, 132 and 1,050. Eight samples loaded straight
  into registers from their stride, the round keys applied to all eight, no frame: 14.3, 18.0 and 128 ns.
  A pass takes about one block's latency (ten dependent aesenc), so one sample costs what eight do.
- *ChaCha20, one block per packet* (`ha_chacha20_masks` in `crypto/chacha20_poly1305.asm`): the first
  form called `httpasm_chacha20` once a sample - two horizontal blocks made for five octets, a driver's
  frame aligned and wiped: 214 ns for one mask, 1,390 for eight, 10.7 us for 64, against OpenSSL's 139,
  1,109 and 8,887. Now the vertical layouts' lanes are different packets (words 12-15 per lane): steps of
  eight (AVX2) or four (SSE) for three or more, and the last one or two as two horizontal blocks side by
  side, each its own sample's: 141.5, 210 and 1,593 ns. The pair's diagonals were then lined up by turning
  rows 0, 2 and 3 instead of cc_hz2's rows 1-3: row 1 finishes each half round last (its rotation by 7)
  and the next starts with a += b, so its shuffle sat on the chain twenty times a block - 141.5 to 135.0
  ns (v1 164.7 to 156.9), the 20 cycles the dependency count predicts at this machine's 2.9 GHz. M2's
  `cc_hz2` (TLS's short ChaCha20 records) has the same shuffle on its chain: a candidate lever, not
  measured here. The split of `CC4_STEP` and `CC8_STEP` into their rounds and their output left M2's
  ChaCha20 and AEAD machine code byte for byte as it was (the old object's `.text` an identical prefix of
  the new, `.rodata` identical, every symbol at its old offset).

**2026-12-04: TLS 1.2 against OpenSSL, in process (M3 step 9d).** `tls/handshake/TLS 1.2, *` and
`tls/records/TLS_ECDHE_ECDSA_*` (new rows: both sides HTTPASM_TLS_TLS12_ONLY, OpenSSL's contexts held to
TLS 1.2 with the same suite and group), 41 rounds, against the machine's OpenSSL 3.0.13 and the pinned 3.5.9;
a handshake is both sides' whole work, a resumption the abbreviated handshake with its renewed ticket (no
ECDHE: TLS 1.2 resumes on the master secret alone), a records case 64 KiB in 16 KiB records:

| Case | v3 | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| handshake, X25519, ECDSA P-256 | 182 us | 238 us | 461 us | 626 us | 2.5x 3.5.9 |
| handshake, X25519, RSA-2048 | 691 us | 1,493 us | 1,046 us | 1,211 us | 1.51x 3.5.9 |
| resumption, X25519 | 23.5 us | 50.2 us | 105 us | 112 us | 4.5x 3.5.9 |
| records, AES-128-GCM | 17.4 us (3.75 octets/ns) | 962 us | 31.6 us | 32.3 us | 1.81x 3.5.9 |
| records, AES-256-GCM | 19.6 us (3.34) | 1,138 us | 35.7 us | 36.1 us | 1.82x 3.5.9 |
| records, ChaCha20-Poly1305 | 74.0 us (0.89) | 134 us | 84.8 us | 85.4 us | 1.15x 3.5.9 |

The same run corrected TLS 1.3's resumption row (above, 2026-12-01: its rival had never resumed).
`bench.sh ab 946bc8c8 --suite tls` (9b and 9c's commit) over three processes found no difference in
any of the 34 TLS 1.3 and 1.2 rows at either tier - the conformance fixes of 9d cost nothing - and
`tls.sh` with `LIB_B` that build's library, three rounds ([2243](results/2026-12-04-2243-tls.md)): CPU
per request of the build before over this one's 1.017 (handshakes), 1.001 (HTTP/1.1), 1.046 (HTTP/2),
1.010 (1 MiB bulk), no round of HTTP/2 below 1.03 - the driver's TLS 1.2 changes nothing dearer.

**2026-12-04: Certificate Transparency's judgment (M3 step 8a).** `rivals/ct_check/*` (new rows), 41
rounds: `tests/native/transparency.h`'s Let's Encrypt end entity from its DER to the verdict, against
its two logs (Cloudflare Nimbus2027's and DigiCert Sphinx2027h1's, P-256) and the header's RSA-2048 test
log at the time it was captured, the default policy: compliant. Ours: `httpasm_ct_check` - the
certificate and its extensions read, each SCT's log found by its id, the entry it stands for rebuilt as
parts (the precertificate's TBSCertificate re-encoded around the SCT list it leaves out) and its
signature verified, the policy counted. OpenSSL: `d2i_X509`, its SCT list by `X509_get_ext_d2i`, a
`CT_POLICY_EVAL_CTX` given the certificate, the issuer (an X509 holding the issuer's key), a store of the
three logs and the time, then `SCT_LIST_validate` - what its client does per handshake with CT on; the
TLS case decodes the TLS list too (`o2i_SCT_LIST`, each SCT's source the TLS extension) and validates it.
Each OpenSSL version in a run of its own (ours within 1.3% between them).

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| ct_check: the end entity's two embedded SCTs (P-256) | 112 us | 121 us | 447 us | 1.51 ms | 3.98x 3.5.9, 13.2x 3.0.13 |
| ct_check: and an RSA-2048 log's SCT by TLS (three signatures) | 130 us | 163 us | 539 us | 1.91 ms | 4.13x, 14.5x |

Ours is its signatures: two P-256 verifications are 115 us by the certificate-signature rows below
(57.5 us each), and the check of both SCTs is 112 us - the entries rebuilt as parts (no copy of the
certificate), the reads and the policy sit inside that row's own run-to-run spread; the RSA SCT adds 18
us (17.1 us by those rows). OpenSSL spends past its own verifications (3.5.9's P-256: 89.6 us) about 134
us an SCT with 3.5.9 and 630 us with 3.0.13 - its precertificate made by duplicating the certificate,
deleting the extension and re-encoding the TBSCertificate, an SCT_CTX and a digest-verify context set up
for each SCT. The best tier's lead over v1 (paired): 1.08x with two P-256 SCTs (SHA-256's SHA-NI over the
1 KiB entries; P-256 itself is within the noise of v1), 1.25x with the RSA one (v3's Montgomery loops).

**2026-12-03: the cache's answers before the first search (M3 step 7d).** `bench.sh ab 600c8312` (the
online verification's commit: three processes, a verdict only when all three give it) on the online
rows: `chain_verify_online` with its two OCSP responses in the cache 2.00x faster at the best tier and
at v1 in every process (2.001x, 2.000x, 2.005x; v1 2.009x, 2.003x, 2.001x) - 373.6 us to 186.3 us,
where the pair given costs 183.6: the responses now join the first search (each certificate's looked
up under the next certificate and the trust store's anchors of its issuer name), about 3 us of
lookups in place of two searches. The CRL rows and the given ones: no difference (0.997x to 1.006x).

**2026-12-03: the online verification (M3 step 7d, the second part's second half).**
`rivals/chain_verify` and `rivals/chain_verify_online` over `tests/native/online_pki.h`'s Ed25519 PKI
(new rows): [leaf, CA] with every certificate's status judged hard - by its two CRLs or its two OCSP
responses given (`httpasm_chain_verify`, a store or a stapled list of the caller's), or by the same
CRLs or responses in an online object's cache, which a first verification filled
(`httpasm_chain_verify_online`; each batch checks nothing was fetched). OpenSSL beside the CRL rows:
`X509_verify_cert` with both CRLs in its store (CRL_CHECK_ALL), the leaf and the CA decoded each call.
41 rounds; the 3.5.9 rows a run of their own (ours within 1% of the 3.0.13 run's).

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| chain_verify: the online PKI's chain, its two CRLs given | 181 us | 196 us | 609 us | 802 us | 3.4x 3.5.9, 4.4x 3.0.13 |
| chain_verify_online: its two CRLs in the cache (NO_OCSP) | 181 us | 197 us | 610 us | 802 us | 3.4x, 4.4x |
| chain_verify: its two OCSP responses given | 184 us | 201 us | - | - | - |
| chain_verify_online: its two OCSP responses in the cache (NO_CRLS) | 374 us | 409 us | - | - | 0.49x the given |

CRLs in the cache cost what CRLs given do (181.4 us against 181.0: the read lock, the state, the list
copied - under half a microsecond on a search of four Ed25519 verifications). Responses in the cache
cost twice the pair given: a response joins a search only once its certificate's status is the
verdict, so the search runs three times (the CA's status, the leaf's, the last) - what the next
change takes on. `bench.sh ab 25018ab4` (main before this step: three processes, a verdict only when
all three give it) on `rivals/path_validate/*`, `rivals/chain_verify/*` and `tls/handshake/*chain*`:
no difference at the best tier or at v1 on any row (0.996x to 1.008x across the processes) - the
outer library's new code moved nothing under them.

**2026-12-03: certs-only CMS, two CRL stores, the kept path (M3 step 7d, the second part's first
half).** `rivals/pkcs7_certificates` (new): a CA's certs-only ".p7c" - built by the runner around
the revocation fixtures' CA and root, as `openssl crl2pkcs7 -nocrl` writes one - read into its two
certificates: ours `httpasm_pkcs7_certificates` (the message read under BER, each certificate read
whole as DER and pointed at, nothing allocated), OpenSSL's `d2i_PKCS7`, then `PKCS7_free`. 41
rounds; the 3.5.9 row a run of its own (ours within 1% of the 3.0.13 run's).

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| pkcs7_certificates: a CA's .p7c, its CA and root (P-256) | 1.37 us | 1.37 us | 53.5 us | 291 us | 39x 3.5.9, 212x 3.0.13 |

The gap is mostly what each library does with a certificate: OpenSSL decodes every one whole into
an `X509` it allocates, its public key included (3.5.9's decode is 5.4x 3.0.13's), where ours reads
each certificate's structure and leaves its key to the path that uses it. No vector code: the
message is a few elements around the certificates, and the tiers do not differ. `bench.sh ab
d0d55eeb` (main before this step: three processes, a verdict only when all three give it) on
`rivals/path_validate/*` (the ECDSA and RSA chains, both CRLs consulted, the three OCSP cases),
`rivals/chain_verify/*` (the chains, both CRLs) and `tls/handshake/*chain*` (as received,
validated, validated and stapled): no difference at the best tier or at v1 on any row - the walk
across the two CRL stores (rv_seek, rv_next and the rounds' ranks) and the kept path cost nothing
measurable (path_validate 0.976x to 1.018x, chain_verify 0.973x to 1.023x, the handshakes 0.976x
to 1.046x across the processes and tiers).

**2026-12-03: fetching (M3 step 7d, first part).** `rivals/url_read` (new): a URI a certificate names
read into its parts - ours points into the URI (host, target, the port read, a dotted quad's
address), OpenSSL's `OSSL_HTTP_parse_url` copies each part into memory it allocates (freed each
call). `rivals/fetch` (new): a 2 KiB body by GET from a server thread of the runner on loopback, one
connection a call - ours `httpasm_fetch` (the policy opening loopback, the body copied into the
room), OpenSSL's `OSSL_HTTP_get` with no proxy (the body read out of the BIO it returns). 41 rounds;
the 3.5.9 rows are a run of their own (ours within 10% of the 3.0.13 run's).

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| url_read: a CRL distribution point | 101 ns | 100 ns | 440 ns | 388 ns | 3.9x 3.5.9, 3.9x 3.0.13 |
| url_read: an OCSP responder | 68 ns | 66 ns | 491 ns | 414 ns | 6.7x, 6.5x |
| url_read: a port, a path and a query | 140 ns | 141 ns | 317 ns | 325 ns | 2.3x, 2.4x |
| fetch: a 2 KiB body by GET on loopback | 72 us | 72 us | 134 us | 132 us | 1.8x, 1.8x |

The reader has no vector code (a URI is tens of octets, its rules octet by octet): the tiers do not
differ. Most of a fetch is the kernel's - a connect, the request's send, the reads, the closes -
in both rows; what separates them is the rest: OpenSSL's URL parse, its BIO stack and its response
reading against our client's one receive buffer. `bench.sh ab 166da71d` (main before 7d) on
`rivals/trust_store_load`, whose loader now also serves CRL files (tl_load's body shared, the
text's kind choosing the take): no difference at the best tier or at v1 in each of three runs of
three processes (best 0.986x to 1.027x, v1 0.989x to 1.011x).

**2026-12-03: OCSP stapling (M3 step 7c).** `tls/handshake/X25519, ECDSA P-256 chain, validated,
stapled` (new): 6f's validated handshake with the leaf's OCSP response stapled by both servers and
judged by both clients - the CA's response about the leaf (a SHA-256 CertID, byKey, no nonce), which
`bench.sh` makes afresh every run with `openssl ocsp`, current for a day (both clients judge it by the
real clock). Ours: the server's configuration holds the response (init builds the stapled twin of
its Certificate message), the client asks (HTTPASM_TLS_STATUS_REQUEST) and judges it, the end entity
alone and hard (HTTPASM_REVOCATION_END_ENTITY: inside path validation, by 7b's rules), its verdict
checked once (the path result's ocsp 0: the staple answered). OpenSSL: the server's status callback
hands each connection a copy of the response (`SSL_set_tlsext_status_ocsp_resp`, as nginx's and
s_server's do), the client asks (status_type ocsp) and its callback runs 7b's rival flow -
`d2i_OCSP_RESPONSE`, `OCSP_response_get1_basic`, `OCSP_basic_verify` against the peer's chain and the
client's store, `OCSP_cert_to_id` under SHA-256, `OCSP_resp_find_status` and `OCSP_check_validity` -,
its verdict checked once (the callback judged the staple good). 41 rounds; the 3.5.9 and 3.0.13 rows
are two runs (ours the 3.0.13 run's, the 3.5.9 run's within 4%).

| Handshake | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| the chain as received | 199 us | 313 us | 684 us | 969 us | 3.4x 3.5.9, 4.9x 3.0.13 |
| the chain validated | 492 us | 677 us | 1,538 us | 1,884 us | 3.1x, 3.8x |
| validated, the leaf's staple judged | 555 us | 742 us | 2,437 us | 2,792 us | 4.5x, 5.0x |

Stapling adds about 60 us to our validated handshake (555 against 492 us in one run, 549 against 497
in the other): the response's P-256 signature (about 56 us) and its read. It adds about 900 us to
OpenSSL's (2,437 against 1,538; 2,792 against 1,884): `OCSP_basic_verify` builds and verifies the
signer's chain to the root again - two signatures more - beside the response's own, and every call
decodes the response.

`bench.sh ab b209437f` (main before 7c; three processes, a verdict only when all three give it):
every handshake both builds can run - the four without a chain and the chain as received, at the
best tier and v1 - no difference: the staple's choice per hello, the variant's lookup, the request's
ask and the validation's walk of each entry's extensions cost nothing a handshake shows. The
validated cases have no row for b209437f: 7c grew both configurations from 400 to 440 octets
(compressed_lengths' twelve messages in place, ocsp and ocsp_lengths after), so a build before it
reads its trust store 24 octets earlier, where this layout keeps zeros - its client validates
nothing, and the case's once-checked verdict leaves the row out (its init refuses the stapled case's
flag outright). `path_validate` and `chain_verify` with and without revocation, and the OCSP read:
no difference, two rows undecided by their processes (`path_validate`'s ECDSA chain at the best tier,
0.992x, 1.003x and 0.981x; `chain_verify`'s RSA chain at the best tier, 1.084x, 0.997x and 0.982x) -
the end entity's word that revocation.asm and path.asm now keep costs nothing.

**2026-12-03: OCSP (M3 step 7b).** The new cases, on the committed fixtures
(`tests/HttpAsm.Tests/data/ocsp`, written by `OcspValidationTests.WritesTheBenchmarksOcsp`: a P-256
root, CA and leaf as a web PKI's; the CA's own response for the leaf - one SingleResponse, byKey, a
SHA-256 CertID, good -, the root's for the CA, and the leaf's from a delegated responder of the CA,
id-kp-OCSPSigning and id-pkix-ocsp-nocheck, carried in its certs). OpenSSL beside each: its read
(`d2i_OCSP_RESPONSE` and `OCSP_response_get1_basic`), and a stapling client's flow (s_client's status
callback, nginx's `ssl_stapling_verify`): `X509_verify_cert` of the chain, then for each certificate
judged `d2i_OCSP_RESPONSE`, `OCSP_response_get1_basic`, `OCSP_basic_verify` (the signer found among
the chain or the response's certs, its own chain verified to the root), `OCSP_cert_to_id` under
SHA-256, `OCSP_resp_find_status` and `OCSP_check_validity`. 41 rounds; ratios paired, the library's
best tier against each OpenSSL.

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| `ocsp_response_read`: the CA's response for the leaf, read whole | 339 ns | 341 ns | 2,726 ns | 2,722 ns | 8.0x, 8.2x |
| `path_validate`: [leaf, CA], the leaf's response (end entity, hard) | 167 us | 175 us | 428 us | 696 us | 2.6x, 4.2x |
| `path_validate`: the same, both responses (every certificate, hard) | 224 us | 236 us | 523 us | 830 us | 2.3x, 3.6x |
| `path_validate`: the leaf's response from a delegated responder | 223 us | 236 us | 565 us | 927 us | 2.5x, 4.1x |

A validation's time is its P-256 signatures, about 56 us each: the path's two, one per response,
and one more for a delegated responder's certificate (167, 224 and 223 us: three, four and four).
The read checks every field of the response in one pass (its single response, both levels'
extensions, the certificates read whole) into a 160-octet struct of pointers into the response;
OpenSSL's `d2i` allocates its whole ASN.1 tree. OpenSSL's flow also verifies more:
`OCSP_basic_verify` builds and verifies the signer's chain to the root again, which path validation
has just done - one signature more per response.

`bench.sh ab 8930db57` (main before 7b; three processes, a verdict only when all three give it):
`path_validate` and `chain_verify` without revocation and with both CRLs, at the best tier and v1,
and every `tls/handshake` row, no difference - four rows left undecided by one process each
(chain_verify's ECDSA chain at v1, 1.000x, 0.996x and 0.990x; the X25519 ECDSA P-256 handshake at
v1, 1.009x, 0.999x and 1.010x, and its chain at the best tier, 1.014x, 0.999x and 1.008x): the OCSP
step 7b put before the CRLs costs nothing when no response is given. The CRL rows read 1 to 4%
slower (proven for `crl_store_add`, 0.982x to 0.990x, and `crl_lookup` of 100,000 entries, 0.974x
to 0.987x; the others' processes disagreed, 0.962x to 0.989x) though 7b changed none of their code,
and that is the code's place, not its work:
- the reader's and the store's functions are the same octets at other addresses (an address-masked
  comparison of each function's instructions): the new `ocsp.asm` and the listener fix's lines moved
  them by 368 octets, so their offsets in a 64-octet line changed - `httpasm_crl_read` 16 to 0,
  `httpasm_crl_next` 32 to 16, `httpasm_crl_store_add` 32 to 16;
- Intel SDE counts the same instructions per call in both builds (`bench.sh icount`, 4 calls a
  batch): `crl_lookup` 2,731,692 for 1,000 entries and 272,506,728 for 100,000 in each,
  `crl_store_add` 29,518,120 and `crl_find` 1,881 and 439 within 1.5 (fewer in the tree);
- the control: the same tree with 16 octets of padding before crl.asm's code, which puts those
  functions back at 8930db57's offsets, read `crl_lookup` slower still (0.947x to 0.980x, proven at
  both sizes) and `crl_find` of an unlisted serial no different (0.996x to 1.006x, from 0.977x to
  0.989x) - identical code moved 16 octets moves these verdicts by 2% either way, as much as 7b's.
(10,000 calls a batch, icount's default, ran for over an hour on the 100,000-entry CRL under SDE:
`--calls 4` counts exactly as well.)

**2026-12-02: a CRL's digest made once (M3 step 7a's second lever).** `bench.sh ab af6c0277`
(three processes, every verdict unanimous): `path_validate` with both CRLs consulted 2.30x faster
at the best tier and 6.6x at v1 (512 to 224 us), `chain_verify` 2.27x and 6.5x (515 to 227 us) -
now about 4.0x OpenSSL 3.5.9's 904 us and 4.9x 3.0.13's 1,110; `crl_store_add` 1.13x slower at the
best tier and 1.57x at v1 (2.39 to 2.71 ms: the add now hashes the list once); without revocation,
`path_validate`, `chain_verify` and every `tls/handshake` row no difference, nor `crl_find`. Each
validation verified the CA's CRL over its 397 KB TBSCertList - about 290 us of SHA-256 every time,
which OpenSSL's `check_crl` pays too; the store makes the digest when it adds the CRL
(`ha_signature_digest`, the verifier's own body in a digest-only mode) and the validation verifies
the signature over it (`ha_signature_verify_given`).

**2026-12-02: the CRL lookups, branch-free (M3 step 7a's first lever).** `bench.sh ab 820d5c08`
(three processes, every verdict unanimous): `crl_find` of a listed serial 1.48x faster at the best
tier and 1.50x at v1 (244 to 166 ns), of a serial not listed 1.23x and 1.23x (45.3 to 36.5 ns, now
1.22x OpenSSL 3.0.13's 44.5); `crl_store_add` and `crl_lookup` no difference. Two changes:
`ha_crl_find`'s lower bound moves its base by `cmovc` on the borrow of one 96-bit comparison
(length, then prefix), so the search costs no misprediction; and `httpasm_crl_record_find` takes
an issuer of the CRL issuer's very octets for the CRL's own without `httpasm_name_equal` checking
both Names (about 70 ns). A listed serial still costs OpenSSL's 71 ns more than twice over: its
entry read again from the DER (about 100 ns), which OpenSSL decoded at load.

**2026-12-02: CRLs and revocation (M3 step 7a).** The new revocation cases, on the committed
fixtures (`tests/HttpAsm.Tests/data/revocation`: a P-256 root, CA and leaf as a web PKI's, the
root's CRL for the CA and the CA's CRL for the leaf - 10,000 entries of 16-octet serials in
revocation order, 397 KB). OpenSSL beside each: its CRL decoded (`d2i_X509_CRL`) and sorted by its
first `X509_CRL_get0_by_serial`, the same lookup on a CRL decoded once, and `X509_verify_cert`
with both CRLs in its store under `X509_V_FLAG_CRL_CHECK_ALL`. 41 rounds; ratios paired, the
library's best tier against each OpenSSL.

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| `crl_store_add`: the CA's CRL into a store (read, indexed, sorted) | 2.43 ms | 2.43 ms | 9.09 ms | 9.67 ms | 3.7x, 3.9x |
| `crl_find`: a serial it lists | 239 ns | 241 ns | 68.3 ns | 70.0 ns | OpenSSL 3.5x, 3.6x faster |
| `crl_find`: a serial it does not list | 45.1 ns | 44.4 ns | 38.8 ns | 45.9 ns | OpenSSL 1.16x faster; no difference |
| `path_validate`: [leaf, CA], both CRLs consulted | 556 us | 1,712 us | 904 us | 1,218 us | 1.63x, 2.3x |
| `chain_verify`: the same, built from the list | 532 us | 1,622 us | 900 us | 1,257 us | 1.68x, 2.3x |

The lookups are where OpenSSL wins, and why: a hit costs the library a binary search (about 45
ns), the full name check of the issuer `httpasm_crl_record_find` was given (about 70 ns:
`httpasm_name_equal` checks both Names before it finds their octets identical) and the entry read
again from the CRL's DER (about 100 ns: eight DER elements and a time) - where OpenSSL returns a
pointer into the entries its `d2i_X509_CRL` decoded at load, which its 3.7x slower add pays for.
Path validation's own lookup (`ha_crl_find`, relation known) reads the entry's reason from the
index and decodes nothing: the binary search alone. Of a validation's 556 us, about 200 are the
SHA-256 of the CA's 397 KB TBSCertList, whose signature both libraries verify in every validation
(OpenSSL keeps no verified CRL either); four P-256 signatures are most of the rest. Both are 7a's
next levers: a branch-free lower bound and the identical issuer's shortcut for the lookups, and
the CRL's digest computed once, when it is added, for its signature to be verified by digest.

`bench.sh ab 36726ae1` (main before 7a; three processes, a verdict only when all three give it):
`path_validate` and `chain_verify` without revocation at the best tier and v1, and every case of
the `tls` suite (handshakes - validated ones among them - and records), no difference: the hooks
7a put into path validation and the engines cost nothing when no revocation is asked (two rows
were left undecided by one process each - chain_verify's RSA chain at its best tier, 0.990x,
0.997x and 1.214x, and the AES-128-GCM records at theirs, 1.005x, 0.976x and 1.002x).

`rivals/x509_limbo/*` now gives each case its CRLs on both sides (`bench/limbo.py`'s format 2):
the library's CRL store made once per case and every certificate judged by it, as LimboTests
judges it - without them the tree's build aborted, its verdicts on the 15 CRL cases no longer the
gate's - and OpenSSL's store holding them under `X509_V_FLAG_CRL_CHECK_ALL`, which now gives the
verdict its file recorded on every one of the 9,807 cases (13 differed without the CRLs). 41
rounds against OpenSSL 3.5.9:

| Cases | ours (best) | v1 | OpenSSL 3.5.9 | paired |
|---|---:|---:|---:|---|
| every case (9,807) | 621 ms | 660 ms | 2,141 ms | 3.4x |
| BetterTLS's path building (81) | 14.8 ms | 15.6 ms | 43.3 ms | 2.9x |
| the pathological cases (11) | 1.64 ms | 1.91 ms | 23.7 ms | 14x |
| RFC 5280's, the Web PKI's, CRLs' and the rest (224) | 17.2 ms | 20.3 ms | 44.8 ms | 2.6x |

**2026-12-02: x509-limbo (M3 step 6g).** `rivals/x509_limbo/*` (new, opt-in:
`HTTPASM_BENCH_LIMBO=1`): x509-limbo's pinned suite judged by both libraries, one call a pass
over a group of its cases - each case's trust store made once (as a client's is), the received
certificates read from their DER on every call. Ours, in the engines' order: the end entity's
name (`httpasm_identity_host`), then `httpasm_chain_verify` under HTTPASM_PATH_STRICT (and
HTTPASM_PATH_DEPTH for max_chain_depth), then its keyUsage - LimboTests' judgment, every
verdict checked against the gate's before any timing (the tree's build aborts otherwise).
OpenSSL: `X509_verify_cert` with X509_V_FLAG_X509_STRICT and X509_V_FLAG_PARTIAL_CHAIN, the
time, the purpose, the host, address or mailbox and the depth set as `tests/limbo/openssl.py`'s
`openssl verify` sets them, without the CRL cases' CRLs (3.5.9 then gives its recorded verdict on
all but those 13 cases). 21 rounds, one call a sample (`bench_case.calls`, below); the 3.5.9 and
3.0.13 rows are two runs.

| Cases | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| every case (9,807) | 701 ms | 756 ms | 2,407 ms | 7,685 ms | 3.4x 3.5.9, 10.7x 3.0.13 |
| BetterTLS's path building (81) | 16.0 ms | 17.1 ms | 49.6 ms | 180 ms | 3.0x, 11.8x |
| the pathological cases (11) | 1.65 ms | 2.32 ms | 26.4 ms | 76.3 ms | 15x, 43x |
| RFC 5280's, the Web PKI's, CRLs' and the rest (224) | 17.6 ms | 20.7 ms | 48.9 ms | 88.7 ms | 2.8x, 5.1x |

The first run of these rows found two leads, which 6g followed before the run above. Every case
took 2,203 ms - only 1.12x OpenSSL 3.5.9 - and the pathological ones 62.8 ms, OpenSSL 3.5.9
2.3 times faster at 26.4 ms. Timed alone, nc-dos-1 and nc-dos-2 took 28.8 ms each: the bound's
million name comparisons spent before WORK, where OpenSSL's NAME_CONSTRAINTS_check refuses after
counting names times constraints (its 1.3 and 4.1 ms are the parse); path validation now charges
the walk the same way before it runs (`asn1/path.asm`, pv_name_count), which also bounds the walk
itself - each name reads every subtree of its lists, compared or not, which 6c's count of
comparisons never did. And OpenSSL's verify_chain judges the host before any signature (Go's
Verify before it builds a chain): it refuses 5,835 of limbo's 9,807 cases on the name alone,
where the library verified three P-256 signatures for each before its name check failed; the
engines now judge the name first (`tls/verify.asm`). On every other pathological case the library was already 7 to
1,000 times faster (OpenSSL's pathological chains: 2.2 to 6.7 ms each, ours LENGTH at once).

The framework gained a fixed batch: `bench_case.calls`, 1 for these rows. A pass takes seconds,
and the runner's batch, doubled from 16 calls until a sample lasts sample_us, made each sample 16
passes - the first run of these rows took 35 minutes. A case that fixes its batch has no
calibration probe and no warm-up (a call of seconds warms its own code), and `icount` counts that
batch instead of `--calls`.

**2026-12-02: the engines validating (M3 step 6f).** `tls/handshake/X25519, ECDSA P-256 chain` and
`..., validated` (new): one full TLS 1.3 handshake in memory, both of a library's engines in one
thread (as the suite's other handshakes: X25519, TLS_AES_128_GCM_SHA256, two tickets taken), the
server sending a chain bench.sh makes once - a P-256 leaf for localhost and its P-256 CA, a P-384
root above them (the path cases' shape). First as received (neither client judges it), then
validated: our client with a trust store holding the root and the hello's server_name as its
reference identity - path building, RFC 5280 validation for serverAuth and RFC 9525's name check,
inside the handshake at the server's Certificate; OpenSSL's client with SSL_VERIFY_PEER, the root
as its CA file and SSL_set1_host("localhost"). Each side's verdict is checked once before its row
is timed (ours: httpasm_tls13_peer_verified answers 1 with a path of 2; OpenSSL's: X509_V_OK). 41
rounds; the 3.5.9 and 3.0.13 rows are two runs (ours: the 3.5.9 run's).

| Handshake | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| the chain as received | 264 us | 547 us | 1,072 us | 1,587 us | 3.9x 3.5.9, 5.6x 3.0.13 |
| the chain validated | 776 us | 1,156 us | 2,627 us | 2,824 us | 3.2x, 4.0x |

Validating adds about 0.5 ms to our handshake (the medians' difference, 475 to 512 us in the two
runs) and 1.2 to 1.6 ms to OpenSSL's. That is about 1.7 times what the search cost hot in 6d's
`chain_verify` case (288 us): inside a handshake its 98 KiB room and the certificates are cold
after the key exchange and the signatures - the next lever, with the leaf read twice (once for
its key, once by the search). `bench.sh ab 0eb6f2cc` over every handshake case, 11 rounds, three
processes: no difference on any case without a store (the four before 6f and the chain as
received, best tier and v1) - a handshake without validation costs what it cost before. That A/B also
found a gap in the framework: 0eb6f2cc cannot validate, its batch returned at once and was timed,
and the validated case read "SLOWER (proven), 0.005x"; a build that cannot run a case now has no
row (above, "How to run").

**2026-12-02: service identity (M3 step 6e).** `rivals/identity_host/*` (new): `BENCH_PATH_DIR`'s
ECDSA leaf (subjectAltName: two dNSNames, example.com and www.example.com) asked for a host.
Ours: each call `httpasm_identity_host` over the leaf's extensions, read once (an engine has
read them for its handshake): the host's kind chosen, the reference's syntax checked, the
subjectAltName's names walked. OpenSSL: `X509_check_host` for a name, `X509_check_ip_asc` for an
address's text, over the leaf decoded once: each call decodes the subjectAltName extension and
walks it. Each build's answer is checked before its row is timed. 41 rounds; the 3.5.9 and
3.0.13 rows are two runs.

| Host | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | paired |
|---|---:|---:|---:|---:|---|
| a name the leaf holds (its second dNSName) | 146 ns | 144 ns | 597 ns | 616 ns | 4.1x 3.5.9, 4.4x 3.0.13 |
| a name it does not hold (every dNSName compared) | 117 ns | 120 ns | 585 ns | 628 ns | 5.0x, 5.2x |
| an IPv6 literal (parsed; no iPAddress to match) | 71 ns | 71 ns | 597 ns | 636 ns | 8.4x, 8.8x |

The same code runs at every tier: names of 11 to 17 octets leave nothing to vectorize. A name
the leaf does not hold is the quicker answer here: its length differs from both dNSNames', so
no octet is compared. The next lever, should one be wanted (a handshake costs 2,000 times
more): a presented name compared before its syntax is checked - equal to a reference that was
checked, it is a name.

**2026-12-02: path building (M3 step 6d).** `rivals/chain_verify/*` (new): the same two chains as
`path_validate`'s, received as a TLS client gets them - the certificate_list [leaf, CA] - with the
root in a trust store once. Ours: each call `httpasm_chain_verify` over the list - both
certificates read and their names hashed, the store searched by the CA's issuer, the path built
and validated as 6c validates it. OpenSSL: `X509_verify_cert` from the same DER, its own chain
building over the untrusted stack (the same rival as path_validate's: it always builds). 41
rounds; the 3.5.9 and 3.0.13 rows are two runs, path_validate measured in each beside it.

| Chain | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | | path_validate, the same run |
|---|---:|---:|---:|---:|---|---:|
| ECDSA (P-256 leaf and CA, P-384 root) | 288 us | 342 us | 902 us | 1,147 us | 3.1x 3.5.9, 4.0x 3.0.13 | 282 us |
| RSA (2048-bit leaf and CA, 4096-bit root) | 94.6 us | 223 us | 179 us | 425 us | 1.9x, 4.5x | 88.8 us |

The search costs about 5 us over the validation it leads to: two certificates read, four names
canonicalized and hashed, one store search; the validation then reads both certificates again -
the next lever, a validation over certificates the search has read. (This machine ran
path_validate at 282 us and 88.8 us here, against 6c's 439 us and 135 us below: a faster state of
the same machine - OpenSSL's rows moved alike, and the paired ratios, 3.2x and 2.0x against
3.5.9, held.)

**2026-12-02: path validation (M3 step 6c).** `rivals/path_validate/*` (new): a TLS server's chain
validated from its root - `BENCH_PATH_DIR`'s fixtures (tests/HttpAsm.Tests/data/path, written once
by PathTests.WritesTheBenchmarksChains, which `openssl verify` accepts): an ECDSA chain, a P-384
root over a P-256 CA and leaf, and an RSA chain, a 4096-bit root over 2048-bit ones, each with the
extensions a web PKI chain carries. Ours: the root in a trust store once; each call
`httpasm_path_validate` from the leaf's and the CA's DER, serverAuth asked. OpenSSL: the root in an
X509_STORE once; each call both certificates decoded (`d2i_X509`: a TLS client gets them as DER),
an X509_STORE_CTX with purpose sslserver and the same time, `X509_verify_cert`, everything freed.
41 rounds.

| Chain | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| ECDSA (P-256 leaf and CA, P-384 root) | 439 us | 650 us | 1,620 us | 1,984 us | 3.5x 3.5.9, 4.6x 3.0.13 |
| RSA (2048-bit leaf and CA, 4096-bit root) | 135 us | 306 us | 276 us | 648 us | 2.1x, 5.4x |

The time is the two signatures' (6a's verifiers: P-384's and P-256's, RSA-4096's and RSA-2048's)
and the CA's key's preparation; the reading, the names, the constraints and the policy graph are
a few microseconds of it.

**2026-12-02: the PEM reader vectorized (6b's lever).** `rivals/pem_read/*` (new): a block
decoded from its text - the bundle's first certificate as the bundle holds it, and the tls
suite's RSA-2048 key (`BENCH_TLS_DIR`'s rsa2048.key: PKCS #8 in 64-character lines). Ours
`httpasm_pem_read` into a 16 KiB room (the label found, every character checked, then decoded,
in constant time); OpenSSL `PEM_read_bio` over a memory BIO, its name, header and data freed.
41 rounds; the A/B against the commit before (3890c557) over three processes, unanimous.

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | | the commit before |
|---|---:|---:|---:|---:|---|---|
| a certificate (the bundle's first) | 3.78 us | 41.2 us | 17.9 us | 22.2 us | 5.0x 3.5.9, 5.2x 3.0.13 | 11.1-13.9x |
| an RSA-2048 private key (PKCS #8) | 2.07 us | 24.3 us | 10.4 us | 13.6 us | 5.1x, 5.6x | 12.3-13.0x |
| the system bundle into a trust store (120 certificates) | 1.48 ms | 5.36 ms | 7.45 ms | 32.9 ms | 5.4x, 21.7x | 3.56-3.74x |

v2 takes sixteen characters a step while they are all base64 or whitespace - their classes by
signed range compares, every character's six bits at once by the high nibble's offsets, the
base64 ones compacted by pshufb with indexes read at the step's (public) mask, sixteen values to
twelve octets by pmaddubsw and pmaddwd - and leaves a step holding anything else, and the last
fifteen characters, to v1. v1 and the writer are unchanged (the A/B: no difference). The trust
store's load (5.67 ms on 2026-12-01) was three-quarters PEM; now its largest part is the anchors'
RSA keys' preparation (about 0.8 ms), and a search is unchanged (5.4x 3.5.9 in this run).

**2026-12-01: trust stores (M3 step 6b).** `rivals/trust_store_load` and `rivals/trust_store_find`
(new), 41 rounds, over the machine's bundle (`BENCH_TRUST_BUNDLE`, bench.sh's default
/etc/ssl/certs/ca-certificates.crt: 120 certificates here). The load: ours
`httpasm_trust_store_init` over a room sized once and `httpasm_trust_store_add_pem` over the
text (each certificate read, its extensions read, its key prepared, its subject's canonical form
hashed and indexed); OpenSSL `X509_STORE_new`, `PEM_read_bio_X509` over a memory BIO and
`X509_STORE_add_cert` for each, `X509_STORE_free`. The search, from a Name's DER on both sides
(the bundle's last root's subject): ours `httpasm_trust_store_query` and `_next` to the end;
OpenSSL `d2i_X509_NAME` (which makes its canonical encoding), `X509_STORE_CTX_get_obj_by_subject`
over a context set up once, and the frees.

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| the bundle loaded (120 certificates) | 5.67 ms | 5.44 ms | 8.04 ms | 29.1 ms | 1.41x 3.5.9, 5.49x 3.0.13 |
| a search for one root's subject | 922 ns | 966 ns | 5.78 us | 7.00 us | 5.8x, 6.5x |

Of the load's 5.35 ms, 3.9 ms are the PEM reader's (each block measured, then decoded, by the
constant-time scalar base64 decoder at about 80-150 MB/s: 11 us and 22 us a certificate), 0.8 ms
the keys' preparation (RSA's Montgomery constants), 0.32 ms the subjects' canonical forms, 0.24
ms the certificates' reading: the next lever is that decoder vectorized. A search is mostly the
issuer name's canonical form (1.2 us of it); its bucket's anchor of the same octets is taken
without httpasm_name_equal's walk (about 290 ns saved).

**2026-12-01: certificate signatures (M3 step 6a).** `rivals/certificate_verify/*` (new), 41
rounds: a certificate's signature verified under its issuer's key - the committed self-signed
fixtures OpenSSL wrote (tests/HttpAsm.Tests/data/certsig, `BENCH_CERTSIG_DIR`), each under its own
key. The certificate and key are read once a batch; each call reads the AlgorithmIdentifier,
hashes the TBS and verifies. OpenSSL: `X509_verify` on the X509 `d2i_X509` made, under the key
`X509_get0_pubkey` returns. Ours: `httpasm_certificate_verify`.

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| ECDSA P-256, SHA-256 | 57.5 us | 58.5 us | 89.6 us | 121 us | 1.54x 3.5.9, 1.72x 3.0.13 |
| ECDSA P-384, SHA-384 | 231 us | 322 us | 831 us | 901 us | 3.50x, 3.32x |
| ECDSA P-521, SHA-512 | 315 us | 575 us | 2.06 ms | 791 us | 5.92x, 2.16x |
| RSA-2048 PKCS #1, SHA-256 | 17.1 us | 40.5 us | 24.3 us | 35.7 us | 1.42x, 2.02x |
| RSA-4096 PKCS #1, SHA-512 | 74.9 us | 198 us | 98.1 us | 125 us | 1.20x, 1.38x |
| RSA-2048 PSS, SHA-256 | 28.6 us | 64.0 us | 40.3 us | 47.7 us | 1.46x, 1.92x |
| Ed25519 | 44.9 us | 48.4 us | 118 us | 135 us | 2.67x, 2.99x |
| Ed448 | 188 us | 178 us | 274 us | 278 us | 1.27x, 1.37x |

Ours and v1 are the 3.5.9 run's medians; each ratio is its own run's paired one (between the two
runs ours moved by up to a quarter - RSA-4096 75 and 95 us, P-384 231 and 274 us - with the
machine's load, which the paired rounds cancel). The best tier's lead over v1 (paired) is RSA's
2.3-2.4x (v3's Montgomery loops: mulx on two carry chains), P-521's 1.8x and P-384's 1.3x; P-256
and Ed448 are within the noise of v1. OpenSSL 3.5.9's P-521 took 2.6x the time of 3.0.13's here
(two builds: Ubuntu's 3.0.13, bench.sh's own 3.5.9). PSS's samples spread wider than PKCS #1's on
both sides (ours fastest 17.3 us, median 28.6 us; OpenSSL's 27.8 and 40.3 us).

**2026-12-01: PKCS #12 files and encrypted keys (M3 step 5).** `rivals/pkcs12_load/*`,
`rivals/pkcs12_kdf/*` and `rivals/private_key_load_encrypted/*` (new), 41 rounds: a .pfx from its
octets to its key and certificates - the committed fixtures of each era's writer
(tests/HttpAsm.Tests/data/pkcs12, `BENCH_PKCS12_DIR`), password "P12 pass". OpenSSL: `d2i_PKCS12`
and `PKCS12_parse` (its MAC, its decryptions, the key and certificates as objects; the legacy file
under OpenSSL 3's legacy provider, PBMAC1 from 3.4 on), `PKCS12_key_gen_uni`,
`PEM_read_bio_PrivateKey` with the password. Ours: `httpasm_pkcs12_load` (the MAC verified, every
SafeContents decrypted, the key loaded, the certificates copied and ordered key-first, every work
area wiped), `httpasm_pkcs12_kdf`, `httpasm_private_key_load_encrypted`.

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| OpenSSL 3 default: AES-256, SHA-256 MAC, 2,048 iterations | 657 us | 2.28 ms | 1.04 ms | 2.40 ms | 1.58x 3.5.9, 3.66x 3.0.13 |
| OpenSSL 1.1 legacy: 3DES, RC2-40, SHA-1 MAC | 771 us | 1.79 ms | 1.33 ms | 2.49 ms | 1.73x, 3.24x |
| Windows: 3DES, SHA-1 MAC, 2,000 iterations | 866 us | 2.05 ms | 1.44 ms | 2.41 ms | 1.65x, 2.77x |
| PBMAC1: HMAC-SHA256, 2,048 iterations | 782 us | 2.72 ms | 1.25 ms | - | 1.57x (3.0 has no PBMAC1) |
| Appendix B's KDF: SHA-1, 2,048 iterations, 24 octets | 240 us | 577 us | 365 us | 481 us | 1.51x, 2.00x |
| encrypted PEM key: PBES2 AES-256, HMAC-SHA512, 2,048 iterations | 1.01 ms | 1.20 ms | 1.25 ms | 2.06 ms | 1.25x, 2.01x |

The work is serial chains of compressions (each iteration hashes the last digest): the best tier's
lead over v1 is the SHA extensions' (3.5x on SHA-256's files, 2.3x on SHA-1's; this CPU has none for
SHA-512: 1.16x). Ours took the same time in both runs (within 2%). The next lever: a file's
independent derivations (its MAC's, each encryption's) interleaved, two or three chains in flight.

**2026-12-01: a CRL entry's cost, no division left.** `bench.sh ab b193fc47` (step 4c) over 3
processes, 41 rounds each, every verdict given by all three: the time code's three hardware
divisions (two idiv for the leap days before a year, a div for this year's) became reciprocal
multiplications, exact over years 0000-9999; the reader's February-29th check decides a
GeneralizedTime's leap year from its digit pairs with no division; the entry struct is zeroed by
five stores instead of `rep stosq` (its microcoded start ~30 cycles, twice an entry).

| Case | before (4c) | after | speedup, best tier | v1 | OpenSSL 3.5.9 |
|---|---:|---:|---:|---:|---:|
| crl_lookup/1,000 entries | 213 us | 190.5 us | 1.110x, 1.131x, 1.119x | 1.111x-1.129x | 1.04 ms (5.4x) |
| crl_lookup/100,000 entries | 21.6 ms | 19.5 ms | 1.111x, 1.112x, 1.107x | 1.109x-1.113x | 191 ms (9.8x) |

certificate_extensions/* (two times a certificate): no difference (0.98x-1.03x, noise in every
process). About 865 cycles an entry now (195 ns), still each entry read twice and every element
through the general reader: an entry-shaped fast path, and the lookup by serial, are step 7's
(revocation), where the lookup is the hot path.

**2026-12-01: CRLs (M3 step 4c).** `rivals/crl_lookup/*` (new), 41 rounds: a CRL from its octets
to the answer for one serial - the last entry's, so ours walks the whole list (its worst case).
OpenSSL: `d2i_X509_CRL` (every entry decoded into a stack), `X509_CRL_get0_by_serial` (the first
lookup sorts the entries, then a binary search) and `X509_CRL_free`. Ours: `httpasm_crl_read` (the
whole CRL checked, every entry and entry extension: a CRL that reads is well-formed throughout),
`httpasm_crl_extensions`, and a cursor walk to the serial. Each entry a 16-octet serial, a UTCTime
and a reasonCode; the CRL carries an authority key identifier and a CRL number. Built by the
suite (a signature of fixed octets: neither side verifies one).

| Case | ours | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| 1,000 entries (51 KB) | 212 us | 1.02 ms | 1.06 ms | 4.8x 3.5.9, 5.0x 3.0.13 |
| 100,000 entries (4.9 MB) | 21.4 ms | 181 ms | 182 ms | 8.4x, 8.5x |

One tier: nothing here is vectorized yet (v1 and the best tier are the same). About 950 cycles
an entry, which reads each entry twice (the whole-CRL check, then the walk): the next commit
takes on the cost per entry.

**2026-12-01: the ASN.1 reader's strings, 16 octets at a time.** `bench.sh ab a0577722` (step
4b, the reader checking a string octet by octet) over 3 processes, 41 rounds each; every verdict
below given by all three:

| Case | before (4b) | after | speedup, best tier | v1 |
|---|---:|---:|---:|---:|
| certificate_extensions/leaf, 100 DNS names | 8.21 us | 6.14 us | 1.33x | 1.19x |
| certificate_extensions/TLS leaf | | | 1.05x | 1.04x |
| certificate_extensions/intermediate CA | | | 1.06x | 1.04x |
| name_equal/case and spaces | | | 1.13x | 1.13x |
| name_equal/different names | | | 1.10x | 1.11x |

Not proven (the processes disagree): the root (1.03x) and identical names (1.05x); no
difference: non-ASCII names (0.99x: short UTF-8 values gain nothing from the runs). Against
OpenSSL 3.5.9 the leaf of 100 DNS names is now 9.6x (6.14 against 58.9 us).

**2026-12-01: certificate extensions (M3 step 4b).** `rivals/certificate_extensions/*` (new), 41
rounds: a certificate from its octets to its extensions known - what a TLS stack does with each
certificate of a chain before it validates. OpenSSL: `d2i_X509` (which decodes the subject's
public key as it reads the certificate; in 3.0 through the provider decoders, most of its time),
`X509_get_extension_flags` (its extension cache: the SHA-1 fingerprint; basicConstraints,
keyUsage, extKeyUsage, the key identifiers, subjectAltName, nameConstraints and the CRL points
decoded; subject and issuer compared) and `X509_free`. Ours, the same work:
`httpasm_certificate_read`, `httpasm_public_key_read`, `httpasm_certificate_extensions` (every
extension - the policies, access descriptions and SCT list too, which OpenSSL leaves for later),
`httpasm_sha1` of the DER and `httpasm_name_equal` of subject and issuer. P-256 keys; the
certificates are built by the suite (signatures of fixed octets: neither side verifies one).

| Case | ours (best) | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| TLS leaf (2 DNS names, key usage, EKU, AIA, a policy, 2 SCTs) | 3.36 us | 4.84 us | 32.0 us | 145 us | 9.5x 3.5.9, 43x 3.0.13 |
| intermediate CA (CRL point, AIA, EKU, policy) | 2.34 us | 3.44 us | 32.2 us | 147 us | 13.8x, 63x |
| leaf of 100 DNS names | 8.11 us | 13.0 us | 58.9 us | 177 us | 7.3x, 22x |
| root (basicConstraints, keyUsage, its key identifier) | 1.57 us | 2.33 us | 28.3 us | 142 us | 18x, 90x |

The best tier's lead over v1 is SHA-1's (SHA-NI) and the name comparison's vectors. A first
run left `httpasm_public_key_read` out of ours, and OpenSSL 3.0.13's 140 us showed why it may
not: 3.0's `d2i_X509` decodes the key through its provider decoders, so the work compared must
include ours; with it, ours moved by about 0.1 us. Measured on the way (a scratch program over
`httpasm_general_name_read`, its TLV read and its check): a SAN dNSName of 20 characters took 30
ns, 24 of them the ASN.1 reader's IA5 check, octet by octet.

**2026-12-01: name comparison (M3 step 4a).** `rivals/name_equal/*` (new), 41 rounds: two
Names' DER compared as RFC 5280 7.1 has (RFC 4518's preparation), from the octets to the
verdict, against OpenSSL 3.0.13's `d2i_X509_NAME` of each (which canonicalizes the name:
ASCII lower-cased, spaces collapsed), `X509_NAME_cmp` and the two frees. The names: country,
organization and common name.

| Case | ours | OpenSSL 3.0.13 | |
|---|---:|---:|---|
| identical octets (a CA's subject as its children's issuer) | 178 ns | 7.89 us | 44x OpenSSL |
| case and spaces (another encoder's string types) | 983 ns | 7.96 us | 8.1x |
| different names (a candidate that is not the issuer) | 856 ns | 7.98 us | 9.3x |
| non-ASCII (composed against decomposed, Unicode case) | 1.60 us | 7.63 us | 4.8x |

Ours checks both names under DER (one, when the octets are identical), then compares RDN by
RDN, preparing only values whose octets differ (an all-ASCII value octet by octet; others
through the Unicode 3.2 tables). The non-ASCII names match by ours - NFKC and Unicode case
folding, as RFC 4518 has - and not by OpenSSL, which folds ASCII alone; the times are of the
same decode-and-compare work. A single tier (SSE2 is the baseline; nothing here gains from
wider vectors at these lengths).

**2026-12-01: PEM writing (M3 step 3).** `rivals/pem_write/*` (new), 41 rounds: the case's
octets as one "PRIVATE KEY" block in RFC 7468's strict form, against OpenSSL 3.0.13's
PEM_write_bio into a memory BIO reset every call (the same octets: checked once by a scratch
program before timing):

| Case | best (SSSE3) | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| PEM of 1 KiB of DER | 185 ns | 1,294 ns | 1,235 ns | 6.7x OpenSSL |
| PEM of 16 KiB | 2.12 us (7.97 octets/ns) | 20.1 us | 11.4 us | 5.4x |

v2 makes 16 characters from 12 octets in 16 instructions (Mula and Lemire's shuffle and
multiplies, then a 16-entry pshufb table for each value's range); v1 maps a group's four
values in one register's four octets at once (PEM_B64_SWAR: 2.1x its first form, which mapped
each character by itself - 41.7 us on 16 KiB, measured before the change). Both are constant
time in the DER (a private key's), which OpenSSL's table lookups are not; v1 is level with
OpenSSL on 1 KiB and 1.8x slower on 16 KiB, the price of no table.

**2026-12-01: TLS 1.2's PRF, RC2 and 3DES (M3 step 2).** `rivals/tls12_prf_sha256/*`,
`rivals/tls12_prf_sha384/*`, `rivals/rc2_40_cbc_decrypt/*`, `rivals/rc2_128_cbc_decrypt/*` and
`rivals/des_ede3_cbc_decrypt/*` (new), 41 rounds, against the machine's OpenSSL 3.0.13: its
TLS1-PRF KDF (EVP_KDF, the context and parameters set once a batch, one derive a call - its
most favorable use; libssl's own tls1_PRF fetches and builds a context every call), and its RC2
(the legacy provider) and DES-EDE3 ciphers keyed every call as the library is (a .pfx's every
bag has a key of its own):

| Case | best | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| TLS 1.2 PRF, SHA-256: a master secret (48 octets) | 841 ns | 2,871 ns | 3,020 ns | 3.59x OpenSSL |
| TLS 1.2 PRF, SHA-384: a master secret | 1,696 ns | 2,013 ns | 3,094 ns | 1.82x |
| RC2-40-CBC decrypt, 1 KiB | 5.28 us | 7.68 us | 11.42 us | 2.16x |
| RC2-128-CBC decrypt, 1 KiB | 4.99 us | 7.35 us | 11.36 us | 2.28x |
| RC2-40-CBC decrypt, 16 KiB | 33.3 us (0.50 octets/ns) | 71.7 us | 169.1 us | 5.1x |
| 3DES-CBC decrypt, 1 KiB | 4.77 us | 4.82 us | 39.3 us | 8.2x |
| 3DES-CBC decrypt, 16 KiB | 54.0 us (0.31 octets/ns) | 53.7 us | 622.4 us | 11.5x |

The PRF's master secret is 13 SHA-256 compressions (the secret keyed once, then A(1), T(1),
A(2), T(2)); SHA-384's is 7 of SHA-512, whose single-block messages the v3 two-block schedule
cannot pair, so its best is near v1. RC2 at 1 KiB is mostly its key expansion: 255 PITABLE
lookups at most, each reading the whole table (the constant-time price, about 3 us); the
decryption itself is 2 ns an octet at v2 (pshufb's r-mash) and 4.4 at v1. 3DES is bitsliced:
128 blocks a pass whatever the length, so its 1 KiB is exactly one pass plus the three keys'
2,304 round planes, and one version serves every tier (v1 equals best: SSE2 throughout).
OpenSSL's 3DES runs about 38 ns an octet here - a table per S-box lookup, three DES a block -
while the bitsliced passes do 128 blocks' S-boxes in each instruction.

**2026-12-01: AES-CBC and PBKDF2 (M3 step 2).** `rivals/aes128_cbc_decrypt/*`,
`rivals/aes256_cbc_decrypt/*`, `rivals/aes128_cbc_encrypt/*`, `rivals/pbkdf2_hmac_sha256/*` and
`rivals/pbkdf2_hmac_sha1/*` (new), 41 rounds, against the machine's OpenSSL 3.0.13 (an EVP
cipher context set up once and re-initialized with the IV each call, as a caller decrypting
many bags would; PKCS5_PBKDF2_HMAC):

| Case | best (AES-NI, SHA extensions) | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| AES-128-CBC decrypt, 1 KiB | 118 ns (8.76 octets/ns) | 8.14 us | 228 ns | 1.93x OpenSSL |
| AES-256-CBC decrypt, 1 KiB | 165 ns | 11.2 us | 275 ns | 1.66x |
| AES-128-CBC decrypt, 16 KiB | 1.83 us (9.08 octets/ns) | 129 us | 1.94 us | 1.06x |
| AES-256-CBC decrypt, 16 KiB | 2.57 us | 178 us | 2.66 us | 1.04x |
| AES-128-CBC encrypt, 1 KiB | 684 ns | 30.4 us | 823 ns | 1.20x |
| PBKDF2-HMAC-SHA256, 2,048 iterations, 32 octets | 248 us | 874 us | 668 us | 2.69x |
| PBKDF2-HMAC-SHA1, 2,048 iterations, 32 octets | 475 us | 1,151 us | 1,211 us | 2.55x |

CBC decryption runs eight blocks at once (each block's aesdec chain is independent; the chain
is XORed in after); at 16 KiB both libraries are at AESDEC's throughput, one instruction a
cycle, so they meet. VAES's 256-bit AESDEC would double that, but CBC serves PKCS #12's bags
(1 to 3 KiB, where the decryption key's setup - nine or thirteen AESIMC - counts as much), so it
was not taken. Encryption is serial (each block's input is the one before's output), latency
bound in both. v1 is the constant-time bitsliced AES: 70 times slower than AES-NI, the price of
no table. PBKDF2's lead is its iteration: two compressions on blocks padded once, against an
HMAC re-started, updated and finished through OpenSSL's EVP layer for every iteration (the
compressions are the same instructions: SHA-NI in both); SHA-1's case takes two 20-octet blocks for its
32 octets, so twice the iterations. Those two blocks are independent chains: interleaving them
would hide sha1rnds4's latency (the SHA-1 entry below) - a lever left for when a .pfx's
2,048 to 10,000 iterations matter.

**2026-12-01: SHA-1 and HMAC-SHA-1 (M3 step 2).** `tiers/sha1/*` and `rivals/sha1/*`,
`rivals/hmac_sha1/*` (new), 41 rounds, against the machine's OpenSSL 3.0.13 (one-shot SHA1, and
HMAC() with EVP_sha1(): what a caller of PKCS #12's MAC or PBKDF2 runs):

| Case | best (SHA extensions) | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| SHA-1, 64 octets | 101 ns | 281 ns | 446 ns | 4.4x OpenSSL |
| SHA-1, 1 KiB | 723 ns | 2,372 ns | 1,050 ns | 1.45x |
| SHA-1, 16 KiB | 10.67 us (1.54 octets/ns) | 35.9 us | 10.74 us | parity |
| HMAC-SHA-1, 64 octets | 262 ns | 702 ns | 1,523 ns | 5.8x |
| HMAC-SHA-1, 1 KiB | 790 ns | 2,780 ns | 2,123 ns | 2.7x |

The SHA extensions' version runs 2.8x (64 octets) to 3.4x (16 KiB) v1's - kept, cpu.inc's
rule. At 16 KiB both libraries run the same instructions at the same wall: each sha1rnds4 takes
the ABCD of the one before it (about 5.8 cycles a four-round step here), so one message cannot go
faster; two messages interleaved could, which PBKDF2 offers when its output takes more than one
20-octet block (two blocks for an AES-256 key) - a lever for its step. Short messages are where
the difference is: OpenSSL 3.0's SHA1() and HMAC() are EVP_Q_digest and EVP_Q_mac underneath
(their disassembly in the machine's libcrypto.so.3 calls them), which fetch the algorithm and
make a context on every call.

**2026-12-01: HTTPS whole servers, and the driver's bulk path (M2 step 6g).** `tls.sh`, one
worker each on CPU 0, 5 rounds of 10 s, the median of each server's CPU time a request
([results/2026-12-01-0840-tls.md](results/2026-12-01-0840-tls.md); TLS 1.3, X25519, ECDSA P-256,
AES-128-GCM - what wrk's and h2load's OpenSSL 3.0 chooses):

| Scenario | HttpAsm | nginx 1.24 | h2o 2.2.5 | |
|---|---:|---:|---:|---|
| handshakes (a full handshake a request) | 82.7 us (12,832/s) | 293.9 us (3,773/s) | 331.3 us (2,594/s) | 3.56x less than nginx |
| h1 (keep-alive, a small page) | 12.6 us (87,897/s) | 20.5 us (54,066/s) | 19.9 us (54,105/s) | 1.62x |
| h2 (h2load -m16) | 1.81 us (614,755/s) | 6.88 us (161,442/s) | 2.12 us (523,395/s) | 3.80x (1.17x h2o) |
| bulk (1 MiB answers: us per MiB) | 406.9 us (2,731/s) | 776.1 us (1,433/s) | 586.3 us (1,895/s) | 1.91x (1.44x h2o) |

The bulk row is the HTTPS driver after its change of this step, measured against the tree
before it with `LIB_B` (the same program on the old library, `httpasm-b`, in the same rounds:
the CPU a MiB of httpasm-b over httpasm's). The driver had given each connection's engine the
configuration's memory alone, whose output span is sized for the handshake's flight (about
2.7 KiB): every response went in records of that size, each copied into the 17 KiB send buffer
and sent 17 KiB at a time. Three candidates, each A/B'd alone (the bulk scenario):

| Candidate | every round | median | |
|---|---|---:|---|
| the engine one record's room more (16 KiB a connection) | 1.024 1.037 0.991 0.999 1.030 | 1.024 | not proven: rejected |
| a 64 KiB send buffer, the small records ([0827](results/2026-12-01-0827-tls.md)) | 1.120 1.116 1.117 1.105 1.151 | 1.117 | faster |
| both ([0822](results/2026-12-01-0822-tls.md)) | 1.195 1.207 1.205 1.255 1.236 | 1.207 | faster |
| what shipped: `httpasm_tls13_send_to` + the bulk buffer ([0840](results/2026-12-01-0840-tls.md)) | 1.271 1.283 1.267 1.151 1.262 | 1.267 | faster |

The record's room alone did not pay ([0805](results/2026-12-01-0805-tls.md)): a 16 KiB copy is
cheap (about 83 ns), and fewer records save their receiver more than their sender; sixteen
sends a MiB instead of about sixty did, and whole records then added the rest. What shipped gets both
without making every connection pay 64 KiB: the engine seals straight into the driver's send
buffer (whole records, no copy out of its output), and that buffer grows to four records only
while a large answer waits, freed once it went. The other scenarios of the same rounds: h2
1.012 (0.934 to 1.114) and h1 0.959 (0.912 to 1.033), rounds on both sides of 1; handshakes
1.043 (1.002 to 1.108), none below. Nine rounds of h1 alone
([0922](results/2026-12-01-0922-tls.md)) then gave 1.056 (0.926 to 1.111), six of the nine
above 1: no slowdown for small answers - the five rounds' median was the scenario's noise (its
requests a second swing between 64,000 and 97,000 from round to round, for every server).

**2026-12-01: TLS 1.3 against OpenSSL, in process (M2 step 6g).** `tls/*` (the new suite: the
library's server and client through memory, OpenSSL's through memory BIOs; one thread, 41
rounds, every A/A control within 0.5%), against the pinned OpenSSL 3.5.9 (`openssl.sh`,
`HTTPASM_BENCH_OPENSSL=3.5.9`) and the machine's 3.0.13. A handshake is both sides' whole work
and the client's taking of the server's two tickets; a records case moves 64 KiB, sealed by the
server in 16 KiB records and opened by the client:

| Case | v3 | v1 | OpenSSL 3.5.9 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| handshake, X25519, ECDSA P-256 | 191 us | 296 us | 577 us | 756 us | 3.0x 3.5.9 |
| handshake, X25519MLKEM768, ECDSA P-256 | 227 us | 465 us | 732 us | - | 3.2x 3.5.9 |
| handshake, X25519, RSA-2048 | 707 us | 1,583 us | 1,213 us | 1,457 us | 1.71x 3.5.9 |
| resumption, X25519 | 114 us | 200 us | 326 us | 377 us | 2.9x 3.5.9 |
| records, AES-128-GCM | 19.1 us (3.50 octets/ns) | 984 us | 32.8 us | 34.0 us | 1.72x 3.5.9 |
| records, AES-256-GCM | 21.7 us (3.09) | 1,160 us | 37.3 us | 39.6 us | 1.72x 3.5.9 |
| records, ChaCha20-Poly1305 | 76.5 us (0.88) | 137 us | 89.6 us | 90.4 us | 1.17x 3.5.9 |
| records, AES-128-GCM, the configuration's memory alone | 25.4 us (2.64) | 1,026 us | 32.9 us | 34.0 us | 1.29x 3.5.9 |

(Corrected 2026-12-04, M3 step 9d: the resumption row's rival never resumed - `suite_tls.c` freed
each OpenSSL connection without `SSL_set_shutdown`'s flags, which marks its session not
resumable, so 569 and 740 us were full handshakes; with the flags set and the session's reuse
checked before the row is timed, OpenSSL resumes in 326 and 377 us. The published 5.0x was 2.9x.)

The suite's first run had OpenSSL 1.84x faster at records (62.7 us against 34.0), though the
AEADs alone race ahead of OpenSSL's (`rivals/aes_128_gcm_seal`, and the open cases below).
Timing each layer of one 16 KiB record on its own (the AEAD, `httpasm_tls13_seal`,
`httpasm_tls13_open`, OpenSSL's EVP for each) found the time in `httpasm_tls13_open`: 11.7 us
a record, of which the AEAD took 1.5 and the copy 0.1 -
the content-type scan, octet by octet with a cmov for each (constant time: 5.4's padding is not
to show in the timing), took the other 10.2 at about 3 cycles an octet. It is now SSE2 at 64
octets a step (masks of the zero octets, bsr, cmov) and, at v3, two YMM compares a step: the
scan 0.5 us, then 0.3 at v3 (kept: cpu.inc's rule, faster than the tier below); a record opens
in 1.91 us (OpenSSL 2.84). The last row is the record size the HTTPS driver sealed with until
step 6g: records cut to the output span the configuration's memory leaves (about 2.7 KiB),
each its own AEAD pass and header - 33% more time than whole records, both ends together (the
whole-server entry above has what it cost the server alone, and what the driver does now).

**2026-12-01: AEAD opens against OpenSSL (M2 step 6g).** `rivals/*_open/*` (new: the receiver's
side had no cases - every record a connection takes is an open), 41 rounds, against the
machine's OpenSSL 3.0.13 (EVP per record, as a TLS library drives it):

| Case | best | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| AES-128-GCM open, 64 octets | 67.9 ns | 947 ns | 227 ns | 3.34x OpenSSL |
| AES-128-GCM open, 1 KiB | 143 ns (7.40 octets/ns) | 8,313 ns | 400 ns | 2.80x OpenSSL |
| AES-128-GCM open, 16 KiB | 1,732 ns (9.71) | 123.1 us | 3,227 ns (5.17) | 1.86x OpenSSL |
| AES-256-GCM open, 1 KiB | 160 ns (6.58) | 9,924 ns | 434 ns | 2.71x OpenSSL |
| AES-256-GCM open, 16 KiB | 2,034 ns (8.27) | 147.1 us | 3,767 ns (4.45) | 1.85x OpenSSL |
| ChaCha20-Poly1305 open, 64 octets | 217 ns | 240 ns | 467 ns | 2.15x OpenSSL |
| ChaCha20-Poly1305 open, 1 KiB | 775 ns (1.36) | 1,243 ns | 992 ns | 1.28x OpenSSL |
| ChaCha20-Poly1305 open, 16 KiB | 8,951 ns (1.88) | 16,490 ns | 10,339 ns (1.63) | 1.16x OpenSSL |

**2026-11-27: P-521 (secp521r1).** P-384's five cases at P-521 (bench_p521_*: a shared secret,
a public key, a key share, a signature of a SHA-512 digest hedged with entropy, a verification),
beside OpenSSL 3.0.13's EVP_PKEY at "P-521". Unlike its P-384, OpenSSL runs dedicated 64-bit
code here (ecp_nistp521.c: Ubuntu builds it with enable-ec_nistp_64_gcc_128; `openssl speed`
gives 3,089 P-521 ECDH a second against 1,352 at P-384). 41 rounds, the A/A controls 0.997x to 1.012x:

| Case | v3 | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| shared secret | 262.7 us | 439.3 us | 356.9 us | 1.36x OpenSSL |
| public key | 57.5 us | 85.3 us | 201.3 us | 3.50x OpenSSL |
| key share | 325.6 us | 531.4 us | 873.3 us | 2.68x OpenSSL |
| signature | 70.6 us | 99.7 us | 297.3 us | 4.21x OpenSSL |
| verification | 290.3 us | 484.3 us | 570.0 us | 1.96x OpenSSL |

The field's routines alone (scratchpad p521/h/bench.c, TSC ticks a call, this host's core at
about the TSC's rate, measured by a chain of imuls): a product 117.5 at throughput and 153
chained, a square 95 and 126 (v3); v1's product 204, its square the same (through the
product); a sum 15, a difference 16, a rotation 10; the scalars' Montgomery product 377. The
independent product is within about 5% of its port bound (81 mulx on port 1; about 190 adcx,
adox and adc on ports 0 and 6), so the shared secret, about 530 doublings and 110 additions of these
products, leads OpenSSL least; the fixed base's cases, a table read per window and no
doubling, lead it most.

**2026-11-27: HMAC-SHA512.** `rivals/hmac_sha512/*` (41 rounds, every A/A control within 1.6%)
beside OpenSSL 3.0.13's `HMAC()` with `EVP_sha512()`, under a 64-octet key (RFC 6979's K at
P-521, whose nonces it draws):

| Case | HttpAsm best | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| HMAC-SHA512, 64 octets | 961.0 ns | 1,122 ns | 2,315 ns | 2.41x OpenSSL |
| HMAC-SHA512, 1 KiB | 2,649 ns | 3,263 ns | 4,005 ns | 1.51x OpenSSL |

HMAC-SHA384's times (below): the same four SHA-512 compressions for a short message; only the
starting values and the digest's length differ.

**2026-11-27: Ed448, and X448's public key from its fixed base.** Ed448's public key from a seed,
a signature of Ed25519's 130-octet CertificateVerify content (pure Ed448, empty context, as TLS
1.3 signs) under a key prepared before the loop, and its verification; beside OpenSSL 3.0.13
through EVP_PKEY_ED448 (the key from raw octets; EVP_DigestSign and EVP_DigestVerify, contexts
made once). And X448 again, its public key now from Ed448's table. 41 rounds:

| Case | v3 | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| Ed448 public key | 39.2 us | 40.8 us | 191.6 us | 4.89x OpenSSL |
| Ed448 signature | 44.3 us | 46.3 us | 205.6 us | 4.64x OpenSSL |
| Ed448 verification | 176.6 us | 176.4 us | 230.4 us | 1.30x OpenSSL |
| X448 public key | 38.4 us | 40.2 us | 187.2 us | 4.87x OpenSSL (115.7 us by the ladder) |
| X448 key share | 165.1 us | 166.9 us | 391.9 us | 2.37x OpenSSL (241.1 us before) |
| X448 shared secret | 124.9 us | 125.5 us | 205.4 us | 1.64x OpenSSL |

The fixed base is 90 mixed additions (signed 5-bit digits, a constant-time scan of 16 points a
window) and one inversion; a verification is 446 shared doublings (Straus over width-5 NAFs),
which is why it leads OpenSSL least.

**2026-11-27: X448.** The shared secret of a random scalar and u-coordinate, the public key
(X448(k, 5)), and a key share's whole work (the public key, then the shared secret). Beside
OpenSSL 3.0.13 through EVP_PKEY_X448: its derive with the keys and context made once; its
public key from EVP_PKEY_new_raw_private_key and EVP_PKEY_get_raw_public_key; a key share as a
TLS stack drives it (the private key, the peer's key, a context, the derive). 41 rounds:

| Case | v3 | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| shared secret | 124.6 us | 125.1 us | 204.7 us | 1.64x OpenSSL |
| public key | 115.7 us | 115.4 us | 187.0 us | 1.62x OpenSSL |
| key share | 241.1 us | 241.1 us | 389.6 us | 1.62x OpenSSL |

The two versions differ in the multiplication only (mulx, or mul) and cost the same: a product
here is dispatch-bound (its 48 multiplications take 51 TSC ticks alone, the whole product ~89),
so mulx's freedom from flags and fixed registers buys nothing. The ladder's products run in
pairs, interleaved (405k ticks a shared secret before, 372k after). docs/DESIGN.md has the
measurements that chose the design.

**2026-11-27: FFDHE.** RFC 7919's groups at 2048, 3072 and 4096 bits, exponents of the advised
minimum length (225, 275, 325 bits: OpenSSL's defaults for these groups too): a public key 2^x mod
p and a shared secret with a peer's key made before the loop. Beside OpenSSL 3.0.13's own
named-group path: DH_new_by_nid, our exponent installed as the private key (DH_set0_key), then
DH_generate_key (which computes the public key from the installed exponent) or the peer's key from
its octets and DH_compute_key_padded. 41 rounds:

| Case | v3 | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| ffdhe2048 public key | 270 us | 616 us | 330 us | 1.21x OpenSSL |
| ffdhe2048 shared secret | 288 us | 656 us | 352 us | 1.23x OpenSSL |
| ffdhe3072 public key | 697 us | 1,664 us | 843 us | 1.21x OpenSSL |
| ffdhe3072 shared secret | 739 us | 1,764 us | 898 us | 1.20x OpenSSL |
| ffdhe4096 public key | 1,427 us | 3,651 us | 1,768 us | 1.23x OpenSSL |
| ffdhe4096 shared secret | 1,515 us | 3,908 us | 1,882 us | 1.24x OpenSSL |

The exponentiation is RSA signing's (5-bit windows, the gather, the Montgomery operations at k =
32, 48, 64 limbs): the lead over OpenSSL's mont5 code is the products' and squares' (RSA's entry
has their measurements).

**2026-11-27: ML-KEM, v3 with the pool.** The hashes that ran one state at a time, H(ek) beside
an encapsulation's matrix and H(ek) and J(z || c) beside a decapsulation's, now share the four
lanes of the matrix's permutations (`mk_pool_v3`: each lane runs a hash or an entry, and takes
the next entry when it finishes). `bench.sh ab 957bf1d` (the commit before), 41 rounds a process,
three processes:

| Case | v3 | v3 at 957bf1d | mlkem-native 2.1.0 | A/B, three processes |
|---|---:|---:|---:|---|
| ML-KEM-768 key pair | 9.92 us | 9.96 us | 10.91 us | no difference (nothing to pool) |
| ML-KEM-768 encapsulation | 8.60 us | 10.27 us | 11.99 us | 1.19x faster (proven) |
| ML-KEM-768 decapsulation | 11.12 us | 13.70 us | 15.40 us | 1.21-1.24x faster (proven) |
| ML-KEM-1024 key pair | 14.19 us | 14.25 us | 15.70 us | no difference |
| ML-KEM-1024 encapsulation | 13.39 us | 14.99 us | 17.16 us | 1.13x faster (proven) |
| ML-KEM-1024 decapsulation | 16.63 us | 20.00 us | 22.06 us | 1.20x faster (proven) |

Against mlkem-native: 1.10x, 1.40x and 1.39x at ML-KEM-768, 1.10x, 1.29x and 1.34x at
ML-KEM-1024; against v1 3.5x to 5.2x. Every v1 row was "no difference" (the layout control).

**2026-11-27: ML-KEM, v3 (AVX2, four Keccak states at once).** The same cases as v1's below, now
at the v3 tier: the arithmetic 16 coefficients a register (NTT, inverse, base-case products by
vpmaddwd on cached factors, the compressions, encodings, CBD and rejection) and the matrix and
noise sampled four SHAKE runs at a time (`ha_keccak_f1600_x4_v3`). 41 rounds, paired:

| Case | v3 | v1 | mlkem-native 2.1.0 | |
|---|---:|---:|---:|---|
| ML-KEM-768 key pair | 10.58 us | 34.53 us | 10.87 us | 1.04x mlkem-native |
| ML-KEM-768 encapsulation | 10.92 us | 43.29 us | 11.79 us | 1.08x mlkem-native |
| ML-KEM-768 decapsulation | 14.38 us | 57.87 us | 15.17 us | 1.08x mlkem-native |
| ML-KEM-1024 key pair | 14.25 us | 53.63 us | 15.68 us | 1.10x mlkem-native |
| ML-KEM-1024 encapsulation | 14.96 us | 64.20 us | 17.17 us | 1.15x mlkem-native |
| ML-KEM-1024 decapsulation | 20.02 us | 85.00 us | 22.41 us | 1.12x mlkem-native |

v3 is 3.3x to 4.2x v1. The steps, measured each: the arithmetic in AVX2 with one Keccak state at
a time gave 14.25 / 15.59 / 18.85 us at ML-KEM-768 (mlkem-native still 1.19x to 1.44x ahead: 44
permutations at about 870 cycles were 86% of an encapsulation); four states a permutation (1,720
cycles against 812 for one) passed it. What was left was mostly hashing: H(ek) (9 permutations),
G, J (decapsulation: 9) and the matrix's lone ninth entry at ML-KEM-768 ran one state at a time
(the pool, above, took H, J and that entry into the four lanes).

**2026-11-27: ML-KEM, v1 (scalar).** A key pair from a fixed seed, an encapsulation to it with a
fixed m, and the decapsulation of that ciphertext, at ML-KEM-768 and ML-KEM-1024. OpenSSL 3.0.13
has no ML-KEM, so the rival is mlkem-native 2.1.0 (pq-code-package's, its multilevel native
example built with -O3 -march=native: the AVX2 arithmetic backend and its four-way Keccak), called
through its deterministic API (rival_mlkem.c) with the same inputs. 41 rounds:

| Case | v3 tier (scalar ML-KEM, v3 SHA-3) | v1 | mlkem-native 2.1.0 | |
|---|---:|---:|---:|---|
| ML-KEM-768 key pair | 31.3 us | 34.5 us | 10.8 us | 2.9x slower |
| ML-KEM-768 encapsulation | 41.1 us | 44.5 us | 12.3 us | 3.2x slower |
| ML-KEM-768 decapsulation | 56.8 us | 61.2 us | 16.3 us | 3.4x slower |
| ML-KEM-1024 key pair | 48.3 us | 53.9 us | 15.6 us | 3.1x slower |
| ML-KEM-1024 encapsulation | 60.6 us | 66.3 us | 17.7 us | 3.3x slower |
| ML-KEM-1024 decapsulation | 81.1 us | 87.9 us | 23.6 us | 3.4x slower |

The first step is the scalar reference (every routine plain 16-bit arithmetic; only SHA-3 under it
has a v3). Next: the arithmetic in AVX2 and four Keccak states at once.

**2026-11-27: SHA-3 and SHAKE.** `httpasm_sha3_256` and 32 octets of `httpasm_shake128` of the
hash cases' input (64 octets, 1 KiB, 16 KiB), beside OpenSSL 3.0.13's EVP (keccak1600-x86_64,
its scalar code, here): SHA3-256 and SHAKE128 fetched once (EVP_MD_fetch) and one EVP_MD_CTX
reused, so each call is EVP_DigestInit_ex, EVP_DigestUpdate and EVP_DigestFinal_ex (or
EVP_DigestFinalXOF). 41 rounds; the ratio is the paired estimate:

| Case | v3 (rorx, andn) | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| SHA3-256, 64 octets | 305 ns | 374 ns | 421 ns | 1.41x OpenSSL |
| SHA3-256, 1 KiB | 2.34 us | 2.93 us | 2.69 us | 1.13x OpenSSL |
| SHA3-256, 16 KiB | 35.5 us | 44.4 us | 38.6 us | 1.09x OpenSSL |
| SHAKE128 (32 out), 64 octets | 303 ns | 375 ns | 453 ns | 1.47x OpenSSL |
| SHAKE128 (32 out), 1 KiB | 2.10 us | 2.60 us | 2.37 us | 1.12x OpenSSL |
| SHAKE128 (32 out), 16 KiB | 29.5 us | 36.3 us | 31.6 us | 1.08x OpenSSL |

The tiers suite: v3 1.23x to 1.25x v1 at every size. In bulk a block costs about 294 ns (the
permutation 262, the XOR of the rate's octets the rest) against OpenSSL's 320. The permutation
alone (scratchpad sha3/kf.asm, 200,000 calls) takes about 774 cycles: 32 a round, where its 130
ALU operations on five ports would allow about 26. Not tried here: AVX2 for one state (three
vector ports for the same operations, and rotations of three instructions without AVX-512's
vprolq), AVX-512 (vprolq, vpternlogq: no CPU here measures it). Four states at once in AVX2
lanes came next, for ML-KEM's matrix and noise (its entry above: 1,720 cycles for four).

**2026-11-27: Ed25519.** Three cases (bench_ed25519_*): a public key from a seed (SHA-512 and
the fixed base), a signature under a key prepared before the loop, and a verification of a valid
signature, the message a TLS 1.3 server CertificateVerify's signed content (130 octets: 64
spaces, the context string, a zero, a SHA-256 transcript hash). Beside OpenSSL 3.0.13's EVP (its
C curve25519.c): the key from raw octets (which derives the public key), EVP_DigestSign and
EVP_DigestVerify with the contexts made once (3.0.13 takes repeated one-shot calls on one
context: checked, the same signature each time), so only the calls are timed. 41 rounds; the
ratio is the paired estimate:

| Case | v3 (mulx, adcx/adox, AVX2) | v1 (mul, 51-bit limbs, SSE2) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| public key | 9.17 us | 10.88 us | 44.4 us | 4.9x OpenSSL [4.85-5.08] |
| signature (130 octets) | 10.27 us | 12.18 us | 43.8 us | 4.3x OpenSSL [4.18-4.33] |
| verification (130 octets) | 44.1 us | 48.1 us | 119.3 us | 2.7x OpenSSL [2.69-2.77] |

The first cut took 10.85, 11.95 and 47.3 us (OpenSSL 4.2x, 3.6x and 2.5x). Two changes since,
each measured: the inversion of each encoding by safegcd (`crypto/inverse.asm`, P-256's
routine moved there) instead of Fermat's chain, 2.11 us against 3.76 us at v3 and 4.03 at v1
(scratchpad ed25519/inv.asm, the same inverses on 20,000 inputs), which took 1.65 us from a
public key and a signature; and verification's doublings without T where no addition follows
(one product of eight), about 1.5 us more from a verification. A signature is now about 43 mixed
additions (7 products each, 4 us), their table scans (43 times 3 KiB, about 1.4 us), the
inversion (2.1 us) and two SHA-512 runs of two blocks; a verification about 253 doublings and
78 additions (2,400 field operations, most of its time), the decompression's exponentiation
(3.8 us) and the inversion.

**2026-11-27: P-384 (secp384r1).** P-256's five cases at P-384 (bench_p384_*: a shared secret,
a public key, a TLS 1.3 key share, a hedged RFC 6979 signature of a SHA-384 digest, a
verification), beside OpenSSL 3.0.13's EVP_PKEY at P-384, which is its generic
EC_GFp_mont_method (no assembly for this curve, where P-256 has ecp_nistz256); the same calls as
the P-256 rivals. 41 rounds:

| Case | v3 (mulx, adcx/adox, AVX2) | v1 (mul, SSE2) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| shared secret | 209 us | 254 us | 812 us | 3.9x OpenSSL |
| public key | 37.4 us | 45.9 us | 766 us | 20x OpenSSL |
| key share (key, public key, shared secret) | 253 us | 312 us | 2.05 ms | 8.1x OpenSSL |
| ECDSA signature (hedged RFC 6979) | 47.5 us | 57.1 us | 838 us | 17.6x OpenSSL |
| ECDSA verification (Straus, wNAF) | 231 us | 285 us | 774 us | 3.3x OpenSSL |

The tiers suite: v3 1.22x v1 on a shared secret [1.20-1.22] and 1.21x on a signature. The field's
generic six-limb Montgomery product (scratchpad p384/f6.asm) takes 130 cycles chained and 114
at throughput; m by shl and add (p's n0 is 2^32 + 1) measured 131, no gain. Most of a shared
secret is 380 doublings (4 products and 4 squares each) and 76 additions (11 and 5). v3's own
square (about 15% under the product of a value with itself a call in the scratchpad), by
`bench.sh ab` against 1551e43 at 41 rounds in three processes: a shared secret 1.032x, 1.030x,
1.035x, a verification 1.034x, 1.032x, 1.030x, a key share 1.033x, 1.026x, 1.023x (each proven),
a signature 1.018x to 1.023x and a public key 1.012x to 1.023x (not proven: two processes of
three), v1 unchanged (it still squares through its product). The rest of a doubling's and an
addition's time is their small operations: the next lever.

**2026-11-27: RSA signing.** RSASSA-PKCS1-v1_5 and RSASSA-PSS with SHA-256 under Project
Wycheproof's signing keys (rsa_pkcs1_*_sig_gen: e = 65537, balanced primes; the 2048-bit one
is the verification's key) at 2048, 3072 and 4096 bits, beside OpenSSL 3.0.13's EVP_PKEY_sign
(the key from EVP_PKEY_fromdata with n, e, d and the five CRT numbers, the key and the context
made once; OpenSSL blinds and checks each result under e, ours checks without blinding). PSS
draws a 32-octet salt each call (ours with `httpasm_random`, OpenSSL from its DRBG): a TLS 1.3
server's CertificateVerify. The 2048-bit rows 41 rounds, the others 5; the ratio is the
paired estimate:

| Case | v3 (mulx, adcx/adox, AVX2) | v1 (mul, SSE2) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| PKCS#1 v1.5, 2048 | 611 us | 1.40 ms | 693 us | 1.13x OpenSSL [1.12-1.15] |
| PKCS#1 v1.5, 3072 | 2.10 ms | 4.48 ms | 2.11 ms | parity [0.98-1.02] |
| PKCS#1 v1.5, 4096 | 4.77 ms | 10.89 ms | 4.85 ms | parity [0.94-1.00] |
| PSS, 2048 | 613 us | 1.40 ms | 701 us | 1.14x OpenSSL [1.13-1.15] |
| PSS, 3072 | 2.17 ms | 4.53 ms | 2.17 ms | parity [0.97-1.08] |
| PSS, 4096 | 4.84 ms | 11.10 ms | 4.92 ms | parity [0.97-1.01] |
| key init, 2048 / 3072 / 4096 | 0.59 / 2.01 / 4.55 ms | 1.34 / 4.34 / 10.42 ms | | |

The tiers suite: v3 2.31x v1 at 2048 bits [2.29-2.34]. The first version (the verification's
generic square and product in the exponentiation) signed in 743 us at 2048 bits, 0.92x
OpenSSL's 686, and its v3 was 1.91x v1. Where the time goes at 2048 bits: two 1024-bit
exponentiations (k = 16), each 1,051 squares, 201 products and 171 reads of the 64-entry table;
the init's time is its test signature. What moved it, each step measured (scratchpad rsa/k16:
the routines against copies of the generic ones, Python's numbers checking 6,000 results,
cycles at k = 16 from a chain of dependent imuls):
- a square and a product of their own at k = 16, in straight lines where the generic ones call
  a routine per row and loop per 8-limb group: 705 -> 587 cycles a square, 795 -> 716 a
  product. That is the floor: 376 multiply-accumulates a square and 512 a product at about 1.4
  cycles each (the verification's probes below), so what was left to take was the calls,
  the loops and the setup per row;
- "almost Montgomery" results below R instead of below p, n subtracted once when t's top limb
  is set, one pass masked by mulx instead of a subtraction, a borrow and a select: 587 -> 573
  and 716 -> 709;
- the table read sixteen limbs a pass (four ymm) instead of eight: 340 -> 300 cycles at k = 16,
  and a few percent at 3072 and 4096 bits, which read through the same routine (743 -> 618 us
  at 2048 bits for these three, 2c4d01e);
- 5-bit windows up to k = 16 (a 32-entry table: half the table's operations and half each
  gather, a fifth more products): about 2%, by `bench.sh ab 2c4d01e` at 41 rounds in three
  processes (PSS 1.017x, 1.020x, 1.022x: proven; PKCS#1 1.014x to 1.023x, two of three); by the
  measured operations it would break even at k = 24 and lose at k = 32, which keep 6 bits.
Tried and not kept: the product in CIOS order with both rows straight (731 cycles against 709);
two table entries a step (no faster); a window's squares in one call as OpenSSL's power5 does
(575 cycles a square against 568: the calls' pushes and pops overlap the work around them). OpenSSL 3.0.13 at these sizes runs x86_64-mont5's
bn_power5 (five squares and a product in one call, mulx with adcx/adox, 5-bit windows); at 3072
and 4096 bits both sides sit at the same multiply-accumulate floor, where the generic routines'
overhead is a small part of products of 24 and 32 limbs, hence parity there.

**2026-11-27: RSA verification.** RSASSA-PKCS1-v1_5 with SHA-256 under Project Wycheproof's
keys (e = 65537) at 2048, 3072 and 4096 bits, beside OpenSSL 3.0.13's EVP_PKEY_verify: with
the key kept (ours prepared before the loop; OpenSSL's key and context made once, its
Montgomery constants cached at the first call), and with the key made from n and e each call
(ours `httpasm_rsa_public_key_init`; OpenSSL EVP_PKEY_fromdata, a context, the digest set,
verify, both freed): a TLS client's work per certificate, whose key verifies one signature.
5 rounds; the ratio is the paired estimate:

| Case | v3 (mulx, adcx/adox) | v1 (mul) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| verify, key kept, 2048 | 15.8 us | 37.7 us | 20.2 us | 1.24x OpenSSL |
| verify, key kept, 3072 | 34.6 us | 85.9 us | 43.9 us | 1.27x OpenSSL |
| verify, key kept, 4096 | 61.4 us | 162.4 us | 76.7 us | 1.25x OpenSSL |
| key made + verify, 2048 | 17.7 us | 39.4 us | 33.0 us | 1.85x OpenSSL |
| key made + verify, 3072 | 38.3 us | 89.1 us | 57.9 us | 1.52x OpenSSL |
| key made + verify, 4096 | 68.2 us | 167.5 us | 95.3 us | 1.39x OpenSSL |
| key init alone, 2048 / 3072 / 4096 | 1.82 / 3.39 / 6.26 us | the same | | |

The tiers suite: v3 2.38x v1 at 2048 bits [2.32-2.42]. The first version (CIOS products only,
R^2 mod n by eleven squarings) ran a verification in 22.3 us at 2048 bits and a key init in
13.2: 0.93x OpenSSL with the key kept. What moved it, each step measured (scratchpad rsa/,
cycles at the core's 2.8 GHz, checked with a chain of dependent imuls):
- the square: the products above the diagonal once, then doubled with the squares, then k
  reduction rows: 1.5k^2 multiplies against the product's 2k^2. Rows of every length with a
  single-limb lead-in: 2,474 cycles at k = 32 (1.18x the product); the triangle in blocks of
  eight rows, each row's in-block part in straight lines and the rest whole 8-limb groups
  through one routine the carry chains run through (call and ret keep the flags): 2,322
  (1.28x), and 690 against 828 at k = 16;
- the reduction alone to leave Montgomery form (k^2, where the product by 1 is 2k^2);
- R^2 mod n by long division, one quotient digit per limb with mul: 1.8 us at 2048 bits
  against 13.2 for the squarings (7x; 6.3 against 53.7 at 4096);
- the octet conversions eight octets at a time (bswap) instead of a shift per octet.
Tried and not kept, with the probes that explain why (scratchpad rsa/mb*.asm, units of 32 a
loop): a product row (mulx, adcx from t, adox, a store) runs at 1.4 to 1.6 cycles a limb in
every arrangement; two independent flag chains run at 1.03 cycles a pair, and so does either
chain beside a mulx (1.01), but both chains with mulx run at 1.52, and both with any one
port-1 and one port-5 instruction (imul and vpermq) at 1.48 - not a port conflict (mulx beside
two shrx on ports 0 and 6 stays at 1.02). So: the high words in two registers taking turns
(one mov a limb less: no change, 2,951 against 2,928 cycles at k = 32); two rows interleaved
eight limbs at a time, so the scheduler always has independent chains (correct, and slower:
3.29k^2 cycles against 2.85k^2); product scanning with one, two and three accumulators (1.67,
1.48 and 1.41 cycles a multiply-accumulate, no better than the rows); a nop per limb, which
had sped up the bare row (1.47 against 1.58) and slowed the whole product (3,098 against 2,930).
The products sit at about 1.4 cycles a multiply-accumulate on this core whatever their shape;
the time went into doing fewer of them.

**2026-11-27: P-256 (secp256r1).** ECDH, the public key, a TLS 1.3 key share, ECDSA's
signature and verification, beside OpenSSL 3.0.13's EVP_PKEY on P-256 (its ecp_nistz256
assembly): the derive alone (a key made once, the peer's key and the context once: OpenSSL
checks the peer's point once, ours every call); a key generated with its encoded public key;
a key share as OpenSSL's TLS 1.3 code makes one per handshake (key generated, its public key
encoded, the peer's key from its encoding, a context, the derive; ours draws its key with
`httpasm_random` too); EVP_PKEY_sign and EVP_PKEY_verify of a SHA-256 digest (contexts once),
7 rounds:

| Case | v3 (mulx, adcx/adox, AVX2) | v1 (mul, SSE2) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| shared secret | 52.0 us | 54.9 us | 72.1 us | 1.37x OpenSSL |
| public key | 12.4 us | 13.2 us | 37.5 us | 3.0x OpenSSL |
| key share (key, public key, shared secret) | 65.1 us | 68.0 us | 175.2 us | 2.7x OpenSSL |
| ECDSA signature (hedged RFC 6979) | 15.5 us | 20.6 us | 26.7 us | 1.72x OpenSSL |
| ECDSA verification (Straus, wNAF) | 55.6 us | 58.6 us | 85.6 us | 1.54x OpenSSL |

The tiers suite: v3 1.049x v1 on a shared secret [1.032-1.068], 1.31x on a signature (v2 1.24x
already: the SHA extensions in RFC 6979's HMAC). How the parts measured, and what was tried
(scratchpad p256/micro.c, llvm-mca's Alder Lake model): a product 50.5 cycles chained and 37.7
four at a time, a square 42.5 and 30.6; llvm-mca put ports 0 and 6 (every adc, adcx, adox, sbb,
cmov and shift) at 94% busy and simulated 37.0 cycles a product, matching the measurement.
Taking the reduction's m << 32 and m >> 32 from one mulx moved a doubling from 378 to 356
cycles; the final subtraction by masks instead of cmov cost 14 cycles of a product's latency
and was dropped. OpenSSL's doubling (4M + 4S, a halving) against dbl-2001-b (3M + 5S): level
at v3, 7% faster at v1. The fixed base's window: 7 bits 11.85 us a public key, 6 bits 12.2, 5
bits 13.3 (tables of 151.5, 88 and 53 KB). The inversion: Bernstein and Yang's divsteps 2.16
us against Fermat's 4.1 (255 squarings in a chain); selecting the swapped f by cmov instead of
an addition 2,226 to 2,158 ns. Verification first ran both constant-time multiplications
(65.1 us); one variable-time pass with wNAF digits sharing the doublings took it to 57.6 us,
and its additions without the constant-time selection (they branch on infinity) plus the wNAF
recoding passing runs of zeros at once (bsf) to 55.6 us.

**2026-11-27: X25519.** `httpasm_x25519` (one shared secret a call) and a TLS 1.3 key share's
X25519 work (`httpasm_x25519_public_key`, then `httpasm_x25519`), beside OpenSSL 3.0.13's
EVP_PKEY X25519: the derive alone (keys and context made once), and per handshake (the private
key from raw octets, which computes its public key; the peer's key; a context; the derive),
9 rounds:

| Case | v3 (mulx, adcx/adox) | v1 (mul, 51-bit limbs) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| shared secret | 33.8 us | 40.2 us | 40.2 us | 1.18x OpenSSL |
| key share (public key + shared secret) | 68.3 us | 80.8 us | 87.3 us | 1.28x OpenSSL |

The ladder's order of operations decided it: in RFC 7748's order both versions took 128k cycles
a call; with independent operations side by side (the reorder buffer overlaps only what is
adjacent), 97.5k at v3 and 111k at v1. The field's parts alone (scratchpad xx/micro.c): a
product 48 cycles chained and 26 four at a time, a square 40 and 22, an addition 13; v1's
product 46 and 40.

Then (with Ed25519, 2026-11-27) z2's inversion by safegcd (`crypto/inverse.asm`) instead of
Fermat's chain: `bench.sh ab 5348fb6 --filter '*/x25519*'`, 41 rounds, three processes: the
tiers suite's shared secret 1.055x, 1.057x, 1.057x at v1 and 1.048x, 1.047x, 1.051x at v3
(proven at every tier: 37.8 and 32.3 us), a key share 1.052x, 1.065x, 1.056x (proven: 64.5 us,
OpenSSL 87.5). The rivals suite's shared secret gave 1.044x, 1.057x, 1.059x, not proven: its
first process ran disturbed (its median 17% over its fastest, the interval 0.95-1.10).

Then the public key by edwards25519's fixed base (Ed25519's table, `ha_x25519_base_v`) instead
of the ladder, with a case of its own (`x25519_public_key`; OpenSSL's rival makes the key from
raw octets, which derives its public key, and takes it): `bench.sh ab 65fa415 --filter
'rivals/x25519*'`, 41 rounds, three processes:

| Case | v3 | v1 | before (v3) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| public key | 8.92 us | 10.55 us | 32.5 us | 44.0 us | 3.65x, 3.57x, 3.64x (proven); 4.9x OpenSSL |
| key share (public key + shared secret) | 41.2 us | 48.6 us | 64.7 us | 87.0 us | 1.540x, 1.538x, 1.535x (proven); 2.1x OpenSSL |
| shared secret | | | | | 0.992x, 1.001x, 1.014x: no difference |

**2026-11-27: ChaCha20-Poly1305.** `httpasm_chacha20_poly1305_seal` in the TLS 1.3 shape (a
new nonce and a 5-octet AAD per record; the key is raw octets) beside OpenSSL 3.0.13's EVP
driven the same way (the key set once, per record the nonce, the AAD, the text, the final, the
tag), 11 rounds:

| Case | v3 (AVX2) | v2 (SSSE3) | v1 (SSE2) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---:|---|
| 64 octets | 208.6 ns | 208.0 ns | 231.7 ns | 443.3 ns | 2.12x OpenSSL |
| 1 KiB | 836.8 ns | 1,088 ns | 1,253 ns | 946.8 ns | 1.14x OpenSSL |
| 16 KiB | 8,675 ns (1.89 octets/ns) | 13,692 ns (1.20) | 16,001 ns (1.02) | 9,896 ns (1.66) | 1.14x OpenSSL |

64 octets take the same two horizontal blocks at v2 and v3 (blocks 0 and 1: the key and the
record). The stitching (Poly1305 between the quarter rounds) against a build without it, the
scratchpad's cctime.c on one core: 16 KiB 8,307 against 12,463 ns at v3 (1.50x), 13,149 against
18,457 at v2 (1.40x), 15,409 against 20,662 at v1 (1.34x). The parts alone at v3: ChaCha20 1.11
cycles an octet, Poly1305 1.01 (a chain of about 15 cycles a block), the AEAD 1.44. Two changes
measured in paired runs and dropped: the products reordered (Poly1305 2.5% slower) and the
fold's times 5 as one lea (3% slower); one kept: the short paths wipe only what they wrote
(64 octets at v3 from 246 to 220 ns).

**2026-11-27: AES-GCM, the AES-NI version interleaved.** `tiers/aes_128_gcm_seal` at v2 (the
path of CPUs without VAES) after its GHASH moved into the AES rounds (one block after each of
rounds 1-8) and its tail became one batched step, 11 rounds: 1 KiB 261.9 ns (was 316.9; OpenSSL
409.8), 16 KiB 3,350 ns, 4.89 octets/ns (was 4,358; OpenSSL 3,186, 5.14). By length
(scratchpad gcmlen.c, v2): 0 octets 195 cycles, 64 octets 276, 255 octets 376 (was 506), 1 KiB
771 (was 921). The VAES version stays the faster one where it can run (16 KiB 1,717 ns).

**2026-11-27: AES-GCM with VAES and VPCLMULQDQ.** The same cases with the third version (v3: two
blocks an instruction, the GHASH of sixteen blocks interleaved with their AES rounds), 15 rounds,
the host at 5-8% other load:

| Case | VAES + VPCLMULQDQ | AES-NI + PCLMULQDQ | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| AES-128-GCM, 64 octets | 76.7 ns | 88.3 ns | 223.0 ns | 2.91x OpenSSL |
| AES-128-GCM, 1 KiB | 148.8 ns | 316.9 ns | 400.2 ns | 2.69x OpenSSL |
| AES-128-GCM, 16 KiB | 1,723 ns (9.51 octets/ns) | 4,358 ns (3.76) | 3,180 ns (5.15) | 1.85x OpenSSL |
| AES-256-GCM, 1 KiB | 165.3 ns | 355 ns | 437.6 ns | 2.65x OpenSSL |
| AES-256-GCM, 16 KiB | 2,011 ns (8.15) | 5,078 ns | 3,699 ns (4.43) | 1.84x OpenSSL |

`tiers/aes_128_gcm_seal`: v3 is 2.06x v2 on 1 KiB and 2.50x on 16 KiB. On 16 KiB a 256-octet
step takes about 79 cycles where its 88 AES instructions alone need 44: the interleaving leaves
room. Short records by length (scratchpad gcmlen.c): 0 octets 155 cycles (E_K(J0), the AAD and
lengths blocks, the tag), 16-255 octets 227-279 after the VEX copy (1,520 before it).

**2026-11-27: AES-GCM, AES-NI with PCLMULQDQ and v1.** `httpasm_aes_gcm_seal` as TLS 1.3 calls it
(the key made once, a new nonce and a 5-octet AAD per record) beside OpenSSL 3.0.13's EVP driven
the same way (the key set once; per record `EVP_EncryptInit_ex` with the IV, the AAD, the text,
the final, `EVP_CTRL_AEAD_GET_TAG`), 9 rounds:

| Case | AES-NI + PCLMULQDQ | v1 (constant time) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| AES-128-GCM, 64 octets | 88.3 ns | 931 ns | 230.6 ns | 2.61x OpenSSL |
| AES-128-GCM, 1 KiB | 311 ns | 8,171 ns | 401 ns | 1.29x OpenSSL |
| AES-128-GCM, 16 KiB | 4,344 ns (3.77 octets/ns) | 120.0 us | 3,185 ns (5.14) | 0.73x OpenSSL |
| AES-256-GCM, 1 KiB | 355 ns | 9,690 ns | 439 ns | 1.24x OpenSSL |
| AES-256-GCM, 16 KiB | 5,078 ns (3.23) | 142.0 us | 3,743 ns (4.38) | 0.74x OpenSSL |

On short records OpenSSL's EVP pays for its per-record setup; on long ones its AVX code wins by
interleaving the next blocks' AES rounds with the last blocks' GHASH, where this version runs the
eight-block counter mode and the eight-block GHASH one after the other. v1 runs at about 21
cycles an octet (0.14 octets/ns), 27x below AES-NI, as a table-free fallback does.

**2026-11-27: the AES block cipher.** `httpasm_aes_encrypt_block`, each call encrypting the last
call's output (one block's latency, as QUIC's header protection sees it), the key expanded
before the loop, beside OpenSSL 3.0.13's EVP (`EVP_aes_128_ecb`/`EVP_aes_256_ecb`, a context set
up once, `EVP_EncryptUpdate` of 16 octets a call), 11 rounds:

| Case | AES-NI | v1 (bitsliced, constant time) | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| AES-128, one block | 12.8 ns | 544 ns | 13.8 ns | 1.09x OpenSSL |
| AES-256, one block | 16.9 ns | 728 ns | 17.0 ns | level |

AES-NI's ten or fourteen dependent rounds set both libraries' times. v1 does eight blocks' work
for one (its bitsliced state holds eight blocks) and expands its compressed round keys on every
call; counter mode (GCM, next) fills all eight lanes and expands once per message.

**2026-11-27: HMAC-SHA384 and HKDF-SHA384.** `rivals/hmac_sha384/*` (21 rounds, the host at
9-14% other load, every A/A control within 1%) beside OpenSSL 3.0.13's `HMAC()` with
`EVP_sha384()`, under a 48-octet key; `tiers/hkdf_sha384_expand/*`, a 48-octet output key from a
48-octet secret with a 20-octet info:

| Case | HttpAsm best | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| HMAC-SHA384, 64 octets | 941.7 ns | 1,107 ns | 2,251 ns | 2.39x OpenSSL |
| HMAC-SHA384, 1 KiB | 2,607 ns | 3,191 ns | 3,909 ns | 1.50x OpenSSL |
| HKDF-Expand, 48 octets | 985 ns | 1,148 ns | | 1.17x v1 |

Four SHA-512 compressions make the 64-octet MAC (two for the key, one each for the inner and
outer hash), about 235 ns each at v3. HMAC-SHA256 and HKDF-SHA256, now written by the same
macro, measured as before (252.9 and 932.4 ns; HKDF 235.5 ns).

**2026-11-27: SHA-512 and SHA-384.** `httpasm_sha512` and `httpasm_sha384` (one shot) on the
hash cases' octets beside OpenSSL 3.0.13's `SHA512` and `SHA384` (its AVX2 + BMI2 code on this
CPU), 21 rounds, the host at 2-14% other load, every A/A control within 1.5%:

| Case | HttpAsm best (v3) | v1 | OpenSSL 3.0.13 | HttpAsm / OpenSSL |
|---|---:|---:|---:|---:|
| SHA-512, 64 octets | 241.5 ns | 279.2 ns | 628.3 ns | 2.60x faster |
| SHA-512, 1 KiB | 1,907 ns | 2,370 ns | 2,282 ns | 1.20x faster |
| SHA-512, 16 KiB | 26.76 us (0.61 octets/ns) | 33.71 us | 26.98 us (0.61) | level |
| SHA-384, 64 octets | 240.9 ns | 276.3 ns | 623.9 ns | 2.59x faster |
| SHA-384, 1 KiB | 1,904 ns | 2,353 ns | 2,283 ns | 1.20x faster |

v3 is 1.26x v1 on 1 KiB and 16 KiB (`tiers/sha512/*`). In cycles (a dependent add chain timed
beside it gives this WSL core's clock, about 2.9 GHz): 594 a block, 7.4 a round, where the
rounds alone take 6.9 (the schedule of two blocks in YMM costs the rest) and their dependencies
allow 5.0. The round is what bounds both libraries: OpenSSL runs the same arrangement, Intel's
(the Linux kernel's) runs 7.6 cycles, and 72 random valid reorderings of the 24 instructions,
adds for the LEAs and copies taken off the chain all stayed within the noise. On short messages
OpenSSL 3's one-shot pays for fetching its provider on every call.

**2026-11-27: HMAC-SHA256 and HKDF-SHA256.** `rivals/hmac_sha256/*` (31 rounds; the host carried
22% other load, the A/A control within 2%) beside OpenSSL 3.0.13's one-shot `HMAC()` with
`EVP_sha256()`, under a 32-octet key; `tiers/hkdf_sha256_expand/*`, a 32-octet output key from a
32-octet secret with a 20-octet info, as TLS 1.3's key schedule asks:

| Case | HttpAsm best | v1 | OpenSSL 3.0.13 | |
|---|---:|---:|---:|---|
| HMAC-SHA256, 64 octets | 253 ns | 1,086 ns | 1,524 ns | 6.0x OpenSSL |
| HMAC-SHA256, 1 KiB | 942 ns | 4,196 ns | 2,177 ns | 2.31x OpenSSL |
| HKDF-Expand, 32 octets | 230 ns | 886 ns | | 3.83x v1 |

Each is a few SHA-256 compressions (five for the 64-octet MAC, four for the HKDF output) at about
46 ns each with the SHA extensions; OpenSSL's one-shot HMAC also fetches its digest and builds a
context on every call.

**2026-11-27: M2's first primitive, SHA-256.** `httpasm_sha256` (one shot) on fixed
pseudo-random octets, beside OpenSSL 3.0.13's `SHA256` (the machine's libcrypto.so.3, loaded at
run time; it picks its SHA-extensions code as any application gets it), 41 rounds:

| Message | HttpAsm best (SHA extensions) | v1 (scalar) | OpenSSL 3.0.13 | HttpAsm / OpenSSL |
|---|---:|---:|---:|---:|
| 64 octets | 103.5 ns | 433.5 ns | 453.5 ns | 4.38x faster |
| 1 KiB | 793 ns | 3,553 ns | 1,143 ns | 1.44x faster |
| 16 KiB | 11.78 us (1.41 octets/ns) | 53.1 us | 12.16 us (1.37) | 1.03x faster |

Instructions (`icount`): 2.44 an octet with the SHA extensions, 46.5 at v1 (the 64 rounds at
about 30 instructions each, the schedule at 18 a word). On long messages both libraries run at
the SHA extensions' own speed; on short ones OpenSSL 3's one-shot pays for fetching its
provider on every call. The tiers suite (`tiers/sha256/*`) times all four tiers.

**2026-11-27: the whole servers at phase H's end** ([results/2026-11-27-0349.md](results/2026-11-27-0349.md),
7271315, 5 rounds of 10 s, the host quiet). Against M1's last run ([results/2026-11-23-1932.md](results/2026-11-23-1932.md),
f75c380, the same machine and load generators):

| Scenario | CPU µs/request, M1 -> now | requests/s against nginx, M1 -> now |
|---|---:|---:|
| h1 (wrk, 256 connections) | 4.13 -> 3.86 | 1.93x -> 1.78x |
| h1-pipelined (16 in flight) | 0.55 -> 0.49 | 10.75x -> 10.24x |
| h2 (64 connections, 32 streams) | 0.90 -> 0.81 | 7.96x -> 8.05x |

M1's `httpasm` ran on io_uring, then the default; today's runs on epoll, the default since
b932500, so the comparison is rough. In `h1` the A/A control (`httpasm-control`) sits 7% from
`httpasm` this time: what the kernel's networking costs per request (most of 3.8 µs) moves more
than any parser change can, and only the pipelined and HTTP/2 scenarios, where user space is a
larger part of each request, show step 4 above that noise. The HTTP/1.1-only build is
indistinguishable from the full one in both HTTP/1.1 scenarios (the isolation question,
docs/DESIGN.md section 4, still answered).

**2026-11-27: phase H step 4, HTTP/2's request rules.** SDE's profile of `httpasm_h2_request` on
the browser request's 18 fields put 30% of its 5,133 instructions in `h2_name`, which checked
each field name octet by octet, and 512 in the `:path`'s octet loop. From v2 both run through
`ha_span_v2` (`ha_token_length`'s 16-octet body, now a routine taking its class's nibble table):
names with `ha_ltchar_lo` (a tchar but A-Z), the `:path` by runs of target octets between
percent-encodings. The pseudo-field names are compared by two loads instead of `repe cmpsb`.

| Case | Instructions, before -> after | A/B against 3555a3e (3 processes) |
|---|---:|---:|
| h2_request, 18 fields, best tier | 5,133 -> 3,706 | 1.133-1.159x faster |
| h2_request, 18 fields, v1 | 5,650 -> 5,692 | 0.966-0.973x (slower, proven) |

v1's code is v1's but for a tier test per name and the new pseudo-field compare. Its first
measurement was 0.90-0.92x: both of its loops had moved, and starting each on a 32-octet window
(the padding jumped over, never run) brought it to 0.97x; the rest is the tier test. What is left
at the best tier: the per-field loop and the pseudo-field rules (1,221), the value checks
(1,186, SSE2 already: `HA_FIELD_VALUE_SCAN`), the spans (520), the field lookups (477).

**2026-11-27: phase H step 4, the one-pass response head.** The client's parser kept the classic
flow: the head's end searched line by line (`ha_h1_head_end`), then the status-line, then every
field line read again. From v2 up a head searched from its start is now read once, as requests
are: the status-line's fixed octets, the reason-phrase 16 octets a step, the field lines by
`ha_h1_fields_v2` in a response mode (its own rule table: the framing rules only). Anything it
would not accept, an obs-fold to rewrite included, goes back to the classic flow untouched.
The response head (now `bench_response`, shared by three suites) is timed beside picohttpparser's
`phr_parse_response` and llhttp's response mode (`rivals/h1_response`) and at every tier
(`tiers/h1_parse_response`):

| Contender | Instructions | Median ns (41-61 rounds) | |
|---|---:|---:|---|
| HttpAsm v1 (classic flow) | 5,123 | 405 | |
| HttpAsm v2, v3, v4 (one pass) | 2,081 | 185.6 | 2.16x over v1 [2.11-2.23] |
| picohttpparser dd573d8 | 1,701 | 184.6 | 1.009x HttpAsm's best: noise |
| llhttp 9.4.4 | 3,904 | 401.4 | HttpAsm 2.16x faster |

Against 3118fc7 (`bench.sh ab`, 3 processes): the best tier 1.60-1.62x faster (proven), v1 not
proven (1.02-1.09x, the processes disagree). The request heads, whose field lines now load their
rule table from the stack, show no difference at the best tier (0.98-1.01x on all three heads).

**2026-11-27: phase H step 4, HPACK's Huffman encoding.** `hp_string_encode` measured a string's
code first (a table load and an add per octet, the adds in one chain) and then wrote it an octet
per flush. Now the measure takes four octets a step into two sums, and the codes leave 32 bits at
a time. Every tier runs it, so the proof is the A/B against 4a9f52f (3 processes agreeing):

| Case | Instructions, before -> after | Best tier | v1 |
|---|---:|---:|---:|
| hpack_encode, the browser request's 18 fields | 21,155 -> 15,677 | 1.67-1.70x faster | 1.59-1.60x faster |

The blocks are the old encoder's octet for octet: 60,000 blocks (random fields with rare
octets, Huffman on and off, indexed or not, at every tier) encoded by both builds compared equal.

**2026-11-27: phase H step 4, chunk sizes: a whole chunk at once.** The chunked decoder read
its framing octet by octet through a state machine kept in memory (the state reloaded and
compared each octet): 184 instructions per 16-octet chunk. At a chunk's first octet it now
takes a plain, complete chunk in registers and moves its data down with sized moves; anything
else goes back to the state machine, untouched. It serves every tier, so the proof is the A/B
against f3adabd (3 processes agreeing):

| Case | Instructions, before -> after | Best tier | v1 |
|---|---:|---:|---:|
| 256 chunks of 16 octets | 47,219 -> 28,519 | 2.59-2.63x faster | 2.59-2.63x faster |
| 16 chunks of 1,024 octets | 35,667 -> 34,487 | 1.04x faster | 1.04x faster |

(SDE counts `rep movsb` by octet, so the large chunks' copies dominate their counts.) The host
carried other work during the A/B (53-56% CPU); the paired verdicts in all three processes held.

**2026-11-27: phase H step 4, whole-token checks at v2 and the response writer's copies.** SDE's
profile of writing a 200 with six fields (2,366 instructions) put half in `ha_check_fields`: each
field name checked octet by octet (`HA_TOKEN_SCAN`, 5 instructions an octet). The writer also
copied every piece with `rep movsb` and divided by 10 with `div` for each digit of the length.
  - `ha_token_length` (`semantics/fields.asm`, also `httpasm_token_length`): at v2, 16 octets a
    step with the tchar tables, the last step overlapping, a short token read within its page.
    The writers' field names and `httpasm_field_id` call it; a token inside a value keeps the
    inline scan.
  - `wr_put` copies with two overlapping moves sized to the piece, and a 16-octet loop beyond;
    `wr_decimal` divides by multiplying (x / 10 = (x * 0xCCCCCCCCCCCCCCCD) >> 67). Both serve v1.

| Case | Instructions, before -> after (best) | A/B against 199517f (3 processes): best, v1 |
|---|---:|---:|
| 200 with 6 fields | 2,366 -> 2,023 | 1.17-1.18x, v1 1.04-1.09x |
| token_length, 45-octet name | 330 -> 75 | 4.56-4.62x, v1 no difference |
| token_length, "GET" | 36 -> 40 | 1.09-1.11x, v1 0.93-0.94x |
| field_id, 12 names | 1,931 -> 1,277 | 1.54-1.58x, v1 1.19-1.23x |

v1's gain on the writer is its own (the copies and the division serve every tier); its 6% loss on
a 3-octet token is the dispatch the scan now passes through. What is left of the writer spreads
over its field checks, its 20 piece copies and the lookups, with no single block in front.

**2026-11-26: phase H step 4, HPACK's Huffman decoding at v3 (BMI2).** The v2 table decoder
shifts its window by `cl` after each lookup's bounds compare; on Intel cores `shl` by `cl` merges
the flags (a shift by 0 keeps them), so the shift waits for the compare, on the chain that sets
the time. At v3 the same decoder (one source, `H2_DECODER`, expanded twice) uses BMI2's `shlx`,
which touches no flags. `tiers/hpack_decode`, every tier in one build, 61 and 81 rounds:

| Tier | Instructions | Median ns (61 / 81 rounds) | Over v1 [95% CI], 81 rounds |
|---|---:|---:|---:|
| v1 (automaton) | 19,592 | 2,309 / 2,302 | baseline |
| v2 | 11,472 | 1,533 / 1,513 | 1.517x [1.513-1.523] |
| v3 (shlx) | 11,424 | 1,450 / 1,478 | 1.571x [1.558-1.582] |
| v4 (v3's code) | 11,424 | 1,491 / 1,450 | 1.593x [1.579-1.624] |

Both contenders that run the shlx code sit above v2 in both runs, intervals apart: v3 is kept.

**2026-11-26: phase H step 4, HPACK's Huffman decoding at v2.** An HTTP/2 server decodes a header
block on every request; the browser request's block (18 fields, 563 octets, 515 of them in
Huffman strings) took 2.3 us at v1, 60% of it in the Huffman automaton: two dependent table loads
per octet, about 10 cycles per symbol. From v2 up a table decoder takes 12 bits at a time
(`hpack.asm` `.huffman_v2`): one lookup gives up to two symbols; codes longer than 12 bits go to
the canonical tables; a string's last bits to a table of first-code lengths.

| Measure | v1 | v2 | |
|---|---:|---:|---|
| instructions per block | 19,544 | 11,424 | -42% |
| median time, same build (61 rounds) | 2,306 ns | 1,537 ns | 1.50x |
| A/B against 8836fdd (3 processes) | no difference | 1.47-1.48x faster | |
| nghttp2 1.71.0, same run | 3,434 ns | | HttpAsm 2.23x faster (1.48x before) |

The first layout put the two symbols in the dword's low bytes and the bit count in byte 2: 1.33x.
With the bit count in the low byte, the loaded dword feeds the window's shift directly, and the
same decoder with 386 more instructions per block ran 1.49x: each lookup's latency chain is the
whole cost, as with the request head. The first version of the string's end also searched the
canonical tables twice per string (the last symbol, then the padding); `ha_huff_first_bits`
settles both from the last lookup, 659 instructions fewer per block.

**2026-11-26: phase H step 4, AVX2 for the one-pass request head: measured, not kept.** The
tiers suite now times `httpasm_h1_parse_request` on the rivals suite's three heads at every tier
(`tiers/h1_parse_request/*`), so a version above v2 is judged against v2 in one build. A v3
version of the one-pass field lines (32-octet AVX2 steps for names and values, from the same
source as v2's by a width parameter, with a VEX-encoded field lookup so no SSE instruction met a
dirty upper half) ran 13.5-13.7% fewer instructions on the two larger heads and was no faster:

| Request head | Instructions, v2 -> v3 | v2, v3 (median ns, same build, 61 rounds) | v3 over v1 / v2 over v1 |
|---|---:|---:|---:|
| small GET | 674 -> 677 | 47.7, 48.6 | 1.35x / 1.37x |
| browser GET | 3,273 -> 2,825 | 295.7, 301.4 | 2.00x / 2.07x |
| API POST | 1,960 -> 1,696 | 153.1, 154.6 | 2.00x / 2.02x |

The A/A control stayed within 2% while the machine carried other work (34% CPU on the host). A
head's time is the chain from one line's end to the next line's start, which wider steps do not
shorten, and a 32-octet load splits a cache line twice as often as a 16-octet one, on that same
chain. So v3 runs v2's code (cpu.inc: a tier is kept only when it measures faster), and the
attempt stays described here rather than kept in the tree. A gain for these heads has to come from
the chain itself.

**2026-11-26: phase H step 4, the one-pass request head at v2.** With the lookup done, the
browser request's profile showed what the field lines and the lookup could not: 16% of its
instructions in the search for the head's end (`ha_find_lf`, called once per line), a pass that
the field lines then repeat, each line with its own loop exit to predict. From v2 up a head that
arrives whole is now read once (`ha_h1_fields_v2`, request.asm's `.one_pass`), the empty line
found on the way; anything it would not accept goes back to the classic flow, so outcomes are
unchanged (`tests/native/tiers`, 340,298 more parses at every tier).

| Request head | Instructions, before -> after (best tier) | v1 / best, same build | picohttpparser's lead, before -> after |
|---|---:|---:|---:|
| small GET | 804 -> 670 | 0.70x | 2.15x -> 1.58x |
| browser GET | 5,541 -> 3,239 | 0.48x | 1.79x -> 1.03x |
| API POST | 3,030 -> 1,944 | 0.50x | 1.74x -> 1.15x |

Against the commit before (f5ba99a, `bench.sh ab`, 3 processes, all agreeing), the best tier is
1.70-1.72x faster on the browser head with v1 unmoved there (no difference), 1.50-1.51x on the
API POST head and 1.36-1.38x on the small GET, where v1 moved 1.05-1.06x and 1.09-1.14x by
placement. The response parser, which keeps the classic flow, shows no difference at either
tier.

**2026-11-26: phase H step 4, the field-name lookup at v2.** After the field lines, SDE's
profile of the browser request put 20% of its instructions in `ha_field_lookup`, which compared
a candidate name octet by octet (7 instructions an octet). At v2 it now builds the same key from
two 16-bit loads and compares 16 octets at a time against two generated rows per known name, one
lower case and one upper case (`specs/generate.cs`): an octet matches when it equals either, which
is exactly the case-insensitive compare of letters and the exact compare of everything else.

| Case | Instructions, before -> after (best tier) | Against fe7f29b (3 processes): best, v1 |
|---|---:|---:|
| field_id, 12 names (10 known) | 2,536 -> 1,931 | 1.43x faster, v1 not proven (0.96-0.98x) |
| HPACK encode, 18 fields | | 1.06-1.08x faster, v1 no difference |
| HTTP/2 request rules, 18 fields | | 1.29-1.32x faster, v1 1.12-1.15x faster |
| small GET | 825 -> 804 | 0.93-0.95x, v1 0.88-0.90x |
| browser GET | 6,180 -> 5,541 | no difference, v1 no difference |
| API POST | 3,335 -> 3,030 | 1.09-1.11x faster, v1 0.95x |

In the same build the v2 lookup is 1.42x faster than v1 (`parsers/field_id`, tier verdict). The
v1 column is the control: its code changed only by the dispatch test at the lookup's entry, yet
it moved between 0.88x and 1.15x, the code-placement effect again. So the rows where v1 moved
say only that the best tier gained more (API POST, HTTP/2) or lost less (small GET) than the
placement alone. The browser head ran 10% fewer instructions in the same time: its lookups run
beside the line scans, off the path that sets its time, which is the scans' own chain from one
line's end to the next line's start.

**2026-11-26: phase H step 4, the HTTP/1.1 field lines at v2.** SDE's profile of the browser
request (7,653 instructions per call) put 55% in `ha_h1_fields`, which now scans each line 16
octets a step at v2 (docs/DESIGN.md, step 4). On the i9-13900K under WSL2:

| Request head | Instructions, v1 -> v2 | v2 over v1 (paired, 41 rounds) | picohttpparser's lead, before -> after |
|---|---:|---:|---:|
| small GET (37 octets) | 861 -> 832 | 1.10x | 2.15x -> 1.96x |
| browser GET (846 octets) | 7,717 -> 6,536 | 1.17x | 2.49x -> 1.79x |
| API POST (511 octets) | 4,032 -> 3,548 | 1.18x | 2.73x -> 1.88x |

Against the commit before the change (`bench.sh ab fd9a354`, 3 processes, all agreeing), the best
tier measured 1.08x, 1.43x and 1.37x. v1 itself measured 1.23x and 1.14x faster on the two larger
heads, though it runs slightly more instructions (two dispatch tests per line). The inserted code
moved the scalar loop to a placement this CPU runs faster. That is the code-placement effect the
validation measured, so only the tier verdict above is the vector code's own. llhttp is now
slower than HttpAsm on all three heads.

A refinement (fe7f29b) classifies each value step once, and settles a step's bounds with one
compare when it ends within the head. It cut the v2 instructions further (browser 6,536 -> 6,180,
API POST 3,548 -> 3,335, small GET 832 -> 825) with no time difference in an A/B against e0ef184
(3 processes). The same A/B measured v1, whose code had not changed, 4-5% slower on the two
larger heads: placement again, the other way round.

- 2026-11-26, `results/2026-11-26-rivals.md` (i9-13900K under WSL2, the first run, by the
  earlier `rivals` harness and its fastest-sample rule): the baseline for phase H step 4. The
  framework's rivals suite confirms it (paired, 2026-11-26): picohttpparser 2.1-2.5x faster
  on the three heads.
  - **Request heads:** picohttpparser is 2.1-2.3x faster than HttpAsm; llhttp is level or up
    to 1.34x slower.
  - **HPACK:** HttpAsm decodes 1.48x faster than nghttp2.
  - **Tiers:** HttpAsm's best tier equals its v1, because its one vector routine (the field
    value scan) is too small a share of a whole parse to show.

**2026-11-26: `httpasm_field_value_scan` per tier, the tier framework's pilot.** On this
machine (i9-13900K, WSL2, features 0xff03: v3 with VAES, VPCLMULQDQ, SHA-NI and GFNI, no
AVX-512), with the earlier `micro` harness at 41 rounds: the fastest ns per call, then the
baseline's time over the tier's. The framework's paired runs (5 runs of 41 rounds, the same
day) agree: v3 faster from 32 octets (1.36x at 32, 1.71x at 64, 2.05x at 256, 2.10x at 1024),
noise below 32.

| Octets | v1 (SSE2) | v3 (AVX2) | v3 vs v1 | A/A (v1 again vs v1) |
|---:|---:|---:|---:|---:|
| 8 | 2.80 | 2.74 | 1.02x | 0.92x |
| 16 | 2.84 | 2.93 | 0.97x | 0.95x |
| 31 | 3.36 | 4.27 | 0.79x | 0.97x |
| 32 | 3.11 | 2.42 | 1.28x | 1.00x |
| 64 | 6.24 | 3.46 | 1.80x | 1.11x |
| 256 | 15.11 | 7.43 | 2.03x | 1.04x |
| 1024 | 63.25 | 29.24 | 2.16x | 1.10x |
| 4096 | 248.84 | 114.84 | 2.17x | 0.99x |

What it shows:
- **The AVX2 version is kept**: from 32 octets up it beats the baseline by more than the A/A
  gap, 1.3x at 32 and over 2x from 256.
- **Below 32 octets every tier runs the SSE2 code**, so differences there are noise. The
  0.79x at 31 is one row; the same code measured as "v4" gave 1.07x.
- **The AVX-512 version cannot run on this CPU.** It is proven equal to the others under
  Intel SDE (`tests/native/tiers`), and is not timed here: no AVX-512 is measured where the
  CPU lacks it (the owner's rule, 2026-11-26).

Every run's report is in [results/](results/), named by date and time; a report names the
commit it measured (`-dirty` when the tree had uncommitted changes when the run began).

**2026-11-23, b932500: io_uring against epoll** ([report](results/2026-11-23-2008.md)). The same
machine and settings as the run below, 5 rounds of 10 s; at b932500 io_uring was the default,
so `httpasm`, its A/A control and the HTTP/1.1-only build ran on io_uring, and `httpasm-epoll`
was the full build asked for epoll. The server's CPU µs per request, medians (range over the
rounds):

| Scenario | io_uring | io_uring, A/A | io_uring, HTTP/1.1-only | epoll |
|---|---:|---:|---:|---:|
| `h1` | 5.37 (5.11-6.01) | 5.46 (5.21-6.24) | 5.10 (4.84-5.74) | **4.99** (4.51-5.43) |
| `h1-pipelined` | 0.71 (0.60-0.77) | 0.74 (0.61-0.80) | 0.72 (0.65-0.77) | 0.69 (0.62-0.80) |
| `h2` | 1.25 (1.01-1.34) | | | 1.17 (0.89-1.24) |

What it shows:
- **io_uring, as built, is not cheaper than epoll on Linux 5.15.** In `h1` epoll was the
  cheapest of the four HttpAsm processes in every round (tied once), which chance alone would
  give about once in a thousand runs; pipelined and over HTTP/2 the two are within the noise
  (epoll was lower in 4 of the 5 `h2` rounds). The backend arms a one-shot poll again for
  every request, which epoll's lasting registration does not pay; batching the receives and
  sends into one `io_uring_enter` per turn does not win that back.
- **So epoll became the default** (`HTTPASM_SERVER_URING` asks for io_uring), and every test
  runs on both backends. io_uring becomes the default only when a design of it measures
  faster: multishot polls, registered descriptors, and on newer kernels DEFER_TASKRUN,
  multishot receives into provided buffers and zero-copy sends.
- **This run's absolute numbers are higher than the f75c380 run's** (`h1`: nginx 8.44 against
  8.05, HttpAsm's epoll 4.99 against 4.13): the host was busier. Only comparisons within one
  run count. Whether the epoll path itself got dearer when io_uring was added was measured
  directly, with `ab.sh` ([report](results/2026-11-23-2037-ab-epoll.md)): f75c380 against the
  change that made epoll the default, interleaved, with that change twice (its A/A control).
  `h1`: 4.45 µs against 4.52 and 4.40, so the A/A pair brackets f75c380; `h1-pipelined`: 0.58
  against 0.60 and 0.60, a gap that an earlier run of the same comparison (a scratch copy of
  the script) gave the other way round, 0.64 against 0.61 and 0.62. No change is measurable.
- The ring sizes changed after this run (4096 SQEs and 16384 CQEs, then 256 and 4096, for
  the memory charge of Linux 6.14 to 7.2; docs/DESIGN.md section 7, step 4). At 64 connections per worker
  a turn queues at most 192 SQEs and no CQE overflows, so the sizes do not touch these
  numbers.

**2026-11-23, f75c380** ([report](results/2026-11-23-1932.md)): an i9-13900K under WSL2 (Linux
5.15), 4 workers per server, 5 rounds of 10 s. The medians, with the CPU time per request's
range over the rounds:

| Scenario | HttpAsm | same build (A/A) | HTTP/1.1-only build | nginx 1.24 | h2o 2.2.5 |
|---|---:|---:|---:|---:|---:|
| `h1`: requests/s | 1,022,993 | 907,096 | 1,016,105 | 529,168 | 281,458 |
| `h1`: CPU µs/request | 4.13 (3.95-4.59) | 4.17 (4.00-4.56) | 4.11 (4.06-4.43) | 8.05 | 13.07 |
| `h1-pipelined`: requests/s | 7,674,648 | 7,740,854 | 7,584,502 | 714,027 | 493,756 |
| `h1-pipelined`: CPU µs/request | 0.55 (0.53-0.61) | 0.55 (0.54-0.59) | 0.55 (0.54-0.57) | 6.04 | 8.89 |
| `h2`: requests/s | 4,573,014 | | | 574,250 | 939,066 |
| `h2`: CPU µs/request | 0.90 (0.81-0.94) | | | 7.36 | 4.62 |

What it shows:
- **The isolation question:** HTTP/1.1 built next to HTTP/2 from shared source costs nothing
  measurable. The full build and the HTTP/1.1-only one differ by 0.02 µs per request (4.13
  against 4.11) where two processes of the very same build differ by 0.04 (4.13 against 4.17),
  and all three ranges overlap; pipelined, all three measure 0.55. The design of
  [docs/DESIGN.md](../docs/DESIGN.md) section 4 stays.
- **Throughput alone would mislead:** the same build ran at 1.02 and 0.91 million requests/s in
  `h1`, 12% apart, for the same CPU time a request, which is the measure. (Until 2026-12-29 this page
  gave the load generator and the loopback as the reason. It was the clock. The two that programs ask ran
  slow in this Linux, and the one that wrk reads was put right by jumps, which made two of that process's
  five rounds look a fifth longer than they were; without them its median would be about a million as well.
  Where no jump fell in, four workers seem to have 4.2 to 4.3 processors busy: the rates of this run are
  too high, by 5% or more. See the method's page, Conditions.)
- **Against nginx and h2o:** per request, HttpAsm uses about half of nginx's CPU time without
  pipelining, about a tenth with it, and an eighth of nginx's (a fifth of h2o's) over HTTP/2.

Scope: one machine, under WSL2 (a virtualized kernel), with servers and load generators on the
same host; a "Hello, World!" answer, so the protocol work dominates and no application work
hides it. Other machines, kernels and answers will move the numbers.
