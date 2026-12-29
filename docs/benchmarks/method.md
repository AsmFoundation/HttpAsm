# Method

## Microbenchmarks: `benchmarks/bench.sh`

A case is one routine on one input. Every contender of a case runs once per round, round after round, in one process
pinned to one core, in a new random order each round. The suites:

- **`tiers`:** each multi-version routine at every CPU tier, on inputs around the vector widths;
- **`parsers`:** the library's whole routines on realistic inputs, at the best tier and at v1;
- **`rivals`:** HttpAsm beside other libraries doing the same work - picohttpparser and llhttp (request and response
  heads), nghttp2 (HPACK), OpenSSL's libcrypto (every primitive, AEADs both ways), OpenSSL's X.509 (validation, path
  building, revocation, OCSP, x509-limbo's cases), mlkem-native (ML-KEM) - each rival's output checked against
  HttpAsm's before its row is timed;
- **`tls`, `quic`:** whole TLS handshakes and records through memory, QUIC packet protection and QUIC-mode handshakes,
  against the pinned OpenSSL 3.5.9 and the machine's 3.0.13.

The rivals are built from pinned sources with their best flags (`-O3 -march=native`).

### Reading a verdict

Each row gives the contender's fastest and median time per call, and its **paired ratio**: in each round, the first
row's time over this row's, both measured within milliseconds of each other; the row shows the median of the ratios
with its bootstrap 95% interval. The verdict is *faster* when the whole interval lies above both 1 and an A/A twin's
interval (the same code measured twice), *slower* when it lies below both, and *noise* otherwise.

Why pairing, measured on 2026-11-26 over one 41-round run judged three ways:

| Rule | What it did |
|---|---|
| The fastest sample | called identical code faster four times and slower once |
| Unpaired medians | right verdicts, but an A/A interval of ±10%: a real 8% gain read as noise |
| **Paired rounds** | right verdicts, with an A/A interval of about ±2%: the host's drift hits both sides of a round alike |

### Two builds: `bench.sh ab COMMIT`

COMMIT's library is built in a worktree and loaded beside the tree's own, both interleaved at every tier. **A change is
proven only when three processes give the same verdict:** identical code at another address can run up to 12% faster
or slower in one process, through branch-predictor and cache-set aliasing, and every process loads the builds at new
random addresses. Against an identical copy, one process erred in 6 of 220 comparisons; three agreeing, in none.

### Instruction counts and loop analysis

- **`icount`:** Intel SDE counts the instructions each contender executes per call, exactly, the same on every run.
- **`mca`:** llvm-mca's simulated cycles for each version's loops - a guide for a loop's design, never a proof. It is
  kept only while its predictions agree with measurements (2.00x predicted against 1.99-2.10x measured, for the
  first loop checked).

AVX-512 is not timed on a machine without it; `tests/native/tiers` still proves its versions equal to v1 under SDE.

## Whole servers: `run.sh`, `ab.sh`, `tls.sh`, `quic.sh`, `flagship.sh`

A whole server runs with its workers pinned, the load generator (wrk, h2load, or HttpAsm's own QUIC load) on other
cores, in rounds of 10 seconds, and the measure is **the server's CPU time per request** (or per octet), from the
kernel's accounting: throughput alone misleads, for the load generator, the loopback and the clock are as much in charge of
it as the server. The same build ran at 1.02 and 0.91 million requests a second in one run, 12% apart, for the same CPU time a
request: in two of its rounds that machine's clock had jumped ([Conditions](#conditions)).

- **`run.sh`:** HttpAsm, an A/A twin, the HTTP/1.1-only build, nginx and h2o, cleartext.
- **`ab.sh`:** two builds of HttpAsm interleaved, with an A/A twin.
- **`tls.sh`:** HTTPS, one worker each: full handshakes, keep-alive HTTP/1.1, HTTP/2, 1 MiB answers.
- **`quic.sh`:** QUIC's backends, small and large answers, the load sleeping or spinning.
- **`flagship.sh`, `flagship-ab.sh`:** HTTP/3's CPU per octet against HTTP/2 over TLS's, with large answers.

## Under a .NET program: `aspnetcore.sh`, `httpclient.sh`

- **The same program on both sides,** an ASP.NET Core application or an `HttpClient`, on Kestrel or `SocketsHttpHandler` and on HttpAsm's server or `HttpAsmHandler`, built from the source tree or from the published packages (`HttpAsmPackages`).
- **What is measured has its cores to itself,** one or several, and the other end others. On a virtual machine `host-pin.sh` holds its processors to whole cores of the host.
- **.NET is warm first.** It compiles a method again once it was called often, beside the requests. The servers run through all rounds; each of the client's measurements is a process of its own, which has the same load before its window, for eight seconds unless `WARMUP` says otherwise.
- **One start of a .NET server is one draw.** Where the process has its code and its objects moves what a request costs by up to a tenth either way, for as long as it lives, and all rounds of a start agree with it. So two servers that lie further apart than that are
  compared by `aspnetcore.sh`, which starts each once, and one build beside another by `starts.py`, which starts both twelve times.

## Two builds of the server: `server/server.sh`

For a change to what every connection has or every request takes: two builds of the library serve the same program, in turns that alternate.

- **`server.sh memory`:** the server's resident memory for one connection: idle, after a large answer, and with a client that does not read.
- **`server.sh cycles`, `answers`:** the processor's own counters, of the server's threads alone, for one request: cycles in user mode and in the kernel, instructions, system calls. In `answers` another thread than the worker gives every answer.
  What else runs on the machine makes a turn dearer and never cheaper, so a build's figure is the mean of the cheapest quarter of its turns; the median of the paired ratios stands beside it, and the two should say the same.
- **`server.sh latency`:** how long requests take while the server is not full. They come at a rate of their own, as from many people, and each is timed from the moment it was due. A client that waits for every answer before it asks again, as wrk and h2load do, asks a
  slow server less often, and hides the waiting so. It is the other half of the truth about a change that puts work together to save cycles.

## Conditions

- **The development machine is shared** with other work; each record notes the host's load when it mattered, and
  every A/A control's spread. A run whose controls drift is repeated.
- **Its clock ran slow, and its rates had that in them until 2026-12-29.** In its Linux under WSL2 a time keeper bends the two clocks that programs ask. `CLOCK_MONOTONIC` and `CLOCK_REALTIME` counted 0.90 to 0.93 of the seconds that passed on that day, and now and
  then the second one jumps ahead by a second or two to make up for it. `CLOCK_MONOTONIC_RAW`, which nobody bends, agrees with Windows' performance counter to the fourth digit. h2load reckons by the first of the two and wrk by the second. So the requests and the megabytes a second that these pages have from that machine
  with an earlier date can be a tenth off: too high as a rule, and too low where a jump fell into one of wrk's rounds. The run of 2026-11-23 shows both, for by its clock four workers kept 4.0 to 4.4 processors busy in most rounds, and 3.5 to 3.7 in some of wrk's. Everything else is right as it stands. The kernel counts processor time by another clock
  (1.000 of the raw one, for a thread that computes without a pause), and the microbenchmarks ask the raw clock. Since that day the load generators there are given the raw clock too.
- **On one core of it the other end is kept awake,** since the same day. With both ends on one machine, whoever is measured wakes the other one's threads, and where these sleep on virtual processors each wake is a trip through the hypervisor: 7 to 13 µs of the waker's CPU time under WSL2, where a small request takes a client 7 to 10 by itself. A peer on
  another machine costs nothing of the kind, and what is paid differs between the two sides of a comparison. `benchmarks/awake.c` keeps the other end's processors from sleeping. On four cores it makes no difference to a comparison. The Xeon's figures are without it: its hypervisor wakes a processor for next to nothing, and the program only takes threads there that the measured
  cores need.
- **Confine and pin:** microbenchmarks pin one thread to one performance core.
- **Where others work too** (`quiet.sh`), a measurement waits until they leave the machine alone, and is made again where they did not while it lasted. A report says how often.
- **Results from different runs are not compared:** each comparison is within one run.
