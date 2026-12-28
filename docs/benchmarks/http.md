# HTTP

## Whole servers

**2026-11-23** (build f75c380, `run.sh`): 4 workers per server, 5 rounds of 10 s, a "Hello, World!" answer, so the
protocol's work dominates. Medians; the CPU per request's range over the rounds in brackets:

| Scenario | HttpAsm | same build (A/A) | HTTP/1.1-only build | nginx 1.24 | h2o 2.2.5 |
|---|---:|---:|---:|---:|---:|
| `h1` (wrk, keep-alive): requests/s | 1,022,993 | 907,096 | 1,016,105 | 529,168 | 281,458 |
| `h1`: CPU µs/request | 4.13 (3.95-4.59) | 4.17 (4.00-4.56) | 4.11 (4.06-4.43) | 8.05 | 13.07 |
| `h1-pipelined`: requests/s | 7,674,648 | 7,740,854 | 7,584,502 | 714,027 | 493,756 |
| `h1-pipelined`: CPU µs/request | 0.55 (0.53-0.61) | 0.55 (0.54-0.59) | 0.55 (0.54-0.57) | 6.04 | 8.89 |
| `h2` (h2load): requests/s | 4,573,014 | | | 574,250 | 939,066 |
| `h2`: CPU µs/request | 0.90 (0.81-0.94) | | | 7.36 | 4.62 |

Per request, HttpAsm used about half of nginx's CPU time without pipelining, about a tenth with it, and an eighth of
nginx's (a fifth of h2o's) over HTTP/2. The HTTP/1.1-only build's 4.11 µs against the full build's 4.13, where the A/A
pair differs by more, is the measurement that kept the HTTP versions' shared source (see
[Sharing](../architecture/sharing.md)).

**2026-11-27** (7271315), after the parsers' acceleration, against that run:

| Scenario | CPU µs/request, then → now | requests/s against nginx, then → now |
|---|---:|---:|
| `h1` | 4.13 → 3.86 | 1.93x → 1.78x |
| `h1-pipelined` | 0.55 → 0.49 | 10.75x → 10.24x |
| `h2` | 0.90 → 0.81 | 7.96x → 8.05x |

In `h1` the kernel's networking is most of the 3.8 µs and moves more than any parser change: only the pipelined and
HTTP/2 scenarios, where user space is a larger part of each request, show the parsers' gain above the noise.

## What a connection holds

**2026-12-28** (9ab490e6; `benchmarks/server/server.sh memory`): the server's resident memory for one connection, one worker, in KiB. The kernel's
socket buffers are not the process's and not in it. In brackets the most that it was while the connections came:

| | idle, of 5,000: before | now | idle after an answer of 1 MiB, of 500: before | now |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 12.7 | **0.5** (0.5) | 1,037 | **0** |
| HTTP/2 | 25.8 | **1.6** (3.3) | 1,069 | **1.9** (20.4) |
| HTTP/1.1 over TLS 1.3 | 35.2 | **4.8** (4.8) | 1,097 | **2.6** (4.2) |
| HTTP/2 over TLS 1.3 | 48.5 | **5.8** (6.9) | 1,128 | **3.6** (11.4) |
| HTTP/3 (of 1,000) | 197.0 | **48.9** (48.9) | - | - |

Before is 05e6653b, in which each connection had its buffers from its accept to its close; how a worker lends them now is said in
[Memory and threads](../architecture/memory-and-threads.md#a-servers-buffers). An answer that its client does not read is held whole, as before: 16 MiB of it take 16 MiB. A connection over HTTP/3 holds more
because it does itself what the kernel does for the others; what a visit costs there is in [QUIC and HTTP/3](quic.md#a-connection-and-a-visit).

**What it costs in speed: nothing that could be measured.** CPU cycles of the worker for one small answer that its handler gives at once, after over before, in turns that alternate on one core of a
Xeon E5-2690 v2 (`server.sh cycles`, 2026-12-28; the same library on both sides differs from itself by up to 0.02 there):

| HTTP/1.1 | pipelined | HTTP/2, 32 streams | HTTP/2, one at a time | HTTP/1.1 over TLS | HTTP/2 over TLS |
|---:|---:|---:|---:|---:|---:|
| 1.00 | 0.97 | 0.97 | 0.99 | 0.99 | 0.95 |

## Answers from another thread

**2026-12-28** (`server.sh answers`): every answer given by another thread than the connection's worker, as a program does that defers its exchanges or takes them from
the rings, as here. CPU cycles of both threads for one small answer, before (05e6653b of 2026-12-27) and now, in turns that alternate, and how many times as many a second:

| | before | now | | requests/s, now over before |
|---|---:|---:|---:|---:|
| HTTP/1.1, 16 requests pipelined | 45,960 | **4,908** | 0.11 | 10.30 |
| HTTP/2, 32 streams a connection | 31,033 | **5,784** | 0.19 | 6.07 |
| HTTP/1.1, one request at a time | 54,339 | 41,688 | 0.77 | 1.19 |
| HTTP/2, one request at a time | 57,146 | 53,343 | 0.93 | 1.04 |

A connection's answers leave in one send now, where many are under way at once: HTTP/2's streams, and the requests of a pipeline, which go to the program together. One write wakes the worker for all of them. A short answer needs no memory of its own, and
a client that waits for its answer costs two system calls and no longer four (see [Answering later](../architecture/engine/workers.md#answering-later)).

## The backends

**2026-11-23** (b932500): io_uring as built cost 5.37 µs of server CPU per `h1` request (5.10-5.46 across the three
io_uring processes) against epoll's 4.99, and epoll was the cheapest of the four in every round; pipelined and over
HTTP/2 the two were within the noise. epoll became the default. See [epoll and io_uring](../architecture/engine/backends.md).

## The parsers

`bench.sh`'s rivals, one core, the fastest of 41 rounds; picohttpparser splits a head into lines and checks almost
nothing else, llhttp checks the grammar, and HttpAsm also applies RFC 9112's semantics (target and Host grammar, field
names and values, every framing rule, known-field ids).

| Case (2026-11-26/27) | picohttpparser's lead over HttpAsm |
|---|---|
| Request head, small GET (37 octets) | 1.58x |
| Request head, browser GET (846 octets) | 1.03x |
| Request head, API POST (511 octets) | 1.15x |

Those are after the one-pass request head at v2, which cut picohttpparser's lead from 2.15x, 1.79x and 1.74x. llhttp was
measured before that change only: 1.34x slower than HttpAsm on the small GET, 1.16x on the POST, and 0.97x on the browser
GET (llhttp slightly faster then).

| Case (2026-11-26/27) | HttpAsm | picohttpparser | llhttp 9.4.4 | nghttp2 1.71.0 |
|---|---:|---:|---:|---:|
| Response head | 185.6 ns | 184.6 ns (noise) | 401.4 ns | - |
| HPACK, a browser's header block | 1,537 ns | - | - | 3,434 ns (HttpAsm 2.23x) |

AVX2 for the request head was measured and not kept: it did not beat SSE4.2 on these heads.
