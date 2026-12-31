# HTTP

## Whole servers

A "Hello, World!" answer, so the protocol's work dominates; four workers for each server, on a Core i9-13900K.

**2026-12-29.** The build of 2026-11-23, the released version and `main` of that morning (ea900187a) in turns with nginx and h2o, twelve starts of each and two seconds a measurement, with the loads of `run.sh`. Medians; in brackets the interval that is right
95 times in a hundred:

| Scenario | the build of 2026-11-23 | 0.1.0-prerelease1 | `main` on 2026-12-29 (not released yet) | nginx 1.24 | h2o 2.2.5 |
|---|---:|---:|---:|---:|---:|
| `h1`: requests/s | 1,490,000 | 1,480,000 | 1,520,000 | 839,000 | 487,000 |
| `h1`: CPU µs/request | 2.64 | 2.64 | 2.55 | 4.78 | 7.94 |
| `h1`: requests in the same CPU time, over the first column's | 1 | 1.00 (0.93-1.04) | 1.01 (0.98-1.07) | 0.55 (0.52-0.56) | 0.33 (0.32-0.35) |
| `h1-pipelined`: requests/s | 11,400,000 | 12,300,000 | 12,400,000 | 1,250,000 | 817,000 |
| `h1-pipelined`: CPU µs/request | 0.347 | 0.319 | 0.310 | 3.18 | 4.89 |
| `h1-pipelined`: requests in the same CPU time, over the first column's | 1 | 1.09 (1.07-1.13) | 1.10 (1.08-1.14) | 0.11 (0.11-0.11) | 0.07 (0.07-0.07) |
| `h2`: requests/s | 7,030,000 | 7,350,000 | 7,180,000 | 914,000 | 1,370,000 |
| `h2`: CPU µs/request | 0.552 | 0.502 | 0.506 | 4.38 | 2.92 |
| `h2`: requests in the same CPU time, over the first column's | 1 | 1.09 (1.07-1.10) | 1.09 (1.05-1.11) | 0.13 (0.12-0.13) | 0.19 (0.18-0.19) |

For a request nginx takes 1.8 times the CPU time of the released version, 10 times pipelined and 8.7 times over HTTP/2; h2o 3.0, 15 and 5.8 times. The version itself does as much as November's build over HTTP/1.1 and 1.09 times as much pipelined and over HTTP/2. Each server's CPU time is read within the load's own window: behind it nginx and h2o still answer what stands in their sockets, which nobody counts, and with that in it they seemed up to 12% dearer.

**2026-11-23** (build f75c380, `run.sh`): 5 rounds of 10 s. Medians; the CPU per request's range over the rounds in brackets:

| Scenario | HttpAsm | same build (A/A) | HTTP/1.1-only build | nginx 1.24 | h2o 2.2.5 |
|---|---:|---:|---:|---:|---:|
| `h1` (wrk, keep-alive): requests/s | 1,022,993 | 907,096 | 1,016,105 | 529,168 | 281,458 |
| `h1`: CPU µs/request | 4.13 (3.95-4.59) | 4.17 (4.00-4.56) | 4.11 (4.06-4.43) | 8.05 | 13.07 |
| `h1-pipelined`: requests/s | 7,674,648 | 7,740,854 | 7,584,502 | 714,027 | 493,756 |
| `h1-pipelined`: CPU µs/request | 0.55 (0.53-0.61) | 0.55 (0.54-0.59) | 0.55 (0.54-0.57) | 6.04 | 8.89 |
| `h2` (h2load): requests/s | 4,573,014 | | | 574,250 | 939,066 |
| `h2`: CPU µs/request | 0.90 (0.81-0.94) | | | 7.36 | 4.62 |

The requests a second of this table are too high, for the load generators went by a clock that ran slow there ([Conditions](method.md#conditions)). At 4.13 µs a request four workers cannot answer more than 970,000 a second. The CPU times are right. The machine is the same as above, and its
processor ran at 2.9 GHz then and at 4.0 GHz on 2026-12-29.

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

Another machine gives other rates. On a Xeon of 2013 the build of 2026-11-23 answers 306,000 `h1` requests a second, and nginx 169,000:
[A rate belongs to its machine](four-cores.md#a-rate-belongs-to-its-machine) has both machines beside each other.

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
[Memory and threads](../architecture/memory-and-threads.md#a-servers-buffers). An answer that its client does not read is held whole, as before: 16 MiB of it take 16 MiB, unless the program [lends it](#answers-from-the-programs-memory). A connection over HTTP/3 holds more
because it does itself what the kernel does for the others; what a visit costs there is in [QUIC and HTTP/3](quic.md#a-connection-and-a-visit).

**What it costs in speed: nothing that could be measured.** CPU cycles of the worker for one small answer that its handler gives at once, after over before, in turns that alternate on one core of a
Xeon E5-2690 v2 (`server.sh cycles`, 2026-12-28; the same library on both sides differs from itself by up to 0.02 there):

| HTTP/1.1 | pipelined | HTTP/2, 32 streams | HTTP/2, one at a time | HTTP/1.1 over TLS | HTTP/2 over TLS |
|---:|---:|---:|---:|---:|---:|
| 1.00 | 0.97 | 0.97 | 0.99 | 0.99 | 0.95 |

## What a turn's order is worth

**2026-12-29** (07239a78 against ce4224ba, for the next version; one core of a Xeon E5-2690 v2): on epoll a worker reads from several connections that are ready, serves them, and only then sends, where it had done the three
for one connection after the other ([Read, serve, send](../architecture/engine/workers.md#read-serve-send)). The instructions are nearly the same. What changes is how often the kernel's code and data and the program's put each other out of the caches, so
the gain goes by how much of its own the handler needs. An ASP.NET Core application in the `Inlined` model needs much ([beside Kestrel](aspnetcore.md#a-xeon-e5-2690-v2-2026-12-29-the-next-version)). Cycles of the server's threads for one request, both libraries on the same
core in turn, each started twelve times:

| | before | now | now over before | right 95 times in a hundred |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 66,610 | 52,167 | **0.78** | 0.76 to 0.81 |
| HTTP/1.1, a JSON answer | 76,008 | 52,570 | **0.69** | 0.67 to 0.72 |
| HTTP/1.1, pipelined | 10,137 | 7,975 | **0.79** | 0.75 to 0.83 |
| HTTP/2 | 9,789 | 8,837 | **0.90** | 0.85 to 0.96 |

A handler in C that answers 128 octets at once needs next to nothing. Cycles of the worker, now over before (`server.sh cycles`, the geometric mean of two cores; the same library on both sides differs from itself by up to 0.01 here):

| HTTP/1.1 | pipelined | HTTP/2, 32 streams | HTTP/1.1 over TLS | HTTP/2 over TLS | 64 KiB over HTTP/1.1 | 64 KiB over HTTP/2 | 1 MiB over HTTP/1.1 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0.95 | 0.98 | 1.00 | 0.96 | 0.99 | 0.98 | 1.01 | 0.99 |

**Nobody waits longer for it.** An answer waits for the handlers of the connections that are served behind its own, so how many these are follows from how long requests took lately. Requests at a rate of their own, as from many people, each timed from the moment it was
due (`server.sh latency`; µs, before → now):

| What the handler does | requests a second | median | 99th percentile | mean |
|---|---:|---:|---:|---:|
| answers at once | 20,000 | 45.5 → 46.0 | 127 → 127 | 49.1 → 49.3 |
| works for 10 µs | 28,000 | 68.3 → 68.3 | 219 → 207 | 78.2 → 77.8 |
| works for 20 µs | 20,000 | 86.8 → 87.8 | 358 → 278 | 110 → 102 |
| works for 50 µs | 7,500 | 110 → 110 | 323 → 318 | 130 → 130 |
| works for 1 ms once in a hundred times: the others | 20,000 | 50.0 → 51.0 | 1,668 → 1,706 | 217 → 217 |
| works for 5 ms once in a hundred times: the others | 6,000 | 54.9 → 56.0 | 9,466 → 8,917 | 1,129 → 1,096 |
| works for 2 ms once in ten times: the others | 2,500 | 318 → 310 | 7,324 → 7,444 | 1,212 → 1,203 |

(The quietest quarter of 16 runs of each library; the last row is of 40 pairs of runs with the same requests, for its median lies where half of the requests find the server idle and jumps from run to run. Two loads closer to a full
processor, 50,000 and 65,000 quick requests a second, are left out: others kept the host too busy for them that night.)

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

**2026-12-30** (not released yet; the same machine): an answer of 1 to 4 KiB over HTTP/2 finds room beside its request as well, once there has been one that did not ([why not always](../architecture/engine/workers.md#answering-later)). CPU cycles of both threads, now over before:

| 1.5 KiB | 2 KiB | 3 KiB | 4,000 octets | 128 octets | 128 octets over HTTP/1.1 | the same, pipelined |
|---:|---:|---:|---:|---:|---:|---:|
| **0.89** | **0.83** | **0.80** | **0.73** | 1.00 | 1.01 | 0.99 |

(For the last three the library of before gave 1.00, 1.00 and 1.00 beside itself. The first four are of a program that gives no longer answers; [when a longer one takes some of it back](aspnetcore.md#larger-answers-the-next-version).)

## Answers from the program's memory

**2026-12-30** (not released yet; one core of a Xeon E5-2690 v2, Linux 6.12 in a virtual machine): an answer whose body the program [lends](../guide/server.md#large-answers), beside the same one copied, by one and the same library.
CPU cycles of the server's threads for one answer, lent over copied, in turns that alternate; below 1 the lent one is the cheaper:

| Who answers | | 4 KiB | 8 KiB | 16 KiB | 64 KiB | 256 KiB | 1 MiB |
|---|---|---:|---:|---:|---:|---:|---:|
| the handler | HTTP/1.1 | - | 0.98 | 0.94 | 0.86 | 0.80 | **0.74** |
| | HTTP/2 | 0.84 | | 0.73 | 0.78 | 0.70 | **0.71** |
| | HTTP/1.1 over TLS 1.3 | - | | | 0.94 | | 0.94 |
| | HTTP/2 over TLS 1.3 | | | | 0.93 | | 0.98 |
| | HTTP/3 | | | 0.98 | 0.96 | 0.93 | 0.90 |
| another thread | HTTP/1.1 | 0.94 | | 0.77 | 0.61 | 0.56 | **0.55** |
| | HTTP/2 | 0.54 | | 0.44 | 0.49 | 0.45 | **0.44** |

The body of another thread's answer is copied twice, into what that thread posts to the worker and out of it, and takes a block of the allocator's that one thread asks for and the other gives back. So there the most is saved. Over TLS and HTTP/3 the encryption reads every octet
anyway, and the copy was a small part of what an answer costs.

**When a copy is cheaper, the server copies.** A loan costs a note of 128 octets, a `sendmsg` with two parts where a `send` would do, and that nothing may follow the body before it has left. For 4 KiB over HTTP/1.1 that was 1.04 times the copy's cycles in a handler, and 1.02 to 1.14 for 1.5 to 3 KiB of another thread's whose
copy finds room beside its request. Where a client's next request waits already it was 1.4 times for 32 KiB and 1.2 for 64, for each answer is a send of its own then, and one send takes all that are copied. A dash in the table is such a place; [the call's page](../guide/server.md#large-answers) has the rule.

**What clients that do not read make the server hold.** A hundred that asked for 16 MiB and read nothing yet, in KiB of the server's resident memory for each (`benchmarks/server/memory.py --states slow`; what the kernel holds for them is not in it, nor is the one body that they share):

| | copied | lent |
|---|---:|---:|
| HTTP/1.1 | 16,388 | **0.7** |
| HTTP/2 | 16,338 | **15** |
| HTTP/1.1 over TLS 1.3 | 16,460 | **77** |
| HTTP/2 over TLS 1.3 | 16,341 | **18** |

## The backends

**2026-11-23** (b932500): io_uring as built cost 5.37 µs of server CPU per `h1` request (5.10-5.46 across the three
io_uring processes) against epoll's 4.99, and epoll was the cheapest of the four in every round; pipelined and over
HTTP/2 the two were within the noise. epoll became the default. See [epoll and io_uring](../architecture/engine/backends.md).

**2026-12-29** (b080b2aae, one core of a Xeon E5-2690 v2 under Linux 6.12, 24 starts of each), where a system call takes twelve times as long
as on that machine: io_uring does 0.95 (0.92-0.98) times epoll's `h1` requests in the same processor time, 0.99 (0.97-1.00) pipelined
and 0.97 (0.96-0.98) over HTTP/2.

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
