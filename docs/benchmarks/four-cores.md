# C# and assembly on four cores

What does a .NET program get out of four cores when the HTTP below it is C#, and what when it is assembly? The program stays the same, an ASP.NET Core application or an `HttpClient`, and only what is below it
changes: Kestrel and `SocketsHttpHandler`, which .NET brings, or HttpAsm's server and `HttpAsmHandler`. The measure is requests a second, with the number of cores that each side kept busy for them.

**2026-12-29**, HttpAsm 0.1.0-prerelease1 as nuget.org gives it, .NET 10.0.16, on a Core i9-13900K: the PC on which HttpAsm is written, with Linux in WSL2 under Windows 11, which went on with its own work beside the measurements. Each side had four of
that Linux's processors, and the load or the other end had eight others. The two sides took turns, ten rounds each on four cores (five for the servers over HTTP/3) and five on one. A rate is the median of its rounds. A ratio is the median of the
rounds' own, two measurements one behind the other, with the least and the most beside it. A Xeon of 2013 had been asked the same the night before: [its answers](#the-same-on-a-xeon-of-2013) are further down.

## Servers

| The same application, four cores each | C#: Kestrel | assembly: HttpAsm | | over the rounds | cores busy, both | on one core each |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 454,000 | 1,070,000 | **2.42x** | 1.95-2.72 | 3.6, 4.0 | 101,000, 297,000: 2.94x |
| HTTP/1.1, a JSON answer | 408,000 | 981,000 | **2.45x** | 2.28-3.01 | 3.4, 4.0 | 113,000, 306,000: 2.71x |
| HTTP/2 | 1,090,000 | 3,100,000 | **2.84x** | 2.52-3.30 | 4.0, 3.9 | 279,000, 1,070,000: 3.50x |
| HTTP/1.1, pipelined | 2,620,000 | 3,780,000 | **1.48x** | 1.30-1.77 | 4.0, 4.1 | 721,000, 975,000: 1.35x |

The same in every way that either server can run, and HttpAsm by itself, with a handler in assembly and no .NET:

| Requests a second, four cores | Kestrel | Kestrel, tuned | Kestrel, inline | HttpAsm, its default | HttpAsm, `OffloadToThreadPool` | HttpAsm, `Inlined` | HttpAsm with a handler in assembly, no .NET |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 454,000 | **482,000** | 368,000 | **1,070,000** | 530,000 | 935,000 | 1,470,000 |
| HTTP/1.1, a JSON answer | 408,000 | **415,000** | 324,000 | **981,000** | 505,000 | 736,000 |  |
| HTTP/2 | 1,090,000 | **1,160,000** | 511,000 | 3,100,000 | 1,690,000 | **3,160,000** | 6,950,000 |
| HTTP/1.1, pipelined | 2,620,000 | **2,880,000** | 756,000 | **3,780,000** | 1,680,000 | 3,530,000 | 11,000,000 |

| HTTP/3, four cores each | C#: Kestrel | assembly: HttpAsm's own server | | over the rounds | cores busy, both | on one core each |
|---|---:|---:|---:|---:|---:|---:|
| Requests a second, answers of 128 octets | 189,000 | 2,370,000 | **12.45x** | 9.75-13.03 | 3.6, 3.4 | 75,600, 1,000,000: 13.16x |
| MB a second, answers of 1 MiB | 731 | 5,650 | **7.56x** | 6.93-9.01 | 3.9, 3.8 | 154, 1,880: 12.24x |
| Processor time of a new connection and its one request, µs | 882 | 158 | **5.61x** | 5.06-6.31 | 0.8, 0.1 | 925, 138: 6.09x |

## Clients

| Answers of 128 octets, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 301,000 | 305,000 | 1.02x | 0.81-1.11 | 3.3, 3.5 | 0.94x | 96,100, 122,000: 1.24x |
| HTTP/1.1 over TLS | 189,000 | 284,000 | **1.53x** | 1.30-1.68 | 3.4, 3.5 | 1.46x | 61,400, 98,800: 1.61x |
| HTTP/2 over TLS | 490,000 | 469,000 | 0.99x | 0.64-1.10 | 3.1, 2.6 | 1.14x | 278,000, 349,000: 1.33x |
| HTTP/3 | 198,000 | 283,000 | **1.46x** | 1.08-1.71 | 3.4, 2.1 | 2.38x | 85,300, 280,000: 3.29x |

| Uploads of 1 KiB, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 275,000 | 269,000 | 0.97x | 0.83-1.10 | 3.3, 3.4 | 0.95x | 92,200, 118,000: 1.31x |
| HTTP/1.1 over TLS | 171,000 | 249,000 | **1.46x** | 1.17-1.62 | 3.4, 3.4 | 1.46x | 59,400, 92,800: 1.59x |
| HTTP/2 over TLS | 336,000 | 397,000 | **1.19x** | 0.92-1.65 | 3.3, 2.6 | 1.59x | 174,000, 285,000: 1.64x |
| HTTP/3 | 99,600 | 240,000 | **2.24x** | 2.12-3.04 | 2.8, 1.9 | 3.32x | 55,900, 170,000: 2.70x |

| Answers of 1 MiB, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 3,820 | 4,890 | **1.31x** | 0.93-1.67 | 2.8, 2.8 | 1.35x | 2,520, 2,590: 1.11x |
| HTTP/1.1 over TLS | 3,460 | 3,940 | **1.14x** | 0.69-1.40 | 3.2, 2.9 | 1.26x | 1,140, 1,880: 1.62x |
| HTTP/2 over TLS | 1,100 | 2,360 | **2.19x** | 1.61-2.75 | 2.9, 1.9 | 3.44x | 785, 1,370: 1.70x |
| HTTP/3 | 840 | 646 | 0.73x | 0.57-0.85 | 2.5, 0.8 | 2.43x | 475, 505: 1.06x |

| Uploads of 1 MiB, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 24,300 | 22,500 | 0.95x | 0.80-1.14 | 3.3, 3.5 | 0.89x | 12,900, 10,100: 0.78x |
| HTTP/1.1 over TLS | 7,790 | 10,600 | **1.36x** | 1.24-1.50 | 3.7, 3.7 | 1.36x | 2,110, 3,930: 1.86x |
| HTTP/2 over TLS | 1,370 | 2,960 | **2.16x** | 1.70-2.43 | 2.9, 1.2 | 5.63x | 1,300, 2,840: 2.22x |
| HTTP/3 | 1,000 | 1,820 | **1.84x** | 1.29-2.22 | 1.5, 0.7 | 3.77x | 899, 1,670: 1.91x |

Over HTTP/2 and HTTP/3 either handler keeps one connection to a server. HttpAsm's can have one for each of its workers instead (`Http2ConnectionPerWorker`). .NET's can open another when the first has no stream left (`EnableMultipleHttp2Connections`, `EnableMultipleHttp3Connections`), which 16 requests at a time never bring about. For 1 MiB the
connection decides how many of the cores are used. Three rounds more, on the same machine and day:

| 1 MiB, requests a second on four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler`, one connection | | `HttpAsmHandler`, a connection for each worker | |
|---|---:|---:|---:|---:|---:|
| Answers, HTTP/2 over TLS | 1,320 | 2,610 | **2.02x** | 4,000 | **3.02x** |
| Answers, HTTP/3 | 1,020 | 673 | 0.66x | 2,270 | **2.23x** |
| Uploads, HTTP/2 over TLS | 1,290 | 3,120 | **2.11x** | 5,620 | **4.15x** |
| Uploads, HTTP/3 | 1,120 | 2,100 | **1.87x** | 3,700 | **3.29x** |

## The same on a Xeon of 2013

**2026-12-28 and 29.** Each side had four whole cores of a Xeon E5-2690 v2 to itself (Linux 6.12, a virtual machine whose processors were held to them), and the load or the other end had four or five others. Ten rounds each, but five for the servers over HTTP/3 and for the ways that are nobody's default, and three for a client on one core.

| The same application, four cores each | C#: Kestrel | assembly: HttpAsm | | over the rounds | cores busy, both | on one core each |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 134,000 | 290,000 | **2.03x** | 1.90-2.72 | 3.5, 3.9 | 38,800, 75,500: 1.91x |
| HTTP/1.1, a JSON answer | 132,000 | 284,000 | **2.10x** | 1.45-2.82 | 3.5, 3.9 | 36,100, 70,200: 1.95x |
| HTTP/2 | 579,000 | 1,350,000 | **2.38x** | 2.16-2.81 | 3.9, 3.7 | 161,000, 388,000: 2.39x |
| HTTP/1.1, pipelined | 889,000 | 1,690,000 | **1.87x** | 1.59-2.25 | 3.8, 4.0 | 254,000, 394,000: 1.56x |

| Requests a second, four cores | Kestrel | Kestrel, tuned | Kestrel, inline | HttpAsm, its default | HttpAsm, `OffloadToThreadPool` | HttpAsm, `Inlined` | HttpAsm with a handler in assembly, no .NET |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 134,000 | **148,000** | 84,500 | **290,000** | 198,000 | 203,000 | 300,000 |
| HTTP/1.1, a JSON answer | 132,000 | **142,000** | 77,300 | **284,000** | 163,000 | 181,000 |  |
| HTTP/2 | 579,000 | **593,000** | 163,000 | 1,350,000 | 845,000 | **1,440,000** | 2,020,000 (2.4 cores busy) |
| HTTP/1.1, pipelined | 889,000 | **999,000** | 127,000 | **1,690,000** | 970,000 | 1,350,000 | 3,130,000 |

| HTTP/3, four cores each | C#: Kestrel | assembly: HttpAsm's own server | | over the rounds | cores busy, both | on one core each |
|---|---:|---:|---:|---:|---:|---:|
| Requests a second, answers of 128 octets | 68,800 | 769,000 | **11.12x** | 9.92-11.30 | 3.8, 2.2 | 16,500, 416,000: 25.16x |
| MB a second, answers of 1 MiB | 245 | 1,790 | **7.82x** | 6.93-8.27 | 3.9, 3.4 | 41, 549: 13.36x |
| Processor time of a new connection and its one request, µs | 2,188 | 385 | **5.66x** | 5.57-6.01 | 2.1, 0.4 | 3,538, 350: 10.24x |

| `SocketsHttpHandler` → `HttpAsmHandler`, requests a second on four cores each | HTTP/1.1 | HTTP/1.1 over TLS | HTTP/2 over TLS | HTTP/3 |
|---|---:|---:|---:|---:|
| Answers of 128 octets | 92,300 → 164,000: **1.78x**, on one core 2.21x | 50,000 → 147,000: **2.93x**, on one core 3.39x | 210,000 → 295,000: **1.38x**, on one core 1.14x | 87,200 → 158,000: **1.82x**, on one core 4.30x |
| Uploads of 1 KiB | 82,500 → 132,000: **1.61x**, on one core 2.14x | 47,200 → 125,000: **2.66x**, on one core 3.34x | 133,000 → 178,000: **1.39x**, on one core 1.38x | 42,300 → 105,000: **2.52x**, on one core 5.96x |
| Answers of 1 MiB | 2,540 → 2,080: 0.83x, on one core 0.95x | 1,180 → 1,470: **1.23x**, on one core 1.61x | 340 → 584: **1.74x**, on one core 1.64x | 310 → 326: **1.05x**, on one core 1.36x |
| Uploads of 1 MiB | 9,950 → 10,300: 1.04x, on one core 1.03x | 1,730 → 2,410: **1.39x**, on one core 1.65x | 289 → 564: **1.99x**, on one core 2.38x | 350 → 478: **1.42x**, on one core 1.81x |

## What the figures say

- **The same application answers 1.5 to 2.8 times as many requests.** On the same four cores of the Core i9 HttpAsm's default brings 1.48x to 2.84x what Kestrel does as it comes, and 1.31x to 2.75x what it does
  *tuned*. On the Xeon it is 1.87x to 2.38x, and 1.68x to 2.32x. *Inline* (`UnsafePreferInlineScheduling`) was Kestrel's slowest way in all four rows, on both.
- **Without .NET there is more in the same cores.** With its handler in assembly HttpAsm answers 1,470,000 requests a second over HTTP/1.1, 6,950,000 over HTTP/2 and 11,000,000 pipelined.
- **Over HTTP/3 the two servers are farthest apart.** Kestrel, which is C# over msquic, answers 189,000 requests a second, and HttpAsm's own server 2,370,000. A request takes 1.47 µs of processor time there, and 19.10 with Kestrel. On one core HttpAsm's answers
  1,000,000, 5.3 times what four cores of C# do. HttpAsm's ASP.NET Core server does not speak HTTP/3 yet.
- **`HttpClient` gains the most over TLS and HTTP/3.** On the Core i9 it gets 1.53x as many small answers over HTTP/1.1 with TLS and 1.46x over HTTP/3, 1.46x and 2.24x as many uploads of 1 KiB, and of 1 MiB over HTTP/2 2.19x as many answers and 2.16x as many uploads. In four rows the rounds cannot tell the two apart there: small answers over HTTP/1.1 without TLS (1.02x), uploads of 1 KiB over HTTP/1.1 without TLS (0.97x), uploads of 1 MiB over HTTP/1.1 without TLS (0.95x) and small answers over HTTP/2 (0.99x). On the Xeon HttpAsm's is ahead for small requests in those rows as well, by 1.38x to 1.78x.
- **C# is ahead in three places.** Each has a reason of its own:
  - Answers of 1 MiB over HTTP/3 on four cores of the Core i9 (0.73x): HttpAsm has one connection for a server, and one worker carries it. Neither end was at its limit. That worker was busy for 0.45 of the time and the server's thread for 0.56, each waiting for the other, and under WSL2 each such wait ends with a trip through Windows' hypervisor: with the processors of both ends kept awake it brought 851 answers a second for 650, and .NET's handler 861 for 891. With a connection for each worker (`Http2ConnectionPerWorker`, which is HTTP/3's setting too) HttpAsm brought 2.23x what .NET's handler does, in three rounds more.
  - Uploads of 1 MiB over HTTP/1.1 without TLS on one core of the Core i9 (0.78x): while HttpAsm's worker sends, the threads of .NET's pool have nothing to do. They look for work and give way 10 times an upload before they sleep, on the only core that there is. With that search switched off, a setting of the runtime's for a whole application (`DOTNET_ThreadPool_UnfairSemaphoreSpinLimit=0`), it was 1.00x, and 0.76x as the runtime comes in the same turns.
  - Answers of 1 MiB over HTTP/1.1 without TLS on four cores of the Xeon (0.83x): a worker of HttpAsm's brings such an answer in one piece of 1 MiB, and another thread copies it into `HttpClient`'s own array. .NET's handler reads and copies at most 128 KiB at a time, which stay in the core's own cache, 256 KiB there and 2 MiB on the Core i9. With HttpAsm's the processor had about 35,000 cache misses an answer, with .NET's 23,000.
- **Why small requests over plain HTTP/1.1 gain on the Xeon and not on the Core i9.** HttpAsm's handler hands each request from the program's thread to a worker, and its answer back. Under WSL2 a thread that sleeps on a virtual processor is woken by a trip through Windows' hypervisor, and that eats what the handler saves.
  With the processors of both ends kept awake it got 387,000 small answers a second on the Core i9, and .NET's 306,000; as the scripts come it was 295,000 and 303,000 in the same three turns. On the Xeon waking costs little. There both handlers make 2.9 system calls for such a request and run about as many instructions, 29,000 and 30,000,
  but .NET's takes 1.4 times the cycles, for it waits longer for its next instructions: they come from the memory behind the second-level cache 1,335 times a request, HttpAsm's 361 times. That cache has 256 KiB there, and 2 MiB in each performance core of the Core i9.
- **Where HttpAsm left cores idle, it had one connection.** Over HTTP/2 and HTTP/3 either handler keeps one connection to a server, and in HttpAsm one worker has it, with the TLS or the QUIC in it. On the Core i9 its answers of 1 MiB over HTTP/2, and its uploads of them over HTTP/2 and HTTP/3, were held up by the server, which gives a connection to one thread as well: that thread was busy for 0.98 to 1.00 of the time, and for 0.56 to 0.67 with .NET's handler. So it is at least that much there, and the cores that stayed idle are the application's, or for other servers that it talks to. On the Xeon it was the same for the uploads. With a connection for each worker they have work: 2.2x to 4.1x what .NET's handler does for 1 MiB over HTTP/2 and HTTP/3 (the last of the clients' tables).
- **On one core** HttpAsm's server is ahead by 1.4x to 3.5x under ASP.NET Core, and its handler by 1.24x for small answers over HTTP/1.1, 1.61x with TLS, 1.33x over HTTP/2 and 3.29x over HTTP/3. Over HTTP/3 one core with it gets more done than four with .NET's: 280,000 small answers a second beside 198,000, and 170,000 uploads of 1 KiB beside 99,600.

## A rate belongs to its machine

On the [HTTP page](http.md#whole-servers) HttpAsm's own server answered 907,096 and 1,022,993 HTTP/1.1 requests a second in November, and on the Xeon it answers 300,000. It did not become slower. The first two were measured on the Core i9, the third on a processor of 2013.
On 2026-12-29 the build of the first two ran on both machines, in turns with this version, with `main` as it was that morning, and with the same nginx that had run beside it in November:

| HTTP/1.1, requests a second with four workers | Core i9-13900K, 2026-11-23 | Core i9-13900K, 2026-12-29 | Xeon E5-2690 v2, 2026-12-29 |
|---|---:|---:|---:|
| HttpAsm, the build of 2026-11-23 | 907,096 and 1,022,993 | 1,490,000 | 306,000 |
| HttpAsm 0.1.0-prerelease1 |  | 1,480,000 | 296,000 |
| HttpAsm, `main` on 2026-12-29 (not released yet) |  | 1,520,000 | 313,000 |
| nginx 1.24 | 529,168 | 839,000 | 169,000 |

The same build answers more on the Core i9 today than in November, mostly because the processor runs faster: its performance cores were measured at 2.9 GHz then, and at 4.0 GHz on 2026-12-29. And November's own rates are 5 to 10% too high, for the load generators went by a clock that ran slow ([Conditions](method.md#conditions)).

Beside HttpAsm the load was near its limit on the Xeon. So the next table asks how many requests a build answers in the processor time in which November's answers one, over many starts of each build, with the interval that is right 95 times in a hundred:

| Requests in the same processor time on one core, over those of November's build | HTTP/1.1 | HTTP/1.1, pipelined | HTTP/2 |
|---|---:|---:|---:|
| HttpAsm 0.1.0-prerelease1: the Core i9 | 1.05 (0.96-1.18) | 1.24 (1.13-1.30) | 1.17 (1.12-1.21) |
| the same: the Xeon | 1.00 (0.98-1.02) | 1.20 (1.16-1.26) | 1.16 (1.12-1.21) |
| HttpAsm, `main` on 2026-12-29 (not released yet): the Core i9 | 1.14 (1.01-1.44) | 1.33 (1.27-1.43) | 1.22 (1.19-1.32) |
| the same: the Xeon | 1.17 (1.15-1.19) | 1.33 (1.29-1.37) | 1.25 (1.18-1.35) |

On one core the two machines agree about either build. On four cores of the Core i9 the gain is smaller: for `main` 1.01 over HTTP/1.1, 1.10 pipelined and 1.09 over HTTP/2 ([each server there](http.md#whole-servers)).

Most of what lies between the two machines is below HTTP. On the Xeon 91 to 94% of the processor time of such a request is the Linux kernel's, which receives the request and sends the answer. A system call that does nothing takes 440 to 460 ns there, and 37 ns on the Core i9: the Xeon's kernel has to work around faults of
that processor (Meltdown, MDS) in every one of them, and the newer processor does not have those faults.

So a rate says what one machine does, and a ratio how two programs compare on it. Ratios move with the machine too, but less. For an HTTP/1.1 request of the same application on one core Kestrel takes 2.95 times HttpAsm's processor time on the Core i9, and 1.93 times on the Xeon.

## How it was measured

- **Four processors of a Linux under Windows.** WSL2's Linux has 32 processors, two to a core as it sees them. The measured side had one of each of four cores, whose second ones stayed idle, and the other end one of each of eight more. Whether such a
  processor runs on a performance core of the PC or on an efficiency core is for Windows to say, at every moment. On the Xeon it was four whole cores: `benchmarks/host-pin.sh` held that virtual machine's processors to them, and it had none on their second threads. The other end had eight or ten threads
  of four or five others.
- **A PC in use.** Its other programs kept 9 to 12 of its 32 logical processors busy while what counts was measured (the medians of the reports). A measurement waited while that was 18 or more, and was made again where it had been while it lasted; in the first four of the servers' ten rounds the bound was 15. So the rounds lie further apart than on the Xeon, where
  a measurement waited until others left the measured cores alone.
- **A clock that holds.** The two clocks that a program asks ran a tenth slow in this Linux, so the load generators and the clients' windows went by a third one, which agrees with Windows' own ([Conditions](method.md#conditions)).
- **On one core the other end was kept awake.** With both ends on one PC, whoever is measured wakes the other one's threads, and under WSL2 each wake of one that sleeps is a trip through the hypervisor: 7 to 13 µs, which a peer on another machine never costs. On one core there is one for nearly every small request. So `benchmarks/awake.c` kept
  the other end's processors awake for everything on one core of the Core i9. Without it Kestrel answered 66,600 requests a second and HttpAsm 305,000 over HTTP/1.1 there (4.58x), and .NET's handler got 66,900 small answers and HttpAsm's 60,400 (0.90x). On four cores it made no difference to a comparison, and on the Xeon, whose hypervisor wakes a processor for next to nothing, there was nothing to mend: those figures are as the scripts come.
- **As much to do as there are cores for it.** For a server 256 connections at a time, with 16 requests on each where they are pipelined, and over HTTP/2 64 connections of 32 requests each. For a client 32 small requests
  under way for each core, or four of 1 MiB: 128 and 16 on four cores.
- **C# with what suits it best.** On four cores both handlers had the server's garbage collector, as an ASP.NET Core application has it by default. On the Xeon it suited .NET's handler, which got 2 to 13 % more done with it than with the workstation's, a console application's, in three of the four rows that were asked, and not HttpAsm's, which got 6 to 11 % less done in three.
  Kestrel ran three ways: as it comes; *tuned*, with the settings of .NET's own TechEmpower entry, which are one of its transport's and three of the runtime's; and *inline*, the application on the thread that reads the
  socket. Over HTTP/3 each server had the load that suits it. HttpAsm's got small requests over 32 connections, 32 on each, and Kestrel over 4, for it answers fewer over many more; on one core that was 16, and for Kestrel 1 on the Core i9 and 2 on the Xeon. Kestrel's are the best of those that were tried on each machine. Answers of 1 MiB came over 16 connections, two on each, and on one core over 4. New connections came at 1,000 a second, and at 200 on one core: at 2,000 a second Kestrel lost 1,802 of 8,000 on the Xeon.
- **What C# stands on.** .NET leaves TLS to OpenSSL and QUIC to msquic (here 2.6.5), both written in C. Its HTTP is C#. HttpAsm's HTTP, TLS and QUIC are all assembly, and what joins them to .NET is C#.
- **Warm first.** .NET compiles a method again once it was called often, beside the requests. The servers ran through all rounds of a pass. Every one of the clients' measurements is a process of its own, which had the same load before its
  window: for six seconds on four cores, for eight on one. On one core of the Xeon .NET's handler over HTTP/1.1 with TLS brought 8,100 answers a second behind two seconds, 12,400 behind five and 12,500 behind twenty.
- **What people get:** the packages of nuget.org, and not the source tree.

The same question, on a Linux machine with .NET's SDK, wrk, h2load and a C compiler, from the repository's root: the first two commands build the library and the handler in assembly, and the two .NET programs on the packages.

```sh
dotnet build samples/Hello/Hello.asmproj -c Release
for program in aspnetcore/App httpclient/Client; do dotnet build benchmarks/$program -c Release -p:HttpAsmPackages=0.1.0-prerelease1; done
SERVER_CPUS=0-3 CLIENT_CPUS=4-13 SERVERS="httpasm kestrel-minimal aspnet-ring-minimal" benchmarks/aspnetcore/aspnetcore.sh 4
TLS=on TIMES=4 WORKERS=4 SERVER_GC=on CLIENT_CPU=0-3 SERVER_CPUS=4-13 SERVER_WORKERS=10 KINDS="sockets workers" \
  SCENARIOS="small large small-upload upload" bash benchmarks/httpclient/httpclient.sh 5
```
