# C# and assembly on four cores

What does a .NET program get out of four cores when the HTTP below it is C#, and what when it is assembly? The program stays the same, an ASP.NET Core application or an `HttpClient`, and only what is below it
changes: Kestrel and `SocketsHttpHandler`, which .NET brings, or HttpAsm's server and `HttpAsmHandler`. The measure is requests a second, with the number of cores that each side kept busy for them.

**2026-12-28 and 29**, HttpAsm 0.1.0-prerelease1 as nuget.org gives it, .NET 10.0.16. Each side had four whole cores of a Xeon E5-2690 v2 to itself (Linux 6.12, a virtual machine whose processors were held to them), and the
load or the other end had four or five others. The two sides took turns, ten rounds each, but five for the servers over HTTP/3 and for the ways that are nobody's default, and three for a client on one core. A rate is the median of its rounds. A ratio is the median of the rounds' own, two measurements one behind the other, with the least and
the most beside it.

## Servers

| The same application, four cores each | C#: Kestrel | assembly: HttpAsm | | over the rounds | cores busy, both | on one core each |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 134,000 | 290,000 | **2.03x** | 1.90-2.72 | 3.5, 3.9 | 38,800, 75,500: 1.91x |
| HTTP/1.1, a JSON answer | 132,000 | 284,000 | **2.10x** | 1.45-2.82 | 3.5, 3.9 | 36,100, 70,200: 1.95x |
| HTTP/2 | 579,000 | 1,350,000 | **2.38x** | 2.16-2.81 | 3.9, 3.7 | 161,000, 388,000: 2.39x |
| HTTP/1.1, pipelined | 889,000 | 1,690,000 | **1.87x** | 1.59-2.25 | 3.8, 4.0 | 254,000, 394,000: 1.56x |

The same in every way that either server can run, and HttpAsm by itself, with a handler in assembly and no .NET:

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

## Clients

| Answers of 128 octets, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 92,300 | 164,000 | **1.78x** | 1.68-2.03 | 3.6, 3.6 | 1.77x | 22,600, 49,800: 2.21x |
| HTTP/1.1 over TLS | 50,000 | 147,000 | **2.93x** | 2.84-3.10 | 3.7, 3.7 | 2.99x | 13,000, 43,900: 3.39x |
| HTTP/2 over TLS | 210,000 | 295,000 | **1.38x** | 0.88-2.68 | 3.2, 3.2 | 1.45x | 89,100, 102,000: 1.14x |
| HTTP/3 | 87,200 | 158,000 | **1.82x** | 1.32-1.95 | 3.7, 2.1 | 3.12x | 18,900, 81,100: 4.30x |

| Uploads of 1 KiB, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 82,500 | 132,000 | **1.61x** | 1.51-1.64 | 3.6, 3.5 | 1.62x | 20,700, 44,300: 2.14x |
| HTTP/1.1 over TLS | 47,200 | 125,000 | **2.66x** | 2.63-2.72 | 3.8, 3.6 | 2.77x | 11,300, 37,700: 3.34x |
| HTTP/2 over TLS | 133,000 | 178,000 | **1.39x** | 1.12-1.91 | 3.6, 2.5 | 2.04x | 57,900, 81,000: 1.38x |
| HTTP/3 | 42,300 | 105,000 | **2.52x** | 2.16-2.84 | 2.8, 2.0 | 3.61x | 9,710, 53,000: 5.96x |

| Answers of 1 MiB, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 2,540 | 2,080 | 0.83x | 0.75-0.92 | 3.4, 3.0 | 0.95x | 1,020, 897: 0.95x |
| HTTP/1.1 over TLS | 1,180 | 1,470 | **1.23x** | 1.13-1.40 | 3.7, 3.3 | 1.37x | 340, 548: 1.61x |
| HTTP/2 over TLS | 340 | 584 | **1.74x** | 1.51-1.91 | 2.9, 1.6 | 3.16x | 246, 431: 1.64x |
| HTTP/3 | 310 | 326 | **1.05x** | 0.64-1.20 | 2.1, 1.0 | 2.19x | 233, 315: 1.36x |

| Uploads of 1 MiB, four cores each | C#: `SocketsHttpHandler` | assembly: `HttpAsmHandler` | | over the rounds | cores busy, both | processor time, theirs over ours | on one core each |
|---|---:|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 9,950 | 10,300 | 1.04x | 1.01-1.28 | 3.6, 3.7 | 1.01x | 2,820, 2,950: 1.03x |
| HTTP/1.1 over TLS | 1,730 | 2,410 | **1.39x** | 1.21-1.47 | 3.9, 3.6 | 1.54x | 419, 709: 1.65x |
| HTTP/2 over TLS | 289 | 564 | **1.99x** | 1.45-3.29 | 2.9, 0.9 | 5.86x | 260, 646: 2.38x |
| HTTP/3 | 350 | 478 | **1.42x** | 1.13-1.89 | 1.3, 0.9 | 2.15x | 303, 548: 1.81x |

## What the figures say

- **The same application answers about twice as many requests.** On the same four cores HttpAsm's default brings 1.9 to 2.4 times what Kestrel does as it comes, and 1.7 to 2.3 times what it does
  *tuned*. *Inline* (`UnsafePreferInlineScheduling`) was Kestrel's slowest way in all four rows.
- **Without .NET there is more in the same cores.** With its handler in assembly HttpAsm answers 3,130,000 pipelined requests a second, and 2,020,000 over HTTP/2, for which it kept 2.4 of the four cores busy: the load
  generator was at its limit there, and not the server.
- **Over HTTP/3 the two are farthest apart.** On four cores Kestrel, which is C# over msquic, answers 68,800 requests a second, and HttpAsm's own server 769,000 with 2.2 of them busy, for the load brought no more. A request takes 2.89 µs of processor time there, and 55.94 with Kestrel. On one core it is 16,500
  and 416,000: one core of assembly answers six times what four of C# do. HttpAsm's ASP.NET Core server does not speak HTTP/3 yet.
- **`HttpClient` gets 1.4 to 2.9 times as many small answers,** by the protocol, and 1.4 to 2.7 times as many of its uploads of 1 KiB done.
- **In one row C# is ahead:** answers of 1 MiB over HTTP/1.1 without TLS, 2,540 a second against 2,080. A worker of HttpAsm's brings such an answer in one piece of 1 MiB, and another thread copies it into `HttpClient`'s own array. .NET's handler reads and copies at most 128 KiB at a time, which stay in the core's own cache. With HttpAsm's the processor had about 35,000 cache misses an answer, with .NET's 23,000. On one core of two newer machines, with 2 MiB of that cache in each core instead of 256 KiB, .NET's handler is the one that takes more processor time for such an answer, [1.19 and 1.24 times](httpclient.md) as much.
- **Where HttpAsm left cores idle, it had one connection.** Over HTTP/2 and HTTP/3 either handler keeps one connection to a server, and in HttpAsm one worker has it, with the TLS or the QUIC in it. Uploads of 1 MiB over HTTP/3 kept 0.9 cores busy, and
  .NET's 1.3. The rest is the application's, and what a program with several servers to talk to can still use. For HttpAsm's uploads of 1 MiB over HTTP/2 and HTTP/3 the server was at its limit, for it gives a connection to one thread as well (busy for 0.99 and 1.00 of the time, 0.67 and 0.77 with .NET's handler): there it is at least that much.
- **One core of assembly beside four of C#:** of uploads of 1 KiB over HTTP/3 `HttpAsmHandler` gets 53,000 a second done on one core, .NET's handler 42,300 on four. Of small answers over HTTP/3 it is 81,100 on one core and 87,200 on four, over
  HTTP/1.1 with TLS 43,900 and 50,000.
- **On one core** the same side is ahead in every row (the last column), by more over HTTP/3 (4.30x on small answers) and over HTTP/1.1 with TLS (3.39x), by less over HTTP/2 (1.14x).

## A rate belongs to its machine

On the [HTTP page](http.md#whole-servers) HttpAsm's own server answers 907,096 and 1,022,993 HTTP/1.1 requests a second with four workers, and in the second table above 300,000. It did not become slower. The first two were measured on a Core i9-13900K of 2022, the third on a Xeon of 2013.
On 2026-12-29 the build of the first two ran on that Xeon as well, in turns with this version, with `main` as it was that morning, and with the same nginx that had run beside it in November:

| HTTP/1.1, requests a second with four workers | Core i9-13900K, 2026-11-23 | Xeon E5-2690 v2, 2026-12-29 |
|---|---:|---:|
| HttpAsm, the build of 2026-11-23 | 907,096, 1,022,993 | 306,000 |
| HttpAsm 0.1.0-prerelease1 | | 296,000 |
| HttpAsm, `main` on 2026-12-29 (not released yet) | | 313,000 |
| nginx 1.24 | 529,168 | 169,000 |

Beside HttpAsm the load was near its limit there. On one core it is not, and so the next table is from one core, over many starts of each build. It says how many requests a build answers in the processor time in which November's answers one, with the interval that is right 95 times in a hundred:

| One core of the Xeon | HTTP/1.1 | HTTP/1.1, pipelined | HTTP/2 |
|---|---:|---:|---:|
| HttpAsm 0.1.0-prerelease1 | 1.00 (0.98-1.02) | 1.20 (1.16-1.26) | 1.16 (1.12-1.21) |
| HttpAsm, `main` on 2026-12-29 (not released yet) | 1.17 (1.15-1.19) | 1.33 (1.29-1.37) | 1.25 (1.18-1.35) |

Most of what lies between the two machines is below HTTP. On the Xeon 91 to 94% of the processor time of such a request is the Linux kernel's, which receives the request and sends the answer. A system call that does nothing takes 440 to 460 ns there, and 37 ns on the Core i9: the Xeon's kernel has to work around faults of
that processor (Meltdown, MDS) in every one of them, and the newer processor does not have those faults.

So a rate says what one machine does, and a ratio how two programs compare on it. Ratios move with the machine too, but less. For an HTTP/1.1 request of the same application on one core Kestrel took 3.07 times HttpAsm's processor time [on the Core i9](aspnetcore.md) (2026-12-05, an earlier build), and on this Xeon it takes 1.93 times as much.

## How it was measured

- **Four cores, and not four processors of a virtual machine.** Those are threads of its host's, which puts two of them on one core when it likes. `benchmarks/host-pin.sh` held this machine's: four to four
  whole cores, whose second threads the machine had no processor on, for the side that was measured, and eight or ten more to the threads of four or five other cores, for the load or for the handlers' server.
- **As much to do as there are cores for it.** For a server 256 connections at a time, with 16 requests on each where they are pipelined, and over HTTP/2 64 connections of 32 requests each. For a client 32 small requests
  under way for each core, or four of 1 MiB: 128 and 16 on four cores.
- **C# with what suits it best.** On four cores both handlers had the server's garbage collector, as an ASP.NET Core application has it by default. It suits .NET's handler, which got 2 to 13 % more done with it than with the workstation's, a console application's, in three of the four rows that were asked, and not HttpAsm's, which got 6 to 11 % less done in three.
  Kestrel ran three ways: as it comes; *tuned*, with the settings of .NET's own TechEmpower entry, which are one of its transport's and three of the runtime's; and *inline*, the application on the thread that reads the
  socket. Over HTTP/3 each server had the load that suits it. HttpAsm's got small requests over 32 connections, 32 on each, and Kestrel over 4, for it answers fewer over more; on one core that was 16 and 2. Answers of 1 MiB came over 16 connections, two on each, and on one core over 4. New connections came at 1,000 a second, and at 200 on one core: at 2,000 a second Kestrel lost 1,802 of 8,000.
- **What C# stands on.** .NET leaves TLS to OpenSSL and QUIC to msquic (here 2.6.5), both written in C. Its HTTP is C#. HttpAsm's HTTP, TLS and QUIC are all assembly, and what joins them to .NET is C#.
- **Warm first.** .NET compiles a method again once it was called often, beside the requests. The servers ran through all rounds. Every one of the clients' measurements is a process of its own, which had the same load before its
  window: for six seconds on four cores, for eight on one. There .NET's handler over HTTP/1.1 with TLS brought 8,100 answers a second behind two seconds, 12,400 behind five and 12,500 behind twenty.
- **Nobody else.** Others use this machine and its host. A measurement waited until they left the measured cores alone, and was made again where they had not while it lasted.
- **What people get:** the packages of nuget.org, and not the source tree.

The same question, on a Linux machine with .NET's SDK, wrk, h2load and a C compiler, from the repository's root: the first two commands build the library and the handler in assembly, and the two .NET programs on the packages.

```sh
dotnet build samples/Hello/Hello.asmproj -c Release
for program in aspnetcore/App httpclient/Client; do dotnet build benchmarks/$program -c Release -p:HttpAsmPackages=0.1.0-prerelease1; done
SERVER_CPUS=0-3 CLIENT_CPUS=4-13 SERVERS="httpasm kestrel-minimal aspnet-ring-minimal" benchmarks/aspnetcore/aspnetcore.sh 4
TLS=on TIMES=4 WORKERS=4 SERVER_GC=on CLIENT_CPU=0-3 SERVER_CPUS=4-13 SERVER_WORKERS=10 KINDS="sockets workers" \
  SCENARIOS="small large small-upload upload" bash benchmarks/httpclient/httpclient.sh 5
```
