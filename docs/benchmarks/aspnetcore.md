# The ASP.NET Core server

HttpAsm's ASP.NET Core server against Kestrel, on one core, the same minimal app on both. The measure is
the CPU per request; the comparison is paired - the median of the round-by-round ratios, Kestrel's CPU over HttpAsm's.
Above 1, HttpAsm's server is the cheaper. Two machines have run it: compare within one table, never across them. Each table is of one start of each server, and a start moves
what a request costs a .NET server by up to a tenth either way for as long as it lives (twelve starts of two equal builds, 2026-12-29): what lies closer together than that is level.

## A Core i9-13900K, 2026-12-29

The packages of 0.1.0-prerelease1 as nuget.org gives them, under WSL2 (Linux 5.15, ASP.NET Core 10.0.16) on a PC in use, on one core; five interleaved rounds of 4 s, the load's processors kept awake ([why](method.md#conditions)):

| Scenario | Kestrel | rings, the taker (`SinglethreadDecoupled`, the default) | rings, the thread pool (`OffloadToThreadPool`) | `Inlined` |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 9.44 µs | 3.20 µs, **2.95x** | 5.09 µs, 1.91x | 3.91 µs, 2.38x |
| HTTP/1.1, a JSON answer | 8.84 µs | 3.26 µs, **2.72x** | 6.46 µs, 1.58x | 4.66 µs, 1.85x |
| HTTP/2 | 3.68 µs | 0.956 µs, 3.54x | 3.11 µs, 1.09x | 0.926 µs, **3.66x** |
| HTTP/1.1, pipelined | 1.48 µs | 1.08 µs, 1.36x | 2.53 µs, 0.62x | 0.932 µs, **1.60x** |

On four of its cores, with a worker on each, ten rounds (requests a second, and Kestrel's other settings: [C# and assembly on four cores](four-cores.md)):

| Scenario | Kestrel | rings, the taker (`SinglethreadDecoupled`, the default) | rings, the thread pool (`OffloadToThreadPool`) | `Inlined` |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 7.68 µs | 3.75 µs, **2.14x** | 7.39 µs, 1.07x | 4.32 µs, 1.86x |
| HTTP/1.1, a JSON answer | 8.32 µs | 4.09 µs, **2.12x** | 7.75 µs, 1.09x | 5.12 µs, 1.69x |
| HTTP/2 | 3.64 µs | 1.26 µs, **2.87x** | 2.37 µs, 1.54x | 1.28 µs, 2.85x |
| HTTP/1.1, pipelined | 1.52 µs | 1.07 µs, **1.45x** | 2.47 µs, 0.64x | 1.17 µs, 1.37x |

Pipelined requests with `OffloadToThreadPool` take 1.6 times Kestrel's CPU here, on one core and on four. On the Xeon the two are level there (1.05x on one core, 0.97x on four). Everywhere else each of the three models costs less than Kestrel, on both machines.

## A Xeon E5-2690 v2, 2026-12-29: the next version

Linux 6.12 in a virtual machine, ASP.NET Core 10.0.16, HttpAsm 07239a78 (not released yet), six interleaved rounds of 3 s:

| Scenario | Kestrel | rings, the taker (`SinglethreadDecoupled`, the default) | rings, the thread pool (`OffloadToThreadPool`) | `Inlined` |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 25.5 µs | 13.8 µs, 1.85x | 15.6 µs, 1.62x | 13.6 µs, **1.86x** |
| HTTP/1.1, a JSON answer | 27.7 µs | 13.7 µs, 2.01x | 16.3 µs, 1.71x | 13.6 µs, **2.05x** |
| HTTP/2 | 7.27 µs | 2.62 µs, 2.75x | 4.32 µs, 1.66x | 2.56 µs, **2.85x** |
| HTTP/1.1, pipelined | 4.66 µs | 2.55 µs, 1.81x | 4.37 µs, 1.06x | 2.23 µs, **2.08x** |

`Inlined` hands nothing over to another thread, and cost more than the rings all the same until then: 1.52 times the cycles over HTTP/1.1, 1.66 times for a JSON answer, over twelve starts of each. It had read, served and sent for one connection after the other, so the kernel's memory and the application's
put each other out of the caches with every request. Now it does each of the three for several connections in a row, as the rings had done by their nature, and takes 1.02 to 1.19 times their cycles ([what a turn's order is worth](http.md#what-a-turns-order-is-worth)). The rings cost what they did: over twelve starts 1.00 (1.00 to 1.01) of the cycles over HTTP/1.1, 1.00 (1.00 to 1.01) for a JSON answer, 1.00 (0.97 to 1.04) pipelined and 1.01 (0.99 to 1.03) over HTTP/2.

The table is from before each request got an `HttpContext` of its own ([what an app finds](../guide/aspnetcore.md#what-an-app-finds)). That takes 1.03 (1.01 to 1.04) times the cycles over HTTP/2 and 1.04 (1.02 to 1.07) pipelined in the default model, over 36 starts of both servers, and nothing that shows over HTTP/1.1 (1.01, 1.00 to 1.02) or for a JSON answer
(0.99, 0.99 to 1.00), over twelve; in `Inlined` between 0.96 and 1.01.

## Over HTTPS and HTTP/3: the next version

**2027-01-01** (not released yet; HttpAsm 3b3902a5 on the Xeon of the sections around this one, ASP.NET Core 10.0.16; `benchmarks/aspnetcore/starts.py`): the default model beside Kestrel, each server on one processor and started twelve times, TLS 1.3 with a certificate on P-256. Kestrel's CPU cycles for one request over this server's, with the interval that is right 95 times
in a hundred, and the least and the most that a single start said:

| | Kestrel's cycles over HttpAsm's | 95 times in a hundred | a single start |
|---|---:|---:|---:|
| HTTP/1.1 | **1.89** | 1.84 to 1.95 | 1.78, 2.16 |
| HTTP/2 | **2.43** | 2.31 to 2.55 | 2.10, 2.84 |
| HTTP/1.1 over HTTPS | **3.58** | 3.40 to 3.79 | 3.18, 4.63 |
| HTTP/2 over HTTPS | **4.31** | 4.22 to 4.42 | 4.08, 4.76 |
| HTTP/3 | **13.3** | 12.0 to 14.9 | 9.6, 16.9 |
| a visit over HTTPS: a handshake, one request of HTTP/1.1, and gone | **3.73** | 3.66 to 3.80 | 3.56, 3.98 |
| a visit over HTTP/3 | **3.65** | 3.60 to 3.72 | 3.53, 3.89 |

HTTPS adds some 111,000 cycles to a request of HTTP/1.1 on Kestrel and some 8,700 here; over HTTP/2 some 17,000 there, and here too few to tell from nothing.

Kestrel's HTTP/3 stands on .NET's libmsquic, and a request costs it least over few connections, so the table has four with 32 requests on each. Over one, two and eight connections it takes 5.6, 9.0 and 12.3 times the cycles (three starts).

## Larger answers: the next version

**2026-12-30** (not released yet; the Xeon of the two sections around this one, ASP.NET Core 10.0.16; `benchmarks/aspnetcore/starts.py`): the server gathers an application's answer until it is complete. It then copied it twice, on the thread that answered and on the connection's worker; from 1 KiB on it sends it
[from where it lies](../architecture/engine/workers.md#lent-answers) now. CPU cycles of the server's threads for one answer, now over before, with the interval that is right 95 times in a hundred (8 starts of both servers for the default model, 3 for the others):

| | 16 KiB | 64 KiB | 1 MiB |
|---|---:|---:|---:|
| HTTP/2, the default model | 0.38 (0.37 to 0.39) | 0.70 (0.69 to 0.70) | 0.45 (0.44 to 0.46) |
| HTTP/1.1, the default model | 0.91 (0.90 to 0.92) | 0.87 (0.86 to 0.88) | 0.40 (0.39 to 0.41) |
| HTTP/2, `Inlined` | | 0.86 (0.86 to 0.87) | 0.99 (0.89 to 1.09) |
| HTTP/1.1, `Inlined` | | 0.85 (0.82 to 0.88) | 0.82 (0.81 to 0.84) |
| HTTP/2, `OffloadToThreadPool` | | 0.76 (0.65 to 0.89) | 0.41 (0.35 to 0.47) |
| HTTP/1.1, `OffloadToThreadPool` | | 0.83 (0.75 to 0.93) | 0.36 (0.35 to 0.37) |

**Answers of 2 to 4 KB over HTTP/2 cost less for another reason.** Such an answer had been a block of the allocator's, which one thread takes and another frees. glibc gives the free end of a heap back to the kernel as soon as it is longer than 128 KiB, and gets it again a page fault at a time. Once the process has freed a longer block, as that of an answer of 1 MiB
was, it waits until twice that block's length is free ([`mallopt(3)`](https://man7.org/linux/man-pages/man3/mallopt.3.html), `M_MMAP_THRESHOLD`). So what is saved goes by how many of these answers are under way at once, and by whether there was a large one before. In the default model, over six starts of both servers:

| Under way at once | | Page faults an answer, before | 2 KB | 4,000 octets |
|---:|---|---:|---:|---:|
| 512 | from the server's start | 0.31 and 0.74 | 0.61 (0.50 to 0.74) | 0.47 (0.40 to 0.57) |
| 512 | behind one answer of 1 MiB | none | 0.94 (0.87 to 1.01) | 0.94 (0.89 to 1.00) |
| 2,048 | from the server's start | 0.41 and 0.79 | 0.59 (0.53 to 0.67) | 0.52 (0.46 to 0.58) |
| 2,048 | behind one answer of 1 MiB | 0.33 and 0.62 | 0.65 (0.57 to 0.73) | 0.62 (0.56 to 0.69) |

Now no more than one answer in a hundred meets a page fault.

A list as JSON, which the serializer writes piece by piece, in the default model, with 512 under way at once and behind answers of 1 MiB: 75 messages, 2 KB, 1.03 (0.99 to 1.07) over HTTP/2; 200, 5.6 KB, 1.01 (1.00 to 1.03), and 0.99 (0.98 to 1.00) over HTTP/1.1; 600, 17 KB, 0.97 (0.95 to 0.99). Answers too short for it cost what they did, over 24 starts:
1.02 (1.01 to 1.04) over HTTP/2, 1.01 (1.00 to 1.03) over HTTP/1.1, 0.99 (0.98 to 1.01) for a JSON answer and 1.00 (0.98 to 1.03) pipelined. (The first is a draw of another kind: where a build's functions happen to lie decides how many of them the processor's instruction cache can keep. Ten builds of either version, with gaps of random length
between their files, cost 1.01 (0.99 to 1.03) over HTTP/2, and builds of one and the same version lay 3 to 4% apart.)

Beside Kestrel, the default model, Kestrel's cycles over this server's (3 starts of both):

| | 2 KB | 16 KiB | 64 KiB | 1 MiB | a list of 200 as JSON |
|---|---:|---:|---:|---:|---:|
| HTTP/2 | 2.05 | 3.34 | 3.23 | 2.16 | 1.45 |
| HTTP/1.1 | | 1.80 | 1.85 | 1.52 | 1.52 |

## A Xeon E5-2690 v2, 2026-12-28

The packages of 0.1.0-prerelease1 as nuget.org gives them, on one whole core of a virtual machine (Linux 6.12, ASP.NET Core 10.0.16), ten interleaved rounds of 4 s for Kestrel and the default model, five for the other two (all of these, and half of the ten, in the night to the 29th):

| Scenario | Kestrel | rings, the taker (`SinglethreadDecoupled`, the default) | rings, the thread pool (`OffloadToThreadPool`) | `Inlined` |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 25.7 µs | 13.1 µs, **1.93x** | 14.8 µs, 1.73x | 19.8 µs, 1.27x |
| HTTP/1.1, a JSON answer | 27.8 µs | 14.1 µs, **1.98x** | 16.0 µs, 1.77x | 24.9 µs, 1.15x |
| HTTP/2 | 6.29 µs | 2.61 µs, **2.38x** | 3.63 µs, 1.66x | 2.76 µs, 2.28x |
| HTTP/1.1, pipelined | 4.03 µs | 2.58 µs, **1.58x** | 3.79 µs, 1.05x | 2.77 µs, 1.43x |

The same machine and .NET some hours before, HttpAsm 9ab490e6, which lacks that version's last mend, five interleaved rounds of 3 s:

| Scenario | Kestrel | rings, the taker (`SinglethreadDecoupled`, the default) | rings, the thread pool (`OffloadToThreadPool`) | `Inlined` |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 30.6 µs | 14.6 µs, **1.85x** | 16.4 µs, 1.61x | 24.3 µs, 1.24x |
| HTTP/1.1, a JSON answer | 29.5 µs | 14.6 µs, **1.98x** | 17.7 µs, 1.69x | 26.8 µs, 1.11x |
| HTTP/2 | 6.41 µs | 2.44 µs, **2.64x** | 3.48 µs, 1.89x | 2.92 µs, 2.28x |
| HTTP/1.1, pipelined | 4.56 µs | 2.29 µs, **1.92x** | 3.36 µs, 1.26x | 2.90 µs, 1.54x |

The same app on the server as it was before that day's work (55acc847f) and on this one, measured side by side: CPU µs a request, before → after, and the median of the paired ratios:

| Scenario | rings, the taker | rings, the thread pool | `Inlined` | requests/s with the taker, before → after |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 19.6 → 14.6, **1.25x** | 19.9 → 16.4, 1.13x | 27.6 → 24.3, 1.20x | 50,885 → 68,759 |
| HTTP/1.1, a JSON answer | 18.5 → 14.6, **1.27x** | 19.6 → 17.7, 1.16x | 27.8 → 26.8, 1.04x | 53,401 → 67,609 |
| HTTP/2 | 5.23 → 2.44, **1.89x** | 4.29 → 3.48, 1.26x | 4.37 → 2.92, 1.60x | 193,752 → 415,976 |
| HTTP/1.1, pipelined | 15.9 → 2.29, **7.03x** | 18.2 → 3.36, 5.43x | 4.47 → 2.90, 1.58x | 64,053 → 445,802 |

Three things made that:

- **What the server makes for a request, it makes when the app asks for it,** and keeps it where the next one needs the same: a header's string, the target's path, the field records of an answer like the last one. That had been the larger part of a request
  over HTTP/2: 2.8 µs, where the library took 1.1 and the app by itself half a µs.
- **Requests that a client pipelines go to the app together,** as far as HTTP lets a server work on them side by side ([Pipelining](../architecture/http/http1.md#the-connection)). One at a time each had been a trip between two threads, and pipelining the rings' weak side.
- **A short answer lies in the memory that its request has left** ([Answering later](../architecture/engine/workers.md#answering-later)). A block that one thread allocates and another frees had cost a ninth of a request.

On four processors, with a worker on each (four rounds; with these held to four whole cores of the machine, and beside Kestrel's other settings: [C# and assembly on four cores](four-cores.md)):

| Scenario | Kestrel | rings, the taker | rings, the thread pool | `Inlined` | requests/s, Kestrel | with the taker |
|---|---:|---:|---:|---:|---:|---:|
| HTTP/1.1 | 27.4 µs | 15.1 µs, **1.86x** | 19.9 µs, 1.39x | 20.1 µs, 1.37x | 140,521 | 261,349 |
| HTTP/1.1, a JSON answer | 31.3 µs | 16.1 µs, **1.89x** | 19.6 µs, 1.59x | 23.3 µs, 1.34x | 119,876 | 243,590 |
| HTTP/2 | 7.33 µs | 2.81 µs, **2.63x** | 4.67 µs, 1.60x | 2.85 µs, 2.58x | 551,578 | 1,432,320 |
| HTTP/1.1, pipelined | 4.25 µs | 2.42 µs, **1.77x** | 4.36 µs, 0.97x | 2.84 µs, 1.50x | 951,944 | 1,686,428 |

## A Xeon E5-2690 v2, 2026-12-27

Linux 6.12 in a virtual machine, ASP.NET Core 10.0.16, HttpAsm 2e11609d, five interleaved rounds of 4 s:

| Scenario | Kestrel | rings, the taker (`SinglethreadDecoupled`, the default) | rings, the thread pool (`OffloadToThreadPool`) | `Inlined` |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 26.0 µs | 17.6 µs, **1.52x** | 19.6 µs, 1.34x | 25.7 µs, 1.03x |
| HTTP/1.1, a JSON answer | 28.3 µs | 18.4 µs, **1.57x** | 19.7 µs, 1.45x | 28.2 µs, 1.01x |
| HTTP/2 | 6.36 µs | 4.67 µs, **1.40x** | 4.11 µs, 1.56x | 4.42 µs, 1.44x |
| HTTP/1.1, pipelined | 4.20 µs | 16.7 µs, **0.25x** | 16.9 µs, 0.25x | 4.47 µs, 0.93x |

The first run (below) had the rings lose over HTTP/2 too. Every answer had cost a system call of its own there, and one more to
wake the worker. Since 2026-12-27 the worker takes all answers that are there and sends a connection's together, and a worker that was woken already
is left alone ([Answering later](../architecture/engine/workers.md#answering-later)). The same app and server on the library before that and on the one after,
measured side by side:

| Over HTTP/2 | before, CPU µs/request | after | before / after (paired) | requests/s, before → after |
|---|---:|---:|---:|---:|
| rings, the taker | 11.31 | 4.67 | **2.42x** | 89,311 → 215,007 |
| rings, the thread pool | 11.97 | 4.11 | **2.98x** | 84,352 → 246,562 |
| `Inlined` | 4.37 | 4.42 | 0.98x | 230,488 → 228,784 |

On four processors, with a worker on each, the same holds (four rounds):

| Over HTTP/2, four processors | before, CPU µs/request | after | before / after (paired) | requests/s, before → after | Kestrel (6.81 µs) / after |
|---|---:|---:|---:|---:|---:|
| rings, the taker | 12.04 | 4.82 | **2.49x** | 333,175 → 791,298 | 1.42x |
| rings, the thread pool | 13.30 | 5.55 | **2.35x** | 291,247 → 696,076 | 1.24x |

Over HTTP/1.1 one request at a time was under way on a connection, so there was nothing to put together: 0.96x to 1.06x in all its
scenarios, on one processor and on four. That was also why pipelining was the rings' weak side: each request of a pipeline waited for the answer to the one before it, and
each answer was a trip between two threads. Since the next day it no longer is (above).

## An i9-13900K, 2026-12-05

### How much of Kestrel is the server

| Scenario | Kestrel, CPU µs/request | the app alone | Kestrel's share | HttpAsm's network side + the app alone |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 23.274 | 0.375 | 22.899 (98%) | 5.456 |
| HTTP/1.1, pipelined | 2.857 | 0.375 | 2.482 (87%) | 0.928 |
| HTTP/2 | 4.003 | 0.375 | 3.628 (91%) | 1.313 |
| HTTP/1.1, a JSON answer | 24.595 | 0.849 | 23.746 (97%) | 5.930 |

The last column is the best HttpAsm's server could cost: its network side plus the app alone, before any hand-off.

### The execution models

| Scenario | Model | CPU µs/request | Kestrel / it | above the best possible |
|---|---|---:|---:|---:|
| HTTP/1.1 | rings, the taker (`SinglethreadDecoupled`, the default) | 7.941 | **3.07x** | +2.485 |
| HTTP/1.1 | rings, the thread pool (`OffloadToThreadPool`) | 9.659 | 2.57x | +4.203 |
| HTTP/1.1 | `Inlined` | 9.188 | 2.67x | +3.732 |
| HTTP/1.1, JSON | rings, the taker | 8.727 | 3.20x | +2.797 |
| HTTP/1.1, JSON | `Inlined` | 8.321 | 3.09x | +2.391 |
| HTTP/2 | rings, the taker | 4.958 | **0.88x** | +3.645 |
| HTTP/2 | `Inlined` | 2.335 | 1.69x | +1.022 |
| HTTP/1.1, pipelined | rings, the taker | 6.936 | **0.41x** | +6.008 |
| HTTP/1.1, pipelined | `Inlined` | 3.006 | 0.97x | +2.078 |

Two .NET hand-offs measured beside them - each request queued to the thread pool, and batches per worker turn - cost
19.4 to 20.5 µs over HTTP/1.1 (1.12x to 1.19x Kestrel) and were deleted.

**What it said:** the rings won plainly where a request's own work is large - plain HTTP/1.1, 3.07x - and lost where it
is small: over HTTP/2 and pipelined, the hand-off to the taker (3.6 and 6.0 µs above the best possible) was more than
Kestrel's whole cost per request. The rings were kept as the default for what they guarantee - the workers never call .NET, so a garbage
collection or a blocked thread holds up nothing of the network side - with `Inlined` beside them (see
[ASP.NET Core](../guide/aspnetcore.md)). Over HTTP/2 they win since 2026-12-27, and pipelined since 2026-12-28 (above).
