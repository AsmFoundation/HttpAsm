# The ASP.NET Core server

HttpAsm's ASP.NET Core server against Kestrel, on one core, the same minimal app on both. The measure is
the CPU per request; the comparison is paired - the median of the round-by-round ratios, Kestrel's CPU over HttpAsm's.
Above 1, HttpAsm's server is the cheaper. Two machines have run it: compare within one table, never across them.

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

Over HTTP/1.1 one request at a time is under way on a connection, so there is nothing to put together: 0.96x to 1.06x in all its
scenarios, on one processor and on four. That is also why pipelining was the rings' weak side in this run: each request of a pipeline waited for the answer to the one before it, and
each answer is a trip between two threads. Since 2026-12-28 those that may run side by side are handed over together, which no recorded run has yet.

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
[ASP.NET Core](../guide/aspnetcore.md)). Over HTTP/2 they win since 2026-12-27 (above).
