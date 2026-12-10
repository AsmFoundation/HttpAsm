# The ASP.NET Core server

**2026-12-05:** HttpAsm's ASP.NET Core server against Kestrel, on one core, the same minimal app on both. The measure is
the CPU per request; the comparison is paired - the median of the round-by-round ratios, Kestrel's CPU over HttpAsm's.
Above 1, HttpAsm's server is the cheaper.

## How much of Kestrel is the server

| Scenario | Kestrel, CPU µs/request | the app alone | Kestrel's share | HttpAsm's network side + the app alone |
|---|---:|---:|---:|---:|
| HTTP/1.1 | 23.274 | 0.375 | 22.899 (98%) | 5.456 |
| HTTP/1.1, pipelined | 2.857 | 0.375 | 2.482 (87%) | 0.928 |
| HTTP/2 | 4.003 | 0.375 | 3.628 (91%) | 1.313 |
| HTTP/1.1, a JSON answer | 24.595 | 0.849 | 23.746 (97%) | 5.930 |

The last column is the best HttpAsm's server could cost: its network side plus the app alone, before any hand-off.

## The execution models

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

**What it says:** the rings win plainly where a request's own work is large - plain HTTP/1.1, 3.07x - and lose where it
is small: over HTTP/2 and pipelined, the hand-off to the taker (3.6 and 6.0 µs above the best possible) is more than
Kestrel's whole cost per request. `Inlined`, which runs the app on the worker until its first `await`, is the cheaper
model there. The rings were kept as the default for what they guarantee - the workers never call .NET, so a garbage
collection or a blocked thread holds up nothing of the network side - with `Inlined` beside them (see
[ASP.NET Core](../guide/aspnetcore.md)).
