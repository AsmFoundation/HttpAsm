# The HttpClient handler

`HttpAsmHandler`'s two engines against .NET's own `SocketsHttpHandler`, each under the same `HttpClient` and load, on
one core of a Xeon E5-2690 v2 where a section names no other machine (its other cores idle, an HttpAsm server answering
on four of them). The measure is the
client's CPU per request - per octet for 1 MiB answers and uploads - over a window after a warm-up, every answer checked; the
comparison is paired: five rounds, the kinds in alternating order, and the geometric mean of the round-by-round
ratios, `SocketsHttpHandler`'s CPU over the engine's. Above 1, HttpAsm's handler is the cheaper.

| Scenario | The load |
|---|---|
| small | 128-octet answers, 32 requests in flight |
| large | 1 MiB answers, 4 in flight |
| serial | 128-octet answers, one request at a time |
| slow | 256 requests in flight, each answered 50 ms after it came: the server allows 5,120 a second |
| upload | 1 MiB of content, 4 in flight |
| small upload | 1 KiB of content, 32 in flight |
| connect | 128-octet answers, 8 in flight, each request on a connection of its own (`Connection: close`) |

## HTTP/3

**2026-12-23.** Every request HTTP/3 alone - version 3.0 under `RequestVersionExact` - over TLS 1.3 to the server's P-256
certificate, `SocketsHttpHandler` speaking it through msquic 2.6.5. The machine: a virtual one with 16 CPUs of a Xeon Platinum
8269CY (Linux 6.12, .NET 10.0.16), nothing else on it. `Workers` on one core:

| Scenario | `Workers` | Requests a second | `SocketsHttpHandler`'s |
|---|---:|---:|---:|
| small | **3.653** (3.518-3.832) | 142,700 | 39,000 |
| large | **1.516** (1.143-1.733) | 548 | 461 |
| serial | **1.808** (1.802-1.818) | 22,600 | 12,500 |
| slow | **2.229** (2.153-2.357) | 2,540 | 2,530 |
| upload | **1.712** (1.673-1.742) | 1,062 | 682 |
| small upload | **6.658** (6.279-6.804) | 97,800 | 16,100 |

On four cores, one HTTP/3 connection for an origin (the default) and one per worker (`Http2ConnectionPerWorker`, HTTP/3's switch
too):

| Scenario | One connection | One per worker | `SocketsHttpHandler`'s requests a second |
|---|---:|---:|---:|
| small | **4.717** (4.276-5.547), 225,000 a second | 2.641 (2.338-2.882), 236,000 | 82,500 |
| large | **1.867** (1.734-2.003), 585 | 1.838 (1.634-1.975), 1,484 | 674 |
| serial | **1.676** (1.600-1.911), 14,400 | 1.675 (1.588-1.934), 14,200 | 9,200 |
| slow | **2.093** (1.967-2.159), 2,530 | 1.393 (1.292-1.487), 5,090 | 2,540 |
| upload | **1.939** (1.879-2.001), 1,079 | 1.678 (1.628-1.736), 1,882 | 790 |
| small upload | **5.499** (4.744-5.952), 204,000 | 3.431 (3.170-3.545), 215,000 | 55,600 |

- **Less CPU in every scenario, and more requests a second,** but for two: 1 MiB answers on four cores, where the default's one connection is
  one thread's work and `SocketsHttpHandler` keeps two busy, and a slow origin, which one connection's 128 streams hold to 2,560 a second
  for either handler. A connection per worker passes both.
- **Small requests are where the handlers part.** 7.0 µs of CPU for a GET against 25.6, 9.3 against 62.0 for a POST of 1 KiB.

## On a busy host

**2026-12-23.** One core again, of the Xeon E5-2690 v2, but 13 of the machine's other 15 CPUs ran another program's threads all the while,
and so did the handlers' own CPU, at nice 10: a host shared with other work. The same library as above, `Workers`' requests a second
against `SocketsHttpHandler`'s, and the ratio of their CPU:

| Scenario | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---|---:|---:|---:|
| small | 18,700 / 12,200, **1.568** | 15,500 / 15,100, **1.162** | 7,450 / 4,820, **3.924** |
| large | 718 / 587, **1.225** | 130 / 230, **1.615** | 191 / 99, **2.087** |
| serial | 502 / 502, 0.997 | 502 / 498, **1.198** | 500 / 474, **2.166** |
| slow | 3,690 / 3,310, **1.455** | 1,880 / 1,740, **1.744** | 2,340 / 2,300, **3.282** |
| upload | 1,611 / 1,346, **1.217** | 638 / 311, **3.603** | 298 / 112, **2.738** |
| small upload | 15,900 / 9,950, **1.636** | 14,900 / 14,700, **1.157** | 14,100 / 3,170, **6.345** |

- **A busy CPU answers late.** One request at a time comes to 500 a second whatever the handler and the protocol: each wake waits for the
  other program's slice. The workers count with that, taking `SCHED_BATCH` only while they are woken in time
  ([The upstream client](../architecture/engine/upstream.md)).
- **1 MiB answers over HTTP/2 are the one loss,** 130 a second against 230, with the client's CPU three quarters idle. A streamed answer
  has a window of 64 KiB, and each window waits for a wake at either end; `SocketsHttpHandler`'s windows grow.

## On a long path

**2026-12-23.** Answers of 4 MiB, one at a time, over a path that delays every packet: MiB a second, `Workers`' and
`SocketsHttpHandler`'s (the virtual machine of HTTP/3's runs, client and server in network namespaces of their own, netem between them).

| Round trip | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---|---:|---:|---:|
| 20 ms | 93 / 95 | 2.8 / 27 | 26 / 41 |
| 50 ms | 39 / 39 | 1.2 / 11 | 11 / 18 |
| 100 ms | 20 / 20 | 0.8 / 5.2 | 5.6 / 9.6 |

- **Over HTTP/2 a far server's large answers come ten times slower than under `SocketsHttpHandler`.** A streamed answer's window is 64 KiB,
  so that much comes in a round trip and no more; `SocketsHttpHandler` doubles its windows while they are what an answer waits for. Over HTTP/3 ours
  is 1 MiB, and an answer of 4 MiB still waits for it.
- **HTTP/1.1 has TCP's own window,** which the kernel sizes: both handlers carry the same.

## HTTP/2

**2026-12-23.** The machine of HTTP/3's runs, one core, every request HTTP/2 alone, in the clear by prior knowledge:

| Scenario | `Workers` | Requests a second | `SocketsHttpHandler`'s |
|---|---:|---:|---:|
| small | 0.991 (0.868-1.052) | 167,000 | 168,000 |
| large | **1.505** (1.030-1.912) | 1,208 | 801 |
| serial | 0.928 (0.867-0.983) | 23,800 | 25,600 |
| slow | **1.103** (0.980-1.222) | 1,990 | 1,970 |
| upload | **2.317** (2.016-3.179) | 2,600 | 1,134 |
| small upload | **1.323** (1.240-1.432) | 150,000 | 113,000 |

**2026-12-19.** Every request HTTP/2 alone - version 2.0 under `RequestVersionExact` - in the clear by prior knowledge,
to the server's own HTTP/2, which allows 100 streams on a connection. `Workers` on one core:

| Scenario | `Workers` |
|---|---:|
| small | 0.947 (0.922-0.969) |
| large | **1.381** (1.087-1.896) |
| serial | 0.936 (0.918-0.950) |
| slow | **1.149** (0.990-1.308), at one connection's 1,988 a second, as `SocketsHttpHandler` |

On four cores - the client on four, with four workers, and the server on four others - an origin's HTTP/2 requests can
share the workers two ways: all of them on one worker's one connection, as `SocketsHttpHandler` keeps one connection
per origin (the handler's default), or each worker on a connection of its own (`Http2ConnectionPerWorker`):

| Scenario | One connection (the default) | One per worker |
|---|---:|---:|
| small | **1.393** (1.355-1.430), 268,000 a second against .NET's 247,000 | 0.875 (0.858-0.893), 234,000 a second |
| large | **2.525** (2.152-3.255), 1,379 a second against .NET's 1,150 | 2.103 (2.022-2.351), 1,773 a second |
| serial | **1.137** (1.102-1.160) | 1.093 (1.084-1.101) |
| slow | **1.627** (1.574-1.713), at one connection's 1,995 a second, as .NET's | 1.331 (1.239-1.440), 5,102 a second |

- **One connection per origin costs the least CPU** in every scenario. A connection per worker carries 1 MiB answers
  1.29 times faster (four threads read them, not one), and reaches the slow origin's 5,120 a second where one
  connection stops at its 100 streams.
- **Past the stream limit, `EnableMultipleHttp2Connections`** opens another connection for either handler: in the slow
  scenario both then reach the server's rate, 5,100 a second, `Workers` at 1.24 times less CPU than
  `SocketsHttpHandler` under the same option.
- **The first build of the HTTP/2 client**, measured the same day, cost 4.9 times .NET's CPU on a small request on one
  core (0.203). Each request woke the worker, which sent its HEADERS alone - a `sendto` a request, where .NET's handler
  writes about 25 requests' frames in one - and a 128-octet body came back through a read of its own. Three changes
  brought it to 0.947: the worker takes the requests posted while it ran as a batch, each connection sending the
  batch's HEADERS in one write; a client's workers run under `SCHED_BATCH`, so a post no longer runs the worker ahead
  of the thread still posting (since 2026-12-23 only while many requests come and no other program keeps that CPU busy: see
  [The upstream client](../architecture/engine/upstream.md)); and an answer whose body came in the same read as its head goes to the caller whole.

## Request bodies

**2026-12-18.** Since the client's phase C2, `Workers` sends a content that is not one of the four kept types as it
writes itself: its writes gathered into pieces lent to the worker - 64 KiB at first, 1 MiB once the body outgrows
that - a write of 1 MiB or more lent as it is, a body that never has to stream sent in one post. In the clear:

| Scenario | The load | `Workers` |
|---|---|---:|
| StreamContent | 1 MiB over a MemoryStream, 4 in flight | **1.000** |
| chunked | 1 MiB over a stream that hides its length (80 KiB writes), 4 in flight | **1.208** |
| small StreamContent | 1 KiB, 32 in flight | **1.271** |
| small chunked | 1 KiB of no declared length, 32 in flight | **1.335** |
| Expect: 100-continue | 1 KiB `ByteArrayContent`, 32 in flight, each request expecting 100 | **1.603** |
| Expect, StreamContent | 1 MiB over a MemoryStream, 4 in flight, each request expecting 100 | 0.960 |

- **Each hand-off to the worker costs**: on a 1 MiB body, 64 KiB pieces made 21 thread switches a request and
  measured 0.395; 1 MiB pieces make about one, as .NET's handler does.
- **A write of 1 MiB or more is lent, not copied**: copied into pieces, the MemoryStream's single write measured
  0.791; lent, 0.952; the whole body sent in one post, 0.999. Lending a stream's 80 KiB writes one by one instead
  measured 0.769: gathered, they cost one hand-off a MiB.
- **Expecting 100 costs a round trip** for every handler; .NET's arms a timer and an extra task for each request
  besides.

## Streamed bodies

**2026-12-18.** Since the client's phase C2, `Workers` hands a response over at its head and streams its body: the
caller's reads smaller than 256 KiB go through a 256 KiB read-ahead, and HttpClient's own buffering takes the body in
reads of its length, up to 1 MiB each. In the clear:

| Scenario | The load | `Workers` |
|---|---|---:|
| one stream, 16 KiB reads | one 64 MiB answer at a time, read in 16 KiB pieces | **1.222** (1.214-1.230) |
| one stream, 64 KiB reads | the same, read in 64 KiB pieces | **1.208** (1.193-1.222) |
| many streams | 32 answers of 1 MiB at once, read in 64 KiB pieces | 0.632 (0.598-0.651) |
| a slow reader | one 16 MiB answer read in 64 KiB pieces, 1 ms after each | 0.887 (0.824-1.008) |
| large, `GetByteArrayAsync` | 1 MiB answers, 4 in flight | **1.528** (0.954-1.857) |

- **Each read crossing to the worker alone** would cost about 23 µs a read: 0.260 at 16 KiB reads, measured the same
  day. The read-ahead pays that once per 256 KiB, and the kernel's copy straight into its buffer is the only one.
  Chunks pushed by the worker into a queue measured 1.100, every octet copied once more; the whole body read before
  `SendAsync` returned, 0.464.
- **HttpClient's buffering** cost 1.13x less in reads of the body's length than with the whole body read before
  `SendAsync` returned (1.349), measured in the same rounds.
- **Many streams at once favour .NET's handler**: its reads complete on the caller's thread with no hand-off, where
  every one of HttpAsm's crosses to the worker and back.
- Small, serial, slow and the uploads did not move with streaming: within 1.6% of the whole path's figures.

## Over TLS

**2026-12-16.** Every request over https to the server's P-256 certificate, http/1.1 over ALPN, each handler trusting
the same private root alone. Connections are kept alive - but in connect - so those windows time the records rather
than the handshakes; connect's time a whole connection each request.

| Scenario | `Workers` (the default) | `Blocking` |
|---|---:|---:|
| small | **2.244** (2.210-2.279) | 2.139 (2.066-2.258) |
| large | 1.548 (1.373-1.615) | **1.614** (1.503-1.768) |
| serial | 1.161 (1.148-1.170) | **1.873** (1.836-1.953) |
| slow | **1.563** (1.500-1.615), 5,091-5,104 a second | 1.350, but 125-154 a second |
| connect: a full handshake each request | 3.325 (3.228-3.380) | **3.395** (3.330-3.465) |

A connection's whole life over TLS - the handshake with the server's P-256 chain validated, one request, the
close - costs the client 2,260-2,353 µs under `SocketsHttpHandler`, 687-700 under `Workers` and 678-679 under
`Blocking`; in the clear, the same scenario measured 1.691 (`Workers`) and 1.734 (`Blocking`).

Against the same machine's runs in the clear two days earlier, TLS adds about 1.5 µs to a small request under
`Workers`, 2.2 under `Blocking`, and 30.6 under `SocketsHttpHandler` (33.0 µs to 63.6).

## In the clear

**2026-12-23.** HTTP/1.1 without TLS, the machine of HTTP/3's runs, one core:

| Scenario | `Workers` | Requests a second | `SocketsHttpHandler`'s |
|---|---:|---:|---:|
| small | **1.679** (1.660-1.693) | 98,800 | 58,800 |
| large | 0.930 (0.660-1.334) | 1,750 | 1,820 |
| serial | 0.878 (0.846-0.892) | 26,400 | 30,100 |
| slow | **1.030** (0.964-1.087) | 5,090 | 5,090 |
| upload | **1.028** (1.007-1.083) | 3,230 | 3,140 |
| small upload | **1.560** (1.501-1.623) | 85,500 | 54,800 |

**2026-12-14.** The same scenarios without TLS - the first measurement, which chose the engines:

| Scenario | `Workers` | `Blocking` |
|---|---:|---:|
| small | **1.211** | 1.182 |
| serial | 0.834 | **1.330** |
| slow | **1.046**, at the server's rate | 0.877, at 143 a second |

Large answers measured 0.480 under `Workers` and 0.665 under `Blocking` that day; `Workers`' went to 0.96-1.10 once
the worker kept its input between answers and the handler pooled large bodies (`Blocking`'s was not measured in the
clear again). 1 MiB uploads, first 0.349 and 0.427, went to 1.026 and 1.034 once a request's body was lent to the
worker rather than copied.

## What the figures say

- Over HTTP/3 `Workers` costs less in every scenario measured, on one core and on four, on a quiet machine and on a busy one: 1.5 to 6.7
  times less on one quiet core.
- `Workers` is the cheaper with requests in flight together, and over TLS in every scenario.
- `Blocking` is the cheapest one request at a time, but it cannot keep many requests waiting: each holds a thread-pool
  thread for its whole exchange.
- One request at a time in the clear, `Workers` costs more than `SocketsHttpHandler`: each request crosses to a worker
  and back, two thread switches against one.
- Over HTTP/2 on one core, `Workers` costs what `SocketsHttpHandler` does on 128-octet answers with many in flight (0.991; 0.947 four days
  earlier, on another machine), 7% more one at a time, and less on 1 MiB answers, uploads and a slow origin; on four cores, with its
  one connection per origin, less in every scenario.
- Far from the server, large answers are `Workers`' weak side over HTTP/2 and HTTP/3: its windows do not grow.
