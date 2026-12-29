# The HttpClient handler

`HttpAsmHandler`'s two engines against .NET's own `SocketsHttpHandler`, each under the same `HttpClient` and load. The measure is the
client's CPU per request - per octet for 1 MiB answers and uploads - on one core, over a window after a warm-up, every answer checked. The
comparison is paired: five rounds, the kinds in alternating order, and the geometric mean of the round-by-round
ratios, `SocketsHttpHandler`'s CPU over the engine's. **Above 1, HttpAsm's handler is the cheaper.**

| Scenario | The load |
|---|---|
| small | 128-octet answers, 32 requests in flight |
| large | 1 MiB answers, 4 in flight |
| serial | 128-octet answers, one request at a time |
| slow | 256 requests in flight, each answered 50 ms after it came: the server allows 5,120 a second |
| upload | 1 MiB of content, 4 in flight |
| small upload | 1 KiB of content, 32 in flight |
| connect | 128-octet answers, 8 in flight, each request on a connection of its own (`Connection: close`) |
| one stream | one 64 MiB answer at a time, read in pieces of 16 or 64 KiB |
| many streams | 32 answers of 1 MiB at once, read in 64 KiB pieces |
| a slow reader | one 16 MiB answer read in 64 KiB pieces, 1 ms after each |

## Every protocol, from the packages

**2026-12-28.** The packages of 0.1.0-prerelease1 as nuget.org gives them, each question on two virtual machines of GitHub's with four CPUs, the client on one core and an HttpAsm server on the other. Every measurement is a process of its own, with twelve
seconds of the same load before its window, in which .NET compiles what is called often once more. A cell has the figure of the first machine, then that of the second. `Workers`, the engine that a program gets by default:

| Scenario | HTTP/1.1 | HTTP/1.1 over TLS | HTTP/2 | HTTP/2 over TLS | HTTP/3 |
|---|---:|---:|---:|---:|---:|
| small | **1.80**, **1.47** | **1.99**, **1.93** | **1.11**, **1.10** | **1.24**, **1.21** | **3.11**, **3.66** |
| large | **1.19**, **1.24** | **1.85**, **1.49** | **1.59**, **1.77** | **1.69**, **1.63** | **1.35**, **1.39** |
| serial | 0.93, 0.62 | 0.92, **1.06** | 0.89, 0.99 | **1.16**, 0.93 | **1.42**, **1.79** |
| slow | 0.96, **1.05** | **1.12**, **1.13** | 0.96, 0.96 | **1.03**, 0.84 | **1.57**, **1.43** |
| upload | 0.99, **1.03** | **1.31**, **1.39** | **2.56**, **2.36** | **2.85**, **2.20** | **2.15**, **1.76** |
| small upload | **1.68**, **1.40** | **1.89**, **1.78** | **1.34**, **1.41** | **1.45**, **1.47** | **6.94**, **8.39** |
| connect |  | **3.41**, **3.74** |  |  |  |
| *the processors* | Xeon Platinum 8573C, Xeon 6975P-C | EPYC 9V74, Xeon 6975P-C | EPYC 7763, Xeon Platinum 8573C | EPYC 7763, EPYC 9V45 | Xeon 6975P-C, EPYC 9V74 |
| *connect's* |  | Xeon 6975P-C, Xeon Platinum 8573C |  |  |  |

Answers that a program reads as streams:

| Scenario | HTTP/1.1 | HTTP/1.1 over TLS | HTTP/2 | HTTP/2 over TLS | HTTP/3 |
|---|---:|---:|---:|---:|---:|
| one stream, 16 KiB reads | **1.70**, **1.17** | **1.07**, **1.69** | **1.04**, 0.91 | **1.32**, **1.45** | **1.03**, **1.06** |
| one stream, 64 KiB reads | **1.23**, **1.16** | **1.10**, **1.70** | **1.07**, **1.03** | **1.35**, **1.25** | 0.91, 0.90 |
| many streams | **1.09**, **1.20** | **1.79**, **2.21** | **1.66**, **1.53** | **1.68**, **1.42** | **1.05**, **1.07** |
| a slow reader | 0.85, 0.70 | **3.48**, **3.48** | **1.41**, **1.33** | **1.06**, **1.61** | **1.05**, **1.24** |
| *the processors* | EPYC 7763, EPYC 9V45 | EPYC 9V74, EPYC 7763 | EPYC 7763, twice | EPYC 9V74, Xeon 6975P-C | Xeon 6975P-C, twice |

**2026-12-26.** `Blocking`, which speaks HTTP/1.1 alone, at commit 26351c51, on two such machines for each column and with three seconds of load before a window:

| Scenario | HTTP/1.1 | HTTP/1.1 over TLS |
|---|---:|---:|
| small | **1.07**, **1.21** | **1.48**, **1.50** |
| large | 0.70, **1.25** | **1.33**, **1.33** |
| serial | **1.75**, **1.34** | **1.34**, **1.57** |
| slow | 0.79, **1.65** | **1.40**, **1.58** |
| upload | 0.94, **1.04** | **1.36**, **1.30** |
| small upload | **1.07**, **1.21** | **1.40**, **1.51** |
| connect |  | **3.82**, **3.54** |

## What lies above the connection

**2026-12-26.** Commit 26351c51 again, `Workers` over HTTP/1.1 in the clear, each question on two of GitHub's machines. Both handlers are set alike for each, whatever either does by default:

| Scenario | The load | `SocketsHttpHandler`'s CPU over `Workers`' |
|---|---|---:|
| redirect | 128 octets behind one redirect, 32 at a time: the two exchanges count as one | **1.73**, **1.68** |
| cookie | 128 octets, a cookie sent with each request | **1.71**, **1.81** |
| private | 128 octets behind Basic, the credentials sent ahead | **1.74**, **1.74** |
| private, asked | the same, nothing sent ahead: each request is refused first | **1.73**, **1.73** |
| digest | 128 octets behind Digest, answered ahead by `Workers` once it has the server's nonce, and never by `SocketsHttpHandler` | **3.85**, **4.22** |
| digest, asked | the same, nothing sent ahead by either | **1.82**, **1.96** |
| unasked | 128 octets, with credentials that nobody asks for | **1.67**, **1.69** |
| forward | 128 octets through an HTTP proxy that reads the request | **1.66**, **1.65** |
| gzip | a JSON text of 1 MiB in gzip, 4 at a time | **1.54**, **1.76** |
| Brotli | the same text in Brotli | **1.64**, **1.46** |
| deflate | the same text in deflate | **1.59**, **1.59** |
| gzip, 16 KiB | a JSON text of 16 KiB in gzip, 32 at a time | **1.42**, **1.77** |
| Brotli, 16 KiB | the same text in Brotli | **1.58**, **1.99** |
| asked for, not coded | 128 octets from a server that codes nothing | **1.53**, **1.84** |
| asked for, not coded, 1 MiB | the JSON text of 1 MiB from such a server | **1.17**, **2.60** |

A request that needs none of this pays nothing for it. A handler that nobody set anything of runs 16,045 of the client's own instructions for a small answer over HTTP/1.1, and ran 16,831 before there were redirects, cookies, credentials, codings and proxies in
it; over HTTP/2 18,797 and 19,249. `SocketsHttpHandler`, told to decode as well, runs 22,499 and 29,319. (Counted on 2026-12-26 at 6b41c499, on a Xeon E5-2690 v2.)

## What the figures say

- **Over HTTP/1.1 with TLS,** where most programs are, `Workers` costs less with many requests on their way: 1.9 and 2.0 times for small answers, 1.5 and 1.8 for answers of 1 MiB, 1.3 to 1.9 for contents, 3.4 and 3.7 where each request opens a connection.
  In the clear small requests cost 1.4 to 1.8 times less and answers of 1 MiB 1.2 times, and contents of 1 MiB come out even.
- **Over HTTP/2** small answers cost 1.1 to 1.2 times less and small contents 1.3 to 1.5, answers and contents of 1 MiB 1.6 to 2.8 times.
- **Over HTTP/3** a request costs 1.4 to 3.7 times less, a content 1.8 to 8.4. An answer read as a stream costs about what it costs with `SocketsHttpHandler`, 0.90 to 1.24.
- **One request at a time is `SocketsHttpHandler`'s more often than not,** but over HTTP/3: six of the other eight figures are below 1, and `Workers` costs up to 1.6 times as much (0.62 to 1.16). Each request crosses to a worker and back, two thread
  switches against one. Over HTTP/1.1 `Blocking` is the cheapest
  there, 1.3 to 1.8 times cheaper than `SocketsHttpHandler`. But it cannot keep many requests waiting: each holds a thread-pool thread for its whole exchange.
- **Where a request waits for its server** (*slow*) the two come out about even, 0.84 to 1.13, but over HTTP/3, 1.4 and 1.6. An answer that is read slowly costs `Workers` 1.2 and 1.4 times as much over HTTP/1.1 in the clear.
- **What lies above the connection** costs less in every scenario: 1.2 to 2.6 times, and with Digest sent ahead 3.9 and 4.2.
- **A content that flushes** behind each small message costs `Workers` a thirtieth to a sixtieth of what it costs `SocketsHttpHandler` ([Uploads that flush](#uploads-that-flush)).
- **Far from the server** `Workers` brings large answers over HTTP/2 and HTTP/3 faster than `SocketsHttpHandler`, which over HTTP/1.1 is its equal ([On a long path](#on-a-long-path)).
- **On four cores,** with its one connection an origin, `Workers` costs less in every scenario over HTTP/2 and over HTTP/3 ([HTTP/2](#http2), [HTTP/3](#http3)).
  How many requests a second either handler brings there, over every protocol: [C# and assembly on four cores](four-cores.md).

## Beside these figures

The sections below ask what the tables above do not: a machine that other programs keep busy, a server that is far away, four cores, contents that flush, a limit on connections. Each is of its day's code: the runs of 2026-12-23 are of commit e16d156a, those of
2026-12-24 of a0a273b6, that of 2026-12-25 of 4b4e33c8, those of 2026-12-26 of 6131ce31, of 6a98a749, of what follows 94fbe3e4 and of what follows 9568f2b7. One core is a Xeon E5-2690 v2's where a section names no other machine, its other cores idle, an HttpAsm
server answering on four of them.

Two things of .NET's runtime move all of these figures from round to round more than either handler does, hence the ranges beside the means. An answer of 1 MiB
is a fresh array for each request, whose pages the garbage collector gives back to the kernel or keeps: 2 to 320 page faults a request. And a thread of the
pool that finds no work yields the CPU again and again before it sleeps, 14 to 590 times a MiB of a streamed answer. A third is the machine under a virtual one, which moves
its memory and its CPUs about as it likes: a round of 2026-12-24's counts only where that machine was quiet too.

## HTTP/3

**2026-12-24.** Every request HTTP/3 alone - version 3.0 under `RequestVersionExact` - over TLS 1.3 to the server's P-256
certificate, `SocketsHttpHandler` speaking it through msquic 2.6.5. `Workers` on one core of each of two machines with nothing else to do: a Xeon E5-2690 v2 (Linux 7.0,
.NET 10.0.3), and a virtual one with 16 CPUs of a Xeon Platinum 8269CY (Linux 6.12, .NET 10.0.16), under two of whose host's 104 CPUs were busy with
other work in every round. Five rounds, nine of 1 MiB answers: `SocketsHttpHandler`'s CPU over `Workers`', and the requests a second of either (`Workers` / `SocketsHttpHandler`):

| Scenario | E5-2690 v2 | Requests a second | Platinum 8269CY | Requests a second |
|---|---:|---:|---:|---:|
| small | **4.444** (4.249-4.715) | 90,300 / 20,300 | **4.360** (3.802-4.940) | 139,200 / 32,200 |
| large | **1.551** (1.364-1.707) | 410 / 273 | **1.217** (1.044-1.532) | 450 / 466 |
| serial | **1.761** (1.703-1.794) | 13,400 / 7,620 | **1.847** (1.806-1.882) | 21,100 / 11,300 |
| slow | **2.654** (2.515-2.854) | 2,540 / 2,530 | **2.330** (2.055-2.819) | 2,530 / 2,530 |
| upload | **1.684** (1.664-1.707) | 613 / 364 | **1.715** (1.606-1.781) | 1,040 / 640 |
| small upload | **6.830** (6.359-7.276) | 63,200 / 9,680 | **6.598** (6.253-6.767) | 90,500 / 15,500 |

**2026-12-23.** On four cores of the virtual one, one HTTP/3 connection for an origin (the default) and one per worker (`Http2ConnectionPerWorker`, HTTP/3's switch
too):

| Scenario | One connection | One per worker | `SocketsHttpHandler`'s requests a second |
|---|---:|---:|---:|
| small | **4.717** (4.276-5.547), 225,000 a second | 2.641 (2.338-2.882), 236,000 | 82,500 |
| large | **1.867** (1.734-2.003), 585 | 1.838 (1.634-1.975), 1,484 | 674 |
| serial | **1.676** (1.600-1.911), 14,400 | 1.675 (1.588-1.934), 14,200 | 9,200 |
| slow | **2.093** (1.967-2.159), 2,530 | 1.393 (1.292-1.487), 5,090 | 2,540 |
| upload | **1.939** (1.879-2.001), 1,079 | 1.678 (1.628-1.736), 1,882 | 790 |
| small upload | **5.499** (4.744-5.952), 204,000 | 3.431 (3.170-3.545), 215,000 | 55,600 |

- **Less CPU in every scenario,** on one core and on four. More requests a second too, but for 1 MiB answers on four cores, where the default's one connection is
  one thread's work and `SocketsHttpHandler` keeps two busy, and on one core of the Platinum, whose rounds of them differ by more than the handlers do. A slow origin holds either handler to 2,560 a second, the 128 streams of one
  connection. A connection per worker passes both.
- **Small requests are where the handlers part:** a GET costs 4.4 times less CPU, a POST of 1 KiB 6.8 and 6.6 times.

## On a busy host

**2026-12-23.** One core again, of the Xeon E5-2690 v2, but the machine's other 15 CPUs ran another program's threads all the while,
and so did the handlers' own CPU, at nice 10: a host shared with other work. `Workers`' requests a second
against `SocketsHttpHandler`'s, and the ratio of their CPU:

| Scenario | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---|---:|---:|---:|
| small | 20,300 / 13,100, **1.726** | 30,200 / 16,400, **1.529** | 7,690 / 5,360, **3.896** |
| large | 461 / 597, 0.716 | 467 / 194, **2.294** | 184 / 98, **2.356** |
| serial | 811 / 689, **1.298** | 1,680 / 803, **1.509** | 595 / 585, **1.918** |
| slow | 3,810 / 4,050, **1.493** | 1,870 / 1,840, **1.635** | 2,260 / 2,260, **3.161** |
| upload | 1,470 / 1,030, **1.481** | 951 / 365, **3.164** | 313 / 133, **2.621** |
| small upload | 17,100 / 9,190, **1.949** | 23,100 / 13,300, **2.382** | 15,800 / 3,510, **6.615** |

- **A busy CPU answers late.** One request at a time waits, whatever the handler and the protocol, for the other program's slice at each wake. The workers count with that, taking
  `SCHED_BATCH` only while they are woken in time ([The upstream client](../architecture/engine/upstream.md)).
- **1 MiB answers over HTTP/1.1 are the one loss,** and an uncertain one: the handler's five rounds went from 180 to 665 a second there. Each such answer is a
  fresh 1 MiB array, and what the garbage collector does with its pages moves either handler's figure more than their code does.

## On a long path

**2026-12-24.** Answers of 4 MiB and of 256 KiB, one at a time, over a path that delays every packet: MiB a second, `Workers`' and
`SocketsHttpHandler`'s (the virtual machine of HTTP/3's runs, client and server in network namespaces of their own, netem between them; the client on one core).

| Answers of | Round trip | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---|---:|---:|---:|---:|
| 4 MiB | 1 ms | 1077 / 1225 | 777 / 311 | 255 / 236 |
| 4 MiB | 20 ms | 96 / 96 | 91 / 26 | 50 / 39 |
| 4 MiB | 50 ms | 39 / 39 | 39 / 12 | 28 / 17 |
| 4 MiB | 100 ms | 20 / 20 | 20 / 5.3 | 16 / 8.0 |
| 256 KiB | 1 ms | 180 / 179 | 170 / 65 | 101 / 78 |
| 256 KiB | 20 ms | 12 / 12 | 12 / 4.1 | 6.7 / 5.7 |
| 256 KiB | 50 ms | 5.0 / 4.9 | 5.0 / 1.6 | 2.8 / 2.1 |
| 256 KiB | 100 ms | 2.5 / 2.5 | 2.5 / 0.8 | 1.5 / 1.0 |

- **From afar a stream's window grows with its path,** to 16 MiB, over HTTP/2 and HTTP/3 alike, and later answers of the connection begin with what it came to. So
  HTTP/2 brings a large answer as fast as HTTP/1.1 does, whose window is TCP's own. `SocketsHttpHandler`'s windows grow too, to what one round trip brings, and carry
  about a third of that over HTTP/2.
- **Answers of 256 KiB** need no grown window: from a far server a stream begins with 1 MiB, over HTTP/2 as over HTTP/3. Over HTTP/2 each comes in one round trip, over HTTP/3 in
  less than two.
- How far a server is, and when a window grows: [The upstream client](../architecture/engine/upstream.md#how-far-an-answer-may-come-ahead-of-its-reader).

## HTTP/2

**2026-12-24.** The two machines of HTTP/3's runs, one core, every request HTTP/2 alone, in the clear by prior knowledge:

| Scenario | E5-2690 v2 | Requests a second | Platinum 8269CY | Requests a second |
|---|---:|---:|---:|---:|
| small | 0.946 (0.914-0.973) | 116,900 / 123,600 | **1.060** (1.003-1.159) | 176,700 / 166,100 |
| large | **1.527** (1.293-2.489) | 1,150 / 744 | **1.390** (1.073-1.720) | 1,170 / 810 |
| serial | 0.934 (0.923-0.964) | 16,400 / 17,500 | 0.981 (0.961-0.996) | 25,400 / 25,900 |
| slow | **1.098** (0.964-1.228) | 1,990 / 1,990 | **1.029** (0.816-1.390) | 1,980 / 1,980 |
| upload | **2.296** (1.781-2.501) | 1,210 / 750 | **1.589** (1.496-1.684) | 1,400 / 1,240 |
| small upload | **1.131** (1.114-1.142) | 91,500 / 80,900 | **1.280** (1.171-1.358) | 150,500 / 116,700 |

**2026-12-19.** On four cores of the Xeon E5-2690 v2 - the client on four, with four workers, and the server on four others - an origin's HTTP/2 requests can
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

## Uploads that flush

**2026-12-26.** A content that writes small messages and flushes behind each, as a stream of gRPC's messages does. In the clear, four requests in flight, on
one core: `SocketsHttpHandler`'s CPU over `Workers`':

| The load | HTTP/1.1, EPYC 9V45 | HTTP/1.1, Xeon Platinum 8573C | HTTP/2, EPYC 7763 |
|---|---:|---:|---:|
| 1,000,000 octets in messages of 100 | **64.1** (62.2-65.0) | **31.1** (29.9-32.6) | **50.0** (47.2-52.3) |
| 10,000 octets, one by one | **58.5** (55.5-61.4) | **32.4** (30.8-33.8) | **52.0** (44.8-60.1) |

- **A flush hands over what there is and waits for nobody.** While three pieces are on their way, later messages gather in the next one and leave with the first
  of them that comes back. So the faster a program writes, the more of its messages go together, where `SocketsHttpHandler` over HTTP/1.1 makes a call to
  the kernel for each.
- **Until that day** every fifth flush waited for the worker, and the same loads cost 2.4 to 4 times more than with `SocketsHttpHandler`.
- **A conversation gains nothing by it:** where each message waits for the answer to the one before, none is ever on its way with another.

## Streamed bodies

**2026-12-26.** Over HTTP/1.1, by how an answer comes: `SocketsHttpHandler`'s CPU over `Workers`', each row on a machine of its own.

| The answers | 64 MiB, 16 KiB reads | 64 MiB, 64 KiB reads | 32 of 1 MiB at once |
|---|---:|---:|---:|
| with a length, in the clear, EPYC 7763 | **1.457** (1.410-1.492) | **1.283** (1.232-1.345) | **1.083** (1.069-1.116) |
| with a length, over TLS, EPYC 9V45 | **1.270** (1.158-1.508) | **1.216** (1.159-1.299) | **1.622** (1.529-1.698) |
| in chunks, over TLS, EPYC 9V74 | **1.088** (1.052-1.106) | **1.078** (1.047-1.102) | **1.105** (1.009-1.154) |
| in chunks, in the clear, Platinum 8573C | **1.102** (1.075-1.121) | **1.042** (1.027-1.053) | 0.968 (0.948-0.992) |
| in chunks, in the clear, EPYC 9V74 | 0.995 (0.864-1.219) | 0.959 (0.841-1.092) | **1.382** (1.340-1.463) |

- **A read gets all that is there,** however many records or chunks it came in, because each answer to a read costs the reader and the worker a wake. Until that day a read got one record, or what one
  receive had brought, and these rows, all but the first, stood between 0.30 and 0.62 for one long answer.
- **The chunks** are 16 KiB long, from a server that does nothing but send them (`CHUNKED=on`); over TLS nginx stands before it.

**2026-12-24.** Over HTTP/2 in the clear and over HTTP/3, the two machines and the core of HTTP/3's runs: `SocketsHttpHandler`'s CPU over `Workers`':

| Scenario | HTTP/2, E5-2690 v2 | Platinum 8269CY | HTTP/3, E5-2690 v2 | Platinum 8269CY |
|---|---:|---:|---:|---:|
| one stream, 16 KiB reads | **1.108** (1.094-1.132) | **1.541** (1.353-1.760) | **1.530** (1.496-1.555) | **1.083** (1.030-1.153) |
| one stream, 64 KiB reads | **1.085** (1.050-1.106) | **1.326** (1.088-1.619) | **1.376** (1.365-1.395) | 0.992 (0.934-1.103) |
| many streams | **1.543** (1.489-1.638) | **1.344** (1.234-1.403) | **1.329** (1.310-1.355) | **1.133** (1.086-1.198) |
| a slow reader | 0.932 (0.804-1.110) | **1.087** (0.965-1.373) | **1.205** (1.149-1.254) | **1.247** (1.111-1.328) |

- One stream: one 64 MiB answer at a time; many: 32 answers of 1 MiB at once, read in 64 KiB pieces; the slow reader: one 16 MiB answer read in 64 KiB pieces, 1 ms after each. In 64 KiB
  pieces one core of the E5-2690 v2 reads 640 MiB a second over HTTP/2 (`SocketsHttpHandler` 630) and 350 over HTTP/3 (280).
- **Next to an HTTP/2 server a read is the window:** the server may send what the waiting read has room for and 64 KiB past that, which goes straight into the read's buffer, and a
  read is answered once with all that a turn of the connection brought.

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

**2026-12-26.** Requests with a content, over https with kept connections, one core of a virtual machine each: `SocketsHttpHandler`'s CPU over
`Workers`', which offer `http/1.1` alone, or `h2`:

| The content | HTTP/1.1, EPYC 9V74 | HTTP/1.1, Xeon 6975P-C | HTTP/2, Xeon 6975P-C |
|---|---:|---:|---:|
| 1 MiB, 4 in flight | **1.370** (1.214-1.527) | **1.396** (1.362-1.438) | **1.602** (1.551-1.656) |
| 64 KiB, 16 in flight | **1.744** (1.726-1.768) | **1.641** (1.603-1.661) | **1.591** (1.511-1.815) |
| 16 KiB, 16 in flight | **2.154** (2.141-2.174) | **1.926** (1.856-1.991) | **1.489** (1.440-1.649) |
| 1 KiB, 32 in flight | **1.898** (1.869-1.947) | **1.772** (1.664-1.854) | **1.419** (1.381-1.448) |

- **A content goes in whole records, four to a send** ([The upstream client](../architecture/engine/upstream.md#what-goes-out-over-tls)). Until that day each record held 10 KiB
  and had a send to itself, and 1 MiB cost 1.2 to 1.9 times what it costs with `SocketsHttpHandler` over HTTP/1.1.
- `Blocking` measured the same within a tenth or so: 1.504 and 1.358 for 1 MiB, 1.607 and 1.601 for 1 KiB.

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

## Under a limit on connections

**2026-12-25.** A program may allow a server so many connections and no more: `MaxConnectionsPerOrigin`, which is `SocketsHttpHandler`'s `MaxConnectionsPerServer`.
With 256 requests in flight for 128 octets and 128 for 64 KiB, HTTP/1.1 without TLS: `Workers` with eight of them on eight CPUs of the Xeon E5-2690 v2, the
server on four others. The requests a second (`Workers` / `SocketsHttpHandler`), and the ratio of their CPU; medians of five windows of two seconds in which the
machine under the virtual one was quiet:

| Connections | 128 octets | CPU | 64 KiB | CPU |
|---:|---:|---:|---:|---:|
| 1 | 11,100 / 9,100 | **1.219** | 5,000 / 3,800 | **1.123** |
| 2 | 20,900 / 17,800 | **1.335** | 10,100 / 8,500 | **1.140** |
| 4 | 41,100 / 37,800 | **1.363** | 19,200 / 19,100 | 0.966 |
| 8 | 73,900 / 75,200 | **1.123** | 24,900 / 31,200 | 0.765 |
| 16 | 120,300 / 126,300 | 0.919 | 29,700 / 34,900 | 0.806 |
| 32 | 161,800 / 137,200 | **1.138** | 41,500 / 43,400 | 0.887 |
| 64 | 186,400 / 126,600 | **1.356** | 36,900 / 36,400 | 0.920 |
| 256 | 186,500 / 134,500 | **1.302** | 32,500 / 34,700 | 0.855 |

- **The handler counts, and every worker carries its part.** A request that finds no connection waits in the handler, and goes out from the worker whose answer has
  just ended. One worker with all of them, which needs no count, brought 40,000 small answers a second at the most.
- **With a connection or two for each worker** `SocketsHttpHandler` has the edge, by a fifth of the 64 KiB answers over eight connections.
- **A limit that nobody reaches** costs a request 330 of the client's own instructions: 15,690 in the place of 15,360, where `SocketsHttpHandler` runs 17,190.
