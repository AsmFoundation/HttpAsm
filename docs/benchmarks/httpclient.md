# The HttpClient handler

`HttpAsmHandler`'s two engines against .NET's own `SocketsHttpHandler`, each under the same `HttpClient` and load, on
one core of a Xeon E5-2690 v2 (its other cores idle, an HttpAsm server answering on four of them). The measure is the
client's CPU per request - per octet for 1 MiB answers - over a window after a warm-up, every answer checked; the
comparison is paired: five rounds, the kinds in alternating order, and the geometric mean of the round-by-round
ratios, `SocketsHttpHandler`'s CPU over the engine's. Above 1, HttpAsm's handler is the cheaper.

| Scenario | The load |
|---|---|
| small | 128-octet answers, 32 requests in flight |
| large | 1 MiB answers, 4 in flight |
| serial | 128-octet answers, one request at a time |
| slow | 256 requests in flight, each answered 50 ms after it came: the server allows 5,120 a second |
| connect | 128-octet answers, 8 in flight, each request on a connection of its own (`Connection: close`) |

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

- `Workers` is the cheaper with requests in flight together, and over TLS in every scenario.
- `Blocking` is the cheapest one request at a time, but it cannot keep many requests waiting: each holds a thread-pool
  thread for its whole exchange.
- One request at a time in the clear, `Workers` costs more than `SocketsHttpHandler`: each request crosses to a worker
  and back, two thread switches against one.
