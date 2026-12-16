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
