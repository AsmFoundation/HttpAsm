# The HttpClient handler's measurements

HttpAsm.Net.Http's `HttpAsmHandler` is an `HttpClient` handler whose connections and protocols are HttpAsm's
(docs/DESIGN.md, section 7, "M5's client"). Before it is built further, phase C0 measures what there is to win
against .NET's own `SocketsHttpHandler`, and which engine carries requests most cheaply (the owner's pick of
2026-12-12: measure three, keep the fastest as the default, and keep another where it wins). Everything here runs on
Linux (WSL on the owner's PC), one CPU for the client ("1 core everywhere"), the server on other CPUs, paired
rounds, the client's CPU time per request from the process itself.

## What is here

| Path | What it is |
|---|---|
| `Client/` | `httpclient-bench`: one client kind against one URL, a number of requests in flight, a warm-up, then a timed window; prints the window's requests, octets and CPU, and every failure (status other than 200, or octets other than those asked for). |
| `httpclient.sh` | Every kind, every scenario, round after round (the order reversed every other round), against httpasm-serve in the clear; the report in `benchmarks/results/<date>-<hhmm>-httpclient.md`. |

## The kinds

| Kind | What carries the request |
|---|---|
| `sockets` | `HttpClient` over .NET's own `SocketsHttpHandler`, its defaults: the rival. |
| `alone` | `HttpClient` over an in-memory handler answering at once: the client's own cost with no network, the floor every handler adds to. |
| `raw` | No `HttpClient`: raw .NET sockets writing a fixed request and reading Content-Length answers - the floor of .NET's socket I/O for the same exchange. |
| `blocking` | `HttpAsmHandler`'s blocking engine: the library's blocking HTTP/1.1 client, one per connection, each exchange one call on .NET's thread pool. |
| `netsockets` | `HttpAsmHandler`'s sockets engine: .NET's sockets do the I/O asynchronously, HttpAsm's HTTP/1.1 writer and parser frame each buffer. |
| `workers` | `HttpAsmHandler`'s workers engine: a server that never listens runs one worker (on the process's one CPU); each request is posted to it from the caller's thread (`httpasm_upstream_post`) and sent over its pooled connections (phase G's upstream client), its answer built on the worker. |

## Running it

```sh
dotnet build benchmarks/httpclient/Client -c Release -p:DisableTransitiveProjectReferences=true
benchmarks/httpclient/httpclient.sh 8                    # on Linux: ROUNDS=5 by default
KINDS="sockets netsockets" SCENARIOS=small benchmarks/httpclient/httpclient.sh 8   # a subset
```

Nothing may build while a run is going, and nothing else may load the machine: on Windows that includes Windows
itself, which nothing inside WSL sees - check its own load first (`typeperf "\Processor(_Total)\% Processor Time"
"\Process(vmmemWSL)\% Processor Time"`: the logical processors busy outside WSL are the first times the machine's
count over 100, less the second over 100).

## Results

See the dated reports in `benchmarks/results/`; the findings are recorded in docs/DESIGN.md, section 7.
