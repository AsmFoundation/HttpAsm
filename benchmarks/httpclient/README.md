# The HttpClient handler's measurements

HttpAsm.Net.Http's `HttpAsmHandler` is an `HttpClient` handler whose connections and protocols are HttpAsm's
(docs/DESIGN.md, section 7, "M5's client"). Before it is built further, phase C0 measures what there is to win
against .NET's own `SocketsHttpHandler`, and which engine carries requests most cheaply (the owner's pick of
2026-12-12: measure three, keep the fastest as the default, and keep another where it wins). Everything here runs on
Linux (WSL on the owner's PC, or a Linux machine of its own: C0's runs of 2026-12-14 were on a Xeon E5-2690 v2, the
PC being busy), one CPU for the client ("1 core everywhere"), the server on other CPUs, paired rounds, the client's
CPU time per request from the process itself.

## What is here

| Path | What it is |
|---|---|
| `Client/` | `httpclient-bench`: one client kind against one URL, a number of requests in flight, a warm-up, then a timed window; prints the window's requests, octets and CPU, and every failure (status other than 200, or octets other than those asked for). |
| `httpclient.sh` | Every kind, every scenario, round after round (the order reversed every other round), against httpasm-serve in the clear; the report in `benchmarks/results/<date>-<hhmm>-httpclient.md`. |
| `chunkserve.c` | The server of `CHUNKED=on`: answers that name no length, in chunks of 16 KiB. |

## The kinds

| Kind | What carries the request |
|---|---|
| `sockets` | `HttpClient` over .NET's own `SocketsHttpHandler`, its defaults: the rival. |
| `alone` | `HttpClient` over an in-memory handler answering at once: the client's own cost with no network, the floor every handler adds to. |
| `raw` | No `HttpClient`: raw .NET sockets writing a fixed request and reading Content-Length answers - the floor of .NET's socket I/O for the same exchange. |
| `blocking` | `HttpAsmHandler`'s blocking engine (`HttpAsmClientEngine.Blocking`, opt-in): the library's blocking HTTP/1.1 client, one per connection, each exchange one call on .NET's thread pool. |
| `workers` | `HttpAsmHandler`'s workers engine (`HttpAsmClientEngine.Workers`, the default): a server that never listens runs one worker (on the process's one CPU; `WORKERS` gives more); each request is posted to it from the caller's thread (`httpasm_upstream_post`) and sent over its pooled connections (phase G's upstream client), its answer built on the worker. Over HTTP/2 every request of an origin goes to one worker's one connection, as `SocketsHttpHandler` keeps one. |
| `workers-perworker` (HTTP/2) | `workers` with each worker's own HTTP/2 connection to the origin: the connection model C3e measured against the default (`HttpAsmClientOptions.Http2ConnectionPerWorker`, public since the owner's pick of 2026-12-19). |
| `workers-multi`, `sockets-multi` (HTTP/2, not by default) | `workers` and `sockets` with `EnableMultipleHttp2Connections`: another connection once one carries as many streams as the server allows. `sockets-multi` sets no TLS trust of its own: HTTP/2 in the clear alone. |

## Above the connection (C5)

`gzip`, `br`, `zstd` and `deflate` read a JSON text of 1 MiB as a server coded it (`gzip -6`, `brotli -q 5`, `zstd -3`), `gzip-16k`, `br-16k` and `zstd-16k` one of 16 KiB with 32
requests in flight, and `plain-json` the text as it is; `small-asked` and `plain-json-asked` ask for the codings and get none, which shows what the asking and the look at each answer
cost; `redirect` is sent on once, `cookie` sends one cookie, `private` sends credentials ahead, `forward` goes through an HTTP proxy.
`digest` does what `private` does by Digest, which .NET's handler never sends ahead; `private-asked` and `digest-asked` send nothing ahead, so that each request is refused first;
`unasked` is `small` with credentials that nobody asks for.
`crowd` and `crowd-64k` have 256 requests in flight for 128 octets and 128 for 64 KiB, for a program that limits its connections (`CONNECTIONS=N`, both handlers).
Both handlers are set alike for each (`HTTPCLIENT_BENCH_DECOMPRESS`, `_CREDENTIALS`, `_PROXY`, `_CONNECTIONS`), whatever either does by default. The texts are made at the start (python3, gzip, brotli
and zstd), or come from a folder made before (`FILES`). .NET 10 has no Zstandard: leave `sockets` out there. `DECOMPRESS=default` leaves `HttpAsmHandler`'s own setting for codings alone
instead of setting it: they are undone then too, by the rule it has while nobody set anything. `PROXY=default` leaves the proxy to both handlers, which ask the system's for each request
then; with both set, `small-asked` is what a request costs a program that set nothing at all.

C0's reports of 2026-12-14 also have `netsockets`, a third engine (.NET's sockets doing the I/O, HttpAsm's HTTP/1.1
writer and parser framing each buffer), which cost more than `SocketsHttpHandler` in every scenario and was removed by
the owner's pick that day.

## The scenarios

| Scenario | Request | In flight | What it shows |
|---|---|---:|---|
| `small` | `GET /bytes/128` | 32 | A request's cost when many are in flight: the client's one CPU is the limit. |
| `large` | `GET /bytes/1048576` | 4 | A large body's cost, per octet. |
| `serial` | `GET /bytes/128` | 1 | One request at a time: each round trip's whole cost lands on the client's CPU. |
| `slow` | `GET /later/50` | 256 | Many requests waiting on a slow origin, which answers each 50 ms after it came (5,120 a second at most): whether a kind keeps them all waiting at once - its requests/s says it. |
| `mixed` (not by default) | `GET /bytes/1048576`, then seven `GET /bytes/128`, cycled | 8 | One large answer among small ones: whether a body buffer kept for the large answer, or given back and grown again, costs the small ones anything (C1's buffer study). |
| `upload` (not by default) | `POST /sink` with 1 MiB | 4 | The request's side alone: httpasm-serve counts the octets and answers the count, which the bench checks; the cost is per uploaded octet (`HTTPCLIENT_BENCH_UPLOAD`). |
| `small-upload` (not by default) | `POST /sink` with 1 KiB | 32 | An API's typical request body: where copying it costs little, whether sending it otherwise costs more; the cost is per request. |
| `flushes`, `flushes-1` (not by default) | `POST /sink` with 1,000,000 octets in messages of 100, or 10,000 in messages of one, a flush behind each | 4 | What a message costs that is to be heard at once, as in a stream of gRPC's: per octet, so 100 times that for a message of 100. |
| `upload-4k`, `upload-16k`, `upload-64k` (not by default) | `POST /sink` with 4, 16 or 64 KiB | 16 | The sizes between: where lending a body starts to cost less than copying it; the cost is per request. |

Each kind's figures come with where its CPU went (`getrusage` around the window): how busy the one CPU was, the
kernel's share, and per request the minor page faults and the context switches.

`COUNT=on` adds the instructions a request takes, the client's own and the kernel's, which `perf stat` counts over the timed window alone. It is for a machine
that others use too: there a request's CPU time swings from round to round, and its instructions hardly do. They say who does less, not who is faster by how much,
and may be wrong about who is faster at all: a switch between threads costs far more than its instructions, and one `rep movsb` counts as one, whatever it moves and however long it takes. On 2026-12-25 .NET's handler took twice our instructions for a long
answer in chunks, and half our time.
`WARMUP=10` with it: under load .NET's compiler needs longer to settle than the usual eight seconds. (Two were usual until 2026-12-29. On one core of a Xeon E5-2690 v2 they were not enough even on a quiet one: .NET's handler over TLS made
8,099 requests a second behind them, and 12,408 behind five.) `PERF="sudo -n perf"` where the machine lets root alone count.

## Running it

```sh
dotnet build benchmarks/httpclient/Client -c Release -p:DisableTransitiveProjectReferences=true
benchmarks/httpclient/httpclient.sh 8                    # on Linux: ROUNDS=5 by default
KINDS="sockets workers" SCENARIOS=small benchmarks/httpclient/httpclient.sh 8   # a subset
TLS=on KINDS="sockets alone blocking workers" benchmarks/httpclient/httpclient.sh 8   # every scenario over https
```

`TLS=on` (C1's https) runs every scenario over https: the bench writes a P-256 root and a leaf for localhost and
127.0.0.1 (`httpclient-bench makecert <dir>`), httpasm-serve presents the leaf with http/1.1 alone over ALPN, and every
kind trusts that root alone - `SocketsHttpHandler` through `CustomRootTrust` without revocation checks,
`HttpAsmHandler` through `HttpAsmTlsOptions.TrustedRoots` - so both validate the same chain. `raw` has no TLS and is
refused there.

`CHUNKED=on` (C5) has the answers of `/bytes/N` come in chunks of 16 KiB, without a length, as a program sends a content that it makes as it goes: from `chunkserve.c`, and with `TLS=on` through an nginx
before it, which writes chunks of its own. It is for `small`, `large`, `serial` and the scenarios that read a body as a stream:

```sh
CHUNKED=on KINDS="sockets workers" SCENARIOS="stream-16k stream-64k streams" benchmarks/httpclient/httpclient.sh 8
```

`H2=on` (C3e, the client's HTTP/2) makes every request HTTP/2 alone - version 2.0 under `RequestVersionExact` for every
kind, so none falls back to HTTP/1.1 unseen: by prior knowledge in the clear (httpasm-serve takes h2c on the same port),
or with `TLS=on` over ALPN's h2, which httpasm-serve then offers alone. Its kinds default to `sockets workers
workers-perworker`; `raw` and `blocking` speak HTTP/1.1 alone and are refused. `WORKERS` (default 1) is the workers
kinds' worker count: with one, on the client's one CPU, the two connection models do the same work - their ratio is
the run's own noise -, so they differ only when `CLIENT_CPU` gives as many CPUs:

```sh
H2=on benchmarks/httpclient/httpclient.sh 8                                   # 1 core: the models alike
H2=on WORKERS=4 CLIENT_CPU=0-3 SERVER_CPUS=4-7 benchmarks/httpclient/httpclient.sh 8   # 4 cores: the models apart
H2=on WORKERS=4 CLIENT_CPU=0-3 SERVER_CPUS=4-7 KINDS="sockets sockets-multi workers workers-multi" SCENARIOS=slow \
  benchmarks/httpclient/httpclient.sh 8                                       # past the server's stream limit
```

`TIMES=4` is for a client of four cores: four times each scenario's requests in flight, for 32 keep one core busy, and four cores would wait for eight each. With it `SERVER_GC=on`, the collector that
ASP.NET Core applications have. The report says requests a second beside `SocketsHttpHandler`'s as well as the cost, and how many processors each kept busy: where one connection carries everything, over
HTTP/2 and HTTP/3, neither handler fills four cores:

```sh
TLS=on TIMES=4 WORKERS=4 SERVER_GC=on CLIENT_CPU=0-3 SERVER_CPUS=4-13 SERVER_WORKERS=10 KINDS="sockets workers" benchmarks/httpclient/httpclient.sh 5
```

`QUIET`, `PATIENCE`, `QUIET_ASK` and `QUIET_HOST` (`../quiet.sh`) are for a machine that others use too: a measurement waits for a quiet moment, and is made again where somebody walked into it. Four
processors of a virtual machine are four cores only while [`../host-pin.sh`](../host-pin.sh) holds them there. Under WSL2 a client on one core pays for waking its server's threads, more than a small request takes by
itself, and not as much with one handler as with another: keep the server's processors awake there with [`../awake.c`](../awake.c), whose head says how and where not (2026-12-29). A client built with `-p:HttpAsmPackages=VERSION` has that version's package of nuget.org in
the tree's place.

`H3=on` (C4g, the client's HTTP/3) makes every request HTTP/3 alone, version 3.0 under `RequestVersionExact`, over
`TLS=on`'s certificates: httpasm-serve takes QUIC on the same port. Its kinds default to `sockets workers`. .NET speaks
HTTP/3 through msquic, whose `libmsquic.so.2` it must find: `MSQUIC` names its folder where the system has none, as the
one `benchmarks/h3/build.sh` builds from msquic's own release.

```sh
H3=on MSQUIC=~/.cache/httpasm/h3rivals/msquic/build/bin/Release benchmarks/httpclient/httpclient.sh 8
```

Both handlers must reach the server at one address. .NET's QUIC takes no server named by its IP address and dials only the
first one `localhost` has, which is `::1` on many hosts; HttpAsmHandler dials the IPv4 one. Where they differ the script
stops, and a mount namespace with a hosts file of its own lets it run, with nothing changed for the rest of the host (as root):

```sh
printf '127.0.0.1 localhost\n' > /tmp/bench-hosts
unshare -m sh -c 'mount --bind /tmp/bench-hosts /etc/hosts && H3=on benchmarks/httpclient/httpclient.sh 8'
```

msquic sets its threads' affinity itself, so `taskset` does not keep .NET's HTTP/3 on the client's CPUs. As root, with systemd, the
script puts each client into a scope with a CPU set of its own, which does; the report says which it was.

The server may have 1,024 packets in flight to each client there (`httpasm-serve --flight 1024`). At the library's default of 256 it was the
server that bounded the 1 MiB answers, with the client idle a third of the time.

On a measuring host without a C compiler or .NET of its own, `SERVE` names a prebuilt httpasm-serve (its library
beside it) and `DOTNET` a .NET 10 muxer with its runtime, and `MEASURED` the commit the report names.

Nothing may build while a run is going, and nothing else may load the machine: on Windows that includes Windows
itself, which nothing inside WSL sees - check its own load first (`typeperf "\Processor(_Total)\% Processor Time"
"\Process(vmmemWSL)\% Processor Time"`: the logical processors busy outside WSL are the first times the machine's
count over 100, less the second over 100).

## Results

See the dated reports in `benchmarks/results/`; the findings are recorded in docs/DESIGN.md, section 7.

What the content codings' stage costs (C5) is `2026-12-25-0141`: an answer that is not coded and one that is, in each coding, by the handler's own rule and by the option, and the rival sizes of its buffers and of the
decoders it keeps. It was counted (`COUNT=on`) beside others' work: read its instructions, not its times.

What a request pays that needs nothing of C5, and what a redirect and a cookie cost, is `2026-12-25-0823`: the handler as it comes (`PROXY=default DECOMPRESS=default`, `small-asked`) beside .NET's, beside itself at the end of C4 and beside its rivals, over HTTP/1.1 and HTTP/2. Counted likewise, with `WARMUP=30`: the
machine was so busy that ten seconds left .NET's compiler behind.

What proxies cost (C5) is `2026-12-25-0406`: a request without one, one that an HTTP proxy reads, one in a kept tunnel, and a connection a request over https, directly, by CONNECT through squid and in SOCKS 5
through microsocks. Counted likewise. `PROXY=http://127.0.0.1:3128 PROXY_NAME=squid` sends every kind's requests through a proxy that runs already.

Who keeps a program's limit on its connections (C5), and what comes through under it, is `2026-12-25-1718-httpclient-limit`: limits of 1 to 256 over eight workers, beside .NET's handler, beside one worker that carries them all and beside a share of the limit for each. These are times, not counts: single samples of two seconds, each kept only where the
machine's host left the virtual one alone meanwhile. What the count costs a request that never waits, and what holding its place costs it, is `2026-12-25-1731`, counted.

What long answers read as streams cost over HTTP/1.1, by how they come (C5), is `2026-12-26-0302`: with a length and in chunks, in the clear and over TLS, before a read got all of a turn and since.

What contents cost over TLS (C5) is `2026-12-26-0431`: in one piece, as streams and in chunks, over HTTP/1.1 and HTTP/2, before a client sealed whole records and since.

What C5 cost whoever needs nothing of it is `2026-12-26-0523-httpclient-c4`: C4's handler and C5's side by side, with .NET's beside them.

What everything costs at C5's end is `2026-12-26-0542`: every scenario over every protocol, and what lies above the connection, from one build, each on two machines. `docs/benchmarks/httpclient.md` begins with its tables.

C4g's reports of 2026-12-23 are several runs each, one file a question, each with what its kinds' labels were and what else its machine
did: the runs of record on a quiet virtual machine (`-1646`: HTTP/3 on one core and on four, HTTP/2, HTTP/1.1) and on a busy host (`-1843`), and the
rivals behind them - how a client's worker is scheduled (`-1449`, `-1626`), a pacer that keeps what a late wake earned (`-1552`), a server's
packets in flight (`-1557`), receive buffers (`-1602`), the pacer's burst gate (`-1611`). The findings are "C4g" in docs/DESIGN.md's section 7.

C3e's six reports of 2026-12-19 (`2026-12-19-1647` to `-1755`) carry a line saying what their kinds' labels were: the
rival builds (`v0` to `v3`) and the two models' names before the default changed (`workers` then one connection per
worker, `workers-one` one per origin) live only in docs/DESIGN.md's record, "C3e, measured".
