# The ASP.NET Core server's measurements

HttpAsm.AspNetCore.Kestrel replaces Kestrel (docs/DESIGN.md, section 7, "M5's server, pulled
forward"). Before it is built further, P0 measures what there is to win, and which way of handing
requests to .NET costs least. Everything here runs on Linux (WSL on the owner's PC), one core for
the server ("1 core everywhere"), load generators on other cores, paired rounds, the server's CPU
time per request read from `/proc`.

## What is here

| Path | What it is |
|---|---|
| `App/` | One ASP.NET Core app, served three ways: by Kestrel, by HttpAsm's server (`src/HttpAsm.AspNetCore.Kestrel`), or driven in-process with no server and no network (`AloneServer`: the app's own cost). Two apps: `minimal` (minimal APIs with routing: `GET /`, `GET /json`) and `raw` (one middleware). |
| `aspnetcore.sh` | Every measurement, interleaved round by round: Kestrel's share of a request (Kestrel's CPU per request minus the same app alone), HttpAsm's network side (`samples/Hello`, no app), and HttpAsm's server under each execution model and hand-off rival. |

## The models

| Name in `aspnetcore.sh` | Model | What happens per request |
|---|---|---|
| `aspnet-inlined-*` | Inlined | The app runs on the worker, inside the library's handler, until its first await. |
| `aspnet-ring-*` | SinglethreadDecoupled (the default) | The worker publishes each turn's requests into its own ring and never calls .NET; one .NET thread per worker (its taker) takes them, waiting on a futex while the ring is empty, and runs each until its first await. |
| `aspnet-ringpool-*` | SinglethreadDecoupled with `OffloadToThreadPool` | The rings, with the taker queueing each request to .NET's thread pool, as Kestrel runs apps. |

P0 measured more ways to hand a request from a worker to .NET, behind one switch, and the owner kept
the rings (2026-12-06, "Both, taker by default", and Inlined beside them). The ones deleted, with the
reports that measured them (`benchmarks/results/2026-12-05-2250-aspnetcore.md` and `-2341-`; their code
is commit 82fe3e19): the per-request handler deferring each exchange to .NET's thread pool directly,
through a `ConcurrentQueue` per worker drained by a pump (Kestrel's IOQueue shape), through a bounded
`Channel<T>` with a fixed set of consumers, or through the owner's `SemaphoreSlim` with an
`Interlocked` count and a pre-sized `ConcurrentQueue` - four ways within each other's noise, 1.1-1.3x
Kestrel's CPU on HTTP/1.1 against the taker's 3.07x - and the library's batch delivery (one call into
.NET per worker turn, still a pool thread woken per request: 1.19x).

Every decoupled answer also gains from the library's wake-only-when-asleep: an answer posted while
its worker is busy rings no eventfd, and the worker takes it at the end of its turn.

## Running it

```sh
dotnet build benchmarks/aspnetcore/App -c Release        # on the host (Windows or Linux)
dotnet build samples/Hello/Hello.asmproj -c Release
benchmarks/aspnetcore/aspnetcore.sh 10                   # on Linux: ROUNDS=5 by default
SERVERS="kestrel-minimal aspnet-ring-minimal" benchmarks/aspnetcore/aspnetcore.sh 10   # a subset
```

The report goes to `benchmarks/results/<date>-<hhmm>-aspnetcore.md`. Nothing may build while a
run is going: servers start from the built files round after round, and a rebuilt library would
mix versions within one report.

## Results

See the dated reports in `benchmarks/results/`; the findings are recorded in docs/DESIGN.md,
section 7.
