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

## The rivals

P0 builds every way of handing a request from an assembly worker to .NET behind one switch
(`HttpAsmServerOptions.HandOff`, internal) and keeps the fastest; the losers are deleted then.

| Name in `aspnetcore.sh` | Model, hand-off | What happens per request |
|---|---|---|
| `aspnet-inlined-*` | Inlined | The app runs on the worker, inside the library's handler, until its first await. |
| `aspnet-threadpool-*` | SinglethreadDecoupled, ThreadPool | The handler defers the exchange and queues the request object to .NET's thread pool. |
| `aspnet-pumps-*` | SinglethreadDecoupled, Pumps | A `ConcurrentQueue` per worker, drained to the pool by a pump (Kestrel's IOQueue shape). |
| `aspnet-channel-*` | SinglethreadDecoupled, Channel | A bounded `Channel<T>`; a fixed set of consumers run the requests. |
| `aspnet-semaphore-*` | SinglethreadDecoupled, Semaphore | The owner's `SemaphoreSlim` with an `Interlocked` count and a pre-sized `ConcurrentQueue`. |
| `aspnet-batch-*` | SinglethreadDecoupled, Batch | Native: the worker defers every request itself and calls .NET once per turn of its loop with all of them, which are queued to the pool. |
| `aspnet-ring-*` | SinglethreadDecoupled, Ring | Native: the worker publishes each turn's requests into its own ring and never calls .NET; one .NET thread per worker takes them (a futex wait while the ring is empty) and runs each until its first await. |
| `aspnet-ringpool-*` | SinglethreadDecoupled, RingPool | The rings, with the taker queueing each request to the pool instead. |

Every decoupled rival also gains from the library's wake-only-when-asleep: an answer posted while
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
