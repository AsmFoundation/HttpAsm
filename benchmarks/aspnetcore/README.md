# The ASP.NET Core server's measurements

HttpAsm.AspNetCore.Kestrel replaces Kestrel (docs/DESIGN.md, section 7, "M5's server, pulled
forward"). Before it is built further, P0 measures what there is to win, and which way of handing
requests to .NET costs least. Everything here runs on Linux (WSL on the owner's PC), one core for
the server ("1 core everywhere"), load generators on other cores, paired rounds, the server's CPU
time per request read from `/proc`.

## What is here

| Path | What it is |
|---|---|
| `App/` | One ASP.NET Core app, served three ways: by Kestrel, by HttpAsm's server (`src/HttpAsm.AspNetCore.Kestrel`), or driven in-process with no server and no network (`AloneServer`: the app's own cost). Two apps: `minimal` (minimal APIs with routing: `GET /`, `GET /json`, for larger answers `GET /bytes/N` and `GET /json/N`, a list of N messages, the first two again behind a wait, `GET /later` and `GET /json/later`, JSON of which each flush leaves at once, `GET /json/now`, and for answers that leave while they are made `GET /events/N`, N server-sent events, `GET /ticks/S`, one each S seconds for as long as somebody listens, and `GET /pieces/N`, N pieces of 16 KiB) and `raw` (one middleware). |
| `aspnetcore.sh` | Every measurement, interleaved round by round: Kestrel's share of a request (Kestrel's CPU per request minus the same app alone), HttpAsm's network side (`samples/Hello`, no app), and HttpAsm's server under each execution model and hand-off rival. |
| `starts.py` | One build of the server beside another, both started anew twelve times and more, by the cycles of their own threads: for a change that is worth some hundredths, which one start cannot tell from chance (below). |
| `streams.py` | What thousands of open event streams cost a server: the memory that each holds, and the CPU time of each event. |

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

What the rings cost depends on the library below them too: an answer posted while its worker is
awake rings nobody, of those posted while it sleeps the first two ring, and the worker sends all that a
connection's streams were answered in one go. Such a change to the library is measured behind the same app by
`HTTPASM_BASE_LIB` (below).

## Running it

```sh
dotnet build benchmarks/aspnetcore/App -c Release        # on the host (Windows or Linux)
dotnet build samples/Hello/Hello.asmproj -c Release
benchmarks/aspnetcore/aspnetcore.sh 10                   # on Linux: ROUNDS=5 by default
SERVERS="kestrel-minimal aspnet-ring-minimal" benchmarks/aspnetcore/aspnetcore.sh 10   # a subset
HTTPASM_BASE_LIB=/path/of/a/folder benchmarks/aspnetcore/aspnetcore.sh   # beside another libhttpasm.so, which lies in that folder
HTTPASM_BASE_APP=/path/of/a/folder benchmarks/aspnetcore/aspnetcore.sh   # beside another commit's server: App/bin/Release/net10.0 as it built it
QUIET=4 benchmarks/aspnetcore/aspnetcore.sh              # on a machine that others use: wait until they keep fewer than 4 processors busy
SERVER_CPUS=0-3 CLIENT_CPUS=4-13 benchmarks/aspnetcore/aspnetcore.sh   # four processors for each server, and the load on others
dotnet build benchmarks/aspnetcore/App -c Release -p:HttpAsmPackages=0.1.0-prerelease2   # a published version, as its users get it, in the tree's place
benchmarks/aspnetcore/starts.py before=/path/of/another/net10.0:inlined now=benchmarks/aspnetcore/App/bin/Release/net10.0:inlined h1 h2    # two builds, twelve starts of each
benchmarks/aspnetcore/starts.py kestrel=benchmarks/aspnetcore/App/bin/Release/net10.0:kestrel ours=benchmarks/aspnetcore/App/bin/Release/net10.0:ring h2-65536 h2json-600    # answers of 64 KiB, and of 600 messages in JSON
benchmarks/aspnetcore/starts.py --h2load H2LOAD --h3client H3CLIENT kestrel=... ours=... h1-tls h2-tls h3 h1v-tls h3v    # over HTTPS and HTTP/3, and a visit with its handshake
benchmarks/aspnetcore/streams.py kestrel=benchmarks/aspnetcore/App/bin/Release/net10.0:kestrel ours=benchmarks/aspnetcore/App/bin/Release/net10.0:ring    # 10,000 open streams of server-sent events
```

- **One start of a .NET server is one draw.** Where the process has its code and its objects moves what a request costs by up to a tenth either way, for as long as it lives, and every round of that start agrees with it. In one
  report of `aspnetcore.sh` the rings had become 6% dearer, in all six rounds; an hour earlier the same two builds had said 8% cheaper; over twelve starts of each they cost the same (2026-12-29). So `aspnetcore.sh`, whose servers start
  once, is for what lies further apart than that, as Kestrel and this server do, and `starts.py` for one build beside another.
- **`HTTPASM_BASE_LIB`** runs `samples/Hello` and HttpAsm's three models on that library as well, and the report gets a table of what the library's
  change is worth behind ASP.NET Core, paired round by round. The .NET side is this tree's on both.
- **`HTTPASM_BASE_APP`** runs the three models of another commit's server, .NET side and library, for the same table: what a change of
  `HttpAsm.AspNetCore.Kestrel` is worth. One of the two at a time.
- **`QUIET`** makes every measurement wait for a quiet machine, `PATIENCE` seconds (900) altogether at the most, and the report says how quiet it was. Do not
  publish a run without it from a machine that somebody else may use: one whose load rose to 79 while it ran had a library 1.3 times dearer than itself.
  In a virtual machine it sees the guest alone, and the host has to be asked too ([why](../server/README.md)): `QUIET_ASK` is a command that says how many processors others keep busy there,
  as [`../host-load.sh`](../host-load.sh) does. A measurement then waits for a quiet host as well, and one that others walked into is made again.
- **`SERVER_CPUS`** (0) gives the server more than one processor, and it starts a worker for each, `samples/Hello` too. The report then has what the owner asked for on 2026-12-28, C# on
  four cores beside assembly on four cores: requests a second of each, and how many of its processors each kept busy. One that left some idle was not the limit: something else was, the load generator or
  what cannot run side by side, and its requests a second are the least it can do.
- **Four processors of a virtual machine are not four cores** until something holds them there: [`../host-pin.sh`](../host-pin.sh) does, for the time of a run.
- **Under WSL2 a server on one core pays for waking the load:** its threads sleep between two answers, and each wake is a trip through the hypervisor. Kestrel took 15.2 µs a request over HTTP/1.1 on a Core i9 so, and 9.4 with the load's processors kept awake by
  [`../awake.c`](../awake.c), whose head says how to use it and where it does harm (2026-12-29).
- **Kestrel at its best:** `kestrel-tuned-minimal` has the settings of [.NET's own TechEmpower entry](https://github.com/TechEmpower/FrameworkBenchmarks/tree/master/frameworks/CSharp/aspnetcore), and
  `kestrel-inlined-minimal` runs the app on the thread that reads the socket, as `Inlined` does here. Neither runs unless `SERVERS` names it.
- **`-p:HttpAsmPackages=VERSION`** builds the app on the packages of nuget.org. `HTTPASM_LIB` then names the folder of the package's library for `samples/Hello`, and `MEASURED` is what the report
  calls it all.

The report goes to `benchmarks/results/<date>-<hhmm>-aspnetcore.md`. Nothing may build while a
run is going: servers start from the built files round after round, and a rebuilt library would
mix versions within one report.

## Results

See the dated reports in `benchmarks/results/`; the findings are recorded in docs/DESIGN.md,
section 7.
