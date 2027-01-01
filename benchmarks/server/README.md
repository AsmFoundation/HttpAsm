# What the server costs

Four measurements of HttpAsm's server by itself, this tree's library beside those of other commits. They are for a
change to what every connection has or every request takes: whoever needs nothing of it should not pay for it.

| | What it tells | On a busy machine |
|---|---|---|
| `server.sh memory` | KiB of the server's resident memory for one connection: idle after a small answer, idle after 1 MiB, and with a client that reads nothing; over HTTP/1.1 and HTTP/2, in the clear and over TLS, and idle over HTTP/3. Each figure, and in brackets the most that it ever was | says the same |
| `server.sh cycles` | Processor cycles (user mode and kernel), instructions and system calls of the worker for one request, one library beside another in paired turns, and the ratio of their requests a second | waits for quiet moments, and says how quiet they were |
| `server.sh answers` | The same where another thread than the worker gives every answer, as in the ASP.NET Core server's default model, without .NET | as above |
| `server.sh latency` | How long requests take that come at a rate of their own, to handlers that take no time, some microseconds, or milliseconds now and then: the median, three percentiles and the mean | makes a run again in which somebody else had one of its two processors |

```sh
# on Linux, from the repository's root: the commit before a change beside the tree
benchmarks/server/server.sh memory  before=HEAD~1 now=here
benchmarks/server/server.sh cycles  before=HEAD~1 now=here h1-128 h2-128 h2-128-tls
benchmarks/server/server.sh cycles  before=HEAD~1 now=here h3v-128      # a whole visit over HTTP/3, handshake and all
benchmarks/server/server.sh answers before=HEAD~1 now=here
benchmarks/server/server.sh latency before=HEAD~1 now=here 20@20000 0+1000:10@20000   # 20 µs each; and one in a hundred of 1 ms among quick ones
OPTIONS="--connections 1000 --turn 2" benchmarks/server/server.sh cycles before=HEAD~1 now=here h2s-128
```

With many connections a turn has their handshakes and their ends in it, which h2load does anew each time: let a turn last (`--turn 2`), and put the same library on
both sides as well (`a=here b=here`) before a difference of some hundredths is believed.

**In a virtual machine the quiet is the guest's alone.** Its processors are threads of the host's, and what other guests or the host itself run beside them takes half of a core
without a word in any counter of the guest. On 2026-12-28 every server cost twice what it had cost that morning while the guest counted 0.0 busy processors: somebody's builds
ran on the host. So `cycles` and `answers` take the command `QUIET_ASK` from the environment, which says how many of the host's processors others keep busy. A turn waits until they are fewer than
`QUIET_HOST` (3), and one that they walked into is made again. [`../host-load.sh`](../host-load.sh) is such a command for a Proxmox host.

[`../host-pin.sh`](../host-pin.sh) goes one step further, for a run that has to say "four cores": it holds the guest's processors to chosen ones of the host's while the run lasts, two of which would otherwise
share a core whenever the host's scheduler finds it convenient.

What it costs not to ask, from 170 measurements of `aspnetcore.sh` over the host's log (ten cores with two threads each; a measurement's own cheapest round of five is 1):

| Processors that others kept busy on the host | 0 to 1 | 1 to 2 | 2 to 3 | 3 to 4 | 4 to 5 | 5 to 6 | 6 to 7 | 7 to 11 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| A request's processor time, at the median | 1.00 | 1.02 | 1.04 | 1.10 | 1.16 | 1.23 | 1.35 | 1.52 |

## What is here

- **`server.sh`** builds the libraries and the programs, says what the figures belong to, and calls the two below.
- **`memory.py`** opens the connections, waits until the server gave back what it gives back, and divides. Every connection that
  waited is asked once more at the end: one that costs nothing because it is gone would look best of all.
- **`cycles.py`** keeps both servers up, each on a processor of its own, and lets h2load (from other processors) load them in
  turn, the order turned round every other time. (`--server-cpus 3,3` puts both on one: the one that is not asked sleeps, and nobody
  has to know how alike two processors are.) Its measure is the hardware counters of the server's own threads. What else runs on the
  machine makes a turn dearer and never cheaper, so a side's figure is the mean of its cheapest quarter of turns; the median of
  the rounds' own ratios stands beside it. Put one library on both sides first: what those differ by is the machine's.
  With more `--connections` at once than a listener's backlog has room for, 4,096, let a turn last 1.5 seconds (`--turn 1.5`). Whoever found the queue full is connected a second later,
  and an h2load (1.64) whose clients are connected only once its time is over has them ask on for ever: two fresh servers in ten met that in a turn of one second, whatever the library.
- **`h3client.c`** is the clients over HTTP/3, on the library's own QUIC client: some that ask once and wait, and visitors that connect, ask
  once and leave.
- **`ringserve.c`** is a server whose answers all come from another thread: ring delivery, and one thread for each worker that takes the
  requests and answers them. `memory` and `cycles` run `tests/interop/serve.c` (httpasm-serve). Both lend their answers' bodies instead of having them copied when they are told to (`--lend 1`,
  `--lend on`), which `server.sh` never does: to hold one way against the other, give `cycles.py` a program for each side that starts one of them so.
- **`latency.py`** is the other half of the truth about a change that saves cycles by putting work together: whom does it keep waiting? It
  starts a server for each run, sends it requests at a rate of their own, and gives every build of a round the same requests at the same
  moments. A rate says little by itself: what counts is how busy it keeps the processor, so look at the load that `cycles` calls a full one first.
- **`openload.c`** is its client. A request's time counts from when it was due, whether or not a connection was free, so a server that
  falls behind cannot hide it by being asked less often, as it can from a client that waits for each answer.
- **`workserve.c`** is its server, whose handler works for as many microseconds as the target says.

**Two processors of a virtual machine may be the two threads of one core**, and it does not say which. A server whose second thread is taken by its own load, or by a
neighbour's, costs half as much again, and a change that spares the caches looks better there than it is. The host knows: `/proc/PID/task/TID/status` of the machine's
threads has the processor that each may run on, and `/sys/devices/system/cpu/cpuN/topology/thread_siblings_list` which two are one core.

The results are dated files in `benchmarks/results/`.
