# What the server costs

Three measurements of HttpAsm's server by itself, this tree's library beside those of other commits. They are for a
change to what every connection has or every request takes: whoever needs nothing of it should not pay for it.

| | What it tells | On a busy machine |
|---|---|---|
| `server.sh memory` | KiB of the server's resident memory for one connection: idle after a small answer, idle after 1 MiB, and with a client that reads nothing; over HTTP/1.1 and HTTP/2, in the clear and over TLS, and idle over HTTP/3. Each figure, and in brackets the most that it ever was | says the same |
| `server.sh cycles` | Processor cycles (user mode and kernel), instructions and system calls of the worker for one request, one library beside another in paired turns, and the ratio of their requests a second | waits for quiet moments, and says how quiet they were |
| `server.sh answers` | The same where another thread than the worker gives every answer, as in the ASP.NET Core server's default model, without .NET | as above |

```sh
# on Linux, from the repository's root: the commit before a change beside the tree
benchmarks/server/server.sh memory  before=HEAD~1 now=here
benchmarks/server/server.sh cycles  before=HEAD~1 now=here h1-128 h2-128 h2-128-tls
benchmarks/server/server.sh cycles  before=HEAD~1 now=here h3v-128      # a whole visit over HTTP/3, handshake and all
benchmarks/server/server.sh answers before=HEAD~1 now=here
OPTIONS="--connections 1000 --turn 2" benchmarks/server/server.sh cycles before=HEAD~1 now=here h2s-128
```

With many connections a turn has their handshakes and their ends in it, which h2load does anew each time: let a turn last (`--turn 2`), and put the same library on
both sides as well (`a=here b=here`) before a difference of some hundredths is believed.

## What is here

- **`server.sh`** builds the libraries and the programs, says what the figures belong to, and calls the two below.
- **`memory.py`** opens the connections, waits until the server gave back what it gives back, and divides. Every connection that
  waited is asked once more at the end: one that costs nothing because it is gone would look best of all.
- **`cycles.py`** keeps both servers up, each on a processor of its own, and lets h2load (from other processors) load them in
  turn, the order turned round every other time. Its measure is the hardware counters of the server's own threads. What else runs on the
  machine makes a turn dearer and never cheaper, so a side's figure is the mean of its cheapest quarter of turns; the median of
  the rounds' own ratios stands beside it. Put one library on both sides first: what those differ by is the machine's.
- **`h3client.c`** is the clients over HTTP/3, on the library's own QUIC client: some that ask once and wait, and visitors that connect, ask
  once and leave.
- **`ringserve.c`** is a server whose answers all come from another thread: ring delivery, and one thread for each worker that takes the
  requests and answers them. The other two run `tests/interop/serve.c` (httpasm-serve).

The results are dated files in `benchmarks/results/`.
