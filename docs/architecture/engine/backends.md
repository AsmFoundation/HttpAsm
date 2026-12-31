# epoll and io_uring

Each worker waits and does its I/O through one of two backends. Both drive the same connection code: only
the waiting, and who issues the receives and sends, differ.

| | epoll (the default) | io_uring (`HTTPASM_SERVER_URING`) |
|---|---|---|
| Waiting | `epoll_wait` (`epoll_pwait2` with QUIC) | the worker's own ring: one `io_uring_enter` a turn submits the turn's work and waits for the next completions |
| Readiness | a lasting registration per connection | one-shot polls, armed again as interest changes; a writer's poll is multishot |
| I/O | `recv` and `send` per ready connection | the RECVs, SENDs and polls of every ready connection in the one `io_uring_enter` |
| UDP | `recvmmsg`, `sendmmsg` | a one-shot poll, then `recvmmsg` and `sendmmsg` as under epoll |
| Needs | any kernel the library runs on | Linux 5.13 |

## Why epoll is the default

Measured on one core, the first two on Linux 5.15:

- **TCP (2026-11-23):** io_uring as built cost 5.10 to 5.46 µs of server CPU per HTTP/1.1 keep-alive
  request against epoll's 4.99, and was never cheaper in five interleaved rounds; pipelined and over HTTP/2
  the two were within the noise. The likely cost is the one-shot poll armed again for every request, which
  epoll's lasting registration does not pay.
- **QUIC (2026-12-08):** small requests cost the same on both (1.04 µs on epoll, 1.08 and 1.02 on
  io_uring). 1 MiB answers cost io_uring 7-12% less of the server's own work, and 21-25% less on loopback
  with a load that sleeps - most of that the load's wake-ups, which loopback charges to the sender's
  system time - while TCP stays 6-9% cheaper on epoll (4.30 µs against 4.67 and 4.58).
- **Where a system call is dear (2026-12-29):** on a Xeon of 2013 under Linux 6.12, where one that does nothing takes twelve
  times as long as on the machine of the other figures, io_uring as built does 0.95 times epoll's requests in the same
  processor time over HTTP/1.1, 0.99 pipelined and 0.97 over HTTP/2. Fewer system calls alone do not make it cheaper.

So epoll stays the default, and **a server serving mostly large answers over QUIC asks for io_uring**.

What was tried and not kept: a RECVMSG operation kept armed on each UDP receive slot - one system call a turn
where the kept design makes three - lost by 38-47%: a submission and a completion per GRO message cost more
than `recvmmsg`'s batch. The levers still to measure need newer kernels than the measuring machine's 5.15:
multishot receives into provided buffers (6.0), DEFER_TASKRUN, zero-copy sends.

## Falling back

A worker whose ring the kernel refuses runs on epoll, worker by worker: Docker's default seccomp profile
refuses every ring, as do old kernels, `io_uring_disabled` and memory-lock limits. `httpasm_server_io`
tells what the running workers use: all on io_uring, all on epoll, or mixed. `tests/native/fallback` runs a
server asking for io_uring under a seccomp filter that refuses `io_uring_setup`, and checks that it serves.

**The memory-lock footgun:** Linux 6.14 to 7.2 charge each worker's ring to the user's `RLIMIT_MEMLOCK`
(84 KiB, up to 144 KiB while the kernel rounds its allocation up) - a regression reverted upstream on
2026-10-06 and backported to stable kernels. The limit is shared by all of the user's processes (8 MiB by
default on Ubuntu 24.04: at least 57 rings), and a worker past it silently runs on epoll. On such kernels,
raise the limit for large or many servers (`ulimit -l`, systemd's `LimitMEMLOCK=`) and check
`httpasm_server_io`.

**The interrupted-call footgun:** the rings are made by the thread that calls `httpasm_server_start`. Once a ring is gone, the
kernel has a piece of work to do in every thread that used it, and wakes the thread for it as for a signal. So a call that this
thread waits in when the server has stopped can end with `EINTR`, though no signal came and no handler is set. Measured on Linux
6.12, 13 to 69 ms behind the ring's close: `epoll_wait` ends so, and `recv` on a socket with `SO_RCVTIMEO`; `poll`, `select`,
`nanosleep`, `sem_timedwait` and a `recv` without a time limit go on by themselves. The library makes its own calls again, and so
should the program.

## io_uring's safety, by construction

- **Every RECV and SEND carries `MSG_DONTWAIT`,** so it completes or fails inside the `io_uring_enter` that
  submits it: the kernel never keeps a pointer into a connection's buffers past that call, and the buffers
  move and compact as under epoll.
- **A connection's submissions are written only right before `io_uring_enter`,** from its state at that
  moment. A connection closed in between is skipped, so no submission can name a descriptor number the
  kernel has since given to a new connection.
- **The kernel has all of them before the worker does anything else.** Each names a descriptor's number, a
  buffer and maybe a body that was lent, and all three are somebody else's once the connection is closed.
  Where the kernel has no memory for a request it takes fewer than it was given, or none, and what is left
  is handed over again at once. (0.1.0-prerelease1 left it to the next turn, so that one client's octets
  could go to another: a test that refuses such calls on purpose showed it every time.)
- **A connection's operations are counted until their completions are handled,** and a closed connection
  is freed only at zero: its armed poll's completion is its last reference.
- **A poll is removed with an asynchronous cancel, sent again when the kernel answers `-EALREADY`.** An
  armed poll holds the socket's file, and the close sends no FIN while it stays. The earlier design - the
  removal operation, its answer never read - left a writer's poll armed in 15 of 640 stress runs (Linux
  5.15.153), each keeping a closed connection's socket open; the cancel, read and retried, failed in none.
- **A writer's poll is multishot** because kernels before 2026-10-29 add POLLRDHUP to every io_uring poll:
  a half-closed peer would complete a one-shot poll for room at once, every time it was armed.
- **A connection that stops with its share of a turn is brought back by a completion of nothing** (a no-op).
  A multishot poll completes when a full socket has room again, and this one's socket may never have been full.
- **Completions are handled in submission order,** and deferred answers only after a batch's completions,
  so nothing moves a buffer between an operation and its completion's handling.
