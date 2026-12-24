# The native checks

The .NET suite calls HttpAsm through its C ABI and checks what it returns. Some properties no test class can
reach: a run under an emulator that cannot host .NET, a fork in the middle of a server's life, a signal
that interrupts a system call, a kernel that refuses io_uring. Each of those has a C program in
`tests/native/`, built against the library and run by `tests/run-linux.sh` beside the suite (and in CI).

| Program | What it proves |
|---|---|
| `tiers` | Every version of each multi-version routine computes the same results: each input at every tier, switched with `httpasm_cpu_limit`, held to the other tiers and to an oracle written from the RFC. Inputs sit against an inaccessible page, so a version that reads past its input faults. It runs natively, and under Intel SDE, which emulates AVX-512 on a CPU without it but cannot host the .NET runtime: so the AVX-512 versions are proven equal to v1 on any machine |
| `cpu` | The CPU detection, against an independent reading of the same CPUID leaves and XGETBV: on the runner's CPU; under 13 of SDE's CPU models, from an SSE3-only Pentium 4 to AVX-512 with SHA512, each with the x86-64 level it must reach exactly; and under synthetic CPUs (`tests/native/cpuid`) that a hypervisor can offer and no real processor does - v3 without AVX2, AVX-512F without BW, DQ and VL. Every branch of the detection meets a CPU that takes it |
| `stack` | Every large frame's depth on a painted stack, then the routine on stacks too small by 64 octets to 1 KiB above a guard page, in a forked child: each run must fault inside its guard with the sentinel below intact (no stack clash). And no octet of a key left on the stack after its use (see [Memory safety](memory.md)) |
| `registers` | Every entry point keeps the registers the System V ABI says a callee keeps (rbx, rbp, r12 to r15, the stack pointer, the direction flag clear on return): an octet written past a frame's top would land on a saved register, and the caller would get it back changed |
| `residue` | What HTTP's Basic and Digest leave of a user name and a password (see [Memory safety](memory.md)) |
| `leftovers` | No copy of a proxy's credentials, nor of a request's own, stays in the process's memory: the heap with its freed blocks, the stacks of threads that ended and the library's data are searched for them once the upstream that held them is gone, whatever its dials and requests went through (see [Memory safety](memory.md)) |
| `signals` | The client and the server survive signals: a host process gets SIGCHLD, a profiler's SIGPROF, alarm timers, and a signal during a blocking call interrupts it with EINTR when its handler does not ask for restarts |
| `forks` | A server's event registrations and listeners end with its own descriptors, whatever other processes hold: with a child holding copies of the server's descriptors (every fork makes one, until its exec), a closed connection gets no more events, a stopping server's listener stops listening, and a restart's listeners take every connection - on epoll and on io_uring |
| `fallback` | A server asking for io_uring runs every worker on epoll, and serves, when the kernel refuses `io_uring_setup` - as Docker's default seccomp profile does, and an old kernel, `io_uring_disabled` or a memlock limit can |
| `deadline` | The client's deadline where no test class can take it: a system call failing once with an error that means "not now", and a server that stops reading while the client's send buffer is small |
| `dates` | The Date field's value on every day the realtime clock can hold, against glibc's `gmtime_r`: an IMF-fixdate (RFC 9110 5.6.7), English names whatever the locale |
| `resolve` | The fetcher's resolver against answers no real resolver gives on demand: an address twice, an entry of another family among them, more entries than the room, none, a failure |
| `random` | The random source on every path `getrandom` can take: fills of 0 octets to 64 MiB (which the kernel serves in two short reads), calls cut short or interrupted by a 50-microsecond timer, refusals (EPERM in a sandbox, ENOSYS on an old kernel, a filter answering nothing) returned as errors rather than spun on |
| `keylog` | The key log's build-time switch (RFC 9850: it "MUST NOT be used in a production system"): a default build logs RFC 9850's five TLS 1.3 labels on both sides of a handshake, identically; the NoKeyLog build refuses a key log callback and logs nothing |
| `faults` | Every allocation and system call failed in turn: see [Faults](faults.md) |
| `floods` | HTTP/2's published floods: see [Floods and smuggling](floods.md) |
| `ct` | Constant time under valgrind: see [Constant time](constant-time.md) |
| `xdp.sh` | AF_XDP's datapath end to end, as root - a script around the test server (`--xdp`, copy mode) and the HTTP/3 client, each in a network namespace of its own over a veth pair, so every datagram crosses the server's XDP program and its AF_XDP sockets. 23 cases: both families and io_uring, with transfers that wrap every ring's index; more workers than queues, and fewer; uneven queues; a restart in one process, and a start on a stop's heels; a link-local server and client; a client whose MAC changes; frames for another address or another station's MAC; the receive ring filled while the server was stopped; an answer made later, with nothing arriving to carry it; devices without channels or native XDP; an address of a family the server does not listen on, filled in its options all the same (no frame to it taken); refusals - an unspecified address, no zero-copy, a queue another server holds. Each checks the program attached is the server's, the datapath's counts, the namespace's kernel UDP counters unmoved, and in two cases the frames on the wire |

`HTTPASM_REQUIRE_LINUX=1` makes a native test that would skip fail instead, so nothing passes by not running;
`HTTPASM_REQUIRE_XDP=1` does the same for `xdp.sh`, which skips without root or a kernel with AF_XDP.
