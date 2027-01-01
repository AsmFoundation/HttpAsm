# Configuration

Most of HttpAsm is configured through the structures each call takes - the server's options, the TLS and QUIC
configurations - and their pages say what each field does. This page gathers what is configured elsewhere: the
environment, the build, and the system.

## The environment

| Variable | Read | Effect |
|---|---|---|
| `HTTPASM_CPU` | once, when the library loads | caps the CPU tiers: `native` (or unset) for all, `v1` to `v4` for at most that level, then `,-group` items to drop groups (`v3,-vaes`, `-sha`). **Anything invalid selects v1,** so a typo never leaves the faster code running unnoticed |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | by `httpasm_trust_store_load_system` and `_load_first` | the file that is read in the place of the system's bundle; the folders that are read in the place of the system's, `:` between them. Each stands for its own half whatever it names, and one that is set to nothing names none. Footgun: one alone adds to the public roots and takes none away, since the other half goes on counting: to trust a root of your own and no other, set both. Both ignored by setuid and setgid programs |

`httpasm_cpu_features()` tells what the library uses; `httpasm_cpu_limit(cap)` changes the cap at run time, safely
while other threads run, since every tier computes the same results. See [CPU tiers](../architecture/cpu-tiers.md).

## The build

| Build | What it is |
|---|---|
| `dotnet build HttpAsm.slnx -c Release` | the library as it ships |
| `-c Debug` | the same code, with debugging information |
| `-c NoKeyLog`, or `-p:HttpAsmNoKeyLog=true` with any configuration | the TLS key log assembled out: a configuration with a key log callback is refused, so the binary cannot log a key whatever its caller sets. RFC 9850 calls conditional compilation the way to make sure deployed binaries cannot enable key logging |
| `-c H1Only` | HTTP/2's detection and dispatch assembled out: the control of the measurement that keeps the HTTP versions' shared source honest. Nothing ships it |
| `-c ConstantTime`, `-c Coverage`, `-c Fuzz` | the test builds: valgrind's constant-time check, the coverage gate's instrumented library, the fuzzers' counters. Nothing ships them |

## The system

- **io_uring and memory locking:** Linux 6.14 to 7.2 charge each worker's ring to the user's `RLIMIT_MEMLOCK` (84 to
  144 KiB a ring), unless the kernel carries the upstream fix of 2026-10-06. The limit is shared by all of the user's
  processes, and a worker past it silently runs on epoll. Raise it (`ulimit -l`, systemd's `LimitMEMLOCK=`) for large
  or many servers, and check `httpasm_server_io`.
- **Containers:** Docker's default seccomp profile refuses io_uring; a server asking for it runs on epoll there.
- **gVisor,** the sandbox in which some platforms run containers (tried with release-20261226.0): servers and clients
  of all three versions work there, on epoll. Its kernel does less than Linux and says less:
  - A server on `0.0.0.0` answers QUIC from the address that the sandbox picks for the route, not from the one that its
    client used. Where a container has several addresses, name the one that clients come to.
  - QUIC's datagrams do not go in trains that the kernel cuts, and carry no ECN mark.
  - Nobody says what the other side's kernel has. A peer is seen to move only when our own socket has room again, so
    `idle_timeout_ms`, `times.answer_grace_ms` and `response_timeout_ms` need time for all that a socket holds at the slowest pace you expect. And
    an HTTP/2 connection that carried requests' contents waits for its server's close when the client ends it, unless it
    sent no more than 12,000 octets.
- **Thread stacks:** a few calls need deep stacks - RSA signing about 48 KiB, loading a private key about 90 KiB, a
  PKCS #12 file about 125 KiB. Threads of the program's own that call them need room for that; every large frame
  touches its pages in order, so too small a stack faults on its guard page instead of writing past it. See
  [Memory and threads](../architecture/memory-and-threads.md).
- **Worker count:** one per CPU of the process's affinity mask, so `taskset` or a cgroup's cpuset sizes the server
  too.
