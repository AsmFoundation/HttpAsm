# The coverage gate

The rule: every block and every branch edge of `libhttpasm.so` runs under the tests, or is listed with
the reason it cannot. A branch no test takes is code nothing has checked, so the gate fails on it until a
test takes it or its listing explains why none can.

## How coverage is measured in assembly

No compiler instruments NASM, so HttpAsm does it itself:

1. **The Coverage build** passes every source through `tests/coverage/instrument.cs`, which marks each
   basic block and each branch edge: a conditional jump's taken edge and its fall-through edge are two
   marks.
2. **`tests/coverage/coverage_rt.asm`** writes the marks out when a process exits.
3. **Everything the tests run, runs against that build:** the .NET suite at every CPU tier on both I/O
   backends, the io_uring fallback program, the tier program natively and under Intel SDE, the fuzzers'
   replays of every input they kept, and AF_XDP's tests as root.
4. **`tests/coverage/report.cs`** sums the marks per file, lists every mark that did not run, and applies
   the gate.

## The gate

The gate reads `tests/coverage/unreachable.tsv`: one line per mark the tests do not run, each with its
reason. It fails when:

- a mark did not run and is not listed;
- a listed mark ran: the entry is stale, and goes; the report names the line, how many of the run's processes ran it, and the command
  line of one, for a mark that one process in thousands ran is where a reason was wrong;
- code could not be marked by the build.

Each reason starts with its kind:

| Kind | Meaning | Entries today |
|---|---|---:|
| `unreachable` | A proof, from the code, that nothing reaches it: each caller's checks, an invariant, the kernel's guarantees | 740 |
| `rare` | Reachable, under conditions no test provokes yet, named in the entry | 142 |
| `race` | Taken only by a race between threads, or between a worker and the kernel's completions, or by a timing the tests meet in some runs: it may run in any one run, so it is exempt from going stale | 120 |
| `kernel` | Reached on some kernels and not on others (the gate runs on WSL's 5.15 and on CI's newer kernel): exempt likewise | 5 |
| `root` | Reached only by AF_XDP's tests, which need root and a kernel with AF_XDP: where they ran (CI), each such mark must run like any other; where they cannot run (WSL's kernel has no AF_XDP), it is exempt | 186 |

1,193 marks are listed in all: 842 taken edges, 189 fall-through edges and 162 blocks. Every other mark of
the library runs under the tests.

CI runs the gate on every push, and writes the report to the run's summary.

## Why the gate stays honest

An `unreachable` entry is a claim like any other, and the tests check what they can of it: a step that
changes the code reruns the gate, and an entry whose mark starts to run fails as stale. When a mutation
test survives because its branch is unreachable, the entry beside that branch says so, and when a new
test reaches a branch once listed, the entry is dropped.
