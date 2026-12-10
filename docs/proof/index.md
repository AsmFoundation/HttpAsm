# How HttpAsm is proven

Nothing checks assembly for us: no type system, no bounds checks, no borrow checker. Every claim HttpAsm
makes is held instead by checks that run apart from the code they check, most of them on every push to
`main`. This section describes each check: what it covers, how it runs, and what it found.

Each figure below names when it was taken. A figure without a date is enforced on every CI run, so it
holds for the code as it stands.

| Check | What it covers | The state of it |
|---|---|---|
| [The requirement registry](registry.md) | Every MUST, SHOULD and MAY of every document HttpAsm implements, and every grammar block | 92 documents pinned by SHA-256; 5,481 rows: 2,880 proven by tests that name them, 1,849 deferred each with its reason, 752 open (milestone 4's gate, and HTTP caching, which no milestone has taken). The gates of milestones 1 to 3 pass: no row of theirs is open |
| [Generated and proven tables](generated.md) | Every table taken from a standard: HPACK's and QPACK's, the Huffman code, the curves' constants and fixed-base tables, the AES and DES circuits, FFDHE's primes, Brotli's dictionary, LDAPprep's tables | Rebuilt from the pinned documents and proven again by another route on every CI run |
| [Conformance suites](conformance.md) | HTTP/2, TLS 1.3 and 1.2, X.509 path validation, the primitives | h2spec 146 of 146; BoGo about 1,080 tests passing and none failing; tlsfuzzer's 86 script runs, about 46,000 probes; x509-limbo's 9,807 cases, each agreeing or one of 29 documented deviations; Wycheproof's 62 pinned files |
| [Interop](interop.md) | Our server and client against other implementations | curl, OpenSSL 3.0 and 3.5.9, GnuTLS, BoringSSL, rustls, nginx, h2o, Chromium and Firefox over TLS 1.3 and 1.2, both ways; Windows' Schannel; over QUIC, OpenSSL 3.5.9's QUIC in both roles and aioquic |
| [Fuzzing](fuzzing.md) | Every parser, and the whole client and server over QUIC | 63 fuzzers, each at every CPU tier against a guard page; on every CI run 30 seconds each; campaigns of hours, every input they kept replayed as a test |
| [Constant time](constant-time.md) | Every function that takes a secret | valgrind's memcheck with every secret undefined at v1, v2 and v3: no branch, address or system call a secret reaches; a negative control first; dudect's timing besides |
| [Memory safety](memory.md) | Overruns, use after free, leaks, the stack | Guard pages under every buffer the tests hand in; the fuzzers' sanitizers; glibc's checked allocator; every frame's depth, so a stack too small faults in its guard |
| [The coverage gate](coverage.md) | Every block and branch edge of `libhttpasm.so` | Each runs under the tests, or is listed with the reason it cannot |
| [Mutation testing](mutation.md) | Whether the tests notice a wrong instruction | Every step since TLS 1.2 (milestone 3): 23 rounds of 7 to 293 mutants, each survivor caught by a test written for it or explained beside its code |
| [Faults](faults.md) | Every error path of a whole server's life | Every allocation failed in turn, and 74 failures of 29 system calls: no crash, hang or spin |
| [Floods and smuggling](floods.md) | The published denial-of-service attacks and request-smuggling corpora | 20 HTTP/2 floods, each served or cut within a CPU and memory budget; 1,671 smuggling requests |
| [The native checks](native.md) | What only a C program can reach | Every tier equal to v1, AVX-512 under Intel SDE, stack depth, registers kept across every call, signals, forks, io_uring's fallback, deadlines, the Date field, the resolver; AF_XDP's datapath as root, in 23 cases |
| [Continuous integration](ci.md) | All of the above, on every push | One job on Linux x64: a step that fails fails the run |

## Every CPU tier

HttpAsm picks each routine's fastest version once, at load (see [CPU tiers](../architecture/cpu-tiers.md)),
and every faster version is a second implementation that could be wrong in its own way. So the tests run
at each tier the machine has: v1, v2, v3, and v4 where the CPU has AVX-512. A routine with several
versions is also compared with its v1 version on random inputs against guard pages, and under Intel SDE's
emulation where the CPU lacks AVX-512.

## What is not claimed

- **Milestone 4's gate is not run yet.** QUIC, HTTP/3, QPACK and their extensions hold 644 open rows;
  milestone 4's last step proves or defers each, as milestones 1 to 3 did.
- **Only Linux x64 is built and tested.** Nothing here speaks for other platforms.
- **Benchmarks are not proof of correctness**, and they do not run in CI: see [Benchmarks](../benchmarks/index.md).
