# How HttpAsm is proven

Nothing checks assembly for us: no type system, no bounds checks, no borrow checker. Every claim HttpAsm
makes is held instead by checks that run apart from the code they check, most of them on every push to
`main`. This section describes each check: what it covers, how it runs, and what it found.

Each figure below names when it was taken. A figure without a date is enforced on every CI run, so it
holds for the code as it stands.

| Check | What it covers | The state of it |
|---|---|---|
| [The requirement registry](registry.md) | Every MUST, SHOULD and MAY of every document HttpAsm implements, and every grammar block | 103 documents pinned by SHA-256; 5,678 rows: 3,286 proven by tests that name them, 2,284 deferred each with its reason, 108 open (HTTP caching, which no milestone has taken). The gates of milestones 1 to 4 pass: no row of theirs is open |
| [Generated and proven tables](generated.md) | Every table taken from a standard: HPACK's and QPACK's, the Huffman code, the curves' constants and fixed-base tables, the AES and DES circuits, FFDHE's primes, Brotli's dictionary, LDAPprep's tables | Rebuilt from the pinned documents and proven again by another route on every CI run |
| [Conformance suites](conformance.md) | HTTP/2, HTTP/3 and QUIC, TLS 1.3 and 1.2, X.509 path validation, the primitives | h2spec 146 of 146; h3spec 83 of its 86 cases run, none failing (3 skipped, each with its reason); BoGo about 1,080 tests passing and none failing; tlsfuzzer's 86 script runs, about 46,000 probes; x509-limbo's 9,807 cases, each agreeing or one of 29 documented deviations; Wycheproof's 62 pinned files |
| [.NET's own tests](dotnet-tests.md) | What .NET's `HttpClient` handler does, asked of HttpAsm's by the tests that .NET keeps of it | It passes 3,606 of the 4,313 that .NET's handler passes, and each of the others has its reason in writing; three ways through it on every push. Beside them .NET's stress program, gRPC's tests, and cases drawn by a number that both handlers have to answer alike |
| [Interop](interop.md) | Our server and client against other implementations | curl, OpenSSL 3.0 and 3.5.9, GnuTLS, BoringSSL, rustls, nginx, h2o, Chromium and Firefox over TLS 1.3 and 1.2, both ways; Windows' Schannel; over QUIC, OpenSSL 3.5.9's QUIC in both roles and aioquic; and the `HttpClient` handler against 216 addresses on the Internet, each answer beside .NET's handler's |
| [Fuzzing](fuzzing.md) | Every parser, and the whole client and server over QUIC | 81 fuzzers, each at every CPU tier against a guard page; on every CI run 30 seconds each; campaigns of hours, every input they kept replayed as a test |
| [Constant time](constant-time.md) | Every function that takes a secret | valgrind's memcheck with every secret undefined at v1, v2 and v3: no branch, address or system call a secret reaches; a negative control first; dudect's timing besides |
| [Memory safety](memory.md) | Overruns, use after free, leaks, the stack | Guard pages under every buffer the tests hand in; the fuzzers' sanitizers; glibc's checked allocator; every frame's depth, so a stack too small faults in its guard |
| [The coverage gate](coverage.md) | Every block and branch edge of `libhttpasm.so` | Each runs under the tests, or is listed with the reason it cannot |
| [Mutation testing](mutation.md) | Whether the tests notice a wrong instruction | Every step since TLS 1.2 (milestone 3), in rounds of 4 to 293 mutants: each survivor caught by a test written for it or explained beside its code |
| [Faults](faults.md) | Every error path of a whole server's life | Every allocation failed in turn, and 83 failures of 33 system calls: no crash, hang or spin |
| [Floods and smuggling](floods.md) | The published denial-of-service attacks and request-smuggling corpora | 20 HTTP/2 floods, each served or cut within a CPU and memory budget; 1,671 smuggling requests |
| [Hostile servers and proxies](hostile.md) | What other HTTP clients fell for, asked of the `HttpClient` handler | 194 published faults of sixteen clients, each beside the test that holds it; and a server and proxies that lie at random, 1,800 answers a run |
| [The native checks](native.md) | What only a C program can reach | Every tier equal to v1, AVX-512 under Intel SDE, stack depth, registers kept across every call, signals, forks, io_uring's fallback, deadlines, cancels, the Date field, the resolver, a cookie store's reader and writer in every order of their instructions; AF_XDP's datapath as root, in 23 cases |
| [Continuous integration](ci.md) | All of the above, on every push | Jobs side by side on Linux x64: a step that fails fails the run |

## Every CPU tier

HttpAsm picks each routine's fastest version once, at load (see [CPU tiers](../architecture/cpu-tiers.md)),
and every faster version is a second implementation that could be wrong in its own way. So the tests run
at each tier the machine has: v1, v2, v3, and v4 where the CPU has AVX-512. A routine with several
versions is also compared with its v1 version on random inputs against guard pages, and under Intel SDE's
emulation where the CPU lacks AVX-512.

## What is not claimed

- **Only Linux x64 is built and tested.** Nothing here speaks for other platforms.
- **Benchmarks are not proof of correctness**, and they do not run in CI: see [Benchmarks](../benchmarks/index.md).
