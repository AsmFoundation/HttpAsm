# Continuous integration

Every push to `main` runs every gate HttpAsm has, on Linux x64 (the only platform built so far), in jobs side by side:
the tests in six parts (the suite at each CPU tier, the program that fails every call in its turn, the other native ones),
the coverage run in the same six and the gate that judges them together, the fuzzers in thirds, .NET's own tests over three ways through the `HttpClient` handler, grpc-dotnet's over HTTP/2 and HTTP/3, and the tables, the TLS suites, interop and the packages
each on a machine of its own.
A step that fails fails the run, and `main` moves only once a run passes.

| Step | What must hold |
|---|---|
| The registry | The pinned documents match their SHA-256, and `specs/requirements.tsv` is exactly what they produce (`specs/specs.cs extract --check`) |
| Generated tables | HPACK's and QPACK's tables, the Huffman code and the known fields match the documents (`specs/generate.cs --check`) |
| Proven constants | The crypto circuits, DES, the string preparation tables, every curve's constants and fixed-base table, FFDHE's primes and Brotli's dictionary are proven again and match the committed code (see [Generated and proven tables](generated.md)) |
| Build | The core, `libhttpasm.so` and the tests, with every NASM and C# warning an error |
| The runner's CPU | Printed, so each run says which tiers it could test natively |
| Tests | The .NET suite at every CPU tier the runner has (v1, v2, v3, and v4 with AVX-512), each on epoll and then with every server asking for io_uring; the tier program natively and under Intel SDE; the native checks, AF_XDP's datapath as root among them; every input the fuzzers kept, replayed; h2spec's 146 cases; h3spec's 83 |
| BoGo | BoringSSL's TLS test runner against the shim: every test that runs passes |
| tlsfuzzer | Its TLS 1.3 and 1.2 scripts against the test server: every script passes |
| Interop | Our server and client against curl, OpenSSL, GnuTLS, BoringSSL, rustls, nginx, h2o, Chromium and Firefox over TLS 1.3 and 1.2, and `HttpClient` over `HttpAsmHandler` through squid, tinyproxy, microsocks and OpenSSH, and before Apache, lighttpd and nginx that ask who is there: every case passes, and a missing peer fails the run |
| .NET's own tests | Some 4,300 tests that .NET keeps of its `HttpClient` handler, over `HttpAsmHandler` with one worker, with four on io_uring and with the blocking engine: what .NET's handler passes passes, or has its reason in writing (see [.NET's own tests](dotnet-tests.md)) |
| gRPC's own tests | The 449 functional tests that grpc-dotnet keeps of its client and its server, whose client stands on `HttpAsmHandler` here, over HTTP/2 and then over HTTP/3: each passes, or has its reason in writing (see [the same page](dotnet-tests.md#grpcs-own-tests)) |
| Coverage | Every block and branch edge runs under the tests, or is listed with its reason (see [The coverage gate](coverage.md)) |
| Constant time | Every secret through valgrind's memcheck, a negative control first (see [Constant time](constant-time.md)) |
| The documentation's examples | Each program on the pages of [Examples](../examples/index.md) builds against `httpasm.h` with warnings as errors, runs, and answers as its page says; the guide's pieces of C compile |
| Fuzzing | Each fuzzer 30 seconds at every CPU tier; a finding fails the run and prints its input |
| The packages | The four NuGet packages are packed, and each holds exactly the files, the dependencies and the words it should; the library in them has the code and the data of the one that the tests ran on. Then programs that have nothing but the packages: every example in C and in NASM, the program of each package's page, a client and a server published in each of .NET's ways, both on Alpine. On Windows and on Linux on ARM, where the library does not run, an application with them builds without a warning, is published for Linux x64, and says where it runs; on macOS too, in the run that a commit passes before it reaches `main`. A browser application does as well, on the .NET runtime that a browser gets, and what it is told to use there works. The page that a release of them would have at GitHub is composed from the version's notes, and refused where they are at fault. A release publishes these very files |

## Nothing passes by not running

- `HTTPASM_REQUIRE_LINUX=1`: a native test that would skip fails instead.
- `HTTPASM_REQUIRE_URING=1`: the runner's kernel has io_uring, so a server that asks for it and silently
  falls back to epoll fails the run.
- `HTTPASM_REQUIRE_XDP=1`: AF_XDP's tests run as root through `sudo`, on a kernel with AF_XDP; a skip fails
  the run.
- **Nothing waits for good.** A process of the suite that is not over after twenty minutes, three times what the longest one takes, fails the run. The log
  names the test that it was at, and says where each of its threads stood.
- A missing interop peer fails the run.
- h2spec's 146 cases are required, not merely run.
- The coverage gate judges the marks of all six parts or fails.
- h3spec must run: its counts are pinned (83 cases run, none failing, 4 pending), and a missing binary
  fails the run.

## The supply chain

Every action is pinned to a full commit SHA. The token is read-only, and the checkout keeps no credentials.
Every tool the tests fetch (h2spec, h3spec, Intel SDE, the interop peers' sources, the vectors) is
pinned by version and SHA-256 in `tests/tools.sh`; a changed release is refused and reviewed, never
trusted silently.

## What CI does not run

- **Benchmarks.** Timing on a shared runner is too noisy for a verdict, so benchmarks run locally, where a
  change is measured against the commit before it (see [Benchmarks](../benchmarks/index.md)).
- **dudect,** the statistical timing test, for the same reason (see [Constant time](constant-time.md)).
- **Windows' Schannel** as an interop peer: it runs only from WSL on Windows.
