# Code conventions

## Calls and symbols

- **System V AMD64 throughout**, inside the library as at its edge: arguments in rdi, rsi, rdx, rcx, r8 and
  r9, rbx, rbp and r12 to r15 kept, the direction flag clear. `tests/native/registers` checks every entry
  point keeps what a callee must.
- **Two name spaces.** The C ABI is `httpasm_*`; the core's internal routines are `ha_*` and hidden. The
  library's symbol map exports `httpasm_*` under the version node `HTTPASM_0` and nothing else, so no
  internal routine can be called from outside, or clash with a program's own symbols.
- **Every routine documents its contract** in a comment above it: its inputs and outputs, the registers it
  clobbers, the memory it reads (and how far past its input a SIMD version may read, when it does), and the
  requirement rows it implements. A comment says why the code is as it is: the defect a check prevents, the
  measurement a choice rests on.

## The C ABI

- **The structures' layouts are fixed.** `httpasm.h` declares them for C, and `httpasm_abi.inc` the same
  offsets for assembly. `httpasm_struct_size(id)` returns each structure's size, ids 1 to 119, so a binding
  can check its own copy at run time, and returns 0 for an id it does not know.
- **The ABI version is 0** (`httpasm_abi_version()`) until 0.1.0 is released. Any prerelease may change the ABI, so a
  program takes the header and the library from one package, and the .NET packages ask for the library's at exactly their own version.
- **Errors are negative numbers, never two things at once:**
  - `-errno` for the system's failures (`-ENOMEM`, `-EINVAL`, `-EADDRINUSE` ...);
  - `-(HTTPASM_ERROR_RULE + rule)` for an HTTP rule broken (`HTTPASM_ERROR_RULE` is 0x3000, above every
    errno);
  - TLS alerts as `HTTPASM_ERROR_TLS_ALERT` (0x1000) plus the alert's code, with `HTTPASM_ERROR_TLS_PEER`
    added when the peer sent the alert;
  - the codecs of QUIC and HTTP/3 return their protocols' own error codes, negated.
- **Footguns are written down.** A behavior that could surprise a caller has a paragraph starting
  `Footgun:` beside the function in `httpasm.h`: a cap that silently falls back, a pointer that dies with a
  buffer, a refusal that means "try later".

## Tables

Tables are never typed in. They are computed by NASM from the grammar (`semantics/tables.asm`: which octets
a token, a field value or a URI may hold) or generated from the pinned documents' text by the `specs/`
tools - HPACK's and QPACK's static tables, the Huffman code, the curves' constants - and proven by another
route before they are written (see [Generated tables](../proof/generated.md)).

## The build

- [AsmSdk](https://asmfoundation.github.io/AsmSdk/) builds everything: `.asmproj` projects assembled by
  NASM and linked by lld, from NuGet packages (`AsmFoundation.Sdk`, pinned in `global.json`).
- **The core is freestanding**: its project's target cannot reference C library code. A call of a C library function
  would build all the same, since the library that takes the core in links that one for its drivers. So a test holds
  the core to "no I/O, no system calls": no object of it uses a name that the core does not define, and no source has an
  instruction that enters the kernel. The library is a `libc` project: it creates threads and coexists with
  the processes that load it.
- **Linux x64 only**, until the protocols are complete: the runtime identifier is `linux-x64`.
- **The library is linked twice.** `src/HttpAsm/debug.cs` follows every way through the first one's machine code and writes what it did to the stack as a table (`.eh_frame`), with which the second link ends: so debuggers and profilers go
  through the library ([Debugging and profiling](../guide/debugging.md)). Code that it cannot follow stops the build, by name and place: a stack pointer that two ways to one instruction leave at two heights, say, or a register that is not given back.
- **Every NASM warning and every C# warning is an error.** NASM reports `file(line): error`, which MSBuild
  counts and IDEs link to.
- **One more configuration, `H1Only`,** builds the same sources without HTTP/2's detection and dispatch,
  for the measurement that keeps the versions' shared source honest (see [Sharing](sharing.md)). Nothing
  ships it.

## Tests

- **xunit v3 on Microsoft.Testing.Platform**, calling the C ABI through P/Invoke: the tests use HttpAsm the
  way every binding does.
- **Tests name their requirement rows:** `[Requirement("RFC9110-5.5-5#1")]`. A name that is not a row fails
  the suite.
- **C programs in `tests/native/`** prove what the .NET suite cannot reach: every CPU tier under an
  emulator, stacks, registers, signals, forks, fallbacks (see [The native checks](../proof/native.md)).
- **Nothing passes by not running.** `HTTPASM_REQUIRE_LINUX=1` turns a native test's skip into a failure,
  and the tests that need an outside tool have switches of their own (`HTTPASM_REQUIRE_H2SPEC`,
  `HTTPASM_REQUIRE_VECTORS`, `HTTPASM_REQUIRE_ECHPEER`, `HTTPASM_REQUIRE_OPENSSL35`), which
  `tests/run-linux.sh` sets wherever it has built or fetched the tool.
- **Buffers end at an inaccessible page,** so a routine that reads past its input faults in the tests.
