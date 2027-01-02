# Getting started

## In a .NET application

```sh
dotnet add package HttpAsm.Net.Http --prerelease             # HttpClient over HTTP/1.1, HTTP/2 and HTTP/3
dotnet add package HttpAsm.Extensions.Http --prerelease      # the same under IHttpClientFactory
dotnet add package HttpAsm.AspNetCore.Kestrel --prerelease   # an ASP.NET Core server, in Kestrel's place
```

Each brings the package `HttpAsm` with it, which has `libhttpasm.so`, at exactly its own version. They are for .NET 10 and later. An
application that has them builds anywhere and runs on Linux x64; elsewhere it gets a `PlatformNotSupportedException` that says so.

It may be published as .NET publishes any other: for a machine that has .NET, self-contained, in a single file, trimmed, or compiled
ahead of time. A build for Alpine finds the library too.

[HttpClient](httpclient.md) and [ASP.NET Core](aspnetcore.md) go on from here.

## In a C program

The package `HttpAsm` is a zip archive with the library and the headers:

```sh
curl -Lo httpasm.zip https://www.nuget.org/api/v2/package/HttpAsm/0.1.0-prerelease2
unzip -q httpasm.zip -d httpasm
gcc -O2 -I httpasm/include hello.c \
    -L httpasm/runtimes/linux-x64/native -lhttpasm -Wl,-rpath,$PWD/httpasm/runtimes/linux-x64/native -o hello
./hello 8080 &
curl http://127.0.0.1:8080/
curl --http2-prior-knowledge http://127.0.0.1:8080/
```

Where glibc is older than 2.34 (Ubuntu 20.04, Debian 11, RHEL 8) put `-lpthread` behind `-lhttpasm`: threads are a library of their own
there. A .NET application needs nothing, for .NET brings it along.

`hello.c` is [a first server](../examples/hello.md), a whole program; [the examples](../examples/index.md) have more. For NASM there is
`httpasm/include/httpasm.inc`, and an [AsmSdk](https://asmfoundation.github.io/AsmSdk/) project takes the package as a C# project does,
with a `PackageReference`.

## Debugging and profiling

Every worker has a name, which `top -H`, `ps -L`, `perf report --sort comm` and a debugger's list of threads show: `HttpAsm srv 0` is a server's first worker, `HttpAsm cli 0` the first of a client's
engine, and `HttpAsm ring 0` the .NET thread that takes the first worker's requests in an ASP.NET Core application.

The library in the package has no symbols. A Release build of the same version is its symbols: the code and the data are the same octets at the
same addresses. Build it as below from the tag, `v0.1.0-prerelease2` for this one, and name that file to the debugger, or load it in place of the
package's.

## To build it yourself

You need:

- **To build:** the .NET 10 SDK, on Windows, Linux or macOS. [AsmSdk](https://asmfoundation.github.io/AsmSdk/) -
  the `AsmFoundation.Sdk` package, which `global.json` pins - brings its own NASM and lld from NuGet, so nothing
  else is installed: the build assembles and links `libhttpasm.so` for Linux x64 on any of the three.
- **To run:** Linux x64 - a machine, a container, or WSL2 on Windows. The library is a Linux ELF shared object.
- **To build your own C programs against it:** a C compiler on that Linux side.

From the repository's root:

```sh
dotnet build HttpAsm.slnx -c Release
```

That builds the core, the library and the tests. The library lands in
`src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so`, and its headers are in `src/HttpAsm/include/`:
`httpasm.h` and `httpasm_fields.h` for C, `httpasm.inc` for NASM.

Every NASM warning and every C# warning is an error, so a build that succeeds has none.

## Test

```sh
bash tests/run-linux.sh Release
```

`tests/run-linux.sh` runs the .NET suite at every CPU tier the machine has, on epoll and on io_uring, then the
native programs (the tier program natively and under Intel SDE, stacks, signals, forks, fallbacks), from any
host: on Linux itself, in WSL2, or in Docker (`HTTPASM_RUNNER=native|wsl|docker`). On Windows, WSL2 needs the
.NET 10 runtime in `~/.dotnet` and a C compiler. A run that cannot do a part fails rather than skip it.

`tests/tools.sh` fetches the external tools the tests use - h2spec, Intel SDE, the crypto's official vectors -
each pinned by its SHA-256.

## Against your own build

The same first server, with the build's headers and library:

```sh
gcc -O2 -I src/HttpAsm/include hello.c \
    -L src/HttpAsm/bin/Release/libc/linux-x64 -lhttpasm \
    -Wl,-rpath,src/HttpAsm/bin/Release/libc/linux-x64 -o hello
./hello 8080 &
curl http://127.0.0.1:8080/
curl --http2-prior-knowledge http://127.0.0.1:8080/
```

## Check the ABI you run against

A program compiled against one header and run against another library breaks in ways nothing reports. Check
once, at start:

```c
if (httpasm_abi_version() != HTTPASM_ABI_VERSION)
    return 1;                               /* another header's library */
```

A binding in another language checks its copies of the structures with `httpasm_struct_size(id)`.

## The repository

| Folder | What it holds |
|---|---|
| `src/HttpAsm.Core/` | the protocol core: no I/O, no allocation |
| `src/HttpAsm/` | `libhttpasm.so`: the C ABI, the server, the client, the Linux drivers; `include/` the headers |
| `src/HttpAsm.AspNetCore.Kestrel/` | the ASP.NET Core server |
| `src/HttpAsm.Net.Http/`, `src/HttpAsm.Extensions.Http/` | the `HttpClient` handler, and its `IHttpClientFactory` integration |
| `specs/` | the pinned documents, the requirement registry, the table generators |
| `tests/` | the .NET suite, the native programs, the fuzzers, the conformance and interop harnesses |
| `benchmarks/` | the benchmark harness and its recorded results |
| `docs/` | this knowledge base |
