# Examples

Whole programs, each on its own page with its source, how it works and how to try it.

| Example | Shows |
|---|---|
| [A first server](hello.md) | a handler answering over HTTP/1.1 and HTTP/2 |
| [A client](client.md) | one GET over HTTP/1.1, bounded |
| [Answering later](defer.md) | deferring requests to a thread of the program's |
| [An answer in parts](parts.md) | events as they happen, and a download that is made while it leaves (not in 0.1.0-prerelease2) |
| [Rings](rings.md) | taking requests in batches, the workers never calling the program |
| [An HTTPS server](https.md) | a key and a chain from PEM files, ALPN |
| [An HTTP/3 server and client](http3.md) | QUIC beside TCP on one port, Alt-Svc, a client validating the server |
| [A server in assembly](nasm.md) | the first server in NASM |

## Building them

Each program is one file, built against `httpasm.h` and linked with `libhttpasm.so`, on Linux x64 (or WSL2):

```sh
gcc -O2 -I <dir of httpasm.h> hello.c \
    -L <dir of libhttpasm.so> -lhttpasm -Wl,-rpath,<dir of libhttpasm.so> -o hello
```

The package `HttpAsm` has the headers under `include/` and the library under `runtimes/linux-x64/native/`; a Release build of your own
puts the library in `src/HttpAsm/bin/Release/libc/linux-x64/` (see [Getting started](../guide/getting-started.md) for both).

## They are tested

`docs/examples/verify.sh` takes every program from these pages - the code blocks marked with their file names -
builds each with warnings as errors, runs it, and drives it: curl over HTTP/1.1, HTTP/2 and HTTPS, HttpAsm's own
client over HTTP/1.1 and HTTP/3. A page whose program does not build or does not answer as its page says fails
it:

```sh
docs/examples/verify.sh Release
```

It needs gcc, NASM, curl and OpenSSL's command line (for the test certificates), and a built library.

The guide's pages show pieces of programs. It compiles their C as well, and the test suite holds the C# of the pages on
[HttpClient](../guide/httpclient.md) to code that compiles there.
