# Debugging and profiling

`libhttpasm.so` is written in assembly, and the tools for C look into it all the same. gdb walks the stack from any instruction of the library out to your program, perf's call graphs go through it, both name its
functions, and every thread of it says what it does. The library in the package has all that these tools need; a running server pays nothing for it.

> [!NOTE]
> This is the next version (not released yet). The library of 0.1.0-prerelease2 names only the functions that it exports, a stack ends in it, and its threads are called like the program. There, build the tag `v0.1.0-prerelease2` in Release
> ([To build it yourself](getting-started.md#to-build-it-yourself)) and load that library in place of the package's: it is the same code at the same addresses, with names.

## Which library runs

`httpasm_version()` says it, for a log or a `--version`. And a file says it without being loaded:

```sh
strings libhttpasm.so | grep '^HttpAsm [0-9]'
```

An ASP.NET Core application says it as it starts, with the level of x86-64 that the library runs at there, which decides much of its speed ([CPU tiers](../architecture/cpu-tiers.md)):

```output
Served by HttpAsm 0.1.0-prerelease2 (x86-64-v3): SinglethreadDecoupled, 16 workers for each endpoint
```

Is a fault, or a speed, a matter of the processor? `HTTPASM_CPU=v1` has the library take the code for the oldest one ([Configuration](configuration.md)).

## The threads

| Name | What it does |
|---|---|
| `HttpAsm srv 0` | a server's first worker: its connections' reading, serving and writing |
| `HttpAsm cli 0` | the first worker of a client's engine, `HttpAsmHandler`'s as well |
| `HttpAsm ring 0` | in an ASP.NET Core application, the .NET thread that runs the application's code for the first worker's requests |

`top -H`, `ps -L -o tid,comm,pcpu -p PID`, `perf report --sort comm` and gdb's `info threads` show them. So the first question about a busy process has its answer at once: is it the library that works, or the application?

## Where a thread stands

```sh
gdb -batch -ex "thread apply all bt" -p PID
```

Here is a handler written in C that serves a request over HTTP/2, with what called it:

```output
#0  hello (context=0x0, exchange=0x7fffd8021198) at hello.c:33
#1  0x00007ffff7e33636 in h2_dispatch () from libhttpasm.so
#2  0x00007ffff7e32d92 in h2_block_done () from libhttpasm.so
#3  0x00007ffff7e32954 in h2_headers () from libhttpasm.so
#4  0x00007ffff7e32145 in ha_h2_process () from libhttpasm.so
#5  0x00007ffff7e2d5a4 in ha_conn_process () from libhttpasm.so
#6  0x00007ffff7e2cc06 in ha_conn_drive () from libhttpasm.so
#7  0x00007ffff7e421a3 in worker_main () from libhttpasm.so
#8  0x00007ffff7ae28a4 in start_thread () from libc.so.6
```

It works in a core file too, and from every place in the library, the middle of a cipher included. .NET's compiled code gdb does not know: where a stack comes to it gdb guesses (`??`), and what follows means nothing. `dotnet-stack` has that side.

## Where the time goes

```sh
perf record --call-graph dwarf,65528 -p PID -- sleep 10
perf report --no-children
```

- **`dwarf`, not `fp`.** The library keeps no frame pointers: rbp is a register like any other in it. With `fp` a stack ends at its first function.
- **65,528, the most that perf takes.** perf copies so many octets of the stack with each sample, 8,192 by itself, and a stack ends where its copy does. In the library a TLS handshake stands 10 to 15 KiB deep, and an RSA signature 50.

**A .NET program** has two kinds of code, and perf walks through one of them at a time: with `dwarf` from the library out to .NET's code, with `fp` from .NET's code out to the library. For the second kind start the program so that perf learns its
methods' names:

```sh
DOTNET_PerfMapEnabled=1 DOTNET_EnableWriteXorExecute=0 dotnet app.dll
perf record --call-graph fp -p PID -- sleep 10
```

## Line by line

A debugger can show the library's source, and step through it. The package has no line numbers, but a Debug build of its tag has, and that build is the same code. So it has the same build id, and a debugger that looks for
the id finds it:

```sh
version=$(strings libhttpasm.so | sed -n 's/^HttpAsm \([0-9].*\)/\1/p')
git clone --branch v$version https://github.com/AsmFoundation/HttpAsm && cd HttpAsm
dotnet build src/HttpAsm/HttpAsm.asmproj -c Debug

library=$PWD/src/HttpAsm/bin/Debug/libc/linux-x64/libhttpasm.so
id=$(readelf -n $library | awk '/Build ID/ { print $3 }')
mkdir -p symbols/.build-id/${id:0:2} && ln -s $library symbols/.build-id/${id:0:2}/${id:2}.debug

gdb -ex "set debug-file-directory $PWD/symbols" -ex "directory $PWD/src/HttpAsm:$PWD/src/HttpAsm.Core" -p PID
```

```output
#0  ha_sha256_blocks () at crypto/sha256.asm:169
#1  0x00007ffff7f74f1e in sha256_finish.one_block () at crypto/sha256.asm:505
#2  0x00007ffff7f75014 in httpasm_sha256 () at crypto/sha256.asm:559
```

`break`, `stepi`, `info registers` and `list` do what they do elsewhere. What each function takes and leaves in which register stands in the comment above it.

## What is on the wire

Wireshark reads HTTPS and HTTP/3 with the connection's secrets, which a TLS configuration's key log callback gets ([The key log](../architecture/tls/key-log.md)). Never in production: whoever has the log reads everything.

## Callbacks return

The table that debuggers walk stacks by is also the one that C++ goes by. So an exception that leaves a callback of yours passes through the library's functions, to a `catch` around your own call of the library where there is one. In 0.1.0-prerelease2
it ended the program. The library notices nothing of it: a lock stays taken, and a connection half served. So catch everything inside a callback, and leave it by returning, never by `longjmp` either.
