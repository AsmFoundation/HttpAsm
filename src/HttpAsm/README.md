# HttpAsm

**HTTP/1.1, HTTP/2 and HTTP/3 for servers and clients, with QUIC, TLS 1.3 and 1.2, certificates and cryptography of its own, written in
x86-64 assembly from the RFCs.** One shared library, `libhttpasm.so`, behind one C ABI.

A .NET application takes one of the packages that stand on this one, and gets it with them:

| Package | For |
|---|---|
| [HttpAsm.Net.Http](https://www.nuget.org/packages/HttpAsm.Net.Http) | an `HttpClient` over HTTP/1.1, HTTP/2 and HTTP/3 |
| [HttpAsm.Extensions.Http](https://www.nuget.org/packages/HttpAsm.Extensions.Http) | the same under `IHttpClientFactory` |
| [HttpAsm.AspNetCore.Kestrel](https://www.nuget.org/packages/HttpAsm.AspNetCore.Kestrel) | an ASP.NET Core server in Kestrel's place |

This package itself is for programs in C and in assembly, and for bindings of other languages.

## From C

A server that answers over HTTP/1.1 and HTTP/2:

```c
#include <httpasm.h>
#include <stdio.h>
#include <unistd.h>

static void hello(void *context, httpasm_exchange *exchange)
{
    (void)context;
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"Hello, World!\n", 14);
}

int main(void)
{
    httpasm_server_options options = { .handler = hello, .port = 8080 };
    httpasm_server *server = httpasm_server_create(&options, NULL);
    if (server == NULL || httpasm_server_start(server) != 0)
        return 1;
    printf("listening on port %u\n", httpasm_server_port(server));
    fflush(stdout);
    pause();                                /* serve until the process is stopped */
}
```

The headers and the library are in the package's folder. A `.nupkg` is a zip archive: unpack it anywhere, or take the folder that NuGet
unpacked it to.

```sh
httpasm=~/.nuget/packages/httpasm/0.1.0-prerelease1
cc hello.c -I $httpasm/include -L $httpasm/runtimes/linux-x64/native -lhttpasm \
    -Wl,-rpath,$httpasm/runtimes/linux-x64/native -o hello
```

Where glibc is older than 2.34 (Ubuntu 20.04, Debian 11, RHEL 8), put `-lpthread` behind `-lhttpasm`.

## From assembly

An [AsmSdk](https://asmfoundation.github.io/AsmSdk/) project references the package as a C# project does. `%include "httpasm.inc"`
finds the ABI's declarations for NASM, and the library is linked:

```xml
<Project Sdk="AsmFoundation.Sdk/0.5.0">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>libc</TargetFramework>
    <RuntimeIdentifiers>linux-x64</RuntimeIdentifiers>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="HttpAsm" Version="0.1.0-prerelease1" />
  </ItemGroup>
</Project>
```

## Where it runs

Linux x64, on any x86-64 processor: the routines' faster forms (AVX2, AVX-512, AES-NI, the SHA extensions) are chosen as the library
loads.

## This is a prerelease

No version promises compatibility yet: `httpasm_abi_version()` is 0 until the first release, and any version before it may change the
ABI. Build against the headers of the version that you load, and compare `httpasm_abi_version()` with `HTTPASM_ABI_VERSION` at start.

## More

- [The guide and the examples](https://asmfoundation.github.io/HttpAsm/guide/), and [every function](https://asmfoundation.github.io/HttpAsm/reference/)
- [How it is proven](https://asmfoundation.github.io/HttpAsm/proof/) and [how it is measured](https://asmfoundation.github.io/HttpAsm/benchmarks/)
- [The source](https://github.com/AsmFoundation/HttpAsm) and [what changed](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md)

Apache-2.0. `THIRD-PARTY-NOTICES.txt` in the package says what it holds of others.
