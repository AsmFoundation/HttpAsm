# HttpAsm.Extensions.Http

**`UseHttpAsm` for `IHttpClientFactory`: named and typed clients whose HTTP/1.1, HTTP/2, HTTP/3, QUIC, TLS and connections are x86-64
assembly.** The handler underneath is `HttpAsmHandler`, of [HttpAsm.Net.Http](https://www.nuget.org/packages/HttpAsm.Net.Http).

```sh
dotnet add package HttpAsm.Extensions.Http --prerelease
```

```csharp
using Microsoft.Extensions.DependencyInjection;

var services = new ServiceCollection();
services.AddHttpClient("site", client => client.BaseAddress = new Uri("https://example.com/"))
    .UseHttpAsm(options => options.ConnectionLifetime = TimeSpan.FromMinutes(5));

await using ServiceProvider provider = services.BuildServiceProvider();
HttpClient site = provider.GetRequiredService<IHttpClientFactory>().CreateClient("site");
Console.WriteLine(await site.GetStringAsync("/"));
```

- `UseHttpAsm()` takes the defaults, `UseHttpAsm((options, services) => ...)` reads the application's services, and `UseHttpAsm(options)` takes
  options made before, under HttpAsm's names or .NET's.
- One handler serves a client for its life: the factory's rotation is turned off, for the handler follows a server that moves by itself. The
  handlers end with the service provider.
- Every client name has a handler of its own, with its own threads and its own cookies. In an application that serves many users set
  `options.Cookies = null`.

## Where it runs

Linux x64, on .NET 10 or later. Anywhere else the first request throws `PlatformNotSupportedException`.

This is a prerelease: the next version may change its API.

## More

- [The guide](https://asmfoundation.github.io/HttpAsm/guide/httpclient.html#with-ihttpclientfactory)
- [The source](https://github.com/AsmFoundation/HttpAsm) and [what changed](https://github.com/AsmFoundation/HttpAsm/blob/main/CHANGELOG.md)

Apache-2.0.
