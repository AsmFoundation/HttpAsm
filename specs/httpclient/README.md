# .NET's HTTP client, read from the real thing

M5's client, the `HttpClient` handler (docs/DESIGN.md, section 7, "M5's client"), has options of its own (the
owner's pick of 2026-12-12), not a mirror of `SocketsHttpHandler`'s. Callers move to it from .NET's own handler,
so these scripts read what that handler is from an installed .NET rather than from memory. Each runs alone
(`dotnet run specs/httpclient/<name>.cs`, .NET 10 SDK or later) and its output from .NET 11.0.0 (2026-12-12, this
repository's owner's Windows PC) is kept beside it as `<name>.txt`.

| Script | What it shows |
|---|---|
| `settings.cs` | Every public setting of `SocketsHttpHandler`, `HttpClientHandler`, `HttpClient` and `HttpRequestMessage` with its type and default, and the enums they take (`HttpVersionPolicy`, `HttpKeepAlivePingPolicy`, `DecompressionMethods`). The ground each of HttpAsm's options is mapped from. |

Rerun them on each new .NET release and compare the outputs: a new setting is a question for the options.
