# Kestrel's surface, read from the real thing

`HttpAsm.AspNetCore.Kestrel` (docs/DESIGN.md, section 7, "M5's server, pulled forward") replaces
Kestrel and mirrors its settings. These scripts read what Kestrel is from an installed ASP.NET Core
rather than from memory. Each runs alone (`dotnet run specs/kestrel/<name>.cs`, .NET 10 SDK or later)
and its output from ASP.NET Core 11.0.0 (2026-12-05, this repository's owner's Windows PC) is kept
beside it as `<name>.txt`.

| Script | What it shows |
|---|---|
| `settings.cs` | Every public option of Kestrel's option types with its default, the methods of `KestrelServerOptions`, `ListenOptions`, `KestrelConfigurationLoader` and the hosting extensions, the enums, the "Kestrel" configuration section's keys, every exported type. The list the mirrored options are checked against. |
| `runtime.cs` | A real Kestrel on HTTP/1.1, h2c and HTTPS: the request features each protocol offers, the connection and TLS features, the metrics, the EventSource counters and events, the log categories. |
| `surface.cs` | The internals the design rests on: `IOQueue` (a `ConcurrentQueue`, an `Interlocked` flag, an `IThreadPoolWorkItem`), `UnsafePreferInlineScheduling`, the features Kestrel's connection and stream objects implement themselves, `IHostContextContainer<T>`, the rate limiter's 503. |
| `pool.cs` | The .NET thread pool's own global queue: a `ConcurrentQueue<object>`. |
| `routing.cs` | Routing skips its matching when the server has already set the endpoint (the route registry's premise). |
| `inherit.cs` | Why the options are mirrored, not inherited: no virtual members, and the endpoints and HTTPS settings are internal. |

Rerun them on each new ASP.NET Core release and compare the outputs: a new setting or feature is
work for the mirror.
