// The ASP.NET Core app of the ASP.NET Core server's measurements (benchmarks/aspnetcore/README.md):
// the same app, served three ways, so the CPU each way spends per request can be told apart.
//
// Usage: aspnetcore-bench kestrel <minimal|raw> <h1 port> <h2c port> [tuned|inlined]
//          Kestrel on 127.0.0.1: HTTP/1.1 on the first port, h2c (HTTP/2 with prior knowledge) on
//          the second (Kestrel speaks h2c only on an HTTP/2-only endpoint). Runs until SIGTERM.
//          As it comes; or tuned, the transport's one setting in .NET's own TechEmpower entry
//          (WaitForDataBeforeAllocatingBuffer off; aspnetcore.sh sets that entry's environment); or
//          inlined, the application on the thread that reads the socket (UnsafePreferInlineScheduling,
//          and in the environment DOTNET_SYSTEM_NET_SOCKETS_INLINE_COMPLETIONS=1, which belongs to it):
//          what HttpAsm's Inlined is there, with the same danger for an application that blocks.
//        aspnetcore-bench alone <minimal|raw> <path> <seconds>
//          No server and no network: the app driven in-process (AloneServer), one request after
//          another on one thread, for a warm-up and then <seconds>. Prints one line:
//          "<requests> <CPU µs per request> <the first answer, as status | content type | body>".
//        aspnetcore-bench httpasm <minimal|raw> <port> <inlined|decoupled> [ring|ringpool]
//          HttpAsm's server (src/HttpAsm.AspNetCore.Kestrel) on 127.0.0.1:<port>, HTTP/1.1 and h2c on
//          the one port, one worker per CPU the process may use; decoupled runs SinglethreadDecoupled,
//          its worker's taker running each request (ring, the default) or the thread pool
//          (ringpool: OffloadToThreadPool). P0 measured more hand-offs and deleted them (README.md).
//          Runs until SIGTERM.
//        aspnetcore-bench kestrel-h3 <port> <certificate.pem> <key.pem>
//          Kestrel over HTTP/3 alone on 127.0.0.1:<port>, for benchmarks/h3.sh's pair with the
//          library's own server (Http3Server.cs): GET /bytes/N, no app of the two below. Needs
//          libmsquic.so.2. Runs until SIGTERM.
//
// The apps:
//   minimal  minimal APIs with routing: GET / -> "Hello, World!", GET /json -> {"message":...},
//            the shapes a typical small API takes; GET /bytes/N and GET /json/N, a list of N such
//            messages, for what larger answers cost;
//   raw      one middleware (app.Run) writing "Hello, World!" with Content-Length and text/plain,
//            the thinnest app ASP.NET Core runs (TechEmpower's "platform" level).
// No logging in either (both servers run the same quiet app, as TechEmpower's ASP.NET Core
// entries do): a console logger would cost more per request than everything measured here.
using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.Benchmarks.AspNetCore;

if (args.Length == 4 && args[0] == "kestrel-h3" && int.TryParse(args[1], out int h3Port))
    return await Http3Server.RunAsync(h3Port, args[2], args[3]);
if (args.Length < 2 || args[0] is not ("kestrel" or "alone" or "httpasm") || args[1] is not ("minimal" or "raw"))
{
    Console.Error.WriteLine("usage: aspnetcore-bench kestrel <minimal|raw> <h1 port> <h2c port> [tuned|inlined]");
    Console.Error.WriteLine("       aspnetcore-bench alone <minimal|raw> <path> <seconds>");
    Console.Error.WriteLine("       aspnetcore-bench httpasm <minimal|raw> <port> <inlined|decoupled> [ring|ringpool]");
    Console.Error.WriteLine("       aspnetcore-bench kestrel-h3 <port> <certificate.pem> <key.pem>");
    return 2;
}
string server = args[0], appKind = args[1];

var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
if (server == "kestrel")
{
    if (args.Length < 4 || !int.TryParse(args[2], out int h1Port) || !int.TryParse(args[3], out int h2Port))
    {
        Console.Error.WriteLine("aspnetcore-bench kestrel: two ports needed (HTTP/1.1, h2c)");
        return 2;
    }
    builder.WebHost.ConfigureKestrel(o =>
    {
        o.Listen(IPAddress.Loopback, h1Port, l => l.Protocols = HttpProtocols.Http1);
        o.Listen(IPAddress.Loopback, h2Port, l => l.Protocols = HttpProtocols.Http2);
    });
    string transport = args.Length > 4 ? args[4] : "as it comes";
    if (transport is "tuned" or "inlined")
        builder.WebHost.UseSockets(o =>
        {
            o.WaitForDataBeforeAllocatingBuffer = false;
            o.UnsafePreferInlineScheduling = transport == "inlined";
        });
}
else if (server == "httpasm")
{
    if (args.Length < 4 || !int.TryParse(args[2], out int port) || args[3] is not ("inlined" or "decoupled"))
    {
        Console.Error.WriteLine("aspnetcore-bench httpasm: a port and a model (inlined, decoupled) needed");
        return 2;
    }
    string runner = args.Length > 4 ? args[4] : "ring";
    builder.WebHost.UseHttpAsm(o =>
    {
        o.Listen(IPAddress.Loopback, port);
        o.ExecutionModel = args[3] == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
        // SinglethreadDecoupled's two runners (the owner's pick of 2026-12-06): the taker, or the pool.
        o.OffloadToThreadPool = runner == "ringpool";
    });
}
else
{
    // Replaces Kestrel: hosting hands the app to AloneServer instead, which drives it in memory.
    builder.Services.AddSingleton<IServer, AloneServer>();
}

var app = builder.Build();
Apps.Map(app, appKind);

if (server is "kestrel" or "httpasm")
{
    await app.RunAsync();
    return 0;
}

if (args.Length < 4 || !int.TryParse(args[3], out int seconds) || seconds <= 0)
{
    Console.Error.WriteLine("aspnetcore-bench alone: a path and a number of seconds needed");
    return 2;
}
await app.StartAsync();
var alone = (AloneServer)app.Services.GetRequiredService<IServer>();
AloneResult result = alone.Run(args[2], TimeSpan.FromSeconds(seconds));
Console.WriteLine($"{result.Requests} {result.CpuMicrosecondsPerRequest:F3} {result.Sample}");
await app.StopAsync();
return 0;
