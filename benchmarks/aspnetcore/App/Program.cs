// The ASP.NET Core app of the ASP.NET Core server's measurements (benchmarks/aspnetcore/README.md):
// the same app, served three ways, so the CPU each way spends per request can be told apart.
//
// Usage: aspnetcore-bench kestrel <minimal|raw> <h1 port> <h2c port>
//          Kestrel on 127.0.0.1: HTTP/1.1 on the first port, h2c (HTTP/2 with prior knowledge) on
//          the second (Kestrel speaks h2c only on an HTTP/2-only endpoint). Runs until SIGTERM.
//        aspnetcore-bench alone <minimal|raw> <path> <seconds>
//          No server and no network: the app driven in-process (AloneServer), one request after
//          another on one thread, for a warm-up and then <seconds>. Prints one line:
//          "<requests> <CPU µs per request> <the first answer, as status | content type | body>".
//        aspnetcore-bench httpasm <minimal|raw> <port> <inlined|decoupled> [threadpool|pumps|channel|semaphore|batch|ring|ringpool]
//          HttpAsm's server (src/HttpAsm.AspNetCore.Kestrel) on 127.0.0.1:<port>, HTTP/1.1 and h2c on
//          the one port, one worker per CPU the process may use; decoupled runs SinglethreadDecoupled
//          with the named hand-off rival (threadpool by default). Runs until SIGTERM.
//
// The apps:
//   minimal  minimal APIs with routing: GET / -> "Hello, World!", GET /json -> {"message":...},
//            the shapes a typical small API takes;
//   raw      one middleware (app.Run) writing "Hello, World!" with Content-Length and text/plain,
//            the thinnest app ASP.NET Core runs (TechEmpower's "platform" level).
// No logging in either (both servers run the same quiet app, as TechEmpower's ASP.NET Core
// entries do): a console logger would cost more per request than everything measured here.
using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.Benchmarks.AspNetCore;

if (args.Length < 2 || args[0] is not ("kestrel" or "alone" or "httpasm") || args[1] is not ("minimal" or "raw"))
{
    Console.Error.WriteLine("usage: aspnetcore-bench kestrel <minimal|raw> <h1 port> <h2c port>");
    Console.Error.WriteLine("       aspnetcore-bench alone <minimal|raw> <path> <seconds>");
    Console.Error.WriteLine("       aspnetcore-bench httpasm <minimal|raw> <port> <inlined|decoupled> [threadpool|pumps|channel|semaphore|batch|ring|ringpool]");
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
}
else if (server == "httpasm")
{
    if (args.Length < 4 || !int.TryParse(args[2], out int port) || args[3] is not ("inlined" or "decoupled"))
    {
        Console.Error.WriteLine("aspnetcore-bench httpasm: a port and a model (inlined, decoupled) needed");
        return 2;
    }
    string handOff = args.Length > 4 ? args[4] : "threadpool";
    builder.WebHost.UseHttpAsm(o =>
    {
        o.Listen(IPAddress.Loopback, port);
        o.ExecutionModel = args[3] == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
        // The rival is internal to the server (InternalsVisibleTo): P0 measures them, then keeps one.
        o.HandOff = handOff switch
        {
            "pumps" => HandOffKind.Pumps,
            "channel" => HandOffKind.Channel,
            "semaphore" => HandOffKind.Semaphore,
            "batch" => HandOffKind.Batch,
            "ring" => HandOffKind.Ring,
            "ringpool" => HandOffKind.RingPool,
            _ => HandOffKind.ThreadPool,
        };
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
