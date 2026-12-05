#:sdk Microsoft.NET.Sdk.Web
#:property PublishAot=false
// Kestrel's internals that the HttpAsm.AspNetCore.Kestrel design relies on (docs/DESIGN.md,
// section 7, "M5's server, pulled forward"), read from this machine's ASP.NET Core by reflection
// instead of quoted from memory:
// - the socket transport's scheduling knobs (UnsafePreferInlineScheduling, IOQueueCount);
// - which KestrelServerOptions members are public (can a server read Kestrel's own options?);
// - the feature interfaces Kestrel's HTTP/1.1 connection and HTTP/2 stream implement themselves;
// - IHostContextContainer<T> (how Kestrel lets hosting reuse its per-request context);
// - the rate limiter's default rejection status;
// - Kestrel's IOQueue: the ConcurrentQueue + Interlocked flag + thread-pool work item pattern.
// Run: dotnet run specs/kestrel/surface.cs (output kept in surface.txt).
using System.Reflection;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;

// Prints a type's properties with their visibility, read from each getter (an internal member shows
// as "internal"). t: the type; flags: which properties; title: the heading. Returns nothing; throws
// nothing beyond reflection's own exceptions for types that cannot be inspected.
static void Members(Type t, BindingFlags flags, string title)
{
    Console.WriteLine($"== {title}: {t.FullName}");
    foreach (var p in t.GetProperties(flags).OrderBy(p => p.Name))
    {
        var get = p.GetGetMethod(nonPublic: true);
        var vis = get is null ? "?" : get.IsPublic ? "public" : get.IsAssembly ? "internal" : "private";
        Console.WriteLine($"   {vis,-8} {p.PropertyType.Name} {p.Name}");
    }
}

var all = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
Members(typeof(SocketTransportOptions), BindingFlags.Instance | BindingFlags.Public, "socket transport options");
Members(typeof(KestrelServerOptions), all, "KestrelServerOptions (declared, all visibilities)");
Members(typeof(KestrelServerLimits), BindingFlags.Instance | BindingFlags.Public, "KestrelServerLimits");

// Kestrel's internal protocol types: the features are implemented on the connection/stream object itself.
var core = typeof(KestrelServerOptions).Assembly;
foreach (var name in new[] {
    "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.Http1Connection",
    "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http2.Http2Stream",
    "Microsoft.AspNetCore.Server.Kestrel.Core.Internal.Http.HttpProtocol" })
{
    var t = core.GetType(name);
    Console.WriteLine($"== interfaces of {name}: {(t is null ? "NOT FOUND" : "")}");
    if (t is null) continue;
    foreach (var i in t.GetInterfaces().Select(i => i.IsGenericType ? i.GetGenericTypeDefinition().Name : i.Name).Distinct().OrderBy(n => n))
        Console.WriteLine($"   {i}");
}

// IHostContextContainer<TContext> lives in Microsoft.AspNetCore.Hosting.Server.Abstractions.
var hostingAbs = typeof(Microsoft.AspNetCore.Hosting.Server.IServer).Assembly;
var hcc = hostingAbs.GetTypes().FirstOrDefault(t => t.Name.StartsWith("IHostContextContainer"));
Console.WriteLine($"== IHostContextContainer: {(hcc is null ? "NOT FOUND" : hcc.FullName + " (" + (hcc.IsPublic ? "public" : "internal") + ")")}");

// The rate limiter middleware's default rejection code.
var rlo = new Microsoft.AspNetCore.RateLimiting.RateLimiterOptions();
Console.WriteLine($"== RateLimiterOptions.RejectionStatusCode default: {rlo.RejectionStatusCode}");

// Kestrel's IOQueue: a ConcurrentQueue-backed pump scheduled on the thread pool.
var ioq = typeof(SocketTransportOptions).Assembly.GetTypes().FirstOrDefault(t => t.Name == "IOQueue")
          ?? core.GetTypes().FirstOrDefault(t => t.Name == "IOQueue");
Console.WriteLine($"== IOQueue: {(ioq is null ? "NOT FOUND" : ioq.FullName)}");
if (ioq is not null)
{
    foreach (var f in ioq.GetFields(all))
        Console.WriteLine($"   field {f.FieldType.Name} {f.Name}");
    Console.WriteLine($"   interfaces: {string.Join(", ", ioq.GetInterfaces().Select(i => i.Name))}");
}
Console.WriteLine($"== default IOQueueCount: {new SocketTransportOptions().IOQueueCount} (ProcessorCount {Environment.ProcessorCount})");
Console.WriteLine($"== runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
