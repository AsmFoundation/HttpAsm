#:sdk Microsoft.NET.Sdk.Web
#:property PublishAot=false
// Runs a real Kestrel (this machine's ASP.NET Core) on three loopback endpoints - HTTP/1.1, h2c
// (HTTP/2 with prior knowledge) and HTTPS (HTTP/1.1 and HTTP/2 by ALPN, a self-signed P-256
// certificate) - and records what an app on it sees, for the gap analysis in docs/DESIGN.md
// (section 7, "M5's server, pulled forward"): the request features each protocol offers
// (enumerated, and found by lookup, which also reaches the connection's features), the metrics its
// meters publish, its EventSource counters and events, and the log categories it writes to.
// Run: dotnet run specs/kestrel/runtime.cs (output kept in runtime.txt; the ports change per run).
using System.Collections.Concurrent;
using System.Diagnostics.Metrics;
using System.Diagnostics.Tracing;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;

// Every feature interface the assemblies that define ASP.NET Core's features declare: the request
// features (Http.Features), the connection features (Connections.Abstractions) and Kestrel's own.
// Named by a type of each, so an assembly not loaded yet is still scanned. Returns the interfaces.
static Type[] FeatureTypes() => new[] { typeof(IHttpRequestFeature), typeof(IConnectionIdFeature), typeof(KestrelServer) }
    .Select(t => t.Assembly).Distinct()
    .SelectMany(a => a.GetExportedTypes())
    .Where(t => t.IsInterface && t.Name.EndsWith("Feature") && !t.ContainsGenericParameters)
    .Distinct().ToArray();

// Metrics: every instrument an ASP.NET Core meter publishes (Start reports those already made too).
var instruments = new ConcurrentDictionary<string, byte>();
using var meters = new MeterListener();
meters.InstrumentPublished = (inst, _) =>
{
    if (inst.Meter.Name.StartsWith("Microsoft.AspNetCore"))
        instruments[$"{inst.Meter.Name}: {inst.Name} ({inst.GetType().Name.Split('`')[0]}, unit {inst.Unit ?? "-"})"] = 0;
};
meters.Start();

// EventSource counters of Kestrel's event source, by name, once a second.
using var counters = new CounterListener();

// A self-signed P-256 certificate for localhost and 127.0.0.1, re-imported from PKCS #12 so that
// SslStream on Windows can use its key.
using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256);
var san = new SubjectAlternativeNameBuilder();
san.AddDnsName("localhost");
san.AddIpAddress(IPAddress.Loopback);
request.CertificateExtensions.Add(san.Build());
using var ephemeral = request.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(1));
using var certificate = X509CertificateLoader.LoadPkcs12(ephemeral.Export(X509ContentType.Pfx), null);

var categories = new ConcurrentDictionary<string, byte>();
var builder = WebApplication.CreateSlimBuilder();
builder.Logging.ClearProviders();
builder.Logging.SetMinimumLevel(LogLevel.Trace);
builder.Logging.AddProvider(new CaptureProvider(categories));
builder.WebHost.ConfigureKestrel(o =>
{
    o.Listen(IPAddress.Loopback, 0, l => l.Protocols = HttpProtocols.Http1);
    o.Listen(IPAddress.Loopback, 0, l => l.Protocols = HttpProtocols.Http2);
    o.Listen(IPAddress.Loopback, 0, l => { l.Protocols = HttpProtocols.Http1AndHttp2; l.UseHttps(certificate); });
});
var app = builder.Build();
var featureTypes = FeatureTypes();
var seen = new ConcurrentDictionary<string, (string[] Enumerated, string[] LookedUp)>();
app.Run(async context =>
{
    // Enumerated: the request's own features. Looked up: every feature type, by the indexer, which
    // falls back to the connection's features in Kestrel.
    var enumerated = context.Features.Select(kv => kv.Key.Name).Distinct().OrderBy(n => n).ToArray();
    var lookedUp = featureTypes.Where(t => context.Features[t] is not null).Select(t => t.Name).Distinct().OrderBy(n => n).ToArray();
    seen[$"{context.Request.Protocol} over {context.Request.Scheme}"] = (enumerated, lookedUp);
    await context.Response.WriteAsync("ok");
});
await app.StartAsync();

var addresses = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.ToArray();
Console.WriteLine("== addresses: " + string.Join(", ", addresses));
var handler = new SocketsHttpHandler { SslOptions = { RemoteCertificateValidationCallback = (_, _, _, _) => true } };
using var client = new HttpClient(handler);

// Sends one GET at exactly the given HTTP version and prints what came back. url: the endpoint;
// version: 1.1 or 2.0 (2.0 over http:// is h2c with prior knowledge). Throws HttpRequestException
// when the endpoint refuses the version.
async Task Get(string url, Version version)
{
    using var message = new HttpRequestMessage(HttpMethod.Get, url) { Version = version, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
    using var response = await client.SendAsync(message);
    Console.WriteLine($"   {url} HTTP/{version} -> {(int)response.StatusCode} as HTTP/{response.Version}");
}
await Get(addresses[0], HttpVersion.Version11);
await Get(addresses[1], HttpVersion.Version20);
await Get(addresses[2], HttpVersion.Version11);
await Get(addresses[2], HttpVersion.Version20);
await Task.Delay(1500); // let the counters report once

foreach (var (protocol, (enumerated, lookedUp)) in seen.OrderBy(kv => kv.Key))
{
    Console.WriteLine($"== features, {protocol}: enumerated {enumerated.Length}, found by lookup {lookedUp.Length}");
    Console.WriteLine("   enumerated: " + string.Join(", ", enumerated));
    Console.WriteLine("   lookup only (the connection's): " + string.Join(", ", lookedUp.Except(enumerated)));
}
Console.WriteLine("== metrics");
foreach (var i in instruments.Keys.OrderBy(k => k)) Console.WriteLine("   " + i);
Console.WriteLine("== Kestrel EventSource counters: " + string.Join(", ", counters.Names.Keys.OrderBy(k => k)));
var eventSource = typeof(KestrelServer).Assembly.GetTypes().FirstOrDefault(t => t.Name == "KestrelEventSource");
if (eventSource is not null)
    Console.WriteLine("== Kestrel EventSource events: " + string.Join(", ", eventSource.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
        .Where(m => m.GetCustomAttribute<EventAttribute>() is not null).Select(m => m.Name).OrderBy(n => n)));
Console.WriteLine("== Kestrel log categories: " + string.Join(", ", categories.Keys.Where(c => c.Contains("Kestrel")).OrderBy(k => k)));
await app.StopAsync();
Console.WriteLine($"== runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");

/// <summary>Collects the names of the counters Kestrel's EventSource reports once it is enabled with an
/// interval. Counter reports arrive as "EventCounters" events whose first payload is a dictionary
/// holding the counter's "Name".</summary>
sealed class CounterListener : EventListener
{
    /// <summary>The counter names seen so far (a set: the values are unused).</summary>
    public readonly ConcurrentDictionary<string, byte> Names = new();

    /// <summary>Enables Kestrel's event source, every level and keyword, reporting counters each second.</summary>
    /// <param name="source">An event source just created in this process; only Kestrel's is enabled.</param>
    protected override void OnEventSourceCreated(EventSource source)
    {
        if (source.Name == "Microsoft-AspNetCore-Server-Kestrel")
            EnableEvents(source, EventLevel.Verbose, EventKeywords.All, new Dictionary<string, string?> { ["EventCounterIntervalSec"] = "1" });
    }

    /// <summary>Records the name of each counter report; other events are ignored.</summary>
    /// <param name="e">The event written: a counter report when its name is "EventCounters".</param>
    protected override void OnEventWritten(EventWrittenEventArgs e)
    {
        if (e.EventName == "EventCounters" && e.Payload is { Count: > 0 } && e.Payload[0] is IDictionary<string, object> d && d.TryGetValue("Name", out var n))
            Names[n?.ToString() ?? "?"] = 0;
    }
}

/// <summary>Records each logger category the app creates (Kestrel's included) and writes nothing.</summary>
/// <param name="categories">The set the category names are added to.</param>
sealed class CaptureProvider(ConcurrentDictionary<string, byte> categories) : ILoggerProvider
{
    /// <summary>Records the category and hands back a logger that discards everything.</summary>
    /// <param name="categoryName">The logger's category, usually a type's full name.</param>
    /// <returns>A logger that writes nothing.</returns>
    public ILogger CreateLogger(string categoryName)
    {
        categories[categoryName] = 0;
        return Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance;
    }

    /// <summary>Nothing to release: the provider holds only the shared set.</summary>
    public void Dispose() { }
}
