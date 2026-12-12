#:property PublishAot=false
// .NET's HTTP client settings on this machine's runtime, read by reflection rather than from memory, for M5's client
// design (docs/DESIGN.md, section 7, "M5's client"): every public instance property of SocketsHttpHandler,
// HttpClientHandler, HttpClient and HttpRequestMessage with its type, whether it can be set and its value on a new
// instance (the default), then the enums those settings take. HttpAsm's handler has options of its own (the owner's
// pick of 2026-12-12), so this is not a list to mirror: it is what a caller moving from SocketsHttpHandler had, the
// ground each of HttpAsm's options is mapped from and every gap is named against. Rerun it on each new .NET release
// and compare: a new setting is a question for the options.
// Run: dotnet run specs/httpclient/settings.cs (output kept as settings.txt).
using System.Net.Http;
using System.Reflection;

// Formats a default value for the listing. v: the value. Returns null, an infinite TimeSpan as "Infinite", a string
// quoted, a collection as its type and count, anything else by ToString; throws nothing.
static string Show(object? v) => v switch
{
    null => "null",
    string s => $"\"{s}\"",
    TimeSpan t => t == Timeout.InfiniteTimeSpan ? "Infinite" : t.ToString(),
    System.Collections.ICollection c => $"{v.GetType().Name}[{c.Count}]",
    _ => v.ToString() ?? "?",
};

// Prints one type's public instance properties, sorted by name, one a line: name, type, "get;" or "get; set;", and
// the value read from instance. A getter that throws on this platform prints the exception's type instead of the
// value, so the listing never stops on one setting. title: the heading; instance: a freshly constructed object of
// the type (its values are then the defaults). Returns nothing; throws nothing of its own.
static void Dump(string title, object instance)
{
    Console.WriteLine($"## {title} ({instance.GetType().Assembly.GetName().Version})");
    foreach (var p in instance.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance).OrderBy(p => p.Name))
    {
        string value;
        try { value = p.CanRead ? Show(p.GetValue(instance)) : "(write-only)"; }
        catch (TargetInvocationException e) { value = $"(throws {e.InnerException?.GetType().Name})"; }
        var access = p.SetMethod is { IsPublic: true } ? "get; set;" : "get;";
        Console.WriteLine($"{p.Name}\t{p.PropertyType.Name}\t{access}\t{value}");
    }
    Console.WriteLine();
}

Console.WriteLine($"runtime {Environment.Version}, {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
Console.WriteLine();
// Each instance is disposed after its listing: a handler holds nothing before its first request, but the types are
// IDisposable and the script should model their use.
using (var h = new SocketsHttpHandler()) Dump("SocketsHttpHandler", h);
using (var h = new HttpClientHandler()) Dump("HttpClientHandler", h);
using (var c = new HttpClient()) Dump("HttpClient", c);
using (var m = new HttpRequestMessage()) Dump("HttpRequestMessage", m);
Console.WriteLine("## SocketsHttpHandler.IsSupported: " + SocketsHttpHandler.IsSupported);
Console.WriteLine("## HttpVersionPolicy: " + string.Join(", ", Enum.GetNames<HttpVersionPolicy>()));
Console.WriteLine("## HttpKeepAlivePingPolicy: " + string.Join(", ", Enum.GetNames<HttpKeepAlivePingPolicy>()));
Console.WriteLine("## DecompressionMethods: " + string.Join(", ", Enum.GetNames<System.Net.DecompressionMethods>()));
