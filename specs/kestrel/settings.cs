#:sdk Microsoft.NET.Sdk.Web
#:property PublishAot=false
// Kestrel's whole settings surface on this machine's ASP.NET Core, read by reflection rather than
// from memory, for the gap analysis in docs/DESIGN.md (section 7, "M5's server, pulled forward"):
// 1. every public option on Kestrel's option types, with its default value;
// 2. the public methods of KestrelServerOptions, ListenOptions, KestrelConfigurationLoader and every
//    Kestrel extension class;
// 3. the enums those options take;
// 4. the configuration keys the "Kestrel" section reader knows (string constants on internal types);
// 5. every exported type of Kestrel's assemblies.
// The mirrored options of HttpAsm.AspNetCore.Kestrel are to be checked against this list on every
// supported ASP.NET Core version. Run: dotnet run specs/kestrel/settings.cs (output: settings.txt).
using System.Reflection;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;

// Formats a default value for the listing: null, an infinite TimeSpan, strings quoted, collections
// element by element. v: the value. Returns its text; throws nothing.
static string Show(object? v) => v switch
{
    null => "null",
    TimeSpan t => t == TimeSpan.MaxValue ? "infinite" : t.ToString(),
    string s => $"\"{s}\"",
    System.Collections.IEnumerable e when v is not string => "[" + string.Join(", ", e.Cast<object?>().Select(Show)) + "]",
    _ => v.ToString() ?? "?",
};

// Prints every public instance property of an options object with its default value, whether it
// can be set ("rw") and whether it is obsolete. o: a freshly constructed options object (so its
// values are the defaults); title: the heading. A getter that throws prints its exception's name.
static void Defaults(object o, string title)
{
    Console.WriteLine($"== {title} ({o.GetType().FullName})");
    foreach (var p in o.GetType().GetProperties(BindingFlags.Instance | BindingFlags.Public).OrderBy(p => p.Name))
    {
        string value;
        try { value = Show(p.GetValue(o)); } catch (Exception e) { value = "<" + e.GetType().Name + ">"; }
        var set = p.SetMethod is { IsPublic: true } ? "rw" : "r ";
        var obsolete = p.GetCustomAttribute<ObsoleteAttribute>() is not null ? " [Obsolete]" : "";
        Console.WriteLine($"   {set} {p.PropertyType.Name,-28} {p.Name} = {value}{obsolete}");
    }
}

// Prints the public methods a type declares, with their parameters. t: the type; title: the
// heading. Property accessors and operators (special names) are left out.
static void Methods(Type t, string title)
{
    Console.WriteLine($"== {title}: {t.FullName}");
    foreach (var m in t.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly)
                       .Where(m => !m.IsSpecialName).OrderBy(m => m.Name))
    {
        var ps = string.Join(", ", m.GetParameters().Select(p => p.ParameterType.Name + " " + p.Name));
        var obsolete = m.GetCustomAttribute<ObsoleteAttribute>() is not null ? " [Obsolete]" : "";
        Console.WriteLine($"   {m.Name}({ps}){obsolete}");
    }
}

var core = typeof(KestrelServerOptions).Assembly;
Defaults(new KestrelServerOptions(), "KestrelServerOptions");
Defaults(new KestrelServerLimits(), "KestrelServerLimits");
Defaults(new KestrelServerLimits().Http2, "Http2Limits");
Defaults(new KestrelServerLimits().Http3, "Http3Limits");
Defaults(new SocketTransportOptions(), "SocketTransportOptions");
Defaults(new HttpsConnectionAdapterOptions(), "HttpsConnectionAdapterOptions");

// The optional transports' options, loaded by their assembly's name (the type's namespace).
foreach (var name in new[] { "Microsoft.AspNetCore.Server.Kestrel.Transport.Quic.QuicTransportOptions",
                             "Microsoft.AspNetCore.Server.Kestrel.Transport.NamedPipes.NamedPipeTransportOptions" })
{
    Type? t = null;
    try { t = Assembly.Load(name[..name.LastIndexOf('.')]).GetType(name); } catch (FileNotFoundException) { }
    if (t is null) { Console.WriteLine($"== {name}: NOT FOUND"); continue; }
    Defaults(Activator.CreateInstance(t)!, t.Name);
}

Methods(typeof(KestrelServerOptions), "KestrelServerOptions methods");
Methods(typeof(ListenOptions), "ListenOptions methods");
Console.WriteLine("== ListenOptions properties");
foreach (var p in typeof(ListenOptions).GetProperties(BindingFlags.Instance | BindingFlags.Public).OrderBy(p => p.Name))
    Console.WriteLine($"   {(p.SetMethod is { IsPublic: true } ? "rw" : "r ")} {p.PropertyType.Name,-28} {p.Name}");
Methods(typeof(Microsoft.AspNetCore.Server.Kestrel.KestrelConfigurationLoader), "KestrelConfigurationLoader methods");
Methods(typeof(Microsoft.AspNetCore.Hosting.WebHostBuilderKestrelExtensions), "hosting extensions");

// Every public static class holding extension methods in Kestrel's assemblies.
var kestrelAssemblies = AppDomain.CurrentDomain.GetAssemblies()
    .Where(a => a.GetName().Name!.StartsWith("Microsoft.AspNetCore.Server.Kestrel")).OrderBy(a => a.GetName().Name).ToArray();
foreach (var a in kestrelAssemblies)
    foreach (var t in a.GetExportedTypes().Where(t => t.IsAbstract && t.IsSealed && t.Name.EndsWith("Extensions")).OrderBy(t => t.Name))
        Methods(t, $"extensions in {a.GetName().Name}");

foreach (var e in new[] { typeof(HttpProtocols), typeof(ClientCertificateMode) })
    Console.WriteLine($"== enum {e.Name}: {string.Join(", ", Enum.GetNames(e))}");

// The configuration reader's key names: string constants on Kestrel's internal configuration types.
Console.WriteLine("== configuration keys (string constants on internal configuration types)");
foreach (var t in core.GetTypes().Where(t => t.Namespace?.EndsWith("Internal") == true && t.Name.Contains("Config")))
{
    var keys = t.GetFields(BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic)
                .Where(f => f.IsLiteral && f.FieldType == typeof(string))
                .Select(f => $"{f.Name}=\"{f.GetRawConstantValue()}\"").ToList();
    if (keys.Count > 0) Console.WriteLine($"   {t.FullName}: {string.Join(", ", keys)}");
}

Console.WriteLine("== exported types");
foreach (var a in kestrelAssemblies)
    Console.WriteLine($"   {a.GetName().Name}: {string.Join(", ", a.GetExportedTypes().Select(t => t.Name).OrderBy(n => n))}");
Console.WriteLine($"== runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
