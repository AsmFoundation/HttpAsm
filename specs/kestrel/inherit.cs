#:sdk Microsoft.NET.Sdk.Web
#:property PublishAot=false
// Could HttpAsm's options inherit Kestrel's? (docs/DESIGN.md, section 7, "M5's server, pulled
// forward": the owner chose to mirror, not inherit.) Checks on this machine's ASP.NET Core whether
// KestrelServerOptions and ListenOptions are sealed, which of their members are virtual, whether
// their constructors are public, and which non-public members hold the endpoints and each
// listener's HTTPS settings: what a subclass would still have to read through Kestrel's internals.
// Run: dotnet run specs/kestrel/inherit.cs (output kept in inherit.txt).
using System.Reflection;
using Microsoft.AspNetCore.Server.Kestrel.Core;

const BindingFlags All = BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly;
foreach (var t in new[] { typeof(KestrelServerOptions), typeof(ListenOptions), typeof(KestrelServerLimits), typeof(Http2Limits),
                          typeof(Microsoft.AspNetCore.Server.Kestrel.Https.HttpsConnectionAdapterOptions) })
{
    Console.WriteLine($"== {t.Name}: sealed={t.IsSealed}, public constructors={t.GetConstructors().Length}, all constructors: " +
        string.Join("; ", t.GetConstructors(All).Select(c => $"{(c.IsPublic ? "public" : c.IsAssembly ? "internal" : "private")}({string.Join(", ", c.GetParameters().Select(p => p.ParameterType.Name))})")));
    // Virtual members declared here: what a subclass could override to see Listen calls (none on the options).
    var virtuals = t.GetMethods(All).Where(m => m.IsVirtual && !m.IsFinal && m.DeclaringType == t).Select(m => m.Name).Distinct().ToArray();
    Console.WriteLine($"   virtual members: {(virtuals.Length == 0 ? "none" : string.Join(", ", virtuals))}");
    foreach (var p in t.GetProperties(All).Where(p => !(p.GetMethod?.IsPublic ?? false)).OrderBy(p => p.Name))
        Console.WriteLine($"   non-public property {p.PropertyType.Name} {p.Name}");
    foreach (var f in t.GetFields(All).Where(f => !f.Name.Contains("k__BackingField")).OrderBy(f => f.Name))
        Console.WriteLine($"   field {(f.IsPublic ? "public" : "private/internal")} {f.FieldType.Name} {f.Name}");
}
Console.WriteLine($"runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
