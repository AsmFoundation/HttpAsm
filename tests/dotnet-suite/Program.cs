// =============================================================================
// Program.cs - the suite's own entry: it lists the test classes, for run.sh to give each a process of its own (one test that hangs would keep the others' results to itself). The tests are run by xunit's console, not here.
//
// Usage: dotnet HttpAsm.DotNetSuite.HANDLER.dll                (a line for each class that has tests: its full name, how many methods, and the version of HTTP that its requests ask for, "-" where the class has none of its own)
//        dotnet HttpAsm.DotNetSuite.HANDLER.dll root FILE      (writes the root of the suite's certificates into FILE, for the server that runs beside the tests: Certificates.cs)
// =============================================================================
using System;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using Xunit;

if (args is ["root", var file])
{
    System.Net.Test.Common.Configuration.Certificates.WriteRoot(file);
    return;
}
var classes = Assembly.GetExecutingAssembly().GetTypes()
    .Where(t => t is { IsClass: true, IsAbstract: false } && (t.IsPublic || t.IsNestedPublic))
    .Select(t => (Type: t, Tests: t.GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public).Count(m => m.IsDefined(typeof(FactAttribute), true))))
    .Where(c => c.Tests > 0)
    .OrderBy(c => c.Type.FullName, StringComparer.Ordinal);
foreach (var (type, tests) in classes)
    Console.WriteLine($"{type.FullName}\t{tests}\t{VersionOf(type)}");

// The version of HTTP that a class' requests ask for, by the property of .NET's own base class (HttpClientHandlerTestBase.UseVersion), which each class for HTTP/2 or HTTP/3 overrides: run.sh leaves out by it what an engine cannot
// speak. The property is a constant of the class, so an object that no constructor saw can be asked: a test's constructor wants xunit's output.
static string VersionOf(Type type) =>
    type.GetProperty("UseVersion", BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic) is { } property
        ? property.GetValue(RuntimeHelpers.GetUninitializedObject(type)).ToString()
        : "-";

namespace System
{
    /// <summary>What .NET's build makes out of its library's Strings.resx, as far as the tests ask for it.</summary>
    internal static class SR
    {
        /// <summary>.NET's own words for a connection that it gave up because its frames would not leave: two tests look for them in an exception's message.</summary>
        internal const string net_http_http2_frame_limit_exceeded = "The HTTP/2 connection was aborted because the size of the frame queue exceeded an internal limit.";
    }
}
