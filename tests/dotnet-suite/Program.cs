// =============================================================================
// Program.cs - the suite's own entry: it lists the test classes, for run.sh to give each a process of its own (one test that hangs would keep the others' results to itself). The tests are run by xunit's console, not here.
//
// Usage: dotnet HttpAsm.DotNetSuite.HANDLER.dll     (a line for each class that has tests: its full name and how many methods)
// =============================================================================
using System.Linq;
using System.Reflection;
using Xunit;

var classes = Assembly.GetExecutingAssembly().GetTypes()
    .Where(t => t is { IsClass: true, IsAbstract: false } && (t.IsPublic || t.IsNestedPublic))
    .Select(t => (t.FullName, Tests: t.GetMethods(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public).Count(m => m.IsDefined(typeof(FactAttribute), true))))
    .Where(c => c.Tests > 0)
    .OrderBy(c => c.FullName, System.StringComparer.Ordinal);
foreach (var (name, tests) in classes)
    System.Console.WriteLine($"{name}\t{tests}");

namespace System
{
    /// <summary>What .NET's build makes out of its library's Strings.resx, as far as the tests ask for it.</summary>
    internal static class SR
    {
        /// <summary>.NET's own words for a connection that it gave up because its frames would not leave: two tests look for them in an exception's message.</summary>
        internal const string net_http_http2_frame_limit_exceeded = "The HTTP/2 connection was aborted because the size of the frame queue exceeded an internal limit.";
    }
}
