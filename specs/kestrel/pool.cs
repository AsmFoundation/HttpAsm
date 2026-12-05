#:property PublishAot=false
// What the .NET thread pool's own global queue is, read from this machine's CoreLib, so that
// docs/DESIGN.md (section 7, "M5's server, pulled forward") can say whether a ConcurrentQueue put in
// front of it adds anything: the pool already queues work items in a ConcurrentQueue<object>.
// Run: dotnet run specs/kestrel/pool.cs (output kept in pool.txt).
using System.Reflection;

var wq = typeof(object).Assembly.GetType("System.Threading.ThreadPoolWorkQueue");
Console.WriteLine($"ThreadPoolWorkQueue: {(wq is null ? "NOT FOUND" : wq.FullName)}");
if (wq is not null)
{
    // Instance and static fields, all visibilities: the global queues and their element types.
    foreach (var f in wq.GetFields(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
    {
        var type = f.FieldType.IsGenericType
            ? $"{f.FieldType.Name.Split('`')[0]}<{string.Join(",", f.FieldType.GetGenericArguments().Select(a => a.Name))}>"
            : f.FieldType.Name;
        Console.WriteLine($"   {(f.IsStatic ? "static " : "")}{type} {f.Name}");
    }
}
Console.WriteLine($"runtime: {System.Runtime.InteropServices.RuntimeInformation.FrameworkDescription}");
