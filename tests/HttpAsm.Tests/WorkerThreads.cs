using System.Globalization;

namespace HttpAsm.Tests;

/// <summary>
/// The library's worker threads in this process, found by the names that they give themselves (server.asm's worker_name), as top -H and perf find them.
/// </summary>
/// <remarks>Footgun: the process is every test's, and so are the names: the first worker of each server is "HttpAsm srv 0". Who looks for its own workers among them belongs in <see cref="SerialCollection"/> and keeps those that there were
/// before, or has a handler of its own say which thread it runs on.</remarks>
internal static class WorkerThreads
{
    /// <summary>What the workers of a server that listens are called, but for their number.</summary>
    internal const string OfAServer = "HttpAsm srv ";

    /// <summary>And those of one that listens for nobody, a client's engine (HTTPASM_SERVER_NO_LISTEN).</summary>
    internal const string OfAClient = "HttpAsm cli ";

    /// <summary>The name of the thread that asks.</summary>
    /// <returns>It, as the kernel has it: 15 octets at the most.</returns>
    /// <exception cref="IOException">There is no /proc.</exception>
    internal static string OwnName() => File.ReadAllText("/proc/thread-self/comm").TrimEnd('\n');

    /// <summary>The workers that there are now. Footgun: a worker takes its name as it begins, which may be a moment behind the start that made it.</summary>
    /// <param name="kind"><see cref="OfAServer"/> or <see cref="OfAClient"/>.</param>
    /// <returns>Their names, by their thread IDs.</returns>
    /// <exception cref="DirectoryNotFoundException">There is no /proc.</exception>
    internal static Dictionary<int, string> Now(string kind)
    {
        var workers = new Dictionary<int, string>();
        foreach (string thread in Directory.EnumerateDirectories("/proc/self/task"))
        {
            try
            {
                string name = File.ReadAllText($"{thread}/comm").TrimEnd('\n');
                if (name.StartsWith(kind, StringComparison.Ordinal))
                {
                    workers.Add(int.Parse(Path.GetFileName(thread), CultureInfo.InvariantCulture), name);
                }
            }
            catch (IOException)
            {
                // (it ended between the listing and the read)
            }
        }

        return workers;
    }
}
