using System.Collections.Concurrent;
using static HttpAsm.Tests.UpstreamH2Tests;

namespace HttpAsm.Tests;

/// <summary>
/// Every worker has a name of its own, which says what it is and which one (2027-01-02): top -H, ps -L, perf's reports by thread and a debugger's list of threads show it. Until then a worker had the name of the thread that started it, and nobody
/// could tell it from the program's own.
/// </summary>
/// <remarks>In the serial collection: the last test makes more threads than all others together, and looks for them in the whole process.</remarks>
[Collection(nameof(SerialCollection))]
public sealed class WorkerNameTests
{
    /// <summary>What a server of so many workers calls them.</summary>
    /// <param name="kind">What kind of server it is (<see cref="WorkerThreads"/>).</param>
    /// <param name="workers">How many it has.</param>
    /// <returns>The names, in order.</returns>
    private static string[] Names(string kind, int workers) => [.. Enumerable.Range(0, workers).Select(worker => $"{kind}{worker}").Order(StringComparer.Ordinal)];

    /// <summary>A server's: each connection's handler says what its thread is called, until every one of twelve was heard of. Twelve, for a number of two digits.</summary>
    [Fact]
    public void AServersWorkersAreNumbered()
    {
        Platform.RequireLinuxX64();
        const int Workers = 12;
        using var server = new TestServer(x => x.Respond(200, WorkerThreads.OwnName()), workers: Workers);
        var heard = new SortedSet<string>(StringComparer.Ordinal);
        // (The kernel picks the worker, by the connection's ports: each of a thousand misses the same one with one chance in 10 to the 37th.)
        for (int i = 0; i < 1000 && heard.Count < Workers; i++)
        {
            using var c = new RawConnection(server.Port);
            c.Send("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
            heard.Add(c.ReadResponse().Text);
        }

        Assert.Equal(Names(WorkerThreads.OfAServer, Workers), heard);
    }

    /// <summary>A client's engine's: each posted request's done() says it, and the posts go round the workers.</summary>
    [Fact]
    public void AClientsWorkersAreNumbered()
    {
        Platform.RequireLinuxX64();
        const int Workers = 4;
        using var origin = new TestServer(x => x.Respond(200, "ok"));
        using var engine = new PostEngine(Workers);
        var heard = new ConcurrentDictionary<string, bool>();
        engine.AfterDone = _ => heard[WorkerThreads.OwnName()] = true;
        nint upstream = Upstream(origin.Port, o => o with { Flags = UpstreamAbi.FailFast });
        try
        {
            for (int i = 0; i < 100 && heard.Count < Workers; i++)
            {
                Assert.Equal(0, engine.Post(upstream, "GET", "/"));
                Assert.Equal(200, engine.Wait(1)[0].Status);
            }

            Assert.Empty(engine.AfterDoneFailures);
            Assert.Equal(Names(WorkerThreads.OfAClient, Workers), heard.Keys.Order(StringComparer.Ordinal));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A name has room for three digits. From the thousandth worker on it has the last three, with their zeros, so that none of these is taken for one of the first ten.</summary>
    [Fact]
    public void AThousandWorkersAndMore()
    {
        Platform.RequireLinuxX64();
        const int Workers = 1012;
        string[] expected = [.. Enumerable.Range(0, Workers).Select(worker => WorkerThreads.OfAClient + (worker < 1000 ? $"{worker}" : $"{worker - 1000:000}")).Order(StringComparer.Ordinal)];
        HashSet<int> others = [.. WorkerThreads.Now(WorkerThreads.OfAClient).Keys];
        using var engine = new PostEngine(Workers);
        string[] ours = [];
        // (each takes its name as it begins, and a thousand threads take a moment for that)
        SpinWait.SpinUntil(() => (ours = [.. WorkerThreads.Now(WorkerThreads.OfAClient).Where(thread => !others.Contains(thread.Key)).Select(thread => thread.Value).Order(StringComparer.Ordinal)]).Length >= Workers, 20_000);
        Assert.Equal(expected, ours);
    }
}
