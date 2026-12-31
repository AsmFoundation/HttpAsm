using System.Diagnostics;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A worker that can do nothing for a connection rests: its wait returns only for something it
/// can act on. Measured as the CPU time, over a quiet second, of the threads the server started -
/// the ones that appeared while it was created and started - not the whole process's: the
/// runtime's own threads are this process's too, and one of them compiling (290 ms of ".NET Tiered
/// Com" in a second, a full suite run of 2026-12-03, every worker idle) failed the whole-process
/// measure. A name cannot pick the server's threads out: a thread inherits its creator's name, a
/// runtime thread's when a test thread starts the server. These tests still run alone
/// (<see cref="SerialCollection"/>), so no other test's threads appear in that window.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class RestingWorkerTests
{
    /// <summary>
    /// The most CPU time the server's threads may use over the quiet second. A worker that spins
    /// uses all of it (0.98 s was measured); a resting one a tick at most.
    /// </summary>
    private static readonly TimeSpan QuietCpu = TimeSpan.FromMilliseconds(250);

    /// <summary>
    /// A client asks for an 8 MiB answer, more than loopback's socket buffers and
    /// HA_OUTPUT_HIGH together take, so the server's processing stops for the back-pressure;
    /// pipelines small requests behind it; half-closes; and reads nothing for a second. Two
    /// spins were found here (2026-11-26, the coverage gate's walk) and both are gone:
    /// <list type="bullet">
    /// <item>epoll: EPOLLRDHUP was asked for while output waited. With 20 KiB of requests
    /// behind the large one, the 16 KiB input is full and the FIN sits behind input the worker
    /// cannot take yet, so the level-triggered hang-up returned every wait at once. Now a
    /// connection whose output waits asks for EPOLLOUT alone.</item>
    /// <item>io_uring: kernels before upstream commit 74c1f1048e44 (2026-10-29) add POLLRDHUP to
    /// every poll, a poll for room included, so once the peer half-closed, the one-shot poll
    /// for room completed at once each time it was armed, whatever the input held (2,000
    /// octets of requests spun too). Now a writer's poll is multishot.</item>
    /// </list>
    /// Either way the worker had used a whole core until the idle timeout. Now the process uses
    /// almost no CPU over the quiet second; then the client reads, and every answer arrives
    /// whole and in order before the server closes the connection.
    /// </summary>
    /// <param name="pipelined">The octets of small requests behind the large one: past the
    /// 16 KiB input (20 KiB), or within it (2,000: the FIN can be read; only io_uring spun).</param>
    [Theory]
    [InlineData(20 << 10)]
    [InlineData(2000)]
    [Requirement("RFC9112-9.5-4", "RFC9112-9.5-2#2", "RFC9112-9.3.2-1#3")]
    public void RestsWhileAHalfClosedClientReadsNothingUnderBackPressure(int pipelined)
    {
        Platform.RequireLinuxX64();
        byte[] big = new byte[8 << 20];
        new Random(8).NextBytes(big);
        HashSet<int> earlier = [.. ThreadTimes().Keys];
        using var server = new TestServer(x => x.Respond(200, x.Target == "/big" ? big : Encoding.ASCII.GetBytes("small")), workers: 1);
        // the server's threads: those its create and start made (its worker among them)
        HashSet<int> serverThreads = [.. ThreadTimes().Keys.Where(t => !earlier.Contains(t))];
        Assert.True(serverThreads.Count > 0 || !Directory.Exists("/proc/self/task"), "the server started no thread");
        using var c = new RawConnection(server.Port, timeoutMs: 20000, receiveBuffer: 16 << 10);
        var requests = new StringBuilder("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
        int smalls = 0;
        while (requests.Length < pipelined)
        {
            requests.Append("GET /s HTTP/1.1\r\nHost: t\r\n\r\n");
            smalls++;
        }

        c.Send(requests.ToString());
        Pause.AtLeast(100);                      // the server takes what it can, then the back-pressure
        c.ShutdownSend();
        Pause.AtLeast(100);                      // the FIN arrives; a worker that spins starts now

        AssertRests(earlier, serverThreads);

        RawResponse first = c.ReadResponse();
        Assert.True(big.AsSpan().SequenceEqual(first.Body), "the large answer");
        for (int i = 0; i < smalls; i++)
        {
            Assert.Equal("small", c.ReadResponse().Text);
        }

        Assert.True(c.ServerClosed(), "the server closes once everything was answered");
    }

    /// <summary>
    /// A client sends on while the program has its request: nothing of that is read before the answer, for the request lies in the memory that it would be read
    /// into, and what is not read stays reported at every wait of a level-triggered epoll (of io_uring's polls, armed anew each time, too). So
    /// the worker stops asking once something came (C_HELD), and asks again behind the answer.
    /// </summary>
    [Fact]
    public void RestsWhileAClientSendsMoreThanMayBeRead()
    {
        Platform.RequireLinuxX64();
        HashSet<int> earlier = [.. ThreadTimes().Keys];
        using var server = DeliveryServer.Ringed(16);
        HashSet<int> serverThreads = [.. ThreadTimes().Keys.Where(t => !earlier.Contains(t))];
        Assert.True(serverThreads.Count > 0 || !Directory.Exists("/proc/self/task"), "the server started no thread");
        using var c = new RawConnection(server.Port, timeoutMs: 20000);
        nint[] taken = new nint[2];
        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(1, server.Take(0, taken, 10_000));
        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Pause.AtLeast(100);                      // it arrives; a worker that spins starts now
        AssertRests(earlier, serverThreads);

        Assert.Equal(0, new Exchange(taken[0]).Respond(200, "the first"));
        Assert.Equal("the first", c.ReadResponse().Text);
        Assert.Equal(1, server.Take(0, taken, 10_000));                  // asked for again: what came meanwhile is read now
        Assert.Equal(0, new Exchange(taken[0]).Respond(200, "the second"));
        Assert.Equal("the second", c.ReadResponse().Text);
    }

    /// <summary>
    /// An HTTP/2 connection whose socket is full of a lent content is read all the same (ha_interest_mask), but for what would be there at every wait: the end of a client that has half-closed, which was read and stays raised, and
    /// frames that are left in the socket because the output holds more than a mebibyte already, of a copied answer behind the lent one. Either way the worker rests while the client reads nothing, and then
    /// all of the answers come.
    /// </summary>
    /// <param name="leaves">Whether the client half-closes; else it asks for a copied answer, and sends a request whose content is more than the server's input holds.</param>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RestsWhileAnHttp2ClientTakesNothingOfALentAnswer(bool leaves)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(32 << 20);
        byte[] copied = Lent.Octets(3 << 20, 5);
        HashSet<int> earlier = [.. ThreadTimes().Keys];
        using (var server = new TestServer(x => Assert.Equal(0, x.Target == "/lent" ? lent.Answer(x.Pointer) : x.Target == "/copied" ? x.Respond(200, copied) : x.Respond(200, $"{x.Body.Length}")), workers: 1))
        {
            HashSet<int> serverThreads = [.. ThreadTimes().Keys.Where(t => !earlier.Contains(t))];
            using var c = new H2Connection(server.Port, 1 << 16, (4, 1 << 30));
            c.SendU32(H2Connection.WindowUpdate, 0, 1 << 30);
            c.SendRequest(1, true, "GET", "/lent");
            Pause.AtLeast(100);                                             // (the socket is full by now)
            if (leaves)
            {
                c.ShutdownSend();
            }
            else
            {
                c.SendRequest(3, true, "GET", "/copied");
                Pause.AtLeast(50);
                c.SendRequest(5, false, "POST", "/posted");
                for (int i = 0; i < 4; i++)
                {
                    c.SendFrame(H2Connection.Data, i == 3 ? H2Connection.EndStream : 0, 5, new byte[10_000]);
                }
            }

            Pause.AtLeast(100);
            AssertRests(earlier, serverThreads);

            var came = new Dictionary<int, MemoryStream> { [1] = new(), [3] = new(), [5] = new() };
            for (int ended = 0; ended < (leaves ? 1 : 3);)
            {
                H2Frame frame = c.ReadFrame() ?? throw new IOException("the connection ended");
                if (frame.Type == H2Connection.Data)
                {
                    came[frame.Stream].Write(frame.Payload);
                    ended += frame.Flags & H2Connection.EndStream;
                }
            }

            lent.AssertCame(came[1].ToArray(), "the lent answer");
            Assert.True(leaves || came[3].ToArray().AsSpan().SequenceEqual(copied), $"the copied one came as {came[3].Length} other octets");
            Assert.True(leaves || came[5].ToArray().AsSpan().SequenceEqual("40000"u8), "the last one is another");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// Holds the server's threads to <see cref="QuietCpu"/> over the second that follows: nothing may happen in it that a worker could act on.
    /// </summary>
    /// <param name="earlier">The threads that were there before the server was made: not its.</param>
    /// <param name="serverThreads">Those that its create and its start made.</param>
    private static void AssertRests(HashSet<int> earlier, HashSet<int> serverThreads)
    {
        // The server's threads' CPU (this class's header says why not the process's). The whole
        // process's time, every thread's and the collector's counts are taken around it too, so
        // that a failure names who used the CPU - a worker that spins, or the runtime's work.
        Dictionary<int, ThreadTime> threadsBefore = ThreadTimes();
        int[] collectionsBefore = [GC.CollectionCount(0), GC.CollectionCount(1), GC.CollectionCount(2)];
        TimeSpan pausedBefore = GC.GetTotalPauseDuration();
        TimeSpan before = Process.GetCurrentProcess().TotalProcessorTime;
        Pause.AtLeast(1000);
        TimeSpan used = Process.GetCurrentProcess().TotalProcessorTime - before;
        Dictionary<int, ThreadTime> threadsAfter = ThreadTimes();
        // Judged: the server's threads, and every thread born since its start that the runtime did
        // not name (io_uring's kernel workers, "iou-wrk-..."; a runtime thread born later is not the
        // server's). One born during the second counts from zero; one gone by its end is not read.
        long serverMs = threadsAfter
            .Where(t => !earlier.Contains(t.Key) && (serverThreads.Contains(t.Key) || !t.Value.Name.StartsWith(".NET ", StringComparison.Ordinal)))
            .Sum(t => (t.Value.Ticks - (threadsBefore.TryGetValue(t.Key, out ThreadTime b) ? b.Ticks : 0)) * 10);
        if (serverMs >= (long)QuietCpu.TotalMilliseconds)
        {
            Assert.Fail($"{serverMs} ms of the server's threads' CPU ({used.TotalMilliseconds:F0} ms the process's) over a second in which nothing could be done; "
                + Busiest(threadsBefore, threadsAfter)
                + $"; collections {GC.CollectionCount(0) - collectionsBefore[0]}/{GC.CollectionCount(1) - collectionsBefore[1]}/{GC.CollectionCount(2) - collectionsBefore[2]} (gen 0/1/2), "
                + $"{(GC.GetTotalPauseDuration() - pausedBefore).TotalMilliseconds:F0} ms paused");
        }
    }

    /// <summary>One thread's name and the CPU time it had used, in clock ticks.</summary>
    /// <param name="Name">The thread's name (<c>comm</c>): the runtime names its own threads
    /// (".NET BGC", ".NET Tiered Com", ".NET TP Worker"); a thread the library started carries
    /// its creator's name (Linux copies it to a new thread) - a runtime thread's when a test
    /// thread started the server - and io_uring's kernel workers are "iou-wrk-...".</param>
    /// <param name="Ticks">Its user and system time together, in clock ticks (USER_HZ, 100 a
    /// second on Linux): a 10 ms grain, fine enough for a budget of 250 ms.</param>
    private readonly record struct ThreadTime(string Name, long Ticks);

    /// <summary>
    /// Reads every thread of this process from <c>/proc/self/task</c>: its name and the CPU time
    /// it has used. Taken before and after the quiet second, so a failure can name the threads
    /// that used the time; a thread that ends meanwhile is simply missing from the second read.
    /// </summary>
    /// <returns>The threads by id; empty where <c>/proc</c> cannot be read.</returns>
    /// <remarks>
    /// A thread may end between the directory's listing and the reading of its files: that read
    /// throws (<see cref="IOException"/>, or <see cref="UnauthorizedAccessException"/>), and the
    /// thread is left out - it is not the one spinning now. The stat line's name may hold spaces
    /// and parentheses, so its fields are counted from the last ')': utime and stime are fields
    /// 14 and 15 of proc(5), the 12th and 13th after the name.
    /// </remarks>
    private static Dictionary<int, ThreadTime> ThreadTimes()
    {
        var threads = new Dictionary<int, ThreadTime>();
        foreach (string task in Directory.EnumerateDirectories("/proc/self/task"))
        {
            try
            {
                string stat = File.ReadAllText(Path.Combine(task, "stat"));
                string[] fields = stat[(stat.LastIndexOf(')') + 2)..].Split(' ');
                long ticks = long.Parse(fields[11]) + long.Parse(fields[12]);
                string name = File.ReadAllText(Path.Combine(task, "comm")).TrimEnd('\n');
                threads[int.Parse(Path.GetFileName(task))] = new ThreadTime(name, ticks);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                // The thread ended between the listing and the read.
            }
        }

        return threads;
    }

    /// <summary>
    /// Names the threads that used CPU between two reads of <see cref="ThreadTimes"/>, the busiest
    /// first: the part of a failure message that tells a spinning worker from the runtime's work.
    /// </summary>
    /// <param name="before">The threads before the quiet second.</param>
    /// <param name="after">The threads after it; a thread born meanwhile counts from zero.</param>
    /// <returns>Up to eight "name (tid) N ms" entries, or a note that no thread used a tick.</returns>
    private static string Busiest(Dictionary<int, ThreadTime> before, Dictionary<int, ThreadTime> after)
    {
        var busy = after
            .Select(t => (t.Key, t.Value.Name, Ms: (t.Value.Ticks - (before.TryGetValue(t.Key, out ThreadTime b) ? b.Ticks : 0)) * 10))
            .Where(t => t.Ms > 0)
            .OrderByDescending(t => t.Ms)
            .Take(8)
            .Select(t => $"{t.Name} ({t.Key}) {t.Ms} ms")
            .ToList();
        return busy.Count == 0 ? "no thread used a tick" : "threads: " + string.Join(", ", busy);
    }
}
