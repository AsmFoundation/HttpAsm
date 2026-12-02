using System.Diagnostics;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A worker that can do nothing for a connection rests: its wait returns only for something it
/// can act on. Measured as this test process's CPU time over a quiet second, so these tests run
/// alone (<see cref="SerialCollection"/>): any other test's work would be counted too.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class RestingWorkerTests
{
    /// <summary>
    /// The most CPU time the process may use over the quiet second. A worker that spins uses all
    /// of it (0.98 s was measured); the test host's own threads use a few milliseconds.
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
        using var server = new TestServer(x => x.Respond(200, x.Target == "/big" ? big : Encoding.ASCII.GetBytes("small")), workers: 1);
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

        // The whole process's CPU: the server's worker is a thread of this process. The threads'
        // own times and the collector's counts are taken around it so that a failure names who
        // used the CPU - a worker that spins, or the runtime's own work left by earlier tests.
        Dictionary<int, ThreadTime> threadsBefore = ThreadTimes();
        int[] collectionsBefore = [GC.CollectionCount(0), GC.CollectionCount(1), GC.CollectionCount(2)];
        TimeSpan pausedBefore = GC.GetTotalPauseDuration();
        TimeSpan before = Process.GetCurrentProcess().TotalProcessorTime;
        Pause.AtLeast(1000);
        TimeSpan used = Process.GetCurrentProcess().TotalProcessorTime - before;
        if (used >= QuietCpu)
        {
            Assert.Fail($"{used.TotalMilliseconds:F0} ms of CPU over a second in which nothing could be done; "
                + Busiest(threadsBefore, ThreadTimes())
                + $"; collections {GC.CollectionCount(0) - collectionsBefore[0]}/{GC.CollectionCount(1) - collectionsBefore[1]}/{GC.CollectionCount(2) - collectionsBefore[2]} (gen 0/1/2), "
                + $"{(GC.GetTotalPauseDuration() - pausedBefore).TotalMilliseconds:F0} ms paused");
        }

        RawResponse first = c.ReadResponse();
        Assert.True(big.AsSpan().SequenceEqual(first.Body), "the large answer");
        for (int i = 0; i < smalls; i++)
        {
            Assert.Equal("small", c.ReadResponse().Text);
        }

        Assert.True(c.ServerClosed(), "the server closes once everything was answered");
    }

    /// <summary>One thread's name and the CPU time it had used, in clock ticks.</summary>
    /// <param name="Name">The thread's name (<c>comm</c>): the runtime names its own threads
    /// (".NET BGC", ".NET Tiered Com", ".NET TP Worker"); a thread the library started carries
    /// the process's name.</param>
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
