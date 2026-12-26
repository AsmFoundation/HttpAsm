using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// The test harness's own lifecycle rules (<see cref="TestServer"/>), proven so the crash they close cannot come back:
/// CI runs 47975165979 and 47996798084, and a local run under four pinned CPUs, lost the whole test process to a
/// segmentation fault at httpasm_server_stop's first read of its argument - NULL. A test had begun a stop on the thread
/// pool (<c>Task.Run(server.Stop)</c>); the stop sat in the pool's queue behind threads other tests blocked, the test
/// failed for want of it (its server still serving), disposed the server, and the stop ran last, on the pointer the
/// disposal had cleared. The process died before xunit printed the failure, so every log showed only the crash.
/// </summary>
public sealed class TestServerTests
{
    /// <summary>A stop or a start that comes after the disposal - a background stop that began late, after its test had
    /// failed - refuses with ObjectDisposedException instead of calling the library on a destroyed server; a second
    /// disposal does nothing.</summary>
    [Fact]
    public void RefusesAStopOrStartOnceDisposed()
    {
        Platform.RequireLinuxX64();
        var server = new TestServer(x => x.Respond(200, "ok"));
        server.Dispose();
        Assert.Throws<ObjectDisposedException>(server.Stop);
        Assert.Throws<ObjectDisposedException>(() => server.Start());
        server.Dispose();
    }

    /// <summary>A background stop begun after the disposal (the order the crash had) faults its task with
    /// ObjectDisposedException, and the process lives on.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task FaultsALateBackgroundStop()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        var server = new TestServer(x => x.Respond(200, "ok"));
        server.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => server.StopInBackground(ct).WaitAsync(TimeSpan.FromSeconds(5), ct));
    }

    /// <summary>
    /// (M5's client, C5) A server that finds its port taken when it starts again goes to another one - it was made with port 0, for which any will do -, and <see cref="TestServer.Port"/> names that one from then on. It had named the old
    /// one for good, so that a test went on asking where nobody was (CI run 51887351117: <see cref="HeldPort"/>).
    /// </summary>
    [Fact]
    public void SaysWhereItWentWhenItsPortWasTaken()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.Respond(200, "here"));
        using var ringed = DeliveryServer.Ringed(16);
        (int first, int second) = (server.Port, ringed.Port);
        server.Stop();
        ringed.Stop();
        using var one = new TcpListener(IPAddress.Loopback, first);             // by its number: a held port is out of the kernel's choices, not out of a program's
        using var other = new TcpListener(IPAddress.Loopback, second);
        one.Start();
        other.Start();

        Assert.Equal(0, server.Start());
        Assert.Equal(0, ringed.Start());

        Assert.NotEqual(first, server.Port);
        Assert.NotEqual(second, ringed.Port);
        Assert.Equal(Native.ServerPort(server.Pointer), server.Port);
        Assert.Equal(Native.ServerPort(ringed.Pointer), ringed.Port);
        using var c = new RawConnection(server.Port);
        c.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal("here", c.ReadResponse().Text);
    }

    /// <summary>
    /// (M5's client, C5) The port of a stopped server is not the kernel's to give: a listener that asks for any port is not given it, over neither family, and the server, started again, is where it was (<see cref="HeldPort"/>). Disposed,
    /// it lets go of the port.
    /// </summary>
    [Fact]
    public unsafe void KeepsItsPortWhileItIsStopped()
    {
        Platform.RequireLinuxX64();
        if (!Platform.KernelAtLeast(6, 3))
        {
            Assert.Skip("this kernel has no IP_LOCAL_PORT_RANGE, which asks for one port as the kernel's own choice");
        }

        using var server = new TestServer(x => x.Respond(200, "here"), edit: (ref ServerOptions o) => o.Address6[15] = 1);     // 127.0.0.1 and ::1
        using var ringed = DeliveryServer.Ringed(16);
        (int first, int second) = (server.Port, ringed.Port);
        ringed.Stop();
        for (int stops = 0; stops < 2; stops++)                                  // (stopped twice: the second stop finds the port held already)
        {
            server.Stop();
            Assert.False(Offered(first, IPAddress.Loopback), "the kernel gave away the port of a stopped server");
            Assert.False(Offered(first, IPAddress.IPv6Loopback), "the kernel gave away the port of a stopped server over IPv6");
            Assert.False(Offered(second, IPAddress.Loopback), "the kernel gave away the port of a stopped server that delivers by rings");
        }

        Assert.Equal(0, server.Start());
        Assert.Equal(0, ringed.Start());
        Assert.Equal((first, second), (server.Port, ringed.Port));

        // And the look can tell: a port that was let go of is given. (Ten of them: a test beside this one may be given it first.)
        Assert.Contains(Enumerable.Range(0, 10), _ =>
        {
            int free;
            using (var gone = new TestServer(x => x.Respond(200, "here")))
            {
                gone.Stop();
                free = gone.Port;
            }

            return Offered(free, IPAddress.Loopback);
        });
    }

    /// <summary>Whether the kernel gives a port to a listener that asks for any: asked by one whose range is that port alone (IP_LOCAL_PORT_RANGE of ip(7), Linux 6.3).</summary>
    /// <param name="port">The port, one that the kernel chose before: outside of net.ipv4.ip_local_port_range the option is passed over.</param>
    /// <param name="address">The address the listener wants.</param>
    /// <returns>Whether it got the port (and let go of it).</returns>
    /// <exception cref="SocketException">The kernel refused for another reason than that the port is taken.</exception>
    private static bool Offered(int port, IPAddress address)
    {
        const int SolIp = 0, IpLocalPortRange = 51;
        using var asking = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
        asking.SetRawSocketOption(SolIp, IpLocalPortRange, BitConverter.GetBytes(((uint)port << 16) | (uint)port));      // the range's upper end, then its lower one
        try
        {
            asking.Bind(new IPEndPoint(address, 0));
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse)
        {
            return false;
        }

        Assert.Equal(port, ((IPEndPoint)asking.LocalEndPoint!).Port);            // (another one: the option was passed over, and the look says nothing)
        return true;
    }
}

/// <summary>
/// The background stop's own thread, proven against a starved thread pool: run alone (<see cref="SerialCollection"/>),
/// since it blocks pool threads on purpose and would starve any test beside it.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class TestServerStarvationTests
{
    /// <summary>With every pool thread blocked - more blocked work queued than the pool has threads, so a work item queued
    /// now waits for the pool to add threads, which it does slowly - <see cref="TestServer.StopInBackground"/> still
    /// stops the server at once: its stop runs on a thread of its own. A <c>Task.Run</c> stop would wait behind the
    /// blocked items; the crash's tests counted on the stop within 300-400 ms. The test watches the stop's task from its
    /// own thread (SpinWait, no await): an await's continuation would itself wait for a pool thread while the pool is
    /// starved, and the time measured would be the pool's, not the stop's.</summary>
    /// <returns>A task.</returns>
    [Fact]
    public async Task StopsInTheBackgroundWhileThePoolIsStarved()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = new TestServer(x => x.Respond(200, "ok"));
        using var gate = new ManualResetEventSlim();
        ThreadPool.GetMinThreads(out int workers, out _);
        var blockers = new List<Task>();
        Task stop;
        try
        {
            for (int i = 0; i < workers * 4; i++)
            {
                blockers.Add(Task.Run(() => gate.Wait(ct), ct));
            }

            var clock = Stopwatch.StartNew();
            stop = server.StopInBackground(ct);
            Assert.True(SpinWait.SpinUntil(() => stop.IsCompleted, TimeSpan.FromSeconds(10)), "the stop did not end within 10 s");
            Assert.True(clock.ElapsedMilliseconds < 2000, $"the stop took {clock.ElapsedMilliseconds} ms with the pool starved");
        }
        finally
        {
            gate.Set();
            await Task.WhenAll(blockers);
        }

        await stop;
        Assert.Equal(0u, server.Listening);
    }
}
