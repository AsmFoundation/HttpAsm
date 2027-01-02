using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using static HttpAsm.Tests.H2Connection;

namespace HttpAsm.Tests;

/// <summary>
/// Ring delivery (httpasm.h: <c>ring_slots</c>, <c>httpasm_ring_take</c>), the ASP.NET Core server's
/// SinglethreadDecoupled (docs/DESIGN.md section 7; its P0 measured it against .NET's queues and a
/// batch call per turn, which were deleted): the worker defers every request itself and publishes
/// the turn's requests together into its ring at the turn's end, never calling the caller. These
/// tests hold the contract: what create accepts, that every request arrives deferred and in order (a
/// full list published at once), that a ring's taker waits, times out, is woken, and hears the stop,
/// and that a full ring refuses - HTTP/2 with REFUSED_STREAM, HTTP/1.1 with the options' status and
/// Retry-After.
/// </summary>
public sealed unsafe class DeliveryTests
{
    /// <summary>-EINVAL: arguments the library refuses.</summary>
    private const int Einval = -22;

    /// <summary>-ECANCELED: httpasm_ring_take on a stopped server's empty ring.</summary>
    private const int Ecanceled = -125;

    /// <summary>
    /// create takes exactly one way to deliver - a handler or ring slots - and ring slots that are
    /// a power of two from 16 to 65536, and a refusal status of 0 or 400-599; anything else is
    /// -EINVAL with no server.
    /// </summary>
    /// <param name="handler">Whether a handler is given.</param>
    /// <param name="slots">The ring's slots (0: no ring).</param>
    /// <param name="refusal">The refusal status.</param>
    /// <param name="accepted">Whether create accepts the options.</param>
    [Theory]
    [InlineData(true, 16u, 0, false)]
    [InlineData(false, 0u, 0, false)]
    [InlineData(false, 8u, 0, false)]
    [InlineData(false, 24u, 0, false)]
    [InlineData(false, 131072u, 0, false)]
    [InlineData(false, 16u, 200, false)]
    [InlineData(false, 16u, 399, false)]
    [InlineData(false, 16u, 600, false)]
    [InlineData(true, 0u, 0, true)]
    [InlineData(false, 16u, 0, true)]
    [InlineData(false, 16u, 429, true)]
    [InlineData(false, 16u, 599, true)]
    [InlineData(false, 65536u, 400, true)]
    public void CreateTakesExactlyOneDelivery(bool handler, uint slots, int refusal, bool accepted)
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions
        {
            Handler = handler ? DeliveryServer.NoHandler : 0,
            RingSlots = slots,
            RefusalStatus = (ushort)refusal,
            Workers = 1,
            Address4 = DeliveryServer.Loopback,
        };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        try
        {
            Assert.Equal(accepted, server != 0);
            Assert.Equal(accepted ? 0 : Einval, error);
        }
        finally
        {
            Native.ServerDestroy(server);                   // never started; NULL does nothing
        }
    }

    /// <summary>The worker count create settled on, for one taker per ring.</summary>
    [Fact]
    public void CountsItsWorkers()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16, workers: 3);
        Assert.Equal(3u, Native.ServerWorkers(server.Pointer));
    }

    /// <summary>
    /// Every request comes out of the ring deferred already (httpasm_exchange_defer says -EINVAL),
    /// in the order it was read, and is answered from this thread: the 100 HTTP/2 streams a client
    /// may open at once (SETTINGS_MAX_CONCURRENT_STREAMS), sent in one segment and read in one turn
    /// - more than a turn's list holds (64), so its first 64 are published at once, mid-turn, and
    /// the rest at the turn's end.
    /// </summary>
    [Fact]
    public void PublishesEveryRequestDeferredInOrder()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(128);
        using var c = new H2Connection(server.Port);

        // One send: one segment, read in one turn (H2Connection.SendFrames). The blocks are built
        // in order and all sent, as the encoder's table needs.
        c.SendFrames([.. Enumerable.Range(0, 100).Select(i => (Headers, EndHeaders | EndStream, 1 + 2 * i, c.RequestBlock("GET", $"/{i}")))]);

        nint[] taken = new nint[128];
        int count = 0;
        var clock = Stopwatch.StartNew();
        while (count < 100 && clock.Elapsed < TimeSpan.FromSeconds(10))
        {
            int n = server.Take(0, taken.AsSpan(count), 1000);
            Assert.True(n >= 0, $"httpasm_ring_take: {n}");
            count += n;
        }

        Assert.Equal(100, count);
        for (int i = 0; i < 100; i++)
        {
            var x = new Exchange(taken[i]);
            Assert.Equal($"/{i}", x.Target);
            Assert.Equal(Einval, x.Defer());                // deferred by the worker already
            Assert.Equal(0, x.Respond(200, x.Target));
        }

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal($"/{i}", Encoding.UTF8.GetString(c.ReadResponse(1 + 2 * i).Body));
        }
    }

    /// <summary>
    /// A ring's taker, waiting without a deadline, is woken by the worker's publish and answers
    /// what it takes, over HTTP/1.1 (pipelined: handed over together) and HTTP/2; the stop makes its
    /// empty ring answer -ECANCELED; a start opens the
    /// ring again, and a new taker serves as the first did.
    /// </summary>
    /// <param name="http2">Whether the client speaks HTTP/2.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TakesRequestsFromTheRing(bool http2)
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        Thread taker = server.StartTaker(x => x.Respond(200, "taken " + x.Target));

        AskThree(server.Port, http2);

        server.Stop();
        Assert.True(taker.Join(TimeSpan.FromSeconds(10)), "the taker never heard the stop");
        Assert.Equal(Ecanceled, server.LastTake);

        Assert.Equal(0, server.Start());
        Thread second = server.StartTaker(x => x.Respond(200, "taken " + x.Target));
        AskThree(server.Port, http2);
        server.Stop();
        Assert.True(second.Join(TimeSpan.FromSeconds(10)), "the second taker never heard the stop");
        Assert.Equal(Ecanceled, server.LastTake);
    }

    /// <summary>
    /// A ring with no room refuses at once and never hands the request over: of twenty HTTP/2
    /// streams read in one turn, the ring takes the first sixteen and the last four are reset with
    /// REFUSED_STREAM (RFC 9113 8.7: unprocessed, the client may retry them); with the ring full,
    /// two pipelined HTTP/1.1 requests get the options' refusal - 429 and Retry-After 120 here -
    /// one after the other in the same turn of the worker: the second's method is not safe, so it waits for the
    /// first's answer (<see cref="PipelineTests"/> has those that do not); the first's refusal, posted, is taken at
    /// the turn's end and resumes the connection, whose second request is then read, collected and
    /// refused before the turn ends (worker_main's .events_done going round again). A take of four
    /// from sixteen takes four (no more than asked), and every request taken is answered as usual.
    /// </summary>
    [Fact]
    public void RefusesWhatTheRingHasNoRoomFor()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16, refusalStatus: 429, retryAfter: 120);
        using var c = new H2Connection(server.Port);

        c.SendFrames([.. Enumerable.Range(0, 20).Select(i => (Headers, EndHeaders | EndStream, 1 + 2 * i, c.RequestBlock("GET", $"/{i}")))]);

        for (int i = 16; i < 20; i++)
        {
            // In the list's order; nothing else is sent meanwhile (the sixteen wait in the ring).
            Assert.Equal(RefusedStream, c.ExpectReset(1 + 2 * i));
        }

        nint[] taken = new nint[64];
        Assert.Equal(4, server.Take(0, taken.AsSpan(0, 4), 0));         // no more than max
        Assert.Equal(12, server.Take(0, taken.AsSpan(4), 0));
        Assert.Equal(0, server.Take(0, taken, 0));                       // empty: no wait asked
        for (int i = 0; i < 16; i++)
        {
            var x = new Exchange(taken[i]);
            Assert.Equal($"/{i}", x.Target);                                // the list's order, kept
            Assert.Equal(0, x.Respond(200, x.Target));
        }

        for (int i = 0; i < 16; i++)
        {
            Assert.Equal($"/{i}", Encoding.UTF8.GetString(c.ReadResponse(1 + 2 * i).Body));
        }

        // The ring full again (sixteen more streams), an HTTP/1.1 request finds no room. The PING
        // after the streams, in the same send, orders it: the server handles frames in order, so
        // its ACK means the streams were collected in that turn, and the turn publishes them
        // before its worker waits again - the HTTP/1.1 request, sent after the ACK, can only be
        // read in a later turn. (No response frame can come before the ACK: nothing is answered.)
        c.SendFrames([.. Enumerable.Range(20, 16).Select(i => (Headers, EndHeaders | EndStream, 1 + 2 * i, c.RequestBlock("GET", $"/{i}"))),
            (Ping, 0, 0, new byte[8])]);
        c.Expect(Ping);
        using var h1 = new RawConnection(server.Port);
        h1.Send("GET /late HTTP/1.1\r\nHost: t\r\n\r\nDELETE /later HTTP/1.1\r\nHost: t\r\n\r\n");
        for (int round = 0; round < 2; round++)
        {
            RawResponse refused = h1.ReadResponse();
            Assert.Equal(429, refused.Status);
            Assert.Equal("120", refused.Field("Retry-After"));
            Assert.Equal("Too Many Requests", refused.Text);       // explained, as every refusal
        }

        Assert.Equal(16, server.Take(0, taken, 0));
        foreach (nint pointer in taken.AsSpan(0, 16))
        {
            new Exchange(pointer).Respond(200, "late");
        }

        for (int i = 20; i < 36; i++)
        {
            Assert.Equal(200, c.ReadResponse(1 + 2 * i).Status);
        }
    }

    /// <summary>
    /// Without a refusal status a full ring answers HTTP/1.1 with 503 (RFC 9110 15.6.4) and no
    /// Retry-After field, and resets HTTP/2's streams with REFUSED_STREAM, the status never applying
    /// to HTTP/2: sixteen streams fill the ring (the PING after them orders what follows, as in
    /// <see cref="RefusesWhatTheRingHasNoRoomFor"/>), then a seventeenth stream and an HTTP/1.1
    /// request are refused.
    /// </summary>
    [Fact]
    public void RefusesWith503ByDefault()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using var c = new H2Connection(server.Port);

        c.SendFrames([.. Enumerable.Range(0, 16).Select(i => (Headers, EndHeaders | EndStream, 1 + 2 * i, c.RequestBlock("GET", $"/{i}"))),
            (Ping, 0, 0, new byte[8])]);
        c.Expect(Ping);
        c.SendRequest(1 + 2 * 16);
        Assert.Equal(RefusedStream, c.ExpectReset(1 + 2 * 16));
        using var h1 = new RawConnection(server.Port);
        h1.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        RawResponse refused = h1.ReadResponse();
        Assert.Equal(503, refused.Status);
        Assert.Null(refused.Field("Retry-After"));
        Assert.Equal("Service Unavailable", refused.Text);

        nint[] taken = new nint[16];
        Assert.Equal(16, server.Take(0, taken, 0));
        foreach (nint pointer in taken)
        {
            new Exchange(pointer).Respond(204);
        }

        for (int i = 0; i < 16; i++)
        {
            Assert.Equal(204, c.ReadResponse(1 + 2 * i).Status);
        }
    }

    /// <summary>
    /// httpasm_ring_take's arguments: -EINVAL for no server, a server without ring delivery (a
    /// handler's), a worker past the count, no array, or no room; on an empty ring, 0 at once with
    /// no wait asked and 0 after the wait's time otherwise.
    /// </summary>
    [Fact]
    public void TakesOnlyWhatItMayAndWaitsItsTime()
    {
        Platform.RequireLinuxX64();
        using var ringed = DeliveryServer.Ringed(16);
        using var plain = new TestServer(x => x.Respond(200));
        RingEntry* one = stackalloc RingEntry[1];

        Assert.Equal(Einval, Native.RingTake(0, 0, one, 1, 0));
        Assert.Equal(Einval, Native.RingTake(plain.Pointer, 0, one, 1, 0));
        Assert.Equal(Einval, Native.RingTake(ringed.Pointer, 1, one, 1, 0));  // one worker: 0 only
        Assert.Equal(Einval, Native.RingTake(ringed.Pointer, 0, null, 1, 0));
        Assert.Equal(Einval, Native.RingTake(ringed.Pointer, 0, one, 0, 0));

        Assert.Equal(0, Native.RingTake(ringed.Pointer, 0, one, 1, 0));
        var clock = Stopwatch.StartNew();
        Assert.Equal(0, Native.RingTake(ringed.Pointer, 0, one, 1, 100));
        Assert.InRange(clock.ElapsedMilliseconds, 90, 5000);                // the coarse clock's few ms
    }

    /// <summary>
    /// A program takes all that its ring has before it destroys the server, or the memory of those connections is lost (httpasm.h). One that does not loses that and no more: what lies in the ring beside such a request goes with the server, and the request is not taken for anything else.
    /// </summary>
    [Fact]
    public void GoesWithARequestThatNobodyTook()
    {
        Platform.RequireLinuxX64();
        using (DeliveryServer ringed = DeliveryServer.Ringed(16))
        {
            using var client = new PartsClient(LentOver.Http2, ringed.Port);
            _ = client.Ask("/taken");
            var entries = new RingEntry[1];
            Assert.Equal(1, ringed.Take(0, entries, 20_000));
            var x = new Exchange(entries[0].Exchange);
            Assert.Equal(0u, x.Watch(ExchangeEvents.Gone, 0, 1));
            _ = client.Ask("/left");
            client.Two!.SendFrame(Ping, 0, 0, new byte[8]);
            _ = client.Two.Expect(Ping);                                    // (so the second one is in the ring)
            client.Abort();
            Assert.True(SpinWait.SpinUntil(() => x.Watch(ExchangeEvents.Gone, 0, 1) == ExchangeEvents.Gone, 20_000), "the client is gone, and nobody knows");
            Pause.AtLeast(50);                                              // (and the event behind it)
            Assert.Equal(0, x.Abort(0));
        }
    }

    /// <summary>Asks three questions (HTTP/1.1 pipelined, or three HTTP/2 streams in one send) and
    /// checks the taker's answers.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="http2">Whether to speak HTTP/2.</param>
    private static void AskThree(int port, bool http2)
    {
        if (http2)
        {
            using var c = new H2Connection(port);
            c.SendFrames([.. Enumerable.Range(0, 3).Select(i => (Headers, EndHeaders | EndStream, 1 + 2 * i, c.RequestBlock("GET", $"/{i}")))]);
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal($"taken /{i}", Encoding.UTF8.GetString(c.ReadResponse(1 + 2 * i).Body));
            }
        }
        else
        {
            using var c = new RawConnection(port);
            c.Send(string.Concat(Enumerable.Range(0, 3).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n")));
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal($"taken /{i}", c.ReadResponse().Text);
            }
        }
    }
}

/// <summary>
/// A server in this test process whose requests come by ring delivery (httpasm.h: <c>ring_slots</c>),
/// on 127.0.0.1 and a port the kernel chooses; asks for io_uring in an io_uring run, as
/// <see cref="TestServer"/> does, so both backends are proven.
/// </summary>
internal sealed unsafe class DeliveryServer : IDisposable
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    public const uint Loopback = 0x0100007F;

    /// <summary>The native server.</summary>
    private nint server;

    /// <summary>The last answer of the taker's <see cref="Native.RingTake"/> (ring delivery):
    /// -ECANCELED once it heard the stop.</summary>
    private int lastTake;

    /// <summary>Creates and starts a server.</summary>
    /// <param name="options">The options, with the ring set; the address and the backend are
    /// filled here (no context: the worker never calls back).</param>
    /// <param name="edit">(M4 step 6b) Changes the options last, before the create - a QUIC
    /// configuration (<see cref="QuicServerConfig.Options"/>); null: none.</param>
    /// <exception cref="InvalidOperationException">The server could not be created or started.</exception>
    private DeliveryServer(ServerOptions options, TestServer.OptionsEdit? edit = null)
    {
        options.Address4 = Loopback;
        options.Flags = TestServer.UringRun ? (ushort)ServerIo.AskUring : (ushort)0;
        edit?.Invoke(ref options);
        int error = 0;
        server = Native.ServerCreate(&options, &error);
        if (server == 0)
        {
            throw new InvalidOperationException($"httpasm_server_create: {error}");
        }

        int started = Native.ServerStart(server);
        if (started != 0)
        {
            Native.ServerDestroy(server);
            throw new InvalidOperationException($"httpasm_server_start: {started}");
        }

        Port = Native.ServerPort(server);
    }

    /// <summary>A handler that is never called (for create's argument checks only).</summary>
    public static nint NoHandler => (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&Unused;

    /// <summary>The port the server listens on, or listened on last: a start behind a stop may have moved it (<see cref="Start"/>).</summary>
    public int Port { get; private set; }

    /// <summary>(M5's client, C5) <see cref="Port"/> kept for this server while it is stopped, or null (<see cref="HeldPort"/>).</summary>
    private HeldPort? held;

    /// <summary>The native server, for tests that call the C ABI themselves.</summary>
    public nint Pointer => server;

    /// <summary>The last answer of the taker's take: -ECANCELED once it heard the stop.</summary>
    public int LastTake => Volatile.Read(ref lastTake);

    /// <summary>A server with ring delivery and one worker unless asked otherwise.</summary>
    /// <param name="slots">Each ring's slots (a power of two from 16 to 65536).</param>
    /// <param name="workers">Worker threads (each with its ring).</param>
    /// <param name="refusalStatus">A full ring's answer (0: 503).</param>
    /// <param name="retryAfter">Its Retry-After, in seconds (0: none).</param>
    /// <param name="edit">(M4 step 6b) Changes the options last (a QUIC configuration); null: none.</param>
    /// <returns>The running server.</returns>
    /// <exception cref="InvalidOperationException">The server could not be created or started.</exception>
    public static DeliveryServer Ringed(uint slots, uint workers = 1, ushort refusalStatus = 0, ushort retryAfter = 0,
        TestServer.OptionsEdit? edit = null) =>
        new(new ServerOptions { RingSlots = slots, Workers = workers, RefusalStatus = refusalStatus, RefusalRetryAfter = retryAfter },
            edit);

    /// <summary>Takes requests from a worker's ring (httpasm_ring_take), as its one taker, where nobody asked for events.</summary>
    /// <param name="worker">The worker.</param>
    /// <param name="into">Receives the exchanges; its length is the most taken.</param>
    /// <param name="timeoutMs">How long to wait: 0 not at all, below 0 until one comes.</param>
    /// <returns>How many it took, 0, or the library's negative error.</returns>
    /// <exception cref="InvalidOperationException">An event came.</exception>
    public int Take(uint worker, Span<nint> into, int timeoutMs)
    {
        var entries = new RingEntry[into.Length];
        int n = Take(worker, entries, timeoutMs);
        for (int i = 0; i < n; i++)
        {
            into[i] = entries[i].Exchange != 0 ? entries[i].Exchange : throw new InvalidOperationException("an event came, for which nobody asked");
        }

        return n;
    }

    /// <summary>Takes requests and events from a worker's ring (httpasm_ring_take), as its one taker.</summary>
    /// <param name="worker">The worker.</param>
    /// <param name="into">Receives them; its length is the most taken.</param>
    /// <param name="timeoutMs">How long to wait: 0 not at all, below 0 until one comes.</param>
    /// <returns>How many it took, 0, or the library's negative error.</returns>
    public int Take(uint worker, Span<RingEntry> into, int timeoutMs)
    {
        fixed (RingEntry* p = into)
        {
            return Native.RingTake(server, worker, p, (uint)into.Length, timeoutMs);
        }
    }

    /// <summary>
    /// Starts a worker's taker: a thread that waits without a deadline, answers every
    /// exchange it takes with <paramref name="answer"/>, and ends when the take says -ECANCELED
    /// (the server stopped and the ring is empty).
    /// </summary>
    /// <param name="answer">Answers one exchange.</param>
    /// <param name="worker">The worker whose ring it takes from: one taker a ring.</param>
    /// <returns>The thread, started.</returns>
    public Thread StartTaker(Action<Exchange> answer, uint worker = 0)
    {
        var thread = new Thread(() =>
        {
            nint[] taken = new nint[64];
            while (true)
            {
                int n = Take(worker, taken, -1);
                Volatile.Write(ref lastTake, n);
                if (n < 0)
                {
                    return;                                  // -ECANCELED: stopped and empty
                }

                for (int i = 0; i < n; i++)
                {
                    answer(new Exchange(taken[i]));
                }
            }
        })
        { IsBackground = true, Name = "ring taker" };
        thread.Start();
        return thread;
    }

    /// <summary>Serializes <see cref="Start"/>, <see cref="Stop"/> and <see cref="Dispose"/>, for <see cref="TestServer"/>'s
    /// reasons (its <c>life</c>): a disposal waits for a stop still running on another thread, and a stop or start that
    /// comes after the disposal refuses instead of calling the library on NULL.</summary>
    private readonly Lock life = new();

    /// <summary>Stops the server (in-flight exchanges finish first; each ring closes). Its TCP port stays out of the kernel's choices until it starts again or is disposed (<see cref="HeldPort"/>).</summary>
    /// <exception cref="ObjectDisposedException">The server was disposed first: nothing is stopped.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">Its port could not be kept: nothing is stopped.</exception>
    public void Stop()
    {
        lock (life)
        {
            ObjectDisposedException.ThrowIf(server == 0, this);
            held ??= new HeldPort(Port, Native.ServerListening(server));    // before its listeners close (TestServer.Stop says why)
            Native.ServerStop(server);
        }
    }

    /// <summary>Begins <see cref="Stop"/> on a thread of its own, whatever the thread pool's load
    /// (<see cref="TestServer.StopInBackground"/> says why), and returns its task.</summary>
    /// <param name="ct">The test's cancellation: a stop not begun by then never begins.</param>
    /// <returns>The stop's task (faulted with <see cref="ObjectDisposedException"/> if the server was disposed first).</returns>
    public Task StopInBackground(CancellationToken ct) =>
        Task.Factory.StartNew(Stop, ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    /// <summary>Starts the server again after <see cref="Stop"/>: on the same port, or on another where somebody took that one by its number. <see cref="Port"/> says which.</summary>
    /// <returns>0, or -errno.</returns>
    /// <exception cref="ObjectDisposedException">The server was disposed first: nothing is started.</exception>
    public int Start()
    {
        lock (life)
        {
            ObjectDisposedException.ThrowIf(server == 0, this);
            int started = Native.ServerStart(server);
            if (started == 0)
            {
                Port = Native.ServerPort(server);
                held?.Dispose();                                        // its listeners are on the port again
                held = null;
            }

            return started;
        }
    }

    /// <summary>Stops the server and frees it - after any stop still running on another thread (<see cref="life"/>).</summary>
    public void Dispose()
    {
        lock (life)
        {
            if (server != 0)
            {
                Native.ServerDestroy(server);
                server = 0;
                held?.Dispose();
                held = null;
            }
        }
    }

    /// <summary>Never called: create's argument checks need a handler's address only.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="exchange">Unused.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void Unused(nint context, nint exchange)
    {
    }
}
