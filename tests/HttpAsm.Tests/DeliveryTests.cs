using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using static HttpAsm.Tests.H2Connection;

namespace HttpAsm.Tests;

/// <summary>
/// Batch and ring delivery (httpasm.h: <c>batch_handler</c>, <c>ring_slots</c>,
/// <c>httpasm_ring_take</c>), the native rivals the ASP.NET Core server's P0 measures against a
/// handler call per request (docs/DESIGN.md section 7): the worker defers every request itself
/// and hands the turn's requests over together at the turn's end. These tests hold the contract
/// whichever rival wins: what create accepts, that a turn's requests arrive in one call (a full
/// list at once), that answers given inside the call leave in the same turn, that a ring's taker
/// waits, times out, is woken, and hears the stop, and that a full ring refuses with the
/// options' status and Retry-After.
/// </summary>
public sealed unsafe class DeliveryTests
{
    /// <summary>-EINVAL: arguments the library refuses.</summary>
    private const int Einval = -22;

    /// <summary>-ECANCELED: httpasm_ring_take on a stopped server's empty ring.</summary>
    private const int Ecanceled = -125;

    /// <summary>HA_BATCH_MAX (driver.inc): the requests a worker's turn list holds before it is
    /// delivered at once.</summary>
    private const int BatchMax = 64;

    /// <summary>
    /// create takes exactly one way to deliver - a handler, a batch handler or ring slots - and
    /// ring slots that are a power of two from 16 to 65536, and a refusal status of 0 or
    /// 400-599; anything else is -EINVAL with no server.
    /// </summary>
    /// <param name="handler">Whether a handler is given.</param>
    /// <param name="batch">Whether a batch handler is given.</param>
    /// <param name="slots">The ring's slots (0: no ring).</param>
    /// <param name="refusal">The refusal status.</param>
    /// <param name="accepted">Whether create accepts the options.</param>
    [Theory]
    [InlineData(true, true, 0u, 0, false)]
    [InlineData(true, false, 16u, 0, false)]
    [InlineData(false, true, 16u, 0, false)]
    [InlineData(true, true, 16u, 0, false)]
    [InlineData(false, false, 8u, 0, false)]
    [InlineData(false, false, 24u, 0, false)]
    [InlineData(false, false, 131072u, 0, false)]
    [InlineData(false, false, 16u, 200, false)]
    [InlineData(false, false, 16u, 399, false)]
    [InlineData(false, false, 16u, 600, false)]
    [InlineData(false, true, 0u, 0, true)]
    [InlineData(false, false, 16u, 0, true)]
    [InlineData(false, false, 16u, 429, true)]
    [InlineData(false, false, 16u, 599, true)]
    [InlineData(false, false, 65536u, 400, true)]
    public void CreateTakesExactlyOneDelivery(bool handler, bool batch, uint slots, int refusal, bool accepted)
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions
        {
            Handler = handler ? DeliveryServer.NoHandler : 0,
            BatchHandler = batch ? DeliveryServer.BatchEntry : 0,
            RingSlots = slots,
            RefusalStatus = (ushort)refusal,
            Workers = 1,
            BindAddress = DeliveryServer.Loopback,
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
    /// Ten HTTP/2 requests read in one turn reach the batch handler in one call, each deferred
    /// already (httpasm_exchange_defer says -EINVAL), and are answered later from this thread.
    /// </summary>
    [Fact]
    public void HandsTheBatchHandlerATurnsRequestsAtOnce()
    {
        Platform.RequireLinuxX64();
        var batches = new ConcurrentQueue<nint[]>();
        using var server = DeliveryServer.Batched(batches.Enqueue);
        using var c = new H2Connection(server.Port);

        // One send: one segment, read in one turn (H2Connection.SendFrames). The blocks are built
        // in order and all sent, as the encoder's table needs.
        c.SendFrames([.. Enumerable.Range(0, 10).Select(i => (Headers, EndHeaders | EndStream, 1 + 2 * i, c.RequestBlock("GET", $"/{i}")))]);

        Assert.True(SpinWait.SpinUntil(() => batches.Sum(b => b.Length) == 10, TimeSpan.FromSeconds(10)), "the requests never came");
        Assert.Equal([10], batches.Select(b => b.Length));
        foreach (nint pointer in batches.SelectMany(b => b))
        {
            var x = new Exchange(pointer);
            Assert.Equal(Einval, x.Defer());                // deferred by the worker already
            Assert.Equal(0, x.Respond(200, x.Target));
        }

        for (int i = 0; i < 10; i++)
        {
            Assert.Equal($"/{i}", Encoding.UTF8.GetString(c.ReadResponse(1 + 2 * i).Body));
        }

        Assert.Equal(0, server.HandlerFailures);
    }

    /// <summary>
    /// A turn's list holds HA_BATCH_MAX requests: the 100 an HTTP/2 client may open at once
    /// (SETTINGS_MAX_CONCURRENT_STREAMS), read in one turn, come as a full list delivered at once
    /// and the rest at the turn's end - every one answered.
    /// </summary>
    [Fact]
    public void DeliversAFullListAtOnce()
    {
        Platform.RequireLinuxX64();
        var batches = new ConcurrentQueue<nint[]>();
        using var server = DeliveryServer.Batched(batches.Enqueue);
        using var c = new H2Connection(server.Port);

        c.SendFrames([.. Enumerable.Range(0, 100).Select(i => (Headers, EndHeaders | EndStream, 1 + 2 * i, c.RequestBlock("GET", $"/{i}")))]);

        Assert.True(SpinWait.SpinUntil(() => batches.Sum(b => b.Length) == 100, TimeSpan.FromSeconds(10)), "the requests never came");
        Assert.Equal([BatchMax, 100 - BatchMax], batches.Select(b => b.Length));
        foreach (nint pointer in batches.SelectMany(b => b))
        {
            var x = new Exchange(pointer);
            Assert.Equal(0, x.Respond(200, x.Target));
        }

        for (int i = 0; i < 100; i++)
        {
            Assert.Equal($"/{i}", Encoding.UTF8.GetString(c.ReadResponse(1 + 2 * i).Body));
        }
    }

    /// <summary>
    /// Answers the batch handler gives inside its call leave in the same turn, and each one
    /// resumes its connection, whose pipelined next request is collected and delivered in that
    /// turn too (worker_main's .events_done goes round again): five pipelined HTTP/1.1 requests,
    /// one call each, answered in order.
    /// </summary>
    [Fact]
    public void DeliversPipelinedRequestsTheAnswersResumed()
    {
        Platform.RequireLinuxX64();
        var sizes = new ConcurrentQueue<int>();
        using var server = DeliveryServer.Batched(batch =>
        {
            sizes.Enqueue(batch.Length);
            foreach (nint pointer in batch)
            {
                var x = new Exchange(pointer);
                x.Respond(200, "answer " + x.Target);       // inside the call: posted, taken this turn
            }
        });
        using var c = new RawConnection(server.Port);

        c.Send(string.Concat(Enumerable.Range(0, 5).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n")));

        for (int i = 0; i < 5; i++)
        {
            Assert.Equal($"answer /{i}", c.ReadResponse().Text);
        }

        // HTTP/1.1 answers in order, so a connection's requests come one a call.
        Assert.Equal([1, 1, 1, 1, 1], sizes.ToArray());
        Assert.Equal(0, server.HandlerFailures);
    }

    /// <summary>
    /// A ring's taker, waiting without a deadline, is woken by the worker's publish and answers
    /// what it takes, over HTTP/1.1 (pipelined: one at a time, each answer resuming the
    /// connection) and HTTP/2; the stop makes its empty ring answer -ECANCELED; a start opens the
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
    /// an HTTP/1.1 request gets the options' refusal - 429 and Retry-After 120 here - with its
    /// connection kept for the next. A take of four from sixteen takes four (no more than asked),
    /// and every request taken is answered as usual.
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
        for (int round = 0; round < 2; round++)
        {
            h1.Send("GET /late HTTP/1.1\r\nHost: t\r\n\r\n");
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
    /// httpasm_ring_take's arguments: -EINVAL for no server, a server without ring delivery
    /// (batch or handler), a worker past the count, no array, or no room; on an empty ring, 0 at
    /// once with no wait asked and 0 after the wait's time otherwise.
    /// </summary>
    [Fact]
    public void TakesOnlyWhatItMayAndWaitsItsTime()
    {
        Platform.RequireLinuxX64();
        using var ringed = DeliveryServer.Ringed(16);
        using var batched = DeliveryServer.Batched(_ => { });
        using var plain = new TestServer(x => x.Respond(200));
        nint* one = stackalloc nint[1];

        Assert.Equal(Einval, Native.RingTake(0, 0, one, 1, 0));
        Assert.Equal(Einval, Native.RingTake(batched.Pointer, 0, one, 1, 0));
        Assert.Equal(Einval, Native.RingTake(plain.Pointer, 0, one, 1, 0));
        Assert.Equal(Einval, Native.RingTake(ringed.Pointer, 1, one, 1, 0));  // one worker: 0 only
        Assert.Equal(Einval, Native.RingTake(ringed.Pointer, 0, null, 1, 0));
        Assert.Equal(Einval, Native.RingTake(ringed.Pointer, 0, one, 0, 0));

        Assert.Equal(0, Native.RingTake(ringed.Pointer, 0, one, 1, 0));
        var clock = Stopwatch.StartNew();
        Assert.Equal(0, Native.RingTake(ringed.Pointer, 0, one, 1, 100));
        Assert.InRange(clock.ElapsedMilliseconds, 90, 5000);                // the coarse clock's few ms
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
/// A server in this test process whose requests come by batch or ring delivery (httpasm.h:
/// <c>batch_handler</c>, <c>ring_slots</c>), on 127.0.0.1 and a port the kernel chooses; asks for
/// io_uring in an io_uring run, as <see cref="TestServer"/> does, so both backends are proven.
/// </summary>
internal sealed unsafe class DeliveryServer : IDisposable
{
    /// <summary>127.0.0.1 in network byte order.</summary>
    public const uint Loopback = 0x0100007F;

    /// <summary>Keeps this object reachable from the native context pointer (batch delivery).</summary>
    private GCHandle self;

    /// <summary>The native server.</summary>
    private nint server;

    /// <summary>The managed batch handler (batch delivery), or null.</summary>
    private readonly Action<nint[]>? onBatch;

    /// <summary>The last answer of the taker's <see cref="Native.RingTake"/> (ring delivery):
    /// -ECANCELED once it heard the stop.</summary>
    private int lastTake;

    /// <summary>Creates and starts a server.</summary>
    /// <param name="options">The options, with the delivery set; the context and the rest are
    /// filled here.</param>
    /// <param name="onBatch">The batch handler, for batch delivery.</param>
    /// <exception cref="InvalidOperationException">The server could not be created or started.</exception>
    private DeliveryServer(ServerOptions options, Action<nint[]>? onBatch)
    {
        this.onBatch = onBatch;
        self = GCHandle.Alloc(this);
        options.Context = GCHandle.ToIntPtr(self);
        options.BindAddress = Loopback;
        options.Flags = TestServer.UringRun ? (ushort)ServerIo.AskUring : (ushort)0;
        int error = 0;
        server = Native.ServerCreate(&options, &error);
        if (server == 0)
        {
            self.Free();
            throw new InvalidOperationException($"httpasm_server_create: {error}");
        }

        int started = Native.ServerStart(server);
        if (started != 0)
        {
            Native.ServerDestroy(server);
            self.Free();
            throw new InvalidOperationException($"httpasm_server_start: {started}");
        }

        Port = Native.ServerPort(server);
    }

    /// <summary>OnBatch as the options' batch_handler.</summary>
    public static nint BatchEntry => (nint)(delegate* unmanaged[Cdecl]<nint, nint*, uint, void>)&OnBatch;

    /// <summary>A handler that is never called (for create's argument checks only).</summary>
    public static nint NoHandler => (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&Unused;

    /// <summary>The port the server listens on.</summary>
    public int Port { get; }

    /// <summary>The native server, for tests that call the C ABI themselves.</summary>
    public nint Pointer => server;

    /// <summary>How many batches the managed handler threw on (their requests answered 500).</summary>
    public int HandlerFailures;

    /// <summary>The last answer of the taker's take: -ECANCELED once it heard the stop.</summary>
    public int LastTake => Volatile.Read(ref lastTake);

    /// <summary>A server with batch delivery and one worker unless asked otherwise.</summary>
    /// <param name="onBatch">Called on the worker with each turn's requests, every one deferred;
    /// answer each (any thread, any time).</param>
    /// <param name="workers">Worker threads.</param>
    /// <returns>The running server.</returns>
    public static DeliveryServer Batched(Action<nint[]> onBatch, uint workers = 1) =>
        new(new ServerOptions { BatchHandler = BatchEntry, Workers = workers }, onBatch);

    /// <summary>A server with ring delivery and one worker unless asked otherwise.</summary>
    /// <param name="slots">Each ring's slots (a power of two from 16 to 65536).</param>
    /// <param name="workers">Worker threads (each with its ring).</param>
    /// <param name="refusalStatus">A full ring's answer (0: 503).</param>
    /// <param name="retryAfter">Its Retry-After, in seconds (0: none).</param>
    /// <returns>The running server.</returns>
    public static DeliveryServer Ringed(uint slots, uint workers = 1, ushort refusalStatus = 0, ushort retryAfter = 0) =>
        new(new ServerOptions { RingSlots = slots, Workers = workers, RefusalStatus = refusalStatus, RefusalRetryAfter = retryAfter }, null);

    /// <summary>Takes from a worker's ring (httpasm_ring_take), as its one taker.</summary>
    /// <param name="worker">The worker.</param>
    /// <param name="into">Receives the exchanges; its length is the most taken.</param>
    /// <param name="timeoutMs">How long to wait: 0 not at all, below 0 until one comes.</param>
    /// <returns>How many it took, 0, or the library's negative error.</returns>
    public int Take(uint worker, Span<nint> into, int timeoutMs)
    {
        fixed (nint* p = into)
        {
            return Native.RingTake(server, worker, p, (uint)into.Length, timeoutMs);
        }
    }

    /// <summary>
    /// Starts a taker for worker 0: a thread that waits without a deadline, answers every
    /// exchange it takes with <paramref name="answer"/>, and ends when the take says -ECANCELED
    /// (the server stopped and the ring is empty).
    /// </summary>
    /// <param name="answer">Answers one exchange.</param>
    /// <returns>The thread, started.</returns>
    public Thread StartTaker(Action<Exchange> answer)
    {
        var thread = new Thread(() =>
        {
            nint[] taken = new nint[64];
            while (true)
            {
                int n = Take(0, taken, -1);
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

    /// <summary>Stops the server (in-flight exchanges finish first; each ring closes).</summary>
    public void Stop() => Native.ServerStop(server);

    /// <summary>Starts the server again after <see cref="Stop"/>, on the same port.</summary>
    /// <returns>0, or -errno.</returns>
    public int Start() => Native.ServerStart(server);

    /// <summary>Stops the server and frees it.</summary>
    public void Dispose()
    {
        if (server != 0)
        {
            Native.ServerDestroy(server);
            server = 0;
            self.Free();
        }
    }

    /// <summary>The native batch handler: finds this server and runs the managed one.</summary>
    /// <param name="context">The GCHandle.</param>
    /// <param name="exchanges">The turn's exchanges, valid during the call.</param>
    /// <param name="count">How many.</param>
    /// <remarks>An exception must never unwind into the worker's assembly: it is caught, and every
    /// exchange of the batch answered 500 (one the handler answered already says -EINVAL, and
    /// keeps its answer).</remarks>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnBatch(nint context, nint* exchanges, uint count)
    {
        var server = (DeliveryServer)GCHandle.FromIntPtr(context).Target!;
        nint[] batch = new nint[count];
        for (int i = 0; i < count; i++)
        {
            batch[i] = exchanges[i];                        // the array lives during the call only
        }

        try
        {
            server.onBatch!(batch);
        }
        catch (Exception)
        {
            Interlocked.Increment(ref server.HandlerFailures);
            foreach (nint exchange in batch)
            {
                Native.ExchangeRespond(exchange, 500, null, 0, null, 0);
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
