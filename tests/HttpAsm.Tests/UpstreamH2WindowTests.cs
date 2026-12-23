namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) The receive windows of the upstream client's HTTP/2 streams (uh2.asm's uh2_credit): from a far server they grow while it waits for them, next to it
/// they stay as they began and the server may send what the reader's read has room for besides. How far the origin of these tests is the client asks the kernel, once a
/// connection, and <see cref="KernelRoundTrip"/> answers.
/// </summary>
public sealed class UpstreamH2WindowTests
{
    /// <summary>A stream's first window: our SETTINGS_INITIAL_WINDOW_SIZE.</summary>
    private const uint First = 1 << 16;

    /// <summary>What it is raised to where the server is far.</summary>
    private const uint Far = 1 << 20;

    /// <summary>What it grows to at most.</summary>
    private const uint Most = 1 << 24;

    /// <summary>The round trip from which a server is far, in microseconds.</summary>
    private const int FarUs = 1_000;

    /// <summary>The grants a reader that takes everything at once brings for a body from far away, when each quarter of the window comes sooner than a round trip
    /// after the one before: with the first quarter the raise for a far server, then each time the quarter and the window again, which doubles, until it is as wide
    /// as it gets. The last octets end the stream and bring none.</summary>
    /// <param name="length">The body's octets.</param>
    /// <returns>The WINDOW_UPDATEs' increments.</returns>
    private static List<uint> Growing(uint length)
    {
        List<uint> grants = [];
        uint window = First;
        for (uint taken = window / 4; taken < length; taken += window / 4)
        {
            uint before = window;
            window = grants.Count > 0 ? Math.Min(2 * window, Most) : Far;
            grants.Add((before / 4) + window - before);
        }

        return grants;
    }

    /// <summary>
    /// An origin a second away sends 8 MiB as fast as its windows let it: the stream's window doubles with every quarter taken, to 16 MiB, so the origin waits for
    /// credit ever less. The next stream of the connection begins with 1 MiB and takes the 16 MiB over with its first credit.
    /// </summary>
    [Fact]
    public void GrowsTheWindowAFarServerWaitsFor()
    {
        Platform.RequireLinuxX64();
        byte[] body = new byte[8 << 20];
        Random.Shared.NextBytes(body);
        (IReadOnlyList<uint> first, IReadOnlyList<uint> second, int asked) = TwoAnswers(1_000_000, body);
        Assert.Equal(Growing((uint)body.Length), first);
        Assert.Equal([Far - First, (Far / 4) + Most - Far, Most / 4], second);
        Assert.Equal(1, asked);
    }

    /// <summary>
    /// Next to the origin - by the least round trip, though the smoothed one says far, or where the kernel does not say -, nothing grows however fast it sends: every
    /// quarter of the 64 KiB taken goes back as it is, on this stream and the next. The kernel is asked once all the same.
    /// </summary>
    /// <param name="least">The kernel's least round trip in microseconds, or -errno where it does not say (ENOPROTOOPT).</param>
    [Theory]
    [InlineData(FarUs - 1)]
    [InlineData(-92)]
    public void KeepsItsWindowNextToTheServer(int least)
    {
        Platform.RequireLinuxX64();
        byte[] body = new byte[1 << 20];
        Random.Shared.NextBytes(body);
        (IReadOnlyList<uint> first, IReadOnlyList<uint> second, int asked) = TwoAnswers(least, body);
        Assert.Equal(Enumerable.Repeat(First / 4, 63), first);      // (a frame is a quarter; the last ends the stream)
        Assert.Equal(first, second);
        Assert.Equal(1, asked);
    }

    /// <summary>Two streamed answers with the same body, one after the other on one connection, to a reader that takes everything at once.</summary>
    /// <param name="least">What the kernel says of the round trip (<see cref="KernelRoundTrip"/>).</param>
    /// <param name="body">The body of each.</param>
    /// <returns>Each stream's WINDOW_UPDATEs, and how often the kernel was asked.</returns>
    private static (IReadOnlyList<uint> First, IReadOnlyList<uint> Second, int Asked) TwoAnswers(int least, byte[] body)
    {
        var done = new ManualResetEventSlim();
        List<IReadOnlyList<uint>> grants = [];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            for (int i = 0; i < 2; i++)
            {
                int s = peer.Next().Stream;
                peer.SendHeaders(s, false, (":status", "200"), ("content-length", $"{body.Length}"));
                peer.SendBody(s, body, true);
                peer.Sync();
                grants.Add(peer.Grants(s));
            }

            done.Set();
            peer.WaitForClose();
        });
        using var kernel = new KernelRoundTrip(least);
        using StreamEngine streams = kernel.Run(() => new StreamEngine(workers: 1));
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            for (int i = 0; i < 2; i++)
            {
                StreamCall call = streams.Post(upstream, "/large", pull: false);
                Assert.Equal(1, call.WaitEnd());
                Assert.True(body.AsSpan().SequenceEqual(call.Body), $"body {i + 1} came differently");
            }

            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            origin.AssertNoFailures();
            return (grants[0], grants[1], kernel.Asked);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Next to the server a read that waits is a window of its own: the server may send all it has room for and the stream's 64 KiB past that, less what it may send already and
    /// what waits here. A read answered short of its room leaves the server that room, and nothing is granted until later reads used it up; one filled to the last octet leaves
    /// the 64 KiB; and no read counts for more than 16 MiB.
    /// </summary>
    [Fact]
    public void LetsTheServerFillTheReadThatWaits()
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(406_001);
        var held = new ManualResetEventSlim();
        List<IReadOnlyList<uint>> grants = [];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"));
            AfterItsRead();
            peer.SendBody(s, body[..1_000], false);
            AfterItsRead();
            peer.SendBody(s, body[1_000..291_000], false);          // 5,000 to the read, 285,000 held
            peer.Sync();
            held.Set();
            AfterItsRead();
            peer.SendBody(s, body[291_000..406_000], false);        // what the read has room for, to the octet
            AfterItsRead();
            peer.SendBody(s, body[406_000..], true);
            peer.WaitForClose();

            // The read's word is a second request, posted after it on the same worker; its stream is answered at once.
            void AfterItsRead()
            {
                int marker = peer.Next().Stream;
                grants.Add(peer.Grants(s));
                peer.Respond(marker, 200, []);
            }
        });
        using var kernel = new KernelRoundTrip(5);
        using StreamEngine streams = kernel.Run(() => new StreamEngine(workers: 1));
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/read", pull: true);
            call.WaitHead();
            Assert.Equal((1_000, 0), Read(300_000));
            Assert.Equal((5_000, 0), Read(5_000));
            Assert.True(held.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the rest");
            Assert.Equal((400_000, 0), Read(400_000, fill: true));
            Assert.Equal((1, 1), Read(20_000_000));
            Assert.Equal(1, call.WaitEnd());
            Assert.True(body.AsSpan().SequenceEqual(call.Body), "the body came differently");
            origin.AssertNoFailures();
            Assert.Equal([300_000u], grants[0]);
            Assert.Equal([300_000u], grants[1]);                    // 364,536 octets are the server's to send still
            Assert.Equal([300_000u, 106_000u], grants[2]);          // 115,000 of room and 65,536, less the 74,536 it may send
            Assert.Equal([300_000u, 106_000u, Most], grants[3]);
            Assert.Equal(1, kernel.Asked);

            (int, int) Read(int room, bool fill = false)
            {
                Assert.Equal(0, call.StartRead(room, fill));
                streams.PostWhole(upstream, "/marker").WaitHead();
                return call.WaitRead();
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>An answer held whole has no reads: its window goes to 1 MiB at its head and stays there, each quarter granted back as it was taken, however long the answer.</summary>
    [Fact]
    public void KeepsAWholeAnswersWindowWide()
    {
        Platform.RequireLinuxX64();
        byte[] body = new byte[2 << 20];
        Random.Shared.NextBytes(body);
        var done = new ManualResetEventSlim();
        IReadOnlyList<uint> grants = [];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", $"{body.Length}"));
            peer.SendBody(s, body, true);
            peer.Sync();
            grants = peer.Grants(s);
            done.Set();
            peer.WaitForClose();
        });
        using var kernel = new KernelRoundTrip(5);
        using H2Engine engine = kernel.Run(() => new H2Engine());
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/whole");
            call.Wait();
            Assert.True(body.AsSpan().SequenceEqual(call.Body), "the body came differently");
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.Equal([Far - First, .. Enumerable.Repeat(Far / 4, 7)], grants);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>A quarter of the window comes no sooner than a round trip after the one before - the origin sends at its own pace, however far it is -: the window is not
    /// what it waits for, and stays the 1 MiB that a far server gets.</summary>
    [Fact]
    public void KeepsAWindowItsServerDoesNotWaitFor()
    {
        Platform.RequireLinuxX64();
        const uint quarter = Far / 4;
        byte[] body = new byte[(First / 4) + (4 * quarter) + 1];
        Random.Shared.NextBytes(body);
        var done = new ManualResetEventSlim();
        IReadOnlyList<uint> grants = [];
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", $"{body.Length}"));
            peer.SendBody(s, body[..(int)(First / 4)], false);
            for (int at = (int)First / 4; at + 1 < body.Length; at += (int)quarter)
            {
                peer.Sync();
                Pause.AtLeast(20);
                peer.SendBody(s, body[at..(at + (int)quarter)], false);
            }

            peer.SendBody(s, body[^1..], true);
            peer.Sync();
            grants = peer.Grants(s);
            done.Set();
            peer.WaitForClose();
        });
        using var kernel = new KernelRoundTrip(FarUs);
        using StreamEngine streams = kernel.Run(() => new StreamEngine(workers: 1));
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall call = streams.Post(upstream, "/slow", pull: false);
            Assert.Equal(1, call.WaitEnd());
            Assert.True(body.AsSpan().SequenceEqual(call.Body), "the body came differently");
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.Equal([(First / 4) + Far - First, quarter, quarter, quarter, quarter], grants);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server far by the kernel's least round trip: the connection's first credit says so with the raise to 1 MiB, and each later request brings its stream
    /// there at once, with a WINDOW_UPDATE right behind its HEADERS, so that no answer waits a round trip for it; one held whole needs no other raise at its
    /// head. Before that credit the kernel is not asked, and after it not again: a small answer brings no WINDOW_UPDATE and costs no system call.
    /// </summary>
    [Fact]
    public void BeginsWiderWhereTheServerIsFar()
    {
        Platform.RequireLinuxX64();
        byte[] body = new byte[200_000];
        Random.Shared.NextBytes(body);
        var done = new ManualResetEventSlim();
        var grants = new Dictionary<string, IReadOnlyList<uint>>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request small = peer.Next();
            peer.Respond(small.Stream, 200, "small"u8.ToArray());
            for (int i = 0; i < 3; i++)
            {
                H2Request request = peer.Next();
                peer.SendHeaders(request.Stream, false, (":status", "200"));
                peer.Sync();
                grants[request.Pseudo(":path") + " at its head"] = peer.Grants(request.Stream);
                peer.SendBody(request.Stream, body, true);
                peer.Sync();
                grants[request.Pseudo(":path")] = peer.Grants(request.Stream);
            }

            grants["/small"] = peer.Grants(small.Stream);
            done.Set();
            peer.WaitForClose();
        });
        using var kernel = new KernelRoundTrip(FarUs);
        using StreamEngine streams = kernel.Run(() => new StreamEngine(workers: 1));
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall small = streams.PostWhole(upstream, "/small");
            small.WaitHead();
            Assert.Equal("small", small.WholeBody);
            Assert.Equal(0, kernel.Asked);
            foreach (string path in new[] { "/first", "/second" })
            {
                StreamCall call = streams.Post(upstream, path, pull: false);
                Assert.Equal(1, call.WaitEnd());
                Assert.True(body.AsSpan().SequenceEqual(call.Body), $"{path} came differently");
            }

            StreamCall whole = streams.PostWhole(upstream, "/whole");
            whole.WaitHead();
            Assert.Equal(body.Length, whole.WholeBody?.Length);
            Assert.True(done.Wait(10_000, TestContext.Current.CancellationToken), "the origin never finished");
            Assert.Empty(grants["/small"]);
            Assert.Empty(grants["/first at its head"]);
            Assert.Equal([(First / 4) + Far - First], grants["/first"]);
            Assert.Equal([Far - First], grants["/second at its head"]);
            Assert.Equal([Far - First], grants["/second"]);         // 200,000 octets: less than a quarter of 1 MiB
            Assert.Equal([Far - First], grants["/whole at its head"]);
            Assert.Equal([Far - First], grants["/whole"]);
            Assert.Equal((1, 1), (origin.Connections, kernel.Asked));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
