using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What <c>response_timeout_ms</c> is to a request whose server takes it slowly, over HTTP/1.1 and HTTP/2: "the response head must come within this of the request leaving, and a body must keep moving within it". A
/// request leaves this program long before it is there: its own kernel takes 2.6 MB of it at once over loopback, and makes room again a third of its buffer at a time, some 0.9 MB. At the pace of these servers that takes longer than the
/// limit does, so whoever goes by what the socket takes finds that nothing moves. Until 2026-12-27 the client did, and failed each of the requests here that end well. (HTTP/3's go by the server's acknowledgments.)
/// </summary>
public sealed unsafe class UpstreamSlowServerTests
{
    /// <summary>The client's response_timeout_ms.</summary>
    private const int Limit = 500;

    /// <summary>What a slow server takes, octets a second: 0.7 s or more for each room that the client's kernel makes.</summary>
    private const int Slowly = 1_250_000;

    /// <summary>How much sooner than the limit a server may be given up by its own account, ms: the last octets left for it when its kernel said last that there is room, which it says once nearly all of its buffer's 128 KiB are read, 105 ms at that
    /// pace; and the client's kernel tells the time in ticks of up to 10 ms.</summary>
    private const int Early = 115;

    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>
    /// A request goes on for as long as its server takes some of it, and once it has the last octet the server has the whole limit for its answer: this one takes half of that. Four and a half megabytes stand for a content that the socket has no
    /// room for, two for one that lies there whole at once, when nothing of it is left to write and the answer is all that is waited for.
    /// </summary>
    /// <param name="h2">HTTP/2 with windows wide open, so that the server has nothing to say before its answer; false: HTTP/1.1.</param>
    /// <param name="tls">Over TLS, where records lie between the output and the socket.</param>
    /// <param name="length">The content's octets.</param>
    /// <param name="begins">The server sends its answer's head as soon as it has the request's, and the rest when it has the whole request, as one does that streams: that rest is waited for in the same way.</param>
    [Theory]
    [InlineData(false, false, 4_500_000, false)]
    [InlineData(false, false, 2_000_000, false)]
    [InlineData(false, false, 2_000_000, true)]
    [InlineData(false, true, 4_500_000, false)]
    [InlineData(true, false, 4_500_000, false)]
    [InlineData(true, false, 2_000_000, false)]
    [InlineData(true, false, 2_000_000, true)]
    [InlineData(true, true, 4_500_000, false)]
    public void GoesOnWithAServerThatTakesItSlowly(bool h2, bool tls, int length, bool begins) => Rounds(last =>
    {
        using var server = new TakingServer(h2, tls, s =>
        {
            if (begins)
            {
                s.Take(() => s.Content(1) > 0, 0);
                s.Begin(1);
            }

            s.Take(() => s.Ended(1), Slowly);
            s.Rest(Limit / 2);
            if (begins)
            {
                s.End(1);
            }
            else
            {
                s.Answer(1);
            }
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            var clock = Stopwatch.StartNew();
            H2Call call = engine.Send(upstream, "POST", "/slow", body: new byte[length]);
            call.Wait(60_000);
            if (call.Error == Etimedout && !last && server.LongestPause >= Limit / 2 - Early)
            {
                return false;                                       // this machine held the server up, for all that its rest and what is told late leave of the limit
            }

            Assert.True(call.Error == 0, $"{call.Error} after {clock.ElapsedMilliseconds} ms: {server.Describe()}");
            Assert.Equal((200, "took"), (call.Status, call.BodyText));
            Assert.Equal(length, server.Content(1));
            Assert.True(clock.ElapsedMilliseconds > 2 * Limit, $"{clock.ElapsedMilliseconds} ms: the server was not slow");
            Assert.Equal(1, server.Connections);
            return true;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// A server that stops in the middle of a content, or takes the whole of it and says nothing, has the limit from the last octet that it took, no more and no less: the client looks at the end of a window, which is not its own end but the
    /// kernel's last word on what moved.
    /// </summary>
    /// <param name="h2">HTTP/2, or HTTP/1.1.</param>
    /// <param name="tls">Over TLS.</param>
    /// <param name="takes">The content's octets that it takes: a million at its slow pace, or all three at once.</param>
    /// <param name="begins">Its answer's head came first, and its content is two million, which the client's kernel has whole by then: the answer's rest is all that is waited for.</param>
    /// <remarks>The kernel asks a server whose buffer is full whether there is room, 200 ms behind the last octet, then 600, and its kernel answers each time or every other: whoever goes by its last word waits for 700 ms here, and in a limit
    /// of 30 s for a minute and a half.</remarks>
    [Theory]
    [InlineData(false, false, 1_000_000, false)]
    [InlineData(false, false, 1_000_000, true)]
    [InlineData(false, false, 3_000_000, false)]
    [InlineData(false, true, 1_000_000, false)]
    [InlineData(true, false, 1_000_000, false)]
    [InlineData(true, false, 3_000_000, false)]
    [InlineData(true, true, 1_000_000, false)]
    public void GivesUpAServerThatTakesNoMore(bool h2, bool tls, int takes, bool begins) => Rounds(last =>
    {
        const int Whole = 3_000_000;
        using var over = new ManualResetEventSlim();
        using var server = new TakingServer(h2, tls, s =>
        {
            if (begins)
            {
                s.Take(() => s.Content(1) > 0, 0);
                s.Begin(1);
            }

            s.Take(() => s.Content(1) >= takes, takes == Whole ? 0 : Slowly);
            over.Wait(20_000);
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/stops", body: new byte[begins ? 2_000_000 : Whole]);
            call.Wait();
            long gave = server.SinceLast;
            Assert.Equal(Etimedout, call.Error);
            if (!last && (server.Content(1) < takes || gave is < Limit - Early or > Limit * 13 / 10))
            {
                return false;                                       // the server was held up in what it did take, or behind the last octets that its kernel had room for, or this thread behind it
            }

            Assert.True(server.Content(1) >= takes, server.Describe());
            Assert.InRange(gave, Limit - Early, Limit * 13 / 10);
            return true;
        }
        finally
        {
            over.Set();
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// An answer that its caller gave up is read to its end for the connection's sake, for as long as the caller said and no longer. This server took the request's first octets, began its answer, and goes on taking the request, for a
    /// second and a half: nobody waits for that.
    /// </summary>
    [Fact]
    public void DrainsAnAnswerForNoLongerThanItWasTold() => Rounds(last =>
    {
        const int Told = 300;
        using var server = new TakingServer(false, false, s =>
        {
            s.Take(() => s.Content(1) > 0, 0);
            s.Begin(1);
            s.Take(() => s.Ended(1), Slowly);
        });
        using var streams = new StreamEngine(1);
        nint upstream = server.Upstream(Limit);
        try
        {
            StreamCall call = streams.Post(upstream, "/dropped", pull: false, body: new byte[2_000_000]);
            call.WaitHead();
            Assert.Equal((0, 200), call.Outcome);
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, call.Drain(1024 * 1024, Told));
            Assert.Equal(Etimedout, call.WaitEnd());
            long gave = clock.ElapsedMilliseconds;
            if (!last && gave > Limit)
            {
                return false;                                       // (this machine held somebody up)
            }

            Assert.InRange(gave, Told - 10, Limit);
            Assert.False(server.Ended(1), "the server had the whole request: nothing was on its way when the drain's time was over");
            return true;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// A server that fell off the network while its connection was idle takes nothing of the next request and refuses nothing. That one has the limit from the server's last word on, so from when it was sent: not from the last time that the
    /// client's kernel repeated it, which it goes on doing for a quarter of an hour. It does so 200 ms behind the request, 400 or 600, and 800 or more: whoever goes by when octets left finds none that are 500 ms old before the third time.
    /// </summary>
    /// <param name="h2">HTTP/2, or HTTP/1.1.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GivesUpAServerThatFellSilent(bool h2)
    {
        Platform.RequireLinuxX64();
        NetworkCable.Require();
        Rounds(last =>
        {
            using var over = new ManualResetEventSlim();
            using var server = new TakingServer(h2, false, s =>
            {
                s.Take(() => s.Ended(1), 0);
                s.Answer(1);
                over.Wait(20_000);
            });
            using var engine = new H2Engine();
            nint upstream = server.Upstream(Limit);
            try
            {
                H2Call first = engine.Send(upstream, "POST", "/first", body: new byte[10]);
                first.Wait();
                Assert.Equal((0, "took"), (first.Error, first.BodyText));
                Pause.AtLeast(100);                                 // (each side has the other's last acknowledgment)
                server.FallSilent();
                var clock = Stopwatch.StartNew();
                H2Call call = engine.Send(upstream, "POST", "/silent", body: new byte[100_000]);
                call.Wait();
                long gave = clock.ElapsedMilliseconds;
                Assert.Equal(Etimedout, call.Error);
                if (!last && gave > Limit * 3 / 2)
                {
                    return false;                                   // (this machine held somebody up)
                }

                Assert.InRange(gave, Limit - 10, Limit * 3 / 2);
                Assert.Equal(1, server.Connections);
                return true;
            }
            finally
            {
                over.Set();
                Native.UpstreamDestroy(upstream);
            }
        });
    }

    /// <summary>
    /// Over HTTP/2 a request goes behind what waits in the output and in the socket, some megabytes of another one's content here: it does not count against its own time how long the server needs to come to it.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WaitsForAServerThatComesToARequestLate(bool tls) => Rounds(last =>
    {
        const int Length = 4_500_000;
        using var server = new TakingServer(true, tls, s =>
        {
            s.Take(() => s.Ended(3), Slowly);
            s.Answer(3);
            s.Take(() => s.Ended(1), Slowly);
            s.Answer(1);
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            H2Call content = engine.Send(upstream, "POST", "/content", body: new byte[Length]);
            AwaitContent(server, content);
            var clock = Stopwatch.StartNew();
            H2Call behind = engine.Send(upstream, "GET", "/behind");
            behind.Wait(60_000);
            long came = clock.ElapsedMilliseconds;
            content.Wait(60_000);
            if ((behind.Error, content.Error) != (0, 0) && !last && server.LongestPause >= Limit - Early)
            {
                return false;
            }

            Assert.True((behind.Error, content.Error) == (0, 0), $"{behind.Error} and {content.Error}, the first after {came} ms: {server.Describe()}");
            Assert.Equal(("took", "took", Length), (behind.BodyText, content.BodyText, server.Content(1)));
            Assert.True(came > Limit * 3 / 2, $"answered after {came} ms: it waited behind nothing");
            Assert.Equal(1, server.Connections);
            return true;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// Over TLS a request may lie a while in the records that the socket has no room for, up to 64 KiB of them. They have left the output, and whoever takes them for gone thinks the request there long before it is. The client's socket has room for
    /// 16 KiB here, as towards a far server whose connection is young, and the server takes 40,000 octets a second. The request stands in the middle of a batch that is sealed at once, so that a second passes between the sealing and its coming:
    /// two windows' ends at the least.
    /// </summary>
    /// <remarks>Such a server is slow below its TLS, which reads whole records, and has a receive buffer of 16 KiB: its kernel says that there is room again once most of that was read. With the 128 KiB of the other tests that would take six limits.
    /// </remarks>
    [Fact]
    public void WaitsForARequestThatLiesAmongSealedRecords() => Rounds(last =>
    {
        const int SolSocket = 1, SoSndbuf = 7, Batch = 65_536, Before = Batch + 30_000, Behind = 60_000;
        int stood = 0;                                                      // (how much of the content came before the request)
        using var server = new TakingServer(true, true, s =>
        {
            foreach (int stream in new[] { 1, 5, 3 })
            {
                s.Take(() => s.Ended(stream), 0);
                if (stream == 5)
                {
                    Volatile.Write(ref stood, s.Content(3));
                }

                s.Answer(stream);
            }
        }, paced: 40_000);
        using var streams = new StreamEngine(1);
        nint upstream = server.Upstream(Limit), nowhere = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { Flags = UpstreamAbi.FailFast });
        try
        {
            StreamCall first = streams.PostWhole(upstream, "/first");       // (there is a connection from here on)
            first.WaitHead();
            Assert.Equal((0, "took"), (first.HeadError, first.WholeBody));
            Assert.Equal(0, Native.SetSocketOption(OwnSocket.To(server.Port), SolSocket, SoSndbuf, 8_192, sizeof(int)));

            StreamCall content = streams.PostUpload(upstream, "/content", Before + Behind, pull: false);
            Assert.Equal(0, content.Send(new byte[Before]));
            Assert.True(SpinWait.SpinUntil(() => server.Content(3) > 0 || content.HeadOver, 20_000), "nothing of the content came");
            StreamCall behind = streams.PostWhole(upstream, "/behind");     // (the first batch is sealed, and 30,000 octets lie in the output: posted with them, it would go before them)
            streams.OnWorker(nowhere, () => { }).Finish();                  // (the worker has it: a busy one took it together with the content's end, which went before it, and nothing was asked of anybody)
            Assert.Equal(0, content.Send(new byte[Behind], last: true));
            behind.WaitHead();
            content.WaitHead();
            bool amid = Volatile.Read(ref stood) is >= Before and < Before + Behind;
            if (!last && (!amid || ((behind.HeadError, content.HeadError) != (0, 0) && server.LongestPause >= Limit * 9 / 10)))
            {
                return false;                                       // (at 40,000 octets a second its own pauses, from record to record, are 410 ms long, and excuse nothing)
            }

            Assert.True((behind.HeadError, content.HeadError) == (0, 0), $"{behind.HeadError} and {content.HeadError}: {server.Describe()}");
            Assert.True(amid, $"the request stood behind {stood} octets of the content, not amid it");
            Assert.Equal(("took", "took", Before + Behind), (behind.WholeBody, content.Finish().Text, server.Content(3)));
            Assert.Equal(1, server.Connections);
            return true;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
            Native.UpstreamDestroy(nowhere);
        }
    });

    /// <summary>
    /// A request that the server has and does not answer has its own limit, whatever else moves over the connection, and fails alone: neither do another one's octets keep it, nor does a server that takes them without a word pass for silent. (Until
    /// 2026-12-27 the first one's end was the connection's, and the other's with it.) So does one whose answer begins, a moment behind the content's own window, and stops: the content's ends first, and the content goes on, but behind the one
    /// that is due next.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    /// <param name="begins">The server sends the unanswered request's head, 50 ms behind the content's first octets.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void GivesUpOneRequestBesideAContentThatMoves(bool tls, bool begins) => Rounds(last =>
    {
        const int Length = 4_000_000;
        using var server = new TakingServer(true, tls, s =>
        {
            s.Take(() => s.Ended(1), 0);
            if (begins)
            {
                s.Take(() => s.Content(3) > 0, 0);
                Pause.AtLeast(50);
                s.Begin(1);
            }

            s.Take(() => s.Ended(3), Slowly);
            s.Answer(3);
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            var clock = Stopwatch.StartNew();
            H2Call unanswered = engine.Send(upstream, "GET", "/unanswered");
            Assert.True(SpinWait.SpinUntil(() => server.Ended(1) || unanswered.Over, 20_000), "the first request never came");
            H2Call content = engine.Send(upstream, "POST", "/content", body: new byte[Length]);
            unanswered.Wait();
            long gave = begins ? server.SinceBegan : clock.ElapsedMilliseconds;
            content.Wait(60_000);
            if (!last && (gave > Limit * 3 / 2 || (content.Error != 0 && server.LongestPause >= Limit - Early)))
            {
                return false;
            }

            Assert.Equal(Etimedout, unanswered.Error);
            Assert.InRange(gave, Limit - Early, Limit * 3 / 2);
            Assert.True(content.Error == 0, $"the other one: {content.Error}: {server.Describe()}");
            Assert.Equal(Length, server.Content(3));
            Assert.Equal(1, server.Connections);
            return true;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// A request that came to the server late, behind another one's content, and is not answered then, has the limit from there on, twice at the most, and no longer for the content behind it, which the server goes on taking for six times as
    /// long. That it was on its way once is an excuse for one window, and none once its answer has begun: then it has the limit from there.
    /// </summary>
    /// <param name="begins">The server sends its head as soon as it has it, and nothing more.</param>
    /// <remarks>The windows of a request on its way end every 450 ms or so. The server has this one 2.1 s behind its sending, in the middle between two of these ends: the last one found it on its way.</remarks>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GivesUpARequestThatCameLateBesideAContentThatMoves(bool begins) => Rounds(last =>
    {
        const int Before = 2_700_000, Behind = 4_000_000;
        long most = begins ? Limit * 3 / 2 : Limit * 5 / 2;
        using var server = new TakingServer(true, false, s =>
        {
            s.Take(() => s.Ended(1), Slowly);
            s.Answer(1);
            s.Take(() => s.Ended(3), Slowly);
            if (begins)
            {
                s.Begin(3);
            }

            s.Take(() => s.Ended(5), Slowly);
            s.Answer(5);
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            H2Call before = engine.Send(upstream, "POST", "/before", body: new byte[Before]);
            AwaitContent(server, before);
            H2Call unanswered = engine.Send(upstream, "GET", "/unanswered"), behind = engine.Send(upstream, "POST", "/behind", body: new byte[Behind]);
            unanswered.Wait();
            long gave = begins ? server.SinceBegan : server.SinceEnded(3);
            behind.Wait(60_000);
            before.Wait();
            if (!last && (gave < Limit - Early || gave > most || ((before.Error, behind.Error) != (0, 0) && server.LongestPause >= Limit - Early)))
            {
                return false;
            }

            Assert.Equal(Etimedout, unanswered.Error);
            Assert.True((before.Error, behind.Error) == (0, 0), $"the others: {before.Error} and {behind.Error}: {server.Describe()}");
            Assert.InRange(gave, Limit - Early, most);
            Assert.Equal((Before, Behind), (server.Content(1), server.Content(5)));
            Assert.Equal(1, server.Connections);
            return true;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// A server that stops has the limit from its last word on, whatever else is asked of it meanwhile. A content whose window ends while it is on its way takes a new place among the requests that wait, by when each one's window ends: before
    /// one that was sent since and has more time, which would hide it otherwise. And it keeps that place when others come behind it and go.
    /// </summary>
    /// <param name="stops">When the server stops, ms behind the request: in the content's first window, or in its second.</param>
    /// <param name="asks">When another request follows, ms behind the first.</param>
    /// <param name="cancels">The other one is cancelled 50 ms later.</param>
    [Theory]
    [InlineData(100, 425, false)]
    [InlineData(650, 550, true)]
    public void GivesUpAServerThatStopsWhateverIsAskedMeanwhile(int stops, int asks, bool cancels) => Rounds(last =>
    {
        var clock = new Stopwatch();
        using var over = new ManualResetEventSlim();
        using var server = new TakingServer(true, false, s =>
        {
            s.Take(() => clock.ElapsedMilliseconds >= stops, Slowly);
            over.Wait(20_000);
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            clock.Start();
            H2Call content = engine.Send(upstream, "POST", "/content", body: new byte[2_000_000]);      // (the client's socket takes all of it at once)
            Pause.AtLeast(asks);
            H2Call other = engine.Send(upstream, "GET", "/other");
            if (cancels)
            {
                Pause.AtLeast(50);
                Assert.Equal(0, engine.Cancel(other));
            }

            content.Wait();
            long gave = server.SinceLast;
            other.Wait();
            Assert.Equal((Etimedout, cancels ? Ecanceled : Etimedout), (content.Error, other.Error));
            if (!last && gave is < Limit - Early or > Limit * 3 / 2)
            {
                return false;                                       // the server was held up, or this thread
            }

            Assert.InRange(gave, Limit - Early, Limit * 3 / 2);
            return true;
        }
        finally
        {
            over.Set();
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// Waits until as much of a content is on its way as the client's socket has room for: until the server has more of it than a client may send before it has heard of the wide windows. What is asked sooner goes behind those 64 KiB alone, which
    /// the server took in 41 ms where a test counted on seconds (CI's run 52128215657, twice in eight passes).
    /// </summary>
    /// <param name="server">The server, over HTTP/2.</param>
    /// <param name="content">The content's request, the connection's first.</param>
    private static void AwaitContent(TakingServer server, H2Call content) =>
        Assert.True(SpinWait.SpinUntil(() => server.Content(1) > 65_535 || content.Over, 20_000), "nothing of the content came behind its first window");

    /// <summary>A test whose verdict a busy machine can take from it, made again until a round shows what it is about: eight times at the most.</summary>
    /// <param name="round">One round, told whether it is the last; false: this one showed nothing.</param>
    private static void Rounds(Func<bool, bool> round)
    {
        Platform.RequireLinuxX64();
        for (int left = 8; !round(left == 1); left--)
        {
        }
    }

    /// <summary>
    /// A server of one connection whose script says how fast it takes what comes. It reads the connection's octets a few at a time, in the clear or through .NET's SslStream, and finds in them how much of each request it has.
    /// </summary>
    private sealed class TakingServer : IDisposable
    {
        /// <summary>HTTP/2, or HTTP/1.1.</summary>
        private readonly bool _h2;

        /// <summary>What it does with the connection, on the connection's own thread.</summary>
        private readonly Action<TakingServer> _script;

        /// <summary>The listener in the clear, or null.</summary>
        private readonly Socket? _listener;

        /// <summary>The certificate over TLS, or null.</summary>
        private readonly TlsTestPki? _pki;

        /// <summary>The origin over TLS, or null.</summary>
        private readonly TlsOrigin? _origin;

        /// <summary>The client's configuration over TLS, or null.</summary>
        private readonly HttpsClientConfig? _config;

        /// <summary>The server's time.</summary>
        private readonly Stopwatch _clock = Stopwatch.StartNew();

        /// <summary>Where the connection's octets are read to.</summary>
        private readonly byte[] _room = new byte[65_536];

        /// <summary>The octets of a head that has not come whole: a request's over HTTP/1.1, a frame's over HTTP/2.</summary>
        private readonly List<byte> _head = [];

        /// <summary>How many octets of content each request had so far, by its stream (HTTP/1.1's: 1).</summary>
        private readonly Dictionary<int, int> _content = [];

        /// <summary>The requests that came whole, and when they had.</summary>
        private readonly Dictionary<int, long> _ended = [];

        /// <summary>The connection's socket in the clear, or null.</summary>
        private Socket? _socket;

        /// <summary>The connection.</summary>
        private Stream _stream = Stream.Null;

        /// <summary>HTTP/1.1: the content's length, once its head came, else -1. HTTP/2: the octets left of the frame in hand.</summary>
        private int _left = -1;

        /// <summary>The frame in hand: its type, its flags and its stream.</summary>
        private (int Type, int Flags, int Stream) _frame;

        /// <summary>When it last took octets, or answered; the longest time between two such moments; how many connections came; and when it began an answer.</summary>
        private long _last, _longest, _connections, _began;

        /// <summary>What ended the script before its end.</summary>
        private volatile Exception? _failure;

        /// <summary>Listens on a port of its own.</summary>
        /// <param name="h2">HTTP/2, or HTTP/1.1.</param>
        /// <param name="tls">Over TLS.</param>
        /// <param name="script">What it does with the connection.</param>
        /// <param name="paced">Over TLS alone: how many octets a second it takes from its socket, which has a receive buffer of 16 KiB then, however fast its script asks for what is in them; 0: the script's pace alone, which is that of whole records.</param>
        internal TakingServer(bool h2, bool tls, Action<TakingServer> script, int paced = 0)
        {
            _h2 = h2;
            _script = script;
            if (tls)
            {
                _pki = new TlsTestPki();
                _origin = new TlsOrigin(_pki.Server, c => Serve(c.Stream), alpn: [h2 ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11], receiveBuffer: paced == 0 ? 65_536 : 8_192,
                    below: paced == 0 ? null : s => new RecordTap(s, most: paced / 50, perSecond: paced));
                _config = new HttpsClientConfig([h2 ? "h2" : "http/1.1"]);
                Port = _origin.Port;
                return;
            }

            _listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ReceiveBufferSize = 65_536 };
            _listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            _listener.Listen();
            Port = ((IPEndPoint)_listener.LocalEndPoint!).Port;
            new Thread(() =>
            {
                try
                {
                    while (true)
                    {
                        _socket = _listener.Accept();
                        Serve(new NetworkStream(_socket, ownsSocket: true));
                    }
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException)
                {
                    // the test is over
                }
            }) { IsBackground = true, Name = "taking-server" }.Start();
        }

        /// <summary>The port.</summary>
        internal int Port { get; }

        /// <summary>How many connections came.</summary>
        internal long Connections => Volatile.Read(ref _connections);

        /// <summary>The longest time that passed between two reads, or before an answer, a <see cref="Rest"/> not counted, ms: how long this machine kept the server from what it was to do.</summary>
        internal long LongestPause => Volatile.Read(ref _longest);

        /// <summary>How long ago it last took octets, ms.</summary>
        internal long SinceLast => _clock.ElapsedMilliseconds - Volatile.Read(ref _last);

        /// <summary>An upstream of it.</summary>
        /// <param name="limitMs">response_timeout_ms.</param>
        /// <returns>The upstream, the caller's to destroy.</returns>
        internal nint Upstream(uint limitMs)
        {
            var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(Port), Flags = (_h2 ? UpstreamAbi.MemberH2c : 0) | (_config is null ? 0 : UpstreamAbi.MemberTls) };
            var options = new UpstreamOptions { Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast, Tls = _config is null ? null : _config.Pointer, ResponseTimeoutMs = limitMs };
            int error = 0;
            nint upstream = Native.UpstreamCreate(&options, &error);
            Assert.True(upstream != 0, $"httpasm_upstream_create: {error}");
            return upstream;
        }

        /// <summary>How many octets of a request's content came.</summary>
        /// <param name="stream">Its stream (HTTP/1.1's: 1).</param>
        /// <returns>The octets.</returns>
        internal int Content(int stream)
        {
            lock (_content)
            {
                return _content.GetValueOrDefault(stream);
            }
        }

        /// <summary>Whether a request came whole.</summary>
        /// <param name="stream">Its stream (HTTP/1.1's: 1).</param>
        /// <returns>True once its last octet is there.</returns>
        internal bool Ended(int stream)
        {
            lock (_content)
            {
                return _ended.ContainsKey(stream);
            }
        }

        /// <summary>How long ago a request came whole, ms.</summary>
        /// <param name="stream">Its stream (HTTP/1.1's: 1).</param>
        /// <returns>The time; -1 before it did.</returns>
        internal long SinceEnded(int stream)
        {
            lock (_content)
            {
                return _ended.TryGetValue(stream, out long at) ? _clock.ElapsedMilliseconds - at : -1;
            }
        }

        /// <summary>How long ago it began an answer that it does not end, ms.</summary>
        internal long SinceBegan => _clock.ElapsedMilliseconds - Volatile.Read(ref _began);

        /// <summary>Begins an answer, which goes on with <see cref="End"/> or not at all: its head, 200, and over HTTP/1.1 half of its content.</summary>
        /// <param name="stream">Its stream (HTTP/1.1's: 1).</param>
        /// <exception cref="IOException">The client is gone.</exception>
        internal void Begin(int stream)
        {
            Moved();
            Volatile.Write(ref _began, _clock.ElapsedMilliseconds);
            _stream.Write(_h2 ? H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, stream, [0x88]) : [.. "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nto"u8]);     // (0x88: ":status: 200", HPACK's static table)
        }

        /// <summary>The rest of an answer that <see cref="Begin"/> began: with it, "took" is its content.</summary>
        /// <param name="stream">Its stream (HTTP/1.1's: 1).</param>
        /// <exception cref="IOException">The client is gone.</exception>
        internal void End(int stream)
        {
            Moved();
            _stream.Write(_h2 ? H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, stream, [.. "took"u8]) : [.. "ok"u8]);
        }

        /// <summary>It falls off the network (<see cref="NetworkCable"/>): nothing goes from the client to it or back from now on. In the clear alone.</summary>
        /// <exception cref="SocketException">The kernel refused it.</exception>
        internal void FallSilent() => NetworkCable.Pull(_socket!);

        /// <summary>What a test that fails says of it.</summary>
        /// <returns>How far it came, how long its longest pause was, and what ended it.</returns>
        internal string Describe()
        {
            lock (_content)
            {
                return string.Create(CultureInfo.InvariantCulture,
                    $"the server has {string.Join(", ", _content.Select(c => $"{c.Value} octets of {c.Key}"))}, its longest pause was {LongestPause} ms{(_failure is { } cause ? ", " + cause.Message : "")}");
            }
        }

        /// <summary>Takes octets as they come, or at a pace: what it fell behind it makes up.</summary>
        /// <param name="enough">When to stop.</param>
        /// <param name="perSecond">Octets a second; 0: as they come.</param>
        /// <exception cref="IOException">The client closed the connection.</exception>
        internal void Take(Func<bool> enough, int perSecond)
        {
            long from = _clock.ElapsedMilliseconds, taken = 0;
            int most = perSecond == 0 ? _room.Length : Math.Min(_room.Length, perSecond / 50);
            while (!enough())
            {
                if (perSecond != 0 && taken > (_clock.ElapsedMilliseconds - from) * perSecond / 1_000)
                {
                    Thread.Sleep(5);
                    continue;
                }

                int come = _stream.Read(_room, 0, most);
                if (come == 0)
                {
                    throw new IOException("the client closed the connection");
                }

                taken += come;
                Moved();
                Feed(_room.AsSpan(0, come));
            }
        }

        /// <summary>Does nothing for a while, as a server does that works on its answer: only what that takes longer than it was to is this machine's doing (<see cref="LongestPause"/>).</summary>
        /// <param name="milliseconds">How long, at the least.</param>
        internal void Rest(int milliseconds)
        {
            Moved();
            Pause.AtLeast(milliseconds);
            Volatile.Write(ref _last, Volatile.Read(ref _last) + milliseconds);
        }

        /// <summary>Answers a request: 200, "took".</summary>
        /// <param name="stream">Its stream (HTTP/1.1's: 1).</param>
        /// <exception cref="IOException">The client is gone.</exception>
        internal void Answer(int stream)
        {
            Moved();
            _stream.Write(_h2
                ? [.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, stream, [0x88]), .. H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, stream, [.. "took"u8])]     // (0x88: ":status: 200", HPACK's static table)
                : [.. "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ntook"u8]);
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            _listener?.Dispose();
            _origin?.Dispose();
            _config?.Dispose();
            _pki?.Dispose();
        }

        /// <summary>Something moved: the time since the last such moment is judged.</summary>
        private void Moved()
        {
            long now = _clock.ElapsedMilliseconds;
            Volatile.Write(ref _longest, Math.Max(_longest, now - _last));
            Volatile.Write(ref _last, now);
        }

        /// <summary>One connection: over HTTP/2 the server's first words, then the script, then whatever comes until the client closes.</summary>
        /// <param name="stream">The connection.</param>
        private void Serve(Stream stream)
        {
            _stream = stream;
            Interlocked.Increment(ref _connections);
            Volatile.Write(ref _last, _clock.ElapsedMilliseconds);
            try
            {
                using (stream)
                {
                    if (_h2)
                    {
                        byte[] window = new byte[4], setting = [0, 4, 0x7F, 0xFF, 0xFF, 0xFF];      // SETTINGS_INITIAL_WINDOW_SIZE: 2^31 - 1
                        BinaryPrimitives.WriteUInt32BigEndian(window, 0x7FFF_FFFF - 65_535);
                        stream.Write([.. H2Peer.Frame(H2Peer.Settings, 0, 0, setting), .. H2Peer.Frame(H2Peer.WindowUpdate, 0, 0, window)]);
                    }

                    _script(this);
                    while (stream.Read(_room, 0, _room.Length) != 0)
                    {
                    }
                }
            }
            catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
            {
                _failure = e;                                       // the client gave the connection up, or the test is over
            }
        }

        /// <summary>Finds in the connection's octets what came of which request.</summary>
        /// <param name="octets">What came now.</param>
        private void Feed(ReadOnlySpan<byte> octets)
        {
            lock (_content)
            {
                while (!octets.IsEmpty)
                {
                    octets = octets[(_h2 ? FeedFrames(octets) : FeedRequest(octets))..];
                }
            }
        }

        /// <summary>HTTP/1.1: the request's head up to its empty line, then its content.</summary>
        /// <param name="octets">What came now, one octet at least.</param>
        /// <returns>How many of them it took.</returns>
        private int FeedRequest(ReadOnlySpan<byte> octets)
        {
            if (_left < 0)
            {
                _head.Add(octets[0]);
                if (_head.Count < 4 || !_head[^4..].SequenceEqual("\r\n\r\n"u8.ToArray()))
                {
                    return 1;
                }

                string head = Encoding.Latin1.GetString([.. _head]);
                string length = head.Split("\r\n").Single(line => line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
                _left = int.Parse(length.AsSpan("Content-Length:".Length), NumberStyles.AllowLeadingWhite, CultureInfo.InvariantCulture);
                _content[1] = 0;
                return 1;
            }

            _content[1] += octets.Length;
            if (_content[1] >= _left)
            {
                _ended.TryAdd(1, _clock.ElapsedMilliseconds);
            }

            return octets.Length;
        }

        /// <summary>HTTP/2: the client's preface, then frame after frame, DATA's octets counted for its stream.</summary>
        /// <param name="octets">What came now, one octet at least.</param>
        /// <returns>How many of them it took.</returns>
        private int FeedFrames(ReadOnlySpan<byte> octets)
        {
            const int Preface = 24;
            if (_left <= 0)
            {
                // (-1: the preface is still to come; 0: the last frame is over)
                _head.Add(octets[0]);
                if (_head.Count < (_left < 0 ? Preface : 9))
                {
                    return 1;
                }

                if (_left == 0)
                {
                    _frame = (_head[3], _head[4], BinaryPrimitives.ReadInt32BigEndian([.. _head[5..9]]) & 0x7FFF_FFFF);
                    _left = (_head[0] << 16) | (_head[1] << 8) | _head[2];
                    if (_left == 0)
                    {
                        FrameOver();
                    }
                }
                else
                {
                    _left = 0;
                }

                _head.Clear();
                return 1;
            }

            int some = Math.Min(_left, octets.Length);
            if (_frame.Type == H2Peer.Data)
            {
                _content[_frame.Stream] = _content.GetValueOrDefault(_frame.Stream) + some;
            }

            _left -= some;
            if (_left == 0)
            {
                FrameOver();
            }

            return some;
        }

        /// <summary>A frame came whole: the client's SETTINGS are acknowledged, and one that ends its stream makes a request whole.</summary>
        private void FrameOver()
        {
            if (_frame.Type == H2Peer.Settings && (_frame.Flags & H2Peer.Ack) == 0)
            {
                _stream.Write(H2Peer.Frame(H2Peer.Settings, H2Peer.Ack, 0, []));
            }
            else if (_frame.Type is H2Peer.Data or H2Peer.Headers && (_frame.Flags & H2Peer.EndStream) != 0)
            {
                _content.TryAdd(_frame.Stream, 0);
                _ended.TryAdd(_frame.Stream, _clock.ElapsedMilliseconds);
            }
        }
    }
}
