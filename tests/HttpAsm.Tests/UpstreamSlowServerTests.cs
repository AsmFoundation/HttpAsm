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
    private const int Limit = 400;

    /// <summary>What a slow server takes, octets a second: 0.6 s or more for each room that the client's kernel makes.</summary>
    private const int Slowly = 1_500_000;

    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>
    /// A request goes on for as long as its server takes some of it, and once it has the last octet the server has the whole limit for its answer: this one takes three quarters of that. Six megabytes stand for a content that the socket has no
    /// room for, two for one that lies there whole at once, when nothing of it is left to write and the answer is all that is waited for.
    /// </summary>
    /// <param name="h2">HTTP/2 with windows wide open, so that the server has nothing to say before its answer; false: HTTP/1.1.</param>
    /// <param name="tls">Over TLS, where records lie between the output and the socket.</param>
    /// <param name="length">The content's octets.</param>
    [Theory]
    [InlineData(false, false, 6_000_000)]
    [InlineData(false, false, 2_000_000)]
    [InlineData(false, true, 6_000_000)]
    [InlineData(true, false, 6_000_000)]
    [InlineData(true, false, 2_000_000)]
    [InlineData(true, true, 6_000_000)]
    public void GoesOnWithAServerThatTakesItSlowly(bool h2, bool tls, int length) => Rounds(last =>
    {
        using var server = new TakingServer(h2, tls, s =>
        {
            s.Take(() => s.Ended(1), Slowly);
            Pause.AtLeast(Limit * 3 / 4);
            s.Answer(1);
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            var clock = Stopwatch.StartNew();
            H2Call call = engine.Send(upstream, "POST", "/slow", body: new byte[length]);
            call.Wait(60_000);
            if (call.Error == Etimedout && !last && server.LongestPause >= Limit * 9 / 10)
            {
                return false;                                       // this machine held the server up, and nothing moved for as long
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
    [Theory]
    [InlineData(false, false, 1_000_000)]
    [InlineData(false, false, 3_000_000)]
    [InlineData(false, true, 1_000_000)]
    [InlineData(true, false, 1_000_000)]
    [InlineData(true, false, 3_000_000)]
    [InlineData(true, true, 1_000_000)]
    public void GivesUpAServerThatTakesNoMore(bool h2, bool tls, int takes) => Rounds(last =>
    {
        const int Whole = 3_000_000;
        using var over = new ManualResetEventSlim();
        using var server = new TakingServer(h2, tls, s =>
        {
            s.Take(() => s.Content(1) >= takes, takes == Whole ? 0 : Slowly);
            over.Wait(20_000);
        });
        using var engine = new H2Engine();
        nint upstream = server.Upstream(Limit);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/stops", body: new byte[Whole]);
            call.Wait();
            long gave = server.SinceLast;
            Assert.Equal(Etimedout, call.Error);
            if (!last && (server.Content(1) < takes || gave > Limit * 3 / 2))
            {
                return false;                                       // the server was held up in what it did take, or this thread behind it
            }

            Assert.True(server.Content(1) >= takes, server.Describe());
            Assert.InRange(gave, Limit - 50, Limit * 3 / 2);        // (the kernel counts in its own ticks, of up to 10 ms)
            return true;
        }
        finally
        {
            over.Set();
            Native.UpstreamDestroy(upstream);
        }
    });

    /// <summary>
    /// Over HTTP/2 a request goes behind what waits in the output and in the socket, some megabytes of another one's content here: it does not count against its own time how long the server needs to come to it.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WaitsForAServerThatComesToARequestLate(bool tls) => Rounds(last =>
    {
        const int Length = 6_000_000;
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
            Assert.True(SpinWait.SpinUntil(() => server.Content(1) > 0 || content.Over, 20_000), "nothing of the content came");
            var clock = Stopwatch.StartNew();
            H2Call behind = engine.Send(upstream, "GET", "/behind");
            behind.Wait(60_000);
            long came = clock.ElapsedMilliseconds;
            content.Wait(60_000);
            if ((behind.Error, content.Error) != (0, 0) && !last && server.LongestPause >= Limit * 9 / 10)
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
    /// A request that the server has and does not answer has its own limit, whatever else moves over the connection, and fails alone: neither do another one's octets keep it, nor does a server that takes them without a word pass for silent. (Until
    /// 2026-12-27 the first one's end was the connection's, and the other's with it.)
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void GivesUpOneRequestBesideAContentThatMoves(bool tls) => Rounds(last =>
    {
        const int Length = 4_000_000;
        using var server = new TakingServer(true, tls, s =>
        {
            s.Take(() => s.Ended(1), 0);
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
            long gave = clock.ElapsedMilliseconds;
            content.Wait(60_000);
            if (!last && (gave > Limit * 3 / 2 || (content.Error != 0 && server.LongestPause >= Limit * 9 / 10)))
            {
                return false;
            }

            Assert.Equal(Etimedout, unanswered.Error);
            Assert.InRange(gave, Limit - 50, Limit * 3 / 2);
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

        /// <summary>The requests that came whole.</summary>
        private readonly HashSet<int> _ended = [];

        /// <summary>The connection.</summary>
        private Stream _stream = Stream.Null;

        /// <summary>HTTP/1.1: the content's length, once its head came, else -1. HTTP/2: the octets left of the frame in hand.</summary>
        private int _left = -1;

        /// <summary>The frame in hand: its type, its flags and its stream.</summary>
        private (int Type, int Flags, int Stream) _frame;

        /// <summary>When it last took octets, or answered; the longest time between two such moments; and how many connections came.</summary>
        private long _last, _longest, _connections;

        /// <summary>What ended the script before its end.</summary>
        private volatile Exception? _failure;

        /// <summary>Listens on a port of its own.</summary>
        /// <param name="h2">HTTP/2, or HTTP/1.1.</param>
        /// <param name="tls">Over TLS.</param>
        /// <param name="script">What it does with the connection.</param>
        internal TakingServer(bool h2, bool tls, Action<TakingServer> script)
        {
            _h2 = h2;
            _script = script;
            if (tls)
            {
                _pki = new TlsTestPki();
                _origin = new TlsOrigin(_pki.Server, c => Serve(c.Stream), alpn: [h2 ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11], receiveBuffer: 65_536);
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
                        Serve(new NetworkStream(_listener.Accept(), ownsSocket: true));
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

        /// <summary>The longest time that passed between two reads, or before an answer, ms: how long this machine kept the server from what it was to do.</summary>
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
                return _ended.Contains(stream);
            }
        }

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
                _ended.Add(1);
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
                _ended.Add(_frame.Stream);
            }
        }
    }
}
