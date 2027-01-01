using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using Xunit;

namespace HttpAsm.Tests;

/// <summary>
/// Answers that wait for a window over HTTP/2: the connection's, their own stream's, or both. Whatever lets some of them go - an update of either window, SETTINGS that change every stream's, a stream that ends - what may go goes, whoever else waits and
/// however many streams have nothing to send. So nobody is forgotten, and nobody gets more than the client allowed.
/// </summary>
/// <remarks>
/// <para>The library keeps those that could go in two lists, one for content that it copied and one for content that it was lent (h2.asm, h2_waits). Until 2027-01-01 it looked at every stream that a client had open, for each such frame. What a frame costs is
/// held by tests/native/floods.c; who goes, and how far, is held here.</para>
/// </remarks>
public sealed class Http2WaitingTests
{
    /// <summary>SETTINGS_INITIAL_WINDOW_SIZE.</summary>
    private const int StreamWindow = 4;

    /// <summary>What a new connection lets the server send, whatever its SETTINGS say (RFC 9113 6.9.2).</summary>
    private const int FirstWindow = 65_535;

    /// <summary>A server whose answers have as many octets as the target says, copied or lent: "/c/1000", "/l/6000/7", where the last number tells contents apart.</summary>
    private sealed class Answers : IDisposable
    {
        /// <summary>What was lent, until the server is gone.</summary>
        private readonly ConcurrentBag<Lent> _lent = [];

        /// <summary>The server.</summary>
        private readonly LoanServer _server;

        /// <summary>Makes and starts it.</summary>
        /// <param name="over">HTTP/2, in the clear or over TLS.</param>
        /// <param name="by">Who answers.</param>
        /// <param name="streams">How many requests a client may have open.</param>
        public Answers(LentOver over, LentBy by, uint streams = 100) => _server = new LoanServer(over, by, x =>
        {
            string[] asked = x.Target.Split('/');
            (int length, int salt) = (int.Parse(asked[2], CultureInfo.InvariantCulture), asked.Length > 3 ? int.Parse(asked[3], CultureInfo.InvariantCulture) : 0);
            if (asked[1] == "c")
            {
                Assert.Equal(0, x.Respond(200, Lent.Octets(length, salt)));
                return;
            }

            var lent = new Lent(length, salt);
            _lent.Add(lent);
            Assert.Equal(0, lent.Answer(x.Pointer));
        }, edit: (ref ServerOptions options) => options.Http2 = new H2Limits { MaxStreams = streams });

        /// <summary>A client of its own kind.</summary>
        /// <param name="initial">How much the server may send on each of its streams at first.</param>
        /// <returns>The client, its handshake done.</returns>
        public H2Connection Connect(int initial) => _server.Connect(StreamWindow, (uint)initial);

        /// <summary>Ends the server, and holds it to giving back once whatever it was lent.</summary>
        public void Dispose()
        {
            _server.Dispose();
            foreach (Lent lent in _lent)
            {
                lent.AssertOver();
                lent.Dispose();
            }
        }
    }

    /// <summary>
    /// The DATA frames that come before the server has nothing more to send. It answers a PING behind what it copied into its output and in front of what it was lent, which leaves with the flush; so the second PING's answer is behind that.
    /// </summary>
    /// <param name="client">The client.</param>
    /// <returns>Each frame: its stream, its octets, and whether it is the last one there.</returns>
    /// <exception cref="IOException">The server ended the connection.</exception>
    private static (int Stream, int Octets, bool Last)[] Came(H2Connection client)
    {
        var came = new List<(int, int, bool)>();
        for (int round = 0; round < 2; round++)
        {
            client.SendFrame(H2Connection.Ping, 0, 0, new byte[8]);
            while ((client.ReadFrame() ?? throw new IOException("the connection ended")) is var frame && (frame.Type, frame.Flags) != (H2Connection.Ping, H2Connection.Ack))
            {
                if (frame.Type == H2Connection.Data)
                {
                    came.Add((frame.Stream, frame.Payload.Length, (frame.Flags & H2Connection.EndStream) != 0));
                }
            }
        }

        return [.. came];
    }

    /// <summary>A connection whose window is spent to the last octet, by an answer that is over: the next ones wait.</summary>
    /// <param name="server">The server.</param>
    /// <param name="initial">How much it may send on each stream.</param>
    /// <returns>The connection; its next stream is 3.</returns>
    private static H2Connection Spent(Answers server, int initial)
    {
        H2Connection client = server.Connect(initial);
        client.SendRequest(1, path: $"/c/{FirstWindow}");
        if (initial < FirstWindow)
        {
            client.SendU32(H2Connection.WindowUpdate, 1, (uint)(FirstWindow - initial));
        }

        Assert.Equal(FirstWindow, client.ReadResponse(1).Body.Length);
        return client;
    }

    /// <summary>
    /// Answers that wait for the connection's window alone go in the order in which they came, each as far as it can before the next one: behind an upload that has nothing to send, with the window opened by less than one of them, by what ends in the middle
    /// of the second, by just what is left of one, and by more than all have.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    public void TheAnswerThatCameFirstGoesFirst(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new Answers(over, LentBy.Handler);
        using H2Connection client = Spent(server, 1 << 20);
        client.SendRequest(3, endStream: false, method: "POST", path: "/c/1");
        foreach (int stream in new[] { 5, 7, 9 })
        {
            client.SendRequest(stream, path: "/c/1000");
        }

        Assert.Empty(Came(client));
        Assert.Equal([(5, 1, false)], Given(1));
        Assert.Equal([(5, 999, true), (7, 501, false)], Given(1_500));
        Assert.Equal([(7, 499, true)], Given(499));                        // (the window is spent as it ends: nobody is left behind in front)
        Assert.Equal([(9, 1, false)], Given(1));
        Assert.Equal([(9, 999, true)], Given(5_000));
        client.SendRequest(11, path: "/c/3000");
        Assert.Equal([(11, 3_000, true)], Came(client));                   // (4,001 are left)
        client.SendFrame(H2Connection.Data, H2Connection.EndStream, 3, []);
        Assert.Equal([(3, 1, true)], Came(client));

        (int, int, bool)[] Given(uint more)
        {
            client.SendU32(H2Connection.WindowUpdate, 0, more);
            return Came(client);
        }
    }

    /// <summary>
    /// A stream that waits for the connection's window finds its own shut meanwhile, by SETTINGS: then it waits for that alone, and the others go on without it. It goes on with its own update, or with SETTINGS that open all of them; where the connection's
    /// window is spent by then it waits for that again. One that the client resets while it waits has nothing more to send, and holds up nobody.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="kind">"c": the answers are copied. "l": they are lent.</param>
    [Theory]
    [InlineData(LentOver.Http2, "c")]
    [InlineData(LentOver.Http2, "l")]
    [InlineData(LentOver.Http2Tls, "c")]
    [InlineData(LentOver.Http2Tls, "l")]
    public void AStreamWhoseOwnWindowIsShutHoldsUpNobody(LentOver over, string kind)
    {
        Platform.RequireLinuxX64();
        using var server = new Answers(over, LentBy.Handler);
        using H2Connection client = Spent(server, 10_000);
        foreach (int stream in new[] { 3, 5, 7 })
        {
            client.SendRequest(stream, path: $"/{kind}/6000");
        }

        Assert.Empty(Came(client));
        client.SendSettings((StreamWindow, 1_000));                        // (each of them may send 1,000 from here on, of the 10,000)
        client.SendU32(H2Connection.WindowUpdate, 5, 5_000);
        Assert.Empty(Came(client));
        client.SendU32(H2Connection.WindowUpdate, 0, 3_000);
        Assert.Equal([(3, 1_000, false), (5, 2_000, false)], Came(client));
        client.SendU32(H2Connection.WindowUpdate, 0, 10_000);
        (int, int, bool)[] both = [(5, 4_000, true), (7, 1_000, false)];
        Assert.Equal(kind == "c" ? both : both.Reverse(), Came(client));   // (lent ones take turns, and the second has just had its own)
        client.SendU32(H2Connection.WindowUpdate, 3, 5_000);
        Assert.Equal([(3, 5_000, true)], Came(client));                    // (with that the connection's is spent)
        client.SendSettings((StreamWindow, 6_000));                        // (5,000 for the third)
        Assert.Empty(Came(client));
        client.SendU32(H2Connection.WindowUpdate, 0, 500);
        Assert.Equal([(7, 500, false)], Came(client));
        client.SendU32(H2Connection.RstStream, 7, H2Connection.Cancel);
        client.SendU32(H2Connection.WindowUpdate, 0, 10_000);
        Assert.Empty(Came(client));
        client.SendRequest(9, path: $"/{kind}/6000");
        Assert.Equal([(9, 6_000, true)], Came(client));

        // And where all that wait for the connection find their own windows shut, nobody goes, and nobody is forgotten.
        client.SendRequest(11, path: $"/{kind}/9000");                     // (4,000 are left, and its own has 6,000)
        Assert.Equal([(11, 4_000, false)], Came(client));
        client.SendRequest(13, path: $"/{kind}/5000");
        client.SendSettings((StreamWindow, 0));
        client.SendU32(H2Connection.WindowUpdate, 0, 50_000);
        Assert.Empty(Came(client));
        client.SendSettings((StreamWindow, 4_001));
        Assert.Equal([(11, 1, false), (13, 4_001, false)], Came(client));
        client.SendSettings((StreamWindow, 20_000));
        Assert.Equal([(11, 4_999, true), (13, 999, true)], Came(client));
    }

    /// <summary>
    /// Lent answers that wait take turns, a frame each, and the turn is kept across a window that lets go less than a round: whoever had the last frame is the last one the next time.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    public void LentAnswersTakeTurnsAcrossAWindow(LentOver over)
    {
        Platform.RequireLinuxX64();
        int frame = over == LentOver.Http2Tls ? 16_384 - 9 : 16_384;       // (over TLS a frame fills a record with its head)
        using var server = new Answers(over, LentBy.Handler);
        using H2Connection client = Spent(server, 1 << 20);
        foreach (int stream in new[] { 3, 5, 7 })
        {
            client.SendRequest(stream, path: $"/l/{3 * frame}");
        }

        Assert.Empty(Came(client));
        Assert.Equal([(3, frame, false), (5, frame, false)], Given(2 * frame, 2 * frame));
        Assert.Equal([(7, frame, false), (3, 100, false)], Given(frame + 100, frame + 100));
        Assert.Equal([(5, frame, false), (7, frame, false), (3, frame, false)], Given(3 * frame, 3 * frame));
        Assert.Equal([(5, frame, true), (7, frame, true), (3, frame - 100, true)], Given(1 << 20, (3 * frame) - 100));

        // (The PINGs come behind it: what the server answers them shares a TLS record with the frame that goes next, which is the shorter for it.)
        (int, int, bool)[] Given(int more, int comes)
        {
            client.SendU32(H2Connection.WindowUpdate, 0, (uint)more);
            var came = new List<(int Stream, int Octets, bool Last)>();
            for (; comes > 0; comes -= came[^1].Octets)
            {
                H2Frame one = client.Expect(H2Connection.Data);
                came.Add((one.Stream, one.Payload.Length, (one.Flags & H2Connection.EndStream) != 0));
            }

            Assert.Empty(Came(client));
            return [.. came];
        }
    }

    /// <summary>An answer that the model below waits for.</summary>
    private sealed class Waiting
    {
        /// <summary>What it has to be.</summary>
        public required byte[] Expected { get; init; }

        /// <summary>How much of it came.</summary>
        public int Came { get; set; }

        /// <summary>What the server may still send on its stream.</summary>
        public long Window { get; set; }
    }

    /// <summary>
    /// Requests, updates of the windows, SETTINGS that open and shut every stream's, and resets, in any order and by any amounts, a few at a time: whenever the server has come to rest, either the connection's window is spent, or nobody waits whose own one is
    /// open. Never does it send more than either allows, and every answer comes whole in the end. A client that opens the connection's window by a few octets among hundreds of streams finds as well served whoever may have them.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    /// <param name="most">How many answers are open at the most.</param>
    /// <param name="seed">Where the random numbers begin.</param>
    /// <exception cref="IOException">The server ended the connection.</exception>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Handler, 8, 1)]
    [InlineData(LentOver.Http2, LentBy.Handler, 60, 2)]
    [InlineData(LentOver.Http2, LentBy.Thread, 60, 3)]
    [InlineData(LentOver.Http2, LentBy.Handler, 400, 4)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler, 8, 5)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler, 60, 6)]
    [InlineData(LentOver.Http2Tls, LentBy.Thread, 60, 7)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler, 400, 8)]
    public void WhatMayGoGoes(LentOver over, LentBy by, int most, int seed)
    {
        Platform.RequireLinuxX64();
        using var server = new Answers(over, by, 1_000);
        int initial = 5_000;
        using H2Connection client = server.Connect(initial);
        var random = new Random(seed);
        var waiting = new Dictionary<int, Waiting>();
        var idle = new List<int>();                                        // (uploads that do not end: streams with nothing to send)
        var gone = new HashSet<int>();                                     // (reset: what was on its way still counts for the connection)
        long connection = FirstWindow;
        int next = 1, resets = 0, answers = 0;
        bool shrunk = false;
        for (int step = 0; step < 600 + (4 * most); step++)
        {
            // (At first the streams that there may be are opened, and then any of it goes on.)
            int what = next / 2 < most ? random.Next(4) : random.Next(12);
            switch (what)
            {
                case 0 or 1 or 2 when waiting.Count < most:
                    bool lends = random.Next(2) == 0;
                    int length = lends ? random.Next(4_096, 40_000) : random.Next(1, 20_000);
                    client.SendRequest(next, path: $"/{(lends ? "l" : "c")}/{length}/{next}");
                    waiting[next] = new() { Expected = Lent.Octets(length, next), Window = initial };
                    (next, answers) = (next + 2, answers + 1);
                    break;
                case 3 when idle.Count < most / 2:
                    client.SendRequest(next, endStream: false, method: "POST", path: "/c/1");
                    idle.Add(next);
                    next += 2;
                    break;
                case 4 or 5 or 6:
                    uint more = (uint)(random.Next(2) == 0 ? random.Next(1, 50) : random.Next(1, 40_000));
                    client.SendU32(H2Connection.WindowUpdate, 0, more);
                    connection += more;
                    break;
                case 7 or 8 or 9 when waiting.Count > 0:
                    (int stream, Waiting one) = waiting.ElementAt(random.Next(waiting.Count));
                    uint its = (uint)(random.Next(2) == 0 ? random.Next(1, 50) : random.Next(1, 20_000));
                    client.SendU32(H2Connection.WindowUpdate, stream, its);
                    one.Window += its;
                    break;
                case 10:
                    int now = random.Next(3) == 0 ? 0 : random.Next(12_000);
                    client.SendSettings((StreamWindow, (uint)now));
                    foreach (Waiting each in waiting.Values)
                    {
                        each.Window += now - initial;
                    }

                    shrunk |= now < initial;
                    initial = now;
                    break;
                case 11 when resets < 100 && waiting.Count + idle.Count > 0:
                    int at = random.Next(waiting.Count + idle.Count);
                    int leaves = at < waiting.Count ? waiting.Keys.ElementAt(at) : idle[at - waiting.Count];
                    client.SendU32(H2Connection.RstStream, leaves, H2Connection.Cancel);
                    _ = waiting.Remove(leaves) || idle.Remove(leaves);
                    gone.Add(leaves);
                    resets++;
                    break;
            }

            if (random.Next(3) == 0)
            {
                Settle();
            }
        }

        // And with both windows open everything ends.
        client.SendSettings((StreamWindow, 1 << 24));
        foreach (Waiting each in waiting.Values)
        {
            each.Window += (1 << 24) - initial;
        }

        initial = 1 << 24;
        client.SendU32(H2Connection.WindowUpdate, 0, 1 << 30);
        connection += 1 << 30;
        foreach (int stream in idle)
        {
            client.SendFrame(H2Connection.Data, H2Connection.EndStream, stream, []);
            waiting[stream] = new() { Expected = Lent.Octets(1, 0), Window = initial };
        }

        Settle();
        Assert.Empty(waiting);
        Assert.True(answers >= most, $"{answers} answers");

        // Until the server has come to rest: every answer that may go on has gone as far as it may. (One that another thread gives may not have been given yet.)
        void Settle()
        {
            var clock = Stopwatch.StartNew();
            do
            {
                Assert.True(clock.ElapsedMilliseconds < 20_000, $"the connection's window has {connection}, and these wait: " +
                    string.Join(", ", waiting.Where(static one => one.Value.Window > 0).Take(5).Select(static one => $"{one.Key} ({one.Value.Came} of {one.Value.Expected.Length}, {one.Value.Window} open)")));
                RoundTrip();
            }
            while (connection > 0 && waiting.Values.Any(static one => one.Window > 0));
            RoundTrip();                                                   // (and not an octet beyond)
            shrunk = false;
        }

        void RoundTrip()
        {
            client.SendFrame(H2Connection.Ping, 0, 0, new byte[8]);
            while ((client.ReadFrame() ?? throw new IOException("the connection ended")) is var frame && (frame.Type, frame.Flags) != (H2Connection.Ping, H2Connection.Ack))
            {
                Assert.NotEqual(H2Connection.GoAway, frame.Type);
                Assert.NotEqual(H2Connection.RstStream, frame.Type);
                if (frame.Type != H2Connection.Data)
                {
                    continue;
                }

                connection -= frame.Payload.Length;
                Assert.True(connection >= 0, $"{-connection} octets past the connection's window");
                if (gone.Contains(frame.Stream))
                {
                    continue;
                }

                Waiting one = waiting[frame.Stream];
                one.Window -= frame.Payload.Length;
                Assert.True(one.Window >= 0 || shrunk, $"{-one.Window} octets past the window of stream {frame.Stream}");
                Assert.True(frame.Payload.AsSpan().SequenceEqual(one.Expected.AsSpan(one.Came, frame.Payload.Length)), $"other octets than its own on stream {frame.Stream}");
                one.Came += frame.Payload.Length;
                Assert.Equal((frame.Stream, one.Came == one.Expected.Length), (frame.Stream, (frame.Flags & H2Connection.EndStream) != 0));
                if (one.Came == one.Expected.Length)
                {
                    waiting.Remove(frame.Stream);
                }
            }
        }
    }
}
