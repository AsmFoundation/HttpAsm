using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// How long a server waits for its clients (httpasm_server_times), for each thing that one may owe it: the handshake, a request, the rest of its head or of its content, and that it takes its answer. Each has a time of its own, and what comes of it
/// when that is over is another thing each time: a close without a word, a 408, a stream's reset, the connection's.
/// </summary>
/// <remarks>
/// <para>Every bound from below is exact, by the clock that the server's workers read (<see cref="Pause"/>): a client that is cut too early fails its test on any machine. A bound from above holds for the best of some attempts, for a busy machine is late.</para>
/// <para>What the same numbers do to an ASP.NET Core application, beside Kestrel, is <see cref="AspNetCoreTimesTests"/>'; an HTTP/2 connection whose client says nothing at all is <see cref="Http2AliveTests"/>'.</para>
/// </remarks>
public sealed partial class TimeLimitsTests
{
    /// <summary>-EINVAL.</summary>
    private const int Invalid = -22;

    /// <summary>No limit.</summary>
    private const uint None = ServerTimes.NoLimit;

    /// <summary>SETTINGS_INITIAL_WINDOW_SIZE.</summary>
    private const int StreamWindow = 4;

    /// <summary>What a new connection lets the server send, whatever its SETTINGS say (RFC 9113 6.9.2).</summary>
    private const int FirstWindow = 65_535;

    /// <summary>As far as any window goes (RFC 9113 6.9.1).</summary>
    private const uint MostWindow = 0x7FFFFFFF;

    /// <summary>A server's times: one for what is owed, and another for everything else.</summary>
    /// <param name="owed">What is owed.</param>
    /// <param name="its">Its time, ms, or <see cref="None"/>. Where a pace is asked for, it is one that nobody keeps, so that this is its grace.</param>
    /// <param name="others">The others' time, but for a handshake's, which a busy machine may need seconds for.</param>
    /// <returns>The times.</returns>
    private static ServerTimes Times(Owed owed, uint its, uint others)
    {
        uint For(params Owed[] any) => any.Contains(owed) ? its : others;
        static uint Rate(uint ms) => ms == None ? None : 1_000_000_000;
        static uint Grace(uint ms) => ms == None ? 0 : ms;
        uint content = For(Owed.Content), answer = For(Owed.Answer, Owed.Window, Owed.ConnectionWindow);
        return new()
        {
            HandshakeMs = owed == Owed.Handshake ? its : others == None ? None : 10_000,
            KeepAliveMs = For(Owed.FirstRequest, Owed.NextRequest),
            HeadMs = For(Owed.Head),
            BodyRate = Rate(content),
            BodyGraceMs = Grace(content),
            AnswerRate = Rate(answer),
            AnswerGraceMs = Grace(answer),
        };
    }

    /// <summary>
    /// A server for one client: "/large" is answered with <see cref="Lent"/>, which tells when the server lets go of it, "/before", "/some" and "/long" with so many octets of zeros, "/busy" keeps its one worker for <see cref="BusyMs"/>, and anything else is
    /// answered with how much content came.
    /// </summary>
    private sealed class Creditor : IDisposable
    {
        /// <summary>How long "/busy" keeps the worker, ms.</summary>
        public const int BusyMs = 1_500;

        /// <summary>How long the answer to "/before" is, which a client takes before it owes anything.</summary>
        public const int Before = 3_000_000;

        /// <summary>How long that to "/some" is: behind so much the next request is still read at once (the server's output may hold 1 MiB), and a kernel that has small segments to send takes less.</summary>
        public const int Some = 900_000;

        /// <summary>How long that to "/long" is: more than any kernel takes while nobody reads.</summary>
        public const int Long = Debtor.Large;

        /// <summary>The server.</summary>
        private readonly LoanServer _server;

        /// <summary>When "/busy" had the worker last (<see cref="Environment.TickCount64"/>); 0: not yet.</summary>
        private long _busyFrom, _busyUntil;

        /// <summary>How often the large content was lent.</summary>
        private int _lent;

        /// <summary>Makes and starts it.</summary>
        /// <param name="over">What its client speaks.</param>
        /// <param name="times">How long that has.</param>
        /// <param name="large">How many octets the large answer has; 1: nobody asks for it.</param>
        /// <param name="windowMs">How long the windows are that whatever has no rate is judged by (0: the default's minute).</param>
        /// <param name="windowRate">And how many octets a second each of them needs (0: 240).</param>
        public Creditor(LentOver over, ServerTimes times, int large = 1, uint windowMs = 0, uint windowRate = 0)
        {
            Lent = new Lent(large);
            _server = new LoanServer(over, LentBy.Handler, x =>
            {
                if (x.Target == "/busy")
                {
                    Volatile.Write(ref _busyFrom, Environment.TickCount64);
                    Pause.AtLeast(BusyMs);
                    Volatile.Write(ref _busyUntil, Environment.TickCount64);
                }

                if (x.Target == "/large")
                {
                    Interlocked.Increment(ref _lent);                       // (before it is: it may be given back within the call)
                    Assert.Equal(0, Lent.Answer(x.Pointer));
                }
                else if (x.Target is "/before" or "/some" or "/long")
                {
                    Assert.Equal(0, x.Respond(200, new byte[x.Target == "/before" ? Before : x.Target == "/some" ? Some : Long]));
                }
                else
                {
                    Assert.Equal(0, x.Respond(200, x.Body.Length.ToString(CultureInfo.InvariantCulture)));
                }
            }, idleMs: windowMs, edit: (ref ServerOptions options) =>
            {
                options.Times = times;
                options.MinDataRate = windowRate;
            });
        }

        /// <summary>The large answer's content.</summary>
        public Lent Lent { get; }

        /// <summary>Its port.</summary>
        public int Port => _server.Port;

        /// <summary>For how long of a time "/busy" had the worker.</summary>
        /// <param name="from">The time's beginning (<see cref="Environment.TickCount64"/>).</param>
        /// <param name="until">Its end. A "/busy" that began before is over by then.</param>
        /// <returns>The ms.</returns>
        public long HeldUp(long from, long until) => Volatile.Read(ref _busyFrom) == 0 ? 0 : Math.Max(0, Math.Min(until, Volatile.Read(ref _busyUntil)) - Math.Max(from, Volatile.Read(ref _busyFrom)));

        /// <summary>Ends the server, and holds it to giving back what it was lent, once for each time. (A test that times something tries it again on a busy machine, and asks again with that.)</summary>
        public void Dispose()
        {
            _server.Dispose();
            Assert.Equal(Volatile.Read(ref _lent), Lent.Done);
            Lent.Dispose();
        }
    }

    /// <summary>What a server does with a client whose time is over.</summary>
    /// <param name="over">The version.</param>
    /// <param name="owed">What was owed.</param>
    /// <returns>In <see cref="Debtor.End"/>'s words.</returns>
    private static string Comes(LentOver over, Owed owed) => (over is LentOver.Http1 or LentOver.Http1Tls, owed) switch
    {
        (_, Owed.Handshake) when over == LentOver.Http3 => "closed 0x0",
        (_, Owed.FirstRequest) when over == LentOver.Http3 => "GOAWAY 0, closed 0x100",
        (_, Owed.NextRequest) when over == LentOver.Http3 => "GOAWAY 4, closed 0x100",
        (_, Owed.Head or Owed.Content) when over == LentOver.Http3 => "408, STOP_SENDING 0x100, goes on",
        (_, _) when over == LentOver.Http3 => "RESET_STREAM 0x10c, goes on",
        (_, Owed.Handshake) => "closed",
        (true, Owed.FirstRequest or Owed.NextRequest) => "closed",
        (true, Owed.Head or Owed.Content) => "408, closed",
        (_, Owed.Answer) => "reset",
        (_, Owed.FirstRequest or Owed.NextRequest) => "GOAWAY 0, closed",
        (_, Owed.Head) => "GOAWAY 2, closed",
        (_, Owed.Content) => "408, RST_STREAM 0, goes on",
        _ => "RST_STREAM 8, goes on",
    };

    /// <summary>Runs something for each thing that a client of a version may owe, all at once, for most of it is waiting.</summary>
    /// <param name="over">The version.</param>
    /// <param name="one">What is done: it gives what went wrong, or null.</param>
    /// <returns>The end of all of them. It fails with everything that went wrong.</returns>
    private static async Task ForEach(LentOver over, Func<Owed, string?> one)
    {
        string?[] wrong = await Task.WhenAll(Debtor.MayOwe(over).Select(owed => OwnThread.Run(() => one(owed) is { } what ? $"{owed}: {what}" : null)));
        if (wrong.Any(static what => what is not null))
        {
            Assert.Fail(string.Join("\n", wrong.OfType<string>()));
        }
    }

    // ---- each thing by itself --------------------------------------------------------------------------------

    /// <summary>
    /// With a time for one thing and for nothing else, whoever owes that one is cut, once its time is over and not before: whatever is waited for has its own clock, and what the server says of it is what its client has to know. So it is as well where the program holds the worker up for longer than
    /// that, which is none of the clients' time: whoever is waited for meanwhile has all of its own beside it, but for what a turn of the worker's counts for, 64 ms; and behind it nobody has less than else, and nobody more.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="heldUp">When it does: "never", "before" the client comes, or while it is "waited for".</param>
    /// <returns>The test's end.</returns>
    [Theory]
    [InlineData(LentOver.Http1, "never")]
    [InlineData(LentOver.Http1, "before")]
    [InlineData(LentOver.Http1, "waited for")]
    [InlineData(LentOver.Http1Tls, "never")]
    [InlineData(LentOver.Http1Tls, "before")]
    [InlineData(LentOver.Http1Tls, "waited for")]
    [InlineData(LentOver.Http2, "never")]
    [InlineData(LentOver.Http2, "before")]
    [InlineData(LentOver.Http2, "waited for")]
    [InlineData(LentOver.Http2Tls, "never")]
    [InlineData(LentOver.Http2Tls, "before")]
    [InlineData(LentOver.Http2Tls, "waited for")]
    [InlineData(LentOver.Http3, "never")]
    [InlineData(LentOver.Http3, "before")]
    [InlineData(LentOver.Http3, "waited for")]
    [Requirement("RFC9112-9.5-2#1", "RFC9112-9.5-3", "RFC9113-9.1-5", "RFC9114-4.1.1-4#2", "RFC9114-5.2-6", "RFC9114-5.2-11#2")]
    public async Task EachThingHasATimeOfItsOwn(LentOver over, string heldUp)
    {
        Platform.RequireLinuxX64();
        const uint limit = 400;
        await ForEach(over, owed =>
        {
            for (int attempt = 1; ; attempt++)
            {
                using var server = new Creditor(over, Times(owed, limit, None), owed < Owed.Answer ? 1 : Debtor.LargeOver(over));
                if (heldUp == "before")
                {
                    HoldUp(over, server.Port);
                }

                using var client = new Debtor(over, server.Port, owed);
                Task? meanwhile = heldUp == "waited for" ? OwnThread.Run(() => HoldUp(over, server.Port)) : null;
                long took = 0;
                if (owed == Owed.Answer)
                {
                    // Who reads to see the end takes the answer. What tells of it is that the program has its memory again.
                    if (!server.Lent.IsOver(20_000))
                    {
                        return "kept";
                    }

                    took = client.Took;
                }

                string end = client.End();
                took = took == 0 ? client.Took : took;
                meanwhile?.GetAwaiter().GetResult();
                long not = Math.Max(0, server.HeldUp(client.Since, client.Since + took) - 64);
                if ((end, took >= limit + not) != (Comes(over, owed), true))
                {
                    return $"{end}, after {took} ms, for {not} of which the worker was held up";
                }

                // (What a busy machine adds shows nothing, and a busy moment goes by. So does one in which the worker was held up too late to matter.)
                if (heldUp == "never" || (took <= limit + not + (Creditor.BusyMs / 2) && (heldUp == "before" || not > Creditor.BusyMs / 2)))
                {
                    return null;
                }

                if (attempt == 6)
                {
                    return $"{end}, after {took} ms, for {not} of which the worker was held up, and so it was {attempt} times";
                }
            }
        });
    }

    /// <summary>Has the program hold the one worker of a <see cref="Creditor"/> up, for <see cref="Creditor.BusyMs"/>.</summary>
    /// <param name="over">What the server speaks.</param>
    /// <param name="port">Its port.</param>
    /// <param name="path">What is asked for; at a <see cref="Lender"/> "/b/1500", with the milliseconds.</param>
    /// <exception cref="IOException">The client that asks for it was cut before it did, each time: the machine held it up for longer than it had.</exception>
    private static void HoldUp(LentOver over, int port, string path = "/busy")
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                if (over == LentOver.Http3)
                {
                    using var three = new H3Client(port);
                    H3Answer? held = three.Connect() ? three.Exchange(H3Client.Request("GET", path)) : null;
                    Assert.Equal("0", held is { Fin: true } ? held.Text : throw new IOException($"the connection ended: {three.Closed}"));
                    return;
                }

                using var client = new LoanWire(port, over is LentOver.Http1Tls or LentOver.Http2Tls, http2: over is LentOver.Http2 or LentOver.Http2Tls);
                Ask(client, over, path);
                byte[] answer = over is LentOver.Http2 or LentOver.Http2Tls ? Content(client, 1) : client.Read().Body;
                Assert.Equal("0", Encoding.ASCII.GetString(answer));
                return;
            }
            catch (Exception e) when (attempt < 8 && e is IOException or SocketException or System.Security.Authentication.AuthenticationException)
            {
                // (its handshake, say, in which a process's first one over TLS takes 400 ms on a busy machine)
            }
        }
    }

    /// <summary>
    /// And without a limit for one thing and little time for all the others, whoever owes that one is waited for, and served in the end: no other clock runs meanwhile.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test's end.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public async Task WhatHasNoLimitIsWaitedFor(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int others = 700, held = 1_800;
        await ForEach(over, owed =>
        {
            for (int attempt = 0; attempt < 8; attempt++)
            {
                using var server = new Creditor(over, Times(owed, None, others), owed < Owed.Answer ? 1 : Debtor.LargeOver(over));
                Debtor client;
                try
                {
                    client = new Debtor(over, server.Port, owed);
                }
                catch (Exception e) when (e is IOException or SocketException)
                {
                    continue;                                              // (cut on the way there)
                }

                using (client)
                {
                    bool waits = client.Waits(held);
                    if (client.Began > others / 2)
                    {
                        continue;
                    }

                    if (!waits)
                    {
                        return "cut";
                    }

                    if (owed == Owed.Handshake && over != LentOver.Http3)
                    {
                        return null;                                        // (it was none)
                    }

                    (int status, byte[] content) = client.Pays();
                    if (Debtor.Served(owed) is { } text)
                    {
                        return (status, Encoding.ASCII.GetString(content)) == (200, text) ? null : $"{status}, {content.Length} octets";
                    }

                    server.Lent.AssertCame(content, owed.ToString());
                    return content.Length == server.Lent.Length ? null : $"{content.Length} octets of it came";
                }
            }

            return "the machine held it up, each time";
        });
    }

    /// <summary>While the program has a request its client owes nothing, however short all its times are, and its answer comes whenever there is one.</summary>
    /// <param name="over">The version.</param>
    /// <returns>The test's end.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public async Task NobodyOwesAnythingWhileTheProgramHasItsRequest(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var held = new BlockingCollection<Exchange>();
        using var server = new LoanServer(over, LentBy.Handler, x =>
        {
            Assert.Equal(0, x.Defer());
            held.Add(x);
        }, edit: (ref ServerOptions options) => options.Times = Times(Owed.Handshake, 10_000, 300));
        using LoanClient client = server.Connect();
        Task<LoanAnswer> answer = Task.Run(() => client.Get("/"), TestContext.Current.CancellationToken);
        Exchange x = held.TakeSoon("the request");
        Pause.AtLeast(1_200);
        Assert.Equal(0, x.Respond(200, "late"));
        LoanAnswer came = await answer;
        Assert.Equal((200, "late"), (came.Status, Encoding.ASCII.GetString(came.Body)));
    }

    /// <summary>
    /// The next request has all of its time behind an answer that took long to read: its clock starts once the answer is out.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http2)]
    public void TheNextRequestHasItsTimeBehindTheAnswer(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 1_500;
        using var server = new Creditor(over, new() { KeepAliveMs = keepAlive, HeadMs = None, AnswerRate = None, BodyRate = None }, Debtor.Large);
        long began = Environment.TickCount64;
        if (over == LentOver.Http1)
        {
            using var client = new RawConnection(server.Port, receiveBuffer: 65_536);
            client.Send("GET /large HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.False(client.ServerClosed());                            // (its first octets are there)
            Pause.AtLeast(2 * keepAlive);
            Assert.Equal(Debtor.Large, client.ReadResponse().Body.Length);
            Pause.AtLeast(keepAlive / 3);
            client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("0", client.ReadResponse().Text);
        }
        else
        {
            using var client = new H2Connection(server.Port, 65_536, (StreamWindow, MostWindow));
            client.SendU32(H2Connection.WindowUpdate, 0, MostWindow - FirstWindow);
            client.SendRequest(1, path: "/large");
            Pause.AtLeast(2 * keepAlive);
            Assert.Equal(Debtor.Large, client.ReadResponse(1).Body.Length);
            Pause.AtLeast(keepAlive / 3);
            client.SendRequest(3);
            Assert.Equal("0", Encoding.ASCII.GetString(client.ReadResponse(3).Body));
        }

        Assert.True(Environment.TickCount64 - began > 2 * keepAlive);
    }

    // ---- paces -----------------------------------------------------------------------------------------------

    /// <summary>
    /// Tries something until it ends soon enough: never before its time, and at least once not long after it.
    /// </summary>
    /// <param name="from">The time, ms.</param>
    /// <param name="attempt">One attempt: it gives how long that took, ms.</param>
    private static void TakesJust(int from, Func<long> attempt)
    {
        long best = long.MaxValue;
        for (int left = 8; left > 0 && best > from + 250; left--)
        {
            long took = attempt();
            Assert.True(took >= from, $"{took} ms, and it had {from}");
            best = Math.Min(best, took);
        }

        Assert.True(best <= from + 250, $"{best} ms at the best, and it had {from}");
    }

    /// <summary>
    /// A content that stops coming has as long as what came of it takes at the rate, and the grace at the least.
    /// </summary>
    /// <param name="over">The version, over TCP.</param>
    /// <param name="octets">How many came.</param>
    /// <param name="has">How long that is, ms.</param>
    [Theory]
    [InlineData(LentOver.Http1, 0, 300)]
    [InlineData(LentOver.Http1, 20_000, 300)]
    [InlineData(LentOver.Http1, 60_000, 600)]
    [InlineData(LentOver.Http1, 100_000, 1_000)]
    [InlineData(LentOver.Http1Tls, 0, 300)]
    [InlineData(LentOver.Http1Tls, 100_000, 1_000)]
    [InlineData(LentOver.Http2, 0, 300)]
    [InlineData(LentOver.Http2, 20_000, 300)]
    [InlineData(LentOver.Http2, 60_000, 600)]
    [InlineData(LentOver.Http2, 100_000, 1_000)]
    [InlineData(LentOver.Http2Tls, 0, 300)]
    [InlineData(LentOver.Http2Tls, 100_000, 1_000)]
    public void WhatCameOfAContentEarnsItTime(LentOver over, int octets, int has)
    {
        Platform.RequireLinuxX64();
        using var server = new Creditor(over, new() { BodyRate = 100_000, BodyGraceMs = 300 });
        TakesJust(has, () =>
        {
            long began = Environment.TickCount64;
            if (over is LentOver.Http2 or LentOver.Http2Tls)
            {
                using H2Connection client = over == LentOver.Http2 ? new H2Connection(server.Port) : TlsVisitor.Connect(server.Port).Http2();
                began = Environment.TickCount64;
                client.SendRequest(1, endStream: false, method: "POST");
                for (int left = octets; left > 0; left -= 10_000)
                {
                    client.SendFrame(H2Connection.Data, 0, 1, new byte[10_000]);
                }

                Assert.Equal(H2Connection.NoError, client.ExpectReset(1));
                Assert.Equal("408", client.Decoded[1].First(static field => field.Name == ":status").Value);
            }
            else
            {
                using RawConnection client = over == LentOver.Http1 ? new RawConnection(server.Port) : TlsVisitor.Connect(server.Port, protocols: "http/1.1").Http1();
                began = Environment.TickCount64;
                client.Send($"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000000\r\n\r\n{new string('x', octets)}");
                Assert.Equal(408, client.ReadResponse().Status);
            }

            return Environment.TickCount64 - began;
        });
    }

    /// <summary>A request's trailers that get no further do not hide that its content came too slowly: they are a field block of their own, which has a head's time, and here none.</summary>
    [Fact]
    public void TrailersThatGetNoFurtherDoNotHideASlowContent()
    {
        Platform.RequireLinuxX64();
        const int grace = 400;
        using var server = new Creditor(LentOver.Http2, new() { HeadMs = None, BodyRate = Nobodys, BodyGraceMs = grace });
        TakesJust(grace, () =>
        {
            using var client = new H2Connection(server.Port);
            long began = Environment.TickCount64;
            client.SendRequest(1, endStream: false, method: "POST");
            client.SendFrame(H2Connection.Data, 0, 1, "some"u8);
            client.SendFrame(H2Connection.Headers, H2Connection.EndStream, 1, client.Block(("checked", "yes")));   // (and no END_HEADERS)
            Assert.Equal(H2Connection.NoError, client.ExpectReset(1));
            Assert.Equal("408", client.Decoded[1].First(static field => field.Name == ":status").Value);
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>A content that keeps five times the pace comes whole, however long that takes: here four times as long as the grace that it began with.</summary>
    /// <param name="two">Over HTTP/2.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AContentThatKeepsThePaceComesWhole(bool two)
    {
        Platform.RequireLinuxX64();
        const int piece = 10_000, pieces = 14;
        using var server = new Creditor(two ? LentOver.Http2 : LentOver.Http1, new() { BodyRate = 20_000, BodyGraceMs = 400 });
        var content = new byte[piece * pieces];
        string answer;
        if (two)
        {
            using var client = new H2Connection(server.Port);
            client.SendRequest(1, endStream: false, method: "POST");
            for (int i = 0; i < pieces; i++)
            {
                client.SendFrame(H2Connection.Data, i == pieces - 1 ? H2Connection.EndStream : 0, 1, content.AsSpan(i * piece, piece));
                Pause.AtLeast(i < 4 ? 0 : 160);                             // (the first four give it two seconds: a busy machine may pause as well)
            }

            answer = Encoding.ASCII.GetString(client.ReadResponse(1).Body);
        }
        else
        {
            using var client = new RawConnection(server.Port);
            client.Send($"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: {content.Length}\r\n\r\n");
            for (int i = 0; i < pieces; i++)
            {
                client.Send(content.AsSpan(i * piece, piece));
                Pause.AtLeast(i < 4 ? 0 : 160);
            }

            answer = client.ReadResponse().Text;
        }

        Assert.Equal(content.Length.ToString(CultureInfo.InvariantCulture), answer);
    }

    /// <summary>
    /// An answer that a window holds back has as long as what was taken of it takes at the rate, and for its next piece as long as that takes: 65,536 octets, or all that is left where that is less, and the grace at the least.
    /// So a client that stops in the middle of a large one holds it no longer than of a small one.
    /// </summary>
    /// <param name="connection">Whether the connection's window holds it back; else its stream's.</param>
    /// <param name="length">How long the answer is.</param>
    /// <param name="taken">How much of it the client let through at once.</param>
    /// <param name="has">How long it has, ms, at 100,000 octets a second and with a grace of 300 ms.</param>
    [Theory]
    [InlineData(false, 20_000, 0, 300)]
    [InlineData(false, 50_000, 0, 500)]
    [InlineData(false, 1 << 20, 0, 655)]
    [InlineData(false, 70_000, 50_000, 500 + 300)]
    [InlineData(false, 1 << 20, 50_000, 500 + 655)]
    [InlineData(true, 20_000, 0, 300)]
    [InlineData(true, 50_000, 0, 500)]
    [InlineData(true, 1 << 20, 0, 655)]
    [InlineData(true, 70_000, 50_000, 500 + 300)]
    [InlineData(true, 1 << 20, 50_000, 500 + 655)]
    public void WhatWasTakenOfAnAnswerEarnsItTime(bool connection, int length, int taken, int has)
    {
        Platform.RequireLinuxX64();
        foreach (bool lends in new[] { false, true })
        {
            using var server = Waiting(new() { AnswerRate = 100_000, AnswerGraceMs = 300 });
            TakesJust(has, () =>
            {
                using H2Connection client = Spent(server.Port, connection ? MostWindow : (uint)taken);
                client.SendU32(H2Connection.WindowUpdate, 0, connection ? (uint)Math.Max(taken, 1) : MostWindow);
                if (connection && taken == 0)
                {
                    client.SendRequest(3, path: "/c/1");                    // (an update by none is an error, so somebody else has that octet)
                    Assert.Single(client.ReadResponse(3).Body);
                }

                long began = Environment.TickCount64;
                client.SendRequest(5, path: $"/{(lends ? "l" : "c")}/{length}");
                Assert.Equal(H2Connection.Cancel, client.ExpectReset(5));
                return Environment.TickCount64 - began;
            });
        }
    }

    /// <summary>
    /// Answers that wait for the connection's window wait for it together, one behind the other: whatever the client takes of any counts for all of them. Sixty at once, of a client that takes five times the pace, all come, though the last waits for more than twice
    /// the time that it would have for itself.
    /// </summary>
    /// <param name="lends">Whether their content is lent.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhoWaitsBehindOthersWaitsWithThem(bool lends)
    {
        Platform.RequireLinuxX64();
        const int answers = 60, length = 5_000;
        using var server = Waiting(new() { AnswerRate = 20_000, AnswerGraceMs = 1_000 });
        using H2Connection client = Spent(server.Port, MostWindow);
        client.SendU32(H2Connection.WindowUpdate, 0, 50_000);               // (2.5 s of it: a busy machine may pause)
        long began = Environment.TickCount64;
        for (int i = 0; i < answers; i++)
        {
            client.SendRequest(3 + (2 * i), path: $"/{(lends ? "l" : "c")}/{length}/{i}");
        }

        for (int given = 50_000; given < answers * length; given += 10_000)
        {
            Pause.AtLeast(100);
            client.SendU32(H2Connection.WindowUpdate, 0, 10_000);
        }

        for (int i = 0; i < answers; i++)
        {
            Assert.Equal(Lent.Octets(length, i), client.ReadResponse(3 + (2 * i)).Body);
        }

        Assert.True(Environment.TickCount64 - began > 2_000, "the last one waited for no longer than its own time");
    }

    /// <summary>
    /// A client that opens one window and then the other, an octet at a time, holds an answer no longer than one that opens none: each time that it waits for the same window again adds to the time before, and begins no new one.
    /// </summary>
    /// <param name="connection">Whether the time goes by while it waits for the connection's window; else for its stream's.</param>
    /// <param name="lends">Whether its content is lent.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void TakingTurnsWithTheWindowsBeginsNothingAnew(bool connection, bool lends)
    {
        Platform.RequireLinuxX64();
        const int grace = 1_000, step = 150;
        using var server = Waiting(new() { AnswerRate = 1_000_000, AnswerGraceMs = grace });
        using H2Connection client = Spent(server.Port, 1);                  // one octet of each stream's own, and none of the connection's
        long began = Environment.TickCount64;
        client.SendRequest(5, path: $"/{(lends ? "l" : "c")}/20000");
        H2Frame? reset = null;
        for (int round = 0; round < 40 && reset is null; round++)
        {
            Pause.AtLeast(connection ? step : 0);
            client.SendU32(H2Connection.WindowUpdate, 0, 1);                // an octet goes, and with it the stream's own window is shut
            reset = Look(connection ? 0 : step);
            client.SendU32(H2Connection.WindowUpdate, 5, 1);                // which opens, and now it is the connection's that is
            reset ??= Look(0);
        }

        Assert.NotNull(reset);
        Assert.Equal(H2Connection.Cancel, BinaryPrimitives.ReadUInt32BigEndian(reset.Payload));
        Assert.True(Environment.TickCount64 - began >= grace);

        H2Frame? Look(int ms) => client.FramesWithin(ms).FirstOrDefault(static frame => frame is { Type: H2Connection.RstStream, Stream: 5 });
    }

    /// <summary>
    /// A client that takes its answer at more than twice the pace has all of it, however slowly the socket makes room: a server's kernel has room again only when a third of its send buffer is free, 0.9 MB and more over loopback, and this reader needs
    /// longer for so much than the grace. What counts is what the client's kernel acknowledged since the socket was full. So nobody is cut either whose answer was not looked at for longer than the grace, for the worker was busy with somebody else.
    /// </summary>
    /// <remarks>A reader whose own thread stood still for so long that it fell below the pace is rightly cut, and begins again.</remarks>
    /// <param name="busy">Whether another client's request keeps the worker just when the answer begins to wait.</param>
    /// <param name="paced">Whether answers have a rate; else they are judged by windows, of a second each, which need as much.</param>
    /// <returns>The test's end.</returns>
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [Requirement("RFC9112-9.5-4")]
    public async Task WhoTakesAnAnswerAtThePaceHasAllOfIt(bool busy, bool paced)
    {
        Platform.RequireLinuxX64();
        string?[] wrong = await Task.WhenAll(new[] { LentOver.Http1, LentOver.Http1Tls, LentOver.Http2, LentOver.Http2Tls }.Select(over => OwnThread.Run(() =>
        {
            string? what = null;
            for (int attempt = 0; attempt < 8; attempt++)
            {
                (what, bool heldUp) = ReadsAtAPace(over, busy, paced);
                if (what is null || !heldUp)
                {
                    break;
                }
            }

            return what is null ? null : $"{over}: {what}";
        })));
        Assert.Empty(wrong.OfType<string>());
    }

    /// <summary>One reader of <see cref="WhoTakesAnAnswerAtThePaceHasAllOfIt"/>: 12,500 octets every 50 ms for four seconds, and the rest as fast as they come. (In the time of a busy worker that is less than the socket needs to have room again.)</summary>
    /// <param name="over">The version.</param>
    /// <param name="busy">Whether another client's request keeps the worker just when the answer begins to wait.</param>
    /// <param name="paced">Whether answers have a rate; else windows.</param>
    /// <returns>What went wrong, or null; and whether this machine held the reader up for so long that it was rightly cut.</returns>
    private static (string? Wrong, bool HeldUp) ReadsAtAPace(LentOver over, bool busy, bool paced)
    {
        const int rate = 100_000, grace = 1_000, slowly = 4_000, some = 12_500, lump = 4 * some;
        bool two = over is LentOver.Http2 or LentOver.Http2Tls, tls = over is LentOver.Http1Tls or LentOver.Http2Tls;
        using var server = new Creditor(over, paced ? new() { AnswerRate = rate, AnswerGraceMs = grace } : new() { HandshakeMs = 10_000, KeepAliveMs = 10_000 }, Debtor.Large, paced ? 0u : grace, paced ? 0u : rate);
        using var client = new LoanWire(server.Port, tls, receiveBuffer: 16_384, http2: two);
        using LoanWire? other = busy ? new(server.Port, tls, http2: two) : null;
        var reading = new ReadingPace();
        var came = new MemoryStream();
        var piece = new byte[some];
        try
        {
            Ask(client, over, "/large");
            client.ReadExactly(piece);
            came.Write(piece);
            if (other is not null)
            {
                Ask(other, over, "/busy");
            }

            while (reading.ElapsedMs < slowly)
            {
                Pause.AtLeast(50);
                client.ReadExactly(piece);
                came.Write(piece);
                reading.Came(came.Length);
            }

            client.PutBack(came.ToArray());
            byte[] content = two ? Content(client, server.Lent.Length) : client.Read().Body;
            server.Lent.AssertCame(content, over.ToString());
            return (content.Length == server.Lent.Length ? null : $"{content.Length} octets of it came", false);
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            long slowest = Math.Max(reading.Slowest(lump), reading.Latest(lump));
            return ($"cut behind {came.Length} octets and {reading.ElapsedMs} ms, for {lump} of which it had needed {slowest} ms at the most: {e.Message}", slowest >= lump * 1_000L / rate);
        }
    }

    /// <summary>Asks for something.</summary>
    /// <param name="who">The connection.</param>
    /// <param name="over">What it speaks.</param>
    /// <param name="path">What it asks for.</param>
    /// <param name="stream">Over HTTP/2: the stream.</param>
    private static void Ask(LoanWire who, LentOver over, string path, int stream = 1)
    {
        if (over is LentOver.Http2 or LentOver.Http2Tls)
        {
            who.Ask(stream, path);
        }
        else
        {
            who.Send($"GET {path} HTTP/1.1\r\nHost: t\r\n\r\n");
        }
    }

    /// <summary>Reads the content of the one answer that is under way on an HTTP/2 connection.</summary>
    /// <param name="client">The connection, read from its beginning, or from a frame's.</param>
    /// <param name="length">How much there is of it.</param>
    /// <returns>As much as came before the stream ended, or all.</returns>
    /// <exception cref="IOException">The connection ended first.</exception>
    private static byte[] Content(LoanWire client, int length)
    {
        var content = new MemoryStream(length);
        while (content.Length < length)
        {
            H2Frame frame = client.ReadFrame() ?? throw new IOException("the connection ended");
            if (frame.Type == H2Connection.Data)
            {
                content.Write(frame.Payload);
            }
            else if (frame.Type is H2Connection.RstStream or H2Connection.GoAway)
            {
                break;
            }
        }

        return content.ToArray();
    }

    /// <summary>
    /// A client that takes some of its answer, and then nothing more, is cut when the time is over that so much takes at the rate, and the grace behind that. Never before the grace, and at least once not long behind all of it; for a client that this machine
    /// held up took less than it meant to. The program has its content back with that. What the client took of another answer before that one, as fast as it came, earns it nothing now.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="taken">How much the client takes, in one go, once the server has asked what it has.</param>
    /// <param name="has">How long it has for that, ms, at 1,000,000 octets a second and with a grace of 600 ms.</param>
    [Theory]
    [InlineData(LentOver.Http1, 0, 600)]
    [InlineData(LentOver.Http1, 1_000_000, 1_600)]
    [InlineData(LentOver.Http2Tls, 0, 600)]
    [InlineData(LentOver.Http2Tls, 1_000_000, 1_600)]
    [Requirement("RFC9112-9.5-3")]
    public void WhoStopsTakingAnAnswerHasTheTimeThatItEarned(LentOver over, int taken, int has)
    {
        Platform.RequireLinuxX64();
        const int grace = 600, late = 400;                                  // (two ticks of the wheel, and what the client's kernel has room for besides)
        var took = new List<long>();
        while (took.Count < 8 && !took.Any(ms => ms >= has && ms <= has + late))
        {
            using var server = new Creditor(over, new() { AnswerRate = 1_000_000, AnswerGraceMs = grace }, Debtor.Large);
            using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, receiveBuffer: 16_384, http2: over == LentOver.Http2Tls);
            Ask(client, over, "/before");
            Assert.Equal(Creditor.Before, (over == LentOver.Http2Tls ? Content(client, Creditor.Before) : client.Read().Body).Length);
            long began = Environment.TickCount64;
            Ask(client, over, "/large", 3);
            Pause.AtLeast(grace / 3);
            try
            {
                client.ReadExactly(new byte[taken]);
            }
            catch (Exception e) when (e is IOException or SocketException)
            {
                // (held up for the whole of the grace, and cut)
            }

            Assert.True(server.Lent.IsOver(20_000), "a client that reads no more holds its content");
            took.Add(Environment.TickCount64 - began);
            Assert.True(took[^1] >= grace, $"{took[^1]} ms, and it had {grace} at the least");
        }

        Assert.True(took[^1] >= has && took[^1] <= has + late, $"{string.Join(", ", took)} ms, and it had {has}");
    }

    /// <summary>
    /// Who still takes its last answer does not idle, though all of it is with the server's kernel and the server has nothing more to do for it: not as long as it keeps the answers' pace, and never where there is none. Who falls below that is closed when an idle
    /// client's time is over, and so is who stops in the middle, whatever it took before.
    /// </summary>
    /// <param name="rate">The pace, octets a second. 0: what goes without one, 240; <see cref="None"/>: none at all.</param>
    /// <param name="stops">Whether the client stands still for three such times in the middle.</param>
    /// <param name="stays">Whether the connection is there still when the client has most of it, and asks for something else.</param>
    [Theory]
    [InlineData(0u, false, true)]
    [InlineData(0u, true, false)]
    [InlineData(100_000u, false, true)]
    [InlineData(20_000_000u, false, false)]
    [InlineData(None, true, true)]
    [Requirement("RFC9112-9.5-4")]
    public void WhoStillTakesItsLastAnswerDoesNotIdle(uint rate, bool stops, bool stays)
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 500, last = 1 << 18;                          // (more than the client's kernel has room for, so some of it is on its way when the next request comes)
        byte[] big = HttpsServerTests.Pattern(2 << 20);
        using var server = new TestServer(x => x.Respond(200, x.Target == "/big" ? big : "next"u8.ToArray()), workers: 1, edit: (ref ServerOptions options) => options.Times =
            new() { KeepAliveMs = keepAlive, AnswerRate = rate, AnswerGraceMs = rate is 0 or None ? 0 : 30_000u });
        for (int attempt = 1; ; attempt++)
        {
            using var client = new RawConnection(server.Port, receiveBuffer: 65_536);
            client.Send("GET /big HTTP/1.1\r\nHost: t\r\n\r\n");
            byte[] first = client.ReadSlowly(1_000, 1_000, 0);
            int length = first.AsSpan().IndexOf("\r\n\r\n"u8) + 4 + big.Length;
            Pause.AtLeast(stops ? 3 * keepAlive : 0);
            var reading = new ReadingPace();
            byte[] most = client.ReadSlowly(length - last - first.Length, 65_536, 60, reading.Came);
            bool open = TrySend("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            byte[] rest = open ? client.ReadSlowly(last, 65_536, 0) : [];
            bool served = rest.Length == last && Answers();
            long slowest = reading.Slowest(200_000);
            if (!served && stays && slowest >= keepAlive / 2 && attempt < 8)
            {
                continue;                                                   // (this machine held the reader up)
            }

            Assert.True(reading.ElapsedMs > 2 * keepAlive, $"{reading.ElapsedMs} ms: the answer was not long on its way");
            Assert.True(served == stays, $"{(served ? "served" : "closed")} behind {reading.ElapsedMs} ms, of a reader that needed {slowest} ms at the most for 200 KB");
            byte[] all = [.. first, .. most, .. rest];
            Assert.True(!stays || all.AsSpan().EndsWith(big), $"{all.Length} octets came of {length}");
            return;

            bool TrySend(string text)
            {
                try
                {
                    client.Send(text);
                    return true;
                }
                catch (SocketException)
                {
                    return false;
                }
            }

            bool Answers()
            {
                try
                {
                    return client.ReadResponse().Text == "next";
                }
                catch (Exception e) when (e is IOException or SocketException)
                {
                    return false;
                }
            }
        }
    }

    /// <summary>
    /// Where no rate is set a content is judged by windows, and the first of them begins with it, however long its connection idled before: it is cut when that one is over, and not when the idle connection's time would have been.
    /// </summary>
    [Fact]
    public void AContentsFirstWindowBeginsWithIt()
    {
        Platform.RequireLinuxX64();
        const int window = 900;
        using var server = new TestServer(static x => x.Respond(200), workers: 1, idleMs: window);
        TakesJust(window, () =>
        {
            long connected = Environment.TickCount64;
            using var client = new RawConnection(server.Port);
            Pause.AtLeast(window / 2);
            long began = Environment.TickCount64;
            if (began - connected > window - 100)
            {
                return long.MaxValue;                                       // (held up, and closed as idle)
            }

            client.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000\r\n\r\nsome");
            Assert.Equal(408, client.ReadResponse().Status);
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>What may be the beginning of HTTP/2 is waited for as a head is, and gets no further: then the connection closes without a word, for nobody knows which version its client would understand.</summary>
    [Fact]
    public void ABeginningOfHttp2ThatGetsNoFurtherIsToldNothing()
    {
        Platform.RequireLinuxX64();
        const int head = 400;
        using var server = new Creditor(LentOver.Http1, new() { HandshakeMs = None, KeepAliveMs = None, HeadMs = head, BodyRate = None, AnswerRate = None });
        TakesJust(head, () =>
        {
            using var client = new RawConnection(server.Port);
            long began = Environment.TickCount64;
            client.Send("PRI * HTT");
            Assert.True(client.ServerClosed(20_000));                       // (false where anything came)
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>An empty line in front of a request (RFC 9112 2.2: a server should pass over at least one) is no beginning of it: who sent one and nothing behind it idles, and is closed without a word when that time is over, where a head would have none.</summary>
    [Fact]
    public void AnEmptyLineBeginsNoHead()
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 400;
        using var server = new Creditor(LentOver.Http1, new() { KeepAliveMs = keepAlive, HeadMs = None });
        TakesJust(keepAlive, () =>
        {
            using var client = new RawConnection(server.Port);
            long began = Environment.TickCount64;
            client.Send(Get("/"));
            Assert.Equal("0", client.ReadResponse().Text);
            client.Send("\r\n");
            Assert.True(client.ServerClosed(20_000));
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>What is said of a head that gets no further is the answer to that request, and not to the one before it: behind a HEAD it has its content all the same, and to a client of HTTP/1.0 it is no less than that.</summary>
    /// <param name="before">The request before it.</param>
    /// <param name="slow">What came of it: as a rule not even its method is known.</param>
    [Theory]
    [InlineData("HEAD / HTTP/1.1\r\nHost: t\r\n\r\n", "GE")]
    [InlineData("HEAD / HTTP/1.1\r\nHost: t\r\n\r\n", "GET / HTT")]
    [InlineData("HEAD / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", "GE")]
    public void ASlowHeadIsToldWhateverCameBeforeIt(string before, string slow)
    {
        Platform.RequireLinuxX64();
        using var server = new Creditor(LentOver.Http1, new() { KeepAliveMs = None, HeadMs = 300 });
        using var client = new RawConnection(server.Port);
        client.Send(before);
        Assert.Equal(200, client.ReadResponse(head: true).Status);
        client.Send(slow);
        RawResponse late = client.ReadResponse();
        Assert.Equal((408, "Request Timeout"), (late.Status, late.Text));
        Assert.True(client.ServerClosed());
    }

    /// <summary>A head that comes an octet at a time has one time for all of it, from its first octet on: how fast it goes on buys nothing.</summary>
    [Fact]
    public void AHeadThatDripsHasOneTimeForAllOfIt()
    {
        Platform.RequireLinuxX64();
        const int head = 500;
        using var server = new Creditor(LentOver.Http1, new() { HeadMs = head });
        TakesJust(head, () =>
        {
            using var client = new RawConnection(server.Port);
            long began = Environment.TickCount64;
            client.Send("GET / HTTP/1.1\r\nHost: ");
            for (int i = 0; i < 4 * head / 50 && client.QuietFor(50); i++)
            {
                client.Send("t");
            }

            Assert.Equal(408, client.ReadResponse().Status);
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// A client that never pauses is looked at again and again, often while its answer is on its way out, and nothing comes of that: it owes nothing. Its visit is ten times as long as anything that it has a time for.
    /// </summary>
    /// <param name="over">What it speaks.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http3)]
    public void WhoNeverPausesIsNeverLate(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int its = 100;
        using var server = new Creditor(over, new() { KeepAliveMs = its, HeadMs = its, BodyRate = Nobodys, BodyGraceMs = its, AnswerRate = Nobodys, AnswerGraceMs = its });
        for (int attempt = 1; !Visits(); attempt++)
        {
            Assert.True(attempt < 10, "in each of ten visits this machine kept the client from asking for as long as it has for that");
        }

        bool Visits()
        {
            // (Each on one connection: .NET's own client would open another without a word where that ends.)
            using RawConnection? one = over == LentOver.Http1 ? new RawConnection(server.Port) : over == LentOver.Http1Tls ? TlsVisitor.Connect(server.Port, protocols: "http/1.1").Http1() : null;
            using H2Connection? two = over == LentOver.Http2 ? new H2Connection(server.Port) : null;
            using H3Client? three = over == LentOver.Http3 ? Visit(server.Port) : null;
            int stream = -1;
            long began = Environment.TickCount64, last = began, longest = 0;
            try
            {
                while (last - began < 10 * its)
                {
                    one?.Send(Get("/"));
                    two?.SendRequest(stream += 2);
                    Assert.Equal(200, one is not null ? one.ReadResponse().Status : two is not null ? two.ReadResponse(stream).Status : three!.Exchange(H3Client.Request("GET", "/")).Code);
                    long now = Environment.TickCount64;
                    (last, longest) = (now, Math.Max(longest, now - last));
                }
            }
            catch (Exception e) when (e is IOException or System.Net.Sockets.SocketException or TimeoutException or Xunit.Sdk.XunitException && Math.Max(longest, Environment.TickCount64 - last) >= its)
            {
                return false;                                               // (a busy machine: it did pause)
            }

            return true;
        }
    }

    /// <summary>A server whose answers are copied or lent, and as long as their targets say: "/c/1000", "/l/6000/7", where the last number tells contents apart. "/b/1500" keeps its one worker for so many milliseconds (<see cref="HoldUp"/>).</summary>
    /// <param name="times">Its times.</param>
    /// <param name="over">What its clients speak.</param>
    /// <param name="windowMs">How long the windows are that whatever has no rate is judged by (0: the default's minute).</param>
    /// <param name="windowRate">And how many octets a second each of them needs (0: 240).</param>
    /// <returns>It, started.</returns>
    private static Lender Waiting(ServerTimes times, LentOver over = LentOver.Http2, uint windowMs = 0, uint windowRate = 0) => new(times, over, windowMs, windowRate);

    /// <summary>What <see cref="Waiting"/> gives: a server, and what it was lent.</summary>
    private sealed class Lender : IDisposable
    {
        /// <summary>What was lent, until the server is gone.</summary>
        private readonly ConcurrentBag<Lent> _lent = [];

        /// <summary>The server.</summary>
        private readonly LoanServer _server;

        /// <summary>Makes and starts it.</summary>
        /// <param name="times">Its times.</param>
        /// <param name="over">What its clients speak.</param>
        /// <param name="windowMs">How long a window is (0: the default's minute).</param>
        /// <param name="windowRate">How many octets a second it needs (0: 240).</param>
        public Lender(ServerTimes times, LentOver over, uint windowMs, uint windowRate) => _server = new LoanServer(over, LentBy.Handler, x =>
        {
            string[] asked = x.Target.Split('/');
            (int length, int salt) = (int.Parse(asked[2], CultureInfo.InvariantCulture), asked.Length > 3 ? int.Parse(asked[3], CultureInfo.InvariantCulture) : 0);
            if (asked[1] == "b")
            {
                Pause.AtLeast(length);
                Assert.Equal(0, x.Respond(200, "0"));
                return;
            }

            if (asked[1] == "c")
            {
                Assert.Equal(0, x.Respond(200, Lent.Octets(length, salt)));
                return;
            }

            var lent = new Lent(length, salt);
            _lent.Add(lent);
            Assert.Equal(0, lent.Answer(x.Pointer));
        }, idleMs: windowMs, edit: (ref ServerOptions options) =>
        {
            options.Times = times;
            options.MinDataRate = windowRate;
        });

        /// <summary>Its port.</summary>
        public int Port => _server.Port;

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

    /// <summary>A connection whose window is spent to the last octet, by an answer that is over.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="initial">How much it may send on each stream.</param>
    /// <returns>The connection; its next stream is 3.</returns>
    private static H2Connection Spent(int port, uint initial)
    {
        var client = new H2Connection(port, true, (StreamWindow, initial));
        client.SendRequest(1, path: $"/c/{FirstWindow}");
        if (initial < FirstWindow)
        {
            client.SendU32(H2Connection.WindowUpdate, 1, FirstWindow - initial);
        }

        Assert.Equal(FirstWindow, client.ReadResponse(1).Body.Length);
        return client;
    }

    // ---- the wheel -------------------------------------------------------------------------------------------

    /// <summary>
    /// Connections whose time ends a whole round of the worker's wheel later than another's stand in the same slot, and are left there when its turn comes (1,024 slots of 64 ms: 65,536 ms). Some idle ones with such a time, opened one after the
    /// other so that one of them at least shares the slot of a head that gets no further: that one is told 408, and all of them are served behind it.
    /// </summary>
    [Fact]
    public void WhoHasALaterRoundStays()
    {
        Platform.RequireLinuxX64();
        const int head = 512, tick = 64;
        using var server = new TestServer(static x => x.Respond(200, "ok"), workers: 1, edit: static (ref ServerOptions options) => options.Times = new() { KeepAliveMs = (1_024 * tick) + head, HeadMs = head });
        var idle = new List<RawConnection>();
        try
        {
            RawConnection? slow = null;
            for (int i = 0; i < 24; i++)
            {
                idle.Add(new RawConnection(server.Port));
                if (i == 12)
                {
                    slow = new RawConnection(server.Port);
                    slow.Send("GET / HTT");
                }

                Pause.AtLeast(10);
            }

            using (slow)
            {
                Assert.Equal(408, slow!.ReadResponse().Status);
            }

            foreach (RawConnection one in idle)
            {
                Assert.True(one.QuietFor(0));
                one.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal("ok", one.ReadResponse().Text);
            }
        }
        finally
        {
            idle.ForEach(static one => one.Dispose());
        }
    }

    /// <summary>Of some clients that owe the same, at least one is cut within a tick of the wheel and what little the machine adds: the wheel looks at each in time, and not at the end of some round.</summary>
    [Fact]
    public void AClientIsCutInTime()
    {
        Platform.RequireLinuxX64();
        using var server = new Creditor(LentOver.Http1, new() { KeepAliveMs = 400 });
        TakesJust(400, () =>
        {
            long began = Environment.TickCount64;
            using var client = new RawConnection(server.Port);
            Assert.True(client.ServerClosed());
            return Environment.TickCount64 - began;
        });
    }

    // ---- what a server may be told ---------------------------------------------------------------------------

    /// <summary>A rate says nothing without the grace that goes with it, and a grace nothing without its rate, so neither makes a server; nor does anything in the field that is kept for later.</summary>
    /// <param name="what">The fields that are set.</param>
    /// <param name="fits">Whether that makes one.</param>
    [Theory]
    [InlineData("nothing", true)]
    [InlineData("all without a limit", true)]
    [InlineData("the least of each", true)]
    [InlineData("body rate", false)]
    [InlineData("body grace", false)]
    [InlineData("body rate and grace", true)]
    [InlineData("no body rate, and a grace", false)]
    [InlineData("answer rate", false)]
    [InlineData("answer grace", false)]
    [InlineData("answer rate and grace", true)]
    [InlineData("no answer rate, and a grace", false)]
    [InlineData("reserved", false)]
    public unsafe void ARateComesWithItsGrace(string what, bool fits)
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions
        {
            RingSlots = 16,
            Address4 = 0x0100007F,
            Workers = 1,
            Times = what switch
            {
                "nothing" => default,
                "all without a limit" => new() { HandshakeMs = None, KeepAliveMs = None, HeadMs = None, BodyRate = None, AnswerRate = None },
                "the least of each" => new() { HandshakeMs = 1, KeepAliveMs = 1, HeadMs = 1, BodyRate = 1, BodyGraceMs = 1, AnswerRate = 1, AnswerGraceMs = 1 },
                "body rate" => new() { BodyRate = 240 },
                "body grace" => new() { BodyGraceMs = 5_000 },
                "body rate and grace" => new() { BodyRate = 240, BodyGraceMs = 5_000 },
                "no body rate, and a grace" => new() { BodyRate = None, BodyGraceMs = 5_000 },
                "answer rate" => new() { AnswerRate = 240 },
                "answer grace" => new() { AnswerGraceMs = 5_000 },
                "answer rate and grace" => new() { AnswerRate = 240, AnswerGraceMs = 5_000 },
                "no answer rate, and a grace" => new() { AnswerRate = None, AnswerGraceMs = 5_000 },
                _ => new() { Reserved = 1 },
            },
        };
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        if (server != 0)
        {
            Native.ServerDestroy(server);
        }

        Assert.Equal((fits, fits ? 0 : Invalid), (server != 0, error));
    }
}

/// <summary>
/// Times about as long as a round of the worker's wheel, which has 1,024 slots of 64 ms: what no test of a second or two sees. A class of its own, so that its 67 seconds go by beside the others'.
/// </summary>
public sealed class LongTimesTests
{
    /// <summary>
    /// An idle connection that has a moment less than a round, whose slot is among the last that are looked through, and one that has a little more, whose slot's turn comes once before its time: each closes when its time is over, and neither a round too early nor
    /// one too late.
    /// </summary>
    /// <returns>The test's end.</returns>
    [Fact]
    public async Task ATimeMayBeAsLongAsARound()
    {
        Platform.RequireLinuxX64();
        string?[] wrong = await Task.WhenAll(new uint[] { 65_400, 66_500 }.Select(static has => OwnThread.Run(() =>
        {
            using var server = new TestServer(static x => x.Respond(200, "ok"), workers: 1, edit: (ref ServerOptions options) => options.Times = new() { KeepAliveMs = has });
            long began = Environment.TickCount64;
            using var client = new RawConnection(server.Port);
            bool closed = client.ServerClosed((int)has + 20_000);
            long took = Environment.TickCount64 - began;
            return closed && took >= has && took < has + 10_000 ? null : $"{(closed ? "closed" : "open")} after {took} ms, and it had {has}";
        })));
        Assert.Empty(wrong.OfType<string>());
    }

    /// <summary>Who is asked for a sign of life over HTTP/2 has twenty seconds for it where the server names no time (httpasm_h2_limits.ping_timeout_ms), and then it is given up.</summary>
    [Fact]
    public void ASignOfLifeHasTwentySeconds()
    {
        Platform.RequireLinuxX64();
        const int delay = 1_000, has = 20_000;
        using var server = new TestServer(static x => x.Respond(200, "ok"), workers: 1, edit: static (ref ServerOptions options) =>
        {
            options.Http2 = new() { PingDelayMs = delay };
            options.Times = new() { KeepAliveMs = ServerTimes.NoLimit };
        });
        long began = Environment.TickCount64;
        using var client = new H2Connection(server.Port) { AnswerPings = false };
        List<H2Frame> came = client.FramesWithin(has - 1_000);
        Assert.Equal((1, 0), (client.PingsReceived, came.Count(static frame => frame.Type == H2Connection.GoAway)));
        Assert.Equal(H2Connection.InternalError, client.ExpectGoAway());
        Assert.InRange(Environment.TickCount64 - began, delay + has, delay + has + 5_000);
    }
}
