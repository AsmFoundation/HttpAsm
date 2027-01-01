using System.Diagnostics;
using System.Globalization;

namespace HttpAsm.Tests;

/// <summary>
/// The same times over HTTP/3, and what is that version's own of them: a client takes an answer by acknowledging it, whatever it asked for is under way side by side, some streams are the server's own, others do not say what they are, and an idle client is told that its connection ends.
/// </summary>
/// <remarks>
/// A connection that has a request is looked at as often as the shortest of a request's times, whoever owes what. Where that is no sooner than the time in question is over, a clock that went wrong shows nothing: so most servers here have another time, of <see cref="Soon"/>, which nobody owes anything for, and their worker
/// was the program's for a while before (<see cref="HoldUp"/>), so that the clients' time is another than the machine's.
/// </remarks>
public sealed partial class TimeLimitsTests
{
    /// <summary>A time for what nobody owes, ms, by which connections are looked at much sooner than any of them is late.</summary>
    private const uint Soon = 100;

    /// <summary>How long ago something was by the clock that a worker reads for QUIC, ms, with the <see cref="Debtor.Moment"/> that a time may be shorter by.</summary>
    /// <param name="stamp">When it was: <see cref="Stopwatch.GetTimestamp"/>.</param>
    /// <returns>The milliseconds.</returns>
    private static long Since(long stamp) => (long)Stopwatch.GetElapsedTime(stamp).TotalMilliseconds + Debtor.Moment;

    /// <summary>A connection over HTTP/3 whose handshake is done.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="configure">Changes its QUIC configuration; null: nothing.</param>
    /// <param name="consumes">Whether it opens its windows as it reads. Else they stay as they are until a test says more (<see cref="QuicEndpoint.Consumed"/>).</param>
    /// <returns>The connection.</returns>
    private static H3Client Visit(int port, QuicConfigSetter? configure = null, bool consumes = true)
    {
        var client = new H3Client(port, configure: configure);
        Assert.True(client.Connect(), $"the handshake ended with {client.Closed}");
        client.Quic.Connection.AutoConsume = consumes;
        return client;
    }

    /// <summary>A request's stream with a head that promises a content, and the beginning of that.</summary>
    /// <param name="client">The connection.</param>
    /// <param name="length">How long it says that the content is.</param>
    /// <param name="octets">How much of it goes with the head.</param>
    /// <returns>The stream. It has left when this returns, as far as the connection lets it.</returns>
    private static ulong BeginsAContent(H3Client client, int length, int octets)
    {
        ulong stream = client.NewStream();
        client.Write(stream, [.. client.Headers(stream, H3Client.Request("POST", "/", ("content-length", length.ToString(CultureInfo.InvariantCulture)))), .. H3Wire.Head(H3.Data, (ulong)length), .. new byte[octets]]);
        client.Quic.Flush();
        return stream;
    }

    /// <summary>
    /// Who is looked at long before its time is over has all of it, and no more, whatever it owes: by the clients' time, which is behind the machine's since the program held the worker up. Then the same comes of it as where nothing was looked at in between.
    /// </summary>
    /// <param name="owed">What is owed.</param>
    [Theory]
    [InlineData(Owed.Handshake)]
    [InlineData(Owed.FirstRequest)]
    [InlineData(Owed.NextRequest)]
    [InlineData(Owed.Head)]
    [InlineData(Owed.Content)]
    [InlineData(Owed.Window)]
    [InlineData(Owed.ConnectionWindow)]
    public void AnEarlyLookOverHttp3KnowsWhatTimeItIs(Owed owed)
    {
        Platform.RequireLinuxX64();
        const int its = 600;
        ServerTimes times = Times(owed, its, None);
        times = owed == Owed.Head ? times with { BodyRate = Nobodys, BodyGraceMs = Soon } : times with { HeadMs = Soon };
        using var server = new Creditor(LentOver.Http3, times, Debtor.LargeOver(LentOver.Http3));
        HoldUp(LentOver.Http3, server.Port);
        TakesJust(its, () =>
        {
            using var client = new Debtor(LentOver.Http3, server.Port, owed);
            string end = client.End();
            long took = client.Took;
            Assert.Equal(Comes(LentOver.Http3, owed), end);
            return took;
        });
    }

    /// <summary>
    /// A connection that idled is looked at no sooner than that is over, half a minute here. Once a request begins on it, it is looked at in time for that one: a head that gets no further is told 408 when its own time is over.
    /// </summary>
    [Fact]
    public void ASlowHeadOnAConnectionThatIdledIsFoundInTime()
    {
        Platform.RequireLinuxX64();
        const int head = 400;
        using var server = new Creditor(LentOver.Http3, new() { KeepAliveMs = 30_000, HeadMs = head });
        TakesJust(head, () =>
        {
            using H3Client client = Visit(server.Port);
            Assert.Equal("0", client.Exchange(H3Client.Request("GET", "/")).Text);
            client.Quic.Run(2 * head);                                      // (and was looked at since)
            long began = Stopwatch.GetTimestamp();
            ulong stream = client.NewStream();
            client.Write(stream, client.Headers(stream, H3Client.Request("GET", "/"))[..2]);
            H3Answer late = client.Await(stream, 20_000);
            long took = Since(began);
            Assert.Equal(408, late.Code);
            return took;
        });
    }

    /// <summary>
    /// A client that breaks HTTP/3's rules hears what it did, and nothing of its times, though one of them is over while the connection closes: a look that falls there finds nobody to wait for. Here a head is waited for that gets no further, and content comes for another request that has none.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1-7")]
    public void WhoBreaksARuleHearsOfThatAlone()
    {
        Platform.RequireLinuxX64();
        using var server = new Creditor(LentOver.Http3, new() { KeepAliveMs = 30_000, HeadMs = 60 });
        for (int i = 0; i < 20; i++)
        {
            using H3Client client = Visit(server.Port);
            ulong slow = client.NewStream();
            client.Write(slow, client.Headers(slow, H3Client.Request("GET", "/"))[..2]);
            client.Quic.Run(20 + (5 * i));                                  // (it is looked at some 124 ms from here, and a connection takes three of QUIC's probe timeouts to close, some 85 ms)
            client.Write(client.NewStream(), H3Wire.Frame(H3.Data, "ok"u8));
            Assert.Equal((ulong)H3Codes.FrameUnexpected, client.AwaitClose(20_000).A);
        }

        Pause.AtLeast(200);                                                 // (the last of them closes as well before the server stops)
    }

    // ---- contents --------------------------------------------------------------------------------------------

    /// <summary>A content over HTTP/3 that stops coming has as long as what came of it takes at the rate, and the grace at the least. What is said then is a 408, and the connection goes on.</summary>
    /// <param name="octets">How many came.</param>
    /// <param name="has">How long that is, ms.</param>
    [Theory]
    [InlineData(0, 300)]
    [InlineData(20_000, 300)]
    [InlineData(60_000, 600)]
    [InlineData(100_000, 1_000)]
    public void WhatCameOfAContentOverHttp3EarnsItTime(int octets, int has)
    {
        Platform.RequireLinuxX64();
        using var server = new Creditor(LentOver.Http3, new() { BodyRate = 100_000, BodyGraceMs = 300 });
        TakesJust(has, () =>
        {
            using H3Client client = Visit(server.Port);
            long began = Stopwatch.GetTimestamp();
            ulong stream = BeginsAContent(client, 1_000_000, octets);
            H3Answer late = client.Await(stream, 20_000);
            long took = Since(began);
            Assert.Equal((408, "Request Timeout"), (late.Code, late.Text));
            Assert.Equal("0", client.Exchange(H3Client.Request("GET", "/")).Text);
            return took;
        });
    }

    /// <summary>A content over HTTP/3 that keeps five times the pace comes whole, however long that takes, and however many windows it takes where there is no rate.</summary>
    /// <param name="paced">Whether contents have a rate; else they are judged by windows, which need as much.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AContentOverHttp3ThatKeepsThePaceComesWhole(bool paced)
    {
        Platform.RequireLinuxX64();
        const int piece = 10_000, pieces = 18, length = piece * pieces, window = 400, rate = 20_000;
        using var server = new Creditor(LentOver.Http3, paced ? new() { BodyRate = rate, BodyGraceMs = window } : new() { HandshakeMs = 10_000, KeepAliveMs = 10_000 }, windowMs: paced ? 0u : window, windowRate: paced ? 0u : rate);
        using H3Client client = Visit(server.Port);
        long began = Environment.TickCount64;
        ulong stream = BeginsAContent(client, length, piece);
        for (int i = 1; i < pieces; i++)
        {
            client.Quic.Run(90);
            client.Write(stream, new byte[piece], fin: i == pieces - 1);
        }

        Assert.Equal(length.ToString(CultureInfo.InvariantCulture), client.Await(stream).Text);
        Assert.True(Environment.TickCount64 - began > 3 * window, "that needed no more windows than one or two");
    }

    /// <summary>
    /// What comes an octet at a time buys no time by that, over HTTP/3 either: a head has one time for all of it, from its first octet on, and a content the grace, and what its octets have earned.
    /// </summary>
    /// <param name="head">Whether it is a head that drips; else a content behind a head that came whole.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WhatDripsOverHttp3HasOneTimeForAllOfIt(bool head)
    {
        Platform.RequireLinuxX64();
        const int has = 500, each = 50;
        using var server = new Creditor(LentOver.Http3, new() { KeepAliveMs = None, HeadMs = head ? has : None, BodyRate = head ? None : Nobodys, BodyGraceMs = head ? 0u : has, AnswerRate = None });
        TakesJust(has, () =>
        {
            using H3Client client = Visit(server.Port);
            long began = Stopwatch.GetTimestamp();
            ulong stream = head ? client.NewStream() : BeginsAContent(client, 1_000_000, 0);
            byte[] octets = head ? client.Headers(stream, H3Client.Request("GET", "/", ("x-long", new string('y', 100)))) : new byte[100];
            for (int i = 0; i < 4 * has / each && !client.Answered(stream); i++)
            {
                client.Write(stream, octets[i..(i + 1)]);
                client.Quic.Run(each);
            }

            H3Answer late = client.Await(stream, 20_000);
            long took = Since(began);
            Assert.Equal(408, late.Code);
            return took;
        });
    }

    // ---- answers ---------------------------------------------------------------------------------------------

    /// <summary>
    /// An answer over HTTP/3 has as long as what its client acknowledged since it was given takes at the rate, and for its next piece as long as that takes: 65,536 octets, or all that is left where that is less, and the grace at the least.
    /// </summary>
    /// <param name="connection">Whether the connection's window holds it back; else its stream's.</param>
    /// <param name="length">How long the answer is.</param>
    /// <param name="taken">How much of it the client let through at once, its head among that.</param>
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
    [Requirement("RFC9114-4.1.1-4#2")]
    public unsafe void WhatWasTakenOfAnAnswerOverHttp3EarnsItTime(bool connection, int length, int taken, int has)
    {
        Platform.RequireLinuxX64();
        foreach (bool lends in new[] { false, true })
        {
            using var server = Waiting(new() { AnswerRate = 100_000, AnswerGraceMs = 300 }, LentOver.Http3);
            TakesJust(has, () =>
            {
                using H3Client client = Visit(server.Port, c =>
                {
                    c->Params.InitialMaxData = connection ? (ulong)taken : 1 << 24;
                    c->Params.InitialMaxStreamDataBidiLocal = connection ? 1 << 22 : (ulong)taken;
                }, consumes: false);
                long began = Stopwatch.GetTimestamp();
                ulong stream = client.Send(H3Client.Request("GET", $"/{(lends ? "l" : "c")}/{length}"));
                H3Answer answer = client.Await(stream, 20_000);
                long took = Since(began);
                Assert.Equal(((ulong)H3Codes.RequestCancelled, false), (answer.Reset, answer.Fin));
                return took;
            });
        }
    }

    /// <summary>
    /// What a client took before an answer was given earns that one nothing, over HTTP/3 either: behind 300,000 octets that it read at once it has the time of a piece for the next one, which it leaves where it is.
    /// </summary>
    [Fact]
    public unsafe void WhatWasTakenBeforeEarnsAnAnswerOverHttp3Nothing()
    {
        Platform.RequireLinuxX64();
        const int before = 300_000;
        using var server = Waiting(new() { AnswerRate = 100_000, AnswerGraceMs = 300 }, LentOver.Http3);
        TakesJust(655, () =>
        {
            using H3Client client = Visit(server.Port, static c =>
            {
                c->Params.InitialMaxData = before + 500;                    // (the heads of both, and what the server's own streams say)
                c->Params.InitialMaxStreamDataBidiLocal = 1 << 22;
            }, consumes: false);
            Assert.Equal(before, client.Exchange(H3Client.Request("GET", $"/c/{before}")).Body.Length);
            client.Quic.Run(50);                                            // (and the server knows that it has them)
            long began = Stopwatch.GetTimestamp();
            H3Answer answer = client.Await(client.Send(H3Client.Request("GET", "/l/1000000")), 20_000);
            long took = Since(began);
            Assert.Equal((200, (ulong)H3Codes.RequestCancelled), (answer.Code, answer.Reset));
            return took;
        });
    }

    /// <summary>
    /// Whoever asks for many things at once over a slow line has the last one late, and is not slow for that: what its client takes of any counts for all of them. Sixty at once, at five times the pace, all come, though the last waits for more than twice the time that it would have for itself.
    /// </summary>
    [Fact]
    public unsafe void ManyAnswersOverHttp3AtOnceHaveTheTimeOfAll()
    {
        Platform.RequireLinuxX64();
        const int answers = 60, length = 5_000, step = 10_000;
        using var server = Waiting(new() { AnswerRate = 20_000, AnswerGraceMs = 1_000 }, LentOver.Http3);
        using H3Client client = Visit(server.Port, static c => c->Params.InitialMaxData = 5 * step, consumes: false);
        long began = Environment.TickCount64;
        ulong[] streams = [.. Enumerable.Range(0, answers).Select(i => client.Send(H3Client.Request("GET", $"/c/{length}/{i}")))];
        var consumed = new long[answers];
        while (!streams.All(client.Answered))
        {
            client.Quic.Run(100);
            long left = step;
            for (int i = 0; i < answers && left > 0; i++)
            {
                long now = Math.Min(left, client.Quic.Connection.DeliveredLength(streams[i]) - consumed[i]);
                if (now > 0)
                {
                    Assert.Equal(0, client.Quic.Connection.Consumed(streams[i], (ulong)now));
                    consumed[i] += now;
                    left -= now;
                }
            }
        }

        for (int i = 0; i < answers; i++)
        {
            Assert.Equal(Lent.Octets(length, i), client.Answer(streams[i]).Body);
        }

        Assert.True(Environment.TickCount64 - began > 2_000, "the last one waited for no longer than its own time");
    }

    /// <summary>
    /// A client that is far away always has something under way, and never much of it. It is not slow for that: each answer is judged by what was taken since it was given, and no time runs for all of them together. Here for three seconds, with never an instant at which everything was acknowledged, and
    /// a tenth of the pace.
    /// </summary>
    [Fact]
    public void WhoIsFarAwayIsNotSlow()
    {
        Platform.RequireLinuxX64();
        const int grace = 800, way = 250, each = 50, asks = 60;
        using var server = Waiting(new() { AnswerRate = 100_000, AnswerGraceMs = grace }, LentOver.Http3);
        using H3Client client = Visit(server.Port);
        var coming = new Queue<(long Sent, byte[] Octets)>();
        client.Quic.DropIncoming = datagram =>                              // (not dropped, but on its way for so long)
        {
            coming.Enqueue((Stopwatch.GetTimestamp(), datagram));
            return true;
        };
        var streams = new List<ulong>();
        for (int i = 0; i < asks; i++)
        {
            streams.Add(client.Send(H3Client.Request("GET", $"/c/500/{i}")));
            Goes(each, static () => false);
        }

        Goes(5_000, () => streams.All(client.Answered));
        for (int i = 0; i < asks; i++)
        {
            H3Answer answer = client.Answer(streams[i]);
            Assert.True(answer.Fin, $"answer {i} of {asks}: reset {answer.Reset:x}, {client.Closed}");
            Assert.Equal(Lent.Octets(500, i), answer.Body);
        }

        // Goes on for so long, or until something is so, and has what is on its way arrive when it is time.
        void Goes(int ms, Func<bool> until)
        {
            long began = Environment.TickCount64;
            client.Quic.Pump(() =>
            {
                while (coming.TryPeek(out (long Sent, byte[] Octets) first) && Stopwatch.GetElapsedTime(first.Sent).TotalMilliseconds >= way)
                {
                    client.Quic.Take(coming.Dequeue().Octets);
                }

                return until() || Environment.TickCount64 - began >= ms;
            }, ms + 5_000, "the time");
        }
    }

    /// <summary>
    /// An answer that waits at its own stream's window is held back by that stream's reader alone: whatever its client takes of others meanwhile earns it nothing, or one that is read would keep a hundred in the server's memory. Here it reads seven times the pace of them, one behind the other, and the one
    /// that it leaves has the time of its own octets. For how long the worker was held up before changes nothing of that.
    /// </summary>
    /// <param name="paced">Whether answers have a rate; else they are judged by windows, of 400 ms each, two of which are over when nothing came of it in one.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public unsafe void WhatIsTakenOfOthersEarnsAShutStreamNothing(bool paced)
    {
        Platform.RequireLinuxX64();
        const int its = 20_000, rate = 100_000, window = 400;
        using var server = Waiting(paced ? new() { HeadMs = Soon, AnswerRate = rate, AnswerGraceMs = 300 } : new() { HandshakeMs = 10_000, KeepAliveMs = 10_000, HeadMs = Soon }, LentOver.Http3, paced ? 0u : window, paced ? 0u : rate / 4);
        HoldUp(LentOver.Http3, server.Port, "/b/1500");
        TakesJust(paced ? 200 + 655 : 2 * window, () =>
        {
            using H3Client client = Visit(server.Port, static c =>
            {
                c->Params.InitialMaxData = 1 << 28;
                c->Params.InitialMaxStreamDataBidiLocal = its;
            }, consumes: false);
            long began = Stopwatch.GetTimestamp();
            ulong held = client.Send(H3Client.Request("GET", "/l/1000000"));
            while (client.ResetOf(held) is null)
            {
                Assert.True(Since(began) < 20_000, "it is kept");
                Assert.Equal(15_000, client.Exchange(H3Client.Request("GET", "/c/15000")).Body.Length);
                client.Quic.Run(20);
            }

            long took = Since(began);
            Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(held));
            return took;
        });
    }

    /// <summary>
    /// All the time for which an answer waits at its own stream's window counts, in however many spells: a reader that opens the window by a little now and then has what it took of that answer to show for it, and not each time the whole of its time anew. Here it takes the third part of what it would have to, and reads much else
    /// meanwhile.
    /// </summary>
    [Fact]
    public unsafe void TheSpellsOfAShutWindowCountTogether()
    {
        Platform.RequireLinuxX64();
        const int its = 20_000, step = its / 2, spell = 150, rate = 200_000, piece = 65_536, unknown = step * 1_000 / rate;
        using var server = Waiting(new() { HeadMs = Soon, AnswerRate = rate, AnswerGraceMs = 300 }, LentOver.Http3);
        TakesJust(0, () =>
        {
            using H3Client client = Visit(server.Port, static c =>
            {
                c->Params.InitialMaxData = 1 << 28;
                c->Params.InitialMaxStreamDataBidiLocal = its;
            }, consumes: false);
            long began = Stopwatch.GetTimestamp(), opened = began;
            ulong held = client.Send(H3Client.Request("GET", "/l/1000000"));
            int steps = 0;
            while (client.ResetOf(held) is null)
            {
                Assert.True(Since(began) < 20_000, "it is kept");
                Assert.Equal(15_000, client.Exchange(H3Client.Request("GET", "/c/15000")).Body.Length);
                client.Quic.Run(20);
                if (Stopwatch.GetElapsedTime(opened).TotalMilliseconds >= spell && client.ResetOf(held) is null)     // (it may have come since)
                {
                    Assert.Equal(0, client.Quic.Connection.Consumed(held, step));
                    opened = Stopwatch.GetTimestamp();
                    steps++;
                }
            }

            long took = Since(began);
            Assert.True(steps > 1, "its time was over before it opened the window");
            // (What came last may have been acknowledged when its time was over already: the server knew nothing of it.)
            return took - ((its + ((long)steps * step) + piece) * 1_000 / rate) + unknown;
        });
    }

    /// <summary>
    /// However long the program takes over an answer, its client has all of the time for it, from when it is there, though its stream has no room for a single octet of it: nobody who waits for the program could have opened a window for what had not come.
    /// </summary>
    /// <param name="by">Who answers: another thread, so that the connection hears nothing meanwhile, or the worker in the handler.</param>
    /// <param name="thinks">How long the program takes, ms. For another thread less than <paramref name="soonest"/>: each look at a connection tells its QUIC what time it is, and here nobody has before the answer comes.</param>
    /// <param name="soonest">When the connection is looked at first, ms, which is once the shortest of a request's times may be over.</param>
    [Theory]
    [InlineData(LentBy.Thread, 250, 300)]
    [InlineData(LentBy.Handler, 1_500, (int)Soon)]
    public unsafe void WhatTheProgramTookIsNoneOfTheClientsTime(LentBy by, int thinks, int soonest)
    {
        Platform.RequireLinuxX64();
        const int length = 100_000;
        long answered = 0;
        using var server = new LoanServer(LentOver.Http3, by, x =>
        {
            Pause.AtLeast(thinks);
            Volatile.Write(ref answered, Stopwatch.GetTimestamp());
            Assert.Equal(0, x.Respond(200, new byte[length]));
        }, edit: (ref ServerOptions options) => options.Times = new() { HeadMs = (uint)soonest, AnswerRate = 100_000, AnswerGraceMs = 300 });
        TakesJust(655, () =>
        {
            using H3Client client = Visit(server.Port, static c => c->Params.InitialMaxStreamDataBidiLocal = 0, consumes: false);
            ulong stream = client.Send(H3Client.Request("GET", "/"));
            client.Quic.Pump(() => client.ResetOf(stream) is not null, 20_000, "the reset of an answer that has no room");
            return Since(Volatile.Read(ref answered));
        });
    }

    /// <summary>Each window stands for itself over HTTP/3 as well: who gives, or takes, much in the first one and nothing in the second is cut when that one is over.</summary>
    /// <param name="what">What it is that stops: a request's content, or an answer that a window of QUIC's flow control holds back.</param>
    [Theory]
    [InlineData("content")]
    [InlineData("answer at its stream's window")]
    [InlineData("answer at its connection's window")]
    public unsafe void EachWindowOverHttp3StandsForItself(string what)
    {
        Platform.RequireLinuxX64();
        const int window = 500, much = 50_000;
        using var server = Waiting(new() { HandshakeMs = 10_000, KeepAliveMs = 10_000, HeadMs = Soon }, LentOver.Http3, window, 1_000);
        HoldUp(LentOver.Http3, server.Port, "/b/1500");
        TakesJust(2 * window, () =>
        {
            using H3Client client = Visit(server.Port, c =>
            {
                c->Params.InitialMaxStreamDataBidiLocal = what == "answer at its stream's window" ? much : 1u << 22;
                c->Params.InitialMaxData = what == "answer at its connection's window" ? much : 1u << 24;
            }, consumes: false);
            long began = Stopwatch.GetTimestamp();
            H3Answer answer = client.Await(what == "content" ? BeginsAContent(client, 1_000_000, much) : client.Send(H3Client.Request("GET", "/l/200000")), 20_000);
            long took = Since(began);
            Assert.Equal(what == "content" ? (408, null) : (200, (ulong)H3Codes.RequestCancelled), (answer.Code, answer.Reset));
            return took;
        });
    }

    /// <summary>
    /// For how long the worker was held up in an answer's first window goes off the time for which its stream's window was shut, once: neither does that window end sooner for it nor the next one later. So a client that takes 50,000 octets, and then nothing more of it, has two windows and the time of the hold-up, whatever
    /// else it reads behind that.
    /// </summary>
    /// <remarks>It is the core that counts for how long a stream was shut, by the machine's clock, and it knows of no worker.</remarks>
    [Fact]
    public unsafe void AHoldUpGoesOffAShutWindowsTimeOnce()
    {
        Platform.RequireLinuxX64();
        const int window = 500, much = 50_000;
        TakesJust(2 * window, () =>
        {
            using var server = new Creditor(LentOver.Http3, new() { HandshakeMs = 10_000, KeepAliveMs = 10_000, HeadMs = Soon }, Debtor.LargeOver(LentOver.Http3), window, 1_000);
            using H3Client client = Visit(server.Port, static c => c->Params.InitialMaxStreamDataBidiLocal = much, consumes: false);
            long from = Environment.TickCount64, began = Stopwatch.GetTimestamp();
            ulong stream = client.Send(H3Client.Request("GET", "/large"));
            client.Quic.Pump(() => client.Quic.Connection.DeliveredLength(stream) == much, 20_000, "the octets that the stream's window lets through");
            client.Quic.Run(20);                                            // (and the server knows that it has them)
            HoldUp(LentOver.Http3, server.Port);
            while (client.ResetOf(stream) is null)
            {
                Assert.True(Since(began) < 20_000, "it is kept");
                Assert.Equal("0", client.Exchange(H3Client.Request("GET", "/")).Text);
                client.Quic.Run(20);                                        // (each keeps one of this client's 128 places for a stream, for it consumes nothing)
            }

            long took = Since(began);
            Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(stream));
            return took - Math.Max(0, server.HeldUp(from, from + took) - 64);
        });
    }

    /// <summary>A pushed answer that nobody takes is not kept either: its promise is taken back (RFC 9114 7.2.3), and its stream is reset. The page that it came with has arrived meanwhile.</summary>
    [Fact]
    [Requirement("RFC9114-7.2.3-3")]
    public unsafe void APushThatNobodyTakesIsTakenBack()
    {
        Platform.RequireLinuxX64();
        const int its = 20_000;
        using var pushed = new Lent(1_000_000);
        using (var server = new LoanServer(LentOver.Http3, LentBy.Handler, x =>
        {
            Assert.Equal(0, pushed.Answer(x.Push("GET", "/pushed")!.Pointer));
            Assert.Equal(0, x.Respond(200, "the page"));
        }, edit: static (ref ServerOptions options) => options.Times = new() { AnswerRate = 100_000, AnswerGraceMs = 300 }))
        {
            using H3Client client = Visit(server.Port, static c =>
            {
                c->Params.InitialMaxStreamsUni = 64;
                c->Params.InitialMaxStreamDataUni = its;
            }, consumes: false);
            client.AllowPushes(9);
            client.AwaitControlTaken();
            long began = Stopwatch.GetTimestamp();
            Assert.Equal("the page", client.Exchange(H3Client.Request("GET", "/")).Text);
            client.Quic.Pump(() => client.ServerCancels().Count > 0 && client.PushStreams().TryGetValue(0, out ulong stream) && client.ResetOf(stream) is not null, 20_000, "that the push is taken back");
            Assert.True(Since(began) >= 200 + 655, $"{Since(began)} ms");
            Assert.Equal([0UL], client.ServerCancels());
            Assert.Equal((ulong)H3Codes.RequestCancelled, client.ResetOf(client.PushStreams()[0]));
            client.Quic.Pump(() => pushed.Done != 0, 10_000, "done()");
        }

        pushed.AssertOver();
    }

    // ---- connections -----------------------------------------------------------------------------------------

    /// <summary>A unidirectional stream that does not say what it is for, whenever it comes, has the time of a head for that, and then it is not read any more (RFC 9114 6.2); the connection goes on, and so do the streams that said it. Where a head has no limit neither has this. (The program held the worker up before, which is nobody's time.)</summary>
    /// <param name="limited">Whether a head has a time.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AStreamThatDoesNotSayWhatItIsIsNotKept(bool limited)
    {
        Platform.RequireLinuxX64();
        const int head = 400;
        using var server = new Creditor(LentOver.Http3, new() { KeepAliveMs = None, HeadMs = limited ? head : None, BodyRate = Nobodys, BodyGraceMs = Soon, AnswerRate = None });
        HoldUp(LentOver.Http3, server.Port);
        TakesJust(head, () =>
        {
            using H3Client client = Visit(server.Port);
            client.Quic.Run(3 * head / 2);                                  // (for so long there was nothing to look at)
            long began = Stopwatch.GetTimestamp();
            ulong[] silent = [client.OpenUni([0x40]), client.OpenUni([0x80, 0, 0])];        // (the beginnings of types of two and four octets)
            if (!limited)
            {
                client.Quic.Run(3 * head);
                Assert.All(silent, stream => Assert.Null(client.Answer(stream).Stopped));
            }
            else
            {
                client.Quic.Pump(() => silent.All(stream => client.Answer(stream).Stopped is not null), 20_000, "STOP_SENDING");
                Assert.All(silent, stream => Assert.Equal((ulong)H3Codes.StreamCreationError, client.Answer(stream).Stopped));
            }

            long took = Since(began);
            Assert.Equal("0", client.Exchange(H3Client.Request("GET", "/")).Text);
            Assert.Null(client.Answer(client.Control!.Value).Stopped);
            Assert.Null(client.Closed);
            return limited ? took : head;
        });
    }

    /// <summary>The next request over HTTP/3 has all of its time behind an answer that was long on its way, and behind a handshake that was: what is waited for then begins with their end.</summary>
    /// <param name="answer">Whether it is an answer that took long; else the handshake.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WhatTookLongBeforeIsNotAnIdleClientsTime(bool answer)
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 500;
        using var server = new Creditor(LentOver.Http3, new() { HandshakeMs = 10_000, KeepAliveMs = keepAlive, AnswerRate = None }, Debtor.LargeOver(LentOver.Http3));
        TakesJust(keepAlive, () =>
        {
            using var client = new H3Client(server.Port);
            if (!answer)
            {
                client.Quic.Flush();
                Pause.AtLeast(2 * keepAlive);
            }

            long began = Stopwatch.GetTimestamp();
            Assert.True(client.Connect());
            if (answer)
            {
                ulong stream = client.Send(H3Client.Request("GET", "/large"));
                client.Quic.Flush();
                Pause.AtLeast(2 * keepAlive);
                began = Stopwatch.GetTimestamp();
                Assert.True(client.Await(stream, 20_000).Fin);
            }

            Assert.Equal((ulong)H3Codes.NoError, client.AwaitClose(20_000).A);
            return Since(began);
        });
    }

    /// <summary>
    /// An idle client is told that its connection ends before it does (GOAWAY), and the server waits for it to know: two seconds, where it says nothing. As soon as it acknowledges that, the connection closes. That the server looks at it meanwhile changes nothing of it: here a stream that
    /// never says what it is has its time in between.
    /// </summary>
    /// <param name="hears">Whether it does.</param>
    /// <param name="has">How long it has in all until its connection is closed, ms.</param>
    [Theory]
    [InlineData(true, 400)]
    [InlineData(false, 400 + 2_000)]
    [Requirement("RFC9114-5.2-6")]
    public void AnIdleClientIsToldFirst(bool hears, int has)
    {
        Platform.RequireLinuxX64();
        using var server = new Creditor(LentOver.Http3, new() { KeepAliveMs = 400, HeadMs = 1_000 });
        TakesJust(has, () =>
        {
            long began = Stopwatch.GetTimestamp();
            using H3Client client = Visit(server.Port);
            client.OpenUni([0x40]);                                         // (the beginning of a type of two octets)
            client.Quic.Run(50);                                            // (its SETTINGS and the server's)
            if (hears)
            {
                client.Quic.Pump(() => client.Closed is not null, 20_000, "the connection's end");
            }
            else
            {
                client.Quic.TakeUntil(() => client.Closed is not null, 20_000, "the connection's end");     // (which acknowledges nothing)
            }

            long took = Since(began);
            Assert.Equal(0UL, client.ServerControl().Events.Single(static e => e.Event == H3.EventFrame && e.Type == H3.Goaway).Value);
            Assert.Equal((ulong)H3Codes.NoError, client.Closed!.A);
            Assert.NotEqual(0u, client.Closed.Flags & QuicApi.EfApplication);
            return took;
        });
    }

    /// <summary>
    /// A GOAWAY says which requests the server will still take, and one of them may come behind it: on a stream below the one that it names, which the client had opened and not used. It is served, and then the connection closes.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-5.2-2#1")]
    public void WhatTheGoawayLetsThroughIsServed()
    {
        Platform.RequireLinuxX64();
        using var server = new Creditor(LentOver.Http3, new() { KeepAliveMs = 400 });
        using H3Client client = Visit(server.Port);
        ulong first = client.NewStream(), second = client.NewStream();
        client.Write(second, client.Headers(second, H3Client.Request("GET", "/")), fin: true);
        Assert.Equal("0", client.Await(second).Text);
        client.AwaitSettings();
        client.Quic.Run(50);                                                // (the answer's acknowledgment)
        client.Quic.TakeUntil(() => client.ServerControl().Events.Any(static e => e.Event == H3.EventFrame && e.Type == H3.Goaway), 20_000, "the GOAWAY");
        Assert.Equal(second + 4, client.ServerControl().Events.Single(static e => e.Event == H3.EventFrame && e.Type == H3.Goaway).Value);
        client.Write(first, client.Headers(first, H3Client.Request("GET", "/")), fin: true);
        Assert.Equal("0", client.Await(first).Text);
        Assert.Equal((ulong)H3Codes.NoError, client.AwaitClose().A);
    }

    /// <summary>A stop has a time of its own for an idle client, whatever the others are: that one is told (GOAWAY), and has the stop's five seconds to let the server know that it knows, though it may be looked at long before.</summary>
    [Fact]
    public void AStopGivesASilentClientItsGrace()
    {
        Platform.RequireLinuxX64();
        long began;
        H3Client client;
        using (var server = new Creditor(LentOver.Http3, new() { HeadMs = Soon }))
        {
            client = Visit(server.Port);
            Assert.Equal("0", client.Exchange(H3Client.Request("GET", "/")).Text);
            client.Quic.Run(50);                                            // (the answer's acknowledgment; from here on it says nothing)
            began = Environment.TickCount64;
        }

        using (client)
        {
            Assert.True(Environment.TickCount64 - began >= 5_000, $"the stop took {Environment.TickCount64 - began} ms");
        }
    }

    /// <summary>hq-interop, which the interop runner speaks, has the one time of these: an idle client's. While a request of its is under way it does not idle. Nor is a time its own for which the program had the worker before.</summary>
    [Fact]
    public void AnIdleClientOfHqInteropIsClosedToo()
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 400;
        using var quic = new QuicServerConfig();
        TestServer.OptionsEdit options = quic.Options();
        long answered = 0;
        using var server = new TestServer(x =>
        {
            if (x.Target == "/busy")
            {
                Pause.AtLeast(300);
                x.Respond(200, "busy");
                return;
            }

            Assert.Equal(0, x.Defer());
            _ = OwnThread.Run(() =>
            {
                Pause.AtLeast(3 * keepAlive);
                Volatile.Write(ref answered, Stopwatch.GetTimestamp());
                x.Respond(200, "late");
            });
        }, workers: 1, edit: (ref ServerOptions o) =>
        {
            options(ref o);
            o.Times = new() { KeepAliveMs = keepAlive, HeadMs = 100, AnswerRate = Nobodys, AnswerGraceMs = 100 };
        });
        using QuicWorld world = QuicServerTests.HqWorld();
        using (var busy = new QuicUdpClient(world, server.Port))
        {
            Assert.True(busy.Connect());
            Assert.Equal("busy"u8.ToArray(), busy.Get("/busy").Body);
        }

        TakesJust(keepAlive, () =>
        {
            using var client = new QuicUdpClient(world, server.Port);
            Assert.True(client.Connect());
            Assert.Equal("late"u8.ToArray(), client.Get("/").Body);
            client.Pump(() => client.Closed is not null, 20_000, "the connection's end");
            Assert.Equal((0UL, 0u), (client.Closed!.A, client.Closed.Flags & QuicApi.EfApplication));
            return Since(Volatile.Read(ref answered));
        });
    }
}
