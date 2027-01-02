using System.Diagnostics;

namespace HttpAsm.Tests;

/// <summary>What a program waits for with an exchange (httpasm_exchange_watch), and how it ends one that it cannot finish (httpasm_exchange_abort).</summary>
public sealed partial class PartsTests
{
    /// <summary>The events.</summary>
    private const uint Room = ExchangeEvents.Room, Gone = ExchangeEvents.Gone, Failed = ExchangeEvents.Failed;

    /// <summary>How much of an answer waits now: what a part says that brings nothing, and has no word to say.</summary>
    /// <param name="x">The exchange, its answer begun.</param>
    /// <returns>The octets, or the library's negative error.</returns>
    private static long Waits(Exchange x) => x.Part(0);

    /// <summary>Gives parts until the client, which reads nothing, holds the answer back: what waits does not become less any more.</summary>
    /// <param name="x">The exchange, its answer begun.</param>
    /// <param name="given">The parts that were given, in order.</param>
    /// <param name="least">How much has to wait.</param>
    /// <returns>How much does.</returns>
    private static long FillsUp(Exchange x, List<byte[]> given, int least = 300_000)
    {
        for (long waits = 0, still = -1; ; still = waits)
        {
            while (Waits(x) < least)
            {
                given.Add(Lent.Octets(65_536 + given.Count, given.Count));
                Assert.True(x.Part(0, given[^1]) > 0);
            }

            Pause.AtLeast(100);
            waits = Waits(x);
            if (waits == still && waits >= least)
            {
                return waits;
            }
        }
    }

    /// <summary>
    /// The server takes what it is given and says how much of it waits; a program that has enough there asks for room, and hears of it once, when there is as much as it said: not before, and not again. What it hears of may be so already, and then it is told at once.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void HearsOnceThatThereIsRoom(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Assert.Equal(Room, server.Watch(x, Room, 0, 1));                    // (nothing waits before the answer has begun)
        _ = Give(x, Begin);
        List<byte[]> given = [];
        long waits = FillsUp(x, given);
        Assert.Equal(Room, server.Watch(x, Room, (int)waits, 2));           // that much room there is
        Assert.Equal(0u, server.Watch(x, Room, (int)waits - 1, 3));
        Assert.True(server.HearsNothingFor(150), "room, though the client took nothing");
        int all = given.Sum(part => part.Length);
        client.UntilHas(answer, all);
        Assert.Equal(3, server.Hears());
        Assert.InRange(Waits(x), 0, waits - 1);
        Assert.True(SpinWait.SpinUntil(() => Waits(x) == 0, 10_000), $"{Waits(x)} octets wait, and the client has all");
        Assert.Equal(Room, server.Watch(x, Room, 0, 4));
        Assert.True(server.HearsNothingFor(50), "room that was told already");
        _ = Give(x, End);
        client.UntilOver(answer);
        Assert.Equal((all, PartsEnd.Whole), (answer.Length, answer.End));
        Assert.Equal([.. given.SelectMany(part => part)], answer.Content.ToArray());
        Assert.True(server.HearsNothingFor(50), "an event behind the end");
        GoesOn(server, client);
    }

    /// <summary>
    /// A program that asks for room again each time that it hears of it, and gives the next part then, sends an answer of any length with no more than that in the server's hands.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task HoldsNoMoreThanItCaresTo(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int parts = 100, size = 50_000, room = 2 * size;
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect(receiveBuffer: 16_384);
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Task giving = OwnThread.Run(() =>
        {
            _ = Give(x, Begin);
            for (int i = 0; i < parts; i++)
            {
                server.WaitFor(x, Room, room);
                long waits = x.Part(0, Lent.Octets(size, i));
                Assert.InRange(waits, size, room + size + 1_000);           // (and what frames it)
            }

            _ = Give(x, End);
        });
        client.UntilOver(answer);
        await giving.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Equal((parts * size, PartsEnd.Whole), (answer.Length, answer.End));
        Assert.Equal([.. Enumerable.Range(0, parts).SelectMany(i => Lent.Octets(size, i))], answer.Content.ToArray());
    }

    /// <summary>
    /// Who asks whether its client is still there hears once when it is not, whatever stage the answer is in: not begun, begun, or with octets that wait, for which there is room from then on. Every part that is given behind that is refused (-EPIPE), and the end is taken all the same, with whatever it
    /// brings: the exchange is the program's until it says so, and the server waits for that.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void HearsThatItsClientIsGone(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        for (int stage = 0; stage < 6; stage++)
        {
            using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            if (stage > 1)
            {
                _ = Give(x, Begin, "begun");
                client.UntilHas(answer, 5);
            }

            if (stage > 3)
            {
                _ = FillsUp(x, []);
            }

            Assert.Equal(0u, server.Watch(x, stage > 3 ? Gone | Room : Gone, 1, stage + 1));
            Assert.True(server.HearsNothingFor(30), "gone, and it is there");
            client.Abort();
            Assert.Equal(stage + 1, server.Hears());
            Assert.Equal(Gone | Room, server.Watch(x, Gone | Room, 0, 99));
            Assert.Equal(Gone, server.Watch(x, Gone, 0, 99));
            Assert.Equal(stage > 1 ? Epipe : 0, stage > 1 ? x.Part(0, Octets("for nobody")) : 0);
            switch (stage)
            {
                case 0:
                    Assert.Equal(0, x.Respond(200, "a whole one, for nobody"));
                    break;
                case 1:
                    Assert.InRange(x.Part(Begin, Octets("begun for nobody")), 0, 300);
                    Assert.Equal(0, x.Part(End, Octets("and ended")));
                    break;
                case 2 or 4:
                    Assert.Equal(0, x.Part(End, Octets("taken, for nobody")));
                    break;
                default:
                    Assert.Equal(0, x.Abort(0));
                    break;
            }

            Assert.True(server.HearsNothingFor(30), "a second word on it");
        }

        // Nothing is left that a stop would have to wait for.
        long began = Stopwatch.GetTimestamp();
        server.Stop();
        Assert.True(Stopwatch.GetElapsedTime(began).TotalMilliseconds < 3_000, "the stop waited for a client that is gone");
    }

    /// <summary>A client that hangs up without a reset is found out by the next part that it does not take: that one is given still, and the one behind it is refused.</summary>
    /// <param name="over">The version, over TCP.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void FindsOutByItsPartsThatTheClientHungUp(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        _ = Give(x, Begin, "begun");
        client.UntilHas(answer, 5);
        _ = server.Watch(x, Gone, 0, 7);
        client.Dispose();
        for (int i = 0; i < 1_000 && x.Part(0, Octets("is anybody there?")) != Epipe; i++)
        {
            Pause.AtLeast(10);
        }

        Assert.Equal(7, server.Hears());
        Assert.Equal(0, x.Part(End));
    }

    /// <summary>A client that ends its own sending is no client gone: it has asked for all that it wants, and its answer still comes, in parts as well.</summary>
    /// <param name="over">The version: TLS ends with its connection.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    public void AnswersAClientThatOnlyListens(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        _ = Give(x, Begin, "one ");
        client.One!.ShutdownSend();
        Assert.Equal(0u, server.Watch(x, Gone, 0, 1));
        client.UntilHas(answer, 4);
        Assert.True(server.HearsNothingFor(100), "gone, and it listens");
        _ = Give(x, 0, "two ");
        client.UntilHas(answer, 8);
        _ = Give(x, End, "three");
        client.UntilOver(answer);
        Assert.Equal(("one two three", PartsEnd.Whole), (answer.Text, answer.End));
        Assert.True(client.One!.Ended(), "the connection goes on, and its client does not");
    }

    /// <summary>Nobody hears of an exchange any more once the last word is said, whatever was asked for: not as the client goes, and not that there is room.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void HearsNothingBehindTheLastWord(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        foreach (int way in (int[])[0, 1, 2, 3])
        {
            using PartsClient client = server.Connect();
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            Assert.Equal(0u, server.Watch(x, Gone, 0, way + 1));
            switch (way)
            {
                case 0:
                    _ = Give(x, Begin | End, "all");
                    break;
                case 1:
                    _ = Give(x, Begin, "al");
                    _ = Give(x, End, "l");
                    break;
                case 2:
                    Assert.Equal(0, x.Respond(200, "all"));
                    break;
                default:
                    Assert.Equal(0, x.Refuse(503));
                    break;
            }

            client.UntilOver(answer);
            Assert.Equal(way < 3 ? "all" : IsOne(over) ? "Service Unavailable" : "", answer.Text);
            client.Abort();
            Assert.True(server.HearsNothingFor(60), $"an event behind the last word, by way {way}");
        }
    }

    /// <summary>
    /// What cannot be told is not taken: an event that this library does not know, no exchange at all, and any event where a handler gets the requests and nobody is there to hear of them. The ring brings them itself, and a server that has both is not made.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void TakesNoQuestionThatNobodyCouldAnswer(LentOver over)
    {
        Platform.RequireLinuxX64();
        using (var deaf = new LoanServer(over, LentBy.Handler, x =>
        {
            uint said = x.Watch(Gone), with = x.Watch(Room, 100);
            Assert.Equal(0, x.Defer());
            Assert.Equal((Failed, Failed, Failed), (said, with, x.Watch(Gone | Room)));
            Assert.Equal(0u, x.Watch(0));                                   // (a look needs nobody to tell)
            _ = Give(x, Begin | End, "answered");
        }))
        {
            using var client = new PartsClient(over, deaf.Port);
            Assert.Equal("answered", client.UntilOver(client.Ask("/")).Text);
        }

        using var server = new PartsServer(over);
        using PartsClient other = server.Connect();
        PartsAnswer answer = other.Ask("/");
        Exchange y = server.Next();
        Assert.Equal(Failed, Native.ExchangeWatch(0, Gone, 0, 0));
        Assert.Equal(Failed, y.Watch(8));
        Assert.Equal(Failed, y.Watch(Gone | Failed));
        Assert.Equal(0u, y.Watch(0));                                       // (who asks for nothing is told nothing)
        _ = Give(y, Begin | End, "answered");
        Assert.Equal("answered", other.UntilOver(answer).Text);
    }

    /// <summary>
    /// An answer that fails behind its head has no status left to say so: it breaks off, and the client sees that it is not whole. With 0 it has all that went before; the framing's end is missing, and over HTTP/1.1 the connection's end is there instead.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="length">The length that the head says, or the largest number: none.</param>
    [Theory]
    [InlineData(LentOver.Http1, AnswerPart.Unknown)]
    [InlineData(LentOver.Http1, 1_000ul)]
    [InlineData(LentOver.Http1Tls, AnswerPart.Unknown)]
    [InlineData(LentOver.Http1Tls, 1_000ul)]
    public void BreaksOffBehindWhatItGave(LentOver over, ulong length)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Assert.True(x.Part(Begin, Octets("one "), length: length) >= 0);
        _ = Give(x, 0, "two");
        Assert.Equal(0, x.Abort(0));
        Assert.Equal((Einval, (long)Einval, (long)Einval, Einval), (x.Abort(0), x.Part(0, Octets("more")), x.Part(End), x.Respond(500)));
        client.UntilOver(answer);
        Assert.Equal((200, "one two", PartsEnd.Cut), (answer.Status, answer.Text, answer.End));
    }

    /// <summary>
    /// A code that the version has no room for is refused before anything happens, and the largest one that it has arrives as it is: HTTP/2's have 32 bits (RFC 9113 6.4), QUIC's 62 (RFC 9000 16). HTTP/1.1 sends none, so any number but 0 is a reset there.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="largest">The largest code.</param>
    [Theory]
    [InlineData(LentOver.Http1, ulong.MaxValue)]
    [InlineData(LentOver.Http2, uint.MaxValue)]
    [InlineData(LentOver.Http3, (1ul << 62) - 1)]
    public void BreaksOffWithTheCodesOfItsVersion(LentOver over, ulong largest)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        if (largest != ulong.MaxValue)
        {
            Assert.Equal((Einval, Einval), (x.Abort(largest + 1), x.Abort(ulong.MaxValue)));
        }

        Assert.Equal(0, x.Abort(largest));
        client.UntilOver(answer);
        Assert.Equal((PartsEnd.Reset, IsOne(over) ? 0 : largest), (answer.End, answer.Code));
    }

    /// <summary>
    /// (RFC 9112 9.8) Over TLS close_notify says that the connection ends in order, and where nothing else has said how long the content is, that it is whole. So behind such an answer that broke off, or that the end of a stop's grace has cut, an error's alert goes in its place. An answer with a
    /// length, or in chunks, says itself that it is not whole, and before a reset nobody says anything.
    /// </summary>
    /// <param name="how">What becomes of the answer.</param>
    /// <param name="framed">Whether its head says where it ends.</param>
    /// <param name="closes">Whether close_notify comes.</param>
    /// <param name="alert">The alert that does; 0: none.</param>
    /// <param name="reset">Whether the connection ends by a reset.</param>
    [Theory]
    [InlineData("ends", false, true, 0u, false)]
    [InlineData("breaks off", false, false, 80u, false)]
    [InlineData("breaks off", true, true, 0u, false)]
    [InlineData("breaks off at once", false, false, 0u, true)]
    [InlineData("breaks off at once", true, false, 0u, true)]
    [InlineData("is cut by the stop", false, false, 80u, false)]
    [InlineData("is cut by the stop", true, true, 0u, false)]
    [Requirement("RFC9846-6.1-4", "RFC9112-9.8-10#1")]
    public void SaysWhetherTheEndIsInOrder(string how, bool framed, bool closes, uint alert, bool reset)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(LentOver.Http1Tls);
        using var wire = new HttpsWire(server.Port, ["http/1.1"]);
        Assert.True(wire.Handshake());
        Assert.True(wire.Write(framed ? "GET / HTTP/1.1\r\nHost: t\r\n\r\n" : "GET / HTTP/1.0\r\n\r\n") > 0);
        Exchange x = server.Next();
        _ = Give(x, Begin, "what there is");
        string body = framed ? "\r\n\r\nd\r\nwhat there is\r\n" : "\r\n\r\nwhat there is";
        Assert.True(wire.Pump(w => w.Text.EndsWith(body, StringComparison.Ordinal)), wire.Text);
        Assert.DoesNotContain("Content-Length", wire.Text, StringComparison.OrdinalIgnoreCase);
        switch (how)
        {
            case "ends":
                _ = Give(x, End);
                break;
            case "breaks off":
                Assert.Equal(0, x.Abort(0));
                break;
            case "breaks off at once":
                Assert.Equal(0, x.Abort(2));
                break;
            default:
                server.Stop();
                Assert.Equal(0, x.Abort(0));            // (nobody hears of it. But until its program lets go of it the server may not be destroyed)
                break;
        }

        Assert.True(wire.PumpToEnd(), "the connection goes on");
        Assert.Equal((closes, alert, reset), (wire.PeerClosed, wire.Alert ?? 0, wire.Reset));
        Assert.EndsWith(body, wire.Text, StringComparison.Ordinal);
    }

    /// <summary>
    /// With any other code it breaks off at once: the client is told by a reset, and what had not left does not leave any more. Nothing has to have gone before. Over HTTP/1.1 that is the connection's reset; else the stream's, with that code, and the connection's other requests go on.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="begun">Whether the answer was begun.</param>
    [Theory]
    [MemberData(nameof(VersionsTwice))]
    public void BreaksOffAtOnce(LentOver over, bool begun)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        int given = 0;
        if (begun)
        {
            _ = Give(x, Begin, "begun");
            client.UntilHas(answer, 5);
            List<byte[]> parts = [];
            _ = FillsUp(x, parts);
            given = 5 + parts.Sum(part => part.Length);
        }

        Assert.Equal(0, x.Abort(2));
        client.UntilOver(answer);
        Assert.Equal((begun ? 200 : 0, PartsEnd.Reset, IsOne(over) ? 0ul : 2), (answer.Status, answer.End, answer.Code));
        Assert.True(begun ? answer.Length < given : answer.Length == 0, $"{answer.Length} octets of {given}");
        if (!IsOne(over))
        {
            GoesOn(server, client);
        }
    }

    /// <summary>
    /// Over HTTP/2 and HTTP/3 a client may want no more of one answer, and go on with the others: its program hears that this client is gone, for what it gives reaches nobody, and everything else of the connection stays as it is.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void HearsThatNobodyWantsTheRest(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        if (IsOne(over))
        {
            return;                                                         // (HTTP/1.1 has no word for that)
        }

        using var lent = new Lent(1 << 20, 1);
        using (var server = new PartsServer(over, by))
        {
            using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
            for (int stage = 0; stage < 4; stage++)
            {
                PartsAnswer answer = client.Ask("/0"), other = client.Ask("/1");
                Exchange x = server.Next(), y = server.Next();
                (x, y) = Number(x) == 0 ? (x, y) : (y, x);
                if (stage > 0)
                {
                    _ = Give(x, Begin, "begun");
                    client.UntilHas(answer, 5);
                }

                if (stage > 1)
                {
                    Assert.True(stage > 2 ? FillsUp(x, []) > 0 : lent.Part(x.Pointer, 0) > 0);
                }

                _ = Give(y, Begin, "the other");
                Assert.Equal(0u, server.Watch(x, stage > 1 ? Gone | Room : Gone, 0, stage + 1));
                client.Cancel(answer);
                Assert.Equal(stage + 1, server.Hears());
                Assert.Equal(Gone | Room, server.Watch(x, Gone | Room, 0, 99));
                if (stage > 0)
                {
                    Assert.Equal(Epipe, x.Part(0, Octets("for nobody")));
                }

                Assert.Equal(0, stage % 2 == 0 ? x.Abort(8) : (int)x.Part(End, Octets("taken")));
                _ = Give(y, End, " goes on");
                client.Until(() => other.End != PartsEnd.None, "the other answer");
                Assert.Equal(("the other goes on", PartsEnd.Whole), (other.Text, other.End));
                GoesOn(server, client);
            }
        }

        lent.AssertOver();
    }

    /// <summary>Every version, with a yes and a no.</summary>
    public static TheoryData<LentOver, bool> VersionsTwice
    {
        get
        {
            var rows = new TheoryData<LentOver, bool>();
            foreach (LentOver over in Versions.Select(row => row.Data))
            {
                rows.Add(over, false);
                rows.Add(over, true);
            }

            return rows;
        }
    }

    /// <summary>Nothing of an answer went before its exchange is broken off: over HTTP/1.1 the connection ends without a word.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    public void BreaksOffBeforeItBegan(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Assert.Equal(Einval, Native.ExchangeAbort(0, 0));
        Assert.Equal(0, x.Abort(0));
        client.UntilOver(answer);
        Assert.Equal((0, 0, PartsEnd.Cut), (answer.Status, answer.Length, answer.End));
    }

    /// <summary>
    /// A handler may give its parts on the worker itself, as many as it has, and go on in the events: each gives the next part once the one before it has left. Nobody else is needed.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void NeedsNoThreadOfItsOwn(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int parts = 50;
        LoanServer? server = null;
        Exchange? x = null;
        int given = 0;

        void GoOn()
        {
            // (Room may be there at once, for what was given has left by the time it is asked.)
            do
            {
                _ = Give(x!, given + 1 == parts ? End : 0, $"{given}.");
            }
            while (++given < parts && server!.Watch(x!, Room) == Room);
        }

        using var made = new LoanServer(over, LentBy.Handler, y =>
        {
            x = y;
            given = 0;
            Assert.Equal(0, y.Defer());
            _ = Give(y, Begin);
            GoOn();
        }, hears: _ => GoOn());
        server = made;
        using var client = new PartsClient(over, made.Port);
        for (int round = 0; round < 3; round++)
        {
            PartsAnswer answer = client.UntilOver(client.Ask("/"));
            Assert.Equal((200, string.Concat(Enumerable.Range(0, parts).Select(i => $"{i}.")), PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
        }
    }
}
