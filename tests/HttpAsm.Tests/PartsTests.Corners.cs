using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>Where answers in parts meet what else there is: promises, goodbyes, broken records, rings that are full, settings that leave them little room, time limits, and a program that holds its own worker up.</summary>
public sealed partial class PartsTests
{
    /// <summary>-ECANCELED: the server has stopped, and the ring is empty.</summary>
    private const int Ecanceled = -125;

    /// <summary>HTTP/2 and HTTP/3, each with both ways in which a program gets requests and events.</summary>
    public static TheoryData<LentOver, LentBy> WaysOfStreams => Each(static (over, _) => !IsOne(over));

    /// <summary>HTTP/2 and HTTP/3, with a yes and a no.</summary>
    public static TheoryData<LentOver, bool> StreamsTwice
    {
        get
        {
            var rows = new TheoryData<LentOver, bool>();
            foreach (LentOver over in (LentOver[])[LentOver.Http2, LentOver.Http2Tls, LentOver.Http3])
            {
                rows.Add(over, false);
                rows.Add(over, true);
            }

            return rows;
        }
    }

    /// <summary>HTTP/0.9 over QUIC has no head that could go before the rest, and no word for an answer that breaks off: parts, events and aborts are refused there, and the exchange is answered whole as ever.</summary>
    [Fact]
    public void LeavesHqInteropToWholeAnswers()
    {
        Platform.RequireLinuxX64();
        var said = new ConcurrentQueue<long>();
        using var quic = new QuicServerConfig();
        TestServer.OptionsEdit udp = quic.Options();
        using var server = new TestServer(x =>
        {
            said.Enqueue(x.Defer());
            said.Enqueue(x.Watch(Gone | Room));
            said.Enqueue(x.Watch(0));
            said.Enqueue(x.Part(Begin, Octets("a part")));
            said.Enqueue(x.Part(Begin | End, Octets("a whole one")));
            said.Enqueue(x.Abort(0));
            said.Enqueue(x.Abort(2));
            said.Enqueue(x.Respond(200, "whole"));
        }, workers: 1, edit: (ref ServerOptions options) =>
        {
            udp(ref options);
            options.Event = DeliveryServer.NoHandler;                       // (so that it is not for want of one that nobody can be told)
        });
        using QuicWorld world = QuicServerTests.HqWorld();
        using var client = new QuicUdpClient(world, server.Port);
        Assert.True(client.Connect());
        (byte[] body, bool fin, ulong? reset) = client.Get("/");
        Assert.Equal(("whole", true, null), (Encoding.ASCII.GetString(body), fin, reset));
        Assert.Equal((long[])[0, Failed, Failed, Einval, Einval, Einval, Einval, 0], said);
    }

    /// <summary>A ring brings events itself, among the requests. A server with a ring and an event function beside it is not made: its program would wait for them at one of the two, and it could be the wrong one.</summary>
    [Fact]
    public unsafe void TakesNoEventFunctionBesideARing()
    {
        Platform.RequireLinuxX64();
        var options = new ServerOptions { RingSlots = 16, Workers = 1, Address4 = DeliveryServer.Loopback, Event = DeliveryServer.NoHandler };
        int error = 0;
        Assert.Equal(((nint)0, Einval), (Native.ServerCreate(&options, &error), error));
        options.Event = 0;
        nint server = Native.ServerCreate(&options, &error);
        Assert.NotEqual(0, server);
        Native.ServerDestroy(server);
    }

    /// <summary>Takes requests from a ring that its server has at once.</summary>
    /// <param name="server">The server.</param>
    /// <param name="count">How many.</param>
    /// <returns>They, by the numbers of their targets.</returns>
    private static Exchange[] TakeRequests(DeliveryServer server, int count)
    {
        var entries = new RingEntry[count];
        List<Exchange> x = [];
        while (x.Count < count)
        {
            int n = server.Take(0, entries.AsSpan(0, count - x.Count), 20_000);
            Assert.InRange(n, 1, count);
            x.AddRange(entries[..n].Select(static entry => new Exchange(entry.Exchange)));
        }

        return [.. x.OrderBy(Number)];
    }

    /// <summary>
    /// A ring has so many slots and no more. Events that find none free are neither lost nor refused, for somebody may wait for each: their worker keeps them and gives them as there is room again, or, if it has ended meanwhile, they come behind the last of the ring. Each comes once.
    /// </summary>
    /// <param name="stops">Whether the server stops while its ring is full.</param>
    /// <param name="most">How many entries are taken at a time.</param>
    [Theory]
    [InlineData(false, 64)]
    [InlineData(false, 3)]
    [InlineData(true, 3)]
    public void KeepsTheEventsThatItsRingHasNoRoomFor(bool stops, int most)
    {
        Platform.RequireLinuxX64();
        const int requests = 40, slots = 16;
        using var server = DeliveryServer.Ringed(slots);
        using var client = new PartsClient(LentOver.Http2, server.Port);
        List<Exchange> x = [];
        while (x.Count < requests)
        {
            for (int i = 0; i < slots / 2; i++)
            {
                _ = client.Ask($"/{x.Count + i}");
            }

            x.AddRange(TakeRequests(server, slots / 2));
        }

        for (int i = 1; i < requests; i++)
        {
            Assert.Equal(0u, x[i].Watch(Gone, 0, i));
        }

        client.Abort();
        Assert.True(SpinWait.SpinUntil(() => x[0].Watch(Gone, 0, 99) == Gone, 20_000), "the client is gone, and nobody knows");
        Pause.AtLeast(50);                                                  // (the turn is over, and the ring is full)
        if (stops)
        {
            server.Stop();                                                  // (its grace is for the forty, which nobody answers)
        }

        List<nint> words = [];
        var entries = new RingEntry[most];
        int n;
        while ((n = server.Take(0, entries, stops ? -1 : words.Count < requests - 1 ? 20_000 : 50)) > 0)
        {
            Assert.True(words.Count != 0 || n == Math.Min(slots, most), $"a full ring of {slots} gives {n}");
            Assert.All(entries[..n], static entry => Assert.Equal(0, entry.Exchange));
            words.AddRange(entries[..n].Select(static entry => entry.Context));
        }

        Assert.Equal(stops ? Ecanceled : 0, n);
        Assert.Equal(Enumerable.Range(1, requests - 1).Select(static i => (nint)i), words.Where(static word => word != 99).Order());
        Assert.All(x, static one => Assert.Equal(0, one.Abort(0)));
    }

    /// <summary>
    /// An event that was on its way as its exchange ended is nobody's any more, and its program never sees it: whether the worker has taken the last word meanwhile, or is held up by the program itself, in the done() of something that was lent. Events that are still waited for come all the same, and a taker that finds only the others waits on.
    /// </summary>
    [Fact]
    public void SwallowsWhatIsNobodysAnyMore()
    {
        Platform.RequireLinuxX64();
        using var held = new ManualResetEventSlim();
        using var goesOn = new ManualResetEventSlim();
        using var holds = new Lent(100_000, 1, () =>
        {
            held.Set();
            goesOn.Wait(20_000);
        });
        using (var server = DeliveryServer.Ringed(16))
        {
            using var other = new PartsClient(LentOver.Http1, server.Port);
            PartsAnswer whole = other.Ask("/0");
            Exchange holding = TakeRequests(server, 1)[0];
            using var client = new PartsClient(LentOver.Http2, server.Port);
            for (int i = 0; i < 5; i++)
            {
                _ = client.Ask($"/{i}");
            }

            Exchange[] x = TakeRequests(server, 5);
            for (int i = 1; i < 5; i++)
            {
                Assert.Equal(0u, x[i].Watch(Gone, 0, i));
            }

            client.Abort();
            Assert.True(SpinWait.SpinUntil(() => x[0].Watch(Gone, 0, 99) == Gone, 20_000), "the client is gone, and nobody knows");
            Pause.AtLeast(50);
            Assert.Equal(0, x[1].Abort(0));                                 // its worker takes that,
            Pause.AtLeast(50);
            Assert.True(holds.Part(holding.Pointer, Begin | End) >= 0);
            _ = other.UntilOver(whole);
            Assert.True(held.Wait(20_000, TestContext.Current.CancellationToken), "what was lent never came back");
            Assert.Equal(0, x[2].Abort(0));                                 // and cannot take this
            var entries = new RingEntry[16];
            int n = server.Take(0, entries, 20_000);
            Assert.Equal([3, 4], entries[..n].Select(static entry => (int)entry.Context).Where(static word => word != 99).Order());
            goesOn.Set();

            // Nothing but events that are nobody's: the taker waits as if the ring were empty.
            using var last = new PartsClient(LentOver.Http2, server.Port);
            _ = last.Ask("/0");
            _ = last.Ask("/1");
            Exchange[] y = TakeRequests(server, 2);
            Assert.Equal(0u, y[1].Watch(Gone, 0, 5));
            last.Abort();
            Assert.True(SpinWait.SpinUntil(() => y[0].Watch(Gone, 0, 6) == Gone, 20_000), "the client is gone, and nobody knows");
            Assert.Equal((0, 0), (y[0].Abort(0), y[1].Abort(0)));
            Pause.AtLeast(50);
            Assert.Equal(0, server.Take(0, entries, 100));
            Assert.Equal((0, 0, 0), (x[0].Abort(0), x[3].Abort(0), x[4].Abort(0)));
        }

        holds.AssertOver();
    }

    /// <summary>With a handler the events of a turn are told one after the other, on the worker. Whoever hears of the first may end the exchange that the next one speaks of, and then nobody hears of that.</summary>
    [Fact]
    public void TellsNothingOfAnExchangeThatHasJustEnded()
    {
        Platform.RequireLinuxX64();
        var words = new ConcurrentQueue<nint>();
        List<Exchange> x = [];
        LoanServer? server = null;
        using var made = new LoanServer(LentOver.Http2, LentBy.Handler, one =>
        {
            Assert.Equal(0, one.Defer());
            x.Add(one);
            Assert.Equal(0u, server!.Watch(one, Gone, 0, x.Count));
        }, hears: word =>
        {
            words.Enqueue(word);
            Assert.All(x, static one => Assert.Equal(0, one.Abort(0)));     // (all of them, in the event of the first)
        });
        server = made;
        using var client = new PartsClient(LentOver.Http2, made.Port);
        for (int i = 0; i < 3; i++)
        {
            _ = client.Ask($"/{i}");
        }

        client.Two!.SendFrame(H2Connection.Ping, 0, 0, new byte[8]);
        _ = client.Two.Expect(H2Connection.Ping);                           // (so all three are with the program)
        client.Abort();
        Assert.True(SpinWait.SpinUntil(() => !words.IsEmpty, 20_000), "nobody heard of anything");
        Pause.AtLeast(50);
        Assert.Single(words);
    }

    /// <summary>A server may go while events are on their way that nobody has taken, in its ring and beside it: what they lie in goes with it.</summary>
    [Fact]
    public void GoesWithEventsThatNobodyTook()
    {
        Platform.RequireLinuxX64();
        const int requests = 24, slots = 16;
        using var server = DeliveryServer.Ringed(slots);
        using var client = new PartsClient(LentOver.Http2, server.Port);
        List<Exchange> x = [];
        for (int i = 0; i < requests; i += slots / 2)
        {
            for (int k = 0; k < slots / 2; k++)
            {
                _ = client.Ask($"/{i + k}");
            }

            x.AddRange(TakeRequests(server, slots / 2));
        }

        for (int i = 1; i < requests; i++)
        {
            Assert.Equal(0u, x[i].Watch(Gone, 0, i));
        }

        client.Abort();
        Assert.True(SpinWait.SpinUntil(() => x[0].Watch(Gone, 0, 99) == Gone, 20_000), "the client is gone, and nobody knows");
        Pause.AtLeast(50);
        Assert.All(x, static one => Assert.Equal(0, one.Abort(0)));
    }

    /// <summary>A client that says goodbye (GOAWAY) asks for nothing more. What it has asked for it still gets, in parts as well, to the end of each answer; and behind the last of them an HTTP/2 connection is over.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public void GoesOnBehindTheClientsGoodbye(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/0"), other = client.Ask("/1");
        Exchange[] x = [.. Enumerable.Range(0, 2).Select(_ => server.Next()).OrderBy(Number)];
        _ = Give(x[0], Begin, "begun");
        client.UntilHas(answer, 5);
        Assert.Equal(0u, server.Watch(x[0], Gone, 0, 1));
        client.Two?.SendFrame(H2Connection.GoAway, 0, 0, new byte[8]);
        client.Three?.Goaway(0);
        _ = Give(x[1], Begin, "the other");
        client.UntilHas(other, 9);
        _ = Give(x[0], 0, ", and on");
        client.UntilHas(answer, 13);
        _ = Give(x[1], End);
        client.UntilOver(other);
        Assert.True(server.HearsNothingFor(50), "gone, and it waits for its answer");
        _ = Give(x[0], End, " to the end");
        client.UntilOver(answer);
        Assert.Equal([("begun, and on to the end", PartsEnd.Whole), ("the other", PartsEnd.Whole)], ((PartsAnswer[])[answer, other]).Select(static one => (one.Text, one.End)));
        if (client.Two is { } two)
        {
            while (two.ReadFrame() is not null)
            {
            }

            Assert.False(two.WasReset);
        }
    }

    // ---- promises (server push) ------------------------------------------------------------------------------

    /// <summary>A promised answer comes in parts as any other, while the one that it was promised with is under way in parts as well, and behind the end of that: each has its own stream.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How requests and events come.</param>
    [Theory]
    [MemberData(nameof(WaysOfStreams))]
    public void KeepsAPromiseInParts(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using PartsServer server = Promising(over, by);
        using PartsClient client = server.Connect();
        client.TakesPromises();
        for (int round = 0; round < 3; round++)
        {
            PartsAnswer page = client.Ask("/page");
            Exchange x = server.Next(), p = Promise(x);
            PartsAnswer promised = client.ExpectPromise(round);
            _ = Give(p, Begin, "kept");
            client.UntilHas(promised, 4);
            Assert.Equal(0u, server.Watch(p, Gone, 0, 9));
            _ = Give(x, Begin, "the page");
            Assert.Null(x.Push("GET", "/too-late"));                        // (its head is gone: what it promises now nobody would know of in time)
            client.UntilHas(page, 8);
            _ = Give(p, 0, " in ");
            client.UntilHas(promised, 8);
            _ = Give(x, End);
            client.UntilOver(page);
            Assert.Equal((200, "the page", PartsEnd.Whole, PartsEnd.None), (page.Status, page.Text, page.End, promised.End));
            Assert.True(p.Part(End, Octets("parts"), trailers: [("x-status", "0")]) >= 0);
            client.UntilOver(promised);
            Assert.Equal((200, "kept in parts", PartsEnd.Whole), (promised.Status, promised.Text, promised.End));
            Assert.Equal([("x-status", "0")], promised.Trailers);
        }

        Assert.True(server.HearsNothingFor(50), "gone, and it took everything");
        GoesOn(server, client);
    }

    /// <summary>A client may not want what it is promised, before that began or in the middle: its program hears that nobody is there for it, what it gives from then on goes nowhere, and the page that it was promised with is as it was.</summary>
    /// <param name="over">The version.</param>
    /// <param name="begun">Whether the promised answer was begun.</param>
    [Theory]
    [MemberData(nameof(StreamsTwice))]
    public void HearsThatNobodyWantsAPromise(LentOver over, bool begun)
    {
        Platform.RequireLinuxX64();
        using PartsServer server = Promising(over, LentBy.Ring);
        using PartsClient client = server.Connect();
        client.TakesPromises();
        PartsAnswer page = client.Ask("/page");
        Exchange x = server.Next(), p = Promise(x);
        PartsAnswer promised = client.ExpectPromise(0);
        Assert.Equal(0u, server.Watch(p, Gone, 0, 9));
        _ = Give(x, Begin, "the page");
        client.UntilHas(page, 8);                                           // (so the promise, which came before that, has arrived)
        if (begun)
        {
            _ = Give(p, Begin, "begun");
            client.UntilHas(promised, 5);
            client.Cancel(promised);
        }
        else if (client.Three is { } three)
        {
            three.CancelPush(0);
        }
        else
        {
            client.Cancel(promised);
        }

        client.Flush();
        Assert.Equal(9, server.Hears());
        Assert.Equal(begun ? Epipe : Einval, p.Part(0, Octets("for nobody")));
        Assert.Equal(0, begun ? p.Part(End, Octets("taken")) : p.Respond(200, "taken"));
        _ = Give(x, End, ", whole");
        client.UntilOver(page);
        Assert.Equal((200, "the page, whole", PartsEnd.Whole), (page.Status, page.Text, page.End));
        GoesOn(server, client);
    }

    /// <summary>A program may break off what it has promised, before it began or in the middle: the client sees that this one does not come, by its stream's reset, and everything else goes on.</summary>
    /// <param name="over">The version.</param>
    /// <param name="begun">Whether the promised answer was begun.</param>
    [Theory]
    [MemberData(nameof(StreamsTwice))]
    public void BreaksAPromiseOff(LentOver over, bool begun)
    {
        Platform.RequireLinuxX64();
        using PartsServer server = Promising(over, LentBy.Ring);
        using PartsClient client = server.Connect();
        client.TakesPromises();
        PartsAnswer page = client.Ask("/page");
        Exchange x = server.Next(), p = Promise(x);
        PartsAnswer promised = client.ExpectPromise(0);
        _ = Give(x, Begin, "the page");
        client.UntilHas(page, 8);
        if (begun)
        {
            _ = Give(p, Begin, "begun");
            client.UntilHas(promised, 5);
        }

        Assert.Equal(0, p.Abort(2));
        client.UntilOver(promised);
        // (RFC 9114 7.2.3: a push that carried nothing yet is cancelled by its number, and its stream, which the client may never have seen, reset as cancelled.)
        Assert.Equal((PartsEnd.Reset, begun || over != LentOver.Http3 ? 2ul : H3Codes.RequestCancelled), (promised.End, promised.Code));
        if (client.Three is { } three)
        {
            Assert.Equal(begun ? Array.Empty<ulong>() : [0], three.ServerCancels());
        }

        _ = Give(x, End, ", whole");
        client.UntilOver(page);
        Assert.Equal((200, "the page, whole", PartsEnd.Whole), (page.Status, page.Text, page.End));
        GoesOn(server, client);
    }

    /// <summary>A server with room for promises.</summary>
    /// <param name="over">What its clients speak.</param>
    /// <param name="by">How requests and events come.</param>
    /// <returns>It.</returns>
    private static unsafe PartsServer Promising(LentOver over, LentBy by) => new(over, by, configure: static c => c->Streams = 64);

    /// <summary>Promises an answer with a request, which its program has.</summary>
    /// <param name="x">The request.</param>
    /// <returns>The promised exchange, deferred.</returns>
    private static Exchange Promise(Exchange x)
    {
        Exchange? p = x.Push("GET", "/promised");
        Assert.NotNull(p);
        return p;
    }

    // ---- little room -----------------------------------------------------------------------------------------

    /// <summary>
    /// QUIC keeps the writes of a stream until they are acknowledged, and takes only so many before (httpasm_quic_config.segments). With room for one, each waits for the client's word on the one before: the head behind a promise, what was lent behind the frame that announces it, the end behind everything.
    /// Given all at once before the client has read anything, it arrives in its order, whole.
    /// </summary>
    /// <param name="segments">How many writes each stream keeps.</param>
    /// <param name="promises">Whether a promise goes before the head.</param>
    [Theory]
    [InlineData(1u, false)]
    [InlineData(1u, true)]
    [InlineData(2u, false)]
    [InlineData(2u, true)]
    [InlineData(3u, true)]
    public unsafe void NeedsNoMoreThanOneWriteAtATime(uint segments, bool promises)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. Enumerable.Range(0, 6).Select(static i => new Lent(i % 2 == 0 ? 50_000 : 5_000, i))];
        using (var server = new PartsServer(LentOver.Http3, configure: c =>
        {
            c->Segments = segments;
            c->Streams = 64;
        }))
        {
            using PartsClient client = server.Connect();
            client.TakesPromises();
            for (int round = 0; round < 3; round++)
            {
                PartsAnswer answer = client.Ask("/");
                Exchange x = server.Next();
                Exchange? p = promises ? Promise(x) : null;
                PartsAnswer? promised = promises ? client.ExpectPromise(round) : null;
                string given = "the head's.";
                _ = Give(x, Begin, given);
                for (int i = 0; i < 20; i++)
                {
                    _ = Give(x, 0, $"{i}.");
                    given += $"{i}.";
                }

                Assert.True(lent[2 * round].Part(x.Pointer, 0) > 0);
                _ = Give(x, 0, "between");
                bool ends = round == 1;                                     // (with what was lent, or behind it, with trailers or without)
                Assert.True(lent[(2 * round) + 1].Part(x.Pointer, ends ? End : 0) > 0);
                if (!ends)
                {
                    Assert.True(x.Part(End, round == 0 ? [] : Octets("the end"), trailers: round == 0 ? null : [("x-status", "0")]) >= 0);
                }

                client.UntilOver(answer);
                Assert.Equal((200, PartsEnd.Whole), (answer.Status, answer.End));
                Assert.Equal([.. Octets(given), .. lent[2 * round].Content, .. Octets("between"), .. lent[(2 * round) + 1].Content, .. Octets(round == 2 ? "the end" : "")], answer.Content.ToArray());
                Assert.Equal(round == 2 ? [("x-status", "0")] : null, answer.Trailers);
                if (p is not null)
                {
                    _ = Give(p, Begin, "ke");
                    _ = Give(p, End, "pt");
                    client.UntilOver(promised!);
                    Assert.Equal(("kept", PartsEnd.Whole), (promised!.Text, promised.End));
                }
            }

            AreOver(client, lent);
        }

        Assert.All(lent, static one => one.AssertOver());
        Array.ForEach(lent, static one => one.Dispose());
    }

    /// <summary>
    /// A program that tells something small again and again has each on its way at once, though the client has not acknowledged any of them: small parts share what QUIC keeps of its writes, which is eight a stream. They stay apart on the wire, each in a frame of its own, among larger ones and lent ones too, and however many there are.
    /// </summary>
    [Fact]
    public void SendsManySmallPartsBeforeTheClientSaysAWord()
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(20_000, 7);
        using (var server = new PartsServer(LentOver.Http3))
        {
            using PartsClient client = server.Connect();
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            _ = Give(x, Begin);
            List<byte[]> given = [];
            void GiveMore(int octets)
            {
                given.Add(Lent.Octets(octets, given.Count));
                Assert.True(x.Part(0, given[^1]) >= 0);
            }

            for (int i = 0; i < 100; i++)
            {
                GiveMore(5);
            }

            Assert.True(SpinWait.SpinUntil(() => Waits(x) == 0, 10_000), $"{Waits(x)} octets wait for a word of the client's");
            Assert.Equal(PartsEnd.None, answer.End);

            // As many as fill the block that they share several times over; some too large for it, alone and with others behind; and a lent one.
            foreach (int size in (int[])[20, 4_096, 4_097, 9_000, 65_536, 65_537, 70_000])
            {
                GiveMore(size);
                for (int i = 0; i < 300; i++)
                {
                    GiveMore(1 + (i % 50));
                }
            }

            Assert.True(lent.Part(x.Pointer, 0) >= 0);
            given.Add(lent.Content);
            for (int i = 0; i < 300; i++)
            {
                GiveMore(100);
            }

            client.UntilHas(answer, given.Sum(static part => part.Length));
            Assert.Equal(given.Select(static part => part.Length), answer.Pieces);

            // And once the client has all of them that block is there again, from its front.
            for (int i = 0; i < 2_000; i++)
            {
                GiveMore(40);
                if (i % 100 == 99)
                {
                    client.UntilHas(answer, given.Sum(static part => part.Length));
                }
            }

            _ = Give(x, End);
            client.UntilOver(answer);
            Assert.Equal(PartsEnd.Whole, answer.End);
            Assert.Equal([.. given.SelectMany(static part => part)], answer.Content.ToArray());
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client says how large a section of fields it takes (RFC 9114 4.2.2), and one that is larger must not be sent. Where the answer could still be another one it is an error's. But behind a head nothing can take the place of trailers that are too large, and nothing that of a head whose content is still being made:
    /// then the stream is reset, for the client must not take what it has for all of it.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.2.2-2")]
    public void BreaksOffWhereItsFieldsAreTooLarge()
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(LentOver.Http3);
        using PartsClient client = server.Connect(fieldLimit: 400);
        (string, string)[] large = [("x-long", new string('v', 500))];
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        _ = Give(x, Begin, "content");
        client.UntilHas(answer, 7);
        Assert.True(x.Part(End, Octets("!"), trailers: large) >= 0);
        client.UntilOver(answer);
        Assert.Equal((200, PartsEnd.Reset, (ulong)H3Codes.InternalError), (answer.Status, answer.End, answer.Code));

        answer = client.Ask("/");
        x = server.Next();
        Assert.Equal(0u, server.Watch(x, Gone, 0, 5));
        Assert.True(x.Part(Begin, Octets("content"), fields: large) >= 0);
        Assert.Equal(5, server.Hears());
        Assert.Equal(Epipe, x.Part(0, Octets("more")));
        Assert.Equal(0, x.Part(End));
        client.UntilOver(answer);
        Assert.Equal((0, PartsEnd.Reset, (ulong)H3Codes.InternalError), (answer.Status, answer.End, answer.Code));

        foreach (bool trailers in (bool[])[false, true])
        {
            answer = client.Ask("/");
            Assert.True(server.Next().Part(Begin | End, Octets("all"), fields: large, trailers: trailers ? [("a", "b")] : null) >= 0);
            client.UntilOver(answer);
            Assert.Equal((500, PartsEnd.Whole, null), (answer.Status, answer.End, answer.Trailers));
            Assert.DoesNotContain("all", answer.Text, StringComparison.Ordinal);
        }

        GoesOn(server, client);
    }

    // ---- time, and what breaks -------------------------------------------------------------------------------

    /// <summary>
    /// Between two parts the program has the request, and its client owes nothing: an answer rests there for as long as its program likes, longer than any time that the server has for its clients. And then it goes on.
    /// </summary>
    /// <returns>The test's end.</returns>
    [Fact]
    public async Task RestsForAsLongAsItsProgramLikes()
    {
        Platform.RequireLinuxX64();
        const int time = 1_000, rest = 3 * time;
        await Task.WhenAll(Versions.Select(row => row.Data).Select(over => OwnThread.Run(() =>
        {
            using var server = new PartsServer(over, edit: Hurried(time));
            using PartsClient client = server.Connect();
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            _ = Give(x, Begin, "one");
            client.UntilHas(answer, 3);
            for (int i = 0; i < 2; i++)
            {
                Assert.Equal(0u, server.Watch(x, Gone, 0, 1));
                client.Rest(rest);
                Assert.True(server.HearsNothingFor(0), $"{over}: gone, and it owes nothing");
                _ = Give(x, 0, " two");
                client.UntilHas(answer, 3 + (4 * (i + 1)));
            }

            _ = Give(x, End);
            client.UntilOver(answer);
            Assert.True(answer is { Text: "one two two", End: PartsEnd.Whole }, $"{over}: {answer}");
        })));
    }

    /// <summary>Who does not take what is there is waited for as with a whole answer, and no longer: then its stream is reset, or its connection, and the program hears that nobody is there.</summary>
    /// <returns>The test's end.</returns>
    [Fact]
    public async Task WaitsForNobodyWhoTakesNothing()
    {
        Platform.RequireLinuxX64();
        await Task.WhenAll(Versions.Select(row => row.Data).Select(over => OwnThread.Run(() =>
        {
            using var server = new PartsServer(over, edit: Hurried(500));
            using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            _ = Give(x, Begin);
            Assert.Equal(0u, server.Watch(x, Gone, 0, 1));
            for (int i = 0; i < 100 && x.Part(0, Lent.Octets(65_536, i)) >= 0; i++)
            {
            }

            Assert.Equal(1, server.Hears());
            Assert.Equal(Epipe, x.Part(0, Octets("more")));
            Assert.Equal(0, x.Part(End));
            client.UntilOver(answer);
            Assert.True(answer.End == PartsEnd.Reset, $"{over}: {answer}");
        })));
    }

    /// <summary>A server that has so much time for its clients, for whatever they owe it, and no more.</summary>
    /// <param name="ms">How much.</param>
    /// <returns>The change of its options.</returns>
    private static TestServer.OptionsEdit Hurried(uint ms) => (ref ServerOptions options) =>
        options.Times = new() { KeepAliveMs = ms, HeadMs = ms, BodyRate = 1_000_000_000, BodyGraceMs = ms, AnswerRate = 1_000_000_000, AnswerGraceMs = ms };

    /// <summary>
    /// A record that does not open ends a connection over TLS, whatever is under way there (RFC 9846 5.2): its client gets the alert, and nothing of an answer behind it. What the program gives is taken and goes nowhere until the connection is closed, which it hears.
    /// The record is met in the very turn that handed the request over, as it has to be: nothing more is read of an HTTP/1.1 connection while the program has a request of it. The first two records have 66 octets more than the 16 KiB that the input holds.
    /// The request that is answered at once makes room, the next one is the program's, and then those 66 come in and the third record is met.
    /// </summary>
    /// <param name="ends">Whether the program ends its answer before it hears of that.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsWithABrokenRecord(bool ends)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(100_000, 1);
        using (var server = new PartsServer(LentOver.Http1Tls, LentBy.Handler, atOnce: static target => target.StartsWith("/now/", StringComparison.Ordinal)))
        {
            using var wire = new HttpsWire(server.Port, ["http/1.1"]);
            Assert.True(wire.Handshake());
            byte[] plain = Octets($"GET /now/{new string('n', 5_000)} HTTP/1.1\r\nHost: t\r\n\r\nGET /later/{new string('l', 3_000)} HTTP/1.1\r\nHost: t\r\n\r\nGET /never/".PadRight(16_450, 'x'));
            var records = new List<byte>();
            foreach (byte[] piece in new[] { plain[..9_000], plain[9_000..], Octets("broken") })
            {
                Assert.Equal(piece.Length, wire.Tls.Send(piece));
                records.AddRange(wire.Tls.TakeOutput());
            }

            records[^1] ^= 1;                                               // (the last one's tag)
            wire.SendRaw([.. records]);
            Exchange x = server.Next();
            Assert.True(wire.PumpToEnd(), "no end behind the broken record");
            Assert.True(wire.Alert is not null && wire.AlertFromPeer, "no alert");
            Assert.Equal(0u, server.Watch(x, Gone, 0, 7));
            _ = Give(x, Begin, "begun");
            Assert.True(lent.Part(x.Pointer, ends ? End : 0) >= 0);
            Assert.True(lent.IsOver(), "what was lent to a part that goes nowhere is kept");
            Assert.Equal("now", Encoding.ASCII.GetString(Assert.Single(HttpsPlain.Responses(wire.Plain)).Body));
            wire.Abort();
            if (!ends)
            {
                Assert.Equal(7, server.Hears());
                Assert.Equal(Epipe, x.Part(0, Octets("more")));
                Assert.Equal(0, x.Part(End));
            }

            Assert.True(server.HearsNothingFor(50), "a second word");
            lent.AssertOver(1);

            // And once its program has said its last word the connection is over for the server as well: a stop has nothing to wait for.
            long began = Stopwatch.GetTimestamp();
            server.Stop();
            Assert.True(Stopwatch.GetElapsedTime(began).TotalMilliseconds < 3_000, "the stop waited for a connection that is gone");
        }
    }
}
