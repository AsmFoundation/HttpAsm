using System.Diagnostics;

namespace HttpAsm.Tests;

/// <summary>
/// What an answer in parts leaves alone, counts, and tells, where several things meet: two threads, an answer before it, events that nobody has taken, a server that ends. Each of these was nobody's until faults were planted in the library and no test noticed (2027-01-02).
/// </summary>
public sealed partial class PartsTests
{
    // ---- what a part says ------------------------------------------------------------------------------------------

    /// <summary>What a part's flags do not speak of is not read (httpasm.h): trailers that stand with a part before the last one, however wrong they are, are nobody's business, and go nowhere.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void ReadsNoTrailersBeforeTheEnd(LentOver over)
    {
        Platform.RequireLinuxX64();
        (string, string)[] wrong = [("no name", "a\r\nb")];
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Assert.InRange(x.Part(Begin, Octets("one"), trailers: wrong), 0, long.MaxValue);
        Assert.InRange(x.Part(0, Octets("two"), trailers: wrong), 0, long.MaxValue);
        if (!IsOne(over))
        {
            Assert.InRange(x.Part(End, Octets("three"), trailers: wrong), long.MinValue, -1);   // (with the last one they count)
        }

        Assert.InRange(x.Part(End, Octets("three"), trailers: [("x-end", "v")]), 0, long.MaxValue);
        client.UntilOver(answer);
        Assert.Equal((200, "onetwothree", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
        Assert.Equal(IsOne(over) ? [] : [("x-end", "v")], answer.Trailers ?? []);
        GoesOn(server, client);
    }

    /// <summary>
    /// A head and the content that comes with it lie beside the request where there is room, and in a block of their own where there is not: whatever the content's length is, and so at whichever octet that room ends, the client has just what was given. (Under the checked allocator nothing may stand behind the room's end.)
    /// </summary>
    /// <param name="over">In the clear, or over TLS.</param>
    /// <param name="by">How requests come.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1, LentBy.Ring)]
    [InlineData(LentOver.Http1Tls, LentBy.Ring)]
    public void FindsRoomForAFirstPartOfEverySize(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect();
        for (int size = 14_000; size < 16_800; size += 7)               // (the room is what a request leaves of the 16 KiB that it was read into)
        {
            PartsAnswer answer = client.Ask("/");
            byte[] first = Lent.Octets(size, size);
            Exchange x = server.Next();
            Assert.InRange(x.Part(Begin | (size % 2 == 0 ? End : 0), first), size, size + 1_000);
            if (size % 2 != 0)
            {
                _ = Give(x, End);
            }

            client.UntilOver(answer);
            Assert.Equal((size, size, PartsEnd.Whole), (size, answer.Length, answer.End));
            Assert.True(first.AsSpan().SequenceEqual(answer.Content.ToArray()), $"{size} octets came otherwise");
        }
    }

    /// <summary>
    /// Over HTTPS the first answer of a connection tells of HTTP/3 (RFC 9114 3.1.1), also where it comes in parts; no later one does, whichever way either is given. In the clear none does.
    /// </summary>
    [Fact]
    public void TellsOfHttp3WithTheFirstAnswer()
    {
        Platform.RequireLinuxX64();
        foreach (LentOver over in (LentOver[])[LentOver.Http1Tls, LentOver.Http1])
        {
            using var quic = new QuicServerConfig(protocols: ["h3"]);
            using var server = new PartsServer(over, edit: quic.Options());
            foreach (string ways in (string[])["parts parts whole", "whole parts parts"])
            {
                using PartsClient client = server.Connect();
                string? expected = over == LentOver.Http1 ? null : $"h3=\":{server.Port}\"; ma=86400";
                foreach (string way in ways.Split(' '))
                {
                    PartsAnswer answer = client.Ask("/");
                    Exchange x = server.Next();
                    if (way == "parts")
                    {
                        _ = Give(x, Begin, "one");
                        _ = Give(x, End, "two");
                    }
                    else
                    {
                        Assert.Equal(0, x.Respond(200, "onetwo"));
                    }

                    client.UntilOver(answer);
                    Assert.Equal((over, ways, way, expected, "onetwo"), (over, ways, way, answer.Field("Alt-Svc"), answer.Text));
                    expected = null;
                }
            }
        }
    }

    // ---- one answer behind another ----------------------------------------------------------------------------------

    /// <summary>
    /// A client has sent much more than the server holds of it by the time that an answer in parts is under way, for nothing is read of an HTTP/1.1 connection then. Behind the last part all of that is read, and answered.
    /// </summary>
    /// <param name="over">In the clear, or over TLS.</param>
    /// <param name="by">How requests come.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1, LentBy.Ring)]
    [InlineData(LentOver.Http1Tls, LentBy.Handler)]
    [InlineData(LentOver.Http1Tls, LentBy.Ring)]
    public void ReadsOnBehindTheLastPart(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int requests = 6, content = 30_000;
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect();
        client.One!.Send(string.Concat(Enumerable.Range(0, requests).Select(static i => $"POST /{i} HTTP/1.1\r\nHost: t\r\nContent-Length: {content}\r\n\r\n{new string((char)('a' + i), content)}")));
        PartsAnswer[] answers = [.. Enumerable.Range(0, requests).Select(_ => client.Expect("POST"))];
        for (int i = 0; i < requests; i++)
        {
            Exchange x = server.Next();
            Assert.Equal(($"/{i}", content, (byte)('a' + i)), (x.Target, x.Body.Length, x.Body[^1]));
            _ = Give(x, Begin, "one");
            client.UntilHas(answers[i], 3);
            _ = Give(x, End, "two");
            client.UntilOver(answers[i]);
            Assert.Equal((i, "onetwo", PartsEnd.Whole), (i, answers[i].Text, answers[i].End));
        }
    }

    /// <summary>
    /// How much of an answer waits says nothing of the one before it on the same connection, which its client has not taken yet, however much of that one leaves meanwhile: a program whose own octets are few is not held up for another's.
    /// </summary>
    /// <param name="over">In the clear, or over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    public void CountsItsOwnOctetsAlone(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect(receiveBuffer: 16_384);
        PartsAnswer[] answers = AskTogether(client, 2);
        Exchange[] x = [.. Enumerable.Range(0, 2).Select(_ => server.Next()).OrderBy(Number)];
        _ = Give(x[0], Begin);
        List<byte[]> given = [];
        _ = FillsUp(x[0], given, 3_000_000);
        _ = Give(x[0], End);
        long own = Give(x[1], Begin, "second");
        Assert.InRange(own, 6, 1_000);
        for (int i = 1; i <= 20; i++)
        {
            client.UntilHas(answers[0], i * 60_000);
            Assert.Equal(own, Waits(x[1]));
            Assert.Equal(Room, server.Watch(x[1], Room, (int)own, 1));
        }

        client.UntilOver(answers[0]);
        Assert.Equal([.. given.SelectMany(static part => part)], answers[0].Content.ToArray());
        _ = Give(x[1], End, " one");
        client.UntilOver(answers[1]);
        Assert.Equal(("second one", PartsEnd.Whole), (answers[1].Text, answers[1].End));
    }

    /// <summary>
    /// An answer breaks off, and its client, which reads nothing, does not know it yet: the programs that work on what stands behind it hear at once that nobody will have their answers, and not as the last of the broken one has left.
    /// </summary>
    /// <param name="over">In the clear, or over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    public void HearsAtOnceThatAnAnswerBeforeItWasTheLast(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect(receiveBuffer: 16_384);
        PartsAnswer[] answers = AskTogether(client, 3);
        Exchange[] x = [.. Enumerable.Range(0, 3).Select(_ => server.Next()).OrderBy(Number)];
        _ = Give(x[0], Begin);
        List<byte[]> given = [];
        _ = FillsUp(x[0], given);
        _ = Give(x[1], Begin, "never seen");
        Assert.Equal((0u, 0u), (server.Watch(x[1], Gone, 0, 1), server.Watch(x[2], Gone, 0, 2)));
        Assert.Equal(0, x[0].Abort(0));
        Assert.Equal([1, 2], ((nint[])[server.Hears(), server.Hears()]).Order());
        Assert.Equal(Epipe, x[1].Part(0, Octets("more")));
        Assert.Equal((0, 0), ((int)x[1].Part(End), x[2].Respond(200, "nobody reads it")));
        client.UntilOver(answers[2]);
        Assert.Equal([.. given.SelectMany(static part => part)], answers[0].Content.ToArray());
        Assert.Equal([(200, PartsEnd.Cut), (0, PartsEnd.Cut), (0, PartsEnd.Cut)], answers.Select(static answer => (answer.Status, answer.End)));
    }

    // ---- two threads ------------------------------------------------------------------------------------------------

    /// <summary>
    /// Two threads of a program come to an exchange at the same moment. Where one begins its answer and the other asks for an event, both get what they came for; where both begin it, one does, and the other is told that it has not.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Versions))]
    public async Task IsBegunByOneOfTwoThreads(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int rounds = 300;
        using var server = new PartsServer(over);
        PartsClient client = server.Connect();
        try
        {
            Exchange x = null!;
            long told = 0;
            int asked = 0, done = 0;                                        // (the round that the second thread is to be in, and the one that it has done)
            Task beside = OwnThread.Run(() =>
            {
                for (int round = 1; round <= rounds; round++)
                {
                    while (Volatile.Read(ref asked) != round)
                    {
                        Thread.SpinWait(1);                                 // (awake: the two are to meet within an instant)
                        if (Volatile.Read(ref asked) < 0)
                        {
                            return;
                        }
                    }

                    told = round % 2 == 0 ? x.Part(Begin, Octets("two")) : server.Watch(x, Gone, 0, round);
                    Volatile.Write(ref done, round);
                }
            });
            try
            {
                for (int round = 1; round <= rounds; round++)
                {
                    PartsAnswer answer = client.Ask("/");
                    x = server.Next();
                    Volatile.Write(ref asked, round);
                    Thread.SpinWait(round % 40);
                    long said = x.Part(Begin, Octets("one"));
                    Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref done) == round, 20_000), $"round {round}: the other thread does not come back");
                    if (round % 2 == 0)
                    {
                        Assert.True((said >= 0 && told == Einval) || (said == Einval && told >= 0), $"round {round}: begun twice, or not at all: {said} and {told}");
                    }
                    else
                    {
                        Assert.Equal((round, true, 0L), (round, said >= 0, told));
                    }

                    _ = Give(x, 0, ", three");
                    if (round % 15 == 0)
                    {
                        client.UntilHas(answer, 10);
                        client.Abort();
                        if (round % 2 != 0)
                        {
                            Assert.Equal(round, server.Hears());
                        }

                        _ = Give(x, End);
                        client.Dispose();
                        client = server.Connect();
                        continue;
                    }

                    _ = Give(x, End);
                    client.UntilOver(answer);
                    Assert.Equal((round, said >= 0 ? "one, three" : "two, three", PartsEnd.Whole), (round, answer.Text, answer.End));
                }
            }
            finally
            {
                if (Volatile.Read(ref done) != rounds)
                {
                    Volatile.Write(ref asked, -1);
                }

                await beside;
            }

            Assert.True(server.HearsNothingFor(50), "an event behind its answer's end");
        }
        finally
        {
            client.Dispose();
        }
    }

    // ---- events -----------------------------------------------------------------------------------------------------

    /// <summary>A program that has asked for room alone hears as well that its client is gone: room is what it gets then, for nobody, and its next part says the rest. It would wait for good otherwise.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void HearsThatNobodyIsThereWhereItWaitsForRoom(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
        _ = client.Ask("/");
        Exchange x = server.Next();
        _ = Give(x, Begin);
        long waits = FillsUp(x, []);
        Assert.Equal(0u, server.Watch(x, Room, (int)waits - 1, 5));
        client.Abort();
        Assert.Equal(5, server.Hears());
        Assert.Equal(Room, server.Watch(x, Room, 0, 6));
        Assert.Equal(Epipe, x.Part(0, Octets("more")));
        Assert.Equal(0, x.Part(End));
        Assert.True(server.HearsNothingFor(50), "a second word");
    }

    /// <summary>How much room a program waits for is what it said as it asked for room: a question for something else in between, which has no such number to give, leaves it as it was.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void KeepsTheRoomThatItWasAskedFor(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        _ = Give(x, Begin);
        List<byte[]> given = [];
        long waits = FillsUp(x, given, 8_000_000);                          // (a kernel takes megabytes at once as its client begins to read)
        Assert.Equal(0u, server.Watch(x, Room, (int)(waits / 2), 3));
        Assert.Equal(0u, server.Watch(x, Gone, 0, 3));
        int all = given.Sum(static part => part.Length);
        while (Waits(x) > waits / 2)
        {
            client.UntilHas(answer, answer.Length + 1);
        }

        Assert.InRange(Waits(x), 1, waits / 2);
        Assert.Equal(3, server.Hears());
        _ = Give(x, End);
        client.UntilOver(answer);
        Assert.Equal((all, PartsEnd.Whole), (answer.Length, answer.End));
    }

    /// <summary>Two things happen to one exchange, and its program has not taken the word of the first yet: it hears of both by that one, for all that a word says is "look again".</summary>
    [Fact]
    public void HearsOfTwoThingsByOneWord()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using var client = new PartsClient(LentOver.Http1, server.Port, receiveBuffer: 16_384);
        PartsAnswer answer = client.Ask("/0");
        Exchange x = TakeRequests(server, 1)[0];
        _ = Give(x, Begin);
        List<byte[]> given = [];
        long waits = FillsUp(x, given);
        Assert.Equal(0u, x.Watch(Room | Gone, (int)waits - 1, 7));
        client.UntilHas(answer, given.Sum(static part => part.Length) / 2);
        Assert.True(SpinWait.SpinUntil(() => Waits(x) < waits, 20_000), "the client reads, and nothing leaves");
        Pause.AtLeast(50);                                                  // (the turn is over in which that was, and its word is in the ring)
        client.Abort();
        Assert.True(SpinWait.SpinUntil(() => Waits(x) == Epipe, 20_000), "the client is gone, and nobody knows");
        Pause.AtLeast(50);
        var entries = new RingEntry[16];
        Assert.Equal(1, server.Take(0, entries, 20_000));
        Assert.Equal((0, 7), (entries[0].Exchange, entries[0].Context));
        Assert.Equal(0, server.Take(0, entries, 50));
        Assert.Equal(Room | Gone, x.Watch(Room | Gone, 0, 8));
        Assert.Equal(0, x.Abort(0));
        Assert.Equal(0, server.Take(0, entries, 50));
    }

    /// <summary>A taker that waits for as long as it takes finds events in its ring that are nobody's any more: it goes on waiting, and comes back with the next request, and not with nothing, which it has never asked for.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WaitsOnBehindWhatIsNobodys()
    {
        Platform.RequireLinuxX64();
        using var server = DeliveryServer.Ringed(16);
        using (var client = new PartsClient(LentOver.Http2, server.Port))
        {
            _ = client.Ask("/0");
            _ = client.Ask("/1");
            Exchange[] x = TakeRequests(server, 2);
            Assert.Equal(0u, x[1].Watch(Gone, 0, 5));
            client.Abort();
            Assert.True(SpinWait.SpinUntil(() => x[0].Watch(Gone, 0, 6) == Gone, 20_000), "the client is gone, and nobody knows");
            Assert.Equal((0, 0), (x[0].Abort(0), x[1].Abort(0)));
            Pause.AtLeast(50);
        }

        var entries = new RingEntry[4];
        Task<int> taking = OwnThread.Run(() => server.Take(0, entries, -1));
        Pause.AtLeast(50);
        Assert.False(taking.IsCompleted, "the taker came back with nothing");
        using var next = new PartsClient(LentOver.Http1, server.Port);
        PartsAnswer answer = next.Ask("/2");
        Assert.Equal(1, await taking.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken));
        var y = new Exchange(entries[0].Exchange);
        Assert.Equal(("/2", 0), (y.Target, y.Respond(200, "two")));
        Assert.Equal("two", next.UntilOver(answer).Text);
    }

    // ---- a server that ends ------------------------------------------------------------------------------------------

    /// <summary>
    /// A program gives parts without a pause while its server ends under it, so that some of them come when no worker takes them any more: they go nowhere, and what was lent with them is the program's again, each once, by the time that the server is destroyed.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Versions))]
    public async Task EndsWhileItsProgramGivesOn(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(5_000, 1);
        int taken = 0;
        using (var server = new PartsServer(over))
        {
            using PartsClient client = server.Connect();
            _ = client.Ask("/");
            Exchange x = server.Next();
            _ = Give(x, Begin, "begun");
            var clock = Stopwatch.StartNew();
            Task stopping = OwnThread.Run(server.Stop);
            Pause.AtLeast(4_700);
            for (int i = 0; ; i++)
            {
                long said = i % 2 == 0 ? x.Part(0, Octets("copied")) : lent.Part(x.Pointer, 0);
                if (said == Epipe)
                {
                    break;
                }

                Assert.InRange(said, 0, long.MaxValue);
                taken += i % 2;
                Assert.True(clock.Elapsed < TimeSpan.FromSeconds(20), "the server's grace has no end");
                if (clock.ElapsedMilliseconds < 4_970)                      // (and then as fast as it can, until the grace of five seconds is over)
                {
                    Thread.SpinWait(5_000);
                }
            }

            await stopping.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
            Assert.Equal(0, x.Part(End));
        }

        lent.AssertOver(taken);
    }
}
