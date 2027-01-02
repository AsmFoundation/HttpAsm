using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;

namespace HttpAsm.Tests;

/// <summary>Answers in parts beside each other: several requests of one connection, many connections at once, and a server that ends under them.</summary>
public sealed partial class PartsTests
{
    /// <summary>Asks for several things at once: over HTTP/1.1 in one piece, one request behind the other ("pipelined").</summary>
    /// <param name="client">The connection.</param>
    /// <param name="count">How many: /0, /1 and so on.</param>
    /// <param name="last">Over HTTP/1.1: more lines of the last one's head.</param>
    /// <returns>Their answers.</returns>
    private static PartsAnswer[] AskTogether(PartsClient client, int count, string last = "")
    {
        if (client.One is null)
        {
            return [.. Enumerable.Range(0, count).Select(i => client.Ask($"/{i}"))];
        }

        client.One.Send(string.Concat(Enumerable.Range(0, count).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n{(i == count - 1 ? last : "")}\r\n")));
        return [.. Enumerable.Range(0, count).Select(_ => client.Expect())];
    }

    /// <summary>
    /// Several requests of one connection are with the program at once, and it answers them in whatever order it likes, in parts and whole. Over HTTP/1.1 the client has the answers in the order of its requests all the same: what comes before its turn waits, and as the turn comes it goes on from there.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How requests come.</param>
    [Theory]
    [MemberData(nameof(WaysOfSeveral))]
    public void KeepsTheOrderOfTheRequests(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect();
        for (int round = 0; round < 3; round++)
        {
            PartsAnswer[] answers = AskTogether(client, 5);
            Exchange[] x = [.. Enumerable.Range(0, 5).Select(_ => server.Next()).OrderBy(Number)];
            _ = Give(x[2], Begin, "2a");
            _ = Give(x[2], 0, "2b");
            Assert.Equal(0, x[3].Respond(200, "three"));
            _ = Give(x[0], Begin, "0a");
            client.UntilHas(answers[0], 2);
            Assert.Equal(("0a", PartsEnd.None), (answers[0].Text, answers[0].End));
            _ = Give(x[1], Begin | End, "one");
            _ = Give(x[4], Begin);
            _ = Give(x[2], 0, "2c");
            _ = Give(x[0], 0, "0b");
            client.UntilHas(answers[0], 4);
            _ = Give(x[0], End, "0c");
            client.Until(() => answers[0].End != PartsEnd.None && answers[1].End != PartsEnd.None && answers[2].Length >= 6, "the first two, and what there is of the third");
            Assert.Equal(("0a0b0c", "one", "2a2b2c", PartsEnd.None), (answers[0].Text, answers[1].Text, answers[2].Text, answers[2].End));
            _ = Give(x[4], 0, "4a");
            _ = Give(x[2], End);
            client.Until(() => answers[3].End != PartsEnd.None && answers[4].Length >= 2, "the fourth, and what there is of the last");
            Assert.Equal(("three", "4a"), (answers[3].Text, answers[4].Text));
            _ = Give(x[4], End, "4b");
            client.Until(() => answers.All(answer => answer.End != PartsEnd.None), "all of them");
            Assert.All(answers, answer => Assert.Equal((200, PartsEnd.Whole), (answer.Status, answer.End)));
            Assert.Equal("4a4b", answers[4].Text);
        }

        GoesOn(server, client);
    }

    /// <summary>Lent parts of answers whose turn has not come wait as all of them do, and the program has them back behind it; what is lent and large holds up nobody but those behind it.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void LendsBeforeItsTurn(LentOver over)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. Enumerable.Range(0, 6).Select(i => new Lent(300_000 + i, i))];
        using (var server = new PartsServer(over))
        {
            using PartsClient client = server.Connect();
            PartsAnswer[] answers = AskTogether(client, 3);
            Exchange[] x = [.. Enumerable.Range(0, 3).Select(_ => server.Next()).OrderBy(Number)];
            for (int i = 2; i >= 0; i--)
            {
                Assert.True(lent[i].Part(x[i].Pointer, Begin) > 300_000 - 1);
                Assert.True(lent[i + 3].Part(x[i].Pointer, 0) > 300_000 - 1);
                _ = Give(x[i], End, $"end of {i}");
            }

            client.Until(() => answers.All(answer => answer.End != PartsEnd.None), "all of them");
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal([.. lent[i].Content, .. lent[i + 3].Content, .. Octets($"end of {i}")], answers[i].Content.ToArray());
            }

            AreOver(client, lent);
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// An answer that breaks off ends its HTTP/1.1 connection, and with it every answer behind it: whoever makes one of those hears that its client is gone, and nothing of theirs is sent or kept. What came before it is the client's, whole.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="code">What it breaks off with: 0 behind what was given, else at once.</param>
    /// <param name="turn">Whether its turn had come.</param>
    [Theory]
    [InlineData(LentOver.Http1, 0ul, true)]
    [InlineData(LentOver.Http1, 0ul, false)]
    [InlineData(LentOver.Http1, 2ul, true)]
    [InlineData(LentOver.Http1, 2ul, false)]
    [InlineData(LentOver.Http1Tls, 0ul, true)]
    [InlineData(LentOver.Http1Tls, 0ul, false)]
    [InlineData(LentOver.Http1Tls, 2ul, true)]
    [InlineData(LentOver.Http1Tls, 2ul, false)]
    public void TakesThoseBehindItAlong(LentOver over, ulong code, bool turn)
    {
        Platform.RequireLinuxX64();
        using var behind = new Lent(100_000, 1);
        using (var server = new PartsServer(over))
        {
            using PartsClient client = server.Connect();
            PartsAnswer[] answers = AskTogether(client, 4);
            Exchange[] x = [.. Enumerable.Range(0, 4).Select(_ => server.Next()).OrderBy(Number)];
            _ = Give(x[2], Begin, "never seen");
            Assert.True(behind.Part(x[2].Pointer, 0) >= 100_000);
            Assert.Equal(0u, server.Watch(x[2], Gone, 0, 2));
            Assert.Equal(0u, server.Watch(x[3], Gone, 0, 3));
            _ = Give(x[0], Begin, "first");
            client.UntilHas(answers[0], 5);
            if (turn)
            {
                _ = Give(x[0], End);
                client.UntilOver(answers[0]);
            }

            _ = Give(x[1], Begin, "broken");
            if (turn)
            {
                client.UntilHas(answers[1], 6);
            }

            Assert.Equal(0, x[1].Abort(code));
            if (!turn && code == 0)
            {
                Assert.True(server.HearsNothingFor(50), "gone, before the answer that breaks off has its turn");
                _ = Give(x[0], End, " and whole");
            }

            Assert.Equal([2, 3], ((nint[])[server.Hears(), server.Hears()]).Order());
            Assert.True(behind.IsOver(), "a part that nobody gets is kept");
            client.UntilOver(answers[3]);
            PartsEnd end = code == 0 ? PartsEnd.Cut : PartsEnd.Reset;
            Assert.Equal((turn ? "first" : code == 0 ? "first and whole" : "first", turn || code == 0 ? PartsEnd.Whole : end), (answers[0].Text, answers[0].End));
            Assert.Equal((turn || code == 0 ? "broken" : "", end), (answers[1].Text, answers[1].End));
            Assert.Equal((0, end, 0, end), (answers[2].Status, answers[2].End, answers[3].Status, answers[3].End));
            if (!turn && code != 0)
            {
                Assert.Equal(Epipe, x[0].Part(0, Octets("more")));
                Assert.Equal(0, x[0].Part(End));
            }

            Assert.Equal(Epipe, x[2].Part(0, Octets("more")));
            Assert.Equal(0, x[2].Part(End));
            Assert.Equal(0, x[3].Respond(200, "nobody reads it"));
            long began = Stopwatch.GetTimestamp();
            server.Stop();
            Assert.True(Stopwatch.GetElapsedTime(began).TotalMilliseconds < 3_000, "the stop waited for a connection that is gone");
        }

        behind.AssertOver();
    }

    /// <summary>
    /// The last request of a connection says that it is that: it comes to the program once those before it have their answers, and behind its own, in parts as well, the connection ends.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How requests come.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Ring)]
    [InlineData(LentOver.Http1Tls, LentBy.Ring)]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1Tls, LentBy.Handler)]
    public void EndsBehindTheLastOfSeveral(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect();
        PartsAnswer[] answers = AskTogether(client, 3, last: "Connection: close\r\n");
        Exchange[] x = by == LentBy.Ring ? [.. Enumerable.Range(0, 2).Select(_ => server.Next()).OrderBy(Number)] : [server.Next()];
        if (by == LentBy.Ring)
        {
            _ = Give(x[1], Begin, "second");
        }

        Assert.True(server.NoneFor(50), "a request that nobody may have yet");
        _ = Give(x[0], Begin, "fir");
        client.UntilHas(answers[0], 3);
        Assert.True(server.NoneFor(50), "a request that nobody may have yet, behind a first part");
        _ = Give(x[0], End, "st");
        if (by == LentBy.Handler)
        {
            x = [x[0], server.Next()];
            Assert.Equal("/1", x[1].Target);
            _ = Give(x[1], Begin, "second");
        }

        client.UntilHas(answers[1], 6);
        Assert.True(server.NoneFor(50), "the last one, before the second has its answer");
        _ = Give(x[1], End);
        Exchange last = server.Next();
        Assert.Equal("/2", last.Target);
        _ = Give(last, Begin, "the ");
        client.UntilHas(answers[2], 4);
        _ = Give(last, End, "last");
        client.UntilOver(answers[2]);
        Assert.Equal([("first", PartsEnd.Whole), ("second", PartsEnd.Whole), ("the last", PartsEnd.Whole)], answers.Select(answer => (answer.Text, answer.End)));
        Assert.Equal("close", answers[2].Field("connection"));
        Assert.True(client.One!.Ended(), "the connection goes on");
    }

    /// <summary>A client that leaves with several answers under way is gone for each of them: every program hears of it once, and what waits is given back.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(WaysOfSeveral))]
    public void HearsOfEveryAnswerThatNobodyGets(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. Enumerable.Range(0, 4).Select(i => new Lent(1 << 20, i))];
        using (var server = new PartsServer(over, by))
        {
            using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
            PartsAnswer[] answers = AskTogether(client, 4);
            Exchange[] x = [.. Enumerable.Range(0, 4).Select(_ => server.Next()).OrderBy(Number)];
            for (int i = 0; i < 4; i++)
            {
                Assert.Equal(0u, server.Watch(x[i], Gone, 0, i));
                _ = Give(x[i], Begin, "begun");
                Assert.True(lent[i].Part(x[i].Pointer, 0) >= 1 << 20);
            }

            client.UntilHas(answers[0], 5);
            client.Abort();
            Assert.Equal([0, 1, 2, 3], Enumerable.Range(0, 4).Select(_ => server.Hears()).Order());
            Assert.All(lent, one => Assert.True(one.IsOver()));
            Assert.Equal([0, 0, 0, 0], x.Select((one, i) => i % 2 == 0 ? (int)one.Part(End) : one.Abort(0)));
            Assert.True(server.HearsNothingFor(50), "a second word");
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// A stopping server waits for the answers that are under way, in parts as well, as long as its grace is: the client has its answer whole, and then the connection ends.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public async Task StopsBehindTheLastPart(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        _ = Give(x, Begin, "begun");
        client.UntilHas(answer, 5);
        Task stopping = OwnThread.Run(server.Stop);
        Pause.AtLeast(100);
        Assert.False(stopping.IsCompleted, "it did not wait");
        _ = Give(x, 0, ", stopped");
        client.UntilHas(answer, 14);
        _ = Give(x, End, ", whole");
        client.UntilOver(answer);
        Assert.Equal(("begun, stopped, whole", PartsEnd.Whole), (answer.Text, answer.End));
        client.StaysUntil(() => stopping.IsCompleted);
        await stopping.WaitAsync(TimeSpan.FromSeconds(4), TestContext.Current.CancellationToken);    // (its grace is longer: it did not wait on)
    }

    /// <summary>
    /// An answer that never ends holds a stop until its grace is over. Then its client is cut, its program hears of it, and what it says from then on is taken until the server is destroyed: no call touches what is gone, and everything that was lent is given back.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void StopsAsItsGraceIsOver(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var waiting = new Lent(8 << 20, 1);
        using var late = new Lent(5_000, 2);
        using (var server = new PartsServer(over, by))
        {
            using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
            using PartsClient other = server.Connect();
            PartsAnswer answer = client.Ask("/0");
            Exchange x = server.Next();
            PartsAnswer never = other.Ask("/1");
            Exchange y = server.Next();
            _ = Give(x, Begin, "begun");
            Assert.True(waiting.Part(x.Pointer, 0) >= 8 << 20);
            client.UntilHas(answer, 5);
            Assert.Equal(0u, server.Watch(x, Gone, 0, 1));
            server.Stop();
            Assert.True(waiting.IsOver(), "it has stopped, and keeps what was lent");
            Assert.Equal(1, server.Hears());
            Assert.Equal(Gone, server.Watch(x, Gone, 0, 2));
            Assert.Equal(Epipe, late.Part(x.Pointer, 0));
            Assert.Equal(0, late.Part(x.Pointer, End));
            Assert.Equal(1, late.Done);
            Assert.Equal(Gone, server.Watch(y, Gone, 0, 3));
            client.UntilOver(answer);
            other.UntilOver(never);
            Assert.NotEqual(PartsEnd.Whole, answer.End);
            Assert.NotEqual(PartsEnd.Whole, never.End);
            Assert.Equal(0, y.Abort(0));                                    // (nobody hears of it. But until its program lets go of it the server may not be destroyed)
        }

        waiting.AssertOver();
        late.AssertOver();
    }

    /// <summary>
    /// Many connections with several requests each, answered by several threads at once: parts of any size, copied and lent, as fast as the client takes them and no faster, between whole answers; clients that read slowly, and some that leave in the middle. Whoever stays gets every octet in its
    /// place, every lent part is given back once, and every wait ends.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How requests and events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task KeepsManyApart(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int connections = 12, rounds = 12, together = 4, threads = 4, room = 100_000;
        int seed = Random.Shared.Next();
        string what = $"seed {seed}, {over}, {by}";
        var lent = new ConcurrentBag<Lent>();
        using (var server = new PartsServer(over, by, workers: 2))
        {
            using var ends = new CancellationTokenSource();
            var work = new BlockingCollection<Writing>();
            var writing = new ConcurrentDictionary<nint, Writing>();
            long next = 0;
            Task requests = OwnThread.Run(() =>
            {
                while (server.TakeNext(ends.Token) is { } x)
                {
                    var one = new Writing(x, new Random(unchecked(seed + x.Target.GetHashCode(StringComparison.Ordinal))), (nint)Interlocked.Increment(ref next));
                    writing[one.Word] = one;
                    work.Add(one);
                }
            });
            Task events = OwnThread.Run(() =>
            {
                while (server.HearsNext(ends.Token) is { } word)
                {
                    if (writing.TryGetValue(word, out Writing? one))
                    {
                        one.Woken(work);
                    }
                }
            });
            Task[] answering = [.. Enumerable.Range(0, threads).Select(thread => OwnThread.Run(() =>
            {
                foreach (Writing one in work.GetConsumingEnumerable())
                {
                    if (one.Write(server, room, lent))
                    {
                        _ = writing.TryRemove(one.Word, out Writing? _);
                    }
                }
            }))];
            Task[] clients = [.. Enumerable.Range(0, connections).Select(c => OwnThread.Run(() =>
            {
                var random = new Random(unchecked(seed + (c * 7919)));
                bool leaves = c % 4 == 3, slow = c % 4 == 2;
                using PartsClient client = server.Connect(receiveBuffer: slow ? 16_384 : 0);
                for (int round = 0; round < rounds; round++)
                {
                    PartsAnswer[] answers = AskTogether(client, together);
                    if (leaves && round == rounds - 1)
                    {
                        client.UntilHas(answers[random.Next(together)], random.Next(30_000));
                        client.Abort();
                        return;
                    }

                    if (slow)
                    {
                        Pause.AtLeast(random.Next(8));
                    }

                    foreach (PartsAnswer answer in answers)
                    {
                        client.UntilOver(answer);
                        Assert.True(answer.End == PartsEnd.Whole, $"{what}, connection {c}, round {round}: {answer}");
                        int salt = int.Parse(answer.Field("x-salt")!, CultureInfo.InvariantCulture), length = int.Parse(answer.Field("x-length")!, CultureInfo.InvariantCulture);
                        byte[] came = answer.Content.ToArray();
                        int same = came.AsSpan().CommonPrefixLength(Lent.Octets(length, salt));
                        Assert.True(same == length && came.Length == length, $"{what}, connection {c}, round {round}: {answer}, {length} given, the first other one at {same}");
                    }
                }
            }))];
            await Task.WhenAll(clients).WaitAsync(TimeSpan.FromMinutes(2), TestContext.Current.CancellationToken);

            // (A client that left may have asked for more than was answered by then, and what the server had read of that still comes, one request behind another's answer. So the server ends first, and waits for all of them.)
            await OwnThread.Run(server.StopForGood).WaitAsync(TimeSpan.FromMinutes(1), TestContext.Current.CancellationToken);
            await Task.WhenAll(requests, events).WaitAsync(TimeSpan.FromMinutes(1), TestContext.Current.CancellationToken);
            Assert.True(SpinWait.SpinUntil(() => writing.IsEmpty, 20_000), $"{what}: {writing.Count} answers never ended");
            work.CompleteAdding();
            await Task.WhenAll(answering).WaitAsync(TestContext.Current.CancellationToken);
        }

        Assert.All(lent, one => one.AssertOver());
        foreach (Lent one in lent)
        {
            one.Dispose();
        }
    }

    /// <summary>An answer that <see cref="KeepsManyApart"/> gives, in parts that a seed chooses.</summary>
    /// <param name="x">The exchange.</param>
    /// <param name="random">Chooses.</param>
    /// <param name="word">What events say of it.</param>
    private sealed class Writing(Exchange x, Random random, nint word)
    {
        /// <summary>The content, of which <see cref="_given"/> octets were given.</summary>
        private byte[]? _content;

        /// <summary>How much of it was given.</summary>
        private int _given;

        /// <summary>1 while nobody writes and an event is waited for.</summary>
        private int _waits;

        /// <summary>1: an event came that nobody has looked at.</summary>
        private int _heard;

        /// <summary>What events say.</summary>
        public nint Word => word;

        /// <summary>An event came: whoever takes the next work goes on with this one, unless somebody is at it, who will see that it came.</summary>
        /// <param name="work">The work.</param>
        public void Woken(BlockingCollection<Writing> work)
        {
            Interlocked.Exchange(ref _heard, 1);
            if (Interlocked.CompareExchange(ref _waits, 0, 1) == 1)
            {
                work.Add(this);
            }
        }

        /// <summary>Gives as much as there is room for.</summary>
        /// <param name="server">The server.</param>
        /// <param name="room">How much may wait.</param>
        /// <param name="lent">Gets what was lent, or refused.</param>
        /// <returns>Whether the answer is over. Else an event brings it back to the work.</returns>
        public bool Write(PartsServer server, int room, ConcurrentBag<Lent> lent)
        {
            if (_content is null)
            {
                int salt = random.Next(1, 1 << 20), length = random.Next(4) switch { 0 => random.Next(40), 1 => random.Next(5_000), 2 => random.Next(100_000), _ => random.Next(600_000) };
                _content = Lent.Octets(length, salt);
                (string, string)[] fields = [("x-salt", $"{salt}"), ("x-length", $"{length}")];
                if (random.Next(4) == 0)
                {
                    Assert.Equal(0, x.Respond(200, _content, fields));
                    return true;
                }

                _given = random.Next(2) == 0 ? 0 : random.Next(length + 1);
                Assert.True(x.Part(Begin, _content[.._given], length: random.Next(2) == 0 ? (ulong)length : AnswerPart.Unknown, fields: fields) >= 0);
            }

            while (true)
            {
                if (_given == _content.Length)
                {
                    Assert.True(x.Part(End) >= 0);
                    return true;
                }

                Interlocked.Exchange(ref _heard, 0);
                uint so = server.Watch(x, Room | Gone, room, word);
                if ((so & Gone) != 0)
                {
                    Assert.Equal(0, random.Next(2) == 0 ? x.Abort(0) : (int)x.Part(End));
                    return true;
                }

                if (so == 0)
                {
                    Volatile.Write(ref _waits, 1);
                    Interlocked.MemoryBarrier();
                    if (Volatile.Read(ref _heard) == 0 || Interlocked.CompareExchange(ref _waits, 0, 1) == 0)
                    {
                        return false;                                       // (whoever hears of it brings it back)
                    }

                    continue;
                }

                int n = Math.Min(_content.Length - _given, random.Next(3) switch { 0 => random.Next(1, 200), 1 => random.Next(1, 20_000), _ => random.Next(1, 90_000) });
                long said;
                if (random.Next(2) == 0)
                {
                    said = x.Part(0, _content[_given..(_given + n)]);
                }
                else
                {
                    var part = new Lent(_content.AsSpan(_given, n));
                    said = part.Part(x.Pointer, 0);
                    if (said >= 0)
                    {
                        lent.Add(part);
                    }
                    else
                    {
                        part.AssertOver(0);
                        part.Dispose();
                    }
                }

                Assert.True(said >= 0 || said == Epipe, $"a part was refused: {said}");
                _given += said >= 0 ? n : 0;
            }
        }
    }
}
