using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Security.Authentication;

namespace HttpAsm.Tests;

/// <summary>
/// Answers whose content is lent (src/HttpAsm/loan.asm, httpasm_exchange_respond_borrowed): sent from the program's own memory, which is the program's again once
/// done() was called. Two things have to hold wherever an answer goes, over every version, whoever gives it: the client gets what was lent, octet by octet, and done()
/// comes once, not before the last octet was read, for every answer that was taken and for no other.
/// </summary>
/// <remarks>
/// Both are judged by <see cref="Lent"/>: done() writes the content over, so an octet that is read behind it arrives wrong. The tests with the trait <c>Heap</c> run again under
/// glibc's checked allocator (tests/run-linux.sh, run_heap), where nothing may be left behind either.
/// </remarks>
public sealed partial class LoanTests
{
    /// <summary>The shortest content that is lent and not copied, as a rule (driver.inc's HA_LOAN_LEAST).</summary>
    internal const int Least = 4_096;

    /// <summary>The shortest that is where another thread answers and its copy would need a block of its own (HA_LOAN_LEAST_FAR).</summary>
    private const int LeastFar = 1_024;

    /// <summary>The same where a handler answers over HTTP/1.1 (HA_LOAN_LEAST_HERE).</summary>
    private const int LeastHere = 8_192;

    /// <summary>And there, where the client's next request has come already (HA_LOAN_PIPED).</summary>
    private const int LeastPiped = 131_072;

    /// <summary>Lengths on both sides of the first three and between them, of a frame's and a record's 16 KiB, of a buffer's 64 KiB, of what a connection sends of a loan in one turn (a mebibyte), and past
    /// what a socket takes at once.</summary>
    private static readonly int[] s_lengths =
        [0, 1, LeastFar - 1, 2_000, 3_000, Least - 1, Least, Least + 1, LeastHere - 1, LeastHere, 16_383, 16_384, 16_385, 49_152, 65_536, 65_537, 100_003, (1 << 20) + 3, (5 << 20) + 1];

    /// <summary>Whether the content of one of <see cref="s_lengths"/> is copied where one is asked for behind the other.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">Who answers. Of another thread's the shorter ones are copied too where they have room beside their request. Over HTTP/1.1 that is behind its fields, in 4 KiB. Over HTTP/2 there are some
    /// 1,200 octets of it, too few for the first that is longer, and four thousand from then on (<see cref="GivesLongerAnswersRoomBesideTheirRequests"/>).</param>
    /// <param name="length">The content's length.</param>
    /// <returns>Whether it is.</returns>
    private static bool IsCopied(LentOver over, LentBy by, int length) => (over, by) switch
    {
        (LentOver.Http1 or LentOver.Http1Tls, LentBy.Handler) => length < LeastHere,
        (LentOver.Http1 or LentOver.Http1Tls, _) => length <= 3_000,
        (LentOver.Http2 or LentOver.Http2Tls, not LentBy.Handler) => length < Least && length != 2_000,
        _ => length < Least,
    };

    /// <summary>Every version, each with every way to answer.</summary>
    public static TheoryData<LentOver, LentBy> Ways
    {
        get
        {
            var ways = new TheoryData<LentOver, LentBy>();
            foreach (LentOver over in Enum.GetValues<LentOver>())
            {
                foreach (LentBy by in Enum.GetValues<LentBy>())
                {
                    ways.Add(over, by);
                }
            }

            return ways;
        }
    }

    /// <summary>Every version.</summary>
    public static TheoryData<LentOver> Versions => [.. Enum.GetValues<LentOver>()];

    /// <summary>The number that a request's target ends with: "/12".</summary>
    /// <param name="x">The request.</param>
    /// <returns>The number.</returns>
    private static int Number(Exchange x) => int.Parse(x.Target.AsSpan(1), CultureInfo.InvariantCulture);

    /// <summary>
    /// One connection asks for a content of every length: each arrives as it was lent, with its length and the answer's fields, and is the program's again once. A short one is
    /// that before the call returns, on the caller's thread, for it was copied; a long one that the handler answers with is not, whatever the socket would take: its program hears of it between the worker's turns.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">Who answers.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task SendsWhatWasLentAndGivesItBackOnce(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. s_lengths.Select((length, i) => new Lent(length, i + 1))];
        var at = new (int Said, int Done, int Thread)[lent.Length];
        int noted = 0;
        using (var server = new LoanServer(over, by, x =>
        {
            int i = Number(x);
            int said = lent[i].Answer(x.Pointer, 200, ("x-number", $"{i}"));
            at[i] = (said, by == LentBy.Handler || IsCopied(over, by, lent[i].Length) ? lent[i].Done : -1, Environment.CurrentManagedThreadId);      // (another thread's may be over by now, or not)
            Interlocked.Increment(ref noted);
        }))
        {
            using LoanClient client = server.Connect();
            for (int i = 0; i < lent.Length; i++)
            {
                LoanAnswer answer = await client.Get($"/{i}");
                Assert.Equal((200, $"{i}", $"{lent[i].Length}"), (answer.Status, answer.Field("x-number"), answer.Field("content-length")));
                lent[i].AssertCame(answer.Body, $"{over}, {by}");
                client.AwaitOver(lent[i]);
                Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref noted) > i, 10_000));     // (all of it may be over before the one who answered goes on)
                bool copied = IsCopied(over, by, lent[i].Length);
                Assert.Equal((0, copied ? 1 : by == LentBy.Handler ? 0 : -1), (at[i].Said, at[i].Done));
                Assert.True(!copied || lent[i].DoneOn == at[i].Thread, "a content that was copied is over on the caller's thread");
                Assert.True(copied || by == LentBy.Handler || lent[i].DoneOn != at[i].Thread, "a lent one on the worker's");
            }
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// An HTTP/2 stream has room beside its request for the answer that another thread gives, and more of it where the answers need that (HA_H2_STREAM_LARGE): the first one of 2,000 octets finds too little
    /// and is lent, those behind it are copied into theirs, on the caller's thread, until 32 answers in a row were short; and so again. Each comes as it was given, whichever kind of block its
    /// stream had, and whichever the one before it.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Thread)]
    [InlineData(LentOver.Http2, LentBy.Ring)]
    [InlineData(LentOver.Http2Tls, LentBy.Ring)]
    [Trait("Heap", "checked")]
    public async Task GivesLongerAnswersRoomBesideTheirRequests(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int longer = 2_000, answers = 32;                             // (driver.inc's HA_H2_LARGE_FOR)
        (int Length, bool Copied)[] each =
        [
            (longer, false), (longer, true), (longer, true),
            .. Enumerable.Repeat((10, true), answers - 1), (longer, true),  // (one more short one, and it would have been lent)
            .. Enumerable.Repeat((10, true), answers), (longer, false), (longer, true),
            (3_500, true), (Least - 1, true), (longer, true),
            .. Enumerable.Repeat((Least, false), answers), (longer, false), // (one that is lent in any case needs no room)
            .. Enumerable.Repeat((1_000, true), answers + 1), (longer, false),
            .. Enumerable.Repeat((10, true), answers), (1_300, false), (1_300, true),   // (it would just have had room, but for the 256 octets that are kept for an answer's fields)
        ];
        Lent[] lent = [.. each.Select((one, i) => new Lent(one.Length, i))];
        var callers = new int[lent.Length];
        using (var server = new LoanServer(over, by, x =>
        {
            int i = Number(x);
            callers[i] = Environment.CurrentManagedThreadId;
            Assert.Equal(0, lent[i].Answer(x.Pointer));
        }))
        {
            using LoanClient client = server.Connect();
            for (int i = 0; i < lent.Length; i++)
            {
                lent[i].AssertCame((await client.Get($"/{i}")).Body, $"answer {i}");
                client.AwaitOver(lent[i]);
                Assert.True(each[i].Copied == (lent[i].DoneOn == callers[i]), $"answer {i}, {lent[i].Length} octets, was {(each[i].Copied ? "lent" : "copied")}");
            }
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// A content that the answer does not have, a HEAD's, a 204's and a 304's, is never read, and is the program's before the call returns: it may be NULL. The answer says what it would say
    /// without a loan, and the next one on the connection is whole.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">Who answers.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task GivesBackAtOnceWhatIsNotSent(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        (string Method, int Status, string? Length)[] cases = [("HEAD", 200, "100000"), ("GET", 204, null), ("GET", 304, null), ("HEAD", 404, "100000"), ("GET", 200, "40000")];
        Lent[] lent = [.. cases.Select((_, i) => new Lent(40_000, i))];
        var done = new int[cases.Length];
        using (var server = new LoanServer(over, by, x =>
        {
            int i = Number(x);
            int said = i < 4 ? lent[i].AnswerWithoutIt(x.Pointer, cases[i].Status, 100_000) : lent[i].Answer(x.Pointer);
            done[i] = said == 0 ? i < 4 ? lent[i].Done : 1 : said;
        }))
        {
            using LoanClient client = server.Connect();
            for (int i = 0; i < cases.Length; i++)
            {
                LoanAnswer answer = await client.Get($"/{i}", cases[i].Method);
                Assert.Equal((cases[i].Status, cases[i].Length), (answer.Status, answer.Field("content-length")));
                Assert.Equal(i == 4 ? lent[i].Content : [], answer.Body);
            }

            client.AwaitOver(lent[4]);
        }

        Assert.Equal([1, 1, 1, 1, 1], done);
        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// Nor does an interim status have a content, which a handler may answer with over HTTP/1.1 (<see cref="AltSvcTests"/> does): what is lent to a 103 is the program's at once, and what the client
    /// reads behind that head is the next answer.
    /// </summary>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentBy.Handler)]
    [InlineData(LentBy.Thread)]
    [InlineData(LentBy.Ring)]
    [Trait("Heap", "checked")]
    public void GivesBackAtOnceWhatAnInterimStatusHas(LentBy by)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. Enumerable.Range(0, 4).Select(i => new Lent(200_000, i))];
        var done = new int[lent.Length];
        using (var server = new LoanServer(LentOver.Http1, by, x =>
        {
            int i = Number(x);
            int said = lent[i].Answer(x.Pointer, (ushort)(i % 2 == 0 ? 103 : 200));
            done[i] = said == 0 ? i % 2 == 0 ? lent[i].Done : 1 : said;
        }))
        {
            using var client = new RawConnection(server.Port);
            for (int i = 0; i < lent.Length; i++)
            {
                client.Send($"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n");
                RawResponse answer = client.ReadResponse();
                Assert.Equal((i % 2 == 0 ? 103 : 200, i % 2 == 0 ? 0 : 200_000), (answer.Status, answer.Body.Length));
                Assert.True(i % 2 == 0 || answer.Body.AsSpan().SequenceEqual(lent[i].Content), $"answer {i} is another's");
            }

            Assert.All(lent, one => Assert.True(one.IsOver()));
        }

        Assert.Equal([1, 1, 1, 1], done);
        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// An answer that is refused takes nothing: a status that there is not, a 205 with a content, a field that nobody may send, a length that nobody knows. done() does not come, the content stays as it is,
    /// and the next call may lend it; and one more call behind the handler's own answer is refused too.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">Who answers.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task LeavesTheProgramWhatWasRefused(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(100_000);
        int[] said = [];
        int done = -1;
        using (var server = new LoanServer(over, by, x =>
        {
            said =
            [
                lent.Answer(x.Pointer, 99),
                lent.Answer(x.Pointer, 600),
                lent.Answer(x.Pointer, 205),
                lent.Answer(x.Pointer, 200, ("x-number", "a\nb")),
                lent.Answer(x.Pointer, 200, ("x number", "a")),
                lent.AnswerWithoutIt(x.Pointer, 200, nuint.MaxValue),
            ];
            done = lent.Done;
            Assert.Equal(0, lent.Answer(x.Pointer, 200, ("x-number", "right")));
            Assert.True(by != LentBy.Handler || lent.Answer(x.Pointer) < 0, "answered twice");      // (one that was deferred is nobody's any more)
        }))
        {
            using LoanClient client = server.Connect();
            LoanAnswer answer = await client.Get("/");
            Assert.Equal((200, "right"), (answer.Status, answer.Field("x-number")));
            lent.AssertCame(answer.Body, "behind six that were refused");
            client.AwaitOver(lent);
        }

        Assert.All(said, one => Assert.True(one < 0, string.Join(", ", said)));
        Assert.Equal(0, done);
        lent.AssertOver();
    }

    /// <summary>
    /// The requests that a client sends in one piece over HTTP/1.1 are answered in their order, whatever is lent and whatever copied, and whoever answers them: from a ring, whose program has them all at
    /// once, in any order. Nothing leaves ahead of a lent content that came before it, and all of them are over once. What a handler lends in the middle of them is copied after all unless it is long
    /// (HA_LOAN_PIPED), and its program's before the call returns.
    /// </summary>
    /// <param name="over">HTTP/1.1, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1, LentBy.Thread)]
    [InlineData(LentOver.Http1, LentBy.Ring)]
    [InlineData(LentOver.Http1Tls, LentBy.Handler)]
    [InlineData(LentOver.Http1Tls, LentBy.Thread)]
    [InlineData(LentOver.Http1Tls, LentBy.Ring)]
    [Trait("Heap", "checked")]
    public void AnswersAPipelineInItsOrder(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int count = 28;                                               // (a connection hands over 32 at the most)
        int[] lengths = [Least, 10, 100_000, 300_000, 0, 1_500, 5_000, 1 << 20, 40_000, LeastPiped - 1, LeastPiped];
        var random = new Random(5);
        for (int round = 0; round < 12; round++)
        {
            Lent[] lent = [.. Enumerable.Range(0, count).Select(i => new Lent(lengths[random.Next(lengths.Length)], i))];
            var waiting = new List<Exchange>();
            using (var server = new LoanServer(over, by, x =>
            {
                waiting.Add(x);
                if (by == LentBy.Ring && waiting.Count < count)
                {
                    return;                                                 // (all of them first: then none is answered in the order of their coming but by chance)
                }

                Exchange[] all = [.. waiting];
                waiting.Clear();
                random.Shuffle(all);
                Assert.All(all, one =>
                {
                    int i = Number(one);
                    Assert.Equal(0, lent[i].Answer(one.Pointer, 200, ("x-number", $"{i}")));
                    Assert.True(by != LentBy.Handler || lent[i].Done == (lent[i].Length < (i < count - 1 ? LeastPiped : LeastHere) ? 1 : 0), $"{lent[i].Length} octets, answer {i}");
                });
            }))
            {
                using var client = new LoanWire(server.Port, over == LentOver.Http1Tls);
                client.Send(string.Concat(Enumerable.Range(0, count).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n")));
                for (int i = 0; i < count; i++)
                {
                    LoanAnswer answer = client.Read();
                    Assert.Equal((200, $"{i}"), (answer.Status, answer.Field("x-number")));
                    lent[i].AssertCame(answer.Body, $"round {round}, answer {i}");
                }

                Assert.All(lent, one => Assert.True(one.IsOver()));
            }

            Assert.All(lent, one => one.AssertOver());
            Array.ForEach(lent, one => one.Dispose());
        }
    }

    /// <summary>
    /// The answers that a ring's program gives to requests which came in one piece leave together, lent or not, as long as they are not long (HA_LOAN_PIPED_FAR): copied, behind one another, they fill the
    /// records of TLS. Longer ones are lent, and each begins a record of its own behind its head's; and so is a short one whose request came alone, for nothing leaves with it. Nothing but the records shows it,
    /// and what they cost. The program answers the first request last, so that the worker has all the answers when their turn comes.
    /// </summary>
    /// <param name="length">How many octets each has.</param>
    /// <param name="each">How many records each takes at the most.</param>
    /// <param name="least">And at the least.</param>
    [Theory]
    [InlineData(32_767, 2.2, 1.9)]
    [InlineData(32_768, 3, 3)]
    public void GathersWhatARingAnswersTogether(int length, double each, double least)
    {
        Platform.RequireLinuxX64();
        const int count = 20;
        Lent[] lent = [.. Enumerable.Range(0, count + 2).Select(i => new Lent(i < count ? length : 16_000, i))];
        var waiting = new Stack<Exchange>();
        using (var server = new LoanServer(LentOver.Http1Tls, LentBy.Ring, x =>
        {
            waiting.Push(x);
            if (Number(x) < count && waiting.Count < count)
            {
                return;                                                     // (all of them first)
            }

            while (waiting.Count > 0)
            {
                Exchange one = waiting.Pop();
                Assert.Equal(0, lent[Number(one)].Answer(one.Pointer));
            }
        }))
        {
            using var client = new LoanWire(server.Port, tls: true);
            client.Send($"GET /{count} HTTP/1.1\r\nHost: t\r\n\r\n");
            lent[count].AssertCame(client.Read().Body, "the first");        // (with it the tickets came)
            int before = client.Records;
            client.Send($"GET /{count + 1} HTTP/1.1\r\nHost: t\r\n\r\n");
            lent[count + 1].AssertCame(client.Read().Body, "one alone");
            Assert.Equal(2, client.Records - before);                       // its head's, and its content's; copied they would be in one
            before = client.Records;
            client.Send(string.Concat(Enumerable.Range(0, count).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n")));
            for (int i = 0; i < count; i++)
            {
                lent[i].AssertCame(client.Read().Body, $"answer {i}");
            }

            Assert.InRange(client.Records - before, least * count, each * count);
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// The shortest content that is lent where the copy has no room beside its request, as none has among so many requests that a ring's program gets together (HA_LOAN_LEAST_FAR): one that is an octet
    /// shorter is copied by the thread that answers, and the program's before its call returns; the worker takes the other one, and says so later.
    /// </summary>
    [Fact]
    public void LendsNoneThatIsShorter()
    {
        Platform.RequireLinuxX64();
        const int count = 28;
        Lent[] lent = [.. Enumerable.Range(0, count).Select(i => new Lent(LeastFar - i % 2, i))];
        var waiting = new List<Exchange>();
        int caller = 0;
        using (var server = new LoanServer(LentOver.Http1, LentBy.Ring, x =>
        {
            waiting.Add(x);
            if (waiting.Count < count)
            {
                return;                                                     // (all of them first: then they were handed over together)
            }

            caller = Environment.CurrentManagedThreadId;
            Assert.All(waiting, one => Assert.Equal(0, lent[Number(one)].Answer(one.Pointer)));
        }))
        {
            using var client = new LoanWire(server.Port, tls: false);
            client.Send(string.Concat(Enumerable.Range(0, count).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n")));
            for (int i = 0; i < count; i++)
            {
                lent[i].AssertCame(client.Read().Body, $"answer {i}");
            }

            Assert.All(lent, one => Assert.True(one.IsOver()));
        }

        // (The first one is the connection's own, which has 4 KiB of room.)
        Assert.All(lent.Skip(1), one => Assert.True((one.DoneOn == caller) == (one.Length < LeastFar), $"{one.Length} octets were {(one.DoneOn == caller ? "copied" : "lent")}"));
        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// Of several requests in one piece the fourth asks to close: its answer, a lent one, is the last that leaves, whole, and the connection ends in order behind it. What is lent to the
    /// ones behind that answer, if they were handed over at all, goes nowhere and is over all the same.
    /// </summary>
    /// <param name="over">HTTP/1.1, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1, LentBy.Thread)]
    [InlineData(LentOver.Http1, LentBy.Ring)]
    [InlineData(LentOver.Http1Tls, LentBy.Handler)]
    [InlineData(LentOver.Http1Tls, LentBy.Thread)]
    [InlineData(LentOver.Http1Tls, LentBy.Ring)]
    [Trait("Heap", "checked")]
    public void ClosesBehindTheLastOne(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        for (int round = 0; round < 8; round++)
        {
            Lent[] lent = [.. Enumerable.Range(0, 7).Select(i => new Lent(200_000 + i, i))];
            var said = new int?[lent.Length];
            using (var server = new LoanServer(over, by, x =>
            {
                int i = Number(x);
                if (round % 2 == 1)
                {
                    Pause.AtLeast(i == 0 ? 10 : 0);                         // (the others' answers come behind the first one's now and then, and ahead of it)
                }

                said[i] = lent[i].Answer(x.Pointer);
            }))
            {
                using var client = new LoanWire(server.Port, over == LentOver.Http1Tls);
                client.Send(string.Concat(Enumerable.Range(0, 7).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n{(i == 3 ? "Connection: close\r\n" : "")}\r\n")));
                for (int i = 0; i < 4; i++)
                {
                    lent[i].AssertCame(client.Read().Body, $"answer {i}");
                }

                Assert.True(client.Ended());
            }

            Assert.All(said, (one, i) => Assert.True(i < 4 ? one == 0 : one is 0 or null, $"answer {i}: {one}"));
            Assert.All(lent, (one, i) => one.AssertOver(said[i] is null ? 0 : 1));
            Array.ForEach(lent, one => one.Dispose());
        }
    }

    /// <summary>A client that speaks HTTP/1.0, one that asks to close, and one that ends its own side behind its request, get their lent answer whole, and then the connection's end.</summary>
    /// <param name="over">HTTP/1.1, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1, LentBy.Thread)]
    [InlineData(LentOver.Http1Tls, LentBy.Handler)]
    [InlineData(LentOver.Http1Tls, LentBy.Thread)]
    public void EndsTheConnectionBehindALentAnswer(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        string[] requests = ["GET /0 HTTP/1.0\r\n\r\n", "GET /1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n", "GET /2 HTTP/1.1\r\nHost: t\r\n\r\n"];
        Lent[] lent = [.. requests.Select((_, i) => new Lent(3 << 20, i))];
        using (var server = new LoanServer(over, by, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer))))
        {
            for (int i = 0; i < requests.Length; i++)
            {
                using var client = new LoanWire(server.Port, over == LentOver.Http1Tls, receiveBuffer: 1 << 16);
                client.Send(requests[i]);
                if (i == 2)
                {
                    client.ShutdownSend();
                }

                lent[i].AssertCame(client.Read().Body, $"request {i}");
                Assert.True(client.Ended());
                Assert.True(lent[i].IsOver());
            }
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>A request that comes while a lent answer leaves is answered behind it, and so is a large one whose content comes in the meantime.</summary>
    /// <param name="over">HTTP/1.1, in the clear or over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    public async Task AnswersWhatCameMeanwhile(LentOver over)
    {
        Platform.RequireLinuxX64();
        using Lent first = new(8 << 20, 1), second = new(60_000, 2);
        using (var server = new LoanServer(over, LentBy.Handler, x => Assert.Equal(0, x.Target == "/0" ? first.Answer(x.Pointer)
            : x.Target == "/1" ? x.Respond(200, $"{x.Body.Length}") : second.Answer(x.Pointer)), edit: (ref ServerOptions o) => o.MaxBody = 4 << 20))
        {
            using var client = new LoanWire(server.Port, over == LentOver.Http1Tls, receiveBuffer: 1 << 16);
            client.Send("GET /0 HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal(200, client.ReadHead().Status);
            byte[] came = new byte[first.Length];
            client.ReadExactly(came.AsSpan(0, 100_000));                    // (it is on its way, and the client's buffer and the server's hold a fraction of the rest)
            Task sending = OwnThread.Run(() => client.Send($"POST /1 HTTP/1.1\r\nHost: t\r\nContent-Length: {3 << 20}\r\n\r\n{new string('x', 3 << 20)}GET /2 HTTP/1.1\r\nHost: t\r\n\r\n"));
            client.ReadExactly(came.AsSpan(100_000));
            first.AssertCame(came, "the first");
            Assert.Equal($"{3 << 20}", System.Text.Encoding.Latin1.GetString(client.Read().Body));
            second.AssertCame(client.Read().Body, "the last");
            await sending;
        }

        first.AssertOver();
        second.AssertOver();
    }

    /// <summary>
    /// A client that goes in the middle of a lent answer, with a reset, takes nothing with it: the content is the program's again soon, once, and the next client is served.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">Who answers.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    [Trait("Heap", "checked")]
    public async Task ForgetsAClientThatGoesInTheMiddle(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. Enumerable.Range(0, 6).Select(i => new Lent(12 << 20, i)), new Lent(100_000, 6)];
        using (var server = new LoanServer(over, by, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer))))
        {
            for (int i = 0; i < lent.Length - 1; i++)
            {
                await LeaveInTheMiddle(over, server.Port, i, reset: i % 2 == 0);
                Assert.True(lent[i].IsOver(), $"client {i} went, and done() did not come");
            }

            using LoanClient next = server.Connect();
            lent[^1].AssertCame((await next.Get($"/{lent.Length - 1}")).Body, "the next client");
            next.AwaitOver(lent[^1]);
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>A client that asks for a number, reads a part of the answer, and is gone.</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="number">The number.</param>
    /// <param name="reset">Whether it resets its connection, or (HTTP/2, HTTP/3) says that it wants no more of this answer and stays.</param>
    /// <returns>Its end.</returns>
    private static async Task LeaveInTheMiddle(LentOver over, int port, int number, bool reset)
    {
        switch (over)
        {
            case LentOver.Http1 or LentOver.Http1Tls:
                using (var one = new LoanWire(port, over == LentOver.Http1Tls, receiveBuffer: 1 << 16))
                {
                    one.Send($"GET /{number} HTTP/1.1\r\nHost: t\r\n\r\n");
                    Assert.Equal(200, one.ReadHead().Status);
                    one.ReadExactly(new byte[300_000]);
                    if (reset)
                    {
                        one.Abort();
                    }
                }

                break;
            case LentOver.Http2:
                using (var two = new H2Connection(port, receiveBuffer: 1 << 16, (4, 1 << 20)))
                {
                    two.SendRequest(1, true, "GET", $"/{number}");
                    for (int had = 0; had < 50_000;)                        // (the connection's window ends it at 64 KiB)
                    {
                        had += two.ReadFrame() is { Type: H2Connection.Data } data ? data.Payload.Length : 0;
                    }

                    if (reset)
                    {
                        two.Abort();
                    }
                    else
                    {
                        two.SendU32(H2Connection.RstStream, 1, H2Connection.Cancel);
                        two.SendFrame(H2Connection.Ping, 0, 0, new byte[8]);
                        _ = two.Expect(H2Connection.Ping);                  // (it stays, and the server has met the reset)
                    }
                }

                break;
            case LentOver.Http2Tls:
                using (var client = new LoanClient(over, port))
                {
                    await client.GoInTheMiddle($"/{number}");
                }

                break;
            default:
                using (var three = new H3Client(port))
                {
                    Assert.True(three.Connect());
                    ulong stream = three.Send(H3Client.Request("GET", $"/{number}"));
                    three.Quic.Pump(() => three.Quic.Connection.Delivered(stream).Data.Length > 300_000, 10_000, "a part of the answer");
                    if (!reset)
                    {
                        Assert.Equal(0, three.Quic.Connection.StopStream(stream, H3Codes.RequestCancelled));
                        three.Quic.Run(50);
                    }
                }

                break;
        }
    }

    /// <summary>
    /// The program answers a client that is gone already, or that wants its answer no more: it cannot know, so the call takes the content, and gives it back once. Some of a connection's requests are
    /// answered before the client goes and some behind, in any order.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http3)]
    [Trait("Heap", "checked")]
    public void TakesAnAnswerThatNobodyWaitsFor(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int each = 6;
        var random = new Random(23);
        using var came = new BlockingCollection<Exchange>();
        var all = new List<Lent>();
        using (var server = new LoanServer(over, LentBy.Ring, came.Add))
        {
            for (int round = 0; round < 40; round++)
            {
                Action leave = Ask(over, server.Port, each, random);
                Exchange[] taken = [.. Enumerable.Range(1, each).Select(i => came.TakeSoon($"round {round}: request {i} of {each}"))];
                random.Shuffle(taken);
                int before = random.Next(each + 1);
                void Answer(Exchange x)
                {
                    var lent = new Lent(random.Next(3) == 0 ? 500 : random.Next(Least, 400_000), all.Count);
                    all.Add(lent);
                    Assert.Equal(0, lent.Answer(x.Pointer));
                }

                Array.ForEach(taken[..before], Answer);
                leave();
                Pause.AtLeast(random.Next(2) * 3);                          // (the worker hears of it before the answers, or behind them)
                Array.ForEach(taken[before..], Answer);
            }

            Assert.All(all, one => Assert.True(one.IsOver()));
        }

        Assert.All(all, one => one.AssertOver());
        all.ForEach(one => one.Dispose());
    }

    /// <summary>A client that sends requests in one piece, over a connection of its own.</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="count">How many requests.</param>
    /// <param name="random">Decides whether it goes with a reset or in order.</param>
    /// <returns>What makes it go.</returns>
    private static Action Ask(LentOver over, int port, int count, Random random)
    {
        bool reset = random.Next(2) == 0;
        if (over == LentOver.Http2)
        {
            var two = new H2Connection(port);
            two.SendFrames([.. Enumerable.Range(0, count).Select(i =>
                (H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1 + 2 * i, two.RequestBlock("GET", $"/{i}")))]);
            return () =>
            {
                two.SendU32(H2Connection.RstStream, 1 + 2 * random.Next(count), H2Connection.Cancel);
                if (reset)
                {
                    two.Abort();
                }

                two.Dispose();
            };
        }

        if (over == LentOver.Http3)
        {
            var three = new H3Client(port);
            Assert.True(three.Connect());
            ulong[] streams = [.. Enumerable.Range(0, count).Select(i => three.Send(H3Client.Request("GET", $"/{i}")))];
            three.Quic.Run(20);
            return () =>
            {
                if (!reset)
                {
                    _ = three.Quic.Connection.StopStream(streams[random.Next(count)], H3Codes.RequestCancelled);
                    three.Quic.Run(5);
                }

                three.Dispose();
            };
        }

        var one = new LoanWire(port, over == LentOver.Http1Tls);
        one.Send(string.Concat(Enumerable.Range(0, count).Select(i => $"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n")));
        return () =>
        {
            if (reset)
            {
                one.Abort();
            }

            one.Dispose();
        };
    }

    /// <summary>
    /// Answers that come once the server has stopped wait in a queue that no worker looks at. What was lent to them is the program's again when the server goes, on the thread that ends it,
    /// and not before.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    [Trait("Heap", "checked")]
    public void GivesBackWhatCameBehindTheStopWhenItEnds(LentOver over)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig? tls = over is LentOver.Http1Tls or LentOver.Http2Tls ? HttpsServerTests.Config() : null;
        using QuicServerConfig? quic = over == LentOver.Http3 ? new QuicServerConfig(protocols: ["h3"]) : null;
        Lent[] lent = [.. Enumerable.Range(0, 4).Select(i => new Lent(100_000, i))];
        nint config = tls?.Pointer ?? 0;
        using (var server = DeliveryServer.Ringed(64, edit: (ref ServerOptions o) =>
        {
            quic?.Options().Invoke(ref o);
            o.Tls = config;
        }))
        {
            Task<LoanAnswer>[] asked = [.. lent.Select((_, i) => OwnThread.Run(() =>
            {
                using var client = new LoanClient(over, server.Port);
                return client.Get($"/{i}").GetAwaiter().GetResult();
            }))];
            nint[] taken = new nint[lent.Length];
            for (int had = 0; had < taken.Length;)
            {
                int n = server.Take(0, taken.AsSpan(had), 10_000);
                Assert.True(n > 0, $"{had} requests came, then {n}");
                had += n;
            }

            server.Stop();                                                  // (its five seconds of grace, for these)
            for (int i = 0; i < taken.Length; i++)
            {
                Assert.Equal(0, lent[i].Answer(taken[i]));
            }

            Pause.AtLeast(20);
            Assert.All(lent, one => Assert.Equal(0, one.Done));
            Assert.All(asked, one => Assert.ThrowsAny<Exception>(() => one.GetAwaiter().GetResult()));
        }

        Assert.All(lent, one =>
        {
            one.AssertOver();
            Assert.Equal(Environment.CurrentManagedThreadId, one.DoneOn);
        });
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// A stop lets a lent answer that is on its way leave: a client that reads on has it whole, and one that reads nothing is cut at the grace's end. Both contents are the program's again when the
    /// stop returns.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    public async Task LetsALentAnswerLeaveWhileItStops(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int length = 24 << 20;                                        // (past all that two sockets and their kernel hold)
        Lent[] lent = [new Lent(length, 1), new Lent(length, 2)];
        using (var server = new LoanServer(over, LentBy.Handler, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer))))
        {
            byte[] came = new byte[length];
            if (over == LentOver.Http2)
            {
                using H2Connection reads = Wide(server.Port), idles = Wide(server.Port);
                idles.SendRequest(1, true, "GET", "/1");
                reads.SendRequest(1, true, "GET", "/0");
                Assert.Equal(H2Connection.Headers, reads.ExpectOn(H2Connection.Headers, 1).Type);
                Task stopping = OwnThread.Run(server.Stop);
                Pause.AtLeast(100);
                for (int had = 0; had < length;)
                {
                    H2Frame frame = reads.ExpectOn(H2Connection.Data, 1);
                    frame.Payload.CopyTo(came, had);
                    had += frame.Payload.Length;
                }

                await stopping;
            }
            else
            {
                using LoanWire reads = new(server.Port, over == LentOver.Http1Tls, 1 << 16), idles = new(server.Port, over == LentOver.Http1Tls, 1 << 16);
                idles.Send("GET /1 HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(200, idles.ReadHead().Status);
                reads.Send("GET /0 HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(200, reads.ReadHead().Status);
                Task stopping = OwnThread.Run(server.Stop);
                Pause.AtLeast(100);
                reads.ReadExactly(came);
                await stopping;
            }

            Assert.Equal((1, 1), (lent[0].Done, lent[1].Done));
            lent[0].AssertCame(came, "the client that read on");
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>An HTTP/2 connection with a small receive buffer, small segments and windows of a gibibyte: its socket holds an answer back, and no window does.</summary>
    /// <param name="port">The server's port.</param>
    /// <returns>The connection.</returns>
    private static H2Connection Wide(int port)
    {
        var connection = H2Connection.WithSmallSegments(port, 1 << 16, 1_400, (4, 1 << 30));
        connection.SendU32(H2Connection.WindowUpdate, 0, 1 << 30);
        return connection;
    }

    /// <summary>
    /// done() may answer others, and lend again: of a dozen connections' requests, all deferred, the first is answered, and each one's end answers the next. All of it on the worker, one inside the other's end.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Versions))]
    public async Task AnswersTheNextOneFromDone(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int count = 12;
        var waiting = new ConcurrentQueue<nint>();
        var failures = new ConcurrentQueue<int>();
        var lent = new Lent[count];
        void Next(int i)
        {
            if (i < count && waiting.TryDequeue(out nint x) && lent[i].Answer(x, 200, ("x-number", $"{i}")) is var said and not 0)
            {
                failures.Enqueue(said);
            }
        }

        for (int i = 0; i < count; i++)
        {
            int next = i + 1;
            lent[i] = new Lent(Least + i, i, () => Next(next));
        }

        using (var server = new LoanServer(over, LentBy.Ring, x => waiting.Enqueue(x.Pointer)))
        {
            Task<LoanAnswer>[] asked = [.. Enumerable.Range(0, count).Select(i => OwnThread.Run(() =>
            {
                using LoanClient client = server.Connect();
                LoanAnswer answer = client.Get($"/{i}").GetAwaiter().GetResult();
                client.AwaitOver(lent[int.Parse(answer.Field("x-number")!, CultureInfo.InvariantCulture)]);
                return answer;
            }))];
            Assert.True(SpinWait.SpinUntil(() => waiting.Count == count, 20_000), $"{waiting.Count} requests came");
            Next(0);
            foreach (LoanAnswer answer in await Task.WhenAll(asked))
            {
                lent[int.Parse(answer.Field("x-number")!, CultureInfo.InvariantCulture)].AssertCame(answer.Body, "one of a chain");
            }
        }

        Assert.Empty(failures);
        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// Without a function the server writes 1 where the context points, once it reads the content no more: at once for a content that it copied, and for a lent one not while a part of it is still to
    /// leave. Without either nobody is told, and the content arrives all the same.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Versions))]
    public async Task WritesAFlagWhereThereIsNoFunction(LentOver over)
    {
        Platform.RequireLinuxX64();
        using Lent small = new(1_000, 1), large = new(2 << 20, 2), untold = new(300_000, 3);
        using var flags = new NativeFlags(3);
        uint atOnce = 9, before = 9;
        using (var server = new LoanServer(over, LentBy.Handler, x =>
        {
            Lent lent = x.Target == "/0" ? small : x.Target == "/1" ? large : untold;
            Assert.Equal(0, lent.AnswerWithFlag(x.Pointer, x.Target == "/0" ? flags.At(0) : x.Target == "/1" ? flags.At(1) : 0));
            (atOnce, before) = (flags[0], flags[1]);
        }))
        {
            using LoanClient client = server.Connect();
            small.AssertCame((await client.Get("/0")).Body, "a content that was copied");
            Assert.Equal((1u, 0u), (atOnce, before));
            large.AssertCame((await client.Get("/1")).Body, "a lent one");
            Assert.Equal((1u, 0u), (atOnce, before));
            untold.AssertCame((await client.Get("/2")).Body, "one that nobody asks after");      // (which over HTTP/3 brings the acknowledgments of the one before it too)
            Assert.True(SpinWait.SpinUntil(() => flags[1] != 0, 10_000));
        }

        Assert.Equal((1u, 1u, 0u), (flags[0], flags[1], flags[2]));
        Assert.All([small, large, untold], one => one.AssertOver(0));
    }

    /// <summary>
    /// A client that takes nothing of its lent answer holds the content for an idle timeout and no longer, and one that reads on, however slowly, gets it whole over many of them. Over HTTP/2 what holds an answer
    /// back may be its window alone: its stream is ended then, beside another one that goes on.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    public void TakesBackWhatAClientDoesNotRead(LentOver over)
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; !IsTakenBack(over, mayBeLate: attempt < 8); attempt++)
        {
            // (this machine held the reader up for a whole window, in its handshake maybe, and the server cut it rightly: nothing was shown)
        }
    }

    /// <summary>One round of <see cref="TakesBackWhatAClientDoesNotRead"/>, with a server and contents of its own.</summary>
    /// <param name="over">The version.</param>
    /// <param name="mayBeLate">Whether the end of a connection whose reader was held up for a window is no answer yet. Else it fails the test, whoever held it up. What came is judged in any case.</param>
    /// <returns>True: all was as it should be. False: the reader was held up, and it is to be tried again.</returns>
    private static bool IsTakenBack(LentOver over, bool mayBeLate)
    {
        const uint idle = 400;
        const int length = 24 << 20;
        using Lent stuck = new(length, 1), slow = new(length, 2), windowed = new(100_000, 3);
        var reading = new ReadingPace();                                    // (from before the connections: a handshake has a window too)
        byte[] came = new byte[length];
        uint reset = H2Connection.Cancel;
        using (var server = new LoanServer(over, LentBy.Handler, x => Assert.Equal(0, (x.Target == "/0" ? stuck : x.Target == "/1" ? slow : windowed).Answer(x.Pointer)), idleMs: idle))
        {
            try
            {
                if (over == LentOver.Http2)
                {
                    using H2Connection idles = Wide(server.Port), reads = H2Connection.WithSmallSegments(server.Port, 1 << 16, 1_400, (4, 10));
                    idles.SendRequest(1, true, "GET", "/0");
                    reads.SendU32(H2Connection.WindowUpdate, 0, 1 << 30);
                    reads.SendRequest(1, true, "GET", "/1");
                    reads.SendU32(H2Connection.WindowUpdate, 1, 1 << 30);
                    reads.SendRequest(3, true, "GET", "/2");                // (whose window nobody opens: ten octets of it come)
                    bool asked = false;
                    var pace = Stopwatch.StartNew();
                    for (int had = 0; had < length;)
                    {
                        H2Frame frame = reads.ExpectOn(H2Connection.Data, 1);
                        frame.Payload.CopyTo(came, had);
                        had += frame.Payload.Length;
                        reading.Came(had);
                        Pause.AtLeast(pace.ElapsedMilliseconds < 3 * idle ? 10 : 0);    // (1,600 KB a second at the most, for three timeouts)
                        if (!asked && had > length / 2)
                        {
                            // The connection goes on behind the end of the one stream: asked in the middle of the other, for one with nothing under way is idle, and ends when this thread gets its turn a timeout too late.
                            reads.SendFrame(H2Connection.Ping, 0, 0, new byte[8]);
                            asked = true;
                        }
                    }

                    if (reads.PingsAnswered == 0)
                    {
                        _ = reads.Expect(H2Connection.Ping);                // (its answer stands behind what the socket held already)
                    }

                    reset = BinaryPrimitives.ReadUInt32BigEndian(reads.ExpectOn(H2Connection.RstStream, 3).Payload);
                }
                else
                {
                    using LoanWire reads = new(server.Port, over == LentOver.Http1Tls, 1 << 16), idles = new(server.Port, over == LentOver.Http1Tls, 1 << 16);
                    idles.Send("GET /0 HTTP/1.1\r\nHost: t\r\n\r\n");
                    reads.Send("GET /1 HTTP/1.1\r\nHost: t\r\n\r\n");
                    Assert.Equal(200, reads.ReadHead().Status);
                    var pace = Stopwatch.StartNew();
                    for (int had = 0; had < length;)
                    {
                        int n = Math.Min(16_384, length - had);
                        reads.ReadExactly(came.AsSpan(had, n));
                        had += n;
                        reading.Came(had);
                        Pause.AtLeast(pace.ElapsedMilliseconds < 3 * idle ? 10 : 0);
                    }
                }
            }
            catch (Exception) when (mayBeLate && Math.Max(reading.Slowest(200_000), reading.Latest(200_000)) >= idle)
            {
                return false;
            }

            slow.AssertCame(came, "a slow reader");
            Assert.Equal(H2Connection.Cancel, reset);
            Assert.True(stuck.IsOver(), "a client that reads nothing holds its content");
            Assert.True(slow.IsOver());
            Assert.True(over != LentOver.Http2 || windowed.IsOver(), "a window that nobody opens holds a content");
        }

        stuck.AssertOver();
        slow.AssertOver();
        windowed.AssertOver(over == LentOver.Http2 ? 1 : 0);
        return true;
    }

    /// <summary>
    /// The lent answers of one HTTP/2 connection take turns, a frame each: four of 8 MiB to a client that reads slowly come side by side, and a small one that is asked for in the middle does not
    /// wait for the end of any. Over TLS a record has room for one frame, so that the turn has to be kept from each to the next.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Handler)]
    [InlineData(LentOver.Http2, LentBy.Ring)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler)]
    [InlineData(LentOver.Http2Tls, LentBy.Ring)]
    public void SharesAnHttp2ConnectionAmongLentAnswers(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int length = 8 << 20;
        Lent[] lent = [.. Enumerable.Range(0, 4).Select(i => new Lent(length + i, i))];
        int[] streams = [1, 3, 5, 7];
        using var given = new SemaphoreSlim(0);
        using (var server = new LoanServer(over, by, x =>
        {
            Assert.Equal(0, x.Target == "/small" ? x.Respond(200, "small") : lent[Number(x)].Answer(x.Pointer));
            given.Release();
        }))
        {
            using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, receiveBuffer: 1 << 16, http2: true);
            client.SendTogether([.. lent.Select((_, i) => LoanWire.Request(1 + (2 * i), $"/{i}"))]);
            // (Nothing is read before the program has given all four, nor below before it has given the small one: a ring's gives them in its own time, and on a busy machine a client that reads on
            // has half of the first by then.)
            Assert.All(streams, _ => Assert.True(given.Wait(30_000, TestContext.Current.CancellationToken), "the four were not answered"));
            MemoryStream[] came = [.. lent.Select(_ => new MemoryStream(length + 8))];
            var turns = new List<int>();
            bool asked = false;
            long total = 0, askedAt = 0, smallAt = 0;
            int ended = 0;
            while (ended < 5)
            {
                H2Frame frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                if (frame.Type == H2Connection.Data)
                {
                    if (frame.Stream == 9)
                    {
                        smallAt = total;
                    }
                    else
                    {
                        Assert.True(frame.Payload.Length <= 16_384);
                        came[frame.Stream / 2].Write(frame.Payload);
                        total += frame.Payload.Length;
                        turns.Add(frame.Stream);
                    }

                    ended += frame.Flags & H2Connection.EndStream;
                    if (!asked && total > 6 << 20)
                    {
                        client.Ask(9, "/small");
                        (asked, askedAt) = (true, total);
                        Assert.True(given.Wait(30_000, TestContext.Current.CancellationToken), "the small one was not answered");
                    }
                }
            }

            Assert.All(lent, (one, i) => one.AssertCame(came[i].ToArray(), $"stream {1 + (2 * i)}"));
            int[] middle = [.. turns.Skip(streams.Max(stream => turns.IndexOf(stream))).Take(400)];     // (from where all four are under way: what the socket took before had fewer)
            Assert.All(streams, stream => Assert.InRange(middle.Count(turn => turn == stream), 80, 120));
            // And always in the same order. The socket takes a part of what goes to it at once, and the frames that it did not take are the next ones to go, as they stood.
            Assert.Equal(streams, middle.Take(4).Order());
            Assert.All(Enumerable.Range(4, middle.Length - 4), i => Assert.True(middle[i] == middle[i - 4], $"frame {i} is stream {middle[i]}'s, and not {middle[i - 4]}'s: {string.Join(' ', middle[Math.Max(0, i - 12)..(i + 1)])}"));
            // What was on its way when it was asked for comes first: what the two sockets hold.
            Assert.True(smallAt > 0 && smallAt - askedAt < 8 << 20, $"asked for behind {askedAt} octets, it came behind {smallAt}, of {total}");
            Assert.All(lent, one => Assert.True(one.IsOver()));
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// A client that takes nothing of a lent answer for a while, its socket full, is heard all the same over HTTP/2: another request of its reaches the program, and once it wants no more of the
    /// answer the content is the program's again, with not an octet read in between. When it reads again it finds whole frames: the one that the full socket had cut is ended, behind it come the other answers, and
    /// of the one that it did not want nothing more.
    /// </summary>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    /// <remarks>(Until this test a connection whose socket was full was not read at all, and with a lent content that is as long as the answer takes: the request waited for its end, and so did the cancel.)</remarks>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Handler)]
    [InlineData(LentOver.Http2, LentBy.Ring)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler)]
    [InlineData(LentOver.Http2Tls, LentBy.Ring)]
    public void HearsTheClientWhoseSocketIsFull(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(64 << 20);
        using var heard = new SemaphoreSlim(0);
        using (var server = new LoanServer(over, by, x =>
        {
            Assert.Equal(0, x.Target == "/large" ? lent.Answer(x.Pointer) : x.Respond(200, "heard"));
            heard.Release();
        }))
        {
            using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, receiveBuffer: 1 << 16, http2: true);
            bool Heard() => heard.Wait(10_000, TestContext.Current.CancellationToken);
            client.Ask(1, "/large");
            Assert.True(Heard());
            Pause.AtLeast(200);                                             // (the socket is full by now)
            for (int i = 0; i < 50; i++)
            {
                client.Ask(3 + (2 * i), "/more");
                Assert.True(Heard(), $"request {i} behind a lent answer was not heard");
            }

            Assert.Equal(0, lent.Done);
            client.SendFrame(H2Connection.RstStream, 0, 1, [0, 0, 0, 8]);
            Assert.True(lent.IsOver(), "a cancelled answer's content is the server's still");
            client.Ask(103, "/last");
            int large = 0;
            for (int small = 0; small < 51;)
            {
                H2Frame frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                if (frame.Type == H2Connection.Data && frame.Stream == 1)
                {
                    Assert.True(frame.Payload.AsSpan().SequenceEqual(lent.Content.AsSpan(large, frame.Payload.Length)), $"the content is another behind {large} octets");
                    large += frame.Payload.Length;
                }
                else if (frame.Type == H2Connection.Data)
                {
                    Assert.Equal("heard"u8.ToArray(), frame.Payload);
                    small++;
                }
            }

            Assert.InRange(large, 1, 32 << 20);                             // (what the two sockets had)
            Assert.True(Heard());
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client says that it leaves (GOAWAY) while lent answers go: it gets them whole, and right behind the last one the server's own GOAWAY and the connection's end, not when a timeout ends. So it is with long ones, behind which
    /// the server looks at the connection once more because its socket was full, and with ones that leave at once, behind which nothing else would bring it back.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="length">The shortest one's length.</param>
    [Theory]
    [InlineData(LentOver.Http2, 3 << 20)]
    [InlineData(LentOver.Http2Tls, 3 << 20)]
    [InlineData(LentOver.Http2, 5_000)]
    [InlineData(LentOver.Http2Tls, 5_000)]
    public void EndsBehindTheLastAnswerOfAClientThatLeaves(LentOver over, int length)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. Enumerable.Range(0, 3).Select(i => new Lent(length + (1_000 * i), i))];
        using (var server = new LoanServer(over, LentBy.Handler, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer))))
        {
            using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, receiveBuffer: 1 << 16, http2: true);
            client.SendTogether([.. lent.Select((_, i) => LoanWire.Request(1 + (2 * i), $"/{i}")), LoanWire.Frame(H2Connection.GoAway, 0, 0, new byte[8])]);
            MemoryStream[] came = [.. lent.Select(_ => new MemoryStream())];
            H2Frame? last = null;
            while (client.ReadFrame() is { } frame)                         // (it waits for 20 s at the most, the idle timeout is a minute)
            {
                if (frame.Type == H2Connection.Data)
                {
                    came[frame.Stream / 2].Write(frame.Payload);
                }

                last = frame;
            }

            Assert.All(lent, (one, i) => one.AssertCame(came[i].ToArray(), $"stream {1 + (2 * i)}"));
            Assert.Equal(H2Connection.GoAway, last?.Type);
            Assert.Equal([0, 0, 0, 5, 0, 0, 0, 0], last?.Payload);          // the last stream it answered, and no error
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// What back-pressure held up goes on whoever sends the last of the output: a client asks for many answers in one piece and reads them slowly, while the ends of its idle timeouts come and go, each of which
    /// sends what the socket has room for. All of them come. (Copied ones, in this test: until 2026-12-30 the requests behind an output that a timeout's end had sent stayed unanswered, and the client was cut.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesOnBehindAnOutputThatItsTimeoutSent()
    {
        Platform.RequireLinuxX64();
        const int count = 99, length = 30_000;
        byte[] content = Lent.Octets(length, 5);
        using var server = new TestServer(x => x.Respond(200, content), workers: 1, idleMs: 200);
        await Task.WhenAll(Enumerable.Range(0, 6).Select(c => OwnThread.Run(() =>
        {
            using H2Connection client = Wide(server.Port);
            client.SendFrames([.. Enumerable.Range(0, count).Select(i =>
                (H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, 1 + (2 * i), client.RequestBlock("GET", $"/{i}")))]);
            for (int i = 0; i < count; i++)
            {
                H2Response answer = client.ReadResponse(1 + (2 * i));
                Assert.True(answer.Body.AsSpan().SequenceEqual(content), $"client {c}, answer {i}: {answer.Body.Length} octets");
                Pause.AtLeast(8 + c);                                       // (some two megabytes a second, and an output in half a second: two or three timeouts end in each)
            }
        })));
    }

    /// <summary>
    /// A client's windows say how much of a lent answer goes, whichever of the two ends first: they open by odd amounts, the stream's first and the connection's first, and SETTINGS take from a window what was
    /// given, until it is below nothing. Not an octet more than they allow leaves, and the contents arrive whole.
    /// </summary>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentBy.Handler)]
    [InlineData(LentBy.Thread)]
    public void KeepsToHttp2sWindows(LentBy by)
    {
        Platform.RequireLinuxX64();
        const int length = 400_000;
        Lent[] lent = [.. Enumerable.Range(0, 3).Select(i => new Lent(length + (17 * i), i))];
        var random = new Random(3);
        using (var server = new LoanServer(LentOver.Http2, by, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer))))
        {
            int initial = 1_000;
            using var client = new H2Connection(server.Port, true, (4, (uint)initial));
            long connection = 65_535;
            long[] windows = [initial, initial, initial];
            for (int i = 0; i < lent.Length; i++)
            {
                client.SendRequest(1 + (2 * i), true, "GET", $"/{i}");
            }

            MemoryStream[] came = [.. lent.Select(_ => new MemoryStream(length + 64))];
            int ended = 0;
            void Take(H2Frame frame)
            {
                if (frame.Type == H2Connection.Data)
                {
                    int i = frame.Stream / 2;
                    came[i].Write(frame.Payload);
                    connection -= frame.Payload.Length;
                    windows[i] -= frame.Payload.Length;
                    Assert.True(connection >= 0 && windows[i] >= 0, $"past a window: the connection's {connection}, stream {frame.Stream}'s {windows[i]}");
                    ended += frame.Flags & H2Connection.EndStream;
                }
            }

            while (ended < lent.Length)
            {
                client.FramesWithin(3).ForEach(Take);
                int which = random.Next(4), more = random.Next(1, 60_000);
                if (random.Next(8) == 0)
                {
                    int now = random.Next(3) == 0 ? 0 : random.Next(30_000);        // (what a stream was given beyond it is taken back: its window may be negative then)
                    client.SendSettings((4, (uint)now));
                    H2Frame next;
                    while ((next = client.ReadFrame() ?? throw new IOException("the connection ended")).Type != H2Connection.Settings)
                    {
                        Take(next);                                             // (sent before the server read the SETTINGS, and later here than the 3 ms: by the windows of before)
                    }

                    windows = [.. windows.Select(window => window + now - initial)];
                    initial = now;
                }

                if (which == 3)
                {
                    client.SendU32(H2Connection.WindowUpdate, 0, (uint)more);
                    connection += more;
                }
                else if (came[which].Length < lent[which].Length)
                {
                    client.SendU32(H2Connection.WindowUpdate, 1 + (2 * which), (uint)more);
                    windows[which] += more;
                }
            }

            Assert.All(lent, (one, i) => one.AssertCame(came[i].ToArray(), $"stream {1 + (2 * i)}"));
            Assert.All(lent, one => Assert.True(one.IsOver()));
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// Over HTTP/3 the content is the server's until the client has all of it, whatever gets lost on the way: with every tenth datagram dropped it arrives whole, sent again from where it lies, and
    /// with nothing acknowledged of its end done() does not come.
    /// </summary>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentBy.Handler)]
    [InlineData(LentBy.Thread)]
    public void KeepsAnHttp3ContentUntilTheClientHasIt(LentBy by)
    {
        Platform.RequireLinuxX64();
        using Lent lossy = new((2 << 20) + 5, 1), first = new(1 << 20, 2), silent = new(Least + 5, 3);
        using (var server = new LoanServer(LentOver.Http3, by, x => Assert.Equal(0, (x.Target == "/0" ? lossy : x.Target == "/1" ? first : silent).Answer(x.Pointer))))
        {
            using H3Client client = new(server.Port), another = new(server.Port);
            Assert.True(client.Connect());
            var random = new Random(11);
            client.Quic.DropIncoming = _ => random.Next(10) == 0;
            H3Answer answer = client.Await(client.Send(H3Client.Request("GET", "/0")), 60_000);
            Assert.True(client.Quic.Dropped > 20, $"{client.Quic.Dropped} datagrams dropped");
            client.Quic.DropIncoming = null;
            lossy.AssertCame(answer.Body, "over a line that loses");
            client.Quic.Pump(() => lossy.Done != 0, 10_000, "done()");

            Assert.True(another.Connect());
            first.AssertCame(another.Await(another.Send(H3Client.Request("GET", "/1")), 10_000).Body, "the first");      // (behind it the server sends more than the next one at once)
            ulong stream = another.Send(H3Client.Request("GET", "/2"));
            another.Quic.Flush();
            another.Quic.TakeUntil(() => another.Answered(stream), 10_000, "the answer");     // (which acknowledges nothing)
            another.Quic.TakeFor(60);
            Assert.Equal(0, silent.Done);
            silent.AssertCame(another.Answer(stream).Body, "that nobody acknowledged");
            another.Quic.Pump(() => silent.Done != 0, 10_000, "done()");
        }

        Assert.All([lossy, first, silent], one => one.AssertOver());
    }

    /// <summary>
    /// Over HTTP/3 a lent content is a write of its own behind its head's. Where a stream may have one write out at a time the content waits for the head's acknowledgment, and where it may have two for
    /// that of the one before both: it arrives, behind a 100 (Continue) as without.
    /// </summary>
    /// <param name="segments">How many writes of a stream may be out (config.segments).</param>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(1, LentBy.Handler)]
    [InlineData(1, LentBy.Thread)]
    [InlineData(2, LentBy.Handler)]
    [InlineData(2, LentBy.Thread)]
    [InlineData(3, LentBy.Handler)]
    public unsafe void WaitsForAWriteThatMayGo(uint segments, LentBy by)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [.. Enumerable.Range(0, 6).Select(i => new Lent(60_000 + i, i))];
        using (var server = new LoanServer(LentOver.Http3, by, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer)), configure: c => c->Segments = segments))
        {
            using var client = new H3Client(server.Port);
            Assert.True(client.Connect());
            for (int i = 0; i < lent.Length; i++)
            {
                bool expects = i % 2 == 1;
                ulong stream = client.NewStream();
                client.Write(stream, client.Headers(stream, H3Client.Request(expects ? "POST" : "GET", $"/{i}", expects ? [("expect", "100-continue")] : [])), fin: !expects);
                if (expects)
                {
                    client.Quic.Pump(() => client.Answer(stream).Interim.Contains(100), 10_000, "100 (Continue)");
                    client.Write(stream, H3Wire.Frame(H3.Data, new byte[100]), fin: true);
                }

                lent[i].AssertCame(client.Await(stream, 10_000).Body, $"request {i} with {segments} writes");
                client.Quic.Pump(() => lent[i].Done != 0, 10_000, "done()");
            }
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>A pushed answer may be lent as any other: from the handler that promises it and from another thread, over HTTP/2 and HTTP/3; and one whose promise the client takes back is over all the same.</summary>
    /// <param name="over">HTTP/2 or HTTP/3.</param>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Handler)]
    [InlineData(LentOver.Http2, LentBy.Thread)]
    [InlineData(LentOver.Http3, LentBy.Handler)]
    [InlineData(LentOver.Http3, LentBy.Thread)]
    [Trait("Heap", "checked")]
    public unsafe void LendsToAPushedAnswer(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using Lent page = new(50_000, 1), pushed = new(70_000, 2), unwanted = new(900_000, 3);
        using (var server = new LoanServer(over, by, x =>
        {
            Assert.Equal(0, pushed.Answer(x.Push("GET", "/pushed")!.Pointer));
            Assert.Equal(0, unwanted.Answer(x.Push("GET", "/unwanted")!.Pointer));
            Assert.Equal(0, page.Answer(x.Pointer));
        }, configure: c => c->Streams = 64))
        {
            if (over == LentOver.Http2)
            {
                using var client = new H2Connection(server.Port, true, (4, 200_000));
                client.SendU32(H2Connection.WindowUpdate, 0, 400_000);
                client.SendRequest(1, true, "GET", "/");
                page.AssertCame(client.ReadResponse(1).Body, "the page");
                pushed.AssertCame(client.ReadResponse(2).Body, "what was pushed with it");
                Assert.Equal(0, unwanted.Done);                             // (its stream's window ends it at 200,000)
                client.SendU32(H2Connection.RstStream, 4, H2Connection.Cancel);
                Assert.True(unwanted.IsOver());
            }
            else
            {
                using var client = new H3Client(server.Port, configure: c =>
                {
                    c->Params.InitialMaxStreamsUni = 64;
                    c->Params.InitialMaxStreamDataUni = 200_000;
                });
                Assert.True(client.Connect());
                client.AllowPushes(9);
                client.AwaitControlTaken();
                ulong stream = client.Send(H3Client.Request("GET", "/"));
                client.Quic.Pump(() => client.PushStreams().ContainsKey(1), 10_000, "the second push's stream");
                Assert.Equal(0, client.Quic.Connection.StopStream(client.PushStreams()[1], H3Codes.RequestCancelled));
                page.AssertCame(client.Await(stream, 10_000).Body, "the page");
                pushed.AssertCame(client.AwaitPush(0, 10_000).Body, "what was pushed with it");
                client.Quic.Pump(() => pushed.Done + unwanted.Done + page.Done == 3, 10_000, "done()");
            }
        }

        Assert.All([page, pushed, unwanted], one => one.AssertOver());
    }

    /// <summary>
    /// Over hq-interop, which is there for the interop tests of QUIC, a content is always copied: it is the program's again before the call returns.
    /// </summary>
    /// <param name="later">Whether another thread answers.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CopiesOverHqInterop(bool later)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(100_000);
        using var quic = new QuicServerConfig();
        int done = -1;
        using (var server = new TestServer(x =>
        {
            void Answer() => done = lent.Answer(x.Pointer) == 0 ? lent.Done : -2;
            if (later && x.Defer() == 0)
            {
                _ = OwnThread.Run(Answer);
            }
            else
            {
                Answer();
            }
        }, workers: 1, edit: quic.Options()))
        {
            using var world = new QuicWorld(Protocols.List(QuicServerConfig.HqInterop));
            using var client = new QuicUdpClient(world, server.Port);
            Assert.True(client.Connect());
            lent.AssertCame(client.Get("/", 10_000).Body, "over hq-interop");
        }

        Assert.Equal(1, done);
        lent.AssertOver();
    }

    /// <summary>TLS 1.2 seals a lent content as TLS 1.3 does.</summary>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentBy.Handler)]
    [InlineData(LentBy.Thread)]
    public void SealsALentContentWithTls12(LentBy by)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent((3 << 20) + 77);
        using (var server = new LoanServer(LentOver.Http1Tls, by, x => Assert.Equal(0, lent.Answer(x.Pointer))))
        {
            using var client = new LoanWire(server.Port, true, versions: SslProtocols.Tls12);
            client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            lent.AssertCame(client.Read().Body, "over TLS 1.2");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// Many clients at once, of one version, on two workers: contents of any length, some of them refused first, clients that go at any time. When the server is gone every content that an answer took is
    /// over once, and no other.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">Who answers.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    [Trait("Heap", "checked")]
    public async Task CountsTheSameUnderLoad(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int clients = 8, each = 25;
        var lent = new ConcurrentBag<Lent>();
        using (var server = new LoanServer(over, by, x =>
        {
            int length = Number(x);
            var one = new Lent(length, length);
            lent.Add(one);
            if (length % 7 == 0)
            {
                Assert.True(one.Answer(x.Pointer, 200, ("x", "a\0b")) < 0);
            }

            Assert.Equal(0, one.Answer(x.Pointer));
        }, workers: 2))
        {
            await Task.WhenAll(Enumerable.Range(0, clients).Select(c => OwnThread.Run(() =>
            {
                var random = new Random(c);
                LoanClient? client = null;
                for (int i = 0; i < each; i++)
                {
                    client ??= server.Connect();
                    int length = random.Next(4) == 0 ? random.Next(Least) : random.Next(Least, 700_000);
                    if (random.Next(6) == 0)
                    {
                        client.Dispose();
                        client = null;
                        LeaveInTheMiddle(over, server.Port, 5 << 20, reset: i % 2 == 0).GetAwaiter().GetResult();
                        continue;
                    }

                    byte[] body = client.Get($"/{length}").GetAwaiter().GetResult().Body;
                    Assert.True(body.AsSpan().SequenceEqual(Lent.Octets(length, length)), $"{over}, {by}: a content of {length} octets came as {body.Length} others");
                }

                client?.Dispose();
            })));
        }

        Assert.NotEmpty(lent);
        Assert.All(lent, one => one.AssertOver());
        foreach (Lent one in lent)
        {
            one.Dispose();
        }
    }
}
