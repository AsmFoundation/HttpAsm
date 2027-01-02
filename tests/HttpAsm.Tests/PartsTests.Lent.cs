namespace HttpAsm.Tests;

/// <summary>
/// Parts whose content is lent (HTTPASM_PART_LENT): sent from the program's own memory, which is the program's again once done() was called. <see cref="Lent"/> writes it over then, so an octet that is read later arrives wrong.
/// </summary>
public sealed partial class PartsTests
{
    /// <summary>Lengths on both sides of what is lent at all (4 KiB), of a frame's and a record's 16 KiB, and past what a connection sends of a loan in one turn.</summary>
    private static readonly int[] s_lent = [1, 4_095, 4_096, 4_097, 16_384, 16_385, 65_536, 100_003, (1 << 20) + 3];

    /// <summary>What was lent is the program's again in time, while the client that took it is there.</summary>
    /// <param name="client">The client, which has all of it.</param>
    /// <param name="all">What was lent to its answers.</param>
    private static void AreOver(PartsClient client, params IReadOnlyList<Lent> all)
    {
        client.StaysUntil(() => all.All(static one => one.Done != 0));
        Assert.All(all, static one => Assert.True(one.IsOver(), "done() never came"));
    }

    /// <summary>
    /// Lent parts arrive as they were lent, between copied ones and behind each other, whether the client knows the length or not, and each is the program's again once. Over HTTP/1.1 what ends a lent chunk's line goes with the part behind it.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How requests come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void LendsItsParts(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        List<Lent> all = [];
        using (var server = new PartsServer(over, by))
        {
            using PartsClient client = server.Connect();
            foreach (bool knows in (bool[])[false, true])
            {
                foreach (int last in (int[])[0, 5, 4_096])                  // (the end brings nothing, a copy, or a lent part itself)
                {
                    Lent[] lent = [.. s_lent.SelectMany((length, i) => (Lent[])[new(length, i + 1), new(length, i + 101)])];
                    all.AddRange(lent);
                    PartsAnswer answer = client.Ask("/");
                    Exchange x = server.Next();
                    int length = lent.Sum(part => part.Length) + s_lent.Length * 3 + last;
                    Assert.True(x.Part(Begin, length: knows ? (ulong)length : AnswerPart.Unknown) >= 0);
                    List<byte> given = [];
                    for (int i = 0; i < lent.Length; i++)
                    {
                        Assert.True(lent[i].Part(x.Pointer, 0) >= 0);
                        Assert.True(lent[i].Length >= 4_096 || lent[i].Done == 1, "what was copied is over at once");
                        given.AddRange(lent[i].Content);
                        if (i % 2 == 1)                                     // (every other time the next one is lent as well)
                        {
                            _ = Give(x, 0, "abc");
                            given.AddRange(Octets("abc"));
                        }
                    }

                    if (last < 4_096)
                    {
                        _ = Give(x, End, new string('e', last));
                        given.AddRange(Octets(new string('e', last)));
                    }
                    else
                    {
                        var end = new Lent(last, 77);
                        all.Add(end);
                        Assert.True(end.Part(x.Pointer, End) >= 0);
                        given.AddRange(end.Content);
                    }

                    client.UntilOver(answer);
                    Assert.Equal((length, PartsEnd.Whole), (answer.Length, answer.End));
                    Assert.Equal((knows ? $"{length}" : null, !knows && IsOne(over) ? "chunked" : null), (answer.Field("content-length"), answer.Field("transfer-encoding")));
                    Assert.Equal(given, answer.Content.ToArray());
                    AreOver(client, all);
                }
            }

            GoesOn(server, client);
        }

        Assert.All(all, part => part.AssertOver());
        all.ForEach(part => part.Dispose());
    }

    /// <summary>A whole answer in one lent part: with its head, and as its end. And one that is lent with its head, and ended later.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void LendsWithTheHead(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var whole = new Lent(200_000, 1);
        using var first = new Lent(200_000, 2);
        using var end = new Lent(70_000, 3);
        using (var server = new PartsServer(over))
        {
            using PartsClient client = server.Connect();
            PartsAnswer answer = client.Ask("/");
            Assert.True(whole.Part(server.Next().Pointer, Begin | End) >= 200_000);
            client.UntilOver(answer);
            Assert.Equal(("200000", PartsEnd.Whole), (answer.Field("content-length"), answer.End));
            whole.AssertCame(answer.Content.ToArray(), $"{over}");

            answer = client.Ask("/");
            Exchange x = server.Next();
            Assert.True(first.Part(x.Pointer, Begin) >= 200_000);
            client.UntilHas(answer, 200_000);
            first.AssertCame(answer.Content.ToArray(), $"{over}");
            AreOver(client, first);
            Assert.True(end.Part(x.Pointer, End) >= 70_000);
            client.UntilOver(answer);
            Assert.Equal((270_000, PartsEnd.Whole), (answer.Length, answer.End));
            end.AssertCame(answer.Content.ToArray().AsSpan(200_000), $"{over}");
            AreOver(client, whole, end);
        }

        whole.AssertOver();
        first.AssertOver();
        end.AssertOver();
    }

    /// <summary>A flag says it in the place of a function, and nobody is told where there is neither.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public unsafe void SaysByAFlagThatAPartIsOver(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var flags = new NativeFlags(3);
        using var lent = new Lent(50_000, 1);
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Assert.True(lent.Part(x.Pointer, Begin, flag: flags.At(0)) >= 50_000);
        client.UntilHas(answer, 50_000);
        Assert.True(SpinWait.SpinUntil(() => flags[0] == 1, 10_000), "the flag never came");
        byte[] few = Octets("few");
        fixed (byte* octets = few)
        {
            var part = new AnswerPart { Flags = AnswerPart.Lent, Octets = octets, Size = 3, DoneContext = flags.At(1) };
            Assert.True(Native.ExchangePart(x.Pointer, &part) >= 3);
            Assert.Equal((1u, 0u), (flags[1], flags[2]));
            part = new AnswerPart { Flags = AnswerPart.Lent | End, Octets = lent.Body, Size = (nuint)lent.Length };
            Assert.True(Native.ExchangePart(x.Pointer, &part) >= 50_000);
        }

        client.UntilOver(answer);
        Assert.Equal((100_003, PartsEnd.Whole), (answer.Length, answer.End));
        lent.AssertCame(answer.Content.ToArray().AsSpan(50_003), "the last part");
        lent.AssertOver(0);
    }

    /// <summary>What is lent to an answer that sends no content, to a HEAD say, is the program's again at once: nobody reads it.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void ReadsNothingThatIsNotSent(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var first = new Lent(100_000, 1);
        using var next = new Lent(100_000, 2);
        using var end = new Lent(100_000, 3);
        using (var server = new PartsServer(over))
        {
            using PartsClient client = server.Connect();
            PartsAnswer answer = client.Ask("/", "HEAD");
            Exchange x = server.Next();
            Assert.InRange(first.Part(x.Pointer, Begin, 300_000), 0, 300);
            Assert.Equal(1, first.Done);
            Assert.InRange(next.Part(x.Pointer, 0), 0, 300);
            Assert.Equal(1, next.Done);
            Assert.InRange(end.Part(x.Pointer, End), 0, 300);
            Assert.True(end.IsOver());
            client.UntilOver(answer);
            Assert.Equal(("300000", 0, PartsEnd.Whole), (answer.Field("content-length"), answer.Length, answer.End));
            GoesOn(server, client);
        }

        first.AssertOver();
        next.AssertOver();
        end.AssertOver();
    }

    /// <summary>
    /// A part that is refused was never lent: nobody says that it is over. What was taken is over once, whatever comes of it: the client leaves with it half read, or the program breaks the answer off, with what waits behind it.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void GivesEveryPartBackThatItTook(LentOver over)
    {
        Platform.RequireLinuxX64();
        List<(Lent Part, int Times)> all = [];
        Lent Made(int length, int times = 1)
        {
            all.Add((new Lent(length, all.Count), times));
            return all[^1].Part;
        }

        using (var server = new PartsServer(over))
        {
            for (int way = 0; way < 5; way++)
            {
                using PartsClient client = server.Connect(receiveBuffer: 16_384, window: 65_536);
                PartsAnswer answer = client.Ask("/");
                Exchange x = server.Next();
                Assert.Equal(Einval, Made(5_000, 0).Part(x.Pointer, 0));
                Assert.Equal(Emsgsize, Made(5_000, 0).Part(x.Pointer, Begin, 4_999));
                Assert.Equal(ErrorRule.Of(ParseError.ContentLength), Made(5_000, 0).Part(x.Pointer, Begin, 1ul << 63));
                Assert.True(x.Part(Begin, length: 1 << 24) >= 0);
                Assert.Equal(Emsgsize, Made(5_000, 0).Part(x.Pointer, End));
                Lent large = Made(8 << 20), behind = Made(100_000), last = Made(5_000);
                Assert.True(large.Part(x.Pointer, 0) >= 8 << 20);
                Assert.True(behind.Part(x.Pointer, 0) >= 100_000);
                _ = Give(x, 0, "copied");
                Assert.True(last.Part(x.Pointer, 0) >= 5_000);
                client.UntilHas(answer, 50_000);
                Assert.Equal((0, 0, 0), (large.Done, behind.Done, last.Done));
                switch (way)
                {
                    case 0:
                        client.Abort();
                        Assert.True(large.IsOver() && behind.IsOver() && last.IsOver(), "the client is gone, and its answer is kept");
                        Assert.Equal(Epipe, Made(5_000, 0).Part(x.Pointer, 0));
                        Assert.Equal(0, Made(5_000).Part(x.Pointer, End));
                        Assert.Equal(1, all[^1].Part.Done);
                        break;
                    case 1:
                        Assert.Equal(0, x.Abort(2));
                        Assert.True(large.IsOver() && behind.IsOver() && last.IsOver(), "it broke off, and its answer is kept");
                        break;
                    case 2:
                        // Broken off behind what was given: the client still gets that. (HTTP/2 and HTTP/3 have a reset for it, which takes along what waits.)
                        Assert.Equal(0, x.Abort(0));
                        client.UntilOver(answer);
                        Assert.Equal(IsOne(over) ? PartsEnd.Cut : PartsEnd.Reset, answer.End);
                        Assert.True(IsOne(over) ? answer.Length == (8 << 20) + 105_006 : answer.Length < 8 << 20, $"{answer.Length} octets");
                        Assert.True(large.IsOver() && behind.IsOver() && last.IsOver());
                        break;
                    case 3:
                        client.Abort();
                        Assert.True(last.IsOver());
                        Assert.Equal(0, x.Abort(0));
                        break;
                    default:
                        Assert.Equal(0, x.Abort(0));
                        client.Abort();
                        Assert.True(large.IsOver() && behind.IsOver() && last.IsOver());
                        break;
                }
            }
        }

        Assert.All(all, one => one.Part.AssertOver(one.Times));
        all.ForEach(one => one.Part.Dispose());
    }
}
