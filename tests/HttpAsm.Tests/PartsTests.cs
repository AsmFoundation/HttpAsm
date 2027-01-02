using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Answers that come in parts (src/HttpAsm/parts.asm, httpasm_exchange_part): the head goes before anybody knows the end, each part leaves as it is made, and the last one says that it is. The client judges: it reads with a strict reader of
/// its version's framing, sees each part before the next one exists, and has at the end just what was given.
/// </summary>
/// <remarks>The program is the test itself, on its own thread (<see cref="PartsServer"/>). The class runs again under glibc's checked allocator (tests/run-linux.sh, run_heap), where nothing may be left behind.</remarks>
[Trait("Heap", "checked")]
public sealed partial class PartsTests
{
    /// <summary>The first part's flag.</summary>
    private const uint Begin = AnswerPart.Begin;

    /// <summary>The last one's.</summary>
    private const uint End = AnswerPart.End;

    /// <summary>-EINVAL, -EPIPE and -EMSGSIZE.</summary>
    private const int Einval = -22, Epipe = -32, Emsgsize = -90;

    /// <summary>Every version.</summary>
    public static TheoryData<LentOver> Versions => [LentOver.Http1, LentOver.Http1Tls, LentOver.Http2, LentOver.Http2Tls, LentOver.Http3];

    /// <summary>Every version, each with both ways in which a program gets requests and events.</summary>
    public static TheoryData<LentOver, LentBy> Ways => Each(static (_, _) => true);

    /// <summary>Those of them where a program has several requests of one connection at once: over HTTP/1.1 from a ring alone, for a handler gets one after the other.</summary>
    public static TheoryData<LentOver, LentBy> WaysOfSeveral => Each(static (over, by) => by == LentBy.Ring || !IsOne(over));

    /// <summary>The versions, each with both ways.</summary>
    /// <param name="fits">Which of them are wanted.</param>
    /// <returns>Those.</returns>
    private static TheoryData<LentOver, LentBy> Each(Func<LentOver, LentBy, bool> fits)
    {
        var ways = new TheoryData<LentOver, LentBy>();
        foreach (LentOver over in Versions.Select(row => row.Data))
        {
            foreach (LentBy by in (LentBy[])[LentBy.Handler, LentBy.Ring])
            {
                if (fits(over, by))
                {
                    ways.Add(over, by);
                }
            }
        }

        return ways;
    }

    /// <summary>Every version with some lengths, each said by the program or not.</summary>
    public static TheoryData<LentOver, int, bool> Lengths
    {
        get
        {
            var rows = new TheoryData<LentOver, int, bool>();
            foreach (LentOver over in Versions.Select(row => row.Data))
            {
                foreach (int length in new[] { 0, 1, 4_000, 300_000 })
                {
                    rows.Add(over, length, true);
                    rows.Add(over, length, false);
                }
            }

            return rows;
        }
    }

    /// <summary>Whether it is HTTP/1.1, whose connection carries one answer behind the other.</summary>
    /// <param name="over">The version.</param>
    /// <returns>Whether it is.</returns>
    private static bool IsOne(LentOver over) => over is LentOver.Http1 or LentOver.Http1Tls;

    /// <summary>Text as Latin-1.</summary>
    /// <param name="text">The text.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Octets(string text) => Encoding.Latin1.GetBytes(text);

    /// <summary>Gives a part that has to be taken.</summary>
    /// <param name="x">The exchange.</param>
    /// <param name="flags"><see cref="Begin"/>, <see cref="End"/>, both or 0.</param>
    /// <param name="text">Its content.</param>
    /// <returns>How many octets wait.</returns>
    private static long Give(Exchange x, uint flags, string text = "")
    {
        long waits = x.Part(flags, Octets(text));
        Assert.True(waits >= 0, $"the part \"{text}\" was refused: {waits}");
        return waits;
    }

    /// <summary>Asks for one thing more on a connection, which is answered whole: it still goes on, and nothing stands before that answer.</summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The connection.</param>
    private static void GoesOn(PartsServer server, PartsClient client)
    {
        PartsAnswer answer = client.Ask("/more");
        Exchange x = server.Next();
        Assert.Equal("/more", x.Target);
        Assert.Equal(0, x.Respond(200, "more"));
        client.UntilOver(answer);
        Assert.Equal((200, "more", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
    }

    /// <summary>
    /// The client has each part before the program makes the next one, and the head with the first. Nobody has said how long it is, so nobody is told: over HTTP/1.1 each part is a chunk. Behind the last part the connection goes on.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How requests come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void ArrivesAsItIsMade(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect();
        for (int round = 0; round < 3; round++)
        {
            PartsAnswer answer = client.Ask("/made");
            Exchange x = server.Next();
            Assert.InRange(x.Part(Begin, Octets("one"), status: 203, fields: [("x-made", "in parts"), ("x-round", $"{round}")]), 3, 400);
            client.UntilHas(answer, 3);
            Assert.Equal((203, "in parts", $"{round}", "one", PartsEnd.None), (answer.Status, answer.Field("x-made"), answer.Field("x-round"), answer.Text, answer.End));
            _ = Give(x, 0, " two and");
            client.UntilHas(answer, 11);
            Assert.Equal(("one two and", PartsEnd.None), (answer.Text, answer.End));
            _ = Give(x, End, " three");
            client.UntilOver(answer);
            Assert.Equal(("one two and three", PartsEnd.Whole), (answer.Text, answer.End));
            Assert.Equal([3, 8, 6], answer.Pieces);
            Assert.Equal((null, IsOne(over) ? "chunked" : null), (answer.Field("content-length"), answer.Field("transfer-encoding")));
            Assert.NotNull(answer.Field("date"));
        }

        GoesOn(server, client);
    }

    /// <summary>A program that knows the whole length says it with the first part, and the client is told: its content is that many octets and needs no other frame.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void SaysItsLengthWhereItIsKnown(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Assert.True(x.Part(Begin, length: 10) >= 0);
        client.UntilBegun(answer);
        Assert.Equal((200, "10", null, 0), (answer.Status, answer.Field("content-length"), answer.Field("transfer-encoding"), answer.Length));
        _ = Give(x, 0, "three");
        client.UntilHas(answer, 5);
        _ = Give(x, 0, "more");
        client.UntilHas(answer, 9);
        Assert.Equal("threemore", answer.Text);
        _ = Give(x, End, "!");
        Assert.Equal(("threemore!", PartsEnd.Whole), (client.UntilOver(answer).Text, answer.End));

        // All of it was there before the end was said, and the end brings nothing.
        answer = client.Ask("/");
        x = server.Next();
        Assert.True(x.Part(Begin, Octets("whole"), length: 5) >= 0);
        client.UntilHas(answer, 5);
        _ = Give(x, End);
        Assert.Equal(("whole", "5", PartsEnd.Whole), (client.UntilOver(answer).Text, answer.Field("content-length"), answer.End));
        GoesOn(server, client);
    }

    /// <summary>A part that begins an answer and ends it is a whole one: its length is known, whether the program said it or not.</summary>
    /// <param name="over">The version.</param>
    /// <param name="length">The content's length.</param>
    /// <param name="says">Whether the program says it.</param>
    [Theory]
    [MemberData(nameof(Lengths))]
    public void MayBeginAndEndAtOnce(LentOver over, int length, bool says)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        for (int round = 0; round < 2; round++)
        {
            byte[] content = Lent.Octets(length, round);
            PartsAnswer answer = client.Ask("/");
            Assert.True(server.Next().Part(Begin | End, content, length: says ? (ulong)length : AnswerPart.Unknown, fields: [("x-round", $"{round}")]) >= length);
            client.UntilOver(answer);
            Assert.Equal((200, $"{length}", null, $"{round}", PartsEnd.Whole), (answer.Status, answer.Field("content-length"), answer.Field("transfer-encoding"), answer.Field("x-round"), answer.End));
            Assert.Equal(content, answer.Content.ToArray());
        }
    }
}
