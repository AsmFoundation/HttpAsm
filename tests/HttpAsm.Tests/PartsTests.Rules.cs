using System.Globalization;

namespace HttpAsm.Tests;

/// <summary>What an answer in parts may be, and what is refused: each refusal leaves the exchange as it was, so its program can still answer.</summary>
public sealed partial class PartsTests
{
    /// <summary>Answers that send no content, whatever their program gives: the request's method, the status, the length that the program says, and what the head says of it.</summary>
    public static TheoryData<LentOver, string, int, ulong, string?> Bodiless
    {
        get
        {
            var rows = new TheoryData<LentOver, string, int, ulong, string?>();
            foreach (LentOver over in Versions.Select(row => row.Data))
            {
                rows.Add(over, "HEAD", 200, AnswerPart.Unknown, null);
                rows.Add(over, "HEAD", 200, 12_345, "12345");
                rows.Add(over, "HEAD", 404, 0, "0");
                rows.Add(over, "GET", 204, AnswerPart.Unknown, null);
                rows.Add(over, "GET", 204, 7, null);
                rows.Add(over, "GET", 304, AnswerPart.Unknown, null);
                rows.Add(over, "GET", 304, 9, null);
            }

            return rows;
        }
    }

    /// <summary>
    /// The same parts do for a GET and for its HEAD: what they bring to an answer that has no content is neither sent nor counted, trailers among it, and the next answer stands right behind the head. So it is with 204 and 304, which "cannot contain content or trailers" (RFC 9110 15.3.5, 15.4.5).
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="method">The request's method.</param>
    /// <param name="status">The status.</param>
    /// <param name="length">The length that the program says.</param>
    /// <param name="said">What the head says of it.</param>
    [Theory]
    [MemberData(nameof(Bodiless))]
    public void SendsNoContentWhereNoneMayBe(LentOver over, string method, int status, ulong length, string? said)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        for (int round = 0; round < 2; round++)
        {
            PartsAnswer answer = client.Ask("/", method);
            Exchange x = server.Next();
            bool together = round == 1;
            long first = x.Part(together ? Begin | End : Begin, Octets("what a GET would bring"), status, length, [("x-round", $"{round}")], [("x-end", "of a GET")]);
            Assert.InRange(first, 0, 300);
            if (!together)
            {
                Assert.InRange(Give(x, 0, "and more of it"), 0, first);                    // (what is not sent does not wait)
                Assert.InRange(x.Part(End, Octets("and the rest"), trailers: [("x-end", "of a GET")]), 0, first);
            }

            client.UntilOver(answer);
            Assert.Equal((status, said, null, $"{round}", 0, PartsEnd.Whole), (answer.Status, answer.Field("content-length"), answer.Field("transfer-encoding"), answer.Field("x-round"), answer.Length, answer.End));
            Assert.Null(answer.Trailers);
            GoesOn(server, client);
        }
    }

    /// <summary>A 205 has no content, and its head has to say so (RFC 9110 15.3.6), to a HEAD as to a GET: one that brings some, declares some or does not know is refused. One of no octets goes.</summary>
    /// <param name="over">The version.</param>
    /// <param name="head">Whether the request is a HEAD. (Until 2027-01-02 a HEAD's was taken whatever it said, and over HTTP/2 and HTTP/3 its stream was reset then.)</param>
    [Theory]
    [MemberData(nameof(VersionsTwice))]
    public void SendsNoContentToReset(LentOver over, bool head)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/", head ? "HEAD" : "GET");
        Exchange x = server.Next();
        Assert.Equal(ErrorRule.Of(ParseError.Status), x.Part(Begin, status: 205));
        Assert.Equal(ErrorRule.Of(ParseError.Status), x.Part(Begin, status: 205, length: 1));
        Assert.Equal(ErrorRule.Of(ParseError.Status), x.Part(Begin, Octets("x"), status: 205, length: 0));
        Assert.Equal(ErrorRule.Of(ParseError.Status), x.Part(Begin | End, status: 205));
        Assert.True(x.Part(Begin, status: 205, length: 0) >= 0);
        _ = Give(x, End);
        client.UntilOver(answer);
        Assert.Equal((205, "0", 0, PartsEnd.Whole), (answer.Status, answer.Field("content-length"), answer.Length, answer.End));
        GoesOn(server, client);
    }

    /// <summary>
    /// A status that no answer may have, a field that breaks a rule and a length that nobody could read are refused by the numbers that httpasm_exchange_respond has for them; what is no part at all, -EINVAL. Nothing of it reaches the client, and behind every one of them the same exchange is still answered
    /// in parts.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public unsafe void RefusesWhatNoAnswerMayHave(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        foreach (int status in (int[])[0, 100, 199, 600, 65_535])
        {
            Assert.Equal(ErrorRule.Of(ParseError.Status), x.Part(Begin, status: status));
        }

        Assert.Equal(ErrorRule.Of(ParseError.ContentLength), x.Part(Begin, length: 1ul << 63));
        Assert.Equal(ErrorRule.Of(ParseError.ContentLength), x.Part(Begin, length: ulong.MaxValue - 1));
        Assert.Equal(ErrorRule.Of(ParseError.FieldName), x.Part(Begin, fields: [("a b", "c")]));
        Assert.Equal(ErrorRule.Of(ParseError.FieldValue), x.Part(Begin, Octets("content"), fields: [("a", "b\nc")]));
        Assert.Equal(ErrorRule.Of(ParseError.FramingField), x.Part(Begin | End, fields: [("content-length", "5")]));
        Assert.Equal(ErrorRule.Of(ParseError.FieldValue), x.Part(Begin, fields: [("long", new string('v', 20_000)), ("a", "b\0")]));
        if (!IsOne(over))
        {
            Assert.Equal(ErrorRule.Of(ParseError.FieldValue), x.Part(Begin | End, trailers: [("a", "b\nc")]));
        }

        byte octet = 1;
        long Refused(AnswerPart part, nint? exchange = null) => Native.ExchangePart(exchange ?? x.Pointer, &part);
        var good = new AnswerPart { Flags = Begin, Status = 200, Length = AnswerPart.Unknown };
        Assert.Equal(Einval, Refused(good, 0));
        Assert.Equal(Einval, Native.ExchangePart(x.Pointer, null));
        Assert.Equal(Einval, Refused(good with { Flags = Begin | 8 }));
        Assert.Equal(Einval, Refused(good with { Flags = Begin | 0x80 }));
        Assert.Equal(Einval, Refused(good with { Flags = Begin | 0x80000000 }));
        Assert.Equal(Einval, Refused(good with { Reserved = 1 }));
        Assert.Equal(Einval, Refused(good with { Size = 1 }));
        Assert.Equal(Einval, Refused(good with { Size = (nuint)1 << 63, Octets = &octet }));
        Assert.Equal(Einval, x.Part(0, Octets("before the beginning")));
        Assert.Equal(Einval, x.Part(End));

        Assert.True(x.Part(Begin, Octets("taken")) >= 0);
        Assert.Equal(Einval, x.Part(Begin, Octets("a second beginning")));
        Assert.Equal(Einval, x.Part(Begin | End));
        Assert.Equal(Einval, x.Respond(200, "a whole one"));
        Assert.Equal(Einval, x.Refuse(503));
        Assert.Equal(Einval, x.Defer());
        Assert.Equal(Einval, Refused(good with { Flags = 16 }));
        if (!IsOne(over))
        {
            Assert.Equal(ErrorRule.Of(ParseError.FieldName), x.Part(End, Octets("lost"), trailers: [("", "b")]));
        }

        _ = Give(x, End, " all");
        client.UntilOver(answer);
        Assert.Equal((200, "taken all", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
        GoesOn(server, client);
    }

    /// <summary>A tunnel is no answer: a 2xx to CONNECT is refused in parts as it is whole, and another status goes.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    public void OpensNoTunnel(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("t:443", "CONNECT");
        Exchange x = server.Next();
        Assert.Equal(ErrorRule.Of(ParseError.Status), x.Part(Begin));
        Assert.Equal(ErrorRule.Of(ParseError.Status), x.Part(Begin, status: 299));
        Assert.True(x.Part(Begin, Octets("no "), status: 300) >= 0);
        _ = Give(x, End, "tunnel");
        client.UntilOver(answer);
        Assert.Equal((300, "no tunnel", PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
    }

    /// <summary>
    /// Who said how long its answer is, is held to it: a part that brings more than is left, or an end before all of it came, is refused and may be given again as it should be. The client would take the one for its next answer and wait for the other forever.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void HoldsTheProgramToTheLengthThatItSaid(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/");
        Exchange x = server.Next();
        Assert.Equal(Emsgsize, x.Part(Begin, Octets("123456"), length: 5));
        Assert.Equal(Emsgsize, x.Part(Begin | End, Octets("1234"), length: 5));
        Assert.Equal(Emsgsize, x.Part(Begin | End, length: 5));
        Assert.True(x.Part(Begin, Octets("12"), length: 5) >= 0);
        Assert.Equal(Emsgsize, x.Part(0, Octets("3456")));
        Assert.Equal(Emsgsize, x.Part(End, Octets("3456")));
        Assert.Equal(Emsgsize, x.Part(End, Octets("34")));
        Assert.Equal(Emsgsize, x.Part(End));
        _ = Give(x, 0, "345");
        Assert.Equal(Emsgsize, x.Part(0, Octets("6")));
        _ = Give(x, 0);
        _ = Give(x, End);
        client.UntilOver(answer);
        Assert.Equal(("5", "12345", PartsEnd.Whole), (answer.Field("content-length"), answer.Text, answer.End));
        GoesOn(server, client);
    }

    /// <summary>Only a deferred exchange is answered in parts, and only until its last word: in the handler before httpasm_exchange_defer, behind END, behind an abort and behind a whole answer every call is refused.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void TakesPartsOnlyWhileTheExchangeIsTheProgramsOwn(LentOver over)
    {
        Platform.RequireLinuxX64();
        var said = new List<long>();
        using var server = new LoanServer(over, LentBy.Handler, x =>
        {
            said.Add(x.Part(Begin, Octets("too early")));
            said.Add(x.Abort(0));
            said.Add(x.Defer());
            said.Add(x.Part(Begin, Octets("now")) >= 0 ? 0 : -1);
            said.Add(x.Part(End) >= 0 ? 0 : -1);                            // (its worker takes that behind this handler: until then the exchange is there)
            said.Add(x.Part(End));
            said.Add(x.Part(0, Octets("too late")));
            said.Add(x.Abort(0));
            said.Add(x.Respond(200, "too late"));
        });
        using var client = new PartsClient(over, server.Port);
        Assert.Equal("now", client.UntilOver(client.Ask("/")).Text);
        Assert.Equal([Einval, Einval, 0, 0, 0, Einval, Einval, Einval, Einval], said);
    }

    /// <summary>
    /// Heads and contents of every size arrive, where they fit beside their request and where they need a block of their own, one that is tried twice and more among them: a head larger than any guess, and over HTTP/1.1 chunks whose size has one digit, two and up to six.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void TakesPartsOfEverySize(LentOver over)
    {
        Platform.RequireLinuxX64();
        int[] sizes = [1, 9, 10, 15, 16, 17, 255, 256, 257, 4_095, 4_096, 4_097, 65_535, 65_536, 1_048_575, 1_048_576, 3];
        int[] heads = [0, 500, 900, 1_000, 1_100, 2_000, 3_000, 4_000, 5_000, 9_000, 20_000];
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        foreach (int head in heads)
        {
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            byte[][] parts = [.. sizes.Select((size, i) => Lent.Octets(size, i + head))];
            int first = head % 3000;                                        // (the content that goes with the head is now short, now none, now too long for the room beside the request)
            Assert.True(x.Part(Begin, Lent.Octets(first, head), fields: [("x-long", new string('v', head)), ("x-last", "here")]) >= first);
            foreach (byte[] part in parts)
            {
                Assert.True(x.Part(0, part) >= 0);
            }

            _ = Give(x, End);
            client.UntilOver(answer);
            Assert.Equal((200, head, "here", PartsEnd.Whole), (answer.Status, answer.Field("x-long")?.Length, answer.Field("x-last"), answer.End));
            Assert.Equal([.. Lent.Octets(first, head), .. parts.SelectMany(part => part)], answer.Content.ToArray());
            if (IsOne(over))
            {
                Assert.Equal([.. first == 0 ? (int[])[] : [first], .. sizes], answer.Pieces);
            }
        }
    }

    /// <summary>Fields behind the content: over HTTP/2 and HTTP/3 the client has them, in a section of their own, and with the last octets or behind them. HTTP/1.1 leaves them out: its client did not say that it wants any.</summary>
    /// <param name="over">The version.</param>
    [Theory]
    [MemberData(nameof(Versions))]
    public void SendsWhatStandsBehindTheContent(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        foreach ((string first, string last) in ((string, string)[])[("", ""), ("one", ""), ("one", "two"), ("", "two")])
        {
            foreach (bool together in (bool[])[false, true])
            {
                PartsAnswer answer = client.Ask("/");
                Exchange x = server.Next();
                if (together)
                {
                    Assert.True(x.Part(Begin | End, Octets(first + last), trailers: [("x-status", "0"), ("x-sum", "abc")]) >= 0);
                }
                else
                {
                    _ = Give(x, Begin, first);
                    Assert.True(x.Part(End, Octets(last), trailers: [("x-status", "0"), ("x-sum", "abc")]) >= 0);
                }

                client.UntilOver(answer);
                Assert.Equal((200, first + last, PartsEnd.Whole), (answer.Status, answer.Text, answer.End));
                Assert.Equal(IsOne(over) ? null : [("x-status", "0"), ("x-sum", "abc")], answer.Trailers);
            }
        }

        GoesOn(server, client);
    }

    /// <summary>
    /// An HTTP/1.0 client knows no chunks: a content whose length nobody said ends with the connection, and one whose length is known leaves it open where the client asked for that. Who asked for the end (Connection: close) has it behind the last part.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="version">What the request line says.</param>
    /// <param name="fields">The request's fields.</param>
    /// <param name="knows">Whether the program says the length.</param>
    /// <param name="stays">Whether the connection stays.</param>
    [Theory]
    [InlineData(LentOver.Http1, "HTTP/1.0", "", false, false)]
    [InlineData(LentOver.Http1, "HTTP/1.0", "", true, false)]
    [InlineData(LentOver.Http1, "HTTP/1.0", "Connection: keep-alive\r\n", false, false)]
    [InlineData(LentOver.Http1, "HTTP/1.0", "Connection: keep-alive\r\n", true, true)]
    [InlineData(LentOver.Http1, "HTTP/1.1", "Connection: close\r\n", false, false)]
    [InlineData(LentOver.Http1, "HTTP/1.1", "Connection: close\r\n", true, false)]
    [InlineData(LentOver.Http1Tls, "HTTP/1.0", "", false, false)]
    [InlineData(LentOver.Http1Tls, "HTTP/1.1", "Connection: close\r\n", false, false)]
    public void EndsWithTheConnectionWhereThatIsItsEnd(LentOver over, string version, string fields, bool knows, bool stays)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over);
        using PartsClient client = server.Connect();
        PartsAnswer answer = client.Ask("/", version: version, fields: fields);
        Exchange x = server.Next();
        bool chunks = version == "HTTP/1.1" && !knows;
        Assert.True(x.Part(Begin, Octets("first"), length: knows ? 11 : AnswerPart.Unknown) >= 0);
        client.UntilHas(answer, 5);
        Assert.Equal((stays ? "keep-alive" : "close", knows ? "11" : null, chunks ? "chunked" : null), (answer.Field("connection"), answer.Field("content-length"), answer.Field("transfer-encoding")));
        _ = Give(x, 0, " and");
        _ = Give(x, End, "!!");
        client.UntilOver(answer);
        Assert.Equal(("first and!!", PartsEnd.Whole), (answer.Text, answer.End));
        if (stays)
        {
            GoesOn(server, client);
        }
        else
        {
            Assert.True(client.One!.Ended(), "the connection goes on");
        }
    }

    /// <summary>The number of a request's target: "/12".</summary>
    /// <param name="x">The request.</param>
    /// <returns>The number.</returns>
    private static int Number(Exchange x) => int.Parse(x.Target.AsSpan(1), CultureInfo.InvariantCulture);
}
