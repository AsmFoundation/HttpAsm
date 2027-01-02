namespace HttpAsm.Tests;

/// <summary>
/// A client that ends its side of the connection while the program works on what it asked for (HTTPASM_EVENT_LEFT). It asks for nothing more, and may still read; but most that do so have closed the connection, and a program that is silent for long hears of nothing else.
/// </summary>
public sealed partial class PartsTests
{
    /// <summary>The event.</summary>
    private const uint Left = ExchangeEvents.Left;

    /// <summary>The versions over TCP, each with both ways in which a program hears of events: over HTTP/3 a client resets its stream, or closes.</summary>
    public static TheoryData<LentOver, LentBy> WaysOverTcp => Each(static (over, _) => over != LentOver.Http3);

    /// <summary>A client that has had one answer, so that its side and the server's have said all that they say first, and sends nothing more by itself: once it has ended its side it could not.</summary>
    /// <param name="server">The server, which answers "/now" at once.</param>
    /// <returns>It.</returns>
    private static PartsClient Met(PartsServer server)
    {
        PartsClient client = server.Connect(consumes: false);
        Assert.Equal("now", client.UntilOver(client.Ask("/now")).Text);
        return client;
    }

    /// <summary>
    /// Whoever asked hears of it once, whatever stage the answer is in, and may ask again and is told at once. The client is not gone, and nothing says so: all that is given behind it reaches it, and the connection ends with its last answer.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(WaysOverTcp))]
    public void HearsThatItsClientHasEndedItsSide(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by, atOnce: static target => target == "/now");
        for (int stage = 0; stage < 4; stage++)
        {
            using PartsClient client = Met(server);
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            if (stage > 1)
            {
                _ = Give(x, Begin, "one ");
                client.UntilHas(answer, 4);
            }

            Assert.Equal(0u, server.Watch(x, Left | Gone, 0, stage + 1));
            Assert.True(server.HearsNothingFor(30), "its client has done nothing");
            client.EndSide();
            Assert.Equal(stage + 1, server.Hears());
            Assert.Equal(Left, server.Watch(x, Left | Gone, 0, stage + 1));
            Assert.Equal(Left, server.Watch(x, Left, 0, stage + 1));
            Assert.Equal(0u, server.Watch(x, Gone, 0, stage + 1));
            Assert.True(server.HearsNothingFor(30), "the same once more, or gone");
            switch (stage)
            {
                case 0:
                    Assert.Equal(0, x.Respond(200, "one two three"));
                    break;
                case 1:
                    Assert.Equal(0, x.Abort(0));
                    break;
                default:
                    _ = Give(x, 0, "two ");
                    client.UntilHas(answer, 8);
                    if (stage == 2)
                    {
                        _ = Give(x, End, "three");
                    }
                    else
                    {
                        Assert.Equal(0, x.Abort(0));
                    }

                    break;
            }

            client.UntilOver(answer);
            Assert.Equal(stage switch { 1 => "", 3 => "one two ", _ => "one two three" }, answer.Text);
            Assert.Equal(stage % 2 == 0, answer.End == PartsEnd.Whole);
            Assert.True(client.Ends(), "the connection goes on, and its client does not");
            Assert.True(server.HearsNothingFor(30), "a word behind the last one");
        }
    }

    /// <summary>Nobody hears of it who has not asked, or has said the last word; and it is known to whoever asks later.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(WaysOverTcp))]
    public void KnowsOfItAlsoWhereNobodyAskedBefore(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by, atOnce: static target => target == "/now");
        using (PartsClient client = Met(server))
        {
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            client.EndSide();
            Assert.True(SpinWait.SpinUntil(() => server.Watch(x, Left, 0, 1) == Left, 10_000), "its client's end is not seen");
            Assert.True(server.HearsNothingFor(30) || server.HearsNothingFor(30), "more than one word on it");      // (one may come late, where the worker saw the question first)
            _ = Give(x, Begin | End, "all");
            client.UntilOver(answer);
            Assert.Equal(("all", PartsEnd.Whole), (answer.Text, answer.End));
            Assert.True(client.Ends());
        }

        using (PartsClient client = Met(server))
        {
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            Assert.Equal(0u, server.Watch(x, Left, 0, 2));
            _ = Give(x, Begin | End, "all");
            client.UntilOver(answer);
            client.EndSide();
            Assert.True(server.HearsNothingFor(60), "an event behind the last word");
        }
    }

    /// <summary>A client that goes altogether has ended its side as well: who waits for that alone hears of it, whether the connection is reset, the stream, or the client closes it over QUIC.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void HasLeftAlsoWhereItIsGone(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        foreach (bool cancels in IsOne(over) ? [false] : new[] { false, true })
        {
            using PartsClient client = server.Connect();
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            Assert.Equal(0u, server.Watch(x, Left, 0, 5));
            if (cancels)
            {
                client.Cancel(answer);
            }
            else
            {
                client.Abort();
            }

            Assert.Equal(5, server.Hears());
            Assert.Equal(Left | Gone | Room, server.Watch(x, Left | Gone | Room, 0, 5));
            Assert.Equal(Left, server.Watch(x, Left, 0, 5));
            Assert.Equal(0, x.Abort(0));
        }
    }

    /// <summary>Who asks for nothing learns whether the client is there, as often as it looks and at whatever stage of the answer, and nobody is told of anything for that. Behind a question of the same program's it takes nothing away from that one.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(Ways))]
    public void SaysWhetherItsClientIsThereToWhoAsksForNothing(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by, atOnce: static target => target == "/now");
        for (int round = 0; round < 6; round++)
        {
            (int stage, bool endsItsSide) = (round % 3, round >= 3);
            if (endsItsSide && over == LentOver.Http3)
            {
                break;                                                      // (a client has no side there but its streams')
            }

            using PartsClient client = Met(server);
            PartsAnswer answer = client.Ask("/");
            Exchange x = server.Next();
            if (stage == 1)
            {
                _ = Give(x, Begin, "one ");
                client.UntilHas(answer, 4);
            }
            else if (stage == 2)
            {
                Assert.Equal(0u, server.Watch(x, Gone, 0, 7));
            }

            Assert.Equal((0u, 0u), (server.Watch(x, 0), server.Watch(x, 0)));
            if (endsItsSide)
            {
                client.EndSide();
                Assert.True(SpinWait.SpinUntil(() => server.Watch(x, 0) != 0, 10_000), "its client's end is not seen");
                Assert.Equal((Left, Left), (server.Watch(x, 0), server.Watch(x, 0)));
                Assert.True(server.HearsNothingFor(30), "nobody asked to be told of that");
                Assert.Equal(0, x.Abort(0));
                continue;
            }

            client.Abort();
            Assert.True(SpinWait.SpinUntil(() => server.Watch(x, 0) == (Gone | Left), 10_000), "its client is gone, and nobody says so");
            if (stage == 2)
            {
                Assert.Equal(7, server.Hears());
            }

            Assert.Equal(Gone | Left, server.Watch(x, 0));
            Assert.True(server.HearsNothingFor(30), "a word that nobody asked for, or a second one");
            Assert.Equal(0, x.Abort(0));
        }
    }

    /// <summary>A client may have ended its side before the program has its request at all: then that is so from the beginning, in the clear where the end came right behind the request, and over TLS where its close_notify lies in the same octets.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Ring)]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1Tls, LentBy.Ring)]
    [InlineData(LentOver.Http1Tls, LentBy.Handler)]
    [InlineData(LentOver.Http2Tls, LentBy.Ring)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler)]
    public void HasEndedItsSideWithTheRequest(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        if (over == LentOver.Http1)
        {
            using PartsClient client = server.Connect();
            PartsAnswer answer = client.Ask("/");
            client.EndSide();
            Exchange asked = server.Next();
            server.WaitFor(asked, Left);
            _ = Give(asked, Begin | End, "all");
            client.UntilOver(answer);
            Assert.Equal(("all", PartsEnd.Whole), (answer.Text, answer.End));
            return;
        }

        using var wire = new HttpsWire(server.Port, [over == LentOver.Http1Tls ? "http/1.1" : "h2"]);
        Assert.True(wire.Handshake());
        byte[] request = over == LentOver.Http1Tls ? Octets("GET / HTTP/1.1\r\nHost: t\r\n\r\n")
            : [.. H2Connection.Preface, .. LoanWire.Frame(H2Connection.Settings, 0, 0, []), .. LoanWire.Request(1, "/")];
        Assert.Equal(request.Length, wire.Tls.Send(request));
        Assert.Equal(0, wire.Tls.Close());
        wire.Flush();                                                       // (both records in one piece)
        Exchange x = server.Next();
        if (over == LentOver.Http1Tls)
        {
            Assert.Equal(Left, server.Watch(x, Left, 0, 1));                // (read before the request was handed over)
        }
        else
        {
            server.WaitFor(x, Left);                                        // (HTTP/2 hands each stream over as its frame is read, and looks for the end behind the last frame)
        }

        _ = Give(x, Begin, "al");
        _ = Give(x, End, "l");
        Assert.True(wire.PumpToEnd(), "the server did not end the connection");
        Assert.True(wire.PeerClosed, "no close_notify before the end");
        Assert.EndsWith(over == LentOver.Http1Tls ? "\r\n2\r\nal\r\n1\r\nl\r\n0\r\n\r\n" : "l", System.Text.Encoding.Latin1.GetString([.. wire.Plain]));
    }

    /// <summary>A request that lay before the client's end, and was read only once the one before it was answered, belongs to a client that has ended its side.</summary>
    /// <param name="over">HTTP/1.1, in the clear or over TLS: over HTTP/2 nothing waits for an answer.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Ring)]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http1Tls, LentBy.Ring)]
    [InlineData(LentOver.Http1Tls, LentBy.Handler)]
    public void HasEndedItsSideBehindMoreThanOneRequest(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var server = new PartsServer(over, by);
        using PartsClient client = server.Connect();
        PartsAnswer first = client.Ask("/first", "POST", content: "1");     // (no request goes along with one that changes something)
        Exchange x = server.Next();
        Assert.Equal(0u, server.Watch(x, Left, 0, 1));
        PartsAnswer second = client.Ask("/second", "POST", content: "2");
        client.EndSide();
        Assert.Equal(1, server.Hears());
        Assert.True(server.NoneFor(30), "the second request came before the first was answered");
        _ = Give(x, Begin | End, "1");
        Exchange y = server.Next();
        Assert.Equal(Left, server.Watch(y, Left, 0, 2));
        _ = Give(y, Begin | End, "2");
        client.UntilOver(second);
        Assert.Equal(("1", "2"), (first.Text, second.Text));
        Assert.True(client.Ends());
    }

    /// <summary>One connection has one client: each of its requests that the program works on at once hears of it, in whichever order they are answered, and none that is answered already.</summary>
    /// <param name="over">The version.</param>
    /// <param name="by">How events come.</param>
    [Theory]
    [MemberData(nameof(WaysOfSeveral))]
    public void HasEndedItsSideForAllThatItAskedFor(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        if (over == LentOver.Http3)
        {
            return;                                                         // (a client has no side there but its streams')
        }

        using var server = new PartsServer(over, by, atOnce: static target => target == "/now");
        using PartsClient client = Met(server);
        PartsAnswer[] answers;
        if (IsOne(over))
        {
            client.One!.Send(string.Concat(Enumerable.Repeat("GET / HTTP/1.1\r\nHost: t\r\n\r\n", 4)));      // (in one piece, so that they are handed over together)
            answers = [.. Enumerable.Range(0, 4).Select(_ => client.Expect())];
        }
        else
        {
            answers = [.. Enumerable.Range(0, 4).Select(_ => client.Ask("/"))];
        }

        Exchange[] asked = [.. Enumerable.Range(0, 4).Select(_ => server.Next())];
        for (int i = 0; i < 4; i++)
        {
            Assert.Equal(0u, server.Watch(asked[i], Left, 0, i + 1));
        }

        _ = Give(asked[2], Begin | End, "2");
        if (IsOne(over))
        {
            Assert.True(server.HearsNothingFor(30));                        // (it waits for the two before it, and is the program's no more)
        }
        else
        {
            client.UntilOver(answers[2]);
        }

        client.EndSide();
        Assert.Equal([1, 2, 4], new[] { server.Hears(), server.Hears(), server.Hears() }.Order());
        Assert.True(server.HearsNothingFor(30), "a word on the one that was answered, or a second one");
        foreach (int i in (int[])[3, 1, 0])
        {
            Assert.Equal(Left, server.Watch(asked[i], Left | Gone, 0, i + 1));
            _ = Give(asked[i], Begin | End, $"{i}");
        }

        client.Until(() => answers.All(static answer => answer.End != PartsEnd.None), "four answers");
        Assert.Equal(["0", "1", "2", "3"], answers.Select(static answer => answer.Text));
        Assert.True(client.Ends());
    }
}
