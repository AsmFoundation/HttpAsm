using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// How long an answer's client has to go on taking it: what is left of the answer counts, wherever the server has it, and so does which of the client's windows holds it back.
/// </summary>
public sealed partial class TimeLimitsTests
{
    /// <summary>
    /// Waits until the server has ended a connection, and reads nothing of it: who reads an answer takes it. What is sent there meanwhile asks for nothing (<see cref="LoanWire.Nudge"/>), and once it is refused there is no connection any more.
    /// </summary>
    /// <param name="client">The connection. What it sent last may have a content behind it, of more octets than come here.</param>
    /// <param name="ms">How long to wait.</param>
    /// <returns>Whether it ended.</returns>
    private static bool EndsUnread(LoanWire client, int ms = 20_000)
    {
        long began = Environment.TickCount64;
        try
        {
            while (Environment.TickCount64 - began < ms)
            {
                client.Nudge();
                Pause.AtLeast(10);
            }

            return false;
        }
        catch (Exception e) when (e is IOException or SocketException)
        {
            return true;
        }
    }

    /// <summary>
    /// Who takes nothing of an answer has the time that its next piece takes at the rate, 65,536 octets of a large one, where that is longer than the grace: whether the server has a copy of it or was lent it, and whatever its client speaks.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test's end.</returns>
    /// <remarks>
    /// The client reads nothing, but its kernel takes what it has room for, some 30 KiB within 25 ms, in two or three helpings. The time counts from the judge's first look, at the worker's next tick, which comes up to 64 ms after the answer, and what is taken behind it earns its time as any octet does.
    /// So each attempt asks 8 ms later in its server's life than the one before, and half of them at the least have all of it behind them by then. (Before, all asked at the same moment, which lay between two helpings: over TLS the last has 9,432 octets, 189 ms, and in one run of twelve the look came before it eight times.)
    /// </remarks>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    public async Task WhoTakesNothingHasTheTimeOfAPiece(LentOver over)
    {
        Platform.RequireLinuxX64();
        await Task.WhenAll(new[] { "/large", "/long" }.Select(path => OwnThread.Run(() =>
        {
            int attempts = 0;
            TakesJust(1_310, () =>
            {
                using var server = new Creditor(over, new() { KeepAliveMs = None, AnswerRate = 50_000, AnswerGraceMs = 300 }, Debtor.Large);
                using var client = new LoanWire(server.Port, over is LentOver.Http1Tls or LentOver.Http2Tls, receiveBuffer: 16_384, http2: over is LentOver.Http2 or LentOver.Http2Tls);
                Pause.AtLeast(8 * attempts++);
                long began = Environment.TickCount64;
                Ask(client, over, path);
                Assert.True(EndsUnread(client), "a client that reads nothing holds its answer");
                return Environment.TickCount64 - began;
            });
        })));
    }

    /// <summary>
    /// What the server's own kernel takes of an answer its client has not taken: that kernel has more room as well when it makes its buffer larger, and some when another answer is written behind the one that waits. Where no rate is set, and a client is judged by windows, that is no reason for
    /// another one, however much it is.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <remarks>
    /// The server's socket keeps some KiB for its client at first (<see cref="OwnSocket.Narrow"/>). In the second window, in which the client's kernel takes nothing any more, it has room for some hundred KiB at once, where 6,000 octets were enough for a window. (Until 2027-01-01 the client had a third one by that.
    /// What showed it was <see cref="WhatComesBehindAnAnswerThatWaitsBeginsNothingAnew"/>, on GitHub's runners alone: their Linux 7.0 takes 7,904 octets as the next answer is written, where 6.12 takes none.)
    /// </remarks>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    public void WhatTheServersKernelTakesEarnsNoWindow(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int window = 600, lump = 100_000;
        using var server = new Creditor(over, new() { KeepAliveMs = None }, windowMs: window, windowRate: 10_000);
        TakesJust(2 * window, () =>
        {
            using var client = new LoanWire(server.Port, over is LentOver.Http1Tls or LentOver.Http2Tls, receiveBuffer: 16_384, http2: over is LentOver.Http2 or LentOver.Http2Tls);
            int socket = -1;
            Assert.True(SpinWait.SpinUntil(() => (socket = OwnSocket.Find(client.LocalPort, server.Port)) >= 0, 20_000), "the server never took the connection");
            OwnSocket.Narrow(socket);
            long began = Environment.TickCount64;
            Ask(client, over, "/long");
            Pause.AtLeast(window + (window / 2));
            if (OwnSocket.Waits(socket, client.LocalPort) is not { } before)
            {
                return long.MaxValue;                                       // (held up for so long that the second window is over, and the connection with it: this attempt shows nothing)
            }

            OwnSocket.Widen(socket);
            Assert.True(SpinWait.SpinUntil(() => OwnSocket.Waits(socket, client.LocalPort) is not { } now || now >= before + lump, 20_000), "the server's kernel took no more than before");
            Assert.True(EndsUnread(client), "a client that reads nothing holds its answer");
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// The octets that are left count as well where TLS has sealed the last of them, and waits for the socket's room with its records: nothing is left of the content itself then, which is the program's again where it was lent, and its client has not got all of it.
    /// </summary>
    /// <param name="lends">Whether the content was lent; else the server had a copy of it.</param>
    /// <remarks>
    /// The server's socket keeps some KiB for its client here and no more (<see cref="OwnSocket.Narrow"/>), and the client's has room for 32. So of 60,000 octets, which are sealed in one go, 20,000 at the least wait, and have a second. (Until this test did that, it looked for such a moment
    /// among 48 answers of many lengths, and on a busy machine there was none now and then.)
    /// </remarks>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhatTlsHoldsOfAnAnswerIsLeftToo(bool lends)
    {
        Platform.RequireLinuxX64();
        const int length = 60_000, rate = 20_000, waits = 20_000;
        using var lent = new Lent(length);
        using var server = new LoanServer(LentOver.Http1Tls, LentBy.Handler, x => Assert.Equal(0, lends ? lent.Answer(x.Pointer) : x.Respond(200, new byte[length])),
            edit: static (ref ServerOptions options) => options.Times = new() { KeepAliveMs = None, AnswerRate = rate, AnswerGraceMs = 300 });
        using var client = new LoanWire(server.Port, tls: true, receiveBuffer: 16_384);
        int socket = OwnSocket.To(client.LocalPort, server.Port);
        OwnSocket.Narrow(socket);
        long began = Environment.TickCount64;
        client.Send(Get("/"));
        Assert.True(SpinWait.SpinUntil(() => OwnSocket.IsFull(socket), 20_000), "the server's socket had room for all of it");
        Assert.Equal(lends ? 1 : 0, lent.Done);                             // (sealed, all of it: nobody reads it any more)
        Assert.True(EndsUnread(client), "a client that reads nothing holds its answer");
        long took = Environment.TickCount64 - began;
        Assert.True(took >= waits * 1_000L / rate, $"{took} ms, for more than {waits} octets at {rate} a second");
    }

    /// <summary>
    /// The clock of an answer starts with the worker's turn in which the program gave it, though the program needed most of a tick for that. A tick more than its time makes up for it: from where its head reached the client the next piece has all of the time that it takes at the rate.
    /// </summary>
    [Fact]
    public void ALongTurnTakesNothingOfAnAnswersTime()
    {
        Platform.RequireLinuxX64();
        const int length = 20_000, rate = 50_000, turn = 45;
        using var server = new LoanServer(LentOver.Http2, LentBy.Handler, static x =>
        {
            Pause.AtLeast(turn);
            Assert.Equal(0, x.Respond(200, new byte[length]));
        }, edit: static (ref ServerOptions options) => options.Times = new() { KeepAliveMs = None, AnswerRate = rate, AnswerGraceMs = 100 });
        for (int i = 0; i < 6; i++)                                         // (how late it is looked at differs, and that may hide it)
        {
            using var client = new H2Connection(server.Port, true, (StreamWindow, 0));
            client.SendRequest(1);
            _ = client.Expect(H2Connection.Headers, 1);
            long began = Environment.TickCount64;
            Assert.Equal(H2Connection.Cancel, client.ExpectReset(1));
            long took = Environment.TickCount64 - began;
            Assert.True(took >= length * 1_000L / rate, $"{took} ms, for {length} octets at {rate} a second");
        }
    }

    /// <summary>
    /// What the socket did not take of a lent content has not been taken by the client either, though the windows had let it go: it is sent once more, and counted once. A client that reads 2,000,000 octets after a while, and opens its connection's window no further, has the time of so many.
    /// </summary>
    [Fact]
    public void WhatTheSocketSentBackEarnsNothing()
    {
        Platform.RequireLinuxX64();
        const int taken = 2_000_000, rate = 1_000_000, piece = 65;          // (ms, for 65,536 octets at the rate: more than the grace)
        using var server = Waiting(new() { AnswerRate = rate, AnswerGraceMs = 50 });
        TakesJust((taken / (rate / 1_000)) + piece, () =>
        {
            using var client = H2Connection.WithSmallSegments(server.Port, 16_384, 1_000, (StreamWindow, MostWindow));
            client.SendU32(H2Connection.WindowUpdate, 0, taken - FirstWindow);
            long began = Environment.TickCount64;
            client.SendRequest(1, path: $"/l/{2 * taken}");
            Pause.AtLeast(20);                                              // (the socket is full)
            Assert.Equal(H2Connection.Cancel, client.ExpectReset(1));
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// Whoever comes to wait behind others for the connection's window begins nothing anew, and is cut with them: of a client that asks for something every 50 ms while that is shut all answers are reset together, when the first one's time is over.
    /// </summary>
    /// <param name="lends">Whether their content is lent.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhoComesToWaitBehindOthersIsCutWithThem(bool lends)
    {
        Platform.RequireLinuxX64();
        const int grace = 900, each = 50, answers = 16;
        using var server = Waiting(new() { AnswerRate = 1_000_000, AnswerGraceMs = grace });
        TakesJust(grace, () =>
        {
            using H2Connection client = Spent(server.Port, MostWindow);
            long began = Environment.TickCount64;
            for (int i = 0; i < answers; i++)
            {
                client.SendRequest(3 + (2 * i), path: $"/{(lends ? "l" : "c")}/1000/{i}");
                Pause.AtLeast(each);
            }

            for (int i = 0; i < answers; i++)
            {
                Assert.Equal(H2Connection.Cancel, client.ExpectReset(3 + (2 * i)));
            }

            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// What came of a request earns its answer no time: a client that sent 100,000 octets, and leaves the few of the answer behind a window of none, has the grace for them.
    /// </summary>
    [Fact]
    public void WhatCameOfARequestEarnsItsAnswerNothing()
    {
        Platform.RequireLinuxX64();
        const int piece = 10_000, pieces = 10;
        using var server = new Creditor(LentOver.Http2, new() { AnswerRate = 100_000, AnswerGraceMs = 300 });
        TakesJust(300, () =>
        {
            using var client = new H2Connection(server.Port, true, (StreamWindow, 0));
            client.SendRequest(1, endStream: false, method: "POST");
            for (int i = 1; i < pieces; i++)
            {
                client.SendFrame(H2Connection.Data, 0, 1, new byte[piece]);
            }

            long began = Environment.TickCount64;
            client.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, new byte[piece]);
            Assert.Equal(H2Connection.Cancel, client.ExpectReset(1));
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// An answer whose own window opens may come to wait for the connection's again, whose time goes on then from where it stood, and no frame says so. It is found out in time all the same: here little of that is left, and the answer would have two seconds more for itself.
    /// </summary>
    /// <param name="lends">Whether its content is lent.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhoComesToWaitForTheOtherWindowAgainIsFoundInTime(bool lends)
    {
        Platform.RequireLinuxX64();
        const int most = 1_900, its = 200;
        using var server = Waiting(new() { AnswerRate = 30_000, AnswerGraceMs = 100 });
        TakesJust(2_150, () =>                                              // (65,536 octets at the rate take 2,184 ms)
        {
            using H2Connection client = Spent(server.Port, 1);
            long began = Environment.TickCount64;
            client.SendRequest(3, path: $"/{(lends ? "l" : "c")}/200000");
            Pause.AtLeast(most);
            long waited = Environment.TickCount64;
            client.SendU32(H2Connection.WindowUpdate, 0, 1);                // an octet goes, and with it the stream's own window is shut
            Pause.AtLeast(its);
            waited = Environment.TickCount64 - waited;
            client.SendU32(H2Connection.WindowUpdate, 3, MostWindow - 1);   // which opens, and now it is the connection's that is
            if (Environment.TickCount64 - began > most + its + 100)
            {
                return long.MaxValue;                                       // (held up, and its time may have been over before)
            }

            Assert.Equal(H2Connection.Cancel, client.ExpectReset(3));
            return Environment.TickCount64 - began - waited;
        });
    }

    /// <summary>
    /// The time for the next request begins with the answer, however long the program needed for that: three times as long as an idle client has, here. Behind it there is no more than that either. So it is as well where the worker itself was the program's for so long, and had not read its clock since
    /// before.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <param name="by">Who answers: another thread, or the worker in the handler.</param>
    [Theory]
    [InlineData(LentOver.Http1, LentBy.Thread)]
    [InlineData(LentOver.Http1, LentBy.Handler)]
    [InlineData(LentOver.Http2, LentBy.Thread)]
    [InlineData(LentOver.Http2, LentBy.Handler)]
    [InlineData(LentOver.Http3, LentBy.Thread)]
    [InlineData(LentOver.Http3, LentBy.Handler)]
    public void TheNextRequestHasItsTimeBehindOneThatTookLong(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        const int keepAlive = 400;
        long answered = 0;
        using var server = new LoanServer(over, by, x =>
        {
            Pause.AtLeast(3 * keepAlive);
            Volatile.Write(ref answered, Environment.TickCount64);
            x.Respond(200, "late");
        }, edit: static (ref ServerOptions options) => options.Times = new() { KeepAliveMs = keepAlive });
        TakesJust(keepAlive, () =>
        {
            if (over == LentOver.Http1)
            {
                using var client = new RawConnection(server.Port);
                client.Send(Get("/"));
                Assert.Equal("late", client.ReadResponse().Text);
                Assert.True(client.ServerClosed(20_000));
            }
            else if (over == LentOver.Http3)
            {
                using H3Client client = Visit(server.Port);
                Assert.Equal("late", client.Exchange(H3Client.Request("GET", "/")).Text);
                Assert.Equal((ulong)H3Codes.NoError, client.AwaitClose(20_000).A);
                return Environment.TickCount64 - Volatile.Read(ref answered) + Debtor.Moment;
            }
            else
            {
                using var client = new H2Connection(server.Port);
                client.SendRequest(1);
                Assert.Equal("late", Encoding.ASCII.GetString(client.ReadResponse(1).Body));
                Assert.Equal(H2Connection.NoError, client.ExpectGoAway());
            }

            return Environment.TickCount64 - Volatile.Read(ref answered);
        });
    }
}
