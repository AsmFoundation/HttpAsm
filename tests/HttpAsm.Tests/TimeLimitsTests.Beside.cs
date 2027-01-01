using System.Collections.Concurrent;
using System.Globalization;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// What a clock does when it is not alone: others that stand in the same slot of the worker's wheel, another that ran on the connection before it, and an answer that is waited for while something else of the same client's is under way.
/// </summary>
public sealed partial class TimeLimitsTests
{
    /// <summary>A rate that nobody keeps, so that all that a client has is the grace.</summary>
    private const uint Nobodys = 1_000_000_000;

    /// <summary>A GET over HTTP/1.1.</summary>
    /// <param name="path">What it asks for.</param>
    /// <returns>The request, whole.</returns>
    private static string Get(string path) => $"GET {path} HTTP/1.1\r\nHost: t\r\n\r\n";

    /// <summary>
    /// Clients that come together stand in one slot of the wheel, one behind the other, and what becomes of one of them is nothing to the others: some leave, some ask for something and have a new time behind that, and every one of the rest is closed when its time is over. Time and again
    /// on the same server, whose connections have the memory of those that were closed before them.
    /// </summary>
    [Fact]
    public void ManyOfOneTickAreEachClosedInTime()
    {
        Platform.RequireLinuxX64();
        const int has = 600, many = 36;
        using var server = new Creditor(LentOver.Http1, new() { KeepAliveMs = has });
        for (int wave = 0; wave < 4; wave++)
        {
            TakesJust(has, () =>
            {
                var clients = new List<RawConnection>();
                try
                {
                    long began = Environment.TickCount64;
                    for (int i = 0; i < many; i++)
                    {
                        clients.Add(new RawConnection(server.Port));
                    }

                    long there = Environment.TickCount64;
                    Pause.AtLeast(has / 3);
                    RawConnection[] Those(int which) => [.. clients.Where((_, i) => i % 3 == which)];
                    foreach (RawConnection one in Those(0))
                    {
                        one.Dispose();
                    }

                    foreach (RawConnection one in Those(1))
                    {
                        one.Send(Get("/"));
                    }

                    long asked = Environment.TickCount64;
                    bool all = Those(2).All(static one => one.QuietFor(0));
                    Assert.True(all || Environment.TickCount64 - began >= has, "one of them was closed before its time");
                    foreach (RawConnection one in Those(1))
                    {
                        Assert.Equal("0", one.ReadResponse().Text);
                    }

                    foreach (RawConnection one in Those(2))
                    {
                        Assert.True(one.ServerClosed(20_000), "one of them was forgotten");
                    }

                    long closed = Environment.TickCount64;
                    foreach (RawConnection one in Those(1))
                    {
                        Assert.True(one.ServerClosed(20_000), "one that had asked for something was forgotten");
                        Assert.True(Environment.TickCount64 - asked >= has);
                    }

                    return Math.Max(has, closed - there);
                }
                finally
                {
                    clients.ForEach(static one => one.Dispose());
                }
            });
        }
    }

    /// <summary>
    /// A look may come long before what a client owes now is late, for the clock that ran before was a shorter one. It cuts nobody: here an idle client would have had 300 ms, and whatever it owes instead it has five seconds for.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test's end.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public async Task AnEarlyLookCutsNobody(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int idle = 300, others = 5_000, held = 1_200;
        await ForEach(over, owed =>
        {
            if (owed < Owed.Head)
            {
                return null;
            }

            for (int attempt = 0; attempt < 8; attempt++)
            {
                using var server = new Creditor(over, Times(owed, others, others) with { KeepAliveMs = idle }, owed < Owed.Answer ? 1 : Debtor.LargeOver(over));
                Debtor client;
                try
                {
                    client = new Debtor(over, server.Port, owed);
                }
                catch (Exception e) when (e is IOException or SocketException)
                {
                    continue;                                              // (held up for so long that it was idle)
                }

                using (client)
                {
                    bool waits = client.Waits(held);
                    if (client.Began > idle / 2)
                    {
                        continue;
                    }

                    if (!waits)
                    {
                        return "cut";
                    }

                    (int status, byte[] content) = client.Pays();
                    return Debtor.Served(owed) is { } text
                        ? (status, Encoding.ASCII.GetString(content)) == (200, text) ? null : $"{status}, {content.Length} octets"
                        : content.Length == server.Lent.Length ? null : $"{content.Length} octets of it came";
                }
            }

            return "the machine held it up, each time";
        });
    }

    /// <summary>
    /// The time for which the program holds a worker up is none of its clients': they pay meanwhile what they owe, and nobody reads it. There are more of them here than a worker hears of at once, so some are read turns later than others, more than twice their time behind what they
    /// sent first. Each of them is served.
    /// </summary>
    /// <remarks>Kestrel leaves such time out as well, where it judges a pace ("Assume overly long tick intervals are the result of server resource starvation").</remarks>
    [Fact]
    public void WhoPaysWhileTheWorkerIsHeldUpIsNotLate()
    {
        Platform.RequireLinuxX64();
        const int has = 500, many = 150;
        string[] owes = ["a request", "the rest of a head", "the rest of a content"];
        string[] begins = ["", "GET / HTTP/1.1\r\nHo", "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 8\r\n\r\nhalf"];
        string[] ends = [Get("/"), "st: t\r\n\r\n", "rest"], answers = ["0", "0", "8"];
        CancellationToken cancel = TestContext.Current.CancellationToken;
        using var busy = new SemaphoreSlim(0);
        using var goOn = new SemaphoreSlim(0);
        using var server = new TestServer(x =>
        {
            if (x.Target == "/busy")
            {
                busy.Release();
                goOn.Wait(20_000, cancel);
            }

            x.Respond(200, x.Body.Length.ToString(CultureInfo.InvariantCulture));
        }, workers: 1, edit: static (ref ServerOptions options) => options.Times = new() { KeepAliveMs = has, HeadMs = has, BodyRate = Nobodys, BodyGraceMs = has });
        for (int attempt = 0; attempt < 8; attempt++)
        {
            var clients = new List<RawConnection>();
            try
            {
                long began = Environment.TickCount64;
                for (int i = 0; i < many; i++)
                {
                    clients.Add(new RawConnection(server.Port));
                    clients[i].Send(begins[i % 3]);
                }

                using var holder = new RawConnection(server.Port);
                holder.Send(Get("/busy"));
                Assert.True(busy.Wait(20_000, cancel), "nobody holds the worker up");
                if (Environment.TickCount64 - began >= has)
                {
                    goOn.Release();
                    continue;                                               // (this machine needed so long that some were late before that)
                }

                for (int i = 0; i < many; i++)
                {
                    clients[i].Send(ends[i % 3]);
                }

                Pause.AtLeast(2 * has);
                goOn.Release();
                var wrong = new List<string>();
                for (int i = 0; i < many; i++)
                {
                    try
                    {
                        RawResponse answer = clients[i].ReadResponse();
                        if ((answer.Status, answer.Text) != (200, answers[i % 3]))
                        {
                            wrong.Add($"who owed {owes[i % 3]} was told {answer.Status}");
                        }
                    }
                    catch (Exception e) when (e is IOException or SocketException or InvalidDataException)
                    {
                        wrong.Add($"who owed {owes[i % 3]} was cut");
                    }
                }

                if (wrong.Count > 0)
                {
                    Assert.Fail($"{wrong.Count} of {many}: {string.Join(", ", wrong.Distinct())}");
                }

                return;
            }
            finally
            {
                clients.ForEach(static one => one.Dispose());
            }
        }

        Assert.Fail("the machine held them up, each time");
    }

    /// <summary>
    /// Where every handler takes longer than a turn of the worker's counts for, 64 ms, its clients' time passes more slowly, and does not stop: one that never asks for anything is closed all the same, beside another that asks for the next thing as soon as it has the last.
    /// </summary>
    /// <returns>The test's end.</returns>
    [Fact]
    public async Task TimeGoesOnWhereEveryHandlerTakesLong()
    {
        Platform.RequireLinuxX64();
        const int has = 500, each = 160;
        using var server = new TestServer(static x =>
        {
            Pause.AtLeast(each);
            x.Respond(200, "ok");
        }, workers: 1, edit: static (ref ServerOptions options) => options.Times = new() { KeepAliveMs = has });
        long began = Environment.TickCount64;
        using var idles = new RawConnection(server.Port);
        bool isOver = false;
        Task asks = OwnThread.Run(() =>
        {
            using var client = new RawConnection(server.Port);
            while (!Volatile.Read(ref isOver))
            {
                client.Send(Get("/"));
                Assert.Equal("ok", client.ReadResponse().Text);
            }
        });
        bool isClosed = idles.ServerClosed(20_000);
        long took = Environment.TickCount64 - began;
        Volatile.Write(ref isOver, true);
        await asks;
        Assert.True(isClosed, "the clients' time stands still");
        Assert.True(took >= has, $"{took} ms");
    }

    /// <summary>
    /// What came of a request's content earns the next one's nothing: a client that sent 200,000 octets and stops at the beginning of the next content has the grace, or the one window that any has, and no more.
    /// </summary>
    /// <param name="paced">Whether contents have a rate; else they are judged by windows.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void TheNextContentBeginsWithNothing(bool paced)
    {
        Platform.RequireLinuxX64();
        const int has = 500, before = 200_000;
        using var server = new TestServer(static x => x.Respond(200, x.Body.Length.ToString(CultureInfo.InvariantCulture)), workers: 1, edit: (ref ServerOptions options) =>
        {
            options.IdleTimeoutMs = has;
            options.Times = paced ? new() { BodyRate = 100_000, BodyGraceMs = has } : default;
        });
        TakesJust(has, () =>
        {
            using var client = new RawConnection(server.Port);
            client.Send($"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: {before}\r\n\r\n");
            client.Send(new byte[before]);
            Assert.Equal(before.ToString(CultureInfo.InvariantCulture), client.ReadResponse().Text);
            long began = Environment.TickCount64;
            client.Send("POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000\r\n\r\nsome");
            Assert.Equal(408, client.ReadResponse().Status);
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// What a client took of an answer earns the next one nothing, even where the server had to ask its kernel how much that was: who has read 24 MB, and then leaves the next answer where it is, has the grace for it.
    /// </summary>
    [Fact]
    public void TheNextAnswerBeginsWithNothing()
    {
        Platform.RequireLinuxX64();
        const int grace = 600, late = 400;                                  // (as WhoStopsTakingAnAnswerHasTheTimeThatItEarned has it)
        var took = new List<long>();
        while (took.Count < 8 && !took.Any(static ms => ms <= grace + late))
        {
            using var server = new Creditor(LentOver.Http1, new() { AnswerRate = 1_000_000, AnswerGraceMs = grace }, Debtor.Large);
            using var client = new LoanWire(server.Port, tls: false, receiveBuffer: 16_384);
            client.Send(Get("/long"));
            Pause.AtLeast(grace / 3);                                       // (the socket is full, and the server has asked)
            Assert.Equal(Creditor.Long, client.Read().Body.Length);
            long began = Environment.TickCount64;
            client.Send(Get("/large"));
            Assert.True(server.Lent.IsOver(20_000), "a client that reads no more holds its content");
            took.Add(Environment.TickCount64 - began);
            Assert.True(took[^1] >= grace, $"{took[^1]} ms, and it had {grace} at the least");
        }

        Assert.True(took[^1] <= grace + late, $"{string.Join(", ", took)} ms, and it had {grace}");
    }

    /// <summary>
    /// A content that is under way when an answer begins to wait has all of its time once that one is out: nothing is read while the socket is full, so its client could not go on with it. And then it has no more than that, though the connection is one whose clock for the next request never ends.
    /// </summary>
    [Fact]
    public void AContentBehindAnAnswerThatWaitedHasItsTime()
    {
        Platform.RequireLinuxX64();
        const int grace = 600;
        using var server = new Creditor(LentOver.Http1, new() { KeepAliveMs = None, HeadMs = None, BodyRate = Nobodys, BodyGraceMs = grace, AnswerRate = None });
        TakesJust(grace, () =>
        {
            using var client = new LoanWire(server.Port, tls: false, receiveBuffer: 16_384, maxSegment: 1_000);    // (small segments: the server's kernel takes little of an answer)
            client.Send($"{Get("/some")}POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000\r\n\r\nsome");
            Pause.AtLeast(2 * grace);
            long began = Environment.TickCount64;
            Assert.Equal(Creditor.Some, client.Read().Body.Length);
            Assert.Equal(408, client.Read().Status);
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// And so does one behind whose answer no event comes any more. The program answers from a thread of its own, and just as the worker comes to that, held up by somebody else's request until then, the socket has got room, of which it has not heard: what waited leaves with the new answer. So
    /// it asks for no word on the socket's room, and the client says nothing. That content's clock has to begin there.
    /// </summary>
    /// <param name="earns">Whether the four octets that came of it have earned it that time, at five a second; else it is the grace.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void AContentHasItsTimeWhereNoEventFollowsTheAnswer(bool earns)
    {
        Platform.RequireLinuxX64();
        const int has = 800, length = 100_000;
        CancellationToken cancel = TestContext.Current.CancellationToken;
        using var held = new BlockingCollection<Exchange>();
        using var busy = new SemaphoreSlim(0);
        using var goOn = new SemaphoreSlim(0);
        long went = 0;
        using var server = new LoanServer(LentOver.Http1, LentBy.Handler, x =>
        {
            if (x.Target == "/held")
            {
                Assert.Equal(0, x.Defer());
                held.Add(x);
                return;
            }

            if (x.Target == "/busy")
            {
                busy.Release();
                Assert.True(goOn.Wait(20_000, cancel));
                Pause.AtLeast(100);                                         // (more than a turn of the worker's counts for: its clock is so far behind when the content's begins)
                Volatile.Write(ref went, Environment.TickCount64);
            }

            Assert.Equal(0, x.Respond(200, new byte[x.Target == "/some" ? length : 4]));
        }, edit: (ref ServerOptions options) => options.Times = new() { KeepAliveMs = None, HeadMs = None, BodyRate = earns ? 5 : Nobodys, BodyGraceMs = earns ? 300u : has, AnswerRate = None });
        TakesJust(has, () =>
        {
            using var client = new LoanWire(server.Port, tls: false, receiveBuffer: 16_384);
            int socket = -1;
            Assert.True(SpinWait.SpinUntil(() => (socket = OwnSocket.Find(client.LocalPort, server.Port)) >= 0, 20_000), "the server never took the connection");
            OwnSocket.Narrow(socket);
            client.Send($"{Get("/some")}{Get("/held")}POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000\r\n\r\nsome");
            Exchange its = held.TakeSoon("the client's request");
            Assert.True(SpinWait.SpinUntil(() => OwnSocket.IsFull(socket), 20_000), "the server's socket had room for all of it");
            using var other = new RawConnection(server.Port);
            other.Send(Get("/held") + Get("/busy"));
            Exchange others = held.TakeSoon("the other's request");
            using var third = new RawConnection(server.Port);
            third.Send(Get("/busy"));
            Assert.True(busy.Wait(20_000, cancel), "nobody holds the worker up");    // (so that it finds both answers when it looks for any)
            Assert.Equal(0, others.Respond(200, "other"));
            Assert.Equal(0, its.Respond(200, "its"));
            goOn.Release();
            Assert.True(busy.Wait(20_000, cancel), "the other's next request did not come first");
            OwnSocket.Widen(socket);
            goOn.Release();
            Assert.Equal(length, client.Read().Body.Length);
            Assert.Equal("its", Encoding.ASCII.GetString(client.Read().Body));
            Assert.Equal(408, client.Read().Status);
            return Environment.TickCount64 - Volatile.Read(ref went);
        });
    }

    /// <summary>
    /// Whatever comes behind an answer which its client does not take begins no new time for that: neither requests, however many of them are answered meanwhile, here one every 200 ms for four times as long as that client has, nor a content that gets no further.
    /// </summary>
    /// <remarks>Judged by windows such an answer has two of them: in the first one its client's kernel takes what it has room for. The content comes in the second one then, and its octets are not the answer's, nor are those that the server's own kernel takes as the
    /// second answer is written: none with Linux 6.12, 7,904 with 7.0 (<see cref="WhatTheServersKernelTakesEarnsNoWindow"/>).</remarks>
    /// <param name="behind">How many requests.</param>
    /// <param name="content">How much of a content comes behind them; 0: none does.</param>
    /// <param name="paced">Whether answers have a rate; else they are judged by windows.</param>
    [Theory]
    [InlineData(12, 0, true)]
    [InlineData(1, 4, true)]
    [InlineData(1, 10_000, false)]
    public void WhatComesBehindAnAnswerThatWaitsBeginsNothingAnew(int behind, int content, bool paced)
    {
        Platform.RequireLinuxX64();
        const int grace = 600;
        int each = paced ? 200 : grace + (grace / 2);
        using var server = new LoanServer(LentOver.Http1, LentBy.Thread, x =>
        {
            Pause.AtLeast(x.Target == "/some" ? 0 : each);
            x.Respond(200, x.Target == "/some" ? new byte[Creditor.Some] : "late"u8.ToArray());
        }, idleMs: grace, edit: (ref ServerOptions options) =>
        {
            options.MinDataRate = 10_000;
            options.Times = paced ? new() { KeepAliveMs = None, BodyRate = Nobodys, BodyGraceMs = grace, AnswerRate = Nobodys, AnswerGraceMs = grace } : new() { KeepAliveMs = None };
        });
        TakesJust(paced ? grace : 2 * grace, () =>
        {
            using var client = new LoanWire(server.Port, tls: false, receiveBuffer: 16_384, maxSegment: 1_000);
            long began = Environment.TickCount64;
            client.Send(Get("/some") + string.Concat(Enumerable.Repeat(Get("/later"), behind)) + (content > 0 ? $"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000000\r\n\r\n{new string('x', content)}" : ""));
            Assert.True(EndsUnread(client), "a client that reads nothing holds its answer");
            return Environment.TickCount64 - began;
        });
    }

    /// <summary>
    /// While a connection's socket is full nothing is read from it, so no stream of its can get any further, and their time stands still. Behind that it goes on from where it stood: a content that was under way has what is left of its time, and no more.
    /// </summary>
    /// <remarks>The client reads in lumps meanwhile, each so large that the server's kernel has room for more, and is full again: that is one and the same wait. And the program held the worker up before all that, which makes no difference.</remarks>
    /// <param name="pays">Whether the content comes in the end, in the time that it has left.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void AStreamsTimeStandsStillWhileTheSocketIsFull(bool pays)
    {
        Platform.RequireLinuxX64();
        const int grace = 900, full = 2_000, lump = 1_200_000, pause = 120;
        string wrong = "";
        for (int attempt = 0; attempt < 8; attempt++)
        {
            wrong = Attempt(out bool heldUp);
            if (wrong.Length == 0 || !heldUp)
            {
                break;
            }
        }

        Assert.Equal("", wrong);

        string Attempt(out bool heldUp)
        {
            using var server = new Creditor(LentOver.Http2, new() { KeepAliveMs = None, HeadMs = None, BodyRate = Nobodys, BodyGraceMs = grace, AnswerRate = None }, Debtor.Large);
            HoldUp(LentOver.Http2, server.Port);
            using var client = new LoanWire(server.Port, tls: false, receiveBuffer: 16_384, http2: true);
            long began = Environment.TickCount64;
            client.SendTogether(LoanWire.Frame(H2Connection.Headers, H2Connection.EndHeaders, 1, [0x83, 0x86, 0x84, 0x01, 0x01, (byte)'t']), LoanWire.Frame(H2Connection.Data, 0, 1, "some"u8.ToArray()));   // POST, http, /
            client.Ask(3, "/large");
            var came = new MemoryStream();
            var piece = new byte[lump];
            while (Environment.TickCount64 - began < full)
            {
                Pause.AtLeast(pause);
                client.ReadExactly(piece);
                came.Write(piece);
            }

            client.PutBack(came.ToArray());
            int large = Content(client, server.Lent.Length).Length;
            long read = Environment.TickCount64;
            heldUp = read - began > full + 600;
            if (large != server.Lent.Length)
            {
                return $"the large answer ended behind {large} octets and {read - began} ms";
            }

            if (pays)
            {
                Pause.AtLeast(grace / 4);
                client.SendFrame(H2Connection.Data, H2Connection.EndStream, 1, "more"u8.ToArray());
            }

            // Its answer's head: 200 is one octet of HPACK's (its static table's eighth entry), and a 408 is not.
            H2Frame? frame;
            do
            {
                frame = client.ReadFrame();
            }
            while (frame is not null && (frame.Stream != 1 || frame.Type != H2Connection.Headers));
            long took = Environment.TickCount64 - began, behind = Environment.TickCount64 - read;
            bool served = frame is not null && frame.Payload[0] == 0x88;
            heldUp |= behind > grace + 250;
            return (pays, served) switch
            {
                (true, true) => "",
                (true, false) => $"cut behind {took} ms, {behind} of them since the answer was read",
                (false, true) => "answered as if it had come whole",
                _ when took < full + grace - 300 => $"cut behind {took} ms: of that the socket was full for {full}, and it had {grace}",   // (it was not full at once)
                _ when behind > grace + 250 => $"cut {behind} ms behind the answer, and it had {grace} in all",
                _ => "",
            };
        }
    }
}
