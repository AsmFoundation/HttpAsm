using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Authentication;

namespace HttpAsm.Tests;

/// <summary>
/// Where a lent content's way is not the plain one: writes that have to wait, connections that end or break, windows and sockets that are shut, timeouts that end in the middle, and what the worker goes on with behind it.
/// </summary>
public sealed partial class LoanTests
{
    /// <summary>The octets of an HTTP/2 connection's first window, which only a WINDOW_UPDATE enlarges (RFC 9113 6.9.2).</summary>
    private const int ConnectionWindow = 65_535;

    /// <summary>
    /// The call itself reads nothing of a content that it lends: another thread gives one that nobody may read, while the worker is held in the done() of another answer, and has it readable again before the worker goes on.
    /// So a gigabyte costs the caller what an octet does.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    /// <remarks>
    /// A call that reads it after all ends the process, and so does a worker that nobody holds: the hold has no limit of its own, and the test waits for the hold and not for the answer whose end it is. Over TLS on io_uring that
    /// answer lies sealed with the worker until the worker goes on: until 2026-12-31 the test waited for it, for the ten seconds that a hold lasted then, and locked the content before a worker that had gone on. Mostly it had
    /// it readable again before that one read it; where it had not, the whole suite ended (CI run 52966548938).
    /// </remarks>
    [Theory]
    [MemberData(nameof(Versions))]
    public async Task ReadsNothingWhileItLends(LentOver over)
    {
        Platform.RequireLinuxX64();
        using ManualResetEventSlim held = new(), go = new();
        using var kept = new BlockingCollection<Exchange>();
        using var lent = new Lent(100_000, 1);
        using var holds = new Lent(Least, 2, () =>
        {
            held.Set();
            go.Wait();
        });
        using (var server = new LoanServer(over, LentBy.Ring, x =>
        {
            if (x.Target == "/0")
            {
                kept.Add(x);
            }
            else
            {
                Assert.Equal(0, holds.Answer(x.Pointer));
            }
        }))
        {
            Task<LoanAnswer> Ask(string target, Lent content) => OwnThread.Run(() =>
            {
                using LoanClient client = server.Connect();
                LoanAnswer answer = client.Get(target).GetAwaiter().GetResult();
                client.AwaitOver(content);
                return answer;
            });
            Task<LoanAnswer> asked = Ask("/0", lent), another;
            int said;
            try
            {
                Exchange x = kept.TakeSoon("the request that is answered while the worker is held");
                another = Ask("/1", holds);
                Assert.True(held.Wait(20_000, TestContext.Current.CancellationToken), "nothing held the worker");
                lent.Protect(readable: false);
                said = lent.Answer(x.Pointer);
                lent.Protect(readable: true);
            }
            finally
            {
                go.Set();                                                   // (whatever failed: the server's end waits for its worker)
            }

            Assert.Equal(0, said);
            holds.AssertCame((await another).Body, "the one whose end held the worker");
            lent.AssertCame((await asked).Body, "that nobody could read when it was lent");
        }

        lent.AssertOver();
        holds.AssertOver();
    }

    /// <summary>
    /// A client that has just taken all that the server's kernel held is in the middle of its answer, though nothing of it is on its way in that moment: a window that ends there is judged by what the client took in it. The only
    /// worker is held across the end of a window in which its kernel took nothing of 32 MiB, and the client takes meanwhile what there is of them. The rest goes on as soon as the worker does, and comes whole.
    /// </summary>
    /// <param name="over">HTTP/1.1, in the clear or over TLS.</param>
    /// <returns>The test.</returns>
    /// <remarks>
    /// The worker is held between two of its turns, in the done() of another answer. So one turn finds the socket writable and the window over: under io_uring a send is queued by then, which goes with the next submission, behind the
    /// judging. (Until 2026-12-31 that passed for idleness, and the connection closed. <c>tests/native/untold</c> has the moment on both backends, by a kernel of its own.) It is the second window: the first begins with the request, so its
    /// end is known, and in the second the client lets nothing through before the worker is held. A machine that is too late for either shows nothing, and it is tried again.
    /// </remarks>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [Requirement("RFC9112-9.5-4")]
    public async Task KeepsAClientThatTookAllThereWasAsItsWindowEnded(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int timeout = 500, length = 32 << 20;
        byte[] big = Lent.Octets(length, 1), came = new byte[length];
        for (int attempt = 1; ; attempt++)
        {
            using ManualResetEventSlim held = new(), go = new();
            using var holds = new Lent(100_000, 2, () =>                    // (long enough to be lent by a handler too: a copied one is over within the handler's call)
            {
                held.Set();
                go.Wait();
            });
            int had = 0;
            long heldAt, taken;
            var reading = new ReadingPace();
            using (var server = new LoanServer(over, LentBy.Handler, x => Assert.Equal(0, x.Target == "/0" ? x.Respond(200, big) : holds.Answer(x.Pointer)), idleMs: timeout))
            {
                var clock = Stopwatch.StartNew();
                using var client = new LoanWire(server.Port, over == LentOver.Http1Tls, 1 << 16);
                clock.Restart();                                            // (its handshake is over: the first window begins with the request)
                client.Send("GET /0 HTTP/1.1\r\nHost: t\r\n\r\n");
                Pause.AtLeast(timeout * 6 / 5);
                using LoanClient other = server.Connect();
                Task<LoanAnswer> another = OwnThread.Run(() => other.Get("/1").GetAwaiter().GetResult());
                try
                {
                    Assert.True(held.Wait(20_000, TestContext.Current.CancellationToken), "nothing held the worker");
                    heldAt = clock.ElapsedMilliseconds;
                    int own = OwnSocket.Find(client.LocalPort, server.Port);
                    Assert.Equal(200, client.ReadHead().Status);
                    while (had < length && (had == 0 || OwnSocket.Waits(own, client.LocalPort) is > 0))
                    {
                        int n = client.ReadSome(came.AsSpan(had));
                        Assert.True(n > 0, $"the connection ended after {had} octets while its worker was held");
                        had += n;
                    }

                    taken = had;
                    Pause.AtLeast((int)Math.Max(1, (timeout * 11 / 5) - clock.ElapsedMilliseconds));
                }
                finally
                {
                    go.Set();                                               // (whatever failed: the server's end waits for its worker)
                }

                reading = new ReadingPace();
                try
                {
                    for (int n; had < length && (n = client.ReadSome(came.AsSpan(had))) > 0; had += n)
                    {
                        reading.Came(had - taken + n);
                    }
                }
                catch (IOException)
                {
                    // (a reset, or over TLS an end without a close_notify: what came until then is judged)
                }

                bool isLate = heldAt >= timeout * 9 / 5 || Math.Max(reading.Slowest(200_000), reading.Latest(200_000)) >= timeout;
                if (had < length && isLate && attempt < 8)
                {
                    continue;
                }

                holds.AssertCame((await another).Body, "the one whose end held the worker");
            }

            Assert.InRange(taken, 200_000, length - 1);                     // (else nothing was tried)
            Assert.True(had == length, $"{had} of {length} octets came, {taken} of them while the worker was held, from {heldAt} ms on");
            Assert.True(big.AsSpan().SequenceEqual(came));
            return;
        }
    }

    /// <summary>
    /// Over HTTP/3 an answer may find all the writes that its stream may have out: its 100 (Continue) is not acknowledged. Then its head waits, and its lent content behind it (where two may be out, the content alone), and an
    /// acknowledgment brings the rest, whole. A client that wants it no more instead gives the content back.
    /// </summary>
    /// <param name="segments">How many writes of a stream may be out (config.segments).</param>
    /// <param name="by">Who answers.</param>
    /// <param name="wanted">Whether the client goes on, or stops the stream.</param>
    [Theory]
    [InlineData(1, LentBy.Handler, true)]
    [InlineData(1, LentBy.Thread, true)]
    [InlineData(2, LentBy.Handler, true)]
    [InlineData(2, LentBy.Thread, true)]
    [InlineData(1, LentBy.Handler, false)]
    [InlineData(1, LentBy.Thread, false)]
    [InlineData(2, LentBy.Thread, false)]
    [Trait("Heap", "checked")]
    public unsafe void WaitsBehindWritesThatNobodyAcknowledged(uint segments, LentBy by, bool wanted)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(60_000, 1);
        int answered = 0;
        using (var server = new LoanServer(LentOver.Http3, by, x =>
        {
            Assert.Equal(0, lent.Answer(x.Pointer));
            Interlocked.Increment(ref answered);
        }, configure: c => c->Segments = segments))
        {
            using var client = new H3Client(server.Port);
            Assert.True(client.Connect());
            client.AwaitSettings();
            ulong stream = client.NewStream();
            // The head alone, and its content in a datagram of its own: a 100 is owed only before the content begins.
            client.Write(stream, client.Headers(stream, H3Client.Request("POST", "/", ("expect", "100-continue"))));
            client.Quic.Flush();
            client.Write(stream, H3Wire.Frame(H3.Data, new byte[100]), fin: true);
            client.Quic.Flush();
            client.Quic.TakeUntil(() => Volatile.Read(ref answered) == 1 && client.Answer(stream).Interim.Count == 1, what: "the 100 and the answer, nothing acknowledged");
            client.Quic.TakeFor(50);
            H3Answer sofar = client.Answer(stream);
            Assert.Equal((segments == 1 ? 0 : 200, 0, 0), (sofar.Code, sofar.Body.Length, lent.Done));
            if (wanted)
            {
                lent.AssertCame(client.Await(stream, 10_000).Body, $"behind {segments} writes");
            }
            else
            {
                Assert.Equal(0, client.Quic.Connection.StopStream(stream, H3Codes.RequestCancelled));
            }

            client.Quic.Pump(() => lent.Done != 0, 10_000, "done()");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client of HTTP/3 says how large an answer's fields may be (SETTINGS_MAX_FIELD_SECTION_SIZE), which the worker alone knows. A handler whose fields are larger hears it from its call, and its content is its own still;
    /// another thread's call has taken the content by then, and gives it back, while the client gets a 500 instead.
    /// </summary>
    /// <param name="by">Who answers.</param>
    [Theory]
    [InlineData(LentBy.Handler)]
    [InlineData(LentBy.Thread)]
    [InlineData(LentBy.Ring)]
    [Trait("Heap", "checked")]
    public void TakesBackWhatGoesWithFieldsThatAreTooLarge(LentBy by)
    {
        Platform.RequireLinuxX64();
        using Lent refused = new(100_000, 1), next = new(100_000, 2);
        int said = 1, done = -1;
        using (var server = new LoanServer(LentOver.Http3, by, x =>
        {
            if (x.Target != "/0")
            {
                Assert.Equal(0, next.Answer(x.Pointer));
                return;
            }

            said = refused.Answer(x.Pointer, 200, ("x-large", new string('l', 300)));
            if (by == LentBy.Handler)
            {
                done = refused.Done;
                Assert.Equal(0, x.Respond(500));
            }
        }))
        {
            using var client = new H3Client(server.Port);
            Assert.True(client.Connect((H3.MaxFieldSectionSize, 250)));
            client.AwaitSettings();
            client.Quic.Run(50);                                            // (the client's own SETTINGS reach the server first)
            Assert.Equal(500, client.Exchange(H3Client.Request("GET", "/0")).Code);
            Assert.True(by == LentBy.Handler || refused.IsOver(), "the content of an answer that was replaced is the server's still");
            next.AssertCame(client.Exchange(H3Client.Request("GET", "/1")).Body, "the next answer");
            client.Quic.Pump(() => next.Done != 0, 10_000, "done()");
        }

        Assert.True(by == LentBy.Handler ? said < 0 && done == 0 : said == 0, $"the call said {said}, and done() had come {done} times");
        refused.AssertOver(by == LentBy.Handler ? 0 : 1);
        next.AssertOver();
    }

    /// <summary>
    /// A connection of HTTP/3 closes, and the server keeps it for a moment longer (RFC 9000 10.2): what the program answers in that moment goes nowhere, and is its own again at once, the
    /// answer of a push that the client was promised among it.
    /// </summary>
    /// <param name="pushes">Whether the program promises an answer beside its own, and lends to it as well.</param>
    /// <param name="error">Whether it is the server that closes, for the client opened a second control stream (RFC 9114 6.2.1); false: the client does, and the server lets go of its exchanges at once.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    [InlineData(true, true)]
    [Trait("Heap", "checked")]
    public unsafe void TakesAnAnswerToAConnectionThatCloses(bool pushes, bool error)
    {
        Platform.RequireLinuxX64();
        int rounds = error ? 4 : 20;
        using var came = new BlockingCollection<Exchange>();
        Lent[] lent = [.. Enumerable.Range(0, 2 * rounds).Select(i => new Lent(100_000, i))];
        using (var server = new LoanServer(LentOver.Http3, LentBy.Ring, came.Add, configure: c => c->Streams = 64))
        {
            for (int i = 0; i < rounds; i++)
            {
                Exchange x, promised;
                using (var client = new H3Client(server.Port, configure: c =>
                {
                    c->Params.InitialMaxStreamsUni = 64;
                    if (error)
                    {
                        c->Params.MaxAckDelay = 8_000;                      // (the server's closing period is three times this and more: long enough for any answer)
                        c->Params.Present |= 1UL << 0x0b;
                    }
                }))
                {
                    Assert.True(client.Connect());
                    client.AllowPushes(9);
                    client.AwaitControlTaken();
                    ulong stream = client.Send(H3Client.Request("GET", "/"));
                    client.Quic.Pump(() => came.Count > 0, 10_000, "the request");
                    x = promised = came.TakeSoon("the request");
                    if (pushes)
                    {
                        promised = x.Push("GET", "/pushed")!;
                        client.Quic.Pump(() => client.Promises(stream).Count == 1, 10_000, "the promise");
                    }

                    if (error)
                    {
                        client.OpenUni(H3Wire.Join(H3Wire.Varint(H3.ControlStream), H3Wire.Settings()));
                        Assert.Equal((ulong)H3Codes.StreamCreationError, client.AwaitClose().A);
                    }
                }                                                           // (here it says that it closes, unless it has heard so)

                Pause.AtLeast(3);                                           // (the server has heard it by now)
                int[] order = !pushes ? [0] : i % 2 == 0 ? [0, 1] : [1, 0]; // (the request's own answer takes its promises with it: each kind of round leaves the other something else to end)
                foreach (int which in order)
                {
                    Assert.Equal(0, lent[(2 * i) + which].Answer((which == 0 ? x : promised).Pointer));
                    Assert.True(lent[(2 * i) + which].IsOver(), $"round {i}: the content of {(which == 0 ? "an answer" : "a promised one")} that went nowhere is the server's still");
                }
            }
        }

        Assert.All(lent, (one, i) => one.AssertOver(pushes || i % 2 == 0 ? 1 : 0));
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// An answer to HTTP/2 whose window is shut: its head comes at once, over TLS as well, where head and content share their records else. Its content comes as the window opens, whole.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Handler)]
    [InlineData(LentOver.Http2, LentBy.Ring)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler)]
    [InlineData(LentOver.Http2Tls, LentBy.Ring)]
    public void SendsTheHeadWhereTheWindowIsShut(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(100_000, 1);
        using (var server = new LoanServer(over, by, x => Assert.Equal(0, lent.Answer(x.Pointer))))
        {
            using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, http2: true, window: 0);
            client.Ask(1, "/");
            H2Frame frame;
            do
            {
                frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                Assert.NotEqual(H2Connection.Data, frame.Type);
            }
            while (frame.Type != H2Connection.Headers);

            var came = new MemoryStream();
            foreach (int more in (int[])[10, 1 << 24])
            {
                client.SendFrame(H2Connection.WindowUpdate, 0, 1, [(byte)(more >> 24), (byte)(more >> 16), (byte)(more >> 8), (byte)more]);
                while (came.Length < Math.Min(more, lent.Length))
                {
                    frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                    if (frame.Type == H2Connection.Data)
                    {
                        came.Write(frame.Payload);
                    }
                }

                Assert.Equal(Math.Min(more, lent.Length), came.Length);
            }

            lent.AssertCame(came.ToArray(), "through a window that was shut at first");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client of HTTP/2 says its last word with its request, and ends its side: it gets a long lent answer whole all the same, as fast as it reads, then the server's goodbye and the connection's end.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    /// <remarks>On io_uring the worker comes back to a connection that has had its share of a turn by itself, for its poll does not tell of a socket that has room all along (uring.asm's UT_GO_ON): until 2026-12-30 such an
    /// answer stood still behind some MiB.</remarks>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Handler)]
    [InlineData(LentOver.Http2, LentBy.Ring)]
    [InlineData(LentOver.Http2Tls, LentBy.Handler)]
    [InlineData(LentOver.Http2Tls, LentBy.Ring)]
    [Requirement("RFC9113-6.8-5")]
    public void SendsAllToAClientThatHasEndedItsSide(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(48 << 20, 1);
        using (var server = new LoanServer(over, by, x => Assert.Equal(0, lent.Answer(x.Pointer))))
        {
            using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, http2: true);
            client.Ask(1, "/");
            client.ShutdownSend();
            var came = new MemoryStream(lent.Length);
            H2Frame? last = null;
            while (client.ReadFrame() is { } frame)
            {
                if (frame.Type == H2Connection.Data)
                {
                    came.Write(frame.Payload);
                }

                last = frame;
            }

            lent.AssertCame(came.ToArray(), "to a client that has ended its side");
            Assert.Equal(H2Connection.GoAway, last?.Type);
            Assert.True(lent.IsOver());
        }

        lent.AssertOver();
    }

    /// <summary>
    /// Clients of HTTP/2 that have ended their side leave in the middle of a long lent answer, eight at a time and each at a moment of its own: what was lent to them is over, and the worker serves the next one.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <returns>The test.</returns>
    /// <remarks>On io_uring a completion of its own brings such a connection back for each turn (UT_GO_ON). Where the worker has read of the client's leaving first, that comes for a connection which is gone.</remarks>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [Trait("Heap", "checked")]
    public async Task ForgetsClientsThatHadEndedTheirSide(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int rounds = 6, clients = 8;
        var random = new Random(11);
        for (int round = 0; round < rounds; round++)
        {
            Lent[] lent = [.. Enumerable.Range(0, clients + 1).Select(i => new Lent(i < clients ? 16 << 20 : 100_000, i))];     // (more than the kernel holds for a connection)
            int[] reads = [.. Enumerable.Range(0, clients).Select(_ => random.Next(6 << 20))];
            using (var server = new LoanServer(over, LentBy.Handler, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer))))
            {
                await Task.WhenAll(reads.Select((octets, i) => OwnThread.Run(() =>
                {
                    using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, http2: true);
                    client.Ask(1, $"/{i}");
                    client.ShutdownSend();
                    byte[] some = new byte[1 << 16];
                    for (int had = 0; had < octets;)
                    {
                        int n = client.ReadSome(some);
                        Assert.NotEqual(0, n);
                        had += n;
                    }

                    client.Abort();
                })));
                Assert.All(lent.Take(clients), one => Assert.True(one.IsOver()));
                using LoanClient last = server.Connect();
                lent[clients].AssertCame((await last.Get($"/{clients}")).Body, "behind those that left");
            }

            Assert.All(lent, one => one.AssertOver());
            Array.ForEach(lent, one => one.Dispose());
        }
    }

    /// <summary>
    /// A client of HTTP/2 breaks a rule while lent answers go to it: the server's GOAWAY says so behind what stood in the output already, no other frame of a lent content goes behind that, the connection ends, and the
    /// contents are the program's again, and so is that of an answer which another thread gives behind the error.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <remarks>A copied answer lies in the output, more of it than the full socket makes room for: without it the GOAWAY leaves at once, and whoever answers then finds a connection that has ended its side.</remarks>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [Trait("Heap", "checked")]
    public void SendsNoContentBehindTheGoawayOfAnError(LentOver over)
    {
        Platform.RequireLinuxX64();
        Lent[] lent = [new Lent(24 << 20, 0), new Lent(24 << 20, 1), new Lent(100_000, 2)];
        byte[] copied = Lent.Octets(900_000, 3);
        using var late = new BlockingCollection<Exchange>();
        using (var server = new LoanServer(over, LentBy.Ring, x =>
        {
            if (Number(x) >= 2)
            {
                late.Add(x);
            }
            else
            {
                Assert.Equal(0, lent[Number(x)].Answer(x.Pointer));
            }
        }))
        {
            using (var client = new LoanWire(server.Port, over == LentOver.Http2Tls, receiveBuffer: 1 << 16, http2: true))
            {
                client.SendTogether([.. Enumerable.Range(0, 4).Select(i => LoanWire.Request(1 + (2 * i), $"/{i}"))]);
                MemoryStream[] came = [.. Enumerable.Range(0, 4).Select(_ => new MemoryStream())];
                uint? error = null;
                void Read(Func<bool> until)
                {
                    while (!until() && client.ReadFrame() is { } frame)
                    {
                        Assert.False(error is not null && frame.Type == H2Connection.Data, "content came behind the GOAWAY");
                        if (frame.Type == H2Connection.Data)
                        {
                            came[frame.Stream / 2].Write(frame.Payload);
                        }

                        error = frame.Type == H2Connection.GoAway ? BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(4)) : error;
                    }
                }

                Read(() => came.Sum(one => one.Length) > 1 << 20);
                Pause.AtLeast(100);                                         // (both are under way, and the socket is full by now)
                Exchange third = late.TakeSoon("the third request"), fourth = late.TakeSoon("the fourth request");
                Assert.Equal(0, fourth.Respond(200, copied));
                Pause.AtLeast(50);
                client.SendFrame(H2Connection.Data, 0, 0, new byte[5]);     // DATA belongs to a stream (RFC 9113 6.1)
                Pause.AtLeast(100);
                Assert.Equal(0, lent[2].Answer(third.Pointer));
                Pause.AtLeast(50);
                Assert.Null(error);
                Read(() => false);                                          // to the connection's end
                Assert.Equal(H2Connection.ProtocolError, error);
                Assert.True(came[3].ToArray().AsSpan().SequenceEqual(copied), $"of the copied answer, whose frames stood before the GOAWAY, {came[3].Length} octets came");
                Assert.All(lent, (one, i) => Assert.True(came[i].ToArray().AsSpan().SequenceEqual(one.Content.AsSpan(0, (int)came[i].Length)), $"stream {1 + (2 * i)}: another octet"));
                Assert.All(lent, (one, i) => Assert.True(came[i].Length < one.Length, $"stream {1 + (2 * i)} came whole"));
            }

            Assert.All(lent, one => Assert.True(one.IsOver(), "a content that nobody reads any more is the server's still"));
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// A client that takes nothing of a lent answer holds the program's memory for one timeout from when its socket was full, or for two where some of it still found room in the first one, and no longer.
    /// </summary>
    /// <param name="over">The version.</param>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    public void LetsGoOfAnAnswerThatNobodyTakes(LentOver over)
    {
        Platform.RequireLinuxX64();
        const uint idle = 1_000;
        using var lent = new Lent(24 << 20);
        // (Its kernel takes less than 131,072 octets, twice the buffer that it asked for, and ours some MiB.)
        using (var server = new LoanServer(over, LentBy.Handler, x => Assert.Equal(0, lent.Answer(x.Pointer)), idleMs: idle, edit: (ref ServerOptions o) => o.MinDataRate = 200_000))
        {
            bool two = over is LentOver.Http2 or LentOver.Http2Tls;
            using var client = new LoanWire(server.Port, over is LentOver.Http1Tls or LentOver.Http2Tls, receiveBuffer: 1 << 16, http2: two);
            long asked = Stopwatch.GetTimestamp();
            if (two)
            {
                client.Ask(1, "/");
            }
            else
            {
                client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            }

            Assert.True(lent.IsOver(20_000), "a client that takes nothing holds the content");
            double held = Stopwatch.GetElapsedTime(asked).TotalMilliseconds;
            Assert.True(held >= idle, $"it was taken back after {held:F0} ms, with timeouts of {idle}");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client that opens its window for a lent answer by little and little, but fast enough, gets all of it, over many timeouts: what goes through the window is that stream's progress.
    /// </summary>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    [Fact]
    public void KeepsAStreamWhoseWindowOpensSlowly()
    {
        Platform.RequireLinuxX64();
        const int first = 1_000, more = 500, times = 30;
        using var lent = new Lent(first + (more * times), 1);
        using (var server = new LoanServer(LentOver.Http2, LentBy.Handler, x => Assert.Equal(0, lent.Answer(x.Pointer)), idleMs: 700))
        {
            using var client = new LoanWire(server.Port, tls: false, http2: true, window: first);
            client.Ask(1, "/");
            var came = new MemoryStream();
            for (int i = 0; i <= times; i++)
            {
                while (came.Length < first + (more * i))
                {
                    H2Frame frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                    Assert.True(frame.Type != H2Connection.RstStream, $"the stream was ended behind {came.Length} octets");
                    if (frame.Type == H2Connection.Data)
                    {
                        came.Write(frame.Payload);
                    }
                }

                Pause.AtLeast(70);                                          // (ten times in a timeout)
                if (i < times)
                {
                    client.SendFrame(H2Connection.WindowUpdate, 0, 1, [0, 0, more >> 8, more & 0xFF]);
                }
            }

            lent.AssertCame(came.ToArray(), "through a window that opens slowly");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client of HTTP/2 whose windows are open and which reads slowly, but fast enough, gets its lent answer whole: that our own kernel takes nothing of it for longer than a timeout is the connection's pace and not the
    /// stream's.
    /// </summary>
    /// <remarks>A timeout's end sends as well, whatever the kernel says of its room, so a stream stands still only where there is none at all: a kernel that has a little takes 64 KiB, and the client, some twelve thousand octets in
    /// each window, has to read those before it takes any more. Its receive buffer is small, so that what it has read is acknowledged a little at a time: that is what keeps the connection.</remarks>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    [Fact]
    public void KeepsAStreamThatWaitsForItsSocketAlone()
    {
        Platform.RequireLinuxX64();
        const int length = 4 << 20;
        using var lent = new Lent(length, 1);
        using (var server = new LoanServer(LentOver.Http2, LentBy.Handler, x => Assert.Equal(0, lent.Answer(x.Pointer)), idleMs: 300))
        {
            using var client = new LoanWire(server.Port, tls: false, receiveBuffer: 4_096, http2: true, maxSegment: 1_400);
            client.Ask(1, "/");
            var slowly = new MemoryStream();
            byte[] some = new byte[1_024];
            for (var pace = Stopwatch.StartNew(); pace.ElapsedMilliseconds < 3_000; Pause.AtLeast(25))
            {
                int n = client.ReadSome(some);
                Assert.True(n > 0, "the connection ended");
                slowly.Write(some, 0, n);
            }

            client.PutBack(slowly.ToArray());
            var came = new MemoryStream(length);
            while (came.Length < length)
            {
                H2Frame frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                Assert.True(frame.Type != H2Connection.RstStream, $"the stream was ended behind {came.Length} octets");
                if (frame.Type == H2Connection.Data)
                {
                    came.Write(frame.Payload);
                }
            }

            lent.AssertCame(came.ToArray(), "a slow reader");
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client of HTTP/2 that opens a stream's window and never its connection's holds a lent answer back for good, and goes on with answers that need no window: the stream is ended with the timeout, not the connection.
    /// </summary>
    [Fact]
    public void EndsAStreamWhoseConnectionsWindowStaysShut()
    {
        Platform.RequireLinuxX64();
        const uint idle = 400;
        using var lent = new Lent(200_000, 1);
        using (var server = new LoanServer(LentOver.Http2, LentBy.Handler, x => Assert.Equal(0, x.Method == "HEAD" ? x.Respond(200) : lent.Answer(x.Pointer)), idleMs: idle))
        {
            using var client = new H2Connection(server.Port, true, (4, 1 << 20));
            client.SendRequest(1, true, "GET", "/");
            int came = 0;
            uint? reset = null;
            var clock = Stopwatch.StartNew();
            for (int stream = 3; reset is null; stream += 2)
            {
                Assert.True(clock.ElapsedMilliseconds < 20 * idle, "a window that nobody opens holds a content for good");
                client.SendRequest(stream, true, "HEAD", "/");
                foreach (H2Frame frame in client.FramesWithin(50))
                {
                    came += frame.Type == H2Connection.Data ? frame.Payload.Length : 0;
                    reset = frame is { Type: H2Connection.RstStream, Stream: 1 } ? BinaryPrimitives.ReadUInt32BigEndian(frame.Payload) : reset;
                }
            }

            Assert.Equal((ConnectionWindow, H2Connection.Cancel), (came, reset.Value));
            Assert.True(lent.IsOver());
            client.SendFrame(H2Connection.Ping, 0, 0, new byte[8]);
            _ = client.Expect(H2Connection.Ping);                           // (the connection goes on)
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A copied answer is on its way, longer than the sockets hold, when another thread lends to the next one of its HTTP/2 connection: that goes behind it, and either comes whole, once.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <param name="by">Who answers.</param>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    /// <remarks>Under io_uring the kernel holds a SEND of the first one all the while, whose octets nobody else may send.</remarks>
    [Theory]
    [InlineData(LentOver.Http2, LentBy.Thread)]
    [InlineData(LentOver.Http2, LentBy.Ring)]
    [InlineData(LentOver.Http2Tls, LentBy.Ring)]
    public void GoesBehindACopiedAnswerThatIsUnderWay(LentOver over, LentBy by)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(6 << 20, 1);
        byte[] copied = Lent.Octets(7 << 20, 2);
        using var given = new SemaphoreSlim(0);
        using (var server = new LoanServer(over, by, x =>
        {
            if (x.Target == "/lent")
            {
                Pause.AtLeast(200);                                         // (the first one's socket is full by now)
            }

            Assert.Equal(0, x.Target == "/lent" ? lent.Answer(x.Pointer) : x.Respond(200, copied));
            given.Release();
        }))
        {
            using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, receiveBuffer: 1 << 16, http2: true);
            client.SendTogether(LoanWire.Request(1, "/copied"), LoanWire.Request(3, "/lent"));
            Assert.True(given.Wait(20_000, TestContext.Current.CancellationToken) && given.Wait(20_000, TestContext.Current.CancellationToken));
            Pause.AtLeast(100);
            MemoryStream[] came = [new MemoryStream(), new MemoryStream()];
            for (int ended = 0; ended < 2;)
            {
                H2Frame frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                if (frame.Type == H2Connection.Data)
                {
                    came[frame.Stream / 2].Write(frame.Payload);
                    ended += frame.Flags & H2Connection.EndStream;
                }
            }

            Assert.True(came[0].ToArray().AsSpan().SequenceEqual(copied), $"the copied one came as {came[0].Length} other octets");
            lent.AssertCame(came[1].ToArray(), "behind it");
            Assert.True(lent.IsOver());
        }

        lent.AssertOver();
    }

    /// <summary>
    /// A client takes nothing of two lent answers, cancels both and then says nothing for some seconds. Its connection's state is folded (fold.asm) while its output still waits for the socket, for no stream is open any more. When the client
    /// reads on it gets what had left before, all that it was answered meanwhile, and then the next answer that it asks for.
    /// </summary>
    /// <param name="tls">The version of TLS; None: in the clear.</param>
    /// <remarks>
    /// <para>A mark says that a connection may have lent content to send, and the flush behind the cancelled answer's end takes it off, if it comes to look. Over TLS it leaves before that where the buffer of the records that wait for the
    /// socket has no octet left, and a client of TLS 1.2 can bring that about: the buffer has 69,632 octets, and four whole records of AES-GCM take 65,652 of them (16,384 and 29 each). One of 3,951 and 29 fills it up: the answers to 14 SETTINGS and
    /// 225 PINGs, which come with the first answer's end. Then the second answer, another thread's, sets the mark, and nobody comes to look before it is cancelled.</para>
    /// <para>The folding has to take the mark off there: whoever sent the rest would look for the streams of a state that is gone otherwise, and the process would end. Over TLS 1.3, whose records are 22 octets longer than their content, and in the clear
    /// the same client only shows that a connection goes on.</para>
    /// <para>The windows that open by an octet are for the socket. One that has said that it is full takes more as soon as the client's side has room again, long before it counts as writable: each has the server try once more, and none is answered.</para>
    /// </remarks>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    [Theory]
    [InlineData(SslProtocols.None)]
    [InlineData(SslProtocols.Tls12)]
    [InlineData(SslProtocols.Tls13)]
    public void IsFoldedBehindACancelledAnswer(SslProtocols tls)
    {
        Platform.RequireLinuxX64();
        const int settings = 14, pings = 225;                                   // (9 octets each and 17: 3,951)
        Lent[] lent = [new Lent(16 << 20, 3), new Lent(100_000, 4)];
        byte[] small = Lent.Octets(300, 5), cancel = [0, 0, 0, (byte)H2Connection.Cancel];
        using SemaphoreSlim given = new(0), asked = new(0), goes = new(0);
        using (var server = new LoanServer(tls == SslProtocols.None ? LentOver.Http2 : LentOver.Http2Tls, LentBy.Thread, x =>
        {
            if (x.Target == "/1")
            {
                asked.Release();
                Assert.True(goes.Wait(20_000), "nobody had the second answer go");
            }

            Assert.Equal(0, x.Target == "/small" ? x.Respond(200, small) : lent[Number(x)].Answer(x.Pointer, 200));
            given.Release();
        }))
        using (var client = new LoanWire(server.Port, tls != SslProtocols.None, receiveBuffer: 1 << 16, versions: tls, http2: true))
        {
            client.SendTogether(LoanWire.Request(1, "/0"), LoanWire.Frame(H2Connection.WindowUpdate, 0, 1, [0x20, 0, 0, 0]));
            Assert.True(given.Wait(20_000, TestContext.Current.CancellationToken));
            for (int i = 0; i < 8; i++)
            {
                Pause.AtLeast(50);
                client.SendFrame(H2Connection.WindowUpdate, 0, 0, [0, 0, 0, 1]);
            }

            Pause.AtLeast(50);
            client.Ask(3, "/1");
            Assert.True(asked.Wait(20_000, TestContext.Current.CancellationToken));
            Assert.Equal(0, lent[0].Done);
            // (In one piece, so in one turn of the server's. Behind it nobody reads what the client says, until there is lent content again.)
            client.SendTogether([LoanWire.Frame(H2Connection.RstStream, 0, 1, cancel), .. Enumerable.Repeat(LoanWire.Frame(H2Connection.Settings, 0, 0, []), settings),
                .. Enumerable.Repeat(LoanWire.Frame(H2Connection.Ping, 0, 0, new byte[8]), pings)]);
            Assert.True(lent[0].IsOver(), "the first cancelled answer never ended");
            goes.Release();
            Assert.True(given.Wait(20_000, TestContext.Current.CancellationToken));
            client.SendFrame(H2Connection.RstStream, 0, 3, cancel);
            Assert.True(lent[1].IsOver(), "the second cancelled answer never ended");
            Pause.AtLeast(3_300);                                               // (a look a second; the first that finds it unused since the last one folds it)
            var came = new MemoryStream();
            H2Frame frame;
            for (int answered = 0; answered < pings;)
            {
                frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                if (frame.Type == H2Connection.Data)
                {
                    Assert.Equal(1, frame.Stream);
                    came.Write(frame.Payload);
                }

                answered += frame.Type == H2Connection.Ping ? 1 : 0;
            }

            Assert.InRange(came.Length, 1, lent[0].Length - 1);
            Assert.True(came.ToArray().AsSpan().SequenceEqual(lent[0].Content.AsSpan(0, (int)came.Length)), $"other octets among the {came.Length} that had left");
            client.Ask(5, "/small");
            while ((frame = client.ReadFrame() ?? throw new IOException("the connection ended")).Type != H2Connection.Data)
            {
            }

            Assert.Equal(small, frame.Payload);
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// The records of TLS hold whole frames of lent contents, one behind the other, and none that is more head than content: where an answer ends shortly before its record does, the rest of that stays empty.
    /// </summary>
    /// <exception cref="IOException">The server ended the connection: the test fails.</exception>
    [Fact]
    public void MakesNoLittleFrames()
    {
        Platform.RequireLinuxX64();
        const int count = 90;                                               // (a client may have 100 requests out)
        var random = new Random(7);
        Lent[] lent = [.. Enumerable.Range(0, count).Select(i => new Lent(random.Next(20_000, 60_000), i))];
        using (var server = new LoanServer(LentOver.Http2Tls, LentBy.Handler, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer))))
        {
            using var client = new LoanWire(server.Port, tls: true, http2: true);
            client.SendTogether([.. lent.Select((_, i) => LoanWire.Request(1 + (2 * i), $"/{i}"))]);
            MemoryStream[] came = [.. lent.Select(_ => new MemoryStream())];
            for (int ended = 0; ended < count;)
            {
                H2Frame frame = client.ReadFrame() ?? throw new IOException("the connection ended");
                if (frame.Type == H2Connection.Data)
                {
                    int end = frame.Flags & H2Connection.EndStream;
                    came[frame.Stream / 2].Write(frame.Payload);
                    ended += end;
                    Assert.True(end == 1 || frame.Payload.Length >= 1_000, $"a frame of {frame.Payload.Length} octets, with more to come");
                }
            }

            Assert.All(lent, (one, i) => one.AssertCame(came[i].ToArray(), $"stream {1 + (2 * i)}"));
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// A timeout that cuts a lent answer over HTTPS says no close_notify behind what came of it: that is how a client tells an answer that was cut from one that has ended (RFC 9846 6.1). A client that reads, and too slowly, sees it:
    /// the socket has room for a few words more then.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SaysNoGoodbyeBehindAnAnswerThatIsCut()
    {
        Platform.RequireLinuxX64();
        const int clients = 12, length = 24 << 20;
        Lent[] lent = [.. Enumerable.Range(0, clients).Select(i => new Lent(length, i))];
        using (var server = new LoanServer(LentOver.Http1Tls, LentBy.Handler, x => Assert.Equal(0, lent[Number(x)].Answer(x.Pointer)), idleMs: 300, edit: (ref ServerOptions o) => o.MinDataRate = 50_000_000))
        {
            await Task.WhenAll(Enumerable.Range(0, clients).Select(i => OwnThread.Run(() =>
            {
                using var client = new LoanWire(server.Port, tls: true, receiveBuffer: 1 << 16);
                client.Send($"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n");
                Assert.Equal(200, client.ReadHead().Status);
                byte[] some = new byte[16_384];
                int came = 0;
                try
                {
                    for (int n; (n = client.ReadSome(some)) > 0; came += n)
                    {
                        Pause.AtLeast(3 + i);                               // (a few megabytes a second at the most, of the fifty that it must take)
                    }
                }
                catch (IOException)
                {
                    // (an end that nobody announced: SslStream may say so)
                }

                Assert.InRange(came, 1, length - 1);
                Assert.True(client.LastRecord != 19, $"client {i}: the server said goodbye behind {came} octets of {length}");
            })));
            Assert.All(lent, one => Assert.True(one.IsOver()));
        }

        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// What back-pressure held up goes on when it is a stop's first word that sends the last of the output (<see cref="GoesOnBehindAnOutputThatItsTimeoutSent"/> has a timeout's end do it): clients have asked for many
    /// answers in one piece, ten more than the server makes at once, and stand still behind some of the octets, their sockets full; then each reads a little more, too little for the kernel to tell the worker of it.
    /// The server is stopped just then, and its word finds room for itself and for all that some of the outputs still hold. The clients read on, and every answer comes within the stop's grace.
    /// </summary>
    /// <returns>The test.</returns>
    /// <remarks>How much a socket holds differs a little from one to the next, some 750,000 octets here, so each client stands still at a place of its own, six thousand octets apart: those behind 300,000 of the 1,050,000 that
    /// are made at once are where it matters. (They ask for no more answers than it takes, for the grace is five seconds on a busy machine as well.)</remarks>
    [Fact]
    public async Task GoesOnBehindAnOutputThatItsStopSent()
    {
        Platform.RequireLinuxX64();
        const int clients = 48, count = 45, length = 30_000, more = 30_000;
        byte[] content = Lent.Octets(length, 5);
        using var server = new TestServer(x => x.Respond(200, content), workers: 1);
        using var ready = new CountdownEvent(clients);
        using var stopping = new ManualResetEventSlim();
        var cut = new ConcurrentQueue<string>();
        Task all = Task.WhenAll(Enumerable.Range(0, clients).Select(c => OwnThread.Run(() =>
        {
            using var client = new LoanWire(server.Port, tls: false, receiveBuffer: 1 << 16, http2: true, maxSegment: 1_400);
            client.SendTogether([.. Enumerable.Range(0, count).Select(i => LoanWire.Request(1 + (2 * i), $"/{i}"))]);
            byte[] first = new byte[160_000 + (6_000 * c)], then = new byte[more];
            client.ReadExactly(first);
            Pause.AtLeast(100);                                             // (its socket is full, on both sides)
            client.ReadExactly(then);
            Pause.AtLeast(20);                                              // (and has a little room again)
            ready.Signal();
            Assert.True(stopping.Wait(20_000, TestContext.Current.CancellationToken));
            client.PutBack([.. first, .. then]);
            var came = new MemoryStream[count];
            for (int ended = 0; ended < count;)
            {
                if (client.ReadFrame() is not { } frame)
                {
                    cut.Enqueue($"behind {first.Length}: {ended} answers");
                    return;
                }

                if (frame.Type == H2Connection.Data)
                {
                    (came[frame.Stream / 2] ??= new MemoryStream(length)).Write(frame.Payload);
                    ended += frame.Flags & H2Connection.EndStream;
                }
            }

            Assert.All(came, (one, i) => Assert.True(one.ToArray().AsSpan().SequenceEqual(content), $"client {c}, answer {i}: {one.Length} octets"));
        })));
        Assert.True(ready.Wait(20_000, TestContext.Current.CancellationToken), "not all of them stand still");
        Task stopped = OwnThread.Run(server.Stop);
        Pause.AtLeast(100);                                                 // (every one of them has been told)
        stopping.Set();
        await all;
        await stopped;
        Assert.True(cut.IsEmpty, $"connections that ended before all was answered, by where their clients stood still: {string.Join("; ", cut)}");
    }

    /// <summary>
    /// Short answers of the handler's own and lent ones of another thread's go to the same HTTP/2 client, at once and on many streams: each stream gets its octets, whatever stands in the connection's output, or is on its way
    /// from there, when a lent answer comes.
    /// </summary>
    /// <param name="over">HTTP/2, in the clear or over TLS.</param>
    /// <returns>The test.</returns>
    /// <exception cref="IOException">The connection ended before all was answered: the test fails by it.</exception>
    /// <remarks>On io_uring the output leaves when the turn ends, and lent content before that (<c>ha_h2_loans_send</c>'s sendmsg): it must not go past an output that the ring has already.</remarks>
    [Theory]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [Trait("Heap", "checked")]
    public async Task SendsLentAnswersAmongTheHandlersOwn(LentOver over)
    {
        Platform.RequireLinuxX64();
        const int rounds = 30, count = 100;
        for (int round = 0; round < rounds; round++)
        {
            Lent[] lent = [.. Enumerable.Range(0, count / 4).Select(i => new Lent(Least + (i * 700), i))];
            using var owed = new BlockingCollection<Exchange>();
            Task answering = OwnThread.Run(() =>
            {
                foreach (Exchange x in owed.GetConsumingEnumerable())
                {
                    Assert.Equal(0, lent[Number(x) / 4].Answer(x.Pointer));
                }
            });
            using (var server = new LoanServer(over, LentBy.Handler, x =>
            {
                int i = Number(x);
                Assert.Equal(0, i % 4 == 0 ? x.Defer() : x.Respond(200, Lent.Octets(20 + i, i)));
                if (i % 4 == 0)
                {
                    owed.Add(x);
                }
            }))
            {
                using var client = new LoanWire(server.Port, over == LentOver.Http2Tls, http2: true);
                for (int i = 0; i < count; i++)
                {
                    client.Ask(1 + (2 * i), $"/{i}");                       // (each by itself, so that a turn has requests and answers of the other thread's)
                }

                var came = new MemoryStream[count];
                for (int ended = 0; ended < count;)
                {
                    H2Frame frame = client.ReadFrame() ?? throw new IOException($"round {round}: the connection ended behind {ended} answers");
                    if (frame.Type == H2Connection.Data)
                    {
                        (came[frame.Stream / 2] ??= new MemoryStream()).Write(frame.Payload);
                        ended += frame.Flags & H2Connection.EndStream;
                    }
                }

                Assert.All(came, (one, i) => Assert.True(one.ToArray().AsSpan().SequenceEqual(i % 4 == 0 ? lent[i / 4].Content : Lent.Octets(20 + i, i)), $"round {round}, answer {i}: {one.Length} octets"));
                Assert.All(lent, one => Assert.True(one.IsOver()));
                owed.CompleteAdding();
                await answering;
            }

            Assert.All(lent, one => one.AssertOver());
            Array.ForEach(lent, one => one.Dispose());
        }
    }

    /// <summary>
    /// What a thread copied into a block of its own because it had no room beside its request says as much of the next streams as a loan does, wherever the allocator has that block: threads that were there before the server's
    /// and threads that came after it have their memory on either side of the worker's.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesRoomBehindACopyInABlockOfItsOwn()
    {
        Platform.RequireLinuxX64();
        const int each = 6, shorts = 33, longer = 2_000;
        var work = new BlockingCollection<Action>[2 * each];
        Task Works(int i)
        {
            work[i] = [];
            return OwnThread.Run(() =>
            {
                Marshal.FreeHGlobal(Marshal.AllocHGlobal(100));             // (its first block: the allocator gives a thread its part of the memory with that)
                foreach (Action one in work[i].GetConsumingEnumerable())
                {
                    one();
                }
            });
        }

        Task[] before = [.. Enumerable.Range(0, each).Select(Works)], after;
        Lent[] lent = [.. Enumerable.Range(0, 2 * each).Select(i => new Lent(longer, i))];
        byte[] copied = Lent.Octets(longer, 77);
        var callers = new int[lent.Length];
        var said = new int[lent.Length];
        using var came = new BlockingCollection<Exchange>();
        using (var server = new LoanServer(LentOver.Http2, LentBy.Ring, came.Add))
        {
            after = [.. Enumerable.Range(each, each).Select(Works)];
            using LoanClient client = server.Connect();
            async Task<byte[]> Ask(int thread, Action<Exchange> answer)
            {
                Task<LoanAnswer> asked = client.Get("/");
                Exchange x = came.TakeSoon("the request");
                work[thread].Add(() => answer(x), TestContext.Current.CancellationToken);
                return (await asked).Body;
            }

            for (int i = 0; i < lent.Length; i++)
            {
                for (int k = 0; k < shorts; k++)                            // (so many short ones in a row, and the streams have little room again)
                {
                    Assert.Equal("short"u8.ToArray(), await Ask(i, x => x.Respond(200, "short")));
                }

                Assert.Equal(copied, await Ask(i, x => x.Respond(200, copied)));
                lent[i].AssertCame(await Ask(i, x =>
                {
                    callers[i] = Environment.CurrentManagedThreadId;
                    said[i] = lent[i].Answer(x.Pointer);
                }), $"thread {i}");
                Assert.True(said[i] == 0 && lent[i].IsOver());
                Assert.True(lent[i].DoneOn == callers[i], $"thread {i}: an answer behind one that had no room was lent, not copied");
            }
        }

        Array.ForEach(work, one => one.CompleteAdding());
        await Task.WhenAll([.. before, .. after]);
        Assert.All(lent, one => one.AssertOver());
        Array.ForEach(lent, one => one.Dispose());
    }

    /// <summary>
    /// A connection of TLS 1.2 whose key has sealed all that it may in the middle of a lent content (RFC 9325 4.4) can say no more of it but goodbye: the content is the program's again, over HTTP/1.1 there and then, while the
    /// connection waits for its client to end it.
    /// </summary>
    /// <param name="over">HTTP/1.1 or HTTP/2, over TLS.</param>
    [Theory]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2Tls)]
    public unsafe void TakesBackWhatAKeyCannotSeal(LentOver over)
    {
        Platform.RequireLinuxX64();
        using var lent = new Lent(300_000, 1);
        using HttpsConfig config = HttpsServerTests.Config(protocols: ["h2", "http/1.1"], flags: TlsEngine.Tls12Only, configure: c =>
        {
            c->Suites[0] = 0x1301;                                          // (AES-GCM, whose records are counted)
            c->SuiteCount = 1;
        });
        ulong at = 0;
        using (var server = new TestServer(x =>
        {
            // The connection's write key, four records short of its last: the handler runs on the worker that seals its answer, before it does.
            at = *(ulong*)((byte*)Native.ExchangeTls(x.Pointer) + TlsServerHarness.WriteSequenceOffset) = (ulong)Abi.TlsGcmRecords - 4;
            Assert.Equal(0, lent.Answer(x.Pointer));
        }, workers: 1, tls: config))
        {
            using var wire = new HttpsWire(server.Port, over == LentOver.Http2Tls ? ["h2"] : ["http/1.1"]);
            Assert.True(wire.Handshake());
            Assert.Equal(0x0303, wire.Tls.Version());
            using var encoder = new HpackTable(4096);
            if (over == LentOver.Http2Tls)
            {
                Assert.True(wire.Write([.. HttpsPlain.Get(encoder, 1, "/"), .. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 0, [0x40, 0, 0, 0]), .. HttpsPlain.Frame9(H2Connection.WindowUpdate, 0, 1, [0x40, 0, 0, 0])]) > 0);
            }
            else
            {
                Assert.True(wire.Write("GET / HTTP/1.1\r\nHost: localhost\r\n\r\n") > 0);
            }

            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref at) != 0, 10_000), "the handler never ran");
            wire.Tls.ReadSequence = at;                                     // (ours to match before a record of the answer is opened)
            Assert.True(wire.PumpToEnd(), "the connection stayed open");
            Assert.True(wire.PeerClosed, "no close_notify");
            // (Over HTTP/1.1 at once: the server lingers for two seconds, for the client's own end. Over HTTP/2 with its stream, which goes with the connection.)
            Assert.True(lent.IsOver(over == LentOver.Http1Tls ? 1_000 : 10_000), "a content that no key seals is the server's still");
        }

        lent.AssertOver();
    }
}
