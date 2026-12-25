using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// <see cref="UpstreamH3Tests"/>, the corners a sound server rarely reaches: exchanges that end unanswered, interim answers
/// nobody asked for, what arrives for a request that is over, closes by every party and code, a server without a stream for
/// ours or without a version in common, sockets that vanish, datagrams that are none, a worker that outlives its last HTTP/3
/// connection and one that ends under requests whose octets still wait for their acknowledgment.
/// </summary>
public sealed unsafe partial class UpstreamH3Tests
{
    /// <summary>
    /// A stream the server ends before a final head leaves its request unanswered: -ECONNRESET, with nothing at all on it or
    /// after an interim 103, and the connection serves the next.
    /// </summary>
    /// <param name="interim">A 103 comes first.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void EndsARequestTheServerLeftUnanswered(bool interim)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/next")
            {
                peer.Answer(request.Stream, "next"u8.ToArray());
                return;
            }

            if (interim)
            {
                peer.Write(request.Stream, peer.Head(request.Stream, (":status", "103")), fin: false);
                peer.Flush();
            }

            peer.Write(request.Stream, [], fin: true);
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(Econnreset, Get(engine, upstream).Error);
            Assert.Equal("next", Get(engine, upstream, "/next").BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>A 100 (Continue) nobody waits for is an interim answer like any other: dropped, the final one delivered (RFC
    /// 9110 15.2: a client takes interim responses it did not ask for).</summary>
    [Fact]
    [Requirement("RFC9114-4.1-12")]
    public void DropsA100NobodyWaitsFor()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            peer.Write(id, [.. peer.Head(id, (":status", "100")), .. peer.Head(id, (":status", "100"))], fin: false);
            peer.Answer(id, "ok"u8.ToArray());
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call call = engine.Send(upstream, "POST", "/", new byte[100]);
            call.Wait();
            Assert.Equal((0, 200, "ok"), (call.Error, call.Status, call.BodyText));
        });
    }

    /// <summary>
    /// A stream whose FIN cuts a DATA frame's head - its type alone, behind the answer's - is a frame error, the
    /// connection's (RFC 9114 7.1): a streamed post hears its head, then that code, for what follows a head in its datagram is
    /// read whole only when it is.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-7.1-6")]
    public void FailsAFrameTheEndCutsBehindAHead()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
            peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200")), (byte)H3.Data]));
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = Headed(streams, upstream, "/");
            Assert.Equal(200, call.Status);
            Assert.Equal(CodeError.Broken(H3Codes.FrameError), call.ReadToEnd(100));
            Assert.Equal((ulong)H3Codes.FrameError, origin.CloseCode());
        });
    }

    /// <summary>
    /// A field section whose integer no decoder of ours can hold (past 62 bits: RFC 9204 7.4 leaves such limits to the
    /// implementation) fails its request alone (QPACK_TOO_LARGE), and the connection serves the next.
    /// </summary>
    [Fact]
    public void FailsAnAnswerWhoseIntegersPassItsDecoder()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/next")
            {
                peer.Answer(request.Stream, "next"u8.ToArray());
                return;
            }

            // :status 200, then a literal with a static name whose index runs past 62 bits
            peer.Write(request.Stream,
                H3Wire.Frame(H3.Headers, [0x00, 0x00, 0xD9, 0x5F, .. Enumerable.Repeat((byte)0xFF, 10), 0x01, 0x01, (byte)'x']), fin: false);
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(-(Rule + (int)ParseError.QpackTooLarge), Get(engine, upstream).Error);
            Assert.Equal("next", Get(engine, upstream, "/next").BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// A server that asks a client to stop (STOP_SENDING, H3_NO_ERROR) while its content still waits for the server's 100:
    /// the content never goes, an upload's pieces come back -ECANCELED, its caller never hears that its body may come - the
    /// expectation's window passes before the answer -, and the answer is delivered, whole with its head as for any request
    /// whose content is over (RFC 9114 4.1: a client must not discard a complete response because its request was ended).
    /// Another request held beside it keeps its own expectation: its window passes, its content goes and is answered.
    /// </summary>
    /// <param name="content">How the content goes.</param>
    [Theory]
    [InlineData(Content.Copied)]
    [InlineData(Content.Upload)]
    [Requirement("RFC9114-4.1-15#3")]
    public void TakesTheAnswerOfAServerThatStoppedAHeldContent(Content content)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((_, _) => { }, early: true);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = Expecting(streams, upstream, content, UpstreamH2Tests.Pattern(30_000));
            StreamCall beside = Expecting(streams, upstream, content, UpstreamH2Tests.Pattern(9_000));
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Requests.Count == 2, "the heads");
            origin.Do(peer => peer.Connection.StopStream(0, H3Codes.NoError));      // (only now: an upload's pieces are all sent,
            Until(() => origin.Peers()[0].Ended(4), "the content held beside it");  // and none may follow the answer that ends it)
            Assert.Equal(UpstreamH2Tests.Pattern(9_000), origin.Peers()[0].Request(4).Body);
            Pause.AtLeast(100);
            origin.Do(peer =>
            {
                peer.Answer(0, "enough"u8.ToArray());
                peer.Answer(4, "beside"u8.ToArray());
            });
            beside.WaitHead();
            Assert.Equal((0, "beside"), (beside.HeadError, TextOf(beside)));
            call.WaitHead();
            Assert.Equal((0, 200, "enough"), (call.HeadError, call.Status, call.WholeBody));
            Assert.Single(Frames(origin.Peers()[0], 0));
            Assert.False(call.Continued, "the caller heard that its body may come");
            if (content == Content.Upload)
            {
                call.WaitSent(3);
                Assert.Equal(Back(3, Ecanceled), call.SentPieces);
            }
        }, o => o with { ExpectTimeoutMs = 400 });
    }

    /// <summary>
    /// A request answered before the server had all of its content leaves its stream behind until the rest is acknowledged:
    /// the server's STOP_SENDING ends that wait, and so does the connection's close - here with the worker's end -, each
    /// giving the kept octets back (under the checked allocator, once and only once).
    /// </summary>
    /// <param name="stops">The server stops the stream; else the worker ends.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void LetsGoOfWhatAnAnsweredRequestLeftBehind(bool stops)
    {
        Platform.RequireLinuxX64();
        bool deaf = false;
        using var origin = new RawH3Origin((peer, request) =>
        {
            peer.Answer(request.Stream, "early"u8.ToArray());
            if (request.Stream == 0)
            {
                Volatile.Write(ref deaf, true);     // It hears nothing of the content from here on, until the test lets it: the others' heads
            }                                       // may come only then, and must not make it deaf again.
        }, early: true)
        {
            Lose = (fromClient, _) => fromClient && Volatile.Read(ref deaf),
        };
        Against(origin, upstream =>
        {
            using (var engine = new H2Engine())
            {
                H2Call[] calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "POST", "/early", new byte[200_000], borrowed: i == 1))];
                Until(() => Array.TrueForAll(calls, c => c.Status != -1 || c.Error != 0) || Volatile.Read(ref deaf), "the first answer");
                calls[0].Wait();
                Assert.Equal((0, "early"), (calls[0].Error, calls[0].BodyText));
                if (stops)
                {
                    origin.Do(peer => peer.Connection.StopStream(0, H3Codes.NoError));
                    Pause.AtLeast(100);
                    Volatile.Write(ref deaf, false);
                    Assert.Equal("early", Get(engine, upstream, "/next").BodyText);
                    Assert.Single(origin.Peers());
                    Array.ForEach(calls, c => c.Wait());
                }
            }
        }, Patient);
    }

    /// <summary>
    /// What arrives for a request that is over is counted and dropped. The first datagram of an answer is lost and the ones
    /// after it are held; sent again, it brings a malformed head - the request fails, its stream reset - and, in the same
    /// turn, all the octets held behind it. The connection's windows move on by them, so another answer larger than what is
    /// left of them comes whole.
    /// </summary>
    [Fact]
    public void CountsOctetsThatComeForAFinishedRequest()
    {
        Platform.RequireLinuxX64();
        int lose = 0;
        using var origin = new RawH3Origin((peer, request) =>
        {
            ulong id = request.Stream;
            if (request.Path != "/bad")
            {
                peer.Answer(id, new byte[150_000]);
                return;
            }

            peer.Flush();
            Volatile.Write(ref lose, 1);
            peer.Write(id, [.. peer.Head(id, (":status", "2x0")), .. H3Peer.Data(new byte[20_000])]);
            peer.Flush();
        })
        {
            Lose = (fromClient, _) => !fromClient && Interlocked.Exchange(ref lose, 0) == 1,
        };
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 10; i++)
            {
                Assert.Equal(-(Rule + (int)ParseError.Status), Get(engine, upstream, "/bad").Error);
            }

            H2Call good = Get(engine, upstream, "/good");
            Assert.Equal((0, 150_000), (good.Error, good.Body.Length));
            Assert.Single(origin.Peers());
        }, configure: c =>
        {
            c->Params.InitialMaxStreamDataBidiLocal = 200_000;
            c->Params.InitialMaxData = 200_000;
        });
    }

    /// <summary>
    /// A server's reset of a stream whose request is over has no one to tell, and the connection goes on: after the caller
    /// cancelled it, and in the very packet whose malformed head ended it (two frames a server would hardly send together:
    /// forged).
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1.1-5#1")]
    public void HearsNoResetOfARequestThatIsOver()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/ok")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
        }, early: true);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call never = engine.Send(upstream, "GET", "/never");
            Until(() => origin.Peers().Count == 1 && origin.Peers()[0].Requests.Count == 1, "the request");
            engine.Cancel(never);
            never.Wait();
            Assert.Equal(Ecanceled, never.Error);
            origin.Await(e => e.Kind == QuicApi.EventStopSending && e.A == 0, "STOP_SENDING");
            origin.Do(peer => peer.Connection.ResetStream(0, H3Codes.RequestCancelled));
            H2Call bad = engine.Send(upstream, "GET", "/never");
            Until(() => origin.Peers()[0].Requests.Count == 2, "the second request");
            origin.Do(peer =>
            {
                byte[] head = peer.Head(4, (":status", "2x0"));
                List<byte> frames = [0x0a, 0x04, (byte)head.Length, .. head, 0x04, 0x04];     // STREAM 4 (LEN), RESET_STREAM 4
                QuicModel.PutVarint(frames, H3Codes.InternalError);
                frames.Add((byte)head.Length);                                      // its final size
                peer.Forge([.. frames]);
            });
            bad.Wait();
            Assert.Equal(-(Rule + (int)ParseError.Status), bad.Error);
            Assert.Equal("ok", Get(engine, upstream, "/ok").BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// (C4h) A cancel ends a streamed answer whose end came before its reader took what it holds, as over HTTP/2 (UpstreamH2Tests' CancelsAStreamWhoseEndCameFirst): QUIC has let
    /// the stream go by then, so the server hears nothing of it.
    /// </summary>
    [Fact]
    public void CancelsAStreamWhoseEndCameFirst()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/ok")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
            else
            {
                peer.Write(request.Stream, peer.Head(request.Stream, (":status", "200")), fin: false);
            }
        });
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, "/given-up", pull: true);
            call.WaitHead();
            origin.Do(peer => peer.Write(0, H3Peer.Data(UpstreamH2Tests.Pattern(3_000)), fin: true));
            StreamCall ok = streams.PostWhole(upstream, "/ok");                     // answered behind the body's end
            ok.WaitHead();
            Assert.Equal("ok", ok.WholeBody);
            Assert.Equal((700, 0), call.Read(700));
            Assert.Equal(0, call.Cancel());
            Assert.Equal(Ecanceled, call.WaitEnd());
            Assert.Equal([(700, 0), (0, Ecanceled)], call.Calls.Select(c => (c.Length, c.Status)));
            Assert.Empty(origin.CancelCodes());                                     // (its end had come: no STOP_SENDING, no RESET_STREAM)
        });
    }

    /// <summary>
    /// How a connection's end reads, by who ended it and why (RFC 9000 10.2, 20.1): the server's CONNECTION_REFUSED is
    /// -ECONNREFUSED, another transport error of its -ECONNRESET, a close of HTTP/3's its code - H3_VERSION_FALLBACK too,
    /// from a member that has no TCP to go back to -, the stateless reset of a server that knows the connection no longer (10.3)
    /// -ECONNRESET, and our own close - the server broke QUIC's rules, here with a frame of no known type - -EPROTO, its code
    /// FRAME_ENCODING_ERROR.
    /// </summary>
    /// <param name="how">How the connection ends.</param>
    /// <param name="error">What its request hears.</param>
    [Theory]
    [InlineData("refused", Econnrefused)]
    [InlineData("transport", Econnreset)]
    [InlineData("application", -(CodeError.ConnectionEnded + H3Codes.InternalError))]
    [InlineData("lower", -(CodeError.ConnectionEnded + 0x110))]
    [InlineData("a code with no room", -(CodeError.ConnectionEnded + CodeError.Other))]
    [InlineData("reset", Econnreset)]
    [InlineData("ours", Eproto)]
    [Requirement("RFC9000-12.4-16")]
    public void ReadsAConnectionsEnd(string how, int error)
    {
        Platform.RequireLinuxX64();
        RawH3Origin? self = null;
        using var origin = new RawH3Origin((peer, request) =>
        {
            switch (how)
            {
                case "reset":
                    self!.StatelessReset(peer.Number);
                    break;
                case "refused":
                    peer.Connection.Close(0x02, application: false);
                    break;
                case "transport":
                    peer.Connection.Close(0x0a, application: false);
                    break;
                case "application":
                    peer.Connection.Close(H3Codes.InternalError, application: true);
                    break;
                case "lower":
                    peer.Connection.Close(UpstreamRaceTests.VersionFallback, application: true);
                    break;
                case "a code with no room":
                    peer.Connection.Close((1UL << 62) - 1, application: true);
                    break;
                default:
                    peer.Forge([0x21]);
                    break;
            }
        });
        self = origin;                                                              // (before the first request)
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call call = engine.Send(upstream, "POST", "/", []);                    // (a method that never goes again)
            call.Wait();
            Assert.Equal(error, call.Error);
            if (how == "ours")
            {
                Assert.Equal(0x07UL, origin.CloseCode());
            }
        });
    }

    /// <summary>
    /// (M5's client, C5) Two hundred and fifty streams open on one connection, nearly as many as ours has room for, answered in an order drawn by lot: each request has its own answer. (An event finds its stream in a table whose buckets two share
    /// here.)
    /// </summary>
    [Fact]
    public void FindsEachStreamAmongHundreds()
    {
        Platform.RequireLinuxX64();
        const int Count = 250;
        var asked = new List<(ulong Stream, string Path)>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/known")
            {
                peer.Answer(request.Stream, []);
                return;
            }

            asked.Add((request.Stream, request.Path));
            if (asked.Count == Count)
            {
                (ulong Stream, string Path)[] drawn = [.. asked];
                new Random(1113).Shuffle(drawn);
                foreach ((ulong stream, string path) in drawn)
                {
                    peer.Answer(stream, Encoding.ASCII.GetBytes(path));
                }
            }
        }, parameters: p => p with { InitialMaxStreamsBidi = 2 * Count }, streams: 2 * Count + 8);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            engine.Send(upstream, "GET", "/known").Wait();                  // (so that all the others find one connection open)
            H2Call[] calls = [.. Enumerable.Range(0, Count).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            for (int i = 0; i < Count; i++)
            {
                calls[i].Wait();
                Assert.Equal((0, $"/{i}"), (calls[i].Error, calls[i].BodyText));
            }

            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// A datagram that says more than one read has room to tell - a hundred answers of a head each, some nine octets, where a
    /// read tells 64 events - is told to its end: the rest comes with the turn's timers, at once, and every request is answered.
    /// </summary>
    [Fact]
    public void TakesMoreAnswersFromADatagramThanAReadTells()
    {
        Platform.RequireLinuxX64();
        const int Count = 100;
        var streams = new List<ulong>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            streams.Add(request.Stream);
            if (streams.Count == Count)
            {
                foreach (ulong stream in streams)
                {
                    peer.Answer(stream, []);                                        // sent together, once the last is written
                }
            }
        }, parameters: p => p with { InitialMaxStreamsBidi = Count }, streams: Count + 8);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call[] calls = [.. Enumerable.Range(0, Count).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal((0, 200, 30), (call.Error, call.Status, call.Version));
            }

            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// A server that answers the first flight with Version Negotiation of no version we speak (RFC 9000 6.2) refuses the dial:
    /// -ECONNREFUSED, at once.
    /// </summary>
    [Fact]
    public void FailsADialToAServerOfNoVersionInCommon()
    {
        Platform.RequireLinuxX64();
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        long made = 0;
        var server = new Thread(() => made = H3ClientEdgesTests.Negotiate(socket)) { IsBackground = true };
        server.Start();
        using var client = new H3UpstreamConfig();
        using var engine = new H2Engine();
        Assert.Equal(DialError.Of(Econnrefused), Once(engine, client.Upstream(((IPEndPoint)socket.LocalEndPoint!).Port)));
        server.Join();
        Assert.True(made > 0, "no Version Negotiation was made");
    }

    /// <summary>
    /// A server that lets its client open no unidirectional stream leaves HTTP/3 without the client's control stream (RFC 9114
    /// 6.2: it should allow three): its requests fail with H3_GENERAL_PROTOCOL_ERROR at once, and no other connection is tried, which would meet the
    /// same. The close comes as the handshake ends, so the server reads QUIC's APPLICATION_ERROR first, in a Handshake packet
    /// (RFC 9000 10.2.3: an application's own code stays out of those).
    /// </summary>
    [Fact]
    public void FailsAServerThatAllowsNoControlStream()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((_, _) => { }, parameters: p => p with { InitialMaxStreamsUni = 0 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call call = engine.Send(upstream, "GET", "/");
            call.Wait();
            Assert.Equal(CodeError.Broken(H3Codes.GeneralProtocolError), call.Error);
            Assert.Equal(0x0cUL, origin.CloseCode());
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// QUIC's idle timeout ends a connection whose server fell silent under a request, before the request's own window: the
    /// client's pings after a third of it go unanswered, and what it carried ends -ETIMEDOUT.
    /// </summary>
    [Fact]
    public void EndsWithQuicsIdleTimeout()
    {
        Platform.RequireLinuxX64();
        bool deaf = false;
        using var origin = new RawH3Origin((_, _) => Volatile.Write(ref deaf, true), parameters: p => p with { MaxIdleTimeout = 600 })
        {
            Lose = (_, _) => Volatile.Read(ref deaf),
        };
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call call = engine.Send(upstream, "POST", "/", []);
            call.Wait();
            Assert.Equal(Etimedout, call.Error);
        }, o => o with { ResponseTimeoutMs = 60_000 });
    }

    /// <summary>A connection neither side gives an idle timeout stays by the upstream's settings alone, and serves again after
    /// a pause.</summary>
    [Fact]
    public void KeepsAConnectionWithoutAnIdleTimeout()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "ok"u8.ToArray()),
            parameters: p => p with { MaxIdleTimeout = 0 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            Pause.AtLeast(300);
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            Assert.Single(origin.Peers());
        }, configure: c => c->Params.MaxIdleTimeout = 0);
    }

    /// <summary>
    /// A server whose socket is gone refuses each datagram (ICMP), which the kernel tells a connected socket's owner. After the
    /// handshake that proves nothing: a path may refuse one datagram and carry the next, so the request ends by its own window
    /// (-ETIMEDOUT), not at the first refusal.
    /// </summary>
    [Fact]
    public void OutlastsARefusalAfterTheHandshake()
    {
        Platform.RequireLinuxX64();
        var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "ok"u8.ToArray()));
        using var client = new H3UpstreamConfig();
        nint upstream = client.Upstream(origin.Port, o => o with { ResponseTimeoutMs = 400 });
        try
        {
            using var engine = new H2Engine();
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            origin.Dispose();
            H2Call call = engine.Send(upstream, "POST", "/", []);
            call.Wait();
            Assert.Equal(Etimedout, call.Error);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Datagrams that are no packets - empty ones, and one-octet ones -, more of them than one turn reads (64), all waiting
    /// while the worker was busy with a body's first octets: read past, a turn at a time, the rest of the body behind them.
    /// </summary>
    [Fact]
    public void ReadsPastAFloodOfDatagramsThatAreNone()
    {
        Platform.RequireLinuxX64();
        using var entered = new ManualResetEventSlim();
        using var flooded = new ManualResetEventSlim();
        using var origin = new RawH3Origin((peer, request) =>
        {
            peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200")), .. H3Peer.Data(new byte[100])], fin: false);
        });
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, "/", pull: false, push: (_, i) =>
            {
                if (i == 0)
                {
                    entered.Set();
                    flooded.Wait(10_000);
                }

                return 0;
            });
            Assert.True(entered.Wait(10_000, TestContext.Current.CancellationToken), "the body never came");
            origin.Do(peer =>
            {
                for (int i = 0; i < 100; i++)
                {
                    peer.SendRaw(i % 4 == 0 ? [] : [0x00]);
                }

                peer.Write(0, H3Peer.Data(new byte[50]));
            });
            flooded.Set();
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(150, call.Body.Length);
        });
    }

    /// <summary>
    /// A member no socket can connect to - the broadcast address: connect(2) answers -EACCES before any datagram leaves - rests
    /// as one that refused a TCP connection does, and its requests go to the other member within the try window, every one
    /// answered; the pool's next picks pass it over.
    /// </summary>
    [Fact]
    public void RestsAMemberItCannotReach()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "ok"u8.ToArray()));
        using var client = new H3UpstreamConfig();
        UpstreamMember* members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.From(IPAddress.Broadcast, 443), Flags = UpstreamAbi.MemberH3 };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port), Flags = UpstreamAbi.MemberH3 };
        var options = new UpstreamOptions
        {
            Members = members, MemberCount = 2, Quic = client.Config, TlsOptions = client.Options, FailDurationMs = 60_000,
        };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        Assert.True(upstream != 0, $"httpasm_upstream_create: {error}");
        try
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 6; i++)
            {
                H2Call call = Get(engine, upstream);
                Assert.Equal((0, "ok"), (call.Error, call.BodyText));
            }

            Assert.Single(origin.Peers());
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }

        origin.AssertNoFailure();
    }

    /// <summary>
    /// A server that begins its answer and then stops the rest of the upload (RFC 9114 4.1: H3_NO_ERROR): the pieces come back
    /// -ECANCELED, and the answer's reader keeps the time it had - one that does not read for longer than the response window
    /// is not timed for it, for the octets wait on it, not on the server -, then reads the answer whole.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1-15#3")]
    public void LeavesAReaderItsTimeWhenItsUploadIsStopped()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
            peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200")), .. H3Peer.Data("one "u8.ToArray())], fin: false),
            early: true);
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            StreamCall call = streams.PostUpload(upstream, "/up", null);
            Assert.Equal(0, call.Send("abc"u8));
            call.WaitHead();
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            Assert.NotEqual(0, call.Stream);
            call.WaitSent(1);
            origin.Do(peer => peer.Connection.StopStream(0, H3Codes.NoError));
            Pause.AtLeast(800);
            Assert.Null(call.Final);
            Assert.Equal(0, call.Send("late"u8, last: true));                       // (the server wants no more: back at once)
            call.WaitSent(2);
            Assert.Equal([(0, 0), (1, Ecanceled)], call.SentPieces);
            origin.Do(peer => peer.Write(0, H3Peer.Data("two"u8.ToArray())));
            Assert.Equal(1, call.ReadToEnd(100));
            Assert.Equal("one two", Encoding.ASCII.GetString(call.Body));
        }, o => o with { ResponseTimeoutMs = 300 });
    }

    /// <summary>
    /// A worker whose last HTTP/3 connection closed goes on with other protocols': its microsecond timers are none, and an
    /// HTTP/1.1 request on it is answered; then HTTP/3 again.
    /// </summary>
    [Fact]
    public void ServesOnAfterItsLastHttp3Connection()
    {
        Platform.RequireLinuxX64();
        using var plain = new TestServer(x => x.Respond(200, "plain"u8.ToArray()), workers: 1);
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "ok"u8.ToArray()));
        Against(origin, upstream =>
        {
            var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(plain.Port) };
            var options = new UpstreamOptions { Members = &member, MemberCount = 1 };
            int error = 0;
            nint other = Native.UpstreamCreate(&options, &error);
            try
            {
                using var engine = new H2Engine();
                Assert.Equal("ok", Get(engine, upstream).BodyText);
                Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));
                H2Call between = Get(engine, other), again = Get(engine, upstream);
                Assert.Equal((0, "plain"), (between.Error, between.BodyText));
                Assert.Equal((0, "ok"), (again.Error, again.BodyText));
                Assert.Equal(2, origin.Peers().Count);
            }
            finally
            {
                Native.UpstreamDestroy(other);
            }
        }, o => o with { KeepaliveMs = 100 });
    }

    /// <summary>
    /// An expectation whose window passes while the server has acknowledged nothing - its own datagrams are lost -, with one
    /// segment a stream: the content's frame head, held with it, goes at once - it lies right behind the request's head and
    /// joins its segment -, the content itself once the acknowledgment freed that segment.
    /// </summary>
    [Fact]
    public void ReleasesAHeldContentAsItsSegmentsAllow()
    {
        Platform.RequireLinuxX64();
        bool mute = false;
        byte[] body = UpstreamH2Tests.Pattern(40_000);
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/warm")
            {
                peer.Answer(request.Stream, []);
            }
        }, early: true)
        {
            Lose = (fromClient, _) => !fromClient && Volatile.Read(ref mute),
        };
        Against(origin, upstream =>
        {
            using var streams = new StreamEngine(1);
            Headed(streams, upstream, "/warm");
            Volatile.Write(ref mute, true);
            StreamCall call = Expecting(streams, upstream, Content.Copied, body);
            Pause.AtLeast(300);                                                     // (the window passed long ago)
            (ulong Type, ulong Length)[] frames = [.. Frames(origin.Peers()[0], 4)];
            Assert.Equal([(ulong)H3.Headers, (ulong)H3.Data], frames.Select(f => f.Type));
            Assert.Equal(40_000UL, frames[1].Length);
            Assert.Empty(origin.Peers()[0].Request(4).Body);
            Volatile.Write(ref mute, false);
            Until(() => origin.Peers()[0].Ended(4), "the content");
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(origin.Peers()[0].Request(4).Body));
            origin.Do(peer => peer.Answer(4, Encoding.ASCII.GetBytes("taken")));
            call.WaitHead();
            Assert.Equal((0, "taken"), (call.HeadError, TextOf(call)));
        }, o => Patient(o) with { ExpectTimeoutMs = 50 }, configure: c => c->Segments = 1);
    }
}
