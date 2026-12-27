using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// <see cref="UpstreamH3Tests"/>, a connection's life: what create refuses, dials that fail, time - the streams' windows,
/// QUIC's idle timeout, pings -, cancels, stops, request bodies lent past their answer, a network that loses datagrams.
/// </summary>
public sealed unsafe partial class UpstreamH3Tests
{
    /// <summary>
    /// httpasm_upstream_create holds an HTTP/3 member to its configuration: quic given, initialized, a client's, its TLS
    /// offering "h3"; none without such a member; TLS settings only for TLS members; the member kind alone, or raced with TLS
    /// (<see cref="UpstreamRaceTests"/>). httpasm_quic_config_h3_client refuses NULLs and a TLS configuration that is not QUIC's.
    /// </summary>
    [Fact]
    public void CreateHoldsAnHttp3MemberToItsConfiguration()
    {
        Platform.RequireLinuxX64();
        using var client = new H3UpstreamConfig();
        using var other = new H3UpstreamConfig(protocols: ["hq-interop"]);
        using var server = new QuicServerConfig(protocols: H3ClientTests.H3);
        using HttpsClientConfig tcp = new(H3ClientTests.H3);
        static int Create(Func<UpstreamOptions, UpstreamOptions> change, uint flags = UpstreamAbi.MemberH3)
        {
            var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(1), Flags = flags };
            UpstreamOptions options = change(new UpstreamOptions { Members = &member, MemberCount = 1 });
            int error = 0;
            nint upstream = Native.UpstreamCreate(&options, &error);
            if (upstream != 0)
            {
                Native.UpstreamDestroy(upstream);
            }

            return upstream != 0 ? 0 : error;
        }

        QuicConfig* raw = stackalloc QuicConfig[1];
        *raw = default;
        Assert.Equal(0, Create(o => o with { Quic = client.Config }));
        Assert.Equal(0, Create(o => o with { Quic = client.Config, TlsOptions = client.Options }));
        Assert.Equal(0, Create(o => o with { Quic = client.Config, Flags = UpstreamAbi.MultipleHttp3Connections }));
        Assert.Equal(Einval, Create(o => o));                                                    // no configuration
        Assert.Equal(Einval, Create(o => o with { Quic = raw }));                               // not initialized
        Assert.Equal(Einval, Create(o => o with { Quic = server.Config }));                      // a server's
        Assert.Equal(Einval, Create(o => o with { Quic = other.Config }));                       // no h3 offered
        Assert.Equal(Einval, Create(o => o with { Quic = client.Config, Tls = tcp.Pointer }));   // TLS over TCP: no such member
        Assert.Equal(Einval, Create(o => o with { Quic = client.Config }, UpstreamAbi.MemberPlain));
        Assert.Equal(0, Create(o => o with { Tls = tcp.Pointer }, UpstreamAbi.MemberTls));
        Assert.Equal(Einval, Create(o => o with { Quic = client.Config, Tls = tcp.Pointer }, UpstreamAbi.MemberTls));   // none over QUIC
        Assert.Equal(Einval, Create(o => o with { TlsOptions = client.Options }, UpstreamAbi.MemberH2c));
        foreach (uint flags in (uint[])[6, 8, 9, 12])                                            // (5 and 7: UpstreamRaceTests)
        {
            Assert.Equal(Einval, Create(o => o with { Quic = client.Config, Tls = tcp.Pointer }, flags));
        }

        Assert.Equal(-1, Native.QuicConfigH3Client(null, tcp.Pointer));
        Assert.Equal(-1, Native.QuicConfigH3Client(raw, null));
        Assert.Equal(-1, Native.QuicConfigH3Client(raw, tcp.Pointer));                          // not QUIC's
        Assert.Equal(256u, client.Config->Streams);
        Assert.Equal(client.Config->Params.InitialMaxStreamDataBidiLocal * client.Config->Streams, client.Config->Params.InitialMaxData);
        Assert.Equal((1UL << 20, 16UL << 20), (client.Config->Params.InitialMaxStreamDataBidiLocal, client.Config->WindowMost));
        Assert.NotEqual(0UL, client.Config->Memory);
    }

    /// <summary>
    /// Dials that fail, each with its own error and at once where the network says so: nothing listens (ICMP: ECONNREFUSED,
    /// well inside the dial's window), nothing answers (ETIMEDOUT at its end), no protocol in common (TLS's alert,
    /// no_application_protocol, from the server), a protocol other than h3 chosen from what was offered (-EPROTO), TLS
    /// options the handshake refuses at once (EINVAL: a server name too long). (C5) An errno is told as a dial's (<see cref="DialError"/>). And without FAIL_FAST the member rests and
    /// the request goes to the next one.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-3.2-3")]
    public void FailsADialWithItsOwnError()
    {
        Platform.RequireLinuxX64();
        using var silent = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        silent.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        int nobody = ((IPEndPoint)silent.LocalEndPoint!).Port;
        using var client = new H3UpstreamConfig();
        using var both = new H3UpstreamConfig(protocols: ["h3", "hq-interop"]);
        using var engine = new H2Engine();
        var clock = Stopwatch.StartNew();
        Assert.Equal(DialError.Of(Econnrefused), Once(engine, client.Upstream(1)));
        Assert.True(clock.ElapsedMilliseconds < 2_000, $"the refusal took {clock.ElapsedMilliseconds} ms");
        clock.Restart();
        Assert.Equal(DialError.Of(Etimedout), Once(engine, client.Upstream(nobody, o => o with { ConnectTimeoutMs = 300 })));
        Assert.InRange(clock.ElapsedMilliseconds, 290, 5_000);
        using var other = new RawH3Origin((_, _) => { }, protocols: ["h9"]);         // (as long as "h3")
        using var alike = new H3UpstreamConfig(protocols: ["h3", "h9"]);
        Assert.Equal(Eproto, Once(engine, alike.Upstream(other.Port)));
        using var hq = new RawH3Origin((_, _) => { }, protocols: ["hq-interop"]);
        Assert.Equal(-(0x1000 + 0x0100 + 120), Once(engine, client.Upstream(hq.Port)));
        Assert.Equal(Eproto, Once(engine, both.Upstream(hq.Port)));
        nuint length = client.Options->ServerNameLength;
        client.Options->ServerNameLength = 300;
        Assert.Equal(DialError.Of(Einval), Once(engine, client.Upstream(hq.Port)));
        client.Options->ServerNameLength = length;
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "second"u8.ToArray()));
        UpstreamMember* members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(1), Flags = UpstreamAbi.MemberH3 };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(origin.Port), Flags = UpstreamAbi.MemberH3 };
        var options = new UpstreamOptions { Members = members, MemberCount = 2, Quic = client.Config, TlsOptions = client.Options };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        try
        {
            Assert.Equal("second", Get(engine, upstream).BodyText);
            Assert.Equal("second", Get(engine, upstream).BodyText);                 // (the first still rests: no second dial to it)
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>One request on an upstream of its own.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream, destroyed after.</param>
    /// <returns>The request's error.</returns>
    private static int Once(H2Engine engine, nint upstream)
    {
        try
        {
            return Get(engine, upstream).Error;
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>An IPv6 member, and one over the library's own server listening on both families.</summary>
    [Fact]
    public void ReachesAnIpv6Member()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, request.Body), ipv6: true);
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            byte[] body = UpstreamH2Tests.Pattern(50_000);
            H2Call call = engine.Send(upstream, "POST", "/", body);
            call.Wait();
            Assert.Equal((0, UpstreamH2Tests.Digest(body)), (call.Error, UpstreamH2Tests.Digest(call.Body)));
        }, o =>
        {
            o.Members->Address = HttpAsmAddress.Loopback6(origin.Port);
            return o;
        });
    }

    /// <summary>
    /// Each stream's response window is its own: one the server never answers fails alone (-ETIMEDOUT, its stream cancelled)
    /// while another is answered and the connection stays; and a connection from which nothing at all came for a stream's
    /// whole window is taken for dead: the stream fails, the next request dials anew.
    /// </summary>
    [Fact]
    public void TimesOutAStreamTheServerStalls()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/ok")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call stalled = engine.Send(upstream, "GET", "/never");
            for (int i = 0; i < 6; i++)
            {
                Assert.Equal("ok", Get(engine, upstream, "/ok").BodyText);
                Pause.AtLeast(60);
            }

            stalled.Wait();
            Assert.Equal(Etimedout, stalled.Error);
            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStopSending && e.A == 0, "STOP_SENDING").B);
            Assert.Equal("ok", Get(engine, upstream, "/ok").BodyText);
            Assert.Single(origin.Peers());
            origin.Deaf = true;
            Assert.Equal(Etimedout, Get(engine, upstream, "/ok").Error);
            origin.Deaf = false;                                    // (what the given up connection sent is unheard for good: answered late,
            Assert.Equal("ok", Get(engine, upstream, "/ok").BodyText);  // its request ended the origin's thread, once, on the busy lab)
            Assert.Equal(2, origin.Peers().Count);
        }, o => o with { ResponseTimeoutMs = 300 });
    }

    /// <summary>
    /// QUIC's idle timeout and an answer that takes longer (RFC 9114 5.1: a client keeps the transport open while responses
    /// are outstanding): under a server whose timeout is 900 ms, a request answered after 2.5 s is answered - the
    /// connection pinged meanwhile -, a paused streamed body lives past it too, and an idle connection is let go before the
    /// timeout's end, the next request dialling anew.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-5.1-1")]
    public void KeepsAConnectionThatOwesAnAnswer()
    {
        Platform.RequireLinuxX64();
        var held = new List<ulong>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/slow")
            {
                held.Add(request.Stream);
                return;
            }

            peer.Answer(request.Stream, new byte[2000]);
        }, parameters: p => p with { MaxIdleTimeout = 900 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            H2Call slow = engine.Send(upstream, "GET", "/slow");
            Pause.AtLeast(2_500);
            origin.Do(peer => peer.Answer(held[0], "at last"u8.ToArray()));
            slow.Wait();
            Assert.Equal((0, "at last"), (slow.Error, slow.BodyText));
            using var streams = new StreamEngine(1);
            StreamCall paused = streams.Post(upstream, "/body", pull: true);
            paused.WaitHead();
            Pause.AtLeast(2_000);
            Assert.Equal(1, paused.ReadToEnd(1000));
            Assert.Equal(2000, paused.Body.Length);
            Pause.AtLeast(1_500);
            Assert.Equal(2, origin.Peers().Count);
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));                  // let go, not timed out
            Assert.Equal(0, Get(engine, upstream).Error);
            Assert.Equal(3, origin.Peers().Count);
        });
    }

    /// <summary>The upstream's own keep-alive settings: an idle connection closes after keepalive_ms (H3_NO_ERROR); with
    /// ping_delay_ms and HTTPASM_UPSTREAM_PING_ALWAYS an idle one pings; a ping nobody answers breaks the connection, and its request,
    /// dialled for again, ends -ETIMEDOUT with that dial; past lifetime_ms no new request uses it.</summary>
    [Fact]
    public void KeepsToTheUpstreamsOwnTimes()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path != "/never")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
        });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            var clock = Stopwatch.StartNew();
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));
            Assert.InRange(clock.ElapsedMilliseconds, 100, 5_000);
        }, o => o with { KeepaliveMs = 200 });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            H2Call never = engine.Send(upstream, "GET", "/never");
            Pause.AtLeast(400);
            origin.Deaf = true;
            never.Wait();
            origin.Deaf = false;                                    // (its last probe, sent as it was given up, stays unheard)
            Assert.Equal(DialError.Of(Etimedout), never.Error);     // (its connection ended by its pings, it went again: the second dial is the one that failed)
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            Assert.Equal(3, origin.Peers().Count);
        }, o => o with { PingDelayMs = 100, PingTimeoutMs = 1_000, Flags = o.Flags | UpstreamAbi.PingAlways });
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            Pause.AtLeast(150);
            Assert.Equal("ok", Get(engine, upstream).BodyText);
            Assert.Equal(5, origin.Peers().Count);
        }, o => o with { LifetimeMs = 100 });
    }

    /// <summary>
    /// Cancels (httpasm_upstream_cancel), each -ECANCELED at once: a request still waiting for the handshake, one waiting
    /// for a stream, one whose answer never came (its stream cancelled both ways: H3_REQUEST_CANCELLED), a streamed body in
    /// the middle - the connection serving on -, and one whose answer already came, which finds nothing. No stream ends with
    /// H3_REQUEST_REJECTED: that code is the server's.
    /// </summary>
    [Fact]
    [Requirement("RFC9114-4.1.1-5#1", "RFC9114-4.1.1-5#3", "RFC9114-4.1.1-2", "RFC9114-4.1.1-1#1")]
    public void CancelsARequestWhereverItIs()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Path == "/ok")
            {
                peer.Answer(request.Stream, "ok"u8.ToArray());
            }
            else if (request.Path == "/part")
            {
                peer.Write(request.Stream, [.. peer.Head(request.Stream, (":status", "200")), .. H3Peer.Data(new byte[100])], fin: false);
            }
        }, parameters: p => p with { InitialMaxStreamsBidi = 2 });
        using var silent = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        silent.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            using var lonely = new H3UpstreamConfig();
            nint nobody = lonely.Upstream(((IPEndPoint)silent.LocalEndPoint!).Port);
            H2Call dialling = engine.Send(nobody, "GET", "/");
            Pause.AtLeast(50);
            Assert.Equal(0, engine.Cancel(dialling));
            dialling.Wait();
            Assert.Equal(Ecanceled, dialling.Error);
            Assert.Equal("ok", Get(engine, upstream, "/ok").BodyText);
            H2Call open = engine.Send(upstream, "POST", "/never", new byte[10]);
            H2Call queued = engine.Send(upstream, "GET", "/never2");
            Pause.AtLeast(100);
            engine.Cancel(queued);
            queued.Wait();
            Assert.Equal(Ecanceled, queued.Error);
            engine.Cancel(open);
            open.Wait();
            Assert.Equal(Ecanceled, open.Error);
            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStopSending && e.A == 4, "STOP_SENDING").B);
            using var streams = new StreamEngine(1);
            StreamCall part = streams.Post(upstream, "/part", pull: true);
            part.WaitHead();
            Assert.Equal((100, 0), part.Read(1000));
            part.Cancel();
            Assert.Equal(Ecanceled, part.WaitEnd());
            H2Call done = Get(engine, upstream, "/ok");
            engine.Cancel(done);
            Assert.Equal("ok", Get(engine, upstream, "/ok").BodyText);
            Assert.Equal("ok", done.BodyText);
            Assert.All(origin.CancelCodes(), code => Assert.Equal((ulong)H3Codes.RequestCancelled, code));
            Native.UpstreamDestroy(nobody);
        });
    }

    /// <summary>
    /// (C5) A dial whose server says nothing is given up five seconds after the request that began it was cancelled, long before its window, a minute, or QUIC's idle timeout,
    /// half of one: one that waits on it hears nothing of that and begins the next, a connection of its own; with nobody waiting none is begun until a request comes, which does not
    /// find the old one there.
    /// </summary>
    /// <param name="others">A second request waits on the dial.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GivesUpADialItsFirstRequestLeft(bool others)
    {
        Platform.RequireLinuxX64();
        using var silent = new UdpProbe();
        using var config = new H3UpstreamConfig();
        using var engine = new H2Engine();
        nint upstream = config.Upstream(silent.Port, o => o with { ConnectTimeoutMs = 60_000 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            H2Call? second = others ? engine.Send(upstream, "GET", "/second") : null;
            Assert.True(SpinWait.SpinUntil(() => silent.Clients == 1, 10_000), "the dial never came");
            var clock = Stopwatch.StartNew();
            Assert.Equal(0, engine.Cancel(first));
            first.Wait();
            Assert.Equal(Ecanceled, first.Error);
            if (second == null)
            {
                Pause.AtLeast(6_000);
                Assert.Equal(1, silent.Clients);
                second = engine.Send(upstream, "GET", "/second");
                Assert.True(SpinWait.SpinUntil(() => silent.Clients == 2, 15_000), "it waits on the old dial");      // (which QUIC's idle timeout would end after thirty)
            }
            else
            {
                Assert.True(SpinWait.SpinUntil(() => silent.Clients == 2, 15_000), "the dial went on");
                Assert.InRange(clock.ElapsedMilliseconds, 4_900, 12_000);
            }

            Assert.Equal(-1, second.Status);
            Assert.Equal(0, second.Error);
            Assert.Equal(0, engine.Cancel(second));
            second.Wait();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The worker's stop: an idle connection closes at once (H3_NO_ERROR), a request on its way is answered within the
    /// stop's grace, one the origin never answers and one still dialling end -ECANCELED, a streamed body its reader never
    /// took too; and an upstream destroyed under its connections lets them finish.
    /// </summary>
    [Fact]
    public void EndsWithItsWorker()
    {
        Platform.RequireLinuxX64();
        var held = new List<ulong>();
        using var origin = new RawH3Origin((peer, request) =>
        {
            switch (request.Path)
            {
                case "/hold":
                    held.Add(request.Stream);
                    break;
                case "/body":
                    peer.Answer(request.Stream, new byte[100_000]);
                    break;
                case "/ok":
                    peer.Answer(request.Stream, "ok"u8.ToArray());
                    break;
            }
        });
        Against(origin, upstream =>
        {
            var engine = new H2Engine();
            Assert.Equal("ok", Get(engine, upstream, "/ok").BodyText);
            engine.Dispose();
            Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(1));

            var busy = new H2Engine();
            H2Call answered = busy.Send(upstream, "GET", "/hold");
            Until(() => origin.Peers().Count == 2 && origin.Peers()[1].Requests.Count == 1, "the held request");
            Task stop = Task.Run(busy.Dispose);
            Pause.AtLeast(100);
            origin.Do(peer => peer.Answer(held[0], "late"u8.ToArray()), peer: 2);
            answered.Wait();
            Assert.Equal((0, "late"), (answered.Error, answered.BodyText));
            Assert.True(stop.Wait(10_000));

            var streams = new StreamEngine(1);
            StreamCall unread = streams.Post(upstream, "/body", pull: true);
            unread.WaitHead();
            StreamCall never = streams.Post(upstream, "/never", pull: false);
            Until(() => origin.Peers()[^1].Requests.Count == 2, "both requests");
            streams.Dispose();
            Assert.Equal(Ecanceled, unread.Final);
            Assert.Equal(Ecanceled, never.HeadError);
            Assert.Empty(unread.Failures);
        });
        using var client = new H3UpstreamConfig();
        nint orphan = client.Upstream(origin.Port);
        using var last = new H2Engine();
        H2Call kept = last.Send(orphan, "GET", "/hold");
        Until(() => held.Count == 2, "the orphan's request");
        Native.UpstreamDestroy(orphan);
        origin.Do(peer => peer.Answer(held[1], "kept"u8.ToArray()), peer: origin.Peers().Count);
        kept.Wait();
        Assert.Equal((0, "kept"), (kept.Error, kept.BodyText));
        Assert.Equal((ulong)H3Codes.NoError, origin.CloseCode(origin.Peers().Count));
        origin.AssertNoFailure();
    }

    /// <summary>
    /// A lent body and an answer that comes before the server acknowledged it: done() - or a streamed answer's head() -
    /// gives the body back at once, and the caller may scribble over it, yet the origin still receives every octet as it
    /// was: what was on its way was copied (httpasm_quic_stream_detach). The client's first datagrams are lost, so much of
    /// the body is sent again after the answer came.
    /// </summary>
    /// <param name="stream">The answer streamed, or whole.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9114-4.1-15#4")]
    public void GivesALentBodyBackBeforeItWasAcknowledged(bool stream)
    {
        Platform.RequireLinuxX64();
        const int length = 600_000;
        byte[] body = UpstreamH2Tests.Pattern(length);
        bool losing = false;
        using var origin = new RawH3Origin((peer, request) =>
        {
            byte[] head = peer.Head(request.Stream, (":status", "200"));
            if (request.Path == "/whole")
            {
                peer.Write(request.Stream, [.. head, .. H3Peer.Data("early"u8.ToArray())]);
            }
            else if (request.Path == "/streamed")
            {
                peer.Write(request.Stream, [.. head, .. H3Peer.Data("ea"u8.ToArray())], fin: false);
            }
            else
            {
                peer.Answer(request.Stream, []);
            }
        }, early: true) { Lose = (fromClient, n) => fromClient && Volatile.Read(ref losing) && n % 3 == 0 };
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal(0, Get(engine, upstream, "/warm").Error);
            Volatile.Write(ref losing, true);
            byte[] lent = GC.AllocateArray<byte>(length, pinned: true);
            body.CopyTo(lent, 0);
            using var streams = new StreamEngine(1);
            StreamCall call = streams.Post(upstream, stream ? "/streamed" : "/whole", pull: true, body: lent, lent: true);
            call.Keep(lent);
            call.WaitHead();
            Array.Fill(lent, (byte)0xEE);                                       // the caller's again
            Assert.Equal((0, 200), (call.HeadError, call.Status));
            int peer = origin.Peers().Count;
            if (stream)
            {
                Assert.Equal((2, 0), call.Read(100));
                Until(() => origin.Peers()[peer - 1].Ended(0), "the whole request", 60);    // (every loss halves the client's window: it goes a few packets for each round trip of a busy machine)
                origin.Do(p => p.Write(0, H3Peer.Data("rly"u8.ToArray())), peer);
                Assert.Equal(1, call.ReadToEnd(100));
            }
            else if (call.Stream != 0)
            {
                Assert.Equal(1, call.ReadToEnd(100));                           // its own content still went: streamed, then
            }

            Until(() => origin.Peers()[peer - 1].Ended(0), "the whole request", 60);
            byte[] received = origin.Peers()[peer - 1].Request(0).Body;
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(received));
        });
    }

    /// <summary>A copied body and an answer before its acknowledgment, held whole: the record goes with done(), its octets
    /// stay with the stream until the origin has them all; and a body of which more than 1 MiB is still on its way when the
    /// answer ends is cancelled (H3_REQUEST_CANCELLED), the connection serving on.</summary>
    [Fact]
    public void KeepsOrCancelsWhatAnEarlyAnswerLeftOnItsWay()
    {
        Platform.RequireLinuxX64();
        bool losing = false;
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, "early"u8.ToArray()),
            parameters: p => p with { InitialMaxStreamDataBidiRemote = 8 << 20, InitialMaxData = 16 << 20 }, early: true)
        {
            Lose = (fromClient, n) => fromClient && Volatile.Read(ref losing) && n % 3 == 0,
        };
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.Equal("early", Get(engine, upstream).BodyText);
            Volatile.Write(ref losing, true);
            byte[] body = UpstreamH2Tests.Pattern(500_000);
            H2Call kept = engine.Send(upstream, "POST", "/kept", body);
            kept.Wait();
            Assert.Equal((0, "early"), (kept.Error, kept.BodyText));
            Until(() => origin.Peers()[0].Ended(4), "the kept request", 60);
            Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(origin.Peers()[0].Request(4).Body));
            H2Call cut = engine.Send(upstream, "POST", "/cut", new byte[7_000_000], borrowed: true);
            cut.Wait();
            Assert.Equal((0, "early"), (cut.Error, cut.BodyText));
            Assert.Equal((ulong)H3Codes.RequestCancelled, origin.Await(e => e.Kind == QuicApi.EventStreamReset && e.A == 8, "RESET_STREAM").B);
            Volatile.Write(ref losing, false);
            Assert.Equal("early", Get(engine, upstream).BodyText);
            Assert.Single(origin.Peers());
        });
    }

    /// <summary>
    /// Sixty connections made at once over a network that loses one datagram in seven, both ways, four requests of up to 6 KB
    /// waiting on each: every one is answered, and soon. As a client connects, its Finished goes with a window of request data
    /// the server cannot acknowledge before it has that Finished: lost twice, it was once held behind that data for good, and
    /// one to three of the sixty stood still until their idle timeout (QuicRecoveryTests' held handshakes: the QUIC core's
    /// probe timeout reaches past the window now).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.5-1#1")]
    public void ShakesHandsThroughLoss()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, request.Body))
        {
            Lose = OneInSeven(1),
        };
        using var client = new H3UpstreamConfig();
        nint[] upstreams = [.. Enumerable.Range(0, 60).Select(_ => client.Upstream(origin.Port, Patient))];
        try
        {
            using var engine = new H2Engine();
            H2Call[] calls = [.. upstreams.SelectMany(u => Enumerable.Range(0, 4).Select(i => engine.Send(u, "POST", $"/{i}", new byte[i * 2000])))];
            for (int i = 0; i < calls.Length; i++)
            {
                H2Call call = calls[i];
                Assert.True(SpinWait.SpinUntil(() => call.Over, 20_000), $"call {i} waits\n{origin.Describe()}");
                Assert.True(call.Error == 0, $"call {i}: {call.Error}\n{origin.Describe()}");
                Assert.Equal(i % 4 * 2000, call.Body.Length);
            }

            origin.AssertNoFailure();
        }
        finally
        {
            foreach (nint upstream in upstreams)
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }

    /// <summary>
    /// (C4g) An answer of 512 KiB whose first packet the network loses, every copy of it, until the client acknowledged 500,000 octets behind it: the
    /// client holds them, as its flow control let them come (RFC 9000 2.2), and tells the answer whole once the first octets came.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2")]
    public void HoldsAnAnswerBehindALostPacket()
    {
        Platform.RequireLinuxX64();
        byte[] body = HttpsServerTests.Pattern(512 * 1024);
        FirstLost? lost = null;
        RawH3Origin? running = null;
        using var origin = new RawH3Origin((peer, request) =>
        {
            lost = new FirstLost(peer.Connection, false, request.Stream, 500_000);
            running!.LoseSent = lost.Judge;
            peer.Answer(request.Stream, body);
        });
        running = origin;
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            Assert.True(body.AsSpan().SequenceEqual(Get(engine, upstream).Body), $"the body differs, {origin.Describe()}");
            Assert.True(lost is { Passed: true, Lost: > 0 }, $"{lost?.Lost} lost, passed: {lost?.Passed}");
        });
    }

    /// <summary>
    /// A network that loses one datagram in seven each way, a generator of its own for each direction: the n-th datagram of a
    /// direction meets the same fate in every run. Footgun: a formula of the count is easily no chance at all - one that
    /// stepped by nearly a multiple of seven lost seven in a row, then none for forty, and a run of lost acknowledgments costs
    /// a probe timeout each, every one twice the last.
    /// </summary>
    /// <param name="seed">The pattern's seed.</param>
    /// <returns>The origin's <see cref="RawH3Origin.Lose"/>.</returns>
    private static Func<bool, int, bool> OneInSeven(int seed)
    {
        Random fromClients = new(seed), toClients = new(seed + 1000);
        return (fromClient, _) => (fromClient ? fromClients : toClients).Next(7) == 0;
    }

    /// <summary>An upstream's times for a network that loses datagrams: a minute for the dial and for each answer. The default
    /// dial, 3 s, ends with the second first flight lost: QUIC's timeouts for it are 1 s, then 2 s more (RFC 9002 6.2.2).</summary>
    /// <param name="o">The options.</param>
    /// <returns>The options with those times.</returns>
    private static UpstreamOptions Patient(UpstreamOptions o) => o with { ConnectTimeoutMs = 60_000, ResponseTimeoutMs = 60_000 };

    /// <summary>
    /// A network that loses one datagram in seven, both ways, handshake included: forty requests of bodies up to 120 KB,
    /// whole and streamed, all answered with their own octets - what was lost sent again from where it lies.
    /// </summary>
    [Fact]
    public void AnswersThroughLoss()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, request.Body))
        {
            Lose = OneInSeven(3),
        };
        Against(origin, upstream =>
        {
            using var engine = new H2Engine();
            using var streams = new StreamEngine(1);
            List<(H2Call Call, byte[] Body)> whole = [];
            List<(StreamCall Call, byte[] Body)> streamed = [];
            for (int i = 0; i < 40; i++)
            {
                byte[] body = UpstreamH2Tests.Pattern(i * 3000);
                if (i % 2 == 0)
                {
                    whole.Add((engine.Send(upstream, "POST", $"/{i}", body, borrowed: i % 4 == 0), body));
                }
                else
                {
                    streamed.Add((streams.Post(upstream, $"/{i}", pull: true, body: body), body));
                }
            }

            foreach ((H2Call call, byte[] body) in whole)
            {
                call.Wait(60_000);
                Assert.True(call.Error == 0, $"{body.Length} octets: {call.Error}\n{origin.Describe()}");
                Assert.Equal(UpstreamH2Tests.Digest(body), UpstreamH2Tests.Digest(call.Body));
            }

            foreach ((StreamCall call, byte[] body) in streamed)
            {
                Assert.True(SpinWait.SpinUntil(() => call.HeadOver, 60_000), $"no head, {body.Length} octets\n{origin.Describe()}");
                Assert.True(call.HeadError == 0, $"{body.Length} octets: head {call.HeadError}\n{origin.Describe()}");
                Assert.Equal(1, call.Stream == 0 ? 1 : call.ReadToEnd(10_000));
                Assert.Equal(UpstreamH2Tests.Digest(body),
                    UpstreamH2Tests.Digest(call.Stream == 0 ? Encoding.Latin1.GetBytes(call.WholeBody ?? "") : call.Body));
            }
        }, Patient);
    }

    /// <summary>
    /// A streamed body nobody reads: what comes waits in the stream's own room, which grows with it up to the stream's
    /// window - here 1 MiB, where HTTP/2's is 64 KiB - and the server is held there while other streams go on; the reader
    /// then takes every octet, the window moving with it. A window of 9,000 octets, below any round number the client waits
    /// for, moves on too.
    /// </summary>
    /// <param name="window">The streams' window.</param>
    [Theory]
    [InlineData(1 << 20)]
    [InlineData(9_000)]
    public void HoldsWhatNobodyReadsUpToItsWindow(int window)
    {
        Platform.RequireLinuxX64();
        const int length = 3 << 20;
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var server = new TestServer(H3ClientTests.Echo, workers: 1, edit: quic.Options());
        using var client = new H3UpstreamConfig(c => c->Params.InitialMaxStreamDataBidiLocal = (ulong)window);
        nint upstream = client.Upstream(server.Port);
        try
        {
            using var streams = new StreamEngine(1);
            StreamCall idle = streams.Post(upstream, $"/?n={length}", pull: true);
            StreamCall paused = streams.Post(upstream, $"/?n={length}", pull: false, push: (_, i) => i == 0 ? 1 : 0);
            idle.WaitHead();
            paused.WaitCalls(1);
            Pause.AtLeast(200);
            Assert.Single(paused.Calls);
            StreamCall reading = streams.Post(upstream, "/?n=300000", pull: true);
            Assert.Equal(1, reading.ReadToEnd(50_000));
            Assert.Equal(1, idle.ReadToEnd(200_000));
            Assert.Equal(UpstreamH2Tests.Digest(HttpsServerTests.Pattern(length)), UpstreamH2Tests.Digest(idle.Body));
            Assert.Equal(0, paused.Resume());
            Assert.Equal(1, paused.WaitEnd());
            Assert.Equal(UpstreamH2Tests.Digest(HttpsServerTests.Pattern(length)), UpstreamH2Tests.Digest(paused.Body));
            StreamCall drained = streams.Post(upstream, $"/?n={length}", pull: true);
            drained.WaitHead();
            Assert.Equal(0, drained.Drain(1000, 1000));
            Assert.Equal(1, drained.WaitEnd());
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>Forty origins from one worker: a connection each, their timers on one heap that grew as they opened, every
    /// request answered; then all of them idle out.</summary>
    [Fact]
    public void KeepsAConnectionPerOriginOnOneWorker()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var server = new TestServer(H3ClientTests.Echo, workers: 1, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        nint[] upstreams = [.. Enumerable.Range(0, 40).Select(_ => client.Upstream(server.Port, o => o with { KeepaliveMs = 300 }))];
        try
        {
            using var engine = new H2Engine();
            for (int round = 0; round < 2; round++)
            {
                H2Call[] calls = [.. upstreams.Select((u, i) => engine.Send(u, "GET", $"/?n={i * 1000}"))];
                for (int i = 0; i < calls.Length; i++)
                {
                    calls[i].Wait();
                    Assert.Equal((0, i * 1000), (calls[i].Error, calls[i].Body.Length));
                }

                Pause.AtLeast(500);
            }
        }
        finally
        {
            foreach (nint upstream in upstreams)
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }

    /// <summary>
    /// Phase G's proxy with HTTP/3 behind it: a server of one worker forwards the requests that came over TCP to an HTTP/3
    /// upstream on that worker (httpasm_exchange_send) while it answers others over HTTP/3 itself - the server's QUIC timers
    /// and the upstream's in one wait. Thirty of each at once, every one answered with its own. (A request that itself came
    /// over HTTP/3 is not forwarded: httpasm_exchange_send refuses it, -EOPNOTSUPP, whatever the upstream speaks.)
    /// </summary>
    [Fact]
    public void ForwardsToHttp3OnAWorkerThatServesIt()
    {
        Platform.RequireLinuxX64();
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        using var behind = new TestServer(H3ClientTests.Echo, workers: 1, edit: quic.Options());
        using var client = new H3UpstreamConfig();
        using var forwarder = new Forwarder([behind.Port], o =>
        {
            o.Members->Flags = UpstreamAbi.MemberH3;
            return o with { Quic = client.Config, TlsOptions = client.Options };
        });
        using var front = new TestServer(x =>
        {
            if (x.Version < 20)
            {
                forwarder.Handle(x);
            }
            else
            {
                H3ClientTests.Echo(x);
            }
        }, workers: 1, edit: quic.Options());
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(front.Port) };
        var options = new UpstreamOptions { Members = &member, MemberCount = 1 };
        int error = 0;
        nint plain = Native.UpstreamCreate(&options, &error);
        nint direct = client.Upstream(front.Port);
        try
        {
            using var engine = new H2Engine();
            H2Call[] forwarded = [.. Enumerable.Range(0, 30).Select(i => engine.Send(plain, "GET", $"/?n={i * 1000}"))];
            H2Call[] served = [.. Enumerable.Range(0, 30).Select(i => engine.Send(direct, "GET", $"/?n={i * 1000}"))];
            for (int i = 0; i < 30; i++)
            {
                forwarded[i].Wait();
                served[i].Wait();
                Assert.Equal((0, 200, i * 1000), (forwarded[i].Error, forwarded[i].Status, forwarded[i].Body.Length));
                Assert.Equal((0, 200, i * 1000), (served[i].Error, served[i].Status, served[i].Body.Length));
                Assert.Equal("30", forwarded[i].Field("x-version"));                    // what the server behind saw
            }
        }
        finally
        {
            Native.UpstreamDestroy(plain);
            Native.UpstreamDestroy(direct);
        }
    }
}
