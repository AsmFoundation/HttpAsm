using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3a step 4) HTTP/2 over TLS to upstream members, its protocol chosen by ALPN (RFC 9113 3.2, RFC 7301):
/// a member marked HTTPASM_UPSTREAM_MEMBER_TLS speaks what the server chose when the configuration offers h2 - .NET's
/// RequestVersionOrLower with 2.0 - and one marked TLS with H2C speaks HTTP/2 alone (RequestVersionExact 2.0). Proven
/// against the library's own HTTPS server (h2 chosen, and the downgrade) and a raw origin over TLS (<see cref="RawH2Origin"/> with <see cref="TlsBridge"/>: the library's own server
/// engine, the frames written by the test): HTTP/2 when h2 is chosen, one handshake for the requests that came during
/// it, answers whole and streamed and a body sent; the downgrade when http/1.1 is chosen (the first request on that
/// connection, the others on their own, the member marked HTTP/1.1 on the worker so the next ones take the idle
/// connections); a member requiring HTTP/2 refused by such a server, its requests failed, none sent again; an
/// HTTP/1.1-dialled connection adopted when its server chooses h2; the server's KeyUpdate followed mid-connection; its
/// close_notify ending the connection; a record that does not open failing it with the TLS failure's code; and create's
/// rules for the new member. (C5) A dial that hangs ending five seconds after the request that began it left it. (Step 5) The registry's rows these prove: HTTP/2 over TLS only by ALPN (RFC 9113 3.3), and
/// the server name sent on such a connection (9.2).
/// Heap=checked: CI runs the class again under glibc's checked allocator (tests/run-linux.sh's run_heap).
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe class UpstreamH2TlsTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EPROTO.</summary>
    private const int Eproto = -71;

    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>Each protocol list as an engine's configuration points at it, kept for the process's life: a server
    /// configuration reads its list by pointer for as long as its connection runs, and the bridges end on their own
    /// threads (a few lists in all).</summary>
    private static readonly ConcurrentDictionary<string, NativeOctets> Lists = new();

    /// <summary>
    /// create takes a member requiring HTTP/2 over TLS (TLS with H2C) only with a configuration that offers h2 - one
    /// offering http/1.1 alone could never use it (-EINVAL), and none at all is a TLS member's usual refusal - and a TLS
    /// member with h2 offered, alone or beside http/1.1.
    /// </summary>
    [Fact]
    public void TakesHttp2OverTlsOnlyWithH2Offered()
    {
        Platform.RequireLinuxX64();
        using var http11 = new HttpsClientConfig(["http/1.1"]);
        using var h2 = new HttpsClientConfig(["h2"]);
        using var both = new HttpsClientConfig(["h2", "http/1.1"]);
        const uint TlsH2 = UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c;
        Assert.Equal(Einval, Create(TlsH2, http11.Pointer));
        Assert.Equal(Einval, Create(TlsH2, null));
        Assert.Equal(0, Create(TlsH2, h2.Pointer));
        Assert.Equal(0, Create(TlsH2, both.Pointer));
        Assert.Equal(0, Create(UpstreamAbi.MemberTls, h2.Pointer));
        Assert.Equal(0, Create(UpstreamAbi.MemberTls, both.Pointer));
    }

    /// <summary>
    /// A server that chooses h2 is spoken to in HTTP/2 - by a TLS member whose configuration offers h2 beside
    /// http/1.1, and by one requiring HTTP/2 over TLS - and the three requests posted at once wait for the one handshake
    /// the first began: one connection, each request a stream on it, its :scheme "https" (C3c: step 4 sent "http",
    /// which Kestrel resets as not its transport's).
    /// </summary>
    /// <param name="requireH2">The member is TLS with H2C (HTTP/2 alone), else TLS (the server's choice).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9113-3.3-2")]
    public void SpeaksHttp2WhenTheServerChoosesH2(bool requireH2)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"h2 {request.Pseudo(":scheme")} {request.Pseudo(":path")}"));
            }
        }, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(requireH2 ? ["h2"] : ["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, requireH2 ? UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c : UpstreamAbi.MemberTls,
            config.Pointer);
        try
        {
            H2Call[] calls = [engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b"), engine.Send(upstream, "GET", "/c")];
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal(0, call.Error);
            }

            Assert.Equal(["h2 https /a", "h2 https /b", "h2 https /c"], calls.Select(c => c.BodyText));
            Assert.Equal(1, origin.Connections);
            Assert.Equal(["h2"], origin.Protocols);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3b) An upload with Expect: 100-continue over TLS: the HEADERS alone until the origin's 100 - no DATA for 200 ms,
    /// the window 30 s -, then the pieces as DATA frames sealed into records, on_sent's pieceless call first and each
    /// piece back in order, the body arriving whole.
    /// </summary>
    [Fact]
    public void UploadsWithAnExpectationOverTls()
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(150_000);
        bool quiet = false;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            quiet = peer.NoDataFor(200);
            peer.SendHeaders(stream, false, (":status", "100"));
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{UpstreamH2Tests.Digest(request.Body)}"));
            peer.WaitForClose();
        }, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer, change: o => o with { ExpectTimeoutMs = 30_000 });
        try
        {
            StreamCall call = streams.PostUpload(upstream, "/up", body.Length, expect: true);
            Assert.Equal(0, call.Send(body.AsSpan(0, 100_000)));
            Assert.Equal(0, call.Send(body.AsSpan(100_000), last: true));
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.Equal(200, call.Status);
            string answer = call.Stream == 0 ? call.WholeBody! : ReadAnswer(call);
            Assert.Equal($"{body.Length}|{UpstreamH2Tests.Digest(body)}", answer);
            call.WaitSent(3);
            Assert.Equal([(-1, 0), (0, 0), (1, 0)], call.SentPieces);
            Assert.True(quiet, "content came before the 100");
            Assert.Equal(["h2"], origin.Protocols);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }

        // A pulled answer whose body came after its head (over TLS often in a record of its own): read to its end.
        static string ReadAnswer(StreamCall call)
        {
            Assert.Equal(1, call.ReadToEnd(65536));
            return Encoding.ASCII.GetString(call.Body);
        }
    }

    /// <summary>
    /// (C3a step 5, RFC 9113 9.2) A connection that speaks HTTP/2 over TLS sends the server name its upstream's TLS
    /// options give (server_name, RFC 6066 3): the origin's engine hears "h2.example" in the hello of the connection that
    /// then carries the request as HTTP/2 - the name a client must send when its server is named by a domain name. (The
    /// handler gives an https origin's host here when it is a name, and none for an address.)
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.2-2#2")]
    public void SendsTheServerNameItIsGiven()
    {
        Platform.RequireLinuxX64();
        string? heard = null;
        using var origin = new RawH2Origin((peer, _) =>
        {
            heard = peer.Tls!.ServerName;                           // what the hello carried, read at the handshake's end
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, "named"u8.ToArray());
            }
        }, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        byte[] name = "h2.example"u8.ToArray();
        fixed (byte* text = name)
        {
            // The upstream reads its options by pointer at each dial: this frame's locals outlive the upstream, which
            // the finally below destroys before the fixed block ends.
            var options = new TlsClientOptions { ServerName = text, ServerNameLength = (nuint)name.Length };
            using var engine = new H2Engine();
            nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer, options: &options);
            try
            {
                H2Call call = engine.Send(upstream, "GET", "/named");
                call.Wait();
                Assert.Equal(0, call.Error);
                Assert.Equal("named", call.BodyText);
                Assert.Equal(["h2"], origin.Protocols);
                Assert.Equal("h2.example", heard);
                origin.AssertNoFailures();
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }
    }

    /// <summary>
    /// The library's own HTTPS server as the origin: offering h2 and http/1.1 it chooses h2, and the TLS member's requests
    /// arrive as HTTP/2 (the request's version 20); offering http/1.1 alone it chooses that, and they arrive as HTTP/1.1
    /// (11) - the downgrade, end to end.
    /// </summary>
    /// <param name="serverProtocols">The server's protocols over ALPN, comma-separated, in its order.</param>
    /// <param name="version">The version the requests arrive with.</param>
    [Theory]
    [InlineData("h2,http/1.1", 20)]
    [InlineData("http/1.1", 11)]
    public void SpeaksToTheLibrarysOwnHttpsServer(string serverProtocols, int version)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig tls = HttpsServerTests.Config(protocols: serverProtocols.Split(','));
        using var server = new TestServer(x => x.Respond(200, $"{x.Version} {x.Target}"), workers: 1, tls: tls);
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(server.Port, UpstreamAbi.MemberTls, config.Pointer);
        try
        {
            H2Call[] calls = [engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b")];
            foreach (H2Call call in calls)
            {
                call.Wait();
                Assert.Equal(0, call.Error);
            }

            Assert.Equal([$"{version} /a", $"{version} /b"], calls.Select(c => c.BodyText));
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// Bodies both ways over TLS: a request's content of 1 MiB goes within the server's windows, sealed into records
    /// as the socket takes them, and arrives whole; an answer of 300,000 octets streams to a pulled reader, read by
    /// read, whole and in order.
    /// </summary>
    [Fact]
    public void CarriesBodiesBothWaysOverTls()
    {
        Platform.RequireLinuxX64();
        byte[] upload = UpstreamH2Tests.Pattern(1 << 20);
        byte[] answer = UpstreamH2Tests.Pattern(300_000);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                byte[] body = request.Pseudo(":path") == "/upload"
                    ? Encoding.Latin1.GetBytes($"{request.Body.Length}|{UpstreamH2Tests.Digest(request.Body)}")
                    : answer;
                peer.Respond(request.Stream, 200, body);
            }
        }, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call sent = engine.Send(upstream, "POST", "/upload", upload);
            sent.Wait();
            Assert.Equal(0, sent.Error);
            Assert.Equal($"{upload.Length}|{UpstreamH2Tests.Digest(upload)}", sent.BodyText);
            StreamCall streamed = streams.Post(upstream, "/answer", pull: true);
            Assert.Equal(1, streamed.ReadToEnd(16_384));
            Assert.Equal(UpstreamH2Tests.Digest(answer), UpstreamH2Tests.Digest(streamed.Body));
            Assert.All(origin.Protocols, p => Assert.Equal("h2", p));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that chooses http/1.1 while h2 was offered: the TLS member's first connection, dialled for HTTP/2 with
    /// three requests waiting on it, carries the first of them as HTTP/1.1 and the other two dial their own; every one
    /// is answered over HTTP/1.1. The two waited for the first handshake's protocol: the origin holds that handshake
    /// 300 ms, and their connections come no sooner (before step 4 each request dialled at once). The member is then
    /// marked HTTP/1.1 on the worker: three more requests go the HTTP/1.1 way at once and take the three idle
    /// connections - no fourth handshake, as there would be without the mark.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-3.3-2")]
    public void DowngradesWhenTheServerChoosesHttp11()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) => ServeHttp11(peer, index), tls: index =>
        {
            if (index == 1)
            {
                Pause.AtLeast(300);                                 // the first handshake held: the others wait for it
            }

            return Engine("http/1.1");
        });
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer);
        try
        {
            H2Call[] first = [engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b"), engine.Send(upstream, "GET", "/c")];
            foreach (H2Call call in first)
            {
                call.Wait();
                Assert.Equal(0, call.Error);
            }

            Assert.Equal(["h1 /a", "h1 /b", "h1 /c"], first.Select(c => c.BodyText));
            Assert.Equal(3, origin.Connections);
            long held = Math.Min(origin.AcceptedAt[2], origin.AcceptedAt[3]) - origin.AcceptedAt[1];
            Assert.True(held >= 250, $"the other requests dialled {held} ms after the first: they did not wait for its protocol");
            H2Call[] next = [engine.Send(upstream, "GET", "/d"), engine.Send(upstream, "GET", "/e"), engine.Send(upstream, "GET", "/f")];
            foreach (H2Call call in next)
            {
                call.Wait();
                Assert.Equal(0, call.Error);
            }

            Assert.Equal(3, origin.Connections);                    // the idle ones, the member marked HTTP/1.1
            Assert.All(origin.Protocols, p => Assert.Equal("http/1.1", p));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) A TLS member that may have one connection. Where the server chose h2 and sent the connection away with an answer on it, the next request has another at once; where it speaks http/1.1, whose connection takes the
    /// next request behind its answer, that one waits for it.
    /// </summary>
    /// <param name="chosen">The protocol that the server chose.</param>
    /// <param name="offered">Whether it was offered h2.</param>
    [Theory]
    [InlineData("h2", true)]
    [InlineData("http/1.1", true)]
    [InlineData("http/1.1", false)]
    public void WaitsAtItsLimitWhereAConnectionTakesTheNextRequest(string chosen, bool offered)
    {
        Platform.RequireLinuxX64();
        using var held = new UpstreamH2Tests.Holds();
        using var origin = new RawH2Origin((peer, index) =>
        {
            if (chosen == "h2")
            {
                int came = 0;
                UpstreamH2Tests.ServeSentAway(peer, index, held, sentAway: true, "", ref came);
                return;
            }

            try
            {
                while (true)
                {
                    string path = peer.ReadHttp11Head().Split(' ', 3)[1];
                    if (path == "/held")
                    {
                        held.Hold(path, index);
                    }

                    string body = $"{index} {path}";
                    peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
                }
            }
            catch (IOException)
            {
                // the client closed
            }
        }, tls: _ => Engine(chosen));
        using var config = new HttpsClientConfig(offered ? ["h2", "http/1.1"] : ["http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer, change: o => o with { MaxConnections = 1 });
        try
        {
            H2Call one = engine.Send(upstream, "GET", "/held");
            Assert.Equal(1, held.Arrived("/held"));
            H2Call two = engine.Send(upstream, "GET", "/2");
            if (chosen == "h2")
            {
                two.Wait();
                Assert.Equal((0, "2 /2", -1), (two.Error, two.BodyText, one.Status));
            }
            else
            {
                Pause.AtLeast(400);                                 // (longer than a waiting request's own look, a quarter of a second)
                Assert.Equal((-1, 1), (two.Status, origin.Connections));
            }

            held.Release("/held");
            one.Wait();
            two.Wait();
            Assert.Equal((0, "1 /held", 0, chosen == "h2" ? "2 /2" : "1 /2"), (one.Error, one.BodyText, two.Error, two.BodyText));
            Assert.Equal(chosen == "h2" ? 2 : 1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) What holds a place under the limit is a connection that takes requests, whatever its server speaks since. The first connection chose h2 and was sent away with an answer on it, as by a server that another without HTTP/2
    /// replaces; the next three choose http/1.1, and each is over behind its answer: every request has one at once, though the member may have one connection and the first answer lasts. And once that connection is gone too, the limit holds
    /// as it did: one more request waits for the connection that there is.
    /// </summary>
    [Fact]
    public void CountsNoConnectionThatWasSentAwayWhateverItsServerSpeaksSince()
    {
        Platform.RequireLinuxX64();
        using var held = new UpstreamH2Tests.Holds();
        using var origin = new RawH2Origin((peer, index) =>
        {
            if (index == 1)
            {
                int came = 0;
                UpstreamH2Tests.ServeSentAway(peer, index, held, sentAway: true, "", ref came);
                return;
            }

            try
            {
                do
                {
                    string path = peer.ReadHttp11Head().Split(' ', 3)[1];
                    if (path.StartsWith("/held", StringComparison.Ordinal))
                    {
                        held.Hold(path, index);
                    }

                    string body = $"{index} {path}";
                    peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\n{(index < 5 ? "Connection: close\r\n" : "")}Content-Length: {body.Length}\r\n\r\n{body}"));
                }
                while (index >= 5);
            }
            catch (IOException)
            {
                // the client closed
            }
        }, tls: index => Engine(index == 1 ? "h2" : "http/1.1"));
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer, change: o => o with { MaxConnections = 1 });
        try
        {
            H2Call one = engine.Send(upstream, "GET", "/held");
            Assert.Equal(1, held.Arrived("/held"));
            for (int i = 2; i <= 4; i++)
            {
                H2Call next = engine.Send(upstream, "GET", $"/{i}");
                next.Wait();
                Assert.Equal((0, $"{i} /{i}"), (next.Error, next.BodyText));
            }

            Assert.Equal(-1, one.Status);                           // (what held it lets go after ten seconds: a request that had waited for its end would have come behind it)
            held.Release("/held");
            one.Wait();
            Assert.Equal((0, "1 /held"), (one.Error, one.BodyText));
            H2Call five = engine.Send(upstream, "GET", "/held/5");
            Assert.Equal(5, held.Arrived("/held/5"));
            H2Call six = engine.Send(upstream, "GET", "/6");
            Pause.AtLeast(400);                                     // (longer than a waiting request's own look, a quarter of a second)
            Assert.Equal((-1, 5), (six.Status, origin.Connections));
            held.Release("/held/5");
            five.Wait();
            six.Wait();
            Assert.Equal((0, "5 /held/5", 0, "5 /6"), (five.Error, five.BodyText, six.Error, six.BodyText));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A member requiring HTTP/2 over TLS whose server chooses http/1.1: the connection fails with both requests that
    /// waited for its handshake, -EPROTO each, and neither goes again - the next connection would meet the same server.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-3.3-2")]
    public void FailsAMemberRequiringHttp2WhenTheServerChoosesHttp11()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) => ServeHttp11(peer, index), tls: _ => Engine("http/1.1"));
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call a, b;
            using (engine.Gather())                                 // (both wait for the one handshake, however slow this thread is)
            {
                a = engine.Send(upstream, "GET", "/a");
                b = engine.Send(upstream, "GET", "/b");
            }

            a.Wait();
            b.Wait();
            Assert.Equal((Eproto, Eproto), (a.Error, b.Error));
            Assert.Equal(1, origin.Connections);
            // The client refuses right after its Finished, before the origin's thread has recorded its own handshake's
            // end (the suite's io_uring run met that order, 2026-12-19, as UpstreamTlsTests' did): wait for the record.
            Assert.True(SpinWait.SpinUntil(() => !origin.Protocols.IsEmpty, 10_000), "the origin's handshake never ended");
            Assert.Equal(["http/1.1"], origin.Protocols);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A connection dialled the HTTP/1.1 way - its member marked HTTP/1.1 by a first server's choice - whose server
    /// chooses h2 is adopted: it speaks HTTP/2, its request a stream on it, and the mark goes, so the member's next
    /// request is a stream on it too. The origin's first connection takes http/1.1, its later ones h2.
    /// </summary>
    [Fact]
    public void AdoptsAnHttp11DialWhoseServerChoosesH2()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) =>
        {
            if (index == 1)
            {
                ServeHttp11(peer, index);
                return;
            }

            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"h2 {request.Pseudo(":path")}"));
            }
        }, tls: index => Engine(index == 1 ? "http/1.1" : "h2"));
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer);
        try
        {
            H2Call a = engine.Send(upstream, "GET", "/a");          // downgraded: the member marked HTTP/1.1
            a.Wait();
            Assert.Equal("h1 /a", a.BodyText);
            H2Call b, c;
            using (engine.Gather())                                 // (together: a thread that stops between the two finds /b answered, and its connection idle again, for /c)
            {
                b = engine.Send(upstream, "GET", "/b");             // the idle HTTP/1.1 connection
                c = engine.Send(upstream, "GET", "/c");             // a dial of its own, the HTTP/1.1 way: h2 chosen
            }

            b.Wait();
            c.Wait();
            Assert.Equal(("h1 /b", "h2 /c"), (b.BodyText, c.BodyText));
            H2Call d = engine.Send(upstream, "GET", "/d");          // the mark gone: a stream on the adopted connection
            d.Wait();
            Assert.Equal("h2 /d", d.BodyText);
            Assert.Equal(2, origin.Connections);
            Assert.Equal(["http/1.1", "h2"], origin.Protocols);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The server's KeyUpdate asking for ours, mid-connection (RFC 9846 4.6.3): the client opens the answer sealed under
    /// the server's next key and sends its next request under its own next key, which the server opens - both requests
    /// answered on the one HTTP/2 connection.
    /// </summary>
    [Fact]
    public void FollowsTheServersKeyUpdate()
    {
        Platform.RequireLinuxX64();
        int updated = int.MinValue;                                 // KeyUpdate's answer (the bridge's thread)
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request first = peer.Next();
            peer.Tls!.Run(p => Interlocked.Exchange(ref updated, p.Tls.KeyUpdate(request: true)));
            peer.Respond(first.Stream, 200, "one"u8.ToArray());     // under the server's next key
            H2Request second = peer.Next();                         // under the client's next key
            peer.Respond(second.Stream, 200, "two"u8.ToArray());
            peer.WaitForClose();
        }, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call one = engine.Send(upstream, "GET", "/1");
            one.Wait();
            H2Call two = engine.Send(upstream, "GET", "/2");
            two.Wait();
            Assert.Equal(("one", "two"), (one.BodyText, two.BodyText));
            Assert.Equal(0, Volatile.Read(ref updated));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The server's close_notify ends the HTTP/2 connection (nothing open on it then): the next request dials anew and
    /// is answered on the second connection.
    /// </summary>
    [Fact]
    public void EndsTheConnectionAtTheServersCloseNotify()
    {
        Platform.RequireLinuxX64();
        var notified = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{index}"));
            if (index == 1)
            {
                peer.Sync();                                        // the answer taken before the close
                peer.Tls!.Run(p => p.CloseNotify());
                notified.Set();
            }

            peer.WaitForClose();
        }, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/1");
            first.Wait();
            Assert.Equal("1", first.BodyText);
            Assert.True(notified.Wait(10_000, TestContext.Current.CancellationToken), "the origin sent no close_notify");
            // Whether the client read the close_notify before this request or after it went on the first connection, it
            // is answered on the second: a GET with no head yet goes again when the connection that answered before ends.
            H2Call second = engine.Send(upstream, "GET", "/2");
            second.Wait();
            Assert.Equal(0, second.Error);
            Assert.Equal("2", second.BodyText);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A record that does not open, mid-connection - application data whose tag the client's engine refuses - fails the
    /// HTTP/2 connection with the TLS failure's own code (its alert sent first), not as a close: the request waiting on
    /// it hears that code.
    /// </summary>
    [Fact]
    public void FailsTheConnectionAtARecordThatDoesNotOpen()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.Next();
            // An application_data record of TLS 1.3's shape whose 32 octets open under no key (RFC 9846 5.2).
            byte[] forged = [0x17, 0x03, 0x03, 0x00, 0x20, .. Enumerable.Repeat((byte)0xA5, 32)];
            peer.Tls!.Run(p => p.Raw(forged));
            peer.WaitForClose();
        }, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/forged");
            call.Wait();
            Assert.True(call.Error < 0 && call.Error != -104, $"done() heard {call.Error}: not the TLS failure's code");
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request body larger than every buffer between the client and a server that has not read yet - 32 MiB, the
    /// origin's windows open to 2^31 - 1, its TLS socket's receive buffer 64 KiB, its peer reading nothing for 500 ms -
    /// fills the client's socket: its sealed records wait in its engine (UH2F_TLS_OUT: it asks for OUT), and once the
    /// origin reads they all go, the body whole.
    /// </summary>
    [Fact]
    public void SendsABodyThroughAFullSocketOverTls()
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(32 << 20);
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));                       // SETTINGS_INITIAL_WINDOW_SIZE: the stream's wide open
            peer.AutoGrant = false;                                 // (the windows need nothing back)
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);  // the connection's too
            Pause.AtLeast(500);                                     // nothing read: every buffer fills meanwhile
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Body.Length}|{UpstreamH2Tests.Digest(request.Body)}"));
            peer.WaitForClose();
        }, receiveBuffer: 64 * 1024, tls: _ => Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer);
        try
        {
            H2Call call = engine.Send(upstream, "POST", "/big", body);
            call.Wait(60_000);
            Assert.Equal(0, call.Error);
            Assert.Equal($"{body.Length}|{UpstreamH2Tests.Digest(body)}", call.BodyText);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A request cancelled while the connection it waits on still shakes hands (the origin holds that handshake 300 ms)
    /// leaves the queue empty: when the server then chooses http/1.1 the downgrade has nothing to carry and the
    /// connection closes - the origin sees it end with no request - and the member is marked all the same, so the next
    /// request dials the HTTP/1.1 way and is answered.
    /// </summary>
    [Fact]
    public void ClosesADowngradedConnectionWithNothingLeftToCarry()
    {
        Platform.RequireLinuxX64();
        var endedEmpty = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            if (index == 1)
            {
                try
                {
                    peer.ReadHttp11Head();
                }
                catch (IOException)
                {
                    endedEmpty.Set();                               // closed with nothing to carry
                    return;
                }

                throw new InvalidOperationException("the cancelled request came all the same");
            }

            ServeHttp11(peer, index);
        }, tls: index =>
        {
            if (index == 1)
            {
                Pause.AtLeast(300);                                 // the handshake held: the cancel comes during it
            }

            return Engine("http/1.1");
        });
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer);
        try
        {
            H2Call a = engine.Send(upstream, "GET", "/a");
            Assert.Equal(0, engine.Cancel(a));
            a.Wait();
            Assert.Equal(-125, a.Error);                            // -ECANCELED
            Assert.True(endedEmpty.Wait(10_000, TestContext.Current.CancellationToken), "the first connection did not close empty");
            H2Call b = engine.Send(upstream, "GET", "/b");
            b.Wait();
            Assert.Equal("h1 /b", b.BodyText);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An HTTP/1.1 dial adopted while its member's list holds an HTTP/2 connection already goes last on the list. With
    /// HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS and a limit of one stream: the first request holds the first connection
    /// (h2); the second dials another for HTTP/2, whose server chooses http/1.1 - downgraded, the member marked, its
    /// answer held -; the third, the member marked and no HTTP/1.1 connection idle, dials the HTTP/1.1 way, and its server
    /// chooses h2: adopted behind the first, answered as a stream there; the fourth, the mark gone, is a stream too.
    /// </summary>
    [Fact]
    public void AdoptsAConnectionBehindAnotherOnTheList()
    {
        Platform.RequireLinuxX64();
        var release = new ManualResetEventSlim();
        var limitKnown = new ManualResetEventSlim();
        var heldHttp11 = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            if (index == 2)
            {
                string head = peer.ReadHttp11Head();                // the second request, as HTTP/1.1: held
                heldHttp11.Set();
                release.Wait(10_000);
                string body = "h1 " + head.Split(' ', 3)[1];
                peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
                ServeHttp11(peer, index);
                return;
            }

            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            if (index == 1)
            {
                peer.Sync();                                        // the client knows the limit
                limitKnown.Set();
            }

            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/a")
                {
                    release.Wait(10_000);                           // the first connection full until released
                }

                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"h2#{index} {request.Pseudo(":path")}"));
            }
        }, tls: index => Engine(index == 2 ? "http/1.1" : "h2"));
        using var config = new HttpsClientConfig(["h2", "http/1.1"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls, config.Pointer, UpstreamAbi.MultipleHttp2Connections);
        try
        {
            H2Call a = engine.Send(upstream, "GET", "/a");
            Assert.True(limitKnown.Wait(10_000, TestContext.Current.CancellationToken), "the first connection never synced");
            H2Call b = engine.Send(upstream, "GET", "/b");
            Assert.True(heldHttp11.Wait(10_000, TestContext.Current.CancellationToken), "the second request never came as HTTP/1.1");
            H2Call c = engine.Send(upstream, "GET", "/c");
            c.Wait();
            Assert.Equal("h2#3 /c", c.BodyText);
            release.Set();
            a.Wait();
            b.Wait();
            Assert.Equal(("h2#1 /a", "h1 /b"), (a.BodyText, b.BodyText));
            H2Call d = engine.Send(upstream, "GET", "/d");
            d.Wait();
            Assert.StartsWith("h2#", d.BodyText);
            Assert.Equal(3, origin.Connections);
            Assert.Equal(["h2", "http/1.1", "h2"], origin.Protocols);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C4d) A connection more whose handshake fails - its server speaks none of the member's protocols - is dialled once for each
    /// request past the first one's only stream, not again and again while they wait there; and each is answered on the first, in
    /// the order they came.
    /// </summary>
    [Fact]
    public void DialsOneMoreOnceForEachRequest()
    {
        Platform.RequireLinuxX64();
        using var release = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/held")
                {
                    release.Wait(10_000);
                }

                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(request.Pseudo(":path")));
            }
        }, tls: index => Engine(index == 1 ? "h2" : "http/1.1"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer, UpstreamAbi.MultipleHttp2Connections);
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.Equal("/warm", warm.BodyText);
            var calls = new List<H2Call> { engine.Send(upstream, "GET", "/held") };
            for (int i = 0; i < 3; i++)
            {
                calls.Add(engine.Send(upstream, "GET", $"/{i}"));

                // Its dial over before the next comes, which else shares it: the origin has refused the handshake, and the client
                // had the time to hear so.
                int refused = i + 1;
                Assert.True(SpinWait.SpinUntil(() => origin.Protocols.Count(p => p == "(failed)") == refused, 10_000), $"handshake {refused} was not refused");
                Pause.AtLeast(100);
            }

            Pause.AtLeast(200);
            Assert.Equal(4, origin.Connections);
            Assert.All(calls, call => Assert.Equal(-1, call.Status));
            release.Set();
            Assert.All(calls, call => call.Wait());
            Assert.Equal(["/held", "/0", "/1", "/2"], calls.Select(call => call.BodyText));
            Assert.Equal(4, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) A dial that hangs - its server takes the connection and says nothing to TLS's hello - goes on for five seconds once the request that began it was
    /// cancelled, as .NET's handler lets such an attempt, and then ends, in a window of a minute. Who came to wait on it meanwhile hears nothing of that and is
    /// answered over the next connection, one for all of them; with nobody waiting none is dialled, until a request comes. The member does not rest, as it would
    /// after a dial that failed: the next one begins at once without HTTPASM_UPSTREAM_FAIL_FAST too. (Until 2026-12-25 it went on to the end of its window, and
    /// where a program sets none, as HttpAsmHandler's default is, every request to that server waited on it for good.)
    /// </summary>
    /// <param name="others">Two more requests wait on the dial when its first is cancelled.</param>
    /// <param name="failFast">With HTTPASM_UPSTREAM_FAIL_FAST.</param>
    [Theory]
    [InlineData(true, true)]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public void GivesUpADialItsFirstRequestLeft(bool others, bool failFast)
    {
        Platform.RequireLinuxX64();
        var clock = Stopwatch.StartNew();
        long ended = 0;
        using RawH2Origin origin = Echoing();
        using var wire = new ScriptedProxy(hop =>
        {
            if (hop.Number > 1)
            {
                hop.Relay(origin.Port);
                return;
            }

            hop.Socket.ReceiveTimeout = 0;                          // (silent for as long as it takes the client to go)
            hop.ReadToEnd();
            Volatile.Write(ref ended, clock.ElapsedMilliseconds);
        });
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(wire.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer,
            change: o => o with { ConnectTimeoutMs = 60_000, Flags = failFast ? UpstreamAbi.FailFast : 0 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            H2Call[] waiting = others ? [engine.Send(upstream, "GET", "/second"), engine.Send(upstream, "GET", "/third")] : [];
            Assert.True(SpinWait.SpinUntil(() => wire.Connections == 1, 10_000), "the dial never came");
            Pause.AtLeast(50);
            long left = clock.ElapsedMilliseconds;
            Assert.Equal(0, engine.Cancel(first));
            first.Wait();
            Assert.Equal(Ecanceled, first.Error);
            foreach (H2Call call in waiting)
            {
                call.Wait();
            }

            Assert.Equal(others ? [(0, "/second"), (0, "/third")] : [], waiting.Select(c => (c.Error, c.BodyText)));
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref ended) != 0, 15_000), "the dial went on");
            Assert.InRange(Volatile.Read(ref ended) - left, 4_900, 12_000);
            Assert.Equal(others ? 2 : 1, wire.Connections);
            H2Call next = engine.Send(upstream, "GET", "/next");
            next.Wait();
            Assert.Equal((0, "/next"), (next.Error, next.BodyText));
            Assert.Equal(2, wire.Connections);
            origin.AssertNoFailures();
            wire.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) What ends no dial: the cancel of a request that only came to wait on it, however long its server is silent, for the one that began it waits still; and the
    /// cancel of that one, when the server speaks within the five seconds: who waits is answered over it.
    /// </summary>
    /// <param name="first">The request that began the dial is the one cancelled.</param>
    /// <param name="silentMs">How long after it the server says nothing.</param>
    [Theory]
    [InlineData(false, 6_000)]
    [InlineData(true, 2_000)]
    [InlineData(true, 3_500)]
    public void KeepsADialThatMayServeYet(bool first, int silentMs)
    {
        Platform.RequireLinuxX64();
        using RawH2Origin origin = Echoing();
        using var speaks = new ManualResetEventSlim();
        using var wire = new ScriptedProxy(hop =>
        {
            speaks.Wait(20_000);
            hop.Relay(origin.Port);
        });
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(wire.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer, change: o => o with { ConnectTimeoutMs = 60_000 });
        try
        {
            H2Call[] calls = [engine.Send(upstream, "GET", "/0"), engine.Send(upstream, "GET", "/1")];
            Assert.True(SpinWait.SpinUntil(() => wire.Connections == 1, 10_000), "the dial never came");
            Pause.AtLeast(50);
            H2Call cancelled = calls[first ? 0 : 1], stays = calls[first ? 1 : 0];
            Assert.Equal(0, engine.Cancel(cancelled));
            cancelled.Wait();
            Assert.Equal(Ecanceled, cancelled.Error);
            Pause.AtLeast(silentMs);
            Assert.Equal(-1, stays.Status);
            speaks.Set();
            stays.Wait();
            Assert.Equal((0, first ? "/1" : "/0"), (stays.Error, stays.BodyText));
            Assert.Equal(1, wire.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) A dial's own window, where it ends before the five seconds, is its member's failure as ever: the request that waits hears it, though the one that began the
    /// dial was cancelled.
    /// </summary>
    [Fact]
    public void FailsALeftDialAtItsOwnWindow()
    {
        Platform.RequireLinuxX64();
        using var wire = new ScriptedProxy(hop =>
        {
            hop.Socket.ReceiveTimeout = 0;
            hop.ReadToEnd();
        });
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(wire.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer, change: o => o with { ConnectTimeoutMs = 1_000 });
        try
        {
            var clock = Stopwatch.StartNew();
            H2Call first = engine.Send(upstream, "GET", "/first"), second = engine.Send(upstream, "GET", "/second");
            Assert.True(SpinWait.SpinUntil(() => wire.Connections == 1, 10_000), "the dial never came");
            Assert.Equal(0, engine.Cancel(first));
            first.Wait();
            second.Wait();
            Assert.Equal((Ecanceled, DialError.Of(Etimedout)), (first.Error, second.Error));
            Assert.InRange(clock.ElapsedMilliseconds, 990, 4_500);
            Assert.Equal(1, wire.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C5) One connection more (HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS) that hangs, and whose request the first one takes when a stream ends there: it is given
    /// up as one whose request was cancelled, five seconds later. (.NET's handler: "Request served by another connection".) Else none more would ever be dialled.
    /// </summary>
    [Fact]
    public void GivesUpADialWhoseRequestWasServedElsewhere()
    {
        Platform.RequireLinuxX64();
        var clock = Stopwatch.StartNew();
        long ended = 0;
        using var release = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/held")
                {
                    release.Wait(10_000);
                }

                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(request.Pseudo(":path")));
            }
        }, tls: _ => Engine("h2"));
        using var wire = new ScriptedProxy(hop =>
        {
            if (hop.Number != 2)
            {
                hop.Relay(origin.Port);
                return;
            }

            hop.Socket.ReceiveTimeout = 0;
            hop.ReadToEnd();
            Volatile.Write(ref ended, clock.ElapsedMilliseconds);
        });
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = Upstream(wire.Port, UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c, config.Pointer, UpstreamAbi.MultipleHttp2Connections,
            change: o => o with { ConnectTimeoutMs = 60_000, KeepaliveMs = 60_000 });
        try
        {
            H2Call warm = engine.Send(upstream, "GET", "/warm");
            warm.Wait();
            Assert.Equal("/warm", warm.BodyText);
            H2Call held = engine.Send(upstream, "GET", "/held"), other = engine.Send(upstream, "GET", "/other");
            Assert.True(SpinWait.SpinUntil(() => wire.Connections == 2, 10_000), "no other connection was dialled");
            Pause.AtLeast(50);
            long left = clock.ElapsedMilliseconds;
            release.Set();
            held.Wait();
            other.Wait();
            Assert.Equal(((0, "/held"), (0, "/other")), ((held.Error, held.BodyText), (other.Error, other.BodyText)));
            Assert.Equal(0, Volatile.Read(ref ended));
            Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref ended) != 0, 15_000), "the dial went on");
            Assert.InRange(Volatile.Read(ref ended) - left, 4_900, 12_000);
            Assert.Equal(2, wire.Connections);
            origin.AssertNoFailures();
            wire.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>An origin over TLS that chooses h2 and answers each request with its target.</summary>
    /// <returns>It.</returns>
    private static RawH2Origin Echoing() => new((peer, _) =>
    {
        peer.Handshake();
        while (peer.ReadRequest() is { } request)
        {
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes(request.Pseudo(":path")));
        }
    }, tls: _ => Engine("h2"));

    /// <summary>Serves a connection whose server chose http/1.1: each request's head read raw and answered "h1 " and its
    /// target, kept alive, until the client closes.</summary>
    /// <param name="peer">The connection.</param>
    /// <param name="index">Its number (unused: every such connection answers alike).</param>
    internal static void ServeHttp11(H2Peer peer, int index)
    {
        _ = index;
        while (true)
        {
            string head;
            try
            {
                head = peer.ReadHttp11Head();
            }
            catch (IOException)
            {
                return;                                             // the client closed
            }

            string target = head.Split(' ', 3)[1];
            string body = "h1 " + target;
            peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
        }
    }

    /// <summary>A server engine whose configuration takes exactly these protocols over ALPN (a p256 credential; the
    /// library's own random source).</summary>
    /// <param name="protocols">The protocols, in its order of preference.</param>
    /// <returns>The engine (the bridge's to dispose).</returns>
    internal static TlsServerHarness Engine(params string[] protocols) => Engine(TlsClientTests.Credential("p256"), protocols);

    /// <summary>The same with a credential of the test's own: a certificate its client will judge.</summary>
    /// <param name="credential">The key and the certificate.</param>
    /// <param name="protocols">The protocols, in its order of preference.</param>
    /// <returns>The engine (the bridge's to dispose).</returns>
    internal static TlsServerHarness Engine(TlsInteropTests.Credential credential, params string[] protocols)
    {
        NativeOctets list = Lists.GetOrAdd(string.Join(",", protocols), _ => new NativeOctets(Protocols.List(protocols)));
        return new TlsServerHarness(credential.Key, [credential.Certificate], libraryRandom: true, configure: cfg =>
        {
            cfg->Alpn = list.Pointer;
            cfg->AlpnLength = (uint)list.Length;
        });
    }

    /// <summary>An upstream of one member on 127.0.0.1 of the kind given, with the TLS configuration given (fail-fast, as
    /// the handler's).</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="flags">The member's kind.</param>
    /// <param name="config">The TLS configuration.</param>
    /// <param name="upstreamFlags">More upstream flags beside HTTPASM_UPSTREAM_FAIL_FAST (step 3's
    /// <see cref="UpstreamAbi.MultipleHttp2Connections"/>, say).</param>
    /// <param name="options">(C3a step 5) Every TLS connection's options - the server name sent, say - or null for
    /// none. Read by pointer at each dial: the caller keeps them until it destroys the upstream.</param>
    /// <param name="change">(C3b) Changes the options last (an expectation's window, say), or null.</param>
    /// <returns>The upstream (the caller destroys it).</returns>
    /// <exception cref="InvalidOperationException">create refused.</exception>
    private static nint Upstream(int port, uint flags, TlsClientConfig* config, uint upstreamFlags = 0,
        TlsClientOptions* options = null, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(port), Flags = flags };
        var settings = new UpstreamOptions
        {
            Members = &member, MemberCount = 1, Flags = UpstreamAbi.FailFast | upstreamFlags, Tls = config,
            TlsOptions = options,
        };
        if (change is not null)
        {
            settings = change(settings);                            // (a copy: its pointers still name this frame's)
        }

        int error = 0;
        nint upstream = Native.UpstreamCreate(&settings, &error);
        return upstream != 0 ? upstream : throw new InvalidOperationException($"httpasm_upstream_create: {error}");
    }

    /// <summary>What create says of one member of this kind with this configuration (an upstream made is destroyed).</summary>
    /// <param name="flags">The member's kind.</param>
    /// <param name="config">The configuration, or null.</param>
    /// <returns>0 when created, else create's error.</returns>
    private static int Create(uint flags, TlsClientConfig* config)
    {
        var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(9), Flags = flags };
        var options = new UpstreamOptions { Members = &member, MemberCount = 1, Tls = config };
        int error = 0;
        nint upstream = Native.UpstreamCreate(&options, &error);
        if (upstream == 0)
        {
            return error;
        }

        Native.UpstreamDestroy(upstream);
        return 0;
    }
}
