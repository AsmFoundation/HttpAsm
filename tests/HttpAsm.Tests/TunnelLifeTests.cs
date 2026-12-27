using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What a connection through a proxy is once its tunnel is open, and what a dial is on its way there: long bodies both ways through
/// two TLS layers, cut wherever; every close told as what it is; streams that pause; limits, lifetimes, cancels and stops at each step of the
/// way; members that rest; and how far an origin is, which the kernel cannot say behind a proxy.
/// Heap=checked: CI runs the class again under glibc's checked allocator (tests/run-linux.sh's run_heap).
/// </summary>
[Trait("Heap", "checked")]
public sealed class TunnelLifeTests
{
    /// <summary>Linux's errno's, less their sign.</summary>
    private const int Eacces = 13, Econnrefused = 111, Econnreset = 104, Ecanceled = 125;

    /// <summary>What a 200 to CONNECT looks like.</summary>
    private const string Opens = "HTTP/1.1 200 Connection established\r\n\r\n";

    // ---- octets through the tunnel ----------------------------------------------------------------------------------------------------

    /// <summary>
    /// Three MiB up and down again through each pair of layers, the relay cutting them where it likes - pieces of 1,000 octets, so that no record of either layer
    /// comes whole -: every octet once, in order. The request's body copied and lent.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    /// <param name="secure">Whether the proxy speaks TLS.</param>
    [Theory]
    [InlineData(Spoken.Http1, false)]
    [InlineData(Spoken.Tls, false)]
    [InlineData(Spoken.Http2Tls, false)]
    [InlineData(Spoken.Http1, true)]
    [InlineData(Spoken.Tls, true)]
    [InlineData(Spoken.Http2Tls, true)]
    [InlineData(Spoken.Http2, true)]
    public void CarriesLongBodiesBothWays(Spoken spoken, bool secure)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(3 << 20);
        string text = Encoding.Latin1.GetString(body);
        using var pki = new TlsTestPki(["proxy.test"]);
        using var origin = new EchoOrigin(spoken);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send(Opens);
            hop.Relay(origin.Port, piece: hop.Number % 2 == 0 ? 0 : 1_000);
        }, secure ? pki.Server : null);
        using var proxyTls = secure ? new HttpsClientConfig() : null;
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = origin.Member, OriginTls = origin.Tls, ProxyTls = proxyTls }.Open();
        using (var engine = new H2Engine())
        {
            foreach (bool lent in new[] { false, true })
            {
                H2Call call = engine.Send(upstream.Pointer, "POST", "/up", body, borrowed: lent);
                call.Wait(60_000);
                Assert.Equal((0, 200), (call.Error, call.Status));
                Assert.True(origin.Echo("POST", "/up", text) == call.BodyText, $"another body came back, lent {lent}: {call.Body.Length} octets");
            }
        }

        Assert.Equal(1, proxy.Connections);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// A peer that reads nothing for 300 ms in the middle of 8 MiB, more than the socket holds, fills it under both layers in the middle of a record: what is sealed waits in
    /// the lower one, what is not in the upper or with its owner, the connection waits for room, and all of it goes once there is some. A lent body, and one in pieces, of a
    /// known length and without.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    /// <param name="secure">Whether the proxy speaks TLS.</param>
    [Theory]
    [InlineData(Spoken.Http1, true)]
    [InlineData(Spoken.Tls, false)]
    [InlineData(Spoken.Tls, true)]
    [InlineData(Spoken.Http2Tls, true)]
    [InlineData(Spoken.Http2, true)]
    public void WaitsForRoomUnderTwoLayers(Spoken spoken, bool secure)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(8 << 20);
        string text = Encoding.Latin1.GetString(body);
        using var pki = new TlsTestPki();
        using var origin = new EchoOrigin(spoken, wide: true);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send(Opens);
            hop.Relay(origin.Port, holdEvery: 5 << 20);
        }, secure ? pki.Server : null);
        using var proxyTls = secure ? new HttpsClientConfig() : null;
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = origin.Member, OriginTls = origin.Tls, ProxyTls = proxyTls }.Open();
        using (var engine = new H2Engine())
        {
            H2Call call = engine.Send(upstream.Pointer, "PUT", "/lent", body, borrowed: true);
            call.Wait(60_000);
            Assert.Equal((0, 200), (call.Error, call.Status));
            Assert.True(origin.Echo("PUT", "/lent", text) == call.BodyText, "another body came back");
        }

        using (var engine = new StreamEngine(workers: 1))
        {
            foreach (long? length in new long?[] { body.Length, null })
            {
                StreamCall call = engine.PostUpload(upstream.Pointer, "/pieces", length, pull: false);
                for (int at = 0; at < body.Length; at += 1_000_000)
                {
                    int size = Math.Min(1_000_000, body.Length - at);
                    Assert.Equal(0, call.Send(body.AsSpan(at, size), at + size == body.Length));
                }

                call.WaitHead();
                Assert.Equal((0, 200), (call.HeadError, call.Status));
                string answer = call.WholeBody ?? (call.WaitEnd() == 1 ? Encoding.Latin1.GetString(call.Body) : "");
                Assert.True(origin.Echo("POST", "/pieces", text) == answer, $"another body came back, length {length}");
            }
        }

        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// Behind the grant lie 40,000 octets more, in one write, on a connection whose input a refusal of 30,000 octets had made large before. An HTTP/2 origin may
    /// speak first: its SETTINGS are heard, and frames of a type nobody knows passed over, however many of them the tunnel's reader had taken with the
    /// grant. Before TLS they are no server's: the handshake refuses them, and none is written past the layer's own input. It refuses a few words of HTTP/1.1's too, which came
    /// with the grant and which nothing follows: it does not wait for a server that has spoken.
    /// </summary>
    /// <param name="tls">Whether the origin's TLS is expected behind the grant.</param>
    /// <param name="few">Whether there are a few words instead.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void TakesWhatLiesBehindTheGrant(bool tls, bool few)
    {
        Platform.RequireLinuxX64();
        byte[] behind = few ? "HTTP/1.1 408 Too Late\r\n\r\n"u8.ToArray() :
        [
            .. H2Peer.Frame(H2Peer.Settings, 0, 0, []), .. H2Peer.Frame(0x21, 0, 0, new byte[16_000]), .. H2Peer.Frame(0x21, 0, 0, new byte[16_000]),
            .. H2Peer.Frame(0x21, 0, 0, new byte[8_000]),
        ];
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send($"HTTP/1.1 407 No\r\nX-Wide: {new string('w', 30_000)}\r\nContent-Length: 0\r\n\r\n");
            hop.ReadHead();
            hop.Send([.. Encoding.Latin1.GetBytes(Opens), .. behind]);
            if (tls)
            {
                hop.ReadToEnd();
                return;
            }

            using var peer = new H2Peer(hop.Socket);
            peer.ReadPreface();
            H2Request request = peer.ReadRequest()!;
            peer.Respond(request.Stream, 200, "heard"u8.ToArray());
            peer.ReadRequest();
        });
        using var originTls = tls ? new HttpsClientConfig(["http/1.1"]) : null;
        nint server = 0;
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = tls ? UpstreamAbi.MemberTls : UpstreamAbi.MemberH2c, OriginTls = originTls,
            OnTunnel = ask => ask.Status == 0 ? 0 : TunnelUpstream.Authorize(server, ask.Tunnel, "Basic x") == 0 ? 1 : 0,
        }.Open();
        using (var engine = new H2Engine())
        {
            server = engine.Server;
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            if (tls)
            {
                Assert.InRange(-call.Error, 0x1000, 0x11FF);                            // (the origin's TLS, not the proxy's: the tunnel stood)
            }
            else
            {
                Assert.Equal((0, "heard"), (call.Error, call.BodyText));
            }
        }

        Assert.Empty(upstream.Failures);
        Assert.Equal(1, proxy.Connections);
        proxy.AssertNoFailures();
    }

    /// <summary>An origin that speaks no HTTP/2, though its member does, and speaks first: what lies behind the grant is no SETTINGS frame, and ends the connection with a GOAWAY.
    /// The proxy did its part, so the request hears of a broken protocol as it would without one.</summary>
    /// <param name="http1">What it says: an answer of HTTP/1.1's, whose first octets would make a frame of 4.7 million octets; or a PING, a frame of HTTP/2's before its time.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RefusesWhatIsNoHttp2BehindTheGrant(bool http1)
    {
        Platform.RequireLinuxX64();
        byte[] behind = http1 ? "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"u8.ToArray() : H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]);
        var codes = new ConcurrentQueue<uint>();
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send([.. Encoding.Latin1.GetBytes(Opens), .. behind]);
            using var peer = new H2Peer(hop.Socket);
            peer.ReadPreface();
            codes.Enqueue(peer.ExpectGoAway());
        });
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberH2c }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(CodeError.Broken(H2Peer.ProtocolError), call.Error);
        Assert.True(SpinWait.SpinUntil(() => !codes.IsEmpty, TunnelAbi.Patience), "no GOAWAY came");
        Assert.Equal([H2Peer.ProtocolError], codes);
        proxy.AssertNoFailures();
    }

    /// <summary>
    /// A reader that pauses leaves octets in both layers - plaintext of the lower one's record, records of the upper's -, and no event comes for what left the
    /// socket already: each read goes on from them. Pulled in odd sizes, and pushed with a pause after every chunk.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    [Theory]
    [InlineData(Spoken.Http1)]
    [InlineData(Spoken.Tls)]
    [InlineData(Spoken.Http2Tls)]
    [InlineData(Spoken.Http2)]
    public void LosesNothingToAReaderThatPauses(Spoken spoken)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(400_000);
        using var pki = new TlsTestPki();
        using var origin = new EchoOrigin(spoken);
        using var proxy = ScriptedProxy.Tunnels(origin.Port, pki.Server);
        using var proxyTls = new HttpsClientConfig();
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = origin.Member, OriginTls = origin.Tls, ProxyTls = proxyTls }.Open();
        using (var engine = new StreamEngine(workers: 1))
        {
            byte[] expected = Encoding.Latin1.GetBytes(origin.Echo("POST", "/pulled", Encoding.Latin1.GetString(body)));
            StreamCall pulled = engine.Post(upstream.Pointer, "/pulled", pull: true, body: body);
            pulled.WaitHead();
            Assert.Equal((0, 200), (pulled.HeadError, pulled.Status));
            for (int size = 1; pulled.Final == null; size = size * 3 % 40_009)
            {
                (int length, int status) = pulled.Read(size);
                Assert.True(length > 0 || status == 1, $"a read of nothing, status {status}");
            }

            Assert.Equal(1, pulled.Final);
            Assert.True(expected.AsSpan().SequenceEqual(pulled.Body), "another body was pulled");

            expected = Encoding.Latin1.GetBytes(origin.Echo("POST", "/pushed", Encoding.Latin1.GetString(body)));
            StreamCall pushed = engine.Post(upstream.Pointer, "/pushed", pull: false, push: (_, _) => 1, body: body);
            pushed.WaitHead();
            for (int calls = 1; pushed.Final == null; calls++)
            {
                pushed.WaitCalls(calls);
                if (pushed.Final == null)
                {
                    Assert.Equal(0, pushed.Resume());
                }
            }

            Assert.Equal(1, pushed.Final);
            Assert.True(expected.AsSpan().SequenceEqual(pushed.Body), "another body was pushed");
        }

        Assert.Equal(1, proxy.Connections);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    // ---- closes -----------------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// A body the origin delimits by its close is whole when the origin said so - its close_notify, where it speaks TLS; its end, as the proxy's layer passes it
    /// on, where it does not -, and cut where only the proxy, or the path, ended it: however politely the proxy closes, it cannot speak for the origin.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    /// <param name="secure">Whether the proxy speaks TLS.</param>
    /// <param name="said">Whether the end is said by whose word it takes: the origin's close_notify; for one in the clear, the proxy's, or a FIN.</param>
    [Theory]
    [InlineData(Spoken.Tls, false, true)]
    [InlineData(Spoken.Tls, false, false)]
    [InlineData(Spoken.Tls, true, true)]
    [InlineData(Spoken.Tls, true, false)]
    [InlineData(Spoken.Http1, false, true)]
    [InlineData(Spoken.Http1, true, true)]
    [InlineData(Spoken.Http1, true, false)]
    public void TellsTheOriginsEndFromTheProxys(Spoken spoken, bool secure, bool said)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var proxyTls = secure ? new HttpsClientConfig() : null;
        using var originTls = spoken == Spoken.Tls ? new HttpsClientConfig(["http/1.1"]) : null;
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            TlsOrigin.ReadHead(c.Stream);
            c.Stream.Write("HTTP/1.1 200 OK\r\n\r\nto the end"u8);
            c.Stream.Flush();
            if (said)
            {
                c.Stream.ShutdownAsync().GetAwaiter().GetResult();
            }

            c.Socket.Shutdown(SocketShutdown.Send);
            c.Socket.Receive(new byte[1_000]);                                          // (until the client's side ended: a reset would overtake what was said)
            c.Socket.Close();
        });
        using var proxy = spoken == Spoken.Tls ? Ends(origin.Port, secure ? pki.Server : null) : new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send(Opens);
            TlsOrigin.ReadHead(hop.Stream);
            hop.Send("HTTP/1.1 200 OK\r\n\r\nto the end");
            if (!said)
            {
                hop.Socket.Shutdown(SocketShutdown.Send);
                hop.Socket.Close();
            }
        }, secure ? pki.Server : null);
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = spoken == Spoken.Tls ? UpstreamAbi.MemberTls : UpstreamAbi.MemberPlain, OriginTls = originTls, ProxyTls = proxyTls }.Open();
        using var engine = new H2Engine();
        H2Call call = engine.Send(upstream.Pointer, "GET", "/");
        call.Wait();
        Assert.Equal(said ? (0, "to the end") : (-Econnreset, ""), (call.Error, call.BodyText));
        proxy.AssertNoFailures();
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// A request for a tunnel that is longer than what the proxy's socket holds - a field of twelve MiB -, and a proxy that reads nothing for a while: the dial waits for room with what is left of it, in the clear and under the proxy's TLS, and the
    /// tunnel opens once all of it came. Where the proxy breaks the connection off instead, the dial has failed, by the proxy.
    /// </summary>
    /// <param name="secure">Whether the proxy speaks TLS.</param>
    /// <param name="breaks">Whether it resets the connection in the place of reading on.</param>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    [InlineData(true, true)]
    public void WaitsForRoomWithALongRequestForATunnel(bool secure, bool breaks)
    {
        Platform.RequireLinuxX64();
        const int octets = 12 << 20;
        using var pki = new TlsTestPki();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var proxy = new ScriptedProxy(hop =>
        {
            Pause.AtLeast(200);                                                 // (the client's socket is full by then)
            if (breaks)
            {
                hop.Reset();
                return;
            }

            byte[] head = new byte[octets + 4096];
            int length = 0;
            while (!head.AsSpan(0, length).EndsWith("\r\n\r\n"u8))
            {
                int came = hop.Stream.Read(head, length, head.Length - length);
                Assert.True(came > 0, $"the client closed behind {length} octets of its request");
                length += came;
            }

            Assert.StartsWith("CONNECT origin.test:443 HTTP/1.1\r\nHost: origin.test:443\r\nX-Long: yyy", Encoding.Latin1.GetString(head, 0, 100), StringComparison.Ordinal);
            Assert.Equal(octets, head.AsSpan(0, length).Count((byte)'y'));
            hop.Send(Opens);
            hop.Relay(origin.Port);
        }, secure ? pki.Server : null);
        using var proxyTls = secure ? new HttpsClientConfig() : null;
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = origin.Member, ProxyTls = proxyTls, Fields = [("X-Long", new string('y', octets))] }.Open();
        using (var engine = new H2Engine())
        {
            H2Call call = engine.Send(upstream.Pointer, "GET", "/behind");
            call.Wait();
            Assert.Equal(breaks ? (-(TunnelAbi.Error + Econnreset), -1, "") : (0, 200, origin.Echo("GET", "/behind")), (call.Error, call.Status, call.BodyText));
        }

        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>A proxy that relays until the origin's end and then ends its own side as politely as it can: close_notify over TLS, then a FIN.</summary>
    /// <param name="origin">The origin's port.</param>
    /// <param name="certificate">The proxy's certificate, or null.</param>
    /// <returns>It.</returns>
    private static ScriptedProxy Ends(int origin, X509Certificate2? certificate) => new(hop =>
    {
        hop.ReadHead();
        hop.Send(Opens);
        using var under = new TcpClient("127.0.0.1", origin);
        NetworkStream stream = under.GetStream();
        var up = new Thread(() =>
        {
            byte[] octets = new byte[4_096];
            try
            {
                while (hop.Stream.Read(octets) is var n and > 0)
                {
                    stream.Write(octets, 0, n);
                }
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException)
            {
                // the client, or the origin, is gone
            }
        }) { IsBackground = true };
        up.Start();
        byte[] buffer = new byte[65_536];
        while (stream.Read(buffer) is var n and > 0)
        {
            hop.Stream.Write(buffer, 0, n);
            hop.Stream.Flush();
        }

        hop.End();
        up.Join(TunnelAbi.Patience);
    }, certificate);

    /// <summary>The proxy's own TLS breaks while a request is under way - an alert, garbage for a record -: the request hears a broken connection, not
    /// that code, which it would take for its origin's; and not HTTPASM_ERROR_PROXY either, for the request had gone.</summary>
    /// <param name="spoken">What the origin speaks.</param>
    [Theory]
    [InlineData(Spoken.Tls)]
    [InlineData(Spoken.Http2Tls)]
    public void TellsABrokenLayerBelowAsABrokenConnection(Spoken spoken)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new EchoOrigin(spoken);
        using var asked = new SemaphoreSlim(0);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send(Opens);
            var spoil = new Thread(() =>
            {
                try
                {
                    asked.Wait(TunnelAbi.Patience);
                    Pause.AtLeast(200);
                    hop.Socket.Send([23, 3, 3, 0, 32, .. new byte[32]]);                // a record that opens under no key
                }
                catch (Exception e) when (e is SocketException or ObjectDisposedException)
                {
                    // the client went, or the test, failed before it released this
                }
            }) { IsBackground = true };
            spoil.Start();
            hop.Relay(origin.Port);
        }, pki.Server);
        using var proxyTls = new HttpsClientConfig();
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = origin.Member, OriginTls = origin.Tls, ProxyTls = proxyTls }.Open();
        using var engine = new H2Engine();
        H2Call first = engine.Send(upstream.Pointer, "GET", "/");
        first.Wait();
        Assert.Equal(0, first.Error);

        // An upload that waits for its next piece: a request under way for as long as the test likes.
        using var streams = new StreamEngine(workers: 1);
        StreamCall upload = streams.PostUpload(upstream.Pointer, "/never", 1_000_000, pull: false);
        Assert.Equal(0, upload.Send(new byte[1_000], false));
        Assert.True(SpinWait.SpinUntil(() => proxy.Connections == 2, TunnelAbi.Patience));
        asked.Release(2);
        if (spoken == Spoken.Tls)
        {
            // (nothing is read while HTTP/1.1's body is on its way: its answer meets what came)
            Pause.AtLeast(400);
            Assert.Equal(0, upload.Send(new byte[999_000], true));
        }

        upload.WaitHead();
        Assert.Equal(-Econnreset, upload.HeadError);
    }

    /// <summary>
    /// A close says goodbye to everybody who speaks TLS (RFC 9846 6.1): to the origin through the proxy's layer, then to the proxy itself, whose close_notify is the last record
    /// of all. What the client sent is kept in front of the proxy, where an alert shows by its record's length: 19 octets, two of them its own, and 41 for one of the origin's, inside a
    /// record of the proxy's.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    [Theory]
    [InlineData(Spoken.Http1)]
    [InlineData(Spoken.Tls)]
    [InlineData(Spoken.Http2Tls)]
    [InlineData(Spoken.Http2)]
    public void SaysGoodbyeToTheOriginAndToTheProxy(Spoken spoken)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki(["proxy.test"]);
        using var origin = new EchoOrigin(spoken);
        using var proxy = ScriptedProxy.Tunnels(origin.Port, pki.Server);
        using var sent = new MemoryStream();
        using var over = new ManualResetEventSlim();
        using var wire = new ScriptedProxy(hop =>
        {
            hop.Relay(proxy.Port, heard: sent);
            over.Set();
        });
        using var any = new HttpsClientConfig();
        using (var upstream = new TunnelUpstream { Proxies = [wire.Port], ProxyTls = any, Member = origin.Member, OriginTls = origin.Tls }.Open())
        using (var engine = new H2Engine())
        {
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            Assert.Equal((0, origin.Echo("GET", "/")), (call.Error, call.BodyText));
        }

        Assert.True(over.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), "the connection stayed open");
        byte[] octets = sent.ToArray();
        var records = new List<(byte Type, int Length)>();
        for (int at = 0; at < octets.Length; at += 5 + records[^1].Length)
        {
            records.Add((octets[at], BinaryPrimitives.ReadUInt16BigEndian(octets.AsSpan(at + 3))));
        }

        // (23: application_data, as which TLS 1.3 sends whatever it has sealed.)
        (byte Type, int Length)[] last = spoken is Spoken.Tls or Spoken.Http2Tls ? [(23, 41), (23, 19)] : [(23, 19)];
        Assert.Equal(last, records.TakeLast(last.Length));
        wire.AssertNoFailures();
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// The proxy's TLS judged like any server's, its failure told as the proxy's: a certificate of an unknown root, one for another name, a proxy that speaks no
    /// TLS at all. The code is the one an origin's failure has, with HTTPASM_ERROR_PROXY; and an origin's inside the tunnel stays the origin's.
    /// </summary>
    [Fact]
    public void JudgesTheProxysTlsAndTheOriginsApart()
    {
        Platform.RequireLinuxX64();
        using var known = new TlsTestPki(["proxy.test"], rootName: "CN=HttpAsm C5 known root");
        using var stranger = new TlsTestPki(["proxy.test"], rootName: "CN=HttpAsm C5 unknown root");
        using var trust = new Trusting(known);
        using var judging = trust.Config();
        using var any = new HttpsClientConfig();
        using var plain = new ScriptedProxy(hop =>
        {
            hop.Read(1);
            hop.Send("HTTP/1.1 400 Bad Request\r\n\r\n");
            hop.ReadToEnd();
        });
        foreach ((string name, X509Certificate2? certificate) in new[] { ("proxy.test", known.Server), ("other.test", known.Server), ("proxy.test", stranger.Server), ("proxy.test", null) })
        {
            // The same server as a TLS member's origin, and as the proxy: one failure, the bit between them.
            using var server = certificate == null ? null : ScriptedProxy.Tunnels(1, certificate);
            int port = server?.Port ?? plain.Port;
            int direct = Fails(new TunnelUpstream { Proxies = [port], Member = UpstreamAbi.MemberTls, OriginTls = judging, OriginName = name, Change = Direct });
            int proxied = Fails(new TunnelUpstream { Proxies = [port], ProxyTls = judging, ProxyName = name });
            if (name == "proxy.test" && certificate == known.Server)
            {
                Assert.True(direct is not 0 and > -4_096, $"{direct}: its certificate was refused");
                continue;                                                               // (a good one: what fails behind it is not TLS)
            }

            Assert.InRange(-direct, 0x1000, 0x11FF);
            Assert.Equal(direct - TunnelAbi.Error, proxied);
        }

        // The origin's certificate, behind a proxy whose own is not judged.
        using var hidden = new TlsOrigin(stranger.Server, _ => { });
        using var proxy = ScriptedProxy.Tunnels(hidden.Port, known.Server);
        int origin = Fails(new TunnelUpstream { Proxies = [proxy.Port], ProxyTls = any, Member = UpstreamAbi.MemberTls, OriginTls = judging, OriginName = "proxy.test" });
        Assert.InRange(-origin, 0x1000, 0x11FF);

        static UpstreamOptions Direct(UpstreamOptions o)
        {
            unsafe
            {
                o.Proxy = null;
            }

            return o;
        }

        static int Fails(TunnelUpstream upstream)
        {
            using (upstream)
            {
                upstream.Open();
                using var engine = new H2Engine();
                H2Call call = engine.Send(upstream.Pointer, "GET", "/");
                call.Wait();
                return call.Error;
            }
        }
    }

    /// <summary>A trust store that knows one root, and configurations that judge by it.</summary>
    private sealed unsafe class Trusting : IDisposable
    {
        /// <summary>The store and its room.</summary>
        private readonly TrustStore* store = (TrustStore*)System.Runtime.InteropServices.NativeMemory.AllocZeroed((nuint)sizeof(TrustStore));

        /// <summary>The store's memory.</summary>
        private readonly void* room;

        /// <summary>Makes the store.</summary>
        /// <param name="pki">Whose root it knows.</param>
        /// <exception cref="InvalidOperationException">The library refused the root.</exception>
        public Trusting(TlsTestPki pki)
        {
            byte[] der = pki.Root.RawData;
            nuint size = Native.TrustStoreRoom(1, (nuint)der.Length);
            room = System.Runtime.InteropServices.NativeMemory.AlignedAlloc(size, 64);
            fixed (byte* d = der)
            {
                if (Native.TrustStoreInit(store, room, size) != 0 || Native.TrustStoreAdd(store, d, (nuint)der.Length) != 1)
                {
                    throw new InvalidOperationException("the trust store took no root");
                }
            }
        }

        /// <summary>A client configuration that judges by the store.</summary>
        /// <returns>It; dispose it before this.</returns>
        public HttpsClientConfig Config() => new(["http/1.1"], configure: c => c->Trust = store);

        /// <summary>Frees the store.</summary>
        public void Dispose()
        {
            System.Runtime.InteropServices.NativeMemory.AlignedFree(room);
            System.Runtime.InteropServices.NativeMemory.Free(store);
        }
    }

    // ---- the dial, at each step of its way --------------------------------------------------------------------------------------------

    /// <summary>Where a dial is held (public: a theory's parameter).</summary>
    public enum Step
    {
        /// <summary>The proxy's TLS handshake: it says nothing to the hello.</summary>
        ProxysTls,

        /// <summary>CONNECT went, no answer came.</summary>
        Answer,

        /// <summary>Part of an answer came.</summary>
        HalfAnAnswer,

        /// <summary>A refusal's content is awaited.</summary>
        Content,

        /// <summary>on_tunnel's answer is awaited.</summary>
        Asked,

        /// <summary>SOCKS' first answer is awaited.</summary>
        SocksMethod,

        /// <summary>SOCKS' reply is awaited.</summary>
        SocksReply,

        /// <summary>The tunnel is open, the origin's TLS handshake runs.</summary>
        OriginsTls,
    }

    /// <summary>
    /// A dial held at each step of its way: a cancel ends it at once, a stop ends it with its server, both with -ECANCELED; its connection closes; and the next
    /// dial goes its own way. HTTP/1.1's request on a dial of its own, and HTTP/2's on one it shares: there the cancel ends the request alone, and the dial goes
    /// on for the others.
    /// </summary>
    /// <param name="step">Where it is held.</param>
    [Theory]
    [InlineData(Step.ProxysTls)]
    [InlineData(Step.Answer)]
    [InlineData(Step.HalfAnAnswer)]
    [InlineData(Step.Content)]
    [InlineData(Step.Asked)]
    [InlineData(Step.SocksMethod)]
    [InlineData(Step.SocksReply)]
    [InlineData(Step.OriginsTls)]
    public void EndsADialWhereverItIs(Step step)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var proxyTls = step == Step.ProxysTls ? new HttpsClientConfig() : null;
        using var originTls = new HttpsClientConfig(["h2", "http/1.1"]);
        foreach (bool streams in new[] { false, true })
        {
            foreach (bool stop in new[] { false, true })
            {
                using var held = new SemaphoreSlim(0);
                using var ended = new SemaphoreSlim(0);
                using var proxy = new ScriptedProxy(hop =>
                {
                    switch (step)
                    {
                        case Step.ProxysTls:
                            hop.Read(100);
                            break;
                        case Step.Answer or Step.HalfAnAnswer or Step.Content or Step.OriginsTls:
                            hop.ReadHead();
                            hop.Send(step switch
                            {
                                Step.Answer => "",
                                Step.HalfAnAnswer => "HTTP/1.1 200 O",
                                Step.Content => "HTTP/1.1 407 No\r\nContent-Length: 9\r\n\r\nhalf",
                                _ => Opens,
                            });
                            break;
                        case Step.SocksReply:
                            hop.Read(3);
                            hop.Send([5, 0]);
                            hop.Read(10);
                            break;
                        case Step.SocksMethod:
                            hop.Read(3);
                            break;
                    }

                    Pause.AtLeast(30);                                                  // (the client reads what was said, and waits)
                    held.Release();
                    try
                    {
                        hop.ReadToEnd();
                    }
                    catch (IOException)
                    {
                        // a reset: it closed with something unread
                    }

                    ended.Release();
                });
                using var upstream = new TunnelUpstream
                {
                    Kind = step is Step.SocksMethod or Step.SocksReply ? TunnelAbi.Socks5Proxy : TunnelAbi.Connect, Host = "192.0.2.1", Proxies = [proxy.Port], ProxyTls = proxyTls,
                    Member = step == Step.OriginsTls ? UpstreamAbi.MemberTls : streams ? UpstreamAbi.MemberH2c : UpstreamAbi.MemberPlain,
                    OriginTls = step == Step.OriginsTls ? originTls : null, OnTunnel = step is Step.Asked or Step.Content ? ask => step == Step.Asked || ask.Status != 0 ? 1 : 0 : null,
                }.Open();
                using var engine = new H2Engine();
                H2Call[] calls;
                using (engine.Gather())
                {
                    calls = [engine.Send(upstream.Pointer, "GET", "/a"), .. streams ? new[] { engine.Send(upstream.Pointer, "GET", "/b") } : []];
                }

                Assert.True(held.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), "the dial never came so far");
                if (stop)
                {
                    engine.Dispose();
                    foreach (H2Call call in calls)
                    {
                        Assert.Equal(-Ecanceled, call.Error);
                    }
                }
                else
                {
                    foreach (H2Call call in calls)
                    {
                        Assert.Equal(0, engine.Cancel(call));
                        call.Wait();
                        Assert.Equal(-Ecanceled, call.Error);
                    }
                }

                // HTTP/1.1's dial goes with its request; one that is shared stays for whoever comes next: for five seconds (UpstreamH2TlsTests.GivesUpADialItsFirstRequestLeft),
                // or until its server's end, which comes first here.
                if (stop || (!streams && step != Step.OriginsTls))
                {
                    Assert.True(ended.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), $"the connection stayed open: streams {streams}, stop {stop}");
                }

                Assert.Equal(1, proxy.Connections);
                proxy.AssertNoFailures();
            }
        }
    }

    /// <summary>
    /// Limits and lives count tunnels as they count connections: at most max_connections to a proxy, over which requests wait and are answered in turn; one that
    /// idles closes after keepalive_ms, and one past its lifetime is not used again - each time the next request asks for a tunnel anew.
    /// </summary>
    [Fact]
    public void CountsATunnelAsAConnection()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        int open = 0, most = 0;
        using var proxy = new ScriptedProxy(hop =>
        {
            int now = Interlocked.Increment(ref open);
            most = Math.Max(most, now);
            hop.ReadHead();
            hop.Send(Opens);
            hop.Relay(origin.Port);
            Interlocked.Decrement(ref open);
        });
        using (var limited = new TunnelUpstream { Proxies = [proxy.Port], Change = o => o with { MaxConnections = 2 } }.Open())
        using (var engine = new H2Engine())
        {
            H2Call[] calls = [.. Enumerable.Range(0, 20).Select(i => engine.Send(limited.Pointer, "GET", $"/{i}"))];
            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal((0, origin.Echo("GET", $"/{i}")), (calls[i].Error, calls[i].BodyText));
            }

            Assert.InRange(most, 1, 2);
            Assert.InRange(proxy.Connections, 1, 2);
        }

        Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref open) == 0, TunnelAbi.Patience), "a tunnel outlived its server");
        int before = proxy.Connections;
        using (var short_ = new TunnelUpstream { Proxies = [proxy.Port], Change = o => o with { KeepaliveMs = 100 } }.Open())
        using (var engine = new H2Engine())
        {
            for (int round = 1; round <= 3; round++)
            {
                H2Call call = engine.Send(short_.Pointer, "GET", "/");
                call.Wait();
                Assert.Equal(0, call.Error);
                Assert.True(SpinWait.SpinUntil(() => Volatile.Read(ref open) == 0, TunnelAbi.Patience), "the idle tunnel stayed open");
                Assert.Equal(before + round, proxy.Connections);
            }
        }

        Assert.Equal(proxy.Connections, proxy.Heads.Count);
    }

    /// <summary>
    /// Several proxies to one origin, without HTTPASM_UPSTREAM_FAIL_FAST: one that is not there, or closes, rests, and the next takes the request; when all of them rest
    /// it fails, and no code but a proxy's says so. A proxy that refuses is up: its word is final. So is on_tunnel's about one that it would not
    /// have: the next one is not asked.
    /// </summary>
    [Fact]
    public void TriesTheNextProxy()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http1);
        using var good = ScriptedProxy.Tunnels(origin.Port);
        using var closes = new ScriptedProxy(hop => hop.ReadHead());
        using var refuses = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
        });
        using var engine = new H2Engine();
        static UpstreamOptions Patient(UpstreamOptions o) => o with { Flags = 0, TryDurationMs = 600 };
        using (var upstream = new TunnelUpstream { Proxies = [ScriptedUpstream.ClosedPort(), closes.Port, good.Port], Change = Patient }.Open())
        {
            foreach (string target in new[] { "/a", "/b" })
            {
                H2Call call = engine.Send(upstream.Pointer, "GET", target);
                call.Wait();
                Assert.Equal((0, origin.Echo("GET", target)), (call.Error, call.BodyText));
            }
        }

        Assert.Equal((1, 1), (closes.Connections, good.Connections));
        using (var upstream = new TunnelUpstream { Proxies = [refuses.Port, good.Port], Change = Patient }.Open())
        {
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            Assert.Equal(-(TunnelAbi.ErrorStatus + 403), call.Error);
        }

        using (var unproven = ScriptedProxy.Tunnels(origin.Port))
        using (var upstream = new TunnelUpstream { Proxies = [unproven.Port, good.Port], Change = Patient, OnTunnel = _ => 0, OnOver = _ => 1 }.Open())
        {
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            Assert.Equal((-(TunnelAbi.Error + Eacces), 1), (call.Error, unproven.Connections));
        }

        Assert.Equal(1, good.Connections);
        using (var upstream = new TunnelUpstream { Proxies = [ScriptedUpstream.ClosedPort(), closes.Port], Change = Patient }.Open())
        {
            H2Call call = engine.Send(upstream.Pointer, "GET", "/");
            call.Wait();
            Assert.Contains(call.Error, new[] { -(TunnelAbi.Error + Econnrefused), -(TunnelAbi.Error + Econnreset) });
            H2Call next = engine.Send(upstream.Pointer, "GET", "/");                    // (every member rests: it waits, and gives up)
            next.Wait();
            Assert.Equal(-(TunnelAbi.Error + Econnrefused), next.Error);
        }
    }

    /// <summary>One connection more that a proxy will not have costs nobody anything: past the origin's stream limit a second tunnel is asked for, refused, and its request
    /// waits for a stream on the first after all.</summary>
    [Fact]
    public void KeepsWhatItHasWhenOneMoreIsRefused()
    {
        Platform.RequireLinuxX64();
        using var both = new CountdownEvent(1);
        using var knows = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((3, 1));                                                     // SETTINGS_MAX_CONCURRENT_STREAMS 1
            while (peer.ReadRequest() is { } r)
            {
                if (r.Pseudo(":path") == "/0")
                {
                    peer.AwaitAcknowledgment();
                    knows.Set();
                    both.Wait(TunnelAbi.Patience);
                }

                peer.Respond(r.Stream, 200, Encoding.Latin1.GetBytes(r.Pseudo(":path")));
            }
        });
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            if (hop.Number > 1)
            {
                hop.Send("HTTP/1.1 503 Busy\r\nContent-Length: 0\r\n\r\n");
                both.Signal();
                return;
            }

            hop.Send(Opens);
            hop.Relay(origin.Port);
        });
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = UpstreamAbi.MemberH2c, Change = o => o with { Flags = UpstreamAbi.FailFast | UpstreamAbi.MultipleHttp2Connections },
        }.Open();
        using var engine = new H2Engine();
        H2Call first = engine.Send(upstream.Pointer, "GET", "/0");
        Assert.True(knows.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), "the origin's SETTINGS were never acknowledged");
        H2Call second = engine.Send(upstream.Pointer, "GET", "/1");
        first.Wait();
        second.Wait();
        Assert.Equal((0, "/0", 0, "/1"), (first.Error, first.BodyText, second.Error, second.BodyText));
        Assert.Equal(2, proxy.Connections);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// A dial beside a connection that is full already, refused over a connection that its proxy closes: what it is moves to a new one, and there it stands where it stood among its
    /// member's connections, behind the full one. So a third request finds it, and a fourth the first once that is free again, with no dial more.
    /// </summary>
    [Fact]
    public void MovesADialBesideAnotherConnection()
    {
        Platform.RequireLinuxX64();
        using var free = new ManualResetEventSlim();
        using var knows = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((3, 1));                                                     // SETTINGS_MAX_CONCURRENT_STREAMS 1
            while (peer.ReadRequest() is { } r)
            {
                if (r.Pseudo(":path") == "/0")
                {
                    peer.AwaitAcknowledgment();
                    knows.Set();
                    free.Wait(TunnelAbi.Patience);
                }

                peer.Respond(r.Stream, 200, Encoding.Latin1.GetBytes($"{index} {r.Pseudo(":path")}"));
            }
        });
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            if (hop.Number == 2)
            {
                hop.Send("HTTP/1.1 407 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
                return;
            }

            hop.Send(Opens);
            hop.Relay(origin.Port);
        });
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = UpstreamAbi.MemberH2c, Change = o => o with { Flags = UpstreamAbi.FailFast | UpstreamAbi.MultipleHttp2Connections },
            OnTunnel = ask => ask.Status == 0 ? 0 : TunnelUpstream.Authorize(engine.Server, ask.Tunnel, "Again") == 0 ? 1 : 0,
        }.Open();
        H2Call first = engine.Send(upstream.Pointer, "GET", "/0");
        Assert.True(knows.Wait(TunnelAbi.Patience, TestContext.Current.CancellationToken), "the origin's SETTINGS were never acknowledged");
        foreach (string target in new[] { "/1", "/2" })
        {
            H2Call second = engine.Send(upstream.Pointer, "GET", target);
            second.Wait();
            Assert.Equal((0, $"2 {target}"), (second.Error, second.BodyText));
        }

        free.Set();
        first.Wait();
        H2Call last = engine.Send(upstream.Pointer, "GET", "/3");
        last.Wait();
        Assert.Equal((0, "1 /0", 0, "1 /3"), (first.Error, first.BodyText, last.Error, last.BodyText));
        Assert.Equal((3, 2), (proxy.Connections, origin.Connections));
        Assert.Empty(upstream.Failures);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// A dial that lasts longer than its connection may live (HTTPASM_UPSTREAM's lifetime_ms, 1 ms here): the next request has it leave its member's list and dials one of its own, while the first
    /// waits for on_tunnel's answer. That dial goes on over a new connection all the same, for the request that waits on it; and so does the second's.
    /// </summary>
    [Fact]
    public void MovesADialPastItsLifetime()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Http2);
        using var proxy = new ScriptedProxy(hop =>
        {
            if (hop.ReadHead()!.Contains("Proxy-Authorization: Again", StringComparison.Ordinal))
            {
                hop.Send(Opens);
                hop.Relay(origin.Port);
                return;
            }

            hop.Send("HTTP/1.1 407 No\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        });
        var waiting = new ConcurrentQueue<ulong>();
        using var engine = new H2Engine();
        using var upstream = new TunnelUpstream
        {
            Proxies = [proxy.Port], Member = origin.Member, Change = o => o with { LifetimeMs = 1 },
            OnTunnel = ask =>
            {
                if (ask.Status == 0)
                {
                    return 0;
                }

                waiting.Enqueue(ask.Tunnel);
                return 1;                                                               // (its answer comes below, once both dials wait for one)
            },
        }.Open();
        var calls = new H2Call[2];
        for (int i = 0; i < calls.Length; i++)
        {
            calls[i] = engine.Send(upstream.Pointer, "GET", $"/{i}");
            Assert.True(SpinWait.SpinUntil(() => waiting.Count == i + 1, TunnelAbi.Patience), $"dial {i} was not refused");
            Pause.AtLeast(10);
        }

        Assert.All(waiting, tunnel => Assert.Equal(0, TunnelUpstream.Authorize(engine.Server, tunnel, "Again")));
        for (int i = 0; i < calls.Length; i++)
        {
            calls[i].Wait();
            Assert.Equal((0, origin.Echo("GET", $"/{i}")), (calls[i].Error, calls[i].BodyText));
        }

        Assert.Equal((4, 2), (proxy.Connections, origin.Connections));
        Assert.Empty(upstream.Failures);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// A request that went to the origin once and goes again, and whose second tunnel the proxy refuses: it hears of that way, with HTTPASM_ERROR_PROXY in the code, though the
    /// origin has seen it. What the bit promises holds - it may go another way, whatever its method -, for the client sent it again by no other right: the origin said that it had not
    /// processed it (a POST behind GOAWAY's last stream, RFC 9113 8.7), or the method may be repeated (a GET whose kept connection closed before any answer, RFC 9110 9.2.2).
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    /// <param name="method">The method of the request that goes twice.</param>
    [Theory]
    [InlineData(Spoken.Http1, "GET")]
    [InlineData(Spoken.Http2, "POST")]
    [Requirement("RFC9113-8.7-4")]
    public void TellsOfTheLastWayWhenARequestGoesAgain(Spoken spoken, string method)
    {
        Platform.RequireLinuxX64();
        using var clear = spoken == Spoken.Http1 ? new ScriptedUpstream(r => r.Index == 2 ? UpstreamReply.Hangup : UpstreamReply.Ok("kept")) : null;
        using var h2 = spoken == Spoken.Http2 ? new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int first = peer.Next().Stream;
            peer.Respond(first, 200, "kept"u8.ToArray());
            Assert.True(peer.Next().Stream > first);
            peer.SendGoAway(first, H2Peer.NoError);
            peer.WaitForClose();
        }) : null;
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            if (hop.Number > 1)
            {
                hop.Send("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
                return;
            }

            hop.Send(Opens);
            hop.Relay(clear?.Port ?? h2!.Port);
        });
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = spoken == Spoken.Http1 ? UpstreamAbi.MemberPlain : UpstreamAbi.MemberH2c }.Open();
        using var engine = new H2Engine();
        H2Call kept = engine.Send(upstream.Pointer, "GET", "/first");
        kept.Wait();
        Assert.Equal((0, "kept"), (kept.Error, kept.BodyText));
        H2Call again = engine.Send(upstream.Pointer, method, "/again", method == "POST" ? "x"u8.ToArray() : null);
        again.Wait();
        Assert.Equal(-(TunnelAbi.ErrorStatus + 403), again.Error);
        Assert.Equal((2, 1), (proxy.Connections, clear?.Connections ?? h2!.Connections));
        proxy.AssertNoFailures();
        h2?.AssertNoFailures();
    }

    /// <summary>An origin that chooses http/1.1 where h2 was offered too: the requests that waited for one dial go each its own way, through tunnels of their
    /// own.</summary>
    [Fact]
    public void AsksForATunnelEachWhereTheOriginSpeaksHttp1()
    {
        Platform.RequireLinuxX64();
        using var origin = new EchoOrigin(Spoken.Tls);
        using var proxy = ScriptedProxy.Tunnels(origin.Port);
        using var offered = new HttpsClientConfig(["h2", "http/1.1"]);
        using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberTls, OriginTls = offered }.Open();
        using (var engine = new H2Engine())
        {
            H2Call[] calls;
            using (engine.Gather())
            {
                calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream.Pointer, "GET", $"/{i}"))];
            }

            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal((0, origin.Echo("GET", $"/{i}")), (calls[i].Error, calls[i].BodyText));
            }
        }

        Assert.InRange(proxy.Connections, 1, 3);
        Assert.Equal(proxy.Connections, proxy.Heads.Count);
        origin.AssertNoFailures();
    }

    // ---- how far the origin is --------------------------------------------------------------------------------------------------------

    /// <summary>
    /// The kernel's round trip ends at the proxy, which here is next door whatever is behind it: it is not asked, and the origin's acknowledgment of our SETTINGS is
    /// timed instead. One that takes 30 ms makes the origin far, and its streams' windows are raised to 1 MiB; one that comes at once leaves them at 64 KiB:
    /// at once, on a machine whose threads may be late, is right behind the grant, in the same write - it is there when our SETTINGS go. How long the origin then thinks
    /// about its answer, here 30 ms, says nothing of the way to it.
    /// </summary>
    /// <param name="spoken">What the origin speaks.</param>
    /// <param name="far">Whether the acknowledgment takes its time.</param>
    [Theory]
    [InlineData(Spoken.Http2, true)]
    [InlineData(Spoken.Http2, false)]
    [InlineData(Spoken.Http2Tls, true)]
    public void TimesTheOriginNotTheProxy(Spoken spoken, bool far)
    {
        Platform.RequireLinuxX64();
        const uint first = 1 << 16, wide = 1 << 20;
        byte[] body = UpstreamH2Tests.Pattern(200_000);
        var grants = new ConcurrentQueue<IReadOnlyList<uint>>();
        void Answer(H2Peer peer)
        {
            int s = peer.Next().Stream;                                                 // (its SETTINGS are read before, and acknowledged there)
            Pause.AtLeast(30);
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", $"{body.Length}"));
            peer.SendBody(s, body, true);
            peer.Sync();
            grants.Enqueue(peer.Grants(s));
            peer.WaitForClose();
        }

        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.ReadPreface();
            peer.SendSettings();
            Answer(peer);
        }, tls: spoken == Spoken.Http2Tls ? _ => UpstreamH2TlsTests.Engine("h2") : null);
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            if (far)
            {
                hop.Send(Opens);
                hop.Relay(origin.Port, delayMs: 15);
                return;
            }

            hop.Send([.. Encoding.Latin1.GetBytes(Opens), .. H2Peer.Frame(H2Peer.Settings, 0, 0, []), .. H2Peer.Frame(H2Peer.Settings, H2Peer.Ack, 0, [])]);
            using var peer = new H2Peer(hop.Socket);
            peer.ReadPreface();
            Answer(peer);                                                               // (a second acknowledgment, which says nothing new)
        });
        using var tls = spoken == Spoken.Http2Tls ? new HttpsClientConfig(["h2"]) : null;
        using var kernel = new KernelRoundTrip(far ? 5 : 1_000_000);                    // (what the kernel says of the proxy: the opposite of the truth)
        using StreamEngine engine = kernel.Run(() => new StreamEngine(workers: 1));
        uint[] expected = [far ? (first / 4) + wide - first : first / 4];
        for (int attempt = 1; ; attempt++)
        {
            using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = spoken == Spoken.Http2Tls ? UpstreamAbi.MemberTls : UpstreamAbi.MemberH2c, OriginTls = tls }.Open();
            StreamCall call = engine.Post(upstream.Pointer, "/", pull: false);
            Assert.Equal(1, call.WaitEnd());
            Assert.True(body.AsSpan().SequenceEqual(call.Body), "another body came");
            Assert.True(SpinWait.SpinUntil(() => grants.Count == attempt, TunnelAbi.Patience));
            if (grants.Last()[0] == expected[0])
            {
                break;
            }

            // (a busy machine may stop the worker for a millisecond between its SETTINGS and what lies behind the grant; not twenty times in a row)
            Assert.True(!far && attempt < 20, $"attempt {attempt}: {grants.Last()[0]}, not {expected[0]}");
        }

        Assert.Equal(0, kernel.Asked);
        proxy.AssertNoFailures();
        origin.AssertNoFailures();
    }

    /// <summary>
    /// An origin that answers before it acknowledged our SETTINGS - it owes that "as soon as possible" (RFC 9113 6.5.3), and no sooner - is as far as they have been on their way when the first credit is
    /// due: far when its answer took 30 ms, next door when it is there at once. At once is right behind the grant here, so that no thread's delay stands between: the client reads it after it has
    /// opened its first stream.
    /// </summary>
    /// <param name="far">Whether the answer takes its time.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void TakesSettingsOnTheirWayForTheDistance(bool far)
    {
        Platform.RequireLinuxX64();
        const uint first = 1 << 16, wide = 1 << 20;
        var grants = new ConcurrentQueue<uint>();
        using var proxy = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            using var peer = new H2Peer(hop.Socket);
            byte[] grant = [.. Encoding.Latin1.GetBytes(Opens), .. H2Peer.Frame(H2Peer.Settings, 0, 0, [])];
            byte[] answer =
            [
                .. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, 1, peer.Block((":status", "200"), ("content-length", "200000"))),
                .. H2Peer.Frame(H2Peer.Data, 0, 1, new byte[16_384]), .. H2Peer.Frame(H2Peer.Data, 0, 1, new byte[16_384]),
            ];
            hop.Send(far ? grant : [.. grant, .. answer]);
            peer.ReadPreface();
            H2Frame frame;
            do
            {
                frame = peer.NextFrame();                                               // (read, and never acknowledged)
            }
            while (frame.Type != H2Peer.Headers);
            if (far)
            {
                Pause.AtLeast(30);
                hop.Send(answer);
            }

            do
            {
                frame = peer.NextFrame();
            }
            while (frame.Type != H2Peer.WindowUpdate || frame.Stream != 1);
            grants.Enqueue(System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(frame.Payload));
        });
        using var kernel = new KernelRoundTrip(far ? 5 : 1_000_000);                    // (what the kernel says of the proxy: the opposite of the truth)
        using StreamEngine engine = kernel.Run(() => new StreamEngine(workers: 1));
        uint expected = far ? (first / 4) + wide - first : first / 4;
        for (int attempt = 1; ; attempt++)
        {
            using var upstream = new TunnelUpstream { Proxies = [proxy.Port], Member = UpstreamAbi.MemberH2c }.Open();
            StreamCall call = engine.Post(upstream.Pointer, "/", pull: false);
            Assert.True(call.WaitEnd() < 0, "an answer cut short was whole");
            Assert.True(SpinWait.SpinUntil(() => grants.Count == attempt, TunnelAbi.Patience));
            if (grants.Last() == expected)
            {
                break;
            }

            // (a busy machine may stop the worker for a millisecond between its SETTINGS and what lies behind the grant; not twenty times in a row)
            Assert.True(!far && attempt < 20, $"attempt {attempt}: {grants.Last()}, not {expected}");
        }

        Assert.Equal(0, kernel.Asked);
        proxy.AssertNoFailures();
    }

    // ---- a request to a proxy that reads it, from everywhere one can come -------------------------------------------------------------

    /// <summary>
    /// Every way to send a request brings the proxy's line into its head: a body copied, lent, in pieces of a known and an unknown length; an answer streamed; a server's own exchange
    /// forwarded (httpasm_exchange_send), so a gateway stands behind a proxy. And lines of any length, where the head's first room is too small: a value of
    /// 200,000 octets, a request whose own credentials are as long.
    /// </summary>
    [Fact]
    [Requirement("RFC9112-3.2.2-1", "RFC9112-3.2.2-6")]
    public void BringsTheProxysLineIntoEveryHead()
    {
        Platform.RequireLinuxX64();
        string value = "Basic " + new string('v', 200_000), own = "Bearer " + new string('o', 200_000);
        byte[] body = UpstreamH2Tests.Pattern(50_000);
        using var proxy = new ScriptedUpstream(r => UpstreamReply.Ok($"{r.Method} {r.Target} {UpstreamH2Tests.Digest(r.Body)}"));
        using var upstream = new TunnelUpstream { Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [proxy.Port], Authorization = value }.Open();
        string digest = UpstreamH2Tests.Digest(body), none = UpstreamH2Tests.Digest([]);
        using (var engine = new H2Engine())
        {
            foreach ((bool lent, string method) in new[] { (false, "POST"), (true, "PUT") })
            {
                H2Call call = engine.Send(upstream.Pointer, method, "/b", body, borrowed: lent);
                call.Wait();
                Assert.Equal((0, $"{method} http://post.test/b {digest}"), (call.Error, call.BodyText));
            }

            H2Call mine = engine.Send(upstream.Pointer, "POST", "/mine", body, fields: [("Proxy-Authorization", own), ("X", new string('x', 30_000))]);
            mine.Wait();
            Assert.Equal((0, $"POST http://post.test/mine {digest}"), (mine.Error, mine.BodyText));
        }

        using (var engine = new StreamEngine(workers: 1))
        {
            StreamCall streamed = engine.Post(upstream.Pointer, "/s", pull: false, body: body);
            streamed.WaitHead();
            Assert.Equal((0, 200), (streamed.HeadError, streamed.Status));
            foreach (long? length in new long?[] { body.Length, null })
            {
                StreamCall upload = engine.PostUpload(upstream.Pointer, "/u", length, pull: false);
                Assert.Equal(0, upload.Send(body[..20_000], false));
                Assert.Equal(0, upload.Send(body[20_000..], true));
                upload.WaitHead();
                Assert.Equal((0, $"POST http://post.test/u {digest}"), (upload.HeadError, upload.WholeBody ?? (upload.WaitEnd() == 1 ? Encoding.Latin1.GetString(upload.Body) : "")));
            }
        }

        UpstreamRequest[] seen = [.. proxy.Requests];
        Assert.Equal([value, value, own, value, value, value], seen.Select(r => Assert.Single(r.All("Proxy-Authorization"))));
        Assert.All(seen, r => Assert.Equal("post.test", r.Header("Host")));
        Assert.Contains("Transfer-Encoding: chunked", seen[^1].Head, StringComparison.Ordinal);

        // A server's handler that forwards its exchange through the proxy.
        using var pinned = new Forward(value);
        using var forwarder = new Forwarder([proxy.Port], pinned.Change);
        using var server = new TestServer(forwarder.Handle, workers: 1);
        using var c = new RawConnection(server.Port);
        c.Send("GET /a?b=c HTTP/1.1\r\nHost: site.test\r\n\r\n");
        Assert.Equal($"GET http://site.test/a?b=c {none}", c.ReadResponse().Text);
        Assert.Equal(value, proxy.Requests.Last().Header("Proxy-Authorization"));
    }

    /// <summary>A FORWARD proxy's settings in native memory, for a helper that calls create itself.</summary>
    private sealed unsafe class Forward : IDisposable
    {
        /// <summary>The value.</summary>
        private readonly NativeOctets value;

        /// <summary>The settings.</summary>
        private readonly UpstreamProxy* proxy = (UpstreamProxy*)System.Runtime.InteropServices.NativeMemory.AllocZeroed((nuint)sizeof(UpstreamProxy));

        /// <summary>Lays them out.</summary>
        /// <param name="value">Proxy-Authorization's value.</param>
        public Forward(string value)
        {
            this.value = new NativeOctets(Encoding.Latin1.GetBytes(value));
            *proxy = new UpstreamProxy { Kind = TunnelAbi.Forward, Authorization = this.value.Pointer, AuthorizationLength = (uint)this.value.Length };
        }

        /// <summary>The options with the proxy in them.</summary>
        /// <param name="options">The options.</param>
        /// <returns>Them.</returns>
        public UpstreamOptions Change(UpstreamOptions options) => options with { Proxy = proxy };

        /// <summary>Frees them: create copied what it needs.</summary>
        public void Dispose()
        {
            System.Runtime.InteropServices.NativeMemory.Free(proxy);
            value.Dispose();
        }
    }

    /// <summary>A kept connection to such a proxy that closed under a request: a GET goes again over a new one with the same head, the value in it, for the record keeps it
    /// until its answer; a POST does not, and hears it.</summary>
    [Fact]
    public void RepeatsARequestWithItsLine()
    {
        Platform.RequireLinuxX64();
        using var proxy = new ScriptedUpstream(r => r is { Connection: 1, Index: 2 } or { Connection: 2, Index: 2 } ? UpstreamReply.Hangup : UpstreamReply.Ok(r.Header("Proxy-Authorization") ?? "none"));
        using var upstream = new TunnelUpstream { Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [proxy.Port], Authorization = "Basic kept" }.Open();
        using var engine = new H2Engine();
        foreach (string target in new[] { "/1", "/2" })
        {
            H2Call call = engine.Send(upstream.Pointer, "GET", target);
            call.Wait();
            Assert.Equal((0, "Basic kept"), (call.Error, call.BodyText));
        }

        Assert.Equal(2, proxy.Connections);
        H2Call post = engine.Send(upstream.Pointer, "POST", "/3", "x"u8.ToArray());
        post.Wait();
        Assert.Equal(-Econnreset, post.Error);
    }
}
