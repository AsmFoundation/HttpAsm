using System.Collections.Concurrent;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Mode = HttpAsm.Tests.UpstreamExpectTests.Mode;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Pinned connections wherever a connection can lead: over TLS, with what binds a token to it (httpasm_upstream_end_point) and what TLS
/// says for itself while the connection waits; to a proxy that reads the requests, and through a proxy's tunnel; an answer so large that its octets move
/// while it comes; and HTTP/2 and HTTP/3, which pin nothing and have an error of their own for a server that wants the request over HTTP/1.1.
/// </summary>
public sealed unsafe class UpstreamPinPathTests
{
    /// <summary>Linux's errno, as the library gives it: the connection that a message named is gone.</summary>
    private const int Enotconn = -107;

    /// <summary>An origin that plays a session scheme (<see cref="SessionOrigin"/>) over TLS, each connection the library's own server engine.</summary>
    /// <param name="credential">Its key and certificate.</param>
    /// <param name="session">What it says.</param>
    /// <param name="then">Runs after each answer: the connection's TLS, and which answer on it that was; null: nothing.</param>
    /// <param name="tls12">Speaks TLS 1.2 alone, and names no protocol: the client's HTTP/1.1 is what is left then.</param>
    /// <returns>It.</returns>
    private static RawUpstream OverTls(TlsInteropTests.Credential credential, SessionOrigin session, Action<TlsBridge, int>? then = null, bool tls12 = false) => new((socket, number) =>
    {
        using var tls = new TlsBridge(socket, tls12
            ? new TlsServerHarness(credential.Key, [credential.Certificate], flags: TlsEngine.Tls12Only, libraryRandom: true)
            : UpstreamH2TlsTests.Engine(credential, "http/1.1"));
        var reader = new RequestReader(tls.Inner);
        for (int index = 1; tls.Connected && reader.ReadHead(); index++)
        {
            reader.ReadBody();
            tls.Inner.Send(Encoding.Latin1.GetBytes(session.Text(number, reader.Field("Authorization"), reader.Head.Split(' ')[1])));
            then?.Invoke(tls, index);
        }
    });

    /// <summary>Runs a test against an upstream of one TLS member on 127.0.0.1 that takes any certificate, and releases it.</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="test">The test's code: the engine, one worker, and the upstream.</param>
    private static void AgainstTls(int port, Action<StreamEngine, nint> test)
    {
        using var config = new HttpsClientConfig(["http/1.1"]);
        using var engine = new StreamEngine(1);
        nint upstream = TestProxy.Upstream(port, o =>
        {
            o.Members->Flags = UpstreamAbi.MemberTls;
            return o with { Tls = config.Pointer };
        });
        try
        {
            test(engine, upstream);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    // ---- TLS --------------------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// The exchange over TLS, each answer with what binds a token to its connection: the server's certificate hashed as RFC 5929 has it, for every kind of
    /// certificate, for the answer that pins and for the one that does not. A request that asked for no pin hears none.
    /// </summary>
    /// <param name="kind">The certificate's key.</param>
    /// <param name="tls12">Over TLS 1.2, whose Certificate message has another form.</param>
    [Theory]
    [InlineData("p256", false)]
    [InlineData("p384", false)]
    [InlineData("p521", false)]
    [InlineData("rsa2048", false)]
    [InlineData("ed25519", false)]
    [InlineData("p256", true)]
    [InlineData("rsa2048", true)]
    public void BindsATokenToItsTls(string kind, bool tls12)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential credential = TlsClientTests.Credential(kind);
        byte[] expected = EndPointTests.Of(credential.Certificate);
        Assert.Equal(kind == "ed25519", expected.Length == 0);
        var session = new SessionOrigin();
        using RawUpstream origin = OverTls(credential, session, tls12: tls12);
        AgainstTls(origin.Port, (engine, up) =>
        {
            StreamCall refused = engine.Message(up, new PinMessage()).Finish();
            StreamCall challenged = engine.Message(up, new PinMessage("NTLM one-alice", refused.Connection, Mode.Streamed)).Finish();
            StreamCall entered = engine.Message(up, new PinMessage("NTLM two-alice", challenged.Connection)).Finish();
            Assert.Equal((0, 200, "in alice"), (entered.HeadError, entered.Status, entered.Text));
            Assert.All([refused, challenged, entered], c => Assert.Equal(expected, c.EndPoint));
            StreamCall plain = engine.Message(up, new PinMessage { Flags = 0 }).Finish();
            Assert.Equal((0, 200, "in alice"), (plain.HeadError, plain.Status, plain.Text));
            Assert.Empty(plain.EndPoint);
            Assert.Equal(1, origin.Connections);
            Assert.Empty(session.Violations);
        });
    }

    /// <summary>
    /// What TLS says for itself while a connection waits does not end the wait - a key update that asks for the client's own, twice -, and its end does: the
    /// server's close_notify, or a record that does not open. Seen by the worker as it comes, or found only when the request that names the connection is
    /// there.
    /// </summary>
    /// <param name="how">What the server does.</param>
    /// <param name="unseen">The worker is held in the callback until the server did it.</param>
    /// <param name="error">What the request that names the connection hears.</param>
    [Theory]
    [InlineData("updates its key", false, 0)]
    [InlineData("updates its key", true, 0)]
    [InlineData("closes", false, Enotconn)]
    [InlineData("closes", true, Enotconn)]
    [InlineData("breaks a record", false, Enotconn)]
    [InlineData("breaks a record", true, Enotconn)]
    public void WaitsThroughWhatTlsSaysForItself(string how, bool unseen, int error)
    {
        Platform.RequireLinuxX64();
        using var answered = new ManualResetEventSlim();
        using var acted = new ManualResetEventSlim();
        var session = new SessionOrigin();
        using RawUpstream origin = OverTls(TlsClientTests.Credential("p256"), session, (tls, index) =>
        {
            if (index == 1)
            {
                answered.Wait(20_000);
                for (int i = 0; i < 2; i++)
                {
                    tls.Run(p =>
                    {
                        switch (how)
                        {
                            case "updates its key":
                                p.Tls.KeyUpdate(request: true);
                                break;
                            case "closes":
                                p.CloseNotify();
                                break;
                            default:
                                p.Raw([0x17, 0x03, 0x03, 0x00, 0x20, .. Enumerable.Repeat((byte)0xA5, 32)]);
                                break;
                        }
                    });
                }

                acted.Set();
            }
        });
        AgainstTls(origin.Port, (engine, up) =>
        {
            StreamCall? named = null;
            StreamCall challenged = engine.Message(up, new PinMessage("NTLM one-alice")
            {
                OnAnswer = call =>
                {
                    answered.Set();
                    if (unseen)
                    {
                        acted.Wait(20_000);
                        named = engine.Message(up, new PinMessage("NTLM two-alice", call.Connection));
                    }
                },
            }).Finish();
            Assert.NotEqual(0ul, challenged.Connection);
            Assert.True(acted.Wait(20_000, TestContext.Current.CancellationToken), "the server never acted");
            if (!unseen)
            {
                Pause.AtLeast(100);
                named = engine.Message(up, new PinMessage("NTLM two-alice", challenged.Connection));
            }

            Assert.Equal((error, error == 0 ? 200 : -1), named!.Finish().Outcome);
            Assert.Equal(1, origin.Connections);
            Assert.Empty(session.Violations);
        });
    }

    /// <summary>
    /// An answer whose octets move while it comes - the input grows into a mapping of its own past 1 MiB, and the head is read again at the end - still says
    /// which connection it pinned, and over TLS what binds to it: with its length, and chunked; whole, and streamed.
    /// </summary>
    /// <param name="tls">Over TLS.</param>
    /// <param name="chunked">Its body comes in chunks.</param>
    /// <param name="mode">How the request is posted.</param>
    [Theory]
    [InlineData(false, false, Mode.Copied)]
    [InlineData(false, true, Mode.Copied)]
    [InlineData(true, false, Mode.Copied)]
    [InlineData(true, true, Mode.Copied)]
    [InlineData(false, false, Mode.Streamed)]
    [InlineData(true, true, Mode.Streamed)]
    public void NamesTheConnectionOfAnAnswerThatMoved(bool tls, bool chunked, Mode mode)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamPinTests.Pattern(3 << 20);
        TlsInteropTests.Credential credential = TlsClientTests.Credential("p384");
        void Serve(Socket socket)
        {
            var reader = new RequestReader(socket);
            while (reader.ReadHead())
            {
                socket.Send(Encoding.ASCII.GetBytes("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\n"
                    + (chunked ? "Transfer-Encoding: chunked\r\n\r\n" : $"Content-Length: {body.Length}\r\n\r\n")));
                for (int at = 0; at < body.Length; at += 200_000)
                {
                    ReadOnlySpan<byte> piece = body.AsSpan(at, Math.Min(200_000, body.Length - at));
                    if (chunked)
                    {
                        socket.Send(Encoding.ASCII.GetBytes($"{piece.Length:x}\r\n"));
                    }

                    socket.Send(piece);
                    if (chunked)
                    {
                        socket.Send("\r\n"u8);
                    }
                }

                if (chunked)
                {
                    socket.Send("0\r\n\r\n"u8);
                }
            }
        }

        using var origin = new RawUpstream((socket, _) =>
        {
            if (tls)
            {
                using var bridge = new TlsBridge(socket, UpstreamH2TlsTests.Engine(credential, "http/1.1"));
                Serve(bridge.Inner);
            }
            else
            {
                Serve(socket);
            }
        });
        void Test(StreamEngine engine, nint up)
        {
            ulong connection = 0;
            for (int i = 0; i < 3; i++)
            {
                StreamCall call = engine.Message(up, new PinMessage(Connection: connection, Mode: mode)).Finish();
                Assert.Equal((0, 401), call.Outcome);
                Assert.True(body.AsSpan().SequenceEqual(mode == Mode.Copied ? Encoding.Latin1.GetBytes(call.WholeBody!) : call.Body), "another body");
                Assert.NotEqual(0ul, call.Connection);
                Assert.NotEqual(connection, call.Connection);
                Assert.Equal(tls ? EndPointTests.Of(credential.Certificate) : [], call.EndPoint);
                Assert.Contains("WWW-Authenticate: Negotiate", call.Lines);
                connection = call.Connection;
            }

            Assert.Equal(1, origin.Connections);
        }

        if (tls)
        {
            AgainstTls(origin.Port, Test);
            return;
        }

        using var engine = new StreamEngine(1);
        nint upstream = TestProxy.Upstream(origin.Port);
        try
        {
            Test(engine, upstream);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    // ---- proxies ----------------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// A proxy that reads the requests asks for itself with a 407, an ordinary answer, and pins as an origin's 401 does: the exchange in
    /// Proxy-Authorization over one connection to it, bound to its own TLS where it speaks TLS.
    /// </summary>
    /// <param name="tls">The proxy speaks TLS.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void CarriesAnExchangeWithAProxyThatReads(bool tls)
    {
        Platform.RequireLinuxX64();
        var session = new SessionOrigin { IsProxy = true };
        using var pki = new TlsTestPki(["proxy.test"]);
        using var config = new HttpsClientConfig(["http/1.1"]);
        int connections = 0;
        using var proxy = new ScriptedProxy(hop =>
        {
            int number = Interlocked.Increment(ref connections);
            while (hop.ReadHead() is { } head)
            {
                string? value = head.Split("\r\n").FirstOrDefault(l => l.StartsWith("Proxy-Authorization: ", StringComparison.Ordinal))?["Proxy-Authorization: ".Length..];
                hop.Send(session.Text(number, value, head.Split(' ')[1]));
            }
        }, tls ? pki.Server : null) { Alpn = [new("http/1.1")] };
        using var upstream = new TunnelUpstream
        {
            Kind = TunnelAbi.Forward, Host = null, Port = 0, Proxies = [proxy.Port], ProxyTls = tls ? config : null, ProxyName = tls ? "proxy.test" : null,
        }.Open();
        using var engine = new StreamEngine(1);
        StreamCall Send(string? value, ulong connection) =>
            engine.Message(upstream.Pointer, new PinMessage(value, connection) { Field = "Proxy-Authorization" }).Finish();
        StreamCall refused = Send(null, 0);
        Assert.Equal((0, 407), refused.Outcome);
        StreamCall challenged = Send("NTLM one-alice", refused.Connection);
        Assert.Equal((0, 407), challenged.Outcome);
        Assert.Contains("Proxy-Authenticate: NTLM challenge-alice", challenged.Lines);
        StreamCall entered = Send("NTLM two-alice", challenged.Connection);
        Assert.Equal((0, 200, "in alice", 0ul), (entered.HeadError, entered.Status, entered.Text, entered.Connection));
        Assert.All([refused, challenged, entered], c => Assert.Equal(tls ? EndPointTests.Of(pki.Server.RawData) : [], c.EndPoint));
        Assert.Equal(1, proxy.Connections);
        Assert.Empty(session.Violations);
        proxy.AssertNoFailures();
    }

    /// <summary>What on_tunnel of a test here has for itself: the server to answer to, and what it heard.</summary>
    private sealed class Asking
    {
        /// <summary>The server.</summary>
        public nint Server;

        /// <summary>The end point of each refusal.</summary>
        public readonly ConcurrentQueue<byte[]> EndPoints = new();
    }

    /// <summary>on_tunnel: the refusal's end point kept, and "Basic ok" for an answer; none before a refusal.</summary>
    /// <param name="context">An <see cref="Asking"/>'s handle.</param>
    /// <param name="upstream">Not read.</param>
    /// <param name="tunnel">The question's number; 0: the dial's way is over.</param>
    /// <param name="refusal">The 407, or null: the dial's first CONNECT.</param>
    /// <returns>1: the answer comes.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Asked(nint context, nint upstream, ulong tunnel, ClientResponse* refusal)
    {
        if (refusal is null || tunnel == 0)
        {
            return 0;
        }

        var asking = (Asking)GCHandle.FromIntPtr(context).Target!;
        byte* hash = stackalloc byte[64];
        asking.EndPoints.Enqueue(new ReadOnlySpan<byte>(hash, Native.UpstreamEndPoint(refusal, hash)).ToArray());
        TunnelUpstream.Authorize(asking.Server, tunnel, "Basic ok");
        return 1;
    }

    /// <summary>
    /// Through a tunnel an origin's challenge pins the connection as it does without one, and what binds to it is the origin's TLS, not the proxy's around it;
    /// while the proxy still asks, inside on_tunnel, it is the proxy's, or nothing where the proxy is spoken to in the clear.
    /// </summary>
    /// <param name="proxyTls">The proxy speaks TLS too: the origin's TLS lies inside it.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void BindsToTheOriginInsideATunnelAndToTheProxyBeforeIt(bool proxyTls)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential credential = TlsClientTests.Credential("p384");
        var session = new SessionOrigin();
        using RawUpstream origin = OverTls(credential, session);
        using var pki = new TlsTestPki(["proxy.test"]);
        using var proxy = new ScriptedProxy(hop =>
        {
            while (hop.ReadHead() is { } head)
            {
                if (head.Contains("Proxy-Authorization: Basic ok", StringComparison.Ordinal))
                {
                    hop.Send("HTTP/1.1 200 Connection established\r\n\r\n");
                    hop.Relay(origin.Port);
                    return;
                }

                hop.Send("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"p\"\r\nContent-Length: 0\r\n\r\n");
            }
        }, proxyTls ? pki.Server : null) { Alpn = [new("http/1.1")] };
        using var toProxy = new HttpsClientConfig(["http/1.1"]);
        using var toOrigin = new HttpsClientConfig(["http/1.1"]);
        using var engine = new StreamEngine(1);
        var asking = new Asking { Server = engine.Server };
        GCHandle handle = GCHandle.Alloc(asking);
        try
        {
            using var upstream = new TunnelUpstream
            {
                Proxies = [proxy.Port], Member = UpstreamAbi.MemberTls, OriginTls = toOrigin, ProxyTls = proxyTls ? toProxy : null,
                ProxyName = proxyTls ? "proxy.test" : null,
                ChangeProxy = p => p with { OnTunnel = &Asked, TunnelContext = GCHandle.ToIntPtr(handle) },
            }.Open();
            StreamCall refused = engine.Message(upstream.Pointer, new PinMessage()).Finish();
            StreamCall challenged = engine.Message(upstream.Pointer, new PinMessage("NTLM one-alice", refused.Connection)).Finish();
            StreamCall entered = engine.Message(upstream.Pointer, new PinMessage("NTLM two-alice", challenged.Connection)).Finish();
            Assert.Equal((0, 200, "in alice"), (entered.HeadError, entered.Status, entered.Text));
            Assert.All([refused, challenged, entered], c => Assert.Equal(EndPointTests.Of(credential.Certificate), c.EndPoint));
            Assert.Equal(proxyTls ? EndPointTests.Of(pki.Server.RawData) : [], Assert.Single(asking.EndPoints));
            Assert.Equal((1, 1), (proxy.Connections, origin.Connections));
            Assert.Empty(session.Violations);
            Native.ServerStop(engine.Server);                                       // (no callback names the handle after it)
        }
        finally
        {
            handle.Free();
        }
    }

    // ---- HTTP/2 -----------------------------------------------------------------------------------------------------------------------

    /// <summary>
    /// Over HTTP/2 nothing is pinned, for a connection carries everybody's streams: the head names none and nothing binds; a request that names a
    /// connection finds none in such an upstream, though it has one open.
    /// </summary>
    [Fact]
    public void PinsNothingOverHttp2()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.SendHeaders(request.Stream, false, (":status", "401"), ("www-authenticate", "NTLM"));
                peer.SendData(request.Stream, "no"u8, true);
            }
        }, tls: _ => UpstreamH2TlsTests.Engine("h2"));
        using var config = new HttpsClientConfig(["h2"]);
        using var engine = new StreamEngine(1);
        nint upstream = TestProxy.Upstream(origin.Port, o =>
        {
            o.Members->Flags = UpstreamAbi.MemberTls | UpstreamAbi.MemberH2c;
            return o with { Tls = config.Pointer };
        });
        try
        {
            foreach (Mode mode in new[] { Mode.Copied, Mode.Streamed, Mode.Upload })
            {
                StreamCall call = engine.Message(upstream, new PinMessage(Mode: mode) { Body = [1, 2, 3] }).Finish();
                Assert.Equal((0, 401, "no", 0ul), (call.HeadError, call.Status, call.Text, call.Connection));
                Assert.Empty(call.EndPoint);
                Assert.Equal((Enotconn, -1), engine.Message(upstream, new PinMessage(Connection: (1ul << 63) | (5ul << 24), Mode: mode) { Body = [1, 2, 3] }).Finish().Outcome);
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server that wants a request over HTTP/1.1 resets its stream with HTTP_1_1_REQUIRED (RFC 9113 7), as IIS does for NTLM and Negotiate: an error of its
    /// own, for the caller to ask that way - a request's with content too, an upload's some of whose pieces went -, while the connection's other streams go
    /// on. Once the answer has begun it is a reset like any other, to an answer read whole and to a streamed one, and so is any other code.
    /// </summary>
    [Fact]
    public void SaysThatAStreamIsWantedOverHttp11()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (true)
            {
                H2Frame head = peer.ExpectFrame(H2Peer.Headers);
                string path = peer.Path(head.Stream);
                if (path == "/upload")
                {
                    peer.ExpectFrame(H2Peer.Data);
                }

                if (path is "/after" or "/ok")
                {
                    peer.SendHeaders(head.Stream, false, (":status", "200"));
                    peer.SendData(head.Stream, "ok"u8, path == "/ok");
                }

                if (path != "/ok")
                {
                    peer.SendU32(H2Peer.RstStream, head.Stream, path == "/other" ? H2Peer.InternalError : H2Peer.Http11Required);
                }
            }
        });
        using var engine = new StreamEngine(1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall Send(string target, Mode mode = Mode.Copied, byte[]? body = null) =>
                engine.Message(upstream, new PinMessage(Mode: mode) { Target = target, Body = body });
            Assert.Equal(-UpstreamPinTests.Http11Required, Send("/before").Finish().HeadError);
            Assert.Equal(-UpstreamPinTests.Http11Required, Send("/before", Mode.Streamed).Finish().HeadError);
            Assert.Equal(-UpstreamPinTests.Http11Required, Send("/before", body: UpstreamPinTests.Pattern(9000)).Finish().HeadError);
            foreach (int length in new[] { 3_000, 300_000 })                         // (gone whole, or held for the server's window)
            {
                Assert.Equal(-UpstreamPinTests.Http11Required, Send("/upload", Mode.Upload, UpstreamPinTests.Pattern(length)).Finish().HeadError);
            }

            Assert.Equal(CodeError.Reset(H2Peer.InternalError), Send("/other").Finish().HeadError);
            Assert.Equal(CodeError.Reset(H2Peer.Http11Required), Send("/after").Finish().HeadError);
            StreamCall streamed = Send("/after", Mode.Streamed);
            streamed.WaitHead();
            if (streamed.HeadError == 0)
            {
                Assert.Equal(CodeError.Reset(H2Peer.Http11Required), streamed.ReadToEnd(4096));
            }

            Assert.Equal("ok", Send("/ok").Finish().Text);
            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// The same of a whole connection, in a GOAWAY: what the server took it answers here, and what it left out - streams, an upload with pieces gone, and
    /// requests that still waited for a stream - ends with that error instead of going again on another connection, which would hear the same. A streamed
    /// answer that had begun ends as a reset does. A request that comes later dials anew: the server may have changed its mind.
    /// </summary>
    [Fact]
    public void SaysThatAConnectionIsWantedOverHttp11()
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        using var posted = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake((3, 4));                                                 // SETTINGS_MAX_CONCURRENT_STREAMS
            if (index > 1)
            {
                peer.Respond(peer.Next().Stream, 200, "again"u8.ToArray());
                peer.WaitForClose();
                return;
            }

            peer.Sync();                                                            // (the client has the setting now)
            go.Set();
            int Read(int type)
            {
                H2Frame frame = peer.NextFrame();
                while (frame.Type != type)
                {
                    frame = peer.NextFrame();
                }

                return frame.Stream;
            }

            int[] streams = [Read(H2Peer.Headers), Read(H2Peer.Headers), Read(H2Peer.Headers), Read(H2Peer.Headers)];
            Assert.Equal(streams[3], Read(H2Peer.Data));
            peer.SendHeaders(streams[2], false, (":status", "200"));                // (answered, and left out all the same)
            peer.SendData(streams[2], "be"u8, false);
            posted.Wait(20_000);
            peer.Sync();                                                            // (the requests posted before it wait on the connection)
            peer.SendGoAway(streams[0], H2Peer.Http11Required);
            peer.Respond(streams[0], 200, "taken"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new StreamEngine(1);
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        try
        {
            StreamCall Send(string target, Mode mode = Mode.Copied, byte[]? body = null) =>
                engine.Message(upstream, new PinMessage(Mode: mode) { Target = target, Body = body });
            StreamCall taken = Send("/taken");
            Assert.True(go.Wait(20_000, TestContext.Current.CancellationToken), "no connection came");
            StreamCall left = Send("/left");
            StreamCall begun = Send("/begun", Mode.Streamed);
            StreamCall upload = Send("/upload", Mode.Upload, UpstreamPinTests.Pattern(3_000));
            StreamCall[] queued = [Send("/queued"), Send("/queued", Mode.Streamed), Send("/queued", Mode.Upload, [1, 2, 3])];
            posted.Set();
            Assert.Equal((0, 200, "taken"), (taken.Finish().HeadError, taken.Status, taken.Text));
            begun.WaitHead();
            Assert.Equal((0, 200), begun.Outcome);
            Assert.Equal(CodeError.Ended(H2Peer.Http11Required), begun.ReadToEnd(4096));
            Assert.All([left, upload, .. queued], c => Assert.Equal((-UpstreamPinTests.Http11Required, -1), c.Finish().Outcome));
            Assert.Equal(1, origin.Connections);
            Assert.Equal("again", Send("/later").Finish().Text);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
