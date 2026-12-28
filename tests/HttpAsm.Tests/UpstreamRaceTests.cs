using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4c: the owner's pick of 2026-12-22, "Race from the first request") Members marked TLS | H3 or TLS | H2C | H3:
/// HTTP/3 and TCP dialled together, whichever opens first carrying what waited. The UDP side is <see cref="RawH3Origin"/>'s
/// scripted QUIC server, a socket that answers nothing (<see cref="UdpProbe"/>) or a port nothing holds; the TCP side a TLS
/// server that chooses HTTP/2 or HTTP/1.1 (<see cref="RawH2Origin"/>), a listener that says nothing and counts what a client
/// spent on it (<see cref="TcpProbe"/>), or a port that refuses - on one port of 127.0.0.1, as an origin has them.
/// Proven: the first request over HTTP/3 where the origin has it, no TLS begun beside it; over TCP where it has not, soon, and
/// no dial for nothing after; the hold's length, from the round trip and from what came over QUIC; HTTP/3 that opens late, comes
/// back, stops working; every failure on either side, and whose error a request gets; servers that send a request lower; what
/// a stop, a cancel and an upstream's end do to a race. Which side is dialled when, and what the next request finds
/// remembered: UpstreamRaceTests.Decisions.cs. What the origin itself says of its HTTP/3: UpstreamRaceTests.AltSvc.cs. Which of
/// a server's workers carry its requests: <see cref="UpstreamRaceWorkersTests"/>.
/// Heap=checked: CI runs the class again under glibc's checked allocator (tests/run-linux.sh's run_heap).
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe partial class UpstreamRaceTests
{
    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>-EPROTO.</summary>
    private const int Eproto = -71;

    /// <summary>-ECONNRESET.</summary>
    private const int Econnreset = -104;

    /// <summary>-ECONNREFUSED.</summary>
    private const int Econnrefused = -111;

    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>TLS's no_application_protocol from the server: -(HTTPASM_ERROR_TLS_ALERT + HTTPASM_ERROR_TLS_PEER + 120).</summary>
    private const int NoApplicationProtocol = -(0x1000 + 0x0100 + 120);

    /// <summary>H3_VERSION_FALLBACK (RFC 9114 8.1).</summary>
    internal const ulong VersionFallback = 0x0110;

    // ------------------------------------------------------------------------------------------------------- the pieces

    /// <summary>A TCP side whose TLS chooses one protocol, each request answered "h2 " or "h1 " and its target.</summary>
    /// <param name="protocol">"h2" or "http/1.1".</param>
    /// <param name="serve">Serves an h2 connection instead (null: as above).</param>
    /// <param name="hold">Runs before each connection's handshake - what makes TCP slow -, or null.</param>
    /// <returns>The origin.</returns>
    internal static RawH2Origin Tcp(string protocol, Action<H2Peer, int>? serve = null, Action<int>? hold = null) =>
        new((peer, index) =>
        {
            if (serve is not null)
            {
                serve(peer, index);
            }
            else if (protocol == "h2")
            {
                peer.Handshake();
                while (peer.ReadRequest() is { } request)
                {
                    peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes("h2 " + request.Pseudo(":path")));
                }
            }
            else
            {
                UpstreamH2TlsTests.ServeHttp11(peer, index);
            }
        }, tls: index =>
        {
            hold?.Invoke(index);
            return UpstreamH2TlsTests.Engine(protocol);
        });

    /// <summary>A UDP side that answers each request "h3 " and its target.</summary>
    /// <param name="port">The port.</param>
    /// <param name="answer">The script instead (null: as above).</param>
    /// <param name="lose">What is lost on the way (<see cref="RawH3Origin.Lose"/>).</param>
    /// <param name="connected">Runs as each handshake ends.</param>
    /// <param name="parameters">Changes the server's transport parameters.</param>
    /// <returns>The origin.</returns>
    internal static RawH3Origin Udp(int port, Action<H3Peer, H3ScriptRequest>? answer = null, Func<bool, int, bool>? lose = null,
        Action<H3Peer>? connected = null, Func<QuicParams, QuicParams>? parameters = null) =>
        new(answer ?? ((peer, request) => peer.Answer(request.Stream, Encoding.Latin1.GetBytes("h3 " + request.Path))),
            RawH3Origin.NoSettings, parameters, connected, port: port)
        {
            Lose = lose,
        };

    /// <summary>A TCP side and a UDP side on one port: TCP's first, UDP's on the same number - both again when that one is
    /// taken.</summary>
    /// <typeparam name="TTcp">The TCP side.</typeparam>
    /// <typeparam name="TUdp">The UDP side.</typeparam>
    /// <param name="tcp">Makes the TCP side on a port of the kernel's.</param>
    /// <param name="port">Its port.</param>
    /// <param name="udp">Makes the UDP side on that port.</param>
    /// <returns>Both, the caller's to dispose.</returns>
    internal static (TTcp Tcp, TUdp Udp) OnePort<TTcp, TUdp>(Func<TTcp> tcp, Func<TTcp, int> port, Func<int, TUdp> udp)
        where TTcp : IDisposable
    {
        for (int attempt = 1; ; attempt++)
        {
            TTcp first = tcp();
            try
            {
                return (first, udp(port(first)));
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.AddressAlreadyInUse && attempt < 20)
            {
                first.Dispose();
            }
        }
    }

    /// <summary>Runs a test with an upstream of one raced member on 127.0.0.1, failing fast as the handler's.</summary>
    /// <param name="port">The member's port.</param>
    /// <param name="test">The test, given the upstream.</param>
    /// <param name="change">Changes the options last (null: as they are).</param>
    /// <param name="flags">The member's kind.</param>
    /// <param name="udp">The scripted QUIC server, whose own failure is told before the test's: the cause, not its echo.</param>
    /// <param name="quic">HTTP/3's configurations, the test's own (null: made here).</param>
    /// <exception cref="InvalidOperationException">The scripted server's thread met something.</exception>
    internal static void Race(int port, Action<nint> test, Func<UpstreamOptions, UpstreamOptions>? change = null,
        uint flags = UpstreamAbi.MemberRaced, RawH3Origin? udp = null, H3UpstreamConfig? quic = null)
    {
        using H3UpstreamConfig? made = quic is null ? new H3UpstreamConfig() : null;
        using var tls = new HttpsClientConfig(["h2", "http/1.1"]);
        nint upstream = (quic ?? made!).Upstream(port, o =>
        {
            o.Members->Flags = flags;
            o = o with { Tls = tls.Pointer };
            return change is null ? o : change(o);
        });
        try
        {
            test(upstream);
            udp?.AssertNoFailure();
        }
        catch (Exception e) when (udp?.Failure is not null)
        {
            throw new InvalidOperationException($"the QUIC server's thread met: {udp.Failure}", e);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>One request answered whole.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>The call, done.</returns>
    internal static H2Call Get(H2Engine engine, nint upstream, string target = "/")
    {
        H2Call call = engine.Send(upstream, "GET", target);
        call.Wait();
        return call;
    }

    /// <summary>Waits until a condition holds, or fails the test.</summary>
    /// <param name="condition">The condition.</param>
    /// <param name="what">What was awaited, for the failure.</param>
    internal static void Until(Func<bool> condition, string what) =>
        Assert.True(SpinWait.SpinUntil(condition, 10_000), $"waited 10 s for {what}");

    /// <summary>Sends requests until one is answered over a version.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="version">The version (30: HTTP/3).</param>
    internal static void UntilOver(H2Engine engine, nint upstream, int version)
    {
        var clock = Stopwatch.StartNew();
        while (Get(engine, upstream, "/until") is var call && call.Version != version)
        {
            Assert.Equal(0, call.Error);
            Assert.True(clock.ElapsedMilliseconds < 10_000, $"no answer over version {version} in 10 s");
            Pause.AtLeast(5);
        }
    }

    // ------------------------------------------------------------------------------------------------------ the contract

    /// <summary>
    /// httpasm_upstream_create takes a raced member with both configurations: QUIC's and TLS's; one that may not go below HTTP/2
    /// only when TLS offers h2; and never HTTP/3 beside HTTP/2 in the clear.
    /// </summary>
    [Fact]
    public void TakesARacedMemberOnlyWithBothConfigurations()
    {
        Platform.RequireLinuxX64();
        using var quic = new H3UpstreamConfig();
        using var both = new HttpsClientConfig(["h2", "http/1.1"]);
        using var http11 = new HttpsClientConfig(["http/1.1"]);
        foreach (uint flags in (uint[])[UpstreamAbi.MemberRaced, UpstreamAbi.MemberRacedH2])
        {
            Assert.Equal(0, Create(flags, quic.Config, both.Pointer));
            Assert.Equal(Einval, Create(flags, null, both.Pointer));
            Assert.Equal(Einval, Create(flags, quic.Config, null));
        }

        Assert.Equal(0, Create(UpstreamAbi.MemberRaced, quic.Config, http11.Pointer));
        Assert.Equal(Einval, Create(UpstreamAbi.MemberRacedH2, quic.Config, http11.Pointer));       // HTTP/2 it could never choose
        Assert.Equal(Einval, Create(UpstreamAbi.MemberH2c | UpstreamAbi.MemberH3, quic.Config, both.Pointer));
        Assert.Equal(Einval, Create(UpstreamAbi.MemberH2c | UpstreamAbi.MemberH3, quic.Config, null));

        static int Create(uint flags, QuicConfig* quic, TlsClientConfig* tls)
        {
            var member = new UpstreamMember { Address = HttpAsmAddress.Loopback(1), Flags = flags };
            var options = new UpstreamOptions { Members = &member, MemberCount = 1, Quic = quic, Tls = tls };
            int error = 0;
            nint upstream = Native.UpstreamCreate(&options, &error);
            if (upstream != 0)
            {
                Native.UpstreamDestroy(upstream);
            }

            return upstream != 0 ? 0 : error;
        }
    }

    // ------------------------------------------------------------------------------------------------ an origin with HTTP/3

    /// <summary>
    /// The library's own server with HTTPS over TCP and HTTP/3 over QUIC on one port, sixty requests at once: every one is
    /// answered, HTTP/3 carries them all from some point on, and over IPv6 too.
    /// </summary>
    /// <param name="ipv6">The member on ::1.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9114-3.1-3")]
    public void SettlesOnHttp3WithTheLibrarysOwnServer(bool ipv6)
    {
        Platform.RequireLinuxX64();
        using HttpsConfig tls = HttpsServerTests.Config(protocols: ["h2", "http/1.1"]);
        using var quic = new QuicServerConfig(protocols: H3ClientTests.H3);
        TestServer.OptionsEdit both = quic.Options();
        using var server = new TestServer(x => x.Respond(200, $"{x.Version} {x.Target}"), workers: 2, tls: tls, edit: (ref ServerOptions o) =>
        {
            both(ref o);
            if (ipv6)
            {
                o.Address6[15] = 1;                                 // ::1
                o.Flags |= ServerIo.Ipv4 | ServerIo.Ipv6;
            }
        });
        Race(server.Port, upstream =>
        {
            using var engine = new H2Engine();
            H2Call[] calls = [.. Enumerable.Range(0, 60).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            for (int i = 0; i < calls.Length; i++)
            {
                calls[i].Wait();
                Assert.Equal((0, $"{calls[i].Version} /{i}"), (calls[i].Error, calls[i].BodyText));
            }

            UntilOver(engine, upstream, 30);
            for (int i = 0; i < 20; i++)
            {
                Assert.Equal(30, Get(engine, upstream).Version);
            }
        }, o =>
        {
            if (ipv6)
            {
                o.Members->Address = HttpAsmAddress.Loopback6(server.Port);
            }

            return o;
        });
    }

    /// <summary>
    /// The first request goes over HTTP/3 where the origin has it, and what is dialled beside it over TCP closes unused. In at
    /// least one of a few tries not an octet went over TCP: the TLS handshake waited for QUIC's answer. (Without the hold the
    /// ClientHello leaves with the SYN-ACK, on loopback before the first datagram is read; with it, a server that takes a few
    /// milliseconds too many - a loaded machine's - still costs one.)
    /// </summary>
    [Fact]
    [Requirement("RFC9114-3.1-3")]
    public void AnswersTheFirstRequestOverHttp3AndSpendsNothingOverTcp()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port, port => Udp(port));
            using (tcp)
            using (udp)
            {
                int octets = -1;
                Race(udp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    H2Call first = Get(engine, upstream, "/first");
                    Assert.Equal((0, 30, "h3 /first"), (first.Error, first.Version, first.BodyText));
                    Until(() => tcp.Connections() is [{ Closed: true }], "the TCP side's close");
                    octets = tcp.Connections()[0].Octets;
                    Assert.Equal("h3 /next", Get(engine, upstream, "/next").BodyText);
                    Assert.Single(tcp.Connections());
                    Assert.Single(udp.Peers());
                });
                if (octets == 0)
                {
                    return;
                }
            }

            Assert.True(attempt < 40, "TLS began beside HTTP/3 in every one of 40 tries: nothing waits for QUIC's answer");
        }
    }

    /// <summary>
    /// Once HTTP/3 worked, the next dial is QUIC's alone: the first connection closed at its keep-alive's end, the next request
    /// makes a second one, and no other TCP connection came.
    /// </summary>
    /// <remarks>TCP joins a dial whose handshake takes longer than the one before it did, which a busy machine brings about at will. So it is tried again where that came more than once: a client that dials both ways each time has four TCP
    /// connections in every try.</remarks>
    [Fact]
    public void DialsHttp3AloneOnceItWorked()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1, came = int.MaxValue; came > 2; attempt++)
        {
            Assert.True(attempt <= 20, "TCP was dialled beside HTTP/3 more than once in each of 20 tries");
            (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port, port => Udp(port));
            using (tcp)
            using (udp)
            {
                Race(udp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    for (int i = 1; i <= 4; i++)
                    {
                        H2Call call = Get(engine, upstream);
                        Assert.Equal((0, 30), (call.Error, call.Version));
                        Assert.Equal((ulong)H3Codes.NoError, udp.CloseCode(i));
                        Assert.Equal(i, udp.Peers().Count);
                    }

                    came = tcp.Connections().Count;                         // (the first dial's own, and one of a late handshake at most)
                    Assert.NotEqual(0, came);
                }, o => o with { KeepaliveMs = 60 }, udp: udp);
            }
        }
    }

    /// <summary>
    /// HTTP/3 that worked and then answers no more: TCP joins the next dial soon - long before QUIC's window ends - and carries
    /// the request; HTTP/3's failure is then remembered, so later requests dial nothing.
    /// </summary>
    /// <param name="protocol">What the TCP side speaks.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    public void JoinsTcpWhenHttp3AnswersNoMore(string protocol)
    {
        Platform.RequireLinuxX64();
        bool deaf = false;
        int held = 1;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp(protocol, hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)),
            t => t.Port, port => Udp(port, lose: (_, _) => Volatile.Read(ref deaf)));
        using (tcp)
        using (udp)
        {
            Race(udp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(30, Get(engine, upstream).Version);            // TCP held: HTTP/3's for certain
                Assert.Equal((ulong)H3Codes.NoError, udp.CloseCode(1));
                Volatile.Write(ref held, 0);
                Volatile.Write(ref deaf, true);
                var clock = Stopwatch.StartNew();
                H2Call call = Get(engine, upstream, "/a");
                Assert.Equal((0, protocol == "h2" ? "h2 /a" : "h1 /a"), (call.Error, call.BodyText));
                Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);        // the window is 4 s
                Pause.AtLeast(100);
                for (int i = 0; i < 5; i++)
                {
                    Assert.NotEqual(30, Get(engine, upstream).Version);
                }
            }, o => o with { KeepaliveMs = 60, ConnectTimeoutMs = 4_000 }, udp: udp);
        }
    }

    /// <summary>
    /// Everything of a known origin gone at once - its UDP port refuses, its TCP port too: the next request fails as TCP does, at
    /// once; and one whose TCP side alone is there goes over it without waiting for QUIC's window.
    /// </summary>
    /// <param name="tcpStays">The TCP side answers still.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void MeetsAKnownOriginWithoutItsHttp3(bool tcpStays)
    {
        Platform.RequireLinuxX64();
        int held = 1;
        (IDisposable tcp, RawH3Origin udp) = OnePort<IDisposable, RawH3Origin>(
            () => tcpStays ? Tcp("h2", hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)) : new TcpClosedPort(),
            t => t is TcpClosedPort c ? c.Port : ((RawH2Origin)t).Port, port => Udp(port));
        using (tcp)
        {
            Race(udp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(30, Get(engine, upstream).Version);
                Assert.Equal((ulong)H3Codes.NoError, udp.CloseCode(1));
                udp.Dispose();                                      // from here on its port refuses
                Volatile.Write(ref held, 0);
                var clock = Stopwatch.StartNew();
                H2Call[] calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                for (int i = 0; i < 3; i++)
                {
                    calls[i].Wait();
                    Assert.Equal(tcpStays ? (0, $"h2 /{i}") : (DialError.Of(Econnrefused), ""), (calls[i].Error, calls[i].BodyText));
                }

                Assert.InRange(clock.ElapsedMilliseconds, 0, 2_000);
            }, o => o with { KeepaliveMs = 60, ConnectTimeoutMs = 9_000 }, udp: udp);
        }
    }

    // --------------------------------------------------------------------------------------------- an origin without HTTP/3

    /// <summary>
    /// An origin with nothing on its UDP port: the kernel says so at once, and the first request goes over TCP, HTTP/2 or
    /// HTTP/1.1 as TLS chose. HTTP/3 then rests: a socket put on that port later hears nothing from the requests after.
    /// </summary>
    /// <param name="protocol">What the TCP side speaks.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [InlineData("h2", 20)]
    [InlineData("http/1.1", 11)]
    [Requirement("RFC9114-3.1-4")]
    public void GoesOverTcpWhereNothingListensOverUdp(string protocol, int version)
    {
        Platform.RequireLinuxX64();
        using RawH2Origin tcp = Tcp(protocol);
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            H2Call[] first = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
            foreach (H2Call call in first)
            {
                call.Wait();
                Assert.Equal((0, version), (call.Error, call.Version));
            }

            using UdpProbe? late = Probe(tcp.Port);
            for (int i = 0; i < 10; i++)
            {
                Assert.Equal(version, Get(engine, upstream).Version);
            }

            Pause.AtLeast(50);
            Assert.Equal(0, late?.Clients ?? 0);
            Assert.InRange(tcp.Connections, 1, version == 20 ? 1 : 3);
        });
        tcp.AssertNoFailures();

        // (another process may hold the number by now: then there is nothing to listen with)
        static UdpProbe? Probe(int port)
        {
            try
            {
                return new UdpProbe(port);
            }
            catch (SocketException)
            {
                return null;
            }
        }
    }

    /// <summary>
    /// An origin whose UDP port is silent - a firewall that drops: the first request waits a moment, not a timeout, and goes over
    /// TCP while QUIC's dial goes on in the background; no request dials it again, neither meanwhile nor once it failed.
    /// </summary>
    /// <param name="protocol">What the TCP side speaks.</param>
    /// <param name="version">Its version.</param>
    [Theory]
    [InlineData("h2", 20)]
    [InlineData("http/1.1", 11)]
    [Requirement("RFC9114-3.1-4")]
    public void GoesOverTcpWhereUdpIsSilent(string protocol, int version)
    {
        Platform.RequireLinuxX64();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp(protocol), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                var clock = Stopwatch.StartNew();
                H2Call first = Get(engine, upstream, "/first");
                Assert.Equal((0, version), (first.Error, first.Version));
                Assert.InRange(clock.ElapsedMilliseconds, 0, 1_000);        // the dial's window is 1.5 s
                Until(() => udp.Clients == 1, "QUIC's dial");
                for (int i = 0; i < 10; i++)
                {
                    Assert.Equal(version, Get(engine, upstream).Version);   // it goes on in the background
                }

                Pause.AtLeast((int)Math.Max(0, 1_700 - clock.ElapsedMilliseconds));
                for (int i = 0; i < 10; i++)
                {
                    Assert.Equal(version, Get(engine, upstream).Version);   // it failed, and rests
                }

                Assert.Equal((1, 1), (udp.Clients, tcp.Connections));       // (no one waited for it: it brought no other dial)
            }, o => o with { ConnectTimeoutMs = 1_500 });
            tcp.AssertNoFailures();
        }
    }

    /// <summary>
    /// What one worker learned holds for all: two workers, QUIC silent and failed on the one that dialled first - then twenty
    /// requests over both, and no other dial.
    /// </summary>
    [Fact]
    public void SharesWhatAWorkerLearned()
    {
        Platform.RequireLinuxX64();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2"), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine(workers: 2);
                Assert.Equal(20, Get(engine, upstream).Version);
                Pause.AtLeast(500);
                H2Call[] calls = [.. Enumerable.Range(0, 20).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                foreach (H2Call call in calls)
                {
                    call.Wait();
                    Assert.Equal((0, 20), (call.Error, call.Version));
                }

                Assert.True(calls.Select(c => c.Thread).Distinct().Count() == 2, "both workers carried some");
                Assert.Equal(1, udp.Clients);
            }, o => o with { ConnectTimeoutMs = 300 });
        }
    }

    /// <summary>
    /// HTTP/3 comes to an origin that had none: once its failure rested, a request tries it again in the background - itself
    /// answered over TCP -, and the ones after it go over HTTP/3, the TCP connection of an HTTP/2 origin closing.
    /// </summary>
    /// <param name="protocol">What the TCP side speaks.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    public void TriesHttp3AgainOnceItRested(string protocol)
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using RawH2Origin tcp = Tcp(protocol);
            bool again = false;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                var rest = Stopwatch.StartNew();                        // (it begins within the first request, a moment later than this)
                Assert.NotEqual(30, Get(engine, upstream).Version);
                RawH3Origin udp;
                try
                {
                    udp = Udp(tcp.Port);
                }
                catch (SocketException)
                {
                    again = true;                                       // another process's by now: again, on another port
                    return;
                }

                using (udp)
                {
                    Assert.NotEqual(30, Get(engine, upstream).Version); // resting
                    int came = udp.Peers().Count;
                    if (rest.ElapsedMilliseconds >= 300)
                    {
                        again = true;                                   // (a busy machine: the rest was over by then, or nearly)
                        return;
                    }

                    Assert.Equal(0, came);
                    Pause.AtLeast(400);
                    H2Call trial = Get(engine, upstream);
                    Assert.Equal(0, trial.Error);
                    Assert.NotEqual(30, trial.Version);                 // it does not wait for the dial it starts
                    UntilOver(engine, upstream, 30);
                    Assert.Single(udp.Peers());
                    Assert.Equal(30, Get(engine, upstream).Version);
                    udp.AssertNoFailure();
                }
            }, o => o with { QuicRestMs = 350 });
            if (!again)
            {
                return;
            }

            Assert.True(attempt < 20, "the port was taken, or the rest over, every time");
        }
    }

    // ------------------------------------------------------------------------------------------------------- the hold

    /// <summary>
    /// The TLS handshake waits for QUIC's answer a quarter of the round trip the SYN-ACK measured, and one round trip more when
    /// something came over QUIC meanwhile. The round trip is a second here: the listener's queue is full, so the kernel drops the
    /// first SYN, and takes the one sent again.
    /// </summary>
    /// <param name="heard">The UDP side answers with an octet that is no packet.</param>
    /// <param name="least">The least the ClientHello may take from the accept, ms.</param>
    /// <param name="most">The most.</param>
    [Theory]
    [InlineData(false, 200, 900)]
    [InlineData(true, 1_300, 2_200)]
    public void HoldsTheTlsHandshakeForQuicsAnswer(bool heard, int least, int most)
    {
        Platform.RequireLinuxX64();
        double took = -1;
        for (int attempt = 0; attempt < 8 && (took < least || took > most); attempt++)  // (a busy machine takes the connection late, or reads late from it; a client that holds nothing, or for too long, does so in every attempt)
        {
            (TcpProbe tcp, UdpProbe udp) = OnePort(() => new TcpProbe(accept: false), p => p.Port, port => new UdpProbe(port, answers: heard));
            using (tcp)
            using (udp)
            {
                tcp.Fill();
                Race(tcp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    H2Call call = engine.Send(upstream, "GET", "/");
                    Until(() => udp.Clients == 1, "the dial");
                    Pause.AtLeast(50);
                    tcp.Accept();                                   // the fillers', then the client's own
                    Until(() => tcp.Connections().Exists(c => c.Octets > 0), "the ClientHello");
                    TcpProbe.Connection client = tcp.Connections().Single(c => c.Octets > 0);
                    took = client.FirstOctetAt!.Value - client.AcceptedAt;
                    engine.Cancel(call);
                    call.Wait();
                    Assert.Equal(Ecanceled, call.Error);
                }, o => o with { ConnectTimeoutMs = 8_000 });
            }
        }

        Assert.InRange(took, least, most);
    }

    // --------------------------------------------------------------------------------------------------- HTTP/3, late

    /// <summary>
    /// HTTP/3 that opens while TCP serves: the request TCP carries is answered there, a request waiting for a stream of it goes
    /// over HTTP/3 the moment that opens, as every later one does, and TCP's connection closes once its stream ended.
    /// </summary>
    [Fact]
    public void MovesToHttp3WhenItOpensLate()
    {
        Platform.RequireLinuxX64();
        bool deaf = true;
        using var release = new ManualResetEventSlim();
        using var closed = new ManualResetEventSlim();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("h2", (peer, _) =>
        {
            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            peer.Sync();
            H2Request held = peer.Next();
            release.Wait(10_000);
            peer.Respond(held.Stream, 200, "h2 at last"u8.ToArray());
            peer.WaitForClose();
            closed.Set();
        }), t => t.Port, port => Udp(port, lose: (_, _) => Volatile.Read(ref deaf)));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call held = engine.Send(upstream, "GET", "/held");
                Until(() => tcp.Protocols.Count == 1, "TCP's handshake");
                Pause.AtLeast(100);
                H2Call waiting = engine.Send(upstream, "GET", "/waiting");      // no stream free: on TCP's queue
                Pause.AtLeast(50);
                Assert.Empty(udp.Peers());
                Volatile.Write(ref deaf, false);
                waiting.Wait();                                     // (QUIC sends its first flight again at its probe timeout)
                Assert.Equal((0, 30, "h3 /waiting"), (waiting.Error, waiting.Version, waiting.BodyText));
                Assert.Equal(30, Get(engine, upstream).Version);
                Assert.False(closed.IsSet, "TCP's connection closed under its stream");
                release.Set();
                held.Wait();
                Assert.Equal((0, 20, "h2 at last"), (held.Error, held.Version, held.BodyText));
                Assert.True(closed.Wait(5_000, TestContext.Current.CancellationToken), "TCP's connection stayed");
                Assert.Equal(1, tcp.Connections);
            }, o => o with { ConnectTimeoutMs = 9_000 }, udp: udp);
            tcp.AssertNoFailures();
        }
    }

    /// <summary>
    /// The TCP connection that won closes while QUIC still shakes hands in the background: the next request dials TCP again, QUIC's
    /// side leading the race once more, and whichever opens carries it.
    /// </summary>
    /// <param name="quicOpens">QUIC's side opens then, the new TCP side held; else TCP's.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void RacesOnWhenTheConnectionThatWonIsGone(bool quicOpens)
    {
        Platform.RequireLinuxX64();
        bool deaf = true;
        using var over = new ManualResetEventSlim();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("h2", (peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"h2#{index}"));
            if (index > 1)
            {
                peer.WaitForClose();
            }
            else
            {
                peer.Sync();                                        // the answer taken before the close
                over.Set();
            }
        }, index =>
        {
            if (index > 1 && quicOpens)
            {
                Volatile.Write(ref deaf, false);
                Pause.AtLeast(3_000);
            }
        }), t => t.Port, port => Udp(port, lose: (_, _) => Volatile.Read(ref deaf)));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h2#1", Get(engine, upstream).BodyText);
                Assert.True(over.Wait(5_000, TestContext.Current.CancellationToken), "the first connection never ended");
                Pause.AtLeast(50);                                  // its close read
                H2Call[] calls = [.. Enumerable.Range(0, quicOpens ? 3 : 1).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                for (int i = 0; i < calls.Length; i++)
                {
                    calls[i].Wait();
                    Assert.Equal((0, quicOpens ? $"h3 /{i}" : "h2#2"), (calls[i].Error, calls[i].BodyText));
                }

                Assert.Equal((2, quicOpens ? 1 : 0), (tcp.Connections, udp.Peers().Count));     // all three on the one dial
            }, o => o with { ConnectTimeoutMs = 9_000, Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
        }
    }

    /// <summary>
    /// The same with an HTTP/1.1 origin allowed one connection: QUIC's dial in the background counts for none, so a request that
    /// waits for the connection gets it; and one that waits when HTTP/3 opens goes there.
    /// </summary>
    [Fact]
    public void CountsNoBackgroundDialAgainstTheConnections()
    {
        Platform.RequireLinuxX64();
        bool deaf = true;
        using var release = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("http/1.1", (peer, _) =>
        {
            try
            {
                while (true)
                {
                    string target = peer.ReadHttp11Head().Split(' ', 3)[1];
                    release.Wait(10_000);
                    string body = "h1 " + target;
                    peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
                }
            }
            catch (IOException)
            {
                // the client closed
            }
        }), t => t.Port, port => Udp(port, lose: (_, _) => Volatile.Read(ref deaf)));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call[] calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                release.Release();
                calls[0].Wait();
                Assert.Equal("h1 /0", calls[0].BodyText);
                release.Release();
                calls[1].Wait();                                    // the one connection, freed
                Assert.Equal((0, "h1 /1"), (calls[1].Error, calls[1].BodyText));
                H2Call waiting = engine.Send(upstream, "GET", "/waiting");  // the third has the connection
                Pause.AtLeast(50);
                Volatile.Write(ref deaf, false);
                waiting.Wait();
                Assert.Equal((0, 30, "h3 /waiting"), (waiting.Error, waiting.Version, waiting.BodyText));
                release.Release();
                calls[2].Wait();
                Assert.Equal((0, "h1 /2"), (calls[2].Error, calls[2].BodyText));
                Assert.Equal((1, 1), (tcp.Connections, udp.Peers().Count));
            }, o => o with { ConnectTimeoutMs = 9_000, MaxConnections = 1, Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
        }
    }

    // --------------------------------------------------------------------------------------------------------- failures

    /// <summary>
    /// An origin with HTTP/3 alone, nothing over TCP: refused there, the request waits for QUIC and is answered - also when TCP's
    /// server speaks a protocol the member may not use, or breaks the handshake. In one of ten tries at least: QUIC has 100 ms and more from TCP's
    /// failure, and a machine that lets its server wait for longer shows the other case (<see cref="FailsAsTcpDidWhenBothFail"/>).
    /// </summary>
    /// <param name="tcp">What meets the TCP side.</param>
    [Theory]
    [InlineData("refused")]
    [InlineData("http/1.1")]
    [InlineData("alert")]
    public void AnswersOverHttp3WhateverTcpDoes(string tcp)
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            bool deaf = tcp != "refused", late = false;             // TCP's failure first, for certain: QUIC's server reads nothing
            (IDisposable side, RawH3Origin udp) = OnePort<IDisposable, RawH3Origin>(        // until then, and loses nothing
                () => tcp == "refused" ? new TcpClosedPort() : Tcp(tcp == "alert" ? "spdy/3" : tcp),
                s => s is TcpClosedPort c ? c.Port : ((RawH2Origin)s).Port, port => Udp(port, lose: (_, _) =>
                {
                    SpinWait.SpinUntil(() => !Volatile.Read(ref deaf), 5_000);
                    return false;
                }));
            using (side)
            using (udp)
            {
                Race(udp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    var clock = Stopwatch.StartNew();                       // (from before TCP's failure: QUIC's 100 ms begin as the client hears of it, and this thread may be told later than that)
                    H2Call[] calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                    if (side is RawH2Origin origin)
                    {
                        Until(() => origin.Protocols.Count == 1, "TCP's handshake");
                    }

                    Volatile.Write(ref deaf, false);
                    Assert.All(calls, call => call.Wait());
                    late = calls.Any(call => call.Error != 0) && clock.ElapsedMilliseconds >= 100 && attempt < 10;
                    for (int i = 0; i < calls.Length && !late; i++)
                    {
                        Assert.Equal((0, $"h3 /{i}"), (calls[i].Error, calls[i].BodyText));
                    }
                }, flags: UpstreamAbi.MemberRacedH2, udp: udp);
            }

            if (!late)
            {
                return;
            }
        }
    }

    /// <summary>
    /// Both sides fail: the request's error is TCP's - refused, a TLS alert's code, a protocol the member may not use -, and it
    /// comes soon after TCP's failure, not at the end of QUIC's window. The next request goes to TCP alone, HTTP/3 resting.
    /// </summary>
    /// <param name="tcp">What meets the TCP side.</param>
    /// <param name="silent">The UDP side answers nothing (else it refuses).</param>
    [Theory]
    [InlineData("refused", false)]
    [InlineData("refused", true)]
    [InlineData("alert", false)]
    [InlineData("alert", true)]
    [InlineData("http/1.1", true)]
    public void FailsAsTcpDidWhenBothFail(string tcp, bool silent)
    {
        Platform.RequireLinuxX64();
        (IDisposable side, IDisposable udp) = OnePort<IDisposable, IDisposable>(
            () => tcp == "refused" ? new TcpClosedPort() : Tcp(tcp == "alert" ? "spdy/3" : tcp),
            s => s is TcpClosedPort c ? c.Port : ((RawH2Origin)s).Port,
            port => silent ? new UdpProbe(port) : new MemoryStream());
        using (side)
        using (udp)
        {
            int port = side is TcpClosedPort closed ? closed.Port : ((RawH2Origin)side).Port;
            Race(port, upstream =>
            {
                using var engine = new H2Engine();
                var clock = Stopwatch.StartNew();
                H2Call[] calls;
                using (engine.Gather())                                     // (together: a thread that stops between the two finds the first one failed, and the second dials anew)
                {
                    calls = [.. Enumerable.Range(0, 2).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                }

                int expected = tcp switch { "refused" => DialError.Of(Econnrefused), "alert" => NoApplicationProtocol, _ => Eproto };
                foreach (H2Call call in calls)
                {
                    call.Wait();
                    Assert.Equal(expected, call.Error);
                }

                Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);        // the dial's window is 9 s
                int dials = (udp as UdpProbe)?.Clients ?? 0;
                Assert.Equal(silent ? 1 : 0, dials);
                if (side is RawH2Origin counted)
                {
                    Assert.Equal(1, counted.Connections);                   // TCP failed once, and was not asked again
                }

                Assert.Equal(expected, Get(engine, upstream).Error);
                Assert.Equal(dials, (udp as UdpProbe)?.Clients ?? 0);
            }, o => o with { ConnectTimeoutMs = 9_000 }, UpstreamAbi.MemberRacedH2);
        }
    }

    /// <summary>An address no route leads to: neither side can even be dialled, and the request fails at once with TCP's error -
    /// each time, HTTP/3 resting after the first.</summary>
    [Fact]
    public void FailsAtOnceWhereNoRouteLeads()
    {
        Platform.RequireLinuxX64();
        Race(443, upstream =>
        {
            using var engine = new H2Engine();
            var clock = Stopwatch.StartNew();
            for (int i = 0; i < 3; i++)
            {
                H2Call call = Get(engine, upstream);
                Assert.True(call.Error + DialError.Base is -101 or -113 or -99 or -22, $"{call.Error}: no dial's ENETUNREACH, EHOSTUNREACH, EADDRNOTAVAIL or EINVAL");
            }

            Assert.InRange(clock.ElapsedMilliseconds, 0, 1_000);
        }, o =>
        {
            // A link-local address without the interface it is local to (a scope of 0): connect refuses it, over UDP and TCP.
            HttpAsmAddress nowhere = HttpAsmAddress.Loopback6(443);
            Span<byte> octets = System.Runtime.InteropServices.MemoryMarshal.AsBytes(new Span<HttpAsmAddress>(ref nowhere))[^16..];
            octets.Clear();
            octets[0] = 0xFE;
            octets[1] = 0x80;
            octets[15] = 1;
            o.Members->Address = nowhere;
            return o;
        });
    }

    /// <summary>
    /// Without HTTPASM_UPSTREAM_FAIL_FAST - a proxy's upstream -, a raced member neither side of which answers rests, and the
    /// request goes to the next one; and a member whose HTTP/3 alone failed does not rest.
    /// </summary>
    /// <param name="hangsUp">The first member's TCP side hangs up during TLS, its UDP side is silent: it is dialled once, for the
    /// first request alone. Else both ports refuse.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void RestsAMemberOnlyWhenBothSidesFailed(bool hangsUp)
    {
        Platform.RequireLinuxX64();
        (IDisposable side, IDisposable silent) = OnePort<IDisposable, IDisposable>(
            () => hangsUp ? Tcp("h2", hold: _ => throw new IOException("the test's server hangs up")) : new TcpClosedPort(),
            s => s is TcpClosedPort c ? c.Port : ((RawH2Origin)s).Port, port => hangsUp ? new UdpProbe(port) : new MemoryStream());
        using IDisposable dead = side, quiet = silent;
        int first = side is TcpClosedPort closed ? closed.Port : ((RawH2Origin)side).Port;
        using RawH2Origin tcp = Tcp("h2");
        using var quic = new H3UpstreamConfig();
        using var tls = new HttpsClientConfig(["h2", "http/1.1"]);
        UpstreamMember* members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(first), Flags = UpstreamAbi.MemberRaced };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(tcp.Port), Flags = UpstreamAbi.MemberRaced };
        nint upstream = quic.Upstream(1, o => o with { Members = members, MemberCount = 2, Flags = 0, Tls = tls.Pointer });
        try
        {
            using var engine = new H2Engine();
            for (int i = 0; i < 5; i++)
            {
                H2Call call = Get(engine, upstream, $"/{i}");
                Assert.Equal((0, $"h2 /{i}"), (call.Error, call.BodyText));
            }

            Assert.Equal(1, tcp.Connections);
            if (side is RawH2Origin refusing)
            {
                Assert.Equal(1, refusing.Connections);
            }
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A server whose HTTP/3 accepts and answers nothing: it closes the connection at its first request. What may be repeated goes
    /// again, over TCP, and so do the requests after it: HTTP/3 rests. A POST is not sent twice. A server that closes with
    /// H3_VERSION_FALLBACK, having answered before, is left for TCP too.
    /// </summary>
    /// <param name="code">The code it closes with.</param>
    /// <param name="answers">The requests it answers first.</param>
    [Theory]
    [InlineData(H3Codes.InternalError, 0)]
    [InlineData((int)VersionFallback, 0)]
    [InlineData((int)VersionFallback, 2)]
    public void LeavesAnHttp3ThatCannotServeForTcp(int code, int answers)
    {
        Platform.RequireLinuxX64();
        int served = 0, held = 1;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(
            () => Tcp("h2", hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port, port => Udp(port, (peer, request) =>
            {
                if (served++ < answers)
                {
                    peer.Answer(request.Stream, "h3"u8.ToArray());
                    return;
                }

                Volatile.Write(ref held, 0);
                peer.Connection.Close((ulong)code, application: true);
            }));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                for (int i = 0; i < answers; i++)
                {
                    H2Call early = Get(engine, upstream);
                    Assert.Equal((0, 30), (early.Error, early.Version));
                }

                H2Call get = Get(engine, upstream, "/get");
                Assert.Equal((0, "h2 /get"), (get.Error, get.BodyText));
                Assert.Equal(20, Get(engine, upstream).Version);
                Assert.Single(udp.Peers());
            }, udp: udp);
        }
    }

    /// <summary>
    /// (M5's client, C5) A server over HTTP/3 may take its time to say that a request belongs to TCP - 421 (Misdirected Request), H3_VERSION_FALLBACK, or an end that comes as an error -: it goes there all the same, once, though it is older than its try
    /// window by then, which begins anew there. (Until 2026-12-25 it failed.)
    /// </summary>
    /// <param name="misdirected">The server answers 421; else it ends the stream with H3_VERSION_FALLBACK.</param>
    /// <param name="method">The request's method: what the server did not process may go again whatever that is.</param>
    [Theory]
    [InlineData(true, "GET")]
    [InlineData(true, "POST")]
    [InlineData(false, "POST")]
    public void GoesOverTcpHoweverLongHttp3TookToSaySo(bool misdirected, string method)
    {
        Platform.RequireLinuxX64();
        int held = 1;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(
            () => Tcp("h2", hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port, port => Udp(port, (_, _) => { }));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call call = engine.Send(upstream, method, "/late", method == "POST" ? "content"u8.ToArray() : null);
                Until(() => udp.Peers() is [{ Requests.Count: 1 }], "the request over HTTP/3");
                Pause.AtLeast(300);
                Volatile.Write(ref held, 0);
                udp.Do(peer =>
                {
                    if (misdirected)
                    {
                        peer.Answer(0, "no"u8.ToArray(), 421);
                    }
                    else
                    {
                        peer.Connection.ResetStream(0, VersionFallback);
                    }
                });
                call.Wait();
                Assert.Equal((0, 20, 200), (call.Error, call.Version, call.Status));
            }, o => o with { TryDurationMs = 100 }, udp: udp);
        }
    }

    /// <summary>(M5's client, C5) A member that speaks both protocols has a limit for a request's fields in each, and what the upstream tells is the smaller one, whichever was heard last.</summary>
    /// <param name="overHttp3">What the server says over HTTP/3, which is heard first.</param>
    /// <param name="overHttp2">What it says over HTTP/2.</param>
    [Theory]
    [InlineData(500, 1000)]
    [InlineData(2000, 1000)]
    public void TellsTheSmallerOfBothProtocolsFieldLimits(int overHttp3, int overHttp2)
    {
        Platform.RequireLinuxX64();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(
            () => Tcp("h2", serve: (peer, _) =>
            {
                peer.Handshake((6, (uint)overHttp2));                       // SETTINGS_MAX_HEADER_LIST_SIZE
                while (peer.ReadRequest() is { } request)
                {
                    peer.Respond(request.Stream, 200, "h2"u8.ToArray());
                }
            }, hold: null), t => t.Port,
            port => new RawH3Origin((peer, request) => peer.Answer(request.Stream, "no"u8.ToArray(), 421), [(H3.MaxFieldSectionSize, (ulong)overHttp3)], port: port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                for (int i = 0; i < 100 && udp.Peers() is not [{ Requests.Count: > 0 }, ..]; i++)
                {
                    Assert.Equal((0, "h2"), (Get(engine, upstream) is var call ? call.Error : 0, call.BodyText));       // (421 over HTTP/3, then over TCP: both were heard)
                    Pause.AtLeast(5);
                }

                Assert.Equal((ulong)Math.Min(overHttp3, overHttp2), Native.UpstreamFieldLimit(upstream, 0));
            }, udp: udp);
        }
    }

    /// <summary>A POST on an HTTP/3 connection that ends before it answered anything may have been processed: it fails, and is
    /// sent once.</summary>
    [Fact]
    public void SendsAPostOnceWhenItsConnectionEnds()
    {
        Platform.RequireLinuxX64();
        int seen = 0;
        (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port, port => Udp(port, (peer, _) =>
        {
            Interlocked.Increment(ref seen);
            peer.Connection.Close(H3Codes.InternalError, application: true);
        }));
        using (tcp)
        using (udp)
        {
            Race(udp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call post = engine.Send(upstream, "POST", "/", "once"u8.ToArray());
                post.Wait();
                Assert.Equal(CodeError.Ended(H3Codes.InternalError), post.Error);
                Pause.AtLeast(50);
                Assert.Equal(1, Volatile.Read(ref seen));
            }, udp: udp);
        }
    }

    // ----------------------------------------------------------------------------------------------------- sent lower

    /// <summary>
    /// A stream reset with H3_VERSION_FALLBACK (RFC 9114 8.1: "The peer should retry over HTTP/1.1"): that request goes again over
    /// TCP, its body whole, the others staying on HTTP/3; the next such one takes the same TCP connection; over a member of
    /// HTTP/3 alone it fails, with the error that tells its caller so (C5: HTTPASM_ERROR_HTTP11_REQUIRED).
    /// </summary>
    /// <param name="protocol">What the TCP side speaks.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    public void SendsARequestLowerWhenItsServerSaysSo(string protocol)
    {
        Platform.RequireLinuxX64();
        int held = 1;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(
            () => Tcp(protocol, hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port, port => Udp(port, (peer, request) =>
            {
                if (request.Path == "/lower")
                {
                    peer.Connection.ResetStream(request.Stream, VersionFallback);
                }
                else
                {
                    peer.Answer(request.Stream, Encoding.Latin1.GetBytes("h3 " + request.Path));
                }
            }));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(30, Get(engine, upstream).Version);            // TCP held: HTTP/3 won
                Until(() => tcp.Connections == 1, "the TCP connection that lost");  // (a slow origin accepts it later than HTTP/3 answers)
                Volatile.Write(ref held, 0);
                int before = tcp.Connections;
                for (int i = 0; i < 3; i++)
                {
                    H2Call lower = engine.Send(upstream, "GET", "/lower");
                    H2Call plain = engine.Send(upstream, "GET", "/plain");
                    lower.Wait();
                    plain.Wait();
                    Assert.Equal((0, protocol == "h2" ? "h2 /lower" : "h1 /lower"), (lower.Error, lower.BodyText));
                    Assert.Equal((0, "h3 /plain"), (plain.Error, plain.BodyText));
                }

                Assert.Equal(before + 1, tcp.Connections);
                Assert.Single(udp.Peers());
            }, udp: udp);
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(-UpstreamPinTests.Http11Required, Get(engine, upstream, "/lower").Error);
            }, o => o with { Tls = null }, UpstreamAbi.MemberH3, udp: udp);
            tcp.AssertNoFailures();
        }
    }

    /// <summary>
    /// Several requests sent lower at once: more than the TCP connection's one stream holds, they wait for it, never for HTTP/3;
    /// and a POST's content goes again whole.
    /// </summary>
    [Fact]
    public void SendsSeveralRequestsLowerAtOnce()
    {
        Platform.RequireLinuxX64();
        int held = 1;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("h2", (peer, _) =>
        {
            peer.Handshake((3, 1));                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            while (peer.ReadRequest() is { } request)
            {
                Pause.AtLeast(10);
                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Pseudo(":path")} {request.Body.Length}"));
            }
        }, _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port,
            port => Udp(port, (peer, request) =>
            {
                if (request.Path == "/warm")
                {
                    peer.Answer(request.Stream, []);
                }
                else
                {
                    peer.Connection.ResetStream(request.Stream, VersionFallback);
                }
            }));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal(30, Get(engine, upstream, "/warm").Version);
                Volatile.Write(ref held, 0);
                H2Call[] calls = [.. Enumerable.Range(0, 6).Select(i => engine.Send(upstream, "POST", $"/{i}", new byte[i * 1000], borrowed: i % 2 == 0))];
                for (int i = 0; i < calls.Length; i++)
                {
                    calls[i].Wait();
                    Assert.Equal((0, 20, $"/{i} {i * 1000}"), (calls[i].Error, calls[i].Version, calls[i].BodyText));
                }

                Assert.Equal(30, Get(engine, upstream, "/warm").Version);
            }, udp: udp);
            tcp.AssertNoFailures();
        }
    }

    /// <summary>
    /// A request sent lower while a new race runs waits on its TCP side alone. The first HTTP/3 connection was told GOAWAY with
    /// that request still on it; the next request dials again, QUIC silent now, so TCP's side joins, held in its handshake; then
    /// the first connection's stream is reset with H3_VERSION_FALLBACK. TCP opening, both are answered there; TCP failing, the
    /// request sent lower fails with it, and the other as TCP did once QUIC's time ran out - or, the upstream not failing fast
    /// and TCP's server just hanging up, both are tried again until their window ends.
    /// </summary>
    /// <param name="protocol">What TCP's server chooses: "h2", "spdy/3" - an alert -, or "" for none: it hangs up.</param>
    /// <param name="failFast">HTTPASM_UPSTREAM_FAIL_FAST.</param>
    [Theory]
    [InlineData("h2", true)]
    [InlineData("spdy/3", true)]
    [InlineData("spdy/3", false)]
    [InlineData("", true)]
    [InlineData("", false)]
    public void KeepsARequestSentLowerOnItsTcpSide(string protocol, bool failFast)
    {
        Platform.RequireLinuxX64();
        int held = 1, first = 1;
        Tuple<H3Peer, ulong>? lower = null;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(
            () => Tcp(protocol == "" ? "h2" : protocol, hold: index =>
            {
                SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0 && (index > 1 || Volatile.Read(ref first) == 0), 8_000);
                if (protocol == "" && index > 1)
                {
                    throw new IOException("the test's server hangs up");
                }
            }),
            t => t.Port, port => Udp(port, (peer, request) =>
            {
                if (request.Path == "/lower")
                {
                    Volatile.Write(ref lower, Tuple.Create(peer, request.Stream));
                    peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 4), fin: false);
                }
            }, lose: null));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call one = engine.Send(upstream, "GET", "/lower");
                Until(() => Volatile.Read(ref lower) is not null, "the first request");
                Volatile.Write(ref first, 0);
                Pause.AtLeast(50);                                  // GOAWAY read: off the list
                IPEndPoint known = udp.Peers()[0].Client;
                udp.Only = known;                                   // QUIC silent for any other client
                H2Call other = engine.Send(upstream, "GET", "/other");
                int before = tcp.Connections;
                Until(() => tcp.Connections > before || before > 1, "TCP's side");
                Pause.AtLeast(50);
                int dialled = tcp.Connections;
                udp.Do(_ => lower!.Item1.Connection.ResetStream(lower.Item2, VersionFallback));
                Pause.AtLeast(50);
                Volatile.Write(ref held, 0);
                one.Wait();
                other.Wait();
                if (protocol == "h2")
                {
                    Assert.Equal((0, "h2 /lower"), (one.Error, one.BodyText));
                    Assert.Equal((0, "h2 /other"), (other.Error, other.BodyText));
                }
                else
                {
                    int expected = protocol != "" ? NoApplicationProtocol : DialError.Of(Econnreset);     // (the failure it met last, retried or not)
                    Assert.Equal((expected, expected), (one.Error, other.Error));
                    if (failFast)
                    {
                        Assert.Equal(dialled, tcp.Connections);             // it failed with its connection, no other tried
                    }
                }
            }, o => o with { ConnectTimeoutMs = 9_000, Flags = failFast ? UpstreamAbi.FailFast : 0, TryDurationMs = 1_500 }, udp: udp);
        }
    }

    // ------------------------------------------------------------------------------------------- content, cancels, stops

    /// <summary>
    /// An upload posted while both sides dial: its pieces wait for whichever opens and arrive whole there - over HTTP/3, and over
    /// HTTP/2 and HTTP/1.1 at the library's own server, its length given or not -, and each comes back once, in order.
    /// </summary>
    /// <param name="winner">The side that opens: "h3", "h2" or "http/1.1".</param>
    /// <param name="known">The upload's length given.</param>
    [Theory]
    [InlineData("h3", true)]
    [InlineData("h3", false)]
    [InlineData("h2", true)]
    [InlineData("h2", false)]
    [InlineData("http/1.1", true)]
    [InlineData("http/1.1", false)]
    public void CarriesAnUploadPostedBeforeEitherOpened(string winner, bool known)
    {
        Platform.RequireLinuxX64();
        byte[] body = UpstreamH2Tests.Pattern(100_000);
        string said = string.Create(CultureInfo.InvariantCulture, $"{body.Length}|{UpstreamH2Tests.Digest(body)}");
        using HttpsConfig tls = HttpsServerTests.Config(protocols: [winner == "h3" ? "h2" : winner]);
        (IDisposable tcp, IDisposable udp) = OnePort<IDisposable, IDisposable>(
            () => winner == "h3"
                ? new TcpProbe()
                : new TestServer(x => x.Respond(200, $"{x.Body.Length}|{UpstreamH2Tests.Digest(x.Body)}"), workers: 1, tls: tls),
            t => t is TcpProbe p ? p.Port : ((TestServer)t).Port,
            port => winner == "h3"
                ? Udp(port, (peer, request) =>
                    peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"{request.Body.Length}|{UpstreamH2Tests.Digest(request.Body)}")))
                : new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp is TcpProbe p ? p.Port : ((TestServer)tcp).Port, upstream =>
            {
                using var streams = new StreamEngine(1);
                StreamCall call = streams.PostUpload(upstream, "/up", known ? body.Length : null);
                Assert.Equal(0, call.Send(body.AsSpan(0, 100)));
                Assert.Equal(0, call.Send(body.AsSpan(100, 60_000)));
                Pause.AtLeast(20);
                Assert.Equal(0, call.Send(body.AsSpan(60_100), last: true));
                call.WaitHead();
                Assert.Equal((0, 200), (call.HeadError, call.Status));
                if (call.Stream != 0)
                {
                    Assert.Equal(1, call.ReadToEnd(64));
                }

                Assert.Equal(said, call.Stream != 0 ? Encoding.Latin1.GetString(call.Body) : call.WholeBody);
                call.WaitSent(3);
                Assert.Equal([(0, 0), (1, 0), (2, 0)], call.SentPieces);
            });
        }
    }

    /// <summary>
    /// Cancels during a race: one request of three leaves the queue, -ECANCELED at once, the others are answered; and with every
    /// request cancelled the race goes on by itself, its winner serving the next.
    /// </summary>
    /// <param name="protocol">What the TCP side speaks once it may.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    public void CancelsWhileBothSidesDial(string protocol)
    {
        Platform.RequireLinuxX64();
        int held = 1;
        (RawH2Origin tcp, UdpProbe udp) = OnePort(
            () => Tcp(protocol, hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            foreach (bool all in (bool[])[false, true])
            {
                Volatile.Write(ref held, 1);
                Race(tcp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    H2Call[] calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                    Pause.AtLeast(50);
                    foreach (int i in all ? (int[])[1, 0, 2] : [1])
                    {
                        engine.Cancel(calls[i]);
                        calls[i].Wait();
                        Assert.Equal(Ecanceled, calls[i].Error);
                    }

                    Volatile.Write(ref held, 0);
                    foreach (H2Call call in calls.Where(c => c.Error == 0))
                    {
                        call.Wait();
                    }

                    H2Call next = Get(engine, upstream, "/next");
                    Assert.Equal((0, protocol == "h2" ? "h2 /next" : "h1 /next"), (next.Error, next.BodyText));
                });
            }
        }
    }

    /// <summary>
    /// (C5) Both sides hang - nothing listens over UDP that would say so, and TCP's server is silent to TLS's hello -, and the request that began the race is cancelled:
    /// TCP's side is given up five seconds later, and dialled anew at once for the request that waits, which goes over it before QUIC's ten seconds end. (Until 2026-12-25 it
    /// waited for those, and then for the end of TCP's window: a minute here, none at all in HttpAsmHandler.)
    /// </summary>
    /// <param name="atOnce">The cancel meets TCP's side as it holds its handshake for QUIC's answer, as nearly as a test can say; else its handshake.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void DialsTcpAnewWhenTheRequestThatBeganTheRaceLeft(bool atOnce)
    {
        Platform.RequireLinuxX64();
        using var over = new ManualResetEventSlim();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2", hold: index =>
        {
            if (index == 1)
            {
                over.Wait(30_000);
            }
        }), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call first = engine.Send(upstream, "GET", "/first"), second = engine.Send(upstream, "GET", "/second");
                Until(() => tcp.Connections == 1, "TCP's dial");
                if (!atOnce)
                {
                    Pause.AtLeast(50);
                }

                var clock = Stopwatch.StartNew();
                engine.Cancel(first);
                first.Wait();
                Assert.Equal(Ecanceled, first.Error);
                second.Wait();
                Assert.Equal((0, 20, "h2 /second"), (second.Error, second.Version, second.BodyText));
                Assert.InRange(clock.ElapsedMilliseconds, 4_900, 9_500);
                Assert.Equal((2, 1), (tcp.Connections, udp.Clients));
            }, o => o with { ConnectTimeoutMs = 60_000 });
            tcp.AssertNoFailures();
            over.Set();
        }
    }

    /// <summary>
    /// (C5) The same with nobody waiting: TCP's side is given up five seconds after its request left it, and none is dialled in its place until somebody asks. QUIC's goes on by itself, so a request that comes then is
    /// answered over TCP once QUIC's ten seconds have ended.
    /// </summary>
    [Fact]
    public void DialsNothingAnewWhenNobodyWaitsForTheRace()
    {
        Platform.RequireLinuxX64();
        using var over = new ManualResetEventSlim();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2", hold: index =>
        {
            if (index == 1)
            {
                over.Wait(30_000);
            }
        }), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call first = engine.Send(upstream, "GET", "/first");
                Until(() => tcp.Connections == 1 && udp.Clients == 1, "both dials");
                engine.Cancel(first);
                first.Wait();
                Assert.Equal(Ecanceled, first.Error);
                Pause.AtLeast(6_000);
                Assert.Equal((1, 1), (tcp.Connections, udp.Clients));
                H2Call second = engine.Send(upstream, "GET", "/second");
                second.Wait();
                Assert.Equal((0, 20, "h2 /second"), (second.Error, second.Version, second.BodyText));
                Assert.Equal((2, 1), (tcp.Connections, udp.Clients));
            }, o => o with { ConnectTimeoutMs = 60_000 });
            tcp.AssertNoFailures();
            over.Set();
        }
    }

    /// <summary>
    /// (C5) TCP is refused, and the request that began the race is cancelled while QUIC's side, alone by then, has its tenth of a second more to answer: there is no dial of TCP's to end, and QUIC's ends by itself. Whoever asks next hears
    /// of TCP's failure soon.
    /// </summary>
    [Fact]
    public void LeavesQuicsSideItsMomentWhenTheRequestThatBeganTheRaceLeft()
    {
        Platform.RequireLinuxX64();
        (TcpClosedPort tcp, UdpProbe udp) = OnePort(() => new TcpClosedPort(), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call first = engine.Send(upstream, "GET", "/first");
                Until(() => udp.Clients == 1, "QUIC's dial");
                Pause.AtLeast(10);                                          // (TCP's is refused by then)
                engine.Cancel(first);
                first.Wait();
                Assert.Contains(first.Error, new[] { Ecanceled, DialError.Of(Econnrefused) });      // (the latter where the lines above took longer than QUIC's moment)
                var clock = Stopwatch.StartNew();
                Assert.Equal(DialError.Of(Econnrefused), Get(engine, upstream).Error);
                Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);
            }, o => o with { ConnectTimeoutMs = 9_000 }, UpstreamAbi.MemberRacedH2);
        }
    }

    /// <summary>
    /// The worker stops while both sides dial: a request TCP can answer within the stop's grace is answered, one no side answers
    /// ends -ECANCELED, and the stop ends.
    /// </summary>
    /// <param name="answered">TCP answers during the stop.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void StopsWhileBothSidesDial(bool answered)
    {
        Platform.RequireLinuxX64();
        int held = 1;
        (RawH2Origin tcp, UdpProbe udp) = OnePort(
            () => Tcp("h2", hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 8_000)), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                var engine = new H2Engine();
                H2Call call = engine.Send(upstream, "GET", "/last");
                Until(() => udp.Clients == 1 && tcp.Connections == 1, "both dials");
                Task stop = Task.Run(engine.Dispose);
                Pause.AtLeast(100);
                if (answered)
                {
                    Volatile.Write(ref held, 0);
                }

                call.Wait();
                Assert.Equal(answered ? (0, "h2 /last") : (Ecanceled, ""), (call.Error, call.BodyText));
                Assert.True(stop.Wait(15_000), "the stop did not end");
                Volatile.Write(ref held, 0);
            }, o => o with { ConnectTimeoutMs = 9_000 });
        }
    }

    /// <summary>The upstream's last owner lets go while both sides dial: the request is answered all the same, and the worker's
    /// pool goes with its connections.</summary>
    [Fact]
    public void FinishesARaceItsUpstreamOutlived()
    {
        Platform.RequireLinuxX64();
        int held = 1;
        using var closed = new ManualResetEventSlim();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2", (peer, _) =>
        {
            peer.Handshake();
            peer.Respond(peer.Next().Stream, 200, "kept"u8.ToArray());
            peer.WaitForClose();
            closed.Set();
        }, _ => SpinWait.SpinUntil(() => Volatile.Read(ref held) == 0, 5_000)), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        using (var engine = new H2Engine())
        {
            H2Call? call = null;
            using var quic = new H3UpstreamConfig();
            using var tls = new HttpsClientConfig(["h2"]);
            nint upstream = quic.Upstream(tcp.Port, o =>
            {
                o.Members->Flags = UpstreamAbi.MemberRaced;
                return o with { Tls = tls.Pointer };
            });
            call = engine.Send(upstream, "GET", "/");
            Until(() => udp.Clients == 1, "the dial");
            Native.UpstreamDestroy(upstream);
            Pause.AtLeast(50);
            Volatile.Write(ref held, 0);
            call.Wait();
            Assert.Equal((0, "kept"), (call.Error, call.BodyText));
            Assert.True(closed.Wait(5_000, TestContext.Current.CancellationToken), "its connection stayed");
        }
    }

    /// <summary>
    /// Connections that may not be reused (a lifetime of a millisecond) race again for each request: every one is answered, whatever
    /// the first connection's age when the next request comes.
    /// </summary>
    /// <param name="protocol">What the TCP side speaks.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    public void RacesAgainPastAConnectionsLifetime(string protocol)
    {
        Platform.RequireLinuxX64();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp(protocol), t => t.Port, port => Udp(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                for (int i = 0; i < 30; i++)
                {
                    H2Call[] calls = [.. Enumerable.Range(0, 3).Select(n => engine.Send(upstream, "GET", $"/{n}"))];
                    foreach (H2Call call in calls)
                    {
                        call.Wait();
                        Assert.Equal((0, 200), (call.Error, call.Status));
                    }

                    Pause.AtLeast(2);
                }
            }, o => o with { LifetimeMs = 1 }, udp: udp);
        }
    }

    /// <summary>
    /// HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS on a raced member: past the server's stream limit another HTTP/3 connection
    /// opens; one the server refuses says nothing of the origin - what waited for it goes over TCP, and HTTP/3 stays in use: it is
    /// dialled again once the connection that worked is gone.
    /// </summary>
    /// <param name="refuses">The server refuses the second QUIC connection.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void OpensAnotherHttp3ConnectionPastTheLimit(bool refuses)
    {
        Platform.RequireLinuxX64();
        var held = new List<(H3Peer Peer, ulong Stream)>();
        int tcpHeld = 1;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(
            () => Tcp("h2", hold: _ => SpinWait.SpinUntil(() => Volatile.Read(ref tcpHeld) == 0, 5_000)), t => t.Port, port => new RawH3Origin((peer, request) =>
            {
                if (request.Path == "/held")
                {
                    held.Add((peer, request.Stream));
                }
                else if (!refuses || peer.Number != 2)              // (else on a connection closed already)
                {
                    peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"h3#{peer.Number}"));
                }
            }, parameters: p => p with { InitialMaxStreamsBidi = 1 }, connected: peer =>
            {
                if (refuses && peer.Number == 2)
                {
                    peer.Connection.Close(H3Codes.ExcessiveLoad, application: true);
                }
            }, port: port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call full = engine.Send(upstream, "GET", "/held");
                Until(() => udp.Peers() is [{ Requests.Count: 1 }], "the only stream held");
                Volatile.Write(ref tcpHeld, 0);
                H2Call more = Get(engine, upstream, "/more");
                Assert.Equal((0, refuses ? 20 : 30), (more.Error, more.Version));
                Assert.Equal(2, udp.Peers().Count);
                udp.Do(_ => held[0].Peer.Answer(held[0].Stream, "last"u8.ToArray()));
                full.Wait();
                Assert.Equal((0, 30, "last"), (full.Error, full.Version, full.BodyText));
                if (refuses)
                {
                    EndHttp3(udp, 1);
                    Assert.Equal(0, Get(engine, upstream).Error);           // over TCP, whose connection is open
                    Until(() => udp.Peers().Count == 3, "HTTP/3's next dial");
                }
            }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
        }
    }
}
