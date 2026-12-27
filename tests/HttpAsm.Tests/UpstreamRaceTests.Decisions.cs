using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A race seen from the origin's side: not only that a request is answered, but which sides were dialled for it, when, how often,
/// and what the next request finds remembered. Mutation testing asked for these (2026-12-23): of 111 changes to the race's
/// decisions, 50 answered every request all the same - over another connection, a dial more, or a quarter of a second later.
/// </summary>
public sealed unsafe partial class UpstreamRaceTests
{
    /// <summary>-ETIMEDOUT.</summary>
    private const int Etimedout = -110;

    /// <summary>A TCP side whose answers name their connection: "h1#N TARGET" or "h2#N TARGET", N from 1.</summary>
    /// <param name="protocol">What each connection's TLS chooses, by its number.</param>
    /// <param name="released">A request for "/held" is answered once this is set (null: at once).</param>
    /// <param name="hold">Runs before each connection's handshake, or null.</param>
    /// <param name="streams">HTTP/2's SETTINGS_MAX_CONCURRENT_STREAMS.</param>
    /// <param name="once">Each connection answers one request and closes.</param>
    /// <returns>The origin.</returns>
    internal static RawH2Origin Numbered(Func<int, string> protocol, ManualResetEventSlim? released = null, Action<int>? hold = null,
        uint streams = 100, bool once = false) =>
        new((peer, index) =>
        {
            try
            {
                if (protocol(index) == "h2")
                {
                    peer.Handshake((3, streams));
                    while (peer.ReadRequest() is { } request)
                    {
                        Hold(request.Pseudo(":path"));
                        peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"h2#{index} {request.Pseudo(":path")}"));
                        if (once)
                        {
                            peer.Sync();                                    // the answer taken before the close
                            return;
                        }
                    }
                }
                else
                {
                    do
                    {
                        string target = peer.ReadHttp11Head().Split(' ', 3)[1];
                        Hold(target);
                        string body = $"h1#{index} {target}";
                        peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
                    }
                    while (!once);
                }
            }
            catch (IOException)
            {
                // the client closed
            }

            void Hold(string target)
            {
                if (target == "/held")
                {
                    released?.Wait(10_000);
                }
            }
        }, tls: index =>
        {
            hold?.Invoke(index);
            return UpstreamH2TlsTests.Engine(protocol(index));
        });

    /// <summary>The server ends an HTTP/3 connection (H3_NO_ERROR), and the client has read that when this returns.</summary>
    /// <param name="udp">The server.</param>
    /// <param name="peer">The connection's number.</param>
    private static void EndHttp3(RawH3Origin udp, int peer)
    {
        udp.Do(p => p.Connection.Close(H3Codes.NoError, application: true), peer);
        Pause.AtLeast(50);
    }

    /// <summary>One request's outcome.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="target">The target.</param>
    /// <returns>Its error and its body.</returns>
    private static (int Error, string Body) Outcome(H2Engine engine, nint upstream, string target)
    {
        H2Call call = Get(engine, upstream, target);
        return (call.Error, call.BodyText);
    }

    /// <summary>A handshake the server just ended is the client's too a moment later.</summary>
    /// <param name="opened">Released at each handshake's end.</param>
    /// <param name="what">Which, for the failure.</param>
    private static void Opened(SemaphoreSlim opened, string what)
    {
        Assert.True(opened.Wait(10_000), $"{what} never opened");
        Pause.AtLeast(50);
    }

    // ----------------------------------------------------------------------------------------- an origin of HTTP/1.1 and HTTP/3

    /// <summary>
    /// An idle HTTP/1.1 connection serves before any handshake would: while QUIC leads a dial that another request waits for, and
    /// when no connection of HTTP/3's is there though it worked last time. With none idle and HTTP/3 known to work, the dial is
    /// QUIC's: no HTTP/1.1 connection is made for the request.
    /// </summary>
    [Fact]
    public void ServesFromAnIdleHttp11ConnectionBeforeAnyHandshake()
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using var opened = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => "http/1.1", released), t => t.Port,
            port => Udp(port, connected: _ => opened.Release()));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h1#1 /1", Get(engine, upstream, "/1").BodyText);
                H2Call busy = engine.Send(upstream, "GET", "/held");        // its connection, busy from here
                Pause.AtLeast(250);                                         // (a slow handshake: TCP joins the next dial late)
                udp.Asleep = false;
                Opened(opened, "HTTP/3, in the background");
                Assert.Equal("h3 /2", Get(engine, upstream, "/2").BodyText);
                EndHttp3(udp, 1);
                udp.Asleep = true;

                var clock = Stopwatch.StartNew();
                H2Call first = engine.Send(upstream, "GET", "/a");
                Pause.AtLeast(30);
                int dialled = tcp.Connections;
                if (clock.ElapsedMilliseconds < 100)
                {
                    Assert.Equal(1, dialled);                               // QUIC's dial, TCP's joining 250 ms behind the beginning of the turn that took the request, which a busy machine draws out
                }

                released.Set();
                busy.Wait();
                Assert.Equal("h1#1 /held", busy.BodyText);
                int before = tcp.Connections;
                Assert.StartsWith("h1#", Get(engine, upstream, "/b").BodyText, StringComparison.Ordinal);
                Assert.Equal(before, tcp.Connections);                      // idle now: it did not wait with the other
                udp.Asleep = false;
                first.Wait();
                Assert.Equal(0, first.Error);
                Opened(opened, "HTTP/3, again");

                EndHttp3(udp, 2);
                udp.Asleep = true;
                before = tcp.Connections;
                Assert.StartsWith("h1#", Get(engine, upstream, "/c").BodyText, StringComparison.Ordinal);
                Assert.Equal(before, tcp.Connections);
                udp.Asleep = false;
            }, udp: udp);
        }
    }

    /// <summary>
    /// Where TCP is known to speak HTTP/1.1, each request dials for itself at once, while HTTP/3 shakes hands in the background:
    /// none waits for another's handshake to learn the protocol again, and the background's dial is no connection of the three
    /// the member may have.
    /// </summary>
    [Fact]
    public void DialsForEachRequestOfAnHttp11Origin()
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using var go = new ManualResetEventSlim();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Numbered(_ => "http/1.1", released, index =>
        {
            if (index > 1)
            {
                go.Wait(10_000);
            }
        }), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h1#1 /1", Get(engine, upstream, "/1").BodyText);
                H2Call[] calls = [engine.Send(upstream, "GET", "/held"), engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b")];
                var clock = Stopwatch.StartNew();
                Until(() => tcp.Connections == 3, "a connection for each of the two, their handshakes held");
                Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);        // (HTTP/3's dial ends after 9 s, and frees a place)
                go.Set();
                released.Set();
                foreach (H2Call call in calls)
                {
                    call.Wait();
                    Assert.Equal((0, 11), (call.Error, call.Version));
                }

                Assert.Equal((3, 1), (tcp.Connections, udp.Clients));
            }, o => o with { MaxConnections = 3, ConnectTimeoutMs = 9_000 });
        }
    }

    /// <summary>Requests an HTTP/3 server sends lower go the same way there: each on an HTTP/1.1 connection of its own at once.</summary>
    [Fact]
    public void SendsRequestsLowerEachOnAnHttp11ConnectionOfItsOwn()
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using var go = new ManualResetEventSlim();
        using var opened = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => "http/1.1", released, index =>
        {
            if (index > 1)
            {
                go.Wait(10_000);
            }
        }), t => t.Port, port => Udp(port, (peer, request) => peer.Connection.ResetStream(request.Stream, VersionFallback),
            connected: _ => opened.Release()));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h1#1 /1", Get(engine, upstream, "/1").BodyText);
                H2Call busy = engine.Send(upstream, "GET", "/held");
                Pause.AtLeast(50);
                udp.Asleep = false;
                Opened(opened, "HTTP/3");
                H2Call[] lower = [engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b")];
                Until(() => tcp.Connections == 3, "a connection for each, their handshakes held");
                go.Set();
                released.Set();
                foreach (H2Call call in lower.Append(busy))
                {
                    call.Wait();
                    Assert.Equal((0, 11), (call.Error, call.Version));
                }
            }, udp: udp);
        }
    }

    /// <summary>
    /// A TCP server that chose HTTP/1.1 once and HTTP/2 when a race dialled it again is HTTP/2's from then on: two requests after
    /// that wait on one connection, where an HTTP/1.1 origin's would dial two.
    /// </summary>
    [Fact]
    public void ForgetsHttp11OnceTcpChoosesHttp2()
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        using var opened = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(index => index == 1 ? "http/1.1" : "h2", hold: index =>
        {
            if (index > 2)
            {
                go.Wait(10_000);
            }
        }, once: true), t => t.Port, port => Udp(port, connected: _ => opened.Release()));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h1#1 /1", Get(engine, upstream, "/1").BodyText);
                udp.Asleep = false;
                Opened(opened, "HTTP/3, in the background");
                Assert.Equal("h3 /2", Get(engine, upstream, "/2").BodyText);
                EndHttp3(udp, 1);
                udp.Asleep = true;
                Assert.Equal("h2#2 /3", Get(engine, upstream, "/3").BodyText);      // QUIC leads, TCP joins, and chooses h2
                Pause.AtLeast(50);                                                  // its connection closed
                H2Call[] calls = [engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/b")];
                Until(() => tcp.Connections == 3, "TCP's dial");
                Pause.AtLeast(150);
                Assert.Equal(3, tcp.Connections);                                   // one for both
                go.Set();
                udp.Asleep = false;
                foreach (H2Call call in calls)
                {
                    call.Wait();
                    Assert.Equal(0, call.Error);
                }
            }, udp: udp);
        }
    }

    // ------------------------------------------------------------------------------------------------ HTTP/3 in the background

    /// <summary>
    /// While HTTP/3 shakes hands in the background no request waits for it: those past the TCP connection's one stream wait there
    /// and are answered as it frees - also where the member may have a single connection, for the background's is none of its.
    /// </summary>
    /// <param name="rested">HTTP/3's dial is the one its rest's end brought (it was refused at first), beside TCP's open
    /// connection; else the side of the race that TCP won.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void KeepsItsQueueOnTcpWhileHttp3DialsBehind(bool rested)
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using var released = new ManualResetEventSlim();
            using RawH2Origin tcp = Numbered(_ => "h2", released, streams: 1);
            bool taken = false;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                if (rested)
                {
                    Assert.Equal("h2#1 /first", Get(engine, upstream, "/first").BodyText);
                    Pause.AtLeast(5);
                }

                UdpProbe udp;
                try
                {
                    udp = new UdpProbe(tcp.Port);
                }
                catch (SocketException)
                {
                    taken = true;                                                   // another process's: again, on another port
                    return;
                }

                using (udp)
                {
                    H2Call held = engine.Send(upstream, "GET", "/held");
                    Until(() => tcp.Protocols.Count == 1 && udp.Clients == 1, "both handshakes");
                    Pause.AtLeast(100);
                    H2Call[] calls = [.. Enumerable.Range(0, 3).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                    Pause.AtLeast(50);
                    var clock = Stopwatch.StartNew();
                    released.Set();
                    held.Wait();
                    for (int i = 0; i < 3; i++)
                    {
                        calls[i].Wait();
                        Assert.Equal((0, $"h2#1 /{i}"), (calls[i].Error, calls[i].BodyText));
                    }

                    Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);            // QUIC's window is 9 s
                    Assert.Equal((1, 1), (tcp.Connections, udp.Clients));
                }
            }, o => o with { MaxConnections = 1, ConnectTimeoutMs = 9_000, QuicRestMs = 1 });
            if (!taken)
            {
                return;
            }

            Assert.True(attempt < 20, "the port was taken every time");
        }
    }

    /// <summary>
    /// HTTP/3's dial in the background leads again once TCP's connection is gone - here with TCP's port refusing from then on -:
    /// every request after waits on that one dial, though several connections are allowed. (In one of ten tries at least: QUIC
    /// has 100 ms from the refusal.)
    /// </summary>
    [Fact]
    public void LeadsAgainWithTheDialItHas()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => "h2", once: true), t => t.Port, port => Udp(port));
            using (tcp)
            using (udp)
            {
                udp.Asleep = true;
                bool late = false;
                Race(udp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    Assert.Equal("h2#1 /1", Get(engine, upstream, "/1").BodyText);
                    tcp.Refuse();
                    Pause.AtLeast(50);
                    H2Call first = engine.Send(upstream, "GET", "/a");
                    Pause.AtLeast(15);                                              // TCP refused: HTTP/3's dial alone
                    H2Call[] calls = [first, engine.Send(upstream, "GET", "/a"), engine.Send(upstream, "GET", "/a")];
                    Pause.AtLeast(5);
                    udp.Asleep = false;
                    foreach (H2Call call in calls)
                    {
                        call.Wait();
                        late |= call.Error == DialError.Of(Econnrefused);
                        Assert.True(late || (call.Error, call.BodyText) == (0, "h3 /a"), $"{call.Error} {call.BodyText}");
                    }

                    Assert.True(late || udp.Peers().Count == 1, $"{udp.Peers().Count} dials");
                }, o => o with { ConnectTimeoutMs = 9_000, Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
                if (!late)
                {
                    return;
                }
            }

            Assert.True(attempt < 10, "HTTP/3 opened too late ten times over");
        }
    }

    /// <summary>
    /// The rest over, a dial of TCP's own brings HTTP/3's beside it at once - no second request is needed -, and once that worked
    /// QUIC leads: the next dial is its alone (in one of ten at least: TCP joins a handshake slower than the last).
    /// </summary>
    [Fact]
    public void LeadsWithHttp3OnceItCameBack()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using var go = new ManualResetEventSlim();
            using var opened = new SemaphoreSlim(0);
            using RawH2Origin tcp = Numbered(_ => "h2", once: true, hold: index =>
            {
                if (index > 2)
                {
                    go.Wait(10_000);
                }
            });
            bool taken = false;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h2#1 /1", Get(engine, upstream, "/1").BodyText);      // refused over UDP: HTTP/3 rests
                RawH3Origin udp;
                try
                {
                    udp = Udp(tcp.Port, connected: _ => opened.Release());
                }
                catch (SocketException)
                {
                    taken = true;                                                   // another process's by now: again
                    return;
                }

                using (udp)
                {
                    udp.Asleep = true;                                              // (HTTP/3 might open first)
                    Pause.AtLeast(400);
                    Assert.Equal("h2#2 /2", Get(engine, upstream, "/2").BodyText);  // the connection before had closed
                    udp.Asleep = false;
                    Opened(opened, "HTTP/3's dial beside TCP's own");
                    Assert.Equal("h3 /3", Get(engine, upstream, "/3").BodyText);
                    bool alone = false;
                    for (int i = 1; i <= 10 && !alone; i++)
                    {
                        EndHttp3(udp, i);
                        int before = tcp.Connections;
                        Assert.Equal((0, "h3 /4"), Outcome(engine, upstream, "/4"));
                        alone = tcp.Connections == before;
                    }

                    Assert.True(alone, "TCP was dialled beside HTTP/3 ten times over");
                    go.Set();
                    udp.AssertNoFailure();
                }
            }, o => o with { QuicRestMs = 300 });
            if (!taken)
            {
                return;
            }

            Assert.True(attempt < 20, "the port was taken every time");
        }
    }

    /// <summary>
    /// A request that waits for a connection - the one HTTP/1.1 connection the member may have is busy - goes over HTTP/3 the
    /// moment that opens, not at its next look a quarter of a second later (in one of five tries at least within 150 ms).
    /// </summary>
    [Fact]
    public void SendsWhatWaitedTheMomentHttp3Opens()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using var released = new ManualResetEventSlim();
            (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => "http/1.1", released), t => t.Port, port => Udp(port));
            using (tcp)
            using (udp)
            {
                udp.Asleep = true;
                long took = 0;
                Race(tcp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    H2Call held = engine.Send(upstream, "GET", "/held");
                    Until(() => tcp.Protocols.Count == 1, "TCP's handshake");
                    Pause.AtLeast(50);
                    var clock = Stopwatch.StartNew();
                    H2Call waiting = engine.Send(upstream, "GET", "/waiting");
                    udp.Asleep = false;
                    waiting.Wait();
                    took = clock.ElapsedMilliseconds;
                    Assert.Equal((0, "h3 /waiting"), (waiting.Error, waiting.BodyText));
                    released.Set();
                    held.Wait();
                    Assert.Equal((0, "h1#1 /held"), (held.Error, held.BodyText));
                }, o => o with { MaxConnections = 1 }, udp: udp);
                if (took < 150)
                {
                    return;
                }
            }

            Assert.True(attempt < 5, "a waiting request went to HTTP/3 only at its next look, five times over");
        }
    }

    /// <summary>An HTTP/3 connection that opened in the background and ended before any request came says nothing of the origin:
    /// the next dial is QUIC's still.</summary>
    [Fact]
    public void HoldsAnIdleConnectionsEndAgainstNoOne()
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        using var opened = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => "h2", once: true, hold: index =>
        {
            if (index > 1)
            {
                go.Wait(10_000);
            }
        }), t => t.Port, port => Udp(port, connected: _ => opened.Release()));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h2#1 /1", Get(engine, upstream, "/1").BodyText);
                udp.Asleep = false;
                Opened(opened, "HTTP/3, in the background");
                EndHttp3(udp, 1);
                Assert.Equal((0, "h3 /2"), Outcome(engine, upstream, "/2"));
                go.Set();
            }, udp: udp);
        }
    }

    /// <summary>What a working HTTP/3 connection leaves unanswered when it breaks goes again over HTTP/3: a connection that had
    /// answered before says nothing against the protocol.</summary>
    [Fact]
    public void RepeatsOverHttp3WhatAWorkingConnectionLost()
    {
        Platform.RequireLinuxX64();
        int served = 0;
        (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port, port => Udp(port, (peer, request) =>
        {
            if (peer.Number == 1 && ++served > 2)
            {
                peer.Connection.Close(H3Codes.InternalError, application: true);
            }
            else
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"h3#{peer.Number} {request.Path}"));
            }
        }));
        using (tcp)
        using (udp)
        {
            Race(udp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h3#1 /1", Get(engine, upstream, "/1").BodyText);
                Assert.Equal("h3#1 /2", Get(engine, upstream, "/2").BodyText);
                Assert.Equal("h3#2 /3", Get(engine, upstream, "/3").BodyText);      // (TCP's side never says a word)
                Assert.Equal("h3#2 /4", Get(engine, upstream, "/4").BodyText);
            }, udp: udp);
        }
    }

    // ----------------------------------------------------------------------------------------- when TCP joins, and what it holds

    /// <summary>
    /// A known origin whose last handshake took a second: TCP joins the next dial after RFC 8305's quarter of a second, not after
    /// half as long again as that; and HTTP/3's side goes on beside it, to answer when it can.
    /// </summary>
    [Fact]
    public void LetsTcpJoinSoonAndHttp3GoOn()
    {
        Platform.RequireLinuxX64();
        (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port, port => Udp(port));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(udp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call first = engine.Send(upstream, "GET", "/1");
                Pause.AtLeast(1_000);
                udp.Asleep = false;
                first.Wait();
                Assert.Equal((0, "h3 /1"), (first.Error, first.BodyText));
                EndHttp3(udp, 1);
                udp.Asleep = true;
                int before = tcp.Connections().Count;
                var clock = Stopwatch.StartNew();
                H2Call second = engine.Send(upstream, "GET", "/2");
                Until(() => tcp.Connections().Count > before, "TCP's side");
                Assert.InRange(clock.ElapsedMilliseconds, 200, 1_000);
                Pause.AtLeast(100);
                udp.Asleep = false;
                second.Wait();
                Assert.Equal((0, "h3 /2"), (second.Error, second.BodyText));
            }, o => o with { ConnectTimeoutMs = 9_000 }, udp: udp);
        }
    }

    /// <summary>A handshake somewhat slower than the last - 200 ms after 150 - brings no TCP connection: it has half as long again
    /// (in one of eight tries at least, on a machine that keeps time).</summary>
    [Fact]
    public void GivesAKnownOriginHalfAsLongAgain()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            (TcpProbe tcp, RawH3Origin udp) = OnePort(() => new TcpProbe(), p => p.Port, port => Udp(port));
            using (tcp)
            using (udp)
            {
                Race(udp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    foreach (int ms in (int[])[150, 195])
                    {
                        udp.Asleep = true;
                        H2Call call = engine.Send(upstream, "GET", $"/{ms}");
                        Pause.AtLeast(ms);
                        udp.Asleep = false;
                        call.Wait();
                        Assert.Equal((0, $"h3 /{ms}"), (call.Error, call.BodyText));
                        if (ms == 150)
                        {
                            EndHttp3(udp, 1);
                        }
                    }
                }, udp: udp);
                if (tcp.Connections().Count == 1)
                {
                    return;                                                         // the first dial's own
                }
            }

            Assert.True(attempt < 8, "TCP joined a dial that took a third longer than the last, eight times over");
        }
    }

    /// <summary>
    /// HTTP/3 refused where the round trip is a second (<see cref="HoldsTheTlsHandshakeForQuicsAnswer"/>'s listener): TLS then
    /// waits for nothing. Refused before TCP connected, it starts with the connection; refused while it is held, at once.
    /// </summary>
    /// <param name="during">QUIC's server refuses during the hold (it answers with no version in common), else before it: nothing
    /// is on the UDP port.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void HoldsNoTlsHandshakeOnceQuicFailed(bool during)
    {
        Platform.RequireLinuxX64();
        (TcpProbe tcp, Socket? udp) = OnePort<TcpProbe, Socket?>(() => new TcpProbe(accept: false), p => p.Port, port =>
        {
            if (!during)
            {
                return null;
            }

            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            try
            {
                socket.Bind(new IPEndPoint(IPAddress.Loopback, port));
                return socket;
            }
            catch (SocketException)
            {
                socket.Dispose();
                throw;
            }
        });
        using (tcp)
        using (udp)
        {
            int fillers = tcp.Fill();
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call call = engine.Send(upstream, "GET", "/");
                Pause.AtLeast(50);
                tcp.Accept();
                Until(() => tcp.Connections().Count > fillers, "the client's connection");
                if (during)
                {
                    Pause.AtLeast(30);
                    Assert.True(H3ClientEdgesTests.Negotiate(udp!) > 0, "no Version Negotiation was made");
                }

                Until(() => tcp.Connections().Exists(c => c.Octets > 0), "the ClientHello");
                TcpProbe.Connection client = tcp.Connections().Single(c => c.Octets > 0);
                Assert.InRange(client.FirstOctetAt!.Value - client.AcceptedAt, 0, 200);      // (held, it would wait 254 ms)
                engine.Cancel(call);
                call.Wait();
                Assert.Equal(Ecanceled, call.Error);
            }, o => o with { ConnectTimeoutMs = 8_000 });
        }
    }

    // ----------------------------------------------------------------------------------------------------- ends and failures

    /// <summary>TCP's server accepts and never speaks TLS, QUIC's never speaks at all: the request fails, ETIMEDOUT as a dial's (<see cref="DialError"/>), when
    /// the dial's window ends - TLS's after its hold too.</summary>
    [Fact]
    public void EndsWithTheDialsWindowWhereNeitherSideSpeaks()
    {
        Platform.RequireLinuxX64();
        (TcpProbe tcp, UdpProbe udp) = OnePort(() => new TcpProbe(), p => p.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                var clock = Stopwatch.StartNew();
                Assert.Equal(DialError.Of(Etimedout), Get(engine, upstream).Error);
                Assert.InRange(clock.ElapsedMilliseconds, 600, 3_000);
            }, o => o with { ConnectTimeoutMs = 700 });
        }
    }

    /// <summary>TCP's failure leaves QUIC's side twice the time it took and a little more, but never more than its own window: here
    /// 500 ms into one of 900.</summary>
    [Fact]
    public void GivesQuicNoLongerThanItsWindowOnceTcpFailed()
    {
        Platform.RequireLinuxX64();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("spdy/3", hold: _ => Pause.AtLeast(500)), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                var clock = Stopwatch.StartNew();
                Assert.Equal(NoApplicationProtocol, Get(engine, upstream).Error);
                Assert.InRange(clock.ElapsedMilliseconds, 800, 1_450);              // (500 + 2 x 500 + 100 would be 1,600)
                Assert.Equal(1, tcp.Connections);
            }, o => o with { ConnectTimeoutMs = 900 });
        }
    }

    /// <summary>An origin whose TCP port refuses and whose HTTP/3 takes 30 ms to answer is reached all the same: a refusal that took
    /// no time leaves QUIC's side 100 ms (in one of ten tries at least).</summary>
    [Fact]
    public void WaitsAMomentForQuicWhereTcpRefuses()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            (TcpClosedPort tcp, RawH3Origin udp) = OnePort(() => new TcpClosedPort(), p => p.Port, port => Udp(port));
            using (tcp)
            using (udp)
            {
                udp.Asleep = true;
                int error = 0;
                Race(udp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    H2Call call = engine.Send(upstream, "GET", "/");
                    Pause.AtLeast(30);
                    udp.Asleep = false;
                    call.Wait();
                    error = call.Error;
                }, udp: udp);
                if (error == 0)
                {
                    return;
                }
            }

            Assert.True(attempt < 10, "a request failed as TCP refused, ten times over, HTTP/3 being about to answer");
        }
    }

    /// <summary>
    /// A request that waited on TCP's side alone goes to QUIC's when TCP fails. QUIC's side is past its lifetime by then - TCP
    /// joined 150 ms later -, so the second request queued on TCP's; TLS fails, HTTP/3 opens, and both are answered there.
    /// </summary>
    [Fact]
    public void HandsWhatWaitedOnTcpToQuicWhenTcpFails()
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("spdy/3", hold: _ => go.Wait(10_000)), t => t.Port, port => Udp(port));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call slow = engine.Send(upstream, "GET", "/slow");
                Pause.AtLeast(100);                                 // a handshake of 100 ms: TCP joins the next after 154
                udp.Asleep = false;
                slow.Wait();
                Assert.Equal((0, "h3 /slow"), (slow.Error, slow.BodyText));
                Pause.AtLeast(250);                                 // past its lifetime: the next request dials
                udp.Asleep = true;
                int before = tcp.Connections;
                H2Call first = engine.Send(upstream, "GET", "/a");
                Pause.AtLeast(270);                                 // QUIC's side 270 ms old, TCP's 116
                H2Call second = engine.Send(upstream, "GET", "/b");
                Until(() => tcp.Connections > before, "TCP's side");
                Pause.AtLeast(20);
                go.Set();
                Until(() => tcp.Protocols.Count == 2, "TCP's failures");    // (the first dial's, let go long since, too)
                Pause.AtLeast(20);
                udp.Asleep = false;
                first.Wait();
                second.Wait();
                Assert.Equal((0, "h3 /a", 0, "h3 /b"), (first.Error, first.BodyText, second.Error, second.BodyText));
            }, o => o with { LifetimeMs = 200, ConnectTimeoutMs = 9_000 }, udp: udp);
        }
    }

    /// <summary>
    /// A connection past its lifetime while it still shook hands closes when its race is decided, whichever side it is: TCP's as
    /// HTTP/3 opens, though its server never spoke; and QUIC's as TCP opens - it probes no more, where the one of the race after
    /// it does.
    /// </summary>
    /// <param name="quic">HTTP/3 opens; else TCP.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void ClosesTheLosingSideOfARetiredRace(bool quic)
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        (IDisposable tcp, IDisposable udp) = OnePort<IDisposable, IDisposable>(() => quic ? new TcpProbe() : Tcp("h2", hold: _ => go.Wait(10_000)),
            t => t is TcpProbe p ? p.Port : ((RawH2Origin)t).Port, port => quic ? Udp(port) : new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            if (udp is RawH3Origin asleep)
            {
                asleep.Asleep = true;
            }

            Race(tcp is TcpProbe q ? q.Port : ((RawH2Origin)tcp).Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call first = engine.Send(upstream, "GET", "/a");
                Pause.AtLeast(80);
                H2Call second = engine.Send(upstream, "GET", "/b");                 // both sides retired: a race of its own
                Pause.AtLeast(20);
                go.Set();
                if (udp is RawH3Origin awake)
                {
                    awake.Asleep = false;
                }

                first.Wait();
                second.Wait();
                Assert.Equal((0, 0), (first.Error, second.Error));
                if (tcp is TcpProbe probe)
                {
                    Assert.Equal(2, probe.Connections().Count);
                    var clock = Stopwatch.StartNew();
                    Until(() => probe.Connections().TrueForAll(c => c.Closed), "both TCP sides' close");
                    Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);            // the dial's window is 9 s
                }
                else
                {
                    var silent = (UdpProbe)udp;
                    int[] before = silent.Datagrams();
                    Assert.Equal(2, before.Length);
                    Pause.AtLeast(1_500);                                           // (a probe timeout is a second)
                    int[] after = silent.Datagrams();
                    Assert.Equal(before[0], after[0]);
                    Assert.True(after[1] > before[1], "the second race's QUIC side gave up in the background");
                }
            }, o => o with { LifetimeMs = 50, ConnectTimeoutMs = 9_000 });
        }
    }

    /// <summary>
    /// HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS on a raced member whose HTTP/3 never answers: past the server's stream limit
    /// another connection opens over TCP, up to max_connections (2 here) of them - HTTP/3's dial in the background counts for none -,
    /// and one that closed leaves its place to the next, whose request does not wait for the other's stream. HTTP/3 is dialled once.
    /// </summary>
    [Fact]
    public void OpensAnotherHttp2ConnectionBesideHttp3sDial()
    {
        Platform.RequireLinuxX64();
        using var first = new ManualResetEventSlim();
        using var second = new ManualResetEventSlim();
        int held = 0;
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2", (peer, index) =>
        {
            peer.Handshake((3, 1));                                                 // SETTINGS_MAX_CONCURRENT_STREAMS 1
            while (peer.ReadRequest() is { } request)
            {
                string target = request.Pseudo(":path");
                if (target == "/held")
                {
                    Interlocked.Increment(ref held);
                    (index == 1 ? first : second).Wait(10_000);
                }

                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"h2#{index} {target}"));
                if (target == "/held" && index == 1)
                {
                    peer.Sync();                                                    // the answer taken before the close
                    return;
                }
            }
        }), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal((0, "h2#1 /1"), Outcome(engine, upstream, "/1"));      // (its SETTINGS came before the answer)
                H2Call one = engine.Send(upstream, "GET", "/held");
                Until(() => Volatile.Read(ref held) == 1, "the first connection's only stream");
                Assert.Equal((0, "h2#2 /2"), Outcome(engine, upstream, "/2"));
                H2Call two = engine.Send(upstream, "GET", "/held");
                Until(() => Volatile.Read(ref held) == 2, "the second's");
                H2Call three = engine.Send(upstream, "GET", "/3");
                Pause.AtLeast(50);
                Assert.Equal((2, -1), (tcp.Connections, three.Status));             // max_connections: it waits for a stream
                first.Set();
                one.Wait();
                Assert.Equal((0, "h2#1 /held"), (one.Error, one.BodyText));
                three.Wait();
                Assert.Equal((0, "h2#3 /3"), (three.Error, three.BodyText));        // while the second's stream is held still
                second.Set();
                two.Wait();
                Assert.Equal((0, "h2#2 /held"), (two.Error, two.BodyText));
                Assert.Equal((3, 1), (tcp.Connections, udp.Clients));
            }, o => o with { ConnectTimeoutMs = 9_000, MaxConnections = 2, Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections });
        }
    }

    /// <summary>
    /// The same count when the background dial is past the connections' lifetime (800 ms here), and the request that finds it so
    /// retires it: gone, it leaves no place - a member at max_connections (1) stays there, and the request waits for its
    /// connection's stream. (In one of ten tries at least: the TCP connection has to be younger than its lifetime still.)
    /// </summary>
    [Fact]
    public void LeavesNoPlaceForADialItRetired()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using var released = new ManualResetEventSlim();
            int held = 0;
            (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2", (peer, index) =>
            {
                peer.Handshake((3, 1));                                             // SETTINGS_MAX_CONCURRENT_STREAMS 1
                while (peer.ReadRequest() is { } request)
                {
                    string target = request.Pseudo(":path");
                    if (target == "/held")
                    {
                        Interlocked.Increment(ref held);
                        released.Wait(10_000);
                    }

                    peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"h2#{index} {target}"));
                    if (target == "/last")
                    {
                        peer.Sync();                                                // the answer taken before the close
                        return;
                    }
                }
            }), t => t.Port, port => new UdpProbe(port));
            using (tcp)
            using (udp)
            {
                bool late = false;
                Race(tcp.Port, upstream =>
                {
                    using var engine = new H2Engine();
                    var dial = Stopwatch.StartNew();
                    Assert.Equal("h2#1 /1", Get(engine, upstream, "/1").BodyText);
                    Pause.AtLeast(450);
                    Assert.Equal("h2#1 /last", Get(engine, upstream, "/last").BodyText);
                    Pause.AtLeast(20);                                              // its end read
                    var young = Stopwatch.StartNew();
                    late = Get(engine, upstream, "/2").BodyText != "h2#2 /2";
                    H2Call one = engine.Send(upstream, "GET", "/held");
                    Until(() => Volatile.Read(ref held) == 1, "the connection's only stream");
                    Pause.AtLeast((int)Math.Max(1, 820 - dial.ElapsedMilliseconds)); // HTTP/3's dial is past its lifetime
                    H2Call two = engine.Send(upstream, "GET", "/3");
                    Pause.AtLeast(50);
                    int connections = tcp.Connections;
                    late |= young.ElapsedMilliseconds > 700;
                    released.Set();
                    one.Wait();
                    two.Wait();
                    Assert.True(late || (connections, two.BodyText) == (2, "h2#2 /3"), $"{connections} connections, {two.BodyText}");
                }, o => o with
                {
                    ConnectTimeoutMs = 9_000, MaxConnections = 1, LifetimeMs = 800, Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections,
                });
                if (!late)
                {
                    return;
                }
            }

            Assert.True(attempt < 10, "the connection was past its lifetime too, ten times over");
        }
    }

    // --------------------------------------------------------------------------------------------- sent lower, during a race

    /// <summary>
    /// A request sent lower waits for TCP though HTTP/3 opens meanwhile: <see cref="KeepsARequestSentLowerOnItsTcpSide"/>'s race,
    /// won by QUIC's side. The other request goes over it at once; this one is answered once TCP's handshake ends - TCP's side
    /// stays for it - and was sent over HTTP/3 once.
    /// </summary>
    [Fact]
    public void KeepsARequestSentLowerForTcpWhenHttp3Opens()
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        Tuple<H3Peer, ulong>? lower = null;
        int seen = 0;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => "h2", hold: _ => go.Wait(10_000)), t => t.Port,
            port => Udp(port, (peer, request) =>
            {
                if (request.Path != "/lower")
                {
                    peer.Answer(request.Stream, Encoding.Latin1.GetBytes("h3 " + request.Path));
                    return;
                }

                Interlocked.Increment(ref seen);
                Volatile.Write(ref lower, Tuple.Create(peer, request.Stream));
                peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 4), fin: false);
            }));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call one = engine.Send(upstream, "GET", "/lower");
                Until(() => Volatile.Read(ref lower) is not null, "the first request");
                Pause.AtLeast(50);                                          // GOAWAY read: off the list
                udp.Asleep = true;
                int before = tcp.Connections;
                H2Call other = engine.Send(upstream, "GET", "/other");
                Until(() => tcp.Connections > before, "TCP's side");
                udp.Do(_ => lower!.Item1.Connection.ResetStream(lower.Item2, VersionFallback));
                Pause.AtLeast(50);                                          // it waits on TCP's side now
                udp.Asleep = false;
                other.Wait();
                Assert.Equal((0, "h3 /other"), (other.Error, other.BodyText));
                Pause.AtLeast(50);
                go.Set();
                one.Wait();
                Assert.Equal((0, 20), (one.Error, one.Version));
                Assert.Equal(1, Volatile.Read(ref seen));
            }, o => o with { ConnectTimeoutMs = 9_000 }, udp: udp);
        }
    }

    /// <summary>
    /// (C4d) TCP's connections take requests though HTTP/3 shakes hands in the background, which counts for none of them: here two, as many
    /// as may be, one stream each, the first of them closed and another dialled in its place meanwhile. A request that finds
    /// both full waits for a stream there, and has the first.
    /// </summary>
    [Fact]
    public void QueuesOnTcpsConnectionsWhileHttp3DialsBehindThem()
    {
        Platform.RequireLinuxX64();
        using var held = new UpstreamH2Tests.Holds();
        (RawH2Origin tcp, UdpProbe udp) = OnePort(() => Tcp("h2", (peer, index) => UpstreamH2Tests.ServeHeld(peer, index, held, request =>
        {
            if (request.Pseudo(":path") == "/held/1")
            {
                peer.SendGoAway(request.Stream, H2Peer.NoError);                // (it closes once this was answered)
            }

            return true;
        })), t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("1 /a", Get(engine, upstream, "/a").BodyText);     // TCP won: HTTP/3's dial goes on behind it
                H2Call one = engine.Send(upstream, "GET", "/held/1");
                Assert.Equal(1, held.Arrived("/held/1"));
                H2Call two = engine.Send(upstream, "GET", "/held/2");
                Assert.Equal(2, held.Arrived("/held/2"));
                held.Release("/held/1");
                one.Wait();
                Pause.AtLeast(50);                                              // the first connection is gone
                H2Call three = engine.Send(upstream, "GET", "/held/3");
                Assert.Equal(3, held.Arrived("/held/3"));
                H2Call waits = engine.Send(upstream, "GET", "/waits");
                Pause.AtLeast(50);
                Assert.Equal(-1, waits.Status);
                held.Release("/held/2");
                waits.Wait();
                Assert.Equal((0, "2 /waits"), (waits.Error, waits.BodyText));
                held.Release("/held/3");
                two.Wait();
                three.Wait();
                Assert.Equal((3, 1), (tcp.Connections, udp.Clients));           // (HTTP/3's one dial still under way)
            }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections, MaxConnections = 2, ConnectTimeoutMs = 9_000 });
        }
    }

    /// <summary>
    /// (C5) A raced member that may have one connection waits for no answer on one that its server sent away: the race dials another at once, while HTTP/3 shakes hands in the background and where it rests.
    /// </summary>
    /// <param name="rests">HTTP/3 was refused and is not tried for a while; else its server says nothing, and its first dial is still under way.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void DialsAnotherWhereItsOneWasSentAway(bool rests)
    {
        Platform.RequireLinuxX64();
        using var held = new UpstreamH2Tests.Holds();
        int came = 0;
        RawH2Origin Origin() => Tcp("h2", (peer, index) => UpstreamH2Tests.ServeSentAway(peer, index, held, sentAway: true, "h2#", ref came));
        (RawH2Origin tcp, IDisposable udp) = rests ? (Origin(), (IDisposable)new MemoryStream()) : OnePort<RawH2Origin, IDisposable>(Origin, t => t.Port, port => new UdpProbe(port));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h2#1 /1", Get(engine, upstream, "/1").BodyText);
                H2Call last = engine.Send(upstream, "GET", "/held");
                Assert.Equal(1, held.Arrived("/held"));
                var clock = Stopwatch.StartNew();
                H2Call next = Get(engine, upstream, "/2");
                Assert.Equal((0, "h2#2 /2", -1), (next.Error, next.BodyText, last.Status));
                Assert.InRange(clock.ElapsedMilliseconds, 0, 5_000);            // (nor for the end of HTTP/3's dial, which has nine seconds)
                held.Release("/held");
                last.Wait();
                Assert.Equal((0, "h2#1 /held", 2), (last.Error, last.BodyText, tcp.Connections));
            }, o => o with { MaxConnections = 1, ConnectTimeoutMs = 9_000 });
        }
    }

    /// <summary>
    /// (C5) One whose TCP side speaks HTTP/1.1, and whose HTTP/3 was refused and rests, has the next request wait for the connection that it has: that one takes it behind its answer. (Another member stands before it, in the clear and as full: what is
    /// known of HTTP/3 is known of each.)
    /// </summary>
    [Fact]
    public void WaitsForHttp11sOneWhereHttp3Rests()
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var before = new RawUpstream((socket, _) =>
        {
            if (RawUpstream.TryReadHead(socket, out string _, out List<byte> _))
            {
                over.Wait(20_000);
                socket.Send("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nbusy"u8);
            }
        });
        using RawH2Origin tcp = Numbered(_ => "http/1.1", released);
        UpstreamMember* members = stackalloc UpstreamMember[2];
        members[0] = new UpstreamMember { Address = HttpAsmAddress.Loopback(before.Port) };
        members[1] = new UpstreamMember { Address = HttpAsmAddress.Loopback(tcp.Port), Flags = UpstreamAbi.MemberRaced };
        Race(tcp.Port, upstream =>
        {
            using var engine = new H2Engine();
            H2Call busy = engine.Send(upstream, "GET", "/busy");
            Assert.Equal("h1#1 /1", Get(engine, upstream, "/1").BodyText);
            H2Call last = engine.Send(upstream, "GET", "/held"), next = engine.Send(upstream, "GET", "/2");
            Pause.AtLeast(400);                                                 // (longer than a waiting request's own look, a quarter of a second)
            Assert.Equal((-1, 1), (next.Status, tcp.Connections));
            released.Set();
            last.Wait();
            next.Wait();
            Assert.Equal((0, "h1#1 /held", 0, "h1#1 /2", 1), (last.Error, last.BodyText, next.Error, next.BodyText, tcp.Connections));
            over.Set();
            busy.Wait();
            Assert.Equal((0, "busy", 1), (busy.Error, busy.BodyText, before.Connections));
        }, o => o with { Members = members, MemberCount = 2, MaxConnections = 1 });
    }

    /// <summary>
    /// (C5) But where HTTP/3 carried the requests to the last, and its connection was sent away, that leads the next dial at once, whatever TCP speaks.
    /// </summary>
    [Fact]
    public void DialsHttp3AnewWhereItsOneWasSentAway()
    {
        Platform.RequireLinuxX64();
        bool deaf = true;
        Tuple<H3Peer, ulong>? held = null;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("http/1.1", (peer, _) =>
        {
            string body = "h1 " + peer.ReadHttp11Head().Split(' ', 3)[1];
            peer.SendRaw(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
        }), t => t.Port, port => Udp(port, (peer, request) =>
        {
            if (request.Path != "/held")
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes($"h3#{peer.Number} {request.Path}"));
                return;
            }

            peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, request.Stream + 4), fin: false);
            Volatile.Write(ref held, Tuple.Create(peer, request.Stream));
        }, lose: (_, _) => Volatile.Read(ref deaf)));
        using (tcp)
        using (udp)
        {
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h1 /1", Get(engine, upstream, "/1").BodyText);
                Volatile.Write(ref deaf, false);
                UntilOver(engine, upstream, 30);
                H2Call last = engine.Send(upstream, "GET", "/held");
                Until(() => Volatile.Read(ref held) is not null, "the request whose answer lasts");
                Pause.AtLeast(50);                                              // GOAWAY read
                H2Call next = Get(engine, upstream, "/2");
                Assert.Equal((0, -1), (next.Error, last.Status));
                Assert.EndsWith(" /2", next.BodyText, StringComparison.Ordinal);        // (over HTTP/3, but where a late machine let TCP join the race and win it)
                Assert.NotEqual("h3#1 /2", next.BodyText);
                udp.Do(peer => peer.Answer(held!.Item2, "h3#1 /held"u8.ToArray()), held!.Item1.Number);
                last.Wait();
                Assert.Equal((0, "h3#1 /held"), (last.Error, last.BodyText));
            }, o => o with { MaxConnections = 1, ConnectTimeoutMs = 9_000 }, udp: udp);
        }
    }

    /// <summary>
    /// (C4d) What was sent lower and waits for TCP, whose only stream is taken, is not HTTP/3's to take, though that has streams free and the
    /// member may have several connections, one's free stream taking what waits on another.
    /// </summary>
    [Fact]
    public void LeavesWhatWaitsForTcpToTcp()
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        int seen = 0;
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("h2", (peer, _) =>
        {
            peer.Handshake((3, 1));                                             // SETTINGS_MAX_CONCURRENT_STREAMS 1
            while (peer.ReadRequest() is { } request)
            {
                if (request.Pseudo(":path") == "/lower/1")
                {
                    go.Wait(10_000);
                }

                peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes("h2 " + request.Pseudo(":path")));
            }
        }), t => t.Port, port => Udp(port, (peer, request) =>
        {
            if (request.Path.StartsWith("/lower", StringComparison.Ordinal))
            {
                Interlocked.Increment(ref seen);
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
                Until(() => Get(engine, upstream, "/x").Version == 30, "HTTP/3");
                Assert.Equal("h2 /lower/0", Get(engine, upstream, "/lower/0").BodyText);
                H2Call one = engine.Send(upstream, "GET", "/lower/1"), two = engine.Send(upstream, "GET", "/lower/2");
                Until(() => Volatile.Read(ref seen) == 3, "both sent lower");
                Pause.AtLeast(100);
                for (int i = 0; i < 5; i++)
                {
                    Assert.Equal("h3 /x", Get(engine, upstream, "/x").BodyText);
                }

                Assert.Equal((3, -1, -1), (Volatile.Read(ref seen), one.Status, two.Status));
                go.Set();
                one.Wait();
                two.Wait();
                Assert.Equal(("h2 /lower/1", "h2 /lower/2", 3), (one.BodyText, two.BodyText, Volatile.Read(ref seen)));
            }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp2Connections | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
        }
    }

    /// <summary>
    /// Without HTTPASM_UPSTREAM_FAIL_FAST a member whose TCP side fails under a request sent lower - its server hangs up, which
    /// rests a member dialled over TCP alone - does not rest while its HTTP/3 side still shakes hands: that opens, and a new
    /// request goes there at once. TCP rests by itself: the request sent lower waits for it, dials no more, and fails as TCP did
    /// when its window ends.
    /// </summary>
    /// <param name="protocol">What TCP speaks: "http/1.1" is known from a first answer, so requests sent lower dial for
    /// themselves.</param>
    [Theory]
    [InlineData("h2")]
    [InlineData("http/1.1")]
    public void RestsTcpAloneWhileHttp3Dials(string protocol)
    {
        Platform.RequireLinuxX64();
        using var go = new ManualResetEventSlim();
        using var opened = new SemaphoreSlim(0);
        Tuple<H3Peer, ulong>? lower = null;
        int answers = protocol == "h2" ? 0 : 1, hangUps = 0;                // the connections TCP serves before it hangs up
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => protocol, once: true, hold: index =>
        {
            if (index > answers)
            {
                go.Wait(10_000);
                Interlocked.Increment(ref hangUps);
                throw new IOException("the test's server hangs up");
            }
        }), t => t.Port, port => Udp(port, connected: _ => opened.Release(), answer: (peer, request) =>
        {
            if (request.Path != "/lower")
            {
                peer.Answer(request.Stream, Encoding.Latin1.GetBytes("h3 " + request.Path));
                return;
            }

            Volatile.Write(ref lower, Tuple.Create(peer, request.Stream));
            peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 4), fin: false);
        }));
        using (tcp)
        using (udp)
        {
            udp.Asleep = answers > 0;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                if (answers > 0)
                {
                    Assert.Equal("h1#1 /1", Get(engine, upstream, "/1").BodyText);
                    udp.Asleep = false;
                    Opened(opened, "HTTP/3, in the background");
                }

                H2Call one = engine.Send(upstream, "GET", "/lower");
                Until(() => Volatile.Read(ref lower) is not null, "the first request");
                Pause.AtLeast(50);
                udp.Asleep = true;
                int before = tcp.Connections;
                H2Call other = engine.Send(upstream, "GET", "/other");
                Until(() => tcp.Connections > before, "TCP's side");
                udp.Do(_ => lower!.Item1.Connection.ResetStream(lower.Item2, VersionFallback));
                Pause.AtLeast(50);
                go.Set();
                Until(() => Volatile.Read(ref hangUps) == tcp.Connections - answers, "TCP's server to hang up");
                Pause.AtLeast(20);
                udp.Asleep = false;                                         // (within the 100 ms QUIC has at least)
                other.Wait();
                Assert.Equal((0, "h3 /other"), (other.Error, other.BodyText));
                int dialled = tcp.Connections;
                var clock = Stopwatch.StartNew();
                Assert.Equal("h3 /next", Get(engine, upstream, "/next").BodyText);
                Assert.InRange(clock.ElapsedMilliseconds, 0, 1_000);        // a member at rest rests 30 s
                one.Wait();
                Assert.Equal(DialError.Of(Econnreset), one.Error);
                Assert.Equal(dialled, tcp.Connections);
            }, o => o with { ConnectTimeoutMs = 9_000, Flags = 0, TryDurationMs = 1_500 }, udp: udp);
        }
    }

    /// <summary>
    /// TCP resting by itself - its server hung up on a dial for a request sent lower - forbids new dials, not the connection there
    /// is: a request sent lower that finds it idle is answered at once, while the one before still waits.
    /// </summary>
    [Fact]
    public void ServesFromAnIdleConnectionWhileTcpRests()
    {
        Platform.RequireLinuxX64();
        using var released = new ManualResetEventSlim();
        using var opened = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Numbered(_ => "http/1.1", released, hold: index =>
        {
            if (index > 1)
            {
                throw new IOException("the test's server hangs up");
            }
        }), t => t.Port, port => Udp(port, (peer, request) => peer.Connection.ResetStream(request.Stream, VersionFallback),
            connected: _ => opened.Release()));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h1#1 /1", Get(engine, upstream, "/1").BodyText);
                H2Call busy = engine.Send(upstream, "GET", "/held");
                Pause.AtLeast(50);
                udp.Asleep = false;
                Opened(opened, "HTTP/3");
                H2Call waits = engine.Send(upstream, "GET", "/a");
                Until(() => tcp.Connections == 2, "TCP's dial");
                Pause.AtLeast(50);
                released.Set();
                busy.Wait();
                var clock = Stopwatch.StartNew();
                Assert.Equal("h1#1 /b", Get(engine, upstream, "/b").BodyText);
                Assert.InRange(clock.ElapsedMilliseconds, 0, 200);                  // (a request that waits looks again every 250 ms)
                waits.Wait();
                Assert.Equal((0, "h1#1 /a", 2), (waits.Error, waits.BodyText, tcp.Connections));
            }, o => o with { Flags = 0, TryDurationMs = 5_000 }, udp: udp);
        }
    }

    /// <summary>
    /// (M5's client, C5) A batch of requests that comes to an HTTP/3 connection which opened in the background and has begun none yet takes the streams it may have, two here, and the rest goes over others, as behind one that is in use: nobody waits
    /// for a stream there while the member may have one more connection.
    /// </summary>
    [Fact]
    public void SpreadsABatchBehindAConnectionThatBeganNothing()
    {
        Platform.RequireLinuxX64();
        using var opened = new SemaphoreSlim(0);
        var held = new List<(H3Peer Peer, ulong Stream)>();
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("h2"), t => t.Port,
            port => Udp(port, (peer, request) => held.Add((peer, request.Stream)), connected: _ => opened.Release(), parameters: p => p with { InitialMaxStreamsBidi = 2 }));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h2 /1", Get(engine, upstream, "/1").BodyText);
                udp.Asleep = false;
                Opened(opened, "HTTP/3, in the background");
                nint nowhere = TestProxy.Upstream(ScriptedUpstream.ClosedPort(), o => o with { Flags = UpstreamAbi.FailFast });
                try
                {
                    var calls = new H2Call[6];
                    engine.Send(nowhere, "GET", "/", then: _ =>                          // (posted from a worker's callback, they come to it all at once)
                    {
                        for (int i = 0; i < calls.Length; i++)
                        {
                            calls[i] = engine.Send(upstream, "GET", $"/{i}");
                        }
                    }).Wait();
                    Until(() => udp.Peers().Sum(p => p.Requests.Count) == calls.Length, "a stream for each of the six");
                    Assert.Equal(3, udp.Peers().Count);
                    udp.Do(_ =>
                    {
                        foreach ((H3Peer peer, ulong stream) in held)
                        {
                            peer.Answer(stream, "h3"u8.ToArray());
                            peer.Flush();
                        }
                    });
                    foreach (H2Call call in calls)
                    {
                        call.Wait();
                        Assert.Equal((0, "h3"), (call.Error, call.BodyText));
                    }
                }
                finally
                {
                    Native.UpstreamDestroy(nowhere);
                }
            }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
        }
    }

    /// <summary>
    /// HTTP/3 that opens ends a rest: TCP alone was dialled, HTTP/3 shaking hands in the background, and hung up, so the member
    /// rests with its request waiting; HTTP/3 opens, and the request goes there at once.
    /// </summary>
    [Fact]
    public void EndsARestWhenHttp3Opens()
    {
        Platform.RequireLinuxX64();
        for (int attempt = 1; ; attempt++)
        {
            using RawH2Origin tcp = Numbered(_ => "h2", once: true, hold: index =>
            {
                if (index > 1)
                {
                    throw new IOException("the test's server hangs up");
                }
            });
            bool taken = false;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                Assert.Equal("h2#1 /1", Get(engine, upstream, "/1").BodyText);      // refused over UDP: HTTP/3 rests, 1 ms
                RawH3Origin udp;
                try
                {
                    udp = Udp(tcp.Port);
                }
                catch (SocketException)
                {
                    taken = true;                                                   // another process's by now: again
                    return;
                }

                using (udp)
                {
                    udp.Asleep = true;
                    Until(() => Native.UpstreamInUse(upstream) == 0, "TCP's connection closed");
                    var clock = Stopwatch.StartNew();
                    H2Call call = engine.Send(upstream, "GET", "/2");
                    Until(() => tcp.Connections == 2, "TCP's dial");
                    Pause.AtLeast(100);
                    udp.Asleep = false;
                    call.Wait();
                    Assert.Equal((0, "h3 /2"), (call.Error, call.BodyText));
                    Assert.Equal("h3 /3", Get(engine, upstream, "/3").BodyText);
                    Assert.InRange(clock.ElapsedMilliseconds, 0, 3_000);
                    Assert.Equal(2, tcp.Connections);
                    udp.AssertNoFailure();
                }
            }, o => o with { ConnectTimeoutMs = 9_000, Flags = 0, QuicRestMs = 1 });
            if (!taken)
            {
                return;
            }

            Assert.True(attempt < 20, "the port was taken every time");
        }
    }

    // ------------------------------------------------------------------------------------------------ several connections

    /// <summary>
    /// Requests that waited for HTTP/3 and were TCP's in the end are not counted against its connection when it opens later: with
    /// room for two streams and several connections allowed, one more request dials no other.
    /// </summary>
    [Fact]
    public void CountsNoRequestThatLeftForTcp()
    {
        Platform.RequireLinuxX64();
        using var opened = new SemaphoreSlim(0);
        (RawH2Origin tcp, RawH3Origin udp) = OnePort(() => Tcp("h2"), t => t.Port, port => Udp(port, connected: _ => opened.Release(),
            parameters: p => p with { InitialMaxStreamsBidi = 2 }));
        using (tcp)
        using (udp)
        {
            udp.Asleep = true;
            Race(tcp.Port, upstream =>
            {
                using var engine = new H2Engine();
                H2Call[] calls = [.. Enumerable.Range(0, 2).Select(i => engine.Send(upstream, "GET", $"/{i}"))];
                foreach (H2Call call in calls)
                {
                    call.Wait();
                    Assert.Equal((0, 20), (call.Error, call.Version));
                }

                udp.Asleep = false;
                Opened(opened, "HTTP/3, in the background");
                Assert.Equal(30, Get(engine, upstream).Version);
                Pause.AtLeast(50);
                Assert.Single(udp.Peers());
            }, o => o with { Flags = o.Flags | UpstreamAbi.MultipleHttp3Connections }, udp: udp);
        }
    }
}

/// <summary>
/// (M5's client, C4c) The one test of the race that needs ten seconds, in a class of its own so that the others run beside it.
/// </summary>
public sealed unsafe class UpstreamRaceWindowTests
{
    /// <summary>
    /// HTTP/3's handshake has ten seconds at most, .NET's own limit, whatever the connect timeout: with none at all a silent UDP
    /// port would keep one in the background for ever, and HTTP/3 would never be tried again. A second dial comes once the first
    /// gave up - its rest a millisecond here -, and not before.
    /// </summary>
    [Fact]
    public void GivesUpHttp3AfterTenSeconds()
    {
        Platform.RequireLinuxX64();
        (RawH2Origin origin, UdpProbe probe) = UpstreamRaceTests.OnePort(() => new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            while (peer.ReadRequest() is { } request)
            {
                peer.Respond(request.Stream, 200, []);
            }
        }, tls: _ => UpstreamH2TlsTests.Engine("h2")), t => t.Port, port => new UdpProbe(port));
        using RawH2Origin tcp = origin;
        using UdpProbe udp = probe;
        using var quic = new H3UpstreamConfig();
        using var tls = new HttpsClientConfig(["h2"]);
        using var engine = new H2Engine();
        nint upstream = quic.Upstream(tcp.Port, o =>
        {
            o.Members->Flags = UpstreamAbi.MemberRaced;
            return o with { Tls = tls.Pointer, ConnectTimeoutMs = uint.MaxValue, QuicRestMs = 1, KeepaliveMs = 60_000 };
        });
        try
        {
            var clock = Stopwatch.StartNew();
            while (udp.Clients < 2 && clock.ElapsedMilliseconds < 20_000)
            {
                H2Call call = engine.Send(upstream, "GET", "/");
                call.Wait();
                Assert.Equal((0, 20), (call.Error, call.Version));
                Pause.AtLeast(100);
            }

            Assert.InRange(clock.ElapsedMilliseconds, 9_500, 15_000);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
