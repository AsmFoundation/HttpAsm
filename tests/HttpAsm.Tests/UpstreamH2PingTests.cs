using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using static HttpAsm.Tests.UpstreamH2Tests;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C3c step 2: .NET's KeepAlivePingDelay, KeepAlivePingTimeout and KeepAlivePingPolicy) An HTTP/2
/// upstream connection with httpasm_upstream_options.ping_delay_ms set sends a PING once nothing came from the server
/// for that long - while a stream is open, or always under HTTPASM_UPSTREAM_PING_ALWAYS -, its payload a count (1, 2,
/// ... big-endian, as .NET's handler writes its own), and one whose ACK does not come within ping_timeout_ms breaks:
/// its requests fail -ETIMEDOUT, or go again where a broken connection's may. Proven against a raw origin
/// (<see cref="RawH2Origin"/>) that sees every PING, answers it or not, and times the silence before it: pings only
/// after the delay's silence, every frame heard (an ACK too) starting it again; the ACK of another payload ignored;
/// the idle connection's keep-alive never moved by pings; a ping that went awaited after the last stream ended; a
/// stream waiting on its caller (no response window) pinged all the same; response windows ending as before.
/// </summary>
[Trait("Heap", "checked")]
public sealed unsafe class UpstreamH2PingTests
{
    /// <summary>-ETIMEDOUT: a ping's ACK, or a response window, passed.</summary>
    private const int Etimedout = -110;

    /// <summary>
    /// A stream whose answer stalls after its head (the response window 30 s): the connection pings once the server was
    /// silent for the delay (200 ms) - twice, each ACK's octets starting the silence again -, each PING on stream 0, no
    /// flags, its eight octets the count 1, then 2; both acknowledged, the answer then completes on the same connection.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.7-4")]
    public void PingsASilentConnectionWhileAStreamWaits()
    {
        Platform.RequireLinuxX64();
        var pings = new ConcurrentQueue<(long Quiet, H2Frame Frame)>();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            var quiet = Stopwatch.StartNew();                       // before the last octets go: the client's silence begins later, however long this thread then waits for a CPU
            peer.SendHeaders(s, false, (":status", "200"));
            for (int i = 0; i < 2; i++)
            {
                H2Frame ping = peer.ExpectFrame(H2Peer.Ping);
                pings.Enqueue((quiet.ElapsedMilliseconds, ping));
                quiet.Restart();
                peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, ping.Payload);
            }

            peer.SendData(s, "pong"u8, true);
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { PingDelayMs = 200 });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/slow");
            call.Wait();
            Assert.Equal((0, 200, "pong"), (call.Error, call.Status, call.BodyText));
            origin.AssertNoFailures();
            Assert.Equal(2, pings.Count);
            long count = 0;
            foreach ((long quiet, H2Frame frame) in pings)
            {
                Assert.Equal((0, 0, 8), (frame.Flags, frame.Stream, frame.Payload.Length));
                Assert.Equal(++count, BinaryPrimitives.ReadInt64BigEndian(frame.Payload));
                Assert.InRange(quiet, 180, 5_000);                  // the delay's silence first (a clock tick of slack)
            }

            Assert.Equal(1, origin.Connections);
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A ping whose ACK never comes (300 ms) breaks the connection - the ACK of another payload changes nothing -: the
    /// open request fails -ETIMEDOUT (its answer's head had come, so it is not sent again) and the connection closes.
    /// </summary>
    [Fact]
    public void FailsAConnectionWhosePingGoesUnanswered()
    {
        Platform.RequireLinuxX64();
        long pinged = -1, closed = -1;
        var ended = new ManualResetEventSlim();
        var clock = Stopwatch.StartNew();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"));
            peer.ExpectFrame(H2Peer.Ping);
            Volatile.Write(ref pinged, clock.ElapsedMilliseconds);
            peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, "another!"u8);  // not the ping's payload: no answer to it
            peer.WaitForClose();
            Volatile.Write(ref closed, clock.ElapsedMilliseconds);
            ended.Set();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { PingDelayMs = 100, PingTimeoutMs = 300 });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/unanswered");
            call.Wait();
            Assert.Equal(Etimedout, call.Error);
            Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the connection was kept");
            Assert.InRange(Volatile.Read(ref closed) - Volatile.Read(ref pinged), 250, 5_000);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A connection that answered before breaks under two open requests (its ping unanswered): the GET, whose answer
    /// had not begun, goes again on a new connection and is answered there; the POST, which may not be repeated, fails
    /// -ETIMEDOUT - a broken connection's rules (ha_uh2_fail, UF_NONE).
    /// </summary>
    [Fact]
    public void SendsAnIdempotentRequestAgainWhenAPingGoesUnanswered()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            if (index == 1)
            {
                H2Request first = peer.Next();
                peer.Respond(first.Stream, 200, "first"u8.ToArray());  // answered: the connection proven
                peer.Next();
                peer.Next();                                        // the GET and the POST: never answered
                peer.ExpectFrame(H2Peer.Ping);                      // nor the ping
                peer.WaitForClose();
                return;
            }

            H2Request again = peer.Next();
            peer.Respond(again.Stream, 200, Encoding.ASCII.GetBytes($"again {again.Pseudo(":method")} {again.Pseudo(":path")}"));
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { PingDelayMs = 100, PingTimeoutMs = 300 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal("first", first.BodyText);
            H2Call get = engine.Send(upstream, "GET", "/get");
            H2Call post = engine.Send(upstream, "POST", "/post", body: "x"u8.ToArray());
            get.Wait();
            post.Wait();
            Assert.Equal((0, 200, "again GET /get"), (get.Error, get.Status, get.BodyText));
            Assert.Equal(Etimedout, post.Error);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// An idle connection (its one request answered) pings only under HTTPASM_UPSTREAM_PING_ALWAYS - .NET's
    /// HttpKeepAlivePingPolicy.Always - every 100 ms of silence, each ACK starting the silence again; under the default
    /// policy it sends none. Either way it answers the server's own PING (ACK, the same octets), and the keep-alive
    /// (1000 ms) closes it as without pings: they never keep an unused connection open.
    /// </summary>
    /// <remarks>Counted are the pings that come after the client's ACK: it reads the server's PING behind the answer, so only from there on does it know that nothing waits. One sent before
    /// is a ping for the request, which either policy asks for once its answer is late - as it is where the machine is.</remarks>
    /// <param name="always">HTTPASM_UPSTREAM_PING_ALWAYS set.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void PingsAnIdleConnectionOnlyUnderAlways(bool always)
    {
        Platform.RequireLinuxX64();
        var pings = new ConcurrentQueue<long>();
        byte[]? answered = null;
        long closedAfter = -1;
        var ended = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            peer.Respond(request.Stream, 200, "idle"u8.ToArray());
            var idle = Stopwatch.StartNew();                        // the keep-alive runs from about here
            peer.SendFrame(H2Peer.Ping, 0, 0, "server!!"u8);         // the server's own, while the connection idles
            try
            {
                while (peer.ReadFrame() is { } frame)
                {
                    if (frame.Type != H2Peer.Ping)
                    {
                        continue;
                    }

                    if ((frame.Flags & H2Peer.Ack) != 0)
                    {
                        answered = frame.Payload;
                        continue;
                    }

                    if (answered != null)
                    {
                        pings.Enqueue(idle.ElapsedMilliseconds);
                    }

                    peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, frame.Payload);
                }
            }
            catch (Exception e) when (e is SocketException or IOException)
            {
                // closed with an ACK of ours unread: a reset, the same end
            }

            Volatile.Write(ref closedAfter, idle.ElapsedMilliseconds);
            ended.Set();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with
        {
            KeepaliveMs = 1000,
            PingDelayMs = 100,
            Flags = UpstreamAbi.FailFast | (always ? UpstreamAbi.PingAlways : 0),
        });
        try
        {
            H2Call call = engine.Send(upstream, "GET", "/idle");
            call.Wait();
            Assert.Equal("idle", call.BodyText);
            Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the idle connection was kept");
            Assert.InRange(Volatile.Read(ref closedAfter), 900, 5_000); // the keep-alive's end, pings or not
            Assert.Equal("server!!"u8.ToArray(), answered);
            long[] times = [.. pings];
            if (always)
            {
                Assert.InRange(times.Length, 3, 20);                // about nine in the second
                for (int i = 1; i < times.Length; i++)
                {
                    Assert.True(times[i] - times[i - 1] >= 80, $"pings {times[i - 1]} and {times[i]} ms closer than the delay");
                }
            }
            else
            {
                Assert.Empty(times);
            }

            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A ping that went is awaited whatever the policy: sent while a stream waited, unanswered, its stream then answered
    /// - nothing open, the default policy sending no other -, the connection still breaks at the ACK's end (400 ms),
    /// far within its keep-alive (30 s), and the next request dials a new one.
    /// </summary>
    [Fact]
    public void AwaitsAPingThatWentAfterTheLastStreamEnded()
    {
        Platform.RequireLinuxX64();
        long waited = -1;
        var ended = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            if (index == 1)
            {
                peer.ExpectFrame(H2Peer.Ping);                      // sent while the stream waited: never answered
                var clock = Stopwatch.StartNew();
                peer.Respond(request.Stream, 200, "answered"u8.ToArray());
                peer.WaitForClose();
                Volatile.Write(ref waited, clock.ElapsedMilliseconds);
                ended.Set();
                return;
            }

            peer.Respond(request.Stream, 200, "second"u8.ToArray());
            peer.WaitForClose();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { KeepaliveMs = 30_000, PingDelayMs = 100, PingTimeoutMs = 400 });
        try
        {
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal("answered", first.BodyText);
            Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the connection was kept");
            Assert.InRange(Volatile.Read(ref waited), 300, 5_000);
            H2Call second = engine.Send(upstream, "GET", "/second");
            second.Wait();
            Assert.Equal("second", second.BodyText);
            Assert.Equal(2, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// (C3a step 2's "no timer") A pulled body whose reader takes no read holds no response window (300 ms here), and
    /// still the connection pings it once silent for the delay (200 ms) - twice, both acknowledged -; the reader then
    /// takes the whole body, the rest sent after the pings, on the same connection.
    /// </summary>
    [Fact]
    public void PingsWhileEveryStreamWaitsOnItsCaller()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(30_000);
        var quiet = new ConcurrentQueue<long>();
        var rest = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "30000"));
            peer.SendData(s, body.AsSpan(0, 10_000), false);
            for (int i = 0; i < 2; i++)
            {
                var clock = Stopwatch.StartNew();
                H2Frame ping = peer.ExpectFrame(H2Peer.Ping);
                quiet.Enqueue(clock.ElapsedMilliseconds);
                peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, ping.Payload);
            }

            peer.SendBody(s, body[10_000..], true);                  // in frames of the client's size (20,000 is past it)
            rest.Set();
            peer.WaitForClose();
        });
        using var streams = new StreamEngine(workers: 1);
        nint upstream = Upstream(origin.Port, o => o with { PingDelayMs = 200, ResponseTimeoutMs = 300 });
        try
        {
            StreamCall call = streams.Post(upstream, "/held", pull: true);
            call.WaitHead();
            Assert.True(rest.Wait(10_000, TestContext.Current.CancellationToken), "the pings never came");
            Assert.Null(call.Final);                                // past 300 ms with no read: no window ran
            Assert.Equal(1, call.ReadToEnd(65_536));
            Assert.Equal(body, call.Body);
            Assert.All(quiet, q => Assert.InRange(q, 180, 5_000));
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>
    /// A response window (400 ms) on a silent connection ends as without pings, -ETIMEDOUT at its end: with a ping not
    /// due yet (10 s), and with one sent at 100 ms whose ACK is still awaited (10 s) - the window comes first, and the
    /// connection, silent since the stream began, fails whole.
    /// </summary>
    /// <param name="delayMs">The ping's delay.</param>
    [Theory]
    [InlineData(100)]
    [InlineData(10_000)]
    public void EndsASilentResponseWindowWithPingsOn(int delayMs)
    {
        Platform.RequireLinuxX64();
        int pings = 0;
        var ended = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.OnFrame = frame =>
            {
                if (frame.Type == H2Peer.Ping && (frame.Flags & H2Peer.Ack) == 0)
                {
                    Interlocked.Increment(ref pings);
                }
            };
            peer.Handshake();
            peer.Next();
            peer.WaitForClose();                                    // nothing: no answer, no ACK
            ended.Set();
        });
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with
        {
            ResponseTimeoutMs = 400,
            PingDelayMs = (uint)delayMs,
            PingTimeoutMs = 10_000,
        });
        try
        {
            var clock = Stopwatch.StartNew();
            H2Call call = engine.Send(upstream, "GET", "/silent");
            call.Wait();
            Assert.Equal(Etimedout, call.Error);
            Assert.InRange(clock.ElapsedMilliseconds, 350, 5_000);
            Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the connection was kept");
            Assert.Equal(delayMs < 400 ? 1 : 0, Volatile.Read(ref pings));
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }
}
