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
        int early = 0;
        var asked = new Stopwatch();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.Next().Stream;
            var quiet = Stopwatch.StartNew();                       // before the last octets go: the client's silence begins later, however long this thread then waits for a CPU
            peer.SendHeaders(s, false, (":status", "200"));
            bool late = asked.ElapsedMilliseconds >= 180;           // (a busy machine: the client may have asked already whether anybody is there, before it had these)
            while (pings.Count < 2)
            {
                H2Frame ping = peer.ExpectFrame(H2Peer.Ping);
                if (late && early == 0 && pings.IsEmpty && quiet.ElapsedMilliseconds < 180)
                {
                    early = 1;
                }
                else
                {
                    pings.Enqueue((quiet.ElapsedMilliseconds, ping));
                }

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
            asked.Start();
            H2Call call = engine.Send(upstream, "GET", "/slow");
            call.Wait();
            Assert.Equal((0, 200, "pong"), (call.Error, call.Status, call.BodyText));
            origin.AssertNoFailures();
            Assert.Equal(2, pings.Count);
            long count = early;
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
    /// A ping whose ACK never comes (1.5 s) breaks the connection - the ACK of another payload changes nothing -: the
    /// open request fails -ETIMEDOUT (its answer's head had come, so it is not sent again) and the connection closes, and that at the first end of the ping's time:
    /// (C5) it begins anew only where a content waited before the ping.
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
        nint upstream = Upstream(origin.Port, o => o with { PingDelayMs = 100, PingTimeoutMs = 1_500 });
        try
        {
            long asked = clock.ElapsedMilliseconds;
            H2Call call = engine.Send(upstream, "GET", "/unanswered");
            call.Wait();
            Assert.Equal(Etimedout, call.Error);
            Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the connection was kept");

            // (At the least from the request on, the delay and the ping's time: a busy origin reads the ping late. At the most from there: the second end of the ping's time would come 3 s behind it.)
            Assert.InRange(Volatile.Read(ref closed) - asked, 1_590, long.MaxValue);
            Assert.InRange(Volatile.Read(ref closed) - Volatile.Read(ref pinged), 0, 2_900);
            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            Native.UpstreamDestroy(upstream);
        }
    }

    /// <summary>What becomes of a content that a ping of ours waits behind.</summary>
    public enum Way
    {
        /// <summary>The server reads it slowly, without a word, and answers the ping as it comes to it.</summary>
        Slow,

        /// <summary>The same, but the ping is never answered, and what lies behind it is read as slowly.</summary>
        Unanswered,

        /// <summary>The server has stopped reading.</summary>
        Blocked,
    }

    /// <summary>
    /// (C5) A ping goes behind whatever waits before it: here megabytes of an upload, in the client's output and in its socket, to a server that gave its windows away at once and takes 128 KiB every 120 ms without a word. These need longer than
    /// the ping's answer has (1 s), and the connection lives all the same: that time begins anew while the server takes something. Once it has the ping it must answer, within that time or - its arrival is seen at the time's end alone - twice that. And
    /// a server that takes nothing is given up at the first end. (Until 2026-12-26 each of them was.)
    /// </summary>
    /// <param name="way">What the server does.</param>
    [Theory]
    [InlineData(Way.Slow)]
    [InlineData(Way.Unanswered)]
    [InlineData(Way.Blocked)]
    public void AwaitsAPingBehindAContentWhileThatMoves(Way way)
    {
        Platform.RequireLinuxX64();
        byte[] content = Pattern(way == Way.Unanswered ? 9_000_000 : 5_000_000), heard = [];
        long begun = 0, pinged = 0;
        using var over = new ManualResetEventSlim();
        var clock = Stopwatch.StartNew();
        using var origin = new RawH2Origin((peer, _) =>
        {
            Volatile.Write(ref begun, clock.ElapsedMilliseconds);   // (before this side's first word: the client's times begin behind it, and none seems shorter than it was)
            peer.Handshake((4, 0x7FFFFFFF));                        // SETTINGS_INITIAL_WINDOW_SIZE
            peer.AutoGrant = false;
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
            if (way == Way.Blocked)
            {
                over.Wait(20_000);
                return;
            }

            var octets = new List<byte>();
            int batch = 0;
            try
            {
                while (peer.ReadFrame() is { } frame)
                {
                    if (frame.Type == H2Peer.Ping && (frame.Flags & H2Peer.Ack) == 0)
                    {
                        bool behind = octets.Count > 0;             // (else it waited for nothing: this side's first words were slow to come)
                        if (behind)
                        {
                            Interlocked.CompareExchange(ref pinged, clock.ElapsedMilliseconds, 0);
                        }

                        if (way == Way.Slow || !behind)
                        {
                            peer.SendFrame(H2Peer.Ping, H2Peer.Ack, 0, frame.Payload);
                        }
                    }
                    else if (frame.Type == H2Peer.Data)
                    {
                        octets.AddRange(frame.Payload);
                        batch += frame.Payload.Length;
                        if (batch >= 131_072 && (pinged == 0 || way == Way.Unanswered))
                        {
                            batch = 0;
                            Pause.AtLeast(120);
                        }

                        if ((frame.Flags & H2Peer.EndStream) != 0 && way == Way.Slow)
                        {
                            heard = [.. octets];
                            peer.Respond(frame.Stream, 200, "read"u8.ToArray());
                        }
                    }
                }
            }
            catch (Exception e) when (e is SocketException or IOException)
            {
                // the client gave the connection up with something unread: the same end
            }

            over.Set();
        }, receiveBuffer: 65_536);
        using var engine = new H2Engine();
        nint upstream = Upstream(origin.Port, o => o with { PingDelayMs = 100, PingTimeoutMs = way == Way.Blocked ? 2_000u : 1_000u });
        try
        {
            long sent = clock.ElapsedMilliseconds;
            H2Call call = engine.Send(upstream, "POST", "/slow", body: content);
            call.Wait();
            long ended = clock.ElapsedMilliseconds;                 // (by the client: the server hears of a close behind the megabytes that are on their way still)
            switch (way)
            {
                case Way.Slow:
                    Assert.Equal((0, 200, "read"), (call.Error, call.Status, call.BodyText));
                    Assert.Equal(Digest(content), Digest(heard));
                    Assert.InRange(Volatile.Read(ref pinged) - begun, 1_300, 15_000);   // (the way took longer than the ping's time, or this showed nothing)
                    break;
                case Way.Unanswered:
                    Assert.Equal(Etimedout, call.Error);
                    Assert.InRange(Volatile.Read(ref pinged) - begun, 1_300, 15_000);
                    Assert.InRange(ended - pinged, 500, 2_900);     // (its second counts from when the server's kernel had the ping, and the server reads it later, on a busy machine by some hundred milliseconds; the rest of the content would take longer than this)
                    Assert.True(over.Wait(10_000, TestContext.Current.CancellationToken), "the connection was kept");
                    break;
                default:
                    Assert.Equal(Etimedout, call.Error);
                    // (Its ping goes 100 ms behind the connection's beginning at the soonest, and may go before the server's first word: that one is a thread's, which a busy machine lets wait. A second end would come at 4.1 s.)
                    Assert.InRange(ended - sent, 2_090, long.MaxValue);
                    Assert.InRange(ended - Volatile.Read(ref begun), 0, 3_900);
                    break;
            }

            Assert.Equal(1, origin.Connections);
            origin.AssertNoFailures();
        }
        finally
        {
            over.Set();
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
        nint upstream = Upstream(origin.Port, o => o with { PingDelayMs = 500, PingTimeoutMs = 1_500 });  // (the origin has as long for each answer over its second connection, which 400 ms were not on a busy machine)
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
        long waited = -1, asked = -1;
        var ended = new ManualResetEventSlim();
        var clock = Stopwatch.StartNew();
        using var origin = new RawH2Origin((peer, index) =>
        {
            peer.Handshake();
            H2Request request = peer.Next();
            if (index == 1)
            {
                peer.ExpectFrame(H2Peer.Ping);                      // sent while the stream waited: never answered
                peer.Respond(request.Stream, 200, "answered"u8.ToArray());
                peer.WaitForClose();
                Volatile.Write(ref waited, clock.ElapsedMilliseconds - Volatile.Read(ref asked));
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
            Volatile.Write(ref asked, clock.ElapsedMilliseconds);
            H2Call first = engine.Send(upstream, "GET", "/first");
            first.Wait();
            Assert.Equal("answered", first.BodyText);
            Assert.True(ended.Wait(10_000, TestContext.Current.CancellationToken), "the connection was kept");
            Assert.InRange(Volatile.Read(ref waited), 490, 5_000);  // from the request on, the delay and the ACK's time: a busy origin reads the ping late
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
            var clock = Stopwatch.StartNew();                       // (each time from before what the client hears last: its silence begins behind that, and never seems shorter than it was)
            peer.SendHeaders(s, false, (":status", "200"), ("content-length", "30000"));
            peer.SendData(s, body.AsSpan(0, 10_000), false);
            for (int i = 0; i < 2; i++)
            {
                H2Frame ping = peer.ExpectFrame(H2Peer.Ping);
                quiet.Enqueue(clock.ElapsedMilliseconds);
                clock.Restart();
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
