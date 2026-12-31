using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using static HttpAsm.Tests.H2Connection;

namespace HttpAsm.Tests;

/// <summary>
/// HTTP/2's rules frame by frame (RFC 9113), each test naming the rows it proves. h2spec runs the
/// same ground as a black box (Http2Tests.PassesH2spec); these tests tie each behavior to its
/// requirement, and add what h2spec does not check (the server's own preface, cookie joining,
/// lower-cased response names, early answers).
/// </summary>
public sealed class Http2FrameTests
{
    /// <summary>How many requests reached a handler of any server these tests started: a test
    /// that must prove a request never reached one compares it before and after (they run one
    /// at a time within this class, so no other test of it moves the count meanwhile).</summary>
    private static int handled;

    /// <summary>/big's answer: 8 MiB, the same octets on every run.</summary>
    private static readonly byte[] Big = MakeBig();

    /// <summary>
    /// /slow-mid's answer: <see cref="Big"/>'s first 900 KiB, below the server's 1 MiB
    /// back-pressure mark with its frames' headers (so the answer is queued whole and the
    /// connection's processing goes on past it), yet more than a socket of small segments takes
    /// in one send.
    /// </summary>
    private static readonly byte[] Mid = Big[..(900 << 10)];

    /// <summary>
    /// /large-head's fields: 40 of 1,000 octets each, a field block larger than the 16,384
    /// octets one frame may carry, so the answer's head needs HEADERS and CONTINUATION frames.
    /// </summary>
    private static readonly (string, string)[] LargeHead =
        [.. Enumerable.Range(0, 40).Select(i => (FormattableString.Invariant($"x-large-{i}"), new string((char)('a' + i % 26), 1000)))];

    /// <summary>
    /// A server whose answers the tests can steer by path: /slow answers a second later (its
    /// stream stays half-closed (remote) meanwhile), /slow-big answers <see cref="Big"/> and
    /// /slow-mid <see cref="Mid"/> 300 ms later (deferred too), /echo echoes the body, /cookie
    /// answers the
    /// cookie field it saw, /mixed answers with a mixed-case field name, /big answers
    /// <see cref="Big"/>, "*" (OPTIONS for the server as a whole) answers "asterisk" and the
    /// method, /reset answers 205 (first with a body, which is refused, then empty), /trailers
    /// answers the trailer fields it got ("name=value" joined by ";"), /large-head answers with
    /// <see cref="LargeHead"/>'s fields, /no-content 204, /not-modified 304, /dated with its own
    /// Date, /checked tries three answers the rules refuse and then answers their codes,
    /// anything else "ok".
    /// </summary>
    /// <param name="idleMs">The idle timeout (0: the library's default).</param>
    /// <param name="limits">The head limits (zeros: the library's defaults).</param>
    /// <returns>The server.</returns>
    private static TestServer NewServer(uint idleMs = 0, H1Limits limits = default)
    {
        var ct = TestContext.Current.CancellationToken;
        return new TestServer(x =>
        {
            Interlocked.Increment(ref handled);
            switch (x.Target)
            {
                case "*":
                    x.Respond(200, "asterisk " + x.Method);
                    break;
                case "/reset":
                    if (x.Respond(205, "content") != 0)                 // refused: 205 carries none
                    {
                        x.Respond(205);
                    }

                    break;
                case "/slow":
                    x.Defer();
                    _ = Task.Run(async () =>
                    {
                        await Task.Delay(1000, ct);
                        x.Respond(200, "late");
                    }, ct);
                    break;
                case "/slow-big":
                    x.Defer();
                    _ = Task.Run(async () =>
                    {
                        await Task.Delay(300, ct);
                        x.Respond(200, Big);
                    }, ct);
                    break;
                case "/slow-mid":
                    x.Defer();
                    _ = Task.Run(async () =>
                    {
                        await Task.Delay(300, ct);
                        x.Respond(200, Mid);
                    }, ct);
                    break;
                case "/echo":
                    x.Respond(200, x.Body);
                    break;
                case "/cookie":
                    x.Respond(200, (x.Field("cookie") ?? "-") + "|" + x.Fields.Count(f => f.Name == "cookie").ToString(System.Globalization.CultureInfo.InvariantCulture));
                    break;
                case "/mixed":
                    x.Respond(200, "ok", ("X-Mixed-Case", "1"));
                    break;
                case "/big":
                    x.Respond(200, Big);
                    break;
                case "/trailers":
                    x.Respond(200, string.Join(";", x.Trailers.Select(t => t.Name + "=" + t.Value)));
                    break;
                case "/large-head":
                    x.Respond(200, "large", LargeHead);
                    break;
                case "/no-content":
                    x.Respond(204);
                    break;
                case "/not-modified":
                    x.Respond(304);
                    break;
                case "/dated":
                    x.Respond(200, "dated", ("date", "Sun, 06 Nov 1994 08:49:37 GMT"));
                    break;
                case "/checked":
                    // Answers the HTTP/2 rules refuse inline, each leaving the exchange
                    // answerable: a 1xx (the server's alone), a status past 599, a
                    // connection-specific field; then the answer that goes out, with the codes.
                    int interim = x.Respond(103), beyond = x.Respond(600), framing = x.Respond(200, "no", ("connection", "close"));
                    x.Respond(200, FormattableString.Invariant($"{interim} {beyond} {framing}"));
                    break;
                default:
                    x.Respond(200, "ok");
                    break;
            }
        }, idleMs: idleMs, maxBody: 1 << 20, limits: limits);
    }

    /// <summary>
    /// The server's preface is a SETTINGS frame, its first frame, never enabling push; it
    /// acknowledges the client's SETTINGS (an empty one here) at once; and it answers requests
    /// on the connection. What it advertises stays within the rules: a stream limit above zero
    /// (zero is for short refusals only), a frame size (if any) between 2^14 and 2^24 - 1, and
    /// receive windows of its own choosing (a stream's in SETTINGS, the connection's raised by a
    /// WINDOW_UPDATE right after it).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-3.3-3", "RFC9113-3.4-6", "RFC9113-3.4-7", "RFC9113-3.4-4#1", "RFC9113-6.5-3#1", "RFC9113-6.5.3-1",
        "RFC9113-6.5.3-2#3", "RFC9113-6.5.2-2.4.3#1", "RFC9113-6.5.2-2.4.3#3", "RFC9113-5.1.1-1#2", "RFC9113-3.4-4#2",
        "RFC9113-6.5.2-2.6.2#2", "RFC9113-6.5.2-2.10.2#1", "RFC9113-5.2.1-2.3#1", "RFC9113-6.5.2-2.4.3#2")]
    public void OpensWithSettings()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, handshake: false);

        c.SendRaw(Preface);
        c.SendSettings();                                           // empty: allowed (3.4-4#2)
        H2Frame first = c.ReadFrame()!;
        Assert.Equal(Settings, first.Type);
        Assert.Equal(0, first.Flags & Ack);
        Assert.Equal(0, first.Stream);
        var advertised = new Dictionary<int, uint>();
        for (int i = 0; i + 6 <= first.Payload.Length; i += 6)
        {
            advertised[BinaryPrimitives.ReadUInt16BigEndian(first.Payload.AsSpan(i))] = BinaryPrimitives.ReadUInt32BigEndian(first.Payload.AsSpan(i + 2));
        }

        if (advertised.TryGetValue(2, out uint push))               // ENABLE_PUSH: never 1 from a server
        {
            Assert.Equal(0u, push);
        }

        Assert.True(advertised.GetValueOrDefault(3, uint.MaxValue) > 0, "MAX_CONCURRENT_STREAMS must not refuse every stream");
        if (advertised.TryGetValue(5, out uint frameSize))          // MAX_FRAME_SIZE: 2^14..2^24 - 1
        {
            Assert.InRange(frameSize, 16384u, 16777215u);
        }

        Assert.Equal(262144u, advertised[4]);                       // INITIAL_WINDOW_SIZE, its choice
        H2Frame raise = c.Expect(WindowUpdate, 0);                  // and the connection's window
        Assert.Equal(16777216u - 65535u, BinaryPrimitives.ReadUInt32BigEndian(raise.Payload));

        H2Frame ack = c.Expect(Settings);
        Assert.Equal(Ack, ack.Flags & Ack);
        Assert.Empty(ack.Payload);
        c.SendFrame(Settings, Ack, 0, []);
        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
    }

    /// <summary>
    /// A field the handler flags HTTPASM_FIELD_FLAG_NEVER_INDEXED goes out as HPACK's never-indexed
    /// literal (RFC 7541 6.2.3), which the client's decoder reports as the same flag - on a second
    /// answer too, the field never having entered the table; a field without the flag comes without
    /// it. (Until M4 step 7c, ha_h2_respond wrote a dword of 0 over each record's id and flags, and
    /// every caller's NEVER_INDEXED was dropped: found beside the HTTP/3 engine's mutation testing,
    /// whose answers kept the flag.)
    /// </summary>
    [Fact]
    [Requirement("RFC7541-6.2.3-p6#1")]
    public void KeepsTheNeverIndexedFlag()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x => x.RespondFlagged(200, "ok"u8.ToArray(),
            ("X-Secret", "s3cr3t", (ushort)Abi.FieldNeverIndexed), ("X-Plain", "plain", (ushort)0)));
        using var c = new H2Connection(server.Port);
        foreach (int stream in new[] { 1, 3 })
        {
            c.SendRequest(stream);
            H2Response response = c.ReadResponse(stream);
            Assert.Equal(200, response.Status);
            HpackField secret = Assert.Single(response.Fields, f => f.Name == "x-secret");
            Assert.Equal("s3cr3t", secret.Value);
            Assert.Equal(Abi.FieldNeverIndexed, secret.Flags & Abi.FieldNeverIndexed);
            Assert.Equal(0, Assert.Single(response.Fields, f => f.Name == "x-plain").Flags & Abi.FieldNeverIndexed);
        }
    }

    /// <summary>
    /// Unknown frame types are discarded, unknown flags and the reserved bit are ignored, and
    /// unknown error codes trigger nothing special: the connection works on.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-4.1-4.4.1", "RFC9113-4.1-4.6.2#1", "RFC9113-4.1-4.8.1#2", "RFC9113-5.5-4#2", "RFC9113-7-5#1")]
    public void IgnoresWhatItDoesNotKnow()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendFrame(0xBB, 0xFF, 0, [1, 2, 3]);                     // an extension frame
        c.SendFrame(Ping, 0xF0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);      // unknown flags on a PING
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, c.Expect(Ping).Payload);
        c.SendFrame(Headers, EndHeaders | EndStream, unchecked((int)0x80000001), c.RequestBlock());   // the reserved bit set
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendRequest(3, endStream: false, "POST", "/echo");
        c.SendU32(RstStream, 3, 0xFFFF);                           // an unknown error code
        c.SendRequest(5);
        Assert.Equal(200, c.ReadResponse(5).Status);
    }

    /// <summary>(M4 step 7d) ALTSVC frames (RFC 7838 4, type 0x0a) a client sends are ignored, as a server must ignore
    /// them (4-p13: the frame is a client's to take) - one on stream 0 naming an origin, one on a request's stream naming
    /// none, sent between its HEADERS and its DATA, and the two shapes 4-p14 makes invalid (stream 0 with an empty
    /// origin; a request's stream naming one), which must be ignored all the more: the connection works on and the
    /// request is answered whole.</summary>
    [Fact]
    [Requirement("RFC7838-4-p13", "RFC7838-4-p14#1", "RFC7838-4-p14#2")]
    public void IgnoresAltSvcFrames()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        byte[] origin = "https://example.com"u8.ToArray();
        byte[] value = "h3=\":443\"; ma=60"u8.ToArray();
        c.SendFrame(0x0A, 0, 0, [(byte)(origin.Length >> 8), (byte)origin.Length, .. origin, .. value]);
        c.SendFrame(0x0A, 0, 0, [0, 0, .. value]);                     // invalid: stream 0, no origin (4-p14#1)
        c.SendRequest(1, endStream: false, "POST", "/echo");
        c.SendFrame(0x0A, 0, 1, [0, 0, .. value]);
        c.SendFrame(0x0A, 0, 1, [(byte)(origin.Length >> 8), (byte)origin.Length, .. origin, .. value]);  // invalid (4-p14#2)
        c.SendFrame(Data, EndStream, 1, [1, 2, 3]);
        H2Response r = c.ReadResponse(1);
        Assert.Equal(200, r.Status);
        Assert.Equal(new byte[] { 1, 2, 3 }, r.Body);
    }

    /// <summary>A DATA frame of 2^14 octets (the size every endpoint must take) is accepted; one
    /// octet more is a FRAME_SIZE_ERROR, a connection error for HEADERS (it would alter the
    /// connection's state) and here for DATA too.</summary>
    /// <param name="type">The oversized frame's type.</param>
    [Theory]
    [InlineData(Data)]
    [InlineData(Headers)]
    [Requirement("RFC9113-4.2-2", "RFC9113-4.2-4#1", "RFC9113-4.2-4#2", "RFC9113-5.4.1-2#1", "RFC9113-5.4.1-2#2")]
    public void BoundsFrameSizes(int type)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/echo");
        c.SendFrame(Data, EndStream, 1, new byte[16384]);
        Assert.Equal(16384, c.ReadResponse(1).Body.Length);
        c.SendRequest(3, endStream: false, "POST", "/echo");
        c.SendFrame(type, EndHeaders, 3, new byte[16385]);

        Assert.Equal(FrameSizeError, c.ExpectGoAway());
    }

    /// <summary>
    /// A field block is one contiguous run of HEADERS and CONTINUATIONs of one stream: another
    /// frame in between, or a block on another stream, is a connection error PROTOCOL_ERROR; a
    /// CONTINUATION never follows anything else (or a block already ended, or stream 0).
    /// </summary>
    /// <param name="interloper">What comes after the HEADERS without END_HEADERS ("none": a bare CONTINUATION).</param>
    [Theory]
    [InlineData("priority")]
    [InlineData("headers-on-another-stream")]
    [InlineData("data")]
    [InlineData("extension")]
    [InlineData("continuation-on-stream-0")]
    [InlineData("none")]
    [Requirement("RFC9113-4.3-10", "RFC9113-6.2-6.6.2#1", "RFC9113-6.2-6.6.2#2", "RFC9113-6.10-5.2.2#1", "RFC9113-6.10-5.2.2#2",
        "RFC9113-6.10-7#1", "RFC9113-6.10-7#2", "RFC9113-6.10-8#1", "RFC9113-6.10-8#2", "RFC9113-8.1-6", "RFC9113-5.5-4#3")]
    public void KeepsFieldBlocksWhole(string interloper)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        if (interloper == "none")
        {
            c.SendRequest(1);
            Assert.Equal(200, c.ReadResponse(1).Status);
            // Encoded only now: a block built before SendRequest and never sent would leave the
            // server's HPACK table behind the encoder's, and the request above would not decode.
            c.SendFrame(Continuation, EndHeaders, 1, c.RequestBlock());   // after a block that ended
        }
        else
        {
            // The block is cut off after its first 3 octets, so the connection fails before the
            // server ever decodes it: the encoder running ahead of the server costs nothing here.
            byte[] block = c.RequestBlock();
            c.SendFrame(Headers, EndStream, 1, block[..3]);        // no END_HEADERS
            switch (interloper)
            {
                case "priority": c.SendFrame(Priority, 0, 1, [0, 0, 0, 0, 16]); break;
                case "headers-on-another-stream": c.SendFrame(Headers, EndHeaders, 3, block); break;
                case "data": c.SendFrame(Data, 0, 1, [1]); break;
                case "extension": c.SendFrame(0xBB, 0, 1, [1]); break;
                case "continuation-on-stream-0": c.SendFrame(Continuation, EndHeaders, 0, block[3..]); break;
            }
        }

        Assert.Equal(ProtocolError, c.ExpectGoAway());
    }

    /// <summary>A block split over several CONTINUATIONs is decoded as one.</summary>
    [Fact]
    [Requirement("RFC9113-6.10-5.2.2#1")]
    public void JoinsContinuations()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);
        byte[] block = c.RequestBlock(extra: ("x-long", new string('v', 100)));

        c.SendFrame(Headers, EndStream, 1, block[..5]);
        c.SendFrame(Continuation, 0, 1, block[5..40]);
        c.SendFrame(Continuation, EndHeaders, 1, block[40..]);

        Assert.Equal(200, c.ReadResponse(1).Status);
    }

    /// <summary>A field block that does not decode is a connection error COMPRESSION_ERROR.</summary>
    [Fact]
    [Requirement("RFC9113-4.3-11", "RFC9113-4.3-12")]
    public void RefusesBlocksThatDoNotDecode()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendFrame(Headers, EndHeaders | EndStream, 1, [0x80]);  // indexed field 0

        Assert.Equal(CompressionError, c.ExpectGoAway());
    }

    /// <summary>
    /// Frames on idle streams: anything but HEADERS and PRIORITY is a connection error
    /// PROTOCOL_ERROR; PRIORITY does not open the stream (a lower id may still be opened).
    /// </summary>
    /// <param name="type">The frame sent on idle stream 1.</param>
    [Theory]
    [InlineData(Data)]
    [InlineData(RstStream)]
    [InlineData(WindowUpdate)]
    [InlineData(Continuation)]
    [Requirement("RFC9113-5.1-7.2.4#1", "RFC9113-6.4-7#2", "RFC9113-6.1-10", "RFC9113-5.1-8")]
    public void RefusesFramesOnIdleStreams(int type)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendFrame(Priority, 0, 5, [0, 0, 0, 0, 16]);            // PRIORITY on idle 5: fine
        c.SendRequest(3);                                          // and 3 still opens
        Assert.Equal(200, c.ReadResponse(3).Status);
        c.SendFrame(type, type == Continuation ? EndHeaders : 0, 7, type is RstStream or WindowUpdate ? [0, 0, 0, 1] : [0x82]);

        Assert.Equal(ProtocolError, c.ExpectGoAway());
    }

    /// <summary>
    /// A half-closed (remote) stream (its request ended, its answer not yet sent) takes
    /// WINDOW_UPDATE and PRIORITY, and its answer still comes; DATA on it is a stream error
    /// STREAM_CLOSED.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.1-7.12.2", "RFC9113-6.9-10")]
    public void ClosesHalfClosedStreamsToMoreData()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/slow");
        c.SendU32(WindowUpdate, 1, 100);
        c.SendFrame(Priority, 0, 1, [0, 0, 0, 0, 16]);
        Assert.Equal("late", Encoding.ASCII.GetString(c.ReadResponse(1).Body));
        c.SendRequest(3, path: "/slow");
        c.SendFrame(Data, 0, 3, [1]);

        Assert.Equal(StreamClosed, c.ExpectReset(3));
    }

    /// <summary>
    /// Closed streams: DATA after both sides ended it is a connection error STREAM_CLOSED;
    /// after the client reset it, a stream error STREAM_CLOSED, once: the server's RST_STREAM is
    /// its last word on the stream, so the client's frames still in flight after it are taken in
    /// and ignored, neither drawing another RST_STREAM nor failing the connection.
    /// WINDOW_UPDATE and RST_STREAM in flight are fine; RST_STREAM is never answered with
    /// RST_STREAM; and a stream both sides ended hears nothing more from the server (no late
    /// WINDOW_UPDATE or RST_STREAM: only PRIORITY may go on a closed stream).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.1-7.14.3#2", "RFC9113-5.1-7.14.5", "RFC9113-5.4.2-5", "RFC9113-6.4-5#1", "RFC9113-5.4.2-4#1",
        "RFC9113-5.4.2-3", "RFC9113-6.4-5#2", "RFC9113-5.1-7.14.3#1")]
    public void ClosesClosedStreams()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/echo");
        c.SendU32(RstStream, 1, Cancel);                            // reset by the client
        Assert.True(c.QuietFor(200));                               // nothing back for it
        c.SendFrame(Data, 0, 1, [1]);
        Assert.Equal(StreamClosed, c.ExpectReset(1));
        c.SendFrame(Data, 0, 1, [2]);                               // in flight past the server's reset
        c.SendU32(WindowUpdate, 1, 10);
        Assert.True(c.QuietFor(300));                               // taken in silently: one reset per stream
        c.SendRequest(3, endStream: false, "POST", "/echo");
        c.SendFrame(Data, EndStream, 3, new byte[1000]);
        Assert.Equal(1000, c.ReadResponse(3).Body.Length);         // ended by both sides
        Assert.DoesNotContain(c.FramesWithin(300), f => f.Stream == 3 && f.Type != Priority);
        c.SendU32(WindowUpdate, 3, 10);                             // in flight: fine
        c.SendFrame(Data, 0, 3, [1]);

        Assert.Equal(StreamClosed, c.ExpectGoAway());
    }

    /// <summary>
    /// A client's stream ids are odd and increase: an even one (a stream only the server could
    /// initiate, so HEADERS on it while idle is refused too, RFC9113-5.1-7.2.4#2), or one lower
    /// than a stream already opened, is a connection error PROTOCOL_ERROR.
    /// </summary>
    /// <param name="even">An even id (true) or a decreasing one.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9113-5.1.1-1#1", "RFC9113-5.1.1-2#1", "RFC9113-5.1.1-2#2", "RFC9113-5.1-7.2.4#2")]
    public void RefusesBadStreamIds(bool even)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        if (even)
        {
            c.SendRequest(2);
        }
        else
        {
            c.SendRequest(5);
            Assert.Equal(200, c.ReadResponse(5).Status);
            c.SendRequest(3);
        }

        Assert.Equal(ProtocolError, c.ExpectGoAway());
    }

    /// <summary>
    /// Past SETTINGS_MAX_CONCURRENT_STREAMS (the server's), a new stream is refused with
    /// REFUSED_STREAM, before any of it reaches the handler (a whole GET, which an accepted
    /// stream would hand over at once: REFUSED_STREAM is only for streams no application saw);
    /// the others carry on.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.1.2-3#2", "RFC9113-8.7-5#1", "RFC9113-8.7-5#2")]
    public void RefusesStreamsPastTheLimit()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);
        uint limit = c.ServerSettings[3];

        for (int i = 0; i < limit; i++)
        {
            c.SendRequest(1 + i * 2, endStream: false, "POST", "/echo");
        }

        int extra = 1 + (int)limit * 2;
        int before = Volatile.Read(ref handled);
        c.SendRequest(extra);                                       // ended: accepted, a handler would see it at once
        Assert.Equal(RefusedStream, c.ExpectReset(extra));
        Assert.Equal(before, Volatile.Read(ref handled));           // REFUSED_STREAM: no handler saw it
        c.SendFrame(Data, EndStream, 1, [7]);
        Assert.Equal(new byte[] { 7 }, c.ReadResponse(1).Body);
    }

    /// <summary>Unknown settings are ignored; a repeated setting takes its last value, applied
    /// in order (an initial window of 100, then 1: the answer comes 1 octet at a time).</summary>
    [Fact]
    [Requirement("RFC9113-6.5.2-3", "RFC9113-6.5.3-2#1", "RFC9113-6.5.3-2#2", "RFC9113-5.5-4#1", "RFC9113-6.5-3#3")]
    public void AppliesSettingsInOrder()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, true, (0x99, 7), (4, 100), (4, 1));

        c.SendRequest(1);

        H2Frame data = c.Expect(Data, 1);
        Assert.Single(data.Payload);
    }

    /// <summary>Malformed SETTINGS frames are connection errors with the code the rule names.</summary>
    /// <param name="flags">The frame's flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="hex">Its payload.</param>
    /// <param name="code">The error expected.</param>
    /// <remarks>The cases: an ACK with a payload; a stream other than 0; a length that is not a
    /// multiple of 6; ENABLE_PUSH 2; INITIAL_WINDOW_SIZE 2^31; MAX_FRAME_SIZE below 2^14 and
    /// above 2^24 - 1.</remarks>
    [Theory]
    [InlineData(1, 0, "000400000001", FrameSizeError)]
    [InlineData(0, 1, "000400000001", ProtocolError)]
    [InlineData(0, 0, "0004000001", FrameSizeError)]
    [InlineData(0, 0, "000200000002", ProtocolError)]
    [InlineData(0, 0, "000480000000", FlowControlError)]
    [InlineData(0, 0, "000500003FFF", ProtocolError)]
    [InlineData(0, 0, "000501000000", ProtocolError)]
    [Requirement("RFC9113-6.5-6.2#1", "RFC9113-6.5-6.2#2", "RFC9113-6.5-7#1", "RFC9113-6.5-7#2", "RFC9113-6.5-8", "RFC9113-6.5-9",
        "RFC9113-6.5.2-2.4.2", "RFC9113-6.5.2-2.8.3", "RFC9113-6.5.2-2.10.2#2")]
    public void RefusesBadSettings(int flags, int stream, string hex, uint code)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendFrame(Settings, flags, stream, Convert.FromHexString(hex));

        Assert.Equal(code, c.ExpectGoAway());
    }

    /// <summary>
    /// Padded HEADERS and DATA are accepted: the request and its data reach the handler without
    /// the padding. The padding octets are not checked (non-zero here): treating them as an
    /// error is a receiver's option this server does not take.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.1-2", "RFC9113-6.9-11", "RFC9113-6.1-5.6#2", "RFC9113-6.2-4.12#2")]
    public void AcceptsPaddedData()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        byte[] block = c.RequestBlock("POST", "/echo");
        c.SendFrame(Headers, Padded | EndHeaders, 1, [3, .. block, 0x55, 0xAA, 0xFF]);
        c.SendFrame(Data, Padded | EndStream, 1, [2, (byte)'A', (byte)'B', 7, 9]);

        Assert.Equal("AB", Encoding.ASCII.GetString(c.ReadResponse(1).Body));
    }

    /// <summary>
    /// Malformed frames of each kind, each a connection error with its code: always reported (a
    /// GOAWAY naming it), and reported once (no second GOAWAY before the close).
    /// </summary>
    /// <param name="type">The frame's type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="stream">Its stream.</param>
    /// <param name="hex">Its payload.</param>
    /// <param name="code">The error expected.</param>
    /// <remarks>The cases: DATA on stream 0; DATA padded past its length; HEADERS on stream 0;
    /// HEADERS padded past its length; PRIORITY on stream 0; RST_STREAM on stream 0; RST_STREAM of
    /// 3 octets; PING on stream 1; PING of 7 octets; GOAWAY on stream 1; WINDOW_UPDATE of 0 on the
    /// connection; WINDOW_UPDATE of 3 octets; PUSH_PROMISE from a client.</remarks>
    [Theory]
    [InlineData(Data, 0, 0, "01", ProtocolError)]
    [InlineData(Data, Padded, 1, "0501", ProtocolError)]
    [InlineData(Headers, EndHeaders, 0, "82", ProtocolError)]
    [InlineData(Headers, EndHeaders | Padded, 1, "0582", ProtocolError)]
    [InlineData(Priority, 0, 0, "0000000110", ProtocolError)]
    [InlineData(RstStream, 0, 0, "00000008", ProtocolError)]
    [InlineData(RstStream, 0, 1, "000008", FrameSizeError)]
    [InlineData(Ping, 0, 1, "0102030405060708", ProtocolError)]
    [InlineData(Ping, 0, 0, "01020304050607", FrameSizeError)]
    [InlineData(GoAway, 0, 1, "0000000000000000", ProtocolError)]
    [InlineData(WindowUpdate, 0, 0, "00000000", ProtocolError)]
    [InlineData(WindowUpdate, 0, 0, "000001", FrameSizeError)]
    [InlineData(PushPromise, EndHeaders, 1, "0000000282", ProtocolError)]
    [Requirement("RFC9113-6.1-9#2", "RFC9113-6.1-11", "RFC9113-6.2-8#1", "RFC9113-6.2-8#2", "RFC9113-6.2-10", "RFC9113-6.3-6",
        "RFC9113-6.4-6#1", "RFC9113-6.4-6#2", "RFC9113-6.4-8", "RFC9113-6.7-8", "RFC9113-6.7-9", "RFC9113-6.7-4", "RFC9113-6.8-11",
        "RFC9113-6.9-9#1", "RFC9113-6.9-12", "RFC9113-8.4-10", "RFC9113-8.4.1-7", "RFC9113-5.4-6#2", "RFC9113-5.4-4#2",
        "RFC9113-5.4-5#1")]
    public void RefusesMalformedFrames(int type, int flags, int stream, string hex, uint code)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);
        if (type == RstStream && stream == 1)
        {
            c.SendRequest(1, endStream: false, "POST", "/echo");   // an open stream: only the length is wrong
        }

        c.SendFrame(type, flags, stream, Convert.FromHexString(hex));

        Assert.Equal(code, c.ExpectGoAway());
    }

    /// <summary>
    /// Errors that belong to one stream reset it, and the connection carries on: PRIORITY of a
    /// wrong length (FRAME_SIZE_ERROR), a WINDOW_UPDATE of 0 on a stream, a stream window past
    /// 2^31 - 1 (FLOW_CONTROL_ERROR).
    /// </summary>
    /// <param name="type">The frame.</param>
    /// <param name="hex">Its payload.</param>
    /// <param name="code">The stream error expected.</param>
    [Theory]
    [InlineData(Priority, "00000001", FrameSizeError)]
    [InlineData(WindowUpdate, "00000000", ProtocolError)]
    [InlineData(WindowUpdate, "7FFFFFFF", FlowControlError)]
    [Requirement("RFC9113-6.3-8", "RFC9113-6.9-9#2", "RFC9113-6.9.1-7#2", "RFC9113-5.4.1-4#1")]
    public void ResetsStreamsOnStreamErrors(int type, string hex, uint code)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/slow");
        c.SendFrame(type, 0, 1, Convert.FromHexString(hex));
        Assert.Equal(code, c.ExpectReset(1));
        c.SendRequest(3);

        Assert.Equal(200, c.ReadResponse(3).Status);
    }

    /// <summary>The connection's send window past 2^31 - 1 is a connection error FLOW_CONTROL_ERROR.</summary>
    [Fact]
    [Requirement("RFC9113-6.9.1-7#1", "RFC9113-6.9.1-7#2")]
    public void BoundsTheConnectionWindow()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendU32(WindowUpdate, 0, 0x7FFFFFFF);

        Assert.Equal(FlowControlError, c.ExpectGoAway());
    }

    /// <summary>
    /// PING is answered with an ACK carrying the same 8 octets; a PING ACK is not answered.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.7-4", "RFC9113-6.7-5#1", "RFC9113-6.7-7.2#1", "RFC9113-6.7-7.2#2")]
    public void AnswersPings()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendFrame(Ping, Ack, 0, [9, 9, 9, 9, 9, 9, 9, 9]);
        Assert.True(c.QuietFor(200));
        c.SendFrame(Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);
        H2Frame pong = c.Expect(Ping);

        Assert.Equal(Ack, pong.Flags & Ack);
        Assert.Equal(new byte[] { 1, 2, 3, 4, 5, 6, 7, 8 }, pong.Payload);
    }

    /// <summary>
    /// After the client's GOAWAY the server opens nothing new, still answers the stream in
    /// progress (a deferred one, answered a second later), and once idle closes, saying GOAWAY
    /// itself first: NO_ERROR, the last stream the client opened, no debug data.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.8-3", "RFC9113-6.8-7", "RFC9113-6.8-21#1")]
    public void ClosesAfterTheClientsGoAway()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/slow");
        c.SendFrame(GoAway, 0, 0, [0, 0, 0, 1, 0, 0, 0, 0]);       // the client leaves after stream 1

        Assert.Equal("late", Encoding.ASCII.GetString(c.ReadResponse(1).Body));
        (uint last, uint code, int length) = c.ReadGoAway();
        Assert.Equal((1u, NoError, 8), (last, code, length));
        Assert.Null(c.ReadFrame());                                 // then the close
    }

    /// <summary>
    /// An idle connection the server closes (its idle timeout) hears GOAWAY first, NO_ERROR,
    /// naming the last stream it served, so its client knows every request it sent was
    /// processed; then the connection closes.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.8-5", "RFC9113-9.1-5", "RFC9113-5.4.1-4#2", "RFC9113-8.7-5#3", "RFC9113-6.8-21#1")]
    public void SaysGoAwayBeforeClosingIdle()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 1500);                 // (between its two requests this thread may be compiled for longer than 300 ms: as the first test of its process, on a busy machine, it was in 16 of 36)
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendRequest(3);
        Assert.Equal(200, c.ReadResponse(3).Status);

        (uint last, uint code, int length) = c.ReadGoAway();        // after the idle timeout
        Assert.Equal((3u, NoError, 8), (last, code, length));       // every stream it handled: <= 3
        Assert.Null(c.ReadFrame());
    }

    /// <summary>
    /// An answer that takes many idle timeouts to deliver arrives whole, though the client sends
    /// nothing while it reads. The client grants the windows at once, then reads the first 3 MiB of
    /// /big's 8 slowly through a small receive buffer (an 80 ms pause every 64 KiB: 3.8 s and more,
    /// seven idle timeouts), and the rest as it comes. The timeout is for idleness: each window in
    /// which the answer moves at least min_data_rate earns another. The deadline used to move only
    /// when frames arrived, and the connection was closed with the answer still on its way (8 MiB:
    /// far more than loopback's kernel buffers could still deliver after a close).
    /// </summary>
    /// <remarks>
    /// What the kernel has room for goes at each window's end too, with what the sweep queued, so
    /// every window has octets of its own here, however seldom the kernel reports room (ServerTests'
    /// test of the same name). A client that reads nothing for a whole window is rightly cut (the
    /// slow-read rule), and a test thread starved that long by a loaded machine was (2026-11-28, the
    /// coverage run at v2 on io_uring): this one knows how long it stood still, and begins again then.
    /// </remarks>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void SendsAnswersLongerThanTheIdleTimeout()
    {
        Platform.RequireLinuxX64();
        const int Timeout = 500;
        using var server = NewServer(idleMs: Timeout);
        for (int attempt = 1; ; attempt++)
        {
            var pace = new ReadingPace();                           // (from here on: it may be held up before its request too)
            using var c = new H2Connection(server.Port, 65536, (4, 0x7FFFFFFF));
            c.SendU32(WindowUpdate, 0, 0x7FFFFFFF - 65535);         // the connection's window too
            c.SendRequest(1, path: "/big");
            var body = new MemoryStream();
            string? cut = null;
            for (bool ended = false; !ended && cut is null;)
            {
                try
                {
                    H2Frame frame = c.Expect(Data, 1);
                    body.Write(frame.Payload);
                    pace.Came(body.Length);
                    ended = (frame.Flags & EndStream) != 0;
                    if (body.Length % 65536 < frame.Payload.Length && body.Length <= 3 << 20)
                    {
                        Pause.AtLeast(80);                           // about 0.8 MB/s
                    }
                }
                catch (Exception e) when (e is IOException or SocketException)
                {
                    cut = e.Message;
                }
            }

            long slowest = cut is null ? pace.Slowest(200_000) : Math.Max(pace.Slowest(200_000), pace.Latest(200_000));
            if (cut is not null && slowest >= Timeout && attempt < 8)
            {
                continue;                   // (this machine held the reader up, not the server the answer)
            }

            Assert.True(Big.AsSpan().SequenceEqual(body.ToArray()), $"{body.Length} of {Big.Length} octets came ({cut}), to a reader that needed {slowest} ms at the most for 200 KB");
            Assert.True(pace.ElapsedMs > 7 * Timeout, $"{pace.ElapsedMs} ms: the read did not span seven idle timeouts");
            return;
        }
    }

    /// <summary>
    /// A connection is not idle while its last answer is on its way, though its stream is over and
    /// the server has nothing more to do for it: 2 MiB that the server's kernel took at once, read
    /// in 64 KiB pieces every 40 ms, take more than twice the 500 ms timeout. What the client says
    /// behind the first 1.5 MiB of them, a PING and a request, is answered as ever; then the
    /// timeout closes the connection, with GOAWAY. (Until 2026-12-27 it did so at the first window's
    /// end, and the client's next word, a WINDOW_UPDATE say, met a closed socket, whose reset took
    /// the rest of the answer.)
    /// </summary>
    [Fact]
    [Requirement("RFC9112-9.5-4")]
    public void KeepsAConnectionWhoseAnswerIsOnItsWay()
    {
        Platform.RequireLinuxX64();
        const int Timeout = 500, Length = 2 << 20;
        byte[] answer = Big[..Length];
        using var server = new TestServer(x => x.Respond(200, x.Target == "/answer" ? answer : "next"u8.ToArray()), idleMs: Timeout);
        for (int attempt = 1; ; attempt++)
        {
            using var c = new H2Connection(server.Port, 65536, (4, 0x7FFFFFFF));
            c.SendU32(WindowUpdate, 0, 0x7FFFFFFF - 65535);
            c.SendRequest(1, path: "/answer");
            var pace = new ReadingPace();
            var body = new MemoryStream();
            string next = "", cut = "nothing";
            bool spoke = false, pinged = false;
            try
            {
                while (c.ReadFrame() is H2Frame frame && frame.Type != GoAway)
                {
                    pinged |= frame.Type == Ping && (frame.Flags & Ack) != 0;
                    if (frame.Type != Data)
                    {
                        continue;
                    }

                    if (frame.Stream == 3)
                    {
                        next += Encoding.ASCII.GetString(frame.Payload);
                        continue;
                    }

                    body.Write(frame.Payload);
                    pace.Came(body.Length);
                    if (body.Length % 65536 < frame.Payload.Length)
                    {
                        Pause.AtLeast(40);
                    }

                    if (!spoke && body.Length >= Length / 4 * 3)
                    {
                        spoke = true;
                        c.SendFrame(Ping, 0, 0, new byte[8]);
                        c.SendRequest(3, path: "/next");
                    }
                }
            }
            catch (Exception e) when (e is IOException or SocketException)
            {
                cut = e.Message;
            }

            long slowest = pace.Slowest(200_000);
            if (next.Length == 0 && slowest >= Timeout && attempt < 8)
            {
                continue;                   // (as above)
            }

            Assert.True(answer.AsSpan().SequenceEqual(body.ToArray()), $"{body.Length} of {Length} octets came, cut by {cut}, to a reader that needed {slowest} ms at the most for 200 KB");
            Assert.Equal(("next", true, 1), (next, pinged, c.GoAwayCount));
            Assert.True(pace.ElapsedMs > 2 * Timeout, $"{pace.ElapsedMs} ms: the answer was not long on its way");
            return;
        }
    }

    /// <summary>
    /// PING is no activity: a connection with no request in progress closes at the idle
    /// timeout, with GOAWAY(NO_ERROR) naming the last stream served, however often its client
    /// pings. A ping used to count as activity, so an idle connection could be held forever
    /// with one 17-octet frame a minute.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.1-5", "RFC9113-10.5-6#1")]
    public void ClosesIdleConnectionsThatOnlyPing()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 300);
        using var c = new H2Connection(server.Port);
        var clock = Stopwatch.StartNew();
        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);

        uint? code = null;
        bool closed = false;
        for (int i = 0; i < 60 && code is null && !closed; i++)
        {
            try
            {
                c.SendFrame(Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);
            }
            catch (SocketException)
            {
                closed = true;                                      // (behind its last word, which is there to read)
            }

            foreach (H2Frame frame in c.FramesWithin(50))
            {
                if (frame.Type == GoAway)
                {
                    code = BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(4));
                }
            }
        }

        Assert.Equal(NoError, code);
        Assert.InRange(clock.ElapsedMilliseconds, 250, 2000);
    }

    /// <summary>
    /// A request that never finishes arriving is cut at the idle timeout. These are a field
    /// block trickled one empty CONTINUATION at a time (slowloris over HTTP/2), and a body sent
    /// below min_data_rate (RUDY: 20 octets a second). Neither is progress, so the connection
    /// closes with GOAWAY(NO_ERROR) within a few timeouts while the client is still sending.
    /// </summary>
    /// <param name="attack">"slow-headers" or "slow-body".</param>
    [Theory]
    [InlineData("slow-headers")]
    [InlineData("slow-body")]
    [Requirement("RFC9113-9.1-5", "RFC9113-10.5-6#1")]
    public void CutsSlowRequests(string attack)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 300);
        // the clock starts before the connection: a field block that never ends is no progress,
        // so the server's idle time runs from the connection's preface, not from the HEADERS -
        // a clock started after the handshake (slow under the Coverage build on a loaded
        // machine: 213 and 236 ms were seen) would see the cut "early" by the handshake's time
        var clock = Stopwatch.StartNew();
        using var c = new H2Connection(server.Port);
        if (attack == "slow-headers")
        {
            c.SendFrame(Headers, EndStream, 1, c.RequestBlock()[..1]); // a block that never ends
        }
        else
        {
            c.SendRequest(1, endStream: false, "POST", "/echo", ("content-length", "1000"));
        }

        uint? code = null;
        bool closed = false;
        for (int i = 0; i < 60 && code is null && !closed; i++)
        {
            try
            {
                if (attack == "slow-headers")
                {
                    c.SendFrame(Continuation, 0, 1, []);
                }
                else
                {
                    c.SendFrame(Data, 0, 1, [(byte)'x']);           // an octet every 50 ms
                }
            }
            catch (SocketException)
            {
                closed = true;                                      // (behind its last word, which is there to read: it came between the last look and this send)
            }

            foreach (H2Frame frame in c.FramesWithin(50))
            {
                if (frame.Type == GoAway)
                {
                    code = BinaryPrimitives.ReadUInt32BigEndian(frame.Payload.AsSpan(4));
                }
            }
        }

        Assert.Equal(NoError, code);
        Assert.InRange(clock.ElapsedMilliseconds, 250, 2000);
    }

    /// <summary>
    /// A stream whose request stops arriving is answered 408 (Request Timeout) and reset,
    /// even while the connection is busy with other requests. A client that keeps its
    /// connection alive with real requests cannot hold up to 100 streams of half-sent uploads,
    /// each keeping its body so far. Here the other streams' requests come every 50 ms and
    /// are all answered, and the stuck stream is answered 408 within a few timeouts.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5-6#1")]
    public void AnswersStuckStreams408()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 300);
        using var c = new H2Connection(server.Port);
        var clock = Stopwatch.StartNew();
        c.SendRequest(1, endStream: false, "POST", "/echo", ("content-length", "1000"));
        c.SendFrame(Data, 0, 1, new byte[10]);                      // 10 octets of 1,000, then nothing

        int status = 0;
        for (int id = 3; id < 200 && status == 0; id += 2)
        {
            c.SendRequest(id);
            foreach (H2Frame frame in c.FramesWithin(50))
            {
                if (frame.Type == Headers && frame.Stream == 1)
                {
                    status = int.Parse(c.Decoded[1].First(f => f.Name == ":status").Value, CultureInfo.InvariantCulture);
                }
            }
        }

        Assert.Equal(408, status);
        Assert.InRange(clock.ElapsedMilliseconds, 250, 2500);
    }

    /// <summary>The octets of /big's answer.</summary>
    /// <returns>8 MiB, seeded by the length.</returns>
    private static byte[] MakeBig()
    {
        byte[] data = new byte[8 << 20];
        new Random(data.Length).NextBytes(data);
        return data;
    }

    /// <summary>
    /// The test client keeps the frames of another stream that arrive while it reads one
    /// stream's response (H2Connection.ReadResponse), so concurrent streams can be read one at a
    /// time in either order. Stream 1 is answered only once its body comes and stream 3 at once,
    /// so stream 3's answer is on the wire first, yet reading stream 1 first and stream 3 after
    /// gets both whole. Before, the client dropped such frames: ShutsDownGracefully failed under
    /// CI's coverage build when its deferred stream's answer came first (2026-11-26).
    /// </summary>
    [Fact]
    public void ReadsConcurrentStreamsInEitherOrder()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);
        c.SendRequest(1, endStream: false, "POST", "/echo");       // answered once its body comes
        c.SendRequest(3);                                           // answered at once: first on the wire
        c.SendFrame(Data, EndStream, 1, "body"u8);

        Assert.Equal("body", Encoding.ASCII.GetString(c.ReadResponse(1).Body));    // stream 3's frames kept
        H2Response three = c.ReadResponse(3);
        Assert.Equal((200, "ok"), (three.Status, Encoding.ASCII.GetString(three.Body)));
    }

    /// <summary>
    /// A graceful stop with a stream in progress: GOAWAY(NO_ERROR) with the last stream
    /// 2^31 - 1 first, so the client opens nothing new while requests already on their way are
    /// still served (one sent after the notice, its block using the dynamic table and its body
    /// counted like any, is answered: the connection's state stays whole); the deferred stream
    /// is answered; then the final GOAWAY, its last stream lowered to the real one, and the
    /// close.
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9113-6.8-18#1", "RFC9113-6.8-18#2", "RFC9113-6.8-17#1", "RFC9113-6.8-17#2", "RFC9113-6.8-19#1",
        "RFC9113-6.8-19#2")]
    public async Task ShutsDownGracefully()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = NewServer();
        using var c = new H2Connection(server.Port);
        c.SendRequest(1, path: "/slow");                            // keeps the connection busy for a second

        Task stop = server.StopInBackground(ct);

        (uint first, uint code, _) = c.ReadGoAway();
        Assert.Equal((0x7FFFFFFFu, NoError), (first, code));
        c.SendRequest(3, endStream: false, "POST", "/echo");       // was on its way: still served
        c.SendFrame(Data, EndStream, 3, "after"u8);
        Assert.Equal("after", Encoding.ASCII.GetString(c.ReadResponse(3).Body));
        Assert.Equal("late", Encoding.ASCII.GetString(c.ReadResponse(1).Body));
        (uint last, code, _) = c.ReadGoAway();
        Assert.Equal((3u, NoError), (last, code));
        Assert.Equal(2, c.GoAwayCount);
        Assert.Null(c.ReadFrame());
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    /// <summary>
    /// A graceful stop on an idle HTTP/2 connection is graceful too: GOAWAY(NO_ERROR, 2^31 - 1)
    /// then a PING. A request the client sent before answering the PING was on its way when the
    /// notice went out, so it is served. The final GOAWAY, naming that request's stream as the
    /// last, and the close come only after the PING's ACK: RFC 9113 6.8's round trip, measured.
    /// The ACK itself is not answered (RFC9113-6.7-7.2#2), and an ACK carrying another payload
    /// is not the round trip: nothing follows it. Closing an idle connection at once, as the
    /// server first did, refused such a request; ShutsDownGracefully failed that way under the
    /// slower coverage build (2026-11-26).
    /// </summary>
    /// <returns>A task.</returns>
    [Fact]
    [Requirement("RFC9113-6.8-18#1", "RFC9113-6.8-18#2", "RFC9113-6.7-7.2#2")]
    public async Task WaitsForThePingBeforeClosingAnIdleConnection()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        using var server = NewServer();
        using var c = new H2Connection(server.Port) { AnswerPings = false };

        Task stop = server.StopInBackground(ct);

        (uint first, uint code, _) = c.ReadGoAway();
        Assert.Equal((0x7FFFFFFFu, NoError), (first, code));
        H2Frame ping = c.Expect(Ping);
        Assert.Equal(0, ping.Flags & Ack);
        byte[] other = [.. ping.Payload];
        other[0] ^= 0xFF;
        c.SendFrame(Ping, Ack, 0, other);                           // an ACK of another PING: not the round trip
        Assert.True(c.QuietFor(300));                               // no final GOAWAY for it
        c.SendRequest(1);                                           // already on its way: served
        c.SendFrame(Ping, Ack, 0, ping.Payload);                    // the round trip completes
        Assert.Equal(200, c.ReadResponse(1).Status);
        (uint last, code, _) = c.ReadGoAway();
        Assert.Equal((1u, NoError), (last, code));
        Assert.Null(c.ReadFrame());
        Assert.Equal(1, c.PingsReceived);
        await stop.WaitAsync(TimeSpan.FromSeconds(10), ct);
    }

    /// <summary>
    /// Flow control on the answers: with the client's initial window at 1, the body comes 1
    /// octet at a time; a SETTINGS change applies to open streams (resuming them, or making a
    /// window negative, which must be paid back first); WINDOW_UPDATE resumes them.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.2.1-2.3#2", "RFC9113-6.9.1-2#1", "RFC9113-6.9.2-3", "RFC9113-6.9.2-4#1", "RFC9113-6.9.2-4#2", "RFC9113-6.9-11")]
    public void SendsWithinTheWindows()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, true, (4, 1));

        c.SendRequest(1, path: "/mixed");                           // answers "ok"
        Assert.Single(c.Expect(Data, 1).Payload);                   // "o": the window was 1
        c.SendSettings((4, 0));                                     // the stream's window: 1 - 1 + (0 - 1) = -1
        c.Expect(Settings);
        Assert.True(c.QuietFor(200));                               // nothing while negative
        c.SendU32(WindowUpdate, 1, 1);                              // back to 0: still nothing
        Assert.True(c.QuietFor(200));
        c.SendSettings((4, 5));                                     // 0 + 5: the rest comes
        H2Frame rest = c.Expect(Data, 1);

        Assert.Equal("k", Encoding.ASCII.GetString(rest.Payload));
        Assert.Equal(EndStream, rest.Flags & EndStream);
    }

    /// <summary>An initial window past 2^31 - 1 for open streams is a connection error FLOW_CONTROL_ERROR.</summary>
    [Fact]
    [Requirement("RFC9113-6.9.2-7")]
    public void BoundsStreamWindowsOnSettings()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/slow");
        c.SendU32(WindowUpdate, 1, 0x7FFFFFFF - 65535);             // the stream's window: 2^31 - 1
        c.SendSettings((4, 65536));                                 // + 1

        Assert.Equal(FlowControlError, c.ExpectGoAway());
    }

    /// <summary>
    /// Malformed requests are stream errors PROTOCOL_ERROR; the connection carries on (a request
    /// after them is answered). A malformed request head is answered 400 (with a date, as every
    /// 4xx) before the reset, which stays its stream's last frame (the 400 does not end the
    /// stream); a malformed body or trailer section is reset with no answer, as the request was
    /// already accepted when it broke. :authority and Host follow HTTP/1.1's Host grammar, and
    /// CONNECT's :authority needs a port of 1 to 65535, as HTTP/1.1's CONNECT target does:
    /// tests/fuzz/h2_request found HTTP/2 accepting what HTTP/1.1 refused (2026-11-26).
    /// </summary>
    /// <param name="case">Which rule the request breaks.</param>
    [Theory]
    [InlineData("uppercase-name")]
    [InlineData("space-in-name")]
    [InlineData("colon-in-name")]
    [InlineData("nul-in-value")]
    [InlineData("space-at-value-end")]
    [InlineData("connection-field")]
    [InlineData("te-gzip")]
    [InlineData("unknown-pseudo")]
    [InlineData("status-in-request")]
    [InlineData("pseudo-after-regular")]
    [InlineData("method-twice")]
    [InlineData("path-missing")]
    [InlineData("path-empty")]
    [InlineData("userinfo")]
    [InlineData("host-differs")]
    [InlineData("connect-with-path")]
    [InlineData("connect-without-port")]
    [InlineData("connect-port-zero")]
    [InlineData("connect-port-too-large")]
    [InlineData("authority-not-a-host")]
    [InlineData("authority-open-literal")]
    [InlineData("host-not-a-host")]
    [InlineData("content-length-short")]
    [InlineData("trailer-pseudo")]
    [InlineData("second-headers-open")]
    [Requirement("RFC9113-8.1.1-3#2", "RFC9113-8.2.1-2", "RFC9113-8.2.1-3.1", "RFC9113-8.2.1-3.2", "RFC9113-8.2.1-3.3", "RFC9113-8.2.1-3.4",
        "RFC9113-8.2.1-5#1", "RFC9113-8.2.1-1", "RFC9113-8.2.2-1#2", "RFC9113-8.2.2-2#1", "RFC9113-8.2.2-2#2", "RFC9113-8.3-2",
        "RFC9113-8.3-3#2", "RFC9113-8.3-3#4", "RFC9113-8.3-4#1", "RFC9113-8.3-4#2", "RFC9113-8.3-5#1", "RFC9113-8.3-5#2",
        "RFC9113-8.3.1-3", "RFC9113-8.3.1-2.4.2#1", "RFC9113-8.3.1-2.4.2#2", "RFC9113-8.3.1-2.3.8", "RFC9113-8.3.1-2.3.3#2",
        "RFC9113-8.5-3.2", "RFC9113-8.1-8#1", "RFC9113-8.1-8#2", "RFC9113-8.3-3#3", "RFC9113-8.1-9", "RFC9113-8.2.1-6",
        "RFC9113-8.1.1-4#1", "RFC9110-4.2.4-4", "RFC9110-9.3.6-4", "RFC9113-8.3.1-2.3.3#2")]
    public void RefusesMalformedRequests(string @case)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);
        (string, string)[] Base(string method = "GET", string path = "/") => [(":method", method), (":scheme", "http"), (":path", path), (":authority", "127.0.0.1")];

        switch (@case)
        {
            case "uppercase-name": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("X-Upper", "1")])); break;
            case "space-in-name": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("x y", "1")])); break;
            case "colon-in-name": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("x:y", "1")])); break;
            case "nul-in-value": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("x", "a\0b")])); break;
            case "space-at-value-end": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("x", "a ")])); break;
            case "connection-field": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("connection", "keep-alive")])); break;
            case "te-gzip": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("te", "gzip")])); break;
            case "unknown-pseudo": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), (":foo", "1")])); break;
            case "status-in-request": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), (":status", "200")])); break;
            case "pseudo-after-regular": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "GET"), (":scheme", "http"), ("x", "1"), (":path", "/")])); break;
            case "method-twice": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), (":method", "GET")])); break;
            case "path-missing": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "GET"), (":scheme", "http"), (":authority", "a")])); break;
            case "path-empty": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(path: "")])); break;
            case "userinfo": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "u@h")])); break;
            case "host-differs": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([.. Base(), ("host", "other")])); break;
            case "connect-with-path": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "CONNECT"), (":path", "/"), (":authority", "h:1")])); break;
            case "connect-without-port": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "CONNECT"), (":authority", "example.com")])); break;
            case "connect-port-zero": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "CONNECT"), (":authority", "example.com:0")])); break;
            case "connect-port-too-large": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "CONNECT"), (":authority", "example.com:65536")])); break;
            case "authority-not-a-host": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "a b")])); break;
            case "authority-open-literal": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "GET"), (":scheme", "http"), (":path", "/"), (":authority", "[::1")])); break;
            case "host-not-a-host": c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":method", "GET"), (":scheme", "http"), (":path", "/"), ("host", "a/b")])); break;
            case "content-length-short":
                c.SendFrame(Headers, EndHeaders, 1, c.Block([.. Base("POST", "/echo"), ("content-length", "1")]));
                c.SendFrame(Data, EndStream, 1, [1, 2]);
                break;
            case "trailer-pseudo":
                c.SendFrame(Headers, EndHeaders, 1, c.Block([.. Base("POST", "/echo")]));
                c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block([(":path", "/")]));
                break;
            case "second-headers-open":
                c.SendFrame(Headers, EndHeaders, 1, c.Block([.. Base("POST", "/echo")]));
                c.SendFrame(Headers, EndHeaders, 1, c.Block([("x", "1")]));
                break;
        }

        // What came on stream 1 before its reset: a 400 for a bad head, nothing for a bad body.
        H2Frame? answer = null;
        H2Frame reset;
        while ((reset = c.ReadFrame() ?? throw new IOException("closed before the reset")).Type != RstStream || reset.Stream != 1)
        {
            Assert.NotEqual(GoAway, reset.Type);
            answer = reset.Type == Headers && reset.Stream == 1 ? reset : answer;
        }

        Assert.Equal(ProtocolError, BinaryPrimitives.ReadUInt32BigEndian(reset.Payload));
        if (@case is "content-length-short" or "trailer-pseudo" or "second-headers-open")
        {
            Assert.Null(answer);
        }
        else
        {
            Assert.NotNull(answer);
            Assert.Equal(0, answer.Flags & EndStream);                // the reset ends the stream
            Assert.Equal("400", c.Decoded[1].Single(f => f.Name == ":status").Value);
            Assert.Single(c.Decoded[1], f => f.Name == "date");
        }

        c.SendRequest(3);
        Assert.Equal(200, c.ReadResponse(3).Status);
    }

    /// <summary>Cookies split over several fields reach the handler joined with "; " (one field).</summary>
    [Fact]
    [Requirement("RFC9113-8.2.3-2#1", "RFC9113-8.2.3-2#2")]
    public void JoinsCookies()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/cookie", extra: [("cookie", "a=1"), ("x", "y"), ("cookie", "b=2")]);

        Assert.Equal("a=1; b=2|1", Encoding.ASCII.GetString(c.ReadResponse(1).Body));
    }

    /// <summary>
    /// Answers go out with lower-case field names, :status first, and no connection-specific
    /// field; the request's :authority is the authority the handler sees.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.2-2", "RFC9113-8.2.2-1#1", "RFC9113-8.3.2-1", "RFC9113-8.3-3#1", "RFC9113-8.3.1-2.3.1", "RFC9113-4.1-4.2.1")]
    public void AnswersWithLowerCaseNames()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/mixed");
        H2Response response = c.ReadResponse(1);

        Assert.Equal(":status", c.Decoded[1][0].Name);
        Assert.Contains(response.Fields, f => f.Name == "x-mixed-case");
        Assert.DoesNotContain(response.Fields, f => f.Name.Any(char.IsUpper) || f.Name is "connection" or "keep-alive" or "transfer-encoding" or "upgrade");
    }

    /// <summary>
    /// A request whose declared body exceeds max_body is answered 413 before its body comes, and
    /// the stream is then reset with NO_ERROR: the client may stop sending.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.1-11#1", "RFC9113-8.1.1-5")]
    public void AnswersEarlyAndStopsTheUpload()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendFrame(Headers, EndHeaders, 1, c.RequestBlock("POST", "/echo", ("content-length", "99999999")));

        Assert.Equal(413, ReadStatus(c, 1));
        Assert.Equal(NoError, c.ExpectReset(1));
    }

    /// <summary>
    /// A mixed conversation under the sending rules that every frame of the server's is checked
    /// against (H2Connection.CheckSendingRules): an answer split over several DATA frames, a PING,
    /// a SETTINGS change, a stream the server resets (a self-dependency), an early answer with
    /// its NO_ERROR reset, and a connection error to end. Nothing the server sends on the way
    /// may break a rule. This test names the rules the check proves; every other HTTP/2 test
    /// enforces them too.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-4.1-4.6.2#2", "RFC9113-4.1-4.8.1#1", "RFC9113-6.1-5.6#1", "RFC9113-6.2-4.12#1", "RFC9113-6.1-9#1",
        "RFC9113-6.4-7#1", "RFC9113-5.1.2-3#1", "RFC9113-5.4.2-4#1")]
    public void KeepsTheSendingRules()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/echo");        // 40000 octets each way: frames of 16384 at most
        c.SendFrame(Data, 0, 1, new byte[16384]);
        c.SendFrame(Data, 0, 1, new byte[16384]);
        c.SendFrame(Data, EndStream, 1, new byte[40000 - 2 * 16384]);
        Assert.Equal(40000, c.ReadResponse(1).Body.Length);
        c.SendFrame(Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);
        c.Expect(Ping);
        c.SendSettings((4, 100));
        Assert.Equal(Ack, c.Expect(Settings).Flags & Ack);
        c.SendRequest(3);
        Assert.Equal("ok", Encoding.ASCII.GetString(c.ReadResponse(3).Body));
        c.SendFrame(Headers, EndHeaders | EndStream | PriorityFlag, 5, [0, 0, 0, 5, 16, .. c.RequestBlock()]);
        Assert.Equal(ProtocolError, c.ExpectReset(5));              // depends on itself: the server resets it
        c.SendFrame(Headers, EndHeaders, 7, c.RequestBlock("POST", "/echo", ("content-length", "99999999")));
        Assert.Equal(413, ReadStatus(c, 7));
        Assert.Equal(NoError, c.ExpectReset(7));
        c.SendFrame(Data, 0, 0, [1]);                               // DATA on stream 0: a connection error

        Assert.Equal(ProtocolError, c.ExpectGoAway());
    }

    /// <summary>
    /// The client lowers SETTINGS_HEADER_TABLE_SIZE below what the server's encoder holds (an
    /// answer's fields went into its table): once the server acknowledged it, its next field
    /// block starts with a Dynamic Table Size Update within the new maximum (0 here), and the
    /// table that leaves behind is empty.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-4.3.1-4#1")]
    public void ShrinksItsTableWhenAsked()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/mixed");
        Assert.Equal(200, c.ReadResponse(1).Status);
        Assert.True(c.DecoderSize > 0, "the server's encoder indexed nothing, so there is nothing to shrink");
        c.SendSettings((1, 0));
        Assert.Equal(Ack, c.Expect(Settings).Flags & Ack);
        c.SendRequest(3, path: "/mixed");
        H2Frame headers = c.Expect(Headers, 3);

        Assert.Equal(0x20, headers.Payload[0]);                     // 001 00000: a size update to 0, first
        Assert.Equal(0u, c.DecoderSize);
    }

    /// <summary>
    /// SETTINGS may come at any time, not only first: one in the middle of the connection is
    /// acknowledged and applied. Here it sets SETTINGS_MAX_CONCURRENT_STREAMS to 0, which only
    /// limits the streams the server would open (none: it does not push), so it is nothing
    /// special to the server: requests are answered as before.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.5-3#2", "RFC9113-6.5.2-2.6.2#1")]
    public void TakesSettingsAtAnyTime()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        Assert.Equal(200, c.ReadResponse(1).Status);
        c.SendSettings((3, 0));
        Assert.Equal(Ack, c.Expect(Settings).Flags & Ack);
        c.SendRequest(3);

        Assert.Equal(200, c.ReadResponse(3).Status);
    }

    /// <summary>
    /// Frames outside flow control are taken in and acted on while the server's own answer
    /// waits for window: with the client's initial window at 0, the answer's HEADERS go out but
    /// its DATA cannot; a PING is still answered, and a WINDOW_UPDATE is still read and lets the
    /// DATA go. The server reads frames as they come, whatever its output waits for.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.9-4#1", "RFC9113-5.2.2-4")]
    public void ReadsFramesWhileItsAnswerWaits()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, true, (4, 0));

        c.SendRequest(1);
        Assert.Equal(0, c.Expect(Headers, 1).Flags & EndStream);    // the body waits for window
        c.SendFrame(Ping, 0, 0, [8, 7, 6, 5, 4, 3, 2, 1]);
        Assert.Equal(Ack, c.Expect(Ping).Flags & Ack);
        c.SendU32(WindowUpdate, 1, 100);
        H2Frame data = c.Expect(Data, 1);

        Assert.Equal("ok", Encoding.ASCII.GetString(data.Payload));
        Assert.Equal(EndStream, data.Flags & EndStream);
    }

    /// <summary>
    /// A rapid-reset storm (CVE-2023-44487): streams opened and reset at once, past the floor
    /// the server tolerates and at more than one reset for every two streams, is activity the
    /// server tracks and ends as suspicious, with ENHANCE_YOUR_CALM.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5-6#1", "RFC9113-10.5-6#2")]
    public void RefusesResetStorms()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        for (int i = 0; i < 300; i++)
        {
            c.SendRequest(1 + i * 2, endStream: false, "POST", "/echo");
            c.SendU32(RstStream, 1 + i * 2, Cancel);
        }

        Assert.Equal(EnhanceYourCalm, c.ExpectGoAway());
    }

    /// <summary>
    /// A CONTINUATION flood (CVE-2024-27316): a field block that never ends, frame after frame,
    /// is cut off past the server's bound with ENHANCE_YOUR_CALM, long before it could grow
    /// without limit.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5-6#1", "RFC9113-10.5-6#2")]
    public void RefusesContinuationFloods()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        // The block is cut after 1 octet and never ended, so the encoder running ahead of the
        // server costs nothing: the connection ends before any later block.
        c.SendFrame(Headers, EndStream, 1, c.RequestBlock()[..1]);
        for (int i = 0; i < 200; i++)
        {
            c.SendFrame(Continuation, 0, 1, []);
        }

        Assert.Equal(EnhanceYourCalm, c.ExpectGoAway());
    }

    /// <summary>
    /// Frames that cost the server work and move no request forward are glitches, which the
    /// server tracks and limits (RFC9113-10.5-6). These are PRIORITY (CVE-2019-9513 shuffled
    /// priorities endlessly), empty DATA that ends nothing (CVE-2019-9518), and frames of a type
    /// the server does not know - and (M4 step 8c) the frames of a body past max_body sent to a
    /// request answered early, each as the 413 it earned before 8c, when it was answered again
    /// (Http2FrameTests.AnswersAStreamAnsweredEarlyOnce): a client that keeps sending what it was
    /// told is too large - the early answer's body held back by a window it never opens - must not
    /// send forever. The budget is 10,000 at once, refilled at 330 a second (nghttp2 1.71's
    /// defaults). 9,000 glitches pass, and the connection still answers a PING; 2,000 more end it
    /// with ENHANCE_YOUR_CALM.
    /// </summary>
    /// <param name="kind">Which glitch floods.</param>
    [Theory]
    [InlineData("priority")]
    [InlineData("empty-data")]
    [InlineData("unknown-type")]
    [InlineData("refused-body")]
    [Requirement("RFC9113-10.5-6#1", "RFC9113-10.5-6#2")]
    public void RefusesGlitchFloods(string kind)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = kind == "refused-body" ? new H2Connection(server.Port, true, (4, 0u)) : new H2Connection(server.Port);
        if (kind == "empty-data")
        {
            c.SendRequest(1, endStream: false, "POST", "/echo");    // an open stream for the DATA
        }
        else if (kind == "refused-body")
        {
            // Answered early (417, its body held back by the window of 0), then its body's first 1 MiB - max_body,
            // within it: no glitch - before the one-octet frames past it.
            c.SendRequest(1, endStream: false, "POST", "/echo", ("expect", "something-else"));
            c.Expect(Headers, 1);
            byte[] piece = new byte[16384];
            for (int i = 0; i < 64; i++)
            {
                c.SendFrame(Data, 0, 1, piece);
            }
        }

        Glitches(c, kind, 9_000);
        c.SendFrame(Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);
        Assert.Equal(Ack, c.Expect(Ping).Flags & Ack);              // within the budget: served
        Glitches(c, kind, 2_000);

        Assert.Equal(EnhanceYourCalm, c.ExpectGoAway());
    }

    /// <summary>
    /// The glitch budget refills with time, so a client that glitches now and then is never
    /// cut. After 9,900 PRIORITY frames, 3 seconds earn about 990 more; 600 then pass, and
    /// 1,200 more do not.
    /// </summary>
    /// <remarks>
    /// The margins are wide both ways: about 490 tokens (1.5 s of refill) beyond the 600, and
    /// about 710 short of the 1,200. A 1.5 s pause followed by 500 left a margin of 95 tokens
    /// (0.3 s), and one run of the coverage build - instrumented, every test class at once - was
    /// cut there (2026-11-26). The pause is <see cref="Pause.AtLeast"/>, not Thread.Sleep: under
    /// the full suite's load Thread.Sleep(3000) came back after 1.26 s (2026-11-27; the server's
    /// counters, carried in its GOAWAY's debug data for the hunt, showed a 1,264 ms gap between
    /// the two bursts' glitches, and the client's own clocks agreed), so the server had refilled
    /// about 400 tokens, and cut the 600.
    /// </remarks>
    [Fact]
    [Requirement("RFC9113-10.5-6#1", "RFC9113-10.5-6#2")]
    public void RefillsTheGlitchBudgetWithTime()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        Glitches(c, "priority", 9_900);
        c.SendFrame(Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);
        Assert.Equal(Ack, c.Expect(Ping).Flags & Ack);              // all taken: about 100 left
        Pause.AtLeast(3_000);
        Glitches(c, "priority", 600);
        c.SendFrame(Ping, 0, 0, [1, 2, 3, 4, 5, 6, 7, 8]);
        Assert.Equal(Ack, c.Expect(Ping).Flags & Ack);              // the refill paid for them
        Glitches(c, "priority", 1_200);

        Assert.Equal(EnhanceYourCalm, c.ExpectGoAway());
    }

    /// <summary>
    /// Resets the client makes the server send count as resets (CVE-2025-8671, "MadeYouReset").
    /// A client opens a stream, then breaks a rule on it: a WINDOW_UPDATE of 0, DATA after
    /// END_STREAM, a window past 2^31 - 1, or a malformed request head. Each draws an
    /// RST_STREAM, which frees the stream's slot just as the client's own reset would
    /// (CVE-2023-44487). The client's initial window of 0 keeps each answered stream active,
    /// its DATA waiting for window. Past the rapid-reset rule (128 resets, and more than one for
    /// every two streams opened), the connection ends with ENHANCE_YOUR_CALM.
    /// </summary>
    /// <param name="how">The rule each stream breaks.</param>
    [Theory]
    [InlineData("window-update-0")]
    [InlineData("data-after-end")]
    [InlineData("window-overflow")]
    [InlineData("malformed-head")]
    [Requirement("RFC9113-10.5-6#1", "RFC9113-10.5-6#2")]
    public void CountsTheResetsItIsMadeToSend(string how)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, true, (4, 0));

        for (int i = 0; i < 300; i++)
        {
            int id = 1 + i * 2;
            switch (how)
            {
                case "window-update-0":
                    c.SendRequest(id);                                  // answered; its DATA waits
                    c.SendU32(WindowUpdate, id, 0);                     // a stream error PROTOCOL_ERROR
                    break;
                case "data-after-end":
                    c.SendRequest(id);
                    c.SendFrame(Data, 0, id, [1]);                      // half-closed (remote): STREAM_CLOSED
                    break;
                case "window-overflow":
                    c.SendRequest(id, endStream: false, "POST", "/echo"); // open, its handler not run yet
                    c.SendU32(WindowUpdate, id, 0x7FFFFFFF);            // 0 + 2^31 - 1: the most
                    c.SendU32(WindowUpdate, id, 1);                     // past it: FLOW_CONTROL_ERROR
                    break;
                default:
                    c.SendRequest(id, true, "GET", "/", ("Bad-Name", "x")); // 400, then RST_STREAM
                    break;
            }
        }

        Assert.Equal(EnhanceYourCalm, c.ExpectGoAway());
    }

    /// <summary>
    /// SETTINGS_INITIAL_WINDOW_SIZE repeated in one frame acts as if the values were applied in
    /// order (RFC9113-6.9.2-7). A value that takes a stream's window past 2^31 - 1 even for a
    /// moment is a FLOW_CONTROL_ERROR, though the frame's last value would bring it back. A dip
    /// below and back is no error. The server applies only the frame's net change to the
    /// windows, in one walk over the streams, where it used to walk them once per value (2,730
    /// values fit in one frame).
    /// </summary>
    /// <param name="first">The frame's first value (the stream's window is 2^31 - 1 at 65,535).</param>
    /// <param name="error">Whether the frame is a connection error.</param>
    [Theory]
    [InlineData(65_536u, true)]
    [InlineData(65_534u, false)]
    [Requirement("RFC9113-6.9.2-7", "RFC9113-6.9.2-3")]
    public void TakesRepeatedWindowSettingsInOrder(uint first, bool error)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/slow");                            // stays active for a second
        c.SendU32(WindowUpdate, 1, 0x7FFFFFFF - 65535);             // the stream's window: 2^31 - 1
        c.SendSettings((4, first), (4, 65535));                     // net 0; + 1 for a moment, or - 1

        if (error)
        {
            Assert.Equal(FlowControlError, c.ExpectGoAway());
        }
        else
        {
            Assert.Equal(Ack, c.Expect(Settings).Flags & Ack);
            Assert.Equal("late", Encoding.ASCII.GetString(c.Expect(Data, 1).Payload));   // and served
        }
    }

    /// <summary>
    /// Only a SETTINGS frame's net change moves the windows, and a body waiting for window gets
    /// what the last value allows, after the frame: with the window at 0, a frame of 50, 0 and
    /// then 7 lets exactly 7 octets go, and a later 107 the rest.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.9.2-3")]
    public void AppliesASettingsFramesNetWindowChange()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, true, (4, 0));
        string body = new('b', 100);

        c.SendRequest(1, endStream: false, "POST", "/echo");
        c.SendFrame(Data, EndStream, 1, Encoding.ASCII.GetBytes(body));
        Assert.Equal(0, c.Expect(Headers, 1).Flags & EndStream);    // its body waits for window
        c.SendSettings((4, 50), (4, 0), (4, 7));
        H2Frame some = c.Expect(Data, 1);
        Assert.Equal(7, some.Payload.Length);
        Assert.Equal(0, some.Flags & EndStream);
        c.SendSettings((4, 107));
        H2Frame rest = c.Expect(Data, 1);

        Assert.Equal(body[7..], Encoding.ASCII.GetString(rest.Payload));
        Assert.Equal(EndStream, rest.Flags & EndStream);
    }

    /// <summary>Sends glitches: frames that are legal and move no request forward.</summary>
    /// <param name="c">The connection.</param>
    /// <param name="kind">"priority" (on idle stream 3, depending on 0), "empty-data" (on open
    /// stream 1, no END_STREAM), or "unknown-type" (type 0xFE on stream 0).</param>
    /// <param name="count">How many.</param>
    /// <exception cref="ArgumentOutOfRangeException">An unknown kind.</exception>
    private static void Glitches(H2Connection c, string kind, int count)
    {
        // One send of all of them: the server takes them in a few reads, so the budget's refill
        // during the burst stays a few tokens (330 a second), far inside the tests' margins.
        (int type, int stream, byte[] payload) = kind switch
        {
            "priority" => (Priority, 3, new byte[] { 0, 0, 0, 0, 15 }),
            "empty-data" => (Data, 1, []),
            "refused-body" => (Data, 1, "x"u8.ToArray()),
            "unknown-type" => (0xFE, 0, []),
            _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "not a glitch this test knows"),
        };
        byte[] frames = new byte[count * (9 + payload.Length)];
        for (int i = 0; i < count; i++)
        {
            Span<byte> frame = frames.AsSpan(i * (9 + payload.Length));
            frame[2] = (byte)payload.Length;
            frame[3] = (byte)type;
            BinaryPrimitives.WriteInt32BigEndian(frame[5..], stream);
            payload.CopyTo(frame[9..]);
        }

        c.SendRaw(frames);
    }

    /// <summary>
    /// A field section larger than the server's limit (its max_head, advertised as
    /// SETTINGS_MAX_HEADER_LIST_SIZE) is answered 431, a 4xx as the semantics require. The block
    /// was still decoded whole, so the HPACK tables stay in step: the next request refers to an
    /// entry that block added to the dynamic table, and it is understood and answered. A block
    /// past twice the limit cannot even be kept for decoding, and ends the connection with
    /// ENHANCE_YOUR_CALM.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5.1-3", "RFC9110-5.4-2", "RFC9113-10.5-6#2")]
    public void Answers431AndKeepsTheTablesInStep()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(limits: new H1Limits { MaxHead = 1024 });
        using var c = new H2Connection(server.Port);
        Assert.Equal(1024u, c.ServerSettings[6]);

        c.SendRequest(1, extra: [("x-kept", "1"), ("x-big", new string('b', 1200))]);
        Assert.Equal(431, ReadStatus(c, 1));
        c.SendRequest(3, extra: [("x-kept", "1")]);                   // "x-kept: 1" now comes from the table
        Assert.Equal(200, c.ReadResponse(3).Status);

        byte[] huge = c.RequestBlock(extra: [("x-huge", new string('h', 2100))]);
        c.SendFrame(Headers, EndStream, 5, huge[..1000]);           // assembled across frames: bounded
        c.SendFrame(Continuation, EndHeaders, 5, huge[1000..]);
        Assert.Equal(EnhanceYourCalm, c.ExpectGoAway());
    }

    /// <summary>
    /// A client that sends the preface's first line, "PRI * HTTP/2.0", speaks HTTP/2; when what
    /// follows is not the rest of the preface, that is a connection error PROTOCOL_ERROR, and the
    /// server closes without a word (its GOAWAY may be omitted: the peer is not speaking HTTP/2
    /// after all) instead of answering the HTTP/1.1 505 that request line would otherwise get.
    /// An opening that is no HTTP at all (h2spec's own case) closes the same way.
    /// </summary>
    /// <param name="opening">The connection's first octets.</param>
    [Theory]
    [InlineData("PRI * HTTP/2.0\r\n\r\nXX\r\n\r\n")]
    [InlineData("PRI * HTTP/2.0\r\nSM\r\n\r\n\r\n\r\n")]
    [InlineData("INVALID CONNECTION PREFACE\r\n\r\n")]
    [Requirement("RFC9113-3.4-9#1", "RFC9113-3.4-9#2")]
    public void RefusesAnInvalidPreface(string opening)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new RawConnection(server.Port);

        c.Send(opening);

        Assert.True(c.ServerClosed());
    }

    /// <summary>
    /// 205 (Reset Content) carries no content over HTTP/2 either: the handler's answer with a body
    /// is refused, and its empty one ends the stream on the HEADERS, with content-length 0.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-15.3.6-3")]
    public void SendsResetContentEmpty()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/reset");
        H2Response response = c.ReadResponse(1);

        Assert.Equal(205, response.Status);
        Assert.Empty(response.Body);
        Assert.Equal("0", response.Fields.Single(f => f.Name == "content-length").Value);
    }

    /// <summary>OPTIONS for the server as a whole: the :path "*" reaches the handler as the target "*".</summary>
    [Fact]
    [Requirement("RFC9113-8.3.1-2.4.3.1")]
    public void ServesOptionsForTheServer()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, true, "OPTIONS", "*");

        Assert.Equal("asterisk OPTIONS", Encoding.ASCII.GetString(c.ReadResponse(1).Body));
    }

    /// <summary>
    /// HEAD is answered with the fields GET would get, content-length included, and no DATA:
    /// the HEADERS end the stream. A response defined to have no content may still say how
    /// long it would have been.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.1.1-2")]
    public void AnswersHeadWithTheLengthAlone()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, true, "HEAD");
        H2Frame headers = c.Expect(Headers, 1);

        Assert.Equal(EndStream, headers.Flags & EndStream);
        Assert.Equal("2", c.Decoded[1].Single(f => f.Name == "content-length").Value);
        Assert.DoesNotContain(c.FramesWithin(200), f => f.Stream == 1);
    }

    /// <summary>
    /// A request that expects 100-continue gets the interim 100 (HEADERS that neither end the
    /// stream nor are the final answer) before it sends its body; the final answer follows the
    /// body.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.1-4")]
    public void SendsContinueBeforeTheBody()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, false, "POST", "/echo", ("expect", "100-continue"));
        H2Frame interim = c.Expect(Headers, 1);
        Assert.Equal("100", c.Decoded[1].Single(f => f.Name == ":status").Value);
        Assert.Equal(0, interim.Flags & EndStream);
        c.SendFrame(Data, EndStream, 1, "body"u8);
        H2Response response = c.ReadResponse(1);

        Assert.Equal((200, "body"), (response.Status, Encoding.ASCII.GetString(response.Body)));
    }

    /// <summary>
    /// The connection's flow-control window binds every stream together (RFC 9113 6.9.1): with
    /// each stream's window opened wide (SETTINGS_INITIAL_WINDOW_SIZE 2^31 - 1) and the
    /// connection's left at its initial 65,535 octets, the 8 MiB answer stops after exactly
    /// 65,535 octets and waits; a connection-level WINDOW_UPDATE lets the rest through, intact.
    /// HttpClient opens the connection's window wide at once, so before this no test made the
    /// server wait on it (its resume path never ran).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-6.9.1-2#1", "RFC9113-6.9-11")]
    public void ResumesAnAnswerBlockedOnTheConnectionWindow()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, true, (4, 0x7FFFFFFF));
        c.SendRequest(1, path: "/big");

        var body = new List<byte>();
        while (body.Count < 65535 && c.ReadFrame() is H2Frame frame)
        {
            if (frame.Type == Data && frame.Stream == 1)
            {
                body.AddRange(frame.Payload);
            }
        }

        Assert.Equal(65535, body.Count);
        Assert.True(c.QuietFor(300));                              // waiting on the connection's window
        c.SendU32(WindowUpdate, 0, (uint)(Big.Length - 65535));
        bool ended = false;
        while (!ended && c.ReadFrame() is H2Frame frame)
        {
            if (frame.Type == Data && frame.Stream == 1)
            {
                body.AddRange(frame.Payload);
                ended = (frame.Flags & EndStream) != 0;
            }
        }

        Assert.True(ended);
        Assert.True(Big.AsSpan().SequenceEqual(body.ToArray()), "the answer arrived changed");
    }

    /// <summary>
    /// A stream half-closed (remote) - its request ended with END_STREAM, its answer still to
    /// come (/slow answers a second later) - takes no further field block: HEADERS on it is a
    /// stream error STREAM_CLOSED (RFC 9113 5.1). The deferred answer that comes later finds
    /// its stream gone and is dropped, and the connection serves on.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.1-7.12.2")]
    public void RefusesHeadersOnAHalfClosedStream()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/slow");
        c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block(("x-after-the-end", "1")));

        Assert.Equal(StreamClosed, c.ExpectReset(1));
        Pause.AtLeast(1200);                                         // /slow's answer comes, and is dropped
        c.SendRequest(3);
        Assert.Equal(200, c.ReadResponse(3).Status);
        Assert.False(c.Decoded.ContainsKey(1) && c.Decoded[1].Any(f => f.Name == ":status"), "the reset stream was answered");
    }

    /// <summary>
    /// content-length must equal the DATA that follows (RFC 9113 8.1.1): HEADERS that end the
    /// stream may carry "content-length: 0" (no body, as promised) but not a larger one, and a
    /// body that ends short of the length is malformed - a stream error PROTOCOL_ERROR - however
    /// it ends; one that matches is answered.
    /// </summary>
    /// <param name="length">content-length's value.</param>
    /// <param name="data">The DATA sent (null: END_STREAM on the HEADERS).</param>
    /// <param name="valid">Whether the request is well-formed.</param>
    [Theory]
    [InlineData("0", null, true)]
    [InlineData("5", null, false)]
    [InlineData("10", "abc", false)]
    [InlineData("3", "abc", true)]
    [InlineData("3", "", false)]
    [Requirement("RFC9113-8.1.1-3#2")]
    public void HoldsTheBodyToItsContentLength(string length, string? data, bool valid)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: data is null, "POST", "/echo", ("content-length", length));
        if (data is not null)
        {
            c.SendFrame(Data, EndStream, 1, Encoding.ASCII.GetBytes(data));
        }

        if (valid)
        {
            H2Response response = c.ReadResponse(1);
            Assert.Equal((200, data ?? ""), (response.Status, Encoding.ASCII.GetString(response.Body)));
        }
        else
        {
            Assert.Equal(ProtocolError, c.ExpectReset(1));
        }
    }

    /// <summary>
    /// A body with no content-length is held to max_body as it arrives: once its DATA passes
    /// the limit (1 MiB here) the stream is answered 413 (Content Too Large), the rest refused
    /// unread, and the connection serves on.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-15.5.14-1#1", "RFC9113-8.1.1-5")]
    public void Answers413WhenABodyOutgrowsTheLimit()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/echo");
        byte[] piece = new byte[16384];
        for (int i = 0; i < 65; i++)                                // 1,064,960 octets: past 1 MiB
        {
            c.SendFrame(Data, 0, 1, piece);
        }

        c.SendFrame(Data, EndStream, 1, piece);
        Assert.Equal(413, ReadStatus(c, 1));
        c.SendRequest(3);
        Assert.Equal(200, c.ReadResponse(3).Status);
    }

    /// <summary>
    /// Two answers stuck on their streams' windows (the client never opens them past the
    /// initial 65,535 octets) while a third stream keeps the connection busy: once a window
    /// passes with no progress, each stuck stream is reset CANCEL on its own - answered streams
    /// cannot be answered 408 - and the busy one is served throughout. The sweep judges the
    /// streams in place, the last taking a removed one's slot, so both are cut, not just one.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5-6#1")]
    public void CancelsAnswersStuckOnTheirWindows()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 1000);                 // (a busy machine holds this thread up for longer than 300 ms, and then the whole connection was idle)
        using var c = new H2Connection(server.Port);
        c.SendRequest(1, path: "/big");
        c.SendRequest(3, path: "/big");
        c.SendU32(WindowUpdate, 0, 0x7FFF0000);                    // the connection's window is not the limit
        var clock = Stopwatch.StartNew();

        var reset = new HashSet<int>();
        int answered = 0;
        for (int id = 5; id < 300 && reset.Count < 2; id += 2)
        {
            c.SendRequest(id);
            foreach (H2Frame frame in c.FramesWithin(50))
            {
                if (frame.Type == RstStream && frame.Stream is 1 or 3)
                {
                    Assert.Equal(Cancel, BinaryPrimitives.ReadUInt32BigEndian(frame.Payload));
                    reset.Add(frame.Stream);
                }
                else if (frame.Type == Headers && frame.Stream >= 5)
                {
                    answered++;
                }
            }
        }

        Assert.Equal([1, 3], reset.Order());
        Assert.True(answered > 0);
        Assert.InRange(clock.ElapsedMilliseconds, 950, 6000);
    }

    /// <summary>
    /// A deferred stream is the handler's to answer, however long it takes: the idle timeout
    /// judges neither it nor its connection while it waits. /slow answers after a second,
    /// three idle timeouts here, and the answer comes, with no reset and no GOAWAY.
    /// </summary>
    [Fact]
    public void LeavesDeferredStreamsToTheirHandlers()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 300);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/slow");

        H2Response response = c.ReadResponse(1);
        Assert.Equal((200, "late"), (response.Status, Encoding.ASCII.GetString(response.Body)));
        Assert.Equal(0, c.GoAwayCount);
    }

    /// <summary>
    /// A client that half-closes after its requests (shutdown SHUT_WR: it finished sending,
    /// not reading) still gets every answer, a deferred one included, as an HTTP/1.1 client
    /// does (ServerTests.AnswersAfterTheClientHalfClosesWhileDeferred): stream 1's answer at
    /// once, /slow's on stream 3 a second after the server read the end of the stream; then
    /// GOAWAY (NO_ERROR, last stream 3) and the close.
    /// </summary>
    /// <remarks>
    /// Until 2026-11-26 the end of the stream closed an HTTP/2 connection once its output was
    /// sent, and a deferred stream's answer was dropped when it came: a deferred stream counts
    /// in conn.deferred, while what kept a half-closed connection open was the HTTP/1.1
    /// exchange's C_DEFERRED. tests/native/faults met it as a site whose calls came and went
    /// with the answering thread's pace (its /defer answer on HTTP/2 encoded in some runs, never
    /// in others), and CI's coverage gate as markers that ran in one run and not the next.
    /// </remarks>
    [Fact]
    public void AnswersADeferredStreamAfterTheClientHalfCloses()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1);
        c.SendRequest(3, path: "/slow");
        c.ShutdownSend();

        H2Response first = c.ReadResponse(1);
        Assert.Equal((200, "ok"), (first.Status, Encoding.ASCII.GetString(first.Body)));
        H2Response late = c.ReadResponse(3);
        Assert.Equal((200, "late"), (late.Status, Encoding.ASCII.GetString(late.Body)));
        Assert.Equal((3u, NoError, 8), c.ReadGoAway());
        Assert.Null(c.ReadFrame());                     // then the close
    }

    /// <summary>
    /// A deferred stream's large answer to a client that half-closed: the server reads the end
    /// of the stream while the answer is owed (the deferred stream keeps the connection), and
    /// /slow-big's 8 MiB then outgrows the socket (the client reads through a 64 KiB receive
    /// buffer, its windows wide open), so the connection waits for room with the end already
    /// read. Every octet arrives; then GOAWAY (NO_ERROR, last stream 1) and the close, which
    /// comes as the last octet leaves: the end was read, so there is nothing to linger for.
    /// </summary>
    /// <remarks>
    /// The epoll worker's writer path closes the connection from its flush here (server.asm,
    /// worker_main: "jnz .event ; closed"). Before 2026-11-26 an HTTP/1.1 FIN seen while
    /// deferred reached that close too, as if the end had been read; it now closes from the
    /// read of the end, and this HTTP/2 path is the one that waits for room with the end read.
    /// </remarks>
    [Fact]
    public void SendsALargeDeferredAnswerWholeAfterTheClientHalfCloses()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, 65536, (4, 0x7FFFFFFF));
        c.SendU32(WindowUpdate, 0, 0x7FFFFFFF - 65535);             // the connection's window too

        c.SendRequest(1, path: "/slow-big");
        c.ShutdownSend();                                           // read by the server well before the answer

        H2Response response = c.ReadResponse(1);
        Assert.Equal(200, response.Status);
        Assert.True(Big.AsSpan().SequenceEqual(response.Body), "the whole answer");
        Assert.Equal((1u, NoError, 8), c.ReadGoAway());
        Assert.Null(c.ReadFrame());                                 // then the close
    }

    /// <summary>
    /// The last deferred answer of a connection whose end was read, too large for the socket
    /// to take at once: the connection closes after it (the client is done, nothing more is
    /// owed), so the close comes from the flush that sends its last octet once the socket has
    /// room again, with no linger (the end was read). The client advertises 1 KiB segments, so
    /// the server's send buffer stays a few hundred KiB, and /slow-mid's 900 KiB, below the
    /// 1 MiB back-pressure mark (queued whole, the processing goes on to the close's
    /// decision), come 300 ms after the half-close was read; the client reads nothing for 700
    /// ms. Every octet arrives, then GOAWAY (NO_ERROR, last stream 1) and the close.
    /// </summary>
    /// <remarks>
    /// The epoll worker's writer path then closes the connection from its flush (server.asm,
    /// worker_main: "jnz .event ; closed"). <see cref="SendsALargeDeferredAnswerWholeAfterTheClientHalfCloses"/>
    /// does not reach it: its 8 MiB stop the processing for back-pressure, the decision waits
    /// for the output to drain, and the close comes from a flush with nothing left to send.
    /// </remarks>
    [Fact]
    public void ClosesAsTheLastDeferredAnswerLeavesAFullSocket()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = H2Connection.WithSmallSegments(server.Port, 65536, 1024, (4, 0x7FFFFFFF));
        c.SendU32(WindowUpdate, 0, 0x7FFFFFFF - 65535);             // the connection's window too

        c.SendRequest(1, path: "/slow-mid");
        c.ShutdownSend();
        Pause.AtLeast(700);                                          // the answer meets a full socket

        H2Response response = c.ReadResponse(1);
        Assert.Equal(200, response.Status);
        Assert.True(Mid.AsSpan().SequenceEqual(response.Body), "the whole answer");
        Assert.Equal((1u, NoError, 8), c.ReadGoAway());
        Assert.Null(c.ReadFrame());                                 // then the close
    }

    /// <summary>
    /// A slow upload that keeps a modest pace - 100 octets every 100 ms, four times the 240
    /// octets a second min_data_rate asks for - outlives the idle timeout window after window:
    /// each window its stream is judged and kept, and the whole body is answered.
    /// </summary>
    [Fact]
    public void KeepsSlowUploadsThatKeepThePace()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 300);
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/echo", ("content-length", "1500"));
        for (int i = 0; i < 15; i++)
        {
            Pause.AtLeast(100);
            c.SendFrame(Data, i == 14 ? EndStream : 0, 1, new byte[100]);
        }

        H2Response response = c.ReadResponse(1);
        Assert.Equal((200, 1500), (response.Status, response.Body.Length));
    }

    /// <summary>
    /// Trailers that name the static table - "accept-encoding: gzip, deflate" is its entry 16,
    /// name and value; "etag" its entry 34, a name - reach the handler whole: the decoder points
    /// such names and values at the table's own text, and keeping the trailers past the
    /// worker's scratch must leave those pointers be while it moves the others. Trailers in the
    /// tests so far were all literals, so the keep path had never run.
    /// </summary>
    [Fact]
    public void KeepsTrailersThatNameTheStaticTable()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/trailers");
        c.SendFrame(Data, 0, 1, "body"u8);
        c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block(("accept-encoding", "gzip, deflate"), ("etag", "\"v1\""), ("x-own", "literal")));
        H2Response response = c.ReadResponse(1);

        Assert.Equal((200, "accept-encoding=gzip, deflate;etag=\"v1\";x-own=literal"), (response.Status, Encoding.ASCII.GetString(response.Body)));
    }

    /// <summary>
    /// An answer's field block larger than one frame (40 fields of 1,000 octets against the
    /// 16,384 octets a frame carries) goes as HEADERS then CONTINUATION frames - a first, middle
    /// ones, and the last with END_HEADERS - with no other frame between them on the connection
    /// (RFC9113-4.3-10, checked for every frame the server sends), and the client decodes every
    /// field. No answer before had a head that needed more than one frame.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-4.3-10", "RFC9113-6.10-5.2.2#1", "RFC9113-6.10-7#1", "RFC9113-6.10-8#1")]
    public void SplitsALargeHeadIntoContinuationFrames()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/large-head");
        var frames = new List<H2Frame>();
        while (c.ReadFrame() is H2Frame frame)
        {
            frames.Add(frame);
            if (frame.Stream == 1 && (frame.Flags & EndStream) != 0)
            {
                break;
            }
        }

        var head = frames.Where(f => f.Stream == 1 && f.Type is Headers or Continuation).ToList();
        Assert.True(head.Count >= 3, $"{head.Count} frames for the head");
        Assert.Equal(Headers, head[0].Type);
        Assert.All(head.Skip(1), f => Assert.Equal(Continuation, f.Type));
        Assert.Equal(EndHeaders, head[^1].Flags & EndHeaders);
        Assert.All(head.SkipLast(1), f => Assert.Equal(0, f.Flags & EndHeaders));
        Assert.All(LargeHead, f => Assert.Equal(f.Item2, c.Decoded[1].Single(d => d.Name == f.Item1).Value));
    }

    /// <summary>
    /// Inline answers are held to HTTP/2's rules as deferred ones are: a 1xx (the server's to
    /// send), a status past 599 and a connection-specific field are refused
    /// (-HTTPASM_ERROR_STATUS, -HTTPASM_ERROR_FRAMING_FIELD) with nothing sent, each leaving the
    /// exchange answerable; the handler's own Date replaces the server's; and 204 and 304 end
    /// the stream on their HEADERS, with no DATA (RFC 9110 6.4.1).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.2.2-1#1")]
    public void HoldsInlineAnswersToTheRules()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, path: "/checked");
        Assert.Equal(FormattableString.Invariant($"{ErrorRule.Of(ParseError.Status)} {ErrorRule.Of(ParseError.Status)} {ErrorRule.Of(ParseError.FramingField)}"),
            Encoding.ASCII.GetString(c.ReadResponse(1).Body));

        c.SendRequest(3, path: "/dated");
        H2Response dated = c.ReadResponse(3);
        Assert.Equal("Sun, 06 Nov 1994 08:49:37 GMT", Assert.Single(dated.Fields, f => f.Name == "date").Value);

        foreach ((int stream, string path, int status) in new[] { (5, "/no-content", 204), (7, "/not-modified", 304) })
        {
            c.SendRequest(stream, path: path);
            H2Frame answer = c.Expect(Headers, stream);
            Assert.Equal(EndStream, answer.Flags & EndStream);
            Assert.Equal(status.ToString(CultureInfo.InvariantCulture), c.Decoded[stream].Single(f => f.Name == ":status").Value);
        }
    }

    /// <summary>
    /// An expectation the server cannot meet is answered early with 417 (RFC 9110 10.1.1); the
    /// client may still finish sending, and the stream then ends normally (no reset), the
    /// connection serving on. The stream ends once both sides are done: the 417 went out
    /// whole, and the body's end arrives after it.
    /// </summary>
    [Fact]
    [Requirement("RFC9110-10.1.1-5")]
    public void EndsAStreamAnsweredEarlyWhenItsBodyEnds()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/echo", ("expect", "something-else"));
        H2Response answer = c.ReadResponse(1);
        Assert.Equal(417, answer.Status);
        c.SendFrame(Data, EndStream, 1, "late body"u8);
        c.SendRequest(3);

        Assert.Equal(200, c.ReadResponse(3).Status);
        Assert.DoesNotContain(c.FramesWithin(100), f => f.Type == RstStream);
    }

    /// <summary>
    /// A trailer section past the server's limit (max_head 1 KiB here) is refused like a head
    /// past it - the stream is answered 431, and the connection stays in step and serves on -
    /// rather than handed to the handler.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5.1-3")]
    public void RefusesTrailersPastTheLimit()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(limits: new H1Limits { MaxHead = 1024 });
        using var c = new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/trailers");
        c.SendFrame(Data, 0, 1, "body"u8);
        c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block(("x-big", new string('t', 2000))));

        Assert.Equal(431, ReadStatus(c, 1));
        c.SendRequest(3);
        Assert.Equal(200, c.ReadResponse(3).Status);
    }

    /// <summary>
    /// A request answered early (417 for an expectation the server cannot meet) whose client
    /// then ends it with trailers rather than DATA. When the 417 goes out whole while the
    /// request is still open, the server ends the stream itself with RST_STREAM NO_ERROR, which
    /// asks the client to stop sending without calling anything an error (RFC9113-8.1-11#1),
    /// and the trailers that cross it are discarded. When the 417's body still waits for the
    /// client's window (SETTINGS_INITIAL_WINDOW_SIZE 0 here), the trailers come first: they end
    /// the request, the stream stays until a WINDOW_UPDATE lets the body out with END_STREAM,
    /// and it then ends normally, with no reset at all. The connection serves on in both cases.
    /// </summary>
    /// <param name="bodyWaits">Whether the 417's body is held back by a window of 0.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9110-10.1.1-5", "RFC9113-6.9.1-2#1", "RFC9113-8.1-11#1")]
    public void EndsAStreamAnsweredEarlyWhenItsTrailersCome(bool bodyWaits)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = bodyWaits ? new H2Connection(server.Port, true, (4, 0u)) : new H2Connection(server.Port);

        c.SendRequest(1, endStream: false, "POST", "/echo", ("expect", "something-else"));
        H2Frame head = c.ReadFrame()!;
        while (head.Type != Headers || head.Stream != 1)
        {
            head = c.ReadFrame()!;
        }

        Assert.Equal("417", c.Decoded[1].Single(f => f.Name == ":status").Value);
        if (!bodyWaits)
        {
            // The 417 whole, the request still open: the server's RST_STREAM NO_ERROR follows.
            H2Frame end = c.ReadFrame()!;
            while (end.Type != RstStream || end.Stream != 1)
            {
                end = c.ReadFrame()!;
            }

            Assert.Equal(NoError, BinaryPrimitives.ReadUInt32BigEndian(end.Payload));
        }

        c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block(("x-trailer", "late")));
        if (bodyWaits)
        {
            // The answer's body has not gone: the stream is not over, and nothing is reset.
            Assert.DoesNotContain(c.FramesWithin(150), f => f.Stream == 1);
            c.SendU32(WindowUpdate, 1, 1 << 16);
            H2Frame body = c.ReadFrame()!;
            while (body.Type != Data || body.Stream != 1)
            {
                body = c.ReadFrame()!;
            }

            Assert.NotEqual(0, body.Flags & EndStream);
        }

        c.SendRequest(3, path: "/no-content");                     // 204: no DATA, whatever the window
        Assert.Equal(204, c.ReadResponse(3).Status);
        Assert.DoesNotContain(c.FramesWithin(100), f => f.Type == RstStream);
    }

    /// <summary>
    /// (M4 step 8c, the finding of 8c's two-hour run of the server fuzzer) A stream answered early - 417 for an
    /// expectation the server cannot meet, its body held back by the client's window (SETTINGS_INITIAL_WINDOW_SIZE 0) -
    /// is answered once, whatever the client sends after it: a trailer section past max_head (1 KiB here) with
    /// END_STREAM ends the request; the same without END_STREAM breaks it (trailers must end the stream: RST_STREAM
    /// PROTOCOL_ERROR); DATA past max_body (1 MiB) is taken unread, then its END_STREAM ends the request; DATA past the
    /// content-length the request declared - two frames of 3 octets against 4, each within it alone - is malformed
    /// whoever answered (RFC9113-8.1.1-3: RST_STREAM PROTOCOL_ERROR). None is
    /// answered 431 or 413 again. Until 8c each was: a second final HEADERS on the stream (RFC 9113 8.1 allows one), and
    /// the first answer's waiting body - a copy - overwritten and lost, the leak LeakSanitizer reported at the end of
    /// the run (one input: SETTINGS_INITIAL_WINDOW_SIZE 1, then two field sections past max_head on one stream). Once
    /// the client opens the window, the 417's body ends the stream; the connection serves on.
    /// </summary>
    /// <param name="after">What the client sends after the 417: "trailers", "trailers-unended", "data" or
    /// "data-past-length".</param>
    [Theory]
    [InlineData("trailers")]
    [InlineData("trailers-unended")]
    [InlineData("data")]
    [InlineData("data-past-length")]
    [Requirement("RFC9113-8.1-9", "RFC9113-8.1.1-5", "RFC9113-8.1.1-3#2")]
    public void AnswersAStreamAnsweredEarlyOnce(string after)
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(limits: new H1Limits { MaxHead = 1024 });
        using var c = new H2Connection(server.Port, true, (4, 0u));

        // "data-past-length" declares 4 octets, before the expectation: the rules keep the length when they refuse it.
        (string, string)[] fields = after == "data-past-length"
            ? [("content-length", "4"), ("expect", "something-else")]
            : [("expect", "something-else")];
        c.SendRequest(1, endStream: false, "POST", "/echo", fields);
        c.Expect(Headers, 1);
        Assert.Equal("417", c.Decoded[1].Single(f => f.Name == ":status").Value);
        switch (after)
        {
            case "trailers":
                c.SendFrame(Headers, EndHeaders | EndStream, 1, c.Block(("x-big", new string('t', 2000))));
                break;
            case "trailers-unended":
                c.SendFrame(Headers, EndHeaders, 1, c.Block(("x-big", new string('t', 2000))));
                break;
            case "data-past-length":
                c.SendFrame(Data, 0, 1, "abc"u8);
                c.SendFrame(Data, 0, 1, "def"u8);
                break;
            default:
                byte[] piece = new byte[16384];
                for (int i = 0; i < 65; i++)                        // 1,064,960 octets: past 1 MiB
                {
                    c.SendFrame(Data, 0, 1, piece);
                }

                c.SendFrame(Data, EndStream, 1, piece);
                break;
        }

        List<H2Frame> frames = c.FramesWithin(150);
        Assert.DoesNotContain(frames, f => f.Type == Headers && f.Stream == 1);
        if (after is "trailers-unended" or "data-past-length")
        {
            H2Frame reset = Assert.Single(frames, f => f.Stream == 1);
            Assert.Equal(RstStream, reset.Type);
            Assert.Equal(ProtocolError, BinaryPrimitives.ReadUInt32BigEndian(reset.Payload));
        }
        else
        {
            // The request ended; the 417's body still waits for the window: nothing on stream 1 yet but the window's
            // updates for the DATA taken unread.
            Assert.DoesNotContain(frames, f => f.Stream == 1 && f.Type != WindowUpdate);
            c.SendU32(WindowUpdate, 1, 1 << 16);
            H2Frame body = c.ExpectOn(Data, 1);
            Assert.NotEqual(0, body.Flags & EndStream);
            Assert.Equal("Expectation Failed", Encoding.ASCII.GetString(body.Payload));

            // Its END_STREAM taken (the request's end, though not its content), the stream closes with the 417's: no
            // RST_STREAM after it - the NO_ERROR reset that asks a client still sending to stop (RFC9113-8.1-11#1) would
            // be a frame on a closed stream here. (Mutation testing's H2E5 and H2E7 of step 8c dropped that end - the
            // DATA's and the trailers' - and the reset came; read here, before another stream's read keeps it aside.)
            Assert.DoesNotContain(c.FramesWithin(100), f => f.Stream == 1);
        }

        c.SendRequest(3, path: "/no-content");                     // 204: no DATA, whatever the window
        Assert.Equal(204, c.ReadResponse(3).Status);
        Assert.DoesNotContain(c.FramesWithin(100), f => f.Type == RstStream || (f.Type == Headers && f.Stream == 1));
    }

    /// <summary>
    /// A stream whose request head is still arriving (HEADERS without END_HEADERS, the
    /// CONTINUATION late) is judged by the stuck-stream sweep like any other: it moved nothing
    /// in a whole window, so it is answered 408 and ended (RST_STREAM NO_ERROR) with its head
    /// incomplete. The connection's window is kept meanwhile by another stream's answer, 512 KiB
    /// of /big (all its window allows; the client may send nothing else, not even a
    /// WINDOW_UPDATE, between a field block's frames: RFC9113-4.3-10). When the head's
    /// CONTINUATION then comes, its block is still decoded and only then dropped, its stream
    /// gone, so the HPACK tables stay in step (RFC9113-4.3-11): the next request's cookie, an
    /// index into the dynamic entry the late block added, comes out whole.
    /// </summary>
    /// <remarks>
    /// The window is 512 KiB, under HA_OUTPUT_HIGH (1 MiB): an answer queued past that stops
    /// the connection's frame processing until the output drains (back-pressure), which kept
    /// the late head's HEADERS unread, its stream not even opened, while all 8 MiB went out
    /// (measured under gdb: the sweep ran every window and had nothing to judge).
    /// </remarks>
    [Fact]
    [Requirement("RFC9113-4.3-11", "RFC9113-4.3-10")]
    public void DecodesTheRestOfAHeadWhoseStreamTheSweepEnded()
    {
        Platform.RequireLinuxX64();
        const string Cookie = "late-entry-from-the-swept-head";     // 20 octets or more: indexed
        using var server = NewServer(idleMs: 400);
        using var c = new H2Connection(server.Port, true, (4, 512u << 10));
        c.SendU32(WindowUpdate, 0, 0x7FFFFFFF - 65535);
        // /big (512 KiB go, the rest waits) and the late head's start (it stops there) in one
        // send: handled in one turn, both streams begin at the same instant of the server's
        // clock, so the head's stream is a whole window old at the connection's first deadline,
        // when the window's progress (the 512 KiB) earns the connection another and the sweep
        // judges the streams. Sent apart, the head came a turn later, was a moment too young at
        // that sweep, and nothing kept the connection past the next deadline.
        byte[] big = c.RequestBlock("GET", "/big");
        byte[] block = c.RequestBlock("GET", "/cookie", ("cookie", Cookie));
        c.SendFrames((Headers, EndHeaders | EndStream, 1, big), (Headers, EndStream, 3, block[..4]));

        var clock = Stopwatch.StartNew();
        bool answered = false, ended = false;
        while (clock.ElapsedMilliseconds < 3000 && !(answered && ended) && c.ReadFrame() is H2Frame frame)
        {
            answered |= frame.Stream == 3 && frame.Type == Headers;
            ended |= frame.Stream == 3 && frame.Type == RstStream;
        }

        Assert.True(answered, "the stuck stream was answered 408");
        Assert.Equal("408", c.Decoded[3].Single(f => f.Name == ":status").Value);
        Assert.True(ended, "and ended");
        c.SendFrame(Continuation, EndHeaders, 3, block.AsSpan(4)); // the rest of the head, too late
        c.SendRequest(5, path: "/cookie", extra: ("cookie", Cookie));

        Assert.Equal(Cookie + "|1", Encoding.ASCII.GetString(c.ReadResponse(5).Body));
    }

    /// <summary>
    /// A connection error found while an answer is still on its way out: the server writes
    /// GOAWAY behind what it holds and serves nothing more, and the connection is to close once
    /// that output is sent (RFC9113-5.4.1-2#2). A client that does not read would hold it open
    /// on that promise; the window's end closes it instead, even though the window moved (the
    /// output's first octets went), because a connection that is ending earns no other. The
    /// error must be found with output still waiting, which back-pressure normally prevents (no
    /// frame is handled while the output holds more than HA_OUTPUT_HIGH, and none is read
    /// while it waits for the socket). So the three frames come in one send and are handled
    /// together: /a's 32 KiB and /b's 900,000 octets, both answers together under
    /// HA_OUTPUT_HIGH (1 MiB), so the third frame is still handled; and DATA on stream 0, a
    /// connection error. The client advertises 1 KiB segments and a 16 KiB receive buffer,
    /// which keep the server's send buffer near 96 KiB (measured: six 16 KiB DATA frames
    /// arrive): three times /a, a tenth of /a and /b together. (It once relied on
    /// loopback's autotuning, 2.2-2.6 MB, with a 2 MB /a and a 1 MB /b; under other load on the
    /// machine the buffer grew past 3 MB, took both answers whole, and the test failed:
    /// autotuning can reach tcp_wmem's 4 MB.) The client, with a 16 KiB receive buffer, reads
    /// nothing for two seconds, five of the server's 400 ms windows (one second once let a
    /// late sweep miss the close in one run of 30); the server closes at its window's end; then
    /// the client finds /a
    /// whole, /b cut short, and the end.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-5.4.1-2#2")]
    public void ClosesAConnectionEndingInErrorAtItsWindowsEnd()
    {
        Platform.RequireLinuxX64();
        byte[] a = new byte[32_768], b = new byte[900_000];
        using var server = new TestServer(x => x.Respond(200, x.Target == "/a" ? a : b), idleMs: 400);
        using var c = H2Connection.WithSmallSegments(server.Port, 16 << 10, 1024, (4, 0x7FFFFFFF));   // every stream's window open
        c.SendU32(WindowUpdate, 0, 0x7FFFFFFF - 65535);                          // and the connection's
        c.SendFrames(
            (Headers, EndHeaders | EndStream, 1, c.RequestBlock("GET", "/a")),
            (Headers, EndHeaders | EndStream, 3, c.RequestBlock("GET", "/b")),
            (Data, 0, 0, [(byte)'x']));                             // DATA on stream 0: PROTOCOL_ERROR
        Pause.AtLeast(2000);                                         // nothing read: the deadline closes it

        long received = 0;
        try
        {
            while (c.ReadFrame() is H2Frame frame)
            {
                received += frame.Type == Data ? frame.Payload.Length : 0;
            }
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionReset)
        {
            // The close reset what the client had not read: as good an end as a FIN.
        }

        Assert.InRange(received, a.Length + 1, a.Length + b.Length - 1);
    }

    /// <summary>
    /// A CONNECT request (RFC 9113 8.5: :method and :authority, neither :scheme nor :path) that
    /// carries DATA: its head is kept while the DATA arrives (the stream does not end on its
    /// HEADERS), and the scheme it lacks stays absent through the keeping, where a kept head's
    /// pointers move with it. The handler sees the method, the authority (also the target, as
    /// for HTTP/1.1's CONNECT), no scheme, and the octets, and says so in its answer: a 501, as
    /// a server that makes no tunnels answers CONNECT (a 2xx would make the stream a tunnel,
    /// and httpasm_exchange_respond refuses one with -HTTPASM_ERROR_STATUS).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-8.5-3.2", "RFC9110-9.3.6-6")]
    public void KeepsAConnectRequestsHeadWhileItsDataArrives()
    {
        Platform.RequireLinuxX64();
        using var server = new TestServer(x =>
            x.Respond(501, $"{x.Method} {x.Authority} [{x.Target}] [{x.Scheme ?? "no scheme"}] {Encoding.ASCII.GetString(x.Body)}"));
        using var c = new H2Connection(server.Port);

        c.SendFrame(Headers, EndHeaders, 1, c.Block((":method", "CONNECT"), (":authority", "example.com:443")));
        c.SendFrame(Data, 0, 1, "tunnel "u8);
        c.SendFrame(Data, EndStream, 1, "octets"u8);

        H2Response answer = c.ReadResponse(1);
        Assert.Equal(501, answer.Status);
        Assert.Equal("CONNECT example.com:443 [example.com:443] [no scheme] tunnel octets", Encoding.ASCII.GetString(answer.Body));
    }

    /// <summary>
    /// Two answers waiting on the connection's window share each WINDOW_UPDATE as it comes:
    /// with both streams' windows wide open and the connection's spent, an update of 1,000
    /// octets moves exactly 1,000 octets in all - the resume stops when the window is spent,
    /// whichever stream it reached - and a large one lets both finish, intact.
    /// </summary>
    /// <remarks>
    /// Each count waits for its octets first (<see cref="ReadDataUpTo"/>), then for a silence:
    /// counting only what came before the first silence took a server slowed past it - a loaded
    /// machine, a collection's pause - for one that sent nothing (Expected 65535, Actual 0: a
    /// full suite run on io_uring, 2026-12-08).
    /// </remarks>
    [Fact]
    [Requirement("RFC9113-6.9.1-2#1", "RFC9113-6.9-11")]
    public void SharesTheConnectionWindowBetweenWaitingAnswers()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port, true, (4, 0x7FFFFFFF));
        c.SendRequest(1, path: "/big");
        c.SendRequest(3, path: "/big");

        // Both heads and DATA up to the connection's window, then nothing more until the
        // server falls silent (the other stream's HEADERS can come after the last DATA).
        int received = ReadDataUpTo(c, 65535);
        received += c.FramesWithin(300).Where(f => f.Type == Data).Sum(f => f.Payload.Length);

        Assert.Equal(65535, received);
        c.SendU32(WindowUpdate, 0, 1000);
        int moved = ReadDataUpTo(c, 1000);
        moved += c.FramesWithin(200).Where(f => f.Type == Data).Sum(f => f.Payload.Length);

        Assert.Equal(1000, moved);
        c.SendU32(WindowUpdate, 0, 0x7FFF0000);
        var bodies = new Dictionary<int, List<byte>> { [1] = [], [3] = [] };
        int ended = 0;
        while (ended < 2 && c.ReadFrame() is H2Frame frame)
        {
            if (frame.Type == Data)
            {
                bodies[frame.Stream].AddRange(frame.Payload);
                ended += (frame.Flags & EndStream) != 0 ? 1 : 0;
            }
        }

        Assert.Equal(2, ended);
        Assert.Equal(2L * Big.Length, bodies[1].Count + bodies[3].Count + received + moved);
    }

    /// <summary>
    /// A stuck upload whose 408 cannot go whole (the client opened no stream window:
    /// SETTINGS_INITIAL_WINDOW_SIZE 0, so the 408's body waits) is answered once: the sweep
    /// finds the same stream in its slot after answering it, starts its window over, and does
    /// not answer it again. Then the answer itself is stuck - an answered stream that moves
    /// nothing - and a later window resets it CANCEL. Meanwhile bodiless answers on other
    /// streams (204: no window needed) keep the connection busy, and are served.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5-6#1")]
    public void AnswersAStuckUploadOnceThenCancelsItsStuckAnswer()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer(idleMs: 900);                  // (a thread that stops for as long between two of the requests below loses the connection)
        using var c = new H2Connection(server.Port, true, (4, 0));
        c.SendRequest(1, endStream: false, "POST", "/echo", ("content-length", "1000"));
        c.SendFrame(Data, 0, 1, new byte[10]);                      // 10 octets of 1,000, then nothing

        int heads = 0, served = 0;
        uint? reset = null;
        for (int id = 3; id < 300 && reset is null; id += 2)
        {
            c.SendRequest(id, path: "/no-content");
            foreach (H2Frame frame in c.FramesWithin(50))
            {
                if (frame.Stream == 1 && frame.Type == Headers)
                {
                    heads++;
                    Assert.Equal("408", c.Decoded[1].Single(f => f.Name == ":status").Value);
                }
                else if (frame.Stream == 1 && frame.Type == RstStream)
                {
                    reset = BinaryPrimitives.ReadUInt32BigEndian(frame.Payload);
                }
                else if (frame.Type == Headers)
                {
                    served++;
                }
            }
        }

        Assert.Equal(1, heads);
        Assert.Equal(Cancel, reset);
        Assert.True(served > 0);
    }

    /// <summary>
    /// Resets within the rule are no attack: past the 128 a connection may always have, a
    /// client may keep resetting streams as long as they are fewer than half of those it
    /// opened (RFC9113-10.5-6#2's rule here). 300 answered requests, then 140 uploads each
    /// reset by the client while the server waits for its body (an active stream: only those
    /// count): the connection serves on.
    /// </summary>
    [Fact]
    [Requirement("RFC9113-10.5-6#2")]
    public void ToleratesResetsBelowHalfTheStreams()
    {
        Platform.RequireLinuxX64();
        using var server = NewServer();
        using var c = new H2Connection(server.Port);
        int id = 1;
        for (int i = 0; i < 300; i++, id += 2)
        {
            c.SendRequest(id);
            c.ReadResponse(id);
        }

        for (int i = 0; i < 140; i++, id += 2)
        {
            c.SendRequest(id, endStream: false, "POST", "/echo");
            c.SendU32(RstStream, id, Cancel);
        }

        c.SendRequest(id);
        Assert.Equal(200, c.ReadResponse(id).Status);
        Assert.Equal(0, c.GoAwayCount);
    }

    /// <summary>Reads a stream's final status (its HEADERS), without waiting for its end.</summary>
    /// <param name="c">The connection.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The status.</returns>
    private static int ReadStatus(H2Connection c, int stream)
    {
        c.Expect(Headers, stream);
        return int.Parse(c.Decoded[stream].First(f => f.Name == ":status").Value, System.Globalization.CultureInfo.InvariantCulture);
    }

    /// <summary>
    /// Reads frames until their DATA carries at least the octets given, and returns the DATA
    /// octets read: a wait that ends with the data, bounded by the client's receive timeout, not
    /// with a silence - so a server slowed by a loaded machine is not taken for one that sent
    /// nothing. Frames of other types are read and checked as every frame is, and not counted.
    /// </summary>
    /// <remarks>
    /// Footgun: it stops at a frame's end, not at the octet - the frame that reaches the count is
    /// read whole, so more than asked comes back when a frame crosses it (a server that overruns
    /// a window shows up so, in the caller's count).
    /// </remarks>
    /// <param name="c">The connection.</param>
    /// <param name="octets">The DATA octets to wait for.</param>
    /// <returns>The DATA octets read: at least octets, unless the server closed first.</returns>
    /// <exception cref="System.Net.Sockets.SocketException">Nothing arrived within the client's receive timeout (5 s).</exception>
    /// <exception cref="InvalidDataException">A frame broke a sending rule.</exception>
    private static int ReadDataUpTo(H2Connection c, int octets)
    {
        int read = 0;
        while (read < octets && c.ReadFrame() is H2Frame frame)
        {
            read += frame.Type == Data ? frame.Payload.Length : 0;
        }

        return read;
    }
}
