namespace HttpAsm.Tests;

/// <summary>
/// The rules a QUIC connection holds a peer's stream frames to (M4 step 4b; RFC 9000 2.1, 3.2, 4, 19.4-19.14), each met by
/// a forged server: 1-RTT packets the test seals under the server's real key and hands to the library's client after a
/// real handshake. Every refusal names its error; what a rule lets pass is shown by what the client does next.
/// </summary>
public sealed unsafe class QuicStreamRulesTests
{
    /// <summary>FLOW_CONTROL_ERROR.</summary>
    private const ulong FlowControlError = 0x03;

    /// <summary>STREAM_LIMIT_ERROR.</summary>
    private const ulong StreamLimitError = 0x04;

    /// <summary>STREAM_STATE_ERROR.</summary>
    private const ulong StreamStateError = 0x05;

    /// <summary>FINAL_SIZE_ERROR.</summary>
    private const ulong FinalSizeError = 0x06;

    /// <summary>The first packet number the forged server uses: past any its real side sent.</summary>
    private const ulong FirstPn = 1000;

    /// <summary>The forged packets the current test made: their numbers go on from <see cref="FirstPn"/> (xunit runs one
    /// class's tests one at a time on a thread; <see cref="Connected"/> starts the count again).</summary>
    [ThreadStatic]
    private static ulong forged;

    /// <summary>A client and a server of the library, connected and quiet; the client consumes as data comes. The forged
    /// packets' count starts again.</summary>
    /// <param name="server">The server's side.</param>
    /// <param name="client">The client's side.</param>
    /// <returns>The link.</returns>
    private static QuicLink Connected(QuicSide server, QuicSide client)
    {
        forged = 0;
        var link = new QuicLink(client, server);
        link.Client.AutoConsume = true;
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return link;
    }

    /// <summary>Hands the client 1-RTT packets forged from the server - one per payload, padded to 32 octets with PADDING -
    /// numbered on from <see cref="FirstPn"/>.</summary>
    /// <param name="link">The link.</param>
    /// <param name="payloads">The packets' frames, hex.</param>
    private static void Forge(QuicLink link, params string[] payloads)
    {
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        foreach (string p in payloads)
        {
            byte[] payload = Convert.FromHexString(p);
            byte[] padded = [.. payload, .. new byte[Math.Max(0, 32 - payload.Length)]];
            link.Client.Receive(QuicWire.Short(QuicApi.V1, link.Client.Scid, FirstPn + forged++, padded, suite, secret), link.Now);
        }
    }

    /// <summary>The CLOSED event's error the client reported, or null.</summary>
    /// <param name="link">The link.</param>
    /// <returns>The error.</returns>
    private static ulong? Error(QuicLink link) => link.Client.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A;

    /// <summary>
    /// Frames about a stream's wrong direction, or about one of ours not opened yet, are STREAM_STATE_ERROR; one of the
    /// peer's past the limit we sent is STREAM_LIMIT_ERROR. The client's streams: 0 and 4 bidirectional, 2 and 6
    /// unidirectional, none opened; the server's: 1, 5 ... and 3, 7 ...; the client lets it open 100 bidirectional and 3
    /// unidirectional. In order: STREAM on our unidirectional (send-only) stream 2; STREAM on our stream 0; RESET_STREAM
    /// on stream 2; STOP_SENDING on the server's unidirectional (receive-only) stream 3; STOP_SENDING on stream 0;
    /// MAX_STREAM_DATA on stream 3; MAX_STREAM_DATA on stream 0; STREAM_DATA_BLOCKED on stream 2; STREAM on stream 401,
    /// the server's 101st bidirectional; STREAM on stream 15, its 4th unidirectional.
    /// </summary>
    /// <param name="frame">The frame, hex.</param>
    /// <param name="error">The error expected.</param>
    [Theory]
    [Requirement("RFC9000-19.8-3", "RFC9000-19.4-3", "RFC9000-19.5-2#1", "RFC9000-19.5-2#2", "RFC9000-19.10-2#1")]
    [Requirement("RFC9000-19.10-2#2", "RFC9000-19.13-2", "RFC9000-4.6-3#2", "RFC9000-19.11-7#2")]
    [InlineData("0802aa", StreamStateError)]
    [InlineData("0800aa", StreamStateError)]
    [InlineData("0402000000", StreamStateError)]
    [InlineData("050300", StreamStateError)]
    [InlineData("050000", StreamStateError)]
    [InlineData("110301", StreamStateError)]
    [InlineData("110001", StreamStateError)]
    [InlineData("150201", StreamStateError)]
    [InlineData("084191aa", StreamLimitError)]
    [InlineData("080faa", StreamLimitError)]
    public void RefusesFramesForStreamsTheyCannotName(string frame, ulong error)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, frame);
        Assert.Equal(error, Error(link));
    }

    /// <summary>
    /// Flow control and final sizes (RFC 9000 4.1, 4.5): data past a stream's limit (the client's 262,144 on the server's
    /// stream 1), or past the connection's when summed (streams 1, 5, 9, 13 and 17 each to 262,144: the fifth passes 1 MiB),
    /// or a RESET_STREAM whose final size passes the limit, is FLOW_CONTROL_ERROR; a FIN that moves the final size, data
    /// past it, a FIN below what came, a RESET_STREAM that moves it or comes below what came, are FINAL_SIZE_ERROR.
    /// </summary>
    /// <param name="what">The case.</param>
    /// <param name="error">The error expected.</param>
    [Theory]
    [Requirement("RFC9000-4.1-8", "RFC9000-19.10-8#2", "RFC9000-19.9-6#2", "RFC9000-4.5-5#1", "RFC9000-4.5-5#2")]
    [InlineData("stream limit", FlowControlError)]
    [InlineData("connection limit", FlowControlError)]
    [InlineData("reset past limit", FlowControlError)]
    [InlineData("fin moved", FinalSizeError)]
    [InlineData("past fin", FinalSizeError)]
    [InlineData("fin below", FinalSizeError)]
    [InlineData("reset moved", FinalSizeError)]
    [InlineData("reset below", FinalSizeError)]
    public void HoldsThePeerToItsLimitsAndFinalSizes(string what, ulong error)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        const string ten = "00112233445566778899";
        switch (what)
        {
            case "stream limit":
                Forge(link, "0e018004000001aa");
                break;
            case "connection limit":
                Forge(link, "0e018003ffff01aa", "0e058003ffff01aa", "0e098003ffff01aa", "0e0d8003ffff01aa", "0e118003ffff01aa");
                break;
            case "reset past limit":
                Forge(link, "04010080040001");
                break;
            case "fin moved":
                Forge(link, "0b010a" + ten, "0b010c" + ten + "0000");
                break;
            case "past fin":
                Forge(link, "0b010a" + ten, "0e010a01aa");
                break;
            case "fin below":
                Forge(link, "0a0114" + ten + ten, "0b010a" + ten);
                break;
            case "reset moved":
                Forge(link, "0b010a" + ten, "0401000c");
                break;
            case "reset below":
                Forge(link, "0a0114" + ten + ten, "0401000a");
                break;
        }

        Assert.Equal(error, Error(link));
    }

    /// <summary>
    /// What may pass: MAX_STREAM_DATA, MAX_DATA and MAX_STREAMS below what was sent before are ignored (RFC9000-4.1-9,
    /// 4.6-4, 19.11-6) - the client still opens past them, and its next burst carries 3,000 octets and the FIN on stream 0
    /// (read off its own datagrams: the real server is not asked again, since the forged packets' numbers, which the client
    /// now acknowledges, are ones it never sent); a STREAM frame on the server's stream 9 opens 1 and 5 with it
    /// (RFC9000-3.2-6), so a frame on stream 5 later is that stream's first event (EF_OPENED).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-9", "RFC9000-4.6-4", "RFC9000-19.11-6", "RFC9000-3.2-6", "RFC9000-13.3-5")]
    public void IgnoresLimitsThatDoNotGrowAndOpensLowerStreams()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Forge(link, "11000a", "100a", "1201");
        Assert.Null(Error(link));
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[3000], fin: true));
        ulong end = 0;
        bool fin = false;
        var track = new QuicWire.Track();
        int cidLength = (int)link.ServerSide.Config->CidLength;
        foreach (byte[] d in link.Client.Send(link.Now))
        {
            foreach (QuicWire.Packet p in QuicWire.Read(d, true, link, link.InitialIds, cidLength, track))
            {
                foreach (QuicModel.Frame f in p.Frames.Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0))
                {
                    end = Math.Max(end, f.V2 + (ulong)(f.Data?.Length ?? 0));
                    fin |= (f.Type & 1) != 0;
                }
            }
        }

        Assert.Equal(3000UL, end);
        Assert.True(fin);
        Forge(link, "0809aa");
        QuicSeen nine = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStream && e.A == 9);
        Assert.Equal(QuicApi.EfOpened, nine.Flags);
        Forge(link, "0805bb");
        QuicSeen five = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStream && e.A == 5);
        Assert.Equal(QuicApi.EfOpened, five.Flags);
        Assert.Null(Error(link));
    }

    /// <summary>A STREAM frame with Offset and Length (and FIN when asked) on a stream, of a test pattern's octets.</summary>
    /// <param name="stream">The stream (below 64).</param>
    /// <param name="offset">Its offset (below 16,384).</param>
    /// <param name="length">Its octets (below 16,384).</param>
    /// <param name="fin">With the FIN.</param>
    /// <returns>The frame, hex.</returns>
    private static string Stream(ulong stream, int offset, int length, bool fin = false)
    {
        List<byte> f = [(byte)(0x0e | (fin ? 1 : 0)), (byte)stream];
        QuicModel.PutVarint(f, (ulong)offset, 2);
        QuicModel.PutVarint(f, (ulong)length, 2);
        f.AddRange(Enumerable.Range(offset, length).Select(i => (byte)(i * 13)));
        return Convert.ToHexString([.. f]);
    }

    /// <summary>The octets <see cref="Stream"/> carries from 0 to an end.</summary>
    /// <param name="end">The end.</param>
    /// <returns>The octets.</returns>
    private static byte[] Octets(int end) => [.. Enumerable.Range(0, end).Select(i => (byte)(i * 13))];

    /// <summary>
    /// Frames that come again or late change nothing (RFC 9000 2.2: data at an offset never changes, and what came is not
    /// told twice): on the server's stream 1, its 10 octets with the FIN, then the same frame again and a part of it -
    /// once the FIN is told every later frame is a retransmission; on stream 5, data told and then the same frame again
    /// and an older part; on stream 9, the FIN known from a frame past a gap and a repeat of told data before the gap
    /// fills. Each stream's octets are told once, in order.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2")]
    public void TakesFramesThatRepeatOrComeLate()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, Stream(1, 0, 10, fin: true), Stream(1, 0, 10, fin: true), Stream(1, 0, 5));
        Forge(link, Stream(5, 0, 10), Stream(5, 0, 10), Stream(5, 0, 5));
        Forge(link, Stream(9, 20, 10, fin: true), Stream(9, 0, 10), Stream(9, 0, 10), Stream(9, 10, 10));
        Assert.Null(Error(link));
        Assert.True(link.Client.Delivered(1).Fin);
        Assert.Equal(Octets(10), link.Client.Delivered(1).Data);
        Assert.Equal(Octets(10), link.Client.Delivered(5).Data);
        (byte[] nine, bool nineFin) = link.Client.Delivered(9);
        Assert.Equal(Octets(30), nine);
        Assert.True(nineFin);
    }

    /// <summary>
    /// Held data in every order (RFC 9000 2.2): on stream 13, [300, 400) past a gap, then [100, 200) held before it, the
    /// same again (held whole already: not copied twice), [0, 100) in place - told with [100, 200), [300, 400) still
    /// behind a gap - then [200, 300) fills it; [500, 550) held, then [400, 600) in place covers it (the held chunk freed
    /// untold); a FIN at 800 held past [600, 700), which is told without EF_FIN (its end is not the final size) and
    /// brings the FIN's octets after it.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-2.2-2")]
    public void HoldsAndTellsDataInEveryOrder()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, Stream(13, 300, 100), Stream(13, 100, 100), Stream(13, 100, 100), Stream(13, 0, 100));
        Assert.Equal(Octets(200), link.Client.Delivered(13).Data);
        Forge(link, Stream(13, 200, 100), Stream(13, 500, 50), Stream(13, 400, 200));
        Assert.Equal(Octets(600), link.Client.Delivered(13).Data);
        Forge(link, Stream(13, 700, 100, fin: true), Stream(13, 600, 100));
        (byte[] data, bool fin) = link.Client.Delivered(13);
        Assert.Equal(Octets(800), data);
        Assert.True(fin);
        QuicSeen middle = link.Client.Events.Single(e => e.Kind == QuicApi.EventStream && e.A == 13 && e.B == 600);
        Assert.Equal(0u, middle.Flags & QuicApi.EfFin);
        Assert.Null(Error(link));
    }

    /// <summary>
    /// A reset frees what was held (RFC 9000 3.2-13: delivery may stop): the server's stream 17 with [100, 200) held past a
    /// gap, then its RESET_STREAM (error 7, final size 200) - STREAM_RESET told, its first event (EF_OPENED), the held
    /// octets never told; the server's RESET_STREAM of the client's own stream 0 is told without EF_OPENED (the stream is
    /// ours).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.2-13")]
    public void LetsHeldDataGoWithAReset()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, Stream(17, 100, 100), "04110740c8");
        QuicSeen reset = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStreamReset && e.A == 17);
        Assert.Equal((7UL, 200UL, QuicApi.EfOpened), (reset.B, reset.Length, reset.Flags));
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventStream && e.A == 17);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "x"u8.ToArray()));
        Forge(link, "04000900");
        QuicSeen own = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStreamReset && e.A == 0);
        Assert.Equal(0u, own.Flags);
        Assert.Null(Error(link));
    }

    /// <summary>
    /// A stream the client stopped (RFC 9000 3.5): the server's stream 21 told 10 octets, then stopped with error 4 - what
    /// comes after is discarded, no event; its FIN then ends it quietly (no STREAM_RESET, no STREAM). Stopping stream 25,
    /// whose final size is known already (a FIN past a gap), ends its receiving part at once.
    /// (M4 step 12a) Both stops come in states RFC 9000 3.3-4 allows a STOP_SENDING in: Recv, and Size Known.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.5-2")]
    [Requirement("RFC9000-3.3-4")]
    public void DiscardsWhatAStoppedStreamStillSends()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, Stream(21, 0, 10));
        Assert.Equal(0, link.Client.StopStream(21, 4));
        int before = link.Client.Events.Count;
        Forge(link, Stream(21, 10, 10), Stream(21, 20, 10, fin: true));
        Assert.Equal(before, link.Client.Events.Count);
        Forge(link, Stream(25, 10, 10, fin: true));
        Assert.Equal(0, link.Client.StopStream(25, 4));
        Assert.Equal(-1, link.Client.StopStream(25, 4));
        Assert.Null(Error(link));
    }

    /// <summary>
    /// The frames about our sending that our unidirectional stream may take (RFC 9000 19.5, 19.10: its sending part is
    /// its only part): MAX_STREAM_DATA raising its limit, and STOP_SENDING (told, our side reset); and MAX_STREAMS for
    /// unidirectional streams (STREAMS: ten more may open).
    /// </summary>
    [Fact]
    public void TakesFramesAboutOurUnidirectionalStreams()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
        Assert.Equal(0, link.Client.Write(2, "u"u8.ToArray()));
        Forge(link, "110280100000", "050205", "130d");
        Assert.Null(Error(link));
        QuicSeen stop = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStopSending);
        Assert.Equal((2UL, 5UL), (stop.A, stop.B));
        QuicSeen more = Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventStreams);
        Assert.Equal(13UL - 1, more.B);
    }

    /// <summary>
    /// The FIN alone when the array is full: the server's stream 29 told 10 octets, then a frame of no octets with the FIN
    /// given to a receive whose array holds only its reserve - nothing is told and the deadline is 0; the next expire
    /// tells the FIN by itself (an empty STREAM event with EF_FIN).
    /// </summary>
    [Fact]
    public void TellsAFinAloneOnceThereIsRoom()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, Stream(29, 0, 10));
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        byte[] fin = [0x0f, 29, 0x40, 0x0a, 0x40, 0x00, .. new byte[26]];
        List<QuicSeen> none = link.Client.Receive(QuicWire.Short(QuicApi.V1, link.Client.Scid, FirstPn + forged++, fin, suite, secret),
            link.Now, capacity: QuicApi.EventsReserve);
        Assert.Empty(none);
        Assert.Equal(0UL, link.Client.Deadline());
        QuicSeen told = Assert.Single(link.Client.Expire(link.Now), e => e.Kind == QuicApi.EventStream);
        Assert.Equal((29UL, 10UL, QuicApi.EfFin, 0UL), (told.A, told.B, told.Flags, told.Length));
    }

    /// <summary>
    /// Data in order behind data that waits for room is held behind it, never told before it: the server's stream 33's
    /// first 10 octets given to a receive with no slot for data (held, deadline 0), its next 10 to one with room - held
    /// behind them, and the report pass tells both, in order.
    /// </summary>
    [Fact]
    public void HoldsDataInOrderBehindDataThatWaits()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        byte[] Packet(string frame) => QuicWire.Short(QuicApi.V1, link.Client.Scid, FirstPn + forged++,
            [.. Convert.FromHexString(frame), .. new byte[20]], suite, secret);
        Assert.Empty(link.Client.Receive(Packet(Stream(33, 0, 10)), link.Now, capacity: QuicApi.EventsReserve));
        Assert.Equal(0UL, link.Client.Deadline());
        link.Client.Receive(Packet(Stream(33, 10, 10)), link.Now);
        Assert.Equal(Octets(20), link.Client.Delivered(33).Data);
    }

    /// <summary>
    /// Data in order that finds no slot in the array and no room in the pool drops its packet unacknowledged (RFC 9000
    /// 13.1-1): a client with a pool of one block given 300 octets on the server's stream 37 with no slot for data - the
    /// copy needs two blocks; nothing is told, the packet's number is never acknowledged, and the connection goes on.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.1-1")]
    public void DropsDataItCanNeitherTellNorHold()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, configure: c => c->Reassembly = 256);
        using QuicLink link = Connected(server, client);
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        ulong pn = FirstPn + forged++;
        byte[] packet = QuicWire.Short(QuicApi.V1, link.Client.Scid, pn, Convert.FromHexString(Stream(37, 0, 300)), suite, secret);
        Assert.Empty(link.Client.Receive(packet, link.Now + 7, capacity: QuicApi.EventsReserve));
        Assert.Equal(link.Now + 7, QuicKeys.IdleFrom(link.Client));     // (4d) the peer is alive: the idle timer restarts
        link.Client.Expire(link.Now + 1_000_000);
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventStream && e.A == 37 && e.Length > 0 && e.B == 0
            && e.Length == 300);
        var track = new QuicWire.Track();
        List<(ulong Low, ulong High)> acked = [.. link.Client.Send(link.Now + 1_000_000)
            .SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track)).SelectMany(p => p.Frames)
            .Where(f => f.Type is 0x02 or 0x03).SelectMany(QuicWire.AckRanges)];
        Assert.DoesNotContain(acked, r => pn >= r.Low && pn <= r.High);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// RESET_STREAM's other rules: a final size that takes the connection's total past MAX_DATA is FLOW_CONTROL_ERROR (four
    /// streams at 262,144 already, a fifth reset at it); after every octet was told (the FIN told), a RESET_STREAM of the
    /// same final size changes nothing; a STOP_SENDING for a stream the client already reset changes nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.9-6#2", "RFC9000-4.5-3")]
    public void HoldsResetsToTheConnectionsLimitAndIgnoresLateOnes()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using (QuicLink link = Connected(server, client))
        {
            Forge(link, Stream(41, 0, 10, fin: true), "0429000a");
            Assert.Null(Error(link));
            Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventStreamReset);
            Assert.Equal(0, link.Client.OpenStream());
            Assert.Equal(0, link.Client.ResetStream(0, 3));
            Forge(link, "050007");
            Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventStopSending);
            Assert.Null(Error(link));
        }

        using (QuicLink link = Connected(server, client))
        {
            Forge(link, "0e018003ffff01aa", "0e058003ffff01aa", "0e098003ffff01aa", "0e0d8003ffff01aa", "04110080040000");
            Assert.Equal(FlowControlError, Error(link));
        }
    }
}
