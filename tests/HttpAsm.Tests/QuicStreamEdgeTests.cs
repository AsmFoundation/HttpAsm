namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's streams at their edges (M4 step 4b): acknowledgments that come out of order (the acknowledged
/// prefix and the ranges above it, a full set of ranges healed when nothing is left in flight), a FIN written apart from
/// its data, the connection's credit running out before a stream's, control frames made moot before they went, the
/// frame records' ring filling, frames for streams that ended. A forged server acknowledges or sends what each case needs,
/// sealed under the server's real 1-RTT key after a real handshake.
/// </summary>
public sealed unsafe partial class QuicStreamEdgeTests
{
    /// <summary>The first packet number the forged server uses: past any its real side sent.</summary>
    private const ulong FirstPn = 1000;

    /// <summary>The forged packets the current test made (xunit runs one class's tests one at a time on a thread;
    /// <see cref="Connected"/> starts the count again).</summary>
    [ThreadStatic]
    private static ulong forged;

    /// <summary>A client and a server of the library, connected and quiet; both consume as data comes. The forged packets'
    /// count starts again.</summary>
    /// <param name="server">The server's side.</param>
    /// <param name="client">The client's side.</param>
    /// <returns>The link.</returns>
    private static QuicLink Connected(QuicSide server, QuicSide client)
    {
        forged = 0;
        var link = new QuicLink(client, server) { ServerConsumes = true };
        link.Client.AutoConsume = true;
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return link;
    }

    /// <summary>Hands the client a 1-RTT packet forged from the server, padded to 32 octets.</summary>
    /// <param name="link">The link.</param>
    /// <param name="payload">The frames.</param>
    /// <param name="capacity">The events array the client's receive gets (its data events take all but
    /// <see cref="QuicApi.EventsReserve"/> of it: a small one makes data wait in the pool).</param>
    /// <returns>The events the client reported.</returns>
    private static List<QuicSeen> Forge(QuicLink link, byte[] payload, int capacity = QuicEndpoint.EventCapacity)
    {
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        byte[] padded = [.. payload, .. new byte[Math.Max(0, 32 - payload.Length)]];
        return link.Client.Receive(QuicWire.Short(QuicApi.V1, link.Client.Scid, FirstPn + forged++, padded, suite, secret), link.Now,
            capacity: capacity);
    }

    /// <summary>An ACK frame (RFC 9000 19.3) acknowledging packet numbers, as ranges highest first with an ACK Delay of 0.</summary>
    /// <param name="pns">The packet numbers (any order; neighbours join one range).</param>
    /// <returns>The frame.</returns>
    private static byte[] Ack(params ulong[] pns)
    {
        List<(ulong Low, ulong High)> ranges = [];
        foreach (ulong pn in pns.Distinct().OrderDescending())
        {
            if (ranges.Count > 0 && ranges[^1].Low == pn + 1)
            {
                ranges[^1] = (pn, ranges[^1].High);
            }
            else
            {
                ranges.Add((pn, pn));
            }
        }

        List<byte> f = [0x02];
        QuicModel.PutVarint(f, ranges[0].High);
        QuicModel.PutVarint(f, 0);
        QuicModel.PutVarint(f, (ulong)(ranges.Count - 1));
        QuicModel.PutVarint(f, ranges[0].High - ranges[0].Low);
        for (int i = 1; i < ranges.Count; i++)
        {
            QuicModel.PutVarint(f, ranges[i - 1].Low - ranges[i].High - 2);
            QuicModel.PutVarint(f, ranges[i].High - ranges[i].Low);
        }

        return [.. f];
    }

    /// <summary>What the client's burst carries, packet by packet: each 1-RTT packet's number and the stream range of its
    /// STREAM frame on the stream (packets without one left out).</summary>
    /// <param name="link">The link (for the client's keys).</param>
    /// <param name="datagrams">The burst.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>Per packet: its number, the frame's offset, its end, and whether it carried the FIN.</returns>
    private static List<(ulong Pn, ulong Offset, ulong End, bool Fin)> Carried(QuicLink link, List<byte[]> datagrams, ulong stream)
    {
        var track = new QuicWire.Track();
        List<(ulong, ulong, ulong, bool)> carried = [];
        foreach (byte[] d in datagrams)
        {
            foreach (QuicWire.Packet p in QuicWire.Read(d, true, link, link.InitialIds, 8, track))
            {
                foreach (QuicModel.Frame f in p.Frames.Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == stream))
                {
                    carried.Add((p.Pn, f.V2, f.V2 + (ulong)(f.Data?.Length ?? 0), (f.Type & 1) != 0));
                }
            }
        }

        return carried;
    }

    /// <summary>The count of the client's last ACKED event for a stream (0 when none came).</summary>
    /// <param name="link">The link.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The octets acknowledged, and whether its FIN was.</returns>
    private static (ulong Count, bool Fin) Acked(QuicLink link, ulong stream)
    {
        QuicSeen? e = link.Client.Events.LastOrDefault(e => e.Kind == QuicApi.EventAcked && e.A == stream);
        return e is null ? (0, false) : (e.B, (e.Flags & QuicApi.EfFin) != 0);
    }

    /// <summary>
    /// Acknowledgments out of order: the client's 8,000 octets go in packets 0-6 (by the burst's order, each one STREAM
    /// frame) and the forged server acknowledges 3, then 1 (a range placed below it), 5 (above it), 2 (joining 1 and 3 into
    /// one), 0 (the prefix moves over 0-3: ACKED tells their octets), 6 (joining 5 above the prefix: no ACKED at all, the
    /// count told last unchanged), then the rest (ACKED with the FIN). Nothing is told while the prefix stands; each step
    /// tells exactly the prefix; the caller's buffers come back as it moves.
    /// </summary>
    [Fact]
    public void FollowsAcknowledgmentsThatComeOutOfOrder()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[8000], fin: true));
        List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, link.Client.Send(link.Now), 0);
        Assert.True(sent.Count >= 7 && sent[^1].Fin && sent[^1].End == 8000, string.Join(";", sent));
        Forge(link, Ack(sent[3].Pn));
        Assert.Equal((0UL, false), Acked(link, 0));
        Forge(link, Ack(sent[1].Pn));
        Forge(link, Ack(sent[5].Pn));
        Forge(link, Ack(sent[2].Pn));
        Assert.Equal((0UL, false), Acked(link, 0));
        Forge(link, Ack(sent[0].Pn));
        Assert.Equal((sent[3].End, false), Acked(link, 0));
        Assert.DoesNotContain(Forge(link, Ack(sent[6].Pn)), e => e.Kind == QuicApi.EventAcked);
        Forge(link, Ack([.. sent.Skip(4).Select(s => s.Pn)]));
        Assert.Equal((8000UL, true), Acked(link, 0));
    }

    /// <summary>
    /// A full set of ranges never stalls a stream: eleven packets of a stream acknowledged odd ones first - five ranges above
    /// the prefix, one more than the four a stream keeps, so the last is let go - then the even ones; with nothing left in
    /// flight every octet sent counts acknowledged, and ACKED tells all 12,000 with the FIN.
    /// </summary>
    [Fact]
    public void HealsAFullSetOfRangesOnceNothingIsInFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[12_000], fin: true));
        List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, link.Client.Send(link.Now), 0);
        Assert.True(sent.Count >= 10, string.Join(";", sent));
        foreach (int i in new[] { 1, 3, 5, 7, 9 })
        {
            Forge(link, Ack(sent[i].Pn));
        }

        Assert.Equal((0UL, false), Acked(link, 0));
        Forge(link, Ack(sent[0].Pn));
        Assert.Equal((sent[1].End, false), Acked(link, 0));
        Forge(link, Ack([.. sent.Select(s => s.Pn)]));
        Assert.Equal((12_000UL, true), Acked(link, 0));
    }

    /// <summary>
    /// A FIN written apart from its data (a write of no octets with the FIN, after the data went): it goes alone in a STREAM
    /// frame of no data at the stream's end, and the server hears the FIN by itself (an empty event with EF_FIN).
    /// </summary>
    [Fact]
    public void SendsAFinWrittenApartFromItsData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "abc"u8.ToArray()));
        link.Run();
        Assert.Equal(0, link.Client.Write(0, [], fin: true));
        link.Run();
        List<QuicSeen> events = [.. link.Server!.Events.Where(e => e.Kind == QuicApi.EventStream && e.A == 0)];
        Assert.Equal(2, events.Count);
        Assert.Equal((3UL, QuicApi.EfFin, 0UL), (events[1].B, events[1].Flags, events[1].Length));
        Assert.Equal((3UL, true), Acked(link, 0));
    }

    /// <summary>A session from a first connection to a real server that allows 0-RTT, the time after it, and that
    /// server's early-data context exactly as its accept gave TLS: its configuration's parameters as a server writes them,
    /// then its version list (four 32-bit entries as the configuration holds them).</summary>
    /// <param name="world">The world (its ticket clocks moved on).</param>
    /// <param name="server">The real server's side (maxEarlyData set).</param>
    /// <param name="client">The client's side.</param>
    /// <returns>The session, the time, the context.</returns>
    private static (byte[] Session, ulong Later, byte[] Context) EarlySession(QuicWorld world, QuicSide server, QuicSide client)
    {
        using var first = new QuicLink(client, server);
        first.Run();
        Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
        byte[] session = first.Client.SaveSession(0)!;
        world.Tickets.Server.Now += 1000;
        world.Tickets.Client.Now += 1000;
        byte[] encoded = new byte[2048];
        long n;
        fixed (byte* e = encoded)
        {
            n = Native.QuicParamsWrite(&server.Config->Params, 1, e, (nuint)encoded.Length);
        }

        Assert.True(n > 0);
        byte[] versions = new byte[16];
        for (int i = 0; i < 4; i++)
        {
            BitConverter.TryWriteBytes(versions.AsSpan(i * 4), server.Config->Versions[i]);
        }

        return (session, first.Now + 1_000_000, [.. encoded[..(int)n], .. versions]);
    }

    /// <summary>
    /// A server that accepts 0-RTT must not lower what the client's 0-RTT data may have used (RFC 9000 7.4.1-6; RFC 9221
    /// 3-6: a client that kept max_datagram_frame_size MUST check it): a forged server - TLS holding the real server's
    /// early-data context, so it accepts the ticket's 0-RTT - answers with a max_datagram_frame_size one under the 1,200
    /// the client remembers, and the client's handshake ends in PROTOCOL_VIOLATION; with any of the six flow and stream
    /// limits one under the remembered value, the same (each is checked on its own: one case lowers one).
    /// </summary>
    /// <param name="lowered">Which parameter the forged server lowers.</param>
    [Theory]
    [Requirement("RFC9221-3-6#3", "RFC9221-3-6#4")]
    [InlineData("datagram")]
    [InlineData("data")]
    [InlineData("bidi_local")]
    [InlineData("bidi_remote")]
    [InlineData("uni")]
    [InlineData("streams_bidi")]
    [InlineData("streams_uni")]
    public void RefusesAServerThatLowersWhatItsEarlyDataUsed(string lowered)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, maxEarlyData: 16384, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        (byte[] session, ulong later, byte[] context) = EarlySession(world, server, client);
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        List<byte[]> flight = link.Client.Send(link.Now);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        // Each value as the real server sent it (the client remembers those), but the one lowered: one under it.
        static byte[] Value(string lowered, string name, ulong remembered) =>
            TlsQuic.Varint(lowered == name ? remembered - 1 : remembered);
        byte[] parameters = TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x04, Value(lowered, "data", 1 << 20)), (0x05, Value(lowered, "bidi_local", 1 << 18)),
            (0x06, Value(lowered, "bidi_remote", 1 << 18)), (0x07, Value(lowered, "uni", 1 << 18)),
            (0x08, Value(lowered, "streams_bidi", 100)), (0x09, Value(lowered, "streams_uni", 3)),
            (0x20, Value(lowered, "datagram", 1200)));
        using var fake = new ForgedServer(world, parameters, context: context, maxEarlyData: 16384);
        // the QUIC version its tickets are bound to, as a real server's accept tells its TLS (RFC9369-5-2): without it no
        // ticket of version 1 resumes, and there is no 0-RTT to accept
        Assert.Equal(0, Native.Tls13QuicVersion(fake.Tls.ConnectionPointer, QuicApi.V1));
        link.Client.Receive(fake.Answer(flight, odcid, link.Client.Scid), link.Now);
        Assert.True(link.Client.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A == 0x0aUL,
            string.Join("; ", link.Client.Events.Select(e => $"{e.Kind}/{e.Flags:x}/{e.A:x}/{e.B:x}")) + $" state {link.Client.State}");
    }

    /// <summary>
    /// After 0-RTT was refused, an acknowledgment of one of its packets is a PROTOCOL_VIOLATION (RFC 9001 4.6.2-2#2: the
    /// server processed none of them): the forged server acknowledges the client's 1-RTT packet together with its first
    /// 0-RTT one (two ranges, the lower one below the first 1-RTT number).
    /// </summary>
    [Fact]
    [Requirement("RFC9001-4.6.2-2#2")]
    public void RefusesAnAcknowledgmentOfARefused0RttPacket()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later, _) = EarlySession(world, server, client);
        QuicParams changed = QuicSide.DefaultParams();
        changed.InitialMaxData = 2 << 20;
        using var other = new QuicSide(world, true, maxEarlyData: 16384, parameters: changed);
        forged = 0;
        using var link = new QuicLink(client, other, now: later, session: session, early: true);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "early"u8.ToArray(), fin: true));
        link.Run();
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfRejected, link.Client.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "again"u8.ToArray(), fin: true));
        List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, link.Client.Send(link.Now), 0);
        Forge(link, Ack(sent[0].Pn, 0));
        Assert.Equal(0x0aUL, link.Client.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A);
    }

    /// <summary>
    /// The connection's credit running out before a stream's (RFC 9000 4.1): a server of a 2,000-octet connection window
    /// and wide stream windows; the client's 6,000 octets on stream 0 stop at 2,000 and it says so once (DATA_BLOCKED at
    /// 2,000, 4.1-10#1, 19.12-1); a FIN written alone on stream 4 meanwhile still goes - a FIN asks no credit -; the server
    /// consumes, raises MAX_DATA, and the rest follows.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-10#1", "RFC9000-19.12-1")]
    public void WaitsOnTheConnectionsCreditAndSaysSo()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxData = 2000;
        using var server = new QuicSide(world, true, parameters: narrow);
        using var client = new QuicSide(world, false);
        forged = 0;
        var link = new QuicLink(client, server);
        using (link)
        {
            link.Run();
            Assert.Equal(0, link.Client.OpenStream());
            Assert.Equal(4, link.Client.OpenStream());
            Assert.Equal(0, link.Client.Write(0, new byte[6000], fin: true));
            List<byte[]> first = link.Client.Send(link.Now);
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, first, 0);
            Assert.Equal(2000UL, sent.Max(s => s.End));
            Assert.Equal(0, link.Client.Write(4, [], fin: true));
            List<byte[]> second = link.Client.Send(link.Now);
            var track = new QuicWire.Track();
            List<QuicModel.Frame> frames = [.. first.Concat(second).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))
                .SelectMany(p => p.Frames)];
            Assert.Contains(frames, f => f.Type == 0x14 && f.V1 == 2000);
            Assert.Contains(frames, f => f.Type == 0x0b && f.V1 == 4 && (f.Data?.Length ?? 0) == 0);   // the FIN alone
            foreach (byte[] d in first.Concat(second))
            {
                link.Cross(true, d);
            }

            link.Server!.AutoConsume = true;
            foreach (QuicSeen e in link.Server.Events.Where(e => e.Kind == QuicApi.EventStream && e.Length > 0))
            {
                Assert.Equal(0, link.Server.Consumed(e.A, e.Length));
            }

            link.Run(rounds: 100);
            (byte[] data, bool fin) = link.Server.Delivered(0);
            Assert.True(fin && data.Length == 6000, $"{data.Length} octets\n{link.Describe()}");
        }
    }

    /// <summary>
    /// A control frame made moot before it went is left out: MAX_STREAM_DATA owed for a stream whose final size then
    /// came (no more data can come on it), and STREAM_DATA_BLOCKED owed for a limit the peer then raised.
    /// </summary>
    [Fact]
    public void LeavesOutControlFramesMadeMoot()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxStreamDataBidiRemote = 4096;
        using var server = new QuicSide(world, true, parameters: narrow);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        link.Server!.AutoConsume = false;
        // MAX_STREAM_DATA moot: half the window consumed (owed), then the FIN arrives before the server sends
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[4096], fin: true));
        List<byte[]> data = link.Client.Send(link.Now);
        Assert.True(data.Count >= 4, $"{data.Count}");
        link.Server.Receive(data[0], link.Now);
        link.Server.Receive(data[1], link.Now);
        Assert.Equal(0, link.Server.Consumed(0, (ulong)link.Server.Delivered(0).Data.Length));
        foreach (byte[] d in data.Skip(2))
        {
            link.Server.Receive(d, link.Now);
        }

        var track = new QuicWire.Track();
        List<QuicModel.Frame> sentByServer = [.. link.Server.Send(link.Now).SelectMany(d => QuicWire.Read(d, false, link, link.InitialIds, 8, track))
            .SelectMany(p => p.Frames)];
        Assert.DoesNotContain(sentByServer, f => f.Type == 0x11 && f.V1 == 0);
        // STREAM_DATA_BLOCKED moot: the client at stream 4's limit owes it, then MAX_STREAM_DATA comes first
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(4, new byte[4096]));
        _ = link.Client.Send(link.Now);
        Assert.Equal(0, link.Client.Write(4, new byte[100]));                 // at the limit: owed
        Forge(link, [0x11, 0x04, 0x60, 0x00]);                                // MAX_STREAM_DATA 4 to 8,192
        var clientTrack = new QuicWire.Track();
        List<QuicModel.Frame> sentByClient = [.. link.Client.Send(link.Now).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, clientTrack))
            .SelectMany(p => p.Frames)];
        Assert.DoesNotContain(sentByClient, f => f.Type == 0x15);
        Assert.Contains(sentByClient, f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 4 && f.V2 == 4096);
    }

    /// <summary>
    /// The frame records' ring bounds what is in flight to be released: thirty streams writing 20 octets each, round after
    /// round with nothing acknowledged, fill a packet with thirty frames each round; once the ring's 512 records are taken
    /// the client sends no more of them, though data waits; the forged server's acknowledgment of everything frees the
    /// ring, and the next burst carries the rest.
    /// </summary>
    [Fact]
    public void StopsSendingFramesWhileTheirRecordsAreFull()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, configure: c =>
        {
            c->Streams = 32;
            c->Segments = 32;
        });
        using QuicLink link = Connected(server, client);
        ulong[] ids = [.. Enumerable.Range(0, 30).Select(_ => (ulong)link.Client.OpenStream())];
        List<ulong> pns = [];
        int empty = -1;
        for (int round = 0; round < 24 && empty < 0; round++)
        {
            foreach (ulong id in ids)
            {
                Assert.Equal(0, link.Client.Write(id, new byte[20]));
            }

            List<byte[]> burst = link.Client.Send(link.Now);
            var track = new QuicWire.Track();
            List<QuicWire.Packet> packets = [.. burst.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))];
            pns.AddRange(packets.Select(p => p.Pn));
            if (!packets.Any(p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f)))
            {
                empty = round;
            }
        }

        Assert.True(empty > 0, "the ring never filled");
        Forge(link, Ack([.. pns]));
        var after = new QuicWire.Track();
        List<QuicModel.Frame> next = [.. link.Client.Send(link.Now).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, after))
            .SelectMany(p => p.Frames)];
        Assert.True(next.Any(f => f.Type is >= 0x08 and <= 0x0f),
            $"round {empty}, state {link.Client.State}, events " + string.Join("; ", link.Client.Events.Select(e => $"{e.Kind}/{e.Flags:x}/{e.A:x}/{e.B:x}")));
    }

    /// <summary>
    /// Frames for a stream that ended are retransmissions, ignored (RFC 9000 3.2's terminal states): the server's stream 1
    /// and the client's answer both done and acknowledged, so the client let the stream go; a STREAM, RESET_STREAM,
    /// STOP_SENDING and MAX_STREAM_DATA for it then change nothing - no event, no error.
    /// </summary>
    [Fact]
    public void IgnoresFramesForStreamsThatEnded()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(1, link.Server!.OpenStream());
        Assert.Equal(0, link.Server.Write(1, "ping"u8.ToArray(), fin: true));
        link.Run();
        Assert.Equal(0, link.Client.Write(1, "pong"u8.ToArray(), fin: true));
        link.Run();
        Assert.Equal(-1, link.Client.Write(1, [1]));                          // gone from the client's table
        int before = link.Client.Events.Count;
        Forge(link, [0x0b, 0x01, 0x04, (byte)'p', (byte)'i', (byte)'n', (byte)'g']);
        Forge(link, [0x04, 0x01, 0x00, 0x04]);
        Forge(link, [0x05, 0x01, 0x00]);
        Forge(link, [0x11, 0x01, 0x50, 0x00]);
        Assert.Equal(before, link.Client.Events.Count);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// The stream index under load: a client of 100 streams of its own, on a server that allows 100 at once, runs 200
    /// request-and-answer streams in waves - it opens what the limit lets it, writes to each with the FIN, the server
    /// answers each in the reverse order, every stream ends (the index loses its entries in the order they ended:
    /// backward shifts keep the rest reachable), and MAX_STREAMS lets the next wave open (raised as streams end once the
    /// client's credit left is half the slots or less, RFC 9000 4.6). Every stream's octets arrive whole both ways.
    /// </summary>
    [Fact]
    public void KeepsItsStreamIndexWholeAsStreamsComeAndGo()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, configure: c => c->Streams = 100);
        using QuicLink link = Connected(server, client);
        List<ulong> done = [];
        for (int wave = 0; wave < 12 && done.Count < 200; wave++)
        {
            List<ulong> ids = [];
            while (done.Count + ids.Count < 200)
            {
                long id = link.Client.OpenStream();
                if (id < 0)
                {
                    break;
                }

                ids.Add((ulong)id);
                Assert.Equal(0, link.Client.Write((ulong)id, Pattern(10 + (int)(id % 7), (int)id), fin: true));
            }

            link.Run(rounds: 100);
            foreach (ulong id in Enumerable.Reverse(ids))
            {
                Assert.Equal(0, link.Server!.Write(id, Pattern(5, (int)id + 1), fin: true));
            }

            link.Run(rounds: 100);
            foreach (ulong id in ids)
            {
                Assert.Equal(Pattern(10 + (int)(id % 7), (int)id), link.Server!.Delivered(id).Data);
                Assert.Equal(Pattern(5, (int)id + 1), link.Client.Delivered(id).Data);
            }

            done.AddRange(ids);
        }

        Assert.Equal(200, done.Count);
        Assert.Equal(200, done.Distinct().Count());
    }

    /// <summary>Octets of a test pattern.</summary>
    /// <param name="length">The octets.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The pattern.</returns>
    private static byte[] Pattern(int length, int seed) => [.. Enumerable.Range(0, length).Select(i => (byte)((i * 7) + seed))];

    /// <summary>
    /// A stream that changes urgency while it waits to send moves lists: three streams of urgency 3 written at once, the
    /// middle one moved to 0 and the head to 7 before the burst - the burst sends the moved middle one's frame first and
    /// the other head's last.
    /// </summary>
    [Fact]
    public void MovesAWaitingStreamToItsNewUrgency()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        ulong[] ids = [(ulong)link.Client.OpenStream(), (ulong)link.Client.OpenStream(), (ulong)link.Client.OpenStream()];
        foreach (ulong id in ids)
        {
            Assert.Equal(0, link.Client.Write(id, new byte[2000], fin: true));
        }

        Assert.Equal(0, link.Client.Priority(ids[1], 0));
        Assert.Equal(0, link.Client.Priority(ids[2], 3));
        Assert.Equal(0, link.Client.Priority(ids[0], 7));
        Assert.Equal(0, link.Client.Priority(QuicApi.Datagrams, 5));
        var track = new QuicWire.Track();
        List<ulong> order = [.. link.Client.Send(link.Now).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))
            .SelectMany(p => p.Frames).Where(f => f.Type is >= 0x08 and <= 0x0f).Select(f => f.V1)];
        Assert.Equal(ids[1], order[0]);
        Assert.Equal(ids[0], order[^1]);
    }

    /// <summary>
    /// What waits to be told when the array has one slot below its reserve: one forged packet raises MAX_STREAMS, resets
    /// the server's stream 1, stops the client's stream 0, and acknowledges the client's data on stream 4 - the client's
    /// receive with an array of five tells one (STREAMS), its deadline is 0, and each expire with the same array tells
    /// one more (STREAM_RESET, STOP_SENDING, ACKED), each waiting kind's turn when the array filled before it.
    /// </summary>
    [Fact]
    public void TellsWhatWaitedOneSlotAtATime()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(4, "data"u8.ToArray()));
        ulong pn = Carried(link, link.Client.Send(link.Now), 4)[0].Pn;
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        byte[] frames = [0x12, 0x40, 0x80, 0x04, 0x01, 0x07, 0x00, 0x05, 0x00, 0x09, .. Ack(pn), .. new byte[16]];
        byte[] packet = QuicWire.Short(QuicApi.V1, link.Client.Scid, FirstPn + forged++, frames, suite, secret);
        List<QuicSeen> told = link.Client.Receive(packet, link.Now, capacity: QuicApi.EventsReserve + 1);
        Assert.Equal(QuicApi.EventStreams, Assert.Single(told).Kind);
        List<uint> kinds = [];
        for (int i = 0; i < 6 && link.Client.Deadline() == 0; i++)
        {
            kinds.AddRange(link.Client.ExpireWith(link.Now, QuicApi.EventsReserve + 1).Select(e => e.Kind));
        }

        Assert.Equal([QuicApi.EventStreamReset, QuicApi.EventStopSending, QuicApi.EventAcked], kinds);
    }

    /// <summary>The client's frames in a burst, every packet opened with the link's keys. A fresh tracker reads packet
    /// numbers as if none came before: right while the client's numbers stay under 128 (a 1-octet number decodes within
    /// 128 of the expected one), wrong past them - a test that sends more passes its own tracker instead.</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagrams">The burst.</param>
    /// <param name="track">The packet numbers read so far (null: a fresh tracker).</param>
    /// <returns>The frames, in order.</returns>
    private static List<QuicModel.Frame> Frames(QuicLink link, List<byte[]> datagrams, QuicWire.Track? track = null)
    {
        track ??= new QuicWire.Track();
        return [.. datagrams.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track)).SelectMany(p => p.Frames)];
    }

    /// <summary>The packet numbers of the client's burst, read through the test's tracker.</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagrams">The burst.</param>
    /// <param name="track">The packet numbers read so far: every client packet of the test goes through it, so numbers
    /// past 128 decode right.</param>
    /// <returns>The numbers, in order.</returns>
    private static List<ulong> Numbers(QuicLink link, List<byte[]> datagrams, QuicWire.Track track) =>
        [.. datagrams.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track)).Select(p => p.Pn)];

    /// <summary>
    /// The FIN's packet acknowledged before its data's: the client's 4,000 octets with the FIN go in packets 0-3; the
    /// forged server acknowledges 3 (the FIN and the last octets: nothing told - the count did not move), then 2 (joined
    /// to 3 from below), then 0 (ACKED tells packet 0's octets, without EF_FIN: the FIN is acknowledged but not every
    /// octet), then 1 (ACKED tells all 4,000 with EF_FIN).
    /// </summary>
    [Fact]
    public void AcknowledgesTheFinBeforeItsData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[4000], fin: true));
        List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, link.Client.Send(link.Now), 0);
        Assert.True(sent.Count == 4 && sent[3].Fin, string.Join(";", sent));
        Forge(link, Ack(sent[3].Pn));
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventAcked);
        Forge(link, Ack(sent[2].Pn));
        Forge(link, Ack(sent[0].Pn));
        Assert.Equal((sent[0].End, false), Acked(link, 0));
        Forge(link, Ack(sent[1].Pn));
        Assert.Equal((4000UL, true), Acked(link, 0));
    }

    /// <summary>
    /// The stream calls' bounds (httpasm.h): a write past 2^62 octets in all, or one whose length wraps the count, is
    /// refused (nothing read from its pointer); consumption that wraps; a stop of an unknown stream; an open with every slot
    /// of ours in use (16 here); a second open at the peer's limit once STREAMS_BLOCKED went (nothing owed again);
    /// a datagram larger than the peer takes, or than a packet holds; any datagram once closing. Consumption of a
    /// stream that ended may come in parts (the stream stays until the last); consumption of nothing is fine (the windows
    /// stay as they are), on a stream of a window of 0 too.
    /// </summary>
    [Fact]
    public void RefusesStreamCallsPastTheirBounds()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 100;
        datagrams.Present |= 1UL << 0x20;
        datagrams.InitialMaxStreamsUni = 1;
        using var server = new QuicSide(world, true, parameters: datagrams);
        QuicParams closed = QuicSide.DefaultParams();
        closed.InitialMaxData = 0;
        closed.InitialMaxStreamDataBidiRemote = 0;
        closed.MaxDatagramFrameSize = 1200;
        closed.Present |= 1UL << 0x20;
        using var client = new QuicSide(world, false, parameters: closed);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(-1, Native.QuicStreamWrite(link.Client.Connection, 0, (byte*)8, unchecked((nuint)(1UL << 62)), 0));
        Assert.Equal(0, link.Client.Write(0, [1]));
        Assert.Equal(-1, Native.QuicStreamWrite(link.Client.Connection, 0, (byte*)8, nuint.MaxValue, 0));
        Assert.Equal(-1, link.Client.StopStream(1000, 0));
        Assert.Equal(-1, link.Client.SendDatagram(new byte[98]));    // 1 + 1 + 98 = 100: one past its 100
        Assert.Equal(0, link.Client.SendDatagram(new byte[97]));
        // a frame of 1,160 octets: under the peer's 1,200 (a server that takes them) but past a packet's 1,159
        using (var wide = new QuicSide(world, true, parameters: closed))
        using (var other = new QuicLink(client, wide))
        {
            other.Run();
            Assert.Equal(-1, other.Client.SendDatagram(new byte[1157]));
            Assert.Equal(0, other.Client.SendDatagram(new byte[1156]));
        }

        Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
        Assert.Equal(-1, link.Client.OpenStream(unidirectional: true));
        Assert.Contains(Frames(link, link.Client.Send(link.Now)), f => f.Type == 0x17 && f.V1 == 1);
        Assert.Equal(-1, link.Client.OpenStream(unidirectional: true));
        Assert.DoesNotContain(Frames(link, link.Client.Send(link.Now)), f => f.Type == 0x17);
        for (int i = 2; i < 16; i++)
        {
            Assert.True(link.Client.OpenStream() >= 0);
        }

        Assert.Equal(-1, link.Client.OpenStream());                  // every slot of ours in use
        // consumption: a FIN-only stream of the server's on the client's window of 0, nothing to consume but 0
        Assert.Equal(1, link.Server!.OpenStream());
        Assert.Equal(0, link.Server.Write(1, [], fin: true));
        link.Run();
        Assert.Equal(0, link.Client.Consumed(1, 0));
        Assert.Equal(-1, link.Client.Consumed(1, ulong.MaxValue));
        Assert.Equal(0, link.Client.Close(0, false));
        Assert.Equal(-1, link.Client.SendDatagram([1]));
    }

    /// <summary>
    /// Consumption in parts after the FIN: the server's 10 octets with the FIN, consumed 5 then 5 - the stream ends with
    /// the second (its slot freed: a later consumption finds no stream); consumption of nothing on a fresh stream changes
    /// no window.
    /// </summary>
    [Fact]
    public void TakesConsumptionInPartsAfterTheFin()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.Equal(1, link.Server!.OpenStream());
        Assert.Equal(0, link.Server.Write(1, new byte[10], fin: true));
        link.Run();
        Assert.Equal(0, link.Client.Consumed(1, 0));
        Assert.Equal(0, link.Client.Consumed(1, 5));
        Assert.Equal(0, link.Client.Write(1, [], fin: true));
        link.Run();
        Assert.Equal(0, link.Client.Consumed(1, 5));
        Assert.Equal(-1, link.Client.Consumed(1, 0));                // ended: its slot freed
    }

    /// <summary>
    /// Two streams on a connection whose credit runs out (RFC 9000 4.1): a server of a 2,000-octet connection window; the
    /// client's streams 0 and 4 each with 3,000 octets share it in turn, the one that finds no credit makes DATA_BLOCKED
    /// owed in the same burst (once, at 2,000); a FIN written alone on stream 8 afterwards goes by itself though no credit
    /// is left (a FIN asks none) - found by the send path's question whether anything may go.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.1-10#1", "RFC9000-19.12-1")]
    public void SharesTheConnectionsCreditAndSaysWhenItRunsOut()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxData = 2000;
        using var server = new QuicSide(world, true, parameters: narrow);
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        ulong[] ids = [(ulong)link.Client.OpenStream(), (ulong)link.Client.OpenStream(), (ulong)link.Client.OpenStream()];
        Assert.Equal(0, link.Client.Write(ids[0], new byte[3000], fin: true));
        Assert.Equal(0, link.Client.Write(ids[1], new byte[3000], fin: true));
        List<QuicModel.Frame> first = Frames(link, link.Client.Send(link.Now));
        Assert.Equal(2000, first.Where(f => f.Type is >= 0x08 and <= 0x0f).Sum(f => f.Data?.Length ?? 0));
        List<QuicModel.Frame> second = Frames(link, link.Client.Send(link.Now));
        Assert.Single(first.Concat(second), f => f.Type == 0x14 && f.V1 == 2000);
        Assert.Equal(0, link.Client.Write(ids[2], [], fin: true));
        List<QuicModel.Frame> third = Frames(link, link.Client.Send(link.Now));
        Assert.Contains(third, f => f.Type == 0x0b && f.V1 == ids[2] && (f.Data?.Length ?? 0) == 0);
        Assert.DoesNotContain(third, f => f.Type == 0x14);
    }

    /// <summary>
    /// The DATAGRAM queue is a ring: 4,096 octets (the default with the parameter), three datagrams of 1,000 queued and sent,
    /// then three more - their lengths and payloads cross the ring's end, as does its head - arrive whole and in order.
    /// </summary>
    [Fact]
    [Requirement("RFC9221-5-2")]
    public void WrapsItsDatagramQueue()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using var link = new QuicLink(client, server);
        link.Run();
        List<byte[]> sent = [];
        for (int round = 0; round < 3; round++)
        {
            for (int i = 0; i < 3; i++)
            {
                byte[] d = Pattern(1000, (round * 3) + i);
                sent.Add(d);
                Assert.True(link.Client.SendDatagram(d) >= 0);
            }

            link.Run();
        }

        List<byte[]> got = [.. link.Server!.Events.Where(e => e.Kind == QuicApi.EventDatagram).Select(e => e.Data ?? [])];
        Assert.Equal(sent.Count, got.Count);
        for (int i = 0; i < sent.Count; i++)
        {
            Assert.Equal(sent[i], got[i]);
        }
    }

    /// <summary>
    /// A stream's segment ring wraps: four segments (config.segments), two writes acknowledged (the head moves on), four
    /// more written across the ring's end - the burst copies across it, skipping whole segments across it too, and the
    /// server gets every octet in order. Stream 4, opened next, has the slot after stream 0's and so the ring right after
    /// its ring, its first segment written: a copy that ran past stream 0's ring would take stream 4's octets.
    /// </summary>
    [Fact]
    public void WrapsAStreamsSegmentRing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, configure: c => c->Segments = 4);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(4, Pattern(300, 9)));
        List<byte> all = [];
        foreach (int seed in new[] { 1, 2 })
        {
            byte[] d = Pattern(300, seed);
            all.AddRange(d);
            Assert.Equal(0, link.Client.Write(0, d));
        }

        link.Run();
        Assert.Equal(600UL, Acked(link, 0).Count);
        foreach (int seed in new[] { 3, 4, 5, 6 })
        {
            byte[] d = Pattern(300, seed);
            all.AddRange(d);
            Assert.Equal(0, link.Client.Write(0, d, fin: seed == 6));
        }

        link.Run();
        (byte[] data, bool fin) = link.Server!.Delivered(0);
        Assert.True(fin);
        Assert.Equal(all.ToArray(), data);
        Assert.Equal(Pattern(300, 9), link.Server.Delivered(4).Data);
    }

    /// <summary>
    /// Fills the client's frame records: thirty streams of 20 octets each round, sent with nothing acknowledged, until a
    /// burst carries no STREAM frame (512 records taken). Every packet number sent is returned, for the acknowledgment
    /// that frees them.
    /// </summary>
    /// <param name="link">The link (its client configured for 33 streams of ours and 32 segments).</param>
    /// <param name="track">The test's packet-number tracker (every client packet goes through it).</param>
    /// <returns>The packet numbers sent.</returns>
    /// <exception cref="InvalidOperationException">24 rounds went without a burst lacking STREAM frames: the ring never
    /// filled, so the caller's premise (every record taken) does not hold.</exception>
    private static List<ulong> FillFrameRecords(QuicLink link, QuicWire.Track track)
    {
        ulong[] ids = [.. Enumerable.Range(0, 30).Select(_ => (ulong)link.Client.OpenStream())];
        List<ulong> pns = [];
        for (int round = 0; round < 24; round++)
        {
            foreach (ulong id in ids)
            {
                Assert.Equal(0, link.Client.Write(id, new byte[20]));
            }

            List<QuicWire.Packet> packets = [.. link.Client.Send(link.Now).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))];
            pns.AddRange(packets.Select(p => p.Pn));
            if (!packets.Any(p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f)))
            {
                return pns;
            }
        }

        throw new InvalidOperationException("the frame records never filled");
    }

    /// <summary>
    /// No frame goes without its record (the frame ring full: RFC 9000 13.3's frames resent by record from step 5): with
    /// the client's 512 frame records taken, a control frame or a DATAGRAM owed waits - the forged server's PING makes the
    /// client send an ACK, which carries none of them - and goes once an acknowledgment frees the ring. One kind a case,
    /// each the first of flow_out's order that is owed: MAX_DATA (the client consumed past half its 2,000-octet window),
    /// MAX_STREAMS (two of the server's unidirectional streams ended, of 2 allowed), STREAMS_BLOCKED (a unidirectional
    /// open past the server's limit of 1), RESET_STREAM, STOP_SENDING, MAX_STREAM_DATA (past half a 2,000-octet stream
    /// window), STREAM_DATA_BLOCKED (a write at the limit), DATAGRAM; (4c) NEW_CONNECTION_ID (the server retired the
    /// client's sequence 1: a replacement owed) and RETIRE_CONNECTION_ID (a NEW_CONNECTION_ID whose Retire Prior To retires
    /// the server's handshake ID).
    /// </summary>
    /// <param name="kind">The frame owed.</param>
    [Theory]
    [InlineData("max_data")]
    [InlineData("max_streams")]
    [InlineData("streams_blocked")]
    [InlineData("reset")]
    [InlineData("stop")]
    [InlineData("max_stream_data")]
    [InlineData("stream_blocked")]
    [InlineData("datagram")]
    [InlineData("new_id")]
    [InlineData("retire_id")]
    public void HoldsAnOwedFrameWhileItsRecordsAreFull(string kind)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams serverParams = QuicSide.DefaultParams();
        serverParams.InitialMaxStreamsUni = 1;
        serverParams.InitialMaxStreamDataBidiRemote = 400;
        serverParams.MaxDatagramFrameSize = 1200;
        serverParams.Present |= 1UL << 0x20;
        QuicParams clientParams = QuicSide.DefaultParams();
        clientParams.InitialMaxData = kind == "max_data" ? 2000UL : 1 << 20;
        clientParams.InitialMaxStreamDataBidiRemote = kind == "max_stream_data" ? 2000UL : 1 << 18;
        clientParams.InitialMaxStreamsUni = 2;
        clientParams.MaxDatagramFrameSize = 1200;                          // a queue of its own: the default room
        clientParams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: serverParams);
        using var client = new QuicSide(world, false, parameters: clientParams, configure: c =>
        {
            c->Streams = 33;
            c->Segments = 32;
            if (kind == "new_id")
            {
                c->Ids = 2;                                                 // sequence 1 issued once confirmed
            }
        });
        using QuicLink link = Connected(server, client);
        var track = new QuicWire.Track();
        List<ulong> pns = [];
        ulong blocked = 0;
        if (kind == "stream_blocked")
        {
            // To its limit, nothing waiting. Its packet is acknowledged with the rest at the end: the frame ring frees
            // records from its head only, so an unacknowledged first packet would keep every later record taken.
            blocked = (ulong)link.Client.OpenStream();
            Assert.Equal(0, link.Client.Write(blocked, new byte[400]));
            pns.AddRange(Numbers(link, link.Client.Send(link.Now), track));
        }

        pns.AddRange(FillFrameRecords(link, track));
        switch (kind)
        {
            case "max_data":
            case "max_stream_data":
                Forge(link, [0x0e, 0x01, 0x40, 0x00, 0x45, 0xdc, .. new byte[1500]]);   // 1,500 octets on stream 1
                break;
            case "max_streams":
                Forge(link, [0x0b, 0x03, 0x01, 0xaa]);
                Forge(link, [0x0b, 0x07, 0x01, 0xbb]);
                break;
            case "streams_blocked":
                Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
                Assert.Equal(-1, link.Client.OpenStream(unidirectional: true));
                break;
            case "reset":
                Assert.Equal(0, link.Client.ResetStream(0, 5));
                break;
            case "stop":
                Forge(link, [0x0a, 0x01, 0x01, 0xcc]);
                Assert.Equal(0, link.Client.StopStream(1, 6));
                break;
            case "stream_blocked":
                Assert.Equal(0, link.Client.Write(blocked, [1]));
                break;
            case "datagram":
                Assert.Equal(0, link.Client.SendDatagram([7, 7, 7]));
                break;
            case "new_id":
                Forge(link, [0x19, 0x01]);                                  // RETIRE_CONNECTION_ID 1: a replacement owed
                break;
            case "retire_id":
                Forge(link, [0x18, 0x01, 0x01, 0x08, .. System.Security.Cryptography.RandomNumberGenerator.GetBytes(8),
                    .. System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)]);
                break;
        }

        static bool Wanted(string kind, QuicModel.Frame f) => kind switch
        {
            "max_data" => f.Type == 0x10,
            "max_streams" => f.Type == 0x13,
            "streams_blocked" => f.Type == 0x17,
            "reset" => f.Type == 0x04,
            "stop" => f.Type == 0x05,
            "max_stream_data" => f.Type == 0x11,
            "stream_blocked" => f.Type == 0x15,
            "new_id" => f.Type == 0x18,
            "retire_id" => f.Type == 0x19,
            _ => f.Type is 0x30 or 0x31,
        };

        Forge(link, [0x01]);                                                // a PING: an ACK owed
        link.Client.Expire(link.Now + 1_000_000);
        List<QuicModel.Frame> held = Frames(link, link.Client.Send(link.Now + 1_000_000), track);
        Assert.Contains(held, f => f.Type is 0x02 or 0x03);
        Assert.DoesNotContain(held, f => Wanted(kind, f));
        Forge(link, Ack([.. pns]));
        List<QuicModel.Frame> freed = Frames(link, link.Client.Send(link.Now + 1_000_000), track);
        Assert.Contains(freed, f => Wanted(kind, f));
    }

    /// <summary>
    /// The Application space's records full (256 packets in flight, none acknowledged): no more ack-eliciting packet goes
    /// (its frames could never be released), but an ACK still does - unrecorded, as it asks nothing of the peer, and no
    /// record making room for it; the forged server's acknowledgment of everything lets the data go again, and once every
    /// packet was sent and acknowledged, ACKED tells all 340,000 octets with the FIN (no packet's frames were forgotten).
    /// </summary>
    [Fact]
    public void SendsOnlyAcknowledgmentsWhileItsRecordsAreFull()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams wide = QuicSide.DefaultParams();
        wide.InitialMaxData = 1 << 22;
        wide.InitialMaxStreamDataBidiRemote = 1 << 21;
        using var server = new QuicSide(world, true, parameters: wide);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        var track = new QuicWire.Track();                                   // past 128 packets: one tracker for all
        // One octet sent and acknowledged first: the handshake's ACK-only records leave the ring (a later packet is
        // acknowledged), so the oldest record of the ring filled below is a packet of data.
        Assert.Equal(0, link.Client.Write(0, new byte[1]));
        Forge(link, Ack([.. Numbers(link, link.Client.Send(link.Now), track)]));
        Assert.Equal(0, link.Client.Write(0, new byte[339_999], fin: true));
        List<ulong> pns = [];
        for (int i = 0; i < 12; i++)
        {
            pns.AddRange(Numbers(link, link.Client.Send(link.Now), track));
        }

        Assert.True(pns.Count >= 250, $"{pns.Count} packets");
        Forge(link, [0x01]);
        link.Client.Expire(link.Now + 1_000_000);
        List<QuicModel.Frame> ack = Frames(link, link.Client.Send(link.Now + 1_000_000), track);
        Assert.Contains(ack, f => f.Type is 0x02 or 0x03);
        Assert.DoesNotContain(ack, f => f.Type is >= 0x08 and <= 0x0f);
        Forge(link, Ack([.. pns]));
        List<QuicWire.Packet> resumed = [.. link.Client.Send(link.Now + 1_000_000).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))];
        Assert.Contains(resumed.SelectMany(p => p.Frames), f => f.Type is >= 0x08 and <= 0x0f);
        // The rest, every packet acknowledged as it goes (none may stay unacknowledged at the ring's head).
        for (int round = 0; round < 40 && resumed.Count > 0; round++)
        {
            Forge(link, Ack([.. resumed.Select(p => p.Pn)]));
            resumed = Drain(link, link.Now + 1_000_000, track);
        }

        Assert.Equal((340_000UL, true), Acked(link, 0));
    }

    /// <summary>
    /// A packet that elicits nothing leaves the records once a later packet is acknowledged, and not before: the client's
    /// data packet, then its ACK of the forged server's PING; the forged server acknowledges the data packet alone - the
    /// ACK-only record after it stays (nothing after it acknowledged yet), and stream data still flows.
    /// </summary>
    [Fact]
    public void KeepsAnAckOnlyRecordUntilALaterPacketIsAcknowledged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[100]));
        ulong data = Carried(link, link.Client.Send(link.Now), 0)[0].Pn;
        Forge(link, [0x01]);
        link.Client.Expire(link.Now + 1_000_000);
        Assert.Contains(Frames(link, link.Client.Send(link.Now + 1_000_000)), f => f.Type is 0x02 or 0x03);
        Forge(link, Ack(data));
        Assert.Equal((100UL, false), Acked(link, 0));
        Assert.Equal(0, link.Client.Write(0, new byte[100], fin: true));
        Assert.Contains(Frames(link, link.Client.Send(link.Now + 1_000_000)), f => f.Type is >= 0x08 and <= 0x0f);
    }
}
