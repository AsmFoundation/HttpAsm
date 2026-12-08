// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// What is not sent again (M4 step 5a; RFC 9000 13.3, quic_flow.asm's ha_quic_frames_lost, quic_cid.asm's ha_quic_ids_lost):
/// a lost frame that no longer says anything - a BLOCKED frame the peer's new limit or our reset made moot, credit a newer
/// frame replaced, a STOP_SENDING the peer's reset answered, a MAX_STREAM_DATA once the size is known, a RESET_STREAM, FIN
/// or HANDSHAKE_DONE acknowledged in another copy, a stream that ended, a connection ID the peer retired, a retirement
/// acknowledged, a reclaimed packet's control frames -, every stream's lost data one packet at a time, and the PTO's
/// period held at its saturation. A forged peer moves each state at the right moment: its frames and its acknowledgments
/// under its real keys, the other side's packets read off the wire.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>A frame of a type and integer fields, each a variable-length integer (RFC 9000 16): what a forged packet
    /// carries for the frames whose fields are all integers.</summary>
    /// <param name="fields">The type, then the fields.</param>
    /// <returns>The frame.</returns>
    private static byte[] Frame(params ulong[] fields)
    {
        List<byte> f = [];
        foreach (ulong v in fields)
        {
            QuicModel.PutVarint(f, v);
        }

        return [.. f];
    }

    /// <summary>A STREAM frame (RFC 9000 19.8) with its Offset and Length fields always present, its octets zeros.</summary>
    /// <param name="id">The stream.</param>
    /// <param name="offset">Its first octet's offset.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="fin">With the FIN.</param>
    /// <returns>The frame.</returns>
    private static byte[] StreamFrame(ulong id, ulong offset, int length, bool fin = false) =>
        [.. Frame(0x0e | (fin ? 1UL : 0), id, offset, (ulong)length), .. new byte[length]];

    /// <summary>Hands the client a stream's octets forged from the server, a packet per 1,000 of them - each well inside the
    /// link's MTU, so no test leans on the library taking a datagram larger than any it would send -, the FIN with the
    /// last when asked.</summary>
    /// <param name="link">The link.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="offset">The first octet's offset.</param>
    /// <param name="length">The octets.</param>
    /// <param name="fin">The last packet carries the FIN.</param>
    private static void ForgeData(QuicLink link, ulong stream, ulong offset, int length, bool fin = false)
    {
        for (int at = 0; at < length; at += 1000)
        {
            int n = Math.Min(1000, length - at);
            Forge(link, StreamFrame(stream, offset + (ulong)at, n, fin && at + n == length));
        }
    }

    /// <summary>The packet numbers of packets that carry a frame of a type.</summary>
    /// <param name="packets">The packets.</param>
    /// <param name="type">The frame type.</param>
    /// <returns>The numbers, in the packets' order.</returns>
    private static List<ulong> Carrying(IEnumerable<QuicWire.Packet> packets, ulong type) =>
        [.. packets.Where(p => p.Frames.Any(f => f.Type == type)).Select(p => p.Pn)];

    /// <summary>The STREAM frames of a stream that packets carry: each one's packet number, offset, end and whether it
    /// carried the FIN (<see cref="Carried"/>'s, from packets already opened).</summary>
    /// <param name="packets">The packets.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The frames, in order.</returns>
    private static List<(ulong Pn, ulong Offset, ulong End, bool Fin)> StreamFrames(IEnumerable<QuicWire.Packet> packets, ulong stream) =>
        [.. packets.SelectMany(p => p.Frames.Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == stream)
            .Select(f => (p.Pn, f.V2, f.V2 + (ulong)(f.Data?.Length ?? 0), (f.Type & 1) != 0)))];

    /// <summary>The sequence numbers of the RETIRE_CONNECTION_ID frames packets carry, ascending.</summary>
    /// <param name="packets">The packets.</param>
    /// <returns>The numbers.</returns>
    private static List<ulong> Retired(IEnumerable<QuicWire.Packet> packets) =>
        [.. packets.SelectMany(p => p.Frames).Where(f => f.Type == 0x19).Select(f => f.V1).Order()];

    /// <summary>
    /// A BLOCKED frame made moot is not sent again (RFC 9000 13.3: "only while the sender is blocked on the limit for that
    /// scope"): the client blocked at a limit of the server's - DATA_BLOCKED at 3,000, STREAM_DATA_BLOCKED at 3,000,
    /// STREAMS_BLOCKED at 1 - and the packet telling it lost; before its loss is known the forged server raises that limit
    /// (MAX_DATA, MAX_STREAM_DATA, MAX_STREAMS: to 6,000 or 2), or the client resets the blocked stream. The client goes
    /// on until it is blocked again at the new limit - 8,000 octets written, or a third stream asked for - and tells that
    /// once, in a packet acknowledged with the rest. Once the old frame's loss is declared - three later PINGs acknowledged
    /// - no BLOCKED frame goes again: not the old limit's, nor the new one's a second time.
    /// </summary>
    /// <param name="scope">"connection", "stream", "streams" or "reset".</param>
    [Theory]
    [InlineData("connection")]
    [InlineData("stream")]
    [InlineData("streams")]
    [InlineData("reset")]
    public void ForgetsABlockedFrameMadeMoot(string scope)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, more: p =>
        {
            switch (scope)
            {
                case "connection":
                    p->Params.InitialMaxData = 3000;
                    break;
                case "streams":
                    p->Params.InitialMaxStreamsBidi = 1;
                    break;
                default:
                    p->Params.InitialMaxStreamDataBidiRemote = 3000;
                    break;
            }
        }));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            long s = c.OpenStream();
            Assert.True(s >= 0);
            ulong type = scope switch { "connection" => 0x14UL, "streams" => 0x16UL, _ => 0x15UL };
            if (scope == "streams")
            {
                Assert.Equal(-1, c.OpenStream());               // the second: STREAMS_BLOCKED owed
            }
            else
            {
                Assert.Equal(0, c.Write((ulong)s, new byte[8000], fin: true));
            }

            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            ulong blocked = Assert.Single(Carrying(sent, type));
            switch (scope)
            {
                case "connection":
                    Forge(link, Frame(0x10, 6000));
                    break;
                case "stream":
                    Forge(link, Frame(0x11, (ulong)s, 6000));
                    break;
                case "streams":
                    Forge(link, Frame(0x12, 2));
                    Assert.Equal(4, c.OpenStream());            // the second, allowed now
                    Assert.Equal(-1, c.OpenStream());           // a third: blocked again, at 2
                    break;
                default:
                    // (the client's bidirectional stream outlives its reset: the server's side of it never ended, so the
                    // lost frame finds the stream - reset - rather than no stream)
                    Assert.Equal(0, c.ResetStream((ulong)s, 5));
                    break;
            }

            List<QuicWire.Packet> after = Opened(link, Drain(link));
            if (scope != "reset")
            {
                // blocked again at the new limit, told once (STREAM_DATA_BLOCKED names the stream first)
                QuicModel.Frame again = Assert.Single(after.SelectMany(p => p.Frames), f => f.Type == type);
                Assert.Equal(scope == "streams" ? 2UL : 6000UL, type == 0x15 ? again.V2 : again.V1);
            }
            List<ulong> acked = [.. sent.Concat(after).Select(p => p.Pn).Where(n => n != blocked), .. Pings(link, 3)];
            Forge(link, Ack([.. acked]));
            Assert.Empty(Carrying(Opened(link, Drain(link)), type));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Credit a newer frame replaced is not sent again (RFC 9000 13.3: a MAX_STREAM_DATA or MAX_DATA goes again only when the
    /// packet with "the most recently sent" one is lost): the client's own stream takes 4,000 octets at a time and its
    /// connection 8,000, and the forged server sends on that stream 3,000 octets in each of four rounds - the client
    /// consuming as data comes, raising the stream's limit each round and the connection's every second. The packets that
    /// carried the first MAX_STREAM_DATA and the first MAX_DATA are lost after newer ones went; once that loss is declared,
    /// no credit frame goes again.
    /// </summary>
    [Fact]
    public void ForgetsCreditANewerFrameReplaced()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: QuicPaths.Side(world, false, more: p =>
        {
            p->Params.InitialMaxStreamDataBidiLocal = 4000;
            p->Params.InitialMaxData = 8000;
        }));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            List<QuicWire.Packet> sent = [];
            for (int i = 0; i < 4; i++)
            {
                ForgeData(link, 0, (ulong)(i * 3000), 3000);
                sent.AddRange(Opened(link, Drain(link)));
            }

            List<ulong> streamCredit = Carrying(sent, 0x11), connectionCredit = Carrying(sent, 0x10);
            Assert.True(streamCredit.Count >= 2 && connectionCredit.Count >= 2,
                string.Join(" | ", sent.Select(p => p.Pn + ":" + string.Join(",", p.Frames.Select(f => f.Type.ToString("x"))))));
            List<ulong> acked = [.. sent.Select(p => p.Pn).Where(n => n != streamCredit[0] && n != connectionCredit[0]),
                .. Pings(link, 3)];
            Forge(link, Ack([.. acked]));
            List<QuicWire.Packet> next = Opened(link, Drain(link));
            Assert.Empty(Carrying(next, 0x11));
            Assert.Empty(Carrying(next, 0x10));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A MAX_STREAMS a newer one replaced is not sent again (RFC 9000 13.3): the client lets the server open two
    /// unidirectional streams; the forged server opens two, each ended at once, and the client raises the limit to 4; then
    /// two more, and it raises it to 6. The packet with the first MAX_STREAMS is lost; once that is declared, none goes again.
    /// </summary>
    [Fact]
    public void ForgetsAMaxStreamsANewerOneReplaced()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: QuicPaths.Side(world, false, more: p =>
        {
            p->Params.InitialMaxStreamsUni = 2;
            p->Params.Present |= 1UL << 0x09;
        }));
        using (server)
        using (client)
        using (link)
        {
            List<QuicWire.Packet> sent = [];
            Forge(link, [.. StreamFrame(3, 0, 1, fin: true), .. StreamFrame(7, 0, 1, fin: true)]);
            sent.AddRange(Opened(link, Drain(link)));
            ulong first = Assert.Single(Carrying(sent, 0x13));
            Forge(link, [.. StreamFrame(11, 0, 1, fin: true), .. StreamFrame(15, 0, 1, fin: true)]);
            sent.AddRange(Opened(link, Drain(link)));
            Assert.Equal(2, Carrying(sent, 0x13).Count);
            List<ulong> acked = [.. sent.Select(p => p.Pn).Where(n => n != first), .. Pings(link, 3)];
            Forge(link, Ack([.. acked]));
            Assert.Empty(Carrying(Opened(link, Drain(link)), 0x13));
            QuicLoss.AssertCounts(link.Client);
        }
    }

    /// <summary>
    /// A STOP_SENDING the peer's reset answered is not sent again (RFC 9000 13.3: "until the receiving part of the stream
    /// enters ... 'Reset Recvd'"): the forged server sends on a stream of its own - bidirectional, which stays while our side
    /// of it is open; or unidirectional, which ends with the reset, its slot freed - the client stops it, and the packet with
    /// STOP_SENDING is lost; the server's RESET_STREAM comes first, then the loss is declared - and no STOP_SENDING goes
    /// again.
    /// </summary>
    /// <param name="unidirectional">The server's stream is unidirectional.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void ForgetsAStopSendingTheResetAnswered(bool unidirectional)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong id = unidirectional ? 3UL : 1UL;
            Forge(link, StreamFrame(id, 0, 100));
            Assert.Equal(0, c.StopStream(id, 88));
            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            ulong stop = Assert.Single(Carrying(sent, 0x05));
            Forge(link, Frame(0x04, id, 7, 100));
            List<ulong> acked = [.. sent.Select(p => p.Pn).Where(n => n != stop), .. Pings(link, 3)];
            Forge(link, Ack([.. acked]));
            Assert.Empty(Carrying(Opened(link, Drain(link)), 0x05));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A MAX_STREAM_DATA is not sent again once the stream's size is known (RFC 9000 13.3-3.8): the forged server sends 3,000
    /// octets on the client's stream, whose window is 4,000, so the client raises it; that packet is lost, and the server's
    /// last octets with the FIN come before the loss is declared - no MAX_STREAM_DATA goes again.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-3.8")]
    public void ForgetsCreditOnceTheSizeIsKnown()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, client: QuicPaths.Side(world, false, more: p =>
            p->Params.InitialMaxStreamDataBidiLocal = 4000));
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            ForgeData(link, 0, 0, 3000);
            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            ulong credit = Assert.Single(Carrying(sent, 0x11));
            ForgeData(link, 0, 3000, 1000, fin: true);
            List<ulong> acked = [.. sent.Select(p => p.Pn).Where(n => n != credit), .. Pings(link, 3)];
            Forge(link, Ack([.. acked]));
            Assert.Empty(Carrying(Opened(link, Drain(link)), 0x11));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A RESET_STREAM acknowledged in another copy is not sent again (RFC 9000 13.3-6: no information from packets once
    /// acknowledged): the client resets a stream whose data was acknowledged; at the PTO its RESET_STREAM's packet is
    /// reclaimed and a probe carries a second copy; the first copy's packet is then acknowledged - the sending part over,
    /// the stream kept for its receiving part -, and the probe's packet declared lost - and no third copy goes.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-6")]
    public void ForgetsAResetAcknowledgedMeanwhile()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[1000]));
            Forge(link, Ack([.. Opened(link, Drain(link)).Select(p => p.Pn)]));
            Assert.Equal(0, c.ResetStream(0, 5));
            ulong first = Assert.Single(Carrying(Opened(link, Drain(link)), 0x04));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Single(Carrying(Opened(link, Drain(link)), 0x04));
            Forge(link, Ack(first));
            List<ulong> pings = Pings(link, 3);
            Forge(link, Ack([first, .. pings]));
            Assert.Empty(Carrying(Opened(link, Drain(link)), 0x04));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The data of a stream that ended is not sent again (quic_flow.asm's ha_quic_frames_lost: a frame whose stream is no
    /// longer found is moot): the client sends on a unidirectional stream of its own, and that packet is lost; the client
    /// resets the stream and the forged server acknowledges the reset - the stream's only part over, its slot freed. Once
    /// the data's loss is declared, nothing of the stream goes again, and the counts recovery keeps still agree.
    /// </summary>
    [Fact]
    public void ForgetsTheDataOfAStreamThatEnded()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            long u = c.OpenStream(unidirectional: true);
            Assert.Equal(2, u);
            Assert.Equal(0, c.Write((ulong)u, new byte[100]));
            Assert.Single(Carried(link, Drain(link), (ulong)u));
            Assert.Equal(0, c.ResetStream((ulong)u, 5));
            ulong reset = Assert.Single(Carrying(Opened(link, Drain(link)), 0x04));
            Forge(link, Ack(reset));
            List<ulong> pings = Pings(link, 3);
            Forge(link, Ack([reset, .. pings]));
            Assert.DoesNotContain(Opened(link, Drain(link)).SelectMany(p => p.Frames),
                f => (f.Type is (>= 0x08 and <= 0x0f) or 0x04) && f.V1 == (ulong)u);
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A RESET_STREAM acknowledged in both of its copies: the second acknowledgment finds the stream ended and asks
    /// nothing (quic_flow.asm's ha_quic_frames_acked: the stream no longer found). The client resets a unidirectional
    /// stream of its own whose data was acknowledged; at the PTO its RESET_STREAM's packet is reclaimed and a probe
    /// carries a second copy; the forged server acknowledges the first copy - the stream's only part over, its slot
    /// freed - and then the probe's. Nothing of the stream goes again, and the counts recovery keeps still agree. (Until
    /// M4 step 6b's coverage run the branch was listed as unreachable, on the reasoning that a reset stream ends only at
    /// its RESET_STREAM's acknowledgment - true of the first copy's alone: the QUIC server's tests reached it when a
    /// probe's copy came back acknowledged too.)
    /// </summary>
    [Fact]
    public void TakesAResetsSecondAcknowledgmentAfterItsStreamEnded()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            long u = c.OpenStream(unidirectional: true);
            Assert.Equal(2, u);
            Assert.Equal(0, c.Write((ulong)u, new byte[100]));
            Forge(link, Ack([.. Opened(link, Drain(link)).Select(p => p.Pn)]));
            Assert.Equal(0, c.ResetStream((ulong)u, 5));
            ulong first = Assert.Single(Carrying(Opened(link, Drain(link)), 0x04));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            ulong second = Assert.Single(Carrying(Opened(link, Drain(link)), 0x04));
            Assert.NotEqual(first, second);
            Forge(link, Ack(first));                                // the stream's sending part over: it ends
            Forge(link, Ack([first, second]));                      // the probe's copy: its stream no longer found
            Assert.DoesNotContain(Opened(link, Drain(link)).SelectMany(p => p.Frames),
                f => (f.Type is (>= 0x08 and <= 0x0f) or 0x04) && f.V1 == (ulong)u);
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A reclaimed packet's later loss sends none of its control frames again (quic_loss.asm: FL_COUNT alone - the probe
    /// that carried them holds them): the client stops the forged server's stream, then PINGs once; at the PTO both packets
    /// are reclaimed and a probe carries STOP_SENDING again. The forged server acknowledges the PING and the second probe:
    /// the first STOP_SENDING's packet, three numbers short, is declared lost, the probe with the copy not - and nothing goes.
    /// </summary>
    [Fact]
    public void ForgetsAReclaimedPacketsControlFrames()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Forge(link, StreamFrame(1, 0, 100));
            Assert.Equal(0, c.StopStream(1, 88));
            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            ulong stop = Assert.Single(Carrying(sent, 0x05));
            List<ulong> others = [.. sent.Select(p => p.Pn).Where(n => n != stop)];
            if (others.Count > 0)
            {
                Forge(link, Ack([.. others]));                  // (an ACK of the forged data, when it went alone)
            }

            List<ulong> ping = Pings(link, 1);
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<QuicWire.Packet> probes = Opened(link, Drain(link));
            ulong copy = Assert.Single(Carrying(probes, 0x05));
            ulong last = probes.Max(p => p.Pn);
            Assert.True(last >= stop + 3 && copy + 3 > last, $"{stop} {copy} {last}");
            Forge(link, Ack([.. ping, last]));
            Assert.Empty(Carrying(Opened(link, Drain(link)), 0x05));
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A FIN acknowledged in one copy is not owed again by the loss of another (RFC 9000 13.3-6; quic_flow.asm's
    /// ha_quic_stream_lost: the FIN is owed again only while not acknowledged): a stream's 2,000 octets with the FIN in two
    /// packets, both reclaimed at the PTO and carried again by probes. The original FIN packet is acknowledged; then the
    /// probes are declared lost - the first packet's octets go again, the FIN does not.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-6")]
    public void SendsAnAcknowledgedFinNoMore()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[2000], fin: true));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> sent = Carried(link, Drain(link), 0);
            Assert.True(sent.Count == 2 && sent[1].Fin, string.Join(";", sent));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Contains(Carried(link, Drain(link), 0), f => f.Fin);
            Forge(link, Ack(sent[1].Pn));
            List<ulong> pings = Pings(link, 3);
            Forge(link, Ack([sent[1].Pn, .. pings]));
            List<(ulong Pn, ulong Offset, ulong End, bool Fin)> again = Carried(link, Drain(link), 0);
            Assert.Equal([(sent[0].Offset, sent[0].End)], Spans(again));
            Assert.DoesNotContain(again, f => f.Fin);
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// A HANDSHAKE_DONE acknowledged in one copy is not owed again by the loss of another (RFC 9000 13.3-3.16: "until it is
    /// acknowledged"; 13.3-6): the server's first HANDSHAKE_DONE is lost, with the rest of its burst, and nothing more
    /// crosses; at its PTO a probe carries a second copy, lost too. A forged acknowledgment from the client of the first
    /// copy's packet comes; then one of three PINGs of the server's, which declares the probe lost - and no HANDSHAKE_DONE
    /// goes again.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.3-3.16", "RFC9000-13.3-6")]
    public void ForgetsAHandshakeDoneAcknowledgedMeanwhile()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        ulong? copy = null;
        for (int r = 0; r < 20 && copy is null; r++)
        {
            foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
            {
                link.Cross(true, d, p);
            }

            link.Now += link.Delay;
            if (link.Server is { } srv)
            {
                foreach ((byte[] d, QuicPath p) in srv.SendAll(link.Now))
                {
                    QuicWire.Packet? done = Read(link, false, [d]).FirstOrDefault(x => x.Frames.Any(f => f.Type == 0x1e));
                    if (done is not null || copy is not null)
                    {
                        copy ??= done!.Pn;                          // the first copy, and all after it in its burst: lost
                        QuicPaths.Lose(link, false, d, p);
                    }
                    else
                    {
                        link.Cross(false, d, p);
                    }
                }
            }

            link.Now += link.Delay;
        }

        Assert.NotNull(copy);
        QuicEndpoint s = link.Server!;
        link.Now = QuicLoss.Timer(s);
        s.Expire(link.Now);
        Assert.Single(Carrying(Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram)), 0x1e));
        s.Receive(QuicPaths.ToServer(link, 300, Ack(copy.Value)), link.Now);
        List<ulong> pings = [];
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal(0, s.Ping());
            pings.AddRange(Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram)).Select(p => p.Pn));
        }

        s.Receive(QuicPaths.ToServer(link, 301, Ack([copy.Value, .. pings])), link.Now);
        Assert.Empty(Carrying(Read(link, false, s.SendAll(link.Now).Select(x => x.Datagram)), 0x1e));
        QuicLoss.AssertCounts(s);
    }

    /// <summary>
    /// The PTO's period saturates rather than wrap (quic_loss.asm's ql_period: held at 2^62 microseconds): with the backoff
    /// at 62 doublings (the shift itself refused), 61 (the period's bits shifted out the top), the doublings between 48 and
    /// 61 whose wrapped product would fall at or under 2^62 (bits lost, yet a period the cap alone would let through: only
    /// the shift undone tells it) and 47 (inside 64 bits but past 2^62), the timer an ack-eliciting packet arms is its send
    /// time plus 2^62 - and at 3 doublings, eight periods.
    /// </summary>
    [Fact]
    public void HoldsTheBackoffAtItsSaturation()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong period = Period(c, QuicLoss.Application, server.Config->Params.MaxAckDelay);
            Assert.True(period > (1UL << 15) && period < (1UL << 17), $"{period}");  // 47 doublings: past 2^62, under 2^64
            // (doublings whose product's lost top bits leave at most 2^62 below them: the period's low bits decide which)
            uint wrapped = (uint)Enumerable.Range(48, 14).First(b => (period >> (64 - b)) != 0 && unchecked(period << b) <= (1UL << 62));
            Assert.Equal(0, c.OpenStream());
            foreach (uint backoff in new uint[] { 62, 61, wrapped, 47, 3 })
            {
                Assert.Equal(0u, QuicLoss.PtoCount(c));
                QuicLoss.SetPtoCount(c, backoff);
                Assert.Equal(0, c.Write(0, new byte[10]));
                Assert.NotEmpty(Drain(link));
                Assert.Equal(link.Now + (backoff == 3 ? period << 3 : 1UL << 62), QuicLoss.Timer(c));
                QuicLoss.SetPtoCount(c, 0);
                link.Now += 1000;
            }
        }
    }

    /// <summary>
    /// Every stream's lost data goes again, one packet at a time (quic_flow.asm's .resend: a frame that finds no room after
    /// its header waits for the next packet): two streams' 3,000 octets each, sent a packet of one stream after a packet of
    /// the other - each the full packet's room, the acknowledgment the client owed sent before them alone (two PINGs of
    /// the server's ask for it at once) - all lost. The PTO reclaims the two oldest packets, one of each stream's: the first
    /// probe is full with the first stream's octets, so the second stream's wait for the second probe - and each stream's
    /// octets of its packet go again, exactly those.
    /// </summary>
    [Fact]
    public void SendsEveryStreamsDataAgain()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Forge(link, [0x01]);
            Forge(link, [0x01]);
            Assert.Contains(Opened(link, Drain(link)), p => p.Frames.Any(f => f.Type is 0x02 or 0x03));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(4, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[3000]));
            Assert.Equal(0, c.Write(4, new byte[3000]));
            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            string seen = string.Join(" | ", sent.Select(p => p.Pn + ":" + string.Join(",", p.Frames.Where(f => f.Type != 0x00))));
            Assert.True(sent.Count >= 4 && sent[0].Frames.All(f => f.Type is 0x00 or (>= 0x08 and <= 0x0f))
                && StreamFrames([sent[0]], 0).Count == 1 && StreamFrames([sent[0]], 4).Count == 0
                && StreamFrames([sent[1]], 4).Count == 1 && StreamFrames([sent[1]], 0).Count == 0, seen);
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            List<QuicWire.Packet> probes = Opened(link, Drain(link));
            Assert.True(probes.Count == 2 && StreamFrames([probes[0]], 4).Count == 0, string.Join(" | ", probes.Select(p => p.Pn
                + ":" + string.Join(",", p.Frames.Where(f => f.Type != 0x00)))));
            foreach ((ulong stream, QuicWire.Packet packet) in new[] { (0UL, sent[0]), (4UL, sent[1]) })
            {
                (ulong _, ulong offset, ulong end, bool _) = StreamFrames([packet], stream)[0];
                Assert.Equal([(offset, end)], Spans(StreamFrames(probes, stream)));
            }

            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// Our connection IDs' NEW_CONNECTION_IDs, by their state when their packet is lost (quic_cid.asm's ha_quic_ids_lost):
    /// the forged server retires our sequence 1 and we issue a new one; that packet is lost, and the server retires the new
    /// one too in the packet whose acknowledgment declares the loss - the entry still marked retired then - so it is not
    /// sent again; nor is the next replacement, the server's retirement of it told in a call before its loss is known (the
    /// entry gone by then).
    /// </summary>
    [Fact]
    public void SendsOurIdsAgainByTheirState()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Forge(link, Frame(0x19, 1));
            QuicModel.Frame fresh = Opened(link, Drain(link)).SelectMany(p => p.Frames).Single(f => f.Type == 0x18);
            List<ulong> pings = Pings(link, 3);
            Forge(link, [.. Frame(0x19, fresh.V1), .. Ack([.. pings])]);
            List<QuicWire.Packet> after = Opened(link, Drain(link));
            Assert.DoesNotContain(after.SelectMany(p => p.Frames), f => f.Type == 0x18 && f.V1 == fresh.V1);
            QuicModel.Frame next = after.SelectMany(p => p.Frames).Single(f => f.Type == 0x18);
            Forge(link, Frame(0x19, next.V1));
            Assert.NotEmpty(Drain(link));                       // (its own replacement, lost as well: owed again later)
            pings = Pings(link, 3);
            Forge(link, Ack([.. pings]));
            Assert.DoesNotContain(Opened(link, Drain(link)).SelectMany(p => p.Frames), f => f.Type == 0x18 && f.V1 == next.V1);
            QuicLoss.AssertCounts(c);
        }
    }

    /// <summary>
    /// The peer's IDs we retire, by their state when the retirement's packet is lost (quic_cid.asm's ha_quic_ids_lost): the
    /// forged server's NEW_CONNECTION_ID with Retire Prior To 1 has the client retire sequence 0; that packet is lost, and
    /// at the PTO a probe carries the retirement again; the first packet is then acknowledged - the entry forgotten.
    /// Another NEW_CONNECTION_ID, Retire Prior To 3, has the client retire 1 and 2 in one packet, lost too. Three PINGs
    /// acknowledged declare the probe and that packet lost: the retirement of 0, acknowledged already, goes no more (no
    /// entry is retiring it, among those retiring others); those of 1 and 2 - each found past the others - go again.
    /// </summary>
    [Fact]
    public void SendsRetirementsAgainByTheirState()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Forge(link, NewId(4, 1, 0x64));
            List<QuicWire.Packet> retiring = Opened(link, Drain(link));
            Assert.Equal([0UL], Retired(retiring));
            ulong first = Assert.Single(Carrying(retiring, 0x19));
            link.Now = QuicLoss.Timer(c);
            c.Expire(link.Now);
            Assert.Equal([0UL], Retired(Opened(link, Drain(link))));
            Forge(link, Ack(first));
            Forge(link, NewId(5, 3, 0x65));
            Assert.Equal([1UL, 2UL], Retired(Opened(link, Drain(link))));
            List<ulong> pings = Pings(link, 3);
            Forge(link, Ack([first, .. pings]));
            Assert.Equal([1UL, 2UL], Retired(Opened(link, Drain(link))));
            QuicLoss.AssertCounts(c);
        }
    }
}
