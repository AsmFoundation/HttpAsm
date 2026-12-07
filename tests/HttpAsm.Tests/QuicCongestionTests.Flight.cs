// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// config.flight (M4 step 5e): the Application space's packets in flight at once - the records a connection keeps of
/// them, the window's ceiling in packets whatever the controller. The simulator's grid found the fixed 256 records holding
/// every controller at 307,200 octets in flight (50 Mbit/s over 80 ms: 29.5 Mbit/s); the caller now sizes it, the frame
/// ring following at the next power of two at or above twice it.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>
    /// httpasm_quic_config_init's flight (httpasm.h): 0 becomes 256 - the memory a connection needs exactly as before -,
    /// 16 and 65,536 are taken, 15 and 65,537 refused; each packet more costs 64 octets of records, and the frame ring grows
    /// by 24 octets a record as its power of two does (300: 1,024 records; 1,024: 2,048).
    /// </summary>
    [Fact]
    public void NormalizesAndBoundsTheFlight()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        ulong Memory(uint flight, out int answer, out uint named)
        {
            using QuicSide side = QuicPaths.Side(world, true, more: c => c->Flight = flight);
            answer = side.Answer;
            named = side.Config->Flight;
            return side.Config->Memory;
        }

        ulong standard = Memory(0, out int a0, out uint n0);
        Assert.Equal((0, 256u), (a0, n0));
        Assert.Equal(standard, Memory(256, out _, out _));
        Assert.Equal(standard + ((300 - 256) * 64) + ((1024 - 512) * 24), Memory(300, out int a300, out _));
        Assert.Equal(standard + ((1024 - 256) * 64) + ((2048 - 512) * 24), Memory(1024, out _, out _));
        Assert.Equal(0, a300);
        Memory(16, out int a16, out _);
        Memory(65_536, out int aMax, out _);
        Memory(15, out int aLow, out _);
        Memory(65_537, out int aHigh, out _);
        Assert.Equal((0, 0, -1, -1), (a16, aMax, aLow, aHigh));
    }

    /// <summary>
    /// A connection keeps exactly the flight it was given: a server of flight 16, 300 or 1,024 with megabytes to send and
    /// the controller out of the way (white-box) sends until its Application ring holds the flight - the records already
    /// there (an acknowledgment-only packet's the handshake left) and the new packets' - and holds the rest; its frame ring
    /// is the next power of two at or above twice the flight. The acknowledgment of one packet frees its record - and the
    /// acknowledgment-only record ahead of it, released with it -, and exactly as many packets more go as records were
    /// freed, the ring full again.
    /// </summary>
    /// <param name="flight">config.flight.</param>
    /// <param name="mask">The frame ring's records less 1.</param>
    [Theory]
    [InlineData(16u, 31u)]
    [InlineData(300u, 1023u)]
    [InlineData(1024u, 2047u)]
    public void KeepsTheFlightItWasGiven(uint flight, uint mask)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, more: c => c->Flight = flight),
            RoomyClient(world));
        using (server)
        using (client)
        using (link)
        {
            forgedToServer = 0;
            QuicEndpoint s = link.Server!;
            Assert.Equal((flight, mask), (QuicLoss.SentCapacity(s, QuicLoss.Application), QuicLoss.FrameMask(s)));
            Respond(s, 8 << 20);
            QuicCc.Unhold(s, link.Now);
            int held = QuicLoss.Records(s, QuicLoss.Application).Count;
            var track = new QuicWire.Track();
            List<ulong> sent = [.. s.SendAll(link.Now).SelectMany(x => QuicWire.Read(x.Datagram, false, link, link.InitialIds, 8, track))
                .Where(p => p.Header.Type == 3).Select(p => p.Pn)];
            Assert.Equal((int)flight - held, sent.Count);
            Assert.Equal((int)flight, QuicLoss.Records(s, QuicLoss.Application).Count);
            Assert.Empty(s.SendAll(link.Now));

            link.Now += 1_000;
            AckToServer(link, [sent[0]], 1);
            int freed = (int)flight - QuicLoss.Records(s, QuicLoss.Application).Count;
            Assert.InRange(freed, 1, 1 + held);
            List<ulong> more = [.. s.SendAll(link.Now).SelectMany(x => QuicWire.Read(x.Datagram, false, link, link.InitialIds, 8, track))
                .Where(p => p.Header.Type == 3).Select(p => p.Pn)];
            Assert.Equal(freed, more.Count);
            Assert.Equal((int)flight, QuicLoss.Records(s, QuicLoss.Application).Count);
            QuicLoss.AssertCounts(s);
        }
    }
    /// <summary>
    /// A packet whose frame records straddle the frame ring's end is walked across it (M4 step 5e: the ring's indexes
    /// masked by the flight's own mask): a server of flight 16 - a ring of 32 frame records - sends three streams' data a
    /// packet, three records each, each packet acknowledged, until the next packet's records are 30, 31 and 0. That packet
    /// acknowledged (<paramref name="lost"/> false), its three records are released - the third, past the ring's end,
    /// among them; declared lost by the time threshold instead, its three frames are owed again, the third too, and sent
    /// and acknowledged. Either way every stream's octets end acknowledged, each one's last ACKED event its whole length.
    /// </summary>
    /// <param name="lost">The straddling packet is lost (else acknowledged).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WalksAPacketsFramesAcrossTheRingsEnd(bool lost)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, more: c => c->Flight = 16),
            ManyStreamsClient(world));
        using (server)
        using (client)
        using (link)
        {
            forgedToServer = 0;
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            List<ulong> streams = [.. Enumerable.Range(0, 3).Select(_ => (ulong)s.OpenStream(true))];
            Dictionary<ulong, ulong> written = streams.ToDictionary(id => id, _ => 0UL);
            List<ulong> acked = [];

            // One round: 100 octets on each stream (one packet, a record per stream), sent; the packets' numbers.
            List<ulong> Round(IEnumerable<ulong> on)
            {
                foreach (ulong id in on)
                {
                    Assert.Equal(0, s.Write(id, new byte[100]));
                    written[id] += 100;
                }

                QuicCc.Unhold(s, link.Now);
                return [.. s.SendAll(link.Now).SelectMany(x => QuicWire.Read(x.Datagram, false, link, link.InitialIds, 8, track))
                    .Where(p => p.Header.Type == 3).Select(p => p.Pn)];
            }

            for (int r = 0; r < 32 && QuicLoss.FrameHead(s) != 30; r++)
            {
                List<ulong> pns = Round(streams);
                Assert.Equal(3u, QuicLoss.FrameRecords(s));
                acked.AddRange(pns);
                link.Now += 1_000;
                AckToServer(link, acked, pns.Count);
            }

            Assert.Equal((30u, 0u), (QuicLoss.FrameHead(s), QuicLoss.FrameRecords(s)));
            List<ulong> straddling = Round(streams);                       // records 30, 31 and 0
            Assert.Single(straddling);
            Assert.Equal(3u, QuicLoss.FrameRecords(s));
            if (lost)
            {
                // a packet sent two round trips later and acknowledged at once: the straddling one, sent more than 9/8 of
                // the round trip before, lost by the time threshold
                link.Now += 40_000;
                List<ulong> later = Round(streams.Take(1));
                link.Now += 1_000;
                acked.AddRange(later);
                AckToServer(link, acked, later.Count);
                Assert.Null(QuicLoss.Record(s, QuicLoss.Application, straddling[0]));     // (released: lost)
                for (int i = 0; i < 8; i++)
                {
                    // what the loss owes again, sent and acknowledged, until a send carries nothing
                    List<ulong> again = Round([]);
                    if (again.Count == 0)
                    {
                        break;
                    }

                    acked.AddRange(again);
                    link.Now += 1_000;
                    AckToServer(link, acked, again.Count);
                }
            }
            else
            {
                acked.AddRange(straddling);
                link.Now += 1_000;
                AckToServer(link, acked, 1);
            }

            foreach (ulong id in streams)
            {
                Assert.Equal(written[id], s.Events.Where(e => e.Kind == QuicApi.EventAcked && e.A == id).Max(e => e.B));
            }

            Assert.Equal(0u, QuicLoss.FrameRecords(s));
            QuicLoss.AssertCounts(s);
        }
    }

    /// <summary>
    /// Connection-ID frames at the frame ring's exact edge (M4 step 5e: the full test is the count against the flight's
    /// mask): a server of flight 16 with 31 of its 32 frame records in flight - packets of two or three streams' data, none
    /// acknowledged, a record of its sent ring left for one more - is owed a frame for the IDs: a NEW_CONNECTION_ID once the
    /// client retires one of the server's IDs, or a RETIRE_CONNECTION_ID once the client's NEW_CONNECTION_ID retires the ID
    /// the server sends with (Retire Prior To). One record is left, and the frame takes it - the ring then full, the frame
    /// in the next packet.
    /// </summary>
    /// <param name="frame">0x18 NEW_CONNECTION_ID, or 0x19 RETIRE_CONNECTION_ID.</param>
    [Theory]
    [InlineData(0x18)]
    [InlineData(0x19)]
    public void SendsAnIdFrameInTheRingsLastRecord(int frame)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, QuicPaths.Side(world, true, ids: 4, more: c =>
            {
                c->Flight = 16;
                c->Segments = 64;                                   // (fifteen writes a stream held unacknowledged)
            }), ManyStreamsClient(world));
        using (server)
        using (client)
        using (link)
        {
            forgedToServer = 0;
            QuicEndpoint s = link.Server!;
            var track = new QuicWire.Track();
            List<ulong> streams = [.. Enumerable.Range(0, 3).Select(_ => (ulong)s.OpenStream(true))];
            int held = QuicLoss.Records(s, QuicLoss.Application).Count;    // (an acknowledgment-only record the handshake left)
            int packets = 15 - held;                                        // the sent ring's room less the one left
            int threes = 31 - (int)QuicLoss.FrameRecords(s) - (2 * packets);   // packets of three streams, the rest two
            Assert.InRange(threes, 0, packets);
            for (int p = 0; p < packets; p++)
            {
                foreach (ulong id in streams.Take(p < threes ? 3 : 2))
                {
                    Assert.Equal(0, s.Write(id, new byte[100]));
                }

                QuicCc.Unhold(s, link.Now);
                Assert.Single(s.SendAll(link.Now));
            }

            Assert.Equal(31u, QuicLoss.FrameRecords(s));
            Assert.True(QuicLoss.Records(s, QuicLoss.Application).Count < 16);
            byte[] ask = frame == 0x18
                ? [0x19, 0x01]                                             // the client retires the server's sequence 1
                : [0x18, 0x04, 0x01, 8, .. Enumerable.Repeat((byte)0x44, 8), .. Enumerable.Repeat((byte)0xa4, 16)];
            s.Receive(QuicPaths.ToServer(link, FirstPn + forgedToServer++, ask), link.Now);
            QuicCc.Unhold(s, link.Now);
            List<QuicWire.Packet> sent = [.. s.SendAll(link.Now).SelectMany(x => QuicWire.Read(x.Datagram, false, link, link.InitialIds, 8, track))];
            Assert.Contains(sent, p => p.Frames.Any(f => f.Type == (ulong)frame));
            Assert.Equal(32u, QuicLoss.FrameRecords(s));
        }
    }

    /// <summary>A client with room for megabytes on the server's streams and for eight of the server's unidirectional streams
    /// at once.</summary>
    /// <param name="world">The world.</param>
    /// <returns>The side, disposed by the caller.</returns>
    private static QuicSide ManyStreamsClient(QuicWorld world) =>
        QuicPaths.Side(world, false, more: c =>
        {
            c->Params.InitialMaxData = 1UL << 28;
            c->Params.InitialMaxStreamDataUni = 1UL << 27;
            c->Params.InitialMaxStreamsUni = 8;
        });
}
