// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The acknowledgments we send (M4 step 5a; RFC 9000 13.2, quic_ack.asm's ha_quic_received and ha_quic_ack_write - 4a-2's
/// rules, named here with recovery, which leans on them from the peer's side): an ack-eliciting packet in order is
/// acknowledged within our max_ack_delay, alone in a packet of an ACK that elicits nothing, once; out of order or after a
/// gap at once; several taken before one send in one frame; with other frames when there are any; and a packet that
/// elicits nothing never draws a packet of its own, while every packet is still acknowledged at least once - each ACK in
/// the space of the packets it names, 0-RTT's in 1-RTT packets; and, the peer's side of it, which of the peer's
/// acknowledgments give an RTT sample (RFC 9002 5.1). The peer is forged under the server's real keys, numbering its
/// packets on from the real server's last; the client's packets are read off the wire.
/// </summary>
public sealed unsafe partial class QuicRecoveryTests
{
    /// <summary>The packet numbers an ACK frame acknowledges (RFC 9000 19.3.1: the First ACK Range below Largest
    /// Acknowledged, then each Gap and ACK Range Length the model left in <see cref="QuicModel.Frame.Data"/>).</summary>
    /// <param name="f">The ACK frame as the tests' reader read it.</param>
    /// <returns>The numbers, ascending.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The ranges' octets end before the count they announce.</exception>
    private static SortedSet<ulong> AcknowledgedBy(QuicModel.Frame f)
    {
        var set = new SortedSet<ulong>();
        ulong largest = f.V1, smallest = largest - f.V4;
        for (ulong v = smallest; v <= largest; v++)
        {
            set.Add(v);
        }

        int cursor = 0;
        byte[] ranges = f.Data ?? [];
        for (ulong i = 0; i < f.V3; i++)
        {
            Assert.True(QuicModel.TakeVarint(ranges, ref cursor, out ulong gap));
            Assert.True(QuicModel.TakeVarint(ranges, ref cursor, out ulong length));
            largest = smallest - gap - 2;
            smallest = largest - length;
            for (ulong v = smallest; v <= largest; v++)
            {
                set.Add(v);
            }
        }

        return set;
    }

    /// <summary>Hands the client a 1-RTT packet forged from the server at a packet number of the test's choosing (where
    /// <see cref="Forge"/> numbers its own from <see cref="FirstPn"/> on - a gap after the real server's numbers, which
    /// draws an ACK at once: 13.2.1-7), at the link's clock.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="payload">The frames.</param>
    private static void ForgeAt(QuicLink link, ulong pn, byte[] payload) =>
        link.Client.Receive(QuicPaths.ToClient(link, pn, payload), link.Now);

    /// <summary>
    /// (M4 step 12a) Once the peer acknowledges a packet of ours that carried an ACK frame, what that frame named is not named
    /// again (RFC 9000 13.2.3-3; 13.2.4's way: every packet at or below its Largest Acknowledged). The forged server's PINGs,
    /// each answered by a packet of the client's with data and an ACK frame: p (carrier 0, Largest p); p + 2, a gap at p + 1
    /// (carrier 1, Largest p + 2), then a packet of data alone (no ACK frame: nothing came since); p + 3 and p + 4 (carrier 2,
    /// naming all four). The server acknowledges carrier 1 and the packet after it beside a PING p + 5 - the largest named
    /// among them carrier 1's, though the later packet named nothing - the ranges at or below p + 2 go, the one past it
    /// cut: the client's next ACK names p + 3 to p + 5 alone;
    /// then carrier 2 beside p + 6 - the next names p + 5 and p + 6; then carrier 0, an older frame's largest below what went
    /// already, beside p + 7 - nothing more goes: p + 5 to p + 7. A packet at p + 1 that comes last is a duplicate now (below
    /// the floor the trims raised: 13.2.3-5) - never acknowledged.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.3-3")]
    public void StopsNamingWhatAnAcknowledgedAckNamed()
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
            ulong p = QuicPaths.LargestReceived(c) + 1;

            // The ACK frame of the client's next packet, which carries one more octet of stream 0 (so it elicits an
            // acknowledgment of its own), and that packet's number.
            (QuicModel.Frame Ack, ulong Pn) Carrier()
            {
                Assert.Equal(0, c.Write(0, [7]));
                QuicWire.Packet carrying = Opened(link, Drain(link)).Single(x => x.Header.Type == 3
                    && x.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f) && x.Frames.Any(f => f.Type is 0x02 or 0x03));
                return (carrying.Frames.Single(f => f.Type is 0x02 or 0x03), carrying.Pn);
            }

            ForgeAt(link, p, [0x01]);
            (QuicModel.Frame zeroth, ulong carrier0) = Carrier();
            Assert.Equal(p, zeroth.V1);
            ForgeAt(link, p + 2, [0x01]);
            (QuicModel.Frame first, ulong carrier1) = Carrier();
            Assert.Equal(p + 2, first.V1);
            Assert.Contains(p, AcknowledgedBy(first));
            // A packet after carrier 1 with no ACK frame (nothing came since: 13.2.1), acknowledged with it below - the
            // largest named among what one acknowledgment shows the peer holds is carrier 1's, whichever comes last.
            Assert.Equal(0, c.Write(0, [9]));
            QuicWire.Packet bare = Opened(link, Drain(link)).Single(x => x.Header.Type == 3);
            Assert.DoesNotContain(bare.Frames, f => f.Type is 0x02 or 0x03);
            ForgeAt(link, p + 3, [0x01]);
            ForgeAt(link, p + 4, [0x01]);
            (QuicModel.Frame second, ulong carrier2) = Carrier();
            Assert.True(AcknowledgedBy(second).IsSupersetOf([p, p + 2, p + 3, p + 4]));
            ForgeAt(link, p + 5, [.. Ack(carrier1, bare.Pn), 0x01]);
            (QuicModel.Frame third, _) = Carrier();
            Assert.Equal(new ulong[] { p + 3, p + 4, p + 5 }, AcknowledgedBy(third));
            ForgeAt(link, p + 6, [.. Ack(carrier2), 0x01]);
            (QuicModel.Frame fourth, _) = Carrier();
            Assert.Equal(new ulong[] { p + 5, p + 6 }, AcknowledgedBy(fourth));
            ForgeAt(link, p + 7, [.. Ack(carrier0), 0x01]);
            (QuicModel.Frame fifth, _) = Carrier();
            Assert.Equal(new ulong[] { p + 5, p + 6, p + 7 }, AcknowledgedBy(fifth));
            ForgeAt(link, p + 1, [0x01]);
            Assert.Equal(0, c.Write(0, [8]));
            Assert.DoesNotContain(Opened(link, Drain(link)).SelectMany(x => x.Frames).Where(f => f.Type is 0x02 or 0x03),
                f => AcknowledgedBy(f).Contains(p + 1));
        }
    }

    /// <summary>
    /// An ack-eliciting packet that came in order is acknowledged within our max_ack_delay (RFC 9000 13.2.1-1#2, 13.2.1-2):
    /// the forged server's PING, numbered on from its last, leaves the client nothing to send at once and its deadline
    /// max_ack_delay on; at that deadline one packet goes - an ACK naming the PING, its ACK Delay the time the client held
    /// it, the delay it controls (13.2.5-2#1) - and nothing else in it elicits an acknowledgment (13.2.1-6: no PING added to
    /// a packet that would otherwise elicit none). However long the client waits after, no second packet of an ACK alone
    /// answers that PING (13.2.1-3).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-1#2", "RFC9000-13.2.1-3", "RFC9000-13.2.1-6", "RFC9000-13.2.5-2#1")]
    public void AcknowledgesAPacketWithinMaxAckDelayOnce()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong mad = client.Config->Params.MaxAckDelay * 1000, exponent = client.Config->Params.AckDelayExponent;
            ulong pn = QuicPaths.LargestReceived(c) + 1, at = link.Now;
            ForgeAt(link, pn, [0x01]);
            Assert.Empty(Drain(link));
            Assert.Equal(at + mad, c.Deadline());
            link.Now = at + mad;
            c.Expire(link.Now);
            QuicWire.Packet only = Assert.Single(Opened(link, Drain(link)));
            QuicModel.Frame ack = Assert.Single(only.Frames, f => f.Type is 0x02 or 0x03);
            Assert.Equal((pn, mad >> (int)exponent), (ack.V1, ack.V2));
            Assert.All(only.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, f.ToString()));
            for (int i = 0; i < 4; i++)
            {
                link.Now += 4 * mad;
                c.Expire(link.Now);
                Assert.Empty(Drain(link));
            }
        }
    }

    /// <summary>
    /// Several packets taken before a send are acknowledged together (RFC 9000 13.2.2-5: the receiver may take what is
    /// available before it decides; 13.2.3-2: the ACK names the most recent): three PINGs of the forged server in order,
    /// each its own datagram, then one send - a single packet, an ACK alone whose one range names all three, the latest
    /// its Largest Acknowledged (and one ACK-only packet for three ack-eliciting ones: 13.2.1-3).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.2-5", "RFC9000-13.2.3-2", "RFC9000-13.2.1-3")]
    public void AcknowledgesWhatCameBeforeASendTogether()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            ulong pn = QuicPaths.LargestReceived(link.Client) + 1;
            for (ulong i = 0; i < 3; i++)
            {
                ForgeAt(link, pn + i, [0x01]);
            }

            QuicWire.Packet only = Assert.Single(Opened(link, Drain(link)));
            QuicModel.Frame ack = Assert.Single(only.Frames, f => f.Type is 0x02 or 0x03);
            Assert.Equal((pn + 2, 0UL), (ack.V1, ack.V3));
            Assert.True(AcknowledgedBy(ack).IsSupersetOf([pn, pn + 1, pn + 2]));
            Assert.All(only.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, f.ToString()));
        }
    }

    /// <summary>
    /// A packet that elicits nothing draws no packet of its own (RFC 9000 13.2.1-4), even with gaps before it: the forged
    /// server's ACK-only packets numbered on from its last and then four past it (three numbers missing) - the client sends
    /// nothing and keeps no deadline for them. Every packet is still acknowledged at least once (13.2.1-1#1): when the client next sends, for
    /// its own data, the packet carries an ACK naming both (13.2-2: an ACK goes with a packet sent for any reason when none
    /// went since).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-4", "RFC9000-13.2.1-1#1", "RFC9000-13.2-2")]
    public void SendsNothingForPacketsThatElicitNothing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong pn = QuicPaths.LargestReceived(c) + 1;
            // (an ACK of the client's first 1-RTT packet, acknowledged long ago: it acknowledges nothing new)
            ForgeAt(link, pn, Ack(0));
            ForgeAt(link, pn + 4, Ack(0));
            Assert.Empty(Drain(link));
            Assert.Equal(ulong.MaxValue, c.TimerDeadline());
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[10]));
            List<QuicWire.Packet> sent = Opened(link, Drain(link));
            QuicWire.Packet data = Assert.Single(sent, p => p.Frames.Any(f => f.Type is >= 0x08 and <= 0x0f));
            QuicModel.Frame ack = Assert.Single(data.Frames, f => f.Type is 0x02 or 0x03);
            Assert.Equal(pn + 4, ack.V1);
            Assert.True(AcknowledgedBy(ack).IsSupersetOf([pn, pn + 4]));
        }
    }

    /// <summary>
    /// An ack-eliciting packet out of order is acknowledged at once (RFC 9000 13.2.1-7): the forged server's PING numbered
    /// two past its last (a gap below it) draws an ACK in the same call; then the PING the gap was for, below the largest
    /// (out of order), another - naming both now in one range. The next PING in order waits for max_ack_delay again.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-7")]
    public void AcknowledgesPacketsOutOfOrderAtOnce()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong mad = client.Config->Params.MaxAckDelay * 1000;
            ulong pn = QuicPaths.LargestReceived(c) + 1;
            ForgeAt(link, pn + 1, [0x01]);
            QuicModel.Frame ack = Opened(link, Drain(link)).SelectMany(p => p.Frames).Single(f => f.Type is 0x02 or 0x03);
            Assert.Equal(pn + 1, ack.V1);
            Assert.DoesNotContain(pn, AcknowledgedBy(ack));
            ForgeAt(link, pn, [0x01]);
            ack = Opened(link, Drain(link)).SelectMany(p => p.Frames).Single(f => f.Type is 0x02 or 0x03);
            Assert.Equal(pn + 1, ack.V1);
            Assert.True(AcknowledgedBy(ack).IsSupersetOf([pn, pn + 1]));
            ForgeAt(link, pn + 2, [0x01]);
            Assert.Empty(Drain(link));
            Assert.Equal(link.Now + mad, c.Deadline());
        }
    }

    /// <summary>
    /// An acknowledgment owed goes with other frames when there are some (RFC 9000 13.2.1-5#1): the forged server's PING
    /// in order leaves an ACK owed for later; the client's data written meanwhile goes at once, the ACK in its packet - and
    /// at the deadline the ACK had, nothing more goes.
    /// (M4 step 12a) The ACK and the data in one packet, not two packets of one level (RFC 9000 12.2-3).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-5#1")]
    [Requirement("RFC9000-12.2-3")]
    public void SendsAnOwedAcknowledgmentWithData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            ulong mad = client.Config->Params.MaxAckDelay * 1000;
            ulong pn = QuicPaths.LargestReceived(c) + 1, at = link.Now;
            ForgeAt(link, pn, [0x01]);
            Assert.Empty(Drain(link));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[10]));
            QuicWire.Packet data = Assert.Single(Opened(link, Drain(link)));
            Assert.Contains(data.Frames, f => f.Type is >= 0x08 and <= 0x0f);
            Assert.Equal(pn, Assert.Single(data.Frames, f => f.Type is 0x02 or 0x03).V1);
            link.Now = at + mad;
            c.Expire(link.Now);
            Assert.Empty(Drain(link));
        }
    }

    /// <summary>
    /// Which acknowledgments give an RTT sample (RFC 9002 5.1, the other side of this file's rules): the client PINGs
    /// twice; the forged server acknowledges the second 30 ms on - a sample, 30 ms. Then, 50 ms on, an ACK that newly
    /// acknowledges the first PING but whose Largest Acknowledged, the second, was acknowledged before: no sample
    /// (5.1-6), latest_rtt as it was. Then the client's packet of an ACK alone (two PINGs of the server's ask for it at
    /// once) acknowledged 50 ms on: newly acknowledged, but it elicited nothing - no sample (5.1-7).
    /// </summary>
    [Fact]
    [Requirement("RFC9002-5.1-6", "RFC9002-5.1-7")]
    public void TakesRttSamplesOnlyFromNewlyAcknowledgedElicitingPackets()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            List<ulong> pings = Pings(link, 2);
            link.Now += 30_000;
            Forge(link, Ack(pings[1]));
            Assert.Equal(30_000UL, QuicLoss.LatestRtt(c));
            link.Now += 50_000;
            // (the first PING still in flight: no expiry ran its loss time, so the next ACK newly acknowledges it)
            Assert.Equal(0, QuicLoss.Record(c, QuicLoss.Application, pings[0])!.Value.Flags & QuicLoss.Released);
            Forge(link, Ack(pings[0], pings[1]));
            Assert.Equal(30_000UL, QuicLoss.LatestRtt(c));
            Forge(link, [0x01]);
            Forge(link, [0x01]);
            QuicWire.Packet alone = Assert.Single(Opened(link, Drain(link)));
            Assert.All(alone.Frames, f => Assert.True(f.Type is 0x00 or 0x02 or 0x03, f.ToString()));
            link.Now += 50_000;
            Forge(link, Ack(alone.Pn));
            Assert.Equal(30_000UL, QuicLoss.LatestRtt(c));
        }
    }

    /// <summary>
    /// Each acknowledgment goes in the space of the packets it names (RFC 9000 13.2.6-1#1, 13.2.6-1#2), and a client's 0-RTT
    /// packets are acknowledged by the server in 1-RTT packets (13.2.6-2): a resumed client's handshake with 0-RTT data the
    /// server takes, run to quiet. Every ACK frame on the wire, of either side, names only numbers the other side sent in
    /// the space its packet belongs to (Initial, Handshake, or the application space 0-RTT and 1-RTT share), and the
    /// client's 0-RTT packets are named by ACK frames in the server's 1-RTT packets.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.6-1#1", "RFC9000-13.2.6-1#2", "RFC9000-13.2.6-2")]
    public void AcknowledgesEachSpaceInItsOwn()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        byte[] session;
        ulong later;
        using (var first = new QuicLink(client, server))
        {
            first.Run();
            Assert.True(first.Client.State == QuicApi.StateConnected, first.Describe());
            session = first.Client.SaveSession(0)!;
            world.Tickets.Server.Now += 1000;
            world.Tickets.Client.Now += 1000;
            later = first.Now + 1_000_000;
        }

        using var link = new QuicLink(client, server, now: later, session: session, early: true) { ServerConsumes = true };
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[3000], fin: true));
        link.Run();
        Assert.Equal(QuicApi.EfResumed, c.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags & (QuicApi.EfResumed | QuicApi.EfRejected));

        // The spaces: Initial (type 0), Handshake (2), and the application space of 0-RTT (1) and 1-RTT (3).
        static int SpaceOf(QuicWire.Packet p) => p.Header.Type switch { 0 => 0, 2 => 1, _ => 2 };
        var packets = QuicPaths.Packets(link);
        var sent = new HashSet<(bool FromClient, int Space, ulong Pn)>(packets.Select(x => (x.FromClient, SpaceOf(x.Packet), x.Packet.Pn)));
        HashSet<ulong> early = [.. packets.Where(x => x.FromClient && x.Packet.Header.Type == 1).Select(x => x.Packet.Pn)];
        Assert.NotEmpty(early);
        bool earlyAcknowledged = false;
        foreach ((bool fromClient, QuicPath _, int _, QuicWire.Packet packet) in packets)
        {
            foreach (QuicModel.Frame ack in packet.Frames.Where(f => f.Type is 0x02 or 0x03))
            {
                SortedSet<ulong> named = AcknowledgedBy(ack);
                Assert.All(named, n => Assert.Contains((!fromClient, SpaceOf(packet), n), sent));
                if (!fromClient && SpaceOf(packet) == 2 && named.Overlaps(early))
                {
                    Assert.Equal(3, packet.Header.Type);
                    earlyAcknowledged = true;
                }
            }
        }

        Assert.True(earlyAcknowledged, link.Describe());
    }
}
