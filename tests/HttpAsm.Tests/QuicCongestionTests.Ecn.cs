// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// ECN (M4 step 5b; RFC 9000 13.4 and its appendix A.4, RFC 9002 B.7): the marks that come counted per space and reported in
/// ACK_ECN frames whatever we mark ourselves, a CE mark acknowledged at once; each path's first ten packets marked ECT(0),
/// then none until an ACK frame's counts validate a marked packet - marking goes on - or fail to - marking ends on the path;
/// counts judged only by an ACK frame that moves the largest acknowledged; a CE count grown a congestion event; and every
/// packet of the test lost the end of marking too. The network's marks are the link's (<see cref="QuicLink.EcnTamper"/>) or
/// a forged datagram's own.
/// </summary>
public sealed unsafe partial class QuicCongestionTests
{
    /// <summary>The ECN counts of an ACK frame the client sent in the datagrams given (the last one carrying counts).</summary>
    /// <param name="link">The link.</param>
    /// <param name="datagrams">The client's datagrams.</param>
    /// <returns>ECT(0), ECT(1), CE.</returns>
    private static (ulong Ect0, ulong Ect1, ulong Ce) Reported(QuicLink link, IEnumerable<byte[]> datagrams)
    {
        QuicModel.Frame ack = Opened(link, datagrams).SelectMany(p => p.Frames).Last(f => f.Type == 0x03);
        return (ack.Ecn[0], ack.Ecn[1], ack.Ecn[2]);
    }

    /// <summary>
    /// An endpoint reports the marks it receives even when it marks nothing itself (RFC 9000 13.4.1-2), and one whose marks
    /// a path clears disables ECN (13.4.2.2-1): the network clears the client's marks from the start. The server's counts of
    /// the client's packets stay at zero, so its acknowledgments of them - plain ACK frames - fail the client's validation:
    /// the client marks no more. The server's marks arrive: the client counts them and the server, its packets validated by
    /// the client's ACK_ECN frames, keeps marking. Three more marked datagrams of the server's data raise the client's
    /// Application space count by three, and the client's acknowledgment - unmarked - is an ACK_ECN frame reporting exactly
    /// those counts.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.4.1-2", "RFC9000-13.4.2.2-1")]
    public void ReportsTheMarksItReceivesWithoutMarkingItself()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world, ecn: (fromClient, mark) => fromClient ? QuicCc.NotEct : mark);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client, s = link.Server!;
            Assert.Equal((QuicCc.Failed, QuicCc.Capable), (QuicCc.EcnState(c), QuicCc.EcnState(s)));
            Assert.Equal((0UL, 0UL, 0UL), QuicCc.Received(s, QuicLoss.Application));
            (ulong ect0, ulong ect1, ulong ce) = QuicCc.Received(c, QuicLoss.Application);
            Assert.True(ect0 > 0);
            Assert.Equal((0UL, 0UL), (ect1, ce));

            long stream = s.OpenStream();
            Assert.Equal(0, s.Write((ulong)stream, new byte[3000]));
            List<byte[]> data = s.Send(link.Now);
            Assert.Equal(3, data.Count);
            Assert.Equal(QuicCc.Ect0, s.LastBurst.Ecn);
            foreach (byte[] d in data)
            {
                link.Cross(false, d, s.LastPath, s.LastBurst.Ecn);
            }

            Assert.Equal((ect0 + 3, 0UL, 0UL), QuicCc.Received(c, QuicLoss.Application));
            List<byte[]> answer = c.Send(link.Now + link.Delay);
            Assert.NotEmpty(answer);
            Assert.Equal(QuicCc.NotEct, c.LastBurst.Ecn);
            Assert.Equal((ect0 + 3, 0UL, 0UL), Reported(link, answer));
        }
    }

    /// <summary>
    /// A packet marked CE is acknowledged at once (RFC 9000 13.2.1-9): the forged server's first packet comes after a gap
    /// in its numbers, so it is acknowledged at once anyway; the next, an ack-eliciting packet in order marked ECT(0), waits
    /// for our max_ack_delay - nothing goes - and is counted; at that deadline its acknowledgment goes. The one after it,
    /// in order too but marked CE, is acknowledged in the same call that took it, its ACK_ECN frame's CE count one higher.
    /// A CE mark on a packet that elicits nothing (PADDING alone) is counted and asks for no acknowledgment of its own.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.2.1-9")]
    public void AcknowledgesACongestionMarkAtOnce()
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
            Assert.NotEmpty(Drain(link));                                       // (after a gap: at once)
            (ulong ect0, ulong ect1, ulong ce) = QuicCc.Received(c, QuicLoss.Application);
            Forge(link, [0x01], QuicCc.Ect0);
            Assert.Equal((ect0 + 1, ect1, ce), QuicCc.Received(c, QuicLoss.Application));
            Assert.Empty(Drain(link));
            link.Now = c.Deadline();
            c.Expire(link.Now);
            Assert.Equal((ect0 + 1, ect1, ce), Reported(link, Drain(link)));
            Forge(link, [0x01], QuicCc.Ce);
            Assert.Equal((ect0 + 1, ect1, ce + 1), Reported(link, Drain(link)));
            Forge(link, [0x00], QuicCc.Ce);
            Assert.Equal((ect0 + 1, ect1, ce + 2), QuicCc.Received(c, QuicLoss.Application));
            Assert.Empty(Drain(link));
        }
    }

    /// <summary>
    /// Once validated, an endpoint goes on marking (RFC 9000 13.4.2.2-3#1's MAY, taken): over a path that carries marks both
    /// ways each side's test passes during the handshake, and the client's data afterwards goes marked ECT(0) - the burst's
    /// mark, each packet recorded QR_ECT0 and counted in its space - past the test's first ten packets.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.4.2.2-3#1")]
    public void KeepsMarkingOnceValidated()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal((QuicCc.Capable, QuicCc.Capable), (QuicCc.EcnState(c), QuicCc.EcnState(link.Server!)));
            ulong before = QuicCc.Marked(c, QuicLoss.Application);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[12_000]));
            QuicCc.SetTokens(c, Plenty, link.Now);
            List<byte[]> data = c.Send(link.Now);
            Assert.Equal(10, data.Count);
            Assert.Equal(QuicCc.Ect0, c.LastBurst.Ecn);
            Assert.Equal(before + 10, QuicCc.Marked(c, QuicLoss.Application));
            Assert.True(QuicCc.Marked(c, QuicLoss.Initial) + QuicCc.Marked(c, QuicLoss.Handshake) + QuicCc.Marked(c, QuicLoss.Application) > 10);
            foreach (ulong pn in Opened(link, data).Select(p => p.Pn))
            {
                Assert.NotEqual(0, QuicLoss.Record(c, QuicLoss.Application, pn)!.Value.Flags & QuicLoss.Ect0);
            }
        }
    }

    /// <summary>
    /// A path that later clears the marks fails validation, and the endpoint disables ECN (RFC 9000 13.4.2.2-3#2): validated
    /// during the handshake, the client's marks are cleared from then on (a route changed); its marked data arrives
    /// unmarked, the server's ACK_ECN counts do not grow by the marked packets they newly acknowledge, and the client marks
    /// nothing more.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.4.2.2-3#2")]
    public void DisablesEcnWhenValidationLaterFails()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(QuicCc.Capable, QuicCc.EcnState(c));
            link.EcnTamper = (fromClient, mark) => fromClient ? QuicCc.NotEct : mark;
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[3000]));
            link.Run();
            Assert.Equal(QuicCc.Failed, QuicCc.EcnState(c));
            Assert.Equal(0, c.Write(0, new byte[100]));
            Assert.NotEmpty(c.Send(link.Now));
            Assert.Equal(QuicCc.NotEct, c.LastBurst.Ecn);
        }
    }

    /// <summary>
    /// An ACK frame that does not move the largest acknowledged fails no validation (RFC 9000 13.4.2.1-5: its counts may be
    /// out of date, an ACK reordered on the way): four marked packets; an ACK_ECN frame for the second, its ECT(0) count one
    /// higher, validates; a plain ACK frame newly acknowledging the first - a marked packet, and no counts - leaves the
    /// largest where it was: ECN stays capable, nothing judged. A plain ACK frame that also acknowledges the third moves the
    /// largest, and the marked packet it newly acknowledges without counts fails the validation. Once failed, ECN stays so
    /// on the path (13.4.2.2-2's MAY, revalidation, not taken): counts that would validate the fourth change nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.4.2.1-5")]
    public void JudgesOnlyAcknowledgmentsThatMoveTheLargest()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[4000]));
            List<ulong> m = Carrying(link, Unpaced(link), 0);
            Assert.Equal(4, m.Count);
            Forge(link, Ack([m[1]], (ect0 + 1, 0, ce)));
            Assert.Equal((QuicCc.Capable, (ect0 + 1, 0UL, ce)), (QuicCc.EcnState(c), QuicCc.Validated(c, QuicLoss.Application)));
            Forge(link, Ack(m[0], m[1]));
            Assert.Equal(QuicCc.Capable, QuicCc.EcnState(c));
            Forge(link, Ack(m[0], m[1], m[2]));
            Assert.Equal(QuicCc.Failed, QuicCc.EcnState(c));
            Forge(link, Ack([m[0], m[1], m[2], m[3]], (ect0 + 4, 0, ce)));
            Assert.Equal((QuicCc.Failed, (ect0 + 1, 0UL, ce)), (QuicCc.EcnState(c), QuicCc.Validated(c, QuicLoss.Application)));
        }
    }

    /// <summary>
    /// The counts that fail a validation (RFC 9000 13.4.2.1; 13.4.2.2-1: ECN disabled then), each from a capable client with
    /// four marked packets in flight and the counts the server last validated as the baseline, the first two acknowledged
    /// by one ACK frame: a plain ACK frame (marked packets newly acknowledged, no counts); an ECT(1) count, which we never
    /// mark; an ECT(0) count below the baseline (counts only grow); a CE count below the last one validated (after a valid
    /// frame that raised it; ECT(0) grown by three, so the sum of the growths alone would pass); an ECT(0) count past the
    /// packets we marked; ECT(0) and CE grown by less than the two marked
    /// packets acknowledged. And two that pass: ECT(0) grown by two, and ECT(0) and CE by one each - the counts kept, ECN
    /// still capable, the next burst marked.
    /// </summary>
    /// <param name="counts">Which counts the frame carries.</param>
    /// <param name="passes">Whether the validation passes.</param>
    [Theory]
    [InlineData("plain", false)]
    [InlineData("ect1", false)]
    [InlineData("ect0 down", false)]
    [InlineData("ce down", false)]
    [InlineData("past marked", false)]
    [InlineData("too few", false)]
    [InlineData("ect0", true)]
    [InlineData("ect0 and ce", true)]
    [Requirement("RFC9000-13.4.2.2-1")]
    public void FailsTheValidationOfCountsThatCannotBe(string counts, bool passes)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            Assert.True(ect0 > 0);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[4000]));
            List<ulong> m = Carrying(link, Unpaced(link), 0);
            Assert.Equal(4, m.Count);
            ulong marked = QuicCc.Marked(c, QuicLoss.Application);
            if (counts == "ce down")
            {
                Forge(link, Ack([m[0]], (ect0, 0, ce + 1)));                // valid: CE grew by the one marked packet
                Assert.Equal((QuicCc.Capable, (ect0, 0UL, ce + 1)), (QuicCc.EcnState(c), QuicCc.Validated(c, QuicLoss.Application)));
            }

            byte[] frame = counts switch
            {
                "plain" => Ack(m[0], m[1]),
                "ect1" => Ack([m[0], m[1]], (ect0 + 2, 1, ce)),
                "ect0 down" => Ack([m[0], m[1]], (ect0 - 1, 0, ce + 3)),
                "ce down" => Ack([m[0], m[1]], (ect0 + 3, 0, ce)),          // (ECT(0) +3, CE -1: the growth alone passes)
                "past marked" => Ack([m[0], m[1]], (marked + 1, 0, ce)),
                "too few" => Ack([m[0], m[1]], (ect0 + 1, 0, ce)),
                "ect0" => Ack([m[0], m[1]], (ect0 + 2, 0, ce)),
                _ => Ack([m[0], m[1]], (ect0 + 1, 0, ce + 1)),
            };
            Forge(link, frame);
            Assert.Equal(passes ? QuicCc.Capable : QuicCc.Failed, QuicCc.EcnState(c));
            if (passes)
            {
                Assert.Equal(counts == "ect0" ? (ect0 + 2, 0UL, ce) : (ect0 + 1, 0UL, ce + 1), QuicCc.Validated(c, QuicLoss.Application));
            }

            Assert.Equal(0, c.Write(0, new byte[100]));
            QuicCc.SetTokens(c, Plenty, link.Now);
            Assert.NotEmpty(c.Send(link.Now));                              // (one call: LastBurst is its burst)
            Assert.Equal(passes ? QuicCc.Ect0 : QuicCc.NotEct, c.LastBurst.Ecn);
        }
    }

    /// <summary>
    /// A CE count the peer reports grown is a congestion event (RFC 9002 7.3.1-3: "or when the ECN-CE count reported by its
    /// peer increases"; B.7), at the largest acknowledged packet's send time, so once a recovery period: ten marked packets;
    /// an ACK_ECN frame for the first two with CE one higher - the window halved, a period begun. The one datagram the period
    /// lets past the window goes in the same microsecond, which still belongs to the period (B.6's InCongestionRecovery:
    /// sent at or before its start); an ACK_ECN frame for it and two more with CE grown again changes nothing. The rest
    /// acknowledged (CE unchanged), five datagrams go a millisecond later - after the period began - and the first one's
    /// acknowledgment with CE grown starts another period.
    /// (M4 step 12a) RFC 9000 19.3-1#2: the ECN section's counts manage the congestion state.
    /// </summary>
    [Fact]
    [Requirement("RFC9002-7.3.1-3")]
    [Requirement("RFC9000-19.3-1#2")]
    public void TakesAGrownCongestionCountForACongestionEvent()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[40_000]));
            List<ulong> m = Carrying(link, Unpaced(link), 0);
            Assert.Equal(10, m.Count);
            link.Now += 10_000;
            ulong start = link.Now;
            Forge(link, Ack([m[0], m[1]], (ect0 + 1, 0, ce + 1)));
            Assert.Equal((Initial / 2, Initial / 2, start), State(c));
            ulong atStart = Assert.Single(Carrying(link, Unpaced(link), 0));    // (sent in the period's first microsecond)

            link.Now += 1_000;
            Forge(link, Ack([m[0], m[1], m[2], m[3], atStart], (ect0 + 2, 0, ce + 3)));
            Assert.Equal((Initial / 2, Initial / 2, start), State(c));
            Assert.Equal(QuicCc.Capable, QuicCc.EcnState(c));
            Forge(link, Ack([.. m, atStart], (ect0 + 8, 0, ce + 3)));
            Assert.Equal((Initial / 2, Initial / 2, start), State(c));
            Assert.Equal(0UL, QuicLoss.BytesInFlight(c));

            link.Now += 1_000;
            List<ulong> later = Carrying(link, Unpaced(link), 0);
            Assert.Equal(5, later.Count);
            link.Now += 1_000;
            Forge(link, Ack([.. m, atStart, later[0]], (ect0 + 8, 0, ce + 4)));
            Assert.Equal((Initial / 4, Initial / 4, link.Now), State(c));
        }
    }

    /// <summary>
    /// A path whose every test packet is lost stops marking (RFC 9000 13.4.2: "If all packets marked with non-zero ECN
    /// codepoints are subsequently lost, it can disable marking on the assumption that the marking caused the loss"): the
    /// client moves to another address, which starts the controller and ECN's test again (13.4.2: each new path) - its
    /// first burst there marked whole (the tenth packet ends the test, the burst's tail keeps its mark and counts), the next
    /// unmarked until a validation. An acknowledgment of the unmarked burst alone declares every marked packet lost: ECN
    /// fails ("all lost"). One of the first unmarked packet alone declares all but the last two lost: the test goes on
    /// ("some lost") - and so it does when that acknowledgment is an ACK_ECN frame whose counts have not grown, since it
    /// newly acknowledges no marked packet ("unmarked counted"). When the acknowledgment of the unmarked burst also carries
    /// counts that validate one of the marked packets, ECN is capable and the others' loss changes nothing ("validated").
    /// </summary>
    /// <param name="mode">What the server's acknowledgment says.</param>
    [Theory]
    [InlineData("all lost")]
    [InlineData("some lost")]
    [InlineData("unmarked counted")]
    [InlineData("validated")]
    public void StopsMarkingWhenEveryTestPacketIsLost(string mode)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            c.Expire(link.Now);
            Assert.Equal((QuicCc.Testing, (0u, 0u)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[14_000]));
            QuicCc.Unhold(c, link.Now);
            List<byte[]> first = c.Send(link.Now);
            Assert.True(first.Count > 10, $"{first.Count}");
            Assert.Equal(QuicCc.Ect0, c.LastBurst.Ecn);
            Assert.Equal((QuicCc.Unknown, ((uint)first.Count, 0u)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
            List<ulong> marked = [.. Opened(link, first).Select(p => p.Pn)];

            Assert.Equal(0, c.Write(0, new byte[3600]));
            QuicCc.Unhold(c, link.Now);
            List<byte[]> second = c.Send(link.Now);
            Assert.Equal(QuicCc.NotEct, c.LastBurst.Ecn);
            List<ulong> unmarked = [.. Opened(link, second).Select(p => p.Pn)];
            Assert.True(unmarked.Count >= 3);

            link.Now += 10_000;
            uint n = (uint)first.Count;
            switch (mode)
            {
                case "all lost":
                    Forge(link, Ack([.. unmarked]));
                    Assert.Equal((QuicCc.Failed, (n, n)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
                    break;
                case "some lost":
                    Forge(link, Ack(unmarked[0]));
                    Assert.Equal((QuicCc.Unknown, (n, n - 2)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
                    break;
                case "unmarked counted":
                    Forge(link, Ack([unmarked[0]], (ect0, 0, ce)));
                    Assert.Equal((QuicCc.Unknown, (n, n - 2)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
                    break;
                default:
                    Forge(link, Ack([marked[^1], .. unmarked], (ect0 + 1, 0, ce)));
                    Assert.Equal(QuicCc.Capable, QuicCc.EcnState(c));
                    break;
            }
        }
    }

    /// <summary>
    /// The datagram's mark is counted from the first datagram on - a server's accept counts the client's first datagram
    /// (marked CE here by the network), so its first acknowledgment, in an Initial packet, is an ACK_ECN frame whose CE count
    /// holds it (RFC 9000 13.4.1: the counts the client's validation will read). And a packet held for its keys counts the
    /// mark of the datagram it came in, not of the one that brought the keys (quic_recv.asm keeps the mark beside the held
    /// octets): a forged server's 1-RTT PING marked CE reaches the client before its flight, marked ECT(0), which brings
    /// the 1-RTT keys and carries a second 1-RTT PING after its Handshake packet - the client's Application space then
    /// counts one CE (the held packet's own mark) and one ECT(0) (the second's: its datagram's mark, back once the held
    /// packet was taken).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-13.4.1-2")]
    public void CountsEachPacketWithItsOwnDatagramsMark()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using (QuicSide server = QuicPaths.Side(world, true))
        using (QuicSide client = QuicPaths.Side(world, false))
        using (var link = new QuicLink(client, server) { EcnTamper = (fromClient, mark) => fromClient ? QuicCc.Ce : mark })
        {
            foreach (byte[] d in link.Client.Send(link.Now))
            {
                link.Cross(true, d, link.Client.LastPath, link.Client.LastBurst.Ecn);
            }

            QuicEndpoint s = link.Server!;
            (ulong ect0, ulong ect1, ulong ce) = QuicCc.Received(s, QuicLoss.Initial);
            Assert.True(ce >= 1);
            Assert.Equal((0UL, 0UL), (ect0, ect1));
            List<byte[]> answer = s.Send(link.Now + link.Delay);
            link.Capture();
            var track = new QuicWire.Track();
            QuicModel.Frame ack = QuicWire.Read(answer[0], false, link, link.InitialIds, 8, track)
                .Where(p => p.Header.Type == 0).SelectMany(p => p.Frames).Single(f => f.Type is 0x02 or 0x03);
            Assert.Equal((0x03UL, 0UL, 0UL, ce), (ack.Type, ack.Ecn[0], ack.Ecn[1], ack.Ecn[2]));
        }

        using var side = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(side, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var forgedServer = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x01, TlsQuic.Varint(30_000)), (0x04, TlsQuic.Varint(1 << 20))));
        byte[] answerFlight = forgedServer.Answer(flight, odcid, endpoint.Scid);
        (byte[] app, int appSuite) = forgedServer.ApplicationSecret();
        endpoint.Receive(QuicWire.Short(QuicApi.V1, endpoint.Scid, 0, [0x01, .. new byte[31]], appSuite, app), 1_029_000, ecn: QuicCc.Ce);
        Assert.Equal((0UL, 0UL, 0UL), QuicCc.Received(endpoint, QuicLoss.Application));
        endpoint.Receive([.. answerFlight, .. QuicWire.Short(QuicApi.V1, endpoint.Scid, 1, [0x01, .. new byte[31]], appSuite, app)],
            1_030_000, ecn: QuicCc.Ect0);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        Assert.Equal((1UL, 0UL, 1UL), QuicCc.Received(endpoint, QuicLoss.Application));
        Assert.Equal((1UL, 0UL, 0UL), QuicCc.Received(endpoint, QuicLoss.Handshake));
    }

    /// <summary>
    /// A path's ECN test marks its first ten packets (RFC 9000 13.4.2: "the first ten outgoing packets"), counted one by one:
    /// after the client moves to another address (a new path, the test from its start), twelve sends of one datagram each -
    /// the first ten marked ECT(0), the tenth ending the test, the eleventh and twelfth unmarked while no validation came.
    /// </summary>
    [Fact]
    public void MarksTheFirstTenPacketsOfAPath()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            c.Expire(link.Now);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[20_000]));
            QuicCc.Unhold(c, link.Now);
            List<uint> marks = [];
            for (int i = 0; i < 12; i++)
            {
                Assert.Single(c.Send(link.Now, (int)Mds));
                marks.Add(c.LastBurst.Ecn);
                Assert.Equal(i < 9 ? QuicCc.Testing : QuicCc.Unknown, QuicCc.EcnState(c));
            }

            Assert.Equal([.. Enumerable.Repeat(QuicCc.Ect0, 10), QuicCc.NotEct, QuicCc.NotEct], marks);
            Assert.Equal((10u, 0u), QuicCc.EcnTest(c));
        }
    }

    /// <summary>
    /// The test's packets lost while it still marks fail nothing yet (ha_quic_ecn_lost: every marked packet lost fails it only
    /// once the marking is over - more may come): after a move, four marked packets of data, then - 50 ms on - a challenge on
    /// another path, unmarked; the server's ACK_ECN frame acknowledges the challenge alone 1 ms later, its counts unchanged
    /// (no marked packet newly acknowledged: nothing to validate), and its sample - the new path's first, 1 ms - declares the
    /// four lost by time. Four marked, four lost, the test still running: ECN still testing.
    /// </summary>
    [Fact]
    public void FailsNothingWhileTheTestStillMarks()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong _, ulong ce) = QuicCc.Validated(c, QuicLoss.Application);
            Assert.Equal(0, c.Migrate(QuicPaths.Path(QuicPaths.ClientElsewhere, QuicPaths.ServerAddress), link.Now));
            c.Expire(link.Now);
            Assert.Equal(0, c.OpenStream());
            Assert.Equal(0, c.Write(0, new byte[3500]));
            QuicCc.Unhold(c, link.Now);
            List<byte[]> data = c.Send(link.Now);
            Assert.Equal(QuicCc.Ect0, c.LastBurst.Ecn);
            uint n = (uint)data.Count;
            Assert.InRange(n, 3u, 9u);
            Assert.Equal((QuicCc.Testing, (n, 0u)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));

            link.Now += 50_000;
            QuicPath other = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
            Assert.Equal(0, c.Probe(other, link.Now));
            Assert.Single(c.Send(link.Now));
            Assert.True(QuicPaths.Same(c.LastPath.Local, other.Local));
            Assert.Equal(QuicCc.NotEct, c.LastBurst.Ecn);
            ulong challenge = QuicPaths.NextPn(c) - 1;
            link.Now += 1_000;
            Forge(link, Ack([challenge], (ect0, 0, ce)));
            Assert.Equal((QuicCc.Testing, (n, n)), (QuicCc.EcnState(c), QuicCc.EcnTest(c)));
        }
    }

    /// <summary>
    /// The counts an ACK_ECN frame carries take as many octets as their values need (RFC 9000 16: variable-length integers):
    /// 64 more packets marked ECT(0) take the client's Application space count past 63 - a two-octet integer -, 16,384
    /// more past 16,383 - four octets -, and its acknowledgment reports the count exactly, the ranges' room cut by the
    /// counts' octets.
    /// </summary>
    /// <param name="more">The marked packets forged.</param>
    /// <param name="octets">The octets the ECT(0) count then takes.</param>
    [Theory]
    [InlineData(64, 2)]
    [InlineData(16_384, 4)]
    [Requirement("RFC9000-13.4.1-2")]
    public void ReportsCountsOfEveryLength(int more, int octets)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (QuicLink link, QuicSide server, QuicSide client) = Connected(world);
        using (server)
        using (client)
        using (link)
        {
            QuicEndpoint c = link.Client;
            (ulong ect0, ulong ect1, ulong ce) = QuicCc.Received(c, QuicLoss.Application);
            for (int i = 0; i < more; i++)
            {
                Forge(link, [0x01], QuicCc.Ect0);
            }

            ulong count = ect0 + (ulong)more;
            Assert.Equal(octets, count > 16_383 ? 4 : count > 63 ? 2 : 1);
            Assert.Equal((count, ect1, ce), Reported(link, Drain(link)));
        }
    }

    /// <summary>
    /// Marks are the active path's alone: a DPLPMTUD probe goes unmarked (its loss must tell of its size, nothing else) and
    /// so does a burst on another path (its ECN is that path's to test, after a move): on a link of a 1,500-octet MTU,
    /// carrying every datagram whole, each side's probe of 1,472 octets went with no mark while the handshake's datagrams
    /// went marked; and a client probing another address sends its challenge there unmarked while its data on the active path
    /// goes marked ECT(0).
    /// </summary>
    [Fact]
    public void MarksTheActivePathsDataAlone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, mtu: 1500);
        using QuicSide client = QuicPaths.Side(world, false, mtu: 1500);
        int size = 0;
        List<(bool FromClient, int Size, uint Mark)> marks = [];
        using var link = new QuicLink(client, server)
        {
            Tamper = (fromClient, d) =>
            {
                size = d.Length;
                return d;
            },
        };
        link.EcnTamper = (fromClient, mark) =>
        {
            marks.Add((fromClient, size, mark));
            return mark;
        };
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        foreach (bool fromClient in new[] { true, false })
        {
            Assert.Equal(QuicCc.NotEct, Assert.Single(marks, x => x.FromClient == fromClient && x.Size == 1472).Mark);
            Assert.Contains(marks, x => x.FromClient == fromClient && x.Mark == QuicCc.Ect0);
        }

        QuicEndpoint c = link.Client;
        QuicPath other = QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress);
        Assert.Equal(0, c.Probe(other, link.Now));
        Assert.Equal(0, c.OpenStream());
        Assert.Equal(0, c.Write(0, new byte[100]));
        List<(bool Other, uint Mark)> bursts = [];
        for (int i = 0; i < 8; i++)
        {
            if (c.Send(link.Now).Count == 0)
            {
                break;
            }

            bursts.Add((QuicPaths.Same(c.LastPath.Local, other.Local), c.LastBurst.Ecn));
        }

        Assert.Contains((true, QuicCc.NotEct), bursts);
        Assert.Contains((false, QuicCc.Ect0), bursts);
        Assert.DoesNotContain((true, QuicCc.Ect0), bursts);
    }
}
