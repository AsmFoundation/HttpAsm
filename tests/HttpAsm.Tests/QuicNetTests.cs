// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// The library's QUIC over the deterministic network simulator (M4 step 5e, <see cref="QuicNet"/>): transfers whole and
/// intact - every octet checked against the pattern it was written from, in order - over each thing a path can do to a
/// datagram (a bottleneck and its queue, independent and burst losses, reordering, duplication, corruption, a NAT
/// rebinding, an MTU that drops), both directions, under each controller; the counts recovery keeps exact at the end
/// (<see cref="QuicLoss.AssertCounts"/>). A case is a fixed point: its seed makes every draw, and the same seed runs the
/// same to the event.
/// </summary>
public sealed unsafe class QuicNetTests
{
    /// <summary>A megabit per second.</summary>
    private const ulong Mbps = 1_000_000;

    /// <summary>A link of 10 Mbit/s, 20 ms one way, a queue of 50,000 octets (two bandwidth-delay products of the 40 ms
    /// round trip), with the impairments given.</summary>
    /// <param name="loss">Its independent loss.</param>
    /// <returns>The link.</returns>
    private static QuicNetLink Link(double loss = 0) => new() { Rate = 10 * Mbps, Buffer = 50_000, Delay = 20_000, Loss = loss };

    /// <summary>Runs a network until every flow settled (two minutes of network time at most) and checks each flow: done,
    /// no failure, recovery's counts exact on both sides.</summary>
    /// <param name="net">The network, its flows added.</param>
    private static void Settle(QuicNet net)
    {
        Assert.True(net.Run(horizon: 120_000_000), net.Describe());
        foreach (QuicNetFlow f in net.Flows)
        {
            Assert.True(f.Done && f.Failure is null, net.Describe());
            QuicLoss.AssertCounts(f.Server!);
            QuicLoss.AssertCounts(f.Client!);
        }
    }

    /// <summary>
    /// A clean bottleneck: 4 MiB downloaded over 10 Mbit/s with a 40 ms round trip, under each controller with its own slow
    /// start - every octet arrives, in order, the FIN after the last; the time it took is within a second of what the link's
    /// rate alone allows (the handshake, slow start, the headers); the queue was used, never past its room.
    /// </summary>
    /// <param name="cc">config.cc.</param>
    [Theory]
    [InlineData(QuicCc.NewReno)]
    [InlineData(QuicCc.Cubic)]
    public void CarriesATransferWholeOverABottleneck(uint cc)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicNetLink down = Link();
        using var net = new QuicNet(1, down, Link());
        QuicNetFlow f = net.Add(world, new QuicNetWork(4 << 20), server: c => c->Cc = cc);
        Settle(net);
        double ideal = (4 << 20) * 8.0 / (10 * Mbps) * 1e6;
        Assert.InRange(f.DoneAt - f.StartedAt, (ulong)ideal, (ulong)ideal + 1_000_000UL);
        Assert.True(down.MaxQueued > 0 && down.MaxQueued <= 50_000, net.Describe());
    }

    /// <summary>
    /// Each impairment a path can bring, both ways at once, on a download and an upload under each controller: independent
    /// losses (2%), burst losses (a Gilbert-Elliott chain: one datagram in 200 enters a burst that loses half of what it
    /// meets and lasts three datagrams on average), reordering (5% held back 15 ms - past the packet threshold), duplication
    /// (5%) and corruption (2%: one bit flipped - the AEAD refuses the packet, or the header no longer parses). 2 MiB arrive
    /// whole and in order every time; the link counted the impairment it made (each case shows it happened).
    /// </summary>
    /// <param name="impairment">The case.</param>
    /// <param name="upload">The client sends.</param>
    /// <param name="cc">config.cc (the sender's controller; the other side runs it too).</param>
    [Theory]
    [InlineData("loss", false, QuicCc.NewReno)]
    [InlineData("loss", true, QuicCc.Cubic)]
    [InlineData("bursts", false, QuicCc.Cubic)]
    [InlineData("bursts", true, QuicCc.NewReno)]
    [InlineData("reordering", false, QuicCc.NewReno)]
    [InlineData("reordering", true, QuicCc.Cubic)]
    [InlineData("duplication", false, QuicCc.Cubic)]
    [InlineData("duplication", true, QuicCc.NewReno)]
    [InlineData("corruption", false, QuicCc.NewReno)]
    [InlineData("corruption", true, QuicCc.Cubic)]
    public void CarriesATransferWholeThroughEachImpairment(string impairment, bool upload, uint cc)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicNetLink Impaired() => impairment switch
        {
            "loss" => new QuicNetLink { Rate = 10 * Mbps, Buffer = 50_000, Delay = 20_000, Loss = 0.02 },
            "bursts" => new QuicNetLink { Rate = 10 * Mbps, Buffer = 50_000, Delay = 20_000, BurstEnter = 0.005, BurstLeave = 0.33, BurstLoss = 0.5 },
            "reordering" => new QuicNetLink { Rate = 10 * Mbps, Buffer = 50_000, Delay = 20_000, Reorder = 0.05, ReorderDelay = 15_000 },
            "duplication" => new QuicNetLink { Rate = 10 * Mbps, Buffer = 50_000, Delay = 20_000, Duplicate = 0.05 },
            _ => new QuicNetLink { Rate = 10 * Mbps, Buffer = 50_000, Delay = 20_000, Corrupt = 0.02 },
        };
        QuicNetLink down = Impaired();
        QuicNetLink up = Impaired();
        using var net = new QuicNet(7, down, up);
        net.Add(world, new QuicNetWork(2 << 20, Upload: upload), server: c => c->Cc = cc, client: c => c->Cc = cc);
        Settle(net);
        long made = impairment switch
        {
            "loss" or "bursts" => down.WireDrops + up.WireDrops,
            "reordering" => down.Reordered + up.Reordered,
            "duplication" => down.Duplicated + up.Duplicated,
            _ => down.Corrupted + up.Corrupted,
        };
        Assert.True(made > 10, net.Describe());
    }

    /// <summary>
    /// A NAT rebinding mid-transfer (RFC 9000 9.3: the client's address as the server sees it changes - its port - while the
    /// client knows nothing of it): the server follows the client to the new address after validating it, and the 4 MiB
    /// download goes on there, whole; the server's active path ends on the new address.
    /// </summary>
    /// <param name="cc">config.cc.</param>
    [Theory]
    [InlineData(QuicCc.NewReno)]
    [InlineData(QuicCc.Cubic)]
    public void FollowsAClientTheNatRebinds(uint cc)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var net = new QuicNet(3, Link(), Link());
        QuicNetFlow f = net.Add(world, new QuicNetWork(4 << 20), server: c => c->Cc = cc);
        HttpAsmAddress moved = QuicPaths.V4(192, 0, 2, 10, 61_000);
        net.At(QuicNet.Start + 1_500_000, () => f.SeenAs = moved);
        Settle(net);
        Assert.True(f.DoneAt > QuicNet.Start + 1_500_000, net.Describe());       // (the move came mid-transfer)
        QuicPath active = QuicPaths.SlotPath(f.Server!, QuicPaths.ActiveSlot(f.Server!));
        Assert.Equal((ushort)61_000, active.Remote.Port);
    }

    /// <summary>
    /// An MTU black hole (RFC 8899 4.3, RFC 9000 14.4): both sides search a 1,500-octet link MTU while the connection idles
    /// (DPLPMTUD's probes go only when nothing else does: the server waits 15 seconds before it writes) and settle on
    /// 1,472-octet datagrams; the download starts, and a second into it the path's MTU drops to 1,280 both ways - every
    /// datagram sized to the old one is lost without a word. The 8 MiB still arrive whole: the sender takes the losses of
    /// its full-sized datagrams for a black hole and comes down to BASE_PLPMTU (8899 4.6.2's "set to BASE_PLPMTU to avoid
    /// unnecessary packet loss when a black hole is encountered"); its PLPMTU ends at 1,280 or less.
    /// </summary>
    [Fact]
    public void SurvivesAnMtuBlackHole()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicNetLink down = Link();
        QuicNetLink up = Link();
        using var net = new QuicNet(5, down, up);
        QuicNetFlow f = net.Add(world, new QuicNetWork(8 << 20, Pause: 15_000_000), mtu: 1500);
        uint Plpmtu() => QuicPaths.Pmtu(f.Server!, QuicPaths.ActiveSlot(f.Server!)).Mtu;
        Assert.False(net.Run(() => f.Received > 0, 30_000_000) && Plpmtu() != 1472, net.Describe());
        Assert.Equal(1472u, Plpmtu());
        net.Run(() => net.Now >= QuicNet.Start + 17_000_000, 2_000_001);
        Assert.True(f.Received > 0 && !f.Done, net.Describe());
        down.Mtu = 1280;
        up.Mtu = 1280;
        Settle(net);
        Assert.True(down.MtuDrops > 0, net.Describe());
        Assert.InRange(Plpmtu(), 1200u, 1280u);
    }

    /// <summary>
    /// Two flows of the same controller on one bottleneck, the second starting a second after the first: both complete
    /// whole, and while both run, neither starves - each delivers at least a fifth of what the two deliver together over
    /// the stretch both are sending (the controllers converge toward fair shares; a fifth is the bound a test can hold every
    /// seed to).
    /// </summary>
    /// <param name="cc">config.cc.</param>
    [Theory]
    [InlineData(QuicCc.NewReno)]
    [InlineData(QuicCc.Cubic)]
    public void SharesABottleneckBetweenTwoFlows(uint cc)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var net = new QuicNet(11, Link(), Link());
        QuicNetFlow a = net.Add(world, new QuicNetWork(16 << 20), server: c => c->Cc = cc);
        QuicNetFlow b = net.Add(world, new QuicNetWork(16 << 20, Start: 1_000_000), server: c => c->Cc = cc);
        net.Run(() => net.Now >= QuicNet.Start + 4_000_000, 4_000_001);
        (ulong a0, ulong b0) = (a.Received, b.Received);
        net.Run(() => net.Now >= QuicNet.Start + 9_000_000, 5_000_001);
        (ulong da, ulong db) = (a.Received - a0, b.Received - b0);
        Assert.True(da * 5 >= da + db && db * 5 >= da + db, $"{da} and {db}\n{net.Describe()}");
        Settle(net);
    }

    /// <summary>
    /// A small flight through a lossy path (M4 step 5e: config.flight 16 on both sides - the Application ring of 16 records,
    /// the frame ring of 32 - against 2% loss each way): the rings wrap again and again, records released out of order by
    /// acknowledgments and losses alike, and 2 MiB still arrive whole, under each controller.
    /// </summary>
    /// <param name="cc">config.cc.</param>
    [Theory]
    [InlineData(QuicCc.NewReno)]
    [InlineData(QuicCc.Cubic)]
    public void CarriesATransferWholeThroughASmallFlight(uint cc)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var net = new QuicNet(13, Link(0.02), Link(0.02));
        QuicNetFlow f = net.Add(world, new QuicNetWork(2 << 20), server: c => c->Cc = cc, flight: 16);
        Settle(net);
        Assert.Equal((16u, 31u), (QuicLoss.SentCapacity(f.Server!, QuicLoss.Application), QuicLoss.FrameMask(f.Server!)));
    }

    /// <summary>
    /// Careful Resume over a bottleneck (M4 step 5d's RFC 9959, end to end on the simulator: 20 Mbit/s, an 80 ms round trip,
    /// a queue of one bandwidth-delay product): a server with HTTPASM_QUIC_CF_RESUME serves a client 16 MiB - its rounds'
    /// deliveries observed, its NEW_TOKEN tokens carrying the observation -; ten seconds after, the same client returns from
    /// the same address with the newest token, and its 2 MiB arrive sooner than a cold client's 2 MiB did over the same
    /// network alone (the jump skips most of slow start's round trips).
    /// </summary>
    [Fact]
    [Requirement("RFC9959-3.1-3.3.1#2")]
    public void ResumesAReturningClientOverABottleneck()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var claims = new ResumeClaims();
        QuicNetLink Path() => new() { Rate = 20 * Mbps, Buffer = 200_000, Delay = 40_000 };
        ulong ColdTwoMiB()
        {
            using var net = new QuicNet(17, Path(), Path());
            QuicNetFlow cold = net.Add(world, new QuicNetWork(2 << 20));
            Settle(net);
            return cold.DoneAt - cold.StartedAt;
        }

        ulong cold = ColdTwoMiB();
        using QuicSide server = QuicPaths.Side(world, true, flags: QuicApi.CfResume, more: c =>
        {
            c->ResumeClaims = claims.Filter;
            c->Params.InitialMaxData = 1UL << 30;
            c->Params.InitialMaxStreamDataUni = 1UL << 29;
            c->Reassembly = 1U << 24;
        });
        using var net = new QuicNet(17, Path(), Path());
        QuicNetFlow first = net.Add(world, new QuicNetWork(16 << 20), serverSide: server, host: 50);
        Assert.True(net.Run(() => first.Done, 120_000_000), net.Describe());
        Assert.Equal(47, OpenedLength(server, first.NewestToken!));
        QuicNetFlow back = net.Add(world, new QuicNetWork(2 << 20, Start: net.Now - QuicNet.Start + 10_000_000, Token: first.NewestToken),
            serverSide: server, host: 50);
        Assert.True(net.Run(() => back.Done, 120_000_000), net.Describe());
        Assert.Null(back.Failure);
        QuicLoss.AssertCounts(back.Server!);
        Assert.True(back.DoneAt - back.StartedAt < cold, $"returning {back.DoneAt - back.StartedAt} us, cold {cold} us\n{net.Describe()}");
    }

    /// <summary>The content length of a NEW_TOKEN token as its server opens it (13 plain, 47 with an observation), -1 when it
    /// does not open - bound to the simulator's host 192.0.2.50.</summary>
    /// <param name="server">The server's configuration (its token key).</param>
    /// <param name="token">The token.</param>
    /// <returns>The content's octets.</returns>
    private static long OpenedLength(QuicSide server, byte[] token)
    {
        byte[] address = [2, 0, 192, 0, 2, 50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        byte[] copy = [.. token];
        fixed (byte* ad = address, t = copy)
        {
            return Native.QuicTokenOpen(server.TokenKey, ad, (nuint)address.Length, t, (nuint)copy.Length);
        }
    }

    /// <summary>
    /// The simulator is deterministic: the same seed runs the same - to the datagram and the microsecond - in one process
    /// and the next (the network's draws and both sides' library draws all come from it), and another seed runs otherwise
    /// on a lossy link.
    /// </summary>
    [Fact]
    public void RunsTheSameForTheSameSeed()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        (ulong Done, long Offered, long Drops, ulong Octets) Once(int seed)
        {
            QuicNetLink down = Link(0.01);
            using var net = new QuicNet(seed, down, Link(0.01));
            QuicNetFlow f = net.Add(world, new QuicNetWork(2 << 20), server: c => c->Cc = QuicCc.Cubic);
            Settle(net);
            return (f.DoneAt, down.Offered, down.WireDrops, f.SenderOctets);
        }

        Assert.Equal(Once(21), Once(21));
        Assert.NotEqual(Once(21), Once(22));
    }
}
