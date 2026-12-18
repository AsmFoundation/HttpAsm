using System.Buffers.Binary;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// AF_XDP's frames (M4 step 11a; net/xdp_frame.asm, httpasm_xdp_frame_parse and httpasm_xdp_frame_build; docs/DESIGN.md,
/// M4 step 11): an Ethernet frame carrying a UDP datagram over IPv4 or IPv6, read with every length, address and
/// checksum checked, or its headers written with their checksums. Judged three ways. Against frames Linux's own UDP
/// stack built (data/xdp/kernel-frames.tsv): each read to the addresses, ports, ECN mark and payload it carries, and
/// built again to the same octets but for the two fields the kernel draws (IPv4's identification, IPv6's flow label).
/// Against a model written here from RFC 791, 768, 8200 and 1071: every payload length from 0 to 300 octets (so every
/// tail of the checksum's 32-octet steps), each ECN mark, random unicast addresses, the largest datagrams. And by its
/// refusals, one rule at a time: each malformed frame is otherwise sound - its checksums fixed after the change, so
/// only the rule under test can refuse it - beside the near misses the kernel takes. Every frame read sits against a
/// guard page (an octet read past it kills the run), a refusal leaves the view all zero, and a build writes nothing
/// outside its headers.
/// </summary>
public sealed unsafe class XdpFrameTests
{
    /// <summary>HTTPASM_XDP_IPV4_HEADERS: Ethernet 14, IPv4 20, UDP 8.</summary>
    private const int Ipv4Headers = 42;

    /// <summary>HTTPASM_XDP_IPV6_HEADERS: Ethernet 14, IPv6 40, UDP 8.</summary>
    private const int Ipv6Headers = 62;

    /// <summary>The sender's MAC in the made-up frames.</summary>
    private static readonly byte[] SenderMac = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x31];

    /// <summary>The receiver's MAC in the made-up frames.</summary>
    private static readonly byte[] ReceiverMac = [0x02, 0x00, 0x5e, 0x10, 0x20, 0x42];

    /// <summary>The kernel's frames, read once from data/xdp/kernel-frames.tsv.</summary>
    private static readonly Lazy<Dictionary<string, KernelFrame>> KernelFrames = new(LoadKernelFrames);

    /// <summary>A datagram's two ends as a sender names them: it goes from Local to Remote.</summary>
    /// <param name="Local">The sender's address.</param>
    /// <param name="LocalPort">The sender's port.</param>
    /// <param name="Remote">The receiver's address.</param>
    /// <param name="RemotePort">The receiver's port.</param>
    private readonly record struct Ends(IPAddress Local, ushort LocalPort, IPAddress Remote, ushort RemotePort);

    /// <summary>One line of kernel-frames.tsv.</summary>
    /// <param name="Name">The case's name.</param>
    /// <param name="Family">4 or 6.</param>
    /// <param name="SourcePort">The sender's port.</param>
    /// <param name="Ecn">The ECN codepoint the sender asked for.</param>
    /// <param name="PayloadLength">The payload's octets.</param>
    /// <param name="Seed">The payload's seed, or -1 (its last two octets solved so the checksum computes to 0).</param>
    /// <param name="Checksum">UDP's checksum as the kernel sent it.</param>
    /// <param name="Frame">The frame as captured.</param>
    private sealed record KernelFrame(string Name, int Family, ushort SourcePort, int Ecn, int PayloadLength, int Seed,
        ushort Checksum, byte[] Frame);

    /// <summary>The names of kernel-frames.tsv's cases, for the theories that take one each.</summary>
    /// <returns>Every case's name, in the file's order.</returns>
    public static TheoryData<string> KernelFrameNames()
    {
        var names = new TheoryData<string>();
        foreach (string name in KernelFrames.Value.Keys)
        {
            names.Add(name);
        }

        return names;
    }

    /// <summary>
    /// The ABI: httpasm_xdp_frame_view registered as struct id 97, 72 octets as the C# mirror lays them out (the MACs at
    /// 48 and 54, the ECN at 60, the payload's offset and length at 64 and 68); 11b's id follows it (98:
    /// XdpProgramTests.StatsMatchTheLibrary, which checks that 99 answers 0).
    /// </summary>
    [Fact]
    public void ViewMatchesTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(72u, Native.StructSize(97));
        Assert.Equal((uint)sizeof(XdpFrameView), Native.StructSize(97));
        Assert.NotEqual(0u, Native.StructSize(98));
        Assert.Equal(48, (int)Marshal.OffsetOf<XdpFrameView>(nameof(XdpFrameView.LocalMac)));
        Assert.Equal(54, (int)Marshal.OffsetOf<XdpFrameView>(nameof(XdpFrameView.RemoteMac)));
        Assert.Equal(60, (int)Marshal.OffsetOf<XdpFrameView>(nameof(XdpFrameView.Ecn)));
        Assert.Equal(64, (int)Marshal.OffsetOf<XdpFrameView>(nameof(XdpFrameView.Payload)));
        Assert.Equal(68, (int)Marshal.OffsetOf<XdpFrameView>(nameof(XdpFrameView.PayloadLength)));
    }

    /// <summary>
    /// Every frame the kernel built reads to what its sender sent: the family, the addresses (the receiver's as local,
    /// port 443; the sender's as remote, its port), scope 0, both MACs from the Ethernet header, the ECN codepoint the
    /// sender's socket asked for, the payload at 42 or 62 octets with its length and its octets - the IPv4 one sent
    /// without a checksum (0) and the two whose checksum computed to 0 (sent as 0xFFFF) among them, and the kernel's
    /// nonzero identifications and flow labels ignored.
    /// </summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(KernelFrameNames))]
    public void ReadsTheKernelsFrames(string name)
    {
        Platform.RequireLinuxX64();
        KernelFrame k = KernelFrames.Value[name];
        Assert.Equal(k.Checksum, BinaryPrimitives.ReadUInt16BigEndian(k.Frame.AsSpan(k.Family == 4 ? 40 : 60)));
        (int status, XdpFrameView view) = Parse(k.Frame);
        Assert.Equal(0, status);
        bool v4 = k.Family == 4;
        var sender = new Ends(IPAddress.Parse(v4 ? "10.99.0.2" : "fd99::2"), k.SourcePort,
            IPAddress.Parse(v4 ? "10.99.0.1" : "fd99::1"), 443);
        AssertView(view, sender, k.Frame.AsSpan(6, 6), k.Frame.AsSpan(0, 6), k.Ecn, v4 ? Ipv4Headers : Ipv6Headers,
            k.PayloadLength);
        byte[] payload = k.Frame.AsSpan(v4 ? Ipv4Headers : Ipv6Headers, k.PayloadLength).ToArray();
        int seeded = k.Seed < 0 ? k.PayloadLength - 2 : k.PayloadLength;
        Assert.Equal(Seeded(seeded, k.Seed < 0 ? 99 : k.Seed), payload[..seeded]);
    }

    /// <summary>
    /// Each frame the kernel built, built again from what it read - the same addresses, ports, MACs, ECN mark and
    /// payload, and over IPv6 the flow label the kernel drew (its own hash of the flow: the builder takes whatever
    /// label it is given) - is the kernel's frame octet for octet: every IPv6 frame whole, and every IPv4 one but for
    /// its identification (ours is 0, as RFC 6864 4.1 lets an atomic datagram have) with the header checksum that
    /// covers it. UDP's checksum is the kernel's own in every case (0xFFFF where it computed to 0), but the one the
    /// kernel was told not to compute, where ours is the model's.
    /// </summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(KernelFrameNames))]
    public void BuildsTheKernelsFramesAgain(string name)
    {
        Platform.RequireLinuxX64();
        KernelFrame k = KernelFrames.Value[name];
        bool v4 = k.Family == 4;
        int h = v4 ? Ipv4Headers : Ipv6Headers;
        var sender = new Ends(IPAddress.Parse(v4 ? "10.99.0.2" : "fd99::2"), k.SourcePort,
            IPAddress.Parse(v4 ? "10.99.0.1" : "fd99::1"), 443);
        uint flowLabel = v4 ? 0 : (uint)((k.Frame[15] & 0x0F) << 16 | k.Frame[16] << 8 | k.Frame[17]);
        Assert.True(v4 || flowLabel != 0, "the kernel's IPv6 frames carry its flow labels");
        byte[] built = Build(sender, k.Frame[6..12], k.Frame[0..6], k.Frame.AsSpan(h, k.PayloadLength), k.Ecn, flowLabel);
        byte[] expected = (byte[])k.Frame.Clone();
        if (v4)
        {
            expected[18] = 0;
            expected[19] = 0;
            expected[24] = 0;
            expected[25] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(expected.AsSpan(24), (ushort)~Sum(expected.AsSpan(14, 20)));
            if (k.Checksum == 0)
            {
                FixUdp(expected, keepZero: false);
            }
        }

        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(built));
    }

    /// <summary>
    /// (11a's third part) IPv6's flow label is the argument's low 20 bits (RFC 9000 9.7 asks a sender for one: the
    /// connection keys it per path) - 0, 1, a label in every nibble, the largest, and wider values cut to 20 bits -
    /// in the header's last four bits of its second octet and its next two, beside the ECN mark in the octet it
    /// shares; an IPv4 frame is the same whatever label it is given (it has no flow label). The frames read back,
    /// the label ignored by the parser as it should be.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    /// <param name="label">The flow label passed.</param>
    [Theory]
    [InlineData(6, 0u)]
    [InlineData(6, 1u)]
    [InlineData(6, 0x12345u)]
    [InlineData(6, 0xFFFFFu)]
    [InlineData(6, 0x100000u)]
    [InlineData(6, 0xFFFFFFFFu)]
    [InlineData(4, 0x12345u)]
    [InlineData(4, 0xFFFFFFFFu)]
    public void TakesTheFlowLabelsLowTwentyBits(int family, uint label)
    {
        Platform.RequireLinuxX64();
        var random = new Random((int)(label ^ (uint)family));
        Ends sender = RandomEnds(random, family);
        byte[] payload = RandomOctets(random, 61);
        for (int ecn = 0; ecn < 4; ecn++)
        {
            byte[] built = Build(sender, SenderMac, ReceiverMac, payload, ecn, label);
            Assert.Equal(Convert.ToHexString(Model(sender, SenderMac, ReceiverMac, payload, ecn, family == 6 ? label & 0xFFFFF : 0)),
                Convert.ToHexString(built));
            Assert.Equal(0, Parse(built).Status);
        }
    }

    /// <summary>
    /// At every payload length from 0 to 300 octets - every tail the checksum's 32-, 8-, 4-, 2- and 1-octet steps can
    /// leave, over IPv4's 28 octets of UDP-and-IP header and IPv6's 8 - with random unicast addresses, ports, MACs and
    /// payloads and each ECN mark in turn, a build writes the model's frame octet for octet, writes nothing past its
    /// headers (the payload and what follows it untouched), and reads back to its own path, swapped (the receiver's
    /// local is the sender's remote), its MACs swapped, its ECN mark, and its payload's place and length.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    public void BuildsAndReadsWhatTheModelDoesAtEveryLength(int family)
    {
        Platform.RequireLinuxX64();
        var random = new Random(1100 + family);
        for (int n = 0; n <= 300; n++)
        {
            Ends sender = RandomEnds(random, family);
            byte[] senderMac = RandomOctets(random, 6), receiverMac = RandomOctets(random, 6);
            byte[] payload = RandomOctets(random, n);
            int ecn = n & 3;
            byte[] built = Build(sender, senderMac, receiverMac, payload, ecn);
            Assert.True(Model(sender, senderMac, receiverMac, payload, ecn).AsSpan().SequenceEqual(built),
                $"IPv{family}, {n} octets: {Convert.ToHexString(built)}");
            (int status, XdpFrameView view) = Parse(built);
            Assert.Equal(0, status);
            AssertView(view, sender, senderMac, receiverMac, ecn, family == 4 ? Ipv4Headers : Ipv6Headers, n);
        }
    }

    /// <summary>
    /// The largest datagrams each IP header can say: 65,507 octets of payload over IPv4 (a total length of 65,535) and
    /// 65,527 over IPv6 (a payload length of 65,535) build to the model's frame and read back whole; one octet more
    /// is refused with -1 and nothing written.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    /// <param name="largest">The largest payload that family's header can say.</param>
    [Theory]
    [InlineData(4, 65507)]
    [InlineData(6, 65527)]
    public void BuildsTheLargestDatagramsAndNoLarger(int family, int largest)
    {
        Platform.RequireLinuxX64();
        var random = new Random(1200 + family);
        Ends sender = RandomEnds(random, family);
        byte[] payload = RandomOctets(random, largest);
        byte[] built = Build(sender, SenderMac, ReceiverMac, payload, 2);
        Assert.True(Model(sender, SenderMac, ReceiverMac, payload, 2).AsSpan().SequenceEqual(built));
        (int status, XdpFrameView view) = Parse(built);
        Assert.Equal(0, status);
        AssertView(view, sender, SenderMac, ReceiverMac, 2, family == 4 ? Ipv4Headers : Ipv6Headers, largest);

        QuicPath path = ToPath(sender);
        byte[] frame = new byte[largest + 1 + Ipv6Headers];
        Array.Fill(frame, (byte)0xC5);
        fixed (byte* f = frame, local = SenderMac, remote = ReceiverMac)
        {
            Assert.Equal(-1, Native.XdpFrameBuild(f, &path, local, remote, (uint)largest + 1, 2, 0));
            Assert.Equal(-1, Native.XdpFrameBuild(f, &path, local, remote, uint.MaxValue, 2, 0));
        }

        Assert.All(frame, b => Assert.Equal(0xC5, b));
    }

    /// <summary>
    /// A path no frame can carry is refused with -1 and nothing written: the two ends of different families (either
    /// way round), or of a family that is neither 2 (AF_INET) nor 10 (AF_INET6) - 0, 1 (AF_UNIX), 23 - both ends alike.
    /// </summary>
    /// <param name="localFamily">The sender's end's family.</param>
    /// <param name="remoteFamily">The receiver's end's family.</param>
    [Theory]
    [InlineData(2, 10)]
    [InlineData(10, 2)]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(23, 23)]
    [InlineData(2, 0)]
    [InlineData(0, 10)]
    public void RefusesAPathItCannotFrame(int localFamily, int remoteFamily)
    {
        Platform.RequireLinuxX64();
        QuicPath path = ToPath(new Ends(IPAddress.Parse("10.1.2.3"), 50000, IPAddress.Parse("10.4.5.6"), 443));
        path.Local.Family = (ushort)localFamily;
        path.Remote.Family = (ushort)remoteFamily;
        byte[] frame = new byte[Ipv6Headers + 16];
        Array.Fill(frame, (byte)0x3C);
        fixed (byte* f = frame, local = SenderMac, remote = ReceiverMac)
        {
            Assert.Equal(-1, Native.XdpFrameBuild(f, &path, local, remote, 16, 0, 0));
        }

        Assert.All(frame, b => Assert.Equal(0x3C, b));
    }

    /// <summary>
    /// Only ecn's low two bits reach the IP header (4 is 0, 7 and every all-ones value 3), in IPv4's TOS octet and
    /// IPv6's traffic class alike, and the path's scope_id is not the frame's business: a path that names one builds
    /// the frame a path without one builds.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    /// <param name="ecn">What the caller passes.</param>
    [Theory]
    [InlineData(4, 4u)]
    [InlineData(4, 7u)]
    [InlineData(4, 0xFFu)]
    [InlineData(4, uint.MaxValue)]
    [InlineData(6, 4u)]
    [InlineData(6, 6u)]
    [InlineData(6, uint.MaxValue)]
    public void TakesEcnsLowTwoBitsAndNoScope(int family, uint ecn)
    {
        Platform.RequireLinuxX64();
        var random = new Random((int)ecn ^ family);
        Ends sender = RandomEnds(random, family);
        byte[] payload = RandomOctets(random, 77);
        QuicPath path = ToPath(sender);
        path.Local.ScopeId = 5;
        path.Remote.ScopeId = 9;
        int h = family == 4 ? Ipv4Headers : Ipv6Headers;
        byte[] frame = new byte[h + payload.Length];
        payload.CopyTo(frame, h);
        fixed (byte* f = frame, local = SenderMac, remote = ReceiverMac)
        {
            Assert.Equal(h, Native.XdpFrameBuild(f, &path, local, remote, (uint)payload.Length, ecn, 0));
        }

        Assert.Equal(Convert.ToHexString(Model(sender, SenderMac, ReceiverMac, payload, (int)(ecn & 3))),
            Convert.ToHexString(frame));
    }

    /// <summary>
    /// A datagram whose UDP checksum computes to 0 goes with all ones in its place (RFC 768: 0 says none was computed;
    /// all ones is the same sum), over IPv4 and IPv6, and reads back - the receiver's sum still checks. The payload's
    /// last two octets are solved for with random addresses, ports and the rest of the payload, at odd and even
    /// lengths.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    /// <param name="length">The payload's octets.</param>
    [Theory]
    [InlineData(4, 2)]
    [InlineData(4, 41)]
    [InlineData(4, 1200)]
    [InlineData(6, 2)]
    [InlineData(6, 40)]
    [InlineData(6, 1201)]
    public void SendsAllOnesForAChecksumThatComputesToZero(int family, int length)
    {
        Platform.RequireLinuxX64();
        var random = new Random(1300 + length);
        Ends sender = RandomEnds(random, family);
        byte[] payload = SolvedToZero(sender, RandomOctets(random, length));
        byte[] built = Build(sender, SenderMac, ReceiverMac, payload, 0);
        Assert.Equal(0xFFFF, BinaryPrimitives.ReadUInt16BigEndian(built.AsSpan(family == 4 ? 40 : 60)));
        Assert.True(Model(sender, SenderMac, ReceiverMac, payload, 0).AsSpan().SequenceEqual(built));
        Assert.Equal(0, Parse(built).Status);
    }

    /// <summary>
    /// The carries the sums add back, forced: the IPv6 pseudo-header's four address qwords are summed with every carry
    /// out of 64 bits added back, and so are UDP's words after them - carries random addresses meet about once in 2^32
    /// datagrams, where a lost one is a checksum one off. Four paths: every address qword all ones (each add of the
    /// pseudo-header's chain carries; built only - such addresses are multicast, which the parser refuses); qwords just
    /// under 2^64 (each add carries, the addresses unicast: built and read back); a pseudo-header that sums to just under
    /// 2^64 before UDP's words (the ports' add carries, in the builder, and the length's in the parser); and one solved
    /// so the builder's last add - the pseudo-header's length word - is the one that carries: the sum S before UDP's
    /// words is 2^64 - P - 2L, P the ports' dword (443 to 50000: 0x50C3BB01 read little-endian) and L the length's word
    /// (108 octets: 0x6C00), so S + P and S + P + L stay under 2^64 and S + P + 2L reaches it. Each frame is the model's
    /// octet for octet, and the unicast ones read back to their path.
    /// </summary>
    /// <param name="local">The sender's address qwords, little-endian.</param>
    /// <param name="remote">The receiver's.</param>
    /// <param name="unicast">Whether the parser must take it back (not for the all-ones multicast addresses).</param>
    [Theory]
    [InlineData(new[] { ulong.MaxValue, ulong.MaxValue }, new[] { ulong.MaxValue, ulong.MaxValue }, false)]
    [InlineData(new[] { 0xFFFFFFFFFFFFFFEFul, ulong.MaxValue }, new[] { 0xFFFFFFFFFFFFFFFEul, ulong.MaxValue }, true)]
    [InlineData(new[] { ulong.MaxValue - 0x1113, 1ul }, new[] { 1ul, 1ul }, true)]
    [InlineData(new[] { 0xFFFFFFFFAF3B5BFCul, 1ul }, new[] { 1ul, 1ul }, true)]
    public void BuildsAndReadsChecksumsWhoseSumsCarry(ulong[] local, ulong[] remote, bool unicast)
    {
        Platform.RequireLinuxX64();
        var sender = new Ends(Qwords(local), 443, Qwords(remote), 50000);
        byte[] payload = Seeded(100, 9);
        byte[] built = Build(sender, SenderMac, ReceiverMac, payload, 0);
        Assert.Equal(Convert.ToHexString(Model(sender, SenderMac, ReceiverMac, payload, 0)), Convert.ToHexString(built));
        if (unicast)
        {
            (int status, XdpFrameView view) = Parse(built);
            Assert.Equal(0, status);
            AssertView(view, sender, SenderMac, ReceiverMac, 0, Ipv6Headers, payload.Length);
        }

        // An IPv6 address from its two qwords, little-endian (the order the sums read them in).
        static IPAddress Qwords(ulong[] q)
        {
            byte[] octets = new byte[16];
            BinaryPrimitives.WriteUInt64LittleEndian(octets, q[0]);
            BinaryPrimitives.WriteUInt64LittleEndian(octets.AsSpan(8), q[1]);
            return new IPAddress(octets);
        }
    }

    /// <summary>The refusal cases' names, for <see cref="RefusesMalformedFrames"/>.</summary>
    /// <returns>Every name of <see cref="Refusals"/>.</returns>
    public static TheoryData<string> RefusalNames()
    {
        var names = new TheoryData<string>();
        foreach (string name in Refusals.Keys)
        {
            names.Add(name);
        }

        return names;
    }

    /// <summary>
    /// Each frame the datapath must not take is refused with -1 and the view all zero (it was all 0xAA before), one
    /// rule at a time: the frame is a sound one (a 40-octet payload from 10.1.2.3 or fd00::1 port 50000 to 10.4.5.6 or
    /// fd00::2 port 443) changed in one place, its checksums fixed afterwards where the case says so - so the rule
    /// under test is the only one that can refuse it. Short frames, other EtherTypes and VLAN tags, other IP
    /// versions, IPv4 options, lengths past the frame or too short for UDP, fragments (more-fragments, an offset in
    /// either octet), other protocols and IPv6 extension headers, each address range on either end, UDP lengths under
    /// 8 or past the payload, broken checksums, and IPv6's zero UDP checksum (with a datagram whose sum would check
    /// with it, so only the rule refuses it).
    /// </summary>
    /// <param name="name">The case (<see cref="Refusals"/>).</param>
    [Theory]
    [MemberData(nameof(RefusalNames))]
    public void RefusesMalformedFrames(string name)
    {
        Platform.RequireLinuxX64();
        byte[] frame = Refusals[name]();
        (int status, XdpFrameView view) = Parse(frame, prefill: 0xAA);
        Assert.Equal(-1, status);
        Assert.All(new ReadOnlySpan<byte>(&view, sizeof(XdpFrameView)).ToArray(), b => Assert.Equal(0, b));
    }

    /// <summary>The near misses' names, for <see cref="TakesWhatTheKernelTakes"/>.</summary>
    /// <returns>Every name of <see cref="NearMisses"/>.</returns>
    public static TheoryData<string> NearMissNames()
    {
        var names = new TheoryData<string>();
        foreach (string name in NearMisses.Keys)
        {
            names.Add(name);
        }

        return names;
    }

    /// <summary>
    /// What the kernel takes is taken, each beside a rule it nearly breaks (checksums fixed after each change):
    /// addresses at the edges of the refused ranges (1.0.0.0, 126.255.255.255, 128.0.0.0, 223.255.255.255, 240.0.0.0,
    /// 255.255.255.254; IPv6's fe80::1, feff::1, ::2, ::100, 1::1, and three that differ from ::ffff:a.b.c.d in one
    /// octet), on either end; don't-fragment clear and the reserved flag set; TTL 0 and 1; DSCP beside the ECN bits
    /// (only the low two read) and an IPv6 flow label; a UDP length shorter than the IP payload (the surplus ignored,
    /// the checksum over UDP's own length), down to an empty payload; IPv4's zero UDP checksum (none computed); and
    /// octets past the IP packet (Ethernet's padding). Each reads to the payload's place and length the case names.
    /// </summary>
    /// <param name="name">The case (<see cref="NearMisses"/>).</param>
    [Theory]
    [MemberData(nameof(NearMissNames))]
    public void TakesWhatTheKernelTakes(string name)
    {
        Platform.RequireLinuxX64();
        (byte[] frame, int ecn, int payloadLength) = NearMisses[name]();
        (int status, XdpFrameView view) = Parse(frame);
        Assert.Equal(0, status);
        Assert.Equal(ecn, view.Ecn);
        bool v4 = frame[12] == 0x08;
        Assert.Equal(v4 ? (uint)Ipv4Headers : Ipv6Headers, view.Payload);
        Assert.Equal((uint)payloadLength, view.PayloadLength);
        Assert.Equal(v4 ? 2 : 10, view.Path.Local.Family);
        Assert.Equal(443, view.Path.Local.Port);
        Assert.Equal(50000, view.Path.Remote.Port);
    }

    /// <summary>
    /// No read passes the frame: every prefix of a sound frame of each family (0 octets to one short of the whole),
    /// each ending at a guard page, is refused - the lengths are checked before the fields they cover are read - and
    /// the whole frame there reads.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    public void NeverReadsPastTheFrame(int family)
    {
        Platform.RequireLinuxX64();
        byte[] frame = Sound(family);
        for (int n = 0; n < frame.Length; n++)
        {
            Assert.Equal(-1, Parse(frame[..n]).Status);
        }

        Assert.Equal(0, Parse(frame).Status);
    }

    /// <summary>
    /// A frame shorter than the shortest the datapath takes (42 octets over IPv4, 62 over IPv6) is refused before any
    /// field past its end is read, even when its own lengths say it fits: from 14 octets up, the sound frame cut short
    /// with its IP length rewritten to what follows its IP header's start (IPv4's total length; IPv6's payload length
    /// past the fixed header) and IPv4's header checksum fixed, so the checks before the UDP header pass where the
    /// frame holds them - each ending at a guard page, where a read of UDP's length past the frame would kill the run.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    public void RefusesFramesTooShortWhoseLengthsFitThem(int family)
    {
        Platform.RequireLinuxX64();
        int least = family == 4 ? Ipv4Headers : Ipv6Headers;
        for (int n = 14; n < least; n++)
        {
            byte[] frame = Sound(family)[..n];
            if (family == 4 && n >= 18)
            {
                SetU16(frame, 16, n - 14);
            }

            if (family == 4 && n >= 34)
            {
                frame[24] = 0;
                frame[25] = 0;
                SetU16(frame, 24, (ushort)~Sum(frame.AsSpan(14, 20)));
            }

            if (family == 6 && n >= 20)
            {
                SetU16(frame, 18, Math.Max(0, n - 54));
            }

            Assert.Equal(-1, Parse(frame).Status);
        }
    }

    /// <summary>The refusal cases: each makes the frame <see cref="RefusesMalformedFrames"/> must refuse.</summary>
    private static readonly Dictionary<string, Func<byte[]>> Refusals = MakeRefusals();

    /// <summary>The near misses: each makes a frame <see cref="TakesWhatTheKernelTakes"/> must take, with the ECN mark
    /// and payload length it must read.</summary>
    private static readonly Dictionary<string, Func<(byte[] Frame, int Ecn, int PayloadLength)>> NearMisses = MakeNearMisses();

    /// <summary>Builds the refusal cases (see <see cref="RefusesMalformedFrames"/>).</summary>
    /// <returns>Each case by name.</returns>
    private static Dictionary<string, Func<byte[]>> MakeRefusals()
    {
        var cases = new Dictionary<string, Func<byte[]>>
        {
            ["frame-41-octets"] = () => Sound(4)[..41],
            ["frame-61-octets-ipv6"] = () => Sound(6)[..61],
            ["frame-short-of-its-ipv4-packet"] = () => Sound(4)[..^1],
            ["frame-short-of-its-ipv6-packet"] = () => Sound(6)[..^1],
            ["ethertype-vlan-tag"] = () => Changed(4, f => { f[12] = 0x81; f[13] = 0x00; }, fix: false),
            ["ethertype-arp"] = () => Changed(4, f => f[13] = 0x06, fix: false),
            ["ethertype-ipv6-over-an-ipv4-packet"] = () => Changed(4, f => { f[12] = 0x86; f[13] = 0xDD; }, fix: false),
            ["ethertype-ipv4-over-an-ipv6-packet"] = () => Changed(6, f => { f[12] = 0x08; f[13] = 0x00; }, fix: false),
            ["ipv4-version-5"] = () => Changed(4, f => f[14] = 0x55),
            ["ipv4-version-6"] = () => Changed(4, f => f[14] = 0x65),
            ["ipv4-ihl-6-options"] = () => Changed(4, f => f[14] = 0x46),
            ["ipv4-ihl-4"] = () => Changed(4, f => f[14] = 0x44),
            ["ipv4-total-length-past-the-frame"] = () => Changed(4, f => SetU16(f, 16, f.Length - 14 + 1)),
            ["ipv4-total-length-19"] = () => Changed(4, f => SetU16(f, 16, 19)),
            ["ipv4-total-length-27"] = () => Changed(4, f => SetU16(f, 16, 27)),
            ["ipv4-more-fragments"] = () => Changed(4, f => SetU16(f, 20, 0x2000)),
            ["ipv4-dont-and-more-fragments"] = () => Changed(4, f => SetU16(f, 20, 0x6000)),
            ["ipv4-offset-1"] = () => Changed(4, f => SetU16(f, 20, 0x4001)),
            ["ipv4-offset-256"] = () => Changed(4, f => SetU16(f, 20, 0x4100)),
            ["ipv4-offset-largest"] = () => Changed(4, f => SetU16(f, 20, 0x5FFF)),
            ["ipv4-protocol-tcp"] = () => Changed(4, f => f[23] = 6),
            ["ipv4-header-checksum"] = () => Changed(4, f => f[25] ^= 1, fix: false),
            ["ethertype-arp-over-an-ipv6-packet"] = () => Changed(6, f => { f[12] = 0x08; f[13] = 0x06; }, fix: false),
            ["ethertype-vlan-tag-over-an-ipv6-packet"] = () => Changed(6, f => { f[12] = 0x81; f[13] = 0x00; }, fix: false),
            ["ipv4-udp-length-0"] = () => Changed(4, f => SetU16(f, 38, 0)),
            ["ipv4-udp-length-7"] = () => Changed(4, f => SetU16(f, 38, 7)),
            ["ipv4-udp-length-7-its-sum-checking"] = () => UdpLength7WhoseSumChecks(4),
            ["ipv6-udp-length-7-its-sum-checking"] = () => UdpLength7WhoseSumChecks(6),
            ["ipv4-udp-length-past-the-payload"] = () => Changed(4, f => SetU16(f, 38, 49)),
            ["ipv4-udp-checksum"] = () => Changed(4, f => f[41] ^= 1, fix: false),
            ["ipv6-version-4"] = () => Changed(6, f => f[14] = (byte)(0x40 | (f[14] & 0x0F))),
            ["ipv6-version-7"] = () => Changed(6, f => f[14] = (byte)(0x70 | (f[14] & 0x0F))),
            ["ipv6-next-header-hop-by-hop"] = () => Changed(6, f => f[20] = 0),
            ["ipv6-next-header-tcp"] = () => Changed(6, f => f[20] = 6),
            ["ipv6-next-header-fragment"] = () => Changed(6, f => f[20] = 44),
            ["ipv6-payload-length-past-the-frame"] = () => Changed(6, f => SetU16(f, 18, f.Length - 54 + 1)),
            ["ipv6-payload-length-7"] = () => Changed(6, f => SetU16(f, 18, 7)),
            ["ipv6-udp-length-0"] = () => Changed(6, f => SetU16(f, 58, 0)),
            ["ipv6-udp-length-7"] = () => Changed(6, f => SetU16(f, 58, 7)),
            ["ipv6-udp-length-past-the-payload"] = () => Changed(6, f => SetU16(f, 58, 49)),
            ["ipv6-udp-checksum"] = () => Changed(6, f => f[61] ^= 1, fix: false),
            ["ipv6-udp-checksum-0-on-a-sum-that-would-check"] = ZeroChecksumOverIpv6,
        };
        foreach (string a in (string[])["0.0.0.0", "0.1.2.3", "127.0.0.1", "127.255.255.255", "224.0.0.1",
                     "239.255.255.255", "255.255.255.255"])
        {
            cases[$"ipv4-source-{a}"] = () => Changed(4, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 26));
            cases[$"ipv4-destination-{a}"] = () => Changed(4, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 30));
        }

        foreach (string a in (string[])["ff02::1", "ff00::", "::", "::1", "::ffff:10.1.2.3"])
        {
            cases[$"ipv6-source-{a}"] = () => Changed(6, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 22));
            cases[$"ipv6-destination-{a}"] = () => Changed(6, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 38));
        }

        return cases;
    }

    /// <summary>Builds the near misses (see <see cref="TakesWhatTheKernelTakes"/>).</summary>
    /// <returns>Each case by name.</returns>
    private static Dictionary<string, Func<(byte[] Frame, int Ecn, int PayloadLength)>> MakeNearMisses()
    {
        var cases = new Dictionary<string, Func<(byte[] Frame, int Ecn, int PayloadLength)>>
        {
            ["ipv4-dont-fragment-clear"] = () => (Changed(4, f => SetU16(f, 20, 0)), 2, 40),
            ["ipv4-reserved-flag"] = () => (Changed(4, f => SetU16(f, 20, 0xC000)), 2, 40),
            ["ipv4-ttl-0"] = () => (Changed(4, f => f[22] = 0), 2, 40),
            ["ipv4-ttl-1"] = () => (Changed(4, f => f[22] = 1), 2, 40),
            // DSCP 0x2F beside ECN 1 (TOS 0xBD): a mask wider than the two ECN bits would read 5
            ["ipv4-dscp-beside-ecn-1"] = () => (Changed(4, f => f[15] = 0xBD), 1, 40),
            ["ipv6-traffic-class-and-flow-label"] = () => (Changed(6, f => { f[14] = 0x6B; f[15] = 0xDF; f[16] = 0xFF; f[17] = 0xFF; }), 1, 40),
            ["ipv4-udp-length-short-of-the-payload"] = () => (Changed(4, f => SetU16(f, 38, 38)), 2, 30),
            ["ipv6-udp-length-short-of-the-payload"] = () => (Changed(6, f => SetU16(f, 58, 38)), 2, 30),
            ["ipv4-udp-length-8"] = () => (Changed(4, f => SetU16(f, 38, 8)), 2, 0),
            ["ipv6-udp-length-8"] = () => (Changed(6, f => SetU16(f, 58, 8)), 2, 0),
            ["ipv4-udp-checksum-0"] = () => (Changed(4, f => SetU16(f, 40, 0), fix: false), 2, 40),
            ["ipv4-ethernet-padding"] = () => (Pad(Frame(4, Seeded(1, 5)), 60), 2, 1),
            ["ipv6-octets-past-the-packet"] = () => (Pad(Frame(6, Seeded(1, 5)), 73), 2, 1),
        };
        foreach (string a in (string[])["1.0.0.0", "126.255.255.255", "128.0.0.0", "223.255.255.255", "240.0.0.0",
                     "255.255.255.254"])
        {
            cases[$"ipv4-source-{a}"] = () => (Changed(4, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 26)), 2, 40);
            cases[$"ipv4-destination-{a}"] = () => (Changed(4, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 30)), 2, 40);
        }

        foreach (string a in (string[])["fe80::1", "feff::1", "::2", "::100", "1::1", "::1:ffff:a0b:c0d", "::fffe:a0b:c0d",
                     "::ffff:0:a0b:c0d"])
        {
            cases[$"ipv6-source-{a}"] = () => (Changed(6, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 22)), 2, 40);
            cases[$"ipv6-destination-{a}"] = () => (Changed(6, f => IPAddress.Parse(a).GetAddressBytes().CopyTo(f, 38)), 2, 40);
        }

        return cases;
    }

    /// <summary>
    /// The IPv6 case of a zero UDP checksum that only its rule can refuse: a datagram whose payload is solved so its
    /// checksum computes to 0 - all ones on the wire -, then 0 written in its place. The sum over it still checks (0
    /// and all ones are the same in ones'-complement), so a parser without the rule would take it.
    /// </summary>
    /// <returns>The frame.</returns>
    private static byte[] ZeroChecksumOverIpv6()
    {
        Ends sender = SoundEnds(6);
        byte[] frame = Model(sender, SenderMac, ReceiverMac, SolvedToZero(sender, Seeded(40, 3)), 2);
        Assert.Equal(0xFFFF, BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(60)));
        SetU16(frame, 60, 0);
        return frame;
    }

    /// <summary>
    /// A UDP length under 8 that only its rule can refuse: 7, with the source port solved so the sum over the
    /// pseudo-header (its length 7) and the datagram's first seven octets checks (the eighth padded with 0). A parser
    /// without the rule would take the datagram and say its payload is -1 octets long.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    /// <returns>The frame (IPv4's header checksum untouched: nothing it covers changed).</returns>
    private static byte[] UdpLength7WhoseSumChecks(int family)
    {
        byte[] frame = Sound(family);
        int u = family == 4 ? 34 : 54;
        byte[] src = family == 4 ? frame[26..30] : frame[22..38], dst = family == 4 ? frame[30..34] : frame[38..54];
        SetU16(frame, u + 4, 7);
        SetU16(frame, u, 0);
        SetU16(frame, u, (ushort)~Sum(Pseudo(src, dst, 7), frame.AsSpan(u, 7)));
        Assert.Equal(0xFFFF, Sum(Pseudo(src, dst, 7), frame.AsSpan(u, 7)));
        return frame;
    }

    /// <summary>The sound frames the refusals and near misses start from: a 40-octet payload, ECN 2.</summary>
    /// <param name="family">4 or 6.</param>
    /// <returns>A new copy of the frame.</returns>
    private static byte[] Sound(int family) => Frame(family, Seeded(40, 7));

    /// <summary>A frame from the sound ends with the payload given, ECN 2, as the model builds it.</summary>
    /// <param name="family">4 or 6.</param>
    /// <param name="payload">The payload.</param>
    /// <returns>The frame.</returns>
    private static byte[] Frame(int family, byte[] payload) => Model(SoundEnds(family), SenderMac, ReceiverMac, payload, 2);

    /// <summary>The sound frames' ends: 10.1.2.3 or fd00::1 port 50000 to 10.4.5.6 or fd00::2 port 443.</summary>
    /// <param name="family">4 or 6.</param>
    /// <returns>The ends, as the sender names them.</returns>
    private static Ends SoundEnds(int family) => family == 4
        ? new Ends(IPAddress.Parse("10.1.2.3"), 50000, IPAddress.Parse("10.4.5.6"), 443)
        : new Ends(IPAddress.Parse("fd00::1"), 50000, IPAddress.Parse("fd00::2"), 443);

    /// <summary>A sound frame changed in one place, its checksums fixed afterwards unless told not to.</summary>
    /// <param name="family">4 or 6.</param>
    /// <param name="change">The change.</param>
    /// <param name="fix">Whether to fix IPv4's header checksum and UDP's checksum after it (<see cref="Fix"/>).</param>
    /// <returns>The changed frame.</returns>
    private static byte[] Changed(int family, Action<byte[]> change, bool fix = true)
    {
        byte[] frame = Sound(family);
        change(frame);
        if (fix)
        {
            Fix(frame);
        }

        return frame;
    }

    /// <summary>
    /// Fixes a frame's checksums after a change, from its own fields, so only the change's own rule can refuse it:
    /// IPv4's header checksum (an IPv4 frame with a 20-octet header), then UDP's - when its length is 8 or more and
    /// within both the IP payload and the frame, and over IPv4 only when it is not 0 (none computed).
    /// </summary>
    /// <param name="frame">The frame, changed in place.</param>
    private static void Fix(byte[] frame)
    {
        bool v4 = frame[12] == 0x08 && frame[13] == 0x00;
        if (v4 && frame.Length >= 34)
        {
            frame[24] = 0;
            frame[25] = 0;
            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(24), (ushort)~Sum(frame.AsSpan(14, 20)));
        }

        FixUdp(frame);
    }

    /// <summary>
    /// Fixes a frame's UDP checksum from its own fields (see <see cref="Fix"/>): over its stated length when that is 8
    /// or more and within both the IP payload and the frame; an IPv4 datagram's 0 (none computed) left as it is unless
    /// told otherwise.
    /// </summary>
    /// <param name="frame">The frame, changed in place.</param>
    /// <param name="keepZero">Whether an IPv4 datagram's 0 stays (a sender that computed none); false computes it.</param>
    private static void FixUdp(byte[] frame, bool keepZero = true)
    {
        bool v4 = frame[12] == 0x08 && frame[13] == 0x00;
        int u = v4 ? 34 : 54;
        if (frame.Length < u + 8)
        {
            return;
        }

        int ipPayload = v4 ? BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(16)) - 20 : BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(18));
        int length = BinaryPrimitives.ReadUInt16BigEndian(frame.AsSpan(u + 4));
        if (length < 8 || length > ipPayload || u + length > frame.Length || (keepZero && v4 && frame[u + 6] == 0 && frame[u + 7] == 0))
        {
            return;
        }

        frame[u + 6] = 0;
        frame[u + 7] = 0;
        byte[] src = frame[(v4 ? 26 : 22)..(v4 ? 30 : 38)], dst = frame[(v4 ? 30 : 38)..(v4 ? 34 : 54)];
        ushort c = (ushort)~Sum(Pseudo(src, dst, length), frame.AsSpan(u, length));
        BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(u + 6), c == 0 ? (ushort)0xFFFF : c);
    }

    /// <summary>A frame with octets past its IP packet, as Ethernet's padding leaves them.</summary>
    /// <param name="frame">The frame.</param>
    /// <param name="length">Its length with the padding.</param>
    /// <returns>The frame and zeros to <paramref name="length"/> octets.</returns>
    private static byte[] Pad(byte[] frame, int length)
    {
        byte[] padded = new byte[length];
        frame.CopyTo(padded, 0);
        return padded;
    }

    /// <summary>
    /// The model: the frame RFC 791 (IPv4), RFC 8200 (IPv6), RFC 768 (UDP) and RFC 1071 (the checksum) make for a
    /// datagram with httpasm_xdp_frame_build's choices - IPv4 without options, identification 0, don't-fragment, TTL
    /// 64; IPv6 with the flow label given and hop limit 64; UDP's checksum always computed, all ones where it computes
    /// to 0.
    /// </summary>
    /// <param name="sender">The ends: from Local to Remote.</param>
    /// <param name="senderMac">The source MAC.</param>
    /// <param name="receiverMac">The destination MAC.</param>
    /// <param name="payload">The UDP payload.</param>
    /// <param name="ecn">The ECN field (0-3).</param>
    /// <param name="flowLabel">IPv6's flow label (20 bits; IPv4 has none).</param>
    /// <returns>The frame.</returns>
    private static byte[] Model(Ends sender, byte[] senderMac, byte[] receiverMac, ReadOnlySpan<byte> payload, int ecn,
        uint flowLabel = 0)
    {
        bool v4 = sender.Local.AddressFamily == AddressFamily.InterNetwork;
        int u = v4 ? 34 : 54;
        int udpLength = 8 + payload.Length;
        byte[] f = new byte[u + udpLength];
        byte[] src = sender.Local.GetAddressBytes(), dst = sender.Remote.GetAddressBytes();
        receiverMac.CopyTo(f, 0);
        senderMac.CopyTo(f, 6);
        if (v4)
        {
            SetU16(f, 12, 0x0800);
            f[14] = 0x45;
            f[15] = (byte)ecn;
            SetU16(f, 16, 20 + udpLength);
            SetU16(f, 20, 0x4000);
            f[22] = 64;
            f[23] = 17;
            src.CopyTo(f, 26);
            dst.CopyTo(f, 30);
            SetU16(f, 24, (ushort)~Sum(f.AsSpan(14, 20)));
        }
        else
        {
            SetU16(f, 12, 0x86DD);
            f[14] = 0x60;
            f[15] = (byte)(ecn << 4 | (int)(flowLabel >> 16));
            SetU16(f, 16, (int)(flowLabel & 0xFFFF));
            SetU16(f, 18, udpLength);
            f[20] = 17;
            f[21] = 64;
            src.CopyTo(f, 22);
            dst.CopyTo(f, 38);
        }

        SetU16(f, u, sender.LocalPort);
        SetU16(f, u + 2, sender.RemotePort);
        SetU16(f, u + 4, udpLength);
        payload.CopyTo(f.AsSpan(u + 8));
        ushort c = (ushort)~Sum(Pseudo(src, dst, udpLength), f.AsSpan(u, udpLength));
        SetU16(f, u + 6, c == 0 ? 0xFFFF : c);
        return f;
    }

    /// <summary>A payload whose last two octets are replaced so the datagram's UDP checksum computes to 0.</summary>
    /// <param name="sender">The ends (their addresses and ports are in the sum).</param>
    /// <param name="payload">The payload (2 octets or more); its last two are overwritten.</param>
    /// <returns>The payload.</returns>
    private static byte[] SolvedToZero(Ends sender, byte[] payload)
    {
        bool v4 = sender.Local.AddressFamily == AddressFamily.InterNetwork;
        int udpLength = 8 + payload.Length;
        byte[] datagram = new byte[udpLength];
        SetU16(datagram, 0, sender.LocalPort);
        SetU16(datagram, 2, sender.RemotePort);
        SetU16(datagram, 4, udpLength);
        payload.CopyTo(datagram, 8);

        // The last two octets as one 16-bit word: at an odd length they straddle a word boundary, so the solved value
        // goes in at the word's place - zero them, sum, and set the word the sum needs to reach all ones there.
        int at = udpLength - 2;
        datagram[at] = 0;
        datagram[at + 1] = 0;
        ushort s = Sum(Pseudo(sender.Local.GetAddressBytes(), sender.Remote.GetAddressBytes(), udpLength), datagram);
        ushort w = (ushort)~s;
        if ((at & 1) == 0)
        {
            SetU16(datagram, at, w);
        }
        else
        {
            // An odd place: the pair's first octet is the low half of one word, its second the high half of the next;
            // swapping the word's octets lands each half on the half it must fill (a sum is the same rotated by 8).
            datagram[at] = (byte)w;
            datagram[at + 1] = (byte)(w >> 8);
        }

        Assert.Equal(0xFFFF, Sum(Pseudo(sender.Local.GetAddressBytes(), sender.Remote.GetAddressBytes(), udpLength), datagram));
        return datagram[8..];
    }

    /// <summary>The UDP pseudo-header: IPv4's 12 octets (RFC 768) or IPv6's 40 (RFC 8200 8.1).</summary>
    /// <param name="src">The source address.</param>
    /// <param name="dst">The destination address.</param>
    /// <param name="udpLength">UDP's length.</param>
    /// <returns>The pseudo-header.</returns>
    private static byte[] Pseudo(byte[] src, byte[] dst, int udpLength)
    {
        byte[] p = new byte[src.Length == 4 ? 12 : 40];
        src.CopyTo(p, 0);
        dst.CopyTo(p, src.Length);
        if (src.Length == 4)
        {
            p[9] = 17;
            SetU16(p, 10, udpLength);
        }
        else
        {
            BinaryPrimitives.WriteUInt32BigEndian(p.AsSpan(32), (uint)udpLength);
            p[39] = 17;
        }

        return p;
    }

    /// <summary>
    /// RFC 1071's sum of two spans as one stream of big-endian 16-bit words (the first of even length), every carry
    /// added back, an odd last octet padded with 0: folded, not complemented.
    /// </summary>
    /// <param name="first">The first part (the pseudo-header), even.</param>
    /// <param name="second">The rest.</param>
    /// <returns>The sum: 0xFFFF for data that checks.</returns>
    private static ushort Sum(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second = default)
    {
        Assert.Equal(0, first.Length % 2);
        ulong sum = Add(Add(0, first), second);
        while (sum > 0xFFFF)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)sum;

        // One part's words added to the running sum (a 64-bit sum of 16-bit words cannot overflow here).
        static ulong Add(ulong sum, ReadOnlySpan<byte> part)
        {
            int i = 0;
            for (; i + 1 < part.Length; i += 2)
            {
                sum += (uint)(part[i] << 8 | part[i + 1]);
            }

            if (i < part.Length)
            {
                sum += (uint)(part[i] << 8);
            }

            return sum;
        }
    }

    /// <summary>Builds a frame with the library: the payload placed at its headers' end first, then the headers
    /// written; checks the answer is the headers' octets and that nothing past them was written.</summary>
    /// <param name="sender">The ends: from Local to Remote.</param>
    /// <param name="senderMac">The source MAC.</param>
    /// <param name="receiverMac">The destination MAC.</param>
    /// <param name="payload">The payload.</param>
    /// <param name="ecn">The ECN field.</param>
    /// <param name="flowLabel">What the builder is given as IPv6's flow label (its low 20 bits are taken).</param>
    /// <returns>The frame.</returns>
    private static byte[] Build(Ends sender, byte[] senderMac, byte[] receiverMac, ReadOnlySpan<byte> payload, int ecn,
        uint flowLabel = 0)
    {
        int h = sender.Local.AddressFamily == AddressFamily.InterNetwork ? Ipv4Headers : Ipv6Headers;
        byte[] buffer = new byte[h + payload.Length + 64];
        Array.Fill(buffer, (byte)0xE7);
        payload.CopyTo(buffer.AsSpan(h));
        QuicPath path = ToPath(sender);
        long built;
        fixed (byte* f = buffer, local = senderMac, remote = receiverMac)
        {
            built = Native.XdpFrameBuild(f, &path, local, remote, (uint)payload.Length, (uint)ecn, flowLabel);
        }

        Assert.Equal(h, built);
        Assert.True(payload.SequenceEqual(buffer.AsSpan(h, payload.Length)), "the payload was written over");
        Assert.All(buffer[(h + payload.Length)..], b => Assert.Equal(0xE7, b));
        return buffer[..(h + payload.Length)];
    }

    /// <summary>Reads a frame with the library, placed against a guard page (a large one in a block of its own).</summary>
    /// <param name="frame">The frame.</param>
    /// <param name="prefill">What the view holds before the call (so a refusal's zeroing is seen).</param>
    /// <returns>The status and the view.</returns>
    private static (int Status, XdpFrameView View) Parse(byte[] frame, byte prefill = 0x5A)
    {
        XdpFrameView view;
        new Span<byte>(&view, sizeof(XdpFrameView)).Fill(prefill);
        if (frame.Length > GuardedBuffer.PageSize)
        {
            byte* block = (byte*)NativeMemory.Alloc((nuint)frame.Length);
            try
            {
                frame.CopyTo(new Span<byte>(block, frame.Length));
                return (Native.XdpFrameParse(block, (nuint)frame.Length, &view), view);
            }
            finally
            {
                NativeMemory.Free(block);
            }
        }

        using var guard = new GuardedBuffer();
        return (Native.XdpFrameParse(guard.AtPageEnd(frame), (nuint)frame.Length, &view), view);
    }

    /// <summary>
    /// Checks a view against the datagram it read: the receiver's end as local and the sender's as remote (families,
    /// addresses, ports; scope 0 on both), the receiver's MAC as local and the sender's as remote, the ECN mark, the
    /// payload's place and length, the reserved octets 0.
    /// </summary>
    /// <param name="view">The view.</param>
    /// <param name="sender">The ends as the sender named them.</param>
    /// <param name="senderMac">The frame's source MAC.</param>
    /// <param name="receiverMac">The frame's destination MAC.</param>
    /// <param name="ecn">The ECN mark.</param>
    /// <param name="payload">The payload's offset.</param>
    /// <param name="payloadLength">Its octets.</param>
    private static void AssertView(XdpFrameView view, Ends sender, ReadOnlySpan<byte> senderMac, ReadOnlySpan<byte> receiverMac,
        int ecn, int payload, int payloadLength)
    {
        AssertAddress(view.Path.Local, sender.Remote, sender.RemotePort);
        AssertAddress(view.Path.Remote, sender.Local, sender.LocalPort);
        Assert.True(receiverMac.SequenceEqual(new ReadOnlySpan<byte>(view.LocalMac, 6)), "the local MAC");
        Assert.True(senderMac.SequenceEqual(new ReadOnlySpan<byte>(view.RemoteMac, 6)), "the remote MAC");
        Assert.Equal(ecn, view.Ecn);
        Assert.Equal(0, view.Reserved[0] | view.Reserved[1] | view.Reserved[2]);
        Assert.Equal((uint)payload, view.Payload);
        Assert.Equal((uint)payloadLength, view.PayloadLength);
    }

    /// <summary>Checks one end of a view's path: family, port, scope 0, the address's octets (the rest 0).</summary>
    /// <param name="a">The end.</param>
    /// <param name="ip">The address it must hold.</param>
    /// <param name="port">The port it must hold.</param>
    private static void AssertAddress(HttpAsmAddress a, IPAddress ip, ushort port)
    {
        byte[] octets = ip.GetAddressBytes();
        Assert.Equal(octets.Length == 4 ? 2 : 10, a.Family);
        Assert.Equal(port, a.Port);
        Assert.Equal(0u, a.ScopeId);
        byte[] held = new ReadOnlySpan<byte>(a.Address, 16).ToArray();
        Assert.Equal(Convert.ToHexString(octets), Convert.ToHexString(held[..octets.Length]));
        Assert.All(held[octets.Length..], b => Assert.Equal(0, b));
    }

    /// <summary>The library's path for a pair of ends: Local's address and port as local, Remote's as remote.</summary>
    /// <param name="ends">The ends.</param>
    /// <returns>The path.</returns>
    private static QuicPath ToPath(Ends ends)
    {
        QuicPath path = default;
        SetAddress(&path.Local, ends.Local, ends.LocalPort);
        SetAddress(&path.Remote, ends.Remote, ends.RemotePort);
        return path;
    }

    /// <summary>Fills one end of a path: the family the address is, the port, its octets.</summary>
    /// <param name="a">The end.</param>
    /// <param name="ip">The address.</param>
    /// <param name="port">The port.</param>
    private static void SetAddress(HttpAsmAddress* a, IPAddress ip, ushort port)
    {
        byte[] octets = ip.GetAddressBytes();
        a->Family = (ushort)(octets.Length == 4 ? 2 : 10);
        a->Port = port;
        for (int i = 0; i < octets.Length; i++)
        {
            a->Address[i] = octets[i];
        }
    }

    /// <summary>Random ends of one family, unicast both (IPv4 from 1-223 but 127 in the first octet; IPv6 in
    /// 2000::/3), random ports.</summary>
    /// <param name="random">The source.</param>
    /// <param name="family">4 or 6.</param>
    /// <returns>The ends.</returns>
    private static Ends RandomEnds(Random random, int family)
    {
        return new Ends(Address(), (ushort)random.Next(1, 65536), Address(), (ushort)random.Next(1, 65536));

        // One random unicast address of the family: none the codec refuses, so every frame made from it is taken.
        IPAddress Address()
        {
            byte[] octets = RandomOctets(random, family == 4 ? 4 : 16);
            if (family == 4)
            {
                octets[0] = (byte)random.Next(1, 224);
                if (octets[0] == 127)
                {
                    octets[0] = 128;
                }
            }
            else
            {
                octets[0] = (byte)(0x20 | (octets[0] & 0x1F));
            }

            return new IPAddress(octets);
        }
    }

    /// <summary>Random octets.</summary>
    /// <param name="random">The source.</param>
    /// <param name="n">How many.</param>
    /// <returns>The octets.</returns>
    private static byte[] RandomOctets(Random random, int n)
    {
        byte[] octets = new byte[n];
        random.NextBytes(octets);
        return octets;
    }

    /// <summary>The payloads of kernel-frames.tsv (and the sound frames'): octet i is (seed x 31 + i x 7) mod 256.</summary>
    /// <param name="n">How many octets.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The octets.</returns>
    private static byte[] Seeded(int n, int seed)
    {
        byte[] octets = new byte[n];
        for (int i = 0; i < n; i++)
        {
            octets[i] = (byte)(seed * 31 + i * 7);
        }

        return octets;
    }

    /// <summary>Writes a 16-bit value big-endian.</summary>
    /// <param name="f">The octets.</param>
    /// <param name="at">Where.</param>
    /// <param name="value">The value (its low 16 bits).</param>
    private static void SetU16(byte[] f, int at, int value) => BinaryPrimitives.WriteUInt16BigEndian(f.AsSpan(at), (ushort)value);

    /// <summary>Reads data/xdp/kernel-frames.tsv: its '#' lines skipped, one case a line.</summary>
    /// <returns>The cases by name, in the file's order.</returns>
    /// <exception cref="InvalidDataException">A line without its eight fields.</exception>
    private static Dictionary<string, KernelFrame> LoadKernelFrames()
    {
        var frames = new Dictionary<string, KernelFrame>();
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "data", "xdp", "kernel-frames.tsv")))
        {
            if (line.Length == 0 || line[0] == '#')
            {
                continue;
            }

            string[] f = line.Split('\t');
            if (f.Length != 8)
            {
                throw new InvalidDataException($"kernel-frames.tsv: {f.Length} fields in \"{line[..Math.Min(line.Length, 40)]}\"");
            }

            frames[f[0]] = new KernelFrame(f[0], int.Parse(f[1], CultureInfo.InvariantCulture), ushort.Parse(f[2], CultureInfo.InvariantCulture),
                int.Parse(f[3], CultureInfo.InvariantCulture), int.Parse(f[4], CultureInfo.InvariantCulture),
                int.Parse(f[5], CultureInfo.InvariantCulture), ushort.Parse(f[6], NumberStyles.HexNumber, CultureInfo.InvariantCulture),
                Convert.FromHexString(f[7]));
        }

        return frames;
    }
}
