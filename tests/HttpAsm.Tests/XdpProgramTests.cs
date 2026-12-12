using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// AF_XDP's datapath, the parts a test runs without a NIC or a privilege (M4 step 11b; net/xdp_program.asm's
/// httpasm_xdp_program, xdp.asm's httpasm_server_xdp_stats and the server's checks; docs/DESIGN.md, M4 step 11). The XDP
/// program: its 43 instructions as the file's table shows them, its refusals, and its verdict on frames - run by an
/// interpreter of the eBPF it uses (one that refuses any other instruction and any packet load past the frame, as the
/// kernel's verifier would refuse the program) against a model written apart from it: every frame the frame parser can
/// take, to the server's port and its own address, is redirected to its queue's socket, and everything else - short
/// frames, VLAN tags, ARP, IPv4 options and fragments, other protocols, ports and addresses, IPv6 extension headers -
/// goes to the kernel; fifty thousand mutations of sound frames agree with the model one by one. The server's addresses
/// are chosen so that every 32-bit load of them has its top bit set: a compare that sign-extended its constant (a
/// 64-bit jump in place of BPF_JMP32's) would match none. The server: create's refusals (AF_XDP without QUIC, or on an
/// unspecified address; copy mode's flag without AF_XDP), a start's refusals before any privilege is needed (the
/// loopback device is not Ethernet; an index no interface holds) and at AF_XDP's own probe (an Ethernet interface,
/// unprivileged), each undone so a second start fails the same way, and the statistics' refusals. The datapath itself,
/// which needs root and an interface, is tests/native/xdp.sh's (VM 920 and CI).
/// </summary>
public sealed unsafe class XdpProgramTests
{
    /// <summary>XDP_PASS: the frame goes to the kernel.</summary>
    private const int Pass = 2;

    /// <summary>XDP_REDIRECT: bpf_redirect_map's answer for a queue whose entry holds a socket.</summary>
    private const int Redirect = 4;

    /// <summary>The server's port in these tests.</summary>
    private const ushort Port = 4433;

    /// <summary>The map descriptor the program names in these tests.</summary>
    private const int MapFd = 7;

    /// <summary>The program's instructions (HTTPASM_XDP_PROGRAM_LENGTH).</summary>
    private const int Length = 43;

    /// <summary>The server's IPv4 address in these tests, 10.1.2.200: its 32-bit load (0xC802010A) has the top bit
    /// set.</summary>
    private static readonly byte[] Server4 = [10, 1, 2, 200];

    /// <summary>The server's IPv6 address in these tests, 2001:db8:8000:81::ff00:c8: three of its four 32-bit loads
    /// have the top bit set (and one is 0).</summary>
    private static readonly byte[] Server6 = [0x20, 0x01, 0x0d, 0xb8, 0x80, 0x00, 0x00, 0x81, 0, 0, 0, 0, 0xff, 0x00, 0x00, 0xc8];

    /// <summary>The server's IPv4 address as httpasm_server_options holds it (network order in memory).</summary>
    private static uint Address4 => BinaryPrimitives.ReadUInt32LittleEndian(Server4);

    /// <summary>
    /// The program written is the one the file's table shows: each instruction's opcode, registers, offset and constant
    /// - the port byte-swapped (as a little-endian load reads the wire's octets) at instructions 14 and 32, the IPv6
    /// address's four dwords at 16, 18, 20 and 22 and the IPv4 address at 34 (each as a 32-bit load reads it), the map's
    /// descriptor in the ld_imm64 at 36 with its source register 1 (BPF_PSEUDO_MAP_FD) - for the test's addresses, and
    /// for a server of one family (the other's address unspecified: 0, or NULL for IPv6's).
    /// </summary>
    /// <param name="port">The port.</param>
    /// <param name="mapFd">The map's descriptor.</param>
    /// <param name="families">4, 6, or 46: the families the server serves.</param>
    [Theory]
    [InlineData((ushort)443, 3, 46)]
    [InlineData((ushort)1, 0, 46)]
    [InlineData((ushort)65535, int.MaxValue, 46)]
    [InlineData((ushort)4433, 77, 4)]
    [InlineData((ushort)4433, 77, 6)]
    public void WritesTheReviewedProgram(ushort port, int mapFd, int families)
    {
        Platform.RequireLinuxX64();
        uint four = families != 6 ? Address4 : 0;
        byte[]? six = families != 4 ? Server6 : null;
        Assert.Equal(Convert.ToHexString(Expected(port, mapFd, four, six)), Convert.ToHexString(Program(port, mapFd, four, six)));
    }

    /// <summary>Port 0 (no server's), a negative map descriptor and a NULL out are refused with -1, nothing written.</summary>
    [Fact]
    public void RefusesWhatItCannotWrite()
    {
        Platform.RequireLinuxX64();
        byte[] out_ = new byte[Length * 8];
        Array.Fill(out_, (byte)0xA5);
        fixed (byte* o = out_, six = Server6)
        {
            Assert.Equal(-1, Native.XdpProgram(0, Address4, six, 3, o));
            Assert.Equal(-1, Native.XdpProgram(443, Address4, six, -1, o));
            Assert.Equal(-1, Native.XdpProgram(443, Address4, six, int.MinValue, o));
            Assert.Equal(-1, Native.XdpProgram(443, Address4, six, 3, null));
        }

        Assert.All(out_, b => Assert.Equal(0xA5, b));
    }

    /// <summary>The frame cases the program must judge, by name (<see cref="JudgesEachCaseAsTheModelSays"/>).</summary>
    /// <returns>Every case's name.</returns>
    public static TheoryData<string> CaseNames()
    {
        var names = new TheoryData<string>();
        foreach (string name in Cases.Keys)
        {
            names.Add(name);
        }

        return names;
    }

    /// <summary>
    /// Each frame case - a sound frame of either family to the server's port and address (redirected), at the shortest
    /// it can be, and its variants: another port, another destination (each octet of IPv4's, each dword of IPv6's), a
    /// VLAN tag, ARP, IPv4 with options or another version, every fragment shape, another protocol, IPv6 with an
    /// extension header first, frames a few octets too short - gets the model's verdict, and a redirect names the
    /// frame's receive queue. No load passes the frame's end.
    /// </summary>
    /// <param name="name">The case.</param>
    [Theory]
    [MemberData(nameof(CaseNames))]
    public void JudgesEachCaseAsTheModelSays(string name)
    {
        Platform.RequireLinuxX64();
        (byte[] frame, int expected) = Cases[name]();
        Assert.Equal(expected, Model(frame, Port, Server4, Server6));
        byte[] program = Program(Port, MapFd, Address4, Server6);
        foreach (uint queue in (uint[])[0, 1, 7])
        {
            (int action, uint key) = Interpret(program, frame, queue, sockets: 8);
            Assert.Equal(expected, action);
            if (action == Redirect)
            {
                Assert.Equal(queue, key);
            }
        }
    }

    /// <summary>
    /// A server of one family: the other family's frames, sound and to the port, all go to the kernel - its address is
    /// the unspecified one, which they are not to; and the only frames to an unspecified address, which that program
    /// would redirect, are ones the parser refuses (0.0.0.0 and :: are martians), so the datapath drops what the kernel
    /// would drop.
    /// </summary>
    [Fact]
    public void LeavesAFamilyTheServerDoesNotServeToTheKernel()
    {
        Platform.RequireLinuxX64();
        byte[] four = Program(Port, MapFd, Address4, null), six = Program(Port, MapFd, 0, Server6);
        Assert.Equal(Redirect, Interpret(four, Sound(4, 100), queue: 0, sockets: 1).Action);
        Assert.Equal(Pass, Interpret(four, Sound(6, 100), queue: 0, sockets: 1).Action);
        Assert.Equal(Redirect, Interpret(six, Sound(6, 100), queue: 0, sockets: 1).Action);
        Assert.Equal(Pass, Interpret(six, Sound(4, 100), queue: 0, sockets: 1).Action);
        byte[] toNone4 = Sound(4, 100, to: [0, 0, 0, 0]), toNone6 = Sound(6, 100, to: new byte[16]);
        Assert.Equal(Redirect, Interpret(six, toNone4, queue: 0, sockets: 1).Action);
        Assert.Equal(Redirect, Interpret(four, toNone6, queue: 0, sockets: 1).Action);
        XdpFrameView view;
        fixed (byte* f4 = toNone4, f6 = toNone6)
        {
            Assert.Equal(-1, Native.XdpFrameParse(f4, (nuint)toNone4.Length, &view));
            Assert.Equal(-1, Native.XdpFrameParse(f6, (nuint)toNone6.Length, &view));
        }
    }

    /// <summary>
    /// A redirect to a queue whose map entry is empty passes the frame to the kernel instead (bpf_redirect_map's flags:
    /// XDP_PASS): a NIC with more queues than the server has workers keeps those queues' frames with the kernel's UDP
    /// sockets.
    /// </summary>
    [Fact]
    public void PassesAQueueWithoutASocketToTheKernel()
    {
        Platform.RequireLinuxX64();
        byte[] program = Program(Port, MapFd, Address4, Server6);
        byte[] frame = Sound(4, 100);
        Assert.Equal(Redirect, Interpret(program, frame, queue: 3, sockets: 4).Action);
        Assert.Equal(Pass, Interpret(program, frame, queue: 4, sockets: 4).Action);
        Assert.Equal(Pass, Interpret(program, frame, queue: 9, sockets: 4).Action);
    }

    /// <summary>
    /// Fifty thousand mutations of sound frames of both families - an octet of the first 64 changed (the destination's
    /// among them), the frame cut short, the EtherType replaced, or several at once - each judged by the program as the
    /// model judges it, and none read past its end: the program's verdict is the model's on every shape a mutation
    /// reaches.
    /// </summary>
    [Fact]
    public void JudgesMutatedFramesAsTheModelDoes()
    {
        Platform.RequireLinuxX64();
        byte[] program = Program(Port, MapFd, Address4, Server6);
        var random = new Random(2026_1210);
        int redirected = 0;
        for (int i = 0; i < 50_000; i++)
        {
            byte[] frame = Sound(random.Next(2) == 0 ? 4 : 6, random.Next(0, 200));
            int changes = random.Next(1, 4);
            for (int c = 0; c < changes; c++)
            {
                switch (random.Next(4))
                {
                    case 0:
                    case 1:
                        if (frame.Length > 0)
                        {
                            frame[random.Next(Math.Min(64, frame.Length))] = (byte)random.Next(256);
                        }

                        break;
                    case 2:
                        frame = frame[..random.Next(frame.Length + 1)];
                        break;
                    default:
                        if (frame.Length >= 14)
                        {
                            BinaryPrimitives.WriteUInt16BigEndian(frame.AsSpan(12), (ushort)random.Next(65536));
                        }

                        break;
                }
            }

            int expected = Model(frame, Port, Server4, Server6);
            (int action, _) = Interpret(program, frame, (uint)random.Next(4), sockets: 4);
            Assert.True(expected == action, $"mutation {i}: the program says {action}, the model {expected}: {Convert.ToHexString(frame)}");
            redirected += action == Redirect ? 1 : 0;
        }

        Assert.InRange(redirected, 1_000, 49_000);              // (both verdicts met often: the mutations reach both)
    }

    /// <summary>
    /// Every frame the parser takes (httpasm_xdp_frame_parse: built by httpasm_xdp_frame_build from random unicast
    /// sources to the server's address and port, every payload length 0-300) is redirected: the program never keeps from
    /// the datapath a frame it serves.
    /// </summary>
    /// <param name="family">4 or 6.</param>
    [Theory]
    [InlineData(4)]
    [InlineData(6)]
    public void RedirectsEveryFrameTheParserTakes(int family)
    {
        Platform.RequireLinuxX64();
        byte[] program = Program(Port, MapFd, Address4, Server6);
        var random = new Random(3300 + family);
        for (int n = 0; n <= 300; n++)
        {
            byte[] frame = Sound(family, n, random);
            XdpFrameView view;
            fixed (byte* f = frame)
            {
                Assert.Equal(0, Native.XdpFrameParse(f, (nuint)frame.Length, &view));
            }

            Assert.Equal(Redirect, Interpret(program, frame, queue: 0, sockets: 1).Action);
        }
    }

    /// <summary>
    /// The ABI: httpasm_xdp_stats registered as struct id 98 (48 octets, the C# mirror's size), M4's last; phase G's
    /// five follow it (99-103, renumbered at their merge into M5's branch, 2026-12-12: UpstreamTests' and ProxyTests'
    /// to check), so the table's end is id 104, which answers 0.
    /// </summary>
    [Fact]
    public void StatsMatchTheLibrary()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(48u, Native.StructSize(98));
        Assert.Equal((uint)sizeof(XdpStats), Native.StructSize(98));
        Assert.Equal(0u, Native.StructSize(104));
    }

    /// <summary>
    /// The statistics answer -1, the record untouched, for no server, and for a running server without AF_XDP.
    /// </summary>
    [Fact]
    public void StatsAnswerOnlyAServerOnXdp()
    {
        Platform.RequireLinuxX64();
        XdpStats stats = new() { Received = 7, Handed = 8, Sockets = 9 };
        Assert.Equal(-1, Native.ServerXdpStats(0, &stats));
        using var server = new TestServer(e => e.Respond(200, "ok"));
        Assert.Equal(-1, Native.ServerXdpStats(server.Pointer, &stats));
        Assert.Equal(-1, Native.ServerXdpStats(server.Pointer, null));
        Assert.Equal(7ul, stats.Received);
        Assert.Equal(8ul, stats.Handed);
        Assert.Equal(9u, stats.Sockets);
    }

    /// <summary>
    /// Create refuses AF_XDP without a QUIC configuration (it carries QUIC's datagrams alone) and copy mode's test flag
    /// without AF_XDP, with -EINVAL - each beside its control, the same options less the mistake, which create takes.
    /// </summary>
    [Fact]
    public void CreateRefusesXdpWithoutQuicAndCopyWithoutXdp()
    {
        Platform.RequireLinuxX64();
        Assert.Equal(-22, Create(o => o.XdpIfindex = 1));
        Assert.Equal(-22, Create(o => o.Flags = ServerIo.XdpCopy));
        Assert.Equal(0, Create(_ => { }));
        using var config = new QuicServerConfig();
        Assert.Equal(0, config.Answer);
        Assert.Equal(0, Create(o => { o.Quic = (nint)config.Config; o.XdpIfindex = 1; o.Flags = ServerIo.XdpCopy; }));
    }

    /// <summary>
    /// Create refuses AF_XDP for a server that would listen on an unspecified address, with -EINVAL: neither address set
    /// (both families on 0.0.0.0 and ::), IPv4 named with address4 0, IPv6 named with address6 ::, both named with
    /// either unset - the datapath takes the frames to the server's own addresses alone, and an unspecified one names
    /// none. Each beside its control: an address for every family that listens (IPv4's, IPv6's alone, both; IPv4 named
    /// beside an IPv6 address it does not listen on), which create takes.
    /// </summary>
    [Fact]
    public void CreateRefusesXdpOnAnUnspecifiedAddress()
    {
        Platform.RequireLinuxX64();
        using var config = new QuicServerConfig();
        Assert.Equal(0, config.Answer);
        nint quic = (nint)config.Config;
        const ushort Both = ServerIo.Ipv4 | ServerIo.Ipv6;
        Assert.Equal(-22, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Address4 = 0; }));
        Assert.Equal(-22, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Address4 = 0; o.Flags = ServerIo.Ipv4; }));
        Assert.Equal(-22, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Address4 = 0; o.Flags = ServerIo.Ipv6; }));
        Assert.Equal(-22, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Flags = Both; }));
        Assert.Equal(-22, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Address4 = 0; o.Loopback6(); o.Flags = Both; }));
        Assert.Equal(0, Create(o => { o.Quic = quic; o.XdpIfindex = 1; }));
        Assert.Equal(0, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Address4 = 0; o.Loopback6(); }));
        Assert.Equal(0, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Loopback6(); o.Flags = Both; }));
        Assert.Equal(0, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Loopback6(); o.Flags = ServerIo.Ipv4; }));
        Assert.Equal(0, Create(o => { o.Quic = quic; o.XdpIfindex = 1; o.Address4 = 0; o.Loopback6(); o.Flags = ServerIo.Ipv6; }));
    }

    /// <summary>
    /// A start refuses an interface the datapath cannot serve before any privilege is asked for, and leaves nothing
    /// behind: the loopback device (index 1 in every network namespace) is not Ethernet - -EOPNOTSUPP - and an index no
    /// interface holds is -ENODEV. Each start fails the same way twice (the first undid everything it made, its UDP
    /// sockets and listeners included), and the server is destroyed cleanly.
    /// </summary>
    /// <param name="ifindex">The interface.</param>
    /// <param name="error">The start's answer.</param>
    [Theory]
    [InlineData(1u, -95)]
    [InlineData(0x7FFFFFF0u, -19)]
    public void StartRefusesAnInterfaceItCannotServe(uint ifindex, int error)
    {
        Platform.RequireLinuxX64();
        Assert.Equal([error, error], StartTwice(ifindex));
    }

    /// <summary>
    /// A start on an Ethernet interface of the machine's, unprivileged, passes the interface's checks and stops at
    /// AF_XDP's own probe, before anything of AF_XDP is made: -EPERM (-1) without CAP_NET_RAW, or -EAFNOSUPPORT (-97) on
    /// a kernel built without AF_XDP (WSL2's 5.15) - the map's type, unknown to such a kernel, would have answered only
    /// -EINVAL. The second start answers the same. Never as root: there the start would go on to attach a program to
    /// the machine's own interface; and skipped where no Ethernet interface is (a container without a network).
    /// </summary>
    [Fact]
    public void StartRefusesAtTheProbeWithoutAfXdpOrItsPrivilege()
    {
        Platform.RequireLinuxX64();
        if (Environment.IsPrivilegedProcess)
        {
            Assert.Skip("root: the start would attach an XDP program to the machine's own interface (tests/native/xdp.sh is root's)");
        }

        uint ifindex = EthernetInterface();
        if (ifindex == 0)
        {
            Assert.Skip("no Ethernet interface in this network namespace");
        }

        int[] answers = StartTwice(ifindex);
        Assert.Contains(answers[0], (int[])[-1, -97]);
        Assert.Equal(answers[0], answers[1]);
    }

    /// <summary>The frame cases, each a frame and the verdict it must get.</summary>
    private static readonly Dictionary<string, Func<(byte[] Frame, int Verdict)>> Cases = MakeCases();

    /// <summary>Builds the frame cases (see <see cref="JudgesEachCaseAsTheModelSays"/>).</summary>
    /// <returns>Each case by name.</returns>
    private static Dictionary<string, Func<(byte[] Frame, int Verdict)>> MakeCases()
    {
        var cases = new Dictionary<string, Func<(byte[], int)>>
        {
            ["ipv4-sound"] = () => (Sound(4, 100), Redirect),
            ["ipv4-shortest-42"] = () => (Sound(4, 0), Redirect),
            ["ipv4-41-octets"] = () => (Sound(4, 0)[..41], Pass),
            ["ipv4-another-port"] = () => (Changed(Sound(4, 100), f => SetU16(f, 36, Port + 1)), Pass),
            ["ipv4-the-port-as-source"] = () => (Changed(Sound(4, 100), f => { SetU16(f, 36, 50000); SetU16(f, 34, Port); }), Pass),
            ["ipv4-the-address-as-source"] = () => (Sound(4, 100, to: [10, 1, 2, 201], from: Server4), Pass),
            ["ipv4-options"] = () => (Changed(Sound(4, 100), f => f[14] = 0x46), Pass),
            ["ipv4-version-6"] = () => (Changed(Sound(4, 100), f => f[14] = 0x65), Pass),
            ["ipv4-more-fragments"] = () => (Changed(Sound(4, 100), f => SetU16(f, 20, 0x6000)), Pass),
            ["ipv4-offset-low"] = () => (Changed(Sound(4, 100), f => SetU16(f, 20, 0x4001)), Pass),
            ["ipv4-offset-high"] = () => (Changed(Sound(4, 100), f => SetU16(f, 20, 0x5000)), Pass),
            ["ipv4-dont-fragment-alone"] = () => (Changed(Sound(4, 100), f => SetU16(f, 20, 0x4000)), Redirect),
            ["ipv4-reserved-flag"] = () => (Changed(Sound(4, 100), f => SetU16(f, 20, 0x8000)), Redirect),
            ["ipv4-tcp"] = () => (Changed(Sound(4, 100), f => f[23] = 6), Pass),
            ["vlan-tag"] = () => (Changed(Sound(4, 100), f => SetU16(f, 12, 0x8100)), Pass),
            ["arp"] = () => (Changed(Sound(4, 100), f => SetU16(f, 12, 0x0806)), Pass),
            ["ipv6-sound"] = () => (Sound(6, 100), Redirect),
            ["ipv6-shortest-62"] = () => (Sound(6, 0), Redirect),
            ["ipv6-61-octets"] = () => (Sound(6, 0)[..61], Pass),
            ["ipv6-under-42"] = () => (Sound(6, 0)[..40], Pass),
            ["ipv6-another-port"] = () => (Changed(Sound(6, 100), f => SetU16(f, 56, Port - 1)), Pass),
            ["ipv6-the-address-as-source"] = () => (Sound(6, 100, to: [.. Server6[..15], 0xc9], from: Server6), Pass),
            ["ipv6-hop-by-hop-first"] = () => (Changed(Sound(6, 100), f => f[20] = 0), Pass),
            ["ipv6-fragment-header-first"] = () => (Changed(Sound(6, 100), f => f[20] = 44), Pass),
            ["ipv6-tcp"] = () => (Changed(Sound(6, 100), f => f[20] = 6), Pass),
            ["ipv6-over-the-ipv4-ethertype"] = () => (Changed(Sound(6, 100), f => SetU16(f, 12, 0x0800)), Pass),
            ["ipv4-over-the-ipv6-ethertype"] = () => (Changed(Sound(4, 100), f => SetU16(f, 12, 0x86DD)), Pass),
        };

        // Another destination: each octet of IPv4's, and each dword of IPv6's (an octet of each, the top one: the bit a
        // sign extension would have spoiled) - a forwarding host's datagram for another address, the kernel's.
        for (int k = 0; k < 4; k++)
        {
            int at = k;
            cases[$"ipv4-another-destination-octet-{k}"] = () => (Changed(Sound(4, 100), f => f[30 + at] ^= 0x01), Pass);
            cases[$"ipv6-another-destination-dword-{k}"] = () => (Changed(Sound(6, 100), f => f[38 + (4 * at) + 3] ^= 0x40), Pass);
        }

        return cases;
    }

    /// <summary>
    /// The program's specification, written apart from it: an Ethernet II frame of 42 octets or more carrying IPv4 with
    /// version 4 and IHL 5, no fragment (more-fragments and the offset 0), protocol 17, to the port and the server's
    /// IPv4 address; or of 62 or more carrying IPv6 whose next header is 17, to the port and the server's IPv6 address -
    /// redirected; everything else passed.
    /// </summary>
    /// <param name="f">The frame.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="address4">The server's IPv4 address (4 octets).</param>
    /// <param name="address6">The server's IPv6 address (16 octets).</param>
    /// <returns><see cref="Redirect"/> or <see cref="Pass"/>.</returns>
    private static int Model(byte[] f, ushort port, byte[] address4, byte[] address6)
    {
        if (f.Length < 42)
        {
            return Pass;
        }

        int type = f[12] << 8 | f[13];
        if (type == 0x0800)
        {
            bool takes = f[14] == 0x45 && ((f[20] << 8 | f[21]) & 0x3FFF) == 0 && f[23] == 17 && (f[36] << 8 | f[37]) == port
                && f.AsSpan(30, 4).SequenceEqual(address4);
            return takes ? Redirect : Pass;
        }

        if (type == 0x86DD && f.Length >= 62)
        {
            return f[20] == 17 && (f[56] << 8 | f[57]) == port && f.AsSpan(38, 16).SequenceEqual(address6) ? Redirect : Pass;
        }

        return Pass;
    }

    /// <summary>
    /// An interpreter of the eBPF the program uses, as the kernel runs an XDP program: eleven 64-bit registers, r1 the
    /// context (its data, data_end and rx_queue_index read at 0, 4 and 16), packet pointers as offsets into the frame,
    /// loads of an octet, a halfword or a word, little-endian (one that reaches past the frame's end fails the run: the
    /// verifier would have refused the program), 64-bit moves, adds and ands with sign-extended constants, unsigned
    /// compares of two registers and of a register with a constant (64-bit, the constant sign-extended; and BPF_JMP32's
    /// "not equal", 0x56, of the low 32 bits alone), jumps counted from the next instruction, ld_imm64 of the map
    /// (source register 1: it must name the map this test gave), and bpf_redirect_map (helper 51): the queue's socket
    /// when the queue is below <paramref name="sockets"/>, else the action its flags carry.
    /// </summary>
    /// <param name="program">The program.</param>
    /// <param name="frame">The frame.</param>
    /// <param name="queue">The receive queue the frame came on.</param>
    /// <param name="sockets">How many queues' entries hold a socket (from queue 0).</param>
    /// <returns>The action, and the key a redirect asked for.</returns>
    /// <exception cref="InvalidOperationException">An instruction this interpreter does not know, a load outside the
    /// frame or the context, another map, or a run off the end.</exception>
    private static (int Action, uint Key) Interpret(byte[] program, byte[] frame, uint queue, int sockets)
    {
        const ulong Context = 0xC000_0000_0000;                 // r1's pointer; packet pointers are 0x1000_0000 + offset
        const ulong Packet = 0x1000_0000;
        ulong[] r = new ulong[11];
        r[1] = Context;
        uint key = uint.MaxValue;
        int pc = 0;
        while (pc < program.Length / 8)
        {
            ReadOnlySpan<byte> i = program.AsSpan(pc * 8, 8);
            byte code = i[0];
            int dst = i[1] & 0x0F, src = i[1] >> 4;
            short off = BinaryPrimitives.ReadInt16LittleEndian(i[2..]);
            int imm = BinaryPrimitives.ReadInt32LittleEndian(i[4..]);
            pc++;
            switch (code)
            {
                case 0x61:
                case 0x69:
                case 0x71:
                    int size = code == 0x61 ? 4 : code == 0x69 ? 2 : 1;
                    r[dst] = Load(r[src], off, size);
                    break;
                case 0xbf:
                    r[dst] = r[src];
                    break;
                case 0xb7:
                    r[dst] = (ulong)(long)imm;
                    break;
                case 0x07:
                    r[dst] += (ulong)(long)imm;
                    break;
                case 0x57:
                    r[dst] &= (ulong)(long)imm;
                    break;
                case 0x2d:
                    pc += r[dst] > r[src] ? off : 0;
                    break;
                case 0x15:
                    pc += r[dst] == (ulong)(long)imm ? off : 0;
                    break;
                case 0x55:
                    pc += r[dst] != (ulong)(long)imm ? off : 0;
                    break;
                case 0x56:
                    pc += (uint)r[dst] != (uint)imm ? off : 0;  // BPF_JMP32: the low halves alone
                    break;
                case 0x05:
                    pc += off;
                    break;
                case 0x18:
                    if (src != 1 || imm != MapFd)
                    {
                        throw new InvalidOperationException($"ld_imm64 of src {src}, constant {imm}: not the map");
                    }

                    r[dst] = 0xA000_0000_0000;                  // the map, as a pointer no load may use
                    pc++;                                       // its second half
                    break;
                case 0x85:
                    if (imm != 51 || r[1] != 0xA000_0000_0000)
                    {
                        throw new InvalidOperationException($"call {imm} with r1 {r[1]:x}");
                    }

                    key = (uint)r[2];
                    r[0] = key < (uint)sockets ? Redirect : r[3] & 0xFF;
                    break;
                case 0x95:
                    return ((int)r[0], key);
                default:
                    throw new InvalidOperationException($"opcode {code:x} at {pc - 1}");
            }
        }

        throw new InvalidOperationException("ran off the end");

        // A load through a pointer register: the context's three fields, or the frame's octets within its bounds.
        ulong Load(ulong pointer, int offset, int size)
        {
            if (pointer == Context)
            {
                return (offset, size) switch
                {
                    (0, 4) => Packet,
                    (4, 4) => Packet + (ulong)frame.Length,
                    (16, 4) => queue,
                    _ => throw new InvalidOperationException($"context load at {offset} of {size}"),
                };
            }

            long at = (long)(pointer - Packet) + offset;
            if (pointer < Packet || at < 0 || at + size > frame.Length)
            {
                throw new InvalidOperationException($"a packet load at {at} of {size} past the frame's {frame.Length} octets");
            }

            return size switch
            {
                4 => BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan((int)at)),
                2 => BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan((int)at)),
                _ => frame[at],
            };
        }
    }

    /// <summary>The program's records as the file's table shows them, the port, addresses and map patched in.</summary>
    /// <param name="port">The port.</param>
    /// <param name="mapFd">The map's descriptor.</param>
    /// <param name="address4">The IPv4 address as the options hold it (0: none).</param>
    /// <param name="address6">The IPv6 address (null: none, ::).</param>
    /// <returns>Its 344 octets.</returns>
    private static byte[] Expected(ushort port, int mapFd, uint address4, byte[]? address6)
    {
        int swapped = (ushort)(port << 8 | port >> 8);
        byte[] six = address6 ?? new byte[16];
        int A6(int k) => BinaryPrimitives.ReadInt32LittleEndian(six.AsSpan(4 * k));
        (byte Code, int Dst, int Src, short Off, int Imm)[] records =
        [
            (0x61, 2, 1, 0, 0), (0x61, 3, 1, 4, 0), (0xbf, 4, 2, 0, 0), (0x07, 4, 0, 0, 42), (0x2d, 4, 3, 36, 0),
            (0x69, 5, 2, 12, 0), (0x15, 5, 0, 17, 0x0008), (0x55, 5, 0, 33, 0xdd86), (0xbf, 4, 2, 0, 0), (0x07, 4, 0, 0, 62),
            (0x2d, 4, 3, 30, 0), (0x71, 5, 2, 20, 0), (0x55, 5, 0, 28, 17), (0x69, 5, 2, 56, 0), (0x55, 5, 0, 26, swapped),
            (0x61, 5, 2, 38, 0), (0x56, 5, 0, 24, A6(0)), (0x61, 5, 2, 42, 0), (0x56, 5, 0, 22, A6(1)), (0x61, 5, 2, 46, 0),
            (0x56, 5, 0, 20, A6(2)), (0x61, 5, 2, 50, 0), (0x56, 5, 0, 18, A6(3)), (0x05, 0, 0, 11, 0), (0x71, 5, 2, 14, 0),
            (0x55, 5, 0, 15, 0x45), (0x69, 5, 2, 20, 0), (0x57, 5, 0, 0, 0xff3f), (0x55, 5, 0, 12, 0), (0x71, 5, 2, 23, 0),
            (0x55, 5, 0, 10, 17), (0x69, 5, 2, 36, 0), (0x55, 5, 0, 8, swapped), (0x61, 5, 2, 30, 0), (0x56, 5, 0, 6, (int)address4),
            (0x61, 2, 1, 16, 0), (0x18, 1, 1, 0, mapFd), (0x00, 0, 0, 0, 0), (0xb7, 3, 0, 0, 2), (0x85, 0, 0, 0, 51),
            (0x95, 0, 0, 0, 0), (0xb7, 0, 0, 0, 2), (0x95, 0, 0, 0, 0),
        ];
        Assert.Equal(Length, records.Length);
        byte[] bytes = new byte[records.Length * 8];
        for (int i = 0; i < records.Length; i++)
        {
            bytes[i * 8] = records[i].Code;
            bytes[(i * 8) + 1] = (byte)(records[i].Src << 4 | records[i].Dst);
            BinaryPrimitives.WriteInt16LittleEndian(bytes.AsSpan((i * 8) + 2), records[i].Off);
            BinaryPrimitives.WriteInt32LittleEndian(bytes.AsSpan((i * 8) + 4), records[i].Imm);
        }

        return bytes;
    }

    /// <summary>The library's program for a port, addresses and map.</summary>
    /// <param name="port">The port.</param>
    /// <param name="mapFd">The map's descriptor.</param>
    /// <param name="address4">The IPv4 address as the options hold it (0: none).</param>
    /// <param name="address6">The IPv6 address (null: none).</param>
    /// <returns>Its 344 octets.</returns>
    private static byte[] Program(ushort port, int mapFd, uint address4, byte[]? address6)
    {
        byte[] program = new byte[Length * 8];
        fixed (byte* p = program, six = address6)
        {
            Assert.Equal(Length, Native.XdpProgram(port, address4, six, mapFd, p));
        }

        return program;
    }

    /// <summary>A sound frame to the server's port, built by the library (its builder is XdpFrameTests'): a random unicast
    /// source from 10.1.0.0/16 or 2001:db8::/32 (or <paramref name="from"/>), to the server's address (or
    /// <paramref name="to"/>), the payload's octets random.</summary>
    /// <param name="family">4 or 6.</param>
    /// <param name="payload">The payload's octets.</param>
    /// <param name="random">The source (null: a fixed one).</param>
    /// <param name="to">The destination address (null: the server's).</param>
    /// <param name="from">The source address (null: random).</param>
    /// <returns>The frame.</returns>
    private static byte[] Sound(int family, int payload, Random? random = null, byte[]? to = null, byte[]? from = null)
    {
        random ??= new Random(payload * 7 + family);
        byte[] source = from ?? (family == 4 ? [10, 1, (byte)random.Next(256), (byte)random.Next(1, 200)] : Six(random));
        byte[] destination = to ?? (family == 4 ? Server4 : Server6);
        QuicPath path = default;
        path.Local.Family = path.Remote.Family = (ushort)(family == 4 ? 2 : 10);
        path.Local.Port = (ushort)random.Next(1024, 65536);
        path.Remote.Port = Port;
        for (int i = 0; i < source.Length; i++)
        {
            path.Local.Address[i] = source[i];
            path.Remote.Address[i] = destination[i];
        }

        int h = family == 4 ? 42 : 62;
        byte[] frame = new byte[h + payload];
        random.NextBytes(frame.AsSpan(h));
        byte[] macs = new byte[12];
        random.NextBytes(macs);
        macs[0] &= 0xFE;                                        // unicast MACs (a frame's sender is never a group)
        macs[6] &= 0xFE;
        fixed (byte* f = frame, m = macs)
        {
            Assert.Equal(h, Native.XdpFrameBuild(f, &path, m, m + 6, (uint)payload, 2, 0x5A5A5));
        }

        return frame;

        // A random address in 2001:db8::/32 (documentation: unicast, never the parser's refusals).
        static byte[] Six(Random random)
        {
            byte[] a = new byte[16];
            random.NextBytes(a);
            a[0] = 0x20;
            a[1] = 0x01;
            a[2] = 0x0d;
            a[3] = 0xb8;
            return a;
        }
    }

    /// <summary>A frame changed in one place (no checksum fixed: the program reads none).</summary>
    /// <param name="frame">The frame.</param>
    /// <param name="change">The change.</param>
    /// <returns>The frame.</returns>
    private static byte[] Changed(byte[] frame, Action<byte[]> change)
    {
        change(frame);
        return frame;
    }

    /// <summary>Writes a 16-bit value big-endian.</summary>
    /// <param name="f">The octets.</param>
    /// <param name="at">Where.</param>
    /// <param name="value">The value (its low 16 bits).</param>
    private static void SetU16(byte[] f, int at, int value) => BinaryPrimitives.WriteUInt16BigEndian(f.AsSpan(at), (ushort)value);

    /// <summary>Creates and destroys a server whose options a test changed: create's answer.</summary>
    /// <param name="edit">The change, to options that are otherwise sound (ring delivery, 127.0.0.1).</param>
    /// <returns>0 when create took them, else its -errno.</returns>
    private static int Create(Action<ServerOptionsBox> edit)
    {
        var box = new ServerOptionsBox { Options = new ServerOptions { RingSlots = 16, Address4 = 0x0100007F } };
        edit(box);
        ServerOptions options = box.Options;
        int error = 0;
        nint server = Native.ServerCreate(&options, &error);
        if (server == 0)
        {
            return error;
        }

        Native.ServerDestroy(server);
        return 0;
    }

    /// <summary>
    /// A server with QUIC and AF_XDP on an interface (127.0.0.1, two workers, ring delivery) started twice - both
    /// starts' answers - then its statistics asked for (-1: not running, never started) and the server destroyed.
    /// </summary>
    /// <param name="ifindex">The interface.</param>
    /// <returns>The two starts' answers.</returns>
    private static int[] StartTwice(uint ifindex)
    {
        using var config = new QuicServerConfig();
        Assert.Equal(0, config.Answer);
        var options = new ServerOptions
        {
            RingSlots = 16,
            Address4 = 0x0100007F,
            Quic = (nint)config.Config,
            XdpIfindex = ifindex,
            Workers = 2,
        };
        int created = 0;
        nint server = Native.ServerCreate(&options, &created);
        Assert.NotEqual(0, server);
        try
        {
            int first = Native.ServerStart(server);
            int second = Native.ServerStart(server);
            XdpStats stats;
            Assert.Equal(-1, Native.ServerXdpStats(server, &stats));
            return [first, second];
        }
        finally
        {
            Native.ServerDestroy(server);
        }
    }

    /// <summary>The index of an Ethernet interface of this network namespace (ARPHRD_ETHER: /sys/class/net's type 1),
    /// the first by name; 0 when there is none.</summary>
    /// <returns>The index, or 0.</returns>
    private static uint EthernetInterface()
    {
        foreach (string dir in Directory.GetDirectories("/sys/class/net").Order(StringComparer.Ordinal))
        {
            try
            {
                if (File.ReadAllText(Path.Combine(dir, "type")).Trim() == "1"
                    && uint.TryParse(File.ReadAllText(Path.Combine(dir, "ifindex")).Trim(), out uint index))
                {
                    return index;
                }
            }
            catch (IOException)
            {
                // an interface gone while it was read: the next one
            }
        }

        return 0;
    }

    /// <summary>The options a <see cref="Create"/> edit changes (a box: a lambda cannot take a struct by reference).</summary>
    private sealed class ServerOptionsBox
    {
        /// <summary>The options.</summary>
        public ServerOptions Options;

        /// <summary>options.xdp_ifindex.</summary>
        public uint XdpIfindex
        {
            set => Options.XdpIfindex = value;
        }

        /// <summary>options.flags.</summary>
        public ushort Flags
        {
            set => Options.Flags = value;
        }

        /// <summary>options.quic.</summary>
        public nint Quic
        {
            set => Options.Quic = value;
        }

        /// <summary>options.address4 (network order in memory: 127.0.0.1 is 0x0100007F).</summary>
        public uint Address4
        {
            set => Options.Address4 = value;
        }

        /// <summary>Sets options.address6 to ::1.</summary>
        public void Loopback6()
        {
            for (int i = 0; i < 15; i++)
            {
                Options.Address6[i] = 0;
            }

            Options.Address6[15] = 1;
        }
    }
}
