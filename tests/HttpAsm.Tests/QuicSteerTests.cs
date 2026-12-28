using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// Worker steering's classic BPF program (M4 step 6a; quic/quic_steer.asm, httpasm_quic_steer_program; docs/DESIGN.md,
/// M4's datapath): its eleven instructions as the architecture's review showed them, its refusals, the program run
/// against a model of what it must answer (an interpreter of the classic BPF it uses, on every header form and length),
/// and the program at work in the kernel - a real SO_REUSEPORT group of UDP sockets on loopback, IPv4's and IPv6's, with
/// the program attached: every datagram addressed to an ID that a server of worker w drew (its handshake ID and each one
/// it issued) lands on socket w, in a short header and in a long one; the datagrams the program leaves to the kernel -
/// another ID length, an index past the group - go by the kernel's hash, the same socket for every datagram of a
/// 4-tuple; and the shortest, whose loads pass their end, go to the group's first socket, as classic BPF's abort says.
/// </summary>
public sealed unsafe class QuicSteerTests
{
    /// <summary>SOL_SOCKET.</summary>
    private const int SolSocket = 1;

    /// <summary>SO_REUSEPORT.</summary>
    private const int SoReuseport = 15;

    /// <summary>SO_ATTACH_REUSEPORT_CBPF (asm-generic/socket.h).</summary>
    private const int SoAttachReuseportCbpf = 51;

    /// <summary>HTTPASM_QUIC_STEER_LENGTH.</summary>
    private const int Length = 11;

    /// <summary>A multiplier (odd: it has an inverse mod 2^32).</summary>
    private const uint M = 0x9E3779B1;

    /// <summary>
    /// The program written is the one the architecture's review showed (quic_steer.asm's header): the header form's test,
    /// the short header's load at 1, the long header's ID length test at 5 and load at 6, the multiply by M, the shift by
    /// S, the return of A, and the kernel's hash for any other length - with M and S in their instructions' constants.
    /// </summary>
    /// <param name="multiplier">M.</param>
    /// <param name="shift">S.</param>
    [Theory]
    [InlineData(M, 28u)]
    [InlineData(1u, 1u)]
    [InlineData(0xFFFFFFFFu, 31u)]
    [InlineData(0x12345679u, 30u)]
    public void WritesTheReviewedProgram(uint multiplier, uint shift)
    {
        Platform.RequireLinuxX64();
        Assert.Equal(Expected(multiplier, shift), Program(multiplier, shift));
    }

    /// <summary>
    /// An even multiplier (no inverse mod 2^32: no ID could name a worker) and a shift outside 1-31 (the program shifts a
    /// 32-bit value; config_init refuses the same) are refused with -1, nothing written; so is a NULL out.
    /// </summary>
    /// <param name="multiplier">M.</param>
    /// <param name="shift">S.</param>
    [Theory]
    [InlineData(2u, 28u)]
    [InlineData(0u, 28u)]
    [InlineData(M, 0u)]
    [InlineData(M, 32u)]
    [InlineData(M, 33u)]
    [InlineData(M, 0xFFFFFFFFu)]
    public void RefusesWhatCannotSteer(uint multiplier, uint shift)
    {
        Platform.RequireLinuxX64();
        byte[] output = [.. Enumerable.Repeat((byte)0xA5, Length * 8)];
        fixed (byte* o = output)
        {
            Assert.Equal(-1, Native.QuicSteerProgram(multiplier, shift, o));
        }

        Assert.All(output, b => Assert.Equal(0xA5, b));
        Assert.Equal(-1, Native.QuicSteerProgram(M, 28, null));
    }

    /// <summary>
    /// The program, run by an interpreter of the classic BPF it uses, answers what the steering model says for every
    /// header form and length: a short header's (f x M) mod 2^32 >> S with f its octets 1-4 (big-endian); a long header's
    /// the same over octets 6-9 when octet 5 - the Destination ID's length - is 8, else the kernel's hash (0xFFFFFFFF);
    /// and 0 - the first socket - whenever a load passes the datagram's end (under 5 octets short, under 6 or, at length
    /// 8, under 10 long). Random datagrams of 0 to 40 octets, half of the long ones with length 8, 20,000 of them.
    /// </summary>
    [Fact]
    public void RunsAsTheModelSays()
    {
        Platform.RequireLinuxX64();
        var random = new Random(6061);
        for (int s = 1; s <= 31; s += 5)
        {
            byte[] program = Program(M, (uint)s);
            for (int i = 0; i < 20_000 / 7; i++)
            {
                byte[] d = new byte[random.Next(41)];
                random.NextBytes(d);
                if (d.Length > 5 && (d[0] & 0x80) != 0 && random.Next(2) == 0)
                {
                    d[5] = 8;
                }

                Assert.Equal(Model(d, M, s), Interpret(program, d));
            }
        }
    }

    /// <summary>
    /// The program at work in the kernel: a SO_REUSEPORT group of one UDP socket per worker on loopback, bound in worker
    /// order, the program attached to it; for each worker, a server configured to steer to it (config.steer M,
    /// steer_shift S = 32 - b, worker w) and connected to a client, its handshake ID and the three it issued, each in a
    /// short header and in a long one - every datagram lands on socket w, never another. Groups of 2, 3 (an index past the
    /// group exists: 2 bits for 3 workers), 4 and 8 workers, IPv4's and IPv6's.
    /// </summary>
    /// <param name="ipv6">The group's family is IPv6 (::1).</param>
    /// <param name="workers">The group's sockets.</param>
    [Theory]
    [InlineData(false, 2)]
    [InlineData(false, 3)]
    [InlineData(false, 4)]
    [InlineData(false, 8)]
    [InlineData(true, 2)]
    [InlineData(true, 3)]
    [InlineData(true, 8)]
    public void SteersEveryWorkersIdsToItsSocket(bool ipv6, int workers)
    {
        Platform.RequireLinuxX64();
        int shift = 32 - Bits(workers);
        using var group = new Group(ipv6, workers, Program(M, (uint)shift));
        using Socket client = group.Client();
        var random = new Random(workers);
        for (int w = 0; w < workers; w++)
        {
            foreach (byte[] id in Ids(w, shift))
            {
                Assert.Equal(w, group.Deliver(client, Short(id, random)));
                Assert.Equal(w, group.Deliver(client, Long(id, random)));
            }
        }
    }

    /// <summary>
    /// What the program leaves to the kernel goes by its hash of the addresses and ports: a long header whose Destination
    /// ID is 0, 4 or 20 octets long, and one whose 8-octet ID maps past the group (index 3 of a group of 3), each sent
    /// five times from each of four client sockets - every datagram of a 4-tuple lands on one socket, as a client's
    /// Initial, its retransmissions and its 0-RTT must reach one worker.
    /// </summary>
    /// <param name="ipv6">The group's family is IPv6.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void LeavesTheRestToTheKernelsHash(bool ipv6)
    {
        Platform.RequireLinuxX64();
        const int workers = 3;
        int shift = 32 - Bits(workers);
        using var group = new Group(ipv6, workers, Program(M, (uint)shift));
        var random = new Random(77);
        uint inverse = Inverse(M);
        byte[] past = new byte[8];
        random.NextBytes(past);
        BinaryPrimitives.WriteUInt32BigEndian(past, unchecked(inverse * ((3u << shift) | ((uint)random.Next() & ((1u << shift) - 1)))));
        Assert.Equal(3u, QuicPaths.Worker(past, M, shift));
        for (int c = 0; c < 4; c++)
        {
            using Socket client = group.Client();
            foreach (int length in new[] { 0, 4, 20, -1 })
            {
                byte[] id = length < 0 ? past : new byte[length];
                if (length > 0)
                {
                    random.NextBytes(id);
                }

                int first = group.Deliver(client, Long(id, random));
                for (int i = 1; i < 5; i++)
                {
                    Assert.Equal(first, group.Deliver(client, Long(id, random)));
                }
            }
        }
    }

    /// <summary>
    /// Classic BPF ends a program whose load passes the datagram's end with 0: datagrams of 0 to 4 octets (a short
    /// header's ID cut), a long header's of 5 (its ID length missing) and of 6 to 9 announcing an 8-octet ID (cut) all land
    /// on the group's first socket - none is a QUIC packet, and worker 0 drops it (httpasm.h's footgun).
    /// </summary>
    /// <param name="ipv6">The group's family is IPv6.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void SendsTheShortestToTheFirstSocket(bool ipv6)
    {
        Platform.RequireLinuxX64();
        using var group = new Group(ipv6, 4, Program(M, 30));
        using Socket client = group.Client();
        for (int n = 0; n < 5; n++)
        {
            byte[] d = [.. Enumerable.Repeat((byte)0x5A, n)];
            if (n > 0)
            {
                d[0] = 0x41;
            }

            Assert.Equal(0, group.Deliver(client, d));
        }

        for (int n = 5; n < 10; n++)
        {
            byte[] d = new byte[n];
            d[0] = 0xC3;
            d[4] = 1;
            if (n > 5)
            {
                d[5] = 8;
            }

            Assert.Equal(0, group.Deliver(client, d));
        }
    }

    /// <summary>The bits that name a group's workers: the least b with 2^b at or above the count.</summary>
    /// <param name="workers">The workers (2 or more).</param>
    /// <returns>b.</returns>
    private static int Bits(int workers)
    {
        int b = 0;
        while ((1 << b) < workers)
        {
            b++;
        }

        return b;
    }

    /// <summary>A multiplier's inverse mod 2^32 (Newton's iteration: each step doubles the bits that are right).</summary>
    /// <param name="m">An odd multiplier.</param>
    /// <returns>Its inverse.</returns>
    private static uint Inverse(uint m)
    {
        uint x = m;
        for (int i = 0; i < 5; i++)
        {
            x = unchecked(x * (2 - (m * x)));
        }

        return x;
    }

    /// <summary>The IDs a server steering to worker w issues: its handshake ID and the three NEW_ID events after a handshake
    /// with a client (the 4c harness's), each checked to name w.</summary>
    /// <param name="w">The worker.</param>
    /// <param name="shift">S.</param>
    /// <returns>The four IDs.</returns>
    private static List<byte[]> Ids(int w, int shift)
    {
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 4, limit: 4, more: c =>
        {
            c->Steer = M;
            c->SteerShift = (ushort)shift;
            c->Worker = (ushort)w;
        });
        using QuicSide client = QuicPaths.Side(world, false, ids: 4, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        List<byte[]> ids = [link.Server!.Scid, .. link.Server.Events.Where(v => v.Kind == QuicApi.EventNewId).Select(v => v.Data!)];
        Assert.Equal(4, ids.Count);
        Assert.All(ids, id => Assert.Equal((uint)w, QuicPaths.Worker(id, M, shift)));
        return ids;
    }

    /// <summary>A short header datagram (RFC 9000 17.3) to an ID: the form bit clear, the fixed bit set, random low bits,
    /// the ID, then 24 random octets.</summary>
    /// <param name="id">The Destination Connection ID (8 octets).</param>
    /// <param name="random">The random source.</param>
    /// <returns>The datagram.</returns>
    private static byte[] Short(byte[] id, Random random)
    {
        byte[] d = new byte[1 + id.Length + 24];
        random.NextBytes(d);
        d[0] = (byte)(0x40 | (d[0] & 0x3F));
        id.CopyTo(d, 1);
        return d;
    }

    /// <summary>A version 1 long header datagram (RFC 9000 17.2) to an ID: the form and fixed bits, version 1, the ID's
    /// length and the ID, an 8-octet Source ID and 20 random octets.</summary>
    /// <param name="id">The Destination Connection ID (any length up to 20).</param>
    /// <param name="random">The random source.</param>
    /// <returns>The datagram.</returns>
    private static byte[] Long(byte[] id, Random random)
    {
        byte[] d = new byte[6 + id.Length + 1 + 8 + 20];
        random.NextBytes(d);
        d[0] = (byte)(0xC0 | (d[0] & 0x3F));
        BinaryPrimitives.WriteUInt32BigEndian(d.AsSpan(1), 1);
        d[5] = (byte)id.Length;
        id.CopyTo(d, 6);
        d[6 + id.Length] = 8;
        return d;
    }

    /// <summary>The program httpasm_quic_steer_program writes.</summary>
    /// <param name="multiplier">M.</param>
    /// <param name="shift">S.</param>
    /// <returns>Its 88 octets.</returns>
    private static byte[] Program(uint multiplier, uint shift)
    {
        byte[] output = new byte[Length * 8];
        fixed (byte* o = output)
        {
            Assert.Equal(Length, Native.QuicSteerProgram(multiplier, shift, o));
        }

        return output;
    }

    /// <summary>The reviewed program's records (struct sock_filter: code, jt, jf, k), little-endian.</summary>
    /// <param name="multiplier">M.</param>
    /// <param name="shift">S.</param>
    /// <returns>Its 88 octets.</returns>
    private static byte[] Expected(uint multiplier, uint shift)
    {
        (ushort Code, byte Jt, byte Jf, uint K)[] records =
        [
            (0x30, 0, 0, 0),            // ldb [0]
            (0x45, 2, 0, 0x80),         // jset #0x80: long to 4, short to 2
            (0x20, 0, 0, 1),            // ld [1]
            (0x05, 0, 0, 3),            // ja 7
            (0x30, 0, 0, 5),            // ldb [5]
            (0x15, 0, 4, 8),            // jeq #8: to 6, else to 10
            (0x20, 0, 0, 6),            // ld [6]
            (0x24, 0, 0, multiplier),   // mul #M
            (0x74, 0, 0, shift),        // rsh #S
            (0x16, 0, 0, 0),            // ret a
            (0x06, 0, 0, 0xFFFFFFFF),   // ret #-1: the kernel's hash
        ];
        byte[] bytes = new byte[records.Length * 8];
        for (int i = 0; i < records.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(i * 8), records[i].Code);
            bytes[(i * 8) + 2] = records[i].Jt;
            bytes[(i * 8) + 3] = records[i].Jf;
            BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan((i * 8) + 4), records[i].K);
        }

        return bytes;
    }

    /// <summary>What the steering must answer for a datagram (the program's specification, written apart from it).</summary>
    /// <param name="d">The datagram.</param>
    /// <param name="multiplier">M.</param>
    /// <param name="shift">S.</param>
    /// <returns>The socket index, 0xFFFFFFFF for the kernel's hash, or 0 where a load passes the end.</returns>
    private static uint Model(byte[] d, uint multiplier, int shift)
    {
        if (d.Length < 1)
        {
            return 0;
        }

        int at;
        if ((d[0] & 0x80) == 0)
        {
            at = 1;
        }
        else
        {
            if (d.Length < 6)
            {
                return 0;
            }

            if (d[5] != 8)
            {
                return 0xFFFFFFFF;
            }

            at = 6;
        }

        return d.Length < at + 4 ? 0 : unchecked(BinaryPrimitives.ReadUInt32BigEndian(d.AsSpan(at)) * multiplier) >> shift;
    }

    /// <summary>
    /// A classic BPF interpreter for the instructions the program uses, as Linux runs a socket filter: A the accumulator,
    /// absolute loads of an octet or a big-endian word (one past the packet's end ends the program with 0), jumps counted
    /// from the next instruction, a 32-bit multiply and shift, returns of A or a constant.
    /// </summary>
    /// <param name="program">The records.</param>
    /// <param name="packet">The packet (the UDP payload).</param>
    /// <returns>What the program returns.</returns>
    /// <exception cref="InvalidOperationException">An instruction this interpreter does not know, or a run off the end.</exception>
    private static uint Interpret(byte[] program, byte[] packet)
    {
        uint a = 0;
        int pc = 0;
        while (pc < program.Length / 8)
        {
            ReadOnlySpan<byte> r = program.AsSpan(pc * 8, 8);
            ushort code = BinaryPrimitives.ReadUInt16LittleEndian(r);
            byte jt = r[2], jf = r[3];
            uint k = BinaryPrimitives.ReadUInt32LittleEndian(r[4..]);
            pc++;
            switch (code)
            {
                case 0x30:
                    if (k >= (uint)packet.Length)
                    {
                        return 0;
                    }

                    a = packet[k];
                    break;
                case 0x20:
                    if (k + 4 > (uint)packet.Length)
                    {
                        return 0;
                    }

                    a = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan((int)k));
                    break;
                case 0x05:
                    pc += (int)k;
                    break;
                case 0x45:
                    pc += (a & k) != 0 ? jt : jf;
                    break;
                case 0x15:
                    pc += a == k ? jt : jf;
                    break;
                case 0x24:
                    a = unchecked(a * k);
                    break;
                case 0x74:
                    a = k >= 32 ? 0 : a >> (int)k;
                    break;
                case 0x16:
                    return a;
                case 0x06:
                    return k;
                default:
                    throw new InvalidOperationException($"code {code:x}");
            }
        }

        throw new InvalidOperationException("ran off the end");
    }

    /// <summary>
    /// A SO_REUSEPORT group of UDP sockets on one loopback port, bound in order (the kernel appends each to the group at
    /// its bind: socket i is index i), the steering program attached to its first.
    /// </summary>
    private sealed class Group : IDisposable
    {
        /// <summary>The group's sockets, in index order.</summary>
        private readonly Socket[] sockets;

        /// <summary>The loopback address of the group's family.</summary>
        private readonly IPAddress address;

        /// <summary>The group's port.</summary>
        private readonly int port;

        /// <summary>Binds the group and attaches the program.</summary>
        /// <remarks>
        /// The first socket asks for any port, and has SO_REUSEPORT only once it is bound. Where the option is set before, Linux does not pass over a UDP port that the same user holds with that option: of 3,000 such binds beside
        /// 3,000 held ports 314 got one of those. The group was another test's server's then, whose sockets come first in it: what the program sends to index 0 went there, and nobody here got it (CI, 2026-12-28; beside 9,000 held
        /// ports of each family 30 of 110 groups).
        /// </remarks>
        /// <param name="ipv6">The family is IPv6 (::1; IPV6_V6ONLY), else IPv4 (127.0.0.1).</param>
        /// <param name="count">The sockets.</param>
        /// <param name="program">The steering program (HTTPASM_QUIC_STEER_LENGTH records).</param>
        public Group(bool ipv6, int count, byte[] program)
        {
            address = ipv6 ? IPAddress.IPv6Loopback : IPAddress.Loopback;
            sockets = new Socket[count];
            for (int i = 0; i < count; i++)
            {
                var s = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
                if (ipv6)
                {
                    s.DualMode = false;
                }

                if (i > 0)
                {
                    s.SetRawSocketOption(SolSocket, SoReuseport, BitConverter.GetBytes(1));
                }

                s.Bind(new IPEndPoint(address, port));
                if (i == 0)
                {
                    port = ((IPEndPoint)s.LocalEndPoint!).Port;                             // nobody else's: the others join this one
                    s.SetRawSocketOption(SolSocket, SoReuseport, BitConverter.GetBytes(1));
                }

                sockets[i] = s;
            }

            // struct sock_fprog: the count, padding, then the records' address (the kernel copies them at the call).
            byte[] fprog = new byte[16];
            BinaryPrimitives.WriteUInt16LittleEndian(fprog, (ushort)(program.Length / 8));
            fixed (byte* p = program)
            {
                BinaryPrimitives.WriteInt64LittleEndian(fprog.AsSpan(8), (long)p);
                sockets[0].SetRawSocketOption(SolSocket, SoAttachReuseportCbpf, fprog);
            }
        }

        /// <summary>A client socket of the group's family, on an ephemeral loopback port (a 4-tuple of its own).</summary>
        /// <returns>The socket (the caller disposes it).</returns>
        public Socket Client()
        {
            var c = new Socket(address.AddressFamily, SocketType.Dgram, ProtocolType.Udp);
            c.Bind(new IPEndPoint(address, 0));
            return c;
        }

        /// <summary>Sends a datagram to the group and finds the one socket it landed on (its octets read back whole).</summary>
        /// <param name="from">The client socket.</param>
        /// <param name="datagram">The datagram.</param>
        /// <returns>The index of the socket that took it.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">No socket took it within 2 s, another took one too, or its octets
        /// came back changed.</exception>
        public int Deliver(Socket from, byte[] datagram)
        {
            from.SendTo(datagram, new IPEndPoint(address, port));
            var readable = new List<Socket>(sockets);
            Socket.Select(readable, null, null, 2_000_000);
            Assert.Single(readable);
            int index = Array.IndexOf(sockets, readable[0]);
            byte[] buffer = new byte[2048];
            int n = readable[0].Receive(buffer);
            Assert.Equal(datagram, buffer[..n]);
            Assert.All(sockets, s => Assert.Equal(0, s.Available));
            return index;
        }

        /// <summary>Closes the group's sockets.</summary>
        public void Dispose()
        {
            foreach (Socket s in sockets)
            {
                s?.Dispose();
            }
        }
    }
}
