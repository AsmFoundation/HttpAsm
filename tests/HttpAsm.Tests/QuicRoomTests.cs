using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4g) httpasm_quic_config.room as a test gives it to its connections: memory with a guard behind each block, what comes back
/// filled with 0xA5 and kept until the end, so that a connection that reads it afterwards reads that. It counts what is out, remembers what was
/// asked for, and may have none.
/// </summary>
internal sealed unsafe class RoomKeeper : IDisposable
{
    /// <summary>The guard's octets.</summary>
    private const int Guard = 64;

    /// <summary>What is out, and its octets.</summary>
    private readonly Dictionary<nint, nuint> given = [];

    /// <summary>What came back: freed with the keeper.</summary>
    private readonly List<nint> back = [];

    /// <summary>This keeper's handle: the callback's context.</summary>
    private GCHandle handle;

    /// <summary>Makes one that has memory.</summary>
    public RoomKeeper() => handle = GCHandle.Alloc(this);

    /// <summary>The octets of every request, in order, those it refused among them.</summary>
    public List<nuint> Asked { get; } = [];

    /// <summary>It has none: every request is answered with NULL.</summary>
    public bool Empty { get; set; }

    /// <summary>The blocks that are out.</summary>
    public int Out => given.Count;

    /// <summary>What a connection did wrong: memory given back that was not out, or written past its end.</summary>
    public List<string> Failures { get; } = [];

    /// <summary>The configuration's callback and context.</summary>
    public QuicConfigSetter Settings => c =>
    {
        c->Room = &Room;
        c->RoomContext = (void*)GCHandle.ToIntPtr(handle);
    };

    /// <summary>The callback (httpasm_quic_room_fn).</summary>
    /// <param name="context">The keeper's handle.</param>
    /// <param name="memory">What comes back, or null.</param>
    /// <param name="octets">What is asked for.</param>
    /// <returns>The memory asked for, or null.</returns>
    [UnmanagedCallersOnly]
    private static void* Room(void* context, void* memory, nuint octets)
    {
        var keeper = (RoomKeeper)GCHandle.FromIntPtr((nint)context).Target!;
        if (memory is not null)
        {
            keeper.TakeBack((byte*)memory, octets);
            return null;
        }

        keeper.Asked.Add(octets);
        if (keeper.Empty)
        {
            return null;
        }

        byte* given = (byte*)NativeMemory.Alloc(octets + Guard);
        new Span<byte>(given, checked((int)octets + Guard)).Fill(0x5A);
        keeper.given.Add((nint)given, octets);
        return given;
    }

    /// <summary>Takes a block back: its guard looked at, its octets made unreadable for what they were.</summary>
    /// <param name="memory">The block.</param>
    /// <param name="octets">0, as the contract has it.</param>
    private void TakeBack(byte* memory, nuint octets)
    {
        if (octets != 0 || !given.Remove((nint)memory, out nuint size))
        {
            Failures.Add($"{(nint)memory:x} given back with {octets} octets asked for, and it was {(octets != 0 ? "a request" : "not out")}");
            return;
        }

        if (new Span<byte>(memory + size, Guard).ContainsAnyExcept((byte)0x5A))
        {
            Failures.Add($"written past the end of {size} octets");
        }

        new Span<byte>(memory, checked((int)size)).Fill(0xA5);
        back.Add((nint)memory);
    }

    /// <summary>Frees what came back, and what never did.</summary>
    public void Dispose()
    {
        foreach (nint memory in back.Concat(given.Keys))
        {
            NativeMemory.Free((void*)memory);
        }

        handle.Free();
    }
}

/// <summary>
/// (M5's client, C4g) What a QUIC receiver holds: RFC 9000 2.2 has it "buffer any data that is received out of order, up to the advertised
/// flow control limit". The connection's own memory has config.reassembly's octets for that; past them the pool moves into memory of
/// config.room's, as far as the receive window goes, and out of it once nothing waits. The packets are the tests' own, sealed under the client's
/// keys, so that each comes when and with what a test says.
/// </summary>
public sealed unsafe class QuicRoomTests
{
    /// <summary>The octets of a pool's block.</summary>
    private const int Block = QuicApi.PoolBlock;

    /// <summary>A block's octets, its record and its bit in the map: what the pool asks for, a block, times eight.</summary>
    private const int BlockBits = (Block + 32) * 8 + 1;

    /// <summary>A connected pair whose server's room is a keeper's, and the packets a test sends that server.</summary>
    private sealed class Receiver : IDisposable
    {
        /// <summary>The next packet's number: past any the client's own took.</summary>
        private ulong next = 1_000;

        /// <summary>Reads the server's packets.</summary>
        private readonly QuicWire.Track track = new();

        /// <summary>The protocols.</summary>
        private readonly QuicWorld world = new();

        /// <summary>The server's configuration and the client's.</summary>
        private readonly QuicSide server, client;

        /// <summary>What the server acknowledged so far.</summary>
        private readonly HashSet<ulong> acknowledged = [];

        /// <summary>Connects them.</summary>
        /// <param name="window">The server's receive window, the connection's and each stream's.</param>
        /// <param name="own">config.reassembly.</param>
        /// <param name="room">Whether it has a room.</param>
        public Receiver(ulong window, uint own, bool room = true)
        {
            QuicParams parameters = QuicSide.DefaultParams();
            parameters.InitialMaxData = window;
            parameters.InitialMaxStreamDataBidiRemote = window;
            server = new QuicSide(world, true, parameters: parameters, configure: c =>
            {
                c->Reassembly = own;
                if (room)
                {
                    Room.Settings(c);
                }
            });
            client = new QuicSide(world, false);
            Link = new QuicLink(client, server) { ServerConsumes = true };
            Link.Run();
            Assert.True(Link.Server?.State == QuicApi.StateConnected, Link.Describe());
        }

        /// <summary>The keeper.</summary>
        public RoomKeeper Room { get; } = new();

        /// <summary>The link.</summary>
        public QuicLink Link { get; }

        /// <summary>The server's connection.</summary>
        public QuicEndpoint Server => Link.Server!;

        /// <summary>The STREAM events the last packet's call told.</summary>
        public List<QuicSeen> Told { get; private set; } = [];

        /// <summary>Hands the server a packet with these frames.</summary>
        /// <param name="frames">The frames.</param>
        /// <returns>The packet's number.</returns>
        public ulong Take(params byte[] frames)
        {
            (byte[] secret, int suite) = Link.SealedUnder(true, 3)!.Value;
            byte[] packet = QuicWire.Short(QuicApi.V1, Server.Scid, next, [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite, secret);
            Told = [.. Server.Receive(packet, Link.Now).Where(e => e.Kind == QuicApi.EventStream)];
            return next++;
        }

        /// <summary>Hands the server a stretch of stream 0 cut into frames of one length, as many a packet as 1,100 octets hold.</summary>
        /// <param name="data">The stream's octets.</param>
        /// <param name="from">The stretch's first.</param>
        /// <param name="to">Its end: the stream's own ends it.</param>
        /// <param name="piece">A frame's octets.</param>
        /// <returns>How many of the packets the server acknowledged, and how many there were.</returns>
        public (int Acknowledged, int Sent) TakeCut(byte[] data, int from, int to, int piece)
        {
            List<ulong> sent = [];
            List<byte> frames = [];
            for (int at = from; at < to; at += piece)
            {
                int length = Math.Min(piece, to - at);
                frames.AddRange(Stream(0, at, data.AsSpan(at, length), at + length == data.Length));
                if (frames.Count + piece + 10 > 1_100 || at + length == to)
                {
                    sent.Add(Take([.. frames]));
                    frames.Clear();
                }
            }

            return (sent.Count(Acknowledges), sent.Count);
        }

        /// <summary>Whether the server acknowledges a packet: its acknowledgments sent, if any are due.</summary>
        /// <param name="number">The packet's number.</param>
        /// <returns>True when it does.</returns>
        public bool Acknowledges(ulong number)
        {
            Link.Now += 100_000;                                    // (past max_ack_delay)
            Server.Expire(Link.Now);
            foreach (byte[] datagram in Server.Send(Link.Now))
            {
                foreach (QuicWire.Packet packet in QuicWire.Read(datagram, false, Link, Link.InitialIds, 8, track))
                {
                    foreach ((ulong low, ulong high) in packet.Frames.Where(f => f.Type is 0x02 or 0x03).SelectMany(QuicWire.AckRanges))
                    {
                        for (ulong n = low; n <= high; n++)
                        {
                            acknowledged.Add(n);
                        }
                    }
                }
            }

            return acknowledged.Contains(number);
        }

        /// <summary>The whole link ends: the connections wiped, the keeper asked what is wrong.</summary>
        public void Dispose()
        {
            Link.Dispose();
            server.Dispose();
            client.Dispose();
            world.Dispose();
            Room.Dispose();
        }
    }

    /// <summary>A STREAM frame of the client's (RFC 9000 19.8), its offset and length given.</summary>
    /// <param name="stream">The stream.</param>
    /// <param name="offset">Where its octets lie.</param>
    /// <param name="octets">They.</param>
    /// <param name="fin">They end the stream.</param>
    /// <returns>The frame.</returns>
    private static byte[] Stream(ulong stream, int offset, ReadOnlySpan<byte> octets, bool fin = false) =>
        [(byte)(fin ? 0x0F : 0x0E), .. TlsQuic.Varint(stream), .. TlsQuic.Varint((ulong)offset), .. TlsQuic.Varint((ulong)octets.Length), .. octets];

    /// <summary>A stream's octets: none like another's at its offset for 65,000 octets.</summary>
    /// <param name="length">How many.</param>
    /// <param name="seed">The stream's.</param>
    /// <returns>They.</returns>
    private static byte[] Pattern(int length, int seed = 0) => [.. Enumerable.Range(0, length).Select(i => (byte)((i * 31) + (i >> 8) + (i >> 16) + (seed * 101)))];

    /// <summary>Asserts that a stream told these octets and its end.</summary>
    /// <param name="r">The receiver.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="expected">The octets.</param>
    private static void AssertTold(Receiver r, ulong stream, byte[] expected)
    {
        (byte[] data, bool fin) = r.Server.Delivered(stream);
        Assert.True(fin, $"no end after {data.Length} octets");
        Assert.True(data.AsSpan().SequenceEqual(expected), $"the octets differ at {data.AsSpan().CommonPrefixLength(expected)}");
    }

    /// <summary>
    /// A stream of 1 MiB whose first octets are lost: all that follows them is held and acknowledged, however little of the connection's own memory is
    /// for it, and told in order once they come. The pool grows in few steps - each asks for four times the blocks and 512 more -, is told
    /// from until the next call, and is in the connection's own memory again then: the second stream finds it as the first did.
    /// (Until 2026-12-23 a server held 32 KiB and dropped the rest unacknowledged: .NET's client, which sends new data before what it lost, waited
    /// for ever.)
    /// </summary>
    /// <param name="own">config.reassembly.</param>
    /// <param name="window">The receive window: the largest a limit can name does not make the pool's bound smaller.</param>
    [Theory]
    [InlineData(0U, 4UL << 20)]
    [InlineData(256U, 4UL << 20)]
    [InlineData(256U, (1UL << 62) - 1)]
    [Requirement("RFC9000-2.2-2")]
    public void HoldsWhatFlowControlLetCome(uint own, ulong window)
    {
        Platform.RequireLinuxX64();
        using var r = new Receiver(window, own);
        int blocks = (int)(own == 0 ? 32_768 : own) / Block;
        List<nuint> steps = [];
        for (int held = blocks; held < (1 << 20) / Block; steps.Add((nuint)(((held * BlockBits) + 7) / 8)))
        {
            held = ((held * 4) + 512) & -64;
        }

        for (ulong stream = 0; stream <= 4; stream += 4)
        {
            byte[] data = Pattern(1 << 20, (int)stream);
            r.Room.Asked.Clear();
            ulong last = 0;
            for (int at = 1_024; at < data.Length; at += 1_024)
            {
                last = r.Take(Stream(stream, at, data.AsSpan(at, 1_024), at + 1_024 == data.Length));
                if (at % 65_536 == 0)
                {
                    Assert.True(r.Acknowledges(last), $"the octets at {at} were dropped");
                }
            }

            Assert.True(r.Acknowledges(last), "the last octets were dropped");
            Assert.Equal(steps, r.Room.Asked);
            Assert.Equal(1, r.Room.Out);                            // (what it outgrew went back)
            Assert.Empty(r.Server.Delivered(stream).Data);
            r.Take(Stream(stream, 0, data.AsSpan(0, 1_024)));
            AssertTold(r, stream, data);
            Assert.Equal(1, r.Room.Out);                            // (its events pointed into it)
            r.Server.Expire(r.Link.Now);
            Assert.Equal(0, r.Room.Out);
        }

        Assert.Empty(r.Room.Failures);
    }

    /// <summary>
    /// The room asked for ends where flow control does, whatever a peer makes of it: five quarters of the receive window and 512 blocks. Octets
    /// sent one by one, with one left out between each and the next, take a block each: the window's 64 KiB would take 8 MiB. Past the
    /// bound they are dropped, unacknowledged, and the connection goes on: what fills the gaps is told with all that was held.
    /// </summary>
    [Fact]
    public void AsksForNoMoreThanItsWindow()
    {
        Platform.RequireLinuxX64();
        const int window = 65_536, most = ((window * 5 / 4 / Block) + 512) & -64, each = 100;
        using var r = new Receiver(window, Block);
        byte[] data = Pattern(window);
        var taken = new List<(ulong Packet, int From)>();
        for (int at = 1; at < 3_000; at += 2 * each)
        {
            taken.Add((r.Take([.. Enumerable.Range(0, each).SelectMany(i => Stream(0, at + (2 * i), data.AsSpan(at + (2 * i), 1)))]), at));
        }

        r.Acknowledges(0);
        foreach ((ulong packet, int from) in taken)
        {
            Assert.Equal((from / 2) + each <= most, r.Acknowledges(packet));
        }

        Assert.True(taken.Count > (most / each) + 1);               // (the bound was met)
        Assert.Equal((nuint)(((long)most * BlockBits + 7) / 8), r.Room.Asked.Max());
        r.Take(Stream(0, 0, data.AsSpan(0, 1_000)));
        Assert.Equal(data[..1_000], r.Server.Delivered(0).Data[..1_000]);
        r.Take(Stream(0, 1_000, data.AsSpan(1_000, 1_000)));
        for (int at = 2_000; at < window; at += 1_000)
        {
            int length = Math.Min(1_000, window - at);
            r.Take(Stream(0, at, data.AsSpan(at, length), at + length == window));
        }

        AssertTold(r, 0, data);
        Assert.Empty(r.Room.Failures);
    }

    /// <summary>
    /// With no memory to be had what finds no place is dropped, unacknowledged, as with no room at all, and nothing else of the connection
    /// suffers: the packet that comes again once there is some is held.
    /// </summary>
    /// <param name="room">A room that has nothing, or none.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9000-13.1-1")]
    public void DropsWhatFindsNoRoom(bool room)
    {
        Platform.RequireLinuxX64();
        using var r = new Receiver(1 << 20, Block, room);
        r.Room.Empty = true;
        byte[] data = Pattern(3 * Block);
        byte[] middle = Stream(0, Block, data.AsSpan(Block, Block)), end = Stream(0, 2 * Block, data.AsSpan(2 * Block, Block), fin: true);
        Assert.True(r.Acknowledges(r.Take(middle)));
        Assert.False(r.Acknowledges(r.Take(end)));
        Assert.Equal(room ? 1 : 0, r.Room.Asked.Count);
        r.Room.Empty = false;
        Assert.Equal(room, r.Acknowledges(r.Take(end)));
        r.Take(Stream(0, 0, data.AsSpan(0, Block)));
        if (!room)
        {
            r.Take(end);
        }

        AssertTold(r, 0, data);
        Assert.Empty(r.Room.Failures);
    }

    /// <summary>
    /// What a call tells stays where it is until the next call, though the pool moves within it: a datagram whose first frame makes a stream's
    /// held octets whole, told from memory of the room's, and whose second needs more blocks than are free. What the pool left is still the
    /// events' after the call - it went back filled with other octets if it went back at all -, and goes back in the next.
    /// </summary>
    [Fact]
    public void KeepsWhatItToldUntilTheNextCall()
    {
        Platform.RequireLinuxX64();
        using var r = new Receiver(4 << 20, Block);
        byte[] data = Pattern(512 * Block), other = Pattern(8 * Block, 7);
        for (int at = Block; at < data.Length; at += Block)
        {
            r.Take(Stream(0, at, data.AsSpan(at, Block), at + Block == data.Length));
        }

        r.Take(Stream(4, Block, other.AsSpan(Block, Block)));       // (the last free block of 512 + 4, in whole qwords 512)
        Assert.Single(r.Room.Asked);
        r.Take([.. Stream(0, 0, data.AsSpan(0, Block)), .. Stream(4, 3 * Block, other.AsSpan(3 * Block, 2 * Block))]);
        Assert.Equal(2, r.Room.Asked.Count);                        // (it moved in that call,)
        Assert.Equal(2, r.Room.Out);                                // (and what it left is out as long as the events' octets are)
        AssertTold(r, 0, data);
        r.Server.Expire(r.Link.Now);
        Assert.Equal(1, r.Room.Out);                                // (the other stream's octets wait)
        r.Take(Stream(4, 0, other.AsSpan(0, Block)));
        r.Take(Stream(4, 2 * Block, other.AsSpan(2 * Block, Block)));
        r.Take(Stream(4, 5 * Block, other.AsSpan(5 * Block, 3 * Block), fin: true));
        AssertTold(r, 4, other);
        r.Server.Expire(r.Link.Now);
        Assert.Equal(0, r.Room.Out);
        Assert.Empty(r.Room.Failures);
    }

    /// <summary>
    /// One call moves the pool out of memory of the room's once: a datagram of 2,700 pieces apart finds 2,560 blocks, and what it needs past them is
    /// dropped with it, unacknowledged. The next call gives back what the pool left, and has room for the rest.
    /// </summary>
    [Fact]
    public void LeavesTheRoomsMemoryOnceACall()
    {
        Platform.RequireLinuxX64();
        const int pieces = 2_700, held = 2_560;
        using var r = new Receiver(4 << 20, Block);
        byte[] data = Pattern(2 * pieces);
        byte[] Pieces(int from, int to) => [.. Enumerable.Range(from, to - from).SelectMany(i => Stream(0, (2 * i) + 1, data.AsSpan((2 * i) + 1, 1)))];
        ulong all = r.Take(Pieces(0, pieces));
        Assert.Equal(2, r.Room.Asked.Count);
        Assert.Equal(2, r.Room.Out);
        Assert.False(r.Acknowledges(all));
        Assert.Equal(1, r.Room.Out);
        Assert.True(r.Acknowledges(r.Take(Pieces(held, pieces))));
        Assert.Equal(3, r.Room.Asked.Count);
        for (int at = 0; at < data.Length; at += 1_000)
        {
            int length = Math.Min(1_000, data.Length - at);
            r.Take(Stream(0, at, data.AsSpan(at, length), at + length == data.Length));
        }

        while (r.Server.Deadline() == 0)
        {
            r.Server.Expire(r.Link.Now);                            // (more events than a call's array takes)
        }

        AssertTold(r, 0, data);
        r.Server.Expire(r.Link.Now);
        Assert.Equal(0, r.Room.Out);
        Assert.Empty(r.Room.Failures);
    }

    /// <summary>
    /// An expire that gives memory back still works by the time it was called with: with octets of the server's own in flight and their probe
    /// timeout not yet due, none runs out; at the timeout's own time one does.
    /// </summary>
    [Fact]
    public void KeepsItsTimeWhileItGivesBack()
    {
        Platform.RequireLinuxX64();
        using var r = new Receiver(1 << 20, Block);
        byte[] data = Pattern(8 * Block);
        for (int round = 0; round < 2; round++)
        {
            ulong stream = (ulong)round * 4;
            Assert.Equal(0, r.Server.Write((ulong)r.Server.OpenStream(), new byte[10]));
            Assert.NotEmpty(r.Server.Send(r.Link.Now));
            uint probes = QuicLoss.PtoCount(r.Server);
            r.Take(Stream(stream, Block, data.AsSpan(Block, 7 * Block), fin: true));
            r.Take(Stream(stream, 0, data.AsSpan(0, Block)));
            AssertTold(r, stream, data);
            Assert.Equal(1, r.Room.Out);
            ulong due = r.Server.TimerDeadline();
            Assert.True(due > r.Link.Now && due != ulong.MaxValue, $"due at {due}, now {r.Link.Now}");
            if (round == 0)
            {
                r.Server.Expire(r.Link.Now);
                Assert.Equal(probes, QuicLoss.PtoCount(r.Server));
            }
            else
            {
                while (QuicLoss.PtoCount(r.Server) == probes && r.Server.TimerDeadline() is var next && next != ulong.MaxValue)
                {
                    r.Link.Now = Math.Max(r.Link.Now, next);
                    r.Server.Expire(r.Link.Now);
                    r.Server.Send(r.Link.Now);
                }

                Assert.Equal(probes + 1, QuicLoss.PtoCount(r.Server));
            }

            Assert.Equal(0, r.Room.Out);
        }

        Assert.Empty(r.Room.Failures);
    }

    /// <summary>What still waits when a stream is reset, or the connection wiped, goes with it, and the memory back.</summary>
    /// <param name="wiped">The connection is wiped; else the stream reset.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GivesItsMemoryBackWithWhatWaits(bool wiped)
    {
        Platform.RequireLinuxX64();
        RoomKeeper room;
        using (var r = new Receiver(1 << 20, Block))
        {
            room = r.Room;
            byte[] data = Pattern(100 * Block);
            for (int at = Block; at < data.Length; at += 4 * Block)
            {
                r.Take(Stream(0, at, data.AsSpan(at, Math.Min(4 * Block, data.Length - at))));
            }

            Assert.Equal(1, room.Out);
            if (wiped)
            {
                Native.QuicWipe(r.Server.Connection);
            }
            else
            {
                r.Take([0x04, 0, 0, .. TlsQuic.Varint((ulong)data.Length)]);
                r.Server.Expire(r.Link.Now);
            }

            Assert.Equal(0, room.Out);
            Assert.Empty(room.Failures);
        }
    }

    /// <summary>
    /// What comes in order behind a gap fills the blocks it takes, however small its frames, and is told as one once the gap fills: 65,280 octets
    /// find place in the 255 blocks they fill. What is held already takes nothing more when it comes again, however it is cut then. (A block for
    /// each frame would have dropped all but the first 255.)
    /// </summary>
    /// <param name="piece">A frame's octets.</param>
    [Theory]
    [InlineData(40)]
    [InlineData(300)]
    [InlineData(1_050)]
    [Requirement("RFC9000-2.2-2")]
    public void FillsTheBlocksItTakes(int piece)
    {
        Platform.RequireLinuxX64();
        const int length = 65_536;
        using var r = new Receiver(length, length - Block, room: false);
        byte[] data = Pattern(length);
        foreach (int cut in new[] { piece, Block, 77, 1_000 })
        {
            (int acknowledged, int sent) = r.TakeCut(data, Block, length, cut);
            Assert.True(acknowledged == sent, $"{sent - acknowledged} of {sent} packets of {cut}-octet frames were dropped");
            Assert.Empty(r.Told);
        }

        r.Take(Stream(0, 0, data.AsSpan(0, Block)));
        Assert.Equal([(0UL, (ulong)Block, 0U), (Block, length - Block, QuicApi.EfFin)], r.Told.Select(e => (e.B, e.Length, e.Flags & QuicApi.EfFin)));
        AssertTold(r, 0, data);
    }

    /// <summary>
    /// A frame over what is held is held where that is not: four blocks take three pieces with holes between them, the frame that covers them all -
    /// the octets before the first, then each hole's in the block before it -, and what follows it. No octet lies in two blocks, or the last ones
    /// would find none.
    /// </summary>
    [Fact]
    public void HoldsEachOctetOnce()
    {
        Platform.RequireLinuxX64();
        using var r = new Receiver(1 << 20, 4 * Block, room: false);
        byte[] data = Pattern(500);
        foreach ((int from, int to) in new[] { (300, 310), (320, 330), (340, 350), (290, 400), (400, 500), (295, 345), (290, 500) })
        {
            Assert.True(r.Acknowledges(r.Take(Stream(0, from, data.AsSpan(from, to - from), to == data.Length))), $"{from} to {to} was dropped");
        }

        r.Take(Stream(0, 0, data.AsSpan(0, 290)));
        Assert.Equal([0UL, 290UL, 300UL, 320UL, 340UL], r.Told.Select(e => e.B));
        AssertTold(r, 0, data);
    }

    /// <summary>
    /// Three streams' octets cut into pieces of any length, some twice, some overlapping, in any order: each octet is told once, in its place,
    /// whatever the pool went through.
    /// </summary>
    /// <param name="seed">The order's.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(5)]
    [InlineData(6)]
    [InlineData(7)]
    [InlineData(8)]
    [Requirement("RFC9000-2.2-2", "RFC9000-2.2-4#1")]
    public void PutsEveryOctetInItsPlace(int seed)
    {
        Platform.RequireLinuxX64();
        var random = new Random(seed);
        using var r = new Receiver(4 << 20, (uint)(Block << random.Next(6)));
        byte[][] data = [.. Enumerable.Range(0, 3).Select(i => Pattern(150_000 + random.Next(50_000), i))];
        var pieces = new List<(int Stream, int From, int To)>();
        for (int s = 0; s < data.Length; s++)
        {
            for (int at = 0; at < data[s].Length;)
            {
                int to = Math.Min(data[s].Length, at + 1 + random.Next(random.Next(4) == 0 ? 20 : 1_100));
                pieces.Add((s, Math.Max(0, at - random.Next(3) * random.Next(100)), to));
                if (random.Next(10) == 0)
                {
                    pieces.Add((s, at, to));
                }

                at = to;
            }
        }

        // Mostly in order, as a network has them, with a fifth of them anywhere; each stream's first piece the last of all.
        (int Stream, int From, int To)[] order = [.. pieces.Select((p, i) => (Piece: p, At: p.From == 0 ? int.MaxValue
            : random.Next(5) == 0 ? random.Next(pieces.Count) : i)).OrderBy(x => x.At).Select(x => x.Piece)];
        foreach ((int s, int from, int to) in order)
        {
            r.Take(Stream((ulong)s * 4, from, data[s].AsSpan(from, Math.Min(to - from, 1_100)), to == data[s].Length && to - from <= 1_100));
            if (to - from > 1_100)
            {
                r.Take(Stream((ulong)s * 4, from + 1_100, data[s].AsSpan(from + 1_100, to - from - 1_100), to == data[s].Length));
            }
        }

        while (r.Server.Deadline() == 0)
        {
            r.Server.Expire(r.Link.Now);                            // (more events than a call's array takes: a piece each)
        }

        for (int s = 0; s < data.Length; s++)
        {
            AssertTold(r, (ulong)s * 4, data[s]);
        }

        Assert.NotEmpty(r.Room.Asked);
        r.Server.Expire(r.Link.Now);
        Assert.Equal(0, r.Room.Out);
        Assert.Empty(r.Room.Failures);
    }

    /// <summary>
    /// A datagram's octets may take 4,096 steps along what a stream holds, no more: where a peer makes thousands of holes, a frame that belongs
    /// deep among them is dropped, unacknowledged, rather than paid for by every datagram. What comes behind them all needs no step, however
    /// many they are - the last of them come again, too -, and one that was too deep is near once what lies before it was told.
    /// </summary>
    [Fact]
    public void TakesSoManyStepsADatagram()
    {
        Platform.RequireLinuxX64();
        const int holes = 4_300, apart = 300;
        using var r = new Receiver(4 << 20, 0);
        byte[] data = Pattern((holes + 1) * apart);
        byte[] One(int hole, int offset = 0) => Stream(0, ((hole + 1) * apart) + offset, data.AsSpan(((hole + 1) * apart) + offset, 1));
        ulong last = 0;
        for (int i = 0; i < holes; i += 50)
        {
            last = r.Take([.. Enumerable.Range(i, 50).SelectMany(h => One(h))]);
        }

        Assert.True(r.Acknowledges(last));
        Assert.True(r.Acknowledges(r.Take(One(holes - 1))));
        // Between two holes: past each octet held before the place, and the one behind it.
        Assert.True(r.Acknowledges(r.Take(One(4_094, 100))));
        Assert.False(r.Acknowledges(r.Take(One(4_096, 100))));
        Assert.True(r.Acknowledges(r.Take(One(2_000, 100))));
        Assert.False(r.Acknowledges(r.Take([.. One(2_047, 100), .. One(2_045, 100)])));   // (the two together)
        Assert.True(r.Acknowledges(r.Take([.. One(2_010, 100), .. One(2_010, 200)])));
        for (int at = 0; at < 1_000 * apart; at += 1_000)
        {
            r.Take(Stream(0, at, data.AsSpan(at, 1_000)));
        }

        Assert.True(r.Acknowledges(r.Take(One(4_096, 100))));
        for (int at = 1_000 * apart; at < data.Length; at += 1_000)
        {
            int length = Math.Min(1_000, data.Length - at);
            r.Take(Stream(0, at, data.AsSpan(at, length), at + length == data.Length));
        }

        AssertTold(r, 0, data);
        Assert.Empty(r.Room.Failures);
    }

    /// <summary>The library's own room is the heap: what it gives can be written whole, and it takes it back.</summary>
    [Fact]
    public void GivesTheHeap()
    {
        Platform.RequireLinuxX64();
        byte* memory = (byte*)Native.QuicRoom(null, null, 100_000);
        Assert.True(memory is not null && ((nint)memory & 15) == 0);
        new Span<byte>(memory, 100_000).Fill(1);
        Native.QuicRoom(null, memory, 0);
    }
}
