using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// The QUIC connection's streams in their corners (M4 step 4b's coverage run): frames owed while the frame records are
/// full, a packet's end falling inside a frame of every kind (and, M4 step 12c, a server's tickets leaving its control
/// frames every room from none up), the reassembly pool's runs of blocks, data told behind data
/// that waited, the events array too small for news, the stream index under churn, 0-RTT without remembered parameters
/// and with a server's larger ones, and 0-RTT data held out of order on a server. The forged-server helpers are the
/// other part's (<see cref="Forge"/>, <see cref="Ack"/>, <see cref="Frames"/>).
/// </summary>
public sealed unsafe partial class QuicStreamEdgeTests
{
    /// <summary>A STREAM frame (RFC 9000 19.8) with its Offset and Length fields always present (type 0x0e, 0x0f with the
    /// FIN).</summary>
    /// <param name="id">The stream.</param>
    /// <param name="offset">The first octet's offset.</param>
    /// <param name="data">The octets (none: an empty frame, which opens a stream or carries a FIN alone).</param>
    /// <param name="fin">The stream's FIN after them.</param>
    /// <returns>The frame.</returns>
    private static byte[] StreamFrame(ulong id, ulong offset, byte[] data, bool fin = false)
    {
        List<byte> f = [(byte)(0x0e | (fin ? 1 : 0))];
        QuicModel.PutVarint(f, id);
        QuicModel.PutVarint(f, offset);
        QuicModel.PutVarint(f, (ulong)data.Length);
        f.AddRange(data);
        return [.. f];
    }

    /// <summary>The client's packets until it has nothing more to send now: httpasm_quic_send writes a burst of
    /// equal-sized datagrams, so a short datagram ends one and what follows waits for the next call.</summary>
    /// <param name="link">The link.</param>
    /// <param name="now">The clock for every call.</param>
    /// <param name="track">The test's packet-number tracker (every client packet goes through it).</param>
    /// <returns>The packets, in order.</returns>
    /// <exception cref="InvalidOperationException">64 calls each sent something: the client never ran dry.</exception>
    private static List<QuicWire.Packet> Drain(QuicLink link, ulong now, QuicWire.Track track)
    {
        List<QuicWire.Packet> packets = [];
        for (int call = 0; call < 64; call++)
        {
            List<byte[]> burst = link.Client.Send(now);
            if (burst.Count == 0)
            {
                return packets;
            }

            packets.AddRange(burst.SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track)));
        }

        throw new InvalidOperationException("the client never ran out of packets to send");
    }

    /// <summary>A frame of a type and integer fields alone (RESET_STREAM, MAX_STREAM_DATA, MAX_STREAMS ...), each field
    /// in its shortest varint.</summary>
    /// <param name="type">The frame type.</param>
    /// <param name="fields">Its fields in order.</param>
    /// <returns>The frame.</returns>
    private static byte[] Frame(ulong type, params ulong[] fields)
    {
        List<byte> f = [];
        QuicModel.PutVarint(f, type);
        foreach (ulong v in fields)
        {
            QuicModel.PutVarint(f, v);
        }

        return [.. f];
    }

    /// <summary>
    /// DATA_BLOCKED owed while the frame records are full waits like the frames of the other kinds: the server's
    /// connection credit is 100 octets; stream 0 (urgency 3) takes it, and 600 one-octet datagrams at urgency 7 fill the
    /// rest of the packets - the stream finds no credit in the second packet (DATA_BLOCKED owed there, after that
    /// packet's control frames went; the send path asked nothing of the streams while datagrams were queued) and the
    /// datagrams take the last of the 512 records. The forged server's PING gets an ACK without it; its acknowledgment of
    /// those packets lets DATA_BLOCKED go, at 100.
    /// </summary>
    [Fact]
    public void HoldsDataBlockedWhileItsRecordsAreFull()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxData = 100;
        narrow.MaxDatagramFrameSize = 1200;
        narrow.Present |= 1UL << 0x20;
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: narrow);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.Priority(QuicApi.Datagrams, 7));
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[200]));
        for (int i = 0; i < 600; i++)
        {
            Assert.True(link.Client.SendDatagram([(byte)i]) >= 0);
        }

        var track = new QuicWire.Track();
        List<QuicWire.Packet> sent = Drain(link, link.Now, track);
        List<QuicModel.Frame> frames = [.. sent.SelectMany(p => p.Frames)];
        Assert.Equal(512, frames.Count(f => f.Type is (>= 0x08 and <= 0x0f) or 0x30 or 0x31));
        Assert.DoesNotContain(frames, f => f.Type == 0x14);
        Forge(link, [0x01]);
        link.Client.Expire(link.Now + 1_000_000);
        List<QuicModel.Frame> held = [.. Drain(link, link.Now + 1_000_000, track).SelectMany(p => p.Frames)];
        Assert.Contains(held, f => f.Type is 0x02 or 0x03);
        Assert.DoesNotContain(held, f => f.Type == 0x14);
        Forge(link, Ack([.. sent.Select(p => p.Pn)]));
        Assert.Contains(Drain(link, link.Now + 1_000_000, track).SelectMany(p => p.Frames), f => f.Type == 0x14 && f.V1 == 100);
    }

    /// <summary>
    /// A DATA_BLOCKED whose limit rose before it could go is dropped, not written at the new limit (RFC 9000 19.12-1: sent
    /// when the sender "is unable" to send; 13.3: "only while the sender is blocked"): <see
    /// cref="HoldsDataBlockedWhileItsRecordsAreFull"/>'s client, DATA_BLOCKED owed at 100 while its frame records are full;
    /// then the server's acknowledgment of those packets comes with MAX_DATA 300, so the records free and the limit rises
    /// in one read. The next burst carries the 100 octets that waited and no DATA_BLOCKED - neither at 100, which the
    /// connection left, nor at 300, which it is not blocked at (the frame took the limit as its packet was written, and so
    /// went at 300 before the fix). Then 200 octets more block the stream at 300, and DATA_BLOCKED goes there, once: the
    /// dropped frame marked no limit as told.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.12-1")]
    public void DropsADataBlockedItsLimitOutgrew()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxData = 100;
        narrow.MaxDatagramFrameSize = 1200;
        narrow.Present |= 1UL << 0x20;
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: narrow);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.Priority(QuicApi.Datagrams, 7));
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[200]));
        for (int i = 0; i < 600; i++)
        {
            Assert.True(link.Client.SendDatagram([(byte)i]) >= 0);
        }

        var track = new QuicWire.Track();
        List<QuicWire.Packet> sent = Drain(link, link.Now, track);
        List<QuicModel.Frame> frames = [.. sent.SelectMany(p => p.Frames)];
        // (as in HoldsDataBlockedWhileItsRecordsAreFull: the records ran out with DATA_BLOCKED owed and not written)
        Assert.Equal(512, frames.Count(f => f.Type is (>= 0x08 and <= 0x0f) or 0x30 or 0x31));
        Assert.Equal(100, frames.Where(f => f.Type is >= 0x08 and <= 0x0f).Sum(f => f.Data?.Length ?? 0));
        Assert.DoesNotContain(frames, f => f.Type == 0x14);
        Forge(link, [.. Ack([.. sent.Select(p => p.Pn)]), .. Frame(0x10, 300)]);
        List<QuicModel.Frame> after = [.. Drain(link, link.Now, track).SelectMany(p => p.Frames)];
        Assert.Equal(100, after.Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0).Sum(f => f.Data?.Length ?? 0));
        Assert.DoesNotContain(after, f => f.Type == 0x14);
        Assert.Equal(0u, QuicLoss.ConnOwed(link.Client) & 0x08);                 // its debt gone with it (CO_DATA_BLOCKED)
        Assert.Equal(0, link.Client.Write(0, new byte[200]));
        List<QuicModel.Frame> blocked = [.. Drain(link, link.Now, track).SelectMany(p => p.Frames)];
        Assert.Equal(100, blocked.Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0).Sum(f => f.Data?.Length ?? 0));
        Assert.Single(blocked, f => f.Type == 0x14 && f.V1 == 300);
    }

    /// <summary>
    /// A STREAMS_BLOCKED whose limit rose before it could go is dropped, not written at the new limit (RFC 9000 19.14-1:
    /// sent when the sender "is unable to" open a stream; 13.3: "only while the sender is blocked"): the server allows the
    /// client one stream of the kind; the client opens it, and a second open is refused there (STREAMS_BLOCKED owed at 1);
    /// before the client sends anything the server's MAX_STREAMS raises the limit to 2. The burst that follows carries no
    /// STREAMS_BLOCKED - at 1 the client is no longer, at 2 it never was refused (the frame took the limit as its packet
    /// was written, and so went at 2 before the fix). The second stream opens now; a third is refused at 2, and
    /// STREAMS_BLOCKED goes there, once: the dropped frame marked no limit as told.
    /// </summary>
    /// <param name="unidirectional">The kind: the unidirectional streams' frames (MAX_STREAMS 0x13, STREAMS_BLOCKED 0x17)
    /// or the bidirectional ones' (0x12, 0x16).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-19.14-1")]
    public void DropsAStreamsBlockedItsLimitOutgrew(bool unidirectional)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams one = QuicSide.DefaultParams();
        if (unidirectional)
        {
            one.InitialMaxStreamsUni = 1;
        }
        else
        {
            one.InitialMaxStreamsBidi = 1;
        }

        using var server = new QuicSide(world, true, parameters: one);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        ulong blockedType = unidirectional ? 0x17UL : 0x16UL;
        // the client's streams of the kind: 0, 4, ... bidirectional; 2, 6, ... unidirectional (RFC 9000 2.1)
        long first = unidirectional ? 2 : 0;
        Assert.Equal(first, link.Client.OpenStream(unidirectional));
        Assert.Equal(-1, link.Client.OpenStream(unidirectional));       // refused at 1: STREAMS_BLOCKED owed
        Forge(link, Frame(unidirectional ? 0x13UL : 0x12UL, 2));
        var track = new QuicWire.Track();
        Assert.DoesNotContain(Drain(link, link.Now, track).SelectMany(p => p.Frames), f => f.Type == blockedType);
        Assert.Equal(0u, QuicLoss.ConnOwed(link.Client) & 0x30);                 // its debt gone with it (CO_BLOCKED_*)
        Assert.Equal(first + 4, link.Client.OpenStream(unidirectional));
        Assert.Equal(-1, link.Client.OpenStream(unidirectional));       // refused at 2
        QuicModel.Frame told = Assert.Single(Drain(link, link.Now, track).SelectMany(p => p.Frames), f => f.Type == blockedType);
        Assert.Equal(2UL, told.V1);
    }

    /// <summary>
    /// STREAM_DATA_BLOCKED once per limit (RFC 9000 4.1-10, 19.13): the server lets the client's streams take 100 octets;
    /// 150 written on stream 0 send 100 and owe it at 100; 10 more written while the stream waits at the same limit owe
    /// nothing again; MAX_STREAM_DATA of 400 sends the 60 waiting; a raise to 500 with nothing waiting lists nothing, and
    /// no STREAM frame goes.
    /// </summary>
    [Fact]
    public void SaysAStreamIsBlockedOncePerLimit()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxStreamDataBidiRemote = 100;
        using var server = new QuicSide(world, true, parameters: narrow);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, new byte[150]));
        var track = new QuicWire.Track();
        List<QuicModel.Frame> first = [.. Drain(link, link.Now, track).SelectMany(p => p.Frames)];
        Assert.Equal(100, first.Where(f => f.Type is >= 0x08 and <= 0x0f).Sum(f => f.Data?.Length ?? 0));
        Assert.Single(first, f => f.Type == 0x15 && f.V1 == 0 && f.V2 == 100);
        Assert.Equal(0, link.Client.Write(0, new byte[10]));
        Assert.DoesNotContain(Drain(link, link.Now, track).SelectMany(p => p.Frames), f => f.Type is (>= 0x08 and <= 0x0f) or 0x15);
        Forge(link, Frame(0x11, 0, 400));
        Assert.Contains(Drain(link, link.Now, track).SelectMany(p => p.Frames),
            f => f.Type is >= 0x08 and <= 0x0f && f.V1 == 0 && f.V2 == 100 && f.Data?.Length == 60);
        Forge(link, Frame(0x11, 0, 500));
        Assert.DoesNotContain(Drain(link, link.Now, track).SelectMany(p => p.Frames), f => f.Type is (>= 0x08 and <= 0x0f) or 0x15);
    }

    /// <summary>
    /// A FIN that came before the octets ahead of it is told with the last of them, not before: the forged server's empty
    /// frame with the FIN at 512 (the final size known, nothing held, nothing told), then octets 0-255 (told without the
    /// FIN: 256 octets are still missing), then 256-511 (told with it).
    /// </summary>
    [Fact]
    public void TellsAFinThatCameBeforeTheOctetsBeforeIt()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.DoesNotContain(Forge(link, StreamFrame(1, 512, [], fin: true)), e => e.Kind == QuicApi.EventStream);
        QuicSeen first = Assert.Single(Forge(link, StreamFrame(1, 0, Pattern(256, 1))), e => e.Kind == QuicApi.EventStream);
        Assert.Equal((0UL, 256, 0u), (first.B, first.Data?.Length ?? 0, first.Flags & QuicApi.EfFin));
        QuicSeen last = Assert.Single(Forge(link, StreamFrame(1, 256, Pattern(256, 2))), e => e.Kind == QuicApi.EventStream);
        Assert.Equal((256UL, 256, QuicApi.EfFin), (last.B, last.Data?.Length ?? 0, last.Flags & QuicApi.EfFin));
        (byte[] data, bool fin) = link.Client.Delivered(1);
        Assert.True(fin);
        Assert.Equal([.. Pattern(256, 1), .. Pattern(256, 2)], data);
    }

    /// <summary>
    /// A final size, once known, cannot shrink either (RFC 9000 4.5-5#1: FINAL_SIZE_ERROR): the forged server's 100 octets
    /// with the FIN on stream 1, then a frame of 50 octets with the FIN - within the known size, so not "data past it"
    /// (4.5-5#2), yet another final size.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-4.5-5#1")]
    public void RefusesAFinalSizeThatShrinks()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, StreamFrame(1, 0, new byte[100], fin: true));
        Assert.True(link.Client.Delivered(1).Fin);
        Forge(link, StreamFrame(1, 0, new byte[50], fin: true));
        Assert.Equal(0x06UL, link.Client.Events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A);
    }

    /// <summary>
    /// Octets that come after their stream's RESET_STREAM are discarded (RFC 9000 3.2: "Reset Recvd"): the forged
    /// server's RESET_STREAM of stream 1 (error 9, final size 50) and, in the same packet, 30 of its octets - the reset is
    /// told, the octets are not, and the connection stays open (they are within the final size). (M4 step 12a) Nor may
    /// the client stop a stream its peer reset (RFC 9000 3.5-6: STOP_SENDING only for a stream not reset by the peer):
    /// httpasm_quic_stream_stop refuses it, and nothing goes for it.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.5-6")]
    public void DiscardsDataThatComesAfterItsReset()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        List<QuicSeen> told = Forge(link, [.. Frame(0x04, 1, 9, 50), .. StreamFrame(1, 0, new byte[30])]);
        QuicSeen reset = Assert.Single(told, e => e.Kind == QuicApi.EventStreamReset);
        Assert.Equal((1UL, 9UL, 50UL), (reset.A, reset.B, reset.Length));
        Assert.DoesNotContain(told, e => e.Kind == QuicApi.EventStream);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        Assert.Equal(-1, link.Client.StopStream(1, 4));
        Assert.DoesNotContain(Frames(link, Drain(link)), f => f.Type == 0x05);
    }

    /// <summary>
    /// (M4 step 12a) Nothing goes on a sending part in a terminal state (RFC 9000 3.3-2#1): the client's stream 0 sent "ping"
    /// with its FIN and the server acknowledged every octet ("Data Recvd"), its answer not written - so the stream keeps its
    /// slot for its receiving part. A forged STOP_SENDING for it then draws no RESET_STREAM and no event; the caller's
    /// reset and write are refused; and the packet the client sends next - a PING asked for, so one goes - carries no frame
    /// of the stream.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-3.3-2#1")]
    public void SendsNothingOnASendingPartThatEnded()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "ping"u8.ToArray(), fin: true));
        link.Run();
        Assert.Contains(link.Client.Events, e => e.Kind == QuicApi.EventAcked && e.A == 0 && (e.Flags & QuicApi.EfFin) != 0);
        List<QuicSeen> told = Forge(link, [0x05, 0x00, 0x09]);            // STOP_SENDING: stream 0, error 9
        Assert.DoesNotContain(told, e => e.A == 0 && e.Kind is QuicApi.EventStopSending or QuicApi.EventStreamReset);
        Assert.Equal(-1, link.Client.ResetStream(0, 1));
        Assert.Equal(-1, link.Client.Write(0, [1]));
        Assert.Equal(0, link.Client.Ping());
        List<QuicModel.Frame> frames = Frames(link, Drain(link));
        Assert.Contains(frames, f => f.Type == 0x01);
        Assert.DoesNotContain(frames, f => f.Type is 0x04 or 0x15 or (>= 0x08 and <= 0x0f) && f.V1 == 0);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// (M4 step 12a) CRYPTO data past the room after the handshake closes the connection with CRYPTO_BUFFER_EXCEEDED (RFC
    /// 9000 7.5-4#2's MAY, taken - never 7.5-4#1's discard, so no CRYPTO frame is ever dropped while its packet is
    /// acknowledged): a forged 1-RTT CRYPTO frame at an offset of 1 MiB, one octet, far past the tickets' room, closes the
    /// client naming the CRYPTO frame.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-7.5-4#2")]
    public void ClosesOnCryptoDataPastItsRoomOnceConnected()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        List<QuicSeen> told = Forge(link, [0x06, 0x80, 0x10, 0x00, 0x00, 0x01, 0xaa]);   // CRYPTO: offset 2^20, 1 octet
        QuicSeen closed = Assert.Single(told, e => e.Kind == QuicApi.EventClosed);
        Assert.Equal((0x0dUL, 0x06UL), (closed.A, closed.B));
    }

    /// <summary>
    /// Two more bounds of the stream calls (httpasm.h): a consumption whose count would wrap past 2^64 - 1 with what was
    /// consumed before (10 here) is refused; a DATAGRAM that does not fit what is left of the queue (4,096 octets, each
    /// datagram's payload and its 2-octet length) is refused - one octet past is enough -, one that fills it exactly is
    /// not, and once the queue went out it takes datagrams again.
    /// </summary>
    [Fact]
    public void RefusesConsumptionThatWrapsAndADatagramPastItsQueue()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams datagrams = QuicSide.DefaultParams();
        datagrams.MaxDatagramFrameSize = 1200;
        datagrams.Present |= 1UL << 0x20;
        using var server = new QuicSide(world, true, parameters: datagrams);
        using var client = new QuicSide(world, false, parameters: datagrams);
        using QuicLink link = Connected(server, client);
        Forge(link, StreamFrame(1, 0, new byte[10]));                       // consumed as it came
        Assert.Equal(-1, link.Client.Consumed(1, ulong.MaxValue));
        for (int i = 0; i < 4; i++)
        {
            Assert.True(link.Client.SendDatagram(new byte[1000]) >= 0);       // 4 x 1,002 of 4,096
        }

        Assert.Equal(-1, link.Client.SendDatagram(new byte[100]));            // 102 more: 4,110
        Assert.Equal(-1, link.Client.SendDatagram(new byte[87]));             // 89 more: 4,097, one octet past
        Assert.True(link.Client.SendDatagram(new byte[86]) >= 0);             // 88 more: 4,096, full
        _ = link.Client.Send(link.Now);
        Assert.True(link.Client.SendDatagram(new byte[100]) >= 0);
    }

    /// <summary>
    /// Consumption of nothing moves no window: on a stream of the server's whose window is 0 (our parameters' choice for
    /// its bidirectional streams: it may send none of them octets, only a FIN), and on one of its unidirectional streams
    /// with a window of 2^18 that delivered nothing yet; neither MAX_STREAM_DATA nor MAX_DATA goes.
    /// </summary>
    [Fact]
    public void OpensNoWindowForConsumptionOfNothing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams closed = QuicSide.DefaultParams();
        closed.InitialMaxStreamDataBidiRemote = 0;
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, parameters: closed);
        using QuicLink link = Connected(server, client);
        Forge(link, [.. StreamFrame(1, 0, []), .. StreamFrame(3, 0, [])]);
        Assert.Equal(0, link.Client.Consumed(1, 0));
        Assert.Equal(0, link.Client.Consumed(3, 0));
        Assert.DoesNotContain(Frames(link, link.Client.Send(link.Now + 1_000_000)), f => f.Type is 0x10 or 0x11);
    }

    /// <summary>
    /// Held blocks are told as one event only while their blocks lie side by side and their octets follow on (the pool's
    /// runs): stream 1's octets 256-511 take block 0, stream 5's take block 1, stream 1's 512-767 block 2 - so once 0-255
    /// come, stream 1 tells three events (its blocks are not side by side); stream 9's 256-511 take block 3 and its
    /// 768-1023 block 4 - side by side, but with a gap between their octets - so 0-255 tell two events and 512-767 the
    /// last two. Every octet arrives once, in order.
    /// </summary>
    [Fact]
    public void TellsHeldBlocksAsOneRunOnlyWhereTheyFollow()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, StreamFrame(1, 256, Pattern(256, 1)));
        Forge(link, StreamFrame(5, 256, Pattern(256, 2)));
        Forge(link, StreamFrame(1, 512, Pattern(256, 3)));
        Forge(link, StreamFrame(9, 256, Pattern(256, 4)));
        Forge(link, StreamFrame(9, 768, Pattern(256, 5)));
        static IEnumerable<ulong> Offsets(List<QuicSeen> told) => told.Where(e => e.Kind == QuicApi.EventStream).Select(e => e.B);
        Assert.Equal([0UL, 256UL, 512UL], Offsets(Forge(link, StreamFrame(1, 0, Pattern(256, 0)))));
        Assert.Equal([0UL, 256UL], Offsets(Forge(link, StreamFrame(9, 0, Pattern(256, 6)))));
        Assert.Equal([512UL, 768UL], Offsets(Forge(link, StreamFrame(9, 512, Pattern(256, 7)))));
        Assert.Equal([.. Pattern(256, 0), .. Pattern(256, 1), .. Pattern(256, 3)], link.Client.Delivered(1).Data);
        Assert.Equal([.. Pattern(256, 6), .. Pattern(256, 4), .. Pattern(256, 7), .. Pattern(256, 5)], link.Client.Delivered(9).Data);
    }

    /// <summary>
    /// News that finds no free event waits for the next call, and the deadline says so: a receive given
    /// <see cref="QuicApi.EventsMin"/> events (4 for data) takes four streams' octets in place and a MAX_STREAMS that
    /// raises the client's bidirectional limit to 120 - STREAMS finds no event left, so it waits (nothing else does:
    /// httpasm_quic_deadline answers 0 for it alone), and the next expire tells it: 120 bidirectional streams may open,
    /// 3 unidirectional.
    /// </summary>
    [Fact]
    public void SaysItsNewStreamsOnceAnEventIsFree()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        List<QuicSeen> told = Forge(link, [.. StreamFrame(1, 0, [1]), .. StreamFrame(5, 0, [2]), .. StreamFrame(9, 0, [3]),
            .. StreamFrame(13, 0, [4]), .. Frame(0x12, 120)], capacity: QuicApi.EventsMin);
        Assert.Equal(4, told.Count(e => e.Kind == QuicApi.EventStream));
        Assert.DoesNotContain(told, e => e.Kind == QuicApi.EventStreams);
        Assert.Equal(0UL, link.Client.Deadline());
        QuicSeen streams = Assert.Single(link.Client.Expire(link.Now), e => e.Kind == QuicApi.EventStreams);
        Assert.Equal((120UL, 3UL), (streams.A, streams.B));
    }

    /// <summary>
    /// Octets that could be told in place wait behind octets of their stream that already wait (each octet in order): a
    /// receive given <see cref="QuicApi.EventsMin"/> events (4 for data) with five frames of 10 octets on stream 1 tells
    /// the first four; the fifth finds no event (it waits in the pool); a sixth frame - a retransmission of octets 40-59,
    /// starting where the stream's told octets end, as in-place octets do - must not be told before the fifth's, so it
    /// waits too, its new octets behind the fifth's in one block; the next expire tells 40-59 (the overlap once), and the
    /// stream delivered its 60 octets once, in order.
    /// </summary>
    [Fact]
    public void HoldsInPlaceDataBehindDataThatWaited()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        byte[] all = Pattern(60, 3);
        List<byte> payload = [];
        for (int i = 0; i < 5; i++)
        {
            payload.AddRange(StreamFrame(1, (ulong)(i * 10), all[(i * 10)..((i + 1) * 10)]));
        }

        payload.AddRange(StreamFrame(1, 40, all[40..]));
        List<QuicSeen> told = Forge(link, [.. payload], capacity: QuicApi.EventsMin);
        Assert.Equal([0UL, 10UL, 20UL, 30UL], told.Where(e => e.Kind == QuicApi.EventStream).Select(e => e.B));
        Assert.Equal([(40UL, 20UL)], link.Client.Expire(link.Now).Where(e => e.Kind == QuicApi.EventStream).Select(e => (e.B, e.Length)));
        Assert.Equal(all, link.Client.Delivered(1).Data);
    }

    /// <summary>
    /// An acknowledgment of a stream's data after the stream ended asks nothing of it: the client's unidirectional stream 2
    /// sends 10 octets, then is reset; the forged server acknowledges the RESET_STREAM's packet first - the stream's only
    /// part ends and its slot is freed - then the data's packet: no ACKED, no error, and the next unidirectional stream is
    /// 6 (a stream's ID is never used twice) - in the one slot of ours the configuration gives, so it opens only because
    /// the reset stream's slot was freed.
    /// </summary>
    [Fact]
    public void ForgetsAnAcknowledgmentOfDataOnAStreamThatEnded()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false, configure: c => c->Streams = 1);
        using QuicLink link = Connected(server, client);
        Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
        Assert.Equal(0, link.Client.Write(2, new byte[10]));
        var track = new QuicWire.Track();
        ulong data = Assert.Single(link.Client.Send(link.Now).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))).Pn;
        Assert.Equal(0, link.Client.ResetStream(2, 7));
        ulong reset = Assert.Single(link.Client.Send(link.Now).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track)),
            p => p.Frames.Any(f => f.Type == 0x04)).Pn;
        Forge(link, Ack(reset));
        Forge(link, Ack(data, reset));
        Assert.DoesNotContain(link.Client.Events, e => e.Kind == QuicApi.EventAcked && e.A == 2);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        Assert.Equal(6, link.Client.OpenStream(unidirectional: true));
    }

    /// <summary>
    /// The stream index under churn (open addressing with backward-shift deletes): the forged server opens all 100 of its
    /// bidirectional streams at once - an empty frame on the last, 397, opens every one below it (RFC 9000 3.2-6) - and
    /// its 3 unidirectional ones; the client opens its 16; every bidirectional stream's sending part is ended and
    /// acknowledged; then, in an order the seed shuffles, each stream gets one octet with the FIN, told on that very
    /// stream, and ends - its entry leaving the index. 119 entries in an index of 256 collide; each frame finding its own
    /// stream among those left proves every delete kept the rest reachable. A frame for a stream that ended is ignored.
    /// </summary>
    /// <param name="seed">The order's seed.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    [InlineData(4)]
    public void KeepsEveryStreamFindableAsStreamsEnd(int seed)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        Forge(link, [.. StreamFrame(397, 0, []), .. StreamFrame(11, 0, [])]);
        List<ulong> ids = [.. Enumerable.Range(0, 100).Select(i => (ulong)((4 * i) + 1)), 3, 7, 11];
        for (int i = 0; i < 16; i++)
        {
            ids.Add((ulong)link.Client.OpenStream());
        }

        foreach (ulong id in ids.Where(id => (id & 2) == 0))
        {
            Assert.Equal(0, link.Client.Write(id, [], fin: true));
        }

        var track = new QuicWire.Track();
        List<ulong> pns = [];
        for (int i = 0; i < 4; i++)
        {
            pns.AddRange(Numbers(link, link.Client.Send(link.Now), track));
        }

        Forge(link, Ack([.. pns]));
        var random = new Random(seed);
        foreach (ulong id in ids.OrderBy(_ => random.Next()).ToList())
        {
            byte octet = (byte)(id * 7);
            QuicSeen told = Assert.Single(Forge(link, StreamFrame(id, 0, [octet], fin: true)), e => e.Kind == QuicApi.EventStream);
            Assert.Equal((id, 0UL, QuicApi.EfFin), (told.A, told.B, told.Flags & QuicApi.EfFin));
            Assert.Equal(octet, Assert.Single(told.Data!));
        }

        Assert.DoesNotContain(Forge(link, StreamFrame(ids[0], 0, [1], fin: true)),
            e => e.Kind is QuicApi.EventStream or QuicApi.EventClosed);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// Frames that do not fit the rest of a packet go whole in the next one, never cut (each frame ends in its packet,
    /// RFC 9000 12.4): the client owes, on 300 streams as the seed picks for each, RESET_STREAM, STOP_SENDING (both
    /// too), MAX_STREAM_DATA (40 octets of the server's consumed on a window of 64), MAX_STREAM_DATA and RESET_STREAM,
    /// a few octets with the FIN (their limit raised to 100 by the forged server first: the server's parameters allow
    /// the client's streams none), or STREAM_DATA_BLOCKED (octets written at that limit of 0) - the error codes' varints
    /// 1, 2, 4 or 8 octets long, each stream's frames owed in the plan's order so that every kind lies anywhere in the
    /// queue - and across the seeds the packets' ends fall at every place of every kind of frame. The forged server
    /// acknowledges each burst. Every packet reads whole, and every frame owed arrives exactly once with its values.
    /// </summary>
    /// <param name="seed">The plan's seed.</param>
    [Theory]
    [MemberData(nameof(Seeds))]
    public void RollsBackAFrameThePacketCannotHold(int seed)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams wide = QuicSide.DefaultParams();
        wide.InitialMaxStreamsBidi = 400;
        wide.InitialMaxStreamDataBidiRemote = 0;
        QuicParams small = QuicSide.DefaultParams();
        small.InitialMaxStreamDataBidiLocal = 64;
        small.InitialMaxData = 1 << 22;
        using var server = new QuicSide(world, true, parameters: wide);
        using var client = new QuicSide(world, false, parameters: small, configure: c => c->Streams = 300);
        // (M4 step 5b) A link that carries no ECN marks: the client's ACK frames stay plain - an ACK_ECN frame's counts would
        // move every packet's end three octets, and the seeds' plans put the ends at every place of every frame for plain ones.
        using QuicLink link = Connected(server, client, ecn: false);
        var random = new Random(seed);
        ulong[] codes = [5, 300, 70_000, 1UL << 40];
        List<(ulong Id, int Kind, ulong Code, int Size)> plan = [];
        for (int i = 0; i < 300; i++)
        {
            long id = link.Client.OpenStream();
            Assert.True(id >= 0);
            plan.Add(((ulong)id, random.Next(7), codes[random.Next(4)], random.Next(1, 60)));
        }

        // Each stream's frames owed in the plan's order: the server's 40 octets (consumed as they come) for the
        // streams that owe MAX_STREAM_DATA, its MAX_STREAM_DATA for the ones that send.
        foreach ((ulong id, int kind, ulong code, int size) in plan)
        {
            if (kind is 3 or 4)
            {
                Forge(link, StreamFrame(id, 0, new byte[40]));
            }

            if (kind is 0 or 2 or 4)
            {
                Assert.Equal(0, link.Client.ResetStream(id, code));
            }

            if (kind is 1 or 2)
            {
                Assert.Equal(0, link.Client.StopStream(id, code + 1));
            }

            if (kind == 5)
            {
                Forge(link, Frame(0x11, id, 100));
            }

            if (kind is 5 or 6)
            {
                Assert.Equal(0, link.Client.Write(id, Pattern(size, (int)id), fin: true));
            }
        }

        var track = new QuicWire.Track();
        List<QuicModel.Frame> frames = [];
        for (int round = 0; ; round++)
        {
            Assert.True(round < 40, "the client never ran out of frames");
            List<QuicWire.Packet> packets = [.. link.Client.Send(link.Now).SelectMany(d => QuicWire.Read(d, true, link, link.InitialIds, 8, track))];
            if (packets.Count == 0)
            {
                break;
            }

            // (M4 step 12c) A packet that does not read whole is told with what did read - its frames - and its payload's
            // octets in hex, so the failing input can be read from the message alone.
            Assert.All(packets, p => Assert.True(p.Whole, $"packet {p.Pn} ends inside a frame: {p.Payload.Length} octets, frames "
                + string.Join("; ", p.Frames.Where(f => f.Type != 0x00)) + " - payload " + Convert.ToHexString(p.Payload)));
            frames.AddRange(packets.SelectMany(p => p.Frames));
            Forge(link, Ack([.. packets.Select(p => p.Pn)]));
        }

        foreach ((ulong id, int kind, ulong code, int size) in plan)
        {
            List<QuicModel.Frame> mine = [.. frames.Where(f => f.Type is 0x04 or 0x05 or 0x11 or 0x15 or (>= 0x08 and <= 0x0f) && f.V1 == id)];
            string what = $"stream {id} kind {kind}: {string.Join("; ", mine)}";
            Assert.True(mine.Count(f => f.Type == 0x04) == (kind is 0 or 2 or 4 ? 1 : 0), what);
            Assert.True(mine.Count(f => f.Type == 0x05) == (kind is 1 or 2 ? 1 : 0), what);
            Assert.True(mine.Count(f => f.Type == 0x11) == (kind is 3 or 4 ? 1 : 0), what);
            Assert.True(mine.Count(f => f.Type == 0x15) == (kind == 6 ? 1 : 0), what);
            Assert.All(mine.Where(f => f.Type == 0x04), f => Assert.True(f.V2 == code && f.V3 == 0, what));
            Assert.All(mine.Where(f => f.Type == 0x05), f => Assert.True(f.V2 == code + 1, what));
            Assert.All(mine.Where(f => f.Type == 0x11), f => Assert.True(f.V2 == 40 + 64, what));
            Assert.All(mine.Where(f => f.Type == 0x15), f => Assert.True(f.V2 == 0, what));
            List<QuicModel.Frame> data = [.. mine.Where(f => f.Type is >= 0x08 and <= 0x0f).OrderBy(f => f.V2)];
            if (kind != 5)
            {
                Assert.True(data.Count == 0, what);
                continue;
            }

            // Its octets once, in order across the packets, and the FIN once, on the last frame.
            ulong at = 0;
            foreach (QuicModel.Frame f in data)
            {
                Assert.True(f.V2 == at, what);
                at += (ulong)(f.Data?.Length ?? 0);
            }

            Assert.True(at == (ulong)size && data.Count(f => (f.Type & 1) != 0) == 1 && (data[^1].Type & 1) != 0, what);
            Assert.Equal(Pattern(size, (int)id), data.SelectMany(f => f.Data ?? []).ToArray());
        }
    }

    /// <summary>The seeds of <see cref="RollsBackAFrameThePacketCannotHold"/>: enough plans that the packets' ends fall
    /// inside every field of every control frame the client sends. (M4 step 12c) Since M4 step 12a's four-octet packet numbers
    /// moved every packet's end, these 24 no longer put one at a per-stream frame's first octet: seeds 25 to 200 do (two
    /// more of ha_quic_flow_out's edges, jbe .no_room and jae .done, measured under the instrumented library range against
    /// range; 2,800 more seeds reached nothing more), at about 4 ms a seed. They stay out: those two edges are
    /// <see cref="HoldsControlFramesTheTicketsLeaveNoRoomFor"/>'s now, reached by construction rather than by where a
    /// seed's plan happens to end a packet - and this test catches the instrumented builds' corruption of a packet now and
    /// then (the design's step 12c record, unfound) in about one seed run in 700 there, which 176 more seeds in each of
    /// the coverage job's six runs would likely meet.</summary>
    public static TheoryData<int> Seeds => [.. Enumerable.Range(1, 24)];

    /// <summary>The datagrams' full size on the tests' paths (QuicSide's configuration: the smallest link MTU, no
    /// DPLPMTUD search unless a test asks for one): what a short datagram's unused octets are counted from, in
    /// <see cref="HoldsControlFramesTheTicketsLeaveNoRoomFor"/>.</summary>
    private const int FullDatagram = 1200;

    /// <summary>
    /// (M4 step 12c's coverage) Control frames that meet a packet's last octets wait whole for the next packet, never cut
    /// (RFC 9000 12.4: a frame ends in its packet) - the connection's as well as a stream's. A server's first 1-RTT packet
    /// after its handshake carries its NewSessionTickets' CRYPTO data before every frame of ha_quic_flow_out's, so the
    /// tickets' length sets the room those frames meet: two tickets, one named by 512 octets and one by 520 to 600 (each
    /// length one octet more of CRYPTO data, as long as it fits). At that moment the server owes MAX_DATA (the client's 60
    /// octets consumed on a window of 100), MAX_STREAMS for unidirectional streams (the client's one, ended), RESET_STREAM
    /// (a stream of its own, reset before it sent) and MAX_STREAM_DATA (40 octets of a stream's window of 64 consumed) -
    /// 13 octets of frames, the client's octets and FIN having come with its Finished. Across the lengths the room runs
    /// from more than all of them through every octet of each down to none, and then the tickets' own frame is cut at the
    /// packet's end (the rest in the next packet). Each length: every packet reads whole, the tickets arrive once and
    /// whole, and each frame owed arrives exactly once with its values. The rooms met - a full packet's octets after the
    /// tickets' frame - are checked to cover 0 to 13, so a layout that moves the packet's end out of this range fails
    /// here rather than leave the edges unrun: since M4 step 12a's four-octet packet numbers no other test met them (the
    /// coverage gate's .single and .pair finding no room or no room for their integer, MAX_STREAMS' stop after it, and
    /// RESET_STREAM's check of its type). A frame that does not fit ends its datagram short, and with it the burst: it goes
    /// with the server's next httpasm_quic_send, so the room is the octets after the tickets' frame plus what the
    /// datagram left of a full one.
    /// </summary>
    [Fact]
    public void HoldsControlFramesTheTicketsLeaveNoRoomFor()
    {
        Platform.RequireLinuxX64();
        var rooms = new SortedSet<int>();
        for (int length = 520; length <= 600; length++)
        {
            using var world = new QuicWorld();
            using var store = new TicketStore { Naming = i => Enumerable.Repeat((byte)('a' + i), i == 0 ? 512 : length).ToArray() };
            QuicParams limits = QuicSide.DefaultParams();
            limits.InitialMaxData = 100;
            limits.InitialMaxStreamsUni = 1;
            limits.InitialMaxStreamDataBidiRemote = 64;
            using var server = new QuicSide(world, true, parameters: limits, serverTls: c =>
            {
                // the store names both tickets (no sealed ones), so their identities' lengths are the test's
                c->TicketKeys = null;
                c->Tickets = 2;
                store.Settings(c);
            });
            using var client = new QuicSide(world, false);
            using var link = new QuicLink(client, server) { ServerConsumes = true };
            // The client's Initial, then the server's flight: the client holds its 1-RTT keys and the server's
            // parameters; the server has sent nothing of what follows yet.
            link.Run(rounds: 1);
            long uni = link.Client.OpenStream(unidirectional: true);
            long bidi = link.Client.OpenStream();
            long own = link.Server!.OpenStream(unidirectional: true);
            Assert.True(uni >= 0 && bidi >= 0 && own >= 0, $"the streams opened: {uni}, {bidi}, {own}");
            Assert.Equal(0, link.Client.Write((ulong)uni, new byte[20], fin: true));
            Assert.Equal(0, link.Client.Write((ulong)bidi, new byte[40]));
            Assert.Equal(0, link.Server.Write((ulong)own, new byte[10]));
            Assert.Equal(0, link.Server.ResetStream((ulong)own, 7));
            int from = link.Wire.Count;
            // The client's Finished with its streams' octets; then the server's answer: the tickets, then what it owes.
            link.Run(rounds: 1);
            int answered = link.Wire.Count;
            // Then on until nothing is due: a frame that did not fit ended its datagram short, so its burst, and goes with
            // the server's next httpasm_quic_send (the caller's to make until it answers 0) - the next round's here.
            link.Run();
            var track = new QuicWire.Track();
            List<QuicModel.Frame> frames = [];
            for (int w = from; w < link.Wire.Count; w++)
            {
                (bool fromClient, byte[] datagram) = link.Wire[w];
                if (fromClient)
                {
                    continue;
                }

                foreach (QuicWire.Packet p in QuicWire.Read(datagram, false, link, link.InitialIds, link.Client.Scid.Length, track))
                {
                    string what = $"identity {length}: packet {p.Pn} of {p.Payload.Length} octets, frames "
                        + string.Join("; ", p.Frames.Where(f => f.Type != 0x00)) + " - payload " + Convert.ToHexString(p.Payload);
                    Assert.True(p.Whole, what);
                    frames.AddRange(p.Frames);
                    // The room ha_quic_flow_out met in a packet of the answer that carries the tickets: the octets after
                    // their frame (its frames that fit, then any padding) and what the datagram left of a full one (a
                    // short datagram ends its burst - the tests' paths keep 1,200-octet datagrams, QuicSide's note).
                    QuicModel.Frame? crypto = p.Frames.LastOrDefault(f => f.Type == 0x06);
                    if (crypto is not null && w < answered)
                    {
                        int at = p.Payload.AsSpan().IndexOf(crypto.Data);
                        Assert.True(at >= 0, what);
                        rooms.Add(FullDatagram - datagram.Length + p.Payload.Length - at - crypto.Data!.Length);
                    }
                }
            }

            string all = $"identity {length}: " + string.Join("; ", frames.Where(f => f.Type != 0x00));
            // The tickets' CRYPTO data once and whole: contiguous from 0, two NewSessionTickets naming 512 and `length`
            // octets.
            List<QuicModel.Frame> crypto1 = [.. frames.Where(f => f.Type == 0x06).OrderBy(f => f.V1)];
            byte[] tickets = [.. crypto1.SelectMany(f => f.Data!)];
            ulong offset = 0;
            foreach (QuicModel.Frame f in crypto1)
            {
                Assert.True(f.V1 == offset, all);
                offset += (ulong)f.Data!.Length;
            }

            List<int> identities = [];
            for (int at = 0; at < tickets.Length;)
            {
                Assert.True(tickets[at] == 4, all);                                // new_session_ticket
                int size = (tickets[at + 1] << 16) | (tickets[at + 2] << 8) | tickets[at + 3];
                int nonce = tickets[at + 4 + 8];                                    // past lifetime and age_add
                identities.Add(BinaryPrimitives.ReadUInt16BigEndian(tickets.AsSpan(at + 4 + 8 + 1 + nonce)));
                at += 4 + size;
            }

            Assert.True(identities.SequenceEqual([512, length]), all);
            // Each frame owed exactly once, with its values: MAX_DATA consumed + window, MAX_STREAMS the retired stream
            // plus the one slot, RESET_STREAM's code and its final size (nothing sent), MAX_STREAM_DATA 40 + 64.
            Assert.True(frames.Count(f => f.Type == 0x10) == 1 && frames.Single(f => f.Type == 0x10).V1 == 160, all);
            Assert.True(frames.Count(f => f.Type == 0x13) == 1 && frames.Single(f => f.Type == 0x13).V1 == 2, all);
            Assert.True(frames.Count(f => f.Type == 0x04) == 1, all);
            QuicModel.Frame reset = frames.Single(f => f.Type == 0x04);
            Assert.True(reset.V1 == (ulong)own && reset.V2 == 7 && reset.V3 == 0, all);
            Assert.True(frames.Count(f => f.Type == 0x11) == 1, all);
            QuicModel.Frame window = frames.Single(f => f.Type == 0x11);
            Assert.True(window.V1 == (ulong)bidi && window.V2 == 40 + 64, all);
            Assert.DoesNotContain(frames, f => f.Type is 0x12 or 0x14 or 0x15 or 0x16 or 0x17);
        }

        Assert.True(Enumerable.Range(0, 14).All(rooms.Contains), $"the rooms met after the tickets: {string.Join(", ", rooms)}");
    }

    /// <summary>
    /// STREAM frames packed to a packet's last octet (RFC 9000 19.8): two unidirectional streams at a time, the first
    /// with n octets and the FIN, the second with 30 and the FIN, for n from 1,100 to 1,180 - the room the first frame
    /// leaves shrinks octet by octet, through exactly the second frame's header (no octet of it fits: the second waits
    /// for the next packet rather than go as a frame of no octets and no FIN) and below it, then the first itself is cut
    /// at the packet's end. Each stream's octets arrive once, in order, with the FIN once and last; the forged server
    /// acknowledges each round, which ends both streams and frees their slots.
    /// </summary>
    [Fact]
    public void PacksStreamFramesToThePacketsLastOctet()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams many = QuicSide.DefaultParams();
        many.InitialMaxStreamsUni = 1000;
        using var server = new QuicSide(world, true, parameters: many);
        using var client = new QuicSide(world, false);
        using QuicLink link = Connected(server, client);
        var track = new QuicWire.Track();
        for (int n = 1100; n <= 1180; n++)
        {
            long first = link.Client.OpenStream(unidirectional: true);
            long second = link.Client.OpenStream(unidirectional: true);
            Assert.True(first >= 0 && second >= 0, $"n {n}: no stream opened");
            byte[] one = Pattern(n, n);
            byte[] two = Pattern(30, n + 1);
            Assert.Equal(0, link.Client.Write((ulong)first, one, fin: true));
            Assert.Equal(0, link.Client.Write((ulong)second, two, fin: true));
            QuicCc.Unhold(link.Client, link.Now);                       // (5b: 81 rounds at one instant, the pacer's bucket)
            List<QuicWire.Packet> packets = Drain(link, link.Now, track);
            foreach ((long id, byte[] data) in new[] { (first, one), (second, two) })
            {
                List<QuicModel.Frame> frames = [.. packets.SelectMany(p => p.Frames)
                    .Where(f => f.Type is >= 0x08 and <= 0x0f && f.V1 == (ulong)id).OrderBy(f => f.V2)];
                string what = $"n {n} stream {id}: {string.Join("; ", frames.Select(f => $"{f.V2}+{f.Data?.Length ?? 0}/{f.Type:x}"))}";
                ulong at = 0;
                foreach (QuicModel.Frame f in frames)
                {
                    Assert.True(f.V2 == at && ((f.Data?.Length ?? 0) > 0 || (f.Type & 1) != 0), what);
                    at += (ulong)(f.Data?.Length ?? 0);
                }

                Assert.True(at == (ulong)data.Length && frames.Count(f => (f.Type & 1) != 0) == 1 && (frames[^1].Type & 1) != 0, what);
                Assert.Equal(data, frames.SelectMany(f => f.Data ?? []).ToArray());
            }

            Forge(link, Ack([.. packets.Select(p => p.Pn)]));
        }
    }

    /// <summary>
    /// A session whose ticket allows no 0-RTT offers none, though the client asked to (the flag is the caller's wish;
    /// TLS's early key decides): the real server's tickets carry no early_data, the client resumes with the session and
    /// HTTPASM_TLS_RESUME_EARLY_DATA - TLS makes no 0-RTT key, and no stream opens before the server's parameters come
    /// (no remembered limits apply); CONNECTED says resumed, neither accepted nor refused 0-RTT (none was offered), and
    /// a stream opened then carries its octets in 1-RTT.
    /// </summary>
    [Fact]
    public void OffersNo0RttOnATicketThatAllowsNone()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later, _) = EarlySession(world, server, client);
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        Assert.Null(link.Client.Secret(1, true));
        Assert.Equal(-1, link.Client.OpenStream());
        link.Run();
        Assert.Equal(QuicApi.EfResumed, link.Client.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "later"u8.ToArray(), fin: true));
        link.Run();
        (byte[] data, bool fin) = link.Server!.Delivered(0);
        Assert.True(fin);
        Assert.Equal("later"u8.ToArray(), data);
        Assert.DoesNotContain(link.Server.Events, e => e.Kind == QuicApi.EventStream && (e.Flags & QuicApi.EfEarly) != 0);
    }

    /// <summary>
    /// 0-RTT without the server's remembered parameters sends nothing (RFC 9000 7.4.1-5: a client that sends 0-RTT data
    /// remembers them; with none, its limits are 0): the session given as TLS's part alone ("raw": no QUIC trailer), or
    /// with its parameters unreadable ("corrupt": every octet 0xff). TLS still makes the 0-RTT key from the ticket, but no
    /// stream may open until the server's own parameters come; the server accepts the 0-RTT (CONNECTED: resumed, early;
    /// nothing was sent in it to check the server's parameters against), and the stream opened afterwards carries its
    /// octets in 1-RTT.
    /// </summary>
    /// <param name="kind">How the remembered parameters go missing.</param>
    [Theory]
    [InlineData("raw")]
    [InlineData("corrupt")]
    public void SendsNothingIn0RttWithoutRememberedParameters(string kind)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later, _) = EarlySession(world, server, client);
        // The trailer (httpasm_quic_session_save): TLS's session, the parameters, their 2-octet length, the version, "QSN1".
        int length = (session[^10] << 8) | session[^9];
        byte[] tls = session[..^(10 + length)];
        byte[] given = kind == "raw" ? tls : [.. tls, .. Enumerable.Repeat((byte)0xff, length), .. session[^10..]];
        using var link = new QuicLink(client, server, now: later, session: given, early: true);
        Assert.NotNull(link.Client.Secret(1, true));
        Assert.Equal(-1, link.Client.OpenStream());
        link.Run();
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, link.Client.Events.Single(e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, "after"u8.ToArray(), fin: true));
        link.Run();
        Assert.Equal("after"u8.ToArray(), link.Server!.Delivered(0).Data);
    }

    /// <summary>
    /// A server that accepts 0-RTT may raise what the client remembered (RFC 9000 7.4.1: only lowering is refused), and
    /// the client's streams then take the new limits (7.4.1: the client "updates the flow control limits on all sending
    /// streams"):
    /// the real server let the client's streams take 100 octets; in 0-RTT the client writes 300 with the FIN on stream 0
    /// (100 go), resets stream 4 (ended: nothing to raise) and writes 10 on unidirectional stream 2. A forged server -
    /// the real one's early-data context, so it accepts the ticket's 0-RTT - answers with 1,000 for those streams: once
    /// the handshake is done the client sends stream 0's other 200 octets with the FIN. They waited at the stream's limit until that
    /// answer, for 20 ms, and no longer.
    /// </summary>
    [Fact]
    public void RaisesIts0RttStreamsToTheServersLargerLimits()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        QuicParams narrow = QuicSide.DefaultParams();
        narrow.InitialMaxStreamDataBidiRemote = 100;
        using var server = new QuicSide(world, true, maxEarlyData: 16384, parameters: narrow);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later, byte[] context) = EarlySession(world, server, client);
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        Assert.Equal(0, link.Client.OpenStream());
        Assert.Equal(0, link.Client.Write(0, Pattern(300, 1), fin: true));
        Assert.Equal(4, link.Client.OpenStream());
        Assert.Equal(0, link.Client.ResetStream(4, 3));
        Assert.Equal(2, link.Client.OpenStream(unidirectional: true));
        Assert.Equal(0, link.Client.Write(2, Pattern(10, 2), fin: true));
        List<byte[]> flight = link.Client.Send(link.Now);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] parameters = TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id),
            (0x04, TlsQuic.Varint(1 << 20)), (0x05, TlsQuic.Varint(1 << 18)), (0x06, TlsQuic.Varint(1000)),
            (0x07, TlsQuic.Varint(1 << 18)), (0x08, TlsQuic.Varint(100)), (0x09, TlsQuic.Varint(3)));
        using var fake = new ForgedServer(world, parameters, context: context, maxEarlyData: 16384);
        Assert.Equal(0, Native.Tls13QuicVersion(fake.Tls.ConnectionPointer, QuicApi.V1));
        link.Now += 20_000;
        Assert.Equal(20_000UL, QuicLoss.ShutFor((byte*)link.Client.Tls, 0, link.Now));
        link.Client.Receive(fake.Answer(flight, odcid, link.Client.Scid), link.Now);
        Assert.Equal(QuicApi.EfResumed | QuicApi.EfEarly, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).Flags);
        Assert.Equal(20_000UL, QuicLoss.ShutFor((byte*)link.Client.Tls, 0, link.Now + 5_000));
        link.Capture();
        Assert.Contains(Frames(link, link.Client.Send(link.Now)),
            f => f.Type == 0x0f && f.V1 == 0 && f.V2 == 100 && f.Data?.Length == 200);
    }

    /// <summary>
    /// 0-RTT octets that wait in a server's pool keep their 0-RTT mark (an application must know which octets could be
    /// replayed, RFC 9001 4.6.1 / RFC 8446 8): the client resumes with 0-RTT and writes 6,000 octets with the FIN on
    /// stream 0 - datagrams of 0-RTT alone after the ones that carry its ClientHello - and the server gets every datagram
    /// up to the one that ends the ClientHello in order (its 0-RTT key comes with the whole hello), then the second
    /// datagram of 0-RTT alone before the first, so that one's octets wait past a gap; every STREAM event the server tells
    /// for the stream carries EF_EARLY, those told from the pool too, and every octet arrives once, in order. (M4 step
    /// 12c) Until the flight-before-later-packets rule this swapped the flight's second and third datagrams; under a
    /// hybrid key share the second now carries the hello's end, so the third's 0-RTT came before any 0-RTT key, was lost
    /// and sent again - no octet ever waited, and the coverage gate found the pool's 0-RTT mark unrun.
    /// </summary>
    [Fact]
    public void KeepsTheEarlyMarkOnHeld0RttData()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later, _) = EarlySession(world, server, client);
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        Assert.Equal(0, link.Client.OpenStream());
        byte[] data = Pattern(6000, 4);
        Assert.Equal(0, link.Client.Write(0, data, fin: true));
        List<byte[]> flight = link.Client.Send(link.Now);
        // The last datagram that holds an Initial packet ends the ClientHello (each datagram's first packet: a long
        // header's type bits, 0 for Initial in version 1); the ones after it hold 0-RTT alone.
        int hello = flight.FindLastIndex(d => (d[0] & 0x80) != 0 && (d[0] & 0x30) == 0x00);
        Assert.True(hello >= 0 && flight.Count >= hello + 3, $"{flight.Count} datagrams, the hello's last at {hello}");
        // (header protection masks a long header's low four bits alone: the form and type bits read as sent)
        Assert.All(flight.Skip(hello + 1), d => Assert.True((d[0] & 0x80) != 0 && (d[0] & 0x30) == 0x10,
            $"a datagram after the hello's last begins with {d[0]:x2}, not a 0-RTT packet"));
        foreach (byte[] d in flight.Take(hello + 1))
        {
            link.Cross(true, d);
        }

        link.Cross(true, flight[hello + 2]);
        link.Cross(true, flight[hello + 1]);
        foreach (byte[] d in flight.Skip(hello + 3))
        {
            link.Cross(true, d);
        }

        List<QuicSeen> told = [.. link.Server!.Events.Where(e => e.Kind == QuicApi.EventStream && e.A == 0)];
        Assert.True(told.Count >= 3, $"{told.Count} events");
        Assert.All(told, e => Assert.Equal(QuicApi.EfEarly, e.Flags & QuicApi.EfEarly));
        (byte[] got, bool fin) = link.Server.Delivered(0);
        Assert.True(fin);
        Assert.Equal(data, got);
    }

    /// <summary>
    /// (M5's client, C4g) The 0-RTT mark is no other octets': a server holds octets of stream 0 that came in 0-RTT past a gap and, once the handshake
    /// ended, those that follow them in 1-RTT; the gap filled, it tells the first ones marked and the others not. The two never
    /// share a block, where the first ones leave room in their last (300 octets), nor an event, where they leave none (512). The packets
    /// are the test's own, under the client's keys; the client hears nothing more of the server once they went, for their
    /// acknowledgments would name packets it never sent.
    /// </summary>
    /// <param name="early">The octets that came in 0-RTT.</param>
    [Theory]
    [InlineData(300)]
    [InlineData(512)]
    public void TellsEarlyOctetsApartFromThoseBehindThem(int early)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, maxEarlyData: 16384);
        using var client = new QuicSide(world, false);
        (byte[] session, ulong later, _) = EarlySession(world, server, client);
        using var link = new QuicLink(client, server, now: later, session: session, early: true);
        foreach ((byte[] d, QuicPath path) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, path);
        }

        foreach ((byte[] d, QuicPath path) in link.Server!.SendAll(link.Now))
        {
            link.Cross(false, d, path);
        }

        byte[] data = Pattern(100 + early + 50, 5);
        (byte[] secret, int suite) = link.Server.Secret(1, false)!.Value;
        link.Server.Receive(QuicWire.Long(1, QuicApi.V1, link.Server.Scid, link.Client.Scid, [], 500,
            [.. StreamFrame(0, 100, data[100..(100 + early)])], suite, secret), link.Now);
        foreach ((byte[] d, QuicPath path) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, path);                              // (the client's Finished)
        }

        Assert.True(link.Server.State == QuicApi.StateConnected, link.Describe());
        (secret, suite) = link.Server.Secret(3, false)!.Value;
        link.Server.Receive(QuicWire.Short(QuicApi.V1, link.Server.Scid, 1_000, [.. StreamFrame(0, (ulong)(100 + early), data[(100 + early)..], fin: true)],
            suite, secret), link.Now);
        Assert.Empty(link.Server.Delivered(0).Data);
        List<QuicSeen> told = link.Server.Receive(QuicWire.Short(QuicApi.V1, link.Server.Scid, 1_001, [.. StreamFrame(0, 0, data[..100])], suite, secret), link.Now);
        Assert.Equal([(0UL, 100UL, 0U), (100UL, (ulong)early, QuicApi.EfEarly), ((ulong)(100 + early), 50UL, 0U)],
            told.Where(e => e.Kind == QuicApi.EventStream).Select(e => (e.B, e.Length, e.Flags & QuicApi.EfEarly)));
        (byte[] got, bool fin) = link.Server.Delivered(0);
        Assert.True(fin);
        Assert.Equal(data, got);
    }
}
