// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// White-box reads of a connection's loss recovery state (M4 step 5a; include/quic/conn.inc's tail from .loss_time on, and
/// the sent records' rings of 4a-2): what the tests of RFC 9002 5-6 check beside what goes on the wire - the loss times,
/// the PTO's base and backoff, the bytes in flight, the probes owed, each record's flags. The offsets follow conn.inc's
/// layout, which the connection's size pins (QuicConnTests checks HTTPASM_QUIC_CONNECTION_SIZE, 9,024; 5b's, 5c's and 5d's tails
/// follow 5a's - QuicCc reads them): a field added before them moves the size, and the tests that read them fail loudly
/// rather than read the wrong octets.
/// </summary>
internal static unsafe class QuicLoss
{
    /// <summary>The packet number spaces' indexes (conn.inc's QS_*).</summary>
    public const int Initial = 0;

    /// <summary>The Handshake space.</summary>
    public const int Handshake = 1;

    /// <summary>The Application space (0-RTT and 1-RTT).</summary>
    public const int Application = 2;

    /// <summary>.loss_time[3]: per space, when time declares the earliest record short of its loss lost (0: none).</summary>
    private const int LossTimeAt = 8352;

    /// <summary>.eliciting_time[3]: per space, the last ack-eliciting packet's send time (the PTO's base).</summary>
    private const int ElicitingTimeAt = 8376;

    /// <summary>.crypto_rec_next[3]: per space, the CRYPTO recovery window's start.</summary>
    private const int CryptoNextAt = 8400;

    /// <summary>.crypto_rec_end[3]: per space, the window's end.</summary>
    private const int CryptoEndAt = 8424;

    /// <summary>.bytes_in_flight.</summary>
    private const int BytesInFlightAt = 8448;

    /// <summary>.loss_timer: the armed loss detection timer (0: none).</summary>
    private const int LossTimerAt = 8456;

    /// <summary>.eliciting_count[3]: per space, ack-eliciting records in flight (DPLPMTUD probes and another path's probing
    /// packets left out).</summary>
    private const int ElicitingCountAt = 8464;

    /// <summary>.pto_count: the PTO's backoff.</summary>
    private const int PtoCountAt = 8476;

    /// <summary>.probes[3]: per space, probe packets a PTO owes.</summary>
    private const int ProbesAt = 8480;

    /// <summary>(The owner's "Repeat the hello", after M4) .hello_again, in what was .probes' padding: 1 while a client's
    /// Initial probe pair owes its ClientHello once more (quic_loss.asm writes it at every PTO, quic_send.asm's
    /// .initial_hello takes it).</summary>
    private const int HelloAgainAt = 8483;

    /// <summary>.hello_len: the octets that repeat carries - the Initial recovery window's length as the PTO left it.</summary>
    private const int HelloLengthAt = 8484;

    /// <summary>.latest_rtt (4a-2), right before .smoothed_rtt.</summary>
    private const int LatestRttAt = 4760;

    /// <summary>(M4 step 9d) .conn_owed: the connection's control frames owed (conn.inc's CO_*: MAX_DATA 0x01, MAX_STREAMS
    /// 0x02 and 0x04, DATA_BLOCKED 0x08, STREAMS_BLOCKED 0x10 and 0x20) - 0x1540, as quic_flow.asm's ha_quic_flow_out
    /// tests it.</summary>
    private const int ConnOwedAt = 5440;

    /// <summary>The spaces (ha_quic_space, 104 octets each).</summary>
    private const int SpacesAt = 4160;

    /// <summary>A space's octets.</summary>
    private const int SpaceSize = 104;

    /// <summary>ha_quic_space.flags (SF_*).</summary>
    private const int SpaceFlagsAt = 60;

    /// <summary>SF_DISCARDED: the space's keys discarded.</summary>
    private const uint SpaceDiscarded = 0x0002;

    /// <summary>.sframe_count (4b): the frame records in use (.sframe_mask + 1 at most: 512 for the default flight).</summary>
    private const int FrameRecordsAt = 5684;

    /// <summary>(5e) .sframe_mask: the frame ring's records less 1 (in 5d's padding, after .cr_flags).</summary>
    private const int FrameMaskAt = 8956;

    /// <summary>ha_quic_space.sent: the records' ring.</summary>
    private const int SentAt = 72;

    /// <summary>ha_quic_space.sent_head.</summary>
    private const int SentHeadAt = 80;

    /// <summary>ha_quic_space.sent_count.</summary>
    private const int SentCountAt = 84;

    /// <summary>ha_quic_space.sent_capacity.</summary>
    private const int SentCapacityAt = 88;

    /// <summary>ha_quic_record.gen (4c): the path generation a record was sent under (.path_gen's low 16 bits).</summary>
    private const int RecordGenerationAt = 30;

    /// <summary>QR_ACK_ELICITING.</summary>
    public const int AckEliciting = 0x0001;

    /// <summary>QR_IN_FLIGHT.</summary>
    public const int InFlight = 0x0002;

    /// <summary>QR_CRYPTO.</summary>
    public const int Crypto = 0x0004;

    /// <summary>QR_PROBE: a DPLPMTUD probe.</summary>
    public const int PmtuProbe = 0x0080;

    /// <summary>QR_LOST: declared lost (set with <see cref="Released"/>).</summary>
    public const int Lost = 0x0100;

    /// <summary>QR_RECLAIMED: a PTO queued its content again, the packet left in flight.</summary>
    public const int Reclaimed = 0x0200;

    /// <summary>QR_ALTERNATE: probing frames alone on another path.</summary>
    public const int Alternate = 0x0400;

    /// <summary>(5b) QR_ECT0: sent in a burst marked ECT(0) - its acknowledgment must raise the peer's counts (RFC 9000
    /// 13.4.2.1), and its loss during the path's ECN test counts toward the test's end.</summary>
    public const int Ect0 = 0x0800;

    /// <summary>QR_ACKED: released (acknowledged, lost or forgotten).</summary>
    public const int Released = 0x8000;

    /// <summary>A space's loss time.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>Microseconds (0: none).</returns>
    public static ulong LossTime(QuicEndpoint e, int space) => *(ulong*)(e.Connection + LossTimeAt + space * 8);

    /// <summary>A space's last ack-eliciting send time.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>Microseconds.</returns>
    public static ulong ElicitingTime(QuicEndpoint e, int space) => *(ulong*)(e.Connection + ElicitingTimeAt + space * 8);

    /// <summary>
    /// (M4 step 8c, for the HTTP/3 upload stall of CI runs 48148525124 and 48194778843) A space's packet numbers and
    /// rings as one line, for a timeout's message: the next number we send, the largest the peer acknowledged and the
    /// largest we sent (a gap that stays is a peer that stopped acknowledging - or acknowledgments that stopped counting),
    /// the largest we opened and when (the peer still sending, or not), the ranges we keep of what we received, and the
    /// sent records in use against the ring's room (a full ring records no more packets). Offsets of conn.inc's
    /// ha_quic_space (104 octets, at .spaces), which QuicConnTests' size check pins.
    /// </summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <param name="now">The clock now (µs), to tell how long ago the largest packet we opened came.</param>
    /// <returns>The line.</returns>
    public static string SpaceState(QuicEndpoint e, int space, ulong now)
    {
        byte* s = e.Connection + SpacesAt + space * SpaceSize;
        long largestReceived = *(long*)(s + 24);
        ulong receivedTime = *(ulong*)(s + 32);
        return $"next {*(long*)s}, acked {*(long*)(s + 8)}, sent {*(long*)(s + 16)}, opened {largestReceived} "
            + $"({(largestReceived < 0 || receivedTime == 0 ? "never" : $"{(long)(now - receivedTime)} µs ago")}), "
            + $"ranges {*(uint*)(s + 48)}/{*(uint*)(s + 52)}, records {*(uint*)(s + SentCountAt)}/{*(uint*)(s + 88)}, "
            + $"floor {*(long*)(s + 96)}";
    }

    /// <summary>
    /// (M4 step 9d, mutation testing's BL3 and BL6) The connection's owed control frames (CO_* bits). A BLOCKED frame
    /// dropped as moot must leave its bit clear: one left set has ha_quic_flow_wants answer that something waits to be sent,
    /// for packets that then carry nothing - work for every send, and pacer wake-ups for none.
    /// </summary>
    /// <param name="e">The connection.</param>
    /// <returns>The bits.</returns>
    public static uint ConnOwed(QuicEndpoint e) => *(uint*)(e.Connection + ConnOwedAt);

    /// <summary>(M5's client) .peer_opened and .retired: how many streams the peer opened and how many of those gave their slot back,
    /// two counts each, bidirectional streams' and unidirectional ones'; .local_free: the slots free for streams of ours.</summary>
    private const int PeerOpenedAt = 5504, RetiredAt = 5552, LocalFreeAt = 5748;

    /// <summary>
    /// (M5's client) The peer's streams of one kind: those that left their slot let the peer open as many more (MAX_STREAMS, RFC 9000
    /// 4.6), so one that is over and never counted as given back takes credit from the peer for the connection's life.
    /// </summary>
    /// <param name="e">The connection.</param>
    /// <param name="unidirectional">Its unidirectional streams, else its bidirectional ones.</param>
    /// <returns>How many it opened, and how many of those gave their slot back.</returns>
    public static (ulong Opened, ulong Retired) PeersStreams(QuicEndpoint e, bool unidirectional = false) =>
        (*(ulong*)(e.Connection + PeerOpenedAt + (unidirectional ? 8 : 0)), *(ulong*)(e.Connection + RetiredAt + (unidirectional ? 8 : 0)));

    /// <summary>(M5's client) The slots free for streams of ours, of config.streams in all.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The count.</returns>
    public static uint FreeSlots(QuicEndpoint e) => *(uint*)(e.Connection + LocalFreeAt);

    /// <summary>The largest packet number of ours the peer acknowledged in a space (ha_quic_space.largest_acked): in a client's
    /// Handshake space, what ends its anti-deadlock timeout (RFC 9002 6.2.2.1-3#1).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>The number (-1: none acknowledged).</returns>
    public static long PeerAcknowledged(QuicEndpoint e, int space) => PeerAcknowledged(e.Connection, space);

    /// <summary>(C5) The same of a connection known by its memory alone, the C client's: only between its calls, when nothing runs in it.</summary>
    /// <param name="connection">The connection's first octet.</param>
    /// <param name="space">The space.</param>
    /// <returns>The number (-1: none acknowledged).</returns>
    public static long PeerAcknowledged(byte* connection, int space) => *(long*)(connection + SpacesAt + (space * SpaceSize) + 8);

    /// <summary>
    /// Takes the connection's next 1-RTT packet number for a packet a test forges in its name (white-box): the connection
    /// counts it as sent, so the peer's acknowledgment of it is of a packet that went - one of a number never sent would
    /// close the connection (RFC 9000 13.1: PROTOCOL_VIOLATION). It has no record: a loss of it is never noticed.
    /// </summary>
    /// <param name="c">The connection's memory.</param>
    /// <returns>The number.</returns>
    public static ulong TakeNumber(byte* c)
    {
        ulong* space = (ulong*)(c + SpacesAt + (Application * SpaceSize));  // .next_pn, .largest_acked, .largest_sent
        ulong pn = space[0];
        space[0] = pn + 1;
        space[2] = pn;
        return pn;
    }

    /// <summary>The ID the connection's packets carry now (.dcid): one of its peer's.</summary>
    /// <param name="c">The connection's memory.</param>
    /// <returns>The ID.</returns>
    public static byte[] PeerId(byte* c) => new ReadOnlySpan<byte>(c + DcidAt, Math.Min((int)c[DcidLengthAt], 20)).ToArray();

    /// <summary>A space's CRYPTO recovery window.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>Its start and end (empty: start at or past end).</returns>
    public static (ulong Next, ulong End) CryptoWindow(QuicEndpoint e, int space) =>
        (*(ulong*)(e.Connection + CryptoNextAt + space * 8), *(ulong*)(e.Connection + CryptoEndAt + space * 8));

    /// <summary>The bytes in flight.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Octets.</returns>
    public static ulong BytesInFlight(QuicEndpoint e) => *(ulong*)(e.Connection + BytesInFlightAt);

    /// <summary>The armed loss detection timer.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds (0: none).</returns>
    public static ulong Timer(QuicEndpoint e) => *(ulong*)(e.Connection + LossTimerAt);

    /// <summary>A space's ack-eliciting records in flight.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>The count.</returns>
    public static uint ElicitingCount(QuicEndpoint e, int space) => *(uint*)(e.Connection + ElicitingCountAt + space * 4);

    /// <summary>The PTO's backoff.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Probe timeouts in a row.</returns>
    public static uint PtoCount(QuicEndpoint e) => *(uint*)(e.Connection + PtoCountAt);

    /// <summary>(M4 step 9d, the HTTP/3 upload stall) Offsets of conn.inc's fields <see cref="Describe"/> reads besides
    /// the recovery's above: the state, the key update's (4d), the connection's flow control (4b), its Destination ID.
    /// Taken from libhttpasm.so's absolute symbols (scratch syms.sh) - this layout's, pinned like the others by the
    /// connection's size.</summary>
    private const int StateAt = 0xfb8;

    /// <summary>.dcid and .dcid_length: the ID the connection's packets carry now.</summary>
    private const int DcidAt = 0xfe4, DcidLengthAt = 0x1035;

    /// <summary>.recv_limit and .recv_total: what we let the peer send in all (MAX_DATA) and what it sent.</summary>
    private const int RecvLimitAt = 0x1548, RecvTotalAt = 0x1558;

    /// <summary>.rx_first_pn and .tx_first_pn: the numbers that began the current read and write generations.</summary>
    private const int RxFirstPnAt = 0x2058, TxFirstPnAt = 0x2060;

    /// <summary>.forged_total: the peer's packets that failed to open, under every key.</summary>
    private const int ForgedTotalAt = 0x2090;

    /// <summary>.rx_phase, .tx_phase and .ku_flags: the key phases and the update's flags.</summary>
    private const int RxPhaseAt = 0x2098, TxPhaseAt = 0x2099, KuFlagsAt = 0x209a;

    /// <summary>(M4 step 9d, the HTTP/3 upload stall) The reassembly pool's and the streams' fields <see cref="Pool"/>
    /// reads: .chunks, .streams, .slot_count, .news_head; a stream's slot is 512 octets (HA_QUIC_STREAM_SHIFT 9), a chunk's
    /// record 32.</summary>
    private const int ChunksAt = 0x1618, StreamsAt = 0x14d0, SlotCountAt = 0x14cc, NewsHeadAt = 0x14f0;

    /// <summary>A stream's .id, .state, .news, .held (its first held chunk + 1), .recv_next (delivered up to),
    /// .recv_highest and .consumed.</summary>
    private const int StreamIdAt = 0, StreamStateAt = 8, StreamNewsAt = 12, StreamHeldAt = 0x1c, StreamRecvNextAt = 0x20,
        StreamRecvHighestAt = 0x28, StreamConsumedAt = 0x48;

    /// <summary>(M5's client, C4g) .pool_grown (0: the pool is in the connection's own memory), .pool_blocks and .pool_taken.</summary>
    private const int PoolGrownAt = 0x2318, PoolBlocksAt = 0x2328, PoolTakenAt = 0x232c;

    /// <summary>
    /// (M4 step 9d, the HTTP/3 upload stall) The reassembly pool as it stands, read white-box: how many of its blocks are
    /// taken, (C4g) whether it grew into config.room's memory, the news list's head, and every
    /// stream slot that holds data or has news - its ID, delivered offset, highest offset received, octets consumed,
    /// news bits (SN_DATA 1: held data in order and untold), state, and its held chunks: how many and where the first
    /// starts. A stall where the pool stays full shows here as no free chunk and a stream whose first held chunk lies
    /// past its delivered offset - a gap nothing fills.
    /// </summary>
    /// <param name="c">The connection's memory.</param>
    /// <returns>The line.</returns>
    public static string Pool(byte* c)
    {
        byte* chunks = *(byte**)(c + ChunksAt);
        byte* streams = *(byte**)(c + StreamsAt);
        uint slots = *(uint*)(c + SlotCountAt);
        var line = new System.Text.StringBuilder($"pool: {*(uint*)(c + PoolTakenAt)} of {*(uint*)(c + PoolBlocksAt)} blocks taken in "
            + $"{(*(ulong*)(c + PoolGrownAt) == 0 ? "its own memory" : "the room's")}, news head {*(uint*)(c + NewsHeadAt)}");
        for (uint i = 0; streams is not null && i < slots; i++)
        {
            byte* s = streams + ((nint)i << 9);
            uint held = *(uint*)(s + StreamHeldAt);
            byte news = s[StreamNewsAt];
            if (held == 0 && news == 0)
            {
                continue;
            }

            int count = 0;
            ulong first = 0;
            for (uint h = held; h != 0 && count < 1000; count++)
            {
                byte* chunk = chunks + ((nint)(h - 1) << 5);
                if (count == 0)
                {
                    first = *(ulong*)chunk;
                }

                h = *(uint*)(chunk + 16);
            }

            line.Append($"; stream {*(ulong*)(s + StreamIdAt)}: delivered {*(ulong*)(s + StreamRecvNextAt)}, highest "
                + $"{*(ulong*)(s + StreamRecvHighestAt)}, consumed {*(ulong*)(s + StreamConsumedAt)}, news 0x{news:x}, state "
                + $"0x{*(uint*)(s + StreamStateAt):x}, {count} held from {(count == 0 ? "-" : first.ToString())}");
        }

        return line.ToString();
    }

    /// <summary>A stream's send side (conn.inc): .send_limit (the peer's MAX_STREAM_DATA), .send_next (the next new
    /// octet), .send_end (written up to), .send_acked (acknowledged from 0 up to), .ack_count and .acks (acknowledged
    /// ranges above it, [start, end) pairs), .rec_next and .rec_end (the recovery window: sent, some of it lost).</summary>
    private const int SendLimitAt = 0x60, SendNextAt = 0x68, SendEndAt = 0x70, SendAckedAt = 0x78, AckCountAt = 0x9c,
        AcksAt = 0xa0, RecNextAt = 0x100, RecEndAt = 0x108;

    /// <summary>
    /// (M4 step 9d, the HTTP/3 upload stall) The streams' send sides, read white-box: each slot with octets written and
    /// not all acknowledged - its ID, the peer's limit, the next new octet, the end written, what is acknowledged from 0
    /// and above it (the ranges), and the recovery window. A sender stalled on a gap shows what it thinks it owes: the
    /// window it resends from, or nothing owed while the receiver still lacks octets.
    /// </summary>
    /// <param name="c">The connection's memory.</param>
    /// <returns>The line.</returns>
    public static string Sends(byte* c)
    {
        byte* streams = *(byte**)(c + StreamsAt);
        uint slots = *(uint*)(c + SlotCountAt);
        var line = new System.Text.StringBuilder("sends:");
        for (uint i = 0; streams is not null && i < slots; i++)
        {
            byte* s = streams + ((nint)i << 9);
            ulong end = *(ulong*)(s + SendEndAt), acked = *(ulong*)(s + SendAckedAt);
            if (end == acked)
            {
                continue;
            }

            uint count = *(uint*)(s + AckCountAt);
            var ranges = new System.Text.StringBuilder();
            for (uint r = 0; r < Math.Min(count, 4u); r++)
            {
                ranges.Append($" [{*(ulong*)(s + AcksAt + r * 16)}, {*(ulong*)(s + AcksAt + r * 16 + 8)})");
            }

            line.Append($" stream {*(ulong*)(s + StreamIdAt)}: limit {*(ulong*)(s + SendLimitAt)}, next {*(ulong*)(s + SendNextAt)}, "
                + $"end {end}, acked {acked} +{count}{ranges}, recovery [{*(ulong*)(s + RecNextAt)}, {*(ulong*)(s + RecEndAt)}), "
                + $"state 0x{*(uint*)(s + StreamStateAt):x};");
        }

        return line.ToString();
    }

    /// <summary>(M5's client, C4h) Up to where the peer lets a stream send (its largest MAX_STREAM_DATA, or its parameters' limit), read white-box - once the
    /// stream is over too, for as long as no other took its slot.</summary>
    /// <param name="c">The connection's memory.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>The limit, or 0 when no slot has the stream.</returns>
    public static ulong SendLimit(byte* c, ulong stream)
    {
        byte* streams = *(byte**)(c + StreamsAt);
        uint slots = *(uint*)(c + SlotCountAt);
        for (uint i = 0; streams is not null && i < slots; i++)
        {
            byte* s = streams + ((nint)i << 9);
            if (*(ulong*)(s + StreamIdAt) == stream && *(ulong*)(s + SendLimitAt) != 0)
            {
                return *(ulong*)(s + SendLimitAt);
            }
        }

        return 0;
    }

    /// <summary>A stream's .shut_since and .shut_for (conn.inc).</summary>
    private const int ShutSinceAt = 0x120, ShutForAt = 0x128;

    /// <summary>For how long octets of a stream have waited at the peer's limit for it, read white-box: what ha_quic_shut tells an HTTP/3 server's judge, and no program.</summary>
    /// <param name="c">The connection's memory.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="now">Now, the connection's clock (microseconds).</param>
    /// <returns>The microseconds; 0 when no slot has the stream.</returns>
    public static ulong ShutFor(byte* c, ulong stream, ulong now)
    {
        byte* streams = *(byte**)(c + StreamsAt);
        uint slots = *(uint*)(c + SlotCountAt);
        for (uint i = 0; streams is not null && i < slots; i++)
        {
            byte* s = streams + ((nint)i << 9);
            if (*(ulong*)(s + StreamIdAt) == stream && *(uint*)(s + StreamStateAt) != 0)
            {
                ulong since = *(ulong*)(s + ShutSinceAt);
                return *(ulong*)(s + ShutForAt) + (since == 0 ? 0 : now - since);
            }
        }

        return 0;
    }

    /// <summary>(M5's client, C4g) The octets of a stream the peer acknowledged behind the first ones it has not, read white-box.</summary>
    /// <param name="c">The connection's memory.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>How many, or 0 when the stream has no slot (or nothing behind a gap).</returns>
    public static ulong AckedBehind(byte* c, ulong stream)
    {
        byte* streams = *(byte**)(c + StreamsAt);
        uint slots = *(uint*)(c + SlotCountAt);
        for (uint i = 0; streams is not null && i < slots; i++)
        {
            byte* s = streams + ((nint)i << 9);
            if (*(ulong*)(s + StreamIdAt) == stream && *(uint*)(s + StreamStateAt) != 0)
            {
                ulong octets = 0;
                for (uint r = 0; r < *(uint*)(s + AckCountAt); r++)
                {
                    octets += *(ulong*)(s + AcksAt + (r * 16) + 8) - *(ulong*)(s + AcksAt + (r * 16));
                }

                return octets;
            }
        }

        return 0;
    }

    /// <summary>
    /// (M4 step 9d, the HTTP/3 upload stall) A connection's state in one line, read white-box from its memory - for a
    /// failure message when the connection is not a <see cref="QuicEndpoint"/> (the C client's, inside its client) or is
    /// one: its state, probe backoff and octets in flight; the Application space's numbers (<see cref="SpaceState"/>);
    /// the keys - both phases, the update's flags, where each generation began - and how many of the peer's packets
    /// failed to open; the connection-level flow control (received of allowed); and the Destination ID it sends to now. A
    /// stall where one side's datagrams come but no packet of them opens shows here as failed opens or a phase apart.
    /// </summary>
    /// <param name="c">The connection's memory (httpasm_quic_connection).</param>
    /// <param name="now">Now, the connection's clock (microseconds).</param>
    /// <returns>The line.</returns>
    public static string Describe(byte* c, ulong now)
    {
        byte* s = c + SpacesAt + Application * SpaceSize;
        long largestReceived = *(long*)(s + 24);
        ulong receivedTime = *(ulong*)(s + 32);
        string opened = largestReceived < 0 || receivedTime == 0 ? "never" : $"{(long)(now - receivedTime)} µs ago";
        return $"state {*(uint*)(c + StateAt)}, pto {*(uint*)(c + PtoCountAt)}, in flight {*(ulong*)(c + BytesInFlightAt)}; "
            + $"application: next {*(long*)s}, acked {*(long*)(s + 8)}, sent {*(long*)(s + 16)}, opened {largestReceived} "
            + $"({opened}); keys: rx phase {c[RxPhaseAt]} from {*(long*)(c + RxFirstPnAt)}, tx phase {c[TxPhaseAt]} from "
            + $"{*(long*)(c + TxFirstPnAt)}, flags 0x{c[KuFlagsAt]:x}, failed opens {*(ulong*)(c + ForgedTotalAt)}; flow: "
            + $"received {*(ulong*)(c + RecvTotalAt)} of {*(ulong*)(c + RecvLimitAt)}; dcid "
            + Convert.ToHexString(new ReadOnlySpan<byte>(c + DcidAt, Math.Min((int)c[DcidLengthAt], 20)));
    }

    /// <summary>A connection's .crypto[] (4a): a level's CRYPTO stream, 72 octets each; in it .send_length, .send_next,
    /// .recv_offset and .held_end.</summary>
    private const int CryptoAt = 4472, CryptoSize = 72, CryptoLengthAt = 8, CryptoSentAt = 24, CryptoTakenAt = 32, CryptoHeldAt = 64;

    /// <summary>
    /// (M5 step C4a, the handshake a full window held) A connection's Initial and Handshake spaces in one line, for a failure
    /// message: the packet numbers, what the peer acknowledged, the ranges we received, the records of what we sent with their
    /// flags and CRYPTO octets, and the space's CRYPTO stream - sent of written, the recovery window, taken in order and held.
    /// Beside <see cref="Describe"/>'s octets in flight it shows a handshake that stands still: CRYPTO octets in a recovery
    /// window, nothing in flight in their space, and a window full of another space's packets.
    /// </summary>
    /// <param name="c">The connection's memory (httpasm_quic_connection).</param>
    /// <returns>The line.</returns>
    public static string Handshakes(byte* c)
    {
        var line = new System.Text.StringBuilder();
        for (int space = Initial; space <= Handshake; space++)
        {
            byte* s = c + SpacesAt + (space * SpaceSize);
            line.Append($"{(space == Initial ? "initial" : "; handshake")}: next {*(long*)s}, acked {*(long*)(s + 8)}, opened {*(long*)(s + 24)}, received");
            long* ranges = *(long**)(s + 40);
            for (uint i = 0; ranges is not null && i < *(uint*)(s + 48); i++)
            {
                line.Append($" {ranges[2 * i]}-{ranges[(2 * i) + 1]}");
            }

            byte* ring = *(byte**)(s + SentAt);
            uint head = *(uint*)(s + SentHeadAt), count = *(uint*)(s + SentCountAt), capacity = *(uint*)(s + SentCapacityAt);
            line.Append(", sent");
            for (uint i = 0; ring is not null && i < count; i++)
            {
                byte* record = ring + ((nint)((head + i) % capacity) << 6);
                line.Append($" {*(long*)record}(0x{*(ushort*)(record + 28):x}: {*(long*)(record + 16)}+{*(ushort*)(record + 24)})");
            }

            byte* k = c + CryptoAt + (space * CryptoSize);
            line.Append($", CRYPTO {*(long*)(k + CryptoSentAt)} of {*(long*)(k + CryptoLengthAt)}, recovery [{*(ulong*)(c + CryptoNextAt + (space * 8))}, "
                + $"{*(ulong*)(c + CryptoEndAt + (space * 8))}), taken {*(long*)(k + CryptoTakenAt)}, held to {*(long*)(k + CryptoHeldAt)}");
        }

        return line.ToString();
    }

    /// <summary>Sets the PTO's backoff (white-box): what a test of the period's saturation starts from - the dozens of
    /// timeouts in a row it takes otherwise span years of the clock. The caller checks it read what it expected first.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="count">Probe timeouts in a row.</param>
    public static void SetPtoCount(QuicEndpoint e, uint count) => *(uint*)(e.Connection + PtoCountAt) = count;

    /// <summary>The probes a PTO owes in a space.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>The count.</returns>
    public static int Probes(QuicEndpoint e, int space) => e.Connection[ProbesAt + space];

    /// <summary>(The owner's "Repeat the hello", after M4) Whether a client's Initial probe pair still owes its ClientHello once
    /// more: what the next probe that would carry nothing carries instead of a PING.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>1 when owed, else 0.</returns>
    public static int HelloAgain(QuicEndpoint e) => e.Connection[HelloAgainAt];

    /// <summary>The octets the owed repeat carries: the Initial recovery window's length as the last PTO left it (meaningful
    /// while <see cref="HelloAgain"/> is 1).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The length.</returns>
    public static uint HelloLength(QuicEndpoint e) => *(uint*)(e.Connection + HelloLengthAt);

    /// <summary>Whether a space's keys were discarded (SF_DISCARDED: nothing is sent or taken in it any more). A client
    /// keeps its Initial keys until it sends its first Handshake packet (RFC 9001 4.9.1) - past its handshake's completion,
    /// even past a confirmation a peer sent too early.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>True once discarded.</returns>
    public static bool Discarded(QuicEndpoint e, int space) =>
        (*(uint*)(e.Connection + SpacesAt + (space * SpaceSize) + SpaceFlagsAt) & SpaceDiscarded) != 0;

    /// <summary>The frame records in use (4b's ring of what each packet's stream, control and DATAGRAM frames were): 512 is
    /// the ring full - nothing that needs a record goes until an acknowledgment or a loss frees some. (5b) A test that fills
    /// it checks it filled this way, rather than taking a burst without STREAM frames for proof: the congestion window can
    /// end a burst first.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The count.</returns>
    public static uint FrameRecords(QuicEndpoint e) => *(uint*)(e.Connection + FrameRecordsAt);

    /// <summary>(5e) The frame ring's size less 1: the next power of two at or above twice config.flight, less 1 (511 for
    /// the default 256).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The mask.</returns>
    public static uint FrameMask(QuicEndpoint e) => *(uint*)(e.Connection + FrameMaskAt);

    /// <summary>(5e) The frame ring's head: the index of its oldest record in use (.sframe_head, before .sframe_count).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The index.</returns>
    public static uint FrameHead(QuicEndpoint e) => *(uint*)(e.Connection + FrameRecordsAt - 4);

    /// <summary>(5e) A space's ring of sent records: its capacity (the Application space's is config.flight).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>The records it holds at most.</returns>
    public static uint SentCapacity(QuicEndpoint e, int space) =>
        *(uint*)(e.Connection + SpacesAt + (space * SpaceSize) + SentCapacityAt);

    /// <summary>The latest RTT sample (RFC 9002 5.1).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds.</returns>
    public static ulong LatestRtt(QuicEndpoint e) => *(ulong*)(e.Connection + LatestRttAt);

    /// <summary>(M5's client, C4h) The smoothed RTT (RFC 9002 5.3; .smoothed_rtt, right behind the latest sample), by which a stream's window grows.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds (0: no sample yet).</returns>
    public static ulong SmoothedRtt(QuicEndpoint e) => *(ulong*)(e.Connection + LatestRttAt + 8);

    /// <summary>A space's records as its ring holds them, oldest first: each one's packet number, flags (QR_*), octets and
    /// send time.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>The records.</returns>
    public static List<(ulong Pn, int Flags, int Size, ulong Time)> Records(QuicEndpoint e, int space)
    {
        byte* s = e.Connection + SpacesAt + space * SpaceSize;
        byte* ring = *(byte**)(s + SentAt);
        uint head = *(uint*)(s + SentHeadAt), count = *(uint*)(s + SentCountAt), capacity = *(uint*)(s + SentCapacityAt);
        List<(ulong, int, int, ulong)> records = [];
        for (uint i = 0; i < count; i++)
        {
            byte* r = ring + ((head + i) % capacity) * 64;
            records.Add((*(ulong*)r, *(ushort*)(r + 28), *(ushort*)(r + 26), *(ulong*)(r + 8)));
        }

        return records;
    }

    /// <summary>A space's record of one packet number, or null when its ring no longer holds it.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <param name="pn">The packet number.</param>
    /// <returns>Its flags, octets and send time.</returns>
    public static (int Flags, int Size, ulong Time)? Record(QuicEndpoint e, int space, ulong pn)
    {
        foreach ((ulong p, int flags, int size, ulong time) in Records(e, space))
        {
            if (p == pn)
            {
                return (flags, size, time);
            }
        }

        return null;
    }

    /// <summary>The bytes in flight as the records say they should be: every in-flight record not released, in every space,
    /// sent under the current path generation (M4 step 5b: a move that starts the congestion controller again zeroes the count
    /// - RFC 9002 B.3 - and the old path's records leave without touching it, RFC 9000 9.4-1) - what
    /// <see cref="BytesInFlight"/> must equal whenever no call is under way.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Octets.</returns>
    public static ulong CountedInFlight(QuicEndpoint e)
    {
        ushort generation = (ushort)QuicPaths.PathGeneration(e);
        ulong sum = 0;
        for (int space = Initial; space <= Application; space++)
        {
            byte* s = e.Connection + SpacesAt + space * SpaceSize;
            byte* ring = *(byte**)(s + SentAt);
            uint head = *(uint*)(s + SentHeadAt), count = *(uint*)(s + SentCountAt), capacity = *(uint*)(s + SentCapacityAt);
            for (uint i = 0; i < count; i++)
            {
                byte* r = ring + ((head + i) % capacity) * 64;
                if ((*(ushort*)(r + 28) & (InFlight | Released)) == InFlight && *(ushort*)(r + RecordGenerationAt) == generation)
                {
                    sum += *(ushort*)(r + 26);
                }
            }
        }

        return sum;
    }

    /// <summary>A space's ack-eliciting count as the records say it should be: ack-eliciting records not released, but
    /// DPLPMTUD probes and another path's probing packets (outside the PTO's count).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>The count.</returns>
    public static uint CountedEliciting(QuicEndpoint e, int space) =>
        (uint)Records(e, space).Count(r => (r.Flags & (AckEliciting | Released | PmtuProbe | Alternate)) == AckEliciting);

    /// <summary>Asserts the counts recovery keeps agree with the records: the bytes in flight, and each space's ack-eliciting
    /// count - the exactness every release path through ha_quic_record_release keeps.</summary>
    /// <param name="e">The connection.</param>
    public static void AssertCounts(QuicEndpoint e)
    {
        Assert.Equal(CountedInFlight(e), BytesInFlight(e));
        for (int space = Initial; space <= Application; space++)
        {
            Assert.Equal(CountedEliciting(e, space), ElicitingCount(e, space));
        }
    }
}
