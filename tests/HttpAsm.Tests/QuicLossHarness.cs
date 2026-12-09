// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// White-box reads of a connection's loss recovery state (M4 step 5a; include/quic/conn.inc's tail from .loss_time on, and
/// the sent records' rings of 4a-2): what the tests of RFC 9002 5-6 check beside what goes on the wire - the loss times,
/// the PTO's base and backoff, the bytes in flight, the probes owed, each record's flags. The offsets follow conn.inc's
/// layout, which the connection's size pins (QuicConnTests checks HTTPASM_QUIC_CONNECTION_SIZE, 8,960; 5b's, 5c's and 5d's tails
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
