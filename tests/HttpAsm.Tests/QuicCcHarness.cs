// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// White-box reads of a connection's congestion control (M4 step 5b; include/quic/conn.inc's 5b tail, after 5a's): what
/// the tests of RFC 9002 7 and RFC 9000 13.4 check beside what goes on the wire - the window and its threshold, the
/// recovery period's start, the pacer's bucket and its time, the ECN state and its counts. The offsets follow conn.inc's
/// layout, which the connection's size pins (QuicConnTests checks HTTPASM_QUIC_CONNECTION_SIZE, 8,736: the tail ends
/// there), so a field added before them moves the size and the tests fail loudly rather than read the wrong octets.
/// </summary>
internal static unsafe class QuicCc
{
    /// <summary>.cwnd: congestion_window, octets.</summary>
    private const int WindowAt = 8488;

    /// <summary>.ssthresh: the slow start threshold (ulong.MaxValue: infinite).</summary>
    private const int ThresholdAt = 8496;

    /// <summary>.recovery_start: congestion_recovery_start_time (0: none).</summary>
    private const int RecoveryStartAt = 8504;

    /// <summary>.ca_acked: congestion avoidance's octets acknowledged since the window last grew.</summary>
    private const int AvoidanceAckedAt = 8512;

    /// <summary>.first_sample: when the first RTT sample was taken (0: none).</summary>
    private const int FirstSampleAt = 8520;

    /// <summary>.pace_tokens: the pacer's bucket, octets.</summary>
    private const int TokensAt = 8528;

    /// <summary>.pace_time: when the bucket was last filled.</summary>
    private const int PaceTimeAt = 8536;

    /// <summary>.pace_next: when the pacer lets what it holds go (meaningful under <see cref="Paced"/>).</summary>
    private const int PaceNextAt = 8544;

    /// <summary>.ecn_recv[3][3]: per space, the marks of the packets taken - ECT(0), ECT(1), CE.</summary>
    private const int EcnReceivedAt = 8552;

    /// <summary>.ecn_peer[3][3]: per space, the peer's counts that last validated.</summary>
    private const int EcnPeerAt = 8624;

    /// <summary>.ect0_sent[3]: per space, the packets we sent marked ECT(0).</summary>
    private const int Ect0SentAt = 8696;

    /// <summary>.ecn_marked: the packets the path's ECN test marked.</summary>
    private const int EcnMarkedAt = 8720;

    /// <summary>.ecn_lost: of those, declared lost.</summary>
    private const int EcnLostAt = 8724;

    /// <summary>.ecn_state (EC_*).</summary>
    private const int EcnStateAt = 8728;

    /// <summary>.cc_flags (CC_*).</summary>
    private const int FlagsAt = 8729;

    /// <summary>.cc_algorithm: the controller config_init named.</summary>
    private const int AlgorithmAt = 8730;

    /// <summary>.min_rtt (4a-2's RTT estimate: after .rttvar, before .rtt_flags).</summary>
    private const int MinRttAt = 4784;

    /// <summary>EC_TESTING: the path's first packets go marked ECT(0).</summary>
    public const int Testing = 0;

    /// <summary>EC_UNKNOWN: the test's packets went; unmarked until an ACK validates.</summary>
    public const int Unknown = 1;

    /// <summary>EC_CAPABLE: validated, every packet marked.</summary>
    public const int Capable = 2;

    /// <summary>EC_FAILED: nothing marked again on the path.</summary>
    public const int Failed = 3;

    /// <summary>CC_APP_LIMITED: the window was left unused - acknowledgments grow nothing (RFC 9002 7.8).</summary>
    public const int AppLimited = 0x01;

    /// <summary>CC_ONE_MORE: a recovery period just began - one datagram may pass the window.</summary>
    public const int OneMore = 0x02;

    /// <summary>CC_PACED: the pacer holds something back (httpasm_quic_deadline names <see cref="PaceNext"/>).</summary>
    public const int Paced = 0x04;

    /// <summary>The IP header's ECN marks (HTTPASM_QUIC_ECN_*): Not-ECT.</summary>
    public const uint NotEct = 0;

    /// <summary>ECT(1).</summary>
    public const uint Ect1 = 1;

    /// <summary>ECT(0).</summary>
    public const uint Ect0 = 2;

    /// <summary>CE.</summary>
    public const uint Ce = 3;

    /// <summary>The congestion window.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Octets.</returns>
    public static ulong Window(QuicEndpoint e) => *(ulong*)(e.Connection + WindowAt);

    /// <summary>Sets the congestion window (white-box): what a test whose premise needs more in flight than the initial
    /// window allows - a ring of records filled before any acknowledgment - starts from. The caller reads it first and
    /// sets it only from a state it checked; the controller takes the value as its own from then on.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="octets">The window.</param>
    public static void SetWindow(QuicEndpoint e, ulong octets) => *(ulong*)(e.Connection + WindowAt) = octets;

    /// <summary>The slow start threshold.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Octets (ulong.MaxValue: infinite).</returns>
    public static ulong Threshold(QuicEndpoint e) => *(ulong*)(e.Connection + ThresholdAt);

    /// <summary>The current recovery period's start.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds (0: none).</returns>
    public static ulong RecoveryStart(QuicEndpoint e) => *(ulong*)(e.Connection + RecoveryStartAt);

    /// <summary>Congestion avoidance's octets acknowledged since the window last grew.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Octets.</returns>
    public static ulong AvoidanceAcked(QuicEndpoint e) => *(ulong*)(e.Connection + AvoidanceAckedAt);

    /// <summary>When the first RTT sample was taken.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds (0: none).</returns>
    public static ulong FirstSample(QuicEndpoint e) => *(ulong*)(e.Connection + FirstSampleAt);

    /// <summary>min_rtt (RFC 9002 5.2): the least RTT sampled - and, once persistent congestion was declared, the newest
    /// sample (5.2-5: the path the minimum came from may be gone).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds.</returns>
    public static ulong MinRtt(QuicEndpoint e) => *(ulong*)(e.Connection + MinRttAt);

    /// <summary>The pacer's bucket.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Octets.</returns>
    public static ulong Tokens(QuicEndpoint e) => *(ulong*)(e.Connection + TokensAt);

    /// <summary>Fills the pacer's bucket to a given level as of a time (white-box): a test of the window alone takes the
    /// pacer out of its way this way - the bucket refills from that time on as the rate says.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="octets">The tokens.</param>
    /// <param name="at">The time they are counted to.</param>
    public static void SetTokens(QuicEndpoint e, ulong octets, ulong at)
    {
        *(ulong*)(e.Connection + TokensAt) = octets;
        *(ulong*)(e.Connection + PaceTimeAt) = at;
    }

    /// <summary>
    /// Moves the congestion controller out of a test's way for a send at <paramref name="now"/> (white-box): a test whose
    /// subject is not congestion control - a ring of records filled, a burst of a dozen packets some of which a forged peer
    /// acknowledges, the amplification limit lifted - needs its burst to go whole at one instant, which the initial window
    /// (about ten datagrams) and the pacer's bucket (the same) would split or hold. The window becomes 2^30 octets (the
    /// controller takes it as its own from then on: a loss halves it, slow start grows it), and the bucket 2^30 tokens as of
    /// <paramref name="now"/> - sends at that same time spend from it; the first send at a later time fills it to its cap
    /// (the initial window), so the pacer is back in force then. Footgun: a test of the window or the pacer must not call it.
    /// </summary>
    /// <param name="e">The connection.</param>
    /// <param name="now">The time of the sends it lets go.</param>
    public static void Unhold(QuicEndpoint e, ulong now)
    {
        SetWindow(e, 1UL << 30);
        SetTokens(e, 1UL << 30, now);
    }

    /// <summary>When the bucket was last filled.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds.</returns>
    public static ulong PaceTime(QuicEndpoint e) => *(ulong*)(e.Connection + PaceTimeAt);

    /// <summary>When the pacer lets what it holds go (meaningful under <see cref="Paced"/>).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds.</returns>
    public static ulong PaceNext(QuicEndpoint e) => *(ulong*)(e.Connection + PaceNextAt);

    /// <summary>The controller's flags (CC_*).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The flags.</returns>
    public static int Flags(QuicEndpoint e) => e.Connection[FlagsAt];

    /// <summary>The controller config_init named (HTTPASM_QUIC_CC_*).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The controller.</returns>
    public static int Algorithm(QuicEndpoint e) => e.Connection[AlgorithmAt];

    /// <summary>The ECN state (EC_*).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The state.</returns>
    public static int EcnState(QuicEndpoint e) => e.Connection[EcnStateAt];

    /// <summary>A space's counts of the marks that came (what its ACK_ECN frames report).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>ECT(0), ECT(1), CE.</returns>
    public static (ulong Ect0, ulong Ect1, ulong Ce) Received(QuicEndpoint e, int space)
    {
        ulong* c = (ulong*)(e.Connection + EcnReceivedAt) + (space * 3);
        return (c[0], c[1], c[2]);
    }

    /// <summary>A space's peer counts that last validated.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>ECT(0), ECT(1), CE.</returns>
    public static (ulong Ect0, ulong Ect1, ulong Ce) Validated(QuicEndpoint e, int space)
    {
        ulong* c = (ulong*)(e.Connection + EcnPeerAt) + (space * 3);
        return (c[0], c[1], c[2]);
    }

    /// <summary>The packets a space sent marked ECT(0).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="space">The space.</param>
    /// <returns>The count.</returns>
    public static ulong Marked(QuicEndpoint e, int space) => *((ulong*)(e.Connection + Ect0SentAt) + space);

    /// <summary>The packets the path's ECN test marked, and of them the ones declared lost.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The counts.</returns>
    public static (uint Marked, uint Lost) EcnTest(QuicEndpoint e) =>
        (*(uint*)(e.Connection + EcnMarkedAt), *(uint*)(e.Connection + EcnLostAt));

    /// <summary>RFC 9002 7.2's initial window for a datagram size: ten datagrams, held to max(14,720, two).</summary>
    /// <param name="maxDatagram">max_datagram_size.</param>
    /// <returns>Octets.</returns>
    public static ulong InitialWindow(ulong maxDatagram) => Math.Min(10 * maxDatagram, Math.Max(14_720, 2 * maxDatagram));
}
