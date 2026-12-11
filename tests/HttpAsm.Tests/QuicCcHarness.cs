// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// White-box reads of a connection's congestion control (M4 steps 5b and 5c; include/quic/conn.inc's 5b tail, after 5a's,
/// and 5c's after it): what the tests of RFC 9002 7, RFC 9000 13.4, RFC 9438 and RFC 9406 check beside what goes on the
/// wire - the window and its threshold, the recovery period's start, the pacer's bucket and its time, the ECN state and its
/// counts, CUBIC's curve and HyStart++'s rounds. The offsets follow conn.inc's layout, which the connection's size pins
/// (QuicConnTests checks HTTPASM_QUIC_CONNECTION_SIZE, 8,976: 5d's tail ends at 8,960, M4 step 10's list after it), so a field added before them moves
/// the size and the tests fail loudly rather than read the wrong octets.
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

    /// <summary>(5c) Sets congestion avoidance's count (white-box): a case that needs a window's worth of octets acknowledged
    /// without sending them - the window's ceiling reached by NewReno's congestion avoidance - starts it one octet short.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="octets">The count.</param>
    public static void SetAvoidanceAcked(QuicEndpoint e, ulong octets) => *(ulong*)(e.Connection + AvoidanceAckedAt) = octets;

    /// <summary>When the first RTT sample was taken.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds (0: none).</returns>
    public static ulong FirstSample(QuicEndpoint e) => *(ulong*)(e.Connection + FirstSampleAt);

    /// <summary>min_rtt (RFC 9002 5.2): the least RTT sampled - and, once persistent congestion was declared, the newest
    /// sample (5.2-5: the path the minimum came from may be gone).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds.</returns>
    public static ulong MinRtt(QuicEndpoint e) => *(ulong*)(e.Connection + MinRttAt);

    /// <summary>(5d) Sets min_rtt (white-box): a case puts the least RTT where no clock this side of millennia would - the
    /// jump's judging against a saved_rtt whose ten times passes 64 bits.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="us">The least RTT, microseconds.</param>
    public static void SetMinRtt(QuicEndpoint e, ulong us) => *(ulong*)(e.Connection + MinRttAt) = us;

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

    /// <summary>(M4 step 12c) The ECN state (EC_*) of a connection known by its memory alone - the C client's, inside its
    /// QUIC block (HqClientTests' ECN case). Read after the owner's call returned, so nothing runs in it meanwhile.</summary>
    /// <param name="connection">The connection's first octet.</param>
    /// <returns>The state.</returns>
    public static int EcnState(byte* connection) => connection[EcnStateAt];

    /// <summary>(M4 step 12c) A space's counts of the marks that came, for a connection known by its memory alone (as
    /// <see cref="EcnState(byte*)"/>).</summary>
    /// <param name="connection">The connection's first octet.</param>
    /// <param name="space">The space.</param>
    /// <returns>ECT(0), ECT(1), CE.</returns>
    public static (ulong Ect0, ulong Ect1, ulong Ce) Received(byte* connection, int space)
    {
        ulong* c = (ulong*)(connection + EcnReceivedAt) + (space * 3);
        return (c[0], c[1], c[2]);
    }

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

    // ---- (5c) CUBIC (RFC 9438) and HyStart++ (RFC 9406): conn.inc's .cc_slow_start (one of 5b's pad octets) and the 5c
    // tail after 5b's.

    /// <summary>.cc_slow_start: the slow start config_init named.</summary>
    private const int SlowStartAt = 8733;

    /// <summary>.cubic_wmax: W_max, octets.</summary>
    private const int WmaxAt = 8736;

    /// <summary>.cubic_prior: cwnd_prior, octets.</summary>
    private const int PriorAt = 8744;

    /// <summary>.cubic_k: K, signed microseconds.</summary>
    private const int KAt = 8752;

    /// <summary>.cubic_epoch: t_epoch (meaningful under <see cref="CubicStage"/>).</summary>
    private const int EpochAt = 8760;

    /// <summary>.cubic_west: W_est, octets.</summary>
    private const int WestAt = 8768;

    /// <summary>.cubic_west_acked: W_est's octets toward its next datagram, times 9 or 17.</summary>
    private const int WestAckedAt = 8776;

    /// <summary>.cubic_rem: the window's growth short of a whole octet, in 1/cwnd octets.</summary>
    private const int RemAt = 8784;

    /// <summary>.cc_limited_at: when the application-limited state began.</summary>
    private const int LimitedAtAt = 8792;

    /// <summary>.ecn_hold: CUBIC's ECN hold's end (0: none).</summary>
    private const int EcnHoldAt = 8800;

    /// <summary>.hs_window_end: HyStart++'s windowEnd.</summary>
    private const int WindowEndAt = 8808;

    /// <summary>.hs_last_min: lastRoundMinRTT (ulong.MaxValue: infinity).</summary>
    private const int LastMinAt = 8816;

    /// <summary>.hs_cur_min: currentRoundMinRTT.</summary>
    private const int CurMinAt = 8824;

    /// <summary>.hs_baseline: cssBaselineMinRtt.</summary>
    private const int BaselineAt = 8832;

    /// <summary>.hs_samples: rttSampleCount.</summary>
    private const int SamplesAt = 8840;

    /// <summary>.hs_css_rounds: CSS rounds ended.</summary>
    private const int CssRoundsAt = 8844;

    /// <summary>.hs_state (HS_*).</summary>
    private const int HyStartStateAt = 8845;

    /// <summary>.cubic_flags (CB_*).</summary>
    private const int CubicFlagsAt = 8846;

    /// <summary>.ecn_backoff: the ECN hold's doublings.</summary>
    private const int EcnBackoffAt = 8847;

    /// <summary>The Application space's .largest_acked (4a-2's ha_quic_space, after .next_pn).</summary>
    private const int ApplicationLargestAckedAt = 4160 + (2 * 104) + 8;

    /// <summary>HTTPASM_QUIC_CC_NEWRENO.</summary>
    public const uint NewReno = 1;

    /// <summary>HTTPASM_QUIC_CC_CUBIC.</summary>
    public const uint Cubic = 2;

    /// <summary>HTTPASM_QUIC_SLOW_START_STANDARD: every octet acknowledged grows the window.</summary>
    public const uint StandardSlowStart = 1;

    /// <summary>HTTPASM_QUIC_SLOW_START_HYSTART: RFC 9406.</summary>
    public const uint HyStart = 2;

    /// <summary>CB_EPOCH: a congestion avoidance stage runs.</summary>
    public const int CubicStage = 0x01;

    /// <summary>CB_RESTART: the next stage starts with K 0 and W_max the window.</summary>
    public const int CubicRestart = 0x02;

    /// <summary>HS_SLOW_START.</summary>
    public const int SlowStartState = 0;

    /// <summary>HS_CSS: Conservative Slow Start.</summary>
    public const int CssState = 1;

    /// <summary>QC_WINDOW_MAX: the window's ceiling, any controller's.</summary>
    public const ulong WindowMax = 1UL << 48;

    /// <summary>The slow start config_init named (HTTPASM_QUIC_SLOW_START_*).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The slow start.</returns>
    public static int SlowStart(QuicEndpoint e) => e.Connection[SlowStartAt];

    /// <summary>Sets the slow start threshold (white-box), as a congestion event would have.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="octets">The threshold (ulong.MaxValue: infinite).</param>
    public static void SetThreshold(QuicEndpoint e, ulong octets) => *(ulong*)(e.Connection + ThresholdAt) = octets;

    /// <summary>CUBIC's state, as one value for an assertion against <see cref="CubicModel"/>.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The state.</returns>
    public static CubicModel.State CubicState(QuicEndpoint e) => new(
        Window(e), Threshold(e), *(ulong*)(e.Connection + WmaxAt), *(ulong*)(e.Connection + PriorAt),
        *(long*)(e.Connection + KAt), *(ulong*)(e.Connection + EpochAt), *(ulong*)(e.Connection + WestAt),
        *(ulong*)(e.Connection + WestAckedAt), *(ulong*)(e.Connection + RemAt), e.Connection[CubicFlagsAt]);

    /// <summary>Sets CUBIC's state (white-box): a case starts its controller from a point it chose, as if the connection
    /// had come there itself - every field <see cref="CubicState"/> reads.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="s">The state.</param>
    public static void SetCubicState(QuicEndpoint e, CubicModel.State s)
    {
        SetWindow(e, s.Window);
        SetThreshold(e, s.Threshold);
        *(ulong*)(e.Connection + WmaxAt) = s.Wmax;
        *(ulong*)(e.Connection + PriorAt) = s.Prior;
        *(long*)(e.Connection + KAt) = s.K;
        *(ulong*)(e.Connection + EpochAt) = s.Epoch;
        *(ulong*)(e.Connection + WestAt) = s.West;
        *(ulong*)(e.Connection + WestAckedAt) = s.WestAcked;
        *(ulong*)(e.Connection + RemAt) = s.Rem;
        e.Connection[CubicFlagsAt] = (byte)s.Flags;
    }

    /// <summary>When the application-limited state began (meaningful under <see cref="AppLimited"/>).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Microseconds.</returns>
    public static ulong LimitedAt(QuicEndpoint e) => *(ulong*)(e.Connection + LimitedAtAt);

    /// <summary>CUBIC's ECN hold's end and its doublings so far.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The time (0: none) and the count.</returns>
    public static (ulong Until, int Backoff) EcnHold(QuicEndpoint e) =>
        (*(ulong*)(e.Connection + EcnHoldAt), e.Connection[EcnBackoffAt]);

    /// <summary>Sets CUBIC's ECN hold (white-box): its end and the doublings counted so far - a case that starts from a run
    /// of holds already long, or checks that a new path forgets one.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="until">The hold's end (0: none).</param>
    /// <param name="backoff">The doublings.</param>
    public static void SetEcnHold(QuicEndpoint e, ulong until, int backoff)
    {
        *(ulong*)(e.Connection + EcnHoldAt) = until;
        e.Connection[EcnBackoffAt] = (byte)backoff;
    }

    /// <summary>HyStart++'s state (RFC 9406 4.2's variables).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>windowEnd, lastRoundMinRTT, currentRoundMinRTT, cssBaselineMinRtt (ulong.MaxValue: infinity), rttSampleCount,
    /// the CSS rounds ended and the state (<see cref="SlowStartState"/>, <see cref="CssState"/>).</returns>
    public static (ulong WindowEnd, ulong LastMin, ulong CurMin, ulong Baseline, uint Samples, int CssRounds, int State)
        HyStartState(QuicEndpoint e) => (*(ulong*)(e.Connection + WindowEndAt), *(ulong*)(e.Connection + LastMinAt),
        *(ulong*)(e.Connection + CurMinAt), *(ulong*)(e.Connection + BaselineAt), *(uint*)(e.Connection + SamplesAt),
        e.Connection[CssRoundsAt], e.Connection[HyStartStateAt]);

    /// <summary>Sets HyStart++'s round (white-box): a case starts its watch from a point it chose - the round's windowEnd,
    /// the last round's least RTT, the current round's least RTT and samples so far, and the state with its baseline and
    /// CSS rounds.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="windowEnd">windowEnd.</param>
    /// <param name="lastMin">lastRoundMinRTT (ulong.MaxValue: infinity).</param>
    /// <param name="curMin">currentRoundMinRTT.</param>
    /// <param name="samples">rttSampleCount.</param>
    /// <param name="state"><see cref="SlowStartState"/> or <see cref="CssState"/>.</param>
    /// <param name="baseline">cssBaselineMinRtt.</param>
    /// <param name="cssRounds">The CSS rounds ended.</param>
    public static void SetHyStartState(QuicEndpoint e, ulong windowEnd, ulong lastMin, ulong curMin, uint samples, int state,
        ulong baseline = ulong.MaxValue, int cssRounds = 0)
    {
        *(ulong*)(e.Connection + WindowEndAt) = windowEnd;
        *(ulong*)(e.Connection + LastMinAt) = lastMin;
        *(ulong*)(e.Connection + CurMinAt) = curMin;
        *(ulong*)(e.Connection + BaselineAt) = baseline;
        *(uint*)(e.Connection + SamplesAt) = samples;
        e.Connection[CssRoundsAt] = (byte)cssRounds;
        e.Connection[HyStartStateAt] = (byte)state;
    }

    /// <summary>The Application space's largest packet number the peer acknowledged.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The number (-1: none).</returns>
    public static long LargestAcked(QuicEndpoint e) => *(long*)(e.Connection + ApplicationLargestAckedAt);

    // ---- (5d) Careful Resume (RFC 9959): conn.inc's 5d tail after 5c's.

    /// <summary>.cr_saved_cwnd: saved_cwnd, octets.</summary>
    private const int SavedCwndAt = 8848;

    /// <summary>.cr_saved_rtt: saved_rtt, microseconds.</summary>
    private const int SavedRttAt = 8856;

    /// <summary>.cr_saved_at: the observation's time (the token's).</summary>
    private const int SavedAtAt = 8864;

    /// <summary>.cr_pipe: PipeSize, octets.</summary>
    private const int PipeAt = 8872;

    /// <summary>.cr_recon_pn: the initial data's last packet.</summary>
    private const int ReconPnAt = 8880;

    /// <summary>.cr_first_pn: the first unvalidated packet.</summary>
    private const int FirstPnAt = 8888;

    /// <summary>.cr_last_pn: the last packet sent in the Unvalidated Phase.</summary>
    private const int LastPnAt = 8896;

    /// <summary>.cr_end_pn: the last packet sent in the Unvalidated or Validating Phase.</summary>
    private const int EndPnAt = 8904;

    /// <summary>.cr_start: when the Unvalidated Phase began.</summary>
    private const int ResumeStartAt = 8912;

    /// <summary>.obs_end: the observation round's end (a packet number).</summary>
    private const int ObservedEndAt = 8920;

    /// <summary>.obs_acked: octets acknowledged in the round.</summary>
    private const int ObservedAckedAt = 8928;

    /// <summary>.obs_cwnd: the observation.</summary>
    private const int ObservedAt = 8936;

    /// <summary>.obs_told: what the last token carried (0: a plain token).</summary>
    private const int ToldAt = 8944;

    /// <summary>.cr_phase (CR_*).</summary>
    private const int ResumePhaseAt = 8952;

    /// <summary>.cr_flags (CR_FIXED, CR_CONFIRMED, CR_FULL).</summary>
    private const int ResumeFlagsAt = 8953;

    /// <summary>CR_NONE: not resuming - normal congestion control, and the observation.</summary>
    public const int NotResuming = 0;

    /// <summary>CR_RECON: the Reconnaissance Phase (RFC 9959 3.2).</summary>
    public const int Reconnaissance = 1;

    /// <summary>CR_UNVALIDATED: the Unvalidated Phase (3.3).</summary>
    public const int Unvalidated = 2;

    /// <summary>CR_VALIDATING: the Validating Phase (3.4).</summary>
    public const int Validating = 3;

    /// <summary>CR_RETREAT: the Safe Retreat Phase (3.5).</summary>
    public const int SafeRetreat = 4;

    /// <summary>CR_FIXED: the first acknowledgment fixed the initial data's end.</summary>
    public const int ResumeFixed = 0x01;

    /// <summary>CR_CONFIRMED: the initial data was acknowledged - the jump waits for the window to hold data back.</summary>
    public const int ResumeConfirmed = 0x02;

    /// <summary>CR_FULL: the observation's round had data held back by the window or the pacer.</summary>
    public const int RoundFull = 0x04;

    /// <summary>Careful Resume's phase (<see cref="NotResuming"/> ... <see cref="SafeRetreat"/>).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The phase.</returns>
    public static int ResumePhase(QuicEndpoint e) => e.Connection[ResumePhaseAt];

    /// <summary>Careful Resume's flags (<see cref="ResumeFixed"/>, <see cref="ResumeConfirmed"/>, <see cref="RoundFull"/>).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The flags.</returns>
    public static int ResumeFlags(QuicEndpoint e) => e.Connection[ResumeFlagsAt];

    /// <summary>Sets Careful Resume's flags (white-box): a case starts the Reconnaissance Phase's confirmation over after a
    /// handshake that confirmed it - the next packets become the initial data - or keeps the path unconfirmed so its window's
    /// hold jumps nowhere.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="flags">The flags.</param>
    public static void SetResumeFlags(QuicEndpoint e, int flags) => e.Connection[ResumeFlagsAt] = (byte)flags;

    /// <summary>The set a resume uses: saved_cwnd, saved_rtt and the observation's time (meaningful once armed).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The three.</returns>
    public static (ulong Cwnd, ulong Rtt, ulong At) Saved(QuicEndpoint e) =>
        (*(ulong*)(e.Connection + SavedCwndAt), *(ulong*)(e.Connection + SavedRttAt), *(ulong*)(e.Connection + SavedAtAt));

    /// <summary>Sets the set a resume uses (white-box): a case puts the observation, its RTT or its time exactly where a
    /// bound is, once the handshake made the values they are judged against (min_rtt, the clock).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="cwnd">saved_cwnd.</param>
    /// <param name="rtt">saved_rtt.</param>
    /// <param name="at">The observation's time.</param>
    public static void SetSaved(QuicEndpoint e, ulong cwnd, ulong rtt, ulong at)
    {
        *(ulong*)(e.Connection + SavedCwndAt) = cwnd;
        *(ulong*)(e.Connection + SavedRttAt) = rtt;
        *(ulong*)(e.Connection + SavedAtAt) = at;
    }

    /// <summary>PipeSize (meaningful from the jump on).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Octets.</returns>
    public static ulong Pipe(QuicEndpoint e) => *(ulong*)(e.Connection + PipeAt);

    /// <summary>Sets PipeSize (white-box): a case that needs it near the window's ceiling.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="octets">PipeSize.</param>
    public static void SetPipe(QuicEndpoint e, ulong octets) => *(ulong*)(e.Connection + PipeAt) = octets;

    /// <summary>Careful Resume's packet numbers - the initial data's last, the first unvalidated, the last unvalidated, the
    /// last of Unvalidated or Validating - and when the Unvalidated Phase began.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The four numbers and the time.</returns>
    public static (ulong Recon, ulong First, ulong Last, ulong End, ulong Start) ResumeMarks(QuicEndpoint e) =>
        (*(ulong*)(e.Connection + ReconPnAt), *(ulong*)(e.Connection + FirstPnAt), *(ulong*)(e.Connection + LastPnAt),
        *(ulong*)(e.Connection + EndPnAt), *(ulong*)(e.Connection + ResumeStartAt));

    /// <summary>The observation: its round's end, the octets acknowledged in the round so far, what it observed, and what the
    /// last token carried.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The four.</returns>
    public static (ulong End, ulong Acked, ulong Cwnd, ulong Told) Observation(QuicEndpoint e) =>
        (*(ulong*)(e.Connection + ObservedEndAt), *(ulong*)(e.Connection + ObservedAckedAt), *(ulong*)(e.Connection + ObservedAt),
        *(ulong*)(e.Connection + ToldAt));

    /// <summary>Sets the observation (white-box): what a token made next carries, as if rounds had measured it.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="cwnd">The observation, octets.</param>
    public static void SetObservation(QuicEndpoint e, ulong cwnd) => *(ulong*)(e.Connection + ObservedAt) = cwnd;

    /// <summary>Sets the whole observation (white-box): a case starts a round where it chose - the round's end (a packet
    /// number), the octets acknowledged in it so far, the observation, and what the last token carried.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="end">The round's end.</param>
    /// <param name="acked">The octets acknowledged in the round.</param>
    /// <param name="cwnd">The observation.</param>
    /// <param name="told">What the last token carried (0: a plain one).</param>
    public static void SetObservationRound(QuicEndpoint e, ulong end, ulong acked, ulong cwnd, ulong told)
    {
        *(ulong*)(e.Connection + ObservedEndAt) = end;
        *(ulong*)(e.Connection + ObservedAckedAt) = acked;
        *(ulong*)(e.Connection + ObservedAt) = cwnd;
        *(ulong*)(e.Connection + ToldAt) = told;
    }
}

/// <summary>
/// A server's Careful Resume claims register (M4 step 5d; config.resume_claims): an httpasm_tls13_replay filter in native
/// memory, its clock the connections' in milliseconds, started at the clock's zero by default - the tests' clock (1,000 s
/// on) is then far past its first generation, which refuses everything. Freed after every connection that uses it.
/// </summary>
internal sealed unsafe class ResumeClaims : IDisposable
{
    /// <summary>The filter's slots: a few lines, plenty for a test's handful of claims.</summary>
    private const int Slots = 64;

    /// <summary>Makes and starts the filter.</summary>
    /// <param name="tolerance">Its tolerance, milliseconds: a claim holds two to four of it.</param>
    /// <param name="start">Its start on its own clock, milliseconds.</param>
    /// <exception cref="InvalidOperationException">The library refused the filter.</exception>
    public ResumeClaims(ulong tolerance = 10_000, ulong start = 0)
    {
        nuint size = (nuint)(64 + (8 * Slots));
        Filter = (Replay*)System.Runtime.InteropServices.NativeMemory.AlignedAlloc(size, 64);
        if (Native.Tls13ReplayInit(Filter, size, tolerance, start) != 0)
        {
            System.Runtime.InteropServices.NativeMemory.AlignedFree(Filter);
            throw new InvalidOperationException("the claims filter was refused");
        }
    }

    /// <summary>The filter.</summary>
    public Replay* Filter { get; }

    /// <summary>Frees the filter.</summary>
    public void Dispose() => System.Runtime.InteropServices.NativeMemory.AlignedFree(Filter);
}
