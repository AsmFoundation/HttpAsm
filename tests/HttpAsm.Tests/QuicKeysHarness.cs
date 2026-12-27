// Licensed to the AsmFoundation under the Apache License, Version 2.0.

namespace HttpAsm.Tests;

/// <summary>
/// White-box reads of a connection's key update and idle timer state (M4 step 4d; include/quic/conn.inc's tail, from
/// .rx_first_pn on): what the tests of RFC 9001 6 and RFC 9000 10.1 check beside what goes on the wire. The offsets follow
/// conn.inc's layout, which the connection's size pins (QuicConnTests checks HTTPASM_QUIC_CONNECTION_SIZE, 9,024): a field
/// added before them moves the size, and the tests that read them fail loudly rather than read the wrong octets.
/// </summary>
internal static unsafe class QuicKeys
{
    /// <summary>.rx_first_pn: the number of the packet that opened the current read generation.</summary>
    private const int RxFirstPnAt = 8280;

    /// <summary>.tx_first_pn: the first number sent under the current write generation.</summary>
    private const int TxFirstPnAt = 8288;

    /// <summary>.ack_sent_next: one past the largest 1-RTT number an ACK of ours named (0: none).</summary>
    private const int AckSentNextAt = 8296;

    /// <summary>.previous_until: when the previous read generation is wiped.</summary>
    private const int PreviousUntilAt = 8304;

    /// <summary>.update_at: the earliest time our next update may go.</summary>
    private const int UpdateAtAt = 8312;

    /// <summary>.idle_from: the idle timer's start.</summary>
    private const int IdleFromAt = 8320;

    /// <summary>.idle_timeout: the effective max_idle_timeout, microseconds (0: none).</summary>
    private const int IdleTimeoutAt = 8328;

    /// <summary>.forged_total: packets that failed to open, every key together.</summary>
    private const int ForgedTotalAt = 8336;

    /// <summary>.rx_phase: the current read generation's key phase.</summary>
    private const int RxPhaseAt = 8344;

    /// <summary>.tx_phase: the current write generation's key phase.</summary>
    private const int TxPhaseAt = 8345;

    /// <summary>.ku_flags: KU_PREVIOUS (1), KU_TX_ACKED (2).</summary>
    private const int FlagsAt = 8346;

    /// <summary>KU_PREVIOUS: the previous read generation is kept.</summary>
    public const int Previous = 0x01;

    /// <summary>KU_TX_ACKED: a packet of the current write generation was acknowledged (set from the start for the first
    /// generation: RFC 9001 6.1-5#2 binds subsequent updates alone).</summary>
    public const int TxAcked = 0x02;

    /// <summary>KU_RX_UPDATED: the current read generation came by an update - a peer's next update is then checked as a
    /// consecutive one may be (6.2-3).</summary>
    public const int RxUpdated = 0x04;

    /// <summary>The write generation's key phase (0 or 1): flipped by each update it made or answered.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The phase.</returns>
    public static int WritePhase(QuicEndpoint e) => e.Connection[TxPhaseAt];

    /// <summary>The read generation's key phase (0 or 1).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The phase.</returns>
    public static int ReadPhase(QuicEndpoint e) => e.Connection[RxPhaseAt];

    /// <summary>(M4 step 12c) The write generation's key phase of a connection known by its memory alone - the C
    /// client's, inside its QUIC block (HqClientTests' key update cases). Read after the owner's call returned.</summary>
    /// <param name="connection">The connection's first octet.</param>
    /// <returns>The phase.</returns>
    public static int WritePhase(byte* connection) => connection[TxPhaseAt];

    /// <summary>(M4 step 12c) The read generation's key phase of a connection known by its memory alone (as
    /// <see cref="WritePhase(byte*)"/>).</summary>
    /// <param name="connection">The connection's first octet.</param>
    /// <returns>The phase.</returns>
    public static int ReadPhase(byte* connection) => connection[RxPhaseAt];

    /// <summary>The key update's flags (<see cref="Previous"/>, <see cref="TxAcked"/>).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The flags.</returns>
    public static int Flags(QuicEndpoint e) => e.Connection[FlagsAt];

    /// <summary>The number of the packet that opened the current read generation (0 for the first).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The number.</returns>
    public static ulong ReadFirstPn(QuicEndpoint e) => *(ulong*)(e.Connection + RxFirstPnAt);

    /// <summary>The first number sent under the current write generation.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The number.</returns>
    public static ulong WriteFirstPn(QuicEndpoint e) => *(ulong*)(e.Connection + TxFirstPnAt);

    /// <summary>(C5) <see cref="WriteFirstPn(QuicEndpoint)"/> of a connection known by its memory alone (as <see cref="WritePhase(byte*)"/>): an update may
    /// follow another one once the peer acknowledged this number or a later one (<see cref="QuicLoss.PeerAcknowledged(byte*, int)"/>).</summary>
    /// <param name="connection">The connection's first octet.</param>
    /// <returns>The number.</returns>
    public static ulong WriteFirstPn(byte* connection) => *(ulong*)(connection + TxFirstPnAt);

    /// <summary>One past the largest 1-RTT number an ACK of the connection named (0: none).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The number.</returns>
    public static ulong AckSentNext(QuicEndpoint e) => *(ulong*)(e.Connection + AckSentNextAt);

    /// <summary>When the previous read generation is wiped (meaningful while <see cref="Previous"/> is set).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The time, microseconds.</returns>
    public static ulong PreviousUntil(QuicEndpoint e) => *(ulong*)(e.Connection + PreviousUntilAt);

    /// <summary>The earliest time the connection's next update may go (RFC 9001 6.5-6).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The time, microseconds.</returns>
    public static ulong UpdateAt(QuicEndpoint e) => *(ulong*)(e.Connection + UpdateAtAt);

    /// <summary>The idle timer's start (RFC 9000 10.1-2): the last packet taken, or the first ack-eliciting packet sent
    /// after it.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The time, microseconds.</returns>
    public static ulong IdleFrom(QuicEndpoint e) => *(ulong*)(e.Connection + IdleFromAt);

    /// <summary>The effective max_idle_timeout (RFC 9000 10.1), microseconds - before the three-PTO floor (0: none).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The timeout.</returns>
    public static ulong IdleTimeout(QuicEndpoint e) => *(ulong*)(e.Connection + IdleTimeoutAt);

    /// <summary>The packets that failed to open, every key of the connection together (RFC 9001 6.6-6).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The count - writable, so a test can bring the integrity limit near.</returns>
    public static ref ulong ForgedTotal(QuicEndpoint e) => ref *(ulong*)(e.Connection + ForgedTotalAt);
}
