using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// What M4 step 4c's tests share - connection IDs, paths, migration, DPLPMTUD: configurations that issue IDs and set a link
/// MTU (the harness's defaults issue none and keep 1,200-octet datagrams, for 4a's and 4b's tests), a connected link, every
/// packet on the wire opened with the path it went on, addresses and paths built and compared, and an event's path read
/// back. Each helper's answer is the library's or the wire's as it was, so a test judges what really went.
/// </summary>
internal static unsafe class QuicPaths
{
    /// <summary>The client's second local address: another socket on the same host (192.0.2.1:50002).</summary>
    public static HttpAsmAddress ClientOtherPort => V4(192, 0, 2, 1, 50002);

    /// <summary>The client on another network (192.0.2.77:50000): a move to a new address, not just a port.</summary>
    public static HttpAsmAddress ClientElsewhere => V4(192, 0, 2, 77, 50000);

    /// <summary>The server's address in the tests (198.51.100.7:443).</summary>
    public static HttpAsmAddress ServerAddress => V4(198, 51, 100, 7, 443);

    /// <summary>The server's preferred address in the tests (198.51.100.8:443).</summary>
    public static HttpAsmAddress ServerPreferred => V4(198, 51, 100, 8, 443);

    /// <summary>The client's IPv6 address ([2001:db8::1]:50000, RFC 3849's documentation prefix).</summary>
    public static HttpAsmAddress ClientV6 => V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01], 50000);

    /// <summary>The client's other IPv6 address ([2001:db8::77]:50000): a move to a new address.</summary>
    public static HttpAsmAddress ClientV6Elsewhere => V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77], 50000);

    /// <summary>The server's IPv6 address ([2001:db8::7]:443).</summary>
    public static HttpAsmAddress ServerV6 => V6([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x07], 443);

    /// <summary>
    /// A role's configuration for 4c: <paramref name="ids"/> IDs issued, the peer allowed <paramref name="limit"/> of its IDs
    /// held (active_connection_id_limit sent), the link MTU <paramref name="mtu"/> - then anything else
    /// <paramref name="more"/> sets.
    /// </summary>
    /// <param name="world">The world.</param>
    /// <param name="server">The server's role.</param>
    /// <param name="ids">config.ids (0: the library's 4).</param>
    /// <param name="limit">Our active_connection_id_limit (2-8).</param>
    /// <param name="mtu">config.mtu (1,228: no search on IPv4).</param>
    /// <param name="flags">More HTTPASM_QUIC_CF_* flags.</param>
    /// <param name="more">Further changes, after these (null: none).</param>
    /// <param name="random">The random source (null: random octets).</param>
    /// <param name="tokenKey">A server's address token key is made (Retry and NEW_TOKEN); false: none.</param>
    /// <returns>The configuration, initialized (its answer in <see cref="QuicSide.Answer"/>).</returns>
    public static QuicSide Side(QuicWorld world, bool server, uint ids = 4, ulong limit = 4, uint mtu = QuicApi.MtuMin,
        uint flags = 0, QuicConfigSetter? more = null, RandomScript? random = null, bool tokenKey = true)
    {
        QuicParams p = QuicSide.DefaultParams();
        p.ActiveConnectionIdLimit = limit;
        p.Present |= 1UL << 0x0e;
        return new QuicSide(world, server, flags: flags, parameters: p, random: random, tokenKey: tokenKey, configure: c =>
        {
            c->Ids = ids;
            c->Mtu = mtu;
            more?.Invoke(c);
        });
    }

    /// <summary>A server configuration offering a preferred address (RFC 9000 9.6) of one family or both: an all-zero
    /// family is none of it (18.2-4.32.1).</summary>
    /// <param name="world">The world.</param>
    /// <param name="v4">The IPv4 address and port (null: none).</param>
    /// <param name="v6">The IPv6 address and port (null: none).</param>
    /// <param name="ids">config.ids.</param>
    /// <param name="limit">Our active_connection_id_limit.</param>
    /// <returns>The configuration.</returns>
    public static QuicSide PreferringServer(QuicWorld world, HttpAsmAddress? v4, HttpAsmAddress? v6 = null, uint ids = 4, ulong limit = 4) =>
        Side(world, true, ids, limit, more: c =>
        {
            c->Params.Present |= 1UL << 0x0d;
            if (v4 is { } a)
            {
                for (int i = 0; i < 4; i++)
                {
                    c->Params.PreferredIpv4[i] = a.Address[i];
                }

                c->Params.PreferredIpv4Port = a.Port;
            }

            if (v6 is { } b)
            {
                for (int i = 0; i < 16; i++)
                {
                    c->Params.PreferredIpv6[i] = b.Address[i];
                }

                c->Params.PreferredIpv6Port = b.Port;
            }
        });

    /// <summary>A link run until both sides are connected and nothing is due: the handshake, HANDSHAKE_DONE, the IDs issued
    /// at confirmation and their acknowledgments.</summary>
    /// <param name="client">The client's configuration.</param>
    /// <param name="server">The server's.</param>
    /// <param name="at">The client's first path (null: the IPv4 documentation addresses).</param>
    /// <returns>The link.</returns>
    public static QuicLink Connected(QuicSide client, QuicSide server, QuicPath? at = null)
    {
        var link = new QuicLink(client, server, at: at);
        link.Run();
        Assert.True(link.Client.State == QuicApi.StateConnected && link.Server!.State == QuicApi.StateConnected, link.Describe());
        return link;
    }

    /// <summary>
    /// The link run as a driver runs it: each round every burst each side has (httpasm_quic_send called until it answers 0 -
    /// another path's answers, a DPLPMTUD probe and the active path's data are bursts of their own) crosses, the client's
    /// first; a round where nothing went moves the clock to the earliest deadline (within <paramref name="horizon"/>) and runs
    /// the timers due - the idle timeout's end no deadline to wait for (4d: <see cref="QuicEndpoint.TimerDeadline"/>). <see cref="QuicLink.Run"/> sends one burst a round, which holds an active path's data a round behind
    /// another path's: the amplification limit a test judges is the one a whole call meets.
    /// </summary>
    /// <param name="link">The link.</param>
    /// <param name="rounds">The most rounds.</param>
    /// <param name="horizon">How far past now a deadline may be to be waited for, microseconds.</param>
    /// <param name="deliver">Decides each datagram's fate - (from the client, the datagram, the path its burst named) to
    /// true when it crosses, false when it is lost (kept on the wire, delivered to no one); null: all cross.</param>
    public static void Drive(QuicLink link, int rounds = 64, ulong horizon = 60_000_000, Func<bool, byte[], QuicPath, bool>? deliver = null)
    {
        for (int r = 0; r < rounds; r++)
        {
            bool moved = false;
            foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
            {
                moved = true;
                Pass(link, true, d, p, deliver);
            }

            link.Capture();
            link.Now += link.Delay;
            if (link.Server is { } server)
            {
                foreach ((byte[] d, QuicPath p) in server.SendAll(link.Now))
                {
                    moved = true;
                    Pass(link, false, d, p, deliver);
                }
            }

            link.Capture();
            link.Now += link.Delay;
            if (moved)
            {
                continue;
            }

            ulong next = Math.Min(link.Client.TimerDeadline(), link.Server?.TimerDeadline() ?? ulong.MaxValue);
            if (next == ulong.MaxValue || next > link.Now + horizon)
            {
                return;
            }

            link.Now = Math.Max(link.Now, next);
            if (link.Client.Deadline() <= link.Now)
            {
                link.Client.Expire(link.Now);
            }

            if (link.Server is not null && link.Server.Deadline() <= link.Now)
            {
                link.Server.Expire(link.Now);
            }

            link.Capture();
        }
    }

    /// <summary>One datagram of <see cref="Drive"/>: across, or lost as <paramref name="deliver"/> says.</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The client sent it.</param>
    /// <param name="d">The datagram.</param>
    /// <param name="p">The path its burst named.</param>
    /// <param name="deliver">The fate, or null (it crosses).</param>
    private static void Pass(QuicLink link, bool fromClient, byte[] d, QuicPath p, Func<bool, byte[], QuicPath, bool>? deliver)
    {
        if (deliver is null || deliver(fromClient, d, p))
        {
            link.Cross(fromClient, d, p);
        }
        else
        {
            Lose(link, fromClient, d, p);
        }
    }

    /// <summary>A datagram put on the wire and delivered to no one: lost, or sent to an address nobody answers at.</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The client sent it.</param>
    /// <param name="d">The datagram.</param>
    /// <param name="p">The path its burst named.</param>
    public static void Lose(QuicLink link, bool fromClient, byte[] d, QuicPath p)
    {
        link.Wire.Add((fromClient, d));
        link.WirePaths.Add(p);
    }

    /// <summary>A 1-RTT packet from the client to the server forged under the client's real write key (the link's captured
    /// secrets), numbered <paramref name="pn"/> - past the client's own, so the server takes it as new.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number.</param>
    /// <param name="frames">The frames (padded to 32 octets: the header protection's sample always has its room).</param>
    /// <param name="dcid">The server's ID it goes to (null: sequence 0's).</param>
    /// <returns>The datagram.</returns>
    /// <exception cref="InvalidOperationException">The link saw no 1-RTT secret of the client's yet.</exception>
    public static byte[] ToServer(QuicLink link, ulong pn, byte[] frames, byte[]? dcid = null)
    {
        (byte[] secret, int suite) = link.SealedUnder(true, 3) ?? throw new InvalidOperationException("no 1-RTT secret of the client's");
        return QuicWire.Short(QuicApi.V1, dcid ?? link.Server!.Scid, pn, [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite, secret);
    }

    /// <summary>A 1-RTT packet from the server to the client forged under the server's real write key.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number (past the server's own).</param>
    /// <param name="frames">The frames (padded to 32 octets).</param>
    /// <param name="dcid">The client's ID it goes to (null: sequence 0's).</param>
    /// <returns>The datagram.</returns>
    /// <exception cref="InvalidOperationException">The link saw no 1-RTT secret of the server's yet.</exception>
    public static byte[] ToClient(QuicLink link, ulong pn, byte[] frames, byte[]? dcid = null)
    {
        (byte[] secret, int suite) = link.SealedUnder(false, 3) ?? throw new InvalidOperationException("no 1-RTT secret of the server's");
        return QuicWire.Short(QuicApi.V1, dcid ?? link.Client.Scid, pn, [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]], suite, secret);
    }

    /// <summary>An ID of a side's that its peer has not retired - the newest told, or the handshake's when none was: what a
    /// packet forged after a migration goes to (the peer retires the ID of the path it left, after which a packet to it
    /// is not this connection's).</summary>
    /// <param name="e">The side whose ID it is.</param>
    /// <returns>The ID.</returns>
    public static byte[] LiveId(QuicEndpoint e)
    {
        HashSet<ulong> retired = [.. e.Events.Where(v => v.Kind == QuicApi.EventRetiredId).Select(v => v.A)];
        return e.Events.LastOrDefault(v => v.Kind == QuicApi.EventNewId && !retired.Contains(v.A))?.Data ?? e.Scid;
    }

    /// <summary>An ACK frame (RFC 9000 19.3) acknowledging every packet number from 0 to <paramref name="largest"/>, no
    /// delay.</summary>
    /// <param name="largest">The largest number acknowledged.</param>
    /// <returns>The frame.</returns>
    public static byte[] Ack(ulong largest) => [0x02, .. TlsQuic.Varint(largest), 0x00, 0x00, .. TlsQuic.Varint(largest)];

    /// <summary>The white-box offsets 4c's tests read in a connection - include/quic/conn.inc's layout, measured by
    /// assembling it (the scratch probe of step 4c); <see cref="QuicApi.ConnectionSize"/> pins the whole, and a read of a
    /// field that moved fails on its values. The RTT estimate's smoothed value (us).</summary>
    private const int SmoothedRttAt = 4768;

    /// <summary>The RTT estimate's flags (0: no sample since the start or the last reset).</summary>
    private const int RttFlagsAt = 4792;

    /// <summary>The path generation: each move that resets the RTT estimate takes a new one.</summary>
    private const int PathGenerationAt = 8052;

    /// <summary>The path slots (<see cref="QuicApi.Paths"/> of <see cref="PathSize"/> octets).</summary>
    private const int PathsAt = 7288;

    /// <summary>The active path's slot (one octet).</summary>
    private const int ActiveAt = 8060;

    /// <summary>A path slot's octets.</summary>
    private const int PathSize = 160;

    /// <summary>A slot's flags (PF_*: <see cref="Validated"/>, <see cref="MtuOk"/> ...).</summary>
    private const int PathFlagsAt = 48;

    /// <summary>A slot's .peer_id (the peer table's entry + 1; 0: none), right after its flags.</summary>
    private const int PathPeerIdAt = 52;

    /// <summary>A slot's .epoch (how often it was taken for a path, mod 64: a probe's record carries it).</summary>
    private const int PathEpochAt = 157;

    /// <summary>A slot's DPLPMTUD state (0 not searching, 1 searching, 2 complete).</summary>
    private const int PathMtuStateAt = 54;

    /// <summary>A slot's PLPMTU (its datagrams' octets).</summary>
    private const int PathMtuAt = 136;

    /// <summary>A slot's MAX_PLPMTU.</summary>
    private const int PathMtuMaxAt = 140;

    /// <summary>A slot's DPLPMTUD timer: the next probe's time, its PROBE_TIMER, or the PMTU_RAISE_TIMER.</summary>
    private const int PathProbeAtAt = 128;

    /// <summary>(5e) A slot's .probe_count: DPLPMTUD's PROBE_COUNT, probes in a row not acknowledged.</summary>
    private const int PathProbeCountAt = 55;

    /// <summary>(5e) A slot's .mtu_hi: the search's top - MAX_PLPMTU, or a failed size less 1.</summary>
    private const int PathMtuTopAt = 144;

    /// <summary>(5e) A slot's .probed: PROBED_SIZE of the probe in flight (0: none).</summary>
    private const int PathProbedAt = 148;

    /// <summary>The Application space's next packet number (the spaces at 4160, 104 octets each, next_pn first).</summary>
    private const int ApplicationNextPnAt = 4160 + 2 * 104;

    /// <summary>PF_VALIDATED: a slot's address validated.</summary>
    public const uint Validated = 0x0002;

    /// <summary>PF_MTU_OK: a slot proven to carry 1,200 octets.</summary>
    public const uint MtuOk = 0x0004;

    /// <summary>PF_CHALLENGING: a slot whose validation is under way (a PATH_CHALLENGE sent or owed, no answer yet).</summary>
    public const uint Challenging = 0x0010;

    /// <summary>PF_OLD: a slot kept as the way back.</summary>
    public const uint Old = 0x0040;

    /// <summary>PF_LEAVING: a slot let go that still sends its last answers.</summary>
    public const uint Leaving = 0x20000;

    /// <summary>The smoothed RTT (us; 0 before a sample).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Its value.</returns>
    public static ulong SmoothedRtt(QuicEndpoint e) => *(ulong*)(e.Connection + SmoothedRttAt);

    /// <summary>(M4 step 10) Sets the smoothed RTT white-box - for a test of a rule that reads it to the microsecond (the
    /// pacer's burst gate, qc_bucket), on a connection with a sample already (RttFlags nonzero), so the next sample
    /// folds into the value set rather than replacing it.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="us">The value, microseconds.</param>
    public static void SetSmoothedRtt(QuicEndpoint e, ulong us) => *(ulong*)(e.Connection + SmoothedRttAt) = us;

    /// <summary>The RTT estimate's variation (us; RFC 9002 5.3's rttvar, right after smoothed_rtt).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Its value.</returns>
    public static ulong RttVar(QuicEndpoint e) => *(ulong*)(e.Connection + SmoothedRttAt + 8);

    /// <summary>The RTT estimate's flags: 0 until a sample (the start, or a reset by a move).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Their value.</returns>
    public static ulong RttFlags(QuicEndpoint e) => *(ulong*)(e.Connection + RttFlagsAt);

    /// <summary>The path generation (a reset of the RTT estimate advances it).</summary>
    /// <param name="e">The connection.</param>
    /// <returns>Its value.</returns>
    public static uint PathGeneration(QuicEndpoint e) => *(uint*)(e.Connection + PathGenerationAt);

    /// <summary>The active path's slot.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The slot.</returns>
    public static int ActiveSlot(QuicEndpoint e) => e.Connection[ActiveAt];

    /// <summary>A slot's flags (PF_*; 0: free).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <returns>Its flags.</returns>
    public static uint PathFlags(QuicEndpoint e, int slot) => *(uint*)(e.Connection + PathsAt + slot * PathSize + PathFlagsAt);

    /// <summary>A slot's addresses.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <returns>Its path.</returns>
    public static QuicPath SlotPath(QuicEndpoint e, int slot) => *(QuicPath*)(e.Connection + PathsAt + slot * PathSize);

    /// <summary>A slot's ID of the peer's (.peer_id): the peer table's entry + 1, 0 when the slot has none - a path left
    /// receive-only, or one waiting for a NEW_CONNECTION_ID; two slots with the same value share one ID (9.5-4#2).</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <returns>The entry + 1, or 0.</returns>
    public static int PeerIdOf(QuicEndpoint e, int slot) => e.Connection[PathsAt + slot * PathSize + PathPeerIdAt];

    /// <summary>A slot's epoch: it moves on each time the slot is taken for a path, so a late acknowledgment of a DPLPMTUD
    /// probe sent on the slot's former path is told apart.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <returns>The epoch (0-63).</returns>
    public static int EpochOf(QuicEndpoint e, int slot) => e.Connection[PathsAt + slot * PathSize + PathEpochAt];

    /// <summary>Clears flags of a slot - a white-box write: a test makes a state the library's own moves never leave, to
    /// reach the guard that handles it.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <param name="flags">The PF_* flags cleared.</param>
    public static void ClearPathFlags(QuicEndpoint e, int slot, uint flags) =>
        *(uint*)(e.Connection + PathsAt + slot * PathSize + PathFlagsAt) &= ~flags;

    /// <summary>The slot holding a path, used (not free): its index, or -1.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="p">The path (both addresses compared).</param>
    /// <returns>The slot.</returns>
    public static int SlotOf(QuicEndpoint e, QuicPath p)
    {
        for (int i = 0; i < QuicApi.Paths; i++)
        {
            QuicPath s = SlotPath(e, i);
            if ((PathFlags(e, i) & 1) != 0 && Same(s.Local, p.Local) && Same(s.Remote, p.Remote))
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>A slot's DPLPMTUD: its state (0 not searching, 1 searching, 2 complete), PLPMTU, MAX_PLPMTU and timer.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <returns>The four.</returns>
    public static (int State, uint Mtu, uint Max, ulong At) Pmtu(QuicEndpoint e, int slot)
    {
        byte* s = e.Connection + PathsAt + slot * PathSize;
        return (s[PathMtuStateAt], *(uint*)(s + PathMtuAt), *(uint*)(s + PathMtuMaxAt), *(ulong*)(s + PathProbeAtAt));
    }

    /// <summary>(5e) A slot's search beyond <see cref="Pmtu"/>: its top (MAX_PLPMTU, or a failed size less 1), the probe in
    /// flight's size (0: none) and PROBE_COUNT.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <returns>The three.</returns>
    public static (uint Top, uint Probed, int Count) PmtuSearch(QuicEndpoint e, int slot)
    {
        byte* s = e.Connection + PathsAt + slot * PathSize;
        return (*(uint*)(s + PathMtuTopAt), *(uint*)(s + PathProbedAt), s[PathProbeCountAt]);
    }

    /// <summary>(5e) Puts a slot in mid-search (white-box: SEARCHING, a probe of <paramref name="probed"/> octets in flight,
    /// <paramref name="count"/> failures in a row) - the state a black hole can find a search in, which a test cannot time
    /// a probe timeout into otherwise. The caller keeps the values consistent with the slot's PLPMTU and MAX_PLPMTU.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <param name="probed">PROBED_SIZE (0: none in flight).</param>
    /// <param name="count">PROBE_COUNT.</param>
    public static void SetPmtuSearch(QuicEndpoint e, int slot, uint probed, int count)
    {
        byte* s = e.Connection + PathsAt + slot * PathSize;
        s[PathMtuStateAt] = 1;
        *(uint*)(s + PathProbedAt) = probed;
        s[PathProbeCountAt] = (byte)count;
    }

    /// <summary>Sets a slot's PLPMTU and ends its search (white-box: SEARCH_COMPLETE, no raise timer): what a test whose
    /// subject needs datagrams of a size DPLPMTUD cannot reach in it starts from - (5b) the search's probes stay within the
    /// congestion window, so an idle connection's 12,000-octet window keeps a jumbo link's search far below its MTU. The
    /// caller checks the slot is the active one and the size within MAX_PLPMTU.</summary>
    /// <param name="e">The connection.</param>
    /// <param name="slot">The slot.</param>
    /// <param name="mtu">The PLPMTU.</param>
    public static void SetPlpmtu(QuicEndpoint e, int slot, uint mtu)
    {
        byte* s = e.Connection + PathsAt + slot * PathSize;
        *(uint*)(s + PathMtuAt) = mtu;
        s[PathMtuStateAt] = 2;
        *(ulong*)(s + PathProbeAtAt) = ulong.MaxValue;
    }

    /// <summary>The Application space's next packet number: one past the largest 1-RTT (or 0-RTT) number sent.</summary>
    /// <param name="e">The connection.</param>
    /// <returns>The number.</returns>
    public static ulong NextPn(QuicEndpoint e) => *(ulong*)(e.Connection + ApplicationNextPnAt);

    /// <summary>(M4 step 12a) Sets the Application space's next packet number white-box - how a test reaches the space's
    /// end (RFC 9000 12.3-10#2) without sending 2^62 packets. Footgun: the peer, which saw small numbers, decodes the
    /// truncated numbers that follow wrongly and cannot open them; a test reads what the side sends, never delivers it.
    /// </summary>
    /// <param name="e">The connection.</param>
    /// <param name="value">The next number.</param>
    public static void SetNextPn(QuicEndpoint e, ulong value) => *(ulong*)(e.Connection + ApplicationNextPnAt) = value;

    /// <summary>
    /// (M4 step 5a) The Application space's largest packet number taken (conn.inc's ha_quic_space.largest_received, the
    /// space's fourth quadword): what tells a packet dropped unseen from one taken without visible effect - a test that once
    /// read "nothing sent after it" as "not taken" cannot since recovery, whose PTO probes may be due at any send.
    /// </summary>
    /// <param name="e">The connection.</param>
    /// <returns>The number (ulong.MaxValue: none).</returns>
    public static ulong LargestReceived(QuicEndpoint e) => *(ulong*)(e.Connection + ApplicationNextPnAt + 24);

    /// <summary>Every packet on the link's wire from datagram <paramref name="from"/> on, opened with the tests' reader,
    /// with its direction, the path its datagram went on and the datagram's index.</summary>
    /// <param name="link">The link.</param>
    /// <param name="from">The first datagram's index.</param>
    /// <returns>The packets, in wire order.</returns>
    public static List<(bool FromClient, QuicPath Path, int Datagram, QuicWire.Packet Packet)> Packets(QuicLink link, int from = 0)
    {
        List<(bool, QuicPath, int, QuicWire.Packet)> all = [];
        var track = new QuicWire.Track();
        List<byte[]> ids = link.InitialIds;
        for (int i = 0; i < link.Wire.Count; i++)
        {
            (bool fromClient, byte[] d) = link.Wire[i];
            QuicPath path = i < link.WirePaths.Count ? link.WirePaths[i] : fromClient ? QuicLink.ClientPath : QuicLink.ServerPath;
            QuicModel.Header? first = QuicModel.ReadHeader(d, 8);
            if (first is { Type: > 3 })
            {
                continue;                                   // a Retry or a Version Negotiation
            }

            // every datagram is read (the tracker learns the numbers), the ones before `from` not kept
            foreach (QuicWire.Packet p in QuicWire.Read(d, fromClient, link, ids, 8, track))
            {
                if (i >= from)
                {
                    all.Add((fromClient, path, i, p));
                }
            }
        }

        return all;
    }

    /// <summary>The frames of a type in a direction's packets from datagram <paramref name="from"/> on.</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The client's (else the server's).</param>
    /// <param name="type">The frame type.</param>
    /// <param name="from">The first datagram's index.</param>
    /// <returns>The frames with the path each went on and their packet's Destination ID.</returns>
    public static List<(QuicModel.Frame Frame, QuicPath Path, byte[] Dcid)> FramesOf(QuicLink link, bool fromClient, ulong type, int from = 0) =>
        [.. Packets(link, from).Where(p => p.FromClient == fromClient)
            .SelectMany(p => p.Packet.Frames.Where(f => f.Type == type).Select(f => (f, p.Path, p.Packet.Header.Dcid)))];

    /// <summary>The frames a probing packet may hold (RFC 9000 9.1): PADDING, NEW_CONNECTION_ID, PATH_CHALLENGE,
    /// PATH_RESPONSE.</summary>
    public static readonly ulong[] Probing = [0x00, 0x18, 0x1a, 0x1b];

    /// <summary>The path and migration events a side reported from event <paramref name="from"/> on.</summary>
    /// <param name="e">The side.</param>
    /// <param name="from">The first event's index.</param>
    /// <returns>Its MIGRATED and PATH_VALIDATED events, in order.</returns>
    public static List<QuicSeen> News(QuicEndpoint e, int from) =>
        [.. e.Events.Skip(from).Where(v => v.Kind is QuicApi.EventMigrated or QuicApi.EventPathValidated)];

    /// <summary>The packets one side sent from datagram <paramref name="from"/> on, with the path each went on and its
    /// datagram's octets.</summary>
    /// <param name="link">The link.</param>
    /// <param name="client">The client's (else the server's).</param>
    /// <param name="from">The first datagram's index.</param>
    /// <returns>The packets in wire order.</returns>
    public static List<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> SentBy(QuicLink link, bool client, int from) =>
        [.. QuicPaths.Packets(link, from).Where(p => p.FromClient == client)
            .Select(p => (p.Path, p.Datagram, link.Wire[p.Datagram].Datagram.Length, p.Packet))];

    /// <summary>Whether a packet holds a frame of a type.</summary>
    /// <param name="p">The packet.</param>
    /// <param name="type">The frame type.</param>
    /// <returns>Whether it does.</returns>
    public static bool Has(QuicWire.Packet p, ulong type) => p.Frames.Any(f => f.Type == type);

    /// <summary>Whether a packet is a probing one (RFC 9000 9.1): only probing frames.</summary>
    /// <param name="p">The packet.</param>
    /// <returns>Whether it is.</returns>
    public static bool IsProbing(QuicWire.Packet p) => p.Frames.All(f => Probing.Contains(f.Type));

    /// <summary>The data of the PATH_CHALLENGE frames in a list of packets, in order.</summary>
    /// <param name="packets">The packets.</param>
    /// <returns>Each challenge's data with its datagram's octets and index.</returns>
    public static List<(byte[] Data, int Size, int Datagram)> Challenges(IEnumerable<(QuicPath Path, int Datagram, int Size, QuicWire.Packet Packet)> packets) =>
        [.. packets.SelectMany(p => p.Packet.Frames.Where(f => f.Type == 0x1a).Select(f => (f.Data!, p.Size, p.Datagram)))];

    /// <summary>An IPv4 address (24 octets as httpasm_address lays them: the octets in the first four).</summary>
    /// <param name="a">The first octet.</param>
    /// <param name="b">The second.</param>
    /// <param name="c">The third.</param>
    /// <param name="d">The fourth.</param>
    /// <param name="port">The port, host order.</param>
    /// <returns>The address.</returns>
    public static HttpAsmAddress V4(byte a, byte b, byte c, byte d, ushort port)
    {
        HttpAsmAddress x = default;
        x.Family = 2;
        x.Port = port;
        x.Address[0] = a;
        x.Address[1] = b;
        x.Address[2] = c;
        x.Address[3] = d;
        return x;
    }

    /// <summary>An IPv6 address from its 16 octets.</summary>
    /// <param name="octets">The octets, network order.</param>
    /// <param name="port">The port.</param>
    /// <returns>The address.</returns>
    public static HttpAsmAddress V6(byte[] octets, ushort port)
    {
        HttpAsmAddress x = default;
        x.Family = 10;
        x.Port = port;
        for (int i = 0; i < 16; i++)
        {
            x.Address[i] = octets[i];
        }

        return x;
    }

    /// <summary>A path from its two addresses.</summary>
    /// <param name="local">Ours.</param>
    /// <param name="remote">The peer's.</param>
    /// <returns>The path.</returns>
    public static QuicPath Path(HttpAsmAddress local, HttpAsmAddress remote) => new() { Local = local, Remote = remote };

    /// <summary>Two addresses alike, octet for octet (family, port, scope, address).</summary>
    /// <param name="x">One.</param>
    /// <param name="y">The other.</param>
    /// <returns>Whether they are.</returns>
    public static bool Same(HttpAsmAddress x, HttpAsmAddress y) =>
        new ReadOnlySpan<byte>(&x, sizeof(HttpAsmAddress)).SequenceEqual(new ReadOnlySpan<byte>(&y, sizeof(HttpAsmAddress)));

    /// <summary>An address, for a failure's message: family, octets, port.</summary>
    /// <param name="a">The address.</param>
    /// <returns>Its text.</returns>
    public static string Text(HttpAsmAddress a) => a.Family == 2
        ? $"{a.Address[0]}.{a.Address[1]}.{a.Address[2]}.{a.Address[3]}:{a.Port}"
        : $"[{Convert.ToHexString(new ReadOnlySpan<byte>(a.Address, 16))}]:{a.Port}";

    /// <summary>The path a PATH_VALIDATED or MIGRATED event carried (its 48 octets: httpasm_quic_path).</summary>
    /// <param name="e">The event.</param>
    /// <returns>The path.</returns>
    /// <exception cref="InvalidOperationException">The event carried no path.</exception>
    public static QuicPath PathOf(QuicSeen e)
    {
        if (e.Data is not { Length: 48 } d)
        {
            throw new InvalidOperationException($"event {e.Kind} carried no path");
        }

        fixed (byte* p = d)
        {
            return *(QuicPath*)p;
        }
    }

    /// <summary>The 4-octet steering value f of an ID as the classic BPF program reads it (its first four octets,
    /// big-endian), and the worker it names: (f x M) mod 2^32 >> S.</summary>
    /// <param name="id">The ID.</param>
    /// <param name="multiplier">M.</param>
    /// <param name="shift">S.</param>
    /// <returns>The worker.</returns>
    public static uint Worker(byte[] id, uint multiplier, int shift) =>
        unchecked(BinaryPrimitives.ReadUInt32BigEndian(id) * multiplier) >> shift;
}
