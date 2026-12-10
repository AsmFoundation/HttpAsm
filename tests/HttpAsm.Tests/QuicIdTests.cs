using System.Buffers.Binary;
using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The connection IDs of M4 step 4c (RFC 9000 5.1, 10.3, 19.15, 19.16): ours issued once the handshake is confirmed up to
/// the peer's active_connection_id_limit and config.ids, each told (NEW_ID) before any frame gives it out, with its
/// stateless reset token; retired on the peer's word and replaced (RETIRED_ID, NEW_ID); steered to the configuration's
/// worker. The peer's held under 19.15's rules - every one judged on a packet forged under the peer's real keys - and
/// retired by Retire Prior To. Every frame on the wire is opened and read back.
/// </summary>
public sealed unsafe class QuicIdTests
{
    /// <summary>PROTOCOL_VIOLATION (RFC 9000 20.1).</summary>
    private const ulong ProtocolViolation = 0x0a;

    /// <summary>CONNECTION_ID_LIMIT_ERROR.</summary>
    private const ulong ConnectionIdLimitError = 0x09;

    /// <summary>TRANSPORT_PARAMETER_ERROR.</summary>
    private const ulong TransportParameterError = 0x08;

    /// <summary>A 1-RTT packet from the server to the client, forged under the server's real 1-RTT write key, sent to the
    /// client's ID of sequence 0 (or another of its IDs).</summary>
    /// <param name="link">The link (its secrets captured).</param>
    /// <param name="pn">The packet number (past the server's own: the client drops a duplicate).</param>
    /// <param name="payload">The frames.</param>
    /// <param name="dcid">The client's ID it goes to (null: sequence 0's).</param>
    /// <returns>The packet.</returns>
    private static byte[] ToClient(QuicLink link, ulong pn, byte[] payload, byte[]? dcid = null)
    {
        (byte[] secret, int suite) = link.SealedUnder(false, 3)!.Value;
        return QuicWire.Short(QuicApi.V1, dcid ?? link.Client.Scid, pn, Padded(payload), suite, secret);
    }

    /// <summary>A 1-RTT packet from the client to the server, forged under the client's real 1-RTT write key.</summary>
    /// <param name="link">The link.</param>
    /// <param name="pn">The packet number (past the client's own).</param>
    /// <param name="payload">The frames.</param>
    /// <param name="dcid">The server's ID it goes to (null: sequence 0's).</param>
    /// <returns>The packet.</returns>
    private static byte[] ToServer(QuicLink link, ulong pn, byte[] payload, byte[]? dcid = null)
    {
        (byte[] secret, int suite) = link.SealedUnder(true, 3)!.Value;
        return QuicWire.Short(QuicApi.V1, dcid ?? link.Server!.Scid, pn, Padded(payload), suite, secret);
    }

    /// <summary>Frames padded to 32 octets: a short packet's sample always has its room.</summary>
    /// <param name="frames">The frames.</param>
    /// <returns>The payload.</returns>
    private static byte[] Padded(byte[] frames) => [.. frames, .. new byte[Math.Max(0, 32 - frames.Length)]];

    /// <summary>A NEW_CONNECTION_ID frame (RFC 9000 19.15).</summary>
    /// <param name="seq">Its Sequence Number.</param>
    /// <param name="rpt">Its Retire Prior To.</param>
    /// <param name="id">The ID (1-20 octets).</param>
    /// <param name="token">Its stateless reset token (null: 16 octets of the sequence number).</param>
    /// <returns>The frame.</returns>
    private static byte[] Ncid(ulong seq, ulong rpt, byte[] id, byte[]? token = null) =>
        [0x18, .. TlsQuic.Varint(seq), .. TlsQuic.Varint(rpt), (byte)id.Length, .. id, .. token ?? Enumerable.Repeat((byte)(0xa0 + seq), 16)];

    /// <summary>A RETIRE_CONNECTION_ID frame (RFC 9000 19.16).</summary>
    /// <param name="seq">The number retired.</param>
    /// <returns>The frame.</returns>
    private static byte[] Rcid(ulong seq) => [0x19, .. TlsQuic.Varint(seq)];

    /// <summary>An 8-octet ID, all of one octet.</summary>
    /// <param name="b">The octet.</param>
    /// <returns>The ID.</returns>
    private static byte[] Id(byte b) => Enumerable.Repeat(b, 8).ToArray();

    /// <summary>The one CLOSED event's error a side reported, or null.</summary>
    /// <param name="e">The side.</param>
    /// <returns>The error.</returns>
    private static ulong? Error(QuicEndpoint e) => e.Events.FirstOrDefault(v => v.Kind == QuicApi.EventClosed)?.A;

    /// <summary>The client's datagrams due now put on the wire and not delivered: what it sends after IDs the tests gave it
    /// (the real server never issued them, and would answer their retirement with a PROTOCOL_VIOLATION).</summary>
    /// <param name="link">The link.</param>
    private static void Record(QuicLink link)
    {
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Wire.Add((true, d));
            link.WirePaths.Add(p);
        }
    }

    /// <summary>A server's stateless reset token for an ID: HMAC-SHA-256 of the ID under its static key, the first 16
    /// octets (RFC 9000 10.3.2) - the tests' own computation.</summary>
    /// <param name="side">The server's configuration.</param>
    /// <param name="id">The ID.</param>
    /// <returns>The token.</returns>
    private static byte[] Token(QuicSide side, byte[] id) => HMACSHA256.HashData(side.ResetKeyOctets, id)[..16];

    /// <summary>
    /// Once the handshake is confirmed, each side issues IDs up to the peer's active_connection_id_limit and its own
    /// config.ids (5.1.1-4#1, #2): with both at 4, three more each (sequence 1, 2, 3: each 1 more than the last, 5.1.1-2),
    /// each told as NEW_ID - its sequence number and octets - before the NEW_CONNECTION_ID that gives it to the peer,
    /// which carries the same ID, Retire Prior To 0 and the server's HMAC token for it (10.3.2); every ID differs from
    /// every other (5.1-4#2) and every token too (10.3.2-6#1). No NEW_CONNECTION_ID goes before confirmation (the server's
    /// first packets, which spend the amplification limit, carry none).
    /// (M4 step 12a) So the peer holds as many IDs as it allows before any move can come (RFC 9000 5.1.1-7, 9.5-9:
    /// issued at confirmation, before which 9-2 allows no move); Retire Prior To 0 is never above a frame's number
    /// (19.15-9#1) and never raised (5.1.2-7).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.1-2", "RFC9000-5.1.1-4#1", "RFC9000-5.1.1-4#2", "RFC9000-5.1-4#2", "RFC9000-10.3.2-6#1",
        "RFC9000-5.1.1-3")]
    [Requirement("RFC9000-5.1.1-7", "RFC9000-9.5-9", "RFC9000-19.15-9#1", "RFC9000-5.1.2-7")]
    public void IssuesIdsUpToThePeersLimitOnceConfirmed()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 4, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 4, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        foreach ((bool isClient, QuicEndpoint e) in new[] { (true, link.Client), (false, link.Server!) })
        {
            List<QuicSeen> told = [.. e.Events.Where(v => v.Kind == QuicApi.EventNewId)];
            Assert.Equal([1UL, 2, 3], told.Select(v => v.A));
            List<(QuicModel.Frame Frame, QuicPath Path, byte[] Dcid)> frames = QuicPaths.FramesOf(link, isClient, 0x18);
            Assert.Equal([1UL, 2, 3], frames.Select(f => f.Frame.V1));
            Assert.All(frames, f => Assert.Equal(0UL, f.Frame.V2));
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal(told[i].Data, frames[i].Frame.Data);
                if (!isClient)
                {
                    Assert.Equal(Token(server, told[i].Data!), frames[i].Frame.Token);
                }
            }

            List<byte[]> ids = [e.Scid, .. told.Select(v => v.Data!)];
            Assert.Equal(4, ids.Select(Convert.ToHexString).Distinct().Count());
            Assert.Equal(3, frames.Select(f => Convert.ToHexString(f.Frame.Token!)).Distinct().Count());
        }

        // none before confirmation: the server's first NEW_CONNECTION_ID went after its HANDSHAKE_DONE
        List<(bool FromClient, QuicPath Path, int Datagram, QuicWire.Packet Packet)> packets = QuicPaths.Packets(link);
        int done = packets.FindIndex(p => !p.FromClient && p.Packet.Frames.Any(f => f.Type == 0x1e));
        int firstId = packets.FindIndex(p => !p.FromClient && p.Packet.Frames.Any(f => f.Type == 0x18));
        Assert.True(done >= 0 && firstId >= done, link.Describe());

        // every ID issued is ours: a packet sent to it is taken (5.1.1-3)
        byte[] id = link.Server!.Events.First(v => v.Kind == QuicApi.EventNewId).Data!;
        link.Server.Receive(ToServer(link, 300, [0x01], id), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Server.State);
        Assert.NotEmpty(link.Server.Send(link.Now + 30_000));
    }

    /// <summary>
    /// The IDs issued are capped by the peer's limit (5.1.1-4#2: never more, the handshake's counted): a client allowing
    /// the default 2 gets one more from a server of 8; a server issuing 2 gives one more to a client allowing 8.
    /// (M4 step 12a) config.ids is RFC 9000 5.1.1-6#4's limit, taken: fewer IDs issued, fewer paths the peer can make.
    /// </summary>
    /// <param name="serverIds">The server's config.ids.</param>
    /// <param name="clientLimit">The client's active_connection_id_limit.</param>
    [Theory]
    [InlineData(8u, 2UL)]
    [InlineData(2u, 8UL)]
    [InlineData(1u, 8UL)]
    [Requirement("RFC9000-5.1.1-4#2")]
    [Requirement("RFC9000-5.1.1-6#4")]
    public void IssuesNoMoreThanEitherLimitAllows(uint serverIds, ulong clientLimit)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: serverIds, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 4, limit: clientLimit);
        using QuicLink link = QuicPaths.Connected(client, server);
        int expected = (int)Math.Min(serverIds, clientLimit) - 1;
        Assert.Equal(expected, link.Server!.Events.Count(v => v.Kind == QuicApi.EventNewId));
        Assert.Equal(expected, QuicPaths.FramesOf(link, false, 0x18).Count);
    }

    /// <summary>
    /// An ID is told before any frame gives it to the peer: with the server's arrays of HTTPASM_QUIC_EVENTS_MIN (four
    /// slots below the reserve) and eight IDs to issue, the call that confirms the handshake tells some, the rest wait
    /// (the deadline is 0 meanwhile), and every NEW_CONNECTION_ID on the wire names an ID its NEW_ID was told before that
    /// datagram went - a driver routing by ID never meets one it does not know.
    /// </summary>
    [Fact]
    public void TellsEachIdBeforeItsFrameGoes()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false, ids: 2, limit: 8);
        using var link = new QuicLink(client, server);
        List<(int Wire, ulong Seq)> told = [];
        int calls = 0;                                      // the server's calls that told any NEW_ID

        // one receive or expire of the server's: the IDs it told, with how much of the wire had gone before them
        void Told(List<QuicSeen> events)
        {
            List<QuicSeen> ids = [.. events.Where(v => v.Kind == QuicApi.EventNewId)];
            told.AddRange(ids.Select(v => (link.Wire.Count, v.A)));
            calls += ids.Count > 0 ? 1 : 0;
        }

        for (int round = 0; round < 64 && told.Count < 7; round++)
        {
            foreach (byte[] d in link.Client.Send(link.Now))
            {
                if (link.Server is { } s)
                {
                    link.Wire.Add((true, d));
                    link.WirePaths.Add(link.Client.LastPath);
                    Told(s.Receive(d, link.Now));
                }
                else
                {
                    link.Cross(true, d, link.Client.LastPath);
                    link.Server!.Capacity = QuicApi.EventsMin;  // (the accept's datagram gave no events)
                }
            }

            if (link.Server is { } accepted)
            {
                if (accepted.Deadline() <= link.Now)
                {
                    Told(accepted.Expire(link.Now));
                }

                foreach (byte[] d in accepted.Send(link.Now))
                {
                    link.Cross(false, d, accepted.LastPath);
                }
            }

            link.Capture();
            link.Now += link.Delay;
        }

        Assert.Equal(7, told.Count);
        Assert.True(calls > 1, "every ID told in one call: the array never ran out");
        int given = 0;
        foreach ((_, _, int datagram, QuicWire.Packet packet) in QuicPaths.Packets(link).Where(p => !p.FromClient))
        {
            foreach (QuicModel.Frame frame in packet.Frames.Where(f => f.Type == 0x18))
            {
                Assert.Contains(told, t => t.Seq == frame.V1 && t.Wire <= datagram);
                given++;
            }
        }

        Assert.Equal(7, given);
    }

    /// <summary>
    /// The peer retires an ID of ours (19.16): RETIRED_ID tells it - its number and octets - and a new one is issued in its
    /// place (5.1.1-6#1: NEW_ID, then its frame); a packet to the retired ID is no longer taken. A number never issued is a
    /// PROTOCOL_VIOLATION (19.16-7), and so is retiring the ID the packet itself is sent to (19.16-8#2); one retired
    /// already is nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.1-6#1", "RFC9000-19.16-7", "RFC9000-19.16-8#2", "RFC9000-5.1.1-3")]
    public void ReplacesTheIdsThePeerRetires()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 3, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 3, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicSeen one = link.Server!.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1);
        List<QuicSeen> events = link.Server.Receive(ToServer(link, 300, Rcid(1)), link.Now);
        QuicSeen retired = Assert.Single(events, v => v.Kind == QuicApi.EventRetiredId);
        Assert.Equal(1UL, retired.A);
        Assert.Equal(one.Data, retired.Data);
        QuicSeen fresh = Assert.Single(events, v => v.Kind == QuicApi.EventNewId);
        Assert.Equal(3UL, fresh.A);
        int mark = link.Wire.Count;
        // (The server's datagrams lost from here: the forged packet's number, 300, is one the real client never sent, so
        // the server's acknowledgment of it would close the client (RFC 9000 13.1-3) - and the client's CONNECTION_CLOSE,
        // its number in four octets that decode whatever the server took last (M4 step 12a), would close the server too.
        // Its PTO sends the frame again, unacknowledged, as it should.)
        QuicPaths.Drive(link, deliver: (fromClient, _, _) => fromClient);
        // The replacement's frame, and only it - once or more.
        List<ulong> issued = [.. QuicPaths.FramesOf(link, false, 0x18, mark).Select(f => f.Frame.V1)];
        Assert.NotEmpty(issued);
        Assert.All(issued, n => Assert.Equal(3UL, n));

        // the retired ID routes nothing now - the packet sent to it not taken (5a: read from the largest number taken, as
        // the server's probes may be due at any send) -; retiring it again is nothing
        ulong largest = QuicPaths.LargestReceived(link.Server);
        link.Server.Receive(ToServer(link, 301, [0x01], one.Data), link.Now);
        Assert.Equal(largest, QuicPaths.LargestReceived(link.Server));
        Assert.DoesNotContain(link.Server.Receive(ToServer(link, 302, Rcid(1)), link.Now), v => v.Kind == QuicApi.EventRetiredId);
        Assert.Equal(QuicApi.StateConnected, link.Server.State);

        // never issued: the next number (sequences 0-3 issued)
        link.Server.Receive(ToServer(link, 303, Rcid(4)), link.Now);
        Assert.Equal(ProtocolViolation, Error(link.Server));
    }

    /// <summary>
    /// An ID retired twice in one packet is retired once (the second is one retired already: nothing) - one RETIRED_ID, one
    /// replacement issued.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.1-6#1")]
    public void RetiresAnIdOnceThoughNamedTwice()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 3, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 3, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        List<QuicSeen> events = link.Server!.Receive(ToServer(link, 300, [.. Rcid(1), .. Rcid(1)]), link.Now);
        Assert.Equal([1UL], events.Where(v => v.Kind == QuicApi.EventRetiredId).Select(v => v.A));
        Assert.Equal([3UL], events.Where(v => v.Kind == QuicApi.EventNewId).Select(v => v.A));
        link.Server.Expire(link.Now);
        Assert.DoesNotContain(link.Server.Events, v => v.Kind == QuicApi.EventNewId && v.A == 4);
    }

    /// <summary>
    /// An ID the peer retired takes no packet from then on (5.1.1-3), though its RETIRED_ID still waits for room in the
    /// events array (four streams' data took the call's): a packet sent to it later is dropped unopened - its stream's
    /// data not taken - and the RETIRED_ID comes with the next call.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.1-3")]
    public void DropsPacketsToAnIdRetiredWhileItsNewsWaits()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        byte[] two = s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 2).Data!;
        byte[] streams = [.. new byte[] { 0, 4, 8, 12 }.SelectMany(id => new byte[] { 0x0b, id, 0x01, 0xaa })];
        List<QuicSeen> told = s.Receive(ToServer(link, 300, [.. Rcid(2), .. streams]), link.Now, capacity: QuicApi.EventsMin);
        Assert.Equal(4, told.Count(v => v.Kind == QuicApi.EventStream));
        Assert.DoesNotContain(told, v => v.Kind == QuicApi.EventRetiredId);
        s.Receive(ToServer(link, 301, [0x0b, 0x10, 0x01, 0xbb], two), link.Now);
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventStream && v.A == 16);
        s.Expire(link.Now);
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventRetiredId && v.A == 2);
    }

    /// <summary>Retiring, in a packet sent to it, the very ID the packet addresses is a PROTOCOL_VIOLATION (19.16-8#2: the
    /// MAY taken).</summary>
    [Fact]
    [Requirement("RFC9000-19.16-8#2")]
    public void RefusesRetiringTheIdItsPacketAddresses()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 3, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 3, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        byte[] two = link.Server!.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 2).Data!;
        link.Server.Receive(ToServer(link, 300, Rcid(2), two), link.Now);
        Assert.Equal(ProtocolViolation, Error(link.Server));
    }

    /// <summary>
    /// The peer's NEW_CONNECTION_ID frames held under 19.15's rules (each on a packet forged under the server's keys to the
    /// client): the same frame again is nothing (19.15-7); a held number with another ID, a held ID under another number,
    /// a held ID and number with another token, or another ID's token is a PROTOCOL_VIOLATION (19.15-8, 10.3.2-6#2) - each
    /// rule alone too: a held ID under another number with its own token, a held number with another ID and another token;
    /// more active IDs than the client's limit is a CONNECTION_ID_LIMIT_ERROR (5.1.1-5) - unless the frame's Retire Prior
    /// To retires the excess (5.1.1-4#3).
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("repeat")]
    [InlineData("number, other id")]
    [InlineData("id, other number")]
    [InlineData("token, other id")]
    [InlineData("id and number, other token")]
    [InlineData("id, other number, its token")]
    [InlineData("number, other id and token")]
    [InlineData("past the limit")]
    [InlineData("past the limit, retiring")]
    [Requirement("RFC9000-19.15-7", "RFC9000-19.15-8", "RFC9000-10.3.2-6#2", "RFC9000-5.1.1-5", "RFC9000-5.1.1-4#3")]
    public void JudgesThePeersNewIds(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1, limit: 2);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 2);
        using QuicLink link = QuicPaths.Connected(client, server);
        link.Client.Receive(ToClient(link, 300, Ncid(1, 0, Id(0x51))), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        byte[] frame = what switch
        {
            "repeat" => Ncid(1, 0, Id(0x51)),
            "number, other id" => Ncid(1, 0, Id(0x52)),
            "id, other number" => Ncid(2, 0, Id(0x51)),
            "token, other id" => Ncid(2, 0, Id(0x52), Enumerable.Repeat((byte)0xa1, 16).ToArray()),
            "id and number, other token" => Ncid(1, 0, Id(0x51), Enumerable.Repeat((byte)0xee, 16).ToArray()),
            "id, other number, its token" => Ncid(2, 0, Id(0x51), Enumerable.Repeat((byte)0xa1, 16).ToArray()),
            "number, other id and token" => Ncid(1, 0, Id(0x52), Enumerable.Repeat((byte)0xee, 16).ToArray()),
            "past the limit" => Ncid(2, 0, Id(0x52)),
            _ => Ncid(2, 1, Id(0x52)),
        };
        link.Client.Receive(ToClient(link, 301, frame), link.Now);
        ulong? expected = what switch
        {
            "repeat" or "past the limit, retiring" => null,
            "past the limit" => ConnectionIdLimitError,
            _ => ProtocolViolation,
        };
        Assert.Equal(expected, Error(link.Client));
    }

    /// <summary>
    /// A larger Retire Prior To retires every ID below it (5.1.2-5): the client stops sending to them - its next packets
    /// go to an ID at or past it - and sends a RETIRE_CONNECTION_ID for each, never in a packet sent to the ID it retires
    /// (19.16-8#1); a smaller one later changes nothing (19.15-10); a new ID below it is retired at once (19.15-11).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.2-5", "RFC9000-19.15-10", "RFC9000-19.15-11", "RFC9000-19.16-8#1", "RFC9000-5.1.2-4#1")]
    public void RetiresWhatRetirePriorToNames()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        byte[] zero = link.Server!.Scid;
        link.Client.Receive(ToClient(link, 300, [.. Ncid(1, 0, Id(0x51)), .. Ncid(2, 0, Id(0x52))]), link.Now);
        int mark = link.Wire.Count;
        link.Client.Receive(ToClient(link, 301, Ncid(3, 2, Id(0x53))), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        long stream = link.Client.OpenStream();
        Assert.Equal(0, link.Client.Write((ulong)stream, [1, 2, 3], fin: true));
        Record(link);

        List<(QuicModel.Frame Frame, QuicPath Path, byte[] Dcid)> retires = QuicPaths.FramesOf(link, true, 0x19, mark);
        Assert.Equal(new ulong[] { 0, 1 }, retires.Select(r => r.Frame.V1).Order());
        Assert.All(retires, r =>
        {
            Assert.NotEqual(zero, r.Dcid);
            Assert.NotEqual(Id(0x51), r.Dcid);
        });
        Assert.All(QuicPaths.Packets(link, mark).Where(p => p.FromClient), p =>
            Assert.True(p.Packet.Header.Dcid.SequenceEqual(Id(0x52)) || p.Packet.Header.Dcid.SequenceEqual(Id(0x53)),
                Convert.ToHexString(p.Packet.Header.Dcid)));

        // a smaller Retire Prior To is nothing; a new ID below the largest is retired at once
        mark = link.Wire.Count;
        link.Client.Receive(ToClient(link, 302, [.. Ncid(4, 1, Id(0x54)), .. Ncid(5, 0, Id(0x55))]), link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
        link.Client.Receive(ToClient(link, 303, Ncid(6, 6, Id(0x56))), link.Now);
        Record(link);

        Assert.Equal(new ulong[] { 2, 3, 4, 5 }, QuicPaths.FramesOf(link, true, 0x19, mark).Select(r => r.Frame.V1).Order());
        link.Client.Receive(ToClient(link, 304, Ncid(1, 0, Id(0x51))), link.Now);   // a late repeat of a retired one
        Assert.Equal(QuicApi.StateConnected, link.Client.State);
    }

    /// <summary>
    /// A peer that keeps the client's retirements unacknowledged fills its table - its active IDs and twice the limit
    /// retiring (5.1.2-6#2) - and the next ID finds no room: CONNECTION_ID_LIMIT_ERROR (5.1.2-6#3, #4). An ID is never
    /// forgotten before its retirement is acknowledged.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.2-6#1", "RFC9000-5.1.2-6#2", "RFC9000-5.1.2-6#3", "RFC9000-5.1.2-6#4")]
    public void HoldsEveryRetirementUntilItIsAcknowledged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1, limit: 2);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 2);
        using QuicLink link = QuicPaths.Connected(client, server);
        // each frame retires the one before: two active at most, and those retired wait for an acknowledgment that never
        // comes (6 entries: 2 x 3)
        ulong pn = 300;
        for (ulong seq = 1; seq <= 5; seq++)
        {
            link.Client.Receive(ToClient(link, pn++, Ncid(seq, seq - 1, Id((byte)(0x50 + seq)))), link.Now);
            Assert.Equal(QuicApi.StateConnected, link.Client.State);
        }

        link.Client.Receive(ToClient(link, pn, Ncid(6, 5, Id(0x56))), link.Now);
        Assert.Equal(ConnectionIdLimitError, Error(link.Client));
    }

    /// <summary>
    /// A 1-RTT packet held for its key (it came before the client's Finished: RFC 9001 4.1.4) keeps the ID of ours it was
    /// sent to: a RETIRE_CONNECTION_ID in it naming that ID - the handshake's, sequence 0 - is a PROTOCOL_VIOLATION once
    /// the packet is taken (19.16-8#2), not a retirement of the ID the client addresses. (A 0-RTT packet, the other kind a
    /// server holds and the only one that may address the client's original ID, carries no RETIRE_CONNECTION_ID: 12.5.)
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.16-8#2")]
    public void RefusesRetiringTheIdAHeldPacketWasSentTo()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        QuicEndpoint s = link.Server!;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Capture();
        Assert.NotNull(link.SealedUnder(true, 3));                          // the client's 1-RTT key: the server still
        s.Receive(QuicPaths.ToServer(link, 50, [0x19, 0x00]), link.Now);    // waits for its Finished - held
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventClosed);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        QuicSeen closed = Assert.Single(s.Events, v => v.Kind == QuicApi.EventClosed);
        Assert.Equal((0x0aUL, 0x19UL), (closed.A, closed.B));
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventRetiredId);
    }

    /// <summary>
    /// Two 1-RTT packets held for their key are taken in the order they came: the first retires the preferred address's ID
    /// (sequence 1), to which the second was sent - an ID of ours in use when it came, so it was held, and taken as any
    /// packet that came then; it names no ID of ours in use now, so its RETIRE_CONNECTION_ID of sequence 0 is judged by its
    /// number alone (19.16-8#2 concerns no ID of its): both IDs retired, RETIRED_ID told for each, the connection open.
    /// </summary>
    [Fact]
    public void TakesAHeldPacketWhoseIdAnEarlierOneRetired()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false);
        using var link = new QuicLink(client, server);
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        QuicEndpoint s = link.Server!;
        foreach ((byte[] d, QuicPath p) in s.SendAll(link.Now))
        {
            link.Cross(false, d, p);
        }

        link.Capture();
        byte[] preferred = s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data!;
        s.Receive(QuicPaths.ToServer(link, 50, [0x19, 0x01]), link.Now);              // sent to sequence 0: retires 1
        s.Receive(QuicPaths.ToServer(link, 51, [0x19, 0x00], preferred), link.Now);   // sent to sequence 1: retires 0
        int told = s.Events.Count;
        foreach ((byte[] d, QuicPath p) in link.Client.SendAll(link.Now))
        {
            link.Cross(true, d, p);
        }

        Assert.Contains(s.Events.Skip(told), v => v.Kind == QuicApi.EventRetiredId && v.A == 1);
        Assert.Contains(s.Events.Skip(told), v => v.Kind == QuicApi.EventRetiredId && v.A == 0);
        Assert.DoesNotContain(s.Events, v => v.Kind == QuicApi.EventClosed);
    }

    /// <summary>A client that sends to a zero-length ID takes no NEW_CONNECTION_ID (19.15-6#2): PROTOCOL_VIOLATION. The
    /// server forged here gives a zero-length Source ID.</summary>
    [Fact]
    [Requirement("RFC9000-19.15-6#2")]
    public void RefusesIdsFromAPeerOfZeroLengthIds()
    {
        Platform.RequireLinuxX64();
        // (covered with the forged server: see QuicConnPeerTests' pattern, a Source ID of no octets)
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        using var server = new ForgedServer(world, TlsQuic.Parameters((0x00, odcid), (0x0f, []), (0x01, TlsQuic.Varint(30_000)),
            (0x04, TlsQuic.Varint(1 << 20))));
        endpoint.Receive(server.Answer(flight, odcid, endpoint.Scid, scid: []), 1_030_000);
        Assert.Equal(QuicApi.StateConnected, endpoint.State);
        (byte[] secret, int suite) = server.ApplicationSecret();
        byte[] packet = QuicWire.Short(QuicApi.V1, endpoint.Scid, 0, Padded([0x1e, .. Ncid(1, 0, Id(0x51))]), suite, secret);
        endpoint.Receive(packet, 1_040_000);
        Assert.Equal(ProtocolViolation, Error(endpoint));
    }

    /// <summary>
    /// A server's preferred_address (RFC 9000 18.2, 9.6) as the client judges it: a server whose own ID is zero-length may
    /// offer none (18.2-4.38.1#1, #3), and its ID or token may not be sequence 0's again - each a
    /// TRANSPORT_PARAMETER_ERROR; a right one is taken, its ID of another length than sequence 0's too, and so is one from
    /// a server that gave no stateless_reset_token (nothing of sequence 0's to compare its token with).
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("right")]
    [InlineData("right, another length")]
    [InlineData("right, no reset token")]
    [InlineData("zero-length server")]
    [InlineData("same id")]
    [InlineData("same token")]
    [Requirement("RFC9000-18.2-4.38.1#1", "RFC9000-18.2-4.38.1#3")]
    public void JudgesTheServersPreferredAddress(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        byte[] scid = what == "zero-length server" ? [] : ForgedServer.Id;
        byte[] token = [.. Enumerable.Repeat((byte)0x33, 16)];
        byte[] preferredId = what == "same id" ? ForgedServer.Id : what == "right, another length" ? [0x71, 0x72, 0x73, 0x74, 0x75] : Id(0x71);
        byte[] preferredToken = what == "same token" ? token : [.. Enumerable.Repeat((byte)0x44, 16)];
        byte[] preferred = [198, 51, 100, 8, 0x01, 0xbb, .. new byte[16], 0, 0, (byte)preferredId.Length, .. preferredId, .. preferredToken];
        using var server = new ForgedServer(world, what == "right, no reset token"
            ? TlsQuic.Parameters((0x00, odcid), (0x0f, scid), (0x01, TlsQuic.Varint(30_000)), (0x0d, preferred))
            : TlsQuic.Parameters((0x00, odcid), (0x0f, scid), (0x02, token), (0x01, TlsQuic.Varint(30_000)), (0x0d, preferred)));
        endpoint.Receive(server.Answer(flight, odcid, endpoint.Scid, scid: scid), 1_030_000);
        if (what.StartsWith("right", StringComparison.Ordinal))
        {
            Assert.Equal(QuicApi.StateConnected, endpoint.State);
            return;
        }

        Assert.Equal(TransportParameterError, Error(endpoint));
    }

    /// <summary>
    /// A server offering a preferred address makes its ID and token per connection (sequence 1, RFC 9000 9.6.1): its
    /// transport parameters carry them - the client holds the ID with the token, and sends to it once it moves - and the
    /// server tells the ID (NEW_ID, sequence 1) by the first receive, yet no NEW_CONNECTION_ID repeats it; the next ID
    /// issued is sequence 2.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-9.6.1-2")]
    public void GivesThePreferredAddressItsOwnId()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred, ids: 3, limit: 4);
        using QuicSide client = QuicPaths.Side(world, false, ids: 3, limit: 4);
        Assert.Equal(0, server.Answer);
        using QuicLink link = QuicPaths.Connected(client, server);
        List<QuicSeen> ids = [.. link.Server!.Events.Where(v => v.Kind == QuicApi.EventNewId)];
        Assert.Equal([1UL, 2], ids.Select(v => v.A));
        Assert.Equal([2UL], QuicPaths.FramesOf(link, false, 0x18).Select(f => f.Frame.V1));
        // the client's view of the parameter: the server's encoded parameters name it
        Assert.True(link.Server.Events.First(v => v.Kind == QuicApi.EventNewId).Data!.Length == 8);
    }

    /// <summary>
    /// Steering (docs/DESIGN.md, M4's datapath): every ID of a server configured with M, S and a worker - its handshake
    /// ID, each one issued, its preferred address's, a stateless Retry's - names that worker to the classic BPF program
    /// ((f x M) mod 2^32 >> S); config_init gives M's inverse; and the IDs of one connection share nothing else an observer
    /// could tell (each draw random past the worker's bits).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1-4#1")]
    public void SteersEveryIdToItsWorker()
    {
        Platform.RequireLinuxX64();
        const uint M = 0x9E3779B1;
        const int S = 28;
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 4, limit: 4, more: c =>
        {
            c->Steer = M;
            c->SteerShift = S;
            c->Worker = 5;
            c->Params.Present |= 1UL << 0x0d;
            c->Params.PreferredIpv4[0] = 198;
            c->Params.PreferredIpv4Port = 443;
        });
        Assert.Equal(0, server.Answer);
        Assert.Equal(1u, unchecked(server.Config->SteerInverse * M));
        using QuicSide client = QuicPaths.Side(world, false, ids: 4, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        List<byte[]> ids = [link.Server!.Scid, .. link.Server.Events.Where(v => v.Kind == QuicApi.EventNewId).Select(v => v.Data!)];
        Assert.Equal(4, ids.Count);
        Assert.All(ids, id => Assert.Equal(5u, QuicPaths.Worker(id, M, S)));
        Assert.Equal(4, ids.Select(id => BinaryPrimitives.ReadUInt32BigEndian(id)).Distinct().Count());

        // a stateless Retry's ID, from the configuration alone
        List<byte[]> flight;
        using (var other = new QuicLink(client, server))
        {
            flight = other.Client.Send(other.Now);
        }

        fixed (byte* d = flight[0])
        {
            QuicHeaderView view;
            Assert.Equal(0, Native.QuicHeader(d, (nuint)flight[0].Length, 8, &view));
            byte[] retry = new byte[256];
            QuicPath at = QuicLink.ServerPath;
            fixed (byte* r = retry)
            {
                long n = Native.QuicSendRetry(server.Config, &view, &at, 1_000_000, r, 256);
                Assert.True(n > 0);
                byte[] scid = QuicModel.ReadHeader(retry[..(int)n], 8)!.Scid;
                Assert.Equal(5u, QuicPaths.Worker(scid, M, S));
            }
        }
    }

    /// <summary>
    /// A client's NEW_CONNECTION_ID that numbers its handshake ID 0 again is a PROTOCOL_VIOLATION at the server (19.15-8):
    /// the server holds that ID with no token (a client sends none for it), so the frame gives it one it never had -
    /// whatever the token, sixteen zero octets (the empty token's own value) included.
    /// </summary>
    /// <param name="zeroToken">The frame's token is sixteen zero octets.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC9000-19.15-8")]
    public void RefusesTheHandshakeIdNumberedAgain(bool zeroToken)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1);
        using QuicLink link = QuicPaths.Connected(client, server);
        link.Server!.Receive(ToServer(link, 300, Ncid(0, 0, link.Client.Scid, zeroToken ? new byte[16] : null)), link.Now);
        Assert.Equal(ProtocolViolation, Error(link.Server));
    }

    /// <summary>
    /// An ID whose RETIRE_CONNECTION_ID the peer acknowledged is forgotten (RFC 9000 5.1.2-6#1): a peer that keeps retiring
    /// the IDs it gave - each NEW_CONNECTION_ID's Retire Prior To its own number - and acknowledges every retirement never
    /// fills the client's table (a limit of 2: six entries) over twenty; an acknowledgment of a later retirement before an
    /// earlier one forgets that one alone; and a late repeat of a forgotten ID's frame changes nothing (its number was
    /// seen) - no retirement is sent for it again.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.2-6#1", "RFC9000-5.1.2-5")]
    public void ForgetsRetiredIdsOnceAcknowledged()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1, limit: 2);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 2);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        int mark = link.Wire.Count;
        ulong pn = 300;

        // sequence 0 retired in one packet, sequence 1 in the next; the second acknowledged alone first
        c.Receive(ToClient(link, pn++, Ncid(1, 1, Id(0x41))), link.Now);
        Record(link);
        c.Receive(ToClient(link, pn++, Ncid(2, 2, Id(0x42))), link.Now);
        Record(link);
        ulong second = QuicPaths.NextPn(c) - 1;
        c.Receive(ToClient(link, pn++, [0x02, .. TlsQuic.Varint(second), 0x00, 0x00, 0x00]), link.Now);
        c.Receive(ToClient(link, pn++, QuicPaths.Ack(second)), link.Now);
        for (ulong seq = 3; seq <= 20; seq++)
        {
            c.Receive(ToClient(link, pn++, Ncid(seq, seq, Id((byte)(0x40 + seq)))), link.Now);
            Assert.Equal(QuicApi.StateConnected, c.State);
            Record(link);
            c.Receive(ToClient(link, pn++, QuicPaths.Ack(QuicPaths.NextPn(c) - 1)), link.Now);
        }

        Assert.Equal(Enumerable.Range(0, 20).Select(i => (ulong)i), QuicPaths.FramesOf(link, true, 0x19, mark).Select(f => f.Frame.V1).Order());
        mark = link.Wire.Count;
        c.Receive(ToClient(link, pn, Ncid(1, 1, Id(0x41))), link.Now);
        Assert.Equal(QuicApi.StateConnected, c.State);
        Record(link);
        Assert.Empty(QuicPaths.FramesOf(link, true, 0x19, mark));
    }

    /// <summary>
    /// The peer's IDs in any order and of any number (RFC 9000 19.15): a number ahead of the next, then the one skipped; one
    /// far ahead (the window of numbers seen moves past 64 at once) whose Retire Prior To retires every ID before it; one
    /// below that Retire Prior To and never seen, retired at once (19.15-11); one more than 64 below the largest, counted
    /// as seen and so nothing; then numbers past 2^14 and 2^30 - every retirement goes as a RETIRE_CONNECTION_ID whose
    /// number takes 1, 2, 4 or 8 octets, read back from the wire.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.15-11", "RFC9000-19.15-10", "RFC9000-5.1.2-5")]
    public void TakesIdsInAnyOrderAndOfAnyNumber()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1, limit: 2);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        int mark = link.Wire.Count;
        ulong pn = 300;

        void Take(byte[] frame)
        {
            c.Receive(ToClient(link, pn++, frame), link.Now);
            Assert.Equal(QuicApi.StateConnected, c.State);
        }

        Take(Ncid(3, 0, Id(0x53)));
        Take(Ncid(2, 0, Id(0x52)));
        Take(Ncid(100, 99, Id(0x60)));
        Take(Ncid(98, 0, Id(0x61)));
        Take(Ncid(10, 0, Id(0x62)));
        Take(Ncid(20_000, 19_999, Id(0x63)));
        Take(Ncid((1UL << 31) + 5, (1UL << 31) + 5, Id(0x64)));
        Take(Ncid((1UL << 31) + 6, (1UL << 31) + 6, Id(0x65)));
        Record(link);
        Assert.Equal(new ulong[] { 0, 2, 3, 98, 100, 20_000, (1UL << 31) + 5 },
            QuicPaths.FramesOf(link, true, 0x19, mark).Select(f => f.Frame.V1).Order());
        Assert.Equal(Id(0x65), QuicPaths.Packets(link, mark).Last(p => p.FromClient).Packet.Header.Dcid);
    }

    /// <summary>
    /// (M4 step 10) An ID numbered below the Retire Prior To already taken is retired at once (RFC 9000 19.15-11) when it
    /// comes with nothing else owed: the frame that raised Retire Prior To, and the retirements it caused, went out first
    /// - the connection then owes no ID frame, and the send that found none cleared conn.inc's .ids_owed - so the lower
    /// ID's RETIRE_CONNECTION_ID is owed by its own site alone, and it goes in the next packets, alone. (Mutation
    /// testing's I2: without the hint set beside that retirement, the frame waited for another ID frame to be owed;
    /// <see cref="TakesIdsInAnyOrderAndOfAnyNumber"/> takes its frames before any send, so the earlier hint carried it.)
    /// </summary>
    [Fact]
    [Requirement("RFC9000-19.15-11")]
    public void RetiresAtOnceAnIdBelowRetirePriorToWhenNothingElseIsOwed()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1, limit: 2);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 4);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        ulong pn = 300;

        void Take(byte[] frame)
        {
            c.Receive(ToClient(link, pn++, frame), link.Now);
            Assert.Equal(QuicApi.StateConnected, c.State);
        }

        int mark = link.Wire.Count;
        Take(Ncid(3, 0, Id(0x53)));
        Take(Ncid(100, 99, Id(0x60)));                                      // retires 0 and 3
        Record(link);
        Assert.Equal(new ulong[] { 0, 3 }, QuicPaths.FramesOf(link, true, 0x19, mark).Select(f => f.Frame.V1).Order());
        Record(link);                                                       // nothing more is owed
        mark = link.Wire.Count;
        Take(Ncid(98, 0, Id(0x61)));                                        // below 99: retired at once
        Record(link);
        Assert.Equal(new ulong[] { 98 }, QuicPaths.FramesOf(link, true, 0x19, mark).Select(f => f.Frame.V1));
    }

    /// <summary>
    /// The peer retiring an ID of ours whose NEW_ID still waits for room (it numbers it before any frame gave it out): the
    /// ID goes quietly - never told as NEW_ID nor as RETIRED_ID, never given in a frame - and the next ones are issued.
    /// </summary>
    [Fact]
    public void RetiresQuietlyAnIdNotYetTold()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false, ids: 2, limit: 8);
        using var link = new QuicLink(client, server);
        bool retired = false;
        ulong waiting = 0;
        for (int round = 0; round < 64 && !retired; round++)
        {
            foreach (byte[] d in link.Client.Send(link.Now))
            {
                bool accepting = link.Server is null;
                link.Cross(true, d, link.Client.LastPath);
                link.Capture();
                if (accepting && link.Server is { } accepted)
                {
                    accepted.Capacity = QuicApi.EventsMin;
                }

                // the call that confirmed the server told some IDs; the next one issued waits for room (deadline 0)
                if (!retired && link.Server is { } s && s.Events.Any(v => v.Kind == QuicApi.EventNewId) && s.Deadline() == 0)
                {
                    waiting = s.Events.Where(v => v.Kind == QuicApi.EventNewId).Max(v => v.A) + 1;
                    s.Receive(ToServer(link, 900, Rcid(waiting)), link.Now);
                    retired = true;
                }
            }

            foreach (byte[] d in link.Server?.Send(link.Now) ?? [])
            {
                link.Cross(false, d, link.Server!.LastPath);
            }

            link.Capture();
            link.Now += link.Delay;
            if (link.Server is { } x && x.Deadline() <= link.Now)
            {
                x.Expire(link.Now);
            }
        }

        Assert.True(retired, link.Describe());
        link.Run();
        QuicEndpoint server2 = link.Server!;
        Assert.DoesNotContain(server2.Events, v => v.Kind is QuicApi.EventNewId or QuicApi.EventRetiredId && v.A == waiting);
        Assert.DoesNotContain(QuicPaths.FramesOf(link, false, 0x18), f => f.Frame.V1 == waiting);
        Assert.Contains(server2.Events, v => v.Kind == QuicApi.EventNewId && v.A == waiting + 1);
    }

    /// <summary>
    /// The peer retiring our IDs one after another (RFC 9000 5.1.1-6#1): each RETIRED_ID is told at once, and with all eight
    /// entries held - the retired one's octets are the event's until the next call - its replacement waits for that call
    /// (the deadline answers 0 meanwhile), then comes; twelve in a row, each replaced.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.1-6#1")]
    public void KeepsIssuingAsThePeerRetires()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 8);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        ulong pn = 300;
        for (ulong seq = 1; seq <= 12; seq++)
        {
            int told = s.Events.Count;
            s.Receive(ToServer(link, pn++, Rcid(seq)), link.Now);
            Assert.Contains(s.Events.Skip(told), v => v.Kind == QuicApi.EventRetiredId && v.A == seq);
            Assert.DoesNotContain(s.Events.Skip(told), v => v.Kind == QuicApi.EventNewId);
            Assert.Equal(0UL, s.Deadline());
            s.Expire(link.Now);
            ulong next = 7 + seq;
            Assert.Contains(s.Events.Skip(told), v => v.Kind == QuicApi.EventNewId && v.A == next);
        }
    }

    /// <summary>
    /// A datagram that opens no packet is a stateless reset only when it ends in the token of an ID of the peer's that we
    /// sent with and did not retire (RFC 9000 10.3.1-3): the server's sequence 1, which the client holds but never sent
    /// with - its token ends nothing; once a probe went with that ID, the same datagram ends the connection (CLOSED,
    /// EF_RESET).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3.1-3")]
    public void MatchesResetsOnlyForIdsItSentWith()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        byte[] one = link.Server!.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data!;
        byte[] token = Token(server, one);
        byte[] reset = new byte[64];
        long n;
        fixed (byte* t = token)
        fixed (byte* r = reset)
        {
            n = Native.QuicStatelessReset(t, 44, server.Config->Random, server.Config->RandomContext, r, 64);
        }

        Assert.True(n > 0);
        Assert.Empty(c.Receive(reset[..(int)n], link.Now));
        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Equal(0, c.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), link.Now));
        Assert.NotEmpty(c.SendAll(link.Now));
        QuicSeen closed = Assert.Single(c.Receive(reset[..(int)n], link.Now));
        Assert.Equal((QuicApi.EventClosed, QuicApi.EfReset | QuicApi.EfPeer), (closed.Kind, closed.Flags));
    }

    /// <summary>
    /// A reset's token counts only for IDs not retired (RFC 9000 10.3.1-3): the client sent with the server's sequences 0
    /// and 1 (its active path, a probe), then a Retire Prior To of 2 retired both - a datagram ending in either one's token
    /// ends nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3.1-3")]
    public void IgnoresResetsWithARetiredIdsToken()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client, s = link.Server!;
        byte[] one = s.Events.First(v => v.Kind == QuicApi.EventNewId && v.A == 1).Data!;
        Assert.Equal(0, c.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), link.Now));
        Assert.NotEmpty(c.SendAll(link.Now));
        c.Receive(ToClient(link, 900, Ncid(5, 2, Id(0x55))), link.Now);
        Assert.Equal(QuicApi.StateConnected, c.State);
        foreach (byte[] id in new[] { s.Scid, one })
        {
            byte[] token = Token(server, id), reset = new byte[64];
            long n;
            fixed (byte* t = token)
            fixed (byte* r = reset)
            {
                n = Native.QuicStatelessReset(t, 44, server.Config->Random, server.Config->RandomContext, r, 64);
            }

            Assert.True(n > 0);
            Assert.Empty(c.Receive(reset[..(int)n], link.Now));
            Assert.Equal(QuicApi.StateConnected, c.State);
        }
    }

    /// <summary>
    /// Every ID the client sent with counts for a reset, the first of them as well as the last (each token compared, the
    /// answer all of theirs): with its active path's ID (the server's sequence 0) and a probe's (sequence 1) both sent
    /// with, a datagram ending in sequence 0's token - the server's stateless_reset_token - ends the connection.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-10.3.1-3")]
    public void MatchesAResetForAnyIdItSentWith()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        Assert.Equal(0, c.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), link.Now));
        Assert.NotEmpty(c.SendAll(link.Now));
        byte[] token = Token(server, link.Server!.Scid), reset = new byte[64];
        long n;
        fixed (byte* t = token)
        fixed (byte* r = reset)
        {
            n = Native.QuicStatelessReset(t, 44, server.Config->Random, server.Config->RandomContext, r, 64);
        }

        Assert.True(n > 0);
        QuicSeen closed = Assert.Single(c.Receive(reset[..(int)n], link.Now));
        Assert.Equal((QuicApi.EventClosed, QuicApi.EfReset | QuicApi.EfPeer), (closed.Kind, closed.Flags));
    }

    /// <summary>
    /// The numbers seen stay seen across a jump of exactly 64 (the window's width): the client saw the server's sequences
    /// 0-2, then 66 (Retire Prior To 63: the three retired) - the window moves up 64 at once and keeps none of its old
    /// marks - so 64, never seen, is taken: an unused ID a probe can have.
    /// </summary>
    [Fact]
    public void RemembersNumbersAcrossAJumpOfSixtyFour()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 1);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        c.Receive(ToClient(link, 900, [.. Ncid(1, 0, Id(0x51)), .. Ncid(2, 0, Id(0x52))]), link.Now);
        c.Receive(ToClient(link, 901, Ncid(66, 63, Id(0x66))), link.Now);
        c.Receive(ToClient(link, 902, Ncid(64, 63, Id(0x64))), link.Now);
        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.Equal(0, c.Probe(QuicPaths.Path(QuicPaths.ClientOtherPort, QuicPaths.ServerAddress), link.Now));
        var probes = new QuicWire.Track();
        Assert.Contains(c.SendAll(link.Now), x => QuicWire.Read(x.Datagram, true, link, link.InitialIds, 8, probes)
            .Any(p => p.Header.Dcid.SequenceEqual(Id(0x64))));
    }

    /// <summary>
    /// A client that moved to the server's preferred address retired the server's handshake ID (sequence 0) and forgot it
    /// once its retirement was acknowledged; that number stays seen (the preferred address's parameter marked 0 and 1 seen
    /// as it gave 1), so a late NEW_CONNECTION_ID repeating it brings nothing back - the four IDs the client holds stay
    /// four, within its limit.
    /// </summary>
    [Fact]
    [Requirement("RFC9000-5.1.2-6#1")]
    public void ForgetsTheHandshakeIdAfterAPreferredMove()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.PreferringServer(world, QuicPaths.ServerPreferred);
        using QuicSide client = QuicPaths.Side(world, false, flags: QuicApi.CfPreferred);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicPaths.Drive(link);
        QuicEndpoint c = link.Client, s = link.Server!;
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventMigrated && v.Flags == QuicApi.EfPeer);
        Assert.Contains(s.Events, v => v.Kind == QuicApi.EventNewId && v.A == 4);   // the replacement of sequence 0
        c.Receive(ToClient(link, 900, Ncid(0, 0, s.Scid, Token(server, s.Scid)), QuicPaths.LiveId(c)), link.Now);
        Assert.Equal(QuicApi.StateConnected, c.State);
        Assert.DoesNotContain(c.Events, v => v.Kind == QuicApi.EventClosed);
    }

    /// <summary>A closing connection issues no ID: its target is none, so nothing waits (the deadline is the close's).</summary>
    [Fact]
    public void IssuesNothingOnceClosing()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true);
        using QuicSide client = QuicPaths.Side(world, false);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint c = link.Client;
        int told = c.Events.Count;
        Assert.Equal(0, c.Close(0x100, application: true));
        Assert.NotEqual(0UL, c.Deadline());
        Assert.NotEqual(ulong.MaxValue, c.Deadline());
        c.Expire(link.Now);
        Assert.DoesNotContain(c.Events.Skip(told), v => v.Kind == QuicApi.EventNewId);
    }

    /// <summary>
    /// RETIRED_ID waits for room like every event: five retirements in one packet to a server whose array has four slots
    /// below the reserve tell four, the fifth waits (deadline 0) and comes with the next call, which issues replacements
    /// until its own room runs out - one NEW_ID then waits too; four retirements more fill the next call's room before that
    /// waiting NEW_ID, which comes after them.
    /// </summary>
    [Fact]
    public void WaitsForRoomToTellRetirements()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using QuicSide server = QuicPaths.Side(world, true, ids: 8, limit: 8);
        using QuicSide client = QuicPaths.Side(world, false, ids: 1, limit: 8);
        using QuicLink link = QuicPaths.Connected(client, server);
        QuicEndpoint s = link.Server!;
        s.Capacity = QuicApi.EventsMin;
        int told = s.Events.Count;
        s.Receive(ToServer(link, 300, [.. Rcid(1), .. Rcid(2), .. Rcid(3), .. Rcid(4), .. Rcid(5)]), link.Now);
        Assert.Equal([1UL, 2, 3, 4], s.Events.Skip(told).Where(v => v.Kind == QuicApi.EventRetiredId).Select(v => v.A));
        Assert.Equal(0UL, s.Deadline());
        s.Expire(link.Now);
        Assert.Equal([1UL, 2, 3, 4, 5], s.Events.Skip(told).Where(v => v.Kind == QuicApi.EventRetiredId).Select(v => v.A));
        Assert.Equal([8UL, 9, 10], s.Events.Skip(told).Where(v => v.Kind == QuicApi.EventNewId).Select(v => v.A));
        s.Receive(ToServer(link, 301, [.. Rcid(6), .. Rcid(7), .. Rcid(8), .. Rcid(9)]), link.Now);
        Assert.Equal([8UL, 9, 10], s.Events.Skip(told).Where(v => v.Kind == QuicApi.EventNewId).Select(v => v.A));
        for (int i = 0; i < 4 && s.Deadline() == 0; i++)
        {
            s.Expire(link.Now);
        }

        Assert.Equal([8UL, 9, 10, 11], s.Events.Skip(told).Where(v => v.Kind == QuicApi.EventNewId).Select(v => v.A).Take(4));
        Assert.Equal(9, s.Events.Skip(told).Count(v => v.Kind == QuicApi.EventRetiredId));
    }

    /// <summary>
    /// httpasm_quic_config_init refuses (4c): ids or active_connection_id_limit past HTTPASM_QUIC_IDS_MAX, a link MTU
    /// outside 1,228-65,535, an even steering multiplier (no inverse), a shift outside 1-31, a worker past the shift's room,
    /// steering IDs of fewer than 4 octets; and accepts the edges - each accepted steering with its multiplier's inverse
    /// exact to all 32 bits (a multiplier of 3 starts Newton's iteration right in 3 bits only, so every one of its four
    /// steps counts: 3, 6, 12, 24, 48).
    /// </summary>
    /// <param name="what">The case.</param>
    /// <param name="accepted">Whether config_init takes it.</param>
    [Theory]
    [InlineData("ids 8", true)]
    [InlineData("ids 9", false)]
    [InlineData("limit 8", true)]
    [InlineData("limit 9", false)]
    [InlineData("mtu 1228", true)]
    [InlineData("mtu 1227", false)]
    [InlineData("mtu 65535", true)]
    [InlineData("mtu 65536", false)]
    [InlineData("steer even", false)]
    [InlineData("shift 0", false)]
    [InlineData("shift 31", true)]
    [InlineData("shift 32", false)]
    [InlineData("worker 15 of 4 bits", true)]
    [InlineData("worker 16 of 4 bits", false)]
    [InlineData("steering 4-octet ids", true)]
    [InlineData("steering 3-octet ids", false)]
    public void RefusesConfigurationsPastIts4cBounds(string what, bool accepted)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var side = new QuicSide(world, true, cidLength: what.Contains("octet", StringComparison.Ordinal) ? (uint)what[9] - '0' : 0,
            configure: c =>
            {
                switch (what)
                {
                    case "ids 8": c->Ids = 8; break;
                    case "ids 9": c->Ids = 9; break;
                    case "limit 8": c->Params.ActiveConnectionIdLimit = 8; c->Params.Present |= 1UL << 0x0e; break;
                    case "limit 9": c->Params.ActiveConnectionIdLimit = 9; c->Params.Present |= 1UL << 0x0e; break;
                    case "mtu 1228": c->Mtu = 1228; break;
                    case "mtu 1227": c->Mtu = 1227; break;
                    case "mtu 65535": c->Mtu = 65535; break;
                    case "mtu 65536": c->Mtu = 65536; break;
                    case "steer even": c->Steer = 2; c->SteerShift = 28; break;
                    case "shift 0": c->Steer = 3; c->SteerShift = 0; break;
                    case "shift 31": c->Steer = 3; c->SteerShift = 31; c->Worker = 1; break;
                    case "shift 32": c->Steer = 3; c->SteerShift = 32; break;
                    case "worker 15 of 4 bits": c->Steer = 3; c->SteerShift = 28; c->Worker = 15; break;
                    case "worker 16 of 4 bits": c->Steer = 3; c->SteerShift = 28; c->Worker = 16; break;
                    default: c->Steer = 3; c->SteerShift = 28; break;
                }
            });
        Assert.Equal(accepted ? 0 : -1, side.Answer);
        if (accepted && side.Config->Steer != 0)
        {
            Assert.Equal(1u, unchecked(side.Config->SteerInverse * side.Config->Steer));
        }
    }
}
