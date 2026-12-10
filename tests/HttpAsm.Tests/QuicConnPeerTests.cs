using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// The client's judgment of a server's transport parameters (M4 step 4a-2; RFC 9000 7.3, 18.2; RFC 9368 4), met by a
/// <see cref="ForgedServer"/>: the step 3 TLS server behind packets the tests build, its parameters chosen here - the IDs
/// a server must echo (and the Retry's), version_information and its downgrade checks after a Version Negotiation, a
/// parameter's value past its bounds. The client completes TLS on the forged flight and then judges.
/// </summary>
public sealed unsafe class QuicConnPeerTests
{
    /// <summary>TRANSPORT_PARAMETER_ERROR (RFC 9000 20.1).</summary>
    private const ulong TransportParameterError = 0x08;

    /// <summary>VERSION_NEGOTIATION_ERROR (RFC 9368 10.2).</summary>
    private const ulong VersionNegotiationError = 0x11;

    /// <summary>The ID a forged Retry gives the client.</summary>
    private static readonly byte[] RetryId = [0x7e, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11];

    /// <summary>A server's parameters (RFC 9000 18.2), the IDs given, then any more (one replacing an earlier one of its
    /// identifier when <paramref name="drop"/> names it).</summary>
    /// <param name="odcid">original_destination_connection_id (null: left out).</param>
    /// <param name="iscid">initial_source_connection_id (null: left out).</param>
    /// <param name="more">More parameters.</param>
    /// <returns>The encoding.</returns>
    private static byte[] ServerParams(byte[]? odcid, byte[]? iscid, params (ulong Id, byte[] Value)[] more)
    {
        List<(ulong, byte[])> entries = [(0x01, TlsQuic.Varint(30_000)), (0x02, new byte[16]), (0x04, TlsQuic.Varint(1 << 20))];
        if (odcid is not null)
        {
            entries.Add((0x00, odcid));
        }

        if (iscid is not null)
        {
            entries.Add((0x0f, iscid));
        }

        entries.AddRange(more);
        return TlsQuic.Parameters([.. entries]);
    }

    /// <summary>version_information's value (RFC 9368 3): the Chosen Version, then the Available Versions, network order.</summary>
    /// <param name="chosen">The Chosen Version.</param>
    /// <param name="available">The Available Versions.</param>
    /// <returns>Its octets.</returns>
    private static byte[] VersionInformation(uint chosen, params uint[] available)
    {
        byte[] o = new byte[4 * (1 + available.Length)];
        BinaryPrimitives.WriteUInt32BigEndian(o, chosen);
        for (int i = 0; i < available.Length; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(o.AsSpan(4 * (1 + i)), available[i]);
        }

        return o;
    }

    /// <summary>A Version Negotiation to a client's first datagram, listing the versions given.</summary>
    /// <param name="first">The client's first datagram.</param>
    /// <param name="versions">The versions.</param>
    /// <returns>The packet.</returns>
    private static byte[] Vn(byte[] first, params uint[] versions)
    {
        QuicModel.Header h = QuicModel.ReadHeader(first, 8)!;
        List<byte> o = [0xC5, 0, 0, 0, 0, (byte)h.Scid.Length, .. h.Scid, (byte)h.Dcid.Length, .. h.Dcid];
        foreach (uint v in versions)
        {
            o.AddRange([(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v]);
        }

        return [.. o];
    }

    /// <summary>
    /// Runs a client against a forged server: its first flight (after a forged Version Negotiation or Retry when asked),
    /// the forged flight back, and the client's state then.
    /// </summary>
    /// <param name="parameters">The server's parameters, given the client's Initial ID (the original one, or after a
    /// Retry the Retry's).</param>
    /// <param name="versions">The client's versions (null: version 1 alone).</param>
    /// <param name="negotiate">Answer the first flight with a Version Negotiation listing this version first (0: none).</param>
    /// <param name="retry">Answer the first flight with a Retry to <see cref="RetryId"/>.</param>
    /// <param name="first">(M4 step 12a) The client's first flight's version (0: the library's version 1).</param>
    /// <returns>The client's events and state.</returns>
    private static (List<QuicSeen> Events, int State) Against(Func<byte[], byte[]> parameters, uint[]? versions = null,
        uint negotiate = 0, bool retry = false, uint first = 0)
    {
        using var world = new QuicWorld();
        using var client = new QuicSide(world, false, versions: versions, version: first);
        using var endpoint = QuicEndpoint.Connect(client, 1_000_000);
        Assert.Equal(0, endpoint.StartAnswer);
        List<byte[]> flight = endpoint.Send(1_000_000);
        byte[] odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
        uint version = QuicApi.V1;
        if (negotiate != 0)
        {
            endpoint.Receive(Vn(flight[0], negotiate), 1_010_000);
            flight = endpoint.Send(1_020_000);
            Assert.NotEmpty(flight);
            odcid = QuicModel.ReadHeader(flight[0], 8)!.Dcid;
            version = negotiate;
        }

        byte[] initialId = odcid;
        if (retry)
        {
            fixed (byte* d = flight[0])
            {
                QuicHeaderView view;
                Assert.Equal(0, Native.QuicHeader(d, (nuint)flight[0].Length, 8, &view));
                byte[] answer = new byte[256];
                byte[] token = [1, 2, 3];
                fixed (byte* s = RetryId, t = token, a = answer)
                {
                    long n = Native.QuicRetry(&view, s, (nuint)RetryId.Length, t, 3, a, 256);
                    Assert.True(n > 0);
                    endpoint.Receive(answer[..(int)n], 1_010_000);
                }
            }

            flight = endpoint.Send(1_020_000);
            Assert.NotEmpty(flight);
            initialId = RetryId;
        }

        using var server = new ForgedServer(world, parameters(odcid));
        byte[] datagram = server.Answer(flight, initialId, endpoint.Scid, version);
        endpoint.Receive(datagram, 1_030_000);
        return (endpoint.Events, endpoint.State);
    }

    /// <summary>The one CLOSED event's error, or null when the client did not close.</summary>
    /// <param name="events">The events.</param>
    /// <returns>The error.</returns>
    private static ulong? Error(List<QuicSeen> events) => events.FirstOrDefault(e => e.Kind == QuicApi.EventClosed)?.A;

    /// <summary>
    /// The IDs a server's parameters must echo (RFC 9000 7.3): its initial_source_connection_id the Source ID of its
    /// packets, its original_destination_connection_id the client's first Destination ID - each missing (7.3-4), of
    /// another length, or of another value (7.3-5) closes the client with TRANSPORT_PARAMETER_ERROR; a
    /// retry_source_connection_id with no Retry too (7.3-5); a parameter past its bounds (max_udp_payload_size under
    /// 1,200: 18.2) likewise; and with them right the client connects (with no stateless_reset_token, no reset is ever
    /// matched).
    /// (M4 step 12a) RFC 9000 7.3-3#2: the IDs received checked against the parameters received.
    /// </summary>
    /// <param name="what">The fault, or "right".</param>
    [Theory]
    [InlineData("right")]
    [InlineData("no reset token")]
    [InlineData("no iscid")]
    [InlineData("iscid shorter")]
    [InlineData("iscid other")]
    [InlineData("no odcid")]
    [InlineData("odcid shorter")]
    [InlineData("odcid other")]
    [InlineData("retry scid without retry")]
    [InlineData("udp payload 1199")]
    [Requirement("RFC9000-7.3-4", "RFC9000-7.3-5")]
    [Requirement("RFC9000-7.3-3#2")]
    public void JudgesTheServersConnectionIds(string what)
    {
        Platform.RequireLinuxX64();
        byte[] other = [.. ForgedServer.Id[..7], 0xff];
        (List<QuicSeen> events, int state) = Against(odcid => what switch
        {
            "right" => ServerParams(odcid, ForgedServer.Id),
            "no reset token" => TlsQuic.Parameters((0x00, odcid), (0x0f, ForgedServer.Id), (0x01, TlsQuic.Varint(30_000))),
            "no iscid" => ServerParams(odcid, null),
            "iscid shorter" => ServerParams(odcid, ForgedServer.Id[..7]),
            "iscid other" => ServerParams(odcid, other),
            "no odcid" => ServerParams(null, ForgedServer.Id),
            "odcid shorter" => ServerParams(odcid[..7], ForgedServer.Id),
            "odcid other" => ServerParams([.. odcid[..7], (byte)(odcid[7] ^ 1)], ForgedServer.Id),
            "retry scid without retry" => ServerParams(odcid, ForgedServer.Id, (0x10, RetryId)),
            _ => ServerParams(odcid, ForgedServer.Id, (0x03, TlsQuic.Varint(1199))),
        });
        if (what is "right" or "no reset token")
        {
            Assert.Equal(QuicApi.StateConnected, state);
            return;
        }

        Assert.Equal(TransportParameterError, Error(events));
        Assert.Equal(QuicApi.StateClosing, state);
    }

    /// <summary>
    /// After a Retry, the server's retry_source_connection_id must be the Retry's Source ID (RFC 9000 7.3-5): missing, of
    /// another length or of another value closes the client with TRANSPORT_PARAMETER_ERROR; right, the client connects.
    /// </summary>
    /// <param name="what">The fault, or "right".</param>
    [Theory]
    [InlineData("right")]
    [InlineData("missing")]
    [InlineData("shorter")]
    [InlineData("other")]
    [Requirement("RFC9000-7.3-5")]
    public void JudgesTheRetrysIdInTheServersParameters(string what)
    {
        Platform.RequireLinuxX64();
        (List<QuicSeen> events, int state) = Against(odcid => what switch
        {
            "right" => ServerParams(odcid, ForgedServer.Id, (0x10, RetryId)),
            "missing" => ServerParams(odcid, ForgedServer.Id),
            "shorter" => ServerParams(odcid, ForgedServer.Id, (0x10, RetryId[..7])),
            _ => ServerParams(odcid, ForgedServer.Id, (0x10, [.. RetryId[..7], 0])),
        }, retry: true);
        if (what == "right")
        {
            Assert.Equal(QuicApi.StateConnected, state);
            return;
        }

        Assert.Equal(TransportParameterError, Error(events));
    }

    /// <summary>
    /// A server's version_information (RFC 9368 4): its Chosen Version the version in use (4-13: else
    /// VERSION_NEGOTIATION_ERROR), its absence taken (4-7#3: a client that did not react to a Version Negotiation MAY go
    /// on); after a Version Negotiation it must be there (4-8#2) and its Available Versions must lead to the version the
    /// client took (4-9): none listed, or none of the client's, closes with VERSION_NEGOTIATION_ERROR; the version taken
    /// listed alone passes. (M4 step 12a) A Chosen Version the client never offered closes it the same (4-8#1: "chosen
    /// other" names version 2 to a client of version 1 alone - not the version in use either, 4-13#2); missing after a
    /// Version Negotiation it closes it (4-7#2: the handshake does not complete) - unless that Version Negotiation led
    /// to version 1: a client that started in version 2 goes on in version 1 as if the server had named version 1
    /// alone, its Chosen Version and its one Available Version (8-1#1: a server of RFC 9000 alone sends none), and
    /// connects.
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("absent")]
    [InlineData("chosen right")]
    [InlineData("chosen other")]
    [InlineData("after vn: absent")]
    [InlineData("after vn: none available")]
    [InlineData("after vn: none of ours")]
    [InlineData("after vn: ours alone")]
    [InlineData("after vn to 1: absent")]
    [Requirement("RFC9368-4-13#1", "RFC9368-4-7#3", "RFC9368-4-8#2", "RFC9368-4-9#1", "RFC9368-4-9#3", "RFC9368-4-8#1",
        "RFC9368-4-13#2", "RFC9368-4-7#2", "RFC9368-8-1#1")]
    public void JudgesTheServersVersionInformation(string what)
    {
        Platform.RequireLinuxX64();
        bool toOne = what == "after vn to 1: absent";
        bool negotiated = !toOne && what.StartsWith("after vn", StringComparison.Ordinal);
        (List<QuicSeen> events, int state) = Against(odcid => what switch
        {
            "absent" or "after vn: absent" or "after vn to 1: absent" => ServerParams(odcid, ForgedServer.Id),
            "chosen right" => ServerParams(odcid, ForgedServer.Id, (0x11, VersionInformation(QuicApi.V1, QuicApi.V1))),
            "chosen other" => ServerParams(odcid, ForgedServer.Id, (0x11, VersionInformation(QuicApi.V2, QuicApi.V2, QuicApi.V1))),
            "after vn: none available" => ServerParams(odcid, ForgedServer.Id, (0x11, VersionInformation(QuicApi.V2))),
            "after vn: none of ours" => ServerParams(odcid, ForgedServer.Id, (0x11, VersionInformation(QuicApi.V2, 0x1a2a3a4a))),
            _ => ServerParams(odcid, ForgedServer.Id, (0x11, VersionInformation(QuicApi.V2, QuicApi.V2))),
        }, versions: toOne ? [QuicApi.V2, QuicApi.V1] : negotiated ? [QuicApi.V1, QuicApi.V2] : null,
            negotiate: toOne ? QuicApi.V1 : negotiated ? QuicApi.V2 : 0, first: toOne ? QuicApi.V2 : 0);
        if (what is "absent" or "chosen right" or "after vn: ours alone" or "after vn to 1: absent")
        {
            Assert.Equal(QuicApi.StateConnected, state);
            return;
        }

        Assert.Equal(VersionNegotiationError, Error(events));
    }
}
