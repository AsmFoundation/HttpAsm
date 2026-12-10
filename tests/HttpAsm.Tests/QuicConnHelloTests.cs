using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// A server's own reading of a client's first ClientHello, before TLS takes it (M4 step 4a-2: ha_quic_hello_taken,
/// ha_quic_hello_extension): hellos made from the library client's own and changed by each test - the
/// quic_transport_parameters extension removed, version_information's Chosen Version or Available Versions rewritten,
/// the hello cut short at each of its length fields - sent in client Initials the test seals; and the server's choice
/// among compatible versions after a Retry. Each hello is split over two Initials, so it is whole only in the second
/// datagram: the call that completes it is a receive, whose events the test reads (accept reports none). And the
/// handshakes whose TLS differs: a HelloRetryRequest, ChaCha20-Poly1305, a Handshake flight past 16 KB.
/// </summary>
public sealed unsafe class QuicConnHelloTests
{
    /// <summary>VERSION_NEGOTIATION_ERROR (RFC 9368 10.2).</summary>
    private const ulong VersionNegotiationError = 0x11;

    /// <summary>TRANSPORT_PARAMETER_ERROR (RFC 9000 20.1).</summary>
    private const ulong TransportParameterError = 0x08;

    /// <summary>CRYPTO_ERROR for TLS's missing_extension alert (0x100 + 109: RFC 9001 8.2).</summary>
    private const ulong MissingExtension = 0x16d;

    /// <summary>The quic_transport_parameters extension's type (RFC 9001 8.2).</summary>
    private const ushort TransportParameters = 0x39;

    /// <summary>The version_information transport parameter (RFC 9368 3).</summary>
    private const ulong VersionInformation = 0x11;

    /// <summary>The library client's first ClientHello: its first flight's CRYPTO data, read back with the tests' own
    /// Initial keys (QuicWire), in offset order - with the client's Source ID, which its transport parameters name
    /// (initial_source_connection_id: a server holds the Initials' Source ID to it, RFC 9000 7.3).</summary>
    /// <param name="world">The world (protocols, resumption).</param>
    /// <param name="versions">The client's versions (null: version 1 alone).</param>
    /// <returns>The hello, its 4-octet handshake header first, and the client's Source ID.</returns>
    private static (byte[] Hello, byte[] Scid) FirstHello(QuicWorld world, uint[]? versions = null)
    {
        using var client = new QuicSide(world, false, versions: versions);
        using QuicEndpoint c = QuicEndpoint.Connect(client, 1_000_000);
        List<byte[]> flight = c.Send(1_000_000);
        QuicModel.Header first = QuicModel.ReadHeader(flight[0], 8)!;
        byte[] dcid = first.Dcid;
        var track = new QuicWire.Track();
        var parts = new SortedDictionary<ulong, byte[]>();
        foreach (byte[] d in flight)
        {
            foreach (QuicWire.Packet p in QuicWire.Read(d, true, null, [dcid], 8, track))
            {
                foreach (QuicModel.Frame f in p.Frames.Where(f => f.Type == 0x06))
                {
                    parts[f.V1] = f.Data!;
                }
            }
        }

        return ([.. parts.Values.SelectMany(v => v)], first.Scid);
    }

    /// <summary>
    /// A server connection started by a forged client's two Initials carrying a hello: the first part (half the hello,
    /// 600 octets at most) to accept, the rest to receive, each Initial padded to 1,200 octets (a server takes no Initial
    /// in a smaller datagram) and sealed under the client keys of a fresh 8-octet Destination ID.
    /// </summary>
    /// <param name="server">The server's side.</param>
    /// <param name="hello">The hello (its header's length its body's, or the server waits for more).</param>
    /// <param name="scid">The Initials' Source ID (the one the hello's parameters name).</param>
    /// <param name="version">The Initials' version.</param>
    /// <returns>The server's connection, its second datagram received (accept's answer must be 0).</returns>
    private static QuicEndpoint Serve(QuicSide server, byte[] hello, byte[] scid, uint version = QuicApi.V1)
    {
        byte[] dcid = System.Security.Cryptography.RandomNumberGenerator.GetBytes(8);
        byte[] secret = QuicWire.InitialSecrets(version, dcid).Client;
        int cut = Math.Min(600, hello.Length / 2);
        byte[] Initial(ulong pn, int offset, byte[] data)
        {
            byte[] frames = [0x06, .. TlsQuic.Varint((ulong)offset), .. TlsQuic.Varint((ulong)data.Length), .. data];
            byte[] packet = QuicWire.Long(0, version, dcid, scid, [], pn, frames, QuicProtectTests.Aes128, secret);
            // padded inside the packet (PADDING frames) to a full datagram
            return packet.Length >= QuicApi.MinDatagram ? packet
                : QuicWire.Long(0, version, dcid, scid, [], pn, [.. frames, .. new byte[QuicApi.MinDatagram - packet.Length]],
                    QuicProtectTests.Aes128, secret);
        }

        QuicEndpoint s = QuicEndpoint.Accept(server, Initial(0, 0, hello[..cut]), 2_000_000);
        Assert.Equal(0, s.StartAnswer);
        s.Receive(Initial(1, cut, hello[cut..]), 2_000_000);
        return s;
    }

    /// <summary>A hello's body under a handshake header whose length is the body's.</summary>
    /// <param name="body">The body.</param>
    /// <returns>The hello.</returns>
    private static byte[] Whole(ReadOnlySpan<byte> body) =>
        [1, (byte)(body.Length >> 16), (byte)(body.Length >> 8), (byte)body.Length, .. body];

    /// <summary>Where a ClientHello's variable fields start (RFC 9846 4.1.2), its 4-octet header first.</summary>
    /// <param name="hello">The hello.</param>
    /// <returns>The offsets of legacy_session_id's length, cipher_suites' length, legacy_compression_methods' length and
    /// the extensions' length.</returns>
    private static (int SessionId, int Suites, int Compression, int Extensions) Fields(byte[] hello)
    {
        int sessionId = 4 + 2 + 32;
        int suites = sessionId + 1 + hello[sessionId];
        int compression = suites + 2 + BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(suites));
        return (sessionId, suites, compression, compression + 1 + hello[compression]);
    }

    /// <summary>A hello's extensions, in order.</summary>
    /// <param name="hello">The hello.</param>
    /// <returns>Each extension's type and value.</returns>
    private static List<(ushort Type, byte[] Value)> Extensions(byte[] hello)
    {
        int at = Fields(hello).Extensions;
        int end = at + 2 + BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(at));
        List<(ushort, byte[])> list = [];
        for (at += 2; at < end;)
        {
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(at));
            int length = BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(at + 2));
            list.Add((type, hello[(at + 4)..(at + 4 + length)]));
            at += 4 + length;
        }

        return list;
    }

    /// <summary>The hello again with other extensions (its other fields kept, its lengths made right).</summary>
    /// <param name="hello">The hello.</param>
    /// <param name="extensions">The extensions.</param>
    /// <returns>The new hello.</returns>
    private static byte[] WithExtensions(byte[] hello, List<(ushort Type, byte[] Value)> extensions)
    {
        List<byte> block = [];
        foreach ((ushort type, byte[] value) in extensions)
        {
            block.AddRange([(byte)(type >> 8), (byte)type, (byte)(value.Length >> 8), (byte)value.Length, .. value]);
        }

        int at = Fields(hello).Extensions;
        return Whole([.. hello.AsSpan(4, at - 4), (byte)(block.Count >> 8), (byte)block.Count, .. block]);
    }

    /// <summary>The hello again with its transport parameters' version_information replaced (or removed), the other
    /// parameters kept in their order.</summary>
    /// <param name="hello">The hello.</param>
    /// <param name="chosen">The Chosen Version (null: no version_information at all).</param>
    /// <param name="available">The Available Versions.</param>
    /// <returns>The new hello.</returns>
    private static byte[] WithVersionInformation(byte[] hello, uint? chosen, params uint[] available)
    {
        List<(ushort Type, byte[] Value)> extensions = Extensions(hello);
        int index = extensions.FindIndex(e => e.Type == TransportParameters);
        Assert.True(index >= 0);
        byte[] p = extensions[index].Value;
        List<byte> kept = [];
        for (int at = 0; at < p.Length;)
        {
            int start = at;
            Assert.True(QuicModel.TakeVarint(p, ref at, out ulong id));
            Assert.True(QuicModel.TakeVarint(p, ref at, out ulong length));
            at += (int)length;
            if (id != VersionInformation)
            {
                kept.AddRange(p[start..at]);
            }
        }

        if (chosen is uint c)
        {
            byte[] value = new byte[4 * (1 + available.Length)];
            BinaryPrimitives.WriteUInt32BigEndian(value, c);
            for (int i = 0; i < available.Length; i++)
            {
                BinaryPrimitives.WriteUInt32BigEndian(value.AsSpan(4 * (i + 1)), available[i]);
            }

            kept.AddRange([.. TlsQuic.Varint(VersionInformation), .. TlsQuic.Varint((ulong)value.Length), .. value]);
        }

        extensions[index] = (TransportParameters, [.. kept]);
        return WithExtensions(hello, extensions);
    }

    /// <summary>The version of the first packet of a datagram.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <returns>Its version (big-endian on the wire).</returns>
    private static uint VersionOf(byte[] datagram) => BinaryPrimitives.ReadUInt32BigEndian(datagram.AsSpan(1));

    /// <summary>
    /// What a server makes of the version_information in a client's first hello (RFC 9368 4; RFC 9369 4): a hello without
    /// the quic_transport_parameters extension is left to TLS, which refuses it (RFC 9001 8.2: CRYPTO_ERROR 0x16d); a
    /// Chosen Version that is not the Initials' version closes with VERSION_NEGOTIATION_ERROR (4-5); a Chosen Version
    /// missing from the client's own Available Versions does not parse (4-3#5), so the server's own read
    /// passes over it and TLS's copy of the parameters is refused after the hello (TRANSPORT_PARAMETER_ERROR, in the
    /// CRYPTO frame); no version_information at all keeps the Initials' version (4-7#1: a server MAY go on); the server's
    /// first version missing from the client's and its second there keeps it too, the server's preference walked past
    /// what the client lacks. (A walk that ends without a version is not possible: the Chosen Version is the Initials',
    /// which accept took only from the server's list, and it must be among the client's.) (M4 step 12a) The second case
    /// is RFC 9368 4-6's own: version_information over version 1 naming a Chosen Version other than 1.
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [InlineData("no transport parameters")]
    [InlineData("chosen 2 in a version 1 initial")]
    [InlineData("chosen missing from available")]
    [InlineData("no version information")]
    [InlineData("ours second")]
    [Requirement("RFC9368-4-5#1", "RFC9368-4-5#2", "RFC9368-4-7#1", "RFC9001-8.2-5#2", "RFC9368-4-3#5", "RFC9368-4-6")]
    public void ReadsTheHellosVersionInformation(string what)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: what == "ours second" ? [QuicApi.V2, QuicApi.V1] : [QuicApi.V1]);
        (byte[] hello, byte[] scid) = FirstHello(world, [QuicApi.V1, QuicApi.V2]);
        byte[] changed = what switch
        {
            "no transport parameters" => WithExtensions(hello, Extensions(hello).Where(e => e.Type != TransportParameters).ToList()),
            "chosen 2 in a version 1 initial" => WithVersionInformation(hello, QuicApi.V2, QuicApi.V1, QuicApi.V2),
            "chosen missing from available" => WithVersionInformation(hello, QuicApi.V1, QuicApi.V2),
            "no version information" => WithVersionInformation(hello, null),
            _ => WithVersionInformation(hello, QuicApi.V1, QuicApi.V1),
        };
        using QuicEndpoint s = Serve(server, changed, scid);
        switch (what)
        {
            case "no transport parameters":
                Assert.Equal(MissingExtension, Assert.Single(s.Events, e => e.Kind == QuicApi.EventClosed).A);
                break;
            case "chosen 2 in a version 1 initial":
                Assert.Equal(VersionNegotiationError, Assert.Single(s.Events, e => e.Kind == QuicApi.EventClosed).A);
                Assert.Equal(QuicApi.StateClosing, s.State);
                break;
            case "chosen missing from available":
                QuicSeen closed = Assert.Single(s.Events, e => e.Kind == QuicApi.EventClosed);
                Assert.Equal((TransportParameterError, 0x06UL), (closed.A, closed.B));
                break;
            default:
                Assert.DoesNotContain(s.Events, e => e.Kind == QuicApi.EventClosed);
                List<byte[]> answer = s.Send(2_000_000);
                Assert.NotEmpty(answer);
                Assert.All(answer, d => Assert.Equal(QuicApi.V1, VersionOf(d)));
                break;
        }
    }

    /// <summary>
    /// A hello cut short at each of its length fields (its handshake header's length its body's, so the server holds
    /// nothing back): shorter than its fixed fields, a legacy_session_id, cipher_suites, legacy_compression_methods or
    /// extensions length past its end, an extension's header cut, an extension's length past the extensions' end. The
    /// server's own read (ha_quic_hello_extension) stops at each without reading past the hello, finds no
    /// quic_transport_parameters, keeps the version, and leaves the hello to TLS, which refuses it: the connection closes
    /// with a CRYPTO_ERROR and never answers a ServerHello.
    /// </summary>
    /// <param name="cut">Where the hello is cut.</param>
    [Theory]
    [InlineData("fixed fields")]
    [InlineData("session id")]
    [InlineData("cipher suites")]
    [InlineData("compression")]
    [InlineData("extensions length")]
    [InlineData("extension header")]
    [InlineData("extension length")]
    public void StopsReadingAHelloAtEachCut(string cut)
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true);
        (byte[] hello, byte[] scid) = FirstHello(world);
        (int sessionId, int suites, int compression, int extensions) = Fields(hello);
        byte[] body = hello[4..];
        byte[] Upto(int at, params byte[] then) => Whole([.. hello.AsSpan(4, at - 4), .. then]);
        byte[] broken = cut switch
        {
            "fixed fields" => Whole(body[..30]),
            "session id" => Upto(sessionId, 255, 1, 2, 3),
            "cipher suites" => Upto(suites, 0xFF, 0xFF, 0x13, 0x01),
            "compression" => Upto(compression, 255, 0),
            "extensions length" => Upto(extensions, 0xFF, 0xFF, 0x00, 0x2b),
            "extension header" => Upto(extensions, 0x00, 0x02, 0x00, 0x2b),
            _ => Upto(extensions, 0x00, 0x06, 0x00, 0x2b, 0x00, 0xFF, 0x03, 0x04),
        };
        using QuicEndpoint s = Serve(server, broken, scid);
        QuicSeen closed = Assert.Single(s.Events, e => e.Kind == QuicApi.EventClosed);
        Assert.InRange(closed.A, 0x100UL, 0x1FFUL);
        Assert.Equal(QuicApi.StateClosing, s.State);
        Assert.Null(s.Secret(2, true));                              // no Handshake key: no ServerHello was made
    }

    /// <summary>
    /// A compatible version switch after a Retry (RFC 9368 2.3, RFC 9369 4): a server preferring version 2 answers a
    /// client's version 1 Initial with a Retry; the client's Initial again, with the token, offers 1 and 2; the server
    /// switches to 2, its new Initial keys made from the Retry's ID (the ID the client's Initials now carry, 17.2.5.3), and
    /// the handshake completes in version 2 on both sides.
    /// </summary>
    [Fact]
    [Requirement("RFC9368-2.3-2")]
    public void SwitchesVersionsAfterARetry()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, versions: [QuicApi.V2, QuicApi.V1]);
        using var client = new QuicSide(world, false, versions: [QuicApi.V1, QuicApi.V2], version: QuicApi.V1);
        using var link = new QuicLink(client, server);
        link.Gate = d => QuicConnTests.RetryGate(link, d);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicApi.V2, Assert.Single(link.Client.Events, e => e.Kind == QuicApi.EventConnected).A);
        Assert.Equal(QuicApi.V2, Assert.Single(link.Server.Events, e => e.Kind == QuicApi.EventConnected).A);
        // a straggler: the client's first datagram, from before the Retry (to its first ID, under that ID's keys), again
        // - addressed to the connection's original ID, which the server knows from the token (7.2), and dropped unopened
        byte[] straggler = link.Wire.First(w => w.FromClient).Datagram;
        link.Server.Receive(straggler, link.Now);
        Assert.Equal(QuicApi.StateConnected, link.Server.State);
        Assert.DoesNotContain(link.Server.Events, e => e.Kind == QuicApi.EventClosed);
    }

    /// <summary>The CRYPTO data a side sent at one level, read back from the wire by offset (the tests' own reader).</summary>
    /// <param name="link">The link.</param>
    /// <param name="fromClient">The client's (else the server's).</param>
    /// <param name="type">The packet type: 0 Initial, 2 Handshake, 3 1-RTT.</param>
    /// <returns>Each CRYPTO frame's offset and octets, by offset.</returns>
    private static SortedDictionary<ulong, byte[]> CryptoOf(QuicLink link, bool fromClient, int type)
    {
        var track = new QuicWire.Track();
        var crypto = new SortedDictionary<ulong, byte[]>();
        int cidLength = fromClient ? link.Server!.Scid.Length : link.Client.Scid.Length;
        foreach ((bool from, byte[] datagram) in link.Wire)
        {
            if (from != fromClient)
            {
                continue;
            }

            foreach (QuicWire.Packet p in QuicWire.Read(datagram, fromClient, link, link.InitialIds, cidLength, track))
            {
                foreach (QuicModel.Frame f in p.Header.Type == type ? p.Frames.Where(f => f.Type == 0x06) : [])
                {
                    crypto[f.V1] = f.Data!;
                }
            }
        }

        return crypto;
    }

    /// <summary>The handshake messages' types in a CRYPTO stream (RFC 9846 4: a type octet, a 24-bit length).</summary>
    /// <param name="stream">The stream from offset 0.</param>
    /// <returns>The types in order.</returns>
    private static List<byte> MessageTypes(byte[] stream)
    {
        List<byte> types = [];
        for (int at = 0; at + 4 <= stream.Length;)
        {
            types.Add(stream[at]);
            at += 4 + ((stream[at + 1] << 16) | (stream[at + 2] << 8) | stream[at + 3]);
        }

        return types;
    }

    /// <summary>
    /// A HelloRetryRequest over QUIC (RFC 9001 4.1.3: TLS's messages, whatever they are, in each level's CRYPTO stream):
    /// a client that sends one share (X25519) to a server of another group alone gets a HelloRetryRequest in the server's
    /// Initial CRYPTO data and sends its second ClientHello in the same Initial stream after its first (the offsets go
    /// on, 19.6) - the two hellos together in its Initial CRYPTO data, which must hold both however large the share the
    /// retry names (P-256's 65 octets, X25519MLKEM768's 1,216, SecP384r1MLKEM1024's 1,665); the server's Initial stream
    /// carries the HelloRetryRequest, then the ServerHello; the handshake completes.
    /// </summary>
    /// <param name="group">The server's one group, which the retry names.</param>
    [Theory]
    [InlineData("p256")]
    [InlineData("x25519mlkem768")]
    [InlineData("p384mlkem1024")]
    public void CompletesAfterAHelloRetryRequest(string group)
    {
        Platform.RequireLinuxX64();
        ushort named = group switch
        {
            "p256" => TlsEngine.Secp256r1,
            "x25519mlkem768" => TlsEngine.X25519MlKem768,
            _ => TlsEngine.Secp384r1MlKem1024,
        };
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, serverTls: c =>
        {
            c->Groups[0] = named;
            c->GroupCount = 1;
        });
        using var client = new QuicSide(world, false, clientTls: c =>
        {
            c->Groups[0] = TlsEngine.X25519;
            c->Groups[1] = named;
            c->GroupCount = 2;
            c->ShareCount = 1;
        });
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal([1, 1], MessageTypes([.. CryptoOf(link, true, 0).Values.SelectMany(v => v)]));
        Assert.Equal([2, 2], MessageTypes([.. CryptoOf(link, false, 0).Values.SelectMany(v => v)]));
    }

    /// <summary>
    /// ChaCha20-Poly1305 (RFC 9001 5.3, 5.4.4): with a server of TLS_CHACHA20_POLY1305_SHA256 alone, the Handshake and
    /// 1-RTT packets are protected under it and its header protection, the Initial packets under AES-128-GCM as always
    /// (5.2); the handshake completes, and a key under a suite with no packet limit to stop at (6.6: ChaCha20's is past
    /// what any connection sends) seals every packet.
    /// </summary>
    [Fact]
    [Requirement("RFC9001-5.3-2")]
    public void ProtectsWithChaCha20()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        using var server = new QuicSide(world, true, serverTls: c =>
        {
            c->Suites[0] = (ushort)QuicProtectTests.ChaCha;
            c->SuiteCount = 1;
        });
        using var client = new QuicSide(world, false);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        Assert.Equal(QuicProtectTests.ChaCha, link.SealedUnder(false, 2)!.Value.Suite);
        Assert.Equal(QuicProtectTests.ChaCha, link.SealedUnder(true, 3)!.Value.Suite);
        Assert.NotEmpty(CryptoOf(link, false, 2));                    // the reader opened the server's Handshake packets
    }

    /// <summary>
    /// A Handshake flight past 16 KB (RFC 9000 19.6: a CRYPTO frame's offset is a variable-length integer, four octets
    /// past 16,383 - 16): a server whose chain is about 20 KB, the client taking messages up to 64 KB; the server's
    /// Handshake CRYPTO frames past 16,383 carry their offsets in four octets, which the client reads, and the handshake
    /// completes (its flight past three times the client's datagrams waiting for the client's address to be validated,
    /// 8.1).
    /// </summary>
    [Fact]
    [Requirement("RFC9000-8.1-4#1")]
    public void SendsCryptoOffsetsPast16K()
    {
        Platform.RequireLinuxX64();
        using var world = new QuicWorld();
        byte[] leaf = QuicWorld.P256.Certificate;
        using var server = new QuicSide(world, true, chain: Enumerable.Repeat(leaf, (20_000 / leaf.Length) + 1).ToArray(),
            serverTls: c => c->MaxMessage = 1 << 16);
        using var client = new QuicSide(world, false, clientTls: c => c->MaxMessage = 1 << 16);
        using var link = new QuicLink(client, server);
        link.Run();
        Assert.True(link.Server is not null && link.Client.State == QuicApi.StateConnected
            && link.Server.State == QuicApi.StateConnected, link.Describe());
        SortedDictionary<ulong, byte[]> flight = CryptoOf(link, false, 2);
        Assert.True(flight.Keys.Max() > 16383, $"{flight.Keys.Max()}");
    }
}
