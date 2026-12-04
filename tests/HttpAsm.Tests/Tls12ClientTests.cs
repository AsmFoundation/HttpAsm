using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's TLS 1.2 client (tls/client12.asm; M3 step 9c) against <see cref="Tls12TestServer"/> - RFC 5246, 7627,
/// 8422, 5746 and 5077 written out in C# apart from the engine: a hello offering TLS 1.2 beside 1.3 answered in TLS 1.2
/// with every suite and every kind of server key, every ECDHE group, the schemes in TLS 1.2's terms; the server's flight
/// cut into records anywhere; its record_size_limit, protocol and server_name answers; the session its NewSessionTicket
/// makes, saved and resumed in an abbreviated handshake; our certificate when asked, under each kind of our key and each
/// hash, or declined; HelloRequest ignored inside the handshake and refused after it; application data both ways; both
/// close_notifys. The refusals are <see cref="Tls12ClientRulesTests"/>'.
/// </summary>
public sealed class Tls12ClientTests
{
    /// <summary>A client with the library's defaults (TLS 1.2 offered beside 1.3), shaped by the test; its hello queued.</summary>
    /// <param name="key">Our credential's kind for client authentication, or null for none.</param>
    /// <param name="flags">The configuration's flags.</param>
    /// <param name="configure">More "in" fields (a clock, a protocol list), before init.</param>
    /// <param name="session">A session to offer, or null.</param>
    /// <param name="serverName">The options' server_name, or null.</param>
    /// <param name="suites">Our TLS 1.3 suites (each brings its two TLS 1.2 twins), or null for the library's.</param>
    /// <param name="groups">Our groups, or null for the library's.</param>
    /// <returns>The client, started.</returns>
    internal static TlsClientHarness Client(string? key = null, uint flags = 0, ClientConfigSetter? configure = null, byte[]? session = null,
        string? serverName = null, ushort[]? suites = null, ushort[]? groups = null)
    {
        TlsInteropTests.Credential? ours = key is null ? null : TlsClientTests.Credential(key);
        var client = new TlsClientHarness(keyFile: ours?.Key, chain: ours is null ? null : [ours.Certificate], flags: flags, configure: configure,
            session: session, serverName: serverName, suites: suites, groups: groups);
        Assert.Equal(0, client.ConfigAnswer);
        Assert.Equal(0, client.InitAnswer);
        return client;
    }

    /// <summary>The first failure among answers: its alert, or null.</summary>
    /// <param name="answers">The receive answers.</param>
    /// <returns>The alert.</returns>
    internal static uint? Alert(IEnumerable<TlsServerHarness.Received> answers) =>
        answers.Where(r => r.Answer < 0).Select(r => (uint?)r.Event.Alert).FirstOrDefault();

    /// <summary>The CONNECTED event's flags among answers, or null.</summary>
    /// <param name="answers">The receive answers.</param>
    /// <returns>The flags.</returns>
    internal static uint? Connected(IEnumerable<TlsServerHarness.Received> answers) =>
        answers.Where(r => r.Event.Kind == TlsEngine.EventConnected).Select(r => (uint?)r.Event.Flags).FirstOrDefault();

    /// <summary>
    /// A whole full TLS 1.2 handshake: our hello to the server, its flight to us (every record taken), our flight to it
    /// (whose Finished must verify, and whose CertificateVerify when one came), its end - a NewSessionTicket when
    /// announced, ChangeCipherSpec, Finished - to us: connected.
    /// </summary>
    /// <param name="client">Our client (its hello queued).</param>
    /// <param name="server">The server, shaped by the caller.</param>
    /// <returns>Every receive answer of ours, in order.</returns>
    internal static List<TlsServerHarness.Received> Complete(TlsClientHarness client, Tls12TestServer server)
    {
        server.Take(client.TakeOutput());
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Flight());
        Assert.True(answers.All(a => a.Answer > 0), $"the server's flight: alert {Alert(answers)}");
        server.Take(client.TakeOutput());
        Assert.True(server.ClientFinished, $"our Finished did not verify (wrong: {server.ClientFinishedWrong})");
        Assert.True(server.ClientVerify is null or { Verified: true }, "our CertificateVerify did not verify");
        answers.AddRange(client.ReceiveAll(server.Finish()));
        Assert.True(answers.All(a => a.Answer > 0) && Connected(answers) is not null, $"the server's end: alert {Alert(answers)}");
        return answers;
    }

    /// <summary>Application data both ways and both close_notifys over a connected TLS 1.2 client: what we send comes
    /// to the server whole in records of 2^14 at most (or <paramref name="limit"/>), what it sends comes to us.</summary>
    /// <param name="client">Our connected client.</param>
    /// <param name="server">The server.</param>
    /// <param name="limit">The most plaintext our records may carry (the server's record_size_limit).</param>
    internal static void Converse(TlsClientHarness client, Tls12TestServer server, int limit = 16384)
    {
        byte[] up = RandomNumberGenerator.GetBytes(30000);
        for (int sent = 0; sent < up.Length;)
        {
            // (send takes what the output span holds: drained, the rest goes in the next round)
            long taken = client.Send(up.AsSpan(sent));
            Assert.True(taken > 0, $"send took {taken} with the output drained");
            sent += (int)taken;
            server.Take(client.TakeOutput());
        }

        Assert.Equal(up, server.Data.SelectMany(d => d).ToArray());
        Assert.True(server.Data.All(d => d.Length <= limit), $"a record of {server.Data.Max(d => d.Length)} octets past {limit}");
        byte[] down = RandomNumberGenerator.GetBytes(20000);
        List<TlsServerHarness.Received> got = client.ReceiveAll([.. server.SealData(down[..16384]), .. server.SealData(down[16384..])]);
        Assert.Equal(down, got.Where(g => g.Event.Kind == TlsEngine.EventData).SelectMany(g => g.Data).ToArray());
        Assert.Equal(TlsEngine.EventClosed, client.Receive(server.Alert(1, 0)).Event.Kind);
        Assert.Equal(0, client.Close());
        server.Take(client.TakeOutput());
        Assert.Equal((1, 0), server.Alerts[^1]);
    }

    /// <summary>
    /// What a connected TLS 1.2 client must have forgotten (white-box, through <see cref="TlsConnectionLayout"/>): its
    /// ClientKeyExchange share's private parts (.kex_private, wiped as soon as the pre-master secret is made), its
    /// session's PSK (.psk: a resumed session's master secret moves to .secret, a declined one goes), its hello's TLS
    /// 1.3 shares' private parts (the peer-chain span, wiped whole at the ServerHello: past the chain and the ticket
    /// kept after it, nothing but zeros) - and each given secret nowhere in the connection or its memory.
    /// </summary>
    /// <param name="client">The connected client.</param>
    /// <param name="ticket">The octets of the ticket kept after the chain in the peer-chain span (0: none).</param>
    /// <param name="secrets">Secrets that must be nowhere: the pre-master secret, a declined session's PSK.</param>
    internal static void AssertForgotten(TlsClientHarness client, int ticket, params byte[][] secrets)
    {
        byte[] connection = client.ConnectionOctets();
        int left = connection.AsSpan(TlsConnectionLayout.KexPrivate, TlsConnectionLayout.KexPrivateLength).IndexOfAnyExcept((byte)0);
        Assert.True(left < 0, $".kex_private octet {left} kept");
        left = connection.AsSpan(TlsConnectionLayout.Psk, 48).IndexOfAnyExcept((byte)0);
        Assert.True(left < 0, $".psk octet {left} kept");
        // (the span's chain is .peer_length's octets, the field after .peer_capacity; the ticket follows it)
        int kept = checked((int)BitConverter.ToUInt64(connection, TlsConnectionLayout.Peer + 16) + ticket);
        byte[] span = client.PeerSpanOctets();
        left = span.AsSpan(kept).IndexOfAnyExcept((byte)0);
        Assert.True(left < 0, $"the peer-chain span's octet {kept + left} (past its {kept} kept) not wiped");
        byte[] everything = [.. connection, .. client.MemoryOctets()];
        foreach (byte[] secret in secrets)
        {
            Assert.True(secret.Length >= 32 && everything.AsSpan().IndexOf(secret) < 0, $"a secret of {secret.Length} octets kept");
        }
    }

    /// <summary>Every server key kind with every TLS 1.2 suite of its kind and the scheme it signs with in TLS 1.3's
    /// terms (TLS 1.2 gives each code the same meaning for that key).</summary>
    /// <returns>(kind, suite, scheme).</returns>
    public static TheoryData<string, ushort, ushort> KindsAndSuites()
    {
        var data = new TheoryData<string, ushort, ushort>();
        foreach ((string kind, ushort scheme) in new (string, ushort)[]
        {
            ("rsa2048", 0x0804), ("rsa-pss", 0x0809), ("p256", 0x0403), ("p384", 0x0503), ("p521", 0x0603), ("ed25519", 0x0807), ("ed448", 0x0808),
        })
        {
            bool rsa = kind.StartsWith("rsa", StringComparison.Ordinal);
            foreach (ushort suite in rsa ? new ushort[] { 0xC02F, 0xC030, 0xCCA8 } : [0xC02B, 0xC02C, 0xCCA9])
            {
                data.Add(kind, suite, scheme);
            }
        }

        return data;
    }

    /// <summary>
    /// Every server key kind under every TLS 1.2 suite of its kind (RFC 8422 2.1, 2.2: ECDHE_ECDSA for EC and EdDSA
    /// keys, ECDHE_RSA for RSA ones; RFC 5289, 7905): our hello, the library's defaults, offers TLS 1.2 beside 1.3; the
    /// server answers TLS 1.2, its ServerKeyExchange in x25519 signed under the scheme expected, which we verify; our
    /// flight - ClientKeyExchange, ChangeCipherSpec, a Finished the server's model verifies over the extended master
    /// secret (RFC 7627 4) - and its Finished, which we verify; connected (no RESUMED, no SESSION: no ticket was
    /// announced), httpasm_tls13_version 0x0303, negotiated the suite, x25519 and the scheme, the server's chain kept
    /// for the caller as sent, no ECH; our hello's record 0x0301 and every record of ours after it 0x0303 (RFC 5246
    /// 6.2.1: the negotiated version); data both ways in records of 2^14 at most, both close_notifys.
    /// </summary>
    /// <param name="kind">The server key's kind.</param>
    /// <param name="suite">The suite the server chooses.</param>
    /// <param name="scheme">The scheme it signs with.</param>
    [Theory]
    [MemberData(nameof(KindsAndSuites))]
    [Requirement("RFC5246-7.4.9-p4", "RFC7627-4-p8", "RFC8422-2.1-p1", "RFC8422-2.1-p2", "RFC8422-2.2-p1", "RFC8422-5.10-p6",
        "RFC5246-7.4.3-p19#1", "RFC5246-7.4.1.3-p8", "RFC5246-6.2.1-p1#1", "RFC5246-7.1-p3", "RFC5246-7.1-p5#1", "RFC9846-E-3#4",
        // (M3 step 9d) RFC 8422 6's GCM suites among ours, each ECDHE (forward secrecy)
        "RFC8422-6-p4#2", "RFC9325-4.1-2.7.1#1")]
    public void ShakesHandsInEverySuiteOfEveryKey(string kind, ushort suite, ushort scheme)
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer(kind) { Suite = suite };
        List<TlsServerHarness.Received> answers = Complete(client, server);
        Assert.Equal(0u, Connected(answers));
        Assert.Equal(0x0303, client.Version());
        Assert.Equal((2, (uint)suite, (uint)TlsEngine.X25519, (uint)scheme), client.Negotiated());
        Assert.Equal(server.Chain, client.PeerChain());
        Assert.Equal(TlsEngine.EchNone, client.Ech().State);
        Assert.Equal(0x0301, server.RecordVersions[0]);
        Assert.All(server.RecordVersions.Skip(1), v => Assert.Equal(0x0303, v));
        Assert.Null(server.ClientChain);                                    // (no CertificateRequest: no Certificate)
        Converse(client, server);
        Assert.All(server.RecordVersions.Skip(1), v => Assert.Equal(0x0303, v));
    }

    /// <summary>The ECDHE groups a TLS 1.2 ServerKeyExchange may name (RFC 8422 5.1.1; RFC 7748's two).</summary>
    /// <returns>The groups.</returns>
    public static TheoryData<ushort> EcdheGroups() => [TlsEngine.X25519, TlsEngine.X448, TlsEngine.Secp256r1, TlsEngine.Secp384r1, TlsEngine.Secp521r1];

    /// <summary>
    /// Every ECDHE group the server's ServerKeyExchange may name, among the groups our hello lists: our
    /// ClientKeyExchange's share in it (the uncompressed point of a NIST curve, RFC 8422 5.7; X25519's and X448's 32
    /// and 56 octets), the pre-master secret the server's model makes too (both Finished messages verify), negotiated
    /// that group. Connected, the client has forgotten what the exchange needed (<see cref="AssertForgotten"/>): its
    /// share's private parts - P-521's 66 octets the most .kex_private holds - its hello's TLS 1.3 shares' (the
    /// hybrid's ML-KEM key reaches far past the chain that replaces them), and the pre-master secret.
    /// </summary>
    /// <param name="group">The group.</param>
    [Theory]
    [MemberData(nameof(EcdheGroups))]
    [Requirement("RFC8422-5.10-p1", "RFC8422-5.10-p3", "RFC8422-5.10-p6", "RFC8422-5.1-p12#2", "RFC5246-7.4.2-p21#2",
        // (M3 step 9d) uncompressed points on every curve; P-256 and X25519 among the groups
        "RFC8422-5.1.2-p2#1", "RFC9325-4.2.1-3#2")]
    public void ExchangesInEveryGroup(ushort group)
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256") { Group = group };
        Complete(client, server);
        AssertForgotten(client, 0, server.PreMaster);
        Assert.Equal((uint)group, client.Negotiated().Group);
        int expected = group switch { TlsEngine.X25519 => 32, TlsEngine.X448 => 56, TlsEngine.Secp256r1 => 65, TlsEngine.Secp384r1 => 97, _ => 133 };
        Assert.Equal(expected, server.ClientPoint!.Length);
        if (expected % 2 == 1)
        {
            Assert.Equal(4, server.ClientPoint[0]);                           // uncompressed (RFC 8422 5.1.2)
        }

        Converse(client, server);
    }

    /// <summary>A key's kind and a scheme it signs under with TLS 1.2's meaning of the code - one TLS 1.3 would refuse
    /// for that key (an ECDSA code of another curve's hash) or does not have (PKCS#1 v1.5).</summary>
    /// <returns>(kind, scheme).</returns>
    public static TheoryData<string, ushort> Tls12Schemes() => new()
    {
        { "p384", 0x0403 }, { "p256", 0x0503 }, { "p521", 0x0403 }, { "p256", 0x0603 },
        { "rsa2048", 0x0401 }, { "rsa2048", 0x0501 }, { "rsa2048", 0x0601 }, { "rsa2048", 0x0805 }, { "rsa2048", 0x0806 },
    };

    /// <summary>
    /// The server's ServerKeyExchange under a scheme in TLS 1.2's terms (RFC 5246 7.4.1.4.1; RFC 9846 4.2.3 maps TLS
    /// 1.3's codes onto them): ECDSA's hash is the code's (0x0403 SHA-256, 0x0503 SHA-384, 0x0603 SHA-512) whatever the
    /// key's curve - a P-384 key signing SHA-256's digest verifies - and rsa_pkcs1_sha256/384/512 are RSASSA-PKCS1-v1_5,
    /// which our hello offers for TLS 1.2 alone: each verified, the handshake connected under the scheme.
    /// </summary>
    /// <param name="kind">The server key's kind.</param>
    /// <param name="scheme">The scheme it signs under.</param>
    [Theory]
    [MemberData(nameof(Tls12Schemes))]
    [Requirement("RFC5246-7.4.3-p19#1", "RFC5246-7.4.3-p20#1", "RFC5246-7.4.3-p20#2", "RFC8422-5.10-p4#2")]
    public void VerifiesSchemesInTls12sTerms(string kind, ushort scheme)
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer(kind) { Signer = Tls12TestServer.SignerFor(kind, scheme) };
        Complete(client, server);
        Assert.Equal((uint)scheme, client.Negotiated().Scheme);
        Converse(client, server);
    }

    /// <summary>
    /// (M3 step 9d) RFC 5246 4.7: an RSASSA-PKCS1-v1_5 signature's DigestInfo "MUST be DER-encoded", its hash's parameters
    /// NULL, "but implementations MUST accept both without parameters and with NULL parameters". The server's
    /// ServerKeyExchange under rsa_pkcs1_sha256, -384 or -512, signed over each DigestInfo: the NULL parameters (.NET's own
    /// signature, and the same octets written by hand) and none at all - each verified, the handshake connected under the
    /// scheme. Any other encoding is refused decrypt_error (51): parameters that are not NULL (an empty OCTET STRING), the
    /// outer length in BER's long form (not DER), the digest under another hash's identifier - the verification compares
    /// the two fixed encodings whole, parsing nothing out of the signature. (TLS 1.3's legacy code points keep the NULL
    /// form alone, RFC 9963 4.2: RsaTests' Wycheproof MissingNull case holds httpasm_rsa_verify_pkcs1 to it.)
    /// </summary>
    /// <param name="scheme">rsa_pkcs1_sha256, -384 or -512.</param>
    [Theory]
    [InlineData((ushort)0x0401)]
    [InlineData((ushort)0x0501)]
    [InlineData((ushort)0x0601)]
    [Requirement("RFC5246-4.7-p5#1", "RFC5246-4.7-p5#3")]
    public void TakesEitherDigestInfoForm(ushort scheme)
    {
        Platform.RequireLinuxX64();
        int length = (scheme >> 8) switch { 4 => 32, 5 => 48, _ => 64 };
        byte arc = (byte)((scheme >> 8) - 3);                           // id-sha256's last arc 1, -384's 2, -512's 3
        byte[] Algorithm(byte last, byte[] parameters) =>
            [0x30, (byte)(11 + parameters.Length), 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last, .. parameters];
        byte[] Prefix(byte[] algorithm) => [0x30, (byte)(algorithm.Length + 2 + length), .. algorithm, 0x04, (byte)length];
        byte[] withNull = Prefix(Algorithm(arc, [0x05, 0x00]));
        foreach ((string what, (ushort, Func<byte[], byte[]>) signer, bool taken) in new (string, (ushort, Func<byte[], byte[]>), bool)[]
        {
            ("the NULL parameters, .NET's signature", Tls12TestServer.SignerFor("rsa2048", scheme), true),
            ("the NULL parameters", Tls12TestServer.Pkcs1SignerWith("rsa2048", scheme, withNull), true),
            ("no parameters", Tls12TestServer.Pkcs1SignerWith("rsa2048", scheme, Prefix(Algorithm(arc, []))), true),
            ("an empty OCTET STRING for parameters", Tls12TestServer.Pkcs1SignerWith("rsa2048", scheme, Prefix(Algorithm(arc, [0x04, 0x00]))), false),
            ("the outer length in BER's long form", Tls12TestServer.Pkcs1SignerWith("rsa2048", scheme, [0x30, 0x81, .. withNull[1..]]), false),
            ("another hash's identifier", Tls12TestServer.Pkcs1SignerWith("rsa2048", scheme, Prefix(Algorithm((byte)(arc % 3 + 1), [0x05, 0x00]))), false),
        })
        {
            using TlsClientHarness client = Client();
            using var server = new Tls12TestServer("rsa2048") { Signer = signer };
            if (taken)
            {
                Complete(client, server);
                Assert.True(client.Negotiated().Scheme == scheme, what);
                continue;
            }

            server.Take(client.TakeOutput());
            uint? alert = Alert(client.ReceiveAll(server.Flight()));
            Assert.True(alert == 51, $"{what}: alert {alert}");
        }
    }

    /// <summary>
    /// The server's flight in records of any size (RFC 5246 6.2.1: message boundaries are not kept - messages coalesced
    /// into one record, or one cut across many): a record an octet, five, a hundred, the whole flight in one - the
    /// handshake completes each way the same.
    /// </summary>
    /// <param name="size">The most octets of messages a record carries.</param>
    [Theory]
    [InlineData(1)]
    [InlineData(5)]
    [InlineData(100)]
    [InlineData(16384)]
    [Requirement("RFC5246-6.2.1-p1#1", "RFC5246-6.2.1-p1#2")]
    public void TakesTheFlightInAnyRecords(int size)
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("rsa2048") { RecordSize = size, SessionTicket = true };
        Complete(client, server);
        Converse(client, server);
    }

    /// <summary>
    /// The server's record_size_limit (RFC 8449 4) bounds the plaintext of every record we send in TLS 1.2 - 64, its
    /// least; 256; TLS 1.2's own 2^14; and a value past 2^14, which bounds them at 2^14 (4-p6#2: a TLS 1.2 peer's
    /// larger value is read as 2^14, never refused). A mebibyte of memory gives the output span room for a whole 2^14
    /// record, so the bound - not the room - is what each record meets: one record of exactly that much comes.
    /// </summary>
    /// <param name="limit">The server's record_size_limit.</param>
    /// <param name="most">The most plaintext our records may carry under it.</param>
    [Theory]
    [InlineData((ushort)64, 64)]
    [InlineData((ushort)256, 256)]
    [InlineData((ushort)16384, 16384)]
    [InlineData((ushort)16385, 16384)]
    [InlineData((ushort)65535, 16384)]
    [Requirement("RFC8449-4-p6#1", "RFC8449-4-p6#2", "RFC8449-4-p7")]
    public void KeepsTheServersRecordSizeLimit(ushort limit, int most)
    {
        Platform.RequireLinuxX64();
        using var client = new TlsClientHarness(memoryLength: 1 << 20);
        Assert.Equal(0, client.InitAnswer);
        using var server = new Tls12TestServer("p256") { RecordSizeLimit = limit };
        Complete(client, server);
        Converse(client, server, most);
        Assert.Contains(server.Data, d => d.Length == most);
    }

    /// <summary>
    /// ALPN in TLS 1.2 (RFC 7301 3.1): our protocols offered in the hello, the one the server's ServerHello names kept
    /// (httpasm_tls13_alpn), and with no answer none. A server_name sent is answered by an empty server_name (RFC 6066
    /// 3: the name was used), taken.
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.1-p7#2", "RFC7301-3.1-p7#3", "RFC7301-3.2-p3#1", "RFC6066-3-p13#3", "RFC9325-3.7-1", "RFC9325-3.8-1")]
    public unsafe void NegotiatesAProtocolAndANameInTls12()
    {
        Platform.RequireLinuxX64();
        using var list = new NativeOctets([2, (byte)'h', (byte)'2', 8, .. "http/1.1"u8]);
        ClientConfigSetter protocols = c =>
        {
            c->Alpn = list.Pointer;
            c->AlpnLength = (uint)list.Length;
        };
        using (TlsClientHarness client = Client(configure: protocols, serverName: "localhost"))
        using (var server = new Tls12TestServer("p256") { Alpn = "http/1.1", ServerNameAck = true })
        {
            Complete(client, server);
            Assert.Equal("http/1.1", client.Alpn());
            Assert.Equal("localhost", client.ServerName());
            Assert.NotNull(server.ClientExtension(16));
            Converse(client, server);
        }

        using (TlsClientHarness client = Client(configure: protocols))
        using (var server = new Tls12TestServer("p256"))
        {
            Complete(client, server);
            Assert.Null(client.Alpn());
        }
    }

    /// <summary>
    /// A NewSessionTicket the ServerHello announced (RFC 5077 3.3) makes our session, reported once the server's
    /// Finished verified it: CONNECTED's HTTPASM_TLS_EVENT_SESSION, its length 1, httpasm_tls13_session_save's index 0
    /// writing a TLS 1.2 session - HTTPASM_TLS_TICKET_TLS12 in its flags, the suite, the ticket's lifetime hint (an
    /// unspecified 0 kept as the seven days every session is held to), no 0-RTT, the master secret as its 48-octet PSK,
    /// the server leaf's SHA-256, the ticket as sent - and nothing more after the next receive call. A ticket of no
    /// octets (3.3: the server's way to send none) makes none, and none is reported.
    /// </summary>
    /// <param name="lifetime">The ticket's lifetime hint.</param>
    [Theory]
    [InlineData(7200u)]
    [InlineData(0u)]
    [Requirement("RFC5246-7.4.9-p4")]
    public void SavesTheSessionItsTicketMakes(uint lifetime)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsClientHarness client = Client(configure: world.ClientSettings());
        using var server = new Tls12TestServer("p256") { SessionTicket = true, TicketLifetime = lifetime };
        List<TlsServerHarness.Received> answers = Complete(client, server);
        TlsServerHarness.Received connected = answers.Single(a => a.Event.Kind == TlsEngine.EventConnected);
        Assert.Equal(TlsEngine.EventSession, connected.Event.Flags);
        Assert.Equal(1u, (uint)connected.Event.Length);
        byte[] session = Assert.Single(client.Sessions);
        Assert.Equal(3, session[TlsSession.Version]);                       // (HTTPASM_TLS_SESSION_VERSION: 6f's layout, TLS 1.2's too)
        Assert.Equal(TlsEngine.TicketTls12, session[TlsSession.Flags]);
        Assert.Equal(0xC02B, BitConverter.ToUInt16(session, TlsSession.Suite));
        Assert.Equal(lifetime == 0 ? 604800u : lifetime, BitConverter.ToUInt32(session, TlsSession.Lifetime));
        Assert.Equal(0u, BitConverter.ToUInt32(session, TlsSession.AgeAdd));
        Assert.Equal(0u, BitConverter.ToUInt32(session, TlsSession.Early));
        Assert.Equal(server.Master, TlsSession.PskOf(session));
        Assert.Equal(SHA256.HashData(server.Chain[0]), session[TlsSession.Leaf..(TlsSession.Leaf + 32)]);
        Assert.Equal(server.Ticket, TlsSession.TicketOf(session));
        Assert.True(client.SessionSaveAnswer(0, 4096) > 0);                // (until the next receive call)
        Assert.Equal(TlsEngine.EventData, client.Receive(server.SealData([7])).Event.Kind);
        Assert.Equal(0, client.SessionSaveAnswer(0, 4096));                 // (the call that reported it is over)
        Converse(client, server);

        using TlsClientHarness none = Client(configure: world.ClientSettings());
        using var declining = new Tls12TestServer("p256") { SessionTicket = true, Ticket = [] };
        Assert.Equal(0u, Connected(Complete(none, declining)));
        Assert.Empty(none.Sessions);
    }

    /// <summary>
    /// A TLS 1.2 session resumed (RFC 5077 3.4, RFC 5246 7.3's Figure 2): our hello carries its ticket in
    /// session_ticket (and every extension of a full handshake's: extended_master_secret among them, RFC 7627 5.3; the
    /// server_name the session was made under, RFC 6066 3) and no TLS 1.3 PSK; the server echoes our session id and
    /// resumes - its ServerHello, a renewed ticket, ChangeCipherSpec and Finished under keys from the session's master
    /// secret and this handshake's randoms - and we answer with our ChangeCipherSpec and Finished, which its model
    /// verifies: CONNECTED with RESUMED and SESSION (the renewed ticket's session saved, its master secret the same),
    /// httpasm_tls13_resumed answering 2 with the server leaf's hash the session carried, no chain this time, data
    /// both ways; the session's PSK gone from .psk (moved to .secret: <see cref="AssertForgotten"/>). Asked for 0-RTT,
    /// the hello offers none: a TLS 1.2 session allows none.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-E.1-1", "RFC9846-E.1-2", "RFC7627-5.3-p3", "RFC6066-3-p14#2", "RFC6962-3.3.1-p4", "RFC5246-7.3-p20#1")]
    public void ResumesItsSession()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session;
        byte[] master;
        byte[] leaf;
        using (TlsClientHarness first = Client(configure: world.ClientSettings(), serverName: "localhost"))
        using (var server = new Tls12TestServer("p256") { SessionTicket = true })
        {
            Complete(first, server);
            session = first.Sessions[0];
            master = server.Master;
            leaf = server.Chain[0];
        }

        world.Client.Now += 60_000;
        // (0-RTT asked for: a TLS 1.2 session allows none - RFC 9846 E.1's "absent knowledge that the server supports
        // TLS 1.3" - so the hello offers no early_data, and no change_cipher_spec follows it)
        using var client = new TlsClientHarness(configure: world.ClientSettings(), session: session, serverName: "localhost",
            resumeFlags: TlsEngine.ResumeEarlyData);
        Assert.Equal(0, client.InitAnswer);
        using var resuming = new Tls12TestServer("p256") { SessionTicket = true };
        byte[] hello = client.TakeOutput();
        Assert.Equal(5 + (hello[3] << 8 | hello[4]), hello.Length);
        resuming.Take(hello);
        Assert.Null(resuming.ClientExtension(42));
        Assert.Equal(TlsSession.TicketOf(session), resuming.ClientExtension(35));
        Assert.Null(resuming.ClientExtension(41));                          // (no TLS 1.3 PSK for a TLS 1.2 session)
        Assert.NotNull(resuming.ClientExtension(23));
        Assert.Equal(32, resuming.ClientSessionId.Length);
        List<TlsServerHarness.Received> answers = client.ReceiveAll(resuming.Abbreviated(master));
        Assert.True(answers.All(a => a.Answer > 0), $"alert {Alert(answers)}");
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventSession, Connected(answers));
        resuming.Take(client.TakeOutput());
        Assert.True(resuming.ClientFinished);
        Assert.Equal(1, resuming.ChangeCipherSpecs);
        (int resumed, byte[] carried) = client.Resumed();
        Assert.Equal(2, resumed);                                           // (resumed, the server's leaf behind it)
        Assert.Equal(SHA256.HashData(leaf), carried);
        Assert.Equal(-1, client.PeerCount());
        AssertForgotten(client, resuming.Ticket.Length);
        byte[] renewed = client.Sessions[^1];
        Assert.Equal(master, TlsSession.PskOf(renewed));
        Assert.Equal(resuming.Ticket, TlsSession.TicketOf(renewed));
        Converse(client, resuming);
    }

    /// <summary>
    /// An abbreviated handshake's keys are bounded by the server's record_size_limit as a full one's are (RFC 8449 4: the
    /// limit the handshake that made the keys negotiated): resumed under a ServerHello saying 64, every record we send
    /// carries 64 octets at most.
    /// </summary>
    [Fact]
    [Requirement("RFC8449-4-p7")]
    public void KeepsTheServersRecordSizeLimitWhenResuming()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session, master;
        using (TlsClientHarness first = Client(configure: world.ClientSettings()))
        using (var server = new Tls12TestServer("p256") { SessionTicket = true })
        {
            Complete(first, server);
            session = first.Sessions[0];
            master = server.Master;
        }

        using TlsClientHarness client = Client(configure: world.ClientSettings(), session: session);
        using var resuming = new Tls12TestServer("p256") { SessionTicket = true, RecordSizeLimit = 64 };
        resuming.Take(client.TakeOutput());
        List<TlsServerHarness.Received> answers = client.ReceiveAll(resuming.Abbreviated(master));
        Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventSession, Connected(answers));
        resuming.Take(client.TakeOutput());
        Assert.True(resuming.ClientFinished);
        Converse(client, resuming, 64);
    }

    /// <summary>
    /// A server that declines our TLS 1.2 session (no echo of our session id: RFC 5077 3.4 - an empty one, or a new
    /// session id of the same 32 octets, which 3.4 lets it send) takes us through a full handshake, which completes as
    /// any other - not resumed - and makes a new session from its ticket; the declined session's PSK is forgotten
    /// (<see cref="AssertForgotten"/>: nowhere in the connection or its memory).
    /// </summary>
    /// <param name="newId">Whether the declining server sends a new 32-octet session id (else an empty one).</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    [Requirement("RFC5246-7.4.1.3-p8")]
    public void FallsBackToAFullHandshake(bool newId)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session;
        using (TlsClientHarness first = Client(configure: world.ClientSettings()))
        using (var server = new Tls12TestServer("p256") { SessionTicket = true })
        {
            Complete(first, server);
            session = first.Sessions[0];
        }

        using TlsClientHarness client = Client(configure: world.ClientSettings(), session: session);
        using var declining = new Tls12TestServer("p256") { SessionTicket = true, SessionId = newId ? RandomNumberGenerator.GetBytes(32) : null };
        List<TlsServerHarness.Received> answers = Complete(client, declining);
        Assert.Equal(TlsEngine.EventSession, Connected(answers));
        Assert.Equal(0, client.Resumed().Answer);
        Assert.NotEqual(TlsSession.PskOf(session), TlsSession.PskOf(client.Sessions[^1]));
        AssertForgotten(client, declining.Ticket.Length, TlsSession.PskOf(session), declining.PreMaster);
        Converse(client, declining);
    }

    /// <summary>Our key kinds and the scheme each signs our CertificateVerify under when the request lists every scheme
    /// TLS 1.2 gives our engine (the first of the request's our key makes in TLS 1.2's terms under SHA-256 or
    /// SHA-384).</summary>
    /// <returns>(our kind, the request's schemes, the suite, the scheme expected).</returns>
    public static TheoryData<string, ushort[], ushort, ushort> OurKeys()
    {
        ushort[] all = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0401, 0x0501, 0x0601];
        return new()
        {
            { "p256", all, 0xC02B, 0x0403 },
            { "p384", all, 0xC02B, 0x0403 },
            { "p521", all, 0xC02B, 0x0403 },
            { "rsa2048", all, 0xC02B, 0x0804 },
            { "rsa-pss", all, 0xC02B, 0x0809 },
            // the CertificateVerify's hash the request's, not the suite's: SHA-384 under a SHA-256 suite and SHA-256
            // under a SHA-384 one (the transcript ran under both from the ServerHello)
            { "p256", [0x0503], 0xC02B, 0x0503 },
            { "p384", [0x0403], 0xC02C, 0x0403 },
            { "rsa2048", [0x0805], 0xC02B, 0x0805 },
            { "rsa2048", [0x0401], 0xC02C, 0x0401 },
            { "rsa2048", [0x0501], 0xC02B, 0x0501 },
            { "rsa-pss", [0x080A], 0xCCA9, 0x080A },
        };
    }

    /// <summary>
    /// The server asks for our certificate (RFC 5246 7.4.4: our key's certificate type alone - rsa_sign for an RSA or
    /// RSASSA-PSS key, ecdsa_sign for an EC one - and a list of schemes): we send our
    /// chain in TLS 1.2's form and a CertificateVerify over every message so far under the first scheme of the
    /// request's our key makes - the server's model verifies it under TLS 1.2's meaning of the scheme, with SHA-384 and
    /// SHA-256 each under either suite hash - and the handshake connects; the server keeps our chain as sent.
    /// </summary>
    /// <param name="kind">Our key's kind.</param>
    /// <param name="schemes">The request's supported_signature_algorithms.</param>
    /// <param name="suite">The suite.</param>
    /// <param name="scheme">The scheme our CertificateVerify must use.</param>
    [Theory]
    [MemberData(nameof(OurKeys))]
    [Requirement("RFC5246-7.3-p12", "RFC5246-7.4.4-p11", "RFC5246-7.4.4-p12#1", "RFC5246-7.4.4-p12#2", "RFC5246-7.4.8-p6#1",
        "RFC5246-7.4.8-p6#2", "RFC5246-7.4.8-p2", "RFC5246-7.4.7-p2#1", "RFC8422-3.1-p1", "RFC9155-5-1#1", "RFC5246-7.4.4-p9", "RFC5246-7.4.6-p10",
        "RFC5246-7.4.6-p12#1",
        // (M3 step 9d) our certificate fits the request: an ECDSA or EdDSA-capable key for ecdsa_sign
        "RFC8422-5.6-p4", "RFC5246-7.4.6-p5")]
    public void AuthenticatesWithEveryKind(string kind, ushort[] schemes, ushort suite, ushort scheme)
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client(kind);
        // (the request names our key's certificate type alone - rsa_sign for an RSA or RSASSA-PSS key, ecdsa_sign for
        // an EC one: RFC 5246 7.4.4, RFC 8422 3 - so the type we look for is the one found)
        byte[] types = kind.StartsWith("rsa", StringComparison.Ordinal) ? [1] : [64];
        using var server = new Tls12TestServer("p256") { Suite = suite, Request = (types, schemes, []) };
        Complete(client, server);
        Assert.Equal([TlsClientTests.Credential(kind).Certificate], server.ClientChain);
        Assert.Equal(scheme, server.ClientVerify!.Value.Scheme);
        Assert.True(server.ClientVerify.Value.Verified);
        Converse(client, server);
    }

    /// <summary>Requests our client declines, each with the reason: (case, our key's kind or null, types, schemes).</summary>
    /// <returns>The cases.</returns>
    public static TheoryData<string, string?, byte[], ushort[]> Declines() => new()
    {
        { "no key of ours", null, [1, 64], [0x0403, 0x0804] },
        { "an Ed25519 key (no TLS 1.2 CertificateVerify of ours)", "ed25519", [1, 64], [0x0403, 0x0807, 0x0804] },
        { "our type not asked for", "p256", [1], [0x0403, 0x0804] },
        { "no scheme our key makes", "p256", [1, 64], [0x0804, 0x0807] },
        { "SHA-512 alone (no transcript of ours runs under it)", "p256", [1, 64], [0x0603] },
        { "rsae for an RSASSA-PSS key", "rsa-pss", [1, 64], [0x0804, 0x0401] },
        { "PKCS#1 v1.5 for an RSASSA-PSS key", "rsa-pss", [1], [0x0401, 0x0501] },
        // (M3 step 9d) the fixed Diffie-Hellman types alone - rsa_fixed_dh, dss_fixed_dh, rsa_fixed_ecdh, ecdsa_fixed_ecdh:
        // no certificate of ours carries DH parameters (RFC 10015 2: clients SHOULD NOT use them)
        { "the fixed (EC)DH types alone", "p256", [3, 4, 65, 66], [0x0403, 0x0804] },
    };

    /// <summary>
    /// A request we cannot answer is declined, never refused (RFC 5246 7.4.6: "If no suitable certificate is
    /// available, the client MUST send a certificate message containing no certificates"; 1.2's MUST; 8422 3): an
    /// empty Certificate, no CertificateVerify, and the handshake goes on - the server decides; ours connects.
    /// </summary>
    /// <param name="what">The case.</param>
    /// <param name="kind">Our key's kind, or null.</param>
    /// <param name="types">The request's certificate_types.</param>
    /// <param name="schemes">Its schemes.</param>
    [Theory]
    [MemberData(nameof(Declines))]
    [Requirement("RFC5246-1.2-p12", "RFC5246-7.4.6-p2#1", "RFC5246-7.4.2-p10", "RFC8422-3-p4#1", "RFC5246-7.3-p12",
        // (M3 step 9d) the ClientKeyExchange as ever, no CertificateVerify; no fixed DH certificate ever offered
        "RFC8422-3-p4#2", "RFC10015-2-3#1")]
    public void DeclinesWhatItCannotAnswer(string what, string? kind, byte[] types, ushort[] schemes)
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client(kind);
        using var server = new Tls12TestServer("p256") { Request = (types, schemes, [0, 3, 0x30, 0x01, 0x00]) };
        Complete(client, server);
        Assert.True(server.ClientChain is [], $"{what}: {server.ClientChain?.Count} certificates");
        Assert.Null(server.ClientVerify);
        Converse(client, server);
    }

    /// <summary>
    /// HelloRequest (RFC 5246 7.4.1.1): inside the handshake - before the server's flight, and between its
    /// ChangeCipherSpec and Finished, sealed - it is ignored (7.4's SHOULD) and never joins the transcript, so both
    /// Finished messages still verify, and nothing reports it; after it, each is answered by a warning
    /// no_renegotiation (RFC 5746 4.2: we never renegotiate), sealed, and reported (NONE's
    /// HTTPASM_TLS_EVENT_RENEGOTIATION, for a protocol that makes it an error), and the connection carries on; a
    /// HelloRequest with a body is decode_error. After our own close_notify (M3 step 9d) one is reported and answered by
    /// nothing: close_notify promised that nothing more of ours goes.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.1.1-p5", "RFC5246-7.4.1.1-p9", "RFC5746-4.2-p2#2", "RFC5246-7.4-p4#2",
        // (M3 step 9d) renegotiation refused whatever the server: RFC 5746 4.2's recommendation, RFC 7627 5.4's rule
        "RFC5746-4.2-p2#1", "RFC7627-5.4-p3#2")]
    public void IgnoresOrRefusesHelloRequests()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256");
        server.BeforeFinished.Add((22, TlsTestClient.Message(0, [])));     // sealed under the server's new key
        server.Take(client.TakeOutput());
        List<TlsServerHarness.Received> answers = client.ReceiveAll([.. server.HelloRequest(), .. server.Flight()]);
        Assert.True(answers.All(a => a.Answer > 0), $"alert {Alert(answers)}");
        server.Take(client.TakeOutput());
        answers.AddRange(client.ReceiveAll(server.Finish()));
        Assert.True(Connected(answers) is not null, $"alert {Alert(answers)}");
        Assert.Empty(server.Alerts);                                        // (nothing answered inside the handshake)
        Assert.All(answers, a => Assert.Equal(0u, a.Event.Flags & TlsEngine.EventRenegotiation));   // (nor reported)
        for (int i = 0; i < 3; i++)
        {
            TlsServerHarness.Received r = client.Receive(server.HelloRequest());
            Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"HelloRequest {i}: answer {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal(TlsEngine.EventRenegotiation, r.Event.Flags);
            server.Take(client.TakeOutput());
            Assert.Equal((1, 100), server.Alerts[^1]);
        }

        Converse(client, server);

        using TlsClientHarness broken = Client();
        using var breaking = new Tls12TestServer("p256");
        breaking.Take(broken.TakeOutput());
        TlsServerHarness.Received bad = broken.Receive(breaking.HelloRequest([1]));
        Assert.True(bad.Answer == -1 && bad.Event.Alert == 50, $"answer {bad.Answer}, alert {bad.Event.Alert}");

        // (M3 step 9d) after our close_notify nothing more of ours goes (RFC 9846 6.1, RFC 5246 7.2.1: "the sender will
        // not send any more messages"): a HelloRequest then is refused unanswered - reported, no warning queued - and the
        // server's data is still read
        using TlsClientHarness closing = Client();
        using var closed = new Tls12TestServer("p256");
        Complete(closing, closed);
        Assert.Equal(0, closing.Close());
        closed.Take(closing.TakeOutput());
        Assert.Equal((1, 0), closed.Alerts[^1]);
        TlsServerHarness.Received late = closing.Receive(closed.HelloRequest());
        Assert.True(late.Answer > 0 && late.Event.Kind == TlsEngine.EventNone && late.Event.Flags == TlsEngine.EventRenegotiation,
            $"a HelloRequest after our close: {late.Answer} {late.Event.Kind} {late.Event.Flags} {late.Event.Alert}");
        Assert.Empty(closing.TakeOutput());
        Assert.Equal(TlsEngine.EventData, closing.Receive(closed.SealData([7])).Event.Kind);
    }

    /// <summary>
    /// HelloRequests in a flood are records that bring nothing, counted with the engine's other ones (TE_IGNORED_MAX,
    /// 32 in a row): the 33rd after the handshake ends the connection unexpected_message - a peer cannot keep us
    /// answering warnings forever - while progress (a record of data between them) resets the count.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.1.1-p5")]
    public void EndsAFloodOfHelloRequests()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256");
        Complete(client, server);
        for (int i = 0; i < 32; i++)
        {
            Assert.True(client.Receive(server.HelloRequest()).Answer > 0, $"HelloRequest {i}");
            server.Take(client.TakeOutput());
        }

        Assert.Equal(TlsEngine.EventData, client.Receive(server.SealData([1])).Event.Kind);
        for (int i = 0; i < 32; i++)
        {
            Assert.True(client.Receive(server.HelloRequest()).Answer > 0, $"HelloRequest {i} after data");
            server.Take(client.TakeOutput());
        }

        TlsServerHarness.Received r = client.Receive(server.HelloRequest());
        Assert.True(r.Answer == -1 && r.Event.Alert == 10, $"answer {r.Answer}, alert {r.Event.Alert}");
        server.Take(client.TakeOutput());
        Assert.Equal((2, 10), server.Alerts[^1]);
    }

    /// <summary>
    /// (M3 step 9d; BoGo SendSNIWarningAlert) A warning-level alert before the ServerHello, while no version is settled
    /// and our hello offered TLS 1.2: the server may be TLS 1.2's, and one that does not recognize the name may continue
    /// the handshake (RFC 6066 3), its warning-level unrecognized_name - only NOT RECOMMENDED there - sent before its
    /// ServerHello. The engine takes it as TLS 1.2 takes a warning: a record that brings nothing, reported as nothing
    /// (NONE, no flags), answered by nothing, never in the transcript - so both Finished messages still verify - and the
    /// handshake goes on, to TLS 1.2 or to TLS 1.3 alike (the version settles after it). A fatal-level one there is the
    /// server's failure, reported as the peer's and answered by nothing; a flood of warnings ends as any run of records
    /// that bring nothing (TE_IGNORED_MAX, 32): the 33rd is unexpected_message. Where TLS 1.3's rule holds instead (every
    /// alert an error) is <see cref="Tls12ClientRulesTests.RefusesAWarningAlertSpeakingTls13"/>.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p7#2", "RFC6066-3-p7#3")]
    public void TakesAWarningAlertBeforeTheServerHello()
    {
        Platform.RequireLinuxX64();
        byte[] warning = TlsTestClient.Plain(21, [1, 112]);                // warning (1), unrecognized_name (112)

        // a TLS 1.2 server: the warning, then its whole handshake - connected, the data both ways
        using (TlsClientHarness client = Client())
        using (var server = new Tls12TestServer("p256"))
        {
            server.Take(client.TakeOutput());
            List<TlsServerHarness.Received> answers = client.ReceiveAll([.. warning, .. server.Flight()]);
            Assert.True(answers.All(a => a.Answer > 0), $"TLS 1.2, the server's flight: alert {Alert(answers)}");
            Assert.True(answers[0].Event.Kind == TlsEngine.EventNone && answers[0].Event.Flags == 0,
                $"the warning: kind {answers[0].Event.Kind}, flags {answers[0].Event.Flags}");
            server.Take(client.TakeOutput());
            Assert.True(server.ClientFinished, $"our Finished did not verify (wrong: {server.ClientFinishedWrong})");
            answers.AddRange(client.ReceiveAll(server.Finish()));
            Assert.True(Connected(answers) is not null, $"TLS 1.2, the server's end: alert {Alert(answers)}");
            Assert.Empty(server.Alerts);                                    // (nothing answered the warning)
            Converse(client, server);
        }

        // a TLS 1.3 server: the warning, then its ServerHello and flight - the version settled after the warning
        using (var server = new TlsTestServer())
        using (var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1))
        {
            Assert.Equal(0, client.InitAnswer);
            List<TlsServerHarness.Received> answers = client.ReceiveAll([.. warning, .. server.Answer(client.TakeOutput())]);
            Assert.True(answers.All(a => a.Answer > 0) && Connected(answers) is not null, $"TLS 1.3: alert {Alert(answers)}");
            server.Take(client.TakeOutput());
            Assert.True(server.ClientFinished, "TLS 1.3: our Finished did not verify");
            Assert.Empty(server.Alerts);
        }

        // a fatal-level unrecognized_name: the server's failure, answered by nothing
        using (TlsClientHarness client = Client())
        {
            client.TakeOutput();
            TlsServerHarness.Received r = client.Receive(TlsTestClient.Plain(21, [2, 112]));
            Assert.True(r.Answer == -1 && r.Event.Alert == 112 && (r.Event.Flags & TlsEngine.EventPeer) != 0,
                $"fatal: answer {r.Answer}, alert {r.Event.Alert}, flags {r.Event.Flags}");
            Assert.Empty(client.TakeOutput());
        }

        // a flood: 32 warnings taken, the 33rd in a row unexpected_message
        using (TlsClientHarness client = Client())
        {
            client.TakeOutput();
            for (int i = 0; i < 32; i++)
            {
                TlsServerHarness.Received taken = client.Receive(warning);
                Assert.True(taken.Answer > 0 && taken.Event.Kind == TlsEngine.EventNone, $"warning {i}: answer {taken.Answer}, alert {taken.Event.Alert}");
            }

            TlsServerHarness.Received r = client.Receive(warning);
            Assert.True(r.Answer == -1 && r.Event.Alert == 10 && (r.Event.Flags & TlsEngine.EventPeer) == 0,
                $"the 33rd: answer {r.Answer}, alert {r.Event.Alert}, flags {r.Event.Flags}");
        }
    }

    /// <summary>
    /// No False Start (RFC 7918; RFC 9849 6.1.6-2's MUST NOT for an earlier version): between our Finished and the
    /// server's, httpasm_tls13_send refuses our application data (-1) - nothing goes before the server proved the
    /// handshake - and takes it once connected.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-6.1.6-2#3", "RFC5246-7.3-p13")]
    public void SendsNothingBeforeTheServersFinished()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256");
        server.Take(client.TakeOutput());
        Assert.True(client.ReceiveAll(server.Flight()).All(a => a.Answer > 0));
        Assert.Equal(-1, client.Send([1, 2, 3]));
        server.Take(client.TakeOutput());
        Assert.Empty(server.Data);
        Assert.NotNull(Connected(client.ReceiveAll(server.Finish())));
        Assert.Equal(3, client.Send([1, 2, 3]));
        server.Take(client.TakeOutput());
        Assert.Equal([1, 2, 3], server.Data.Single());
    }

    /// <summary>
    /// AES-GCM's record bound without rekeying (RFC 9325 4.4: 2^24.5 records under one key; TLS 1.2 changes keys by
    /// renegotiation alone, which the engine refuses): with the write key two records short of it (white-box), a send
    /// seals one record (the server's record_size_limit of 64 makes several of 200 octets) and stops - the key's last
    /// record kept for our close_notify - the next send answers -1 (the connection must close) and the close_notify
    /// still goes. ChaCha20-Poly1305's sequence numbers bound nothing a connection reaches: at the same count, every
    /// record goes.
    /// </summary>
    /// <param name="gcm">AES-128-GCM (else ChaCha20-Poly1305).</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9325-4.4-6")]
    public void EndsTheDataBeforeAesGcmsLastRecord(bool gcm)
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256") { Suite = gcm ? (ushort)0xC02B : (ushort)0xCCA9, RecordSizeLimit = 64 };
        Complete(client, server);
        client.WriteSequence = (ulong)Abi.TlsGcmRecords - 2;
        long taken = client.Send(new byte[200]);
        byte[] records = client.TakeOutput();
        if (!gcm)
        {
            Assert.Equal(200, taken);
            Assert.Equal(4, Tls12ServerTests.RecordVersions(records).Count);
            return;
        }

        Assert.Equal(64, taken);
        Assert.Single(Tls12ServerTests.RecordVersions(records));
        Assert.Equal(-1, client.Send([1]));
        Assert.Equal(0, client.Close());
        Assert.Single(Tls12ServerTests.RecordVersions(client.TakeOutput()));     // (the close_notify: the key's last)
    }

    /// <summary>
    /// httpasm_tls13_send_to over TLS 1.2: our records sealed into the caller's buffer, not our output - whole records
    /// while its room holds one (each its header, explicit nonce and tag beside the data), the last cut to what is
    /// left, none when not even a one-octet record fits; the server opens them in order.
    /// </summary>
    [Fact]
    public void SealsIntoTheCallersBuffer()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256");
        Complete(client, server);
        byte[] data = RandomNumberGenerator.GetBytes(20000);
        (long taken, byte[] records) = client.SendTo(data, 16384 + 29 + 100);
        Assert.Equal(16384 + 71, taken);
        Assert.Equal(16384 + 29 + 100, records.Length);
        Assert.Empty(client.Peek());                                       // (nothing in our own output)
        server.Take(records);
        Assert.Equal(data[..(int)taken], server.Data.SelectMany(d => d).ToArray());
        (taken, records) = client.SendTo(data, 29);
        Assert.Equal(0, taken);
        Assert.Empty(records);
    }

    /// <summary>
    /// ec_point_formats (RFC 8422 5.2) listing uncompressed after another format our hello did not offer: taken - the
    /// server may list formats we did not (5.2-p7), uncompressed among them is the rule (5.2-p9), not first - and the
    /// handshake completes over secp256r1, our point uncompressed.
    /// </summary>
    [Fact]
    [Requirement("RFC8422-5.2-p7", "RFC8422-5.2-p9")]
    public void TakesUncompressedAnywhereInThePointFormats()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256") { PointFormats = [2, 1, 0], Group = TlsEngine.Secp256r1 };
        Complete(client, server);
        Assert.Equal(4, server.ClientPoint![0]);
        Converse(client, server);
    }

    /// <summary>
    /// (M3 step 9d) supported_groups in a TLS 1.2 ServerHello - which no TLS 1.2 document defines there, and servers in
    /// the wild send all the same (BoringSSL tolerates it for them, BoGo's SupportedCurves-ServerHello-TLS12) - is
    /// tolerated: its syntax judged (a NamedGroupList: a list whose length is not its data's rest is decode_error), its
    /// groups unused, the handshake completing as without it. Our hello sent the extension, so it is no unrequested one
    /// (RFC 5246 7.4.1.4's unsupported_extension).
    /// </summary>
    [Fact]
    public void ToleratesTheServersSupportedGroups()
    {
        Platform.RequireLinuxX64();
        using (TlsClientHarness client = Client())
        using (var server = new Tls12TestServer("p256"))
        {
            server.Extra.Add((10, [0, 4, 0, 0x1D, 0, 0x17]));
            Complete(client, server);
            Converse(client, server);
        }

        using (TlsClientHarness client = Client())
        using (var server = new Tls12TestServer("p256"))
        {
            server.Extra.Add((10, [0, 5, 0, 0x1D, 0, 0x17]));
            server.Take(client.TakeOutput());
            Assert.Equal(50u, Alert(client.ReceiveAll(server.Flight())));
        }
    }

    /// <summary>
    /// A warning that finds no room is dropped, the record that asked for it refused all the same: with our output full
    /// of data no one took, a HelloRequest after the handshake is answered by nothing (no warning no_renegotiation
    /// queued, the output as it was) and the connection carries on; once the data is taken, the next one is warned.
    /// </summary>
    [Fact]
    public void DropsAWarningItHasNoRoomFor()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Client();
        using var server = new Tls12TestServer("p256");
        Complete(client, server);
        while (client.Send(new byte[1000]) > 0)
        {
        }

        byte[] full = client.Peek();
        TlsServerHarness.Received r = client.Receive(server.HelloRequest());
        Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"answer {r.Answer}, alert {r.Event.Alert}");
        Assert.Equal(full, client.Peek());
        server.Take(client.TakeOutput());
        Assert.Empty(server.Alerts);
        Assert.True(client.Receive(server.HelloRequest()).Answer > 0);
        server.Take(client.TakeOutput());
        Assert.Equal((1, 100), server.Alerts[^1]);
    }

    /// <summary>
    /// A configuration that takes delegated credentials offers delegated_credential in its hello, and a TLS 1.2 answer
    /// ignores it (RFC 9345 4.1.2-2: "When a (D)TLS version negotiated is less than 1.3, the client MUST ignore this
    /// extension"): no credential is looked for - TLS 1.2 has no place for one - the ServerKeyExchange verifies under
    /// the leaf's own key, and httpasm_tls13_peer_delegated reports none.
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.2-2#3")]
    public void IgnoresDelegatedCredentialsInTls12()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using TlsClientHarness client = Client(flags: TlsEngine.ClientDelegatedCredentials, configure: world.ClientSettings());   // (a clock: init's rule)
        using var server = new Tls12TestServer("p256");
        Complete(client, server);
        Assert.NotNull(server.ClientExtension(34));
        Assert.Equal((nuint)0, client.PeerDelegatedLength());
        Converse(client, server);
    }

    /// <summary>
    /// A NewSessionTicket is an offer the client may drop (RFC 5077 3.3): a ticket past TE_SESSION_TICKET_MAX (4,096
    /// octets), and one with no room left after the server's chain in the peer-chain span (a client of max_message 3,000
    /// holding a chain near it), make no session - CONNECTED without SESSION, nothing for session_save - while the
    /// handshake completes as it would have (the ticket's message is in the transcript all the same: both Finished
    /// messages verify).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.9-p4")]
    public void DropsTicketsItCannotKeep()
    {
        Platform.RequireLinuxX64();
        using (TlsClientHarness client = Client())
        using (var server = new Tls12TestServer("p256") { SessionTicket = true, Ticket = RandomNumberGenerator.GetBytes(4097) })
        {
            Assert.Equal(0u, Connected(Complete(client, server)));
            Assert.Empty(client.Sessions);
            Converse(client, server);
        }

        // (x25519 shared alone: the default shares' private parts - ML-KEM's - would not fit a max_message of 3,000;
        // P-256 listed after it, the server's certificate's curve - RFC 8422 2.1)
        using var small = new TlsClientHarness(maxMessage: 3000, groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1);
        Assert.Equal(0, small.InitAnswer);
        using var near = new Tls12TestServer("p256") { SessionTicket = true, Ticket = RandomNumberGenerator.GetBytes(2900) };
        Assert.Equal(0u, Connected(Complete(small, near)));
        Assert.Empty(small.Sessions);
    }

    /// <summary>
    /// (Explicit) Writes tests/fuzz/seeds/tls_client's TLS 1.2 inputs into HTTPASM_TLS12_CLIENT_SEEDS (the folder): server
    /// flights for the fuzzer's client (tests/fuzz/tls_client.c), whose random source is a counter - its client random
    /// the counter's octets 1..32 for either configuration, its session id 33..64 - so each ServerKeyExchange here is
    /// signed over that very random and the fuzzer starts past the signature: a P-256 server's flight in x25519, x448
    /// and secp256r1; an RSA server's (ECDHE_RSA, RSASSA-PSS); a SHA-384 suite's; with a CertificateRequest (the fuzzed
    /// clients hold no key: declined); with a protocol chosen (one configuration offers it, the other not); a ticket
    /// announced, the NewSessionTicket, ChangeCipherSpec and a Finished of random octets after the flight; a HelloRequest
    /// before it. Each file is the server's octet stream as the fuzzer feeds it.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_TLS12_CLIENT_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_TLS12_CLIENT_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_TLS12_CLIENT_SEEDS: the seeds' folder (tests/fuzz/seeds/tls_client)");
        Directory.CreateDirectory(folder);
        // tls_client.c's draw: out[i] = (++counter * 0x9E3779B97F4A7C15) >> 56, the counter 0 at each init
        byte[] counter = [.. Enumerable.Range(1, 64).Select(i => (byte)(((ulong)i * 0x9E3779B97F4A7C15UL) >> 56))];
        byte[] hello = TlsTestClient.Message(1, [3, 3, .. counter[..32], 32, .. counter[32..64],
            .. TlsTestClient.V16([0xC0, 0x2F, 0xC0, 0x2B, 0xC0, 0x30, 0xC0, 0x2C, 0xCC, 0xA8, 0xCC, 0xA9]), 1, 0,
            .. TlsTestClient.V16([0, 23, 0, 0])]);

        void Seed(string name, string kind, Action<Tls12TestServer> shape, Func<Tls12TestServer, byte[]>? after = null)
        {
            using var server = new Tls12TestServer(kind) { Random = [.. Enumerable.Range(0x20, 32).Select(i => (byte)i)] };
            shape(server);
            server.Take(TlsTestClient.Plain(22, hello));
            byte[] flight = server.Flight();
            File.WriteAllBytes(Path.Combine(folder, name + ".bin"), [.. flight, .. after?.Invoke(server) ?? []]);

            // the seed as the fuzzer's client takes it: a client of ours whose first two draws are the counter's (the
            // random, the session id) and whose hello offers what the fuzzer's does must answer the flight - its own
            // flight queued, the signature over that random taken (a protocol the default client does not offer is
            // refused: tls12-alpn speaks to the fuzzer's configuration [0])
            if (name != "tls12-alpn")
            {
                var script = new RandomScript().Then(counter[..32], counter[32..64]);
                using var check = new TlsClientHarness(random: script);
                check.TakeOutput();
                List<TlsServerHarness.Received> answers = check.ReceiveAll(flight);
                Assert.True(answers.All(a => a.Answer > 0) && check.TakeOutput().Length > 0, $"{name}: alert {Alert(answers)}");
            }
        }

        Seed("tls12-p256-x25519", "p256", _ => { });
        Seed("tls12-p256-x448", "p256", s => s.Group = TlsEngine.X448);
        Seed("tls12-p256-secp256r1", "p256", s => s.Group = TlsEngine.Secp256r1);
        Seed("tls12-rsa", "rsa2048", _ => { });
        Seed("tls12-sha384", "p256", s => s.Suite = 0xC02C);
        Seed("tls12-request", "p256", s => s.Request = ([1, 64], [0x0403, 0x0804], []));
        Seed("tls12-alpn", "p256", s => s.Alpn = "h2");
        Seed("tls12-ticket", "p256", s => s.SessionTicket = true, s =>
            [.. TlsTestClient.Plain(22, TlsTestClient.Message(4, [0, 0, 0x1C, 0x20, .. TlsTestClient.V16(new byte[48])])),
             .. TlsTestClient.Plain(20, [1]), .. TlsTestClient.Plain(22, [.. Enumerable.Range(0, 40).Select(i => (byte)(i * 37))])]);
        File.WriteAllBytes(Path.Combine(folder, "tls12-hellorequest.bin"),
            [.. TlsTestClient.Plain(22, TlsTestClient.Message(0, [])), .. File.ReadAllBytes(Path.Combine(folder, "tls12-p256-x25519.bin"))]);
    }

    /// <summary>
    /// The random source failing at each draw our TLS 1.2 flight makes - the ClientKeyExchange's private parts, then
    /// our CertificateVerify's ECDSA hedge - ends the handshake internal_error (sent to the server), nothing of the half
    /// built flight queued: the draws counted on a handshake that completes, then each refused in turn.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.2.2-p2#1")]
    public void FailsWhenItsRandomSourceFails()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ours = TlsClientTests.Credential("p256");
        int hello, flight;
        var counting = new RandomScript();
        using (var client = new TlsClientHarness(keyFile: ours.Key, chain: [ours.Certificate], random: counting))
        using (var server = new Tls12TestServer("p256") { Request = ([64], [0x0403], []) })
        {
            hello = counting.Lengths.Count;
            Complete(client, server);
            flight = counting.Lengths.Count - hello;
        }

        Assert.Equal(2, flight);                                            // (the share's private parts, the hedge)
        for (int at = hello + 1; at <= hello + flight; at++)
        {
            var script = new RandomScript { FailAt = at };
            using var client = new TlsClientHarness(keyFile: ours.Key, chain: [ours.Certificate], random: script);
            using var server = new Tls12TestServer("p256") { Request = ([64], [0x0403], []) };
            server.Take(client.TakeOutput());
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Flight());
            Assert.True(Alert(answers) == 80, $"draw {at}: alert {Alert(answers)}");
            server.Take(client.TakeOutput());
            Assert.Equal([((byte)2, (byte)80)], server.Alerts);
            Assert.Empty(server.ClientMessages.Skip(1));                    // (no half-built flight went)
        }
    }

    /// <summary>
    /// output_min holds the hello TLS 1.2's offer makes longer (tls/config.asm's measure): 4 octets a suite - its two
    /// twins - and 27 more (supported_versions' second version, ec_point_formats, extended_master_secret,
    /// renegotiation_info, session_ticket's head, three PKCS#1 v1.5 schemes). Measured exactly through the protocol list,
    /// which the hello's room counts octet for octet: a configuration offering TLS 1.2 with a list of n octets has the
    /// output_min of one of TLS 1.3 alone with a list of n + 4s + 27, for each n from 2 to 65 - output_min's rounding to
    /// 64 would hide a shorter measure for some n, never for 64 in a row.
    /// </summary>
    /// <param name="suites">The configuration's TLS 1.3 suites (each brings its two TLS 1.2 twins).</param>
    [Theory]
    [InlineData(new ushort[] { 0x1301, 0x1302, 0x1303 })]
    [InlineData(new ushort[] { 0x1302 })]
    public unsafe void SizesTheHelloForWhatTls12Adds(ushort[] suites)
    {
        Platform.RequireLinuxX64();
        static nuint OutputMin(int listOctets, uint flags, ushort[] suites)
        {
            // a ProtocolNameList's contents of exactly listOctets: one name of listOctets - 1 octets; the list outlives
            // the client, which reads it by pointer (disposed in reverse order: the client first)
            using var list = new NativeOctets([(byte)(listOctets - 1), .. Enumerable.Repeat((byte)'a', listOctets - 1)]);
            using var client = new TlsClientHarness(flags: flags, suites: suites, configure: c =>
            {
                c->Alpn = list.Pointer;
                c->AlpnLength = (uint)list.Length;
            });
            Assert.Equal(0, client.ConfigAnswer);
            return client.Config.OutputMin;
        }

        int added = (4 * suites.Length) + 27;
        for (int n = 2; n < 66; n++)
        {
            nuint offering = OutputMin(n, 0, suites), alone = OutputMin(n + added, TlsEngine.Tls13Only, suites);
            Assert.True(offering == alone, $"a list of {n} octets: {offering} offering TLS 1.2, {alone} alone with {n + added}");
        }
    }
}
