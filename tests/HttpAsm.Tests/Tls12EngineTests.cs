using System.Security.Cryptography;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's TLS 1.2 client and server against each other (M3 step 9c), the server configured HTTPASM_TLS_TLS12_ONLY -
/// so our client's hello, which offers 1.3 beside 1.2, is answered in 1.2 and no downgrade sentinel ends the server's
/// random (it speaks no TLS 1.3). Each side was proven alone against a model written apart from it
/// (<see cref="Tls12TestClient"/>, <see cref="Tls12TestServer"/>) and against OpenSSL; here they meet: every suite and
/// key kind, client authentication with every kind of our key, the server's tickets resumed by our sessions, a
/// validating client and a validating server, ALPN, both record_size_limits, data both ways, both close_notifys. And
/// the flag's own rules: TLS 1.3 passed over, a hello of 1.3 alone refused, the flag refused where it cannot hold.
/// </summary>
public sealed class Tls12EngineTests
{
    /// <summary>A TLS 1.2-only server of a credential's kind (shaped by the caller).</summary>
    /// <param name="kind">The key's kind.</param>
    /// <param name="flags">More flags.</param>
    /// <param name="configure">More of the configuration, before init.</param>
    /// <returns>The server.</returns>
    private static TlsServerHarness Server(string kind = "p256", uint flags = 0, ConfigSetter? configure = null) =>
        Tls12ServerTests.Server(kind, flags: TlsEngine.Tls12Only | flags, configure: configure);

    /// <summary>Pumps a client and a server to their ends: both connected (or the reason why not, in the failure).</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    /// <returns>What the pump saw.</returns>
    private static TlsPump.Seen Connect(TlsClientHarness client, TlsServerHarness server)
    {
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected is not null && seen.ServerConnected is not null,
            $"client {seen.ClientConnected} (alert {seen.ClientAlert}), server {seen.ServerConnected} (alert {seen.ServerAlert})");
        return seen;
    }

    /// <summary>Data both ways over two connected engines (30,000 octets up, 20,000 down) and both close_notifys.</summary>
    /// <param name="client">The client.</param>
    /// <param name="server">The server.</param>
    private static void Converse(TlsClientHarness client, TlsServerHarness server)
    {
        byte[] up = RandomNumberGenerator.GetBytes(30000);
        byte[] down = RandomNumberGenerator.GetBytes(20000);
        var got = new List<byte>();
        for (int sent = 0; sent < up.Length;)
        {
            long taken = client.Send(up.AsSpan(sent));
            Assert.True(taken > 0, $"client send took {taken}");
            sent += (int)taken;
            got.AddRange(server.ReceiveAll(client.TakeOutput()).Where(r => r.Event.Kind == TlsEngine.EventData).SelectMany(r => r.Data));
        }

        Assert.Equal(up, got.ToArray());
        got.Clear();
        for (int sent = 0; sent < down.Length;)
        {
            long taken = server.Send(down.AsSpan(sent));
            Assert.True(taken > 0, $"server send took {taken}");
            sent += (int)taken;
            got.AddRange(client.ReceiveAll(server.TakeOutput()).Where(r => r.Event.Kind == TlsEngine.EventData).SelectMany(r => r.Data));
        }

        Assert.Equal(down, got.ToArray());
        Assert.Equal(0, client.Close());
        Assert.Contains(server.ReceiveAll(client.TakeOutput()), r => r.Event.Kind == TlsEngine.EventClosed);
        Assert.Equal(0, server.Close());
        Assert.Contains(client.ReceiveAll(server.TakeOutput()), r => r.Event.Kind == TlsEngine.EventClosed);
    }

    /// <summary>
    /// Every server key kind under every TLS 1.2 suite of its kind (the server's suites cut to the suite's TLS 1.3
    /// twin): both engines connected in TLS 1.2 (httpasm_tls13_version 0x0303 each) with the same suite, group and
    /// scheme, the client keeping the server's chain, data both ways.
    /// </summary>
    /// <param name="kind">The server key's kind.</param>
    /// <param name="suite">The TLS 1.2 suite.</param>
    /// <param name="scheme">The scheme the server signs with.</param>
    [Theory]
    [MemberData(nameof(Tls12ClientTests.KindsAndSuites), MemberType = typeof(Tls12ClientTests))]
    [Requirement("RFC5246-7.4.9-p4", "RFC7627-4-p8")]
    public void ConnectsInEverySuiteOfEveryKey(string kind, ushort suite, ushort scheme)
    {
        Platform.RequireLinuxX64();
        ushort twin = suite switch { 0xC02B or 0xC02F => 0x1301, 0xC02C or 0xC030 => 0x1302, _ => 0x1303 };
        using TlsServerHarness server = Tls12ServerTests.Server(kind, suites: [twin], flags: TlsEngine.Tls12Only);
        Assert.Equal(0, server.ConfigAnswer);
        using TlsClientHarness client = Tls12ClientTests.Client();
        Connect(client, server);
        Assert.Equal((0x0303, 0x0303), (client.Version(), server.Version()));
        // (P-384 and P-521 keys sign under 0x0403 to a client listing it first: TLS 1.2 binds no curve)
        ushort expected = kind is "p384" or "p521" ? (ushort)0x0403 : scheme;
        Assert.Equal((2, (uint)suite, (uint)TlsEngine.X25519, (uint)expected), client.Negotiated());
        Assert.Equal(client.Negotiated(), server.Negotiated());
        Assert.Equal([Tls12ServerTests.Credential(kind).Certificate], client.PeerChain());
        Converse(client, server);
    }

    /// <summary>
    /// Client authentication between the engines (HTTPASM_TLS_CLIENT_AUTH_REQUIRE): our client answers the server's
    /// TLS 1.2 CertificateRequest with each kind of key a TLS 1.2 CertificateVerify of ours signs with, under SHA-256
    /// and SHA-384 suites; the server verifies it and keeps our chain; data both ways. Our Ed25519 key declines (an
    /// empty Certificate), which the server under _REQUIRE refuses (handshake_failure: TLS 1.2 has no
    /// certificate_required).
    /// </summary>
    /// <param name="kind">Our key's kind.</param>
    /// <param name="twin">The server's one TLS 1.3 suite (its TLS 1.2 twins the suites).</param>
    [Theory]
    [InlineData("p256", (ushort)0x1301)]
    [InlineData("p384", (ushort)0x1302)]
    [InlineData("p521", (ushort)0x1303)]
    [InlineData("rsa2048", (ushort)0x1302)]
    [InlineData("rsa-pss", (ushort)0x1301)]
    [Requirement("RFC5246-7.3-p12", "RFC5246-7.4.8-p6#1")]
    public void AuthenticatesBetweenTheEngines(string kind, ushort twin)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Tls12ServerTests.Server("p256", suites: [twin], flags: TlsEngine.Tls12Only | TlsEngine.ClientAuthRequire);
        using TlsClientHarness client = Tls12ClientTests.Client(kind);
        Connect(client, server);
        Assert.Equal([TlsClientTests.Credential(kind).Certificate], server.PeerChain());
        Converse(client, server);

        using TlsServerHarness strict = Server(flags: TlsEngine.ClientAuthRequire);
        using TlsClientHarness declining = Tls12ClientTests.Client("ed25519");
        TlsPump.Seen seen = TlsPump.Run(declining, strict);
        Assert.True(seen.ServerAlert == 40 && seen.ClientConnected is null, $"server alert {seen.ServerAlert}, client {seen.ClientConnected}");
    }

    /// <summary>
    /// The server's TLS 1.2 tickets (sealed under its ticket keys) and our sessions: the first handshake leaves the
    /// client a session (CONNECTED's SESSION) from the server's NewSessionTicket; the second offers it and both sides
    /// resume - an abbreviated handshake, RESUMED on both, the renewed ticket's session saved, data both ways; a third,
    /// after the server's keys rotated past it, falls back to a full handshake.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-E.1-1", "RFC5246-7.3-p20#1")]
    public void ResumesBetweenTheEngines()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session;
        using (TlsServerHarness server = Server(configure: world.ServerSettings()))
        using (TlsClientHarness client = Tls12ClientTests.Client(configure: world.ClientSettings()))
        {
            TlsPump.Seen seen = Connect(client, server);
            Assert.Equal(TlsEngine.EventSession, seen.ClientConnected);
            session = Assert.Single(client.Sessions);
            Assert.Equal(TlsEngine.TicketTls12, session[TlsSession.Flags]);
        }

        using (TlsServerHarness server = Server(configure: world.ServerSettings()))
        using (TlsClientHarness client = Tls12ClientTests.Client(configure: world.ClientSettings(), session: session))
        {
            TlsPump.Seen seen = Connect(client, server);
            Assert.True((seen.ClientConnected & TlsEngine.EventResumed) != 0 && (seen.ServerConnected & TlsEngine.EventResumed) != 0,
                $"client {seen.ClientConnected}, server {seen.ServerConnected}");
            Assert.Equal(TlsSession.PskOf(session), TlsSession.PskOf(client.Sessions[^1]));
            Converse(client, server);
        }

        world.Rotate();
        world.Rotate();
        using (TlsServerHarness server = Server(configure: world.ServerSettings()))
        using (TlsClientHarness client = Tls12ClientTests.Client(configure: world.ClientSettings(), session: session))
        {
            TlsPump.Seen seen = Connect(client, server);
            Assert.True((seen.ClientConnected & TlsEngine.EventResumed) == 0, $"resumed under a key the server no longer holds: {seen.ClientConnected}");
        }
    }

    /// <summary>
    /// A validating client and a validating server (6f's trust stores, the validation PKI): each validates the other's
    /// chain in TLS 1.2 - CONNECTED with VERIFIED on both - and a server whose chain names another host is refused by
    /// the client (bad_certificate: RFC 9325 3.7's SHOULD, RFC 9525 6.6).
    /// </summary>
    [Fact]
    [Requirement("RFC9325-3.7-5", "RFC5246-7.4.5-p5", "RFC5246-7.4.2-p9#1", "RFC9846-E-4")]
    public void ValidatesBetweenTheEngines()
    {
        Platform.RequireLinuxX64();
        var world = new ValidationPki();
        using var clock = new TlsClock(world.Now);
        using var trust = new NativeTrust(world.Root.Der);
        using (TlsServerHarness server = world.Server(world.ServerChain, flags: TlsEngine.Tls12Only | TlsEngine.ClientAuthRequire, trust: trust, clock: clock))
        using (TlsClientHarness client = world.Client(trust, clock, "www.example.com", key: world.ClientLeaf, chain: world.ClientChain))
        {
            TlsPump.Seen seen = Connect(client, server);
            Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected & TlsEngine.EventVerified);
            Assert.Equal(TlsEngine.EventVerified, seen.ServerConnected & TlsEngine.EventVerified);
            Assert.Equal((1, 1), (client.Verified().Answer, server.Verified().Answer));
        }

        using (TlsServerHarness server = world.Server(world.ServerChain, flags: TlsEngine.Tls12Only))
        using (TlsClientHarness client = world.Client(trust, clock, "mail.example.com"))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientAlert == 42 && seen.ServerAlert == 42, $"client {seen.ClientAlert}, server saw {seen.ServerAlert}");
        }
    }

    /// <summary>
    /// (M3 step 9d) A validated peer's leaf is held to its key's use in TLS 1.2 as in TLS 1.3 (RFC 5246 7.4.2: under
    /// ECDHE_ECDSA "the certificate MUST allow the key to be used for signing"; RFC 9846 4.5.1.2's alert): a server
    /// certificate whose keyUsage is keyAgreement alone - no digitalSignature - is refused by a validating TLS 1.2 client
    /// unsupported_certificate (43), which the server receives; a client certificate of that keyUsage likewise by a
    /// validating server that requires one; a leaf whose keyUsage allows digitalSignature connects VERIFIED both ways.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.2-p21#1")]
    public void HoldsALeafToItsKeyUsage()
    {
        Platform.RequireLinuxX64();
        var world = new ValidationPki();
        using var clock = new TlsClock(world.Now);
        using var trust = new NativeTrust(world.Root.Der);
        foreach ((string what, System.Security.Cryptography.X509Certificates.X509KeyUsageFlags usage, uint? alert) in
            new (string, System.Security.Cryptography.X509Certificates.X509KeyUsageFlags, uint?)[]
        {
            ("keyAgreement alone", System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.KeyAgreement, 43),
            ("digitalSignature", System.Security.Cryptography.X509Certificates.X509KeyUsageFlags.DigitalSignature, null),
        })
        {
            // the server's leaf, judged by our validating client
            using Cert leaf = world.Ca.IssueLeaf("CN=www.example.com", world.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth), Pki.KeyUsage(usage));
            using (TlsServerHarness server = world.Server([leaf.Der, world.Ca.Der], leaf, flags: TlsEngine.Tls12Only))
            using (TlsClientHarness client = world.Client(trust, clock, "www.example.com"))
            {
                TlsPump.Seen seen = TlsPump.Run(client, server);
                Assert.True(alert is null
                    ? seen.ClientConnected is { } c && (c & TlsEngine.EventVerified) != 0 && client.Version() == 0x0303
                    : seen.ClientAlert == alert && seen.ServerAlert == alert,
                    $"the server's leaf, {what}: client {seen.ClientConnected} (alert {seen.ClientAlert}), server saw {seen.ServerAlert}");
            }

            // the client's leaf, judged by our validating server
            using Cert mine = world.Ca.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ClientAuth), Pki.KeyUsage(usage));
            using (TlsServerHarness server = world.Server(world.ServerChain, flags: TlsEngine.Tls12Only | TlsEngine.ClientAuthRequire, trust: trust, clock: clock))
            using (TlsClientHarness client = world.Client(null, clock, "www.example.com", key: mine, chain: [mine.Der, world.Ca.Der]))
            {
                TlsPump.Seen seen = TlsPump.Run(client, server);
                Assert.True(alert is null
                    ? seen.ServerConnected is { } s && (s & TlsEngine.EventVerified) != 0 && server.Version() == 0x0303
                    : seen.ServerAlert == alert && seen.ClientAlert == alert,
                    $"the client's leaf, {what}: server {seen.ServerConnected} (alert {seen.ServerAlert}), client saw {seen.ClientAlert}");
            }
        }
    }

    /// <summary>
    /// (M3 step 9d) TLS 1.3 is preferred whenever offered (RFC 9325 3.1.1: implementations "SHOULD support TLS 1.3 ... and,
    /// if implemented, MUST prefer to negotiate TLS 1.3 over earlier versions"): a server of both versions answers a
    /// hello whose supported_versions names 1.2 before 1.3 in TLS 1.3 - the server's preference, not the client's order
    /// (httpasm_tls13_version 0x0304 at the hello, which carries a suite of each version and an empty key_share, RFC 9846
    /// 4.2.8's request for a HelloRetryRequest, which answers it) - and our client, which offers both by default, and our
    /// server connect in TLS 1.3.
    /// </summary>
    [Fact]
    [Requirement("RFC9325-3.1.1-2.6.1#1", "RFC9325-3.1.1-2.6.1#2")]
    public void PrefersTls13()
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { Versions = [0x0303, 0x0304], Suites = [0xC02B, 0x1301] })
        {
            client.Extra.Add((51, [0, 0]));                                 // key_share: no share yet
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer > 0, $"the hello: alert {r.Event.Alert}");
            Assert.Equal(0x0304, server.Version());
        }

        TlsInteropTests.Credential c = Tls12ServerTests.Credential("p256");
        using var both = new TlsServerHarness(c.Key, [c.Certificate]);
        using var ours = new TlsClientHarness();
        Connect(ours, both);
        Assert.Equal((0x0304, 0x0304), (ours.Version(), both.Version()));
    }

    /// <summary>
    /// A validated TLS 1.2 session resumed by a validating client: the first handshake validates the server's chain
    /// (VERIFIED) and its session carries HTTPASM_TLS_TICKET_VERIFIED; resumed, no chain comes, and the connection is
    /// VERIFIED by the session (httpasm_tls13_peer_verified's 2: behind the session resumed), RESUMED with it.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-E.1-1")]
    public void ResumesAValidatedSession()
    {
        Platform.RequireLinuxX64();
        var pki = new ValidationPki();
        using var clock = new TlsClock(pki.Now);
        using var trust = new NativeTrust(pki.Root.Der);
        using var world = new TlsTickets();
        byte[] session;
        // (the server's clock the PKI's, set after the tickets' world's: pki.Server sets it last)
        using (TlsServerHarness server = pki.Server(pki.ServerChain, flags: TlsEngine.Tls12Only, clock: clock, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = pki.Client(trust, clock, "www.example.com"))
        {
            TlsPump.Seen seen = Connect(client, server);
            Assert.Equal(TlsEngine.EventVerified | TlsEngine.EventSession, seen.ClientConnected);
            session = Assert.Single(client.Sessions);
            Assert.Equal(TlsEngine.TicketTls12 | TlsEngine.TicketVerified, session[TlsSession.Flags]);
        }

        using (TlsServerHarness server = pki.Server(pki.ServerChain, flags: TlsEngine.Tls12Only, clock: clock, configureMore: world.ServerSettings()))
        using (TlsClientHarness client = pki.Client(trust, clock, "www.example.com", session: session))
        {
            TlsPump.Seen seen = Connect(client, server);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified | TlsEngine.EventSession, seen.ClientConnected);
            Assert.Equal(2, client.Verified().Answer);
            Assert.Equal(-1, client.PeerCount());
        }
    }

    /// <summary>
    /// ALPN and record_size_limit between the engines in TLS 1.2: the protocol the server chooses from our list is the
    /// one both report; each side's record_size_limit bounds the other's records (both 2^14 + 1 advertised: each
    /// reads 2^14, TLS 1.2's own - RFC 8449 4).
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.2-p3#1", "RFC8449-4-p4")]
    public unsafe void NegotiatesBetweenTheEngines()
    {
        Platform.RequireLinuxX64();
        using var list = new NativeOctets([2, (byte)'h', (byte)'2', 8, .. "http/1.1"u8]);
        using var served = new NativeOctets([8, .. "http/1.1"u8]);
        using TlsServerHarness server = Server(configure: c =>
        {
            c->Alpn = served.Pointer;
            c->AlpnLength = (uint)served.Length;
        });
        using TlsClientHarness client = Tls12ClientTests.Client(configure: c =>
        {
            c->Alpn = list.Pointer;
            c->AlpnLength = (uint)list.Length;
        });
        Connect(client, server);
        Assert.Equal(("http/1.1", "http/1.1"), (client.Alpn(), server.Alpn()));
        Converse(client, server);
    }

    /// <summary>
    /// HTTPASM_TLS_TLS12_ONLY's own rules: a hello offering 1.3 beside 1.2 is answered in 1.2 with a random of no
    /// sentinel (neither DOWNGRD value: this server speaks no TLS 1.3, which the sentinel speaks for - RFC 9846 4.2.3's
    /// rule is a TLS 1.3 server's), all 32 of its octets drawn (the server's first draw); a hello of 1.3 alone gets
    /// protocol_version; a hello with TLS_FALLBACK_SCSV is taken (RFC 7507 3: TLS 1.2 is this server's highest, so no
    /// fallback from it - M3 step 9d, from BoGo's FallbackSCSV-VersionMatch-TLS12); init refuses the flag beside
    /// TLS13_ONLY, beside ECH keys, and on a client's configuration.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.2.3-8", "RFC9846-4.2.3-9")]
    public unsafe void HoldsTheTls12OnlyFlagToItsRules()
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Server())
        using (var client = new Tls12TestClient { Versions = [0x0304, 0x0303] })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(0x0303, client.ServerVersion);
            Assert.NotEqual("DOWNGRD"u8.ToArray(), client.ServerRandom[24..31]);
            Assert.Equal(32, server.Random.Lengths[0]);
            Assert.Equal(0x0303, server.Version());
        }

        using (TlsServerHarness server = Server())
        using (var client = new Tls12TestClient { Versions = [0x0304] })
        {
            Tls12ServerTests.Refused(server, client, server.Receive(client.Hello()), 70, "TLS 1.3 alone");
        }

        // (M3 step 9d) TLS_FALLBACK_SCSV is no fallback from this server's best: TLS 1.2 is its highest version (RFC
        // 7507 3: inappropriate_fallback only when the server's highest is above the hello's) - the handshake completes
        using (TlsServerHarness server = Server())
        using (var client = new Tls12TestClient { FallbackScsv = true })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(0x0303, server.Version());
        }

        using (TlsServerHarness both = Tls12ServerTests.Server(flags: TlsEngine.Tls12Only | TlsEngine.Tls13Only))
        {
            Assert.Equal(-1, both.ConfigAnswer);
        }

        using (EchKeyRing ring = EchKeyRing.Of(EchKey.Make()))
        using (TlsServerHarness ech = Tls12ServerTests.Server(flags: TlsEngine.Tls12Only, configure: c => ring.Install(c)))
        {
            Assert.Equal(-1, ech.ConfigAnswer);
        }

        using var refused = new TlsClientHarness(flags: TlsEngine.Tls12Only);
        Assert.Equal(-1, refused.ConfigAnswer);
    }

    /// <summary>
    /// A TLS 1.2 record that does not open ends the connection by its alert, on either side, and nothing of it is handed
    /// over: between the engines, a record with a bit of its tag changed and one with a bit of its ciphertext changed
    /// (bad_record_mac: RFC 5246 6.2.3.3), the alert reaching the sender as the peer's; against the models, which seal any
    /// length where the engines never do, a record opening to one octet past 2^14 and one at the most a fragment frames
    /// (2^14 + 2048 less the explicit nonce and the tag: record_overflow, 6.2.1), a fragment one octet past 2^14 + 2048
    /// (record_overflow at its header, 6.2.3 - its octets never awaited), and one too short for the nonce and the tag
    /// (bad_record_mac).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-6.2.3.3-p13", "RFC5246-6.2.3-p5", "RFC5246-6.2.1-p7", "RFC9325-4.4-4#2")]
    public void RefusesRecordsThatDoNotOpen()
    {
        Platform.RequireLinuxX64();
        foreach (bool fromClient in new[] { true, false })
        {
            // inside the tag (its third octet from the end), then inside the ciphertext (past the header and the
            // explicit nonce)
            foreach (int at in new[] { -3, 5 + 8 + 2 })
            {
                string what = $"{(fromClient ? "the client's" : "the server's")} record changed at {at}";
                using TlsClientHarness client = Tls12ClientTests.Client();
                using TlsServerHarness server = Server();
                Connect(client, server);
                Assert.Equal(100, fromClient ? client.Send(new byte[100]) : server.Send(new byte[100]));
                byte[] record = fromClient ? client.TakeOutput() : server.TakeOutput();
                record[at < 0 ? record.Length + at : at] ^= 0x40;
                TlsServerHarness.Received r = fromClient ? server.Receive(record) : client.Receive(record);
                Assert.True((r.Answer, r.Event.Kind, r.Event.Alert) == (-1L, TlsEngine.EventFailed, 20u), $"{what}: {r.Answer} {r.Event.Kind} {r.Event.Alert}");
                Assert.Empty(r.Data);
                // the alert went: the sender reads it as the peer's failure
                TlsServerHarness.Received seen = fromClient ? client.Receive(server.TakeOutput()) : server.Receive(client.TakeOutput());
                Assert.True((seen.Event.Kind, seen.Event.Alert, seen.Event.Flags) == (TlsEngine.EventFailed, 20u, TlsEngine.EventPeer), what);
            }
        }

        // the most a fragment frames: 2^14 + 2048 octets less AES-GCM's explicit nonce (8) and tag (16)
        const int Framed = 16384 + 2048 - 8 - 16;
        byte[] past = [23, 3, 3, 0x48, 0x01];                       // a header alone: 0x4801 = 2^14 + 2049 octets
        byte[] short23 = [23, 3, 3, 0, 23, .. new byte[23]];        // one octet short of the nonce and the tag
        foreach ((string what, Func<Tls12TestClient, byte[]> record, uint alert) in new (string, Func<Tls12TestClient, byte[]>, uint)[]
        {
            ("2^14 + 1 octets of plaintext", c => c.SealData(new byte[16385]), 22),
            ("the most a fragment frames", c => c.SealData(new byte[Framed]), 22),
            ("a fragment of 2^14 + 2049 octets", _ => past, 22),
            ("a fragment short of the nonce and the tag", _ => short23, 20),
        })
        {
            using TlsServerHarness server = Server();
            using var client = new Tls12TestClient();
            Tls12ServerTests.Complete(server, client);
            TlsServerHarness.Received r = server.Receive(record(client));
            Assert.True((r.Answer, r.Event.Kind, r.Event.Alert) == (-1L, TlsEngine.EventFailed, alert), $"the server, {what}: {r.Answer} {r.Event.Kind} {r.Event.Alert}");
            client.Take(server.TakeOutput());
            Assert.Equal(((byte)2, (byte)alert), client.Alerts[^1]);
        }

        foreach ((string what, Func<Tls12TestServer, byte[]> record, uint alert) in new (string, Func<Tls12TestServer, byte[]>, uint)[]
        {
            ("2^14 + 1 octets of plaintext", s => s.SealData(new byte[16385]), 22),
            ("the most a fragment frames", s => s.SealData(new byte[Framed]), 22),
            ("a fragment of 2^14 + 2049 octets", _ => past, 22),
            ("a fragment short of the nonce and the tag", _ => short23, 20),
        })
        {
            using TlsClientHarness client = Tls12ClientTests.Client();
            using var server = new Tls12TestServer("p256");
            Tls12ClientTests.Complete(client, server);
            TlsServerHarness.Received r = client.Receive(record(server));
            Assert.True((r.Answer, r.Event.Kind, r.Event.Alert) == (-1L, TlsEngine.EventFailed, alert), $"the client, {what}: {r.Answer} {r.Event.Kind} {r.Event.Alert}");
            server.Take(client.TakeOutput());
            Assert.Equal(((byte)2, (byte)alert), server.Alerts[^1]);
        }
    }
}
