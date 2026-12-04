using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's TLS 1.2 server (tls/server12.asm; M3 step 9b) against <see cref="Tls12TestClient"/> - RFC 5246, 7627,
/// 8422, 5746 written out in C# apart from the engine: what its flight says (the ServerHello's version, random and
/// sentinel, suite and extensions; the Certificate in TLS 1.2's form; a CertificateStatus; the ServerKeyExchange's
/// group, point and signature, verified by .NET or the library's EdDSA under TLS 1.2's meaning of the scheme;
/// ServerHelloDone), what it takes (the client's ClientKeyExchange, ChangeCipherSpec and Finished) and refuses (every
/// rule of the version's, the suites', the groups', the schemes' and the extensions' negotiation; every message out of
/// place; a Finished that does not verify), application data both ways, renegotiation refused, warnings taken.
/// </summary>
public sealed class Tls12ServerTests
{
    /// <summary>The credentials made so far, by kind (each made once for the class).</summary>
    private static readonly Dictionary<string, TlsInteropTests.Credential> Credentials = [];

    /// <summary>A server credential of a kind, made on first use (.NET's for the NIST curves and RSA, openssl's for
    /// RSASSA-PSS and EdDSA).</summary>
    /// <param name="kind">The kind.</param>
    /// <returns>The credential.</returns>
    internal static TlsInteropTests.Credential Credential(string kind)
    {
        lock (Credentials)
        {
            if (!Credentials.TryGetValue(kind, out TlsInteropTests.Credential? c))
            {
                c = kind is "p256" or "p384" or "p521" or "rsa2048" ? TlsInteropTests.Make(kind) : TlsOpenSslCliTests.Make(kind);
                Credentials[kind] = c;
            }

            return c;
        }
    }

    /// <summary>A server of a credential's kind (the configuration shaped by the test).</summary>
    /// <param name="kind">The key's kind.</param>
    /// <param name="groups">The groups (null: the library's).</param>
    /// <param name="suites">The TLS 1.3 suites the TLS 1.2 ones derive from (null: the library's).</param>
    /// <param name="flags">The flags.</param>
    /// <param name="configure">More of the configuration, before init.</param>
    /// <returns>The server.</returns>
    internal static TlsServerHarness Server(string kind = "p256", ushort[]? groups = null, ushort[]? suites = null, uint flags = 0,
        ConfigSetter? configure = null)
    {
        TlsInteropTests.Credential c = Credential(kind);
        return new TlsServerHarness(c.Key, [c.Certificate], groups: groups, suites: suites, flags: flags, configure: configure);
    }

    /// <summary>
    /// The record versions of a server's output: each record's legacy_record_version, in order (RFC 9846 E-3#4: a
    /// TLS 1.2 server sets the negotiated version, 0x0303, in its ServerHello's record and every one after).
    /// </summary>
    /// <param name="output">The records.</param>
    /// <returns>Their versions.</returns>
    internal static List<int> RecordVersions(byte[] output)
    {
        var versions = new List<int>();
        for (int at = 0; at + 5 <= output.Length; at += 5 + (output[at + 3] << 8 | output[at + 4]))
        {
            versions.Add(output[at + 1] << 8 | output[at + 2]);
        }

        return versions;
    }

    /// <summary>
    /// A whole TLS 1.2 handshake: the client's hello, the server's flight (whose ServerKeyExchange must verify), the
    /// client's flight, the server's ChangeCipherSpec and Finished (which must verify) - the server connected.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client, shaped by the caller.</param>
    internal static void Complete(TlsServerHarness server, Tls12TestClient client)
    {
        TlsServerHarness.Received r = server.Receive(client.Hello());
        Assert.True(r.Answer > 0, $"the hello: alert {r.Event.Alert}");
        client.Take(server.TakeOutput());
        Assert.True(client.ServerDone, "no ServerHelloDone");
        Assert.True(client.KeyExchange is { Verified: true }, "the ServerKeyExchange's signature did not verify");
        bool connected = false;
        foreach (TlsServerHarness.Received f in server.ReceiveAll(client.Flight()))
        {
            Assert.True(f.Answer > 0, $"the client's flight: alert {f.Event.Alert}");
            connected |= f.Event.Kind == TlsEngine.EventConnected;
        }

        Assert.True(connected, "the server did not connect");
        client.Take(server.TakeOutput());
        Assert.True(client.ServerFinished, "the server's Finished did not verify");
    }

    /// <summary>
    /// A server's refusal: the answer -1, the event FAILED with the alert (ours, not the peer's), the alert sent
    /// fatal - its record in the clear before our ChangeCipherSpec - and every later call answering the same.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The client (its view of the server's records).</param>
    /// <param name="r">The answer that failed.</param>
    /// <param name="alert">The alert expected.</param>
    /// <param name="what">The case, for the message.</param>
    internal static void Refused(TlsServerHarness server, Tls12TestClient client, TlsServerHarness.Received r, uint alert, string what)
    {
        Assert.True(r.Answer == -1 && r.Event.Kind == TlsEngine.EventFailed && r.Event.Alert == alert && r.Event.Flags == 0,
            $"{what}: answer {r.Answer}, event {r.Event.Kind}, alert {r.Event.Alert} (expected {alert}), flags {r.Event.Flags}");
        client.Take(server.TakeOutput());
        Assert.True(client.Alerts.Count >= 1 && client.Alerts[^1] == (2, (byte)alert), $"{what}: the alerts sent: {string.Join(",", client.Alerts)}");
        TlsServerHarness.Received again = server.Receive(Tls12TestClient.Plain(22, TlsTestClient.Message(1, [3, 3])));
        Assert.True(again.Answer == -1 && again.Event.Alert == alert, $"{what}: a later call answered {again.Answer}, alert {again.Event.Alert}");
    }

    /// <summary>A hello's answer: the server refused it with the alert.</summary>
    /// <param name="shape">Shapes the client before its hello.</param>
    /// <param name="alert">The alert expected.</param>
    /// <param name="what">The case.</param>
    /// <param name="kind">The server key's kind.</param>
    /// <param name="flags">The server's flags.</param>
    private static void HelloRefused(Action<Tls12TestClient> shape, uint alert, string what, string kind = "p256", uint flags = 0)
    {
        using TlsServerHarness server = Server(kind, flags: flags);
        using var client = new Tls12TestClient();
        shape(client);
        Refused(server, client, server.Receive(client.Hello()), alert, what);
    }

    /// <summary>Every key kind with every TLS 1.2 suite of its kind (an RSA key's ECDHE_RSA, an EC or EdDSA key's
    /// ECDHE_ECDSA) and the scheme it signs with for a client listing them all in TLS 1.3's order.</summary>
    /// <returns>(kind, suite, scheme).</returns>
    public static TheoryData<string, ushort, ushort> KindsAndSuites()
    {
        var data = new TheoryData<string, ushort, ushort>();
        foreach ((string kind, ushort scheme) in new (string, ushort)[]
        {
            ("rsa2048", 0x0804), ("rsa-pss", 0x0809), ("p256", 0x0403), ("p384", 0x0403), ("p521", 0x0403), ("ed25519", 0x0807), ("ed448", 0x0808),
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
    /// Every key kind under every TLS 1.2 suite of its kind, the client offering that suite alone: the ServerHello
    /// says 0x0303, the suite, null compression and no session id, its random ending in RFC 9846 4.2.3's DOWNGRD\x01
    /// (this server speaks TLS 1.3); its extensions renegotiation_info (empty), extended_master_secret,
    /// ec_point_formats (uncompressed) and server_name (empty: the name was used) - no supported_versions; the
    /// Certificate is the chain in TLS 1.2's form; the ServerKeyExchange names x25519 (the library's first ECDHE group
    /// the client lists), and its signature over the randoms and the parameters verifies under the first scheme of the
    /// client's list the key makes in TLS 1.2's terms - ECDSA's first code (SHA-256) whatever the curve, RSASSA-PSS
    /// rsae, pss for an RSASSA-PSS key, EdDSA (RFC 8422 5.1.2, 5.10's intrinsic hash); every record the server sends
    /// says 0x0303; both Finished messages verify; httpasm_tls13_version answers 0x0303 and negotiated the suite, group
    /// and scheme; data goes both ways and each side's close_notify reaches the other.
    /// </summary>
    /// <param name="kind">The key's kind.</param>
    /// <param name="suite">The suite the client offers alone.</param>
    /// <param name="scheme">The scheme the key signs with.</param>
    [Theory]
    [MemberData(nameof(KindsAndSuites))]
    [Requirement("RFC5246-7.4.9-p4", "RFC7627-4-p8", "RFC5288-3-p7#2", "RFC7627-5.2-p3", "RFC6066-3-p13#2", "RFC6066-3-p13#3",
        "RFC8422-2.1-p1", "RFC8422-2.1-p2", "RFC8422-2.2-p1", "RFC8422-5.10-p6", "RFC9846-4.2.3-4.4.1#1", "RFC9846-4.2.3-8",
        "RFC9846-4.2.3-9", "RFC9846-4.3.1-4#5", "RFC9846-4.3.1-5#1", "RFC9846-4.3.1-5#2", "RFC9846-4.3.3-9", "RFC9846-9.3-2",
        "RFC9846-E-3#4", "RFC9846-E.5-1",
        // (M3 step 9d) RFC 9325 4.2's recommended four among the six, each ECDHE (forward secrecy); the Certificate sent
        // under every one of them; P-256's ECDSA keys among the kinds
        "RFC9325-4.2-1", "RFC9325-4.1-2.7.1#1", "RFC5246-7.4.2-p2", "RFC9325-4.2-7#1")]
    public void ShakesHandsInEverySuiteOfEveryKey(string kind, ushort suite, ushort scheme)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Server(kind);
        using var client = new Tls12TestClient { Suites = [suite] };
        TlsServerHarness.Received hello = server.Receive(client.Hello());
        Assert.True(hello.Answer > 0, $"the hello: alert {hello.Event.Alert}");
        byte[] flight = server.TakeOutput();
        Assert.All(RecordVersions(flight), v => Assert.Equal(0x0303, v));
        client.Take(flight);
        Assert.True(client.ServerDone && client.KeyExchange is { Verified: true });
        bool connected = false;
        foreach (TlsServerHarness.Received f in server.ReceiveAll(client.Flight()))
        {
            Assert.True(f.Answer > 0, $"the client's flight: alert {f.Event.Alert}");
            connected |= f.Event.Kind == TlsEngine.EventConnected;
        }

        Assert.True(connected);
        byte[] last = server.TakeOutput();
        Assert.Equal([0x0303, 0x0303], RecordVersions(last));
        client.Take(last);
        Assert.True(client.ServerFinished);
        Assert.Equal(0x0303, client.ServerVersion);
        Assert.Equal(suite, client.Suite);
        Assert.Empty(client.ServerSessionId);
        Assert.Equal("DOWNGRD\u0001"u8.ToArray(), client.ServerRandom[24..]);
        Assert.Equal(24, server.Random.Lengths[0]);                         // (the random's draw: the sentinel ends it)
        Assert.Equal([0xFF01, 23, 11, 0], client.ServerExtensions.Select(x => x.Type));
        Assert.Equal([0], client.ServerExtensions[0].Data);
        Assert.Empty(client.ServerExtensions[1].Data);
        Assert.Equal([1, 0], client.ServerExtensions[2].Data);
        Assert.Empty(client.ServerExtensions[3].Data);
        Assert.Equal([Credential(kind).Certificate], client.ServerChain);
        Assert.Equal((TlsEngine.X25519, scheme, true), (client.KeyExchange!.Value.Group, client.KeyExchange.Value.Scheme, client.KeyExchange.Value.Verified));
        Assert.Equal(0x0303, server.Version());
        Assert.Equal((2, (uint)suite, (uint)TlsEngine.X25519, (uint)scheme), server.Negotiated());

        // data both ways, then the closes
        byte[] up = RandomNumberGenerator.GetBytes(30000);
        List<TlsServerHarness.Received> got = server.ReceiveAll([.. client.SealData(up[..16384]), .. client.SealData(up[16384..])]);
        Assert.Equal(up, got.Where(g => g.Event.Kind == TlsEngine.EventData).SelectMany(g => g.Data).ToArray());
        byte[] down = RandomNumberGenerator.GetBytes(20000);
        for (int sent = 0; sent < down.Length;)
        {
            // (send takes what the output span holds: drained, the rest goes in the next round)
            long taken = server.Send(down.AsSpan(sent));
            Assert.True(taken > 0, $"send took {taken} with the output drained");
            sent += (int)taken;
            client.Take(server.TakeOutput());
        }

        Assert.Equal(down, client.Data.SelectMany(d => d).ToArray());
        Assert.True(client.Data.All(d => d.Length <= 16384));
        Assert.Equal(TlsEngine.EventClosed, server.Receive(client.Alert(1, 0)).Event.Kind);
        Assert.Equal(0, server.Close());
        client.Take(server.TakeOutput());
        Assert.Equal((1, 0), client.Alerts[^1]);
    }

    /// <summary>
    /// The random source failing at each draw of a TLS 1.2 handshake in turn - the server random's 24 octets, the
    /// ServerKeyExchange share's private parts, its signature's hedge (ECDSA) or salt (RSASSA-PSS; EdDSA draws none),
    /// the ticket's seal - ends it with internal_error at that draw (RFC 5246 7.2.2), no later draw made: the hello's
    /// draws before any reply, the ticket's when the client's Finished came (in the clear either way: the ticket goes
    /// before our ChangeCipherSpec). The draws are those of a whole handshake recorded first; past the last, nothing is
    /// drawn and the handshake completes.
    /// </summary>
    /// <param name="kind">The server key's kind.</param>
    [Theory]
    [InlineData("p256")]
    [InlineData("rsa2048")]
    [InlineData("ed25519")]
    public void FailsAtEachDraw(string kind)
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        TlsInteropTests.Credential c = Credential(kind);
        var whole = new RandomScript();
        using (var server = new TlsServerHarness(c.Key, [c.Certificate], whole, configure: world.ServerSettings()))
        using (var client = new Tls12TestClient())
        {
            Complete(server, client);
            Assert.Single(client.Tickets);
        }

        int[] draws = [.. whole.Lengths];
        Assert.Equal(24, draws[0]);
        for (int k = 1; k <= draws.Length; k++)
        {
            var script = new RandomScript { FailAt = k };
            using var server = new TlsServerHarness(c.Key, [c.Certificate], script, configure: world.ServerSettings());
            using var client = new Tls12TestClient();
            string what = $"{kind}: draw {k} of {draws.Length} refused";
            TlsServerHarness.Received r = server.Receive(client.Hello());
            if (r.Answer > 0)
            {
                // (the hello's draws all made: the failure is the ticket's, at the client's Finished)
                client.Take(server.TakeOutput());
                r = server.ReceiveAll(client.Flight())[^1];
            }

            Assert.True(r.Answer == -1 && r.Event.Alert == 80 && r.Event.Flags == 0, $"{what}: answer {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal(draws[..k], script.Lengths);
            client.Take(server.TakeOutput());
            Assert.True(client.Alerts.Count > 0 && client.Alerts[^1] == (2, 80), $"{what}: alerts {string.Join(",", client.Alerts)}");
            Assert.False(client.ServerFinished, what);
        }
    }

    /// <summary>
    /// An output_min that lies (edited after init to TLS 1.2's own measure: the configuration's holds TLS 1.3's flights
    /// too, which leaves room to spare) is met by the TLS 1.2 server's own room checks. One octet short of the first
    /// flight's measure (tls/engine.inc's TE12_*: the plain Certificate, the longest ServerHello, ServerKeyExchange and
    /// request, a record header - beside the alert reserve), the hello fails internal_error before anything is
    /// written. At exactly the measure the first flight goes; left untaken, the rest of the flight (TE12_TAIL: the
    /// ticket's record at its longest, our ChangeCipherSpec and Finished) finds no room beside it under an RSA-4096 key
    /// (whose ServerKeyExchange leaves the least of the measure unused) and the connection fails internal_error at the
    /// client's Finished; taken, it connects.
    /// </summary>
    [Fact]
    public unsafe void KeepsInsideItsOutputWhenOutputMinLies()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using RSA rsa = RSA.Create(4096);
        var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using X509Certificate2 certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        byte[] key = rsa.ExportPkcs8PrivateKey();

        // the output span at the first flight's measure less some octets: TE12_HELLO (343), TE12_EXCHANGE (1,169),
        // TE12_REQUEST_ROOM (64) and a record header beside the plain message, then the alert reserve (64);
        // max_message given what output_min gives up, so server_init's bound on the memory still holds
        static ConfigSetter Output(int less) => c =>
        {
            nuint octets = c->CertificateLength + 343 + 1169 + 64 + 5 + 64 - (nuint)less;
            c->MaxMessage = (uint)(c->Memory - octets);
            c->OutputMin = octets;
        };

        using (var server = new TlsServerHarness(key, [certificate.RawData], configure: world.ServerSettings(), beforeStart: Output(1)))
        using (var client = new Tls12TestClient())
        {
            TlsServerHarness.Received r = server.Receive(client.Hello());
            Assert.True(r.Answer == -1 && r.Event.Alert == 80, $"one short: answer {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal(Tls12TestClient.Plain(21, [2, 80]), server.TakeOutput());
        }

        foreach (bool taken in new[] { false, true })
        {
            using var server = new TlsServerHarness(key, [certificate.RawData], configure: world.ServerSettings(), beforeStart: Output(0));
            using var client = new Tls12TestClient();
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(taken ? server.TakeOutput() : server.Peek());     // (Peek: read, not taken)
            TlsServerHarness.Received r = server.ReceiveAll(client.Flight())[^1];
            Assert.True(taken ? r.Event.Kind == TlsEngine.EventConnected : r.Answer == -1 && r.Event.Alert == 80,
                $"{(taken ? "taken" : "untaken")}: answer {r.Answer}, event {r.Event.Kind}, alert {r.Event.Alert}");
        }
    }

    /// <summary>
    /// (Explicit) Writes tests/fuzz/seeds/tls_server's TLS 1.2 inputs into HTTPASM_TLS12_SERVER_SEEDS (the folder): client
    /// octet streams for the fuzzer's server (tests/fuzz/tls_server.c: an Ed25519 key, so ECDHE_ECDSA's suites) - a TLS
    /// 1.2 hello (<see cref="Tls12TestClient"/>'s, offering TLS 1.2 alone) in each shape the server's paths branch on:
    /// x25519, secp256r1 and x448 first; each AEAD alone; a ticket offered (random octets: no ticket of this server's
    /// opens, so a full handshake); status_request and signed_certificate_timestamp asked; a protocol list; a record
    /// limit; the fallback SCSV; supported_versions naming TLS 1.2 alone - and after each, the client's flight: a
    /// ClientKeyExchange of a valid share in the hello's first group, ChangeCipherSpec, and a Finished of random octets
    /// (the master secret is the server's counter's to know: the Finished fails, as every input's must).
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_TLS12_SERVER_SEEDS is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheFuzzersSeeds()
    {
        string folder = Environment.GetEnvironmentVariable("HTTPASM_TLS12_SERVER_SEEDS")
            ?? throw new InvalidOperationException("HTTPASM_TLS12_SERVER_SEEDS: the seeds' folder (tests/fuzz/seeds/tls_server)");
        Directory.CreateDirectory(folder);

        void Seed(string name, Action<Tls12TestClient> shape)
        {
            using var client = new Tls12TestClient();
            shape(client);
            byte[] hello = client.Hello();
            ushort group = client.Groups is [ushort first, ..] ? first : TlsEngine.X25519;
            using var share = new TlsShare(group);
            byte[] flight = [.. Tls12TestClient.Plain(22, TlsTestClient.Message(16, TlsTestClient.V8(share.Public))),
                .. Tls12TestClient.Plain(20, [1]), .. Tls12TestClient.Plain(22, [.. Enumerable.Range(0, 40).Select(i => (byte)(i * 29 + 3))])];
            File.WriteAllBytes(Path.Combine(folder, name + ".bin"), [.. hello, .. flight]);
        }

        Seed("tls12-x25519", _ => { });
        Seed("tls12-secp256r1", c => c.Groups = [TlsEngine.Secp256r1, TlsEngine.X25519]);
        Seed("tls12-x448", c => c.Groups = [TlsEngine.X448]);
        Seed("tls12-aes256", c => c.Suites = [0xC02C]);
        Seed("tls12-chacha", c => c.Suites = [0xCCA9]);
        Seed("tls12-ticket", c => c.SessionTicket = RandomNumberGenerator.GetBytes(120));
        Seed("tls12-status-sct", c => { c.StatusRequest = true; c.Sct = true; });
        Seed("tls12-alpn-limit", c => { c.Alpn = ["h2", "http/1.1"]; c.RecordSizeLimit = 512; });
        Seed("tls12-fallback", c => c.FallbackScsv = true);
        Seed("tls12-versions", c => c.Versions = [0x0303]);
    }
}
