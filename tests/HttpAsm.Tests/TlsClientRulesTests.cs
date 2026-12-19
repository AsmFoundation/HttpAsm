using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's client (M2 step 4d) against a server of the tests' own (<see cref="TlsTestServer"/>)
/// that breaks one rule at a time: every check of the ServerHello, the HelloRetryRequest, the
/// server's flight and what may come after the handshake, each answered with the alert RFC 9846
/// names, sent to the server (sealed once the client has keys); and the paths a correct but
/// unusual server takes (a retry with a cookie alone, tickets, a server's KeyUpdate, a
/// post-handshake request answered over the right transcript, one after our close_notify).
/// The client: groups x25519 and secp256r1 (one share, x25519's), suites AES-128-GCM and
/// AES-256-GCM.
/// </summary>
public sealed class TlsClientRulesTests
{
    /// <summary>What one run against the scripted server ended with.</summary>
    /// <param name="Client">The client (the caller disposes it).</param>
    /// <param name="Answers">Its receive answers, in order.</param>
    /// <param name="Server">The scripted server.</param>
    private sealed record Outcome(TlsClientHarness Client, List<TlsServerHarness.Received> Answers, TlsTestServer Server) : IDisposable
    {
        /// <summary>The client's failure alert, or null.</summary>
        public uint? Alert => Answers.Where(r => r.Answer < 0).Select(r => (uint?)r.Event.Alert).FirstOrDefault();

        /// <summary>Whether the client reported CONNECTED.</summary>
        public bool Connected => Answers.Any(r => r.Event.Kind == TlsEngine.EventConnected);

        /// <summary>Releases both sides.</summary>
        public void Dispose()
        {
            Client.Dispose();
            Server.Dispose();
        }
    }

    /// <summary>
    /// Runs the client against a scripted server: its hello answered, the server's records fed
    /// one at a time, the client's output given back (its second hello, its flight, its alert),
    /// until neither side has more.
    /// </summary>
    /// <param name="knob">What the server does differently.</param>
    /// <param name="flags">The client's configuration flags.</param>
    /// <param name="withKey">Give the client a P-256 key and certificate.</param>
    /// <returns>What happened.</returns>
    private static Outcome Run(Action<TlsTestServer> knob, uint flags = 0, bool withKey = false, ClientConfigSetter? configure = null)
    {
        var server = new TlsTestServer();
        knob(server);
        TlsInteropTests.Credential ours = TlsClientTests.Credential("p384");
        var client = new TlsClientHarness(keyFile: withKey ? ours.Key : null, chain: withKey ? [ours.Certificate] : null,
            groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1, suites: [0x1301, 0x1302], flags: flags,
            configure: configure);
        Assert.Equal(0, client.InitAnswer);
        var answers = new List<TlsServerHarness.Received>();
        byte[] flight = server.Answer(client.TakeOutput());
        for (int round = 0; round < 6 && flight.Length > 0; round++)
        {
            answers.AddRange(client.ReceiveAll(flight));
            byte[] back = client.TakeOutput();
            if (back.Length == 0)
            {
                break;
            }

            server.Take(back);
            flight = server.TakeOutput();
        }

        return new Outcome(client, answers, server);
    }

    /// <summary>A certificate whose key no CertificateVerify can be checked against (X25519,
    /// RFC 8410), signed by a P-256 issuer (M3 step 9: a TLS 1.2 ServerKeyExchange's neither -
    /// Tls12ClientRulesTests use it too).</summary>
    /// <returns>Its DER.</returns>
    internal static byte[] X25519Leaf()
    {
        using ECDsa issuer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var x25519 = new System.Security.Cryptography.X509Certificates.PublicKey(new Oid("1.3.101.110"), null, new AsnEncodedData(RandomNumberGenerator.GetBytes(32)));
        var request = new CertificateRequest(new X500DistinguishedName("CN=server"), x25519, HashAlgorithmName.SHA256);
        using X509Certificate2 leaf = request.Create(new X500DistinguishedName("CN=issuer"), X509SignatureGenerator.CreateForECDsa(issuer),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), [7]);
        return leaf.RawData;
    }

    /// <summary>Every rule the server breaks: its name (the theory's data, which shows in the
    /// results), how the script breaks it, and the alert it must get.</summary>
    private static readonly (string Name, Action<TlsTestServer> Knob, uint Alert)[] Rules =
    [
        // the ServerHello (4.2.3, 4.3.1, 4.3.8)
        ("legacy_version 0x0302", s => s.LegacyVersion = 0x0302, 70),
        // (M3 step 9) with TLS 1.2 offered beside 1.3, a hello without supported_versions is TLS
        // 1.2's (tls/client12.asm's to read), and this script's suite, TLS_AES_128_GCM_SHA256, is
        // none our hello offered for TLS 1.2: illegal_parameter (RFC 5246 7.4.1.3). A client
        // speaking TLS 1.3 alone still refuses the version (RefusesOlderVersionsSpeakingTls13Alone)
        ("no supported_versions (TLS 1.2's hello, a TLS 1.3 suite)", s => s.SupportedVersion = null, 47),
        // (M2 step 6c, RFC 9846 E.1) an older version's hello as such a server sends it: the
        // version is judged before the TLS 1.3 rules, which refuse its extensions or its missing
        // block with other alerts (BoGo's MinimumVersion-Client tests met decode_error) - TLS 1.2's
        // read as TLS 1.2's (M3 step 9: its TLS 1.3 suite refused), TLS 1.0's refused outright
        ("a TLS 1.2 ServerHello: renegotiation_info and ec_point_formats, no supported_versions", s =>
            { s.SupportedVersion = null; s.HelloExtra.Add((0xFF01, [0])); s.HelloExtra.Add((11, [1, 0])); }, 47),
        ("a TLS 1.0 ServerHello without an extensions block", s => { s.LegacyVersion = 0x0301; s.OmitHelloExtensions = true; }, 70),
        ("supported_versions 0x0303", s => s.SupportedVersion = 0x0303, 47),
        ("supported_versions a draft's 0x7F1C", s => s.SupportedVersion = 0x7F1C, 47),
        ("the session id cut", s => s.SessionIdEcho = id => id[..31], 47),
        ("the session id changed", s => s.SessionIdEcho = id => [(byte)(id[0] ^ 1), .. id[1..]], 47),
        ("the session id not echoed", s => s.SessionIdEcho = _ => [], 47),
        ("a suite not offered", s => s.Suite = 0x1303, 47),
        ("compression 1", s => s.Compression = 1, 47),
        ("pre_shared_key not offered", s => s.HelloExtra.Add((41, [0, 0])), 110),
        ("an unknown extension", s => s.HelloExtra.Add((0x1234, [])), 110),
        ("server_name, not a ServerHello's", s => s.HelloExtra.Add((0, [])), 47),
        ("no key_share", s => s.OmitKeyShare = true, 109),
        ("a share in secp256r1, offered but not shared", s => s.Group = TlsEngine.Secp256r1, 47),
        ("a share named for another group", s => s.ShareGroup = TlsEngine.Secp256r1, 47),
        ("an X25519 share of 31 octets", s => s.ShareEdit = b => b[..31], 47),
        ("an X25519 share of zeros", s => s.ShareEdit = _ => new byte[32], 47),
        ("an empty key_exchange", s => s.ShareEdit = _ => [], 50),
        // the HelloRetryRequest (4.2.4, 4.3.8)
        ("a retry for x25519, which we shared", s => { s.Retry = true; s.RetryGroup = TlsEngine.X25519; }, 47),
        ("a retry for x448, not ours", s => { s.Retry = true; s.RetryGroup = TlsEngine.X448; }, 47),
        ("a retry asking for nothing", s => s.Retry = true, 47),
        ("a retry with an unknown extension", s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.RetryExtra.Add((0x1234, [])); }, 110),
        // encrypted_client_hello (its 8-octet confirmation) passes the reader, which lets a retry
        // carry it (RFC 9849), and is refused by our own list: we offered no ECH (4f's)
        ("a retry with encrypted_client_hello", s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.RetryExtra.Add((0xFE0D, new byte[8])); }, 110),
        // (M3 step 9) a retry without supported_versions is no retry: TLS 1.2's hello (its random
        // the retry's value means nothing there), whose TLS 1.3 suite our TLS 1.2 offer lacks
        ("a retry without supported_versions", s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.RetryVersion = null; }, 47),
        // (M3 step 9) a retry settled TLS 1.3 (RFC 9846 4.1.4: the ServerHello after it keeps the
        // version), so a TLS 1.2 ServerHello after one is refused as a version not acceptable
        ("a TLS 1.2 ServerHello after a retry", s =>
            { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.Group = TlsEngine.Secp256r1; s.SupportedVersion = null; }, 70),
        ("a cookie of 4,097 octets", s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.RetryCookie = new byte[4097]; }, 80),
        ("a second retry", s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.RetryTwice = true; }, 10),
        ("a ServerHello after a retry in another group", s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; }, 47),
        ("a ServerHello after a retry with another suite", s =>
            { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.Group = TlsEngine.Secp256r1; s.RetrySuite = 0x1302; }, 47),
        // (M2 step 6) the retry's selected_version kept (4.2.4: a client aborts if it changes)
        ("a ServerHello after a retry naming another version", s =>
            { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.Group = TlsEngine.Secp256r1; s.SupportedVersion = 0x7F1C; }, 47),
        // the flight (4.3, 4.4, 4.5)
        ("EncryptedExtensions with server_name", s => s.EncryptedExtensions.Add((0, [])), 110),
        ("EncryptedExtensions with an unknown extension", s => s.EncryptedExtensions.Add((0x1234, [1])), 110),
        ("EncryptedExtensions with ALPN", s => s.EncryptedExtensions.Add((16, [0, 3, 2, (byte)'h', (byte)'2'])), 110),
        // 4f: record_size_limit is ours to receive (we always send ours: RFC 8449 4), its value held
        // to TLS 1.3's 2^14 + 1 (4's MAY) and 64 (4's MUST); max_fragment_length, which we never
        // send, is an extension we did not offer (8449 5's error, by RFC 9846 4.3's alert)
        ("record_size_limit 2^14 + 2", s => s.EncryptedExtensions.Add((28, [0x40, 0x02])), 47),
        ("record_size_limit 63", s => s.EncryptedExtensions.Add((28, [0x00, 63])), 47),
        ("record_size_limit of three octets", s => s.EncryptedExtensions.Add((28, [0x40, 0x00, 0])), 50),
        ("max_fragment_length beside record_size_limit", s => { s.EncryptedExtensions.Add((28, [0x40, 0x01])); s.EncryptedExtensions.Add((1, [4])); }, 110),
        ("EncryptedExtensions with key_share", s => s.EncryptedExtensions.Add((51, [0, 0x1D, 0, 1, 1])), 47),
        ("a Certificate before EncryptedExtensions", s => s.Order = [11, 8, 15, 20], 10),
        ("a CertificateRequest with a context", s => { s.Request = true; s.RequestContext = [1]; }, 47),
        ("a CertificateRequest without signature_algorithms", s => { s.Request = true; s.RequestExtensions = []; }, 109),
        ("a CertificateVerify right after a CertificateRequest", s => { s.Request = true; s.Order = [8, 13, 15, 20]; }, 10),
        // a certificate_list announcing 9 octets with 4 there: the reader's own decode_error
        ("a Certificate whose list is cut", s => s.Edits[11] = _ => TlsTestClient.Message(11, [0, 0, 0, 9, 0, 0, 5, 1]), 50),
        ("a Certificate with a context", s => s.CertificateContext = [1], 47),
        ("an empty Certificate", s => s.Chain = [], 50),
        ("an entry with status_request", s => s.LeafExtensions = [0, 5, 0, 5, 1, 0, 0, 1, 0x30], 110),
        ("an entry with an empty status_request", s => s.LeafExtensions = [0, 5, 0, 0], 50),
        // (M3 8b) an SCT list in the leaf's entry, our hello never having offered signed_certificate_timestamp (RFC 6962
        // 3.3.1: only to clients that indicated support) - well-formed (one SCT of one octet), and empty, whose syntax
        // is judged first
        ("an entry with an SCT list we never asked for", s => s.LeafExtensions = [0, 18, 0, 5, 0, 3, 0, 1, 0xAA], 110),
        ("an entry with an empty SCT list", s => s.LeafExtensions = [0, 18, 0, 0], 50),
        ("a cert_data that is no certificate", s => s.Chain = [[0x30, 0x03, 0x02, 0x01, 0x01]], 42),
        ("a leaf with an X25519 key", s => s.Chain = [X25519Leaf()], 43),
        ("a CertificateVerify under rsa_pkcs1_sha256", s => s.VerifyScheme = 0x0401, 47),
        ("a CertificateVerify under Ed25519 with a P-256 key", s => s.VerifyScheme = 0x0807, 47),
        ("a CertificateVerify under SHA-1's rsa_pkcs1_sha1", s => s.VerifyScheme = 0x0201, 47),             // (4.5.2: never SHA-1)
        ("a CertificateVerify that does not verify", s => s.CorruptSignature = true, 51),
        ("a Finished that does not verify", s => s.CorruptFinished = true, 51),
        ("a Finished of 31 octets", s => s.Edits[20] = m => TlsTestClient.Message(20, m[4..^1]), 50),
        ("a message after Finished in its record", s => s.AfterFinished.Add(TlsTestClient.Message(24, [0])), 10),
        ("a NewSessionTicket in the flight", s => s.Order = [8, 11, 15, 4, 20], 10),
        ("a CertificateVerify without a Certificate", s => s.Order = [8, 15, 20], 10),
        ("Finished before the CertificateVerify", s => s.Order = [8, 11, 20], 10),
        ("a second EncryptedExtensions", s => s.Order = [8, 8, 11, 15, 20], 10),
    ];

    /// <summary>The rules' names, the theory's data (each looked up in <see cref="Rules"/>).</summary>
    /// <returns>The names.</returns>
    public static TheoryData<string> Refusals() => [.. Rules.Select(r => r.Name)];

    /// <summary>
    /// Each rule broken gets its alert: the client fails with it, and sends it (the server's
    /// script sees it, plaintext before the ServerHello's keys, sealed under our handshake key
    /// after: A.1's SHOULD). The client's one change_cipher_spec goes before its first protected
    /// record, an alert's too (M2 step 6c, Appendix E.4: BoGo's runner, a compatibility-mode
    /// server, took a protected alert without one for a bad change_cipher_spec), and never twice.
    /// </summary>
    /// <param name="name">The rule (its knob and alert in <see cref="Rules"/>).</param>
    [Theory]
    [MemberData(nameof(Refusals))]
    [Requirement("RFC9846-E.1-3", "RFC9846-A.1-2")]
    [Requirement("RFC9846-4.2.3-4.2.1#2", "RFC9846-4.2.3-4.6.1", "RFC9846-4.2.3-4.8.1", "RFC9846-4.2.3-4.10.1#2",
        "RFC9846-4.2.4-3#1", "RFC9846-4.2.4-3#2", "RFC9846-4.2.4-3#3", "RFC9846-4.2.4-6#1", "RFC9846-4.2.4-6#3",
        "RFC9846-4.3.1-6#1", "RFC9846-4.3.1-6#4", "RFC9846-4.3.8-15#1", "RFC9846-4.3.8-15#2", "RFC9846-4.3.8-19#3",
        "RFC9846-4.3.8-19#5", "RFC9846-4.4.2-4.2.1#2", "RFC9846-4.4.2-4.4.1#1", "RFC9846-4.5.1-6.2.1", "RFC9846-4.5.1-6.6.1#1",
        "RFC9846-4.5.1.3-2", "RFC9846-4.5.2-19", "RFC9846-4.5.3-2#2", "RFC9846-4.5.1.2-10", "RFC8449-4-p6#3", "RFC8449-5-p1#2",
        "RFC9846-4-3#2", "RFC9846-4.3-9#2", "RFC9846-4.3.1-6#2", "RFC9846-4.3.1-6#3", "RFC9846-4.4.1-2#1", "RFC9846-4.4.1-2#2",
        "RFC9846-4.5.2-1#3", "RFC9846-6-5#1", "RFC9846-7.4.2-4#2", "RFC9846-4.2.4-8#2", "RFC9846-4.5.2-16#2",
        "RFC9846-4.3.3-7.12.1#2")]
    public void RefusesWhatAServerMayNotSend(string name)
    {
        Platform.RequireLinuxX64();
        (_, Action<TlsTestServer> knob, uint alert) = Rules.Single(r => r.Name == name);
        using Outcome run = Run(knob);
        Assert.False(run.Connected, name);
        Assert.Equal(alert, run.Alert);
        Assert.Contains((byte)alert, run.Server.Alerts);
        Assert.Equal(-1, run.Client.Progress());
        List<byte> taken = run.Server.Taken;
        Assert.True(taken.Count(t => t == 20) <= 1, $"{name}: change_cipher_spec twice ({string.Join(", ", taken)})");
        if (taken.Contains(23))
        {
            int ccs = taken.IndexOf(20);
            Assert.True(ccs >= 0 && ccs < taken.IndexOf(23), $"{name}: a protected record before our change_cipher_spec ({string.Join(", ", taken)})");
        }
    }

    /// <summary>The older versions' hellos a client that speaks TLS 1.3 alone refuses (name, knob).</summary>
    private static readonly (string Name, Action<TlsTestServer> Knob)[] OlderVersions =
    [
        ("no supported_versions (TLS 1.2)", s => s.SupportedVersion = null),
        ("a TLS 1.2 ServerHello: renegotiation_info and ec_point_formats, no supported_versions", s =>
            { s.SupportedVersion = null; s.HelloExtra.Add((0xFF01, [0])); s.HelloExtra.Add((11, [1, 0])); }),
        ("a retry without supported_versions", s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.RetryVersion = null; }),
        ("legacy_version 0x0302", s => s.LegacyVersion = 0x0302),
    ];

    /// <summary>The older versions' names, the theory's data.</summary>
    /// <returns>The names.</returns>
    public static TheoryData<string> OlderVersionNames() => [.. OlderVersions.Select(v => v.Name)];

    /// <summary>
    /// (M3 step 9) A client configured with HTTPASM_TLS_TLS13_ONLY - its hello offering TLS 1.3 alone - refuses every
    /// hello of an older version with protocol_version (RFC 9846 E.1: a version it does not support), as M2's client
    /// refused them all: no TLS 1.2 path is taken for it.
    /// </summary>
    /// <param name="name">The hello (its knob in <see cref="OlderVersions"/>).</param>
    [Theory]
    [MemberData(nameof(OlderVersionNames))]
    [Requirement("RFC9846-E.1-3", "RFC5246-E.1-p4")]
    public void RefusesOlderVersionsSpeakingTls13Alone(string name)
    {
        Platform.RequireLinuxX64();
        (_, Action<TlsTestServer> knob) = OlderVersions.Single(v => v.Name == name);
        using Outcome run = Run(knob, TlsEngine.Tls13Only);
        Assert.False(run.Connected, name);
        Assert.Equal(70u, run.Alert);
        Assert.Contains((byte)70, run.Server.Alerts);
        Assert.Equal(0, run.Client.Version());
    }

    /// <summary>
    /// A retry with a cookie alone (no group named, 4.3.2): our second hello carries the cookie
    /// and the first hello's shares again, octet for octet (rebuilt from the private parts kept),
    /// no new draw; the ServerHello in x25519 then completes the handshake. A retry naming
    /// secp256r1 gets a second hello with one share, of secp256r1, and the cookie when given.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.2-4#2", "RFC9846-4.2.2-1#2", "RFC9846-4.3.8-15#3")]
    public void RetriesWithACookie()
    {
        Platform.RequireLinuxX64();
        byte[] cookie = RandomNumberGenerator.GetBytes(300);
        using (Outcome run = Run(s => { s.Retry = true; s.RetryCookie = cookie; }))
        {
            Assert.True(run.Connected, $"alert {run.Alert}");
            Assert.Equal(2, run.Server.Hellos.Count);
            var first = TlsClientTests.Extensions(run.Server.Hellos[0]);
            var second = TlsClientTests.Extensions(run.Server.Hellos[1]);
            Assert.Equal(first.Single(e => e.Type == 51).Data, second.Single(e => e.Type == 51).Data);
            Assert.Equal(TlsTestClient.V16(cookie), second.Single(e => e.Type == 44).Data);
            Assert.DoesNotContain(first, e => e.Type == 44);
            Assert.Equal([32, 32, 32], run.Client.Random.Lengths);    // nothing drawn for the second
            Assert.True(run.Server.ClientFinished);
        }

        using (Outcome run = Run(s => { s.Retry = true; s.RetryGroup = TlsEngine.Secp256r1; s.Group = TlsEngine.Secp256r1; s.RetryCookie = [7]; }))
        {
            Assert.True(run.Connected, $"alert {run.Alert}");
            byte[] shares = TlsClientTests.Extensions(run.Server.Hellos[1]).Single(e => e.Type == 51).Data;
            Assert.Equal([0, 69, 0, 0x17, 0, 65], shares[..6]);
            Assert.Equal([0, 1, 7], TlsClientTests.Extensions(run.Server.Hellos[1]).Single(e => e.Type == 44).Data);
            Assert.Equal(TlsEngine.Secp256r1, run.Client.Negotiated().Group);
        }
    }

    /// <summary>
    /// A correct flight in every shape: its messages in one record; the SHA-384 suite; a
    /// CertificateRequest answered with our P-384 certificate (the server's script checks our
    /// Finished) and, without a key, declined; EncryptedExtensions with supported_groups (the
    /// server's information, taken); a CertificateRequest's unknown extension ignored.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.4.2-4.4.1#2", "RFC9846-4.5.1-3#2", "RFC9846-4.3.7-7#1", "RFC9846-9.3-4.2.1#2")]
    public void TakesEveryCorrectFlight()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, Action<TlsTestServer> knob, bool withKey) in new (string, Action<TlsTestServer>, bool)[]
        {
            ("one record", s => s.OneRecord = true, false),
            ("SHA-384", s => s.Suite = 0x1302, false),
            ("supported_groups in EncryptedExtensions", s => s.EncryptedExtensions.Add((10, [0, 2, 0, 0x1D])), false),
            ("record_size_limit 2^14 + 1 (4f)", s => s.EncryptedExtensions.Add((28, [0x40, 0x01])), false),
            ("record_size_limit 64 (4f)", s => s.EncryptedExtensions.Add((28, [0x00, 64])), false),
            ("a request answered", s => s.Request = true, true),
            ("a request declined", s => s.Request = true, false),
            ("a request with an unknown extension", s => { s.Request = true; s.RequestExtensions = [(0x1234, [1, 2]), (13, [0, 2, 0x05, 0x03])]; }, true),
        })
        {
            using Outcome run = Run(knob, withKey: withKey);
            Assert.True(run.Connected, $"{what}: alert {run.Alert}");
            Assert.True(run.Server.ClientFinished, $"{what}: the client's Finished");
            if (what.StartsWith("a request", StringComparison.Ordinal))
            {
                Assert.NotNull(run.Server.ClientCertificate);
                bool declined = !withKey;
                Assert.Equal(declined, run.Server.ClientVerify is null);
                Assert.Equal(declined ? 8 : 8 + 3 + TlsClientTests.Credential("p384").Certificate.Length + 2, run.Server.ClientCertificate.Length);
            }
        }
    }

    /// <summary>
    /// After the handshake, for a client without a clock (4e: no session could be judged, so it
    /// resumes none - TlsClientPskTests has the client that keeps them): NewSessionTickets are
    /// dropped (4.7.1-2#2), no event, data after them delivered; 33 in a row are a flood
    /// (unexpected_message); a server's KeyUpdate asking for
    /// ours is followed (our data after it under our next key); a post-handshake request without
    /// our having offered post_handshake_auth is unexpected_message; a ServerHello after the
    /// handshake too.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-2#2", "RFC9846-4.7.1-9.10.1", "RFC9846-4.7.2-2")]
    public void TakesWhatComesAfterTheHandshake()
    {
        Platform.RequireLinuxX64();
        using (Outcome run = Run(_ => { }))
        {
            Assert.True(run.Connected);
            byte[] tickets = [.. run.Server.Ticket([]), .. run.Server.Ticket([0x12, 0x34, 0, 0]), .. run.Server.Seal(23, [1, 2, 3])];
            var answers = run.Client.ReceiveAll(tickets);
            Assert.All(answers, r => Assert.True(r.Answer > 0));
            Assert.Equal([TlsEngine.EventNone, TlsEngine.EventNone, TlsEngine.EventData], answers.Select(r => r.Event.Kind).ToArray());
            Assert.Equal([1, 2, 3], answers[2].Data);
            // the server's KeyUpdate asking for ours: our next data goes after ours
            Assert.True(run.Client.Receive(run.Server.KeyUpdate(true)).Answer > 0);
            Assert.Equal(4, run.Client.Send([9, 9, 9, 9]));
            run.Server.Take(run.Client.TakeOutput());
            Assert.Equal([9, 9, 9, 9], run.Server.Data);
            Assert.True(run.Client.Receive(run.Server.Seal(23, [5])).Data.SequenceEqual(new byte[] { 5 }));
        }

        using (Outcome run = Run(_ => { }))
        {
            byte[] many = [.. Enumerable.Range(0, 33).SelectMany(_ => run.Server.Ticket([]))];
            var answers = run.Client.ReceiveAll(many);
            Assert.Equal(10u, answers[^1].Event.Alert);
            Assert.Equal(32, answers.Count(r => r.Answer > 0));
        }

        using (Outcome run = Run(_ => { }))
        {
            Assert.Equal(-1, run.Client.Receive(run.Server.PostRequest([1, 2, 3])).Answer);
            Assert.Equal(TlsEngine.EventFailed, run.Client.Receive([0]).Event.Kind);
        }

        using (Outcome run = Run(_ => { }))
        {
            var answer = run.Client.Receive(run.Server.Seal(22, TlsTestClient.Message(2, new byte[40])));
            Assert.Equal(10u, answer.Event.Alert);
        }
    }

    /// <summary>
    /// A post-handshake request when we offered post_handshake_auth: answered at once under our
    /// application key - our Certificate echoing the request's context, our CertificateVerify,
    /// our Finished over ClientHello .. our Finished + the request (the script's own transcript
    /// verifies it) - twice in a row; without a key, declined (an empty Certificate, no
    /// CertificateVerify); after our close_notify, not answered (nothing sent).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.6-1#1")]
    public void AnswersPostHandshakeRequests()
    {
        Platform.RequireLinuxX64();
        using (Outcome run = Run(_ => { }, TlsEngine.ClientPostAuth, withKey: true))
        {
            Assert.True(run.Connected);
            for (int round = 0; round < 2; round++)
            {
                byte[] context = [(byte)round, 7, 7];
                Assert.True(run.Client.Receive(run.Server.PostRequest(context)).Answer > 0);
                run.Server.Take(run.Client.TakeOutput());
                Assert.True(run.Server.ClientFinished, $"round {round}: the answer's Finished");
                Assert.Equal(TlsTestClient.V8(context), run.Server.ClientCertificate![4..8]);
                Assert.NotNull(run.Server.ClientVerify);
            }
        }

        using (Outcome run = Run(_ => { }, TlsEngine.ClientPostAuth))
        {
            Assert.True(run.Client.Receive(run.Server.PostRequest([1])).Answer > 0);
            run.Server.Take(run.Client.TakeOutput());
            Assert.True(run.Server.ClientFinished);
            Assert.Equal(TlsTestClient.Message(11, [1, 1, 0, 0, 0]), run.Server.ClientCertificate);
        }

        using (Outcome run = Run(_ => { }, TlsEngine.ClientPostAuth, withKey: true))
        {
            Assert.Equal(0, run.Client.Close());
            run.Client.TakeOutput();
            Assert.True(run.Client.Receive(run.Server.PostRequest([1])).Answer > 0);
            Assert.Equal(0, run.Client.Queued);
        }
    }

    /// <summary>
    /// (M5's client, C3d step 1) RFC 9113 9.2.3 - "HTTP/2 clients MUST treat a TLS post-handshake CertificateRequest
    /// message as a connection error of type PROTOCOL_ERROR" (RFC 8740 3 before it): on a connection whose ALPN chose
    /// h2, the client refuses a post-handshake request as one never offered is - unexpected_message, the connection
    /// failed, the alert read by the server -, though it offered post_handshake_auth (the configuration offering h2 and
    /// http/1.1); the same request after another protocol was chosen is answered, its Finished read - http/1.1, and h3,
    /// two octets like h2 (only h2's are refused).
    /// </summary>
    [Fact]
    [Requirement("RFC9113-9.2.3-2#2")]
    public unsafe void RefusesPostHandshakeRequestsOnHttp2()
    {
        Platform.RequireLinuxX64();
        using var list = new NativeOctets([2, (byte)'h', (byte)'2', 2, (byte)'h', (byte)'3', 8, .. "http/1.1"u8]);
        ClientConfigSetter protocols = c =>
        {
            c->Alpn = list.Pointer;
            c->AlpnLength = (uint)list.Length;
        };
        foreach (string chosen in new[] { "h2", "h3", "http/1.1" })
        {
            byte[] name = System.Text.Encoding.ASCII.GetBytes(chosen);
            byte[] alpn = [0, (byte)(name.Length + 1), (byte)name.Length, .. name];    // ProtocolNameList: the one chosen
            using Outcome run = Run(s => s.EncryptedExtensions.Add((16, alpn)), TlsEngine.ClientPostAuth, withKey: true, configure: protocols);
            Assert.True(run.Connected);
            Assert.Equal(chosen, run.Client.Alpn());
            TlsServerHarness.Received r = run.Client.Receive(run.Server.PostRequest([1, 2]));
            run.Server.Take(run.Client.TakeOutput());
            if (chosen == "h2")
            {
                Assert.True(r.Answer == -1 && r.Event.Alert == 10, $"h2: {r.Answer}, alert {r.Event.Alert}");
                Assert.Equal([(byte)10], run.Server.Alerts);
            }
            else
            {
                Assert.True(r.Answer > 0, $"http/1.1: {r.Answer}, alert {r.Event.Alert}");
                Assert.True(run.Server.ClientFinished, "http/1.1: the answer's Finished");
            }
        }
    }

    /// <summary>
    /// After its own close_notify the client sends nothing more (RFC 9846 6.1: close_notify
    /// closes the sender's write side - "the sender will not send any more messages on this
    /// connection"), an error alert neither, while it still reads (6.1 closes one direction):
    /// data after our close is delivered, a KeyUpdate asking for ours is read and left
    /// unanswered (the server's next record opens under its next key), and a record the client
    /// must refuse - a protected change_cipher_spec (5: unexpected_message) - is reported as
    /// FAILED with nothing queued. M2 step 6f's tls_post fuzzer found the alert sealed after the
    /// close_notify (both roles share tls/engine.asm's ha_tls_fail);
    /// <see cref="TlsServerEdgeTests.SendsNothingAfterItsCloseNotify"/> is the server's side.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6.1-3")]
    public void SendsNothingAfterItsCloseNotify()
    {
        Platform.RequireLinuxX64();
        using (Outcome run = Run(_ => { }))
        {
            Assert.True(run.Connected);
            Assert.Equal(0, run.Client.Close());
            Assert.NotEmpty(run.Client.TakeOutput());                       // the close_notify
            var data = run.Client.Receive(run.Server.Seal(23, [1, 2, 3]));
            Assert.True(data.Answer > 0 && data.Event.Kind == TlsEngine.EventData, $"data after our close: {data.Answer}, alert {data.Event.Alert}");
            Assert.True(run.Client.Receive(run.Server.KeyUpdate(true)).Answer > 0);
            Assert.Equal(0, run.Client.Queued);                             // (no answer after the close)
            var more = run.Client.Receive(run.Server.Seal(23, [4]));
            Assert.True(more.Answer > 0 && more.Data.SequenceEqual(new byte[] { 4 }), $"data under the server's next key: {more.Answer}, alert {more.Event.Alert}");
            var r = run.Client.Receive(run.Server.Seal(20, [1]));          // change_cipher_spec, protected
            Assert.True(r.Answer == -1 && r.Event.Kind == TlsEngine.EventFailed && r.Event.Alert == 10 && r.Event.Flags == 0,
                        $"the protected change_cipher_spec: {r.Answer}, alert {r.Event.Alert}");
            Assert.Equal(0, run.Client.Queued);                             // no alert after our close_notify
        }
    }
}
