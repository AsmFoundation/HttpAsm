using System.Buffers.Binary;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's TLS 1.2 client (tls/client12.asm; M3 step 9c) refusing what a TLS 1.2 server may not send, one rule
/// broken at a time by <see cref="Tls12TestServer"/>: the ServerHello's version, downgrade sentinel, session id, suite,
/// compression and every extension rule (one we did not send, extended_master_secret and renegotiation_info missing or
/// wrong, ec_point_formats, session_ticket, record_size_limit, the protocol); the Certificate's shape and key; the
/// ServerKeyExchange's curve, group, point, scheme and signature; a CertificateStatus or CertificateRequest where none
/// may be; NewSessionTicket missing or out of place; the Finished; a record out of place - each answered with the alert
/// the documents name, sent to the server (in the clear before our ChangeCipherSpec, sealed after). And the
/// configurations and moments that refuse TLS 1.2 outright: 0-RTT offered, ECH offered, TLS 1.3 alone, a downgrade of
/// our own server; resumption's rules.
/// </summary>
public sealed class Tls12ClientRulesTests
{
    /// <summary>What a run against the script ended with.</summary>
    /// <param name="Client">The client (the caller disposes it).</param>
    /// <param name="Server">The script.</param>
    /// <param name="Answers">The client's receive answers, in order.</param>
    private sealed record Outcome(TlsClientHarness Client, Tls12TestServer Server, List<TlsServerHarness.Received> Answers) : IDisposable
    {
        /// <summary>The client's failure alert, or null.</summary>
        public uint? Alert => Tls12ClientTests.Alert(Answers);

        /// <summary>Releases both sides.</summary>
        public void Dispose()
        {
            Client.Dispose();
            Server.Dispose();
        }
    }

    /// <summary>
    /// Runs a client (the library's defaults, or shaped) against the script: our hello taken, its flight given us; when
    /// we answered without failing, our flight taken and its end given us; whatever we sent last (an alert) taken.
    /// </summary>
    /// <param name="knob">What the script does differently.</param>
    /// <param name="kind">The script's key kind.</param>
    /// <param name="client">The client (null: the library's defaults).</param>
    /// <returns>What happened.</returns>
    private static Outcome Run(Action<Tls12TestServer> knob, string kind = "p256", TlsClientHarness? client = null)
    {
        client ??= Tls12ClientTests.Client();
        var server = new Tls12TestServer(kind);
        knob(server);
        server.Take(client.TakeOutput());
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Flight());
        if (answers.All(a => a.Answer > 0) && client.Progress() >= 0)
        {
            byte[] flight = client.TakeOutput();
            if (flight.Length > 0)
            {
                server.Take(flight);
                answers.AddRange(client.ReceiveAll(server.Finish()));
            }
        }

        server.Take(client.TakeOutput());
        return new Outcome(client, server, answers);
    }

    /// <summary>A random whose last eight octets are a sentinel.</summary>
    /// <param name="last">The sentinel's last octet (1: TLS 1.2's, 0: TLS 1.1's or older).</param>
    /// <returns>The random.</returns>
    private static byte[] Downgraded(byte last) => [.. System.Security.Cryptography.RandomNumberGenerator.GetBytes(24), .. "DOWNGRD"u8, last];

    /// <summary>A message of a type edited, any other passed (the script's <see cref="Tls12TestServer.Edit"/>).</summary>
    /// <param name="type">The handshake type.</param>
    /// <param name="edit">The edit (null from it drops the message).</param>
    /// <returns>The script's edit.</returns>
    private static Func<byte[], byte[]?> On(byte type, Func<byte[], byte[]?> edit) => m => m[0] == type ? edit(m) : m;

    /// <summary>A message with its body replaced (the header's length set again).</summary>
    /// <param name="message">The message.</param>
    /// <param name="body">The new body.</param>
    /// <returns>The message.</returns>
    private static byte[] Body(byte[] message, byte[] body) => TlsTestClient.Message(message[0], body);

    /// <summary>Every rule the script breaks: its name (the theory's data), how, the alert it must get, and the
    /// script's key kind.</summary>
    private static readonly (string Name, Action<Tls12TestServer> Knob, uint Alert, string Kind)[] Rules =
    [
        // ---- the ServerHello's fields (RFC 5246 7.4.1.3; RFC 8996; RFC 9846 4.2.3)
        ("server_version 0x0302", s => s.Version = 0x0302, 70, "p256"),
        ("server_version 0x0301", s => s.Version = 0x0301, 70, "p256"),
        ("server_version 0x0300", s => s.Version = 0x0300, 70, "p256"),
        ("server_version 0x0304 without supported_versions", s => s.Version = 0x0304, 70, "p256"),
        ("the TLS 1.2 downgrade sentinel", s => s.Random = Downgraded(1), 47, "p256"),
        ("the TLS 1.1 downgrade sentinel", s => s.Random = Downgraded(0), 47, "p256"),
        ("a session id of 33 octets", s => s.SessionId = new byte[33], 50, "p256"),
        ("a TLS 1.3 suite", s => s.Suite = 0x1301, 47, "p256"),
        ("a suite never offered (ECDHE_ECDSA_WITH_AES_128_CBC_SHA)", s => s.Suite = 0xC009, 47, "p256"),
        ("a suite never offered (TLS_RSA_WITH_AES_128_GCM_SHA256)", s => s.Suite = 0x009C, 47, "rsa2048"),
        ("compression 1", s => s.Compression = 1, 47, "p256"),
        ("our session id echoed, no session offered", s => s.Edit = On(2, m =>
        {
            byte[] body = m[4..];
            return Body(m, [.. body[..34], 32, .. s.ClientSessionId, .. body[(35 + body[34])..]]);
        }), 47, "p256"),
        ("a ServerHello cut inside its extensions", s => s.Edit = On(2, m => Body(m, m[4..(4 + 40)])), 50, "p256"),
        ("a ServerHello cut inside its session id", s => { s.SessionId = new byte[32]; s.Edit = On(2, m => Body(m, m[4..(4 + 36)])); }, 50, "p256"),
        ("a ServerHello with an octet past its extensions", s => s.Edit = On(2, m => Body(m, [.. m[4..], 0])), 50, "p256"),
        // ---- its extensions (RFC 5246 7.4.1.4, RFC 7627 5.2, RFC 5746 3.4, RFC 8422 5.2, RFC 5077 3.2)
        ("no extensions block", s => s.NoExtensions = true, 40, "p256"),
        ("no extended_master_secret", s => s.ExtendedMasterSecret = false, 40, "p256"),
        ("extended_master_secret with data", s => { s.ExtendedMasterSecret = false; s.Extra.Add((23, [0])); }, 50, "p256"),
        ("no renegotiation_info", s => s.RenegotiationInfo = null, 40, "p256"),
        ("renegotiation_info naming a connection", s => s.RenegotiationInfo = [12, .. new byte[12]], 40, "p256"),
        ("renegotiation_info of no octets", s => s.RenegotiationInfo = [], 50, "p256"),
        ("renegotiation_info whose length lies", s => s.RenegotiationInfo = [2, 0], 50, "p256"),
        ("ec_point_formats without uncompressed", s => s.PointFormats = [1, 1], 47, "p256"),
        ("ec_point_formats listing nothing", s => s.PointFormats = [0], 50, "p256"),
        ("ec_point_formats of no octets", s => s.PointFormats = [], 50, "p256"),
        ("ec_point_formats whose length lies", s => s.PointFormats = [2, 0], 50, "p256"),
        ("session_ticket with data", s => s.Extra.Add((35, [1])), 50, "p256"),
        ("status_request never asked for", s => s.StatusRequest = true, 110, "p256"),
        ("signed_certificate_timestamp never asked for", s => s.Scts = [0, 3, 0, 1, 0xAA], 110, "p256"),
        ("server_name never sent", s => s.ServerNameAck = true, 110, "p256"),
        ("a protocol never offered", s => s.Alpn = "h2", 110, "p256"),
        ("max_fragment_length", s => s.Extra.Add((1, [4])), 110, "p256"),
        ("encrypt_then_mac", s => s.Extra.Add((22, [])), 110, "p256"),
        ("heartbeat", s => s.Extra.Add((15, [1])), 110, "p256"),
        ("an unknown extension", s => s.Extra.Add((0x1234, [])), 110, "p256"),
        ("key_share in a TLS 1.2 hello", s => s.Extra.Add((51, [0, 0x1D, 0, 1, 1])), 47, "p256"),
        ("supported_versions naming TLS 1.2", s => s.Extra.Add((43, [3, 3])), 47, "p256"),
        ("extended_master_secret twice", s => s.Extra.Add((23, [])), 47, "p256"),
        ("record_size_limit 63", s => s.RecordSizeLimit = 63, 47, "p256"),
        ("record_size_limit of three octets", s => s.Extra.Add((28, [0x40, 0, 0])), 50, "p256"),
        ("server_name with data", s => s.Extra.Add((0, [0, 0])), 50, "p256"),
        // ---- the Certificate (RFC 5246 7.4.2; RFC 8422 2)
        ("an empty certificate_list", s => s.Chain = [], 50, "p256"),
        ("a certificate of no octets", s => s.Chain = [[]], 50, "p256"),
        ("a Certificate cut short", s => s.Edit = On(11, m => Body(m, m[4..^1])), 50, "p256"),
        ("a Certificate with an octet past its list", s => s.Edit = On(11, m => Body(m, [.. m[4..], 0])), 50, "p256"),
        ("a Certificate of two octets", s => s.Edit = On(11, m => Body(m, [0, 0])), 50, "p256"),
        // (the entries filling the body all the same: only the list's own length field is wrong)
        ("a Certificate whose list length says an octet less", s => s.Edit = On(11, m => Body(m, [.. TlsTestClient.U24(m.Length - 8), .. m[7..]])), 50, "p256"),
        ("a Certificate whose list length says an octet more", s => s.Edit = On(11, m => Body(m, [.. TlsTestClient.U24(m.Length - 6), .. m[7..]])), 50, "p256"),
        ("a Certificate with an empty entry after the chain", s => s.Edit = On(11, m => Body(m, [.. TlsTestClient.U24(m.Length - 4), .. m[7..], 0, 0, 0])), 50, "p256"),
        ("a cert_data that is no certificate", s => s.Chain = [[0x30, 0x03, 0x02, 0x01, 0x01]], 42, "p256"),
        ("a certificate running past its list", s => s.Edit = On(11, m => Body(m, [0, 0, 5, 0, 0, 9, 1, 2])), 50, "p256"),
        ("a certificate's length cut by its list", s => s.Edit = On(11, m => Body(m, [0, 0, 2, 0, 0])), 50, "p256"),
        // the chain's TLS 1.3 form (two octets more an entry) outgrowing the peer-chain span (max_message): the leaf and
        // 3,000 entries of one octet - a message of 12,000 octets, a form of 18,000
        ("a Certificate whose TLS 1.3 form outgrows the span", s => s.Chain = [s.Chain[0], .. Enumerable.Repeat(new byte[] { 0x30 }, 3000)], 47, "p256"),
        ("a leaf with an X25519 key", s => s.Chain = [TlsClientRulesTests.X25519Leaf()], 43, "p256"),
        ("an RSA certificate under an ECDHE_ECDSA suite", s => s.Suite = 0xC02B, 43, "rsa2048"),
        ("a P-256 certificate under an ECDHE_RSA suite", s => s.Suite = 0xC02F, 43, "p256"),
        ("an Ed25519 certificate under an ECDHE_RSA suite", s => s.Suite = 0xCCA8, 43, "ed25519"),
        // ---- the ServerKeyExchange (RFC 8422 5.4, 5.10; RFC 5246 7.4.3; RFC 9155 4)
        ("explicit_prime parameters", s => s.CurveType = 1, 47, "p256"),
        ("explicit_char2 parameters", s => s.CurveType = 2, 47, "p256"),
        ("an FFDHE group", s => { s.NamedGroup = 0x0100; s.EditPoint = p => p[..32]; }, 47, "p256"),
        ("a group never offered (secp224r1)", s => s.NamedGroup = 21, 47, "p256"),
        ("a hybrid group (X25519MLKEM768)", s => s.NamedGroup = TlsEngine.X25519MlKem768, 47, "p256"),
        ("a brainpool group (brainpoolP256r1, 26)", s => s.NamedGroup = 26, 47, "p256"),
        ("an x25519 point named secp256r1", s => s.NamedGroup = TlsEngine.Secp256r1, 47, "p256"),
        ("an X25519 point of 31 octets", s => s.EditPoint = p => p[..31], 47, "p256"),
        ("an X25519 point of zeros", s => s.EditPoint = _ => new byte[32], 47, "p256"),
        ("a P-256 point off the curve", s => { s.Group = TlsEngine.Secp256r1; s.EditPoint = p => { p[^1] ^= 1; return p; }; }, 47, "p256"),
        ("a P-256 point compressed", s => { s.Group = TlsEngine.Secp256r1; s.EditPoint = p => [2, .. p[1..33]]; }, 47, "p256"),
        ("a P-384 point of P-256's length", s => { s.Group = TlsEngine.Secp384r1; s.EditPoint = p => p[..65]; }, 47, "p256"),
        ("ecdsa_sha1", s => s.Signer = (0x0203, s.Signer.Sign), 47, "p256"),
        ("rsa_pkcs1_sha1", s => s.Signer = (0x0201, s.Signer.Sign), 47, "rsa2048"),
        ("rsa_pkcs1_md5", s => s.Signer = (0x0101, s.Signer.Sign), 47, "rsa2048"),
        ("an unknown scheme (0x0817)", s => s.Signer = (0x0817, s.Signer.Sign), 47, "p256"),
        ("Ed25519's scheme over a P-256 key", s => s.Signer = (0x0807, s.Signer.Sign), 47, "p256"),
        ("rsa_pss_pss over an rsaEncryption key", s => s.Signer = (0x0809, s.Signer.Sign), 47, "rsa2048"),
        ("ECDSA over an RSA key", s => s.Signer = (0x0403, s.Signer.Sign), 47, "rsa2048"),
        // (RFC 9963's code for PKCS#1 v1.5 under SHA-256, a TLS 1.3 client's CertificateVerify's alone: a signature that
        // would verify as such, refused because our hello did not offer the code)
        ("rsa_pkcs1_sha256_legacy", s => s.Signer = (0x0420, Tls12TestServer.SignerFor("rsa2048", 0x0401).Sign), 47, "rsa2048"),
        ("a signature that does not verify", s => s.BreakSignature = true, 51, "p256"),
        ("an RSA signature that does not verify", s => s.BreakSignature = true, 51, "rsa2048"),
        ("an Ed448 signature that does not verify", s => s.BreakSignature = true, 51, "ed448"),
        ("a ServerKeyExchange cut short", s => s.Edit = On(12, m => Body(m, m[4..^1])), 50, "p256"),
        ("a ServerKeyExchange with an octet past its signature", s => s.Edit = On(12, m => Body(m, [.. m[4..], 0])), 50, "p256"),
        ("a ServerKeyExchange of four octets", s => s.Edit = On(12, m => Body(m, [3, 0, 0x1D, 0])), 50, "p256"),
        ("a ServerKeyExchange ending at its point", s => s.Edit = On(12, m => Body(m, m[4..(8 + m[7])])), 50, "p256"),
        // ---- the messages' order (RFC 5246 7.3, 7.4)
        ("no Certificate", s => s.Edit = On(11, _ => null), 10, "p256"),
        ("no ServerKeyExchange", s => s.Edit = On(12, _ => null), 10, "p256"),
        ("a CertificateStatus never announced", s => s.Staple = [0x30, 0x03, 0x0A, 0x01, 0x00], 10, "p256"),
        ("the ServerKeyExchange before the Certificate", s => s.Edit = m => m[0] switch
        {
            11 => null,
            12 => [.. m, .. TlsTestClient.Message(11, [.. TlsTestClient.U24(s.Chain[0].Length + 3), .. TlsTestClient.U24(s.Chain[0].Length), .. s.Chain[0]])],
            _ => m,
        }, 10, "p256"),
        ("a second ServerHello", s => s.Edit = On(2, m => [.. m, .. m]), 10, "p256"),
        ("a second CertificateRequest", s => { s.Request = ([64], [0x0403], []); s.Edit = On(13, m => [.. m, .. m]); }, 10, "p256"),
        ("a CertificateRequest without types", s => s.Request = ([], [0x0403], []), 50, "p256"),
        ("an empty CertificateRequest", s => { s.Request = ([64], [0x0403], []); s.Edit = On(13, m => Body(m, [])); }, 50, "p256"),
        ("a CertificateRequest cut before its schemes", s => { s.Request = ([64], [0x0403], []); s.Edit = On(13, m => Body(m, [1, 64])); }, 50, "p256"),
        ("a CertificateRequest cut before its authorities", s => { s.Request = ([64], [0x0403], []); s.Edit = On(13, m => Body(m, [1, 64, 0, 2, 4, 3])); }, 50, "p256"),
        ("a CertificateRequest without schemes", s => s.Request = ([64], [], []), 50, "p256"),
        ("a CertificateRequest with an odd schemes' length", s => { s.Request = ([64], [0x0403], []); s.Edit = On(13, m => Body(m, [1, 64, 0, 3, 4, 3, 1, 0, 0])); }, 50, "p256"),
        ("a CertificateRequest whose authorities run past it", s => { s.Request = ([64], [0x0403], []); s.Edit = On(13, m => Body(m, [1, 64, 0, 2, 4, 3, 0, 9, 1])); }, 50, "p256"),
        ("a CertificateRequest with an octet past its authorities", s => { s.Request = ([64], [0x0403], []); s.Edit = On(13, m => Body(m, [.. m[4..], 0])); }, 50, "p256"),
        ("a ServerHelloDone with a body", s => s.Edit = On(14, m => Body(m, [0])), 50, "p256"),
        ("a ClientHello from the server", s => s.Edit = On(14, m => [.. TlsTestClient.Message(1, [3, 3]), .. m]), 10, "p256"),
        ("a ChangeCipherSpec after the ServerHello", s => s.ChangeCipherSpecAfter = 2, 10, "p256"),
        ("a ChangeCipherSpec after the ServerKeyExchange", s => s.ChangeCipherSpecAfter = 12, 10, "p256"),
        // ---- the end (RFC 5077 3.3; RFC 5246 7.4.9, 7.1)
        ("a NewSessionTicket never announced", s => { s.SessionTicket = true; s.Omit.Add(35); }, 10, "p256"),
        ("no NewSessionTicket though announced", s => { s.SessionTicket = true; s.OmitTicketMessage = true; }, 10, "p256"),
        ("a NewSessionTicket cut short", s => { s.SessionTicket = true; s.Edit = On(4, m => Body(m, [0, 0, 0, 1, 0])); }, 50, "p256"),
        ("a NewSessionTicket whose ticket's length lies", s => { s.SessionTicket = true; s.Edit = On(4, m => Body(m, [0, 0, 0, 1, 0, 9, 1])); }, 50, "p256"),
        ("a Finished that does not verify", s => s.WrongFinished = true, 51, "p256"),
        ("a Finished wrong in its last octet", s => { s.WrongFinished = true; s.WrongOctet = 11; }, 51, "p256"),
        // sealed under the server's key, before its Finished: a type no TLS version defines past application data,
        // one below the handshake types (each refused at its first octet, under keys as before them: RFC 5246 6), a
        // handshake record of no octets (6.2.1)
        ("a sealed record of type 24", s => s.BeforeFinished.Add((24, [20, 0, 0, 12])), 10, "p256"),
        ("a sealed record of type 19", s => s.BeforeFinished.Add((19, [1])), 10, "p256"),
        ("an empty sealed handshake record", s => s.BeforeFinished.Add((22, [])), 10, "p256"),
        ("a Finished of 11 octets", s => s.Edit = On(20, m => Body(m, m[4..^1])), 50, "p256"),
        ("a Finished of 13 octets", s => s.Edit = On(20, m => Body(m, [.. m[4..], 0])), 50, "p256"),
        ("no Finished", s => s.Edit = On(20, _ => [.. TlsTestClient.Message(24, [0])]), 10, "p256"),
        ("application data before the server's Finished", s => s.BeforeFinished.Add((23, [1, 2, 3])), 10, "p256"),
        ("a second ChangeCipherSpec", s => s.BeforeFinished.Add((20, [1])), 10, "p256"),
    ];

    /// <summary>The rules' names, the theory's data (each looked up in <see cref="Rules"/>).</summary>
    /// <returns>The names.</returns>
    public static TheoryData<string> Refusals() => [.. Rules.Select(r => r.Name)];

    /// <summary>
    /// Each rule broken gets its alert: the client fails with it (progress -1, every later call the same) and sends it
    /// fatal to the server - in the clear before our ChangeCipherSpec, sealed under our key after it (the script opens
    /// it either way).
    /// </summary>
    /// <param name="name">The rule (its knob and alert in <see cref="Rules"/>).</param>
    [Theory]
    [MemberData(nameof(Refusals))]
    [Requirement("RFC5246-7.4.1.4-p8#2", "RFC9846-4.2.3-13#1", "RFC9846-4.2.3-13#3", "RFC7627-5.2-p6", "RFC5746-3.4-p3",
        "RFC5746-3.4-p5#1", "RFC5746-3.4-p5#2", "RFC5746-4.1-p2", "RFC9325-3.5-4#2", "RFC8422-5.2-p11", "RFC9155-4-1#2",
        "RFC5288-4-p1#4", "RFC5246-E.1-p4", "RFC9846-E.5-4", "RFC9325-3.1.3-1", "RFC5246-7.4.1.4-p10#2",
        "RFC5246-7.4.3-p19#1", "RFC5246-7.4.3-p20#1", "RFC5246-7.4.9-p4", "RFC5246-7.4-p4#1", "RFC8422-5.3-p6#2", "RFC5246-7.4.2-p14",
        "RFC9846-4.2.3-4.8.1", "RFC5246-7.2.2-p2#1", "RFC8449-4-p10#2",
        // (M3 step 9d) the handshake aborted where the server withholds what our hello asked for (the extended master
        // secret, renegotiation_info's answer), 7.4.1.4's rules held for every extension beside renegotiation_info, the
        // server's parameters checked before our flight, and every refusal's alert fatal
        "RFC5246-7.4.1.2-p23#1", "RFC5746-3.6-p8", "RFC5246-7.4.5-p5", "RFC5246-7.2.2-p2#3")]
    public void RefusesWhatAServerMayNotSend(string name)
    {
        Platform.RequireLinuxX64();
        (_, Action<Tls12TestServer> knob, uint alert, string kind) = Rules.Single(r => r.Name == name);
        using Outcome run = Run(knob, kind);
        Assert.True(run.Alert == alert, $"{name}: alert {run.Alert}, expected {alert}");
        Assert.Null(Tls12ClientTests.Connected(run.Answers));
        Assert.Equal(-1, run.Client.Progress());
        Assert.Contains(((byte)2, (byte)alert), run.Server.Alerts);
        TlsServerHarness.Received again = run.Client.Receive(TlsTestClient.Plain(22, TlsTestClient.Message(2, [3, 3])));
        Assert.True(again.Answer == -1 && again.Event.Alert == alert, $"{name}: a later call answered {again.Answer}, alert {again.Event.Alert}");
    }

    /// <summary>
    /// What our own configuration did not offer for TLS 1.2: a twin of a TLS 1.3 suite we do not configure (only
    /// TLS_AES_128_GCM_SHA256's twins were offered), a group we do not list (x25519 alone), a protocol we did not list
    /// and an answer naming two (RFC 7301 3.1: exactly one, of ours; RFC 9325 3.8) - each refused.
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.1-p7#3", "RFC9325-3.8-4", "RFC5246-7.4.1.3-p8")]
    public unsafe void RefusesWhatOurConfigurationDidNotOffer()
    {
        Platform.RequireLinuxX64();
        using (Outcome run = Run(s => s.Suite = 0xC02C, client: Tls12ClientTests.Client(suites: [0x1301])))
        {
            Assert.Equal(47u, run.Alert);
        }

        using (Outcome run = Run(s => s.Group = TlsEngine.Secp256r1, client: Tls12ClientTests.Client(groups: [TlsEngine.X25519])))
        {
            Assert.Equal(47u, run.Alert);
        }

        using var list = new NativeOctets([2, (byte)'h', (byte)'2']);
        ClientConfigSetter protocols = c =>
        {
            c->Alpn = list.Pointer;
            c->AlpnLength = (uint)list.Length;
        };
        using (Outcome run = Run(s => s.Alpn = "http/1.1", client: Tls12ClientTests.Client(configure: protocols)))
        {
            Assert.Equal(47u, run.Alert);
        }

        using (Outcome run = Run(s => s.Extra.Add((16, [0, 6, 2, (byte)'h', (byte)'2', 2, (byte)'h', (byte)'3'])), client: Tls12ClientTests.Client(configure: protocols)))
        {
            Assert.Equal(50u, run.Alert);
        }
    }

    /// <summary>
    /// A TLS 1.2 session's resumption broken: the server echoing our session id under another suite than the
    /// session's (illegal_parameter: not the session we offered), resuming without extended_master_secret (RFC 7627
    /// 5.3: the session used it - handshake_failure), a Finished that does not verify (in its first octet or its
    /// last), a Certificate where its ticket or ChangeCipherSpec should come (unexpected_message).
    /// </summary>
    [Fact]
    [Requirement("RFC7627-5.3-p11", "RFC5246-7.4.9-p4", "RFC7627-5.4-p4#2")]
    public void RefusesABrokenResumption()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session;
        byte[] master;
        using (TlsClientHarness first = Tls12ClientTests.Client(configure: world.ClientSettings()))
        using (var server = new Tls12TestServer("p256") { SessionTicket = true })
        {
            Tls12ClientTests.Complete(first, server);
            session = first.Sessions[0];
            master = server.Master;
        }

        (Action<Tls12TestServer> Knob, uint Alert)[] cases =
        [
            (s => s.Suite = 0xC02C, 47),
            (s => s.ExtendedMasterSecret = false, 40),
            (s => s.WrongFinished = true, 51),
            (s => { s.WrongFinished = true; s.WrongOctet = 11; }, 51),
            (s => { s.SessionTicket = true; s.Edit = On(4, m => TlsTestClient.Message(11, [0, 0, 0])); }, 10),
        ];
        foreach ((Action<Tls12TestServer> knob, uint alert) in cases)
        {
            using TlsClientHarness client = Tls12ClientTests.Client(configure: world.ClientSettings(), session: session);
            using var server = new Tls12TestServer("p256");
            knob(server);
            server.Take(client.TakeOutput());
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Abbreviated(master));
            Assert.Equal(alert, Tls12ClientTests.Alert(answers));
            server.Take(client.TakeOutput());
            Assert.Contains(((byte)2, (byte)alert), server.Alerts);
        }
    }

    /// <summary>
    /// Our own server, its TLS 1.3 taken out of our hello by an attacker in the middle (supported_versions stripped):
    /// it answers TLS 1.2 with RFC 9846 4.2.3's DOWNGRD\x01 at its random's end, and our client - which offered TLS
    /// 1.3 - catches the downgrade: illegal_parameter, which the server sees.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.2.3-13#1", "RFC9846-4.2.3-13#3", "RFC9846-4.2.3-8")]
    public void CatchesADowngradeOfItsOwnServer()
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Tls12ServerTests.Server("p256");
        using TlsClientHarness client = Tls12ClientTests.Client();
        byte[] hello = StripExtension(client.TakeOutput(), 43);
        TlsServerHarness.Received taken = server.Receive(hello);
        Assert.True(taken.Answer > 0, $"the server refused the stripped hello: alert {taken.Event.Alert}");
        Assert.Equal(0x0303, server.Version());
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.TakeOutput());
        Assert.Equal(47u, Tls12ClientTests.Alert(answers));
        TlsServerHarness.Received seen = server.Receive(client.TakeOutput());
        Assert.True(seen.Event.Kind == TlsEngine.EventFailed && seen.Event.Alert == 47 && (seen.Event.Flags & TlsEngine.EventPeer) != 0,
            $"the server saw {seen.Event.Kind}, alert {seen.Event.Alert}, flags {seen.Event.Flags}");
    }

    /// <summary>A ClientHello record with one extension taken out (the extensions block's, the message's and the
    /// record's lengths set again).</summary>
    /// <param name="record">The hello's record.</param>
    /// <param name="type">The extension's type.</param>
    /// <returns>The record.</returns>
    private static byte[] StripExtension(byte[] record, ushort type)
    {
        byte[] message = record[5..];
        int at = 4 + 2 + 32;
        at += 1 + message[at];
        at += 2 + BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at));
        at += 1 + message[at];
        int blockAt = at;
        var kept = new List<byte>();
        for (at += 2; at < message.Length;)
        {
            int length = BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at + 2));
            if (BinaryPrimitives.ReadUInt16BigEndian(message.AsSpan(at)) != type)
            {
                kept.AddRange(message[at..(at + 4 + length)]);
            }

            at += 4 + length;
        }

        byte[] body = [.. message[4..blockAt], .. TlsTestClient.V16([.. kept])];
        byte[] stripped = TlsTestClient.Message(1, body);
        return [record[0], record[1], record[2], (byte)(stripped.Length >> 8), (byte)stripped.Length, .. stripped];
    }

    /// <summary>
    /// A hello that offered 0-RTT (a TLS 1.3 session allowing it, HTTPASM_TLS_RESUME_EARLY_DATA) answered in TLS 1.2:
    /// the connection fails protocol_version (RFC 9846 E.3: "A client that attempts to send 0-RTT data MUST fail a
    /// connection if it receives a ServerHello with TLS 1.2 or older") - its early data may already be out.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-E.3-2#1")]
    public void FailsTls12AfterOffering0Rtt()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        TlsInteropTests.Credential p256 = TlsClientTests.Credential("p256");
        byte[] session;
        using (var server = new TlsServerHarness(p256.Key, [p256.Certificate], configure: world.ServerSettings(maxEarlyData: 16384)))
        using (TlsClientHarness first = Tls12ClientTests.Client(configure: world.ClientSettings()))
        {
            TlsPump.Seen seen = TlsPump.Run(first, server);
            Assert.True(seen.ClientConnected is not null, $"alerts {seen.ClientAlert}/{seen.ServerAlert}");
            session = first.Sessions[0];
        }

        using var client = new TlsClientHarness(configure: world.ClientSettings(), session: session, resumeFlags: TlsEngine.ResumeEarlyData);
        Assert.Equal(0, client.InitAnswer);
        byte[] output = client.TakeOutput();
        int helloLength = 5 + (output[3] << 8 | output[4]);
        Assert.Equal(20, output[helloLength]);                              // (0-RTT offered: change_cipher_spec after it)
        using var tls12 = new Tls12TestServer("p256");
        tls12.Take(output[..helloLength]);
        Assert.NotNull(tls12.ClientExtension(42));                          // early_data
        List<TlsServerHarness.Received> answers = client.ReceiveAll(tls12.Flight());
        Assert.Equal(70u, Tls12ClientTests.Alert(answers));
    }

    /// <summary>
    /// ECH offered keeps a hello TLS 1.3's (RFC 9849 7.1: an ECH handshake is TLS 1.3's): no TLS 1.2 suite or
    /// extension in it, a TLS 1.2 answer refused protocol_version, and a TLS 1.2 session never offered beside ECH -
    /// client_init refuses it (-2: RFC 9849 6.1's MUST NOT offer to resume a TLS 1.2 or older session).
    /// </summary>
    [Fact]
    [Requirement("RFC9849-6.1-3.2.1", "RFC9849-6.1-3.1.1")]
    public void SpeaksTls13AloneOfferingEch()
    {
        Platform.RequireLinuxX64();
        byte[] list = EchReference.List([EchKey.Make().Config]);
        using (var client = new TlsClientHarness(flags: TlsEngine.ClientEch, serverName: "secret.example", echConfigs: list))
        {
            Assert.Equal(0, client.InitAnswer);
            using var server = new Tls12TestServer("p256");
            server.Take(client.TakeOutput());
            Assert.DoesNotContain(server.ClientSuites, s => s >> 8 is 0xC0 or 0xCC);
            Assert.Equal([2, 3, 4], server.ClientExtension(43));
            Assert.Null(server.ClientExtension(23));
            Assert.Null(server.ClientExtension(0xFF01));
            Assert.Equal(70u, Tls12ClientTests.Alert(client.ReceiveAll(server.Flight())));
        }

        // the session got under the very name the ECH client sends, so ECH alone is what refuses it: under another
        // name the server_name check after it would refuse the session too, and hide a missing ECH check
        using var world = new TlsTickets();
        byte[] session;
        using (TlsClientHarness first = Tls12ClientTests.Client(configure: world.ClientSettings(), serverName: "secret.example"))
        using (var server = new Tls12TestServer("p256") { SessionTicket = true })
        {
            Tls12ClientTests.Complete(first, server);
            session = first.Sessions[0];
        }

        using (var offered = new TlsClientHarness(serverName: "secret.example", session: session, configure: world.ClientSettings()))
        {
            Assert.Equal(0, offered.InitAnswer);                                 // without ECH: offered
        }

        using var refused = new TlsClientHarness(flags: TlsEngine.ClientEch, serverName: "secret.example", echConfigs: list, session: session,
            configure: world.ClientSettings());
        Assert.Equal(-2, refused.InitAnswer);
    }

    /// <summary>
    /// (M3 step 9d) An ECDSA leaf on a curve our hello did not list is refused illegal_parameter (RFC 8422 2.1, 5.3: the
    /// server's key must be on a curve the client supports, which TLS 1.2 says by supported_groups alone - its schemes
    /// bind no curve), on the record that completes the ServerKeyExchange, whose check reads the leaf: each NIST curve's
    /// leaf against a list of the other groups (X25519 shared, so the key exchange itself could proceed). Listing the
    /// leaf's curve too - anywhere in the list - it connects, on each curve.
    /// </summary>
    [Fact]
    [Requirement("RFC8422-5.3-p11#1")]
    public void RefusesALeafOnACurveItDidNotList()
    {
        Platform.RequireLinuxX64();
        foreach ((string kind, ushort[] groups) in new (string, ushort[])[]
        {
            ("p256", [TlsEngine.X25519, TlsEngine.Secp384r1]),
            ("p384", [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp521r1]),
            ("p521", [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1]),
        })
        {
            using TlsClientHarness client = Tls12ClientTests.Client(groups: groups);
            using var server = new Tls12TestServer(kind) { RecordSize = 1 };
            server.Take(client.TakeOutput());
            byte[] flight = server.Flight();
            List<TlsServerHarness.Received> answers = client.ReceiveAll(flight);
            Assert.True(Tls12ClientTests.Alert(answers) == 47u, $"{kind}: alert {Tls12ClientTests.Alert(answers)}");
            Assert.Equal(MessageEnds(flight)[2], answers.Count);            // ServerHello, Certificate, ServerKeyExchange
        }

        // (the leaf's curve listed: first, in the middle, last; and a leaf that holds no curve - RSA, RSASSA-PSS,
        // EdDSA - asks none of our list: X25519 alone, no NIST curve, connects)
        foreach ((string kind, ushort[] groups) in new (string, ushort[])[]
        {
            ("p256", [TlsEngine.X25519, TlsEngine.Secp384r1, TlsEngine.Secp256r1]),
            ("p384", [TlsEngine.Secp384r1, TlsEngine.X25519]),
            ("p521", [TlsEngine.X25519, TlsEngine.Secp521r1, TlsEngine.Secp256r1]),
            ("rsa2048", [TlsEngine.X25519]),
            ("rsa-pss", [TlsEngine.X25519]),
            ("ed25519", [TlsEngine.X25519]),
            ("ed448", [TlsEngine.X25519]),
        })
        {
            using TlsClientHarness client = Tls12ClientTests.Client(groups: groups);
            using var server = new Tls12TestServer(kind);
            Tls12ClientTests.Complete(client, server);
        }
    }

    /// <summary>
    /// (M3 step 9d) The ServerHelloDone ends the server's flight and the server's Finished its handshake, so each ends its
    /// record: handshake octets after either there are refused unexpected_message (as BoringSSL's EXCESS_HANDSHAKE_DATA) -
    /// a NewSessionTicket's header begun after the ServerHelloDone, a HelloRequest packed after the Finished.
    /// </summary>
    [Fact]
    public void RefusesHandshakeDataPastTheServersFlight()
    {
        Platform.RequireLinuxX64();
        using (TlsClientHarness client = Tls12ClientTests.Client())
        using (var server = new Tls12TestServer("p256") { Edit = m => m[0] == 14 ? [.. m, 4, 0, 0] : m })
        {
            server.Take(client.TakeOutput());
            Assert.Equal(10u, Tls12ClientTests.Alert(client.ReceiveAll(server.Flight())));
        }

        using (TlsClientHarness client = Tls12ClientTests.Client())
        using (var server = new Tls12TestServer("p256"))
        {
            server.Take(client.TakeOutput());
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Flight());
            Assert.True(answers.All(a => a.Answer > 0), $"the flight: alert {Tls12ClientTests.Alert(answers)}");
            server.Take(client.TakeOutput());
            server.Edit = m => m[0] == 20 ? [.. m, 0, 0, 0, 0] : m;         // a HelloRequest in the Finished's record
            Assert.Equal(10u, Tls12ClientTests.Alert(client.ReceiveAll(server.Finish())));
        }
    }

    /// <summary>
    /// An extension our hello did not send is refused at the ServerHello itself (RFC 5246 7.4.1.4: unsupported_extension),
    /// not later: signed_certificate_timestamp, when our configuration judges no SCTs (no CT logs: our hello asked for
    /// none), with the flight in records of one octet each - the hello fails on the record that completes the
    /// ServerHello, never on the Certificate's (where the list would have joined the leaf's entry and met the entry's own
    /// refusal of an SCT list nobody asked for).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.1.4-p8#2")]
    public void RefusesAnSctListItDidNotAskForAtTheHello()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Tls12ClientTests.Client();
        using var server = new Tls12TestServer("p256") { Scts = [0, 4, 0, 2, 0xAB, 0xCD], RecordSize = 1 };
        server.Take(client.TakeOutput());
        byte[] flight = server.Flight();
        List<TlsServerHarness.Received> answers = client.ReceiveAll(flight);
        Assert.Equal(110u, Tls12ClientTests.Alert(answers));
        Assert.Equal(MessageEnds(flight)[0], answers.Count);               // (the failure answered the hello's last record)
    }

    /// <summary>
    /// A ServerKeyExchange's point of another length than its group's is refused at the ServerKeyExchange itself (RFC
    /// 8422 5.4: illegal_parameter), with the flight in records of one octet each - on the record that completes it,
    /// never later at the ServerHelloDone, where the exchange with the point would refuse it as the group's own check.
    /// </summary>
    [Fact]
    public void RefusesAPointOfAnotherLengthAtTheKeyExchange()
    {
        Platform.RequireLinuxX64();
        using TlsClientHarness client = Tls12ClientTests.Client();
        using var server = new Tls12TestServer("p256") { EditPoint = p => p[..31], RecordSize = 1 };
        server.Take(client.TakeOutput());
        byte[] flight = server.Flight();
        List<TlsServerHarness.Received> answers = client.ReceiveAll(flight);
        Assert.Equal(47u, Tls12ClientTests.Alert(answers));
        Assert.Equal(MessageEnds(flight)[2], answers.Count);               // ServerHello, Certificate, ServerKeyExchange
    }

    /// <summary>
    /// Where each handshake message of a flight packed in records of one content octet each (the script's
    /// <see cref="Tls12TestServer.RecordSize"/> of 1, plaintext: 6 octets a record) ends: the count of records up to and
    /// including its last octet - the receive answers a client gives up to a refusal on that message.
    /// </summary>
    /// <param name="flight">The records.</param>
    /// <returns>Each message's end, in records, in order.</returns>
    /// <remarks>Footgun: only for a plaintext flight of one-octet records - a record of another size, or a sealed one,
    /// shifts every end after it (TlsCtTests' TLS 1.2 framing test shares it).</remarks>
    internal static List<int> MessageEnds(byte[] flight)
    {
        byte[] content = [.. Enumerable.Range(0, flight.Length / 6).Select(i => flight[(i * 6) + 5])];
        var ends = new List<int>();
        for (int at = 0; at + 4 <= content.Length; at += 4 + (content[at + 1] << 16 | content[at + 2] << 8 | content[at + 3]))
        {
            ends.Add(at + 4 + (content[at + 1] << 16 | content[at + 2] << 8 | content[at + 3]));
        }

        return ends;
    }

    /// <summary>
    /// HelloRequest is TLS 1.2's message alone (RFC 5246 7.4.1.1; TLS 1.3 has no type 0): before the ServerHello a
    /// client that offered TLS 1.2 ignores it (<see cref="Tls12ClientTests.IgnoresOrRefusesHelloRequests"/>), but one
    /// speaking TLS 1.3 alone - its configuration's HTTPASM_TLS_TLS13_ONLY, or a HelloRetryRequest that settled TLS 1.3
    /// (RFC 9846 4.1.4) - answers it unexpected_message, as any message out of TLS 1.3's order (4-3).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4-3#2")]
    public void RefusesAHelloRequestSpeakingTls13()
    {
        Platform.RequireLinuxX64();
        byte[] helloRequest = TlsTestClient.Plain(22, TlsTestClient.Message(0, []));
        using (TlsClientHarness alone = Tls12ClientTests.Client(flags: TlsEngine.Tls13Only))
        {
            alone.TakeOutput();
            TlsServerHarness.Received r = alone.Receive(helloRequest);
            Assert.True(r.Answer == -1 && r.Event.Alert == 10, $"TLS 1.3 alone: answer {r.Answer}, alert {r.Event.Alert}");
        }

        // a retry for secp256r1 (offered, not shared): the second hello goes, then the HelloRequest instead of the
        // ServerHello
        using var server = new TlsTestServer { Retry = true, RetryGroup = TlsEngine.Secp256r1 };
        using var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1);
        Assert.Equal(0, client.InitAnswer);
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
        Assert.True(answers.All(a => a.Answer > 0), $"the retry: alert {Tls12ClientTests.Alert(answers)}");
        Assert.NotEmpty(client.TakeOutput());                               // (the second hello)
        TlsServerHarness.Received after = client.Receive(helloRequest);
        Assert.True(after.Answer == -1 && after.Event.Alert == 10, $"after a retry: answer {after.Answer}, alert {after.Event.Alert}");
    }

    /// <summary>
    /// (M3 step 9d) A warning-level alert is TLS 1.2's to take, and only while TLS 1.2 is possible: before the
    /// ServerHello a client that offered TLS 1.2 takes one (<see cref="Tls12ClientTests.TakesAWarningAlertBeforeTheServerHello"/>),
    /// but one speaking TLS 1.3 alone - its configuration's HTTPASM_TLS_TLS13_ONLY, a hello offering ECH (RFC 9849 6.1:
    /// no TLS 1.2 beside it), a HelloRetryRequest that settled TLS 1.3 (RFC 9846 4.1.4) - or a TLS 1.3 ServerHello taken
    /// holds every alert but close_notify and user_canceled an error alert whatever its level (RFC 9846 6): the
    /// connection fails on the peer's alert, answered by nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-6-4#2")]
    public void RefusesAWarningAlertSpeakingTls13()
    {
        Platform.RequireLinuxX64();
        byte[] warning = TlsTestClient.Plain(21, [1, 112]);                // warning (1), unrecognized_name (112)
        void Refused(TlsClientHarness client, string what)
        {
            TlsServerHarness.Received r = client.Receive(warning);
            Assert.True(r.Answer == -1 && r.Event.Alert == 112 && (r.Event.Flags & TlsEngine.EventPeer) != 0,
                $"{what}: answer {r.Answer}, alert {r.Event.Alert}, flags {r.Event.Flags}");
            Assert.Empty(client.TakeOutput());                              // (a peer's alert is answered by nothing)
        }

        using (TlsClientHarness alone = Tls12ClientTests.Client(flags: TlsEngine.Tls13Only))
        {
            alone.TakeOutput();
            Refused(alone, "TLS 1.3 alone");
        }

        using (var ech = new TlsClientHarness(flags: TlsEngine.ClientEch, serverName: "secret.example", echConfigs: EchReference.List([EchKey.Make().Config])))
        {
            Assert.Equal(0, ech.InitAnswer);
            ech.TakeOutput();
            Refused(ech, "ECH offered");
        }

        // a retry for secp256r1 (offered, not shared): the second hello goes, then the warning instead of the ServerHello
        using (var server = new TlsTestServer { Retry = true, RetryGroup = TlsEngine.Secp256r1 })
        using (var client = new TlsClientHarness(groups: [TlsEngine.X25519, TlsEngine.Secp256r1], shareCount: 1))
        {
            Assert.Equal(0, client.InitAnswer);
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            Assert.True(answers.All(a => a.Answer > 0), $"the retry: alert {Tls12ClientTests.Alert(answers)}");
            Assert.NotEmpty(client.TakeOutput());                           // (the second hello)
            Refused(client, "after a retry");
        }

        // a TLS 1.3 ServerHello taken (its record alone): the version settled, the warning after it is an error alert
        using (var server = new TlsTestServer())
        using (var client = new TlsClientHarness(groups: [TlsEngine.X25519], shareCount: 1))
        {
            Assert.Equal(0, client.InitAnswer);
            byte[] flight = server.Answer(client.TakeOutput());
            int serverHello = 5 + (flight[3] << 8 | flight[4]);
            Assert.Equal(22, flight[0]);
            TlsServerHarness.Received hello = client.Receive(flight[..serverHello]);
            Assert.True(hello.Answer > 0, $"the ServerHello: alert {hello.Event.Alert}");
            Refused(client, "after a TLS 1.3 ServerHello");
        }
    }

    /// <summary>
    /// The TLS 1.2 sessions client_init refuses to offer (-2, nothing written: no draw, nothing queued): under a
    /// configuration speaking TLS 1.3 alone (HTTPASM_TLS_TLS13_ONLY: no TLS 1.2 to resume in); a PSK that is not a
    /// master secret's 48 octets; a suite none of TLS 1.2's six (a TLS 1.3 suite under HTTPASM_TLS_TICKET_TLS12); a
    /// suite whose TLS 1.3 twin - the AEAD our configuration offers its TLS 1.2 suites by - the configuration no longer
    /// lists (RFC 5246 7.4.1.2: a hello resuming a session must offer its suite); no clock to judge its age by, or past
    /// its lifetime by the clock. Each of the six suites is offered under a configuration listing its twin alone.
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.1.2-p20")]
    public void RefusesATls12SessionItCannotOffer()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        byte[] session;
        using (TlsClientHarness first = Tls12ClientTests.Client(configure: world.ClientSettings()))
        using (var server = new Tls12TestServer("p256") { SessionTicket = true })
        {
            Tls12ClientTests.Complete(first, server);
            session = first.Sessions[0];
        }

        static byte[] Edit(byte[] s, Action<byte[]> edit)
        {
            byte[] copy = (byte[])s.Clone();
            edit(copy);
            return copy;
        }

        // (a refused session writes nothing: no draw, nothing queued)
        int Answer(byte[] offered, uint flags = 0, ushort[]? suites = null, bool clock = true)
        {
            using var client = new TlsClientHarness(configure: clock ? world.ClientSettings() : null, session: offered, flags: flags, suites: suites);
            if (client.InitAnswer == -2)
            {
                Assert.Equal(0, client.Queued);
                Assert.Empty(client.Random.Lengths);
            }

            return client.InitAnswer;
        }

        Assert.Equal(0, Answer(session));
        Assert.Equal(-2, Answer(session, flags: TlsEngine.Tls13Only));
        Assert.Equal(-2, Answer(Edit(session, s => s[TlsSession.PskLength] = 32)));
        Assert.Equal(-2, Answer(Edit(session, s => BinaryPrimitives.WriteUInt16LittleEndian(s.AsSpan(TlsSession.Suite), 0x1301))));
        (ushort Suite, ushort Twin, ushort Other)[] twins =
        [
            (0xC02B, 0x1301, 0x1302), (0xC02F, 0x1301, 0x1303), (0xC02C, 0x1302, 0x1301),
            (0xC030, 0x1302, 0x1303), (0xCCA9, 0x1303, 0x1301), (0xCCA8, 0x1303, 0x1302),
        ];
        foreach ((ushort suite, ushort twin, ushort other) in twins)
        {
            byte[] edited = Edit(session, s => BinaryPrimitives.WriteUInt16LittleEndian(s.AsSpan(TlsSession.Suite), suite));
            Assert.True(Answer(edited, suites: [twin]) == 0, $"0x{suite:X4} under its twin 0x{twin:X4} refused");
            Assert.True(Answer(edited, suites: [other]) == -2, $"0x{suite:X4} offered under 0x{other:X4} alone");
        }

        Assert.Equal(-2, Answer(session, clock: false));
        world.Client.Now = BitConverter.ToUInt64(session, TlsSession.Received) + (7200 * 1000) + 1;
        Assert.Equal(-2, Answer(session));
    }
}
