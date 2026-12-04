using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// The rules of the engine's TLS 1.2 server (tls/server12.asm, tls/server.asm's version choice; M3 step 9b), each from
/// both sides against <see cref="Tls12TestClient"/>: the version it takes (RFC 9846 4.2.1, RFC 8996), every hello it
/// refuses by its alert (compression, RFC 7507's fallback, RFC 5746's renegotiation_info, RFC 7627's extended master
/// secret, the suites, RFC 8422's groups and point formats, RFC 9155's schemes, RFC 7301's protocol), the choices it
/// makes in its own order and the extensions it answers with (renegotiation_info, ec_point_formats, server_name, ALPN,
/// record_size_limit, status_request and a CertificateStatus, signed_certificate_timestamp), the client's flight out of
/// turn and malformed (ChangeCipherSpec misuse, the ClientKeyExchange's point, Finished), renegotiation refused and
/// warnings taken, the key log's CLIENT_RANDOM line, and the TLS 1.3 calls a TLS 1.2 connection refuses.
/// </summary>
public sealed unsafe class Tls12ServerRulesTests
{
    /// <summary>The validation tests' PKI (a CA whose responses the stapling case needs).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>
    /// Every hello the server refuses, by its alert: (the client's shaping, the alert, the server key's kind, the
    /// server's flags). Keyed by what each case breaks.
    /// </summary>
    private static readonly Dictionary<string, (Action<Tls12TestClient> Shape, uint Alert, string Kind, uint Flags)> Refusals = new()
    {
        // the version (RFC 8996: nothing below TLS 1.2; RFC 9846 4.2.1)
        ["supported_versions naming TLS 1.1 alone"] = (c => c.Versions = [0x0302], 70, "p256", 0),
        ["supported_versions naming TLS 1.0 and 1.1"] = (c => c.Versions = [0x0302, 0x0301], 70, "p256", 0),
        ["a legacy_version of TLS 1.1 and no supported_versions"] = (c => c.LegacyVersion = 0x0302, 70, "p256", 0),
        ["a legacy_version of TLS 1.0 and no supported_versions"] = (c => c.LegacyVersion = 0x0301, 70, "p256", 0),
        // (M3 step 9d) SSL 3.0 (RFC 9325 3.1.1: never negotiated; RFC 7627 6.4: refused), by either field
        ["a legacy_version of SSL 3.0 and no supported_versions"] = (c => c.LegacyVersion = 0x0300, 70, "p256", 0),
        ["supported_versions naming SSL 3.0 alone"] = (c => c.Versions = [0x0300], 70, "p256", 0),
        ["TLS 1.2 to a configuration of TLS 1.3 alone"] = (_ => { }, 70, "p256", TlsEngine.Tls13Only),
        ["supported_versions naming TLS 1.2 to a configuration of TLS 1.3 alone"] = (c => c.Versions = [0x0303], 70, "p256", TlsEngine.Tls13Only),
        // the compression methods (RFC 5246 7.4.1.2: null among them)
        ["no null compression"] = (c => c.CompressionMethods = [1], 47, "p256", 0),
        // a fallback from the TLS 1.3 we speak (RFC 7507 3)
        ["TLS_FALLBACK_SCSV"] = (c => c.FallbackScsv = true, 86, "p256", 0),
        // renegotiation_info naming a connection (RFC 5746 3.6)
        ["renegotiation_info naming a connection"] = (c => c.RenegotiationInfo = [1, 2, 3], 40, "p256", 0),
        ["renegotiation_info of one octet not 0"] = (c => { c.RenegotiationInfo = null; c.Extra.Add((0xFF01, [5])); }, 40, "p256", 0),
        // (its length held to the one octet: an empty renegotiated_connection with an octet after it is no empty one)
        ["renegotiation_info of two octets, the first 0"] = (c => { c.RenegotiationInfo = null; c.Extra.Add((0xFF01, [0, 0])); }, 40, "p256", 0),
        // the extended master secret (RFC 7627 5.3 as RFC 9325 3.5 raises it; 5.1: its data empty)
        ["no extended_master_secret"] = (c => c.ExtendedMasterSecret = false, 40, "p256", 0),
        ["extended_master_secret with data"] = (c => { c.ExtendedMasterSecret = false; c.Extra.Add((23, [0])); }, 50, "p256", 0),
        // the suites (ECDHE with AEAD alone; the key's kind decides the signature's)
        ["no suite in common"] = (c => c.Suites = [0x009C, 0xC013, 0x002F], 40, "p256", 0),
        ["ECDHE_ECDSA's suites alone to an RSA key"] = (c => c.Suites = [0xC02B, 0xC02C, 0xCCA9], 40, "rsa2048", 0),
        ["ECDHE_RSA's suites alone to an EC key"] = (c => c.Suites = [0xC02F, 0xC030, 0xCCA8], 40, "p256", 0),
        ["ECDHE_RSA's suites alone to an EdDSA key"] = (c => c.Suites = [0xC02F, 0xC030, 0xCCA8], 40, "ed25519", 0),
        // (M3 step 9d) every family the documents forbid or advise against, offered alone to the key it would suit, none
        // chosen: the NULL ciphers and TLS_NULL_WITH_NULL_NULL (RFC 9325 4.1, RFC 5246 A.5), RC4 (4.1), export grade
        // (4.1: under 112 bits), DES and 3DES (under 128 bits), CBC (4.2: no encrypt_then_mac here), CCM (not built),
        // the RSA key exchange (RFC 10015 4), DHE (10015 3, RFC 9325 4.1), static DH and ECDH (10015 2), DSS, the
        // anonymous suites (RFC 5246 A.5), and TLS 1.3's own suites in a TLS 1.2 hello
        ["the NULL ciphers' suites alone"] = (c => c.Suites = [0x0000, 0x0001, 0x0002, 0x003B, 0xC006, 0xC010], 40, "p256", 0),
        ["RC4's suites alone"] = (c => c.Suites = [0x0004, 0x0005, 0xC007, 0xC011], 40, "p256", 0),
        ["export grade's suites alone"] = (c => c.Suites = [0x0003, 0x0006, 0x0008, 0x0014], 40, "rsa2048", 0),
        ["DES and 3DES's suites alone"] = (c => c.Suites = [0x0009, 0x000A, 0xC008, 0xC012], 40, "p256", 0),
        ["CBC's ECDHE suites alone"] = (c => c.Suites = [0xC009, 0xC00A, 0xC023, 0xC024, 0xC013, 0xC027], 40, "p256", 0),
        ["CCM's suites alone"] = (c => c.Suites = [0xC0AC, 0xC0AD, 0xC0AE, 0xC0AF], 40, "p256", 0),
        ["the RSA key exchange's suites alone"] = (c => c.Suites = [0x002F, 0x0035, 0x003C, 0x009C, 0x009D], 40, "rsa2048", 0),
        ["DHE's suites alone"] = (c => c.Suites = [0x0033, 0x009E, 0x009F, 0xCCAA], 40, "rsa2048", 0),
        ["static DH's suites alone"] = (c => c.Suites = [0x0031, 0x00A0, 0x00A1, 0x00A4], 40, "rsa2048", 0),
        // (RFC 10015 5.2's list: TLS_ECDH_ECDSA_* and TLS_ECDH_RSA_*, NULL, RC4, 3DES, CBC and GCM among them)
        ["static ECDH's suites alone"] = (c => c.Suites = [0xC001, 0xC002, 0xC003, 0xC004, 0xC005, 0xC00E, 0xC02D, 0xC02E, 0xC031, 0xC032], 40, "p256", 0),
        ["DSS's suites alone"] = (c => c.Suites = [0x0032, 0x00A2, 0x00A3], 40, "p256", 0),
        ["the anonymous suites alone"] = (c => c.Suites = [0x00A6, 0x00A7, 0xC015, 0xC018], 40, "p256", 0),
        ["TLS 1.3's suites alone"] = (c => c.Suites = [0x1301, 0x1302, 0x1303], 40, "p256", 0),
        // the groups (RFC 8422 5.1.1: an ECC suite's supported_groups, ECDHE's groups alone)
        ["no supported_groups"] = (c => c.Groups = null, 40, "p256", 0),
        ["no ECDHE group in common"] = (c => c.Groups = [0x0100, TlsEngine.X25519MlKem768, 0x0016], 40, "p256", 0),
        // (M3 step 9d) curves under 224 bits alone (RFC 9325 4.5: "MUST NOT be used"): secp192r1, secp192k1, secp160r1,
        // sect163k1 - none is a group of ours, so none is chosen
        ["curves under 224 bits alone"] = (c => c.Groups = [0x0013, 0x0012, 0x0010, 0x0001], 40, "p256", 0),
        // (M3 step 9d) an ECDSA key's curve the client does not list (RFC 8422 2.1: the certificate's curve "supported by
        // the client", which TLS 1.2 says by supported_groups alone), though an ECDHE group is shared
        ["a P-256 key's curve the client does not list"] = (c => c.Groups = [TlsEngine.X25519, TlsEngine.Secp384r1], 40, "p256", 0),
        ["a P-384 key's curve the client does not list"] = (c => c.Groups = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp521r1], 40, "p384", 0),
        ["a P-521 key's curve the client does not list"] = (c => c.Groups = [TlsEngine.X25519, TlsEngine.Secp256r1, TlsEngine.Secp384r1], 40, "p521", 0),
        // the point formats (RFC 8422 5.1.2)
        ["ec_point_formats without uncompressed"] = (c => c.PointFormats = [1, 2], 47, "p256", 0),
        ["ec_point_formats' list empty"] = (c => c.PointFormats = [], 50, "p256", 0),
        ["ec_point_formats' length not its data's"] = (c => { c.PointFormats = null; c.Extra.Add((11, [3, 0])); }, 50, "p256", 0),
        ["ec_point_formats without data"] = (c => { c.PointFormats = null; c.Extra.Add((11, [])); }, 50, "p256", 0),
        // the schemes (RFC 9155: no SHA-1 default; the key must make one the client lists)
        ["no signature_algorithms"] = (c => c.SignatureAlgorithms = null, 40, "p256", 0),
        ["no scheme an EC key makes"] = (c => c.SignatureAlgorithms = [0x0804, 0x0807, 0x0401], 40, "p256", 0),
        ["SHA-1's schemes alone"] = (c => c.SignatureAlgorithms = [0x0203, 0x0201], 40, "p256", 0),
        ["SHA-1 alone to an RSA key"] = (c => c.SignatureAlgorithms = [0x0201, 0x0203], 40, "rsa2048", 0),
        ["PKCS#1 v1.5 alone to an RSASSA-PSS key"] = (c => c.SignatureAlgorithms = [0x0401, 0x0501, 0x0601], 40, "rsa-pss", 0),
        ["rsae alone to an RSASSA-PSS key"] = (c => c.SignatureAlgorithms = [0x0804, 0x0805], 40, "rsa-pss", 0),
        ["ECDSA alone to an EdDSA key"] = (c => c.SignatureAlgorithms = [0x0403, 0x0503], 40, "ed25519", 0),
        ["Ed448 alone to an Ed25519 key"] = (c => c.SignatureAlgorithms = [0x0808], 40, "ed25519", 0),
        // the hello's own shape when TLS 1.2 is negotiated (RFC 9846 4.2.2-8: nothing after the compression methods,
        // or an extensions block exactly to the end - decode_error otherwise); a hello of no extensions at all is
        // read, then refused for what it lacks (the extended master secret: handshake_failure)
        ["an octet after the extensions"] = (c => c.EditOwn = m => m[0] == 1 ? TlsTestClient.Message(1, [.. m[4..], 0]) : m, 50, "p256", 0),
        ["an extensions block past the hello"] = (c => c.EditOwn = m => m[0] == 1 ? TlsTestClient.Message(1, m[4..^1]) : m, 50, "p256", 0),
        ["no extensions block"] = (c => c.EditOwn = m => m[0] == 1 ? TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0xC0, 0x2B, 1, 0]) : m, 40, "p256", 0),
        // (M3 step 9d) a block shorter than TLS 1.3's 7 octets - a TLS 1.2 hello's, RFC 5246's extensions<0..2^16-1> -
        // read, then refused for what it lacks: empty, and the extended master secret alone (no renegotiation_info nor
        // its SCSV, no groups): handshake_failure, where TLS 1.3's syntax gave decode_error
        ["an empty extensions block"] = (c => c.EditOwn = m => m[0] == 1 ? TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0xC0, 0x2B, 1, 0, 0, 0]) : m, 40, "p256", 0),
        ["extended_master_secret alone"] = (c => c.EditOwn = m => m[0] == 1 ? TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0xC0, 0x2B, 1, 0, 0, 4, 0, 23, 0, 0]) : m, 40, "p256", 0),
    };

    /// <summary>The refusals' keys.</summary>
    /// <returns>Each case's name.</returns>
    public static TheoryData<string> RefusalCases() => [.. Refusals.Keys];

    /// <summary>
    /// Each hello the server must refuse is refused with its alert, sent fatal in the clear before any flight of ours
    /// (nothing else queued), every later call answering the same: versions below TLS 1.2 (RFC 8996), SSL 3.0 among them
    /// (RFC 9325 3.1.1, RFC 7627 6.4), TLS 1.2 to a configuration of TLS 1.3 alone (HTTPASM_TLS_TLS13_ONLY:
    /// protocol_version), no null compression (illegal_parameter), TLS_FALLBACK_SCSV (inappropriate_fallback: our best is
    /// TLS 1.3), renegotiation_info naming a connection (handshake_failure), no extended master secret or one with data,
    /// no suite or group or scheme in common for our key - every suite family the documents forbid or advise against
    /// offered alone (NULL, RC4, export grade, DES and 3DES, CBC, CCM, the RSA key exchange, DHE, static DH and ECDH, DSS,
    /// anonymous: RFC 9325 4.1 and 4.2, RFC 10015, RFC 5246 A.5; TLS 1.3's suites in a TLS 1.2 hello), curves under 224
    /// bits alone (RFC 9325 4.5), SHA-1's schemes alone and no signature_algorithms (whose defaults are SHA-1's: RFC 5246
    /// 7.4.1.4.1, RFC 9155) - an ECDSA key's curve the client does not list though a group is shared (RFC 8422 5.3: the
    /// certificate's key "MUST respect the client's choice of elliptic curves"; M3 step 9d), point formats without
    /// uncompressed or malformed; a hello with an octet after its extensions
    /// or an extensions block past its end (decode_error: RFC 9846 4.2.2-8), and one of no extensions at all, or of a
    /// block shorter than TLS 1.3's 7 octets (RFC 5246 7.4.1.2's extensions<0..2^16-1>: M3 step 9d) - read, then
    /// refused for the extended master secret it lacks (handshake_failure).
    /// </summary>
    /// <param name="what">The case.</param>
    [Theory]
    [MemberData(nameof(RefusalCases))]
    [Requirement("RFC8996-4-1#2", "RFC8996-4-3#3", "RFC8996-5-1#2", "RFC8996-5-2#3", "RFC8996-6-3.1.1", "RFC8996-6-3.2.1", "RFC9846-E.2-1#3",
        "RFC5246-7.4.1.2-p21#2", "RFC9846-4.2.2-7.10.1#3", "RFC9846-4.2.2-8#1", "RFC9846-4.2.2-8#2", "RFC5746-3.6-p3#2", "RFC5746-3.6-p3#3",
        "RFC7627-5.2-p5#1", "RFC8422-5.1.2-p3", "RFC8422-5.1-p14", "RFC9155-1-1", "RFC5246-7.4.3-p19#2", "RFC9846-4.2.1-8", "RFC9846-E.5-1",
        "RFC8422-5.3-p11#1", "RFC8422-5.3-p11#2",
        // (M3 step 9d) the versions below TLS 1.2, SSL 3.0 among them
        "RFC8996-4-1#1", "RFC8996-4-3#2", "RFC8996-4-4#2", "RFC8996-5-1#1", "RFC8996-5-2#2", "RFC8996-5-4#2", "RFC9325-3.1.1-2.2.1",
        "RFC9325-3.1.1-2.3.1", "RFC9325-3.1.1-2.4.1", "RFC5246-E.1-p6", "RFC7627-6.4-p2#1", "RFC5288-4-p1#1", "RFC5288-4-p1#3",
        // the suites
        "RFC9325-4.1-2.1.1", "RFC9325-4.1-2.2.1", "RFC9325-4.1-2.3.1", "RFC9325-4.1-2.4.1", "RFC9325-4.1-2.5.1", "RFC9325-4.1-2.6.1#1",
        "RFC9325-4.1-2.6.1#2", "RFC9325-4.1-2.7.1#2", "RFC9325-4.2-6", "RFC9325-4.2.1-2", "RFC10015-2-1#2", "RFC10015-2-2#2",
        "RFC10015-3-1#2", "RFC10015-4-1#2", "RFC10015-5.2-1", "RFC5246-A.5-p3", "RFC5246-A.5-p9", "RFC5246-7.4.2-p5", "RFC8422-5.3-p6#1",
        // the groups, the curves and the schemes
        "RFC9325-4.5-5", "RFC8422-4-p2#3", "RFC8422-5.1-p16", "RFC8422-5.9-p2#3", "RFC9155-4-1#1", "RFC5246-7.4.1.4.1-p12",
        // every refusal's alert sent at the fatal level (Tls12ServerTests.Refused), the connection closing on it
        "RFC5246-7.2.2-p2#3")]
    public void RefusesTheHellosItMust(string what)
    {
        Platform.RequireLinuxX64();
        (Action<Tls12TestClient> shape, uint alert, string kind, uint flags) = Refusals[what];
        using TlsServerHarness server = Tls12ServerTests.Server(kind, flags: flags);
        using var client = new Tls12TestClient();
        shape(client);
        TlsServerHarness.Received r = server.Receive(client.Hello());
        Tls12ServerTests.Refused(server, client, r, alert, what);
        Assert.Empty(client.ServerMessages);
    }

    /// <summary>
    /// The version taken (RFC 9846 4.2.1, E.2; RFC 9325 3.1.1): TLS 1.2 from supported_versions naming 0x0303 (with or
    /// without older ones beside it), and from a hello without supported_versions whose legacy_version is 0x0303 or
    /// above (4.2.1: "even if ClientHello.legacy_version is 0x0304 or later"); the hello's record version ignored
    /// whatever {03,XX} it says (RFC 8996 4-4, 5-4; RFC 9846 E.2-2: 0x0300, 0x0301, 0x0302; RFC 5246 E.1); compression
    /// methods beside null taken as TLS 1.2 takes them, null chosen (RFC 9846 4.2.2-7.10.1; RFC 9325 3.3: no TLS-level
    /// compression - the ServerHello's method 0 in every case, M3 step 9d). Each handshake completes, httpasm_tls13_version
    /// answering 0x0303 (0 before the hello), and every ServerHello's random differs in its first 24 octets (RFC 9846
    /// 4.2.3: "the remaining bytes MUST be random"; RFC 5246 7.4.1.3: drawn apart from the client's).
    /// </summary>
    [Fact]
    [Requirement("RFC9846-E.2-1#1", "RFC9846-E.2-1#2", "RFC9846-E.2-2", "RFC9846-4.3.1-3#1", "RFC8996-4-4#1", "RFC8996-5-4#1",
        "RFC9846-4.2.2-7.10.1#3", "RFC9846-4.2.2-8#1", "RFC9846-4.2.3-4.4.1#1",
        // (M3 step 9d) a higher version taken as ours, any record version, null compression, our own random
        "RFC5246-E.1-p5", "RFC5246-E.1-p9", "RFC5746-3.6-p7#2", "RFC9325-3.3-1", "RFC5246-7.4.1.3-p7")]
    public void NegotiatesTls12WhenTheHelloOffersIt()
    {
        Platform.RequireLinuxX64();
        var randoms = new HashSet<string>();
        foreach ((string what, Action<Tls12TestClient> shape, ushort record) in new (string, Action<Tls12TestClient>, ushort)[]
        {
            ("supported_versions naming TLS 1.2", c => c.Versions = [0x0303], 0x0303),
            ("supported_versions naming TLS 1.2 and 1.1", c => c.Versions = [0x0303, 0x0302], 0x0303),
            ("supported_versions naming TLS 1.1 and 1.2", c => c.Versions = [0x0302, 0x0303], 0x0303),
            ("a legacy_version of TLS 1.2", _ => { }, 0x0303),
            ("a legacy_version of 0x0304 and no supported_versions", c => c.LegacyVersion = 0x0304, 0x0303),
            ("a hello record of 0x0300", _ => { }, 0x0300),
            ("a hello record of 0x0301", _ => { }, 0x0301),
            ("a hello record of 0x0302", _ => { }, 0x0302),
            ("DEFLATE and null compression", c => c.CompressionMethods = [1, 0], 0x0303),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server();
            using var client = new Tls12TestClient();
            shape(client);
            Assert.Equal(0, server.Version());
            byte[] hello = client.Hello();
            hello[1] = (byte)(record >> 8);
            hello[2] = (byte)record;
            TlsServerHarness.Received r = server.Receive(hello);
            Assert.True(r.Answer > 0, $"{what}: alert {r.Event.Alert}");
            client.Take(server.TakeOutput());
            Assert.True(client.ServerDone && client.KeyExchange is { Verified: true }, what);
            Assert.All(server.ReceiveAll(client.Flight()), f => Assert.True(f.Answer > 0, $"{what}: alert {f.Event.Alert}"));
            client.Take(server.TakeOutput());
            Assert.True(client.ServerFinished, what);
            Assert.True(server.Version() == 0x0303, what);
            Assert.True(client.ServerCompression == 0, $"{what}: compression method {client.ServerCompression}");
            Assert.True(randoms.Add(Convert.ToHexString(client.ServerRandom[..24])), $"{what}: a random seen before");
            Assert.False(client.ServerRandom.AsSpan(0, 24).SequenceEqual(client.ClientRandom.AsSpan(0, 24)), $"{what}: the client's random echoed");
        }
    }

    /// <summary>
    /// The choices made in our order among what the client offers: the suite by our TLS 1.3 list's order (the
    /// library's: AES-128-GCM first; a configuration's own), suites it does not take passed over wherever they stand
    /// (weaker ones ahead of HTTP/2's own, unknown codes: M3 step 9d), the suite's signature by the key's kind (ECDHE_ECDSA
    /// for EC and EdDSA keys, ECDHE_RSA for RSA ones), the group among ECDHE's by ours (the library's: X25519
    /// first, the hybrid passed over; a configuration's), point formats answered only when asked; the scheme by the
    /// client's order among what our key makes in TLS 1.2's terms (ECDSA-SHA384 on P-256; PKCS#1 v1.5 for an RSA key
    /// when the client lists it first, RSASSA-PSS when it does not; DSA's code passed over: no key of ours makes it). Connected, the server has forgotten its ECDHE
    /// share's private parts whatever the group (white-box: .kex_private all zeros - P-521's 66 octets the most it
    /// holds - wiped as the client's ClientKeyExchange made the pre-master secret).
    /// </summary>
    [Fact]
    [Requirement("RFC8422-5.1-p14", "RFC8422-5.1-p15", "RFC8422-5.2-p9", "RFC5246-7.4.3-p19#2", "RFC5246-7.4.3-p20#1", "RFC5246-7.4.3-p20#2",
        "RFC8422-5.10-p4#2",
        // (M3 step 9d) the suites passed over, the extensions taken, the key's kind deciding the suite and the scheme
        "RFC5246-7.4.1.2-p11", "RFC9325-4.2.1-1#2", "RFC8422-4-p2#2", "RFC9325-4.2.1-3#1", "RFC5246-7.4.1.4.1-p18#2", "RFC5246-7.4.2-p5",
        "RFC8422-5.3-p6#1", "RFC8422-5.9-p2#1", "RFC8422-5.9-p2#2")]
    public void ChoosesInItsOrder()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, string kind, ushort[]? suites, ushort[]? groups, Action<Tls12TestClient> shape, ushort suite, ushort group, ushort scheme) in
            new (string, string, ushort[]?, ushort[]?, Action<Tls12TestClient>, ushort, ushort, ushort)[]
        {
            ("the library's suite order", "p256", null, null, c => c.Suites = [0xCCA9, 0xC02C, 0xC02B], 0xC02B, TlsEngine.X25519, 0x0403),
            ("a configuration's suite order", "p256", [0x1303, 0x1301], null, c => c.Suites = [0xC02B, 0xCCA9], 0xCCA9, TlsEngine.X25519, 0x0403),
            // (M3 step 9d) suites it does not take passed over wherever they stand, the rest processed as usual (RFC 5246
            // 7.4.1.2): weaker ones ahead of HTTP/2's own (RFC 9325 4.2.1: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 preferred
            // "even if it is not the first proposal") - the RSA key exchange, 3DES, RC4, CBC - and codes it does not know
            // (GREASE's 0x0A0A, TLS 1.3's 0x1301 in a TLS 1.2 hello, 0xFFFE)
            ("weaker suites ahead passed over, an RSA key", "rsa2048", null, null, c => c.Suites = [0x002F, 0x000A, 0x0005, 0xC013, 0xC02F], 0xC02F, TlsEngine.X25519, 0x0804),
            ("suites it does not know passed over", "p256", null, null, c => c.Suites = [0x0A0A, 0x1301, 0xFFFE, 0xC02B], 0xC02B, TlsEngine.X25519, 0x0403),
            // (each client lists P-256 too, last: the server's P-256 certificate's curve must be the client's - RFC 8422 2.1)
            ("the library's group order", "p256", null, null, c => c.Groups = [TlsEngine.Secp384r1, TlsEngine.X25519MlKem768, TlsEngine.X25519, TlsEngine.Secp256r1], 0xC02B, TlsEngine.X25519, 0x0403),
            ("a configuration's group order", "p256", null, [TlsEngine.Secp384r1, TlsEngine.X25519], c => c.Groups = [TlsEngine.X25519, TlsEngine.Secp384r1, TlsEngine.Secp256r1], 0xC02B, TlsEngine.Secp384r1, 0x0403),
            ("X448", "p256", null, [TlsEngine.X448], c => c.Groups = [TlsEngine.X448, TlsEngine.Secp256r1], 0xC02B, TlsEngine.X448, 0x0403),
            ("P-521's group", "p256", null, [TlsEngine.Secp521r1], c => c.Groups = [TlsEngine.Secp521r1, TlsEngine.Secp256r1], 0xC02B, TlsEngine.Secp521r1, 0x0403),
            ("ECDSA-SHA384 on P-256, the client's first", "p256", null, null, c => c.SignatureAlgorithms = [0x0503, 0x0403], 0xC02B, TlsEngine.X25519, 0x0503),
            ("DSA-SHA256 passed over (no key of ours makes it)", "p256", null, null, c => c.SignatureAlgorithms = [0x0402, 0x0403], 0xC02B, TlsEngine.X25519, 0x0403),
            ("ECDSA-SHA512 on P-384", "p384", null, null, c => c.SignatureAlgorithms = [0x0603], 0xC02B, TlsEngine.X25519, 0x0603),
            ("PKCS#1 v1.5 first, an RSA key", "rsa2048", null, null, c => c.SignatureAlgorithms = [0x0401, 0x0804], 0xC02F, TlsEngine.X25519, 0x0401),
            ("PKCS#1 v1.5 SHA-512, an RSA key", "rsa2048", null, null, c => c.SignatureAlgorithms = [0x0601], 0xC02F, TlsEngine.X25519, 0x0601),
            ("rsae SHA-384, an RSA key", "rsa2048", null, null, c => c.SignatureAlgorithms = [0x0805, 0x0401], 0xC02F, TlsEngine.X25519, 0x0805),
            // an RSASSA-PSS key's schemes by their own bits (pss SHA-256 to SHA-512: .schemes' 3 to 5), each alone
            ("pss SHA-256 alone, an RSASSA-PSS key", "rsa-pss", null, null, c => c.SignatureAlgorithms = [0x0809], 0xC02F, TlsEngine.X25519, 0x0809),
            ("pss SHA-384 alone, an RSASSA-PSS key", "rsa-pss", null, null, c => c.SignatureAlgorithms = [0x080A], 0xC02F, TlsEngine.X25519, 0x080A),
            ("pss SHA-512 alone, an RSASSA-PSS key", "rsa-pss", null, null, c => c.SignatureAlgorithms = [0x080B], 0xC02F, TlsEngine.X25519, 0x080B),
            // (M3 step 9d) a key that holds no curve - RSA, RSASSA-PSS, EdDSA - asks none of the client: X25519 alone
            // listed, no NIST curve (RFC 8422 2.1's curve rule is ECDSA's)
            ("X25519 alone, an RSA key", "rsa2048", null, null, c => c.Groups = [TlsEngine.X25519], 0xC02F, TlsEngine.X25519, 0x0804),
            ("X25519 alone, an RSASSA-PSS key", "rsa-pss", null, null, c => c.Groups = [TlsEngine.X25519], 0xC02F, TlsEngine.X25519, 0x0809),
            ("X25519 alone, an Ed25519 key", "ed25519", null, null, c => c.Groups = [TlsEngine.X25519], 0xC02B, TlsEngine.X25519, 0x0807),
            ("X448 alone, an Ed448 key", "ed448", null, [TlsEngine.X448], c => c.Groups = [TlsEngine.X448], 0xC02B, TlsEngine.X448, 0x0808),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server(kind, groups, suites);
            using var client = new Tls12TestClient();
            shape(client);
            Tls12ServerTests.Complete(server, client);
            Assert.True((client.Suite, client.KeyExchange!.Value.Group, client.KeyExchange.Value.Scheme) == (suite, group, scheme),
                $"{what}: {client.Suite:X4} {client.KeyExchange.Value.Group:X4} {client.KeyExchange.Value.Scheme:X4}");
            Assert.Equal((2, (uint)suite, (uint)group, (uint)scheme), server.Negotiated());
            int left = server.ConnectionOctets().AsSpan(TlsConnectionLayout.KexPrivate, TlsConnectionLayout.KexPrivateLength).IndexOfAnyExcept((byte)0);
            Assert.True(left < 0, $"{what}: .kex_private octet {left} kept");
        }

        // ec_point_formats answered when asked, absent when not (RFC 8422 5.2)
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { PointFormats = null })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 11);
        }

        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { PointFormats = [2, 1, 0] })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal([1, 0], client.ServerExtensions.Single(x => x.Type == 11).Data);
        }
    }

    /// <summary>
    /// (M3 step 9d) Our RSASSA-PKCS1-v1_5 signatures carry the DigestInfo RFC 5246 4.7 asks of a signer - DER, the hash's
    /// parameters NULL ("the DigestInfo.AlgorithmIdentifier.parameters field MUST be NULL"): an RSA key's
    /// ServerKeyExchange under rsa_pkcs1_sha256, -384 or -512 (the client listing that scheme alone), opened with the
    /// certificate's public key by <see cref="BigInteger"/> - the raw RSA operation, nothing judging it - is exactly 01,
    /// the FF padding, 00, the DER DigestInfo with its 05 00, and the hash of the client random, the server random and
    /// the parameters (RFC 8017 9.2; the leading 00 the integer drops).
    /// </summary>
    /// <param name="scheme">rsa_pkcs1_sha256, -384 or -512.</param>
    [Theory]
    [InlineData((ushort)0x0401)]
    [InlineData((ushort)0x0501)]
    [InlineData((ushort)0x0601)]
    [Requirement("RFC5246-4.7-p5#2")]
    public void SignsPkcs1WithItsNullParameters(ushort scheme)
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Tls12ServerTests.Server("rsa2048");
        using var client = new Tls12TestClient { SignatureAlgorithms = [scheme] };
        Tls12ServerTests.Complete(server, client);
        byte[] body = client.ServerMessages.Single(m => m[0] == 12)[4..];
        int at = 4 + body[3];                                           // past curve_type, the group and the point
        Assert.Equal(scheme, (ushort)(body[at] << 8 | body[at + 1]));
        byte[] signature = body[(at + 4)..(at + 4 + (body[at + 2] << 8 | body[at + 3]))];
        using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(client.ServerChain[0]);
        using RSA rsa = certificate.GetRSAPublicKey()!;
        RSAParameters p = rsa.ExportParameters(includePrivateParameters: false);
        byte[] em = BigInteger.ModPow(new BigInteger(signature, isUnsigned: true, isBigEndian: true),
            new BigInteger(p.Exponent, isUnsigned: true, isBigEndian: true), new BigInteger(p.Modulus, isUnsigned: true, isBigEndian: true))
            .ToByteArray(isUnsigned: true, isBigEndian: true);
        byte[] content = [.. client.ClientRandom, .. client.ServerRandom, .. body[..at]];
        (byte arc, byte[] digest) = (scheme >> 8) switch
        {
            4 => ((byte)1, SHA256.HashData(content)),
            5 => ((byte)2, SHA384.HashData(content)),
            _ => ((byte)3, SHA512.HashData(content)),
        };
        byte[] t = [0x30, (byte)(17 + digest.Length), 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc, 0x05, 0x00,
            0x04, (byte)digest.Length, .. digest];
        byte[] expected = [0x01, .. Enumerable.Repeat((byte)0xFF, p.Modulus!.Length - t.Length - 3), 0x00, .. t];
        Assert.Equal(Convert.ToHexString(expected), Convert.ToHexString(em));
    }

    /// <summary>
    /// renegotiation_info answered as RFC 5746 3.6 has it: the empty extension in our ServerHello when the hello carried
    /// it empty, or TLS_EMPTY_RENEGOTIATION_INFO_SCSV, or both; none when it carried neither (the engine never
    /// renegotiates: nothing to protect) - the handshake completing each way.
    /// </summary>
    [Fact]
    [Requirement("RFC5746-3.6-p2", "RFC5746-3.6-p3#1", "RFC5746-3.6-p5", "RFC5746-4.3-p2", "RFC9325-3.5-3")]
    public void AnswersRenegotiationInfo()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, byte[]? info, bool scsv, bool answered) in new (string, byte[]?, bool, bool)[]
        {
            ("the extension", [], false, true),
            ("the SCSV", null, true, true),
            ("both", [], true, true),
            ("neither", null, false, false),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server();
            using var client = new Tls12TestClient { RenegotiationInfo = info, RenegotiationScsv = scsv };
            Tls12ServerTests.Complete(server, client);
            (ushort Type, byte[] Data)? ri = client.ServerExtensions.Where(x => x.Type == 0xFF01).Select(x => ((ushort, byte[])?)x).FirstOrDefault();
            Assert.True(answered == ri is not null, what);
            if (ri is { } found)
            {
                Assert.Equal([0], found.Data);
            }
        }
    }

    /// <summary>
    /// (M3 step 9d) The ServerHello answers what the hello asked and nothing else (RFC 5246 7.4.1.4: "An extension type
    /// MUST NOT appear in the ServerHello unless the same extension type appeared in the corresponding ClientHello"), and
    /// never signature_algorithms (7.4.1.4.1: "Servers MUST NOT send this extension"): a hello of the least a handshake
    /// needs (the extended master secret, the groups, the schemes; no name, protocol, point formats, status, SCTs,
    /// ticket or renegotiation_info) gets extended_master_secret alone back. A hello also carrying the extensions the
    /// server does not take - padding of zeros (RFC 7685 3: "The server MUST NOT echo the extension"), truncated_hmac (RFC
    /// 9325 4.6: never used), max_fragment_length, client_certificate_url, trusted_ca_keys, heartbeat, encrypt_then_mac,
    /// GREASE's 0x0A0A and an unknown 0xFFFE (RFC 5746 3.6: unknown extensions ignored) - completes with none of them
    /// answered; and its extensions in the reverse order complete it as well (7.4.1.4: they "MAY appear in any order").
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.1.4-p8#1", "RFC5246-7.4.1.4.1-p18#1", "RFC7685-3-p6", "RFC9325-4.6-1", "RFC5746-3.6-p7#1", "RFC5246-7.4.1.4-p10#1")]
    public void AnswersOnlyWhatTheHelloAsks()
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { ServerName = null, PointFormats = null, SessionTicket = null, RenegotiationInfo = null })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(new ushort[] { 23 }, client.ServerExtensions.Select(x => x.Type));
        }

        (ushort Type, byte[] Data)[] ignored =
        [
            (21, new byte[40]),                     // padding: zeros (RFC 7685 3)
            (4, []),                                // truncated_hmac (RFC 6066 7)
            (1, [2]),                               // max_fragment_length: 2^10 (RFC 6066 4)
            (2, []),                                // client_certificate_url (RFC 6066 5)
            (3, [0, 0]),                            // trusted_ca_keys, an empty list (RFC 6066 6)
            (15, [1]),                              // heartbeat: peer_allowed_to_send (RFC 6520)
            (22, []),                               // encrypt_then_mac (RFC 7366: CBC's, which we do not build)
            (0x0A0A, []),                           // GREASE (RFC 8701)
            (0xFFFE, [1, 2, 3]),                    // a code no document assigns
        ];
        foreach (bool reversed in new[] { false, true })
        {
            using TlsServerHarness server = Tls12ServerTests.Server();
            using var client = new Tls12TestClient { ReverseExtensions = reversed };
            client.Extra.AddRange(ignored);
            Tls12ServerTests.Complete(server, client);
            ushort[] answered = [.. client.ServerExtensions.Select(x => x.Type)];
            Assert.True(answered.Intersect(ignored.Select(x => x.Type)).Count() == 0, $"reversed {reversed}: answered {string.Join(",", answered)}");
            Assert.DoesNotContain((ushort)13, answered);
            Assert.All(answered, t => Assert.Contains(t, new ushort[] { 0, 11, 23, 35, 0xFF01 }));  // each one the hello carried
        }
    }

    /// <summary>
    /// (M3 step 9d) A name the server does not serve ends a TLS 1.2 handshake as a TLS 1.3 one (RFC 9325 3.7: "a server
    /// that does not recognize the presented server name SHOULD NOT continue the handshake and instead SHOULD fail with a
    /// fatal-level unrecognized_name(112) alert"): the configuration's SNI callback (httpasm_tls_sni_fn) names the server's
    /// names - here localhost alone - and answers 112 for another, which the server sends fatal before any flight of its
    /// own; localhost goes on and completes. (A configuration without the callback serves every name: one server.)
    /// </summary>
    [Fact]
    [Requirement("RFC9325-3.7-3#1", "RFC9325-3.7-3#2", "RFC9325-3.7-4")]
    public unsafe void RefusesANameItDoesNotServe()
    {
        Platform.RequireLinuxX64();
        using var sni = new SniScript { Decide = name => name == "localhost" ? (0, 0) : (112, 0) };
        using (TlsServerHarness server = Tls12ServerTests.Server(configure: c => sni.Install(c)))
        using (var client = new Tls12TestClient { ServerName = "elsewhere.example" })
        {
            Tls12ServerTests.Refused(server, client, server.Receive(client.Hello()), 112, "a name it does not serve");
            Assert.Empty(client.ServerMessages);
        }

        using (TlsServerHarness server = Tls12ServerTests.Server(configure: c => sni.Install(c)))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
        }
    }

    /// <summary>
    /// (M3 step 9d) SSL 2.0's CLIENT-HELLO (RFC 5246 E.2: two length octets with the top bit set, msg_type 1, the version,
    /// three lengths, the cipher specs and the challenge - TLS 1.2's own suite among its specs) is no TLS record: its first
    /// octet, 0x80, is no content type, so the server refuses it unexpected_message at once (RFC 5246 6) and negotiates
    /// nothing (RFC 9325 3.1.1: "Implementations MUST NOT negotiate SSL version 2"). The same server then answers every
    /// call with that failure.
    /// </summary>
    [Fact]
    [Requirement("RFC9325-3.1.1-2.1.1", "RFC5246-6-p3#2")]
    public void RefusesAnSsl2Hello()
    {
        Platform.RequireLinuxX64();
        byte[] specs = [0x00, 0xC0, 0x2B, 0x00, 0xC0, 0x2F, 0x01, 0x00, 0x80];    // two TLS suites, SSL 2.0's RC4_128_WITH_MD5
        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        byte[] body = [1, 3, 3, 0, (byte)specs.Length, 0, 0, 0, (byte)challenge.Length, .. specs, .. challenge];
        byte[] hello = [(byte)(0x80 | body.Length >> 8), (byte)body.Length, .. body];
        using TlsServerHarness server = Tls12ServerTests.Server();
        using var client = new Tls12TestClient();
        Tls12ServerTests.Refused(server, client, server.Receive(hello), 10, "SSL 2.0's CLIENT-HELLO");
        Assert.Empty(client.ServerMessages);
    }

    /// <summary>
    /// The connection's own extensions: server_name answered empty when the hello named a server (RFC 6066 3), none
    /// otherwise; the protocol (RFC 7301 3.2) - our first the client offers, one name in our ServerHello, the
    /// configuration's list in our order; none offered by the client, none answered; none in common,
    /// no_application_protocol; offered to a server with no list, none chosen and none answered; record_size_limit (RFC 8449 4) answered with 2^14 - TLS 1.2 counts the plaintext - and
    /// the client's limit holding every record we send (1,000 and 64 octets of data each, exactly; a limit of 2^14 + 1,
    /// TLS 1.3's most, taken as 2^14 - none past it).
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.2-p1#1", "RFC7301-3.2-p1#2", "RFC8449-4-p4", "RFC8449-4-p7",
        // (M3 step 9d) SNI and ALPN as TLS 1.2 carries them, no_application_protocol when nothing is shared
        "RFC9325-3.7-1", "RFC9325-3.8-1", "RFC9325-3.8-3")]
    public void AnswersTheNameTheProtocolAndTheLimit()
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { ServerName = null })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 0);
            Assert.Null(server.ServerName());
        }

        byte[] list = [2, (byte)'h', (byte)'2', 8, .. "http/1.1"u8];
        using var native = new NativeOctets(list);
        void Protocols(TlsServerConfig* c)
        {
            c->Alpn = native.Pointer;
            c->AlpnLength = (uint)native.Length;
        }

        foreach ((string[]? offered, string? chosen) in new (string[]?, string?)[]
        {
            (["http/1.1", "h2"], "h2"),
            (["http/1.1"], "http/1.1"),
            (null, null),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server(configure: Protocols);
            using var client = new Tls12TestClient { Alpn = offered };
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(chosen, server.Alpn());
            byte[]? answered = client.ServerExtensions.Where(x => x.Type == 16).Select(x => x.Data).FirstOrDefault();
            Assert.Equal(chosen is null ? null : TlsTestClient.V16(TlsTestClient.V8(System.Text.Encoding.ASCII.GetBytes(chosen))), answered);
        }

        using (TlsServerHarness server = Tls12ServerTests.Server(configure: Protocols))
        using (var client = new Tls12TestClient { Alpn = ["spdy/3"] })
        {
            Tls12ServerTests.Refused(server, client, server.Receive(client.Hello()), 120, "no protocol in common");
        }

        // a client's protocols to a server with no list: none chosen, none answered (RFC 7301 3.2 is the server's
        // choice; with nothing to choose from there is no protocol, and no alert)
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { Alpn = ["h2", "http/1.1"] })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Null(server.Alpn());
            Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 16);
        }

        TlsInteropTests.Credential p256 = Tls12ServerTests.Credential("p256");
        foreach ((ushort limit, int records) in new (ushort, int)[] { (1000, 1000), (16385, 16384), (64, 64) })
        {
            // (a mebibyte of memory: the output span past it holds a whole 2^14 record a send)
            using var server = new TlsServerHarness(p256.Key, [p256.Certificate], memoryLength: 1 << 20);
            using var client = new Tls12TestClient { RecordSizeLimit = limit };
            Tls12ServerTests.Complete(server, client);
            Assert.Equal([0x40, 0x00], client.ServerExtensions.Single(x => x.Type == 28).Data);
            byte[] down = RandomNumberGenerator.GetBytes(20000);
            for (int sent = 0; sent < down.Length;)
            {
                long taken = server.Send(down.AsSpan(sent));
                Assert.True(taken > 0, $"limit {limit}: send took {taken}");
                sent += (int)taken;
                client.Take(server.TakeOutput());
            }

            Assert.Equal(down, client.Data.SelectMany(d => d).ToArray());
            Assert.True(client.Data.All(d => d.Length <= records) && client.Data.Max(d => d.Length) == records, $"limit {limit}: {client.Data.Max(d => d.Length)}");
        }
    }

    /// <summary>
    /// Our staple and SCTs as TLS 1.2 carries them: to a hello asking status_request (ocsp) a server with its leaf's
    /// response answers status_request empty in its ServerHello and sends a CertificateStatus right after its
    /// Certificate (RFC 6066 8: the response itself); to one asking signed_certificate_timestamp it sends its
    /// SignedCertificateTimestampList in its ServerHello's extension (RFC 6962 3.3.1). A hello asking neither gets
    /// neither; a server with neither answers neither; status_request of another status_type than ocsp gets no staple.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-8-p11", "RFC6066-8-p16", "RFC6962-3.3.1-p3", "RFC9325-7.5-3#1")]
    public void StaplesAndSendsItsScts()
    {
        Platform.RequireLinuxX64();
        byte[] response = Ocsps.Response(World.Ca, Ocsps.Single(World.ServerLeaf, World.Ca));
        byte[] scts = [0, 10, 0, 3, 1, 2, 3, 0, 3, 4, 5, 6];
        using var staples = new NativeStaples([response, null]);
        using var sctList = new NativeOctets(scts);
        // a server with the leaf's response and the SCT list
        TlsServerHarness Stapling() => World.Server(World.ServerChain,
            certificateExtra: TlsCtTests.Extra(World.ServerChain, staples.Responses, scts.Length), configureMore: c =>
            {
                staples.Set(c);
                c->Scts = sctList.Pointer;
                c->SctsLength = (nuint)sctList.Length;
            });

        foreach ((bool status, bool sct) in new[] { (true, true), (true, false), (false, true), (false, false) })
        {
            using TlsServerHarness server = Stapling();
            Assert.Equal(0, server.ConfigAnswer);
            using var client = new Tls12TestClient { StatusRequest = status, Sct = sct, ServerName = "www.example.com" };
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(status ? [2, 11, 22, 12, 14] : new[] { 2, 11, 12, 14 }, client.ServerMessages.Take(status ? 5 : 4).Select(m => (int)m[0]));
            Assert.Equal(status ? response : null, client.Staple);
            Assert.Equal(status, client.ServerExtensions.Any(x => x.Type == 5 && x.Data.Length == 0));
            Assert.Equal(sct ? scts : null, client.ServerExtensions.Where(x => x.Type == 18).Select(x => x.Data).FirstOrDefault());
            Assert.Equal(World.ServerChain, client.ServerChain);
        }

        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient { StatusRequest = true, Sct = true })
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Null(client.Staple);
            Assert.DoesNotContain(client.ServerExtensions, x => x.Type is 5 or 18);
        }

        // status_request naming another status_type (RFC 6961's ocsp_multi, 2): no OCSP response asked for - no
        // staple, no status_request answered
        using (TlsServerHarness server = Stapling())
        using (var client = new Tls12TestClient { ServerName = "www.example.com" })
        {
            client.Extra.Add((5, [2, 0, 0, 0, 0]));
            Tls12ServerTests.Complete(server, client);
            Assert.Null(client.Staple);
            Assert.DoesNotContain(client.ServerExtensions, x => x.Type == 5);
        }
    }

    /// <summary>
    /// After the handshake a ClientHello asks to renegotiate (RFC 5246 7.4.1.2), which the engine never does: each is
    /// answered by a warning no_renegotiation (7.2.2; RFC 5746 4.4) and reported (NONE's HTTPASM_TLS_EVENT_RENEGOTIATION,
    /// which a warning taken never carries: HTTP/2 makes a renegotiation an error) and the connection goes on - data still flows, the
    /// version stays TLS 1.2 though the hello offers TLS 1.3 (RFC 9846 4.2.2-4: never 1.3 in a renegotiation) - until 32
    /// in a row have brought nothing (the engine's bound on such records), when the 33rd ends it unexpected_message. A
    /// warning alert from the client (unrecognized_name, user_canceled) is taken as nothing (TLS 1.2 warnings), during
    /// the handshake too; a fatal one ends the connection with the peer's alert. Any other handshake message after the
    /// handshake - a KeyUpdate, which TLS 1.2 does not have - is unexpected_message. A warning that finds our output
    /// full (data no one took) is dropped, the hello refused all the same; after our own close_notify (M3 step 9d) none
    /// is sent at all - close_notify promised that nothing more of ours goes - the hello still reported.
    /// </summary>
    [Fact]
    [Requirement("RFC5746-4.4-p2#1", "RFC5746-5-p1", "RFC9846-4.2.2-4#1", "RFC9846-4.2.2-4#2")]
    public void RefusesRenegotiationAndTakesWarnings()
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            byte[] hello = TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0xC0, 0x2B, 1, 0]);
            // (a TLS 1.3 hello's shape too: supported_versions naming 0x0304)
            byte[] hello13 = TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0x13, 0x01, 1, 0, 0, 7, 0, 43, 0, 3, 2, 3, 4]);
            for (int i = 1; i <= 32; i++)
            {
                TlsServerHarness.Received r = server.Receive(client.Seal(22, i % 2 == 0 ? hello13 : hello));
                Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"hello {i}: {r.Answer} {r.Event.Kind} {r.Event.Alert}");
                Assert.Equal(TlsEngine.EventRenegotiation, r.Event.Flags);       // (reported: HTTP/2 makes it an error)
                client.Take(server.TakeOutput());
                Assert.Equal((1, 100), client.Alerts[^1]);
                Assert.Equal(0x0303, server.Version());
            }

            Tls12ServerTests.Refused(server, client, server.Receive(client.Seal(22, hello)), 10, "the 33rd hello");
        }

        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(TlsEngine.EventNone, server.Receive(client.Seal(22, TlsTestClient.Message(1, [3, 3]))).Event.Kind);
            byte[] data = RandomNumberGenerator.GetBytes(100);
            Assert.Equal(data, server.Receive(client.SealData(data)).Data);
            // a warning taken is no renegotiation: NONE without the flag
            foreach (byte warning in new byte[] { 112, 90 })
            {
                TlsServerHarness.Received taken = server.Receive(client.Alert(1, warning));
                Assert.Equal((TlsEngine.EventNone, 0u), (taken.Event.Kind, taken.Event.Flags));
            }
            TlsServerHarness.Received fatal = server.Receive(client.Alert(2, 40));
            Assert.Equal((-1L, TlsEngine.EventFailed, 40u, TlsEngine.EventPeer), (fatal.Answer, fatal.Event.Kind, fatal.Event.Alert, fatal.Event.Flags));
        }

        // any other handshake message after the handshake: TLS 1.2 has no KeyUpdate (nor post-handshake
        // authentication), so a KeyUpdate is unexpected_message
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            Tls12ServerTests.Refused(server, client, server.Receive(client.Seal(22, TlsTestClient.Message(24, [0]))), 10, "a KeyUpdate");
        }

        // a warning that finds no room (our output full of data no one took) is dropped, the hello refused all the
        // same and the connection carrying on: nothing queued for it
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            while (server.Send(new byte[1000]) > 0)
            {
            }

            byte[] full = server.Peek();
            byte[] hello = TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0xC0, 0x2B, 1, 0]);
            TlsServerHarness.Received r = server.Receive(client.Seal(22, hello));
            Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone, $"a hello at a full output: {r.Answer} {r.Event.Alert}");
            Assert.Equal(full, server.Peek());
            client.Take(server.TakeOutput());
            Assert.Empty(client.Alerts);
        }

        // (M3 step 9d) after our close_notify nothing more of ours goes (RFC 9846 6.1, RFC 5246 7.2.1: "the sender will
        // not send any more messages"): a hello then is refused unanswered - reported, no warning queued, the client's
        // data still read
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            Assert.Equal(0, server.Close());
            client.Take(server.TakeOutput());
            Assert.Equal((1, 0), client.Alerts[^1]);
            byte[] hello = TlsTestClient.Message(1, [3, 3, .. new byte[32], 0, 0, 2, 0xC0, 0x2B, 1, 0]);
            TlsServerHarness.Received r = server.Receive(client.Seal(22, hello));
            Assert.True(r.Answer > 0 && r.Event.Kind == TlsEngine.EventNone && r.Event.Flags == TlsEngine.EventRenegotiation,
                $"a hello after our close: {r.Answer} {r.Event.Kind} {r.Event.Flags} {r.Event.Alert}");
            Assert.Empty(server.TakeOutput());
            byte[] after = RandomNumberGenerator.GetBytes(10);
            Assert.Equal(after, server.Receive(client.SealData(after)).Data);
        }

        // a warning in the handshake, before any key: taken, the handshake going on
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(server.TakeOutput());
            Assert.Equal(TlsEngine.EventNone, server.Receive(Tls12TestClient.Plain(21, [1, 112])).Event.Kind);
            bool connected = false;
            foreach (TlsServerHarness.Received f in server.ReceiveAll(client.Flight()))
            {
                Assert.True(f.Answer > 0, $"alert {f.Event.Alert}");
                connected |= f.Event.Kind == TlsEngine.EventConnected;
            }

            Assert.True(connected);
        }
    }

    /// <summary>
    /// The client's flight out of turn or malformed, each refused by its alert before any ChangeCipherSpec of ours: a
    /// ChangeCipherSpec before the ClientKeyExchange, a Finished before it, a second ClientKeyExchange
    /// (unexpected_message: RFC 5246 7.1, 7.3); a ChangeCipherSpec of two octets or of the octet 2, or inside a message
    /// cut across records - before the ClientKeyExchange, and after it where one is awaited, so the message it cuts is
    /// what refuses it (unexpected_message); application data before the client's Finished, or a sealed handshake
    /// message other than Finished, a record of type 24 or 19, an empty handshake record (unexpected_message: RFC 5246
    /// 6, 6.2.1 - a type outside 20 to 23 refused at its first octet, under the client's key as before it); a Finished of
    /// 11 octets (decode_error) or one that does not verify, in its last octet or its first (decrypt_error: 7.4.9 - all
    /// 12 compared). Every failure forgets the server's ECDHE private parts at once (white-box:
    /// .kex_private all zeros - those before the ClientKeyExchange were still held: RFC 9846 6's forgetting, which the
    /// engine keeps for TLS 1.2 too).
    /// </summary>
    [Fact]
    [Requirement("RFC5246-7.4.9-p4", "RFC5246-7.4-p4#1", "RFC5246-7.3-p13",
        // (M3 step 9d) record types no document of ours defines refused unexpected_message; the ClientKeyExchange first
        // where no certificate was asked; every failure's secrets forgotten at once
        "RFC5246-6-p3#2", "RFC5246-7.4.7-p2#2", "RFC5246-7.2.2-p1#1")]
    public void RefusesTheClientsFlightOutOfTurn()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, Func<Tls12TestClient, byte[]> flight, uint alert) in new (string, Func<Tls12TestClient, byte[]>, uint)[]
        {
            ("a ChangeCipherSpec before the ClientKeyExchange", _ => Tls12TestClient.Plain(20, [1]), 10),
            ("a Finished before the ClientKeyExchange", _ => Tls12TestClient.Plain(22, TlsTestClient.Message(20, new byte[12])), 10),
            ("a second ClientKeyExchange", c => { c.EditOwn = m => m[0] == 16 ? [.. m, .. m] : m; return c.Flight(); }, 10),
            ("a ChangeCipherSpec of two octets", c => { byte[] f = c.Flight(); int at = CcsAt(f); return [.. f[..at], .. Tls12TestClient.Plain(20, [1, 1])]; }, 10),
            ("a ChangeCipherSpec of the octet 2", c => { byte[] f = c.Flight(); int at = CcsAt(f); return [.. f[..at], .. Tls12TestClient.Plain(20, [2])]; }, 10),
            ("a ChangeCipherSpec inside a message", c =>
            {
                byte[] f = c.Flight();
                byte[] keyExchange = f[5..CcsAt(f)];           // (the ClientKeyExchange's record's content)
                return [.. Tls12TestClient.Plain(22, keyExchange[..3]), .. Tls12TestClient.Plain(20, [1])];
            }, 10),
            // where one is awaited (the ClientKeyExchange whole), but cutting a message begun after it: refused for the
            // message it cuts, not for its place - taken, it would turn the key on under the message's first octets
            ("a ChangeCipherSpec inside a message where one is awaited", c =>
            {
                byte[] f = c.Flight();
                return [.. f[..CcsAt(f)], .. Tls12TestClient.Plain(22, [20, 0, 0]), .. Tls12TestClient.Plain(20, [1])];
            }, 10),
            ("application data before the Finished", c => { c.DataBeforeFinished = true; return c.Flight(); }, 10),
            ("a Finished of 11 octets", c => { c.EditOwn = m => m[0] == 20 ? TlsTestClient.Message(20, m[4..15]) : m; return c.Flight(); }, 50),
            ("a Finished that does not verify", c => { c.EditOwn = m => m[0] == 20 ? [.. m[..^1], (byte)(m[^1] ^ 1)] : m; return c.Flight(); }, 51),
            ("a Finished wrong in its first octet", c => { c.EditOwn = m => m[0] == 20 ? [.. m[..4], (byte)(m[4] ^ 1), .. m[5..]] : m; return c.Flight(); }, 51),
            // sealed under the client's key, before its Finished: a ClientKeyExchange where the Finished goes, a record
            // of a type no TLS version defines past application data, one below the handshake types (each refused at
            // its first octet, under keys as before them: RFC 5246 6), and a handshake record of no octets (6.2.1)
            ("a sealed ClientKeyExchange where the Finished goes", c => { c.EditOwn = m => m[0] == 20 ? TlsTestClient.Message(16, [1, 0]) : m; return c.Flight(); }, 10),
            ("a sealed record of type 24", c => { c.BeforeFinished.Add((24, [20, 0, 0, 12])); return c.Flight(); }, 10),
            ("a sealed record of type 19", c => { c.BeforeFinished.Add((19, [1])); return c.Flight(); }, 10),
            ("an empty sealed handshake record", c => { c.BeforeFinished.Add((22, [])); return c.Flight(); }, 10),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server();
            using var client = new Tls12TestClient();
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(server.TakeOutput());
            Tls12ServerTests.Refused(server, client, server.ReceiveAll(flight(client))[^1], alert, what);
            Assert.Equal(0, client.ChangeCipherSpecs);
            int left = server.ConnectionOctets().AsSpan(TlsConnectionLayout.KexPrivate, TlsConnectionLayout.KexPrivateLength).IndexOfAnyExcept((byte)0);
            Assert.True(left < 0, $"{what}: .kex_private octet {left} kept");
        }
    }

    /// <summary>
    /// (M3 step 9d) A flight's last message ends its record: the hello, which the client's next flight answers only once
    /// ours came, and the client's Finished, the handshake's end - handshake octets after either in its record are a
    /// flight sent too soon, unexpected_message (as BoringSSL's EXCESS_HANDSHAKE_DATA): a hello record holding a
    /// ClientKeyExchange's first octets after the hello, and the client's sealed Finished record holding three octets
    /// after the Finished. Data after them in records of its own is no such thing (the flights the other tests complete).
    /// </summary>
    [Fact]
    public void RefusesHandshakeDataPastAFlightsEnd()
    {
        Platform.RequireLinuxX64();
        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            byte[] hello = client.Hello();
            byte[] packed = Tls12TestClient.Plain(22, [.. hello[5..], 16, 0, 0]);       // (a ClientKeyExchange's header begun)
            Tls12ServerTests.Refused(server, client, server.Receive(packed), 10, "a hello with more after it");
        }

        using (TlsServerHarness server = Tls12ServerTests.Server())
        using (var client = new Tls12TestClient())
        {
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(server.TakeOutput());
            client.EditOwn = m => m[0] == 20 ? [.. m, 1, 0, 0] : m;
            Tls12ServerTests.Refused(server, client, server.ReceiveAll(client.Flight())[^1], 10, "a Finished with more after it");
        }
    }

    /// <summary>Where the ChangeCipherSpec's record starts in a flight of records (the first record of type 20).</summary>
    /// <param name="flight">The records.</param>
    /// <returns>Its offset.</returns>
    /// <exception cref="InvalidDataException">No ChangeCipherSpec in it.</exception>
    private static int CcsAt(byte[] flight)
    {
        for (int at = 0; at < flight.Length; at += 5 + (flight[at + 3] << 8 | flight[at + 4]))
        {
            if (flight[at] == 20)
            {
                return at;
            }
        }

        throw new InvalidDataException("no ChangeCipherSpec");
    }

    /// <summary>
    /// The ClientKeyExchange (RFC 8422 5.7) refused by its alert: a body of one octet, a point of no octets (alone, or
    /// with an octet after it: ecdh_Yc is 1..2^8-1 octets), a point length not the body's (decode_error); X25519's
    /// all-zero point (its shared secret all zeros: RFC 7748 6.1's
    /// check), a P-256 point off the curve, a compressed one, one of the wrong length (illegal_parameter: the group's
    /// own checks, as tls/kex.asm makes them for TLS 1.3's shares).
    /// </summary>
    [Fact]
    [Requirement("RFC8422-5.11-p1#1", "RFC8422-5.11-p1#2", "RFC8422-5.11-p2", "RFC8422-5.1.2-p2#2", "RFC7748-6.1-p5")]
    public void RefusesKeyExchangesItMust()
    {
        Platform.RequireLinuxX64();
        byte[] offCurve = [4, .. Enumerable.Repeat((byte)1, 64)];
        byte[] compressed = [2, .. Enumerable.Repeat((byte)0x11, 32)];
        foreach ((string what, ushort group, byte[] body, uint alert) in new (string, ushort, byte[], uint)[]
        {
            ("a body of one octet", TlsEngine.X25519, [32], 50),
            ("a point of no octets", TlsEngine.X25519, [0], 50),
            ("a point of no octets, an octet after it", TlsEngine.X25519, [0, 7], 50),
            ("a point length past the body", TlsEngine.X25519, [33, .. new byte[32]], 50),
            ("a point length short of the body", TlsEngine.X25519, [31, .. new byte[32]], 50),
            ("X25519's zero point", TlsEngine.X25519, [32, .. new byte[32]], 47),
            ("X25519's point of 31 octets", TlsEngine.X25519, [31, .. new byte[31]], 47),
            ("a P-256 point off the curve", TlsEngine.Secp256r1, [65, .. offCurve], 47),
            ("a compressed P-256 point", TlsEngine.Secp256r1, [33, .. compressed], 47),
        })
        {
            using TlsServerHarness server = Tls12ServerTests.Server(groups: [group]);
            // (P-256 listed too: the server's P-256 certificate's curve must be the client's - RFC 8422 2.1)
            using var client = new Tls12TestClient { Groups = [group, TlsEngine.Secp256r1] };
            client.EditOwn = m => m[0] == 16 ? TlsTestClient.Message(16, body) : m;
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(server.TakeOutput());
            Tls12ServerTests.Refused(server, client, server.ReceiveAll(client.Flight())[0], alert, what);
        }
    }

    /// <summary>
    /// The key log (RFC 9850 2.1's TLS 1.2 label): one CLIENT_RANDOM line a handshake, as the ClientKeyExchange makes
    /// the master secret - the client's random and the 48 octets the client made too; an abbreviated handshake logs
    /// its own random with the session's master secret.
    /// </summary>
    [Fact]
    [Requirement("RFC9850-2.1-1#2")]
    public void LogsTheMasterSecret()
    {
        Platform.RequireLinuxX64();
        using var book = new KeyLogBook();
        using var world = new TlsTickets();
        byte[] ticket, master;
        using (TlsServerHarness server = Tls12ServerTests.Server(configure: c => { book.Install(c); world.ServerSettings()(c); }))
        using (var client = new Tls12TestClient())
        {
            Tls12ServerTests.Complete(server, client);
            (string label, byte[] random, byte[] secret) = Assert.Single(book.Lines);
            Assert.Equal(("CLIENT_RANDOM", client.ClientRandom, client.Master), (label, random, secret), Comparer());
            ticket = client.Tickets[0].Ticket;
            master = client.Master;
        }

        using (TlsServerHarness server = Tls12ServerTests.Server(configure: c => { book.Install(c); world.ServerSettings()(c); }))
        using (var client = new Tls12TestClient { SessionTicket = ticket, ResumeMaster = master })
        {
            Assert.True(server.Receive(client.Hello()).Answer > 0);
            client.Take(server.TakeOutput());
            Assert.True(client.Resumed);
            Assert.Equal(2, book.Lines.Count);
            Assert.Equal(("CLIENT_RANDOM", client.ClientRandom, master), book.Lines[1], Comparer());
        }
    }

    /// <summary>Compares (label, random, secret) lines by their octets.</summary>
    /// <returns>The comparer.</returns>
    private static IEqualityComparer<(string, byte[], byte[])> Comparer() => EqualityComparer<(string, byte[], byte[])>.Create(
        (a, b) => a.Item1 == b.Item1 && a.Item2.AsSpan().SequenceEqual(b.Item2) && a.Item3.AsSpan().SequenceEqual(b.Item3),
        x => x.Item1.GetHashCode());

    /// <summary>
    /// A server holding a delegated credential ignores a TLS 1.2 hello's delegated_credential (RFC 9345 4.1.1-4#3:
    /// "When a (D)TLS version negotiated is less than 1.3, the server MUST ignore this extension"): its
    /// ServerKeyExchange is signed by the leaf's own key - verified against the leaf certificate it sent, under the
    /// leaf's scheme - not the credential's (which a TLS 1.3 client offering the extension gets).
    /// </summary>
    [Fact]
    [Requirement("RFC9345-4.1.1-4#3")]
    public void IgnoresDelegatedCredentials()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential leaf = Delegation.Leaf("p256");
        (byte[] dcKey, byte[] spki) = Delegation.Key("p384");
        (long notBefore, _) = Delegation.Validity(leaf.Certificate);
        (long n, byte[] dc) = Delegation.Make(leaf, spki, 0x0403, 0x0503, 86400);
        Assert.True(n > 0);
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        using var clock = new TlsClock((ulong)(notBefore + 3600) * 1000);
        using var server = new TlsServerHarness(leaf.Key, [leaf.Certificate], configure: Delegation.Server(native, key, clock),
            certificateExtra: Delegation.Extra([leaf.Certificate], dc));
        Assert.Equal(0, server.ConfigAnswer);
        using var client = new Tls12TestClient { SignatureAlgorithms = [0x0503, 0x0403] };
        client.Extra.Add((34, Delegation.Offer(Delegation.Offered)));
        Tls12ServerTests.Complete(server, client);
        Assert.Equal([leaf.Certificate], client.ServerChain);
        Assert.Equal((ushort)0x0503, client.KeyExchange!.Value.Scheme);   // (TLS 1.2's ECDSA-SHA384, by the P-256 leaf)
        Assert.True(client.KeyExchange.Value.Verified);
    }

    /// <summary>
    /// The TLS 1.3 calls a TLS 1.2 connection refuses (-1), the connection going on: httpasm_tls13_key_update (TLS 1.2
    /// cannot rekey without renegotiation), httpasm_tls13_exporter (RFC 5705 is not among M3's documents),
    /// httpasm_tls13_request_certificate (no post-handshake authentication: renegotiation's). Data flows after each. (M3
    /// step 9d) So no key material is ever exported from a TLS 1.2 master secret - RFC 7627 5.4 has RFC 5705's exporters
    /// disabled where a session might lack the extended master secret; ours are off for every TLS 1.2 session.
    /// </summary>
    [Fact]
    [Requirement("RFC7627-5.4-p2#1", "RFC7627-5.4-p2#2")]
    public void RefusesTls13OnlyCalls()
    {
        Platform.RequireLinuxX64();
        using TlsServerHarness server = Tls12ServerTests.Server(flags: TlsEngine.ClientAuthPost);
        using var client = new Tls12TestClient();
        Tls12ServerTests.Complete(server, client);
        Assert.Equal(-1, server.KeyUpdate(false));
        Assert.Equal(-1, server.KeyUpdate(true));
        (int answer, byte[] output) = server.Export("EXPORTER-test"u8.ToArray(), null, 32);
        Assert.Equal(-1, answer);
        Assert.All(output, o => Assert.Equal(0xA5, o));
        Assert.Equal(-1, server.RequestCertificate());
        Assert.Empty(server.TakeOutput());
        byte[] data = RandomNumberGenerator.GetBytes(64);
        Assert.Equal(data, server.Receive(client.SealData(data)).Data);
    }
}
