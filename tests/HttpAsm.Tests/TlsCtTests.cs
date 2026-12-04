using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using static HttpAsm.Tests.Cts;
using static HttpAsm.Tests.Ocsps;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// Certificate Transparency in the engines (M3 steps 8b and 8c). A configuration's ct_logs make the engine judge, once
/// the peer's path is valid and its staple satisfactory, the end entity's SCTs from RFC 6962 3.3's three sources - the
/// certificate's own list, the signed_certificate_timestamp of its CertificateEntry (our ClientHello asks for it, as our
/// CertificateRequests do) and the single response about it in its stapled OCSP response - against the logs and the
/// policy (asn1/ct.asm's httpasm_ct_check, 8a's), a chain that does not comply ending the handshake certificate_unknown
/// unless HTTPASM_TLS_CT_SOFT; httpasm_tls13_peer_ct reports the verdict, and sessions and tickets carry a compliant one
/// over (HTTPASM_TLS_TICKET_CT). A configuration's scts go in its leaf's entry to a peer that asked, as the SCT twins
/// init builds (ha_tls_config_variant's variants 4 to 7). Both engines run in this process (<see cref="TlsPump"/>), or
/// against the tests' scripted peers, over <see cref="ValidationPki"/>'s CA, three test logs of three operators signing
/// the SCTs (<see cref="Cts"/>: written apart from the library, so an SCT verifies only when both agree to the octet).
/// </summary>
public sealed unsafe class TlsCtTests
{
    /// <summary>certificate_unknown (RFC 9846 6.2): a chain whose SCTs do not comply.</summary>
    private const uint CertificateUnknown = 46;

    /// <summary>decode_error: an entry's SCT list of the wrong shape.</summary>
    private const uint DecodeError = 50;

    /// <summary>unsupported_extension: an entry's SCT list nobody asked for.</summary>
    private const uint UnsupportedExtension = 110;

    /// <summary>HTTPASM_SCT_EMBEDDED, _TLS, _OCSP: a record's source.</summary>
    private const byte Embedded = 1, Tls = 2, Ocsp = 3;

    /// <summary>HTTPASM_SCT_* verdicts a record's why holds.</summary>
    private const byte Valid = 0, UnknownLog = 1, Unsupported = 2, Signature = 6, Malformed = 7;

    /// <summary>HTTPASM_CT_LOG_USABLE: every test log's state.</summary>
    private const uint Usable = 2;

    /// <summary>HTTPASM_CT_* verdicts.</summary>
    private const uint Compliant = 0, NoScts = 1, TooFew = 2, OperatorsShort = 3;

    /// <summary>RFC 6962 3.3's OCSP extension carrying a single response's SCT list.</summary>
    private const string OcspSctOid = "1.3.6.1.4.1.11129.2.4.5";

    /// <summary>The PKI every test here shares (made once: keys are slow to make).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>Every SCT's timestamp: a day before the clocks' reading (ms).</summary>
    private static readonly ulong Stamped = (ulong)(Pki.Now - 86400) * 1000;

    /// <summary>The logs: A, B and C of operators 1, 2 and 3 (<see cref="Logs"/>), and a stranger no list holds.</summary>
    private static readonly TestLog A = new(LogKind.P256), B = new(LogKind.P256), C = new(LogKind.P256), Stranger = new(LogKind.P256);

    /// <summary>The CA's SubjectPublicKeyInfo: a precertificate's issuer_key_hash is over it.</summary>
    private static readonly byte[] CaSpki = Spki(World.Ca.Der);

    /// <summary>The leaves' notAfter: 180 days after <see cref="Pki.From"/>, so two embedded SCTs are enough (the
    /// policy's 180-day rule) and <see cref="Pki.Now"/> lies inside.</summary>
    private static readonly DateTimeOffset To = Pki.From.AddDays(180);

    /// <summary>The server's leaf with A's and B's SCTs embedded.</summary>
    private static readonly Cert EmbeddedLeaf = Leaf([0x51], ValidationPki.ServerAuth, A, B);

    /// <summary>The server's leaf with A's SCT alone embedded.</summary>
    private static readonly Cert EmbeddedOneLeaf = Leaf([0x52], ValidationPki.ServerAuth, A);

    /// <summary>The server's leaf with no SCT of its own.</summary>
    private static readonly Cert PlainLeaf = Leaf([0x53], ValidationPki.ServerAuth);

    /// <summary>A client's leaf with A's and B's SCTs embedded.</summary>
    private static readonly Cert ClientEmbeddedLeaf = Leaf([0x54], ValidationPki.ClientAuth, A, B);

    /// <summary>A client's leaf with no SCT of its own.</summary>
    private static readonly Cert ClientPlainLeaf = Leaf([0x55], ValidationPki.ClientAuth);

    /// <summary>
    /// One source case of <see cref="JudgesTheServersScts"/>: the server's leaf, what it sends (an SCT list in its entry,
    /// a staple carrying one), and what the client's judgment must say - the verdict, the records, how many valid SCTs of
    /// distinct logs each rule found, and each record's source and why.
    /// </summary>
    /// <param name="Leaf">The server's end entity.</param>
    /// <param name="Delivered">The server's scts (its entry's list), or null.</param>
    /// <param name="Stapled">The list the leaf's staple carries, or null for no staple at all.</param>
    /// <param name="OneOperator">B under A's operator (the list's operators then two logs of one).</param>
    /// <param name="Verdict">HTTPASM_CT_*.</param>
    /// <param name="Count">The records.</param>
    /// <param name="EmbeddedCount">The embedded rule's valid SCTs.</param>
    /// <param name="DeliveredCount">The delivered rule's.</param>
    /// <param name="Sources">Each record's source, in order.</param>
    /// <param name="Whys">Each record's verdict, in order.</param>
    private sealed record SourceCase(Cert Leaf, byte[]? Delivered, byte[]? Stapled, bool OneOperator, uint Verdict, uint Count, uint EmbeddedCount,
        uint DeliveredCount, byte[] Sources, byte[] Whys);

    /// <summary>The source cases by name, each with and without HTTPASM_TLS_CT_SOFT.</summary>
    /// <returns>One row a case and a softness.</returns>
    public static TheoryData<string, bool> EachSource()
    {
        var rows = new TheoryData<string, bool>();
        foreach (string name in new[]
        {
            "embedded", "tls", "ocsp", "tls and ocsp", "all three", "none", "one delivered", "one of each rule", "one operator",
            "an unknown log's", "another certificate's",
        })
        {
            rows.Add(name, false);
            rows.Add(name, true);
        }

        return rows;
    }

    /// <summary>A source case.</summary>
    /// <param name="name">Its name (<see cref="EachSource"/>).</param>
    /// <returns>The case.</returns>
    /// <exception cref="ArgumentOutOfRangeException">A name this table does not know.</exception>
    private static SourceCase Source(string name) => name switch
    {
        "embedded" => new(EmbeddedLeaf, null, null, false, Compliant, 2, 2, 0, [Embedded, Embedded], [Valid, Valid]),
        "tls" => new(PlainLeaf, Sent(PlainLeaf, A, B), null, false, Compliant, 2, 0, 2, [Tls, Tls], [Valid, Valid]),
        "ocsp" => new(PlainLeaf, null, Sent(PlainLeaf, A, B), false, Compliant, 2, 0, 2, [Ocsp, Ocsp], [Valid, Valid]),
        "tls and ocsp" => new(PlainLeaf, Sent(PlainLeaf, A), Sent(PlainLeaf, B), false, Compliant, 2, 0, 2, [Tls, Ocsp], [Valid, Valid]),
        // RFC 6962 3.3-p10's "all three mechanisms" at once: one embedded (short of its rule), two delivered (enough)
        "all three" => new(EmbeddedOneLeaf, Sent(EmbeddedOneLeaf, B), Sent(EmbeddedOneLeaf, C), false, Compliant, 3, 1, 2,
            [Embedded, Tls, Ocsp], [Valid, Valid, Valid]),
        "none" => new(PlainLeaf, null, null, false, NoScts, 0, 0, 0, [], []),
        "one delivered" => new(PlainLeaf, Sent(PlainLeaf, A), null, false, TooFew, 1, 0, 1, [Tls], [Valid]),
        // the two rules are apart: one embedded SCT and one delivered make neither's two
        "one of each rule" => new(EmbeddedOneLeaf, Sent(EmbeddedOneLeaf, B), null, false, TooFew, 2, 1, 1, [Embedded, Tls], [Valid, Valid]),
        "one operator" => new(PlainLeaf, Sent(PlainLeaf, A, B), null, true, OperatorsShort, 2, 0, 2, [Tls, Tls], [Valid, Valid]),
        // a record of no valid SCT counts for neither rule: no SCTs, though one came
        "an unknown log's" => new(PlainLeaf, Sent(PlainLeaf, Stranger), null, false, NoScts, 1, 0, 0, [Tls], [UnknownLog]),
        "another certificate's" => new(PlainLeaf, List(V1Sct(A, Stamped, V1X509Entry(Stamped, EmbeddedLeaf.Der, []), []), Sct(PlainLeaf, B)), null,
            false, TooFew, 2, 0, 1, [Tls, Tls], [Signature, Valid]),
        _ => throw new ArgumentOutOfRangeException(nameof(name)),
    };

    /// <summary>
    /// A validating client with logs judges the server's SCTs from each source (RFC 6962 3.3-p10: all three mechanisms)
    /// once the path is valid: the certificate's own (a precertificate's SCTs, verified over its TBSCertificate rebuilt),
    /// the leaf entry's signed_certificate_timestamp, the staple's single response - and all three at once. A compliant
    /// chain connects VERIFIED and peer_ct answers 1 with httpasm_ct_check's result (each record's source and why, the
    /// rules' counts, the unused records zero); one that does not comply - no SCT, too few, one operator, an unknown log's,
    /// one signed over another certificate - ends the handshake certificate_unknown (RFC 6962 3: "TLS clients MUST reject
    /// certificates that do not have a valid SCT"), the server seeing it as the peer's, peer_verified 0 and peer_ct still
    /// 1 with the reason; under HTTPASM_TLS_CT_SOFT the same chain connects VERIFIED with the verdict recorded.
    /// </summary>
    /// <param name="source">The case (<see cref="Source(string)"/>).</param>
    /// <param name="soft">Whether the client judges softly.</param>
    [Theory]
    [MemberData(nameof(EachSource))]
    [Requirement("RFC6962-3-p2#4", "RFC6962-3.3-p10#1")]
    public void JudgesTheServersScts(string source, bool soft)
    {
        Platform.RequireLinuxX64();
        SourceCase c = Source(source);
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs(c.OneOperator);
        using var staples = new NativeStaples([c.Stapled is null ? null : Staple(c.Leaf, c.Stapled), null]);
        using NativeOctets? scts = c.Delivered is null ? null : new NativeOctets(c.Delivered);
        using TlsServerHarness server = CtServer(c.Leaf, scts, c.Stapled is null ? null : staples);
        Assert.Equal(0, server.ConfigAnswer);
        uint flags = (soft ? TlsEngine.CtSoft : 0) | (c.Stapled is null ? 0 : TlsEngine.StatusRequest);
        using TlsClientHarness client = CtClient(clock, trust, logs, flags);
        Assert.Equal(0, client.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        (int answer, CtResult r) = client.Ct();
        Assert.True(answer == 1, $"{source}: peer_ct {answer} - connected {seen.ClientConnected}, client alert {seen.ClientAlert}, server alert {seen.ServerAlert}");
        Assert.True((r.Verdict, r.Count, r.Embedded, r.Delivered, r.Needed) == (c.Verdict, c.Count, c.EmbeddedCount, c.DeliveredCount, 2u),
            $"{source}: verdict {r.Verdict}, count {r.Count}, embedded {r.Embedded}, delivered {r.Delivered}, needed {r.Needed}");
        for (int i = 0; i < 32; i++)
        {
            (byte source1, byte why) = i < c.Sources.Length ? (c.Sources[i], c.Whys[i]) : ((byte)0, (byte)0);
            Assert.True(r.Source[i] == source1 && r.Why[i] == why, $"{source}: record {i} - source {r.Source[i]}, why {r.Why[i]}");
        }

        if (c.Verdict == Compliant || soft)
        {
            Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"{source}: connected {seen.ClientConnected}, alert {seen.ClientAlert}");
            Assert.Equal(1, client.Verified().Answer);
        }
        else
        {
            Assert.True(seen.ClientConnected is null && seen.ClientAlert == CertificateUnknown && seen.ServerAlert == CertificateUnknown,
                $"{source}: client alert {seen.ClientAlert}, server saw {seen.ServerAlert}");
            Assert.Equal(0, client.Verified().Answer);
        }
    }

    /// <summary>
    /// (M3 step 9c) The same judgment over TLS 1.2 (<see cref="Tls12TestServer"/>): the TLS extension's SCT list comes
    /// in the ServerHello (RFC 6962 3.3.1: "in the ServerHello", TLS 1.2's place for it), the staple's in RFC 6066 8's
    /// CertificateStatus, the certificate's own in the certificate - each source judged as TLS 1.3's are (the
    /// ServerHello's list put in the leaf's entry, where the judgment reads it), the same verdicts, counts, sources and
    /// reasons; a compliant chain connects VERIFIED, one that does not comply ends the handshake certificate_unknown,
    /// which the server sees, unless judged softly.
    /// </summary>
    /// <param name="source">The case (<see cref="Source(string)"/>).</param>
    /// <param name="soft">Whether the client judges softly.</param>
    [Theory]
    [MemberData(nameof(EachSource))]
    [Requirement("RFC6962-3-p2#4", "RFC6962-3.3-p10#1", "RFC6962-3.3.1-p2")]
    public void JudgesTheServersSctsOverTls12(string source, bool soft)
    {
        Platform.RequireLinuxX64();
        SourceCase c = Source(source);
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs(c.OneOperator);
        uint flags = (soft ? TlsEngine.CtSoft : 0) | (c.Stapled is null ? 0 : TlsEngine.StatusRequest);
        using TlsClientHarness client = CtClient(clock, trust, logs, flags);
        Assert.Equal(0, client.InitAnswer);
        using var server = new Tls12TestServer("p256")
        {
            Chain = [c.Leaf.Der, World.Ca.Der],
            Signer = (0x0403, content => c.Leaf.Key.SignData(content, HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)),
            Scts = c.Delivered,
            StatusRequest = c.Stapled is not null,
            Staple = c.Stapled is null ? null : Staple(c.Leaf, c.Stapled),
        };
        server.Take(client.TakeOutput());
        Assert.Empty(server.ClientExtension(18) ?? throw new InvalidDataException("no signed_certificate_timestamp in our hello"));
        List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Flight());
        bool passes = c.Verdict == Compliant || soft;
        if (passes)
        {
            Assert.True(answers.All(a => a.Answer > 0), $"{source}: alert {Tls12ClientTests.Alert(answers)}");
            server.Take(client.TakeOutput());
            answers.AddRange(client.ReceiveAll(server.Finish()));
            Assert.True(Tls12ClientTests.Connected(answers) == TlsEngine.EventVerified, $"{source}: connected {Tls12ClientTests.Connected(answers)}");
            Assert.Equal(1, client.Verified().Answer);
        }
        else
        {
            Assert.True(Tls12ClientTests.Alert(answers) == CertificateUnknown, $"{source}: alert {Tls12ClientTests.Alert(answers)}");
            server.Take(client.TakeOutput());
            Assert.Contains(((byte)2, (byte)CertificateUnknown), server.Alerts);
            Assert.Equal(0, client.Verified().Answer);
        }

        (int answer, CtResult r) = client.Ct();
        Assert.True(answer == 1, $"{source}: peer_ct {answer}");
        Assert.True((r.Verdict, r.Count, r.Embedded, r.Delivered, r.Needed) == (c.Verdict, c.Count, c.EmbeddedCount, c.DeliveredCount, 2u),
            $"{source}: verdict {r.Verdict}, count {r.Count}, embedded {r.Embedded}, delivered {r.Delivered}, needed {r.Needed}");
        for (int i = 0; i < 32; i++)
        {
            (byte source1, byte why) = i < c.Sources.Length ? (c.Sources[i], c.Whys[i]) : ((byte)0, (byte)0);
            Assert.True(r.Source[i] == source1 && r.Why[i] == why, $"{source}: record {i} - source {r.Source[i]}, why {r.Why[i]}");
        }
    }

    /// <summary>
    /// (M3 step 9c) A TLS 1.2 ServerHello's SCT list - asked for: our client judges SCTs - is framed as a certificate
    /// entry's is (RFC 6962 3.3: a SignedCertificateTimestampList of one SCT at least, each of one octet at least, the
    /// list's length its data's rest) and refused at the ServerHello itself when it is not (decode_error), not taken as an
    /// ask's mere presence: with the flight in records of one octet each, on the record that completes the ServerHello,
    /// never later at the Certificate, where the list joins the leaf's entry and the entry's own framing would refuse it -
    /// a list one octet past its data, a list of nothing, an SCT of no octets, a length with no list after it.
    /// </summary>
    /// <exception cref="InvalidDataException">Our hello asked for no SCTs (the test fails with it).</exception>
    [Fact]
    [Requirement("RFC6962-3.3-p3#1")]
    public void RefusesAMalformedSctListAtATls12ServerHello()
    {
        Platform.RequireLinuxX64();
        foreach ((string what, byte[] list) in new (string, byte[])[]
        {
            ("a list one octet past its data", [0, 5, 0, 2, 0xAB, 0xCD]),
            ("a list of nothing", [0, 0]),
            ("an SCT of no octets", [0, 2, 0, 0]),
            ("a length with no list after it", [0, 1]),
        })
        {
            using var clock = new TlsClock(World.Now);
            using var trust = new NativeTrust(World.Root.Der);
            using NativeLogs logs = Logs();
            using TlsClientHarness client = CtClient(clock, trust, logs);
            Assert.Equal(0, client.InitAnswer);
            using var server = new Tls12TestServer("p256") { Scts = list, RecordSize = 1 };
            server.Take(client.TakeOutput());
            Assert.Empty(server.ClientExtension(18) ?? throw new InvalidDataException($"{what}: no signed_certificate_timestamp in our hello"));
            byte[] flight = server.Flight();
            List<TlsServerHarness.Received> answers = client.ReceiveAll(flight);
            Assert.True(Tls12ClientTests.Alert(answers) == 50, $"{what}: alert {Tls12ClientTests.Alert(answers)}");
            // (the failure answered the ServerHello's last record: the hello's own framing check, not the entry's)
            Assert.True(Tls12ClientRulesTests.MessageEnds(flight)[0] == answers.Count, $"{what}: refused after {answers.Count} records");
        }
    }

    /// <summary>
    /// Our client asks for the server's SCTs as RFC 6962 3.3.1 has it - signed_certificate_timestamp with empty
    /// extension_data in its ClientHello - when it judges them (ct_logs), and only then; init sizes the hello with the
    /// offer's 4 octets: the longest protocol list a client's hello still sends in one record is 4 octets shorter with
    /// logs (the list one octet past it refused, -1). A client that judges nothing answers peer_ct 0, its result zeroed;
    /// either answers with a NULL result as with one (0 and 1).
    /// </summary>
    [Fact]
    [Requirement("RFC6962-3.3.1-p2")]
    public void AsksForTheServersSctsWhenItJudgesThem()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        using (TlsClientHarness client = CtClient(clock, trust, logs))
        {
            Assert.Empty(TlsStaplingTests.HelloExtension(client.Peek(), 18) ?? throw new InvalidDataException("no signed_certificate_timestamp"));
        }

        using (TlsClientHarness client = CtClient(clock, trust, null))
        using (TlsServerHarness server = CtServer(EmbeddedLeaf, null))
        {
            Assert.Null(TlsStaplingTests.HelloExtension(client.Peek(), 18));
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            (int answer, CtResult result) = client.Ct();
            Assert.Equal(0, answer);
            Assert.Equal(default, result);
            Assert.Equal(0, client.CtAlone());                              // (a NULL result: the header allows it)
        }

        // and one that judged answers 1 with a NULL result too
        using (TlsClientHarness client = CtClient(clock, trust, logs))
        using (TlsServerHarness server = CtServer(EmbeddedLeaf, null))
        {
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            Assert.Equal(1, client.CtAlone());
        }

        // the longest protocol list init takes, without logs and with them
        int Longest(NativeLogs? l)
        {
            int Init(int octets)
            {
                using var list = new NativeOctets(TlsStaplingTests.ProtocolList(octets));
                using TlsClientHarness c = CtClient(clock, trust, l, more: k =>
                {
                    k->Alpn = list.Pointer;
                    k->AlpnLength = (uint)octets;
                });
                return c.ConfigAnswer;
            }

            int good = 1000, bad = 16384;
            Assert.True(Init(good) == 0 && Init(bad) == -1, "the search's bounds");
            while (bad - good > 1)
            {
                int middle = (good + bad) / 2;
                if (Init(middle) == 0)
                {
                    good = middle;
                }
                else
                {
                    bad = middle;
                }
            }

            return good;
        }

        Assert.Equal(Longest(null) - 4, Longest(logs));
    }

    /// <summary>
    /// What our server sends, per ClientHello (a scripted client's, so the hello is ours to shape): its SCT list in the
    /// leaf's entry - the list as configured, two SCTs (RFC 6962 3.3-p3#2: more than one MAY go) - to a hello offering
    /// signed_certificate_timestamp, empty as 3.3.1 has it or with data (a SHOULD: taken as it came); nothing to one that
    /// does not offer it (3.3.1-p3: "Servers MUST only send SCTs to clients who have indicated support"); beside a staple,
    /// status_request first and the list last in the leaf's extensions. And after a HelloRetryRequest the choice is the
    /// second hello's: dropped there, none; added there, sent.
    /// </summary>
    [Fact]
    [Requirement("RFC6962-3.3.1-p3", "RFC6962-3-p2#3", "RFC6962-3.3-p10#2", "RFC6962-3.3-p3#2")]
    public void SendsItsSctsOnlyToAClientThatAsks()
    {
        Platform.RequireLinuxX64();
        byte[] list = Sent(PlainLeaf, A, B);
        byte[] staple = Staple(PlainLeaf, null);
        using var scts = new NativeOctets(list);
        using var staples = new NativeStaples([staple, null]);
        foreach ((string what, (ushort Type, byte[] Data)[] extra, byte[] leafBlock) in new (string, (ushort, byte[])[], byte[])[]
        {
            ("offered empty", [(18, [])], SctExtension(list)),
            ("offered with data", [(18, [1, 2, 3])], SctExtension(list)),
            ("not offered", [], []),
            ("offered beside status_request", [(5, [1, 0, 0, 0, 0]), (18, [])], [.. StatusExtension(staple), .. SctExtension(list)]),
            ("status_request alone", [(5, [1, 0, 0, 0, 0])], StatusExtension(staple)),
        })
        {
            using TlsServerHarness server = CtServer(PlainLeaf, scts, staples);
            Assert.Equal(0, server.ConfigAnswer);
            using var scripted = new TlsTestClient();
            scripted.Extra.AddRange(extra);
            TlsServerHarness.Received r = server.Receive(scripted.Hello());
            Assert.True(r.Answer > 0, $"{what}: alert {r.Event.Alert}");
            scripted.Take(server.TakeOutput());
            List<byte[]> blocks = EntryExtensions(scripted.CertificateMessage);
            Assert.True(blocks.Count == 2 && blocks[0].AsSpan().SequenceEqual(leafBlock) && blocks[1].Length == 0, $"{what}: the entries' extensions");
        }

        foreach ((string what, bool first, bool second) in new[] { ("dropped by the second hello", true, false), ("added by the second hello", false, true) })
        {
            using TlsServerHarness server = CtServer(PlainLeaf, scts, more: c =>
            {
                c->Groups[0] = TlsEngine.Secp256r1;
                c->GroupCount = 1;
            });
            using var scripted = new TlsTestClient();
            if (first)
            {
                scripted.Extra.Add((18, []));
            }

            TlsServerHarness.Received r = server.Receive(scripted.Hello());
            Assert.True(r.Answer > 0, $"{what}: the first hello, alert {r.Event.Alert}");
            scripted.Take(server.TakeOutput());
            Assert.True(scripted.Retried, $"{what}: no HelloRetryRequest");
            scripted.Extra.Clear();
            if (second)
            {
                scripted.Extra.Add((18, []));
            }

            r = server.Receive(scripted.Hello());
            Assert.True(r.Answer > 0, $"{what}: the second hello, alert {r.Event.Alert}");
            scripted.Take(server.TakeOutput());
            Assert.Equal(second ? SctExtension(list) : [], EntryExtensions(scripted.CertificateMessage)[0]);
        }
    }

    /// <summary>
    /// What our client reads of what it asked for, against a scripted server (World's chain and its leaf's key, entries
    /// ours to shape): the leaf entry's list alone - a list on the CA's entry is allowed (asked: RFC 9846 4.5.1.1 lets any
    /// entry carry one) and passed over, so a chain whose SCTs ride there has none (SOFT: connected, NO_SCTS); an item of
    /// no kind it reads is recorded UNSUPPORTED and the walk goes on; an SCT that does not read is recorded MALFORMED and
    /// ends its source's walk - after two valid ones, compliant; first, nothing counts. The list's own shape is TLS's:
    /// empty or its length alone (RFC 6962 3.3-p3#1: at least one SCT MUST be included), a length that is not the data's
    /// rest, an empty SerializedSCT, one past the list, half a length after one - each ends the handshake decode_error. A
    /// client without logs never asked: a list on any entry is unsupported_extension.
    /// </summary>
    [Fact]
    [Requirement("RFC6962-3.3-p3#1")]
    public void ReadsTheEndEntitysListAlone()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        (_, Func<byte[], byte[]> sign) = TlsTestClient.ClientSigner("p256", PlainLeaf.Key.ExportPkcs8PrivateKey());
        byte[] a = Sct(PlainLeaf, A), b = Sct(PlainLeaf, B);
        byte[] malformed = [0, 1, 2];                                       // a v1 SCT cut short
        byte[] treeHead = [1, 4, 0, 0];                                     // a TransItem of another kind
        foreach ((string what, byte[] leafBlock, byte[] caBlock, NativeLogs? l, uint flags, uint alert, uint verdict, uint count) in
            new (string, byte[], byte[], NativeLogs?, uint, uint, uint, uint)[]
            {
                ("the CA's entry's list", [], SctExtension(List(a, b)), logs, TlsEngine.CtSoft, 0, NoScts, 0),
                ("the leaf's", SctExtension(List(a, b)), [], logs, 0, 0, Compliant, 2),
                ("an item of another kind first", SctExtension(List(treeHead, a, b)), [], logs, 0, 0, Compliant, 3),
                ("a malformed SCT last", SctExtension(List(a, b, malformed)), [], logs, 0, 0, Compliant, 3),
                ("a malformed SCT first", SctExtension(List(malformed, a, b)), [], logs, 0, CertificateUnknown, NoScts, 1),
                ("an empty list", [0, 18, 0, 0], [], logs, 0, DecodeError, 0, 0),
                ("a list of its length alone", [0, 18, 0, 2, 0, 0], [], logs, 0, DecodeError, 0, 0),
                ("a list length past the data", [0, 18, 0, 5, 0, 4, 0, 1, 0xAA], [], logs, 0, DecodeError, 0, 0),
                ("a list length short of the data", [0, 18, 0, 5, 0, 2, 0, 1, 0xAA], [], logs, 0, DecodeError, 0, 0),
                ("an empty SCT", [0, 18, 0, 4, 0, 2, 0, 0], [], logs, 0, DecodeError, 0, 0),
                ("an SCT past the list", [0, 18, 0, 5, 0, 3, 0, 5, 0xAA], [], logs, 0, DecodeError, 0, 0),
                ("half a length after an SCT", [0, 18, 0, 6, 0, 4, 0, 1, 0xAA, 0], [], logs, 0, DecodeError, 0, 0),
                ("unasked on the CA's entry", [], SctExtension(List(a, b)), null, 0, UnsupportedExtension, 0, 0),
            })
        {
            using var server = new TlsTestServer { Chain = [PlainLeaf.Der, World.Ca.Der], VerifyScheme = 0x0403, Signer = sign, ChainExtensions = [leafBlock, caBlock] };
            using TlsClientHarness client = CtClient(clock, trust, l, flags);
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            if (alert != 0)
            {
                Assert.True(answers.Count > 0 && answers[^1].Event.Kind == TlsEngine.EventFailed && answers[^1].Event.Alert == alert,
                    $"{what}: {string.Join(", ", answers.Select(x => $"{x.Event.Kind}/{x.Event.Alert}"))}");
            }
            else
            {
                Assert.True(answers.Any(x => x.Event.Kind == TlsEngine.EventConnected && x.Event.Flags == TlsEngine.EventVerified),
                    $"{what}: {string.Join(", ", answers.Select(x => $"{x.Event.Kind}/{x.Event.Alert}"))}");
            }

            if (verdict != 0 || alert == 0 || alert == CertificateUnknown)
            {
                (int answer, CtResult r) = client.Ct();
                Assert.True(answer == 1 && r.Verdict == verdict && r.Count == count, $"{what}: answer {answer}, verdict {r.Verdict}, count {r.Count}");
                if (what == "an item of another kind first")
                {
                    Assert.True((r.Source[0], r.Why[0], r.Delivered) == (Tls, Unsupported, 2u), $"{what}: why {r.Why[0]}");
                }
                else if (what.StartsWith("a malformed", StringComparison.Ordinal))
                {
                    Assert.Equal(Malformed, r.Why[(int)count - 1]);
                }
            }
            else
            {
                Assert.Equal(0, client.Ct().Answer);
            }
        }
    }

    /// <summary>
    /// The SCT twins init builds: after the plain Certificate message, each variant made in ha_tls_config_variant's order -
    /// with a delegated credential and the leaf's staple all eight, each exactly the plain message with its bits'
    /// extensions in the leaf's entry (the credential's first, then status_request, the SCT list last; the CA's entry
    /// none); certificate_length the plain one's, .stapled the staple's. A client asking for all three (credentials,
    /// staples, SCTs) gets the eighth: the credential taken, the staple judged, the SCTs compliant. With compression, the
    /// variants made compress (slots variant * 3 + algorithm - 1: the four with a staple and the SCT twins of each, none
    /// of the credential's when there is none) and a client taking a compressed Certificate gets the compressed stapled
    /// SCT twin, judged as if it came as it is (RFC 8879 5-1). output_min counts the twin and its records' overhead.
    /// </summary>
    [Fact]
    public void BuildsTheSctTwins()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();

        // a leaf that may delegate, its credential, staple and SCTs
        (Cert leaf, TlsInteropTests.Credential credential, byte[] dc, byte[] dcKey) = Delegating();
        using Cert owned = leaf;
        using var native = new NativeOctets(dc);
        using var key = new NativeKey(dcKey);
        byte[] staple = Staple(leaf, null), list = Sent(leaf, A, B);
        byte[][] chain = [leaf.Der, World.Ca.Der];
        using var staples = new NativeStaples([staple, null]);
        using var scts = new NativeOctets(list);
        using (var server = new TlsServerHarness(credential.Key, chain, certificateExtra: Extra(chain, staples.Responses, list.Length, dc.Length),
                   configure: c =>
                   {
                       Delegation.Server(native, key, clock)(c);
                       staples.Set(c);
                       c->Scts = scts.Pointer;
                       c->SctsLength = (nuint)scts.Length;
                   }))
        {
            Assert.Equal(0, server.ConfigAnswer);
            TlsServerConfig config = server.Config;
            Assert.Equal((ulong)(8 + staple.Length), config.Stapled);
            byte* at = config.Certificate;
            for (int variant = 0; variant < 8; variant++)
            {
                byte[] leafBlock = [.. When((variant & 1) != 0, Delegation.Entry(dc)), .. When((variant & 2) != 0, StatusExtension(staple)),
                    .. When((variant & 4) != 0, SctExtension(list))];
                byte[] expected = CertificateMessage(chain, leafBlock, []);
                Assert.True(expected.AsSpan().SequenceEqual(new ReadOnlySpan<byte>(at, expected.Length)), $"variant {variant}");
                if (variant == 0)
                {
                    Assert.Equal((nuint)expected.Length, config.CertificateLength);
                }

                at += expected.Length;
            }

            using TlsClientHarness client = CtClient(clock, trust, logs, TlsEngine.StatusRequest | TlsEngine.ClientDelegatedCredentials);
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            Assert.Equal(dc, client.PeerDelegated());
            Assert.Equal(staple, client.PeerStaples()[0]);
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == Compliant && r.Delivered == 2 && r.Source[0] == Tls, $"{answer} {r.Verdict} {r.Delivered}");
        }

        // compressed: no credential - variants 0, 2, 4 and 6 made, and compressed in each algorithm
        byte[] plainList = Sent(PlainLeaf, A);
        byte[] plainStaple = Staple(PlainLeaf, Sent(PlainLeaf, C));
        using var plainScts = new NativeOctets(plainList);
        using var plainStaples = new NativeStaples([plainStaple, null]);
        using (TlsServerHarness server = CtServer(PlainLeaf, plainScts, plainStaples, more: c => c->Compression = TlsEngine.CompressAll, extra: 1 << 18))
        {
            Assert.Equal(0, server.ConfigAnswer);
            TlsServerConfig compressed = server.Config;
            for (int slot = 0; slot < 24; slot++)
            {
                bool made2 = ((slot / 3) & 1) == 0;                         // the variants without the credential's bit
                Assert.True((compressed.CompressedLengths[slot] > 0) == made2, $"slot {slot}: {compressed.CompressedLengths[slot]}");
            }

            // with no octet to spare: init's -3 measures the messages and the compressed ones' room (every encoder's
            // bound for every variant made), and an init into exactly that many octets, ending against a guard page,
            // builds them all within it - a measure that left the SCT twins' compressed forms out would have the
            // encoders write past it and fault. The configuration's "in" fields are the harness's, alive with it.
            byte[][] plainChain = [PlainLeaf.Der, World.Ca.Der];
            TlsServerConfig measure = server.Config;
            Assert.Equal(-3, TlsServerHarness.InitConfig(&measure, plainChain, null, 0));
            nuint needed = measure.CertificateLength;
            using (var room = new GuardedRoom(needed))
            {
                TlsServerConfig exact = server.Config;
                Assert.Equal(0, TlsServerHarness.InitConfig(&exact, plainChain, room.Pointer, needed));
                for (int slot = 12; slot < 24; slot += 6)
                {
                    Assert.True(exact.CompressedLengths[slot] > 0, $"slot {slot} made in the exact room");
                }
            }

            using TlsClientHarness client = CtClient(clock, trust, logs, TlsEngine.StatusRequest, more: c => c->Compression = TlsEngine.CompressAll);
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            Assert.NotEqual(0u, client.Compression().Received);
            Assert.Equal(plainStaple, client.PeerStaples()[0]);
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == Compliant && r.Delivered == 2 && (r.Source[0], r.Source[1]) == (Tls, Ocsp),
                $"{answer} {r.Verdict} {r.Delivered} {r.Source[0]} {r.Source[1]}");
        }

        // output_min grows by the twin's s more octets and its records' overhead (TlsStaplingTests' bounds: a record of
        // 63 octets of content costs 22 more; each sum rounded up to 64)
        using (TlsServerHarness plain = CtServer(PlainLeaf, null))
        using (TlsServerHarness sending = CtServer(PlainLeaf, plainScts))
        {
            ulong grown = (ulong)(sending.Config.OutputMin - plain.Config.OutputMin), s = (ulong)(4 + plainList.Length);
            ulong low = s + (s / 63 * 22) - 63, high = s + ((s + 62) / 63 * 22) + 63;
            Assert.True(grown >= low && grown <= high && grown % 64 == 0, $"output_min grew {grown} for {s} octets ({low} to {high})");
        }
    }

    /// <summary>
    /// What init refuses of CT's fields, either role: -1 for the fields apart - logs without a trust store, a count
    /// without logs or logs without a count, a policy without logs or with its reserved field set, HTTPASM_TLS_CT_SOFT
    /// without logs or without a store, a client's SCTs (or their length) without a key and chain - while logs, a policy
    /// and the flag together are taken; -2 for an SCT list init will not send - under 3 octets, a length without its
    /// list, a pointer of no octets, a list length that is not the octets after it, an empty SerializedSCT, one past the
    /// list, half an item's length - the smallest list (one SCT of one octet) taken; and the leaf's extensions within a
    /// uint16 - 65,531 octets of list alone taken, 65,532 refused, and beside the leaf's staple 65,523 less its octets,
    /// beside a delegated credential 65,527 less its octets (one more refused each time).
    /// </summary>
    [Fact]
    [Requirement("RFC6962-3.3-p3#1")]
    public void RefusesFieldsApartAndListsItWillNotSend()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        CtPolicy* policy = (CtPolicy*)NativeMemory.AllocZeroed((nuint)sizeof(CtPolicy));
        CtPolicy* reserved = (CtPolicy*)NativeMemory.AllocZeroed((nuint)sizeof(CtPolicy));
        reserved->Reserved = 1;
        try
        {
            // (the pointers ride as nint: a pointer type is no tuple element)
            foreach ((string what, bool store, nint l, nuint count, nint p, uint flags, int answer) in new (string, bool, nint, nuint, nint, uint, int)[]
            {
                ("logs without a store", false, (nint)logs.Logs, 3, 0, 0, -1),
                ("a count without logs", true, 0, 3, 0, 0, -1),
                ("logs without a count", true, (nint)logs.Logs, 0, 0, 0, -1),
                ("a policy without logs", true, 0, 0, (nint)policy, 0, -1),
                ("a policy's reserved field", true, (nint)logs.Logs, 3, (nint)reserved, 0, -1),
                ("CT_SOFT without logs", true, 0, 0, 0, TlsEngine.CtSoft, -1),
                ("CT_SOFT without a store", false, 0, 0, 0, TlsEngine.CtSoft, -1),
                ("logs, a policy and CT_SOFT", true, (nint)logs.Logs, 3, (nint)policy, TlsEngine.CtSoft, 0),
            })
            {
                CtLog* fl = (CtLog*)l;
                CtPolicy* fp = (CtPolicy*)p;
                using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | flags, trust: store ? trust : null,
                           clock: store ? clock : null, configureMore: c =>
                           {
                               c->CtLogs = fl;
                               c->CtLogCount = count;
                               c->CtPolicy = fp;
                           }))
                {
                    Assert.True(server.ConfigAnswer == answer, $"server, {what}: {server.ConfigAnswer}");
                }

                using (TlsClientHarness client = World.Client(store ? trust : null, clock, "www.example.com", flags: flags, configureMore: c =>
                       {
                           c->CtLogs = fl;
                           c->CtLogCount = count;
                           c->CtPolicy = fp;
                       }))
                {
                    Assert.True(client.ConfigAnswer == answer, $"client, {what}: {client.ConfigAnswer}");
                }
            }
        }
        finally
        {
            NativeMemory.Free(policy);
            NativeMemory.Free(reserved);
        }

        // a client's SCTs need its key and chain
        using var one = new NativeOctets([0, 3, 0, 1, 0xAA]);
        foreach ((string what, bool pointer, nuint length) in new[] { ("SCTs without a key", true, (nuint)5), ("a length without them", false, (nuint)5) })
        {
            using TlsClientHarness client = World.Client(trust, clock, "www.example.com", configureMore: c =>
            {
                c->Scts = pointer ? one.Pointer : null;
                c->SctsLength = length;
            });
            Assert.True(client.ConfigAnswer == -1, $"{what}: {client.ConfigAnswer}");
        }

        // the lists' shapes (-2), either role (one builder)
        foreach ((string what, byte[]? list, int length, int answer) in new (string, byte[]?, int, int)[]
        {
            ("one SCT of one octet", [0, 3, 0, 1, 0xAA], 5, 0),
            ("two octets", [0, 0], 2, -2),
            ("three octets: half an item's length", [0, 1, 0], 3, -2),
            ("a pointer of no octets", [0, 3, 0, 1, 0xAA], 0, -2),
            ("octets without a pointer", null, 5, -2),
            ("a list length past its octets", [0, 4, 0, 1, 0xAA], 5, -2),
            ("a list length short of them", [0, 2, 0, 1, 0xAA], 5, -2),
            ("an empty SerializedSCT", [0, 2, 0, 0], 4, -2),
            ("an item past the list", [0, 3, 0, 5, 0xAA], 5, -2),
            ("half a length after an item", [0, 4, 0, 1, 0xAA, 0], 6, -2),
            ("65,531 octets", ListOf(65_531), 65_531, 0),
            ("65,532 octets", ListOf(65_532), 65_532, -2),
            ("65,537 octets", ListOf(65_537), 65_537, -2),
            ("65,538 octets", ListOf(65_538), 65_538, -2),
        })
        {
            using NativeOctets? octets = list is null ? null : new NativeOctets(list);
            ConfigSetter set = c =>
            {
                c->Scts = octets is null ? null : octets.Pointer;
                c->SctsLength = (nuint)length;
            };
            using (TlsServerHarness server = World.Server([PlainLeaf.Der, World.Ca.Der], PlainLeaf, certificateExtra: 1 << 18, configureMore: set))
            {
                Assert.True(server.ConfigAnswer == answer, $"server, {what}: {server.ConfigAnswer}");
            }

            using (TlsClientHarness client = World.Client(null, clock, "www.example.com", key: ClientPlainLeaf, chain: [ClientPlainLeaf.Der, World.Ca.Der],
                       certificateExtra: 1 << 18, configureMore: c =>
                       {
                           c->Scts = octets is null ? null : octets.Pointer;
                           c->SctsLength = (nuint)length;
                       }))
            {
                Assert.True(client.ConfigAnswer == answer, $"client, {what}: {client.ConfigAnswer}");
            }
        }

        // a staple for the CA alone leaves the leaf's extensions the list's: the most the leaf takes alone, taken
        using (var caStaples = new NativeStaples([null, Response(World.Root, Single(World.Ca, World.Root))]))
        using (var native = new NativeOctets(ListOf(65_531)))
        using (TlsServerHarness server = CtServer(PlainLeaf, native, caStaples, extra: 1 << 18))
        {
            Assert.True(server.ConfigAnswer == 0, $"65,531 octets beside the CA's staple alone: {server.ConfigAnswer}");
        }

        // beside the leaf's staple: its status_request's octets come out of the same uint16
        byte[] staple = Staple(PlainLeaf, null);
        using var staples = new NativeStaples([staple, null]);
        int most = 65_531 - (8 + staple.Length);
        foreach ((int octets, int answer) in new[] { (most, 0), (most + 1, -2) })
        {
            using var native = new NativeOctets(ListOf(octets));
            using TlsServerHarness server = CtServer(PlainLeaf, native, staples, extra: 1 << 18);
            Assert.True(server.ConfigAnswer == answer, $"{octets} octets beside the staple: {server.ConfigAnswer}");
        }

        // beside a delegated credential: its extension's octets (4 and the credential) out of the same uint16
        (Cert dcLeaf, TlsInteropTests.Credential credential, byte[] dc, byte[] dcKey) = Delegating();
        using Cert ownedLeaf = dcLeaf;
        using var dcOctets = new NativeOctets(dc);
        using var dcNativeKey = new NativeKey(dcKey);
        byte[][] dcChain = [dcLeaf.Der, World.Ca.Der];
        int mostBeside = 65_531 - (4 + dc.Length);
        foreach ((int octets, int answer) in new[] { (mostBeside, 0), (mostBeside + 1, -2) })
        {
            using var native = new NativeOctets(ListOf(octets));
            using var server = new TlsServerHarness(credential.Key, dcChain, certificateExtra: 1 << 19, configure: c =>
            {
                Delegation.Server(dcOctets, dcNativeKey, clock)(c);
                c->Scts = native.Pointer;
                c->SctsLength = (nuint)native.Length;
            });
            Assert.True(server.ConfigAnswer == answer, $"{octets} octets beside the credential: {server.ConfigAnswer}");
        }
    }

    /// <summary>
    /// An SCT twin is a Certificate message, its body a uint24 (RFC 9846 4.5.1): a chain whose plain message's body ends
    /// short of 2^24 - 1 by less than the list's extension adds has the list refused (-2), one whose twin's body is
    /// 2^24 - 1 exactly is taken; a buffer one octet short of the twin is -3, the octets needed reported (the plain
    /// message and its twin). The chain's second certificate makes the length (<see cref="TlsStaplingTests.CertificateOf"/>).
    /// </summary>
    [Fact]
    public void RefusesSctTwinsPastAUint24()
    {
        Platform.RequireLinuxX64();
        byte[] list = [0, 3, 0, 1, 0xAA];
        using var scts = new NativeOctets(list);
        const int Body = 0xFFFFFF;
        static int BodyOf(byte[] leaf, int second) => 1 + 3 + (5 + leaf.Length) + (5 + second);
        int added = 4 + list.Length;                                        // the leaf's signed_certificate_timestamp
        foreach ((string what, int past, int answer) in new[] { ("one octet past", 1, -2), ("exactly at the bound", 0, 0) })
        {
            int second = Body - added + past - BodyOf(PlainLeaf.Der, 0);
            byte[][] chain = [PlainLeaf.Der, TlsStaplingTests.CertificateOf(second)];
            Assert.Equal(Body - added + past, BodyOf(chain[0], chain[1].Length));
            using TlsServerHarness server = World.Server(chain, PlainLeaf, certificateExtra: Extra(chain, null, list.Length), configureMore: c =>
            {
                c->Scts = scts.Pointer;
                c->SctsLength = (nuint)scts.Length;
            });
            Assert.True(server.ConfigAnswer == answer, $"the SCT twin {what}: {server.ConfigAnswer}");
        }

        byte[][] small = [PlainLeaf.Der, World.Ca.Der];
        using TlsServerHarness shortOf = CtServer(PlainLeaf, scts, extra: Extra(small, null, list.Length) - 1);
        Assert.Equal(-3, shortOf.ConfigAnswer);
        nuint plain = (nuint)(8 + small.Sum(c => c.Length + 5));
        Assert.Equal(plain + plain + (nuint)added, shortOf.Config.CertificateLength);
    }

    /// <summary>
    /// A server with logs judges a client's SCTs (client authentication, its trust store): its CertificateRequest carries
    /// signed_certificate_timestamp, empty (RFC 9846 4.3.2 lets a request carry it), only with logs; a chain with its own
    /// SCTs complies - VERIFIED, peer_ct 1 with the embedded rule's two; a plain chain with the client's configured SCTs,
    /// which our client sends because the request asked (its SCT twin), complies by the delivered rule; a plain chain
    /// with none ends the handshake certificate_unknown, which the client sees, and under HTTPASM_TLS_CT_SOFT connects
    /// with NO_SCTS recorded. Our client sends no SCTs to a request that did not ask: a server without logs gets the plain
    /// message. A client's staple carrying its SCTs, to a server asking for both, complies by the delivered rule, each
    /// record OCSP's (the server reads the client's leaf for the staple's single response: its serial).
    /// </summary>
    [Fact]
    public void JudgesAClientsScts()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        byte[] list = Sent(ClientPlainLeaf, A, B);
        using var scts = new NativeOctets(list);
        byte[][] embeddedChain = [ClientEmbeddedLeaf.Der, World.Ca.Der], plainChain = [ClientPlainLeaf.Der, World.Ca.Der];

        TlsServerHarness Judging(NativeLogs? l, uint flags = 0) =>
            World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | flags, trust: trust, clock: clock, configureMore: c => SetLogs(c, l));

        TlsClientHarness Authenticating(Cert leaf, byte[][] chain, bool sendsScts) =>
            World.Client(null, clock, "www.example.com", key: leaf, chain: chain, certificateExtra: sendsScts ? Extra(chain, null, list.Length) : 0,
                configureMore: c =>
                {
                    if (sendsScts)
                    {
                        c->Scts = scts.Pointer;
                        c->SctsLength = (nuint)scts.Length;
                    }
                });

        // the request asks only with logs
        foreach (NativeLogs? l in new[] { logs, null })
        {
            using TlsServerHarness server = Judging(l);
            using var scripted = new TlsTestClient();
            TlsServerHarness.Received hello = server.Receive(scripted.Hello());
            Assert.True(hello.Answer > 0, $"the hello: alert {hello.Event.Alert}");
            scripted.Take(server.TakeOutput());
            Assert.True(scripted.RequestContext is not null, "no CertificateRequest came");
            Assert.True((l is not null) == scripted.RequestExtensions.Any(e => e.Type == 18 && e.Data.Length == 0),
                $"logs {l is not null}: the request's extensions {string.Join(", ", scripted.RequestExtensions.Select(e => $"{e.Type}/{e.Data.Length}"))}");
        }

        foreach ((string what, Cert leaf, byte[][] chain, bool sendsScts, uint flags, uint alert, uint verdict, uint embedded, uint delivered) in
            new (string, Cert, byte[][], bool, uint, uint, uint, uint, uint)[]
            {
                ("its own SCTs", ClientEmbeddedLeaf, embeddedChain, false, 0, 0, Compliant, 2, 0),
                ("its configured SCTs", ClientPlainLeaf, plainChain, true, 0, 0, Compliant, 0, 2),
                ("none", ClientPlainLeaf, plainChain, false, 0, CertificateUnknown, NoScts, 0, 0),
                ("none, softly", ClientPlainLeaf, plainChain, false, TlsEngine.CtSoft, 0, NoScts, 0, 0),
            })
        {
            using TlsServerHarness server = Judging(logs, flags);
            using TlsClientHarness client = Authenticating(leaf, chain, sendsScts);
            Assert.Equal(0, client.ConfigAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            if (alert == 0)
            {
                Assert.True(seen.ServerConnected == TlsEngine.EventVerified, $"{what}: {seen.ServerConnected} / {seen.ServerAlert}");
            }
            else
            {
                Assert.True(seen.ServerAlert == alert && seen.ClientAlert == alert, $"{what}: server {seen.ServerAlert}, client saw {seen.ClientAlert}");
            }

            (int answer, CtResult r) = server.Ct();
            Assert.True(answer == 1 && (r.Verdict, r.Embedded, r.Delivered) == (verdict, embedded, delivered),
                $"{what}: answer {answer}, verdict {r.Verdict}, embedded {r.Embedded}, delivered {r.Delivered}");
            Assert.Equal(0, client.Ct().Answer);                            // (the client judged nothing)
        }

        // a request without the ask gets the plain message from a client that has SCTs
        using (TlsServerHarness server = Judging(null))
        using (TlsClientHarness client = Authenticating(ClientPlainLeaf, plainChain, true))
        {
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            Assert.Equal(0, server.Ct().Answer);
        }

        // the client's staple carrying its SCTs: a server asking for both (status_request, signed_certificate_timestamp)
        // takes them from the staple's single response about the client's leaf - found by the leaf's serial, which the
        // server reads for the judgment, and the CA's key
        byte[] clientStaple = Staple(ClientPlainLeaf, Sent(ClientPlainLeaf, A, B));
        using (var clientStaples = new NativeStaples([clientStaple, null]))
        using (TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | TlsEngine.StatusRequest, trust: trust,
                   clock: clock, configureMore: c =>
                   {
                       SetLogs(c, logs);
                       c->Revocation = EndEntity;
                   }))
        using (TlsClientHarness client = World.Client(null, clock, "www.example.com", key: ClientPlainLeaf, chain: plainChain,
                   certificateExtra: Extra(plainChain, clientStaples.Responses, 0), configureMore: clientStaples.Set))
        {
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            Assert.Equal(clientStaple, server.PeerStaples()[0]);
            (int answer, CtResult r) = server.Ct();
            Assert.True(answer == 1 && r.Verdict == Compliant && r.Delivered == 2 && r.Source[0] == Ocsp && r.Source[1] == Ocsp,
                $"the client's staple: {answer} {r.Verdict} {r.Delivered}");
        }
    }

    /// <summary>
    /// Post-handshake authentication (a scripted client's answers): our server's request carries the ask; a chain whose
    /// own SCTs comply ends the exchange AUTHENTICATED with VERIFIED and peer_ct 1; an answer carrying its SCTs in the
    /// leaf's entry complies by the delivered rule; a decline (an empty Certificate) clears the verdict - peer_ct 0, its
    /// result zeroed, as peer_verified's; a judged answer and then one whose path fails (another root's chain:
    /// unknown_ca) leaves no verdict either - each validation clears the last before it judges. On a second connection a
    /// chain with no SCTs ends it certificate_unknown, peer_ct 1 with NO_SCTS.
    /// </summary>
    [Fact]
    public void JudgesPostHandshakeAnswers()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        using Cert foreign = World.OtherRoot.IssueLeaf("CN=client", Pki.ExtendedKeyUsage(ValidationPki.ClientAuth));
        foreach (bool second in new[] { false, true })
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthPost, trust: trust, clock: clock,
                configureMore: c => SetLogs(c, logs));
            using var client = new TlsTestClient();
            client.Extra.Add((49, []));                                     // post_handshake_auth
            TlsServerRulesTests.Complete(server, client);

            TlsServerHarness.Received Answer(Cert? leaf, byte[]? leafExtensions, Cert? issuer = null)
            {
                client.ClientChain = leaf is null ? Array.Empty<byte[]>() : issuer is null ? new[] { leaf.Der, World.Ca.Der } : new[] { leaf.Der };
                client.ClientKey = leaf is null ? default : TlsTestClient.ClientSigner("p256", leaf.Key.ExportPkcs8PrivateKey());
                client.LeafExtensions = leafExtensions;
                Assert.Equal(0, server.RequestCertificate());
                client.Take(server.TakeOutput());
                Assert.Contains(client.PostRequestExtensions, e => e.Type == 18 && e.Data.Length == 0);
                return server.ReceiveAll(client.PostAnswer()).Last();
            }

            TlsServerHarness.Received r;
            (int answer, CtResult result) = (0, default);
            if (second)
            {
                r = Answer(ClientPlainLeaf, null);
                Assert.Equal((TlsEngine.EventFailed, CertificateUnknown), (r.Event.Kind, r.Event.Alert));
                (answer, result) = server.Ct();
                Assert.True(answer == 1 && result.Verdict == NoScts, $"none: {answer} {result.Verdict}");
                continue;
            }

            r = Answer(ClientEmbeddedLeaf, null);
            Assert.Equal((TlsEngine.EventAuthenticated, TlsEngine.EventVerified), (r.Event.Kind, r.Event.Flags));
            (answer, result) = server.Ct();
            Assert.True(answer == 1 && result.Verdict == Compliant && result.Embedded == 2, $"{answer} {result.Verdict}");
            r = Answer(ClientPlainLeaf, SctExtension(Sent(ClientPlainLeaf, A, B)));
            Assert.Equal((TlsEngine.EventAuthenticated, TlsEngine.EventVerified), (r.Event.Kind, r.Event.Flags));
            (answer, result) = server.Ct();
            Assert.True(answer == 1 && result.Verdict == Compliant && result.Delivered == 2 && result.Source[0] == Tls, $"{answer} {result.Verdict}");
            r = Answer(null, null);
            Assert.Equal((TlsEngine.EventAuthenticated, 0u), (r.Event.Kind, r.Event.Flags));
            (answer, result) = server.Ct();
            Assert.Equal(0, answer);
            Assert.Equal(default, result);
            // the leaf entry's list is the walk's own each time: none here, though the answer before last carried one
            r = Answer(ClientEmbeddedLeaf, null);
            (answer, result) = server.Ct();
            Assert.True(answer == 1 && result.Verdict == Compliant && (result.Count, result.Embedded, result.Delivered) == (2u, 2u, 0u),
                $"the embedded answer again: {answer} count {result.Count} delivered {result.Delivered}");
            r = Answer(foreign, null, World.OtherRoot);
            Assert.Equal((TlsEngine.EventFailed, 48u), (r.Event.Kind, r.Event.Alert));
            (answer, result) = server.Ct();
            Assert.Equal(0, answer);
            Assert.Equal(default, result);
        }
    }

    /// <summary>
    /// The issuer's key a precertificate's SCTs need is the path's: with the CA itself the client's anchor and the server
    /// sending its leaf alone, the path is the end entity under the anchor (one certificate: the result's length 1) and
    /// the key the anchor's - the embedded SCTs comply; and a staple's single response is found under the anchor's key
    /// too (its issuerKeyHash) - its SCTs comply by the delivered rule.
    /// </summary>
    [Fact]
    public void TakesTheIssuersKeyFromTheAnchor()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Ca.Der);
        using NativeLogs logs = Logs();
        foreach ((string what, Cert leaf, bool stapled, uint embedded, uint delivered, byte source) in new[]
        {
            ("its own SCTs", EmbeddedLeaf, false, 2u, 0u, Embedded),
            ("its staple's", PlainLeaf, true, 0u, 2u, Ocsp),
        })
        {
            using var staples = new NativeStaples([stapled ? Staple(leaf, Sent(leaf, A, B)) : null]);
            byte[][] chain = [leaf.Der];
            using TlsServerHarness server = World.Server(chain, leaf, certificateExtra: Extra(chain, stapled ? staples.Responses : null, 0),
                configureMore: c =>
                {
                    if (stapled)
                    {
                        staples.Set(c);
                    }
                });
            using TlsClientHarness client = CtClient(clock, trust, logs, stapled ? TlsEngine.StatusRequest : 0);
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            Assert.Equal(1u, client.Verified().Result.Length);
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == Compliant && (r.Embedded, r.Delivered, r.Source[0]) == (embedded, delivered, source),
                $"{what}: {answer} verdict {r.Verdict} embedded {r.Embedded} delivered {r.Delivered} source {r.Source[0]}");
        }
    }

    /// <summary>What <see cref="MisleadingSearch"/> does to an honest search's result: the mode its context points at.</summary>
    private enum Misleading
    {
        /// <summary>Nothing: the honest result.</summary>
        None,

        /// <summary>The end entity's issuer's index the first past the received list (an issuer the search found
        /// elsewhere).</summary>
        IndexPastTheList,

        /// <summary>The order outside the work room (memory of the test's, below the room).</summary>
        OrderOutsideTheRoom,

        /// <summary>The order straddling the work room's end: its first index the room's last four octets (0), its second
        /// the four after them (1, written there: the honest path's issuer).</summary>
        OrderStraddlingTheRoomsEnd,

        /// <summary>The anchor inside the store's anchors, off their boundaries.</summary>
        AnchorOffABoundary,

        /// <summary>The anchor outside the store (zeros in memory of the test's).</summary>
        AnchorOutsideTheStore,

        /// <summary>The anchor at the store's top - just past its anchors - where a copy of the real one is written (the
        /// test's spare store has memory of the test's there).</summary>
        AnchorAtTheTop,

        /// <summary>The anchor one slot below the store's anchors, where a copy of the real one is written (a slot the
        /// spare store holds free).</summary>
        AnchorBelowTheAnchors,

        /// <summary>A valid answer of no path: the result's length 0.</summary>
        NoPath,
    }

    /// <summary>The order <see cref="Misleading.OrderOutsideTheRoom"/> points at: [0, 1] in memory of the test's.</summary>
    private static uint* outsideOrder;

    /// <summary>The anchor <see cref="Misleading.AnchorOutsideTheStore"/> points at: zeros in memory of the test's.</summary>
    private static byte* outsideAnchor;

    /// <summary>
    /// A configuration's own search (httpasm_chain_verify_fn's shape) that runs httpasm_chain_verify honestly, then
    /// misleads the engine about the path as its context's <see cref="Misleading"/> says - what a search that fetched an
    /// issuer, or one with a bug, may answer. The modes that write (the straddling order's second index, the fake
    /// anchors) write a copy of what the honest answer holds where the engine must not look, so an engine that looked
    /// would find a key that makes the SCTs comply: the tests can tell a check from a coincidence.
    /// </summary>
    /// <param name="context">A <see cref="Misleading"/> (an int).</param>
    /// <param name="result">The result.</param>
    /// <param name="store">The trust store.</param>
    /// <param name="certificates">The received list.</param>
    /// <param name="lengths">Its lengths.</param>
    /// <param name="count">Its count.</param>
    /// <param name="options">The options.</param>
    /// <param name="work">The work room.</param>
    /// <param name="workSize">Its octets.</param>
    /// <returns>httpasm_chain_verify's answer.</returns>
    [UnmanagedCallersOnly]
    private static int MisleadingSearch(void* context, ChainResult* result, TrustStore* store, byte** certificates, nuint* lengths, nuint count,
        PathOptions* options, void* work, nuint workSize)
    {
        int answer = Native.ChainVerify(result, store, certificates, lengths, count, options, work, workSize);
        switch ((Misleading)(*(int*)context))
        {
            case Misleading.IndexPastTheList:
                result->Order[1] = (uint)count;
                break;
            case Misleading.OrderOutsideTheRoom:
                result->Order = outsideOrder;
                break;
            case Misleading.OrderStraddlingTheRoomsEnd:
            {
                // the room's last four octets and the four after them: the validation room's rounding to 64 or the
                // output span's first octets, which hold nothing queued while the server's flight is read
                uint* straddling = (uint*)((byte*)work + workSize - 4);
                straddling[0] = 0;
                straddling[1] = 1;
                result->Order = straddling;
                break;
            }

            case Misleading.AnchorOffABoundary:
                result->Anchor = (TrustAnchor*)((byte*)result->Anchor + 8);
                break;
            case Misleading.AnchorOutsideTheStore:
                result->Anchor = (TrustAnchor*)outsideAnchor;
                break;
            case Misleading.AnchorAtTheTop:
            {
                var fake = (TrustAnchor*)store->Top;
                *fake = *result->Anchor;
                result->Anchor = fake;
                break;
            }

            case Misleading.AnchorBelowTheAnchors:
            {
                var fake = (TrustAnchor*)(store->Top - ((nuint)(store->Count + 1) * (nuint)sizeof(TrustAnchor)));
                *fake = *result->Anchor;
                result->Anchor = fake;
                break;
            }

            case Misleading.NoPath:
                result->Length = 0;
                break;
        }

        return answer;
    }

    /// <summary>
    /// (7d3's searches) The engine takes the issuer's key from a configuration's own search only where it can vouch for
    /// the pointer: the order inside the work room - two indices before its end - with the issuer's index among the
    /// received certificates, the anchor one of the store's anchors, on its boundary, below the store's top and not below
    /// its last anchor. A search answering an issuer past the received list (one it fetched), an order outside the room
    /// or straddling its end, an anchor off a boundary, outside the store, at its top or one slot below its anchors leaves
    /// no key - the embedded SCTs then answer SIGNATURE and the chain does not comply (certificate_unknown): the
    /// judgment fails closed, never reads what it cannot vouch for, even where a copy of the honest answer lies (the
    /// straddling order's index 1, the fake anchors: an engine that read them would find the CA's key and comply); a
    /// valid answer of no path leaves none either; and a stapled leaf without a key has its staple's single response not
    /// looked for (it is found by the issuer key's hash), so its valid SCTs count for nothing. The honest answers (a path
    /// of two under the root, a path of one under the CA as anchor - in a plain store and in the test's spare one)
    /// comply.
    /// </summary>
    [Fact]
    public void FailsClosedOnASearchsPathItCannotVouchFor()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var root = new NativeTrust(World.Root.Der);
        using var ca = new NativeTrust(World.Ca.Der);
        using NativeLogs logs = Logs();
        int* mode = (int*)NativeMemory.AllocZeroed(sizeof(int));
        outsideOrder = (uint*)NativeMemory.AllocZeroed(2, sizeof(uint));
        outsideOrder[1] = 1;
        outsideAnchor = (byte*)NativeMemory.AllocZeroed(4096);
        // the spare store: the CA, with room for one more anchor (a free slot below its one) and a page of the test's
        // above its top (Top is the room's end rounded down to 64)
        nuint spareSize = Native.TrustStoreRoom(2, (nuint)(2 * World.Ca.Der.Length));
        byte* spareRoom = (byte*)NativeMemory.AllocZeroed(spareSize + 4096);
        var spare = (TrustStore*)NativeMemory.AllocZeroed((nuint)sizeof(TrustStore));
        try
        {
            fixed (byte* der = World.Ca.Der)
            {
                Assert.True(Native.TrustStoreInit(spare, spareRoom, spareSize) == 0 && Native.TrustStoreAdd(spare, der, (nuint)World.Ca.Der.Length) == 1,
                    "the spare store");
            }

            // (stapled: the server staples a good response whose single response carries A's and B's SCTs over the leaf -
            // valid x509 entries, which need no issuer key - and the client asks: without a key the staple's single
            // response is not even looked for, so only the embedded SCTs are judged)
            foreach ((Misleading how, NativeTrust trust, bool spared, bool alone, bool stapled, uint alert) in new[]
            {
                (Misleading.None, root, false, false, false, 0u),
                (Misleading.IndexPastTheList, root, false, false, false, CertificateUnknown),
                (Misleading.IndexPastTheList, root, false, false, true, CertificateUnknown),
                (Misleading.OrderOutsideTheRoom, root, false, false, false, CertificateUnknown),
                (Misleading.OrderStraddlingTheRoomsEnd, root, false, false, false, CertificateUnknown),
                (Misleading.NoPath, root, false, false, false, CertificateUnknown),
                (Misleading.None, ca, false, true, false, 0u),
                (Misleading.AnchorOffABoundary, ca, false, true, false, CertificateUnknown),
                (Misleading.AnchorOutsideTheStore, ca, false, true, false, CertificateUnknown),
                (Misleading.None, ca, true, true, false, 0u),
                (Misleading.AnchorAtTheTop, ca, true, true, false, CertificateUnknown),
                (Misleading.AnchorBelowTheAnchors, ca, true, true, false, CertificateUnknown),
            })
            {
                *mode = (int)how;
                byte[][] chain = alone ? [EmbeddedLeaf.Der] : [EmbeddedLeaf.Der, World.Ca.Der];
                using var staples = new NativeStaples(stapled ? [Staple(EmbeddedLeaf, Sent(EmbeddedLeaf, A, B)), null] : [null, null]);
                using TlsServerHarness server = World.Server(chain, EmbeddedLeaf,
                    certificateExtra: stapled ? Extra(chain, staples.Responses, 0) : 0, configureMore: c =>
                    {
                        if (stapled)
                        {
                            staples.Set(c);
                        }
                    });
                using TlsClientHarness client = CtClient(clock, trust, logs, stapled ? TlsEngine.StatusRequest : 0, more: c =>
                {
                    c->Verify = &MisleadingSearch;
                    c->VerifyContext = mode;
                    if (spared)
                    {
                        c->Trust = spare;
                    }
                });
                Assert.True(client.InitAnswer == 0, $"{how}: client_init {client.InitAnswer}");
                TlsPump.Seen seen = TlsPump.Run(client, server);
                (int answer, CtResult r) = client.Ct();
                if (alert == 0)
                {
                    Assert.True(seen.ClientConnected == TlsEngine.EventVerified && answer == 1 && r.Verdict == Compliant,
                        $"{how}: connected {seen.ClientConnected}, alert {seen.ClientAlert}, verdict {r.Verdict}");
                }
                else
                {
                    Assert.True(seen.ClientAlert == alert && answer == 1 && r.Verdict == NoScts && (r.Why[0], r.Why[1]) == (Signature, Signature),
                        $"{how}: alert {seen.ClientAlert}, answer {answer}, verdict {r.Verdict}, why {r.Why[0]} {r.Why[1]}");
                }
            }
        }
        finally
        {
            NativeMemory.Free(mode);
            NativeMemory.Free(outsideOrder);
            NativeMemory.Free(outsideAnchor);
            NativeMemory.Free(spare);
            NativeMemory.Free(spareRoom);
        }
    }

    /// <summary>
    /// The received list's bound is this answer's, not an earlier one's: a server's post-handshake answers, the second
    /// shorter than the first - [leaf, an unrelated certificate, CA], whose path is [0, 2], then [leaf, CA] with the search
    /// answering the issuer at index 2, past the second list. The engine's arrays and its peer-chain span still hold the
    /// first answer's CA there (the second list overwrote what it covers alone), so an engine that bounded the index by
    /// its arrays rather than by this list would take the CA's key and comply; it takes none: the second answer ends the
    /// connection certificate_unknown, its SCTs SIGNATURE. The first, honest, complies.
    /// </summary>
    [Fact]
    public void FailsClosedOnAnIndexPastThisAnswersList()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        int* mode = (int*)NativeMemory.AllocZeroed(sizeof(int));
        try
        {
            using TlsServerHarness server = World.Server(World.ServerChain, flags: TlsEngine.ClientAuthPost, trust: trust, clock: clock,
                configureMore: c =>
                {
                    SetLogs(c, logs);
                    c->Verify = &MisleadingSearch;
                    c->VerifyContext = mode;
                });
            using var client = new TlsTestClient();
            client.Extra.Add((49, []));                                     // post_handshake_auth
            TlsServerRulesTests.Complete(server, client);

            TlsServerHarness.Received Answer(byte[][] chain)
            {
                client.ClientChain = chain;
                client.ClientKey = TlsTestClient.ClientSigner("p256", ClientEmbeddedLeaf.Key.ExportPkcs8PrivateKey());
                Assert.Equal(0, server.RequestCertificate());
                client.Take(server.TakeOutput());
                return server.ReceiveAll(client.PostAnswer()).Last();
            }

            // the filler (the server's leaf with SCTs of its own) is longer than the CA: the first answer's CA lies
            // past the second list's end, untouched
            Assert.True(EmbeddedLeaf.Der.Length > World.Ca.Der.Length, "the filler outgrows the CA");
            *mode = (int)Misleading.None;
            TlsServerHarness.Received r = Answer([ClientEmbeddedLeaf.Der, EmbeddedLeaf.Der, World.Ca.Der]);
            Assert.Equal((TlsEngine.EventAuthenticated, TlsEngine.EventVerified), (r.Event.Kind, r.Event.Flags));
            (int answer, CtResult result) = server.Ct();
            Assert.True(answer == 1 && result.Verdict == Compliant && result.Embedded == 2, $"the first: {answer} {result.Verdict}");
            *mode = (int)Misleading.IndexPastTheList;
            r = Answer([ClientEmbeddedLeaf.Der, World.Ca.Der]);
            Assert.True(r.Event.Kind == TlsEngine.EventFailed && r.Event.Alert == CertificateUnknown, $"the second: {r.Event.Kind} {r.Event.Alert}");
            (answer, result) = server.Ct();
            Assert.True(answer == 1 && result.Verdict == NoScts && (result.Why[0], result.Why[1]) == (Signature, Signature),
                $"the second: {answer} {result.Verdict} why {result.Why[0]} {result.Why[1]}");
        }
        finally
        {
            NativeMemory.Free(mode);
        }
    }

    /// <summary>
    /// A staple's list is its end entity's alone: a response whose other single responses carry lists - another
    /// certificate's (another serial), one naming the leaf's serial under another issuer's key (its issuerKeyHash another,
    /// though its SCTs are valid for the leaf), one whose serial begins with the leaf's (two octets: compared whole), the
    /// leaf's own CertID under MD5 (a hash the library does not make) and under SHA-256 with a 20-octet issuerKeyHash -
    /// with the leaf's own single response, good and without a list, last: nothing taken from the others (no record), so
    /// a soft client connects with NO_SCTS; the leaf's own single response carrying the list is taken (compliant), the
    /// first of the leaf's that carries one when the leaf has two.
    /// </summary>
    [Fact]
    public void TakesTheStaplesListOfTheEndEntityAlone()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        using ECDsa otherKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        // the leaf's serial (0x53) under another root: a CertID of the same serial, another issuerKeyHash
        using var twin = new Cert(Issue(World.OtherRoot, otherKey, [0x53], Pki.From, To, [World.Names]), otherKey,
            new X500DistinguishedName("CN=www.example.com"));
        byte[] Listed(byte[] list)
        {
            var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
            w.WriteOctetString(list);
            return w.Encode();
        }

        // a serial whose first octet is the leaf's (0x53 0x01): compared at the leaf's length alone, it would match
        using var longer = new Cert(Issue(World.Ca, otherKey, [0x53, 0x01], Pki.From, To, [World.Names]), otherKey,
            new X500DistinguishedName("CN=www.example.com"));
        OcspSingleSpec own = Single(PlainLeaf, World.Ca);
        OcspSingleSpec ownListed = own with { Extensions = [new(OcspSctOid, false, Listed(Sent(PlainLeaf, A, B)))] };
        OcspSingleSpec another = Single(EmbeddedLeaf, World.Ca) with { Extensions = [new(OcspSctOid, false, Listed(Sent(EmbeddedLeaf, A, B)))] };
        OcspSingleSpec otherIssuer = Single(twin, World.OtherRoot) with { Extensions = [new(OcspSctOid, false, Listed(Sent(PlainLeaf, A, B)))] };
        OcspSingleSpec longerSerial = Single(longer, World.Ca) with { Extensions = [new(OcspSctOid, false, Listed(Sent(PlainLeaf, A, B)))] };
        // the leaf's serial and issuer under a hash the library does not make (MD5: its CertID cannot be matched), and
        // under SHA-256 with an issuerKeyHash of 20 octets (no SHA-256 digest is that long): neither names the leaf
        OcspSingleSpec unmade = ownListed with { RawHashAlgorithm = [0x30, 0x0C, 0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05, 0x05, 0x00] };
        OcspSingleSpec shortHash = ownListed with { KeyHash = new byte[20] };
        foreach ((string what, byte[] response, uint verdict, uint count) in new[]
        {
            ("the others' lists", Response(World.Ca, another, otherIssuer, longerSerial, unmade, shortHash, own), NoScts, 0u),
            ("its own", Response(World.Ca, another, ownListed), Compliant, 2u),
            // the first single response about the leaf that carries a list: one without it passed over
            ("its own twice, the list on the second", Response(World.Ca, own, ownListed), Compliant, 2u),
        })
        {
            using var staples = new NativeStaples([response, null]);
            using TlsServerHarness server = CtServer(PlainLeaf, null, staples);
            using TlsClientHarness client = CtClient(clock, trust, logs, TlsEngine.StatusRequest | TlsEngine.CtSoft);
            Assert.True(TlsPump.Run(client, server).ClientConnected == TlsEngine.EventVerified, $"{what}: not connected");
            Assert.Equal(response, client.PeerStaples()[0]);
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == verdict && r.Count == count, $"{what}: {answer} verdict {r.Verdict} count {r.Count}");
        }
    }

    /// <summary>
    /// A staple nobody judged still lends its SCTs only when it reads: an end entity exempt from revocation (RFC 9608's
    /// noRevAvail: its status not asked, path.ocsp -2) leaves its staple unjudged, so a scripted server may staple
    /// anything - an OCSPResponse that does not read (an empty SEQUENCE), one of an error status (tryLater): the client
    /// connects (softly) with no record of the staple's (its list is not found: no single response to search), the
    /// embedded rule alone judging; a good response carrying A's and B's SCTs over the leaf lends them (compliant).
    /// </summary>
    [Fact]
    public void TakesAListOnlyFromAStapleThatReads()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Extension noRevAvail = new("2.5.29.56", [0x05, 0x00], false);
        using var exempt = new Cert(Issue(World.Ca, key, [0x56], Pki.From, To, [World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth), noRevAvail]),
            key, new X500DistinguishedName("CN=www.example.com"));
        (_, Func<byte[], byte[]> sign) = TlsTestClient.ClientSigner("p256", exempt.Key.ExportPkcs8PrivateKey());
        foreach ((string what, byte[] staple, uint verdict, uint count) in new[]
        {
            ("an OCSPResponse that does not read", new byte[] { 0x30, 0x00 }, NoScts, 0u),
            ("tryLater", new byte[] { 0x30, 0x03, 0x0A, 0x01, 0x03 }, NoScts, 0u),
            ("a good response with the list", Staple(exempt, Sent(exempt, A, B)), Compliant, 2u),
        })
        {
            using var server = new TlsTestServer { Chain = [exempt.Der, World.Ca.Der], VerifyScheme = 0x0403, Signer = sign, LeafExtensions = StatusExtension(staple) };
            using TlsClientHarness client = CtClient(clock, trust, logs, TlsEngine.StatusRequest | TlsEngine.CtSoft);
            List<TlsServerHarness.Received> answers = client.ReceiveAll(server.Answer(client.TakeOutput()));
            Assert.True(answers.Any(x => x.Event.Kind == TlsEngine.EventConnected && x.Event.Flags == TlsEngine.EventVerified),
                $"{what}: {string.Join(", ", answers.Select(x => $"{x.Event.Kind}/{x.Event.Alert}"))}");
            Assert.Equal(-2, client.Verified().Result.Path.Ocsp);              // (the end entity's status not asked)
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == verdict && r.Count == count, $"{what}: {answer} verdict {r.Verdict} count {r.Count}");
        }
    }

    /// <summary>
    /// Resumption carries a compliant verdict and nothing else (HTTPASM_TLS_TICKET_CT), a client's sessions: one whose
    /// server's SCTs complied carries the flag beside VERIFIED, and resumes under logs - RESUMED and VERIFIED, peer_ct 2
    /// with nothing judged here (its result zeroed), its hello still asking (RFC 6962 3.3.1-p4: the extension in every
    /// ClientHello, a resumption's too), its own sessions carrying the flag on; a session no logs judged, and one whose
    /// SCTs were found wanting under HTTPASM_TLS_CT_SOFT, carry VERIFIED alone - a client with logs refuses either (init's
    /// -2: start without it), softly too, while a client without logs resumes them (peer_ct 0).
    /// </summary>
    [Fact]
    [Requirement("RFC6962-3.3.1-p4")]
    public void ResumesOnlySessionsWhoseSctsComplied()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.Client.Now = World.Now;
        world.Server.Now = World.Now;
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        using var scts = new NativeOctets(Sent(PlainLeaf, A, B));

        TlsServerHarness Server(bool withScts) => CtServer(PlainLeaf, withScts ? scts : null, more: world.ServerSettings(resumed: 1));

        TlsClientHarness Client(NativeLogs? l, uint flags = 0, byte[]? session = null) =>
            World.Client(trust, world.Client, "www.example.com", flags: flags, session: session, configureMore: c =>
            {
                world.ClientSettings()(c);
                SetLogs(c, l);
            });

        byte[] Session(NativeLogs? l, uint flags, bool withScts)
        {
            using TlsServerHarness server = Server(withScts);
            using TlsClientHarness client = Client(l, flags);
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            Assert.True(client.Sessions.Count > 0, "no ticket");
            return client.Sessions[0];
        }

        byte[] judged = Session(logs, 0, true), unjudged = Session(null, 0, true), wanting = Session(logs, TlsEngine.CtSoft, false);
        Assert.Equal(TlsEngine.TicketVerified | TlsEngine.TicketCt, judged[TlsSession.Flags] & (TlsEngine.TicketVerified | TlsEngine.TicketCt));
        Assert.Equal(TlsEngine.TicketVerified, unjudged[TlsSession.Flags] & (TlsEngine.TicketVerified | TlsEngine.TicketCt));
        Assert.Equal(TlsEngine.TicketVerified, wanting[TlsSession.Flags] & (TlsEngine.TicketVerified | TlsEngine.TicketCt));

        using (TlsServerHarness server = Server(true))
        using (TlsClientHarness client = Client(logs, session: judged))
        {
            Assert.Equal(0, client.InitAnswer);
            Assert.Empty(TlsStaplingTests.HelloExtension(client.Peek(), 18) ?? throw new InvalidDataException("no signed_certificate_timestamp"));
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            (int answer, CtResult result) = client.Ct();
            Assert.Equal(2, answer);
            Assert.Equal(default, result);
            Assert.True(client.Sessions.Count > 0 && (client.Sessions[0][TlsSession.Flags] & TlsEngine.TicketCt) != 0, "the flag carried on");
        }

        foreach ((string what, byte[] session) in new[] { ("unjudged", unjudged), ("wanting", wanting) })
        {
            foreach (uint flags in new[] { 0u, TlsEngine.CtSoft })
            {
                using TlsClientHarness client = Client(logs, flags, session);
                Assert.True(client.InitAnswer == -2, $"{what}, flags {flags}: {client.InitAnswer}");
            }

            using TlsServerHarness server = Server(true);
            using TlsClientHarness plain = Client(null, session: session);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, TlsPump.Run(plain, server).ClientConnected);
            Assert.Equal(0, plain.Ct().Answer);
        }

        // a client without logs resumes a judged session as well, and answers 0 there too: it judges nothing, and a
        // session's flag is no verdict of its own
        using (TlsServerHarness server = Server(true))
        using (TlsClientHarness plain = Client(null, session: judged))
        {
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, TlsPump.Run(plain, server).ClientConnected);
            (int answer, CtResult result) = plain.Ct();
            Assert.Equal(0, answer);
            Assert.Equal(default, result);
        }
    }

    /// <summary>
    /// A server's tickets carry a compliant verdict on the client's chain (HTTPASM_TLS_TICKET_CT beside CLIENT_AUTH and
    /// VERIFIED in the sealed state): resumed at a server with logs - RESUMED and VERIFIED, peer_ct 2, its result zeroed,
    /// its new tickets carrying the flag on. A ticket a server without logs issued under the same keys, or one whose
    /// client's SCTs a soft server found wanting, is passed over by a server with logs: a full handshake, the chain
    /// judged anew (peer_ct 1); a server without logs resumes the wanting one (peer_ct 0).
    /// </summary>
    [Fact]
    public void ResumesOnlyTicketsWhoseSctsComplied()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.Client.Now = World.Now;
        world.Server.Now = World.Now;
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();

        TlsServerHarness Server(NativeLogs? l, uint flags = 0) =>
            World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | flags, trust: trust, configureMore: c =>
            {
                world.ServerSettings(resumed: 1)(c);
                SetLogs(c, l);
            });

        TlsClientHarness Client(Cert leaf, byte[]? session = null) =>
            World.Client(null, world.Client, "www.example.com", key: leaf, chain: [leaf.Der, World.Ca.Der], session: session,
                configureMore: world.ClientSettings());

        byte State(byte[] session) => TlsResumptionTests.OpenTicket(TlsSession.TicketOf(session), world.Added[^1].Secret)[1];

        byte[] Ticket(NativeLogs? l, uint flags, Cert leaf)
        {
            using TlsServerHarness server = Server(l, flags);
            using TlsClientHarness client = Client(leaf);
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            Assert.True(client.Sessions.Count > 0, "no ticket");
            return client.Sessions[0];
        }

        const byte Authenticated = TlsEngine.TicketClientAuth | TlsEngine.TicketVerified;
        byte[] judged = Ticket(logs, 0, ClientEmbeddedLeaf), unjudged = Ticket(null, 0, ClientEmbeddedLeaf),
            wanting = Ticket(logs, TlsEngine.CtSoft, ClientPlainLeaf);
        Assert.Equal(Authenticated | TlsEngine.TicketCt, State(judged) & (Authenticated | TlsEngine.TicketCt));
        Assert.Equal(Authenticated, State(unjudged) & (Authenticated | TlsEngine.TicketCt));
        Assert.Equal(Authenticated, State(wanting) & (Authenticated | TlsEngine.TicketCt));

        using (TlsServerHarness server = Server(logs))
        using (TlsClientHarness client = Client(ClientEmbeddedLeaf, judged))
        {
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            (int answer, CtResult result) = server.Ct();
            Assert.Equal(2, answer);
            Assert.Equal(default, result);
            Assert.True(client.Sessions.Count > 0 && (State(client.Sessions[0]) & TlsEngine.TicketCt) != 0, "the flag carried on");
        }

        foreach ((string what, byte[] ticket, Cert leaf, uint flags, uint verdict) in new[]
        {
            ("unjudged", unjudged, ClientEmbeddedLeaf, 0u, Compliant),
            ("wanting", wanting, ClientPlainLeaf, TlsEngine.CtSoft, NoScts),
        })
        {
            using TlsServerHarness server = Server(logs, flags);
            using TlsClientHarness client = Client(leaf, ticket);
            Assert.True(TlsPump.Run(client, server).ServerConnected == TlsEngine.EventVerified, $"{what}: not passed over");
            (int answer, CtResult result) = server.Ct();
            Assert.True(answer == 1 && result.Verdict == verdict, $"{what}: {answer} {result.Verdict}");
        }

        using (TlsServerHarness server = Server(null))
        using (TlsClientHarness client = Client(ClientPlainLeaf, wanting))
        {
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            Assert.Equal(0, server.Ct().Answer);
        }
    }

    /// <summary>
    /// (M3 step 9b) <see cref="ResumesOnlyTicketsWhoseSctsComplied"/> over TLS 1.2 (a server of TLS 1.2 alone,
    /// HTTPASM_TLS_TLS12_ONLY, and our client): the TLS 1.2 server's ticket (HTTPASM_TLS_TICKET_TLS12) carries the
    /// compliant verdict on the client's chain - its SCTs embedded, the TLS source a TLS 1.2 Certificate has no place
    /// for - beside CLIENT_AUTH and VERIFIED; a server with logs grants the abbreviated handshake to that ticket alone
    /// (RESUMED and VERIFIED, peer_ct 2, the renewed ticket carrying the flag on) and judges the unjudged and the
    /// wanting ones' chains anew in a full handshake; a server without logs resumes the wanting one.
    /// </summary>
    [Fact]
    public void ResumesOnlyTicketsWhoseSctsCompliedOverTls12()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        world.Client.Now = World.Now;
        world.Server.Now = World.Now;
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();

        TlsServerHarness Server(NativeLogs? l, uint flags = 0) =>
            World.Server(World.ServerChain, flags: TlsEngine.ClientAuthRequire | TlsEngine.Tls12Only | flags, trust: trust, configureMore: c =>
            {
                world.ServerSettings(resumed: 1)(c);
                SetLogs(c, l);
            });

        TlsClientHarness Client(Cert leaf, byte[]? session = null) =>
            World.Client(null, world.Client, "www.example.com", key: leaf, chain: [leaf.Der, World.Ca.Der], session: session,
                configureMore: world.ClientSettings());

        byte State(byte[] session) => TlsResumptionTests.OpenTicket(TlsSession.TicketOf(session), world.Added[^1].Secret)[1];

        byte[] Ticket(NativeLogs? l, uint flags, Cert leaf)
        {
            using TlsServerHarness server = Server(l, flags);
            using TlsClientHarness client = Client(leaf);
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            Assert.Equal(0x0303, server.Version());
            Assert.True(client.Sessions.Count > 0, "no ticket");
            return client.Sessions[0];
        }

        const byte Authenticated = TlsEngine.TicketClientAuth | TlsEngine.TicketVerified;
        byte[] judged = Ticket(logs, 0, ClientEmbeddedLeaf), unjudged = Ticket(null, 0, ClientEmbeddedLeaf),
            wanting = Ticket(logs, TlsEngine.CtSoft, ClientPlainLeaf);
        Assert.Equal(TlsEngine.TicketTls12 | Authenticated | TlsEngine.TicketCt, State(judged) & (TlsEngine.TicketTls12 | Authenticated | TlsEngine.TicketCt));
        Assert.Equal(TlsEngine.TicketTls12 | Authenticated, State(unjudged) & (TlsEngine.TicketTls12 | Authenticated | TlsEngine.TicketCt));
        Assert.Equal(TlsEngine.TicketTls12 | Authenticated, State(wanting) & (TlsEngine.TicketTls12 | Authenticated | TlsEngine.TicketCt));

        using (TlsServerHarness server = Server(logs))
        using (TlsClientHarness client = Client(ClientEmbeddedLeaf, judged))
        {
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            (int answer, CtResult result) = server.Ct();
            Assert.Equal(2, answer);
            Assert.Equal(default, result);
            Assert.True(client.Sessions.Count > 0 && (State(client.Sessions[^1]) & TlsEngine.TicketCt) != 0, "the flag carried on");
        }

        foreach ((string what, byte[] ticket, Cert leaf, uint flags, uint verdict) in new[]
        {
            ("unjudged", unjudged, ClientEmbeddedLeaf, 0u, Compliant),
            ("wanting", wanting, ClientPlainLeaf, TlsEngine.CtSoft, NoScts),
        })
        {
            using TlsServerHarness server = Server(logs, flags);
            using TlsClientHarness client = Client(leaf, ticket);
            Assert.True(TlsPump.Run(client, server).ServerConnected == TlsEngine.EventVerified, $"{what}: not passed over");
            (int answer, CtResult result) = server.Ct();
            Assert.True(answer == 1 && result.Verdict == verdict, $"{what}: {answer} {result.Verdict}");
        }

        using (TlsServerHarness server = Server(null))
        using (TlsClientHarness client = Client(ClientPlainLeaf, wanting))
        {
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventVerified, TlsPump.Run(client, server).ServerConnected);
            Assert.Equal(0, server.Ct().Answer);
        }
    }

    /// <summary>
    /// The judgment in the handshake's other shapes: after a HelloRetryRequest (the server's one group, secp256r1, which
    /// the client's first hello shares no key for: the second hello asks again, and the server's one Certificate carries
    /// the list); and behind ECH (RFC 9849) - accepted, the inner hello asks and the inner server's SCTs comply; rejected,
    /// the outer hello asked too, so the client-facing server's chain is judged (for the public name) before the client
    /// ends with ech_required - peer_ct 1, compliant, either way.
    /// </summary>
    /// <param name="shape">"retry", "ech accepted" or "ech rejected".</param>
    /// <exception cref="ArgumentOutOfRangeException">A shape this test does not know.</exception>
    [Theory]
    [InlineData("retry")]
    [InlineData("ech accepted")]
    [InlineData("ech rejected")]
    public void JudgesInEveryHandshakeShape(string shape)
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        if (shape == "retry")
        {
            using var scts = new NativeOctets(Sent(PlainLeaf, A, B));
            using TlsServerHarness server = CtServer(PlainLeaf, scts, more: c =>
            {
                c->Groups[0] = TlsEngine.Secp256r1;
                c->GroupCount = 1;
            });
            using TlsClientHarness client = CtClient(clock, trust, logs);
            Assert.Equal(TlsEngine.EventVerified, TlsPump.Run(client, server).ClientConnected);
            Assert.Equal((uint)TlsEngine.Secp256r1, client.Negotiated().Group);
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == Compliant && r.Delivered == 2, $"{answer} {r.Verdict}");
            return;
        }

        bool accepted = shape switch
        {
            "ech accepted" => true,
            "ech rejected" => false,
            _ => throw new ArgumentOutOfRangeException(nameof(shape)),
        };
        string named = accepted ? "secret.example" : "public.example";
        using Cert leaf = World.Ca.IssueLeaf("CN=leaf", Pki.SubjectAltName(Gn.Dns(named)), Pki.ExtendedKeyUsage(ValidationPki.ServerAuth));
        byte[] list = Sent(leaf, A, B);
        using var native = new NativeOctets(list);
        EchKey key = EchKey.Make();
        using EchKeyRing ring = EchKeyRing.Of(accepted ? key : EchKey.Make(configId: 9));
        byte[][] chain = [leaf.Der, World.Ca.Der];
        using TlsServerHarness echServer = World.Server(chain, leaf, certificateExtra: Extra(chain, null, list.Length), configureMore: c =>
        {
            ring.Install(c);
            c->Scts = native.Pointer;
            c->SctsLength = (nuint)native.Length;
        });
        using TlsClientHarness echClient = World.Client(trust, clock, "secret.example", flags: TlsEngine.ClientEch,
            echConfigs: EchReference.List(key.Config), configureMore: c => SetLogs(c, logs));
        Assert.Equal(0, echClient.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(echClient, echServer);
        if (accepted)
        {
            Assert.Equal(TlsEngine.EventVerified, seen.ClientConnected);
            Assert.Equal(TlsEngine.EchAccepted, echClient.Ech().State);
        }
        else
        {
            Assert.True(seen.ClientAlert == TlsEngine.AlertEchRequired, $"alert {seen.ClientAlert}");
        }

        (int echAnswer, CtResult echResult) = echClient.Ct();
        Assert.True(echAnswer == 1 && echResult.Verdict == Compliant && echResult.Delivered == 2, $"{shape}: {echAnswer} {echResult.Verdict}");
    }

    /// <summary>
    /// Writes tests/native/transparency_tls.h (HTTPASM_CT_TLS_FIXTURES names the file): the native checks' fixtures for a
    /// TLS handshake whose client judges SCTs (M3 8b) - a P-256 root, CA and end entity for www.example.com (serverAuth,
    /// valid <see cref="Pki.From"/> to <see cref="Pki.To"/>) with the end entity's key as PKCS#8, an RSA-2048 log's and a
    /// P-256 log's keys, a TLS SCT list of one SCT each over the end entity (x509 entries, stamped a minute before
    /// TT_TIME), and TT_TIME (<see cref="Pki.Now"/>). A header apart from 8a's transparency.h, whose RSA key would churn.
    /// Explicit: the header is committed; run this when the fixtures must change (every key is new each run).
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_CT_TLS_FIXTURES is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheNativeTlsFixtures()
    {
        string file = Environment.GetEnvironmentVariable("HTTPASM_CT_TLS_FIXTURES")
            ?? throw new InvalidOperationException("HTTPASM_CT_TLS_FIXTURES: tests/native/transparency_tls.h's path");
        using Cert root = Pki.Root("CN=CT Native Root");
        using Cert ca = root.IssueCa("CN=CT Native CA");
        using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        byte[] leaf = Issue(ca, key, [0x71], Pki.From, Pki.To,
            [Pki.SubjectAltName(Gn.Dns("www.example.com")), Pki.ExtendedKeyUsage(ValidationPki.ServerAuth)]);
        using var rsa = new TestLog(LogKind.Rsa2048);
        using var p256 = new TestLog(LogKind.P256);
        ulong stamp = (ulong)Pki.Now * 1000 - 60_000;
        byte[] scts = List(V1Sct(rsa, stamp, V1X509Entry(stamp, leaf, []), []), V1Sct(p256, stamp, V1X509Entry(stamp, leaf, []), []));
        static string Array(string name, byte[] octets) =>
            $"static const uint8_t {name}[{octets.Length}] = {{\n{string.Join(",\n", octets.Chunk(16).Select(c => "    " + string.Join(", ", c.Select(o => $"0x{o:x2}"))))}\n}};\n";
        var text = new System.Text.StringBuilder();
        text.Append("/*\n * transparency_tls.h - M3 step 8b's native fixtures (TlsCtTests.WritesTheNativeTlsFixtures writes this file: do not\n");
        text.Append(" * edit): a P-256 root, CA and end entity for www.example.com with the end entity's key (PKCS#8), an RSA-2048 log's and\n");
        text.Append(" * a P-256 log's keys, a TLS SCT list of one SCT each over the end entity, and the time a client judges them at.\n */\n");
        text.Append("#ifndef HTTPASM_TESTS_TRANSPARENCY_TLS_H\n#define HTTPASM_TESTS_TRANSPARENCY_TLS_H\n\n#include <stdint.h>\n\n");
        text.Append(System.Globalization.CultureInfo.InvariantCulture, $"#define TT_TIME {Pki.Now}ll\n\n");
        text.Append(Array("tt_root", root.Der)).Append(Array("tt_ca", ca.Der)).Append(Array("tt_leaf", leaf));
        text.Append(Array("tt_key", key.ExportPkcs8PrivateKey())).Append(Array("tt_log_rsa", rsa.Spki)).Append(Array("tt_log_p256", p256.Spki));
        text.Append(Array("tt_scts", scts));
        text.Append("\n#endif\n");
        File.WriteAllText(file, text.ToString().Replace("\r\n", "\n", StringComparison.Ordinal));
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------

    /// <summary>
    /// A leaf that may delegate (RFC 9345's DelegationUsage, keyUsage digitalSignature) under World.Ca for World's names,
    /// and a P-256 delegated credential it signed, expiring three days after <see cref="Pki.Now"/>.
    /// </summary>
    /// <returns>The leaf (the caller disposes it), its credential for the harness, the DelegatedCredential's octets and
    /// the credential key's PKCS#8.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">The credential was not made.</exception>
    private static (Cert Leaf, TlsInteropTests.Credential Credential, byte[] Dc, byte[] DcKey) Delegating()
    {
        Cert leaf = World.Ca.IssueLeaf("CN=www.example.com", World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth),
            new X509Extension("1.3.6.1.4.1.44363.44", [0x05, 0x00], false), Pki.KeyUsage(X509KeyUsageFlags.DigitalSignature));
        var credential = new TlsInteropTests.Credential(leaf.Key.ExportPkcs8PrivateKey(), leaf.Der);
        (byte[] dcKey, byte[] spki) = Delegation.Key("p256");
        uint validTime = (uint)(Pki.Now - Pki.From.ToUnixTimeSeconds() + (3 * 86400));
        (long made, byte[] dc) = Delegation.Make(credential, spki, 0x0403, 0x0403, validTime);
        Assert.True(made > 0, $"no credential: {made}");
        return (leaf, credential, dc, dcKey);
    }

    /// <summary>
    /// Pages of room ending against an inaccessible page: octets placed to end at the guard let a test prove a function
    /// never writes or reads past them - a step past faults and kills the test process instead of passing silently.
    /// <see cref="GuardedBuffer"/> for more than one page.
    /// </summary>
    /// <remarks>Linux only (mmap and mprotect). Dispose unmaps every page.</remarks>
    private sealed class GuardedRoom : IDisposable
    {
        /// <summary>The mapping's first page.</summary>
        private readonly nint mapping;

        /// <summary>The mapping's octets, the guard page included.</summary>
        private readonly nuint mapped;

        /// <summary>Maps enough pages for the octets, and one inaccessible page after them.</summary>
        /// <param name="octets">The room's octets.</param>
        /// <exception cref="InvalidOperationException">mmap or mprotect failed (the errno in the message).</exception>
        public GuardedRoom(nuint octets)
        {
            nuint pages = (octets + GuardedBuffer.PageSize - 1) / GuardedBuffer.PageSize;
            mapped = (pages + 1) * GuardedBuffer.PageSize;
            mapping = Native.Mmap(0, mapped, Native.ProtReadWrite, Native.MapPrivateAnonymous, -1, 0);
            if (mapping == -1)
            {
                throw new InvalidOperationException($"mmap failed: errno {Marshal.GetLastPInvokeError()}");
            }

            if (Native.Mprotect(mapping + (nint)(pages * GuardedBuffer.PageSize), GuardedBuffer.PageSize, Native.ProtNone) != 0)
            {
                int errno = Marshal.GetLastPInvokeError();
                _ = Native.Munmap(mapping, mapped);         // best effort: the failure below is what matters
                throw new InvalidOperationException($"mprotect failed: errno {errno}");
            }

            Pointer = (byte*)(mapping + (nint)(pages * GuardedBuffer.PageSize) - (nint)octets);
        }

        /// <summary>The room's first octet: the guard page starts right after its last.</summary>
        public byte* Pointer { get; }

        /// <summary>Unmaps every page.</summary>
        public void Dispose() => _ = Native.Munmap(mapping, mapped);
    }

    /// <summary>
    /// A leaf under World.Ca for www.example.com (World's names) with an extKeyUsage, valid from <see cref="Pki.From"/> to
    /// <see cref="To"/>, its SCTs from the logs given embedded: the precertificate's TBSCertificate - the certificate's
    /// without the list, issued with the same serial, validity, key and extensions - signed as a precert_entry, each SCT
    /// stamped <see cref="Stamped"/>.
    /// </summary>
    /// <param name="serial">Its serial (one a leaf: a staple's single response finds it by it).</param>
    /// <param name="purpose">Its extKeyUsage's purpose.</param>
    /// <param name="logs">The logs whose SCTs it embeds (none: no list).</param>
    /// <returns>The leaf, with its key.</returns>
    private static Cert Leaf(byte[] serial, string purpose, params TestLog[] logs)
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        X509Extension[] extensions = [World.Names, Pki.ExtendedKeyUsage(purpose)];
        byte[] der = Issue(World.Ca, key, serial, Pki.From, To, extensions);
        if (logs.Length > 0)
        {
            byte[] precert = Tbs(der);
            byte[][] scts = [.. logs.Select(log => V1Sct(log, Stamped, V1PrecertEntry(Stamped, CaSpki, precert, []), []))];
            der = Issue(World.Ca, key, serial, Pki.From, To, [.. extensions, ListExtension(List(scts))]);
        }

        return new Cert(der, key, new X500DistinguishedName("CN=www.example.com"));
    }

    /// <summary>The logs in native memory: A, B, C usable, of operators 1, 2 and 3 - or B of A's.</summary>
    /// <param name="oneOperator">B under operator 1.</param>
    /// <returns>The logs (dispose them after the connections).</returns>
    private static NativeLogs Logs(bool oneOperator = false) =>
        new([(A.Spki, null, 1, Usable, 0, 0, 0), (B.Spki, null, oneOperator ? 1u : 2u, Usable, 0, 0, 0), (C.Spki, null, 3, Usable, 0, 0, 0)]);

    /// <summary>A log's v1 SCT over a certificate as an x509_entry (what a TLS extension or a staple delivers).</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="log">The log.</param>
    /// <returns>The SCT's octets.</returns>
    private static byte[] Sct(Cert certificate, TestLog log) => V1Sct(log, Stamped, V1X509Entry(Stamped, certificate.Der, []), []);

    /// <summary>A SignedCertificateTimestampList of the logs' SCTs over a certificate.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="logs">The logs, in order.</param>
    /// <returns>The list's TLS encoding.</returns>
    private static byte[] Sent(Cert certificate, params TestLog[] logs) => List([.. logs.Select(log => Sct(certificate, log))]);

    /// <summary>The CA's good OCSP response about a leaf, its single response carrying an SCT list (RFC 6962 3.3's
    /// 1.3.6.1.4.1.11129.2.4.5: the list's TLS encoding in an OCTET STRING) or none.</summary>
    /// <param name="leaf">The leaf.</param>
    /// <param name="list">The list, or null.</param>
    /// <returns>The response's DER.</returns>
    private static byte[] Staple(Cert leaf, byte[]? list)
    {
        OcspSingleSpec single = Single(leaf, World.Ca);
        if (list is null)
        {
            return Response(World.Ca, single);
        }

        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        w.WriteOctetString(list);
        return Response(World.Ca, single with { Extensions = [new(OcspSctOid, false, w.Encode())] });
    }

    /// <summary>A configuration's CT logs, or none.</summary>
    /// <param name="c">A server configuration.</param>
    /// <param name="logs">The logs, or null.</param>
    private static void SetLogs(TlsServerConfig* c, NativeLogs? logs)
    {
        c->CtLogs = logs is null ? null : logs.Logs;
        c->CtLogCount = logs is null ? 0 : (nuint)logs.Count;
    }

    /// <summary>A configuration's CT logs, or none.</summary>
    /// <param name="c">A client configuration.</param>
    /// <param name="logs">The logs, or null.</param>
    private static void SetLogs(TlsClientConfig* c, NativeLogs? logs)
    {
        c->CtLogs = logs is null ? null : logs.Logs;
        c->CtLogCount = logs is null ? 0 : (nuint)logs.Count;
    }

    /// <summary>
    /// A validating client for www.example.com judging the server's SCTs by the logs (null: none - the store alone);
    /// with HTTPASM_TLS_STATUS_REQUEST among its flags the end entity's staple is judged, hard (the server staples the
    /// leaf's alone).
    /// </summary>
    /// <param name="clock">Its clock.</param>
    /// <param name="trust">Its store.</param>
    /// <param name="logs">The logs, or null.</param>
    /// <param name="flags">Its configuration's flags.</param>
    /// <param name="more">More fields, after the logs.</param>
    /// <returns>The client.</returns>
    private static TlsClientHarness CtClient(TlsClock clock, NativeTrust trust, NativeLogs? logs, uint flags = 0, ClientConfigSetter? more = null) =>
        World.Client(trust, clock, "www.example.com", flags: flags, configureMore: c =>
        {
            SetLogs(c, logs);
            if ((flags & TlsEngine.StatusRequest) != 0)
            {
                c->Revocation = EndEntity;
            }

            more?.Invoke(c);
        });

    /// <summary>A server sending [leaf, World.Ca] with the leaf's key: its SCT list and staples when given, its init
    /// buffer holding every twin (<see cref="Extra"/>) unless told otherwise.</summary>
    /// <param name="leaf">The leaf.</param>
    /// <param name="scts">Its SCT list, or null.</param>
    /// <param name="staples">Its staples, or null.</param>
    /// <param name="more">More fields (a tickets world's, groups, compression).</param>
    /// <param name="extra">The init buffer's octets past the plain message's (-1: <see cref="Extra"/>'s).</param>
    /// <returns>The server (its ConfigAnswer says whether init took it).</returns>
    private static TlsServerHarness CtServer(Cert leaf, NativeOctets? scts, NativeStaples? staples = null, ConfigSetter? more = null, int extra = -1)
    {
        byte[][] chain = [leaf.Der, World.Ca.Der];
        return World.Server(chain, leaf, certificateExtra: extra >= 0 ? extra : Extra(chain, staples?.Responses, scts?.Length ?? 0),
            configureMore: c =>
            {
                staples?.Set(c);
                if (scts is not null)
                {
                    c->Scts = scts.Pointer;
                    c->SctsLength = (nuint)scts.Length;
                }

                more?.Invoke(c);
            });
    }

    /// <summary>
    /// The init buffer's octets past the plain Certificate message's for a chain, its staples, an SCT list and a
    /// credential: every variant made after it (ha_tls_config_variant's layout - bit 1 the credential's extension, bit 2
    /// each response's status_request, bit 4 the list's extension), a variant whose bit has nothing to carry not made.
    /// </summary>
    /// <param name="chain">The chain.</param>
    /// <param name="staples">Its responses, one a certificate (null: none).</param>
    /// <param name="scts">The SCT list's octets (0: none).</param>
    /// <param name="credential">The credential's octets (0: none).</param>
    /// <returns>The octets.</returns>
    internal static int Extra(byte[][] chain, IReadOnlyList<byte[]?>? staples, int scts, int credential = 0)
    {
        int plain = 8 + chain.Sum(c => c.Length + 5);
        int stapled = staples?.Sum(s => s is null ? 0 : 8 + s.Length) ?? 0;
        int total = 0;
        for (int variant = 1; variant < 8; variant++)
        {
            if (((variant & 1) != 0 && credential == 0) || ((variant & 2) != 0 && stapled == 0) || ((variant & 4) != 0 && scts == 0))
            {
                continue;
            }

            total += plain + ((variant & 1) != 0 ? 4 + credential : 0) + ((variant & 2) != 0 ? stapled : 0) + ((variant & 4) != 0 ? 4 + scts : 0);
        }

        return total;
    }

    /// <summary>A Certificate message with an empty context over a chain, each entry's extensions block given (none past
    /// the blocks).</summary>
    /// <param name="chain">The certificates.</param>
    /// <param name="extensions">Each entry's block contents, in order.</param>
    /// <returns>The message.</returns>
    private static byte[] CertificateMessage(byte[][] chain, params byte[][] extensions)
    {
        var list = new List<byte>();
        for (int i = 0; i < chain.Length; i++)
        {
            list.AddRange(TlsTestClient.U24(chain[i].Length));
            list.AddRange(chain[i]);
            list.AddRange(TlsTestClient.V16(i < extensions.Length ? extensions[i] : []));
        }

        return TlsTestClient.Message(11, [0, .. TlsTestClient.U24(list.Count), .. list]);
    }

    /// <summary>Each CertificateEntry's extensions block (contents, no length) of a Certificate message, in order.</summary>
    /// <param name="message">The message, its header included.</param>
    /// <returns>The blocks.</returns>
    private static List<byte[]> EntryExtensions(byte[] message)
    {
        var blocks = new List<byte[]>();
        int at = 4 + 1 + message[4];                                        // the header, the context
        int end = at + 3 + ((message[at] << 16) | (message[at + 1] << 8) | message[at + 2]);
        at += 3;
        while (at < end)
        {
            at += 3 + ((message[at] << 16) | (message[at + 1] << 8) | message[at + 2]);
            int n = (message[at] << 8) | message[at + 1];
            blocks.Add(message[(at + 2)..(at + 2 + n)]);
            at += 2 + n;
        }

        return blocks;
    }

    /// <summary>signed_certificate_timestamp (18) carrying a list as its data.</summary>
    /// <param name="list">The list's TLS encoding.</param>
    /// <returns>The extension.</returns>
    private static byte[] SctExtension(byte[] list) => [0, 18, .. TlsTestClient.V16(list)];

    /// <summary>status_request (5) carrying an OCSPResponse (RFC 6066 8's CertificateStatus: ocsp, its uint24 length).</summary>
    /// <param name="response">The response.</param>
    /// <returns>The extension.</returns>
    private static byte[] StatusExtension(byte[] response) => [0, 5, .. TlsTestClient.V16([1, .. TlsTestClient.U24(response.Length), .. response])];

    /// <summary>Octets, or none.</summary>
    /// <param name="on">Whether they are wanted.</param>
    /// <param name="octets">The octets.</param>
    /// <returns><paramref name="octets"/>, or an empty array.</returns>
    private static byte[] When(bool on, byte[] octets) => on ? octets : [];

    /// <summary>A list of exactly so many octets: its length, then one SCT of the rest (its contents zero: what init
    /// checks is the shape).</summary>
    /// <param name="octets">The list's octets: 5 to 65,537 make a true list; past that its 2-octet length wraps, which
    /// init refuses by the octets alone before it reads a field.</param>
    /// <returns>The list.</returns>
    private static byte[] ListOf(int octets)
    {
        int item = octets - 4;
        return [(byte)((octets - 2) >> 8), (byte)(octets - 2), (byte)(item >> 8), (byte)item, .. new byte[item]];
    }
}
