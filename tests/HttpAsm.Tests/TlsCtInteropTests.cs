using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Xunit;
using static HttpAsm.Tests.Cts;
using static HttpAsm.Tests.Ocsps;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// Certificate Transparency in the engines (M3 steps 8b and 8c) against OpenSSL's command-line tools, each way, in both
/// versions the suite has: the PATH's openssl (3.0.13 in the WSL image and on CI's runners) and tests/interop/openssl's
/// 3.5.9 (HTTPASM_OPENSSL35: its rows skip without it, or fail with HTTPASM_REQUIRE_OPENSSL35=1) - an implementation of
/// RFC 6962 written apart from ours and from the tests' <see cref="Cts"/>. openssl s_client -ct, given the test logs
/// (-ctlogfile), validates the SCTs our server sends - in its leaf's CertificateEntry, in its staple, the certificate's
/// own - and prints each one's status; our client judges what openssl s_server sends (-serverinfo's SCT list in its
/// TLS 1.3 Certificate, its -status_file's staple); s_client takes our server's CertificateRequest asking for its SCTs
/// (RFC 9846's table puts signed_certificate_timestamp in CH, CR and CT). OpenSSL validates SCTs only over a chain it verified: s_client
/// verifies ours at <see cref="Pki.Now"/> (-attime), while its CT policy reads the real clock - every SCT here is stamped
/// a day before <see cref="Pki.Now"/>, so in its past either way.
/// </summary>
public sealed unsafe class TlsCtInteropTests
{
    /// <summary>HTTPASM_CT_COMPLIANT and _NO_SCTS.</summary>
    private const uint Compliant = 0, NoScts = 1;

    /// <summary>HTTPASM_SCT_TLS and _OCSP: a record's source.</summary>
    private const byte Tls = 2, Ocsp = 3;

    /// <summary>RFC 6962 3.3's OCSP extension carrying a single response's SCT list.</summary>
    private const string OcspSctOid = "1.3.6.1.4.1.11129.2.4.5";

    /// <summary>The PKI every test here shares (made once: keys are slow to make).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>Every SCT's timestamp: a day before <see cref="Pki.Now"/> (ms).</summary>
    private static readonly ulong Stamped = (ulong)(Pki.Now - 86400) * 1000;

    /// <summary>The logs (operators 1 and 2) and one OpenSSL is not told of.</summary>
    private static readonly TestLog A = new(LogKind.P256), B = new(LogKind.P256), Stranger = new(LogKind.P256);

    /// <summary>The server's leaf: World's names and serverAuth, valid 180 days from <see cref="Pki.From"/>, with A's and
    /// B's SCTs embedded (precert entries over the CA's key).</summary>
    private static readonly Cert EmbeddedLeaf = Leaf([0x61], A, B);

    /// <summary>The server's leaf with no SCT of its own.</summary>
    private static readonly Cert PlainLeaf = Leaf([0x62]);

    /// <summary>The two OpenSSL versions: "PATH" (the PATH's openssl) and "3.5.9" (HTTPASM_OPENSSL35's).</summary>
    /// <returns>Their names.</returns>
    public static TheoryData<string> EachOpenSsl() => ["PATH", "3.5.9"];

    /// <summary>Each version with each source our server delivers SCTs by.</summary>
    /// <returns>The rows.</returns>
    public static TheoryData<string, string> EachOpenSslSource()
    {
        var rows = new TheoryData<string, string>();
        foreach (string version in new[] { "PATH", "3.5.9" })
        {
            foreach (string source in new[] { "tls", "staple", "embedded", "one forged", "an unknown log's" })
            {
                rows.Add(version, source);
            }
        }

        return rows;
    }

    /// <summary>
    /// s_client -ct against our server (the full report: -brief prints no SCT): the SCTs it delivers, each validated by
    /// OpenSSL against the test logs and printed with its status - two in the leaf's CertificateEntry ("tls": our SCT
    /// twin's extension, which OpenSSL's TLS 1.3 client reads in the end entity's entry), two in its staple's single
    /// response ("staple": s_client -ct asks for the staple too, and our stapled twin answers), the certificate's own
    /// two ("embedded": OpenSSL rebuilding the precertificate as our client does); one signed over another certificate
    /// is "invalid" beside a valid one, and a log OpenSSL is not told of is "unknown log" - the verdicts our client gives
    /// the same SCTs (SIGNATURE, UNKNOWN_LOG).
    /// </summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    /// <param name="source">The case.</param>
    /// <exception cref="ArgumentOutOfRangeException">A case this test does not know (a typo in its data).</exception>
    [Theory]
    [MemberData(nameof(EachOpenSslSource))]
    [Requirement("RFC6962-3-p2#3", "RFC6962-3.3-p10#2", "RFC6962-3.3.1-p3")]
    public void SendsSctsOpenSslValidates(string version, string source)
    {
        string openssl = OpenSsl(version);
        Cert leaf = source == "embedded" ? EmbeddedLeaf : PlainLeaf;
        byte[]? list = source switch
        {
            "tls" => Sent(PlainLeaf, A, B),
            "staple" or "embedded" => null,
            "one forged" => List(V1Sct(A, Stamped, V1X509Entry(Stamped, EmbeddedLeaf.Der, []), []), Sct(PlainLeaf, B)),
            "an unknown log's" => List(Sct(PlainLeaf, Stranger), Sct(PlainLeaf, B)),
            _ => throw new ArgumentOutOfRangeException(nameof(source)),
        };
        byte[]? staple = source == "staple" ? Staple(PlainLeaf, Sent(PlainLeaf, A, B)) : null;
        using var files = new Scratch();
        string logFile = files.Write("ct.cnf", LogFile());
        string root = files.Write("root.pem", Scratch.Pem(World.Root.Der));
        using NativeOctets? scts = list is null ? null : new NativeOctets(list);
        using var staples = new NativeStaples([staple, null]);
        byte[][] chain = [leaf.Der, World.Ca.Der];
        int extra = TlsCtTests.Extra(chain, staple is null ? null : staples.Responses, list?.Length ?? 0);
        // the forged case's s_client ends by itself (its CT error left queued): no line is written to it, which would race
        // its exit (a broken pipe: the coverage gate's run of 2026-12-04)
        string[] lines = source == "one forged" ? [] : ["hello from s_client\n"];
        TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(new TlsInteropTests.Credential(leaf.Key.ExportPkcs8PrivateKey(), leaf.Der),
            $"-ct -ctlogfile {logFile} -CAfile {root} -attime {Pki.Now}", lines, chain: chain, certificateExtra: extra,
            configure: c =>
            {
                if (staple is not null)
                {
                    staples.Set(c);
                }

                if (scts is not null)
                {
                    c->Scts = scts.Pointer;
                    c->SctsLength = (nuint)scts.Length;
                }
            },
            openssl: openssl, brief: false);
        string report = run.Out;
        if (source == "one forged")
        {
            // OpenSSL's own judgment of the forged SCT leaves its reason on the error queue (SCT_CTX_verify), which
            // s_client's next read takes for a failure: the session is reported, the echo never comes - OpenSSL's way,
            // both versions
            Assert.True(run.Err.Contains("sct invalid signature", StringComparison.Ordinal), $"{source}: OpenSSL's reason\n{run.Err}");
        }
        else
        {
            Assert.True(report.Contains("hello from s_client", StringComparison.Ordinal), $"{source}: no echo\n{report}\n{run.Err}");
        }

        Assert.True(report.Contains("Verify return code: 0 (ok)", StringComparison.Ordinal), $"{source}: the chain did not verify\n{report}");
        Assert.True(report.Contains("SCTs present (2)", StringComparison.Ordinal), $"{source}: not two SCTs\n{report}");
        (int valid, int invalid, int unknown) = (Count(report, "SCT validation status: valid"), Count(report, "SCT validation status: invalid"),
            Count(report, "SCT validation status: unknown log"));
        (int, int, int) expected = source switch
        {
            "one forged" => (1, 1, 0),
            "an unknown log's" => (1, 0, 1),
            _ => (2, 0, 0),
        };
        Assert.True((valid, invalid, unknown) == expected, $"{source}: valid {valid}, invalid {invalid}, unknown {unknown}\n{report}");
    }

    /// <summary>
    /// Our client asking openssl s_server, which sends the SCT list its -serverinfo names (a SERVERINFOV2 block for the
    /// TLS 1.3 Certificate, sent to a ClientHello that offers signed_certificate_timestamp: OpenSSL's way for a server to
    /// deliver SCTs) in the leaf's entry, or the staple its -status_file names: our client judges the SCTs that came -
    /// compliant by the delivered rule (two logs, two operators), CONNECTED with VERIFIED, peer_ct 1 with each record's
    /// source; a server sending none ends the handshake certificate_unknown, which s_server reports, and a soft client
    /// connects with NO_SCTS recorded.
    /// </summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    [Theory]
    [MemberData(nameof(EachOpenSsl))]
    [Requirement("RFC6962-3-p2#4", "RFC6962-3.3-p10#1", "RFC6962-3.3.1-p2")]
    public void JudgesOpenSslsScts(string version)
    {
        string openssl = OpenSsl(version);
        using var files = new Scratch();
        string chain = files.Write("chain.pem", Scratch.Pem(World.Ca.Der));
        // SERVERINFOV2: the extension's contexts (SSL_EXT_CLIENT_HELLO 0x80 | SSL_EXT_TLS1_3_CERTIFICATE 0x1000), its
        // type and its data
        byte[] list = Sent(PlainLeaf, A, B);
        byte[] info = [0, 0, 0x10, 0x80, 0, 18, (byte)(list.Length >> 8), (byte)list.Length, .. list];
        string serverInfo = files.Write("sct.pem", "-----BEGIN SERVERINFOV2 FOR CT-----\n" +
            Convert.ToBase64String(info, Base64FormattingOptions.InsertLineBreaks) + "\n-----END SERVERINFOV2 FOR CT-----\n");
        string status = files.Write("staple.der", Staple(PlainLeaf, Sent(PlainLeaf, A, B)));
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        var credential = new TlsInteropTests.Credential(PlainLeaf.Key.ExportPkcs8PrivateKey(), PlainLeaf.Der);
        foreach ((string what, string arguments, uint flags, byte source) in new[]
        {
            ("its serverinfo", $"-cert_chain {chain} -serverinfo {serverInfo}", 0u, Tls),
            ("its staple", $"-cert_chain {chain} -status_file {status}", TlsEngine.StatusRequest, Ocsp),
        })
        {
            using var server = new TlsClientInteropTests.SServer(credential, arguments, openssl: openssl);
            using TlsClientHarness client = Client(clock, trust, logs, flags);
            Assert.Equal(0, client.ConfigAnswer);
            TlsClientInteropTests.Connect(server, client, c =>
            {
                Assert.True((c.ConnectedFlags & TlsEngine.EventVerified) != 0, $"{what}: CONNECTED's flags {c.ConnectedFlags}");
                TlsClientInteropTests.Lines(server, c);
            });
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == Compliant && r.Delivered == 2 && r.Source[0] == source && r.Source[1] == source,
                $"{what}: answer {answer}, verdict {r.Verdict}, delivered {r.Delivered}, sources {r.Source[0]} {r.Source[1]}");
        }

        // a server sending none: certificate_unknown, s_server reporting our alert; a soft client connects
        using (var server = new TlsClientInteropTests.SServer(credential, $"-cert_chain {chain}", openssl: openssl))
        using (TlsClientHarness client = Client(clock, trust, logs, 0))
        {
            using var socket = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetwork, System.Net.Sockets.SocketType.Stream,
                System.Net.Sockets.ProtocolType.Tcp) { NoDelay = true };
            socket.Connect(System.Net.IPAddress.Loopback, server.Port);
            var driven = new TlsClientInteropTests.SocketClient(client, socket);
            Assert.False(driven.Until(c => c.Connected), $"connected without SCTs\n{server.Printed}");
            Assert.True(driven.Failed == 46u, $"alert {driven.Failed}\n{server.Printed}");
            Assert.True(server.WaitFor("SSL alert number 46"), $"s_server did not report alert 46:\n{server.Printed}");
            Assert.Equal(NoScts, client.Ct().Result.Verdict);
        }

        using (var server = new TlsClientInteropTests.SServer(credential, $"-cert_chain {chain}", openssl: openssl))
        using (TlsClientHarness client = Client(clock, trust, logs, TlsEngine.CtSoft))
        {
            TlsClientInteropTests.Connect(server, client, c => TlsClientInteropTests.Lines(server, c));
            (int answer, CtResult r) = client.Ct();
            Assert.True(answer == 1 && r.Verdict == NoScts, $"soft: {answer} {r.Verdict}");
        }
    }

    /// <summary>
    /// Our server asking s_client for its SCTs (signed_certificate_timestamp in the CertificateRequest, as RFC 9846's
    /// table allows) while requiring its certificate: OpenSSL's client, which sends no SCTs, passes the ask over and
    /// sends its chain - our server, judging softly, connects with NO_SCTS recorded and the chain VERIFIED.
    /// </summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    [Theory]
    [MemberData(nameof(EachOpenSsl))]
    public void AsksOpenSslForItsScts(string version)
    {
        string openssl = OpenSsl(version);
        using var files = new Scratch();
        string certificate = files.Write("client.pem", Scratch.Pem(World.ClientLeaf.Der));
        string key = files.Write("client.key", World.ClientLeaf.Key.ExportPkcs8PrivateKey());
        string chain = files.Write("chain.pem", Scratch.Pem(World.Ca.Der));
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using NativeLogs logs = Logs();
        int verified = -1, judged = -1;
        uint verdict = 99;
        TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(
            new TlsInteropTests.Credential(World.ServerLeaf.Key.ExportPkcs8PrivateKey(), World.ServerLeaf.Der),
            $"-cert {certificate} -key {key} -cert_chain {chain}", ["hello from s_client\n"],
            flags: TlsEngine.ClientAuthRequire | TlsEngine.CtSoft, chain: World.ServerChain, openssl: openssl,
            configure: c =>
            {
                c->Trust = trust.Store;
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
                c->CtLogs = logs.Logs;
                c->CtLogCount = (nuint)logs.Count;
            },
            inspect: s =>
            {
                // read before the run wipes the connection
                verified = s.Verified().Answer;
                (judged, CtResult r) = s.Ct();
                verdict = r.Verdict;
            });
        Assert.True(verified == 1 && judged == 1 && verdict == NoScts, $"verified {verified}, judged {judged}, verdict {verdict}\n{run.Err}");
    }

    // ---- helpers ---------------------------------------------------------------------------------------------------

    /// <summary>The openssl binary of a version: the PATH's, or 3.5.9's as <see cref="TlsCompressionInteropTests"/> takes it.</summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    /// <returns>The binary.</returns>
    /// <exception cref="Xunit.Sdk.SkipException">Not on Linux x64, or 3.5.9 is not built and skipping is allowed.</exception>
    /// <exception cref="Xunit.Sdk.FailException">3.5.9 is not built, and HTTPASM_REQUIRE_OPENSSL35=1.</exception>
    private static string OpenSsl(string version)
    {
        Platform.RequireLinuxX64();
        return version == "3.5.9" ? TlsCompressionInteropTests.OpenSsl() : "openssl";
    }

    /// <summary>How many times a text occurs in another.</summary>
    /// <param name="text">The text searched.</param>
    /// <param name="what">The text counted.</param>
    /// <returns>The count (occurrences do not overlap).</returns>
    private static int Count(string text, string what) => Regex.Matches(text, Regex.Escape(what) + "\\b").Count;

    /// <summary>OpenSSL's CT log list (CTLOG_STORE_load_file: enabled_logs, then each log's section with its description
    /// and its key - the SubjectPublicKeyInfo DER in base64), A and B; the stranger left out.</summary>
    /// <returns>The file's text.</returns>
    private static string LogFile() =>
        "enabled_logs = a,b\n\n[a]\ndescription = HttpAsm test log A\nkey = " + Convert.ToBase64String(A.Spki) +
        "\n\n[b]\ndescription = HttpAsm test log B\nkey = " + Convert.ToBase64String(B.Spki) + "\n";

    /// <summary>The logs in native memory for our engines: A and B usable, of operators 1 and 2.</summary>
    /// <returns>The logs (dispose them after the connections).</returns>
    private static NativeLogs Logs() => new([(A.Spki, null, 1, 2, 0, 0, 0), (B.Spki, null, 2, 2, 0, 0, 0)]);

    /// <summary>A validating client for www.example.com judging SCTs by the logs; with HTTPASM_TLS_STATUS_REQUEST the end
    /// entity's staple judged, hard.</summary>
    /// <param name="clock">Its clock.</param>
    /// <param name="trust">Its store.</param>
    /// <param name="logs">The logs.</param>
    /// <param name="flags">Its flags.</param>
    /// <returns>The client.</returns>
    private static TlsClientHarness Client(TlsClock clock, NativeTrust trust, NativeLogs logs, uint flags) =>
        World.Client(trust, clock, "www.example.com", flags: flags, configureMore: c =>
        {
            c->CtLogs = logs.Logs;
            c->CtLogCount = (nuint)logs.Count;
            if ((flags & TlsEngine.StatusRequest) != 0)
            {
                c->Revocation = EndEntity;
            }
        });

    /// <summary>A leaf under World.Ca for www.example.com with serverAuth, valid 180 days from <see cref="Pki.From"/>, its
    /// SCTs from the logs given embedded (precert entries signed over the precertificate's TBSCertificate).</summary>
    /// <param name="serial">Its serial.</param>
    /// <param name="logs">The logs whose SCTs it embeds (none: no list).</param>
    /// <returns>The leaf, with its key.</returns>
    private static Cert Leaf(byte[] serial, params TestLog[] logs)
    {
        ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        DateTimeOffset to = Pki.From.AddDays(180);
        X509Extension[] extensions = [World.Names, Pki.ExtendedKeyUsage(ValidationPki.ServerAuth)];
        byte[] der = Issue(World.Ca, key, serial, Pki.From, to, extensions);
        if (logs.Length > 0)
        {
            byte[] precert = Tbs(der), caSpki = Spki(World.Ca.Der);
            byte[][] scts = [.. logs.Select(log => V1Sct(log, Stamped, V1PrecertEntry(Stamped, caSpki, precert, []), []))];
            der = Issue(World.Ca, key, serial, Pki.From, to, [.. extensions, ListExtension(List(scts))]);
        }

        return new Cert(der, key, new X500DistinguishedName("CN=www.example.com"));
    }

    /// <summary>A log's v1 SCT over a certificate as an x509_entry.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="log">The log.</param>
    /// <returns>The SCT's octets.</returns>
    private static byte[] Sct(Cert certificate, TestLog log) => V1Sct(log, Stamped, V1X509Entry(Stamped, certificate.Der, []), []);

    /// <summary>A SignedCertificateTimestampList of the logs' SCTs over a certificate.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="logs">The logs, in order.</param>
    /// <returns>The list's TLS encoding.</returns>
    private static byte[] Sent(Cert certificate, params TestLog[] logs) => List([.. logs.Select(log => Sct(certificate, log))]);

    /// <summary>The CA's good OCSP response about a leaf, its single response carrying an SCT list.</summary>
    /// <param name="leaf">The leaf.</param>
    /// <param name="list">The list.</param>
    /// <returns>The response's DER.</returns>
    private static byte[] Staple(Cert leaf, byte[] list)
    {
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        w.WriteOctetString(list);
        return Response(World.Ca, Single(leaf, World.Ca) with { Extensions = [new(OcspSctOid, false, w.Encode())] });
    }

    /// <summary>A temporary directory for the files OpenSSL's tools read, removed with everything in it.</summary>
    private sealed class Scratch : IDisposable
    {
        /// <summary>The directory.</summary>
        private readonly string directory = Directory.CreateTempSubdirectory("httpasm-ct-").FullName;

        /// <summary>A certificate as PEM.</summary>
        /// <param name="der">Its DER.</param>
        /// <returns>The PEM text.</returns>
        public static string Pem(byte[] der) =>
            "-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(der, Base64FormattingOptions.InsertLineBreaks) + "\n-----END CERTIFICATE-----\n";

        /// <summary>Writes a text file.</summary>
        /// <param name="name">Its name.</param>
        /// <param name="text">Its text.</param>
        /// <returns>Its absolute path (the tools run elsewhere).</returns>
        public string Write(string name, string text)
        {
            string path = Path.Combine(directory, name);
            File.WriteAllText(path, text);
            return path;
        }

        /// <summary>Writes a binary file.</summary>
        /// <param name="name">Its name.</param>
        /// <param name="octets">Its octets.</param>
        /// <returns>Its absolute path.</returns>
        public string Write(string name, byte[] octets)
        {
            string path = Path.Combine(directory, name);
            File.WriteAllBytes(path, octets);
            return path;
        }

        /// <summary>Removes the directory and its files.</summary>
        public void Dispose() => Directory.Delete(directory, recursive: true);
    }
}
