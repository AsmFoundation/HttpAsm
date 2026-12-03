using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Xunit;
using static HttpAsm.Tests.Ocsps;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// OCSP stapling (M3 step 7c) against OpenSSL's command-line tools, each way, in both versions the suite has: the PATH's
/// openssl (3.0.13 in the WSL image and on CI's runners) and tests/interop/openssl's 3.5.9 (HTTPASM_OPENSSL35: its rows
/// skip without it, or fail with HTTPASM_REQUIRE_OPENSSL35=1). Our validating client asks openssl s_server, which staples
/// the response its -status_file names in the leaf's CertificateEntry, and judges it by 7b's rules as
/// <see cref="TlsStaplingTests"/> judges our own server's; openssl s_client -status against our server prints the response
/// that came (OCSP_RESPONSE_print) - the leaf's, the one our configuration holds - and nothing when it did not ask; s_client
/// presenting a certificate passes over our CertificateRequest's status_request (OpenSSL's client never staples), and
/// s_server's CertificateRequest never asks, so our client, holding a response, staples none (an unasked one would end the
/// handshake unsupported_extension). The certificates and responses are <see cref="ValidationPki"/>'s, current at
/// <see cref="Pki.Now"/>: neither tool judges a response (s_server sends its file, s_client prints what came) nor fails on
/// a chain's dates (no -verify_return_error), so their real clocks do not matter - our engines judge on
/// <see cref="TlsClock"/>.
/// </summary>
public sealed unsafe class TlsStaplingInteropTests
{
    /// <summary>certificate_revoked (RFC 9846 6.2).</summary>
    private const uint CertificateRevoked = 44;

    /// <summary>The line s_client's handshake summary prints with -status when the server staples nothing.</summary>
    private const string NoResponse = "OCSP response: no response sent";

    /// <summary>The PKI every test here shares (made once: keys are slow to make).</summary>
    private static readonly ValidationPki World = new();

    /// <summary>The server's credential for OpenSSL's tools and the harness: its leaf's key (PKCS#8) and certificate.</summary>
    private static TlsInteropTests.Credential ServerCredential => new(World.ServerLeaf.Key.ExportPkcs8PrivateKey(), World.ServerLeaf.Der);

    /// <summary>The two OpenSSL versions: "PATH" (the PATH's openssl) and "3.5.9" (HTTPASM_OPENSSL35's).</summary>
    /// <returns>Their names.</returns>
    public static TheoryData<string> EachOpenSsl() => ["PATH", "3.5.9"];

    /// <summary>Each version with each staple s_server sends our client, and the alert our client ends with (0: the
    /// handshake completes VERIFIED).</summary>
    /// <returns>The rows.</returns>
    public static TheoryData<string, string, uint> EachOpenSslStaple()
    {
        var rows = new TheoryData<string, string, uint>();
        foreach (string version in new[] { "PATH", "3.5.9" })
        {
            rows.Add(version, "good", 0u);
            rows.Add(version, "revoked", CertificateRevoked);
            rows.Add(version, "unknown", TlsEngine.BadCertificateStatusResponse);
            rows.Add(version, "not asked", 0u);
        }

        return rows;
    }

    /// <summary>Each version with each staple our server holds for s_client.</summary>
    /// <returns>The rows.</returns>
    public static TheoryData<string, string> EachOpenSslView()
    {
        var rows = new TheoryData<string, string>();
        foreach (string version in new[] { "PATH", "3.5.9" })
        {
            rows.Add(version, "both certificates'");
            rows.Add(version, "revoked");
            rows.Add(version, "none held");
            rows.Add(version, "not asked");
        }

        return rows;
    }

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

    /// <summary>A certificate's serial number as OCSP_RESPONSE_print writes it: hex, two digits an octet, without the
    /// sign octet DER puts before a high bit (OpenSSL keeps the magnitude alone; .NET's SerialNumber has the octets).</summary>
    /// <param name="certificate">The certificate.</param>
    /// <returns>The digits.</returns>
    private static string Serial(Cert certificate)
    {
        using X509Certificate2 x = X509CertificateLoader.LoadCertificate(certificate.Der);
        string serial = x.SerialNumber;
        while (serial.Length > 2 && serial.StartsWith("00", StringComparison.Ordinal))
        {
            serial = serial[2..];
        }

        return serial;
    }

    /// <summary>How many times a text occurs in another.</summary>
    /// <param name="text">The text searched.</param>
    /// <param name="what">The text counted.</param>
    /// <returns>The count (occurrences do not overlap).</returns>
    private static int Count(string text, string what) => Regex.Matches(text, Regex.Escape(what)).Count;

    /// <summary>
    /// Our client asking s_server (-status_file: s_server reads the file, sends it as it is to a client that asks, in
    /// the leaf's entry) and judging it - the end entity alone, hard, no CRL: a good staple completes the handshake
    /// VERIFIED, its path result naming the staple (index 0) and the staple as the file holds it; a revocation ends it
    /// certificate_revoked and an unknown status bad_certificate_status_response, each alert s_server's error names
    /// ("SSL alert number"); a client that does not ask gets nothing stapled (OpenSSL's server staples only for a
    /// status_request) and, judging no revocation, completes VERIFIED.
    /// </summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    /// <param name="staple">The case.</param>
    /// <param name="alert">Our client's alert, 0 for a completed handshake.</param>
    /// <exception cref="ArgumentOutOfRangeException">A case this test does not know (a typo in its data).</exception>
    [Theory]
    [MemberData(nameof(EachOpenSslStaple))]
    [Requirement("RFC6066-8-p2#1", "RFC6066-8-p17", "RFC9846-4.5.1.1-1")]
    public void JudgesOpenSslsStaple(string version, string staple, uint alert)
    {
        string openssl = OpenSsl(version);
        bool asks = staple != "not asked";
        byte[] response = staple switch
        {
            "good" or "not asked" => Response(World.Ca, Single(World.ServerLeaf, World.Ca)),
            "revoked" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusRevoked, 1)),
            "unknown" => Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusUnknown)),
            _ => throw new ArgumentOutOfRangeException(nameof(staple)),
        };
        using var files = new Scratch();
        string chain = files.Write("chain.pem", Scratch.Pem(World.Ca.Der));
        string status = files.Write("response.der", response);
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        using var server = new TlsClientInteropTests.SServer(ServerCredential, $"-cert_chain {chain} -status_file {status}", openssl: openssl);
        using TlsClientHarness client = World.Client(trust, clock, "www.example.com", flags: asks ? TlsEngine.StatusRequest : 0,
            configureMore: c => c->Revocation = asks ? EndEntity : 0);
        Assert.Equal(0, client.ConfigAnswer);
        if (alert == 0)
        {
            TlsClientInteropTests.Connect(server, client, c =>
            {
                Assert.True((c.ConnectedFlags & TlsEngine.EventVerified) != 0, $"{staple}: CONNECTED's flags {c.ConnectedFlags}");
                TlsClientInteropTests.Lines(server, c);
            });
            (int answer, ChainResult result) = client.Verified();
            Assert.Equal(1, answer);
            // the leaf's staple took the end entity's status; a client judging no revocation judged none
            Assert.Equal(asks ? 0 : -2, result.Path.Ocsp);
        }
        else
        {
            using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            socket.Connect(IPAddress.Loopback, server.Port);
            var driven = new TlsClientInteropTests.SocketClient(client, socket);
            Assert.False(driven.Until(c => c.Connected), $"{staple}: connected\n{server.Printed}");
            Assert.True(driven.Failed == alert, $"{staple}: alert {driven.Failed}, expected {alert}\n{server.Printed}");
            Assert.Equal(0, client.Verified().Answer);
            // s_server took our alert: its error queue names the number
            Assert.True(server.WaitFor($"SSL alert number {alert}"), $"{staple}: s_server did not report alert {alert}:\n{server.Printed}");
            Assert.True(server.Ended(), $"s_server did not end:\n{server.Printed}");
        }

        // what came: the leaf's entry carried the file's octets (when asked), the CA's entry nothing
        List<byte[]?> came = client.PeerStaples();
        Assert.Equal(2, came.Count);
        Assert.Equal(asks ? response : null, came[0]);
        Assert.Null(came[1]);
    }

    /// <summary>
    /// s_client -status against our server (the full report: -brief would print the response to nowhere): the leaf's
    /// good response printed, parsed by OpenSSL (successful, the leaf's serial, good) - once, though our server staples
    /// the CA's too (OpenSSL's TLS 1.3 client takes the leaf's entry's alone and passes over the rest, as RFC 9846
    /// 4.5.1.1 lets it), the handshake completing and the line echoed; a revoked response stapled as held (a server
    /// sends what it has; the client judges: s_client prints the revocation and its reason); a server holding none sends
    /// none ("no response sent"); a client not asking (no -status) gets none - nothing printed.
    /// </summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    /// <param name="staple">The case.</param>
    /// <exception cref="ArgumentOutOfRangeException">A case this test does not know (a typo in its data).</exception>
    [Theory]
    [MemberData(nameof(EachOpenSslView))]
    [Requirement("RFC6066-8-p10#1", "RFC6066-8-p15", "RFC6066-8-p16", "RFC9846-4.5.1.1-1")]
    public void StaplesForOpenSsl(string version, string staple)
    {
        string openssl = OpenSsl(version);
        byte[]?[] responses = staple switch
        {
            "both certificates'" or "not asked" =>
                [Response(World.Ca, Single(World.ServerLeaf, World.Ca)), Response(World.Root, Single(World.Ca, World.Root))],
            "revoked" => [Response(World.Ca, Single(World.ServerLeaf, World.Ca, StatusRevoked, 1)), null],
            "none held" => [null, null],
            _ => throw new ArgumentOutOfRangeException(nameof(staple)),
        };
        using var staples = new NativeStaples(responses);
        bool holds = responses[0] is not null;
        TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(ServerCredential, staple == "not asked" ? "" : "-status",
            ["hello from s_client\n"], chain: World.ServerChain, configure: holds ? staples.Set : null,
            certificateExtra: holds ? TlsStaplingTests.Extra(World.ServerChain, staples.Responses) : 0, openssl: openssl, brief: false);
        string report = run.Out;
        Assert.True(report.Contains("hello from s_client", StringComparison.Ordinal), $"{staple}: no echo\n{report}\n{run.Err}");
        switch (staple)
        {
            case "both certificates'":
                Assert.Equal(1, Count(report, "OCSP Response Status: successful (0x0)"));
                Assert.Contains($"Serial Number: {Serial(World.ServerLeaf)}", report);
                Assert.DoesNotContain($"Serial Number: {Serial(World.Ca)}", report);
                Assert.Contains("Cert Status: good", report);
                break;
            case "revoked":
                Assert.Contains("OCSP Response Status: successful (0x0)", report);
                Assert.Contains($"Serial Number: {Serial(World.ServerLeaf)}", report);
                Assert.Contains("Cert Status: revoked", report);
                Assert.Contains("Revocation Reason: keyCompromise (0x1)", report);
                break;
            case "none held":
                Assert.Contains(NoResponse, report);
                break;
            default:
                Assert.DoesNotContain("OCSP response", report);
                break;
        }
    }

    /// <summary>
    /// Our server asking s_client for its staple (RFC 9846 4.5.1.1-3: status_request in the CertificateRequest) while
    /// requiring its certificate: OpenSSL's client passes over the request's status_request (it never staples), sends
    /// its chain bare, and the handshake completes - our server, judging the end entity softly, VERIFIED with nothing
    /// stapled (the path result's -1: judged, no response's word).
    /// </summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    [Theory]
    [MemberData(nameof(EachOpenSsl))]
    [Requirement("RFC9846-4.5.1.1-3#1")]
    public void AsksOpenSslForItsStaple(string version)
    {
        string openssl = OpenSsl(version);
        using var files = new Scratch();
        string certificate = files.Write("client.pem", Scratch.Pem(World.ClientLeaf.Der));
        string key = files.Write("client.key", World.ClientLeaf.Key.ExportPkcs8PrivateKey());
        string chain = files.Write("chain.pem", Scratch.Pem(World.Ca.Der));
        using var clock = new TlsClock(World.Now);
        using var trust = new NativeTrust(World.Root.Der);
        int answer = -1, ocsp = 0;
        List<byte[]?> came = [];
        TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(ServerCredential, $"-cert {certificate} -key {key} -cert_chain {chain}",
            ["hello from s_client\n"], flags: TlsEngine.ClientAuthRequire | TlsEngine.StatusRequest, chain: World.ServerChain, openssl: openssl,
            configure: c =>
            {
                c->Trust = trust.Store;
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
                c->Revocation = EndEntity | Soft;
            },
            inspect: s =>
            {
                // read before the run wipes the connection
                (answer, ChainResult result) = s.Verified();
                ocsp = result.Path.Ocsp;
                came = s.PeerStaples();
            });
        Assert.True(answer == 1, $"the client's chain: {answer}\n{run.Err}");
        Assert.Equal(-1, ocsp);
        Assert.Equal(2, came.Count);
        Assert.All(came, Assert.Null);
    }

    /// <summary>
    /// Our client holding a staple of its own, authenticating to s_server (-Verify): s_server's CertificateRequest never
    /// asks for one, so our Certificate carries none - s_server takes it (an unasked status_request would have ended the
    /// handshake unsupported_extension, OpenSSL's answer to an extension it did not solicit), prints our leaf's subject
    /// and issuer, and the lines go each way.
    /// </summary>
    /// <param name="version">"PATH" or "3.5.9".</param>
    [Theory]
    [MemberData(nameof(EachOpenSsl))]
    [Requirement("RFC6066-8-p16")]
    public void StaplesNothingOpenSslDidNotAskFor(string version)
    {
        string openssl = OpenSsl(version);
        using var clock = new TlsClock(World.Now);
        using var staples = new NativeStaples([Response(World.Ca, Single(World.ClientLeaf, World.Ca)), null]);
        using var server = new TlsClientInteropTests.SServer(ServerCredential, "-Verify 2", World.Root.Der, openssl);
        using TlsClientHarness client = World.Client(null, clock, "www.example.com", key: World.ClientLeaf, chain: World.ClientChain,
            certificateExtra: TlsStaplingTests.Extra(World.ClientChain, staples.Responses), configureMore: staples.Set);
        Assert.Equal(0, client.ConfigAnswer);
        TlsClientInteropTests.Connect(server, client, c => TlsClientInteropTests.Lines(server, c));
        Assert.Matches("subject= ?CN ?= ?client", server.Printed);
        Assert.Matches("issuer= ?CN ?= ?Validation CA", server.Printed);
    }

    /// <summary>A temporary directory for the files OpenSSL's tools read, removed with everything in it.</summary>
    private sealed class Scratch : IDisposable
    {
        /// <summary>The directory.</summary>
        private readonly string directory = Directory.CreateTempSubdirectory("httpasm-staple-").FullName;

        /// <summary>A certificate as PEM (what -cert_chain and a client's -cert read without a format option).</summary>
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
