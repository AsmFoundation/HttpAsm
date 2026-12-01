using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// Encrypted Client Hello against Go's crypto/tls (M2 step 4f5): an ECH implementation written
/// apart from this library and from the tests' own client, as the interop peer RFC 9849's
/// deployments meet. The peer is tests/interop/echpeer (Go 1.24.4, pinned by its go.mod), which
/// tests/run-linux.sh builds and names in HTTPASM_ECHPEER; HTTPASM_REQUIRE_ECHPEER=1 (set there
/// too) makes a missing peer a failure instead of a skip. Go's ECH speaks DHKEM(X25519) with
/// HKDF-SHA256, so the configs here use those, under each AEAD Go has.
/// </summary>
public sealed class TlsEchInteropTests
{
    /// <summary>The configs' public_name, which a rejected client authenticates the server for
    /// (RFC 9849 6.1.7).</summary>
    private const string Public = "public.example";

    /// <summary>The server's credential: P-256, self-signed, CN=localhost, its subjectAltName the
    /// public name (what Go checks when ECH is rejected) and localhost.</summary>
    private static readonly TlsInteropTests.Credential P256 = Credential(Public, "localhost");

    /// <summary>A P-256 key and a self-signed certificate naming DNS names in subjectAltName.</summary>
    /// <param name="names">The names.</param>
    /// <returns>The credential (the key as PKCS#8 DER, the certificate's DER).</returns>
    private static TlsInteropTests.Credential Credential(params string[] names)
    {
        using ECDsa ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=localhost", ec, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (string name in names)
        {
            san.AddDnsName(name);
        }

        request.CertificateExtensions.Add(san.Build());
        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 certificate = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        return new TlsInteropTests.Credential(ec.ExportPkcs8PrivateKey(), certificate.RawData);
    }

    /// <summary>The inner hello's name.</summary>
    private const string Secret = "secret.example";

    /// <summary>The peer's path, or the test skipped (failed when the peer is required).</summary>
    /// <returns>The path.</returns>
    private static string Peer()
    {
        string? peer = Environment.GetEnvironmentVariable("HTTPASM_ECHPEER");
        if (string.IsNullOrEmpty(peer) || !File.Exists(peer))
        {
            const string reason = "the Go ECH peer is not built (HTTPASM_ECHPEER); tests/run-linux.sh builds it from tests/interop/echpeer.";
            if (Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_ECHPEER") == "1")
            {
                Assert.Fail(reason);
            }

            Assert.Skip(reason);
        }

        return peer;
    }

    /// <summary>Runs the peer to its end and returns what it printed.</summary>
    /// <param name="peer">The peer's path.</param>
    /// <param name="arguments">Its arguments.</param>
    /// <returns>Its output's lines and its exit status.</returns>
    /// <exception cref="InvalidOperationException">The process did not start.</exception>
    /// <exception cref="TimeoutException">It ran past two minutes (it was killed).</exception>
    private static (string[] Lines, int Exit) Run(string peer, params string[] arguments)
    {
        var start = new ProcessStartInfo(peer, arguments) { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
        using Process process = Process.Start(start) ?? throw new InvalidOperationException("the peer did not start");
        Task<string> output = process.StandardOutput.ReadToEndAsync();
        Task<string> errors = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(TimeSpan.FromMinutes(2)))
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException("the peer ran past two minutes");
        }

        string text = output.GetAwaiter().GetResult() + errors.GetAwaiter().GetResult();
        return (text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries), process.ExitCode);
    }

    /// <summary>
    /// The engine's server, holding an ECH key, serves Go's ECH client over loopback TCP (a pump
    /// thread feeding the engine what arrives and writing back what it answers): Go seals its
    /// inner hello under the config's suite; the server opens it, answers the inner hello and
    /// confirms; Go checks the confirmation (ECHAccepted) and the echo comes back. Each AEAD Go
    /// has, under HKDF-SHA256 and DHKEM(X25519).
    /// </summary>
    /// <param name="aead">aead_id.</param>
    [Theory]
    [InlineData((ushort)1)]
    [InlineData((ushort)2)]
    [InlineData((ushort)3)]
    [Requirement("RFC9849-7.2-1", "RFC9849-9-1")]
    public void ServesGosEchClient(ushort aead)
    {
        Platform.RequireLinuxX64();
        string peer = Peer();
        EchKey key = EchKey.Make(suites: [(1, aead)]);
        using EchKeyRing ring = EchKeyRing.Of(key);
        (string[] lines, int exit, TlsInteropTests.Served served, (int State, byte[]? Retry) ech, string? name) =
            ServeOnce(ring, peer, Convert.ToHexString(EchReference.List(key.Config)));
        Assert.Equal(0, exit);
        Assert.Equal("ech accepted localhost ping", lines[^1]);
        Assert.Null(served.Failure);
        Assert.Equal((TlsEngine.EchAccepted, (byte[]?)null), ech);
        Assert.Equal(Secret, name);
    }

    /// <summary>
    /// Go's client offering a config the server does not hold (another key, another config_id):
    /// the server answers the outer hello and sends its retry configs; Go completes the handshake
    /// with the outer hello, sends ech_required (121) and reports the rejection with the retry
    /// configs it received - the server's list, octet for octet.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-7.1-13", "RFC9849-7.1-14.2.1#1")]
    public void SendsGoItsRetryConfigs()
    {
        Platform.RequireLinuxX64();
        string peer = Peer();
        EchKey key = EchKey.Make(configId: 7);
        EchKey stale = EchKey.Make(configId: 9);
        using EchKeyRing ring = EchKeyRing.Of(key);
        (string[] lines, int exit, TlsInteropTests.Served served, (int State, byte[]? Retry) ech, string? name) =
            ServeOnce(ring, peer, Convert.ToHexString(EchReference.List(stale.Config)));
        Assert.Equal(0, exit);
        string retry = Convert.ToHexString(EchReference.List(key.Config));
        Assert.True(lines[^1].Equals($"ech rejected {retry}", StringComparison.OrdinalIgnoreCase), string.Join(" | ", lines));
        Assert.Contains("alert 121", served.Failure ?? "", StringComparison.Ordinal);
        Assert.Equal(TlsEngine.EchRejected, ech.State);
        Assert.Equal(Public, name);
    }

    /// <summary>
    /// Go's client through the engine's HelloRetryRequest (the server takes P-256 alone; Go
    /// shares X25519MLKEM768 and X25519): accepted, the retry carries the confirmation over
    /// message_hash and itself (7.2.1), Go's second outer hello opens under the first's context
    /// and the echo comes back; rejected (a config the server does not hold), the retry carries 8
    /// random octets in place of a confirmation (7.1's MAY), which Go takes for a rejection
    /// (6.1.4), completing the outer handshake and reporting the server's retry configs.
    /// </summary>
    /// <param name="accepted">Whether the server holds Go's config's key.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9849-7.1-14.1.1", "RFC9849-7.1.1-7")]
    public void ServesGoThroughAHelloRetryRequest(bool accepted)
    {
        Platform.RequireLinuxX64();
        string peer = Peer();
        EchKey key = EchKey.Make(configId: 7);
        EchKey offered = accepted ? key : EchKey.Make(configId: 9);
        using EchKeyRing ring = EchKeyRing.Of(key);
        (string[] lines, int exit, TlsInteropTests.Served served, (int State, byte[]? Retry) ech, string? name) =
            ServeOnce(ring, peer, Convert.ToHexString(EchReference.List(offered.Config)), [TlsEngine.Secp256r1]);
        Assert.Equal(0, exit);
        if (accepted)
        {
            Assert.Equal("ech accepted localhost ping", lines[^1]);
            Assert.Null(served.Failure);
            Assert.Equal((TlsEngine.EchAccepted, (byte[]?)null), ech);
            Assert.Equal(Secret, name);
            return;
        }

        string retry = Convert.ToHexString(EchReference.List(key.Config));
        Assert.True(lines[^1].Equals($"ech rejected {retry}", StringComparison.OrdinalIgnoreCase), string.Join(" | ", lines));
        Assert.Contains("alert 121", served.Failure ?? "", StringComparison.Ordinal);
        Assert.Equal(TlsEngine.EchRejected, ech.State);
        Assert.Equal(Public, name);
    }

    /// <summary>One connection of Go's client to the engine's server holding a ring's keys.</summary>
    /// <param name="ring">The keys.</param>
    /// <param name="peer">The peer's path.</param>
    /// <param name="list">The ECHConfigList Go offers (hex).</param>
    /// <param name="groups">The server's groups (null: the library's; P-256 alone sends Go,
    /// which shares X25519MLKEM768 and X25519, a HelloRetryRequest).</param>
    /// <returns>The peer's lines and exit status, what the pump saw, the server's ECH state and
    /// server name.</returns>
    /// <exception cref="TimeoutException">The pump did not finish.</exception>
    /// <exception cref="InvalidOperationException">The peer did not start.</exception>
    private static unsafe (string[] Lines, int Exit, TlsInteropTests.Served Served, (int State, byte[]? Retry) Ech, string? Name) ServeOnce(
        EchKeyRing ring, string peer, string list, ushort[]? groups = null)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        using var server = new TlsServerHarness(P256.Key, [P256.Certificate], groups: groups, configure: c => ring.Install(c));
        Assert.Equal(0, server.ConfigAnswer);
        var served = new TlsInteropTests.Served();
        var pump = new Thread(() =>
        {
            using Socket s = listener.AcceptSocket();
            TlsInteropTests.Serve(server, s, 0, served);
        }) { IsBackground = true };
        pump.Start();
        // the server's certificate as the peer's one root: a rejected client authenticates the
        // outer handshake for the public name (6.1.7), which Go does against its roots
        string root = Path.Combine(Path.GetTempPath(), $"httpasm-ech-root-{Guid.NewGuid():N}.pem");
        File.WriteAllText(root, PemEncoding.WriteString("CERTIFICATE", P256.Certificate) + "\n");
        try
        {
            (string[] lines, int exit) = Run(peer, "client", $"127.0.0.1:{port}", Secret, list, root);
            if (!pump.Join(TimeSpan.FromSeconds(60)))
            {
                throw new TimeoutException($"the server pump did not finish; the peer said: {string.Join(" | ", lines)}");
            }

            return (lines, exit, served, server.Ech(), server.ServerName());
        }
        finally
        {
            File.Delete(root);
        }
    }

    /// <summary>
    /// The engine's client offering ECH to Go's ECH server over loopback TCP: Go opens the outer
    /// hello, answers the inner one (the name it reports is the inner's) and confirms; the client
    /// checks the confirmation, connects, and the echo comes back. Each AEAD Go has.
    /// </summary>
    /// <param name="aead">aead_id.</param>
    [Theory]
    [InlineData((ushort)1)]
    [InlineData((ushort)2)]
    [InlineData((ushort)3)]
    [Requirement("RFC9849-6.1-1#1", "RFC9849-9-1")]
    public void OffersEchToGosServer(ushort aead)
    {
        Platform.RequireLinuxX64();
        string peer = Peer();
        EchKey key = EchKey.Make(suites: [(1, aead)]);
        (string[] lines, TlsClientInteropTests.SocketClient run, (int State, byte[]? Retry) ech) = AgainstGo(peer, key, EchReference.List(key.Config));
        Assert.True(run.Connected, $"client failed {run.Failed}; Go said: {string.Join(" | ", lines)}");
        Assert.Equal("ping\n"u8.ToArray(), run.Data.ToArray());
        Assert.Contains($"ech accepted {Secret}", lines);
        Assert.Equal((TlsEngine.EchAccepted, (byte[]?)null), ech);
    }

    /// <summary>
    /// The engine's client offering a config Go's server does not hold: Go answers the outer
    /// hello and sends its retry configs; the client completes the outer handshake - its own
    /// Finished included, so Go's handshake completes too, answering the public name (RFC 9849
    /// 6.1.6, 6.1.7) - ends it with ech_required (which Go reads as the client's alert where it
    /// waits for data), and hands over Go's retry configs - the server's ECHConfigList, octet for
    /// octet.
    /// </summary>
    [Fact]
    [Requirement("RFC9849-5-14", "RFC9849-6.1.6-2#4")]
    public void TakesGosRetryConfigs()
    {
        Platform.RequireLinuxX64();
        string peer = Peer();
        EchKey key = EchKey.Make(configId: 7);
        EchKey stale = EchKey.Make(configId: 9);
        (string[] lines, TlsClientInteropTests.SocketClient run, (int State, byte[]? Retry) ech) = AgainstGo(peer, key, EchReference.List(stale.Config));
        Assert.False(run.Connected);
        Assert.Equal(121u, run.Failed);
        Assert.Contains("ech rejected public.example", lines);
        Assert.Contains(lines, l => l.StartsWith("read ", StringComparison.Ordinal) && l.Contains("encrypted client hello required", StringComparison.Ordinal));
        Assert.Equal(TlsEngine.EchRejected, ech.State);
        Assert.Equal(EchReference.List(key.Config), ech.Retry);
    }

    /// <summary>
    /// The engine's client through Go's HelloRetryRequest (Go's server takes P-256 alone; the
    /// client shares X25519MLKEM768 and X25519): accepted, the client checks the retry's
    /// confirmation (7.2.1), seals its second inner hello under the same context with enc empty
    /// (6.1.5), and the echo comes back; rejected, the client takes the retry as Go sends it
    /// (6.1.4), completes the outer handshake, ends it with ech_required and hands over Go's
    /// retry configs.
    /// </summary>
    /// <param name="accepted">Whether Go holds the client's config's key.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    [Requirement("RFC9849-6.1.5-4.3.1#1", "RFC9849-6.1.4-4")]
    public void OffersEchToGoThroughAHelloRetryRequest(bool accepted)
    {
        Platform.RequireLinuxX64();
        string peer = Peer();
        EchKey key = EchKey.Make(configId: 7);
        EchKey offered = accepted ? key : EchKey.Make(configId: 9);
        (string[] lines, TlsClientInteropTests.SocketClient run, (int State, byte[]? Retry) ech) = AgainstGo(peer, key, EchReference.List(offered.Config), p256: true);
        if (accepted)
        {
            Assert.True(run.Connected, $"client failed {run.Failed}; Go said: {string.Join(" | ", lines)}");
            Assert.Equal("ping\n"u8.ToArray(), run.Data.ToArray());
            Assert.Contains($"ech accepted {Secret}", lines);
            Assert.Equal((TlsEngine.EchAccepted, (byte[]?)null), ech);
            return;
        }

        Assert.False(run.Connected);
        Assert.Equal(121u, run.Failed);
        Assert.Equal(TlsEngine.EchRejected, ech.State);
        Assert.Equal(EchReference.List(key.Config), ech.Retry);
    }

    /// <summary>One connection of the engine's client (offering ECH with a list) to Go's server
    /// holding one ECH key (sent as its retry configs): the peer started, its address read, the
    /// client driven over a socket until it connects (then "ping" echoed) or fails.</summary>
    /// <param name="peer">The peer's path.</param>
    /// <param name="key">Go's key.</param>
    /// <param name="list">The client's ech_configs.</param>
    /// <param name="p256">Whether Go's server takes P-256 alone (a client sharing X25519 then
    /// goes through a HelloRetryRequest).</param>
    /// <returns>Go's lines, what the client saw, and the client's ECH state.</returns>
    /// <exception cref="InvalidOperationException">The peer did not start or did not listen.</exception>
    private static (string[] Lines, TlsClientInteropTests.SocketClient Run, (int State, byte[]? Retry) Ech) AgainstGo(string peer, EchKey key, byte[] list,
        bool p256 = false)
    {
        string dir = Path.Combine(Path.GetTempPath(), $"httpasm-ech-go-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            string certificate = Path.Combine(dir, "cert.pem");
            string privateKey = Path.Combine(dir, "key.pem");
            File.WriteAllText(certificate, PemEncoding.WriteString("CERTIFICATE", P256.Certificate) + "\n");
            File.WriteAllText(privateKey, PemEncoding.WriteString("PRIVATE KEY", P256.Key) + "\n");
            string[] arguments = ["server", "127.0.0.1:0", certificate, privateKey, Convert.ToHexString(key.Config), Convert.ToHexString(key.PrivateKey)];
            var start = new ProcessStartInfo(peer, p256 ? [.. arguments, "p256"] : arguments)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using Process process = Process.Start(start) ?? throw new InvalidOperationException("the peer did not start");
            try
            {
                string first = process.StandardOutput.ReadLine() ?? "";
                if (!first.StartsWith("listening ", StringComparison.Ordinal))
                {
                    throw new InvalidOperationException($"the peer said {first}: {process.StandardError.ReadToEnd()}");
                }

                int port = int.Parse(first[(first.LastIndexOf(':') + 1)..], System.Globalization.CultureInfo.InvariantCulture);
                using var client = new TlsClientHarness(flags: TlsEngine.ClientEch, serverName: Secret, echConfigs: list);
                Assert.Equal(0, client.InitAnswer);
                using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                socket.Connect(IPAddress.Loopback, port);
                var run = new TlsClientInteropTests.SocketClient(client, socket);
                run.Until(c => c.Connected);
                if (run.Connected)
                {
                    run.Send("ping\n"u8.ToArray());
                    run.Until(c => c.Data.Count >= 5);
                }

                (int State, byte[]? Retry) ech = client.Ech();
                socket.Shutdown(SocketShutdown.Both);
                if (!process.WaitForExit(TimeSpan.FromMinutes(1)))
                {
                    process.Kill(entireProcessTree: true);
                }

                string rest = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
                return ([first, .. rest.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)], run, ech);
            }
            finally
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
        }
        finally
        {
            Directory.Delete(dir, recursive: true);
        }
    }
}
