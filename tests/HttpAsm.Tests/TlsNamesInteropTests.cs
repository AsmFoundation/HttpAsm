using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// M2 step 4f against OpenSSL, written apart from the engine, over loopback TCP: the server name
/// (s_server serving a second certificate to the name it was given, -servername with -cert2, and
/// refusing other names with a fatal unrecognized_name; s_client's -servername reaching the
/// engine's SNI callback), the application protocol (-alpn on both, the server's preference
/// deciding, no_application_protocol when nothing is shared), and the key log (OpenSSL's
/// -keylogfile and the engine's callback must log the same secrets for the same client random,
/// line for line: two independent key schedules agreeing, RFC 9850's format read by both).
/// </summary>
public sealed unsafe class TlsNamesInteropTests
{
    /// <summary>The engine's server credential, and s_server's first one (P-256).</summary>
    private static readonly TlsInteropTests.Credential P256 = TlsClientTests.Credential("p256");

    /// <summary>s_server's second credential, for its -servername (P-384).</summary>
    private static readonly TlsInteropTests.Credential P384 = TlsClientTests.Credential("p384");

    /// <summary>
    /// An SSLKEYLOGFILE's lines (RFC 9850 2): comments and empty lines skipped, each other line
    /// three values, the hex read in either case (2-6: both must be accepted).
    /// </summary>
    /// <param name="text">The file's text.</param>
    /// <returns>Each line's label, client random and secret.</returns>
    private static List<(string Label, byte[] Random, byte[] Secret)> Parse(string text)
    {
        var lines = new List<(string, byte[], byte[])>();
        foreach (string raw in text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (raw.StartsWith('#'))
            {
                continue;
            }

            string[] parts = raw.Split(' ');
            Assert.Equal(3, parts.Length);
            lines.Add((parts[0], Convert.FromHexString(parts[1]), Convert.FromHexString(parts[2])));
        }

        return lines;
    }

    /// <summary>
    /// OpenSSL's key log and the engine's agree: the same five labels (TLS 1.3's, no early data),
    /// and for each the same client random and secret.
    /// </summary>
    /// <param name="openssl">OpenSSL's -keylogfile text.</param>
    /// <param name="ours">The engine's book.</param>
    private static void SameLog(string openssl, KeyLogBook ours)
    {
        List<(string Label, byte[] Random, byte[] Secret)> theirs = Parse(openssl);
        string[] labels = ["CLIENT_HANDSHAKE_TRAFFIC_SECRET", "SERVER_HANDSHAKE_TRAFFIC_SECRET", "CLIENT_TRAFFIC_SECRET_0", "SERVER_TRAFFIC_SECRET_0", "EXPORTER_SECRET"];
        Assert.Equal(labels.Order().ToArray(), theirs.Select(l => l.Label).Order().ToArray());
        Assert.Equal(labels, ours.Lines.Select(l => l.Label).ToArray());
        foreach ((string label, byte[] random, byte[] secret) in theirs)
        {
            (string _, byte[] Random, byte[] Secret) mine = ours.Lines.Single(l => l.Label == label);
            Assert.Equal(random, mine.Random);
            Assert.True(secret.AsSpan().SequenceEqual(mine.Secret), $"{label}: OpenSSL {Convert.ToHexString(secret)}, ours {Convert.ToHexString(mine.Secret)}");
        }

        // and our book written as a file reads back as the same lines (9850 2's format)
        Assert.Equal(ours.Lines.Select(l => (l.Label, Convert.ToHexString(l.Random), Convert.ToHexString(l.Secret))),
            Parse(ours.File()).Select(l => (l.Label, Convert.ToHexString(l.Random), Convert.ToHexString(l.Secret))));
    }

    /// <summary>
    /// The engine's client against s_server -servername localhost -cert2 (a P-384 certificate for
    /// that name) -servername_fatal: naming "localhost", it gets the second certificate (its
    /// server_name reached OpenSSL's callback); naming another host, s_server's fatal
    /// unrecognized_name. Against s_server -alpn h2,http/1.1 -keylogfile (apart: s_server sets
    /// its ALPN and key log callbacks on its first context only, which a -servername match
    /// leaves), our http/1.1-first list gets h2, s_server's preference, and both key logs agree.
    /// </summary>
    [Fact]
    [Requirement("RFC6066-3-p2#1", "RFC7301-3.1-p1", "RFC9850-2-6", "RFC9850-2-2")]
    public void NamesAndNegotiatesWithOpenSslServer()
    {
        Platform.RequireLinuxX64();
        string directory = Directory.CreateTempSubdirectory("httpasm-names-").FullName;
        try
        {
            File.WriteAllBytes(Path.Combine(directory, "cert2.der"), P384.Certificate);
            File.WriteAllBytes(Path.Combine(directory, "key2.pem"), P384.Key);
            string keys = Path.Combine(directory, "keys.txt");
            string arguments = $"-servername localhost -cert2 {Path.Combine(directory, "cert2.der")} -key2 {Path.Combine(directory, "key2.pem")} -servername_fatal";
            using var list = new NativeOctets(Protocols.List("http/1.1", "h2"));
            using (var server = new TlsClientInteropTests.SServer(P256, arguments))
            using (var client = new TlsClientHarness(serverName: "localhost"))
            {
                TlsClientInteropTests.Connect(server, client, c =>
                {
                    Assert.True(c.Connected, $"alert {c.Failed}\n{server.Printed}");
                    TlsClientInteropTests.Lines(server, c);
                });
                Assert.Equal(P384.Certificate, client.PeerChain()[0]);
                Assert.Equal("localhost", client.ServerName());
            }

            using (var server = new TlsClientInteropTests.SServer(P256, $"-alpn h2,http/1.1 -keylogfile {keys}"))
            using (var book = new KeyLogBook())
            using (var client = new TlsClientHarness(configure: c =>
            {
                c->Alpn = list.Pointer;
                c->AlpnLength = (uint)list.Length;
                book.Install(c);
            }))
            {
                TlsClientInteropTests.Connect(server, client, c =>
                {
                    Assert.True(c.Connected, $"alert {c.Failed}\n{server.Printed}");
                    TlsClientInteropTests.Lines(server, c);
                });
                Assert.Equal("h2", client.Alpn());
                Assert.Equal(P256.Certificate, client.PeerChain()[0]);
                Assert.True(SpinWait.SpinUntil(() => File.Exists(keys) && Parse(File.ReadAllText(keys)).Count >= 5, TimeSpan.FromSeconds(10)), "no key log");
                SameLog(File.ReadAllText(keys), book);
            }

            // another name: s_server's fatal unrecognized_name, which fails our handshake
            using (var server = new TlsClientInteropTests.SServer(P256, arguments))
            using (var client = new TlsClientHarness(serverName: "nobody.example"))
            using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
            {
                socket.Connect(IPAddress.Loopback, server.Port);
                var driven = new TlsClientInteropTests.SocketClient(client, socket);
                Assert.True(driven.Until(c => c.Failed is not null), $"no alert\n{server.Printed}");
                Assert.False(driven.Connected);
                Assert.True(driven.Failed == 112, $"alert {driven.Failed}\n{server.Printed}");
            }
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>
    /// openssl s_client against the engine's server (an SNI callback, protocols h2 then http/1.1,
    /// a key log): s_client's -servername localhost reaches the callback and is reported; its
    /// -alpn http/1.1,h2 gets h2 (our preference: s_client took it, which it does only for a
    /// protocol it offered); its -keylogfile and our book agree; -alpn h3 alone (nothing we list) gets
    /// no_application_protocol, which s_client reports.
    /// </summary>
    [Fact]
    [Requirement("RFC7301-3.2-p1#1", "RFC7301-3.2-p1#2", "RFC9850-2-6")]
    public void NamesAndNegotiatesWithOpenSslClient()
    {
        Platform.RequireLinuxX64();
        string directory = Directory.CreateTempSubdirectory("httpasm-names-").FullName;
        try
        {
            string keys = Path.Combine(directory, "keys.txt");
            using var list = new NativeOctets(Protocols.List("h2", "http/1.1"));
            using var sni = new SniScript();
            using var book = new KeyLogBook();
            string? alpn = null, name = null;
            TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(P256, $"-alpn http/1.1,h2 -keylogfile {keys}", ["named\n"], configure: c =>
            {
                c->Alpn = list.Pointer;
                c->AlpnLength = (uint)list.Length;
                sni.Install(c);
                book.Install(c);
            }, inspect: s =>
            {
                alpn = s.Alpn();
                name = s.ServerName();
            });
            Assert.Contains("named", run.Out);
            Assert.Equal(["localhost"], sni.Names);
            Assert.Equal("localhost", name);
            Assert.Equal("h2", alpn);
            SameLog(File.ReadAllText(keys), book);

            // the runner reports a failed engine as its exception, s_client's output with it: ours
            // sent no_application_protocol (120), and s_client read that alert
            InvalidOperationException e = Assert.Throws<InvalidOperationException>(() => TlsOpenSslCliTests.SClient(P256, "-alpn h3", ["never\n"], configure: c =>
            {
                c->Alpn = list.Pointer;
                c->AlpnLength = (uint)list.Length;
            }));
            Assert.Contains("the engine failed: alert 120", e.Message);
            Assert.Contains("SSL alert number 120", e.Message);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
