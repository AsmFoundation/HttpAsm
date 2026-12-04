using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// The engine's client (M2 step 4d) against servers written apart from it, over loopback TCP:
/// .NET's SslStream as the server (OpenSSL 3 on Linux) for each suite with RSA and ECDSA
/// certificates, with and without client authentication; and OpenSSL's command-line server,
/// openssl s_server, for every group it has, every kind of server key, a HelloRetryRequest it asks
/// for, client authentication with every kind of client key, its post-handshake request
/// ("c"), its KeyUpdates ("k", "K"), and its NewSessionTickets (sent after every handshake: the
/// client must drop them). Each run carries data both ways and ends with close_notify.
/// </summary>
public sealed class TlsClientInteropTests
{
    /// <summary>
    /// A client harness driven over a socket: its output written as the engine queues it, the
    /// socket's octets fed back one record a call (a record cut across reads waits for the rest:
    /// receive answers 0), and what came back collected.
    /// </summary>
    internal sealed class SocketClient
    {
        /// <summary>The client.</summary>
        private readonly TlsClientHarness client;

        /// <summary>The connected socket.</summary>
        private readonly Socket socket;

        /// <summary>Octets read and not yet taken by the engine.</summary>
        private readonly List<byte> pending = [];

        /// <summary>The application data the client delivered, in order.</summary>
        public List<byte> Data { get; } = [];

        /// <summary>Whether the client reported CONNECTED.</summary>
        public bool Connected { get; private set; }

        /// <summary>CONNECTED's flags (4e: RESUMED, EARLY_ACCEPTED or _REJECTED).</summary>
        public uint ConnectedFlags { get; private set; }

        /// <summary>Whether the client reported the server's close_notify.</summary>
        public bool Closed { get; private set; }

        /// <summary>The client's failure alert (null: none).</summary>
        public uint? Failed { get; private set; }

        /// <summary>Records the client took that brought no event (a KeyUpdate, a ticket).</summary>
        public int Quiet { get; private set; }

        /// <summary>Wraps a client and a socket connected to the server.</summary>
        /// <param name="client">The client (its hello queued).</param>
        /// <param name="socket">The socket.</param>
        public SocketClient(TlsClientHarness client, Socket socket)
        {
            this.client = client;
            this.socket = socket;
            socket.ReceiveTimeout = 200;
        }

        /// <summary>Writes whatever the client queued.</summary>
        public void Flush()
        {
            byte[] output = client.TakeOutput();
            if (output.Length > 0)
            {
                socket.Send(output);
            }
        }

        /// <summary>Reads and feeds records until a condition holds, the connection fails or ends,
        /// or the time runs out; the client's output is written after each record.</summary>
        /// <param name="done">The condition.</param>
        /// <param name="seconds">The time allowed.</param>
        /// <returns>Whether the condition held.</returns>
        public bool Until(Func<SocketClient, bool> done, int seconds = 20)
        {
            Flush();
            var clock = Stopwatch.StartNew();
            byte[] buffer = new byte[1 << 16];
            while (!done(this) && Failed is null && clock.Elapsed.TotalSeconds < seconds)
            {
                int n;
                try
                {
                    n = socket.Receive(buffer);
                }
                catch (SocketException e) when (e.SocketErrorCode == SocketError.TimedOut)
                {
                    continue;
                }

                if (n == 0)
                {
                    break;                                  // the server closed its socket
                }

                pending.AddRange(buffer.AsSpan(0, n));
                while (pending.Count > 0)
                {
                    TlsServerHarness.Received r = client.Receive([.. pending]);
                    if (r.Answer == 0)
                    {
                        break;                              // the rest of a record is still coming
                    }

                    if (r.Answer < 0)
                    {
                        Failed = r.Event.Alert;
                        Flush();                            // our alert goes out
                        return done(this);
                    }

                    pending.RemoveRange(0, (int)r.Answer);
                    switch (r.Event.Kind)
                    {
                        case TlsEngine.EventConnected:
                            Connected = true;
                            ConnectedFlags = r.Event.Flags;
                            break;
                        case TlsEngine.EventData:
                            Data.AddRange(r.Data);
                            break;
                        case TlsEngine.EventClosed:
                            Closed = true;
                            break;
                        default:
                            if (Connected)
                            {
                                Quiet++;
                            }

                            break;
                    }

                    Flush();
                }
            }

            return done(this);
        }

        /// <summary>Sends application data whole (send takes what fits; the rest goes as the
        /// output drains).</summary>
        /// <param name="data">The data.</param>
        public void Send(byte[] data)
        {
            int sent = 0;
            while (sent < data.Length)
            {
                long taken = client.Send(data.AsSpan(sent));
                Assert.True(taken > 0, $"send took {taken}");
                sent += (int)taken;
                Flush();
            }
        }
    }

    /// <summary>A server certificate with its key for SslStream (a PKCS#12 round trip: SslStream on
    /// Linux wants a key it can hand OpenSSL), and the certificate's DER.</summary>
    /// <param name="kind">"rsa2048", "p256", "p384" or "p521".</param>
    /// <returns>The certificate with its key.</returns>
    internal static X509Certificate2 ServerCertificate(string kind)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        if (kind == "rsa2048")
        {
            using RSA rsa = RSA.Create(2048);
            var request = new CertificateRequest("CN=localhost", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            using X509Certificate2 self = request.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
            return X509CertificateLoader.LoadPkcs12(self.Export(X509ContentType.Pfx), null);
        }

        ECCurve curve = kind switch { "p256" => ECCurve.NamedCurves.nistP256, "p384" => ECCurve.NamedCurves.nistP384, _ => ECCurve.NamedCurves.nistP521 };
        HashAlgorithmName hash = kind switch { "p256" => HashAlgorithmName.SHA256, "p384" => HashAlgorithmName.SHA384, _ => HashAlgorithmName.SHA512 };
        using ECDsa ec = ECDsa.Create(curve);
        var ecRequest = new CertificateRequest("CN=localhost", ec, hash);
        using X509Certificate2 ecSelf = ecRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));
        return X509CertificateLoader.LoadPkcs12(ecSelf.Export(X509ContentType.Pfx), null);
    }

    /// <summary>Each SslStream server certificate kind with each suite.</summary>
    /// <returns>The kinds and suites.</returns>
    public static TheoryData<string, TlsCipherSuite> SslStreamServers() => new()
    {
        { "rsa2048", TlsCipherSuite.TLS_AES_128_GCM_SHA256 },
        { "rsa2048", TlsCipherSuite.TLS_AES_256_GCM_SHA384 },
        { "rsa2048", TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256 },
        { "p256", TlsCipherSuite.TLS_AES_128_GCM_SHA256 },
        { "p384", TlsCipherSuite.TLS_AES_256_GCM_SHA384 },
        { "p521", TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256 },
    };

    /// <summary>
    /// SslStream as the server, the suite forced (CipherSuitesPolicy): the client connects (its
    /// default shares; OpenSSL 3.0 takes x25519), sees the server's certificate octet for octet,
    /// sends a line, gets the answer, takes the server's close_notify and sends its own; the suite
    /// is the one forced, and SslStream's tickets after the handshake (if any) are dropped.
    /// </summary>
    /// <param name="kind">The server certificate's kind.</param>
    /// <param name="suite">The suite.</param>
    [Theory]
    [MemberData(nameof(SslStreamServers))]
    [Requirement("RFC9846-4.7.1-2#2")]
    public void ConnectsToSslStream(string kind, TlsCipherSuite suite)
    {
        Platform.RequireLinuxX64();
        using X509Certificate2 certificate = ServerCertificate(kind);
        (Exception? failure, byte[] got) = SslStreamServer(certificate, suite, null, client =>
        {
            Assert.True(client.Until(c => c.Connected), $"not connected: alert {client.Failed}");
            client.Send(Encoding.ASCII.GetBytes("hello from httpasm\n"));
            Assert.True(client.Until(c => c.Data.Count >= 18 && c.Closed), $"no answer: {Encoding.ASCII.GetString([.. client.Data])}, alert {client.Failed}");
            Assert.Equal("hello from dotnet\n", Encoding.ASCII.GetString([.. client.Data]));
        }, out var negotiated, out var peer);
        Assert.Null(failure);
        Assert.Equal("hello from httpasm\n", Encoding.ASCII.GetString(got));
        Assert.Equal((uint)(ushort)suite, negotiated.Suite);
        Assert.Equal(2, negotiated.Progress);
        Assert.Equal([certificate.RawData], peer);
    }

    /// <summary>
    /// SslStream requiring a client certificate (ClientCertificateRequired): the client answers
    /// with its certificate and a CertificateVerify OpenSSL verifies (P-256, P-384, RSA), and the
    /// certificate SslStream reports is ours.
    /// </summary>
    /// <param name="kind">Our key's kind.</param>
    [Theory]
    [InlineData("p256")]
    [InlineData("p384")]
    [InlineData("rsa2048")]
    [Requirement("RFC9846-4.5.1-3#1", "RFC9846-4.5.2-1#2")]
    public void AuthenticatesToSslStream(string kind)
    {
        Platform.RequireLinuxX64();
        using X509Certificate2 certificate = ServerCertificate("p256");
        TlsInteropTests.Credential ours = TlsClientTests.Credential(kind);
        byte[]? seenByServer = null;
        (Exception? failure, _) = SslStreamServer(certificate, null, c => seenByServer = c, client =>
        {
            Assert.True(client.Until(c => c.Connected), $"not connected: alert {client.Failed}");
            client.Send(Encoding.ASCII.GetBytes("hello from httpasm\n"));
            Assert.True(client.Until(c => c.Data.Count >= 18 && c.Closed), $"no answer, alert {client.Failed}");
        }, out _, out _, ours);
        Assert.Null(failure);
        Assert.Equal(ours.Certificate, seenByServer);
    }

    /// <summary>
    /// One SslStream server over loopback TCP on a thread (TLS 1.3 only, the suite forced when
    /// given, a client certificate required when a callback wants it: any is accepted and handed
    /// to the callback), which reads a line, answers "hello from dotnet\n", sends close_notify
    /// and waits for ours; the client side is the caller's drive of a <see cref="SocketClient"/>.
    /// </summary>
    /// <param name="certificate">The server's certificate with its key.</param>
    /// <param name="suite">The one suite, or null for SslStream's default.</param>
    /// <param name="clientCertificate">Called with the client's certificate (and requiring one),
    /// or null: none asked for.</param>
    /// <param name="drive">The client's side.</param>
    /// <param name="negotiated">The client's account once it ended.</param>
    /// <param name="peer">The chain the client kept.</param>
    /// <param name="ours">Our key and certificate for client authentication, or null.</param>
    /// <param name="protocols">The versions SslStream speaks (M3 step 9: TLS 1.2 alone for the TLS 1.2 client's
    /// tests).</param>
    /// <param name="after">Reads the client once the server is done, before it is disposed (M3 step 9: its version),
    /// or null.</param>
    /// <returns>The server thread's failure (null when it completed) and the line it read.</returns>
    internal static (Exception? Failure, byte[] Got) SslStreamServer(X509Certificate2 certificate, TlsCipherSuite? suite, Action<byte[]>? clientCertificate,
        Action<SocketClient> drive, out (int Progress, uint Suite, uint Group, uint Scheme) negotiated, out List<byte[]> peer,
        TlsInteropTests.Credential? ours = null, SslProtocols protocols = SslProtocols.Tls13, Action<TlsClientHarness>? after = null)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Exception? failure = null;
        byte[] got = [];
        var server = new Thread(() =>
        {
            try
            {
                using TcpClient accepted = listener.AcceptTcpClient();
                using var tls = new SslStream(accepted.GetStream(), leaveInnerStreamOpen: false, (_, c, _, _) =>
                {
                    if (c is not null)
                    {
                        clientCertificate?.Invoke(c.GetRawCertData());
                    }

                    return true;
                });
                var options = new SslServerAuthenticationOptions
                {
                    ServerCertificate = certificate,
                    EnabledSslProtocols = protocols,
                    ClientCertificateRequired = clientCertificate is not null,
                };
                if (suite is { } one && !OperatingSystem.IsWindows())
                {
                    options.CipherSuitesPolicy = new CipherSuitesPolicy([one]);
                }

                tls.AuthenticateAsServer(options);
                var line = new List<byte>();
                byte[] buffer = new byte[256];
                while (!line.Contains((byte)'\n'))
                {
                    int n = tls.Read(buffer);
                    if (n == 0)
                    {
                        break;
                    }

                    line.AddRange(buffer.AsSpan(0, n));
                }

                got = [.. line];
                tls.Write(Encoding.ASCII.GetBytes("hello from dotnet\n"));
                tls.Flush();
                tls.ShutdownAsync().GetAwaiter().GetResult();
                // our close_notify, then the socket's end
                while (tls.Read(buffer) > 0)
                {
                }
            }
            catch (Exception e)
            {
                failure = e;
            }
        }) { IsBackground = true };
        server.Start();
        using var client = new TlsClientHarness(keyFile: ours?.Key, chain: ours is null ? null : [ours.Certificate]);
        Assert.Equal(0, client.InitAnswer);
        using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            socket.NoDelay = true;
            socket.Connect(IPAddress.Loopback, port);
            var driven = new SocketClient(client, socket);
            drive(driven);
            Assert.Equal(0, client.Close());
            driven.Flush();
            socket.Shutdown(SocketShutdown.Send);
            Assert.True(server.Join(TimeSpan.FromSeconds(30)), "the server did not finish");
        }

        negotiated = client.Negotiated();
        peer = client.PeerChain();
        after?.Invoke(client);
        return (failure, got);
    }

    /// <summary>
    /// openssl s_server, run for one connection (-naccept 1, TLS 1.3 only - or, M3 step 9, the
    /// version its maker names: TLS 1.2 alone for the TLS 1.2 client's tests) with a credential
    /// openssl made, its output read line by line as it comes; commands go to its standard input
    /// (a line: data for the client, or a command letter alone: "k", "K", "c").
    /// </summary>
    internal sealed class SServer : IDisposable
    {
        /// <summary>The server's process.</summary>
        private readonly Process process;

        /// <summary>Its directory (the credential's files).</summary>
        private readonly string directory;

        /// <summary>Everything it printed (standard output and error), as it came.</summary>
        private readonly StringBuilder printed = new();

        /// <summary>The port it listens on.</summary>
        public int Port { get; }

        /// <summary>Starts s_server and waits until it accepts.</summary>
        /// <param name="credential">Its key (PEM) and certificate (DER).</param>
        /// <param name="arguments">Its extra arguments.</param>
        /// <param name="trust">A certificate (DER) it takes as a client's trust anchor (-CAfile),
        /// or null.</param>
        /// <param name="openssl">The openssl binary: the PATH's (3.0 in the WSL image), or (4g)
        /// tests/interop/openssl/build.sh's 3.5.9 with certificate compression.</param>
        /// <param name="version">Its version option (M3 step 9: "-tls1_2" for TLS 1.2 alone).</param>
        /// <exception cref="TimeoutException">It did not start listening: no ACCEPT within 20
        /// seconds after printing something, an exit for another reason than a port taken, or five
        /// starts in a row that found their port taken or stalled silent.</exception>
        /// <remarks>Footgun: a start that stays silent is retried, so a machine on which s_server
        /// cannot start at all costs five 20-second waits (100 seconds) before the exception.</remarks>
        public SServer(TlsInteropTests.Credential credential, string arguments, byte[]? trust = null, string openssl = "openssl", string version = "-tls1_3")
        {
            directory = Directory.CreateTempSubdirectory("httpasm-sserver-").FullName;
            File.WriteAllBytes(Path.Combine(directory, "key.pem"), credential.Key);
            File.WriteAllBytes(Path.Combine(directory, "cert.der"), credential.Certificate);
            string anchor = "";
            if (trust is not null)
            {
                File.WriteAllText(Path.Combine(directory, "ca.pem"),
                    "-----BEGIN CERTIFICATE-----\n" + Convert.ToBase64String(trust, Base64FormattingOptions.InsertLineBreaks) + "\n-----END CERTIFICATE-----\n");
                anchor = "-CAfile ca.pem";
            }

            // The port is probed free and then handed to s_server, and another process - the
            // suite's parallel servers, a client's ephemeral port - can take it in between: s_server
            // then fails its bind ("Address already in use") and exits at once (the coverage gate's
            // run of 2026-12-01 met it). So the wait for each start ends when s_server accepts or
            // exits, and a port found taken is replaced by a new one, five times at most; any other
            // failure is reported with everything s_server printed. A start that printed nothing in
            // the 20 seconds and still runs is tried again the same way (killed first: it may hold
            // its port): the coverage gate's run of 2026-12-04 met one under its instrumented,
            // loaded suite - silent, where every other start takes milliseconds - and the same
            // tests then passed alone. A start that printed something and stalls is no such stall:
            // it is reported at once.
            for (int attempt = 1; ; attempt++)
            {
                using (var probe = new TcpListener(IPAddress.Loopback, 0))
                {
                    probe.Start();
                    Port = ((IPEndPoint)probe.LocalEndpoint).Port;
                    probe.Stop();
                }

                var start = new ProcessStartInfo(openssl,
                    $"s_server -accept 127.0.0.1:{Port} -naccept 1 {version} -cert cert.der -certform DER -key key.pem {anchor} {arguments}")
                {
                    WorkingDirectory = directory,
                    RedirectStandardInput = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                };
                process = Process.Start(start)!;
                process.OutputDataReceived += (_, e) => Print(e.Data);
                process.ErrorDataReceived += (_, e) => Print(e.Data);
                process.BeginOutputReadLine();
                process.BeginErrorReadLine();
                SpinWait.SpinUntil(() => Printed.Contains("ACCEPT") || process.HasExited, TimeSpan.FromSeconds(20));
                if (Printed.Contains("ACCEPT"))
                {
                    return;
                }

                if (process.HasExited)
                {
                    process.WaitForExit();          // (without a timeout: every printed line is in)
                }

                // (a port taken: s_server exited saying so; a silent stall: it runs and printed nothing)
                bool portTaken = process.HasExited && Printed.Contains("Address already in use");
                bool silentStall = !process.HasExited && Printed.Length == 0;
                if (attempt == 5 || !(portTaken || silentStall))
                {
                    // A constructor that throws gets no Dispose: the process (it may still run, and
                    // hold its port) and the credential's files go here.
                    string log = Printed;
                    if (!process.HasExited)
                    {
                        process.Kill();
                    }

                    process.Dispose();
                    Directory.Delete(directory, recursive: true);
                    throw new TimeoutException($"s_server did not accept: {log}");
                }

                if (!process.HasExited)
                {
                    process.Kill();                 // (the silent stall's: it may hold its port)
                    process.WaitForExit();
                }

                process.Dispose();                  // the port was taken, or the start stalled: a new one, a clean log
                lock (printed)
                {
                    printed.Clear();
                }
            }
        }

        /// <summary>Appends a line it printed.</summary>
        /// <param name="line">The line (null at the stream's end).</param>
        private void Print(string? line)
        {
            if (line is null)
            {
                return;
            }

            lock (printed)
            {
                printed.Append(line).Append('\n');
            }
        }

        /// <summary>Everything it printed so far.</summary>
        public string Printed
        {
            get
            {
                lock (printed)
                {
                    return printed.ToString();
                }
            }
        }

        /// <summary>Waits until it printed a text.</summary>
        /// <param name="text">The text.</param>
        /// <param name="seconds">The time allowed.</param>
        /// <returns>Whether it did.</returns>
        public bool WaitFor(string text, int seconds = 20) => SpinWait.SpinUntil(() => Printed.Contains(text), TimeSpan.FromSeconds(seconds));

        /// <summary>Writes to its standard input.</summary>
        /// <param name="text">A line (with its newline).</param>
        public void Write(string text)
        {
            process.StandardInput.Write(text);
            process.StandardInput.Flush();
        }

        /// <summary>Waits for it to end (it serves one connection).</summary>
        /// <returns>Whether it ended within 20 seconds.</returns>
        public bool Ended() => process.WaitForExit(20000);

        /// <summary>Stops it (if still running) and removes its files.</summary>
        public void Dispose()
        {
            if (!process.HasExited)
            {
                process.Kill();
            }

            process.Dispose();
            Directory.Delete(directory, recursive: true);
        }
    }

    /// <summary>
    /// One connection to s_server: the client (configured by the caller) connects, the drive runs
    /// (s_server's commands, the client's data), then both close.
    /// </summary>
    /// <param name="server">The running s_server.</param>
    /// <param name="client">Our client (its hello queued).</param>
    /// <param name="drive">What happens on the connection.</param>
    /// <param name="before">What happens before the handshake completes (4e: 0-RTT data sent
    /// right after the hello), or null.</param>
    internal static void Connect(SServer server, TlsClientHarness client, Action<SocketClient> drive, Action<SocketClient>? before = null)
    {
        using var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        socket.NoDelay = true;
        socket.Connect(IPAddress.Loopback, server.Port);
        var driven = new SocketClient(client, socket);
        before?.Invoke(driven);
        Assert.True(driven.Until(c => c.Connected), $"not connected: alert {driven.Failed}\n{server.Printed}");
        drive(driven);
        Assert.Equal(0, client.Close());
        driven.Flush();
        Assert.True(server.Ended(), $"s_server did not end:\n{server.Printed}");
    }

    /// <summary>The conversation most s_server runs have: a line each way, then our close.</summary>
    /// <param name="server">The server.</param>
    /// <param name="client">The driven client.</param>
    internal static void Lines(SServer server, SocketClient client)
    {
        client.Send(Encoding.ASCII.GetBytes("hello from httpasm\n"));
        Assert.True(server.WaitFor("hello from httpasm"), $"s_server did not print our line:\n{server.Printed}");
        server.Write("hello from s_server\n");
        Assert.True(client.Until(c => Encoding.ASCII.GetString([.. c.Data]).Contains("hello from s_server")),
            $"no line from s_server: alert {client.Failed}\n{server.Printed}");
    }

    /// <summary>
    /// Every group s_server has, as its only group (-groups) and our only one (one share): the
    /// handshake completes in it, a line goes each way, and s_server's tickets are dropped.
    /// </summary>
    /// <param name="name">s_server's name of the group.</param>
    /// <param name="group">Its NamedGroup.</param>
    [Theory]
    [InlineData("X25519", TlsEngine.X25519)]
    [InlineData("X448", TlsEngine.X448)]
    [InlineData("P-256", TlsEngine.Secp256r1)]
    [InlineData("P-384", TlsEngine.Secp384r1)]
    [InlineData("P-521", TlsEngine.Secp521r1)]
    [InlineData("ffdhe2048", (ushort)0x0100)]
    [InlineData("ffdhe3072", (ushort)0x0101)]
    [InlineData("ffdhe4096", (ushort)0x0102)]
    [InlineData("ffdhe6144", (ushort)0x0103)]
    [InlineData("ffdhe8192", (ushort)0x0104)]
    [Requirement("RFC9846-4.3.8.1-3", "RFC9846-4.3.8.2-5", "RFC9846-4.7.1-2#2",
        // (M3 step 9d) FFDHE in TLS 1.3, where RFC 10015 leaves it (2048 bits and up: RFC 7919's groups)
        "RFC10015-3-1#3")]
    public void ConnectsToOpenSslInEveryGroup(string name, ushort group)
    {
        Platform.RequireLinuxX64();
        using var server = new SServer(TlsOpenSslCliTests.Make("p256"), $"-groups {name}");
        using var client = new TlsClientHarness(groups: [group]);
        Connect(server, client, c => Lines(server, c));
        Assert.Equal(group, client.Negotiated().Group);
        Assert.Equal(2, client.Negotiated().Progress);
    }

    /// <summary>
    /// Every kind of key openssl's server signs with (RSA, RSASSA-PSS, the three curves, Ed25519,
    /// Ed448): its CertificateVerify verifies, under the scheme expected, and its certificate is
    /// the one the client keeps.
    /// </summary>
    /// <param name="kind">The key's kind (TlsOpenSslCliTests.Make's).</param>
    /// <param name="scheme">The scheme s_server signs with (our list's first its key makes).</param>
    [Theory]
    [InlineData("rsa", (ushort)0x0804)]
    [InlineData("rsa-pss", (ushort)0x0809)]
    [InlineData("p256", (ushort)0x0403)]
    [InlineData("p384", (ushort)0x0503)]
    [InlineData("p521", (ushort)0x0603)]
    [InlineData("ed25519", (ushort)0x0807)]
    [InlineData("ed448", (ushort)0x0808)]
    [Requirement("RFC9846-4.5.2-14", "RFC9846-4.5.2-17")]
    public void VerifiesEveryKindOfOpenSslKey(string kind, ushort scheme)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential credential = TlsOpenSslCliTests.Make(kind);
        using var server = new SServer(credential, "");
        using var client = new TlsClientHarness();
        Connect(server, client, c => Lines(server, c));
        Assert.Equal(scheme, client.Negotiated().Scheme);
        Assert.Equal([credential.Certificate], client.PeerChain());
    }

    /// <summary>
    /// s_server asks for a group we sent no share for (-groups X448: our shares are
    /// X25519MLKEM768 and x25519): its HelloRetryRequest, our second hello with an x448 share, and
    /// the handshake completes in x448.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.2.4-4", "RFC9846-4.3.8-15#3")]
    public void RetriesForOpenSsl()
    {
        Platform.RequireLinuxX64();
        using var server = new SServer(TlsOpenSslCliTests.Make("p256"), "-groups X448");
        using var client = new TlsClientHarness();
        Connect(server, client, c => Lines(server, c));
        Assert.Equal(TlsEngine.X448, client.Negotiated().Group);
        Assert.Equal(6, client.Random.Lengths.Count);                    // the retry's share drawn
        Assert.Equal(56, client.Random.Lengths[^1]);
    }

    /// <summary>
    /// s_server requires a client certificate (-Verify, our self-signed certificate its trust
    /// anchor): we answer with every kind of client key, OpenSSL verifies our CertificateVerify,
    /// and its verification succeeds ("verify return:1").
    /// </summary>
    /// <param name="kind">Our key's kind.</param>
    [Theory]
    [MemberData(nameof(TlsClientAuthTests.Kinds), MemberType = typeof(TlsClientAuthTests))]
    [Requirement("RFC9846-4.5.1-3#1", "RFC9846-4.5.2-1#2", "RFC9846-4.5.2-15")]
    public void AuthenticatesToOpenSsl(string kind)
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ours = TlsClientTests.Credential(kind);
        using var server = new SServer(TlsOpenSslCliTests.Make("p256"), "-Verify 1 -verify_return_error", ours.Certificate);
        using var client = new TlsClientHarness(keyFile: ours.Key, chain: [ours.Certificate]);
        Connect(server, client, c => Lines(server, c));
        // (waited for: s_server prints its verification after the handshake, and under load the
        // line can arrive after our side is connected - a snapshot read failed once in a full run)
        Assert.True(server.WaitFor("verify return:1"), $"s_server did not verify: {server.Printed}");
    }

    /// <summary>
    /// s_server's commands after the handshake: a KeyUpdate ("k"), one asking for ours ("K": we
    /// update with our next data), and a post-handshake certificate request ("c", after we offered
    /// post_handshake_auth: answered with our Ed25519 certificate, which OpenSSL verifies); a line
    /// goes each way after each.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.3.6-1#1")]
    public void FollowsOpenSslsCommands()
    {
        Platform.RequireLinuxX64();
        TlsInteropTests.Credential ours = TlsClientTests.Credential("ed25519");
        using var server = new SServer(TlsOpenSslCliTests.Make("p256"), "-verify 1", ours.Certificate);
        using var client = new TlsClientHarness(keyFile: ours.Key, chain: [ours.Certificate], flags: TlsEngine.ClientPostAuth);
        Connect(server, client, c =>
        {
            Lines(server, c);
            foreach (string command in new[] { "k\n", "K\n", "c\n" })
            {
                int quiet = c.Quiet;
                server.Write(command);
                Assert.True(c.Until(d => d.Quiet > quiet), $"{command.Trim()}: nothing came: alert {c.Failed}\n{server.Printed}");
                c.Send(Encoding.ASCII.GetBytes($"after {command.Trim()}\n"));
                Assert.True(server.WaitFor($"after {command.Trim()}"), $"{command.Trim()}: s_server did not get our line:\n{server.Printed}");
            }
        });
        // (waited for: s_server prints its verification after the handshake, and under load the
        // line can arrive after our side is connected - a snapshot read failed once in a full run)
        Assert.True(server.WaitFor("verify return:1"), $"s_server did not verify: {server.Printed}");
    }
}
