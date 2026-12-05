// =============================================================================
// schannel.cs - Windows' SChannel as an interop peer (docs/DESIGN.md M3 step 10c): .NET's SslStream,
// which on Windows is SChannel's TLS, against httpasm-serve and httpasm-peer running in WSL.
// tests/interop/run.sh's schannel peer runs it on Windows through WSL's interop (dotnet.exe from
// WSL), each case one process.
//
// Modes:
//   client PORT VERSIONS [--trust PEM] [--cert PEM --key PEM] [--resume]
//       Connects to 127.0.0.1:PORT - WSL forwards Windows' loopback to its own listeners - and
//       handshakes as a client for the name "localhost" under VERSIONS (1.3, 1.2 or both), sends
//       GET / and prints what came: protocol=, cipher=, verified= with --trust, then the page.
//       --trust validates the server's chain against that anchor through Windows' own chain
//       engine (custom root trust, the sent certificates as its extra store) and requires SChannel
//       found the name; without it the chain is taken unjudged (the handshake is what is under
//       test). --cert/--key present a client certificate. --resume makes a second connection in
//       the same process, which SChannel's session cache resumes when it can, and prints its page
//       after a "second:" line.
//   server PORT VERSIONS CERT KEY [--client-auth] [--client-trust PEM]
//       SChannel's server, over a TCP connection it makes itself: it connects to 127.0.0.1:PORT -
//       a relay in WSL (socat) that joins it to httpasm-peer's connection, since WSL in NAT mode
//       reaches Windows only at the host's virtual-network address, where Windows' firewall asks a
//       person before a listener of ours takes a connection - then handshakes as the server under
//       VERSIONS with CERT (the PEM chain, leaf first) and KEY, reads one HTTP request, and answers
//       200 with a body naming the protocol, the suite and the client's certificate, which it also
//       prints. --client-auth asks for a client certificate (and requires one); --client-trust
//       validates it against that anchor (client_verified=).
// The keys come from PEM files and are re-imported through PKCS #12: SChannel uses no ephemeral
// key, so each one lives in the user's key store until this process disposes its certificate,
// which deletes it (a key of the test PKI: nothing here may carry a secret).
//
// Usage: dotnet run --file tests/interop/schannel.cs -- client|server ...
// Exit status: 0 when the exchange completed (and, with --trust or --client-trust, the chain
// validated); 1 when it failed (the error printed as error=); 2 for a usage error.
// =============================================================================
#:property PublishAot=false
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

return await SChannelPeer.RunAsync(args);

/// <summary>
/// The program: its two modes over one TCP connection each, every outcome printed as KEY=VALUE
/// lines for tests/interop/run.sh to check. Each run's certificates are disposed before it ends,
/// which deletes the keys their PKCS #12 re-import put in the user's key store.
/// </summary>
internal static class SChannelPeer
{
    /// <summary>How long a connect is retried: WSL's forwarding of Windows' loopback to a new
    /// listener takes a moment to appear, and until then the connect is refused.</summary>
    private static readonly TimeSpan ConnectPatience = TimeSpan.FromSeconds(15);

    /// <summary>id-kp-serverAuth (RFC 5280 4.2.1.12): the purpose a server's leaf must carry.</summary>
    private static readonly System.Security.Cryptography.Oid ServerAuthentication = new("1.3.6.1.5.5.7.3.1");

    /// <summary>id-kp-clientAuth (RFC 5280 4.2.1.12): the purpose a client's leaf must carry.</summary>
    private static readonly System.Security.Cryptography.Oid ClientAuthentication = new("1.3.6.1.5.5.7.3.2");

    /// <summary>Runs one mode from the command line.</summary>
    /// <param name="args">The mode and its arguments (see the file's header).</param>
    /// <returns>0 when the exchange completed (and validated where asked), 1 when it failed, 2
    /// for a usage error. Failures are printed, never thrown: the runner reads the output.</returns>
    public static async Task<int> RunAsync(string[] args)
    {
        try
        {
            if (args.Length >= 3 && args[0] == "client")
                return await ClientAsync(args);
            if (args.Length >= 5 && args[0] == "server")
                return await ServerAsync(args);
            return Usage("a mode and its arguments expected");
        }
        catch (UsageException e)
        {
            return Usage(e.Message);
        }
        catch (Exception e) when (e is IOException or AuthenticationException or SocketException or TimeoutException
                                      or System.Security.Cryptography.CryptographicException)
        {
            // The handshake or the exchange failed: the runner judges whether that was the case's
            // expectation (a refusal), so the whole chain of causes is printed.
            Console.WriteLine($"error={Describe(e)}");
            return 1;
        }
    }

    /// <summary>The client mode: one connection (two with --resume) to httpasm-serve.</summary>
    /// <param name="args">client PORT VERSIONS and the options.</param>
    /// <returns>0 when every connection read its page (and the chain validated with --trust), 1
    /// otherwise.</returns>
    /// <exception cref="UsageException">An argument is malformed.</exception>
    /// <exception cref="IOException">The exchange failed after the handshake.</exception>
    /// <exception cref="AuthenticationException">The handshake failed.</exception>
    /// <exception cref="SocketException">The connection failed.</exception>
    /// <exception cref="TimeoutException">Nothing listened within the connect's patience.</exception>
    private static async Task<int> ClientAsync(string[] args)
    {
        int port = ParsePort(args[1]);
        SslProtocols protocols = ParseVersions(args[2]);
        string? trust = null, cert = null, key = null;
        bool resume = false;
        for (int i = 3; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--trust": trust = Value(args, ref i); break;
                case "--cert": cert = Value(args, ref i); break;
                case "--key": key = Value(args, ref i); break;
                case "--resume": resume = true; break;
                default: throw new UsageException($"an unknown option {args[i]}");
            }
        }
        if ((cert == null) != (key == null))
            throw new UsageException("--cert and --key go together");

        using X509Certificate2? anchor = trust != null ? X509CertificateLoader.LoadCertificateFromFile(trust) : null;
        using X509Certificate2? clientCertificate = cert != null ? LoadForSChannel(cert, key!) : null;
        bool verified = true;
        for (int round = 0; round < (resume ? 2 : 1); round++)
        {
            if (round == 1)
                Console.WriteLine("second:");
            using TcpClient tcp = await ConnectAsync(port);
            bool chainVerified = false;
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = protocols,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                // The server's chain: judged against the anchor when one is given (and the name
                // SChannel matched, which it reports as a policy error), else taken - the handshake
                // must not fail on the test PKI, which Windows does not trust.
                RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                {
                    if (anchor == null)
                        return true;
                    chainVerified = certificate != null && (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0
                        && ValidatesUnder(anchor, certificate, chain, ServerAuthentication);
                    return chainVerified;
                },
            };
            if (clientCertificate != null)
                options.ClientCertificates = new X509CertificateCollection { clientCertificate };
            await using var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            await tls.AuthenticateAsClientAsync(options);
            Console.WriteLine($"protocol={tls.SslProtocol}");
            Console.WriteLine($"cipher={tls.NegotiatedCipherSuite}");
            if (anchor != null)
                Console.WriteLine($"verified={(chainVerified ? 1 : 0)}");
            verified &= anchor == null || chainVerified;
            byte[] request = Encoding.ASCII.GetBytes("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            await tls.WriteAsync(request);
            await tls.FlushAsync();
            // The answer to the end: Connection: close, so the server ends it (its close_notify
            // reads as 0 octets; a FIN without one throws, which is a failure here)
            using var page = new MemoryStream();
            await tls.CopyToAsync(page);
            Console.WriteLine(Encoding.UTF8.GetString(page.ToArray()));
        }
        return verified ? 0 : 1;
    }

    /// <summary>The server mode: one connection made to the relay, one request answered.</summary>
    /// <param name="args">server PORT VERSIONS CERT KEY and the options.</param>
    /// <returns>0 when the request was answered (and the client's chain validated with
    /// --client-trust), 1 otherwise.</returns>
    /// <exception cref="UsageException">An argument is malformed.</exception>
    /// <exception cref="IOException">The exchange failed after the handshake, or the request did
    /// not come whole.</exception>
    /// <exception cref="AuthenticationException">The handshake failed.</exception>
    /// <exception cref="SocketException">The connection failed.</exception>
    /// <exception cref="TimeoutException">Nothing listened within the connect's patience.</exception>
    private static async Task<int> ServerAsync(string[] args)
    {
        int port = ParsePort(args[1]);
        SslProtocols protocols = ParseVersions(args[2]);
        string certPath = args[3], keyPath = args[4];
        bool clientAuth = false;
        string? clientTrust = null;
        for (int i = 5; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--client-auth": clientAuth = true; break;
                case "--client-trust": clientTrust = Value(args, ref i); break;
                default: throw new UsageException($"an unknown option {args[i]}");
            }
        }

        using X509Certificate2 serverCertificate = LoadForSChannel(certPath, keyPath);
        using X509Certificate2? anchor = clientTrust != null ? X509CertificateLoader.LoadCertificateFromFile(clientTrust) : null;
        // The rest of the PEM chain (the CA after the leaf) offered for the chain SChannel sends
        var rest = new X509Certificate2Collection();
        rest.ImportFromPemFile(certPath);
        try
        {
            string clientSubject = "none";
            bool clientVerified = false;
            var options = new SslServerAuthenticationOptions
            {
                ServerCertificateContext = SslStreamCertificateContext.Create(serverCertificate, rest, offline: true),
                EnabledSslProtocols = protocols,
                ClientCertificateRequired = clientAuth,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                // The client's chain, when one came: recorded, and judged against the anchor when
                // one is given; required only under --client-auth.
                RemoteCertificateValidationCallback = (_, certificate, chain, _) =>
                {
                    if (certificate == null)
                        return !clientAuth;
                    clientSubject = certificate.Subject;
                    clientVerified = anchor != null && ValidatesUnder(anchor, certificate, chain, ClientAuthentication);
                    return anchor == null || clientVerified;
                },
            };
            using TcpClient tcp = await ConnectAsync(port);
            await using var tls = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false);
            await tls.AuthenticateAsServerAsync(options);
            string request = await ReadRequestAsync(tls);
            string summary = $"SChannel over {tls.SslProtocol}: {tls.NegotiatedCipherSuite}, client certificate {clientSubject}";
            Console.WriteLine($"protocol={tls.SslProtocol}");
            Console.WriteLine($"cipher={tls.NegotiatedCipherSuite}");
            Console.WriteLine($"client_certificate={clientSubject}");
            if (anchor != null)
                Console.WriteLine($"client_verified={(clientVerified ? 1 : 0)}");
            Console.WriteLine($"request={request.Split("\r\n")[0]}");
            byte[] body = Encoding.ASCII.GetBytes(summary + "\n");
            byte[] head = Encoding.ASCII.GetBytes(
                $"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n");
            await tls.WriteAsync(head);
            await tls.WriteAsync(body);
            await tls.FlushAsync();
            // our close_notify, then the end (the client reads to it)
            await tls.ShutdownAsync();
            return anchor == null || clientVerified ? 0 : 1;
        }
        finally
        {
            foreach (X509Certificate2 c in rest)
                c.Dispose();
        }
    }

    /// <summary>Connects to 127.0.0.1:port, retrying a refusal until <see cref="ConnectPatience"/>
    /// runs out: WSL's forwarding of a listener it just saw is not there at once.</summary>
    /// <param name="port">The port on Windows' loopback.</param>
    /// <returns>The connected client, with Nagle's delay off (the handshake's flights are
    /// small).</returns>
    /// <exception cref="TimeoutException">Every attempt was refused within the patience.</exception>
    /// <exception cref="SocketException">The connect failed otherwise.</exception>
    private static async Task<TcpClient> ConnectAsync(int port)
    {
        DateTime until = DateTime.UtcNow + ConnectPatience;
        while (true)
        {
            var tcp = new TcpClient { NoDelay = true };
            try
            {
                await tcp.ConnectAsync("127.0.0.1", port);
                return tcp;
            }
            catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
            {
                tcp.Dispose();
                if (DateTime.UtcNow >= until)
                    throw new TimeoutException($"nothing listened on 127.0.0.1:{port} within {ConnectPatience.TotalSeconds} s");
                await Task.Delay(200);
            }
            catch
            {
                tcp.Dispose();
                throw;
            }
        }
    }

    /// <summary>Reads one HTTP request's head (to its empty line).</summary>
    /// <param name="tls">The connection.</param>
    /// <returns>The head as text.</returns>
    /// <exception cref="IOException">The connection ended first, or the head passed 16 KiB.</exception>
    private static async Task<string> ReadRequestAsync(SslStream tls)
    {
        var head = new MemoryStream();
        byte[] buffer = new byte[4096];
        while (true)
        {
            int n = await tls.ReadAsync(buffer);
            if (n == 0)
                throw new IOException("the connection ended before the request's head did");
            head.Write(buffer, 0, n);
            string text = Encoding.ASCII.GetString(head.ToArray());
            if (text.Contains("\r\n\r\n", StringComparison.Ordinal))
                return text;
            if (head.Length > 16384)
                throw new IOException("the request's head passed 16 KiB");
        }
    }

    /// <summary>Judges a peer's chain under one anchor with Windows' chain engine: custom root
    /// trust (only the anchor trusted, the machine's roots ignored), the certificates the peer
    /// sent as the extra store, no revocation, the purpose's extended key usage.</summary>
    /// <param name="anchor">The trust anchor.</param>
    /// <param name="certificate">The peer's leaf.</param>
    /// <param name="sent">The chain SslStream built from what the peer sent, whose elements become
    /// the extra store; null when it had none.</param>
    /// <param name="purpose">The application policy the leaf must carry (server or client
    /// authentication's OID).</param>
    /// <returns>Whether the chain built to the anchor with no error.</returns>
    private static bool ValidatesUnder(X509Certificate2 anchor, X509Certificate certificate, X509Chain? sent, System.Security.Cryptography.Oid purpose)
    {
        using var leaf = new X509Certificate2(certificate);
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(anchor);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(purpose);
        if (sent != null)
        {
            foreach (X509ChainElement element in sent.ChainElements)
                chain.ChainPolicy.ExtraStore.Add(element.Certificate);
        }
        return chain.Build(leaf);
    }

    /// <summary>Loads a PEM certificate and key so SChannel can use the key: SChannel refuses the
    /// ephemeral key CreateFromPemFile makes, so the pair goes through PKCS #12 into the user's
    /// key store (deleted when the returned certificate is disposed - dispose it).</summary>
    /// <param name="certPath">The PEM chain (its first certificate is taken).</param>
    /// <param name="keyPath">The PEM key.</param>
    /// <returns>The certificate with its key.</returns>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The files do not
    /// hold a certificate and its key.</exception>
    private static X509Certificate2 LoadForSChannel(string certPath, string keyPath)
    {
        using X509Certificate2 pem = X509Certificate2.CreateFromPemFile(certPath, keyPath);
        return X509CertificateLoader.LoadPkcs12(pem.Export(X509ContentType.Pkcs12), password: null);
    }

    /// <summary>Reads a port number.</summary>
    /// <param name="text">The argument.</param>
    /// <returns>The port, 1 to 65535.</returns>
    /// <exception cref="UsageException">It is not such a number.</exception>
    private static int ParsePort(string text) =>
        int.TryParse(text, out int port) && port is > 0 and < 65536 ? port : throw new UsageException($"a port expected, not {text}");

    /// <summary>Reads the versions a mode is held to.</summary>
    /// <param name="text">1.3, 1.2 or both.</param>
    /// <returns>The SslProtocols for them.</returns>
    /// <exception cref="UsageException">Another word: a case meant to hold SChannel to one
    /// version must not pass by speaking both.</exception>
    private static SslProtocols ParseVersions(string text) => text switch
    {
        "1.3" => SslProtocols.Tls13,
        "1.2" => SslProtocols.Tls12,
        "both" => SslProtocols.Tls12 | SslProtocols.Tls13,
        _ => throw new UsageException($"versions 1.3, 1.2 or both, not {text}"),
    };

    /// <summary>The value after an option, the index moved past it.</summary>
    /// <param name="args">The arguments.</param>
    /// <param name="i">The option's index; on return, its value's.</param>
    /// <returns>The value.</returns>
    /// <exception cref="UsageException">The option is the last argument.</exception>
    private static string Value(string[] args, ref int i) =>
        ++i < args.Length ? args[i] : throw new UsageException($"{args[i - 1]} without its value");

    /// <summary>An exception and its inner exceptions' messages on one line.</summary>
    /// <param name="e">The exception.</param>
    /// <returns>Each message, outermost first, joined by " <- ".</returns>
    private static string Describe(Exception e)
    {
        var parts = new List<string>();
        for (Exception? x = e; x != null; x = x.InnerException)
            parts.Add($"{x.GetType().Name}: {x.Message}".ReplaceLineEndings(" "));
        return string.Join(" <- ", parts);
    }

    /// <summary>Prints a usage error.</summary>
    /// <param name="what">What was wrong.</param>
    /// <returns>2, the usage error's exit status.</returns>
    private static int Usage(string what)
    {
        Console.Error.WriteLine($"schannel.cs: {what}");
        Console.Error.WriteLine("usage: client PORT 1.3|1.2|both [--trust PEM] [--cert PEM --key PEM] [--resume]");
        Console.Error.WriteLine("       server PORT 1.3|1.2|both CERT KEY [--client-auth] [--client-trust PEM]");
        return 2;
    }
}

/// <summary>A malformed command line: <see cref="SChannelPeer.RunAsync"/> prints it with the
/// usage and exits 2.</summary>
/// <param name="message">What was wrong.</param>
internal sealed class UsageException(string message) : Exception(message);
