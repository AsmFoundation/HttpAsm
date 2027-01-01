using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Tests;

/// <summary>
/// A client of an HTTPS endpoint, on one connection: the handshake is .NET's SslStream's, OpenSSL's that is, so that no code of ours judges ours. It asks with the name, the protocols and the versions that a test says,
/// takes any certificate, and tells what it was shown. What it speaks then is the test's own HTTP/1.1 or HTTP/2.
/// </summary>
/// <remarks>
/// <para>Footgun: a handshake is over for a client of TLS 1.3 before the server has seen the client's last words. A server that refuses those is met with the first thing that is read.</para>
/// <para>
/// Each does its whole handshake unless a test says otherwise. .NET keeps the sessions of a process' clients by the name that they ask for and by their own certificate, and those of its servers by theirs, whatever the endpoint
/// says beside it: a client of one test's Kestrel went on, at the next test's, with a session of before, and was let in or refused by what the test before had asked for.
/// </para>
/// </remarks>
internal sealed class TlsVisitor : IDisposable
{
    /// <summary>The socket under it all.</summary>
    private readonly Socket _socket;

    /// <summary>A connection whose handshake is done.</summary>
    /// <param name="socket">The socket.</param>
    /// <param name="tls">The TLS over it.</param>
    /// <param name="certificate">What the server showed.</param>
    /// <param name="sent">What came with it.</param>
    private TlsVisitor(Socket socket, SslStream tls, X509Certificate2 certificate, X509Certificate2[] sent)
    {
        _socket = socket;
        Tls = tls;
        Certificate = certificate;
        Sent = sent;
    }

    /// <summary>The TLS, with what was agreed on.</summary>
    public SslStream Tls { get; }

    /// <summary>The server's certificate.</summary>
    public X509Certificate2 Certificate { get; }

    /// <summary>The certificates that the server sent behind its own, in their order.</summary>
    public X509Certificate2[] Sent { get; }

    /// <summary>The protocol that the server chose: "h2", "http/1.1"; "-" where none was chosen.</summary>
    public string Protocol => Tls.NegotiatedApplicationProtocol.Protocol.IsEmpty ? "-" : Tls.NegotiatedApplicationProtocol.ToString();

    /// <summary>What the last answer said of another version of HTTP that the server has (its Alt-Svc): "h3=\":443\"; ma=86400". Null: nothing, or nobody has asked yet.</summary>
    public string? AltSvc { get; private set; }

    /// <summary>What was agreed on and shown, in words that two servers can be compared by: "Tls13 h2 CN=leaf CN=middle".</summary>
    public string Seen => $"{Tls.SslProtocol} {Protocol} {string.Join(' ', Sent.Prepend(Certificate).Select(static certificate => certificate.Subject))}";

    /// <summary>Connects, and does the handshake.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="name">The name that is asked for ("SNI"); null: none is.</param>
    /// <param name="protocols">The protocols that are offered, in their order, with a space between; empty: none are.</param>
    /// <param name="versions">The versions of TLS; none: 1.2 and 1.3.</param>
    /// <param name="mine">The client's own certificate with those that it sends behind it, for a server that asks for one; null: there is none.</param>
    /// <param name="address">The server's address; null: 127.0.0.1.</param>
    /// <param name="suite">The one cipher suite that is offered; null: .NET's own choice.</param>
    /// <param name="resumes">Whether a session of before is offered, of any server that this process has been to by that name, and the server's tickets are kept.</param>
    /// <returns>The connection.</returns>
    /// <exception cref="AuthenticationException">The handshake failed: the server said why, or it said something that is not TLS.</exception>
    /// <exception cref="IOException">The server closed the connection, or it was silent for ten seconds.</exception>
    /// <exception cref="SocketException">Nobody listens there.</exception>
    public static TlsVisitor Connect(int port, string? name = "localhost", string protocols = "h2 http/1.1", SslProtocols versions = SslProtocols.None, SslStreamCertificateContext? mine = null, IPAddress? address = null,
        TlsCipherSuite? suite = null, bool resumes = false)
    {
        address ??= IPAddress.Loopback;
        var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true, ReceiveTimeout = 10_000, SendTimeout = 10_000 };
        SslStream? tls = null;
        try
        {
            socket.Connect(address, port);
            X509Certificate2? shown = null;
            X509Certificate2[] sent = [];
            tls = new SslStream(new NetworkStream(socket));
            tls.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = name ?? "",
                EnabledSslProtocols = versions == SslProtocols.None ? SslProtocols.Tls12 | SslProtocols.Tls13 : versions,
                ApplicationProtocols = protocols.Length == 0 ? null : [.. protocols.Split(' ').Select(static protocol => new SslApplicationProtocol(protocol))],
                ClientCertificateContext = mine,
#pragma warning disable CA1416 // (Not for Windows, says .NET. These tests are for Linux.)
                CipherSuitesPolicy = suite is { } one ? new CipherSuitesPolicy([one]) : null,
#pragma warning restore CA1416
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
                AllowTlsResume = resumes,
                RemoteCertificateValidationCallback = (_, certificate, chain, _) =>
                {
                    // (Copies: .NET frees both behind the handshake. What the server sent it leaves in the chain's store, the certificate itself among it.)
                    shown = X509CertificateLoader.LoadCertificate(certificate!.GetRawCertData());
                    sent = [.. chain!.ChainPolicy.ExtraStore.Where(extra => !extra.RawDataMemory.Span.SequenceEqual(shown.RawDataMemory.Span)).Select(static extra => X509CertificateLoader.LoadCertificate(extra.RawData))];
                    return true;
                },
            });
            return new TlsVisitor(socket, tls, shown!, sent);
        }
        catch
        {
            tls?.Dispose();
            socket.Dispose();
            throw;
        }
    }

    /// <summary>One visit: the handshake and a GET of what was agreed on, and all of it in words that two servers can be compared by.</summary>
    /// <param name="port">As <see cref="Connect"/> has it.</param>
    /// <param name="name">Likewise. It is the request's host, too.</param>
    /// <param name="protocols">Likewise.</param>
    /// <param name="versions">Likewise.</param>
    /// <param name="mine">Likewise.</param>
    /// <param name="address">Likewise.</param>
    /// <param name="path">What is asked for.</param>
    /// <param name="resumes">As <see cref="Connect"/> has it.</param>
    /// <param name="tellsAltSvc">Whether the answer's Alt-Svc is told behind it, where there is one: "... [h3=":443"; ma=86400]".</param>
    /// <returns>"Tls13 h2 CN=own: 200 ..." with the answer's content; "no handshake"; or "...: closed" where the server ended the connection behind the handshake and answered nothing.</returns>
    /// <exception cref="SocketException">Nobody listens there, or the server was silent for ten seconds.</exception>
    public static string Visit(int port, string? name = "localhost", string protocols = "h2 http/1.1", SslProtocols versions = SslProtocols.None, SslStreamCertificateContext? mine = null, IPAddress? address = null, string path = "/",
        bool resumes = false, bool tellsAltSvc = false)
    {
        TlsVisitor visitor;
        try
        {
            visitor = Connect(port, name, protocols, versions, mine, address, resumes: resumes);
        }
        catch (Exception e) when (e is AuthenticationException || IsTheEnd(e))
        {
            return "no handshake";
        }
        using (visitor)
        {
            string seen = $"{visitor.Seen}: {visitor.Get(path, name ?? "127.0.0.1")}";
            return tellsAltSvc && visitor.AltSvc is { } told ? $"{seen} [{told}]" : seen;
        }
    }

    /// <summary>Asks for something, in the protocol that was agreed on.</summary>
    /// <param name="path">What is asked for.</param>
    /// <param name="host">The request's host.</param>
    /// <returns>The answer's status and its content; "closed": the server ended the connection and answered nothing.</returns>
    /// <exception cref="SocketException">The server was silent for ten seconds.</exception>
    public string Get(string path = "/", string host = "localhost")
    {
        try
        {
            if (Protocol == "h2")
            {
                using H2Connection two = Http2();
                two.Authority = host;
                two.SendRequest(1, path: path);
                H2Response answer = two.ReadResponse(1);
                AltSvc = answer.Fields.SingleOrDefault(static field => field.Name == "alt-svc")?.Value;
                return $"{answer.Status} {System.Text.Encoding.UTF8.GetString(answer.Body)}";
            }
            using RawConnection one = Http1();
            one.Send($"GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
            RawResponse response = one.ReadResponse();
            AltSvc = response.Field("Alt-Svc");
            return $"{response.Status} {response.Text}";
        }
        catch (Exception e) when (IsTheEnd(e))
        {
            return "closed";
        }
    }

    /// <summary>HTTP/1.1 over the connection, which is its own to close from here on.</summary>
    /// <returns>The client.</returns>
    public RawConnection Http1() => new(_socket, Tls);

    /// <summary>HTTP/2 over the connection, its own handshake done; it is this one's to close from here on.</summary>
    /// <param name="settings">This side's SETTINGS.</param>
    /// <returns>The client.</returns>
    /// <exception cref="IOException">The server closed the connection.</exception>
    /// <exception cref="SocketException">The server was silent for ten seconds.</exception>
    public H2Connection Http2(params (int Id, uint Value)[] settings) => new(_socket, Tls, settings);

    /// <summary>Whether a failure says that the connection is over, and not that nothing came for ten seconds: whoever writes behind the server's end finds a reset, or a pipe that is broken (EPIPE), as it happens.</summary>
    /// <param name="failure">The failure.</param>
    /// <returns>Whether it does.</returns>
    private static bool IsTheEnd(Exception failure) => failure switch
    {
        SocketException socket => socket.SocketErrorCode is SocketError.ConnectionReset or SocketError.Shutdown,
        IOException { InnerException: SocketException socket } => IsTheEnd(socket),
        _ => failure is IOException,
    };

    /// <summary>What a server said as it ended a connection: TLS' alert, in OpenSSL's words ("unknown ca").</summary>
    /// <param name="failure">What a client met.</param>
    /// <returns>The alert; null: the connection ended without one.</returns>
    public static string? AlertOf(Exception? failure)
    {
        for (; failure is not null; failure = failure.InnerException)
            if (failure.Message.IndexOf("alert ", StringComparison.Ordinal) is >= 0 and int at)
                return failure.Message[(at + "alert ".Length)..].TrimEnd();
        return null;
    }

    /// <summary>Closes the connection.</summary>
    public void Dispose()
    {
        Tls.Dispose();
        _socket.Dispose();
    }
}

/// <summary>
/// The certificates that the HTTPS tests give their apps, as objects and as the files that an app names in its settings. Each says who it is in its subject, by which a test tells them apart, and is good from yesterday on
/// for a month.
/// </summary>
internal sealed class HttpsCertificates : IDisposable
{
    /// <summary>What a certificate says that it is for: servers.</summary>
    private const string ForServers = "1.3.6.1.5.5.7.3.1";

    /// <summary>The password of the files that have one.</summary>
    internal const string Password = "secret";

    /// <summary>Makes them all, and writes the files.</summary>
    public HttpsCertificates()
    {
        Own = Alone("own", ECDsa.Create(ECCurve.NamedCurves.nistP256));
        Other = Alone("other", ECDsa.Create(ECCurve.NamedCurves.nistP256));
        ForClients = Alone("client", ECDsa.Create(ECCurve.NamedCurves.nistP256), "1.3.6.1.5.5.7.3.2");
        Large = Alone("large", ECDsa.Create(ECCurve.NamedCurves.nistP256), ForServers, new X509Extension("1.3.6.1.4.1.55555.1", new byte[20_000], critical: false));
        Root = Make("root", ECDsa.Create(ECCurve.NamedCurves.nistP256), null, isIssuer: true, null);
        Middle = Make("middle", ECDsa.Create(ECCurve.NamedCurves.nistP256), Root, isIssuer: true, null);
        Leaf = Make("leaf", ECDsa.Create(ECCurve.NamedCurves.nistP256), Middle, isIssuer: false, ForServers);
        File.WriteAllBytes(In("own.pfx"), Own.Export(X509ContentType.Pfx, Password));
        File.WriteAllBytes(In("open.pfx"), Own.Export(X509ContentType.Pfx));
        File.WriteAllBytes(In("other.pfx"), Other.Export(X509ContentType.Pfx, Password));
        File.WriteAllBytes(In("client.pfx"), ForClients.Export(X509ContentType.Pfx, Password));
        File.WriteAllBytes(In("large.pfx"), Large.Export(X509ContentType.Pfx, Password));
        File.WriteAllText(In("own.crt"), Own.ExportCertificatePem());
        File.WriteAllText(In("chain.crt"), $"{Leaf.ExportCertificatePem()}\n{Middle.ExportCertificatePem()}\n");
        using ECDsa own = Own.GetECDsaPrivateKey()!, leaf = Leaf.GetECDsaPrivateKey()!;
        File.WriteAllText(In("own.key"), own.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(In("leaf.key"), leaf.ExportPkcs8PrivateKeyPem());
        File.WriteAllText(In("sealed.key"), own.ExportEncryptedPkcs8PrivateKeyPem(Password, new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)));
        // .NET reads what a certificate is for when that is first asked, into the object itself, and who asks meanwhile may find nothing there. Of a dozen apps that start at once with the same one, one was told now and then that it is for no server.
        foreach (X509Certificate2 certificate in new[] { Own, Other, ForClients, Large, Root, Middle, Leaf })
            _ = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().Sum(static purpose => purpose.EnhancedKeyUsages.Count);
    }

    /// <summary>The folder with the files.</summary>
    public string Folder { get; } = Directory.CreateTempSubdirectory("httpasm-https-").FullName;

    /// <summary>"CN=own": the one that most apps have, signed by itself, its key on P-256. Its files: "own.pfx" with the password, "open.pfx" without one, "own.crt" with "own.key" or, under the password, "sealed.key".</summary>
    public X509Certificate2 Own { get; }

    /// <summary>"CN=other": another of the same kind. Its file: "other.pfx".</summary>
    public X509Certificate2 Other { get; }

    /// <summary>"CN=client": one that says it is for clients, and not for servers. Its file: "client.pfx".</summary>
    public X509Certificate2 ForClients { get; }

    /// <summary>"CN=large": one of more than 20,000 octets, which goes in two records of TLS. Its file: "large.pfx".</summary>
    public X509Certificate2 Large { get; }

    /// <summary>"CN=root", which nobody trusts and no server sends.</summary>
    public X509Certificate2 Root { get; }

    /// <summary>"CN=middle", issued by the root.</summary>
    public X509Certificate2 Middle { get; }

    /// <summary>"CN=leaf", issued by the middle one: a server shows both. Their file: "chain.crt" with "leaf.key".</summary>
    public X509Certificate2 Leaf { get; }

    /// <summary>A file's path.</summary>
    /// <param name="file">Its name.</param>
    /// <returns>The path.</returns>
    public string In(string file) => Path.Combine(Folder, file);

    /// <summary>A certificate signed by itself.</summary>
    /// <param name="name">Its name, behind "CN=".</param>
    /// <param name="key">Its key, whose own object is not needed behind this.</param>
    /// <param name="purpose">What it says that it is for; null: it says nothing.</param>
    /// <param name="more">Further extensions.</param>
    /// <returns>The certificate, with its key.</returns>
    public static X509Certificate2 Alone(string name, AsymmetricAlgorithm key, string? purpose = ForServers, params X509Extension[] more) => Make(name, key, null, isIssuer: false, purpose, more);

    /// <summary>Makes a certificate.</summary>
    /// <param name="name">Its name, behind "CN=".</param>
    /// <param name="key">Its key, whose own object is not needed behind this.</param>
    /// <param name="issuer">Who issues it, with its key on a curve; null: it does so itself.</param>
    /// <param name="isIssuer">Whether it issues others.</param>
    /// <param name="purpose">What it says that it is for; null: it says nothing.</param>
    /// <param name="more">Further extensions.</param>
    /// <returns>The certificate, with its key.</returns>
    /// <exception cref="ArgumentException">The key is of neither kind that certificates here have.</exception>
    private static X509Certificate2 Make(string name, AsymmetricAlgorithm key, X509Certificate2? issuer, bool isIssuer, string? purpose, params X509Extension[] more)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow;
        return Issue(name, key, issuer, isIssuer, purpose, issuer?.NotBefore ?? now.AddDays(-1), issuer?.NotAfter ?? now.AddDays(29), more);
    }

    /// <summary>Makes a certificate for a time of its own.</summary>
    /// <param name="name">Its name, behind "CN=".</param>
    /// <param name="key">Its key, whose own object is not needed behind this.</param>
    /// <param name="issuer">Who issues it, with its key on a curve; null: it does so itself.</param>
    /// <param name="isIssuer">Whether it issues others.</param>
    /// <param name="purpose">What it says that it is for; null: it says nothing.</param>
    /// <param name="from">When it begins to be good, not before its issuer's time.</param>
    /// <param name="to">When it ends, not behind that.</param>
    /// <param name="more">Further extensions.</param>
    /// <returns>The certificate, with its key.</returns>
    /// <exception cref="ArgumentException">The key is of neither kind that certificates here have.</exception>
    internal static X509Certificate2 Issue(string name, AsymmetricAlgorithm key, X509Certificate2? issuer, bool isIssuer, string? purpose, DateTimeOffset from, DateTimeOffset to, params X509Extension[] more)
    {
        using (key)
        {
            CertificateRequest request = key switch
            {
                ECDsa curve => new CertificateRequest($"CN={name}", curve, HashAlgorithmName.SHA256),
                RSA rsa => new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1),
                _ => throw new ArgumentException($"A key of {key.GetType()}", nameof(key)),
            };
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(isIssuer, false, 0, true));
            if (purpose is not null)
                request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(purpose)], false));
            var names = new SubjectAlternativeNameBuilder();
            names.AddDnsName("localhost");
            request.CertificateExtensions.Add(names.Build());
            foreach (X509Extension extension in more)
                request.CertificateExtensions.Add(extension);
            if (issuer is null)
                return request.CreateSelfSigned(from, to);
            // (By the generator, for an issuer signs with its own kind of key, whatever the other's is.)
            using ECDsa signs = issuer.GetECDsaPrivateKey()!;
            using X509Certificate2 bare = request.Create(issuer.SubjectName, X509SignatureGenerator.CreateForECDsa(signs), from, to, RandomNumberGenerator.GetBytes(8));
            return key is ECDsa mine ? bare.CopyWithPrivateKey(mine) : bare.CopyWithPrivateKey((RSA)key);
        }
    }

    /// <summary>Puts a certificate into a store of this user's own until the test is done with it, as an administrator does for an app that names one by its subject, or for an issuer that the machine is to trust.</summary>
    /// <param name="certificate">The certificate, with its key where an app is to serve it.</param>
    /// <param name="where">Which store.</param>
    /// <returns>Takes it out again.</returns>
    public static IDisposable Stored(X509Certificate2 certificate, StoreName where = StoreName.My)
    {
        using (var store = new X509Store(where, StoreLocation.CurrentUser))
        {
            store.Open(OpenFlags.ReadWrite);
            store.Add(certificate);
        }
        return new Taking(certificate, where);
    }

    /// <summary>Takes a certificate out of a store.</summary>
    /// <param name="certificate">The certificate.</param>
    /// <param name="where">Which store.</param>
    private sealed class Taking(X509Certificate2 certificate, StoreName where) : IDisposable
    {
        /// <inheritdoc/>
        public void Dispose()
        {
            using var store = new X509Store(where, StoreLocation.CurrentUser);
            store.Open(OpenFlags.ReadWrite);
            store.Remove(certificate);
        }
    }

    /// <summary>Lets go of the certificates, and removes the files.</summary>
    public void Dispose()
    {
        foreach (X509Certificate2 certificate in new[] { Own, Other, ForClients, Large, Root, Middle, Leaf })
            certificate.Dispose();
        Directory.Delete(Folder, recursive: true);
    }
}
