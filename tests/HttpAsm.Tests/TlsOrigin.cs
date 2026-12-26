using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1) A test CA and a server certificate it issued, made by .NET at run time with validity around the
/// real clock - the client under test reads the wall clock (httpasm_tls_time), so the shared test PKI's fixed 2026
/// window (<see cref="Pki"/>) would expire under it. P-256 keys throughout: the fastest to make.
/// </summary>
internal sealed class TlsTestPki : IDisposable
{
    /// <summary>The CA's certificate, public part only: what a client trusts.</summary>
    public X509Certificate2 Root { get; }

    /// <summary>The server's certificate with its private key, for <see cref="TlsOrigin"/>.</summary>
    public X509Certificate2 Server { get; }

    /// <summary>Makes the CA and the server's certificate: basicConstraints, keyUsage, serverAuth and the
    /// subjectAltName names given, valid from a day ago for thirty days.</summary>
    /// <param name="dnsNames">The DNS names the certificate names (default: localhost).</param>
    /// <param name="addresses">The addresses it names (default: 127.0.0.1).</param>
    /// <param name="rootName">The CA's name. Two PKIs of one name are two roots a validator cannot tell apart by name:
    /// the one it holds is found for the other's certificates, whose signature it then refuses (bad_certificate) - give
    /// another name for a root that is simply not there (unknown_ca).</param>
    public TlsTestPki(string[]? dnsNames = null, IPAddress[]? addresses = null, string rootName = "CN=HttpAsm C1 test root")
    {
        var now = DateTimeOffset.UtcNow;
        using var caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var caRequest = new CertificateRequest(rootName, caKey, HashAlgorithmName.SHA256);
        caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
        using var ca = caRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(30));
        Root = X509CertificateLoader.LoadCertificate(ca.RawData);

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=HttpAsm C1 test server", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in dnsNames ?? ["localhost"])
            names.AddDnsName(name);
        foreach (var address in addresses ?? [IPAddress.Loopback])
            names.AddIpAddress(address);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7f;                                                      // a positive INTEGER
        using var issued = request.Create(ca, now.AddDays(-1), now.AddDays(30), serial);
        using var withKey = issued.CopyWithPrivateKey(key);
        // Through PKCS#12 and back: a key SslStream's server can use on every platform (an ephemeral one may not).
        Server = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
    }

    /// <summary>Disposes both certificates.</summary>
    public void Dispose()
    {
        Root.Dispose();
        Server.Dispose();
    }
}

/// <summary>
/// (M5's client, C1) An HTTPS origin on 127.0.0.1 whose TLS is .NET's SslStream - OpenSSL underneath, nothing of
/// HttpAsm's engine - so the client's handshake, records and closes are judged by an independent implementation.
/// Each connection shakes hands on a thread of its own, then runs the test's code with the stream and its socket (for
/// a close without close_notify); the server name each client sent and the protocol each chose are kept.
/// </summary>
internal sealed class TlsOrigin : IDisposable
{
    /// <summary>One connection, its handshake done.</summary>
    /// <param name="Stream">The TLS stream.</param>
    /// <param name="Socket">Its socket, under the stream: a test that shuts it down skips close_notify.</param>
    /// <param name="Number">1 for the first connection.</param>
    internal sealed record Connection(SslStream Stream, Socket Socket, int Number);

    /// <summary>The listener.</summary>
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);

    /// <summary>Every accepted socket, closed by Dispose.</summary>
    private readonly ConcurrentBag<Socket> sockets = [];

    /// <summary>The test's code for one connection.</summary>
    private readonly Action<Connection> serve;

    /// <summary>The handshake's settings.</summary>
    private readonly SslServerAuthenticationOptions options;

    /// <summary>(C5) What a connection's octets go through below its TLS, or null.</summary>
    private readonly Func<Stream, Stream>? below;

    /// <summary>Connections accepted so far.</summary>
    private int connections;

    /// <summary>Starts listening and accepting.</summary>
    /// <param name="certificate">The server's certificate, with its key.</param>
    /// <param name="serve">Serves one connection after its handshake (on its own thread); a socket error or a disposed
    /// stream ends it quietly.</param>
    /// <param name="protocols">The TLS versions allowed (None: the system's, TLS 1.2 and 1.3).</param>
    /// <param name="alpn">The protocols the server takes over ALPN, or null for none (then the client's choice is not
    /// asked for).</param>
    /// <param name="below">(C5) Wraps each connection's own stream before the handshake: a look at the client's records as they come (<see cref="RecordTap"/>), say. Null: nothing between.</param>
    /// <param name="receiveBuffer">(C5) The accepted sockets' receive buffer, set on the listener (0: the kernel's).</param>
    public TlsOrigin(X509Certificate2 certificate, Action<Connection> serve, SslProtocols protocols = SslProtocols.None,
        List<SslApplicationProtocol>? alpn = null, Func<Stream, Stream>? below = null, int receiveBuffer = 0)
    {
        this.serve = serve;
        this.below = below;
        options = new SslServerAuthenticationOptions
        {
            // offline: the chain is the leaf alone under a private root - nothing to fetch
            ServerCertificateContext = SslStreamCertificateContext.Create(certificate, null, offline: true),
            EnabledSslProtocols = protocols,
            ApplicationProtocols = alpn,
            ClientCertificateRequired = false,
        };
        if (receiveBuffer > 0)
            listener.Server.ReceiveBufferSize = receiveBuffer;              // (before the listen: what accepted sockets offer)
        listener.Start();
        Port = ((IPEndPoint)listener.LocalEndpoint).Port;
        Task.Factory.StartNew(Accept, TaskCreationOptions.LongRunning);
    }

    /// <summary>The port it listens on.</summary>
    public int Port { get; }

    /// <summary>How many connections it accepted.</summary>
    public int Connections => Volatile.Read(ref connections);

    /// <summary>The server name each handshake carried (SslStream's TargetHostName; "" without one), in order.</summary>
    public ConcurrentQueue<string> ServerNames { get; } = new();

    /// <summary>The protocol each handshake chose over ALPN ("" for none), in order.</summary>
    public ConcurrentQueue<string> Protocols { get; } = new();

    /// <summary>The TLS version of each handshake, in order.</summary>
    public ConcurrentQueue<SslProtocols> Versions { get; } = new();

    /// <summary>Handshakes that failed - a client that refused the certificate, say - in order.</summary>
    public ConcurrentQueue<Exception> HandshakeFailures { get; } = new();

    /// <summary>Exceptions the test's code threw, other than the connection ending: a test asserts it empty.</summary>
    public ConcurrentQueue<Exception> Failures { get; } = new();

    /// <summary>Accepts connections until disposed.</summary>
    private void Accept()
    {
        while (true)
        {
            Socket socket;
            try
            {
                socket = listener.AcceptSocket();
            }
            // (a Stop between AcceptSocket's check that the listener is active and its read of the socket: an NRE)
            catch (Exception e) when (e is SocketException or ObjectDisposedException or InvalidOperationException or NullReferenceException)
            {
                return;
            }

            sockets.Add(socket);
            var number = Interlocked.Increment(ref connections);
            new Thread(() => Run(socket, number)) { IsBackground = true }.Start();
        }
    }

    /// <summary>One connection: the handshake, then the test's code; the stream closed after (close_notify, when the
    /// test's code left the socket open).</summary>
    /// <param name="socket">The accepted socket.</param>
    /// <param name="number">Its number.</param>
    private void Run(Socket socket, int number)
    {
        NetworkStream network;
        try
        {
            socket.ReceiveTimeout = 20_000;
            socket.SendTimeout = 20_000;
            socket.NoDelay = true;                                          // (an answer's head and content in two writes waited 40 ms between them, for the client's acknowledgment)
            network = new NetworkStream(socket, ownsSocket: true);
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException)
        {
            return;                                                         // the test ended as its client connected, or the client went at once
        }

        using var stream = new SslStream(below?.Invoke(network) ?? network);
        try
        {
            stream.AuthenticateAsServer(options);
        }
        catch (Exception e)
        {
            HandshakeFailures.Enqueue(e);
            return;
        }

        ServerNames.Enqueue(stream.TargetHostName ?? "");
        Protocols.Enqueue(stream.NegotiatedApplicationProtocol.ToString());
        Versions.Enqueue(stream.SslProtocol);
        try
        {
            serve(new Connection(stream, socket, number));
        }
        catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException or AuthenticationException)
        {
            // the client went: the connection's end, not a failure of the test's code
        }
        catch (Exception e)
        {
            Failures.Enqueue(e);
        }
    }

    /// <summary>Reads one request's head through its blank line, or null when the stream ends before one. What follows it stays where it is.</summary>
    /// <param name="stream">The connection's stream.</param>
    /// <returns>The head without its blank line, or null.</returns>
    /// <exception cref="IOException">The connection broke, or said nothing within its socket's time.</exception>
    public static string? ReadHead(Stream stream)
    {
        if (stream is NetworkStream network)
            return ReadHead(network.Socket);
        // (over TLS the stream has the record's octets already, and gives one at a time out of those)
        var head = new List<byte>();
        var one = new byte[1];
        while (true)
        {
            if (stream.Read(one, 0, 1) == 0)
                return null;
            head.Add(one[0]);
            var n = head.Count;
            if (n >= 4 && head[n - 4] == '\r' && head[n - 3] == '\n' && head[n - 2] == '\r' && head[n - 1] == '\n')
                return Encoding.Latin1.GetString(head.GetRange(0, n - 4).ToArray());
        }
    }

    /// <summary>The same in the clear, where a socket shows what came before it gives it out. (Until 2026-12-25 this took one octet a system call too: a head of a mebibyte, <see cref="TunnelAskTests.RefusesWhatIsNoAnswer"/>'s, took a million of them, and on a busy
    /// machine more than the twenty seconds that its test waits.)</summary>
    /// <param name="socket">The connection.</param>
    /// <returns>The head without its blank line, or null.</returns>
    /// <exception cref="IOException">As the stream's own read has it.</exception>
    private static string? ReadHead(Socket socket)
    {
        var head = new List<byte>();
        var buffer = new byte[65536];
        try
        {
            while (true)
            {
                var came = socket.Receive(buffer, SocketFlags.Peek);
                if (came == 0)
                    return null;
                // (the blank line may have begun in what was taken before)
                var before = Math.Min(3, head.Count);
                byte[] seen = [.. head[^before..], .. buffer.AsSpan(0, came)];
                var end = seen.AsSpan().IndexOf("\r\n\r\n"u8);
                var taken = socket.Receive(buffer, 0, end < 0 ? came : end + 4 - before, SocketFlags.None);
                head.AddRange(buffer.AsSpan(0, taken));
                if (end >= 0)
                    return Encoding.Latin1.GetString(head.GetRange(0, head.Count - 4).ToArray());
            }
        }
        catch (SocketException e)
        {
            throw new IOException(e.Message, e);
        }
    }

    /// <summary>Reads the body a head announces: its Content-Length's octets (none: empty), or (C2's uploads) a chunked
    /// body decoded through its last chunk and trailer section.</summary>
    /// <param name="stream">The connection's stream.</param>
    /// <param name="head">The request's head.</param>
    /// <returns>The body.</returns>
    /// <exception cref="IOException">The stream ended first.</exception>
    public static byte[] ReadBody(Stream stream, string head)
    {
        if (head.Split("\r\n").Any(l => l.StartsWith("Transfer-Encoding:", StringComparison.OrdinalIgnoreCase)
                && l.Contains("chunked", StringComparison.OrdinalIgnoreCase)))
        {
            var chunked = new MemoryStream();
            while (true)
            {
                var size = Convert.ToInt32(ReadLine(stream), 16);
                if (size == 0)
                {
                    while (ReadLine(stream).Length != 0)
                    {
                        // a trailer field: read past
                    }

                    return chunked.ToArray();
                }

                var data = new byte[size + 2];
                stream.ReadExactly(data);
                chunked.Write(data, 0, size);                               // (its CRLF dropped)
            }
        }

        var line = head.Split("\r\n").FirstOrDefault(l => l.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase));
        var length = line is null ? 0 : int.Parse(line["Content-Length:".Length..].Trim(), System.Globalization.CultureInfo.InvariantCulture);
        var body = new byte[length];
        stream.ReadExactly(body);
        return body;
    }

    /// <summary>Reads one line through its CRLF (a chunk's size line, a trailer field).</summary>
    /// <param name="stream">The connection's stream.</param>
    /// <returns>The line without its CRLF.</returns>
    /// <exception cref="IOException">The stream ended first.</exception>
    private static string ReadLine(Stream stream)
    {
        var line = new List<byte>();
        var one = new byte[1];
        while (true)
        {
            if (stream.Read(one, 0, 1) == 0)
                throw new IOException("the stream ended inside a line");
            line.Add(one[0]);
            var n = line.Count;
            if (n >= 2 && line[n - 2] == '\r' && line[n - 1] == '\n')
                return Encoding.Latin1.GetString(line.GetRange(0, n - 2).ToArray());
        }
    }

    /// <summary>Writes a 200 answer with a Content-Length body.</summary>
    /// <param name="stream">The connection's stream.</param>
    /// <param name="body">The body.</param>
    /// <param name="closes">Whether the answer says that its connection closes behind it: by that alone .NET's handler knows, and sends no other request over it.</param>
    public static void Answer(Stream stream, byte[] body, bool closes = false)
    {
        stream.Write(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n{(closes ? "Connection: close\r\n" : "")}\r\n"));
        stream.Write(body);
        stream.Flush();
    }

    /// <summary>Stops listening and closes every connection.</summary>
    public void Dispose()
    {
        listener.Stop();
        foreach (var socket in sockets)
            socket.Dispose();
    }
}
