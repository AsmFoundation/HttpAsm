using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// A client of an HTTPS endpoint over HTTP/3, on one connection, that tells what it was shown in the words that <see cref="TlsVisitor"/> has for the older versions: so an endpoint can be held over QUIC against what it does over TCP,
/// and a server against Kestrel.
/// </summary>
/// <remarks>
/// <para>It is the library's own client (<see cref="H3Client"/>), for .NET's needs Microsoft's msquic, which few machines have. What it speaks is held to the RFCs and to other people's servers by tests of its own, and where there is a
/// msquic Kestrel is asked by the same client.</para>
/// <para>Footgun: as over TCP with TLS 1.3, a client's handshake is over before the server has seen the client's certificate. A server that refuses that is met with the first request, whose answer is "closed" then.</para>
/// </remarks>
internal sealed class Http3Visitor : IDisposable
{
    /// <summary>QUIC's CRYPTO_ERROR: this and an alert is the code of a connection that TLS ended (RFC 9001 4.8).</summary>
    private const ulong CryptoError = 0x100;

    /// <summary>Whether it is disposed of: the client below frees memory of its own, and would free it twice.</summary>
    private bool _isDisposed;

    /// <summary>A connection whose handshake is done.</summary>
    /// <param name="wire">The connection.</param>
    private Http3Visitor(H3Client wire)
    {
        Wire = wire;
        Chain = [.. wire.Quic.Connection.PeerChain().Select(X509CertificateLoader.LoadCertificate)];
    }

    /// <summary>The client below, for what else a test has to say or to see.</summary>
    public H3Client Wire { get; }

    /// <summary>What the server showed: its certificate, and those that it sent behind it, in their order. (None where the connection goes on with a session of before.)</summary>
    public X509Certificate2[] Chain { get; }

    /// <summary>Whether the connection goes on with a session of before.</summary>
    public bool IsResumed => (Wire.Quic.Connection.Events.Single(static e => e.Kind == QuicApi.EventConnected).Flags & QuicApi.EfResumed) != 0;

    /// <summary>What was agreed on and shown, as <see cref="TlsVisitor.Seen"/> says it: "Tls13 h3 CN=leaf CN=middle". The version is QUIC's nature; the protocol the only one that is offered, without which there is no connection.</summary>
    public string Seen => $"Tls13 h3 {string.Join(' ', Chain.Select(static certificate => certificate.Subject))}";

    /// <summary>The alert that the server ended the connection with; null: it did not, or not for a reason of TLS'.</summary>
    public uint? Alert => AlertOf(Wire);

    /// <summary>The alert that a server ended a connection with.</summary>
    /// <param name="wire">The connection.</param>
    /// <returns>It; null: the connection is not over, or it was for another reason, or this end's.</returns>
    private static uint? AlertOf(H3Client wire) =>
        wire.Closed is { A: >= CryptoError and < CryptoError + 0x100 } end && (end.Flags & (QuicApi.EfPeer | QuicApi.EfApplication)) == QuicApi.EfPeer ? (uint)(end.A - CryptoError) : null;

    /// <summary>Whether somebody listens at a port of UDP's. Who sends a datagram to nobody hears nothing, and would wait for as long as a client waits for a handshake.</summary>
    /// <param name="port">The port.</param>
    /// <param name="address">The address; null: 127.0.0.1.</param>
    /// <returns>Whether the kernel has a socket there, or one for every address.</returns>
    /// <exception cref="IOException">The kernel's tables cannot be read.</exception>
    public static bool IsThere(int port, IPAddress? address = null)
    {
        address ??= IPAddress.Loopback;
        return SocketTable.At("/proc/net/udp", port).Concat(SocketTable.At("/proc/net/udp6", port)).Select(static fields => AddressOf(fields[1])).Any(bound =>
            bound.Equals(address) || bound.Equals(IPAddress.IPv6Any) || (bound.Equals(IPAddress.Any) && address.AddressFamily == AddressFamily.InterNetwork));   // (Kestrel's socket at [::] takes both families)
    }

    /// <summary>An address of the kernel's tables.</summary>
    /// <param name="written">It and its port as the kernel writes them: each 32 bits as a number in this machine's order, in hexadecimal, a colon, and the port.</param>
    /// <returns>The address.</returns>
    private static IPAddress AddressOf(string written)
    {
        string digits = written[..written.LastIndexOf(':')];
        var octets = new byte[digits.Length / 2];
        for (int i = 0; i < octets.Length; i += 4)
            BitConverter.TryWriteBytes(octets.AsSpan(i), uint.Parse(digits.AsSpan(i * 2, 8), NumberStyles.HexNumber, CultureInfo.InvariantCulture));
        return new IPAddress(octets);
    }

    /// <summary>Connects, and does the handshake.</summary>
    /// <param name="port">The server's port.</param>
    /// <param name="name">The name that is asked for ("SNI"); null: none is.</param>
    /// <param name="mine">The client's own certificate with those that it sends behind it, for a server that asks for one; null: there is none.</param>
    /// <param name="address">The server's address; null: 127.0.0.1.</param>
    /// <param name="world">Where the client keeps its sessions, for one that comes again; null: nowhere.</param>
    /// <param name="session">A session of before, from <see cref="Sessions"/>; null: there is none.</param>
    /// <param name="patience">For how long it waits for the server, in milliseconds.</param>
    /// <returns>The connection.</returns>
    /// <exception cref="AuthenticationException">The server ended the handshake. The message has the alert: "alert 120"; or QUIC's own code.</exception>
    /// <exception cref="SocketException">Nobody listens there.</exception>
    /// <exception cref="TimeoutException">The server was silent for as long.</exception>
    public static unsafe Http3Visitor Connect(int port, string? name = "localhost", SslStreamCertificateContext? mine = null, IPAddress? address = null, QuicWorld? world = null, byte[]? session = null, int patience = 10_000)
    {
        if (!IsThere(port, address))
            throw new SocketException((int)SocketError.ConnectionRefused);
        var wire = new H3Client(port, world: world, session: session, credential: mine is null ? null : new TlsInteropTests.Credential(KeyOf(mine.TargetCertificate), mine.TargetCertificate.RawData), at: address, serverName: name,
            behind: mine is null ? null : [.. mine.IntermediateCertificates.Select(static certificate => certificate.RawData)], tls: static c => c->MaxMessage = 1 << 16);         // (by itself it takes 16 KiB, as others do 64 and more)
        try
        {
            if (!wire.Quic.Connect(patience))
                throw new AuthenticationException(AlertOf(wire) is { } alert ? $"alert {alert}" : $"code 0x{wire.Closed!.A:x}");
            wire.OpenControl();
            return new Http3Visitor(wire);
        }
        catch
        {
            wire.Dispose();
            throw;
        }
    }

    /// <summary>A certificate's private key as the library loads one.</summary>
    /// <param name="certificate">The certificate, with its key.</param>
    /// <returns>The key, as PKCS #8 has it.</returns>
    private static byte[] KeyOf(X509Certificate2 certificate)
    {
        using AsymmetricAlgorithm key = (AsymmetricAlgorithm?)certificate.GetECDsaPrivateKey() ?? certificate.GetRSAPrivateKey()!;
        return key.ExportPkcs8PrivateKey();
    }

    /// <summary>The sessions that the server has given so far, the newest last. They come behind the handshake: ask for something first.</summary>
    public List<byte[]> Sessions => Wire.Quic.Connection.Sessions;

    /// <summary>One visit: the handshake and a GET, and all of it in words that two servers can be compared by.</summary>
    /// <param name="port">As <see cref="Connect"/> has it.</param>
    /// <param name="name">Likewise. It is the request's host, too.</param>
    /// <param name="mine">Likewise.</param>
    /// <param name="address">Likewise.</param>
    /// <param name="path">What is asked for.</param>
    /// <param name="patience">As <see cref="Connect"/> has it.</param>
    /// <returns>"Tls13 h3 CN=own: 200 ..." with the answer's content; "no handshake"; "nobody", where no server listens over UDP; or "...: closed" where the server ended the connection behind the handshake and answered nothing.</returns>
    /// <exception cref="TimeoutException">The server was silent for ten seconds.</exception>
    public static string Visit(int port, string? name = "localhost", SslStreamCertificateContext? mine = null, IPAddress? address = null, string path = "/", int patience = 10_000)
    {
        try
        {
            using Http3Visitor visitor = Connect(port, name, mine, address, patience: patience);
            return $"{visitor.Seen}: {visitor.Get(path, name ?? "127.0.0.1")}";
        }
        catch (AuthenticationException)
        {
            return "no handshake";
        }
        catch (SocketException e) when (e.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return "nobody";
        }
    }

    /// <summary>Asks for something.</summary>
    /// <param name="path">What is asked for.</param>
    /// <param name="host">The request's host.</param>
    /// <returns>The answer's status and its content; "closed": the server ended the connection and answered nothing.</returns>
    /// <exception cref="TimeoutException">The server was silent for ten seconds.</exception>
    public string Get(string path = "/", string host = "localhost")
    {
        H3Answer answer = Ask("GET", path, host);
        return answer.Fin ? $"{answer.Code} {answer.Text}" : answer.Reset is { } code ? $"reset 0x{code:x}" : "closed";
    }

    /// <summary>Asks for something, and has the whole answer.</summary>
    /// <param name="method">The method.</param>
    /// <param name="path">The path.</param>
    /// <param name="host">The request's host.</param>
    /// <param name="body">Its content; null: none.</param>
    /// <param name="fields">Further fields, their names in small letters.</param>
    /// <returns>The answer; where the server ended the connection, what had come by then.</returns>
    /// <exception cref="TimeoutException">The server was silent for ten seconds.</exception>
    public H3Answer Ask(string method, string path, string host = "localhost", byte[]? body = null, params (string Name, string Value)[] fields)
    {
        if (Wire.Closed is not null)
            return new H3Answer([], [], Fin: false, null, null, [], 0);         // (over since the last question: there is no stream to ask on)
        HpackField[] all = [new(":method", method), new(":scheme", "https"), new(":authority", host), new(":path", path), .. fields.Select(static field => new HpackField(field.Name, field.Value))];
        return Wire.Await(Wire.Send(all, body), 10_000);
    }

    /// <summary>Closes the connection, as a client does that is done. (Once: a test may do so before its end does.)</summary>
    public void Dispose()
    {
        if (_isDisposed)
            return;
        _isDisposed = true;
        Wire.Dispose();
        foreach (X509Certificate2 certificate in Chain)
            certificate.Dispose();
    }
}
