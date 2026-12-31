using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What a connection's TLS handshake agreed on, taken from the library as a request begins: behind the answer the connection may be gone, and an app may still ask, in an OnCompleted callback or in what a log or a trace adds
/// to the finished request.
/// </summary>
internal unsafe struct Handshake
{
    /// <summary>The version, as TLS numbers it: 0x0304 or 0x0303; 0: the connection has no TLS.</summary>
    internal ushort Version;
    /// <summary>The cipher suite, by its number.</summary>
    internal ushort Suite;
    /// <summary>The last octet of the protocol that was agreed on, by which it is known: '3' ("h3"), '2' ("h2"), '1' ("http/1.1"); 0: none was.</summary>
    internal byte ProtocolEnd;
    /// <summary>How many octets of <see cref="Name"/> count.</summary>
    internal byte NameLength;
    /// <summary>The name that the client asked for, as it came.</summary>
    internal fixed byte Name[255];

    /// <summary>Reads a connection's. Called for each request over HTTPS, so it copies, and makes nothing of it: few apps ask.</summary>
    /// <param name="tls">The connection's TLS; 0: it has none, and nothing is read.</param>
    internal void Read(nint tls)
    {
        Version = 0;
        if (tls == 0)
            return;
        uint suite;
        byte* name, protocol;
        Native.TlsNegotiated(tls, &suite, null, null);
        Version = (ushort)Native.TlsVersion(tls);
        Suite = (ushort)suite;
        nuint length = Native.TlsAlpn(tls, &protocol);
        ProtocolEnd = length == 0 ? (byte)0 : protocol[length - 1];
        NameLength = (byte)Native.TlsServerName(tls, &name);
        Unsafe.CopyBlockUnaligned(ref Name[0], ref *name, NameLength);
    }

    /// <summary>The name that the client asked for, as apps are told it (<see cref="TlsEndpoint.HostName"/>).</summary>
    /// <returns>The name; empty: it asked for none.</returns>
    internal readonly string HostName()
    {
        fixed (byte* name = Name)
            return TlsEndpoint.HostName(new ReadOnlySpan<byte>(name, NameLength));
    }
}

/// <summary>
/// What the app of a request over HTTPS is told of its connection's TLS: the client's certificate, the version, the cipher suite, the name that the client asked for, the protocol. Made as it asks, for its own request.
/// </summary>
/// <remarks>
/// <para>Over HTTP/3 as over TCP. (Kestrel tells an app of the certificate alone there: .NET's QUIC knows the rest, and does not pass it on.)</para>
/// <para>Nothing here is read from the library any more, so it may be kept beyond the request, unlike anything else that an app is given of one.</para>
/// <para>An app may set the certificate, as one does that has it from a proxy, in a header. That counts for its request alone. (On Kestrel for the whole connection, whose later requests find the one that was set last: behind
/// a proxy that is another client's.)</para>
/// </remarks>
/// <param name="handshake">What was agreed on.</param>
/// <param name="certificate">The client's certificate; null: it showed none.</param>
internal sealed class AppTls(in Handshake handshake, X509Certificate2? certificate) : ITlsConnectionFeature, ITlsHandshakeFeature, ITlsApplicationProtocolFeature
{
    /// <summary>The suite's number.</summary>
    private readonly ushort _suite = handshake.Suite;

    // ---- ITlsConnectionFeature ---------------------------------------------------------------------------

    /// <inheritdoc/>
    public X509Certificate2? ClientCertificate { get; set; } = certificate;

    /// <summary>The client's certificate. Nothing is waited for: a client is asked in its handshake, or not at all.</summary>
    /// <param name="cancellationToken">Not looked at.</param>
    /// <returns>The certificate; null: the client showed none.</returns>
    public Task<X509Certificate2?> GetClientCertificateAsync(CancellationToken cancellationToken) => Task.FromResult(ClientCertificate);

    // ---- ITlsApplicationProtocolFeature ------------------------------------------------------------------

    /// <summary>The protocol that was agreed on (ALPN): "h3", "h2", "http/1.1", or nothing.</summary>
    public ReadOnlyMemory<byte> ApplicationProtocol { get; } = handshake.ProtocolEnd switch
    {
        0 => default,
        (byte)'3' => SslApplicationProtocol.Http3.Protocol,
        (byte)'2' => SslApplicationProtocol.Http2.Protocol,
        _ => SslApplicationProtocol.Http11.Protocol,
    };

    // ---- ITlsHandshakeFeature ----------------------------------------------------------------------------

    /// <inheritdoc/>
    public SslProtocols Protocol { get; } = handshake.Version == 0x0304 ? SslProtocols.Tls13 : SslProtocols.Tls12;

    /// <inheritdoc/>
    public TlsCipherSuite? NegotiatedCipherSuite => (TlsCipherSuite)_suite;

    /// <summary>The name that the client asked for; empty: none. (Kestrel tells it to apps alone whose certificate a callback or the configuration's "Sni" chooses, over TCP, and is silent for the others.)</summary>
    public string HostName { get; } = handshake.HostName();

    // What .NET says of these suites (TlsCipherSuiteData). They are obsolete there, for no number says any more how strong a connection is; an app that writes them down goes on doing so.
#pragma warning disable SYSLIB0058

    /// <inheritdoc/>
    public CipherAlgorithmType CipherAlgorithm => CipherStrength == 128 ? CipherAlgorithmType.Aes128 : _suite is 0x1302 or 0xC02C or 0xC030 ? CipherAlgorithmType.Aes256 : CipherAlgorithmType.None;

    /// <inheritdoc/>
    public int CipherStrength => _suite is 0x1301 or 0xC02B or 0xC02F ? 128 : 256;

    /// <summary>None: each suite here has a cipher that vouches for the octets itself.</summary>
    public HashAlgorithmType HashAlgorithm => HashAlgorithmType.None;

    /// <summary>0, likewise.</summary>
    public int HashStrength => 0;

    /// <summary>Diffie and Hellman's, on a curve, for a suite of TLS 1.2. TLS 1.3's suites do not say, and .NET says none.</summary>
    public ExchangeAlgorithmType KeyExchangeAlgorithm => Protocol == SslProtocols.Tls13 ? ExchangeAlgorithmType.None : ExchangeAlgorithmType.DiffieHellman;

    /// <summary>0, as .NET has it on Linux.</summary>
    public int KeyExchangeStrength => 0;

#pragma warning restore SYSLIB0058
}
