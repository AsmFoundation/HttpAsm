using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Net.Http;

/// <summary>
/// How an <see cref="HttpAsmHandler"/>'s https connections judge the servers they reach (phase C1 of docs/DESIGN.md,
/// section 7, "M5's client"): TLS 1.3 or 1.2 by HttpAsm's own engine, inside the handler's engine (in the workers'
/// event loops, or the blocking client's call), every server's certificate chain validated by the engine against a
/// trust store and held to the request's host - its DNS name, sent as the server name, or its address.
/// </summary>
/// <remarks>
/// <para>
/// The certificate-validation callback .NET's handler offers (its <c>RemoteCertificateValidationCallback</c>) is a
/// caller's callback, which the design keeps .NET's and brings with C6; until then a server whose chain does not reach
/// a trusted root, or whose certificate does not name the host, fails the request with the TLS alert our engine sent
/// (unknown_ca, bad_certificate, certificate_expired ...) named in the exception's message. There is no option that
/// accepts any certificate.
/// </para>
/// <para>
/// A handler copies these options when it is built: the certificates' octets are read then, so disposing or changing
/// the collection afterwards changes no handler.
/// </para>
/// </remarks>
public sealed class HttpAsmTlsOptions
{
    /// <summary>
    /// The root certificates a server's chain must reach, in place of the system's - as .NET's
    /// <see cref="X509ChainTrustMode.CustomRootTrust"/> replaces them, never added to them; null, the default: the
    /// system's trust anchors, the distribution's CA bundle (<c>/etc/ssl/certs/ca-certificates.crt</c> and its kin in
    /// Go's order), or the files and directories the <c>SSL_CERT_FILE</c> and <c>SSL_CERT_DIR</c> environment
    /// variables name when set - read once per handler, at its first https request.
    /// </summary>
    /// <remarks>Footgun: an application that sets roots for a private service trusts nothing else through this
    /// handler - a public site's certificate then fails (unknown_ca). Use one handler per trust.</remarks>
    public X509Certificate2Collection? TrustedRoots { get; set; }

    /// <summary>
    /// (C4e) Whether an HTTP/3 connection may resume the TLS session that an earlier one of this handler's to the same origin was given;
    /// default true, as .NET's <c>SslClientAuthenticationOptions.AllowTlsResume</c>. A resumed handshake exchanges keys as any does but
    /// carries no certificate, which neither side signs or checks again: the server proved its own when the session began, seven days
    /// ago at most. False: each connection's handshake is a full one, its certificate judged anew, and QUIC's address tokens are not
    /// brought back either.
    /// </summary>
    /// <remarks>
    /// Sessions stay in the handler's memory, eight an origin at most, each used once, and go with it. Turn it off where a server must
    /// not learn that two connections are one client's (a ticket tells it), or where a certificate that was replaced or revoked must be
    /// noticed at the next connection. Over HTTP/1.1 and HTTP/2 no session is resumed, whatever this says.
    /// </remarks>
    public bool AllowTlsResume { get; set; } = true;

    /// <summary>The roots' DER octets as the handler's copy holds them (null: the system's anchors); set only on the
    /// copy <see cref="Snapshot"/> makes.</summary>
    internal IReadOnlyList<byte[]>? TrustedRootsDer { get; private init; }

    /// <summary>The handler's copy: each root's octets read now, so the caller's collection may change or go.</summary>
    /// <returns>A new options object whose <see cref="TrustedRootsDer"/> holds the roots' octets.</returns>
    /// <exception cref="ArgumentException"><see cref="TrustedRoots"/> is an empty collection (nothing could be trusted:
    /// leave it null for the system's anchors).</exception>
    /// <exception cref="ObjectDisposedException">A certificate in it was disposed.</exception>
    internal HttpAsmTlsOptions Snapshot()
    {
        if (TrustedRoots is { Count: 0 })
            throw new ArgumentException("HttpAsmTlsOptions.TrustedRoots is empty: no server could be trusted. Leave it null for the system's trust anchors.", nameof(TrustedRoots));
        // The copy holds octets alone, never the caller's collection, so nothing the caller does later reaches it; a
        // copy snapshotted again keeps its octets.
        return new HttpAsmTlsOptions
        {
            TrustedRootsDer = TrustedRoots is { } roots
                ? roots.Select(static c => c.RawDataMemory.ToArray()).ToArray()
                : TrustedRootsDer,
            AllowTlsResume = AllowTlsResume,
        };
    }
}
