using System.Security.Cryptography.X509Certificates;

namespace HttpAsm.Net.Http;

/// <summary>
/// How an <see cref="HttpAsmHandler"/>'s https connections judge the servers they reach: TLS 1.3 or 1.2 by HttpAsm's own
/// engine, every server's certificate chain validated by it against a trust store and held to the request's host - its
/// DNS name, sent as the server name, or its address; the name in the request's own <c>Host</c> header, where it has one.
/// </summary>
/// <remarks>
/// <para>
/// A server whose chain does not reach a trusted root, or whose certificate does not name the host, fails the request with
/// the TLS alert our engine sent (unknown_ca, bad_certificate, certificate_expired ...) named in the exception's message.
/// There is no option that accepts any certificate, and no callback that judges one, as .NET's handler has it
/// (<c>RemoteCertificateValidationCallback</c>); client certificates cannot be given yet either. Whether a certificate was
/// revoked is not asked.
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
    /// system's trust anchors, which are those of .NET's handler - the distribution's CA bundle (<c>/etc/ssl/certs/ca-certificates.crt</c>
    /// and its kin in Go's order) and every file in the system's folders, <c>/etc/ssl/certs</c> above all. The environment variable
    /// <c>SSL_CERT_FILE</c> names another file in the bundle's place, <c>SSL_CERT_DIR</c> other folders in the folders'. Read once per
    /// handler, at its first https request.
    /// </summary>
    /// <remarks>
    /// <para>Footgun: an application that sets roots for a private service trusts nothing else through this
    /// handler - a public site's certificate then fails (unknown_ca). Use one handler per trust.</para>
    /// <para>Footgun: <c>SSL_CERT_DIR</c> with a folder of one's own takes the place of <c>/etc/ssl/certs</c>, and what lies there as a
    /// file of its own, beside the bundle, is no longer trusted: <c>SSL_CERT_DIR=/my/roots:/etc/ssl/certs</c> keeps it. It takes no
    /// public root away, for the bundle goes on counting: that is what this property is for. And a root in .NET's store of the user is not
    /// read, where .NET's handler reads it: name the folder that <c>dotnet dev-certs https --trust</c> leaves its certificate in the same
    /// way.</para>
    /// </remarks>
    public X509Certificate2Collection? TrustedRoots { get; set; }

    /// <summary>
    /// Whether an HTTP/3 connection may resume the TLS session that an earlier one of this handler's to the same origin was given;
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
            TrustedRootsDer = TrustedRoots is { } roots ? Octets(roots) : TrustedRootsDer,
            AllowTlsResume = AllowTlsResume,
        };
    }

    /// <summary>The DER octets of each certificate, copied.</summary>
    /// <param name="roots">The caller's collection.</param>
    /// <returns>An array for each, in the collection's order.</returns>
    /// <exception cref="ObjectDisposedException">A certificate in it was disposed.</exception>
    /// <remarks>By index, never through <see cref="IEnumerable{T}"/>, LINQ's way in. .NET 10's trimmer keeps that interface of a collection which a
    /// program never makes, and drops the method behind it: the type does not load then, and every <see cref="HttpAsmHandler"/> of an application published
    /// with PublishTrimmed threw a TypeLoadException as it was made, with roots or without. Compiled ahead of time it worked.
    /// (tests/packages/run.sh has an application of each kind.)</remarks>
    private static byte[][] Octets(X509Certificate2Collection roots)
    {
        var octets = new byte[roots.Count][];
        for (int i = 0; i < octets.Length; i++)
            octets[i] = roots[i].RawDataMemory.ToArray();
        return octets;
    }
}
