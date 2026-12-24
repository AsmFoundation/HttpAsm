namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) What one stage leaves on a request for another to read, in <see cref="HttpRequestMessage.Options"/>: .NET's own stages use a field of
/// <see cref="HttpRequestMessage"/> that only its assembly can reach.
/// </summary>
/// <remarks>Reading <see cref="HttpRequestMessage.Options"/> makes that collection where a request has none yet, so a stage reads a mark only
/// where it matters: the credentials' stage, which is in the chain only when there are credentials.</remarks>
internal static class RequestMarks
{
    /// <summary>
    /// Set by the redirects' stage from a request's first redirect on, when the handler's credentials are not a
    /// <see cref="System.Net.CredentialCache"/>: the credentials' stage then answers no 401 for it. A credential that names no place would
    /// otherwise go to whatever server a redirect leads to (.NET's rule, its RedirectHandler's disableAuthOnRedirect).
    /// </summary>
    internal static readonly HttpRequestOptionsKey<bool> CredentialsWithheld = new("HttpAsm.Net.Http.CredentialsWithheld");

    /// <summary>
    /// Whether the request went through a proxy that reads it (an http origin behind an HTTP proxy): set by <see cref="HttpConnectionHandler"/> for each
    /// exchange that did, and taken back for one that did not, since a redirect sends the same request elsewhere. The credentials' stage reads
    /// it with a 401: Negotiate and NTLM prove who asks for a connection, and between a client and an origin there are two behind such a proxy, so they are
    /// answered only where the answer has "Proxy-Support: Session-Based-Authentication" (RFC 4559 6; .NET's rule too). A tunnel is no such case: the
    /// connection through it is the client's own.
    /// </summary>
    internal static readonly HttpRequestOptionsKey<bool> ReadByProxy = new("HttpAsm.Net.Http.ReadByProxy");
}
