namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) What one stage leaves on a request for another to read, in <see cref="HttpRequestMessage.Options"/>: .NET's own stages use a field of
/// <see cref="HttpRequestMessage"/> that only its assembly can reach.
/// </summary>
/// <remarks>Reading <see cref="HttpRequestMessage.Options"/> makes that collection where a request has none yet, so a stage reads a mark only
/// where it matters: the credentials' stage, which is in the chain only when there are credentials. What the credentials' stage and the ones inside it
/// tell each other goes by <see cref="RequestHop"/> instead.</remarks>
internal static class RequestMarks
{
    /// <summary>
    /// Set by the redirects' stage from a request's first redirect on, when the handler's credentials are not a
    /// <see cref="System.Net.CredentialCache"/>: the credentials' stage then answers no 401 for it. A credential that names no place would
    /// otherwise go to whatever server a redirect leads to (.NET's rule, its RedirectHandler's disableAuthOnRedirect).
    /// </summary>
    internal static readonly HttpRequestOptionsKey<bool> CredentialsWithheld = new("HttpAsm.Net.Http.CredentialsWithheld");
}
