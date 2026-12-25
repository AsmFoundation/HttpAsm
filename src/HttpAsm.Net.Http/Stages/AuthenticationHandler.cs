using System.Net;
using System.Net.Http;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) The credentials' stage, directly around the connection's: it sends a request, and where the origin asks who is there, answers for the program (<see cref="AuthenticationHelper"/>). In the chain only when the program gave credentials
/// (<see cref="HttpAsmClientOptions.Credentials"/>); without them a 401 is an answer as any other.
/// </summary>
/// <param name="connection">The connection's stage. Itself, not any stage: what the sendings of one request share goes to it as a parameter (<see cref="RequestHop"/>).</param>
/// <param name="credentials">The program's credentials.</param>
/// <param name="preAuthenticate"><see cref="HttpAsmClientOptions.PreAuthenticate"/>: what an origin took goes with later requests to the same space at once.</param>
/// <remarks>.NET's handler has no such stage: its connection's one passes the request to the pool, which has the loops around it. Here the pools are the engine's, and know nothing of credentials.</remarks>
internal sealed class AuthenticationHandler(HttpConnectionHandler connection, ICredentials credentials, bool preAuthenticate) : HttpMessageHandlerStage, IAnswerSource, IDisposable
{
    /// <summary>What origins took before; null without <see cref="HttpAsmClientOptions.PreAuthenticate"/>.</summary>
    private readonly PreAuthCredentialCache? _preAuthCredentials = preAuthenticate ? new PreAuthCredentialCache(credentials, proxy: null) : null;

    /// <inheritdoc/>
    /// <remarks>A request that a redirect led here gets no credentials where they name no place (<see cref="RequestMarks.CredentialsWithheld"/>): not after a 401, and none unasked.</remarks>
    internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken) =>
        IsWithheld(request)
            ? connection.SendAsync(request, async, cancellationToken)
            : AuthenticationHelper.SendWithRequestAuthAsync(request, async, credentials, _preAuthCredentials, connection, above: null, cancellationToken);

    /// <inheritdoc/>
    /// <remarks>The same rule holds for the program's own first sending: a message that a redirect changed names the last place from then on, and may be sent again as it is (<see cref="HttpMessageInvoker"/>).</remarks>
    public ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, AnswerStage above, bool async, CancellationToken cancellationToken) =>
        IsWithheld(request)
            ? connection.SendAsync(request, above, async, cancellationToken)
            : AuthenticationHelper.SendWithRequestAuthAsync(request, async, credentials, _preAuthCredentials, connection, above, cancellationToken);

    /// <summary>Whether the handler's credentials are not for this request any more.</summary>
    /// <param name="request">The request.</param>
    /// <returns>True where a redirect led it to a place that they do not name.</returns>
    private static bool IsWithheld(HttpRequestMessage request) => request.Options.TryGetValue(RequestMarks.CredentialsWithheld, out var withheld) && withheld;

    /// <summary>The handler is disposed: what origins took before is wiped now rather than whenever the garbage collector finds it.</summary>
    public void Dispose() => _preAuthCredentials?.Dispose();
}
