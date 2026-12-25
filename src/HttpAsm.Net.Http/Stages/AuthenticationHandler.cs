using System.Net;
using System.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) The credentials' stage, directly around the connection's: it sends a request, and where the origin asks who is there, answers for the program (<see cref="AuthenticationHelper"/>). In the chain only when the program gave credentials
/// (<see cref="HttpAsmClientOptions.Credentials"/>); without them a 401 is an answer as any other.
/// </summary>
/// <param name="connection">The connection's stage. Itself, not any stage: what the sendings of one request share goes to it as a parameter (<see cref="RequestHop"/>).</param>
/// <param name="credentials">The program's credentials.</param>
/// <param name="preAuthenticate"><see cref="HttpAsmClientOptions.PreAuthenticate"/>: what an origin took goes with later requests to the same space at once.</param>
/// <param name="pools">The engine's pools, held for all the sendings of a request: a handler that is disposed while the program's credentials are asked still has an engine for the answer. Null where the redirects' stage holds them around this one.</param>
/// <remarks>.NET's handler has no such stage: its connection's one passes the request to the pool, which has the loops around it. Here the pools are the engine's, and know nothing of credentials.</remarks>
internal sealed class AuthenticationHandler(HttpConnectionHandler connection, ICredentials credentials, bool preAuthenticate, OriginPools? pools = null) : HttpMessageHandlerStage, IDisposable
{
    /// <summary>What origins took before; null without <see cref="HttpAsmClientOptions.PreAuthenticate"/>.</summary>
    private readonly PreAuthCredentialCache? _preAuthCredentials = preAuthenticate ? new PreAuthCredentialCache(credentials, proxy: null) : null;

    /// <inheritdoc/>
    /// <remarks>A request that a redirect led here gets no credentials where they name no place (<see cref="RequestMarks.CredentialsWithheld"/>): not after a 401, and none unasked.</remarks>
    internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken) =>
        request.Options.TryGetValue(RequestMarks.CredentialsWithheld, out var withheld) && withheld
            ? connection.SendAsync(request, async, cancellationToken)
            : SendCoreAsync(request, async, cancellationToken);

    /// <summary>The handler is disposed, and nothing of it is under way any more (<see cref="IClientEngine.Ended"/>): what origins took before is wiped now rather than whenever the garbage collector finds it.</summary>
    public void Dispose() => _preAuthCredentials?.Dispose();

    /// <summary>One hop of a request, with credentials.</summary>
    /// <param name="request">The request.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="ObjectDisposedException">The handler was disposed before the request was under way.</exception>
    /// <exception cref="HttpRequestException">A sending failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async ValueTask<HttpResponseMessage> SendCoreAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
    {
        pools?.Enter();
        try
        {
            // Ended with the request, whatever became of it: a connection that waited for a message nobody sent goes back, the credentials are wiped.
            using var hop = new RequestHop();
            return await AuthenticationHelper.SendWithRequestAuthAsync(request, hop, async, credentials, _preAuthCredentials, connection, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            pools?.LetGo();
        }
    }
}
