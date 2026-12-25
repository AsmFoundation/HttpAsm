using System.Diagnostics;
using System.Net;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) The outermost stage of a handler without credentials, in the place of the codings' and the redirects': most answers need neither, and a stage that awaits each of them to find that out costs a request some
/// thousand instructions. So this one awaits nothing. It hands the request to the connection's stage together with itself, and that one, which has the answer in its hands anyway, asks it one question
/// (<see cref="Concerns"/>); only an answer that leads on, or that is coded, goes through the stages' own work (<see cref="GoOnAsync"/>).
/// </summary>
/// <remarks>
/// With credentials the chain is .NET's, one stage around the other: there a stage between these two and the connection sends the request again, and which answer is the last it alone knows.
/// </remarks>
internal sealed class AnswerStage : HttpMessageHandlerStage
{
    /// <summary>Sends the request, and asks this stage about its answer.</summary>
    private readonly HttpConnectionHandler _connection;

    /// <summary>Goes where a 3xx leads, each later hop over the connection's stage without a question; null: none is followed.</summary>
    private readonly RedirectHandler? _redirects;

    /// <summary>Undoes the last answer's codings; null: none is undone.</summary>
    private readonly DecompressionHandler? _codings;

    /// <summary>A stage for these two, one of them at the least: a handler that has neither sends to the connection's stage itself.</summary>
    /// <param name="connection">Sends the request.</param>
    /// <param name="redirects">The redirects' stage, around <paramref name="connection"/>; or null.</param>
    /// <param name="codings">The codings' stage, around either; or null.</param>
    internal AnswerStage(HttpConnectionHandler connection, RedirectHandler? redirects, DecompressionHandler? codings)
    {
        Debug.Assert(redirects is not null || codings is not null);

        _connection = connection;
        _redirects = redirects;
        _codings = codings;
    }

    /// <inheritdoc/>
    internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
    {
        _codings?.Ask(request);
        return _connection.SendAsync(request, this, async, cancellationToken);
    }

    /// <summary>Whether an answer needs more than to be handed over: asked of every one, so a look at its status and one for the field that names codings.</summary>
    /// <param name="response">The answer to the caller's request, or to nothing yet but that.</param>
    /// <returns>True: <see cref="GoOnAsync"/> takes it from here.</returns>
    internal bool Concerns(HttpResponseMessage response) =>
        (_redirects is not null && RedirectHandler.MayLeadOn(response.StatusCode)) || (_codings is not null && DecompressionHandler.IsCoded(response));

    /// <summary>Goes on with an answer that <see cref="Concerns"/> this stage: where it leads, as often as that is allowed, and then the last answer's codings undone.</summary>
    /// <param name="request">The request, as the caller sent it; a redirect changes it.</param>
    /// <param name="response">Its answer; disposed where another one takes its place.</param>
    /// <param name="async">False for a caller that blocks its own thread until the answer.</param>
    /// <param name="cancellationToken">Cancels a later hop.</param>
    /// <returns>The answer that the caller gets.</returns>
    /// <exception cref="HttpRequestException">A later hop failed; the answer that led there is gone.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    internal async ValueTask<HttpResponseMessage> GoOnAsync(HttpRequestMessage request, HttpResponseMessage response, bool async, CancellationToken cancellationToken)
    {
        if (_redirects is not null)
        {
            response = await _redirects.FollowAsync(request, response, async, cancellationToken).ConfigureAwait(false);
        }

        _codings?.Undo(request, response);
        return response;
    }
}
