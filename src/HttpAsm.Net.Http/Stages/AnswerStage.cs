using System.Diagnostics;
using System.Net;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) A stage that <see cref="AnswerStage"/> stands around: it waits for the answer anyway, and has it in its hands before anybody above. The connection's, or the credentials' around that one, which sends a request as often as a server refuses it and alone knows which
/// answer is the last.
/// </summary>
internal interface IAnswerSource
{
    /// <summary>Sends a request, and asks the stages above about its answer where it is in hand.</summary>
    /// <param name="request">The request.</param>
    /// <param name="above">Whom to ask (<see cref="AnswerStage.Concerns"/>), and who goes on with an answer that concerns it (<see cref="AnswerStage.GoOnAsync"/>): behind all that this stage does with it, for it may lead to another place.</param>
    /// <param name="async">False for a caller that blocks its own thread until the answer.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The answer that the caller gets.</returns>
    /// <exception cref="HttpRequestException">A sending failed, or a stage's own work.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, AnswerStage above, bool async, CancellationToken cancellationToken);
}

/// <summary>
/// (C5) The outermost stage of a handler, in the place of the codings' and the redirects': most answers need neither, and a stage that awaits each of them to find that out costs a request some
/// thousand instructions. So this one awaits nothing. It hands the request to the stage inside those two together with itself, and that one, which has the answer in its hands anyway, asks it one question
/// (<see cref="Concerns"/>); only an answer that leads on, or that is coded, goes through the stages' own work (<see cref="GoOnAsync"/>).
/// </summary>
internal sealed class AnswerStage : HttpMessageHandlerStage
{
    /// <summary>Sends the request, and asks this stage about its answer: the connection's stage, or the credentials' where the handler has some.</summary>
    private readonly IAnswerSource _source;

    /// <summary>Goes where a 3xx leads, each later hop over the same stage without a question; null: none is followed.</summary>
    private readonly RedirectHandler? _redirects;

    /// <summary>Undoes the last answer's codings; null: none is undone.</summary>
    private readonly DecompressionHandler? _codings;

    /// <summary>A stage for these two, one of them at the least: a handler that has neither sends to the connection's stage itself.</summary>
    /// <param name="source">Sends the request.</param>
    /// <param name="redirects">The redirects' stage, around <paramref name="source"/>; or null.</param>
    /// <param name="codings">The codings' stage, around either; or null.</param>
    internal AnswerStage(IAnswerSource source, RedirectHandler? redirects, DecompressionHandler? codings)
    {
        Debug.Assert(redirects is not null || codings is not null);

        _source = source;
        _redirects = redirects;
        _codings = codings;
    }

    /// <inheritdoc/>
    internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
    {
        _codings?.Ask(request);
        return _source.SendAsync(request, this, async, cancellationToken);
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
