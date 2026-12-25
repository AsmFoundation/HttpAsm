// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) One step of what lies above the connection: it hands a request on to the stage inside it, and does its own work on
/// the way in or on the answer - follow a redirect, answer a challenge, undo a content coding. The outermost one is what
/// <see cref="HttpAsmHandler"/> sends to; the innermost, <see cref="HttpConnectionHandler"/>, has no other inside it.
/// </summary>
/// <remarks>
/// <para>
/// .NET's own shape, kept so that its stages could be taken over as they are (the owner's word of 2026-12-24: "Start with a
/// copy from .net's source code"), and its order: content codings outermost, then redirects, then credentials, then the
/// connection - each hop of a redirect is answered by credentials of its own, and one coding is undone, the last answer's.
/// </para>
/// <para>
/// Unlike .NET's it is no <see cref="HttpMessageHandler"/>: nothing outside this assembly ever sees a stage, and calling
/// that class's Send from another handler is closed to other assemblies than .NET's own. And none disposes the one inside it: what
/// holds connections is the engine, which <see cref="HttpAsmHandler"/> owns, as it owns the two stages that keep something
/// of their own: what servers took before (<see cref="AuthenticationHandler"/>), and what proxies did (<see cref="HttpConnectionHandler"/>).
/// </para>
/// </remarks>
internal abstract class HttpMessageHandlerStage
{
    /// <summary>Sends a request through this stage and the ones inside it.</summary>
    /// <param name="request">The request, its URI absolute. A stage may change it, as .NET's do: after a redirect it names
    /// the last place asked, and a caller reads that from the answer's <see cref="HttpResponseMessage.RequestMessage"/>.</param>
    /// <param name="async">False for a caller that blocks its own thread until the answer (<see cref="HttpClient.Send(HttpRequestMessage)"/>):
    /// a stage that reads or writes content then does it without a detour over the pool, where the content offers that.</param>
    /// <param name="cancellationToken">Cancels the request, whichever stage it is in.</param>
    /// <returns>The answer; at its head where the content streams.</returns>
    /// <exception cref="HttpRequestException">The connection, the exchange or a stage's own work failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <exception cref="NotSupportedException">The request asks for what the handler does not do; the message says what.</exception>
    internal abstract ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken);
}
