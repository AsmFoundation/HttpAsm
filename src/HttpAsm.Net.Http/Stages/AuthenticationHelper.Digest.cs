// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Net;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Stages;

// (C5) Digest (RFC 7616). What .NET's file of this name computes is the library's (httpasm.h, "HTTP authentication"), and is kept in a
// DigestSession; here is what a request adds to it.
internal static partial class AuthenticationHelper
{
    /// <summary>
    /// One request's answer in a Digest session: what the proof in the server's own answer is checked by. It holds the session, which somebody
    /// else may drop meanwhile, until <see cref="Dispose"/>.
    /// </summary>
    /// <param name="session">The session.</param>
    /// <param name="count">The nonce count the request was given.</param>
    /// <param name="qop">The quality of protection it was answered with.</param>
    private readonly struct DigestAnswer(DigestSession session, uint count, uint qop) : IDisposable
    {
        /// <summary>The session, held; null for <see langword="default"/>.</summary>
        private readonly DigestSession? _session = session;

        /// <summary>The count.</summary>
        private readonly uint _count = count;

        /// <summary>The quality of protection.</summary>
        private readonly uint _qop = qop;

        /// <summary>Whether there is one: false where no answer could be made, and nothing was set on the hop.</summary>
        internal bool IsSet => _session is not null;

        /// <summary>
        /// Reads what the server says of the session for the requests to come (Authentication-Info, or a proxy's field; RFC 7616 3.5): the next
        /// nonce, and its proof that it knows the password too.
        /// </summary>
        /// <param name="request">The request.</param>
        /// <param name="response">The answer that let it in.</param>
        /// <param name="isProxyAuth">Whether a proxy asked.</param>
        /// <returns>
        /// The session for the requests after this one, held for whoever gets it: another one where the server named its next nonce, else this one.
        /// Null where the proof is wrong: whoever answered does not know the password, or answered another request. The answer is the program's
        /// all the same, for the RFC names no consequence and a server need not prove anything; but nothing is learnt from it, and the session ends.
        /// </returns>
        internal DigestSession? ReadInformation(HttpRequestMessage request, HttpResponseMessage response, bool isProxyAuth) =>
            _session!.After(request.Method.Method, DigestTarget(request), _count, _qop,
                GetHeaderValues(response, isProxyAuth ? "Proxy-Authentication-Info" : "Authentication-Info"));

        /// <summary>Lets the session go.</summary>
        public void Dispose() => _session?.Release();
    }

    /// <summary>
    /// The request-target that a Digest answer names as its uri: the path and query, for a proxy that reads the request too, whose request-line has the
    /// whole URI. RFC 7616 3.4.6 asks for what the request-line says; .NET's handler, curl and the browsers all name the path, and so every proxy
    /// that was ever tried with them takes it.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <returns>The target.</returns>
    private static string DigestTarget(HttpRequestMessage request) => request.RequestUri!.PathAndQuery;

    /// <summary>Answers a request in a Digest session, and sets the answer as what the hop sends.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">Its hop.</param>
    /// <param name="session">The session.</param>
    /// <param name="isProxyAuth">Whether a proxy asks.</param>
    /// <param name="cancellationToken">Cancels the reading of a content that the answer covers.</param>
    /// <returns>The answer; <see langword="default"/> where there is none to give, the hop as it was: the session was dropped meanwhile, or its nonce was
    /// counted to its end.</returns>
    /// <exception cref="HttpRequestException">The content could not be read for its digest.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async ValueTask<DigestAnswer> TrySetDigestAuthToken(HttpRequestMessage request, RequestHop hop, DigestSession session, bool isProxyAuth,
        CancellationToken cancellationToken)
    {
        if (!session.TryHold())
            return default;
        try
        {
            // The content's digest is asked for only by a server that takes nothing else: reading a whole content before it is sent costs
            // more than the protection is worth where the server offers to do without (qop="auth,auth-int").
            var content = session.WantsContent ? await GetContentDigestAsync(request.Content, session, cancellationToken).ConfigureAwait(false) : null;
            if (session.Answer(request.Method.Method, DigestTarget(request), content, out var count, out var qop) is not { } token)
            {
                session.Release();
                return default;
            }
            hop.Authorize(isProxyAuth, token);
            return new DigestAnswer(session, count, qop);
        }
        catch
        {
            session.Release();
            throw;
        }
    }

    /// <summary>The digest of a request's content by the session's hash, for qop=auth-int (RFC 7616 3.4.3): of the octets as they are sent. (.NET's handler
    /// hashes the content read as text, which is another digest for whatever is no text.)</summary>
    /// <param name="content">The content; null for none, which has a digest too.</param>
    /// <param name="session">The session, held.</param>
    /// <param name="cancellationToken">Cancels the content's serialization.</param>
    /// <returns>The digest.</returns>
    /// <exception cref="HttpRequestException">The content failed, or had been read already and cannot be read again.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async ValueTask<byte[]> GetContentDigestAsync(HttpContent? content, DigestSession session, CancellationToken cancellationToken)
    {
        using var digest = new DigestContentStream(session);
        if (content is not null)
        {
            try
            {
                // One that writes other octets each time, or once alone, is kept in memory now: what is sent must be what was hashed.
                if (!RequestBody.Keeps(content))
                    await content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
                await content.CopyToAsync(digest, cancellationToken).ConfigureAwait(false);
            }
            catch (InvalidOperationException e)
            {
                throw new HttpRequestException("The server wants its credentials to cover the request's content (Digest's qop=auth-int), and the content could not be read for that: it can be read once alone, and was.", e);
            }
        }
        return digest.Final();
    }

    /// <summary>Whether a challenge says that the nonce was too old rather than the password wrong: the same password with this challenge's nonce
    /// will do.</summary>
    /// <param name="challenge">A Digest challenge.</param>
    /// <returns>True when it does.</returns>
    internal static unsafe bool IsServerNonceStale(in AuthenticationChallenge challenge)
    {
        fixed (byte* scheme = "Digest"u8)
        fixed (byte* text = challenge.ChallengeData)
        {
            var native = DigestSession.Describe(scheme, text, challenge);
            return Native.DigestStale(&native) == 1;
        }
    }
}
