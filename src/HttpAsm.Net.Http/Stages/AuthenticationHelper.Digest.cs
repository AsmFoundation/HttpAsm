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
    /// <summary>What an answer that let a request in says of its Digest session (<see cref="DigestValue.ReadInformation"/>).</summary>
    /// <param name="response">The answer.</param>
    /// <param name="isProxyAuth">Whether a proxy asked.</param>
    /// <returns>The fields' values; none from most servers.</returns>
    private static byte[][] GetInformation(HttpResponseMessage response, bool isProxyAuth) =>
        GetHeaderValues(response, isProxyAuth ? "Proxy-Authentication-Info" : "Authentication-Info");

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
    /// <returns>The answer, for the caller to dispose; null where there is none to give, the hop as it was: the session was dropped meanwhile.</returns>
    /// <exception cref="HttpRequestException">The content could not be read for its digest.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async ValueTask<DigestValue?> TrySetDigestAuthToken(HttpRequestMessage request, RequestHop hop, DigestSession session, bool isProxyAuth,
        CancellationToken cancellationToken)
    {
        if (!session.TryHold())
            return null;
        try
        {
            // The content's digest is asked for only by a server that takes nothing else: reading a whole content before it is sent costs
            // more than the protection is worth where the server offers to do without (qop="auth,auth-int").
            var content = session.WantsContent ? await GetContentDigestAsync(request.Content, session, cancellationToken).ConfigureAwait(false) : null;
            var value = DigestValue.For(session, RequestScratch.NameOf(request.Method), DigestTarget(request), content);
            hop.Authorize(isProxyAuth, value);
            return value;
        }
        finally
        {
            session.Release();                                              // (the value holds it for itself)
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
