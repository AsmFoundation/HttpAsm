// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Net;
using System.Text;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) How a request goes to a server, or to a proxy, that wants to know who asks: sent, refused with a challenge, sent again with the
/// answer. Whose credentials, and for which place, is the program's to say (<see cref="ICredentials"/>); which challenge is answered, and
/// with what octets, the library's.
/// </summary>
/// <remarks>
/// <para>
/// Two loops, one in the other, as in .NET's handler; they run for the origin and, further in, for a proxy that reads the request. Basic and
/// Digest answer for one request, which may go over any connection: <see cref="AnswerChallengeAsync"/>. NTLM and Negotiate answer for a
/// connection, in several messages that must all go over it: <see cref="SendWithNtAuthAsync"/>, which every refusal goes through first, so that a
/// server that asks for one after the other gets both.
/// </para>
/// <para>
/// Most requests are refused by nobody, and theirs is one sending in one asynchronous method (<see cref="SendWithAuthAsync"/>), which looks at the answer for the stages above too (<see cref="AnswerStage"/>): each method around it that waits costs a request some thousand
/// instructions, though it does nothing else. (Until 2026-12-25 there were five: the codings', the redirects', one that ended the hop, and the two loops, of which the inner one sent for the outer, as in .NET's handler.)
/// </para>
/// <para>
/// Footgun: a repeat sends the request's content again, whole. A content that can be read once (a <see cref="StreamContent"/> over a stream
/// that cannot seek) fails there with an <see cref="HttpRequestException"/>, as with .NET's handler. What helps: an
/// <c>Expect: 100-continue</c>, whose content waits until the server has seen the head, or <see cref="HttpAsmClientOptions.PreAuthenticate"/>
/// and a first request without content.
/// </para>
/// </remarks>
internal static partial class AuthenticationHelper
{
    private const string BasicScheme = "Basic";
    private const string DigestScheme = "Digest";
    private const string NtlmScheme = "NTLM";
    private const string NegotiateScheme = "Negotiate";

    /// <summary>The schemes that can be answered, as the library numbers them: a bit each, so that several make a set, and the stronger the
    /// higher.</summary>
    [Flags]
    internal enum AuthenticationType : uint
    {
        /// <summary>None: no challenge, or none that the program has credentials for.</summary>
        None = 0,

        /// <summary>User name and password, in Base64 and so for anybody to read (RFC 7617).</summary>
        Basic = Native.AuthBasic,

        /// <summary>A hash of the password, the server's nonce and the request (RFC 7616).</summary>
        Digest = Native.AuthDigest,

        /// <summary>Three messages over one connection ([MS-NTHT]).</summary>
        Ntlm = Native.AuthNtlm,

        /// <summary>Kerberos, or NTLM where that does not do, over one connection (RFC 4559).</summary>
        Negotiate = Native.AuthNegotiate,

        /// <summary>The two that answer for one request.</summary>
        ForRequest = Basic | Digest,

        /// <summary>The two that answer for a connection.</summary>
        ForConnection = Ntlm | Negotiate,

        /// <summary>All four.</summary>
        Any = ForRequest | ForConnection,
    }

    /// <summary>The challenge that is answered: the strongest of an answer's that the program has credentials for.
    /// <see langword="default"/>: there is none.</summary>
    internal readonly struct AuthenticationChallenge
    {
        /// <summary>Its scheme.</summary>
        public AuthenticationType AuthenticationType { get; }

        /// <summary>The program's credentials for that scheme and place.</summary>
        public NetworkCredential Credential { get; }

        /// <summary>What followed the scheme's name, octet for octet: NTLM's or Negotiate's token, Digest's or Basic's parameters; null where
        /// the name stood alone.</summary>
        public byte[]? ChallengeData { get; }

        /// <summary>HTTPASM_CHALLENGE_*: what the library must know of it besides (a proxy's Digest has no "domain").</summary>
        public uint Flags { get; }

        /// <summary>A challenge to answer.</summary>
        /// <param name="authenticationType">Its scheme.</param>
        /// <param name="credential">The credentials for it.</param>
        /// <param name="challenge">Its text, or null.</param>
        /// <param name="flags">The library's flags.</param>
        public AuthenticationChallenge(AuthenticationType authenticationType, NetworkCredential credential, byte[]? challenge, uint flags)
        {
            AuthenticationType = authenticationType;
            Credential = credential;
            ChallengeData = challenge;
            Flags = flags;
        }
    }

    /// <summary>A scheme's name, by which <see cref="ICredentials.GetCredential"/> is asked and with which a field's value begins.</summary>
    /// <param name="scheme">One scheme.</param>
    /// <returns>The name.</returns>
    /// <exception cref="ArgumentOutOfRangeException">None, or several.</exception>
    private static string NameOf(AuthenticationType scheme) => scheme switch
    {
        AuthenticationType.Basic => BasicScheme,
        AuthenticationType.Digest => DigestScheme,
        AuthenticationType.Ntlm => NtlmScheme,
        AuthenticationType.Negotiate => NegotiateScheme,
        _ => throw new ArgumentOutOfRangeException(nameof(scheme)),
    };

    /// <summary>The strongest challenge of some fields that credentials for some schemes can answer (httpasm_auth_choose): Negotiate, NTLM,
    /// Digest, Basic, and of several Digest ones a SHA-2's before MD5's.</summary>
    /// <param name="schemes">The schemes that may be answered.</param>
    /// <param name="authenticationHeaderValues">The fields' values as they came.</param>
    /// <param name="isProxyAuth">Whether a proxy asks.</param>
    /// <param name="challengeData">The challenge's text, copied; null where the scheme stood alone.</param>
    /// <param name="flags">Its flags.</param>
    /// <returns>Its scheme; <see cref="AuthenticationType.None"/> where nothing is there to answer.</returns>
    private static unsafe AuthenticationType ChooseChallenge(AuthenticationType schemes, byte[][] authenticationHeaderValues, bool isProxyAuth,
        out byte[]? challengeData, out uint flags)
    {
        challengeData = null;
        flags = 0;
        var count = authenticationHeaderValues.Length;
        if (count == 0)
            return AuthenticationType.None;
        // One block for all of them, for one pin: what the library answers with points into it.
        var octets = new byte[authenticationHeaderValues.Sum(static value => value.Length)];
        Span<HttpAsmField> fields = count <= 16 ? stackalloc HttpAsmField[count] : new HttpAsmField[count];
        fixed (byte* text = octets)
        fixed (HttpAsmField* f = fields)
        {
            var used = 0;
            for (var i = 0; i < count; i++)
            {
                var value = authenticationHeaderValues[i];
                value.CopyTo(octets, used);
                f[i] = new HttpAsmField
                {
                    Id = isProxyAuth ? Native.FieldProxyAuthenticate : Native.FieldWwwAuthenticate,
                    Value = text + used,
                    ValueLength = (uint)value.Length,
                };
                used += value.Length;
            }
            HttpAsmChallenge challenge;
            var scheme = (AuthenticationType)Native.AuthChoose(f, (uint)count, f[0].Id, (uint)schemes, &challenge);
            if (scheme != AuthenticationType.None)
            {
                if (challenge.Text is not null)
                    challengeData = new ReadOnlySpan<byte>(challenge.Text, (int)challenge.TextLength).ToArray();
                flags = challenge.Flags;
            }
            return scheme;
        }
    }

    /// <summary>The next message's data, for a scheme whose first message was sent.</summary>
    /// <param name="scheme">NTLM or Negotiate.</param>
    /// <param name="authenticationHeaderValues">The fields' values.</param>
    /// <param name="isProxyAuth">Whether a proxy asks.</param>
    /// <param name="challengeData">The data; null where there is none, which is a challenge all the same.</param>
    /// <returns>Whether the scheme is among the challenges.</returns>
    internal static bool TryGetChallengeDataForScheme(AuthenticationType scheme, byte[][] authenticationHeaderValues, bool isProxyAuth, out byte[]? challengeData) =>
        ChooseChallenge(scheme, authenticationHeaderValues, isProxyAuth, out challengeData, out _) != AuthenticationType.None;

    /// <summary>The challenge to answer among an answer's: the strongest that may be answered here and that the program has credentials for.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="isProxyAuth">Whether a proxy's challenge is looked for (a 407) or an origin's (a 401).</param>
    /// <param name="authUri">What the program's credentials are looked up by: the request's URI, or the proxy's.</param>
    /// <param name="credentials">The program's credentials.</param>
    /// <param name="schemes">The schemes that can be answered where this answer came from.</param>
    /// <returns>The challenge; <see langword="default"/> where there is none to answer.</returns>
    private static AuthenticationChallenge GetAuthenticationChallenge(HttpResponseMessage response, bool isProxyAuth, Uri authUri, ICredentials credentials,
        AuthenticationType schemes) =>
        IsAuthenticationChallenge(response, isProxyAuth)
            ? GetAuthenticationChallenge(GetResponseAuthenticationHeaderValues(response, isProxyAuth), isProxyAuth, authUri, credentials, schemes)
            : default;

    /// <summary>The same of the fields themselves, for a refused CONNECT, whose answer no stage sees.</summary>
    /// <param name="authenticationHeaderValues">The fields' values.</param>
    /// <param name="isProxyAuth">Whether a proxy asks.</param>
    /// <param name="authUri">What the program's credentials are looked up by.</param>
    /// <param name="credentials">The program's credentials: asked for one scheme after the other, the strongest first, until it has some.</param>
    /// <param name="schemes">The schemes that can be answered.</param>
    /// <returns>The challenge, or <see langword="default"/>.</returns>
    internal static AuthenticationChallenge GetAuthenticationChallenge(byte[][] authenticationHeaderValues, bool isProxyAuth, Uri authUri, ICredentials credentials,
        AuthenticationType schemes)
    {
        while (schemes != AuthenticationType.None)
        {
            var scheme = ChooseChallenge(schemes, authenticationHeaderValues, isProxyAuth, out var challengeData, out var flags);
            if (scheme == AuthenticationType.None)
                break;
            // The DefaultCredentials applies only to NTLM, negotiate, and Kerberos-based authentication: an account that the
            // system knows, without a name or a password to send.
            if (credentials.GetCredential(authUri, NameOf(scheme)) is { } credential
                && ((scheme & AuthenticationType.ForConnection) != 0 || !IsDefaultCredential(credentials, credential)))
                return new AuthenticationChallenge(scheme, credential, challengeData, flags);
            // We have no credential for this auth type, so we can't respond to the challenge.
            // We'll continue to look for a different auth type that we do have a credential for.
            schemes &= ~scheme;
        }
        return default;
    }

    /// <summary>Whether credentials are the system's (<see cref="CredentialCache.DefaultCredentials"/>), given to the handler as they are or handed
    /// out by the program's own <see cref="ICredentials"/>.</summary>
    /// <param name="credentials">What the program gave the handler.</param>
    /// <param name="credential">What that answered for a scheme.</param>
    /// <returns>True for the system's.</returns>
    private static bool IsDefaultCredential(ICredentials credentials, NetworkCredential credential) =>
        ReferenceEquals(credentials, CredentialCache.DefaultCredentials) || ReferenceEquals(credential, CredentialCache.DefaultNetworkCredentials);

    /// <summary>Whether an answer asks who is there: 401 from an origin, 407 from a proxy. The other one of the two is no concern of whoever
    /// asks.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="isProxyAuth">True for a proxy's.</param>
    /// <returns>True when it does, whether or not it names a scheme.</returns>
    private static bool IsAuthenticationChallenge(HttpResponseMessage response, bool isProxyAuth) =>
        isProxyAuth
            ? response.StatusCode == HttpStatusCode.ProxyAuthenticationRequired
            : response.StatusCode == HttpStatusCode.Unauthorized;

    /// <summary>An answer's challenges, each field's value as its octets: read past .NET's own parser of these fields, which gives up a whole
    /// value for one thing in it that it cannot read.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="isProxyAuth">True for Proxy-Authenticate, false for WWW-Authenticate.</param>
    /// <returns>The values, in their order; none where the answer has no such field.</returns>
    private static byte[][] GetResponseAuthenticationHeaderValues(HttpResponseMessage response, bool isProxyAuth) =>
        GetHeaderValues(response, isProxyAuth ? "Proxy-Authenticate" : "WWW-Authenticate");

    /// <summary>A field of an answer as octets, line by line.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="name">The field's name.</param>
    /// <returns>The values; none where there is no such field.</returns>
    private static byte[][] GetHeaderValues(HttpResponseMessage response, string name)
    {
        if (!response.Headers.NonValidated.TryGetValues(name, out var values))
            return [];
        var octets = new byte[values.Count][];
        var i = 0;
        // (the engines read every octet of a value as one character: Latin-1 gives them back as they were)
        foreach (var value in values)
            octets[i++] = Encoding.Latin1.GetBytes(value);
        return octets;
    }

    /// <summary>Whether a challenge asks for UTF-8 (its parameter charset, which has no other value: RFC 7617 2.1, RFC 7616 3.3), and so for
    /// names and passwords in Unicode's form C.</summary>
    /// <param name="challengeData">The challenge's text, or null.</param>
    /// <returns>True when it does.</returns>
    internal static unsafe bool AsksForUtf8(byte[]? challengeData)
    {
        if (challengeData is null)
            return false;
        fixed (byte* text = challengeData)
        {
            nuint offset = 0;
            HttpAsmAuthParam param;
            while (Native.AuthParamNext(text, (nuint)challengeData.Length, &offset, &param) == 1)
            {
                if (param.Id == Native.AuthParamCharset)
                    return Ascii.EqualsIgnoreCase(new ReadOnlySpan<byte>(param.Value, (int)param.ValueLength), "UTF-8"u8);
            }
        }
        return false;
    }

    /// <summary>
    /// Sends a request with what its place took before, if that is kept. An answer that asks nothing, as most, is the end of it; one that asks who is there is answered (<see cref="AnswerChallengeAsync"/>).
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What its sendings share; its credentials are this method's to set. An origin's was made for this call, which ends it, whatever became of the request; a proxy's is somebody else's still.</param>
    /// <param name="authUri">What the program's credentials are looked up by: the request's URI, or the proxy's.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="credentials">The program's credentials.</param>
    /// <param name="preAuthCredentials">What was taken before and may go unasked, and where what is taken now is kept; null: nothing is kept, and
    /// every request is refused first.</param>
    /// <param name="isProxyAuth">True where a proxy's challenge is answered.</param>
    /// <param name="inner">What sends.</param>
    /// <param name="above">Who looks at the answer before the caller gets it, once this hop is over; or null.</param>
    /// <param name="pools">The engine's pools, held here for all of it: the handler may be disposed between two sendings, and the next one needs an engine all the same. Null where the caller holds the engine already, by the proxy's pool.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="ObjectDisposedException">The handler was disposed before the request was under way, and its engine has ended.</exception>
    /// <exception cref="HttpRequestException">A sending failed, or the content could not be sent a second time.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async ValueTask<HttpResponseMessage> SendWithAuthAsync(HttpRequestMessage request, RequestHop hop, Uri authUri, bool async, ICredentials credentials,
        PreAuthCredentialCache? preAuthCredentials, bool isProxyAuth, HttpMessageHandlerStage inner, AnswerStage? above, OriginPools? pools, CancellationToken cancellationToken)
    {
        // (where it throws, nothing was begun: the hop is empty still)
        pools?.Enter();
        try
        {
            PreAuthCredential? preAuthCredential = null;
            DigestValue? digest = null;
            HttpResponseMessage? response = null;
            try
            {
                // If preauth is enabled, or this is proxy auth, what this place took before goes with the request: Basic's
                // credentials written anew, or the next answer of a Digest session.
                if (preAuthCredentials?.GetCredential(request) is { } kept)
                {
                    if (kept.Session is { } session)
                    {
                        digest = await TrySetDigestAuthToken(request, hop, session, isProxyAuth, cancellationToken).ConfigureAwait(false);
                        if (digest is not null)
                            preAuthCredential = kept;
                    }
                    else
                    {
                        hop.Authorize(isProxyAuth, kept.Basic);
                        preAuthCredential = kept;
                    }
                }

                response = await InnerSendAsync(request, hop, async, inner, cancellationToken).ConfigureAwait(false);
                // (what a refusal takes has a method of its own, whose variables no other request carries)
                if (IsAuthenticationChallenge(response, isProxyAuth))
                    response = await AnswerChallengeAsync(request, response, hop, authUri, async, credentials, preAuthCredentials, preAuthCredential, isProxyAuth, inner, cancellationToken).ConfigureAwait(false);
                // What came with an answer that let the request in: Digest's next nonce, and its proof.
                else if (digest is not null)
                    preAuthCredentials!.Learn(request, preAuthCredential!, digest.ReadInformation(GetInformation(response, isProxyAuth)));
            }
            catch
            {
                // The program gets the exception and no answer: not one that let the request in either, whose word for the next one could not be kept. (A refusal is gone already.)
                response?.Dispose();
                throw;
            }
            finally
            {
                // Whatever this hop sends next is another matter: a proxy's loop runs once for each message of the origin's.
                hop.Authorize(isProxyAuth, null);
                digest?.Dispose();
                // An origin's sends nothing more: a connection that waited for a message nobody sent goes back.
                if (!isProxyAuth)
                    hop.Dispose();
            }
            return above is null || !above.Concerns(response) ? response : await above.GoOnAsync(request, response, async, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            pools?.LetGo();
        }
    }

    /// <summary>
    /// Goes on from a refusal: a challenge of NTLM's or Negotiate's is answered first, for the connection it came by (<see cref="SendWithNtAuthAsync"/>), then one of Basic's or Digest's, for the request: once with Basic, once with
    /// Digest and once more where the server says that its nonce had grown old. A challenge after that goes to the caller: the credentials are
    /// wrong.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="refusal">The refusal; this method's from now on.</param>
    /// <param name="hop">What the request's sendings share. The credentials set last stay on it: whoever sent first takes them away.</param>
    /// <param name="authUri">What the program's credentials are looked up by: the request's URI, or the proxy's.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="credentials">The program's credentials.</param>
    /// <param name="preAuthCredentials">Where what is taken now is kept; or null.</param>
    /// <param name="preAuthCredential">What went with the request unasked and was refused, or null.</param>
    /// <param name="isProxyAuth">True where a proxy's challenge is answered.</param>
    /// <param name="inner">What sends.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="HttpRequestException">A sending failed, or the content could not be sent a second time.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async Task<HttpResponseMessage> AnswerChallengeAsync(HttpRequestMessage request, HttpResponseMessage refusal, RequestHop hop, Uri authUri, bool async, ICredentials credentials,
        PreAuthCredentialCache? preAuthCredentials, PreAuthCredential? preAuthCredential, bool isProxyAuth, HttpMessageHandlerStage inner, CancellationToken cancellationToken)
    {
        DigestValue? digest = null;
        HttpResponseMessage? response = refusal;
        try
        {
            (response, var challenge) = await SendWithNtAuthAsync(request, response, hop, authUri, async, credentials, isProxyAuth, inner, cancellationToken).ConfigureAwait(false);

            switch (challenge.AuthenticationType)
            {
                case AuthenticationType.Digest:
                    // Retry in case of nonce timeout in server. (A request that went with a kept session counts for nothing here: a server
                    // that forgot its nonces cannot tell that this one was its own, so its refusal says nothing about the password.)
                    for (var attempt = 0; attempt < 2 && challenge.AuthenticationType == AuthenticationType.Digest; attempt++)
                    {
                        if (attempt > 0 && !IsServerNonceStale(challenge))
                            break;
                        // Any errors in making the session or its answer: we don't proceed with auth
                        if (DigestSession.Create(challenge, AsksForUtf8(challenge.ChallengeData)) is not { } session)
                            break;
                        var credential = challenge.Credential;
                        digest?.Dispose();
                        digest = null;
                        try
                        {
                            digest = await TrySetDigestAuthToken(request, hop, session, isProxyAuth, cancellationToken).ConfigureAwait(false);
                        }
                        finally
                        {
                            // (the answer holds it from here on, until this request is over; what is kept holds it for itself)
                            session.Release();
                        }
                        if (digest is null)
                            break;
                        response.Dispose();
                        response = null;
                        response = await InnerSendAsync(request, hop, async, inner, cancellationToken).ConfigureAwait(false);
                        if (!IsAuthenticationChallenge(response, isProxyAuth))
                        {
                            preAuthCredentials?.Add(request, credential, digest.ReadInformation(GetInformation(response, isProxyAuth)), instead: preAuthCredential);
                            break;
                        }
                        (response, challenge) = await SendWithNtAuthAsync(request, response, hop, authUri, async, credentials, isProxyAuth, inner, cancellationToken).ConfigureAwait(false);
                    }
                    break;

                case AuthenticationType.Basic:
                    if (preAuthCredential is { Session: null } && ReferenceEquals(challenge.Credential, preAuthCredential.Credential))
                    {
                        // Pre auth failed, and user supplied credentials are still same, we can stop there.
                        break;
                    }

                    // Pre-auth credentials have changed, continue with the new ones.
                    // The old ones will be removed below.
                    if (BasicValue.For(challenge.Credential, AsksForUtf8(challenge.ChallengeData)) is { } basic)
                    {
                        hop.Authorize(isProxyAuth, basic);
                        response.Dispose();
                        response = null;
                        response = await InnerSendAsync(request, hop, async, inner, cancellationToken).ConfigureAwait(false);
                        // remove previously cached (failing) creds, and keep these
                        if (!IsAuthenticationChallenge(response, isProxyAuth))
                            preAuthCredentials?.Add(request, basic, instead: preAuthCredential);
                        else
                            (response, _) = await SendWithNtAuthAsync(request, response, hop, authUri, async, credentials, isProxyAuth, inner, cancellationToken).ConfigureAwait(false);
                    }
                    break;
            }

            return response;
        }
        catch
        {
            // The program gets the exception and no answer. One that is here still - its ICredentials threw, its content failed - would hold its
            // connection until the garbage collector found it.
            response?.Dispose();
            throw;
        }
        finally
        {
            digest?.Dispose();
        }
    }

    /// <summary>Sends a request through a proxy that reads it, and answers the proxy's 407.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What its sendings share.</param>
    /// <param name="proxyUri">The proxy's URI: what its credentials are looked up by.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="proxyCredentials">The proxy's credentials.</param>
    /// <param name="kept">What the proxy took before. Always kept, unlike an origin's: whatever goes through a proxy is one space (RFC 7617 2.2), and
    /// no other server ever reads what is meant for it.</param>
    /// <param name="exchange">One exchange over the proxy, with that hop.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The answer: the origin's, or the proxy's last 407.</returns>
    /// <exception cref="HttpRequestException">A sending failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public static ValueTask<HttpResponseMessage> SendWithProxyAuthAsync(HttpRequestMessage request, RequestHop hop, Uri proxyUri, bool async, ICredentials proxyCredentials,
        PreAuthCredentialCache kept, HttpMessageHandlerStage exchange, CancellationToken cancellationToken) =>
        SendWithAuthAsync(request, hop, proxyUri, async, proxyCredentials, kept, isProxyAuth: true, exchange, above: null, pools: null, cancellationToken);

    /// <summary>Sends a request to its origin, and answers the origin's 401.</summary>
    /// <param name="request">The request.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="credentials">The program's credentials.</param>
    /// <param name="preAuthCredentials">What origins took before, with <see cref="HttpAsmClientOptions.PreAuthenticate"/>; null without.</param>
    /// <param name="connection">The connection's stage.</param>
    /// <param name="above">The stages that look at the answer once nobody asks any more, or null.</param>
    /// <param name="pools">The engine's pools, held from the first sending until nothing more comes of the last answer.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The answer; the last 401 where nothing better is to be had.</returns>
    /// <exception cref="ObjectDisposedException">The handler was disposed before the request was under way, and its engine has ended.</exception>
    /// <exception cref="HttpRequestException">A sending failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    public static ValueTask<HttpResponseMessage> SendWithRequestAuthAsync(HttpRequestMessage request, bool async, ICredentials credentials,
        PreAuthCredentialCache? preAuthCredentials, HttpConnectionHandler connection, AnswerStage? above, OriginPools pools, CancellationToken cancellationToken) =>
        SendWithAuthAsync(request, new RequestHop(), request.RequestUri!, async, credentials, preAuthCredentials, isProxyAuth: false, connection, above, pools, cancellationToken);
}
