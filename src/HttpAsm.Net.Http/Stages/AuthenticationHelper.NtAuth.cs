// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Buffers.Text;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http.Stages;

// (C5) NTLM and Negotiate (RFC 4559, [MS-NTHT]): what they say is .NET's NegotiateAuthentication's, over which connection it goes is ours. .NET's handler
// holds a connection for this loop from the first message on; the library keeps one from the challenge on, where there is one (RequestHop.Kept).
internal static partial class AuthenticationHelper
{
    private const string UsePortInSpnCtxSwitch = "System.Net.Http.UsePortInSpn";
    private const string UsePortInSpnEnvironmentVariable = "DOTNET_SYSTEM_NET_HTTP_USEPORTINSPN";

    /// <summary>How often a request begins anew because the connection it was authenticated over had gone: as often as .NET's pool tries again.</summary>
    private const int MaxConnectionFailureRetries = 3;

    /// <summary>-ECONNRESET, -EPIPE: the connection ended under a request.</summary>
    private const int ConnectionReset = -104, BrokenPipe = -32;

    /// <summary><see cref="UsePortInSpn"/>, once it was looked up; -1 before.</summary>
    private static volatile int s_usePortInSpn = -1;

    /// <summary>Whether a service's name for Kerberos has the port where it is not the scheme's own: .NET's switch for it, by .NET's names, so that a program
    /// that set it for .NET's handler finds the same service with this one.</summary>
    private static bool UsePortInSpn
    {
        get
        {
            int usePortInSpn = s_usePortInSpn;
            if (usePortInSpn != -1)
            {
                return usePortInSpn != 0;
            }

            // First check for the AppContext switch, giving it priority over the environment variable.
            if (AppContext.TryGetSwitch(UsePortInSpnCtxSwitch, out bool value))
            {
                s_usePortInSpn = value ? 1 : 0;
            }
            else
            {
                // AppContext switch wasn't used. Check the environment variable.
                s_usePortInSpn =
                    Environment.GetEnvironmentVariable(UsePortInSpnEnvironmentVariable) is string envVar &&
                    (envVar == "1" || envVar.Equals("true", StringComparison.OrdinalIgnoreCase)) ? 1 : 0;
            }

            return s_usePortInSpn != 0;
        }
    }

    /// <summary>One sending.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What goes with it, and over which connection.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="inner">The connection's stage for an origin's loop, which takes the hop; for a proxy's, one exchange that has it already.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The answer.</returns>
    private static ValueTask<HttpResponseMessage> InnerSendAsync(HttpRequestMessage request, RequestHop hop, bool async, HttpMessageHandlerStage inner, CancellationToken cancellationToken) =>
        inner is HttpConnectionHandler connection
            ? connection.SendAsync(request, hop, async, cancellationToken)
            : inner.SendAsync(request, async, cancellationToken);

    /// <summary>
    /// One sending more behind a refusal, with what answers for this request alone: Basic's credentials, or Digest's. A server may offer those beside NTLM or Negotiate, as IIS does, and the connection that its refusal came by waits for the next message of those then
    /// (<see cref="RequestHop.Kept"/>), which will not come: this sending goes over it, once the refusal was read to its end.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="refusal">The refusal; this method's from now on.</param>
    /// <param name="hop">What the sendings share; the credentials are set.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="inner">What sends.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="HttpRequestException">The sending failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <remarks>Given back to its pool instead, as it was until 2026-12-25, the connection is there for others once its worker has heard of that, and the request that was posted right behind it went to another worker as often as not, which opened one more: a second
    /// connection, with its handshakes, for a request that had one. (.NET's own tests found it, whose servers take one connection.)</remarks>
    private static async ValueTask<HttpResponseMessage> SendAgainAsync(HttpRequestMessage request, HttpResponseMessage refusal, RequestHop hop, bool async, HttpMessageHandlerStage inner, CancellationToken cancellationToken)
    {
        if (hop.Kept is { } kept)
        {
            hop.Connection = kept;
            hop.Kept = null;
            var whole = false;
            try
            {
                whole = await DrainAsync(refusal, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                refusal.Dispose();                                          // (once more where it was read to its end, which does nothing)
                if (!whole)
                {
                    kept.Release();
                    hop.Connection = null;
                }
            }
            if (whole)
            {
                try
                {
                    return await InnerSendAsync(request, hop, async, inner, cancellationToken).ConfigureAwait(false);
                }
                catch (HttpRequestException) when (IsUntouched(request, hop.Error))
                {
                    // The server closed it behind its refusal, without a word of that: over any other, as a request goes again whose connection had been its pool's.
                }
            }
        }
        else
        {
            refusal.Dispose();
        }
        return await InnerSendAsync(request, hop, async, inner, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Whether a proxy that read the request says that it keeps a client's connection and the one to the origin together (RFC 4559 6).</summary>
    /// <param name="response">The answer that came through it.</param>
    /// <returns>True when it does.</returns>
    private static bool ProxySupportsConnectionAuth(HttpResponseMessage response)
    {
        if (response.Headers.NonValidated.TryGetValues("Proxy-Support", out var values))
        {
            foreach (var value in values)
            {
                foreach (var word in value.Split(','))
                {
                    if (word.Trim().Equals("Session-Based-Authentication", StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }
        }
        return false;
    }

    /// <summary>Whether NTLM and Negotiate mean anything to whoever sent an answer: both ends of what they prove must be ends of one connection.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="hop">Its hop.</param>
    /// <param name="isProxyAuth">Whether a proxy asks: the connection to it is the program's own.</param>
    /// <returns>False over HTTP/2 and HTTP/3, whose connections carry many requests at once, and behind a proxy that reads requests and does not say otherwise.</returns>
    private static bool CarriesConnectionAuth(HttpResponseMessage response, RequestHop hop, bool isProxyAuth) =>
        response.Version.Major < 2 && (isProxyAuth || !hop.ReadByProxy || ProxySupportsConnectionAuth(response));

    /// <summary>Whether a request may go over HTTP/1.1: what its version policy leaves open.</summary>
    /// <param name="request">The request.</param>
    /// <returns>False for one that asks for HTTP/2 or more and nothing lower.</returns>
    private static bool MayGoOverHttp11(HttpRequestMessage request) =>
        request.Version.Major < 2 || request.VersionPolicy == HttpVersionPolicy.RequestVersionOrLower;

    /// <summary>
    /// Goes on from a refusal, and answers a challenge of NTLM's or Negotiate's in it: message after message over the connection that the challenge came by, the request
    /// whole with each, until the server lets it in or has no more to say.
    /// </summary>
    /// <param name="request">The request.</param>
    /// <param name="response">The refusal (<see cref="IsAuthenticationChallenge"/>); this method's from now on.</param>
    /// <param name="hop">What its sendings share.</param>
    /// <param name="authUri">What the program's credentials are looked up by: the request's URI, or the proxy's.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="credentials">The program's credentials.</param>
    /// <param name="isProxyAuth">True where a proxy's challenge is answered.</param>
    /// <param name="inner">What sends.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The answer, and the challenge in it that is left to answer: Basic's or Digest's, or none.</returns>
    /// <exception cref="HttpRequestException">A sending failed; or, with <see cref="HttpRequestError.UserAuthenticationError"/>, the server closed its
    /// connection between two messages, or failed to prove itself.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <remarks>
    /// Over HTTP/2 and HTTP/3 neither scheme exists. .NET's handler gives such a 401 to the program, whatever else it offers; here Digest and Basic are answered
    /// where they are offered beside, and where nothing else is, the request is asked again over HTTP/1.1, if its version policy leaves that open.
    /// </remarks>
    private static async Task<(HttpResponseMessage Response, AuthenticationChallenge Challenge)> SendWithNtAuthAsync(HttpRequestMessage request, HttpResponseMessage response, RequestHop hop, Uri authUri,
        bool async, ICredentials credentials, bool isProxyAuth, HttpMessageHandlerStage inner, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            if (attempt > 0)
            {
                response = await InnerSendAsync(request, hop, async, inner, cancellationToken).ConfigureAwait(false);
                if (!IsAuthenticationChallenge(response, isProxyAuth))
                    return (response, default);
            }
            AuthenticationChallenge challenge;
            try
            {
                if (!CarriesConnectionAuth(response, hop, isProxyAuth))
                {
                    challenge = GetAuthenticationChallenge(response, isProxyAuth, authUri, credentials, AuthenticationType.ForRequest);
                    if (challenge.AuthenticationType != AuthenticationType.None || response.Version.Major < 2 || !MayGoOverHttp11(request)
                        || GetAuthenticationChallenge(response, isProxyAuth, authUri, credentials, AuthenticationType.ForConnection).AuthenticationType == AuthenticationType.None)
                        return (response, challenge);
                    // Asked again rather than answered at once: the challenge has to come over the connection that its answer goes over, with the
                    // certificate that binds the two. (Never twice: the next answer is HTTP/1.1's.)
                    hop.Http11 = true;
                    response.Dispose();
                    hop.Authorize(isProxyAuth, null);
                    continue;
                }
                challenge = GetAuthenticationChallenge(response, isProxyAuth, authUri, credentials, AuthenticationType.Any);
            }
            catch
            {
                response.Dispose();                                         // (the program's credentials threw)
                throw;
            }
            if ((challenge.AuthenticationType & AuthenticationType.ForConnection) == 0)
                return (response, challenge);

            var answer = await AuthenticateConnectionAsync(request, response, challenge, hop, authUri, async, isProxyAuth, inner, attempt < MaxConnectionFailureRetries, cancellationToken)
                .ConfigureAwait(false);
            hop.Authorize(isProxyAuth, null);                               // (a message means nothing to whatever is sent after it)
            if (answer is null)
                continue;                                                   // the connection had gone: from the beginning, over another one
            // Refused all the same? What the server offers instead may be another scheme's.
            try
            {
                challenge = GetAuthenticationChallenge(answer, isProxyAuth, authUri, credentials, AuthenticationType.Any);
            }
            catch
            {
                answer.Dispose();                                           // (they threw at that question: this answer nobody but this method has seen)
                throw;
            }
            return (answer, (challenge.AuthenticationType & AuthenticationType.ForConnection) == 0 ? challenge : default);
        }
    }

    /// <summary>The conversation itself, from a challenge on.</summary>
    /// <param name="request">The request.</param>
    /// <param name="response">The answer with the challenge; this method's from now on.</param>
    /// <param name="challenge">The challenge, NTLM's or Negotiate's.</param>
    /// <param name="hop">What the sendings share.</param>
    /// <param name="authUri">The place.</param>
    /// <param name="async">False for a caller that blocks its own thread.</param>
    /// <param name="isProxyAuth">True where a proxy asks.</param>
    /// <param name="inner">What sends.</param>
    /// <param name="mayBeginAnew">Whether a connection that is gone may end the conversation without a word: it begins anew then.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The last answer; null where the connection was gone, and the server did nothing of the request.</returns>
    /// <exception cref="HttpRequestException">As <see cref="SendWithNtAuthAsync"/>.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async Task<HttpResponseMessage?> AuthenticateConnectionAsync(HttpRequestMessage request, HttpResponseMessage response, AuthenticationChallenge challenge, RequestHop hop, Uri authUri,
        bool async, bool isProxyAuth, HttpMessageHandlerStage inner, bool mayBeginAnew, CancellationToken cancellationToken)
    {
        var scheme = challenge.AuthenticationType;
        var held = response;
        // Whether the server waits for something of ours on the connection that is kept: it said something and heard nothing of it, or our message is on its way.
        var owed = false;
        try
        {
            var (authContext, binding) = await ConverseAsync(challenge, request, authUri, isProxyAuth, hop.EndPoint, cancellationToken).ConfigureAwait(false);
            using var bound = binding;                                      // (disposed after the conversation, which it must outlive)
            using var ends = authContext;
            var challengeData = challenge.ChallengeData;
            for (var message = 0; ; message++)
            {
                owed = challengeData is { Length: > 0 };
                // The scheme's name alone in the middle of a conversation: the server has forgotten it, or wants nothing more to do with it. (.NET's handler asks its NTLM all the same, which throws at a challenge without octets.)
                if ((message > 0 && !owed) || GetMessage(authContext, scheme, challengeData, out _) is not { } token)
                {
                    // Response indicated denial even after login, or no message can be made (no ticket, no library to make it, a challenge that is
                    // none): stop processing and return current response.
                    held = null;
                    return response;
                }

                // (after NTLM's last message nothing more is said over the connection: a handler that keeps none lets it close then)
                hop.Converses = !authContext.IsAuthenticated;

                // The challenge's connection is this message's, once the challenge was read to its end.
                hop.Connection = hop.Kept;
                hop.Kept = null;
                hop.Authorize(isProxyAuth, token);
                if (!await DrainAsync(response, cancellationToken).ConfigureAwait(false))
                {
                    hop.Connection?.Release();
                    hop.Connection = null;
                }
                held = null;
                // The first message may go over any connection: where the challenge closed its own ("Connection: close"), over a new one. A later
                // one answers what was said over that very connection.
                if (message > 0 && hop.Connection is null)
                    throw new HttpRequestException(HttpRequestError.UserAuthenticationError,
                        $"The server closed its connection in the middle of {NameOf(scheme)}, which authenticates a connection in several messages: they cannot go on over another one.");

                owed = true;
                try
                {
                    response = await InnerSendAsync(request, hop, async, inner, cancellationToken).ConfigureAwait(false);
                }
                catch (HttpRequestException) when (mayBeginAnew && IsUntouched(request, hop.Error))
                {
                    return null;
                }
                held = response;
                owed = false;

                if (authContext.IsAuthenticated
                    || !TryGetChallengeDataForScheme(scheme, GetResponseAuthenticationHeaderValues(response, isProxyAuth), isProxyAuth, out challengeData))
                    break;

                if (!IsAuthenticationChallenge(response, isProxyAuth))
                {
                    // Tail response for Negotiate on successful authentication. Validate it before we proceed.
                    _ = GetMessage(authContext, scheme, challengeData, out var statusCode);
                    if (statusCode > NegotiateAuthenticationStatusCode.ContinueNeeded)
                    {
                        // Nothing more goes over that connection: the next request there would be answered with no proof asked for.
                        hop.Kept?.Close();
                        hop.Kept = null;
                        throw new HttpRequestException(HttpRequestError.UserAuthenticationError,
                            $"The server let the request in, but failed to prove who it is itself: its last {NameOf(scheme)} message does not hold ({statusCode}).", null, HttpStatusCode.Unauthorized);
                    }
                    break;
                }
            }
            held = null;
            return response;
        }
        finally
        {
            hop.Converses = false;
            if (owed)
            {
                // The server waits for a message that will not come - there is none, or the request was cancelled -, and would take whatever came next for it.
                hop.Connection?.Close();
                hop.Kept?.Close();
                hop.Connection = hop.Kept = null;
            }
            held?.Dispose();
        }
    }

    /// <summary>Begins a conversation of NTLM's or Negotiate's.</summary>
    /// <param name="challenge">The challenge, with the credentials for it.</param>
    /// <param name="request">The request, whose Host field names the service; null for a CONNECT.</param>
    /// <param name="authUri">Who asks: the request's URI, or the proxy's.</param>
    /// <param name="isProxyAuth">True where a proxy asks.</param>
    /// <param name="endPoint">What binds the messages to the TLS connection (<see cref="RequestHop.EndPoint"/>), or null.</param>
    /// <param name="cancellationToken">Cancels the lookup of the service's name.</param>
    /// <returns>The conversation, and what it is bound with, or null: both the caller's to dispose, the binding not before the last message.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    internal static async ValueTask<(NegotiateAuthentication Conversation, IDisposable? Binding)> ConverseAsync(AuthenticationChallenge challenge, HttpRequestMessage? request, Uri authUri, bool isProxyAuth,
        byte[]? endPoint, CancellationToken cancellationToken)
    {
        var service = await GetServiceHostAsync(request, authUri, isProxyAuth, cancellationToken).ConfigureAwait(false);
        var binding = endPoint is null ? null : new EndPointBinding(endPoint);
        return (new NegotiateAuthentication(new NegotiateAuthenticationClientOptions
        {
            Package = NameOf(challenge.AuthenticationType),
            Credential = challenge.Credential,
            TargetName = "HTTP/" + service,
            // When connecting to proxy server don't enforce the integrity to avoid
            // compatibility issues. The assumption is that the proxy server comes
            // from a trusted source.
            RequiredProtectionLevel = isProxyAuth ? ProtectionLevel.None : ProtectionLevel.Sign,
            Binding = binding,
        }), binding);
    }

    /// <summary>Whether a sending that failed may be made again as if it had never been: the server cannot have acted on it.</summary>
    /// <param name="request">The request.</param>
    /// <param name="error">Why it failed (<see cref="RequestHop.Error"/>).</param>
    /// <returns>True where nothing was sent, the connection it was meant for being gone; and where a connection broke under a request without content that a server may take twice
    /// (RFC 9110 9.2.2).</returns>
    private static bool IsUntouched(HttpRequestMessage request, int error) =>
        error == Errors.NotConnected
        || (error is ConnectionReset or BrokenPipe && request.Content is null && BlockingEngine.IsIdempotent(request.Method));

    /// <summary>The next message of a conversation.</summary>
    /// <param name="authContext">The conversation.</param>
    /// <param name="scheme">Its scheme.</param>
    /// <param name="challengeData">What the server said, in Base64; null for nothing yet.</param>
    /// <param name="statusCode">What became of it.</param>
    /// <returns>What the field says; null where there is nothing to send: the conversation is over, or came to nothing.</returns>
    internal static TokenValue? GetMessage(NegotiateAuthentication authContext, AuthenticationType scheme, byte[]? challengeData, out NegotiateAuthenticationStatusCode statusCode)
    {
        var incoming = Array.Empty<byte>();
        if (challengeData is { Length: > 0 })
        {
            incoming = new byte[Base64.GetMaxDecodedFromUtf8Length(challengeData.Length)];
            if (Base64.DecodeFromUtf8(challengeData, incoming, out _, out var length) != System.Buffers.OperationStatus.Done)
            {
                statusCode = NegotiateAuthenticationStatusCode.InvalidToken;
                return null;
            }
            incoming = incoming[..length];
        }
        byte[]? outgoing;
        try
        {
            outgoing = authContext.GetOutgoingBlob(incoming, out statusCode);
        }
        catch (Exception) when (incoming.Length > 0)
        {
            // A token cut short makes .NET's own NTLM read past its end (ArgumentOutOfRangeException), and .NET's handler lets that out to the program. What a
            // server sends is its fault, whatever it does to the reader.
            statusCode = NegotiateAuthenticationStatusCode.InvalidToken;
            return null;
        }
        return outgoing is { Length: > 0 } && statusCode <= NegotiateAuthenticationStatusCode.ContinueNeeded ? new TokenValue(NameOf(scheme), outgoing) : null;
    }

    /// <summary>Reads an answer to its end, and drops it, so that its connection is free for the next message.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <returns>Whether the connection lives on: false for an answer longer or slower than the handler reads for nothing (<see cref="HttpAsmClientOptions.MaxResponseDrainSize"/>,
    /// <see cref="HttpAsmClientOptions.ResponseDrainTimeout"/>), and for one that broke.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async ValueTask<bool> DrainAsync(HttpResponseMessage response, CancellationToken cancellationToken)
    {
        // (an answer that came whole with its head has nothing left on its connection)
        var whole = response.Content is not StreamedContent streamed || await streamed.DrainAsync().WaitAsync(cancellationToken).ConfigureAwait(false);
        response.Dispose();
        return whole;
    }

    /// <summary>The host by which Kerberos knows the service that asks (its SPN, after "HTTP/").</summary>
    /// <param name="request">The request; null for a proxy's CONNECT.</param>
    /// <param name="authUri">Who asks: the request's URI, or the proxy's.</param>
    /// <param name="isProxyAuth">True for a proxy.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>The request's own Host field as it stands; else the URI's host by the name that its address record has, for a service is registered by that one and not by an
    /// alias (CNAME); an address as it is.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async ValueTask<string> GetServiceHostAsync(HttpRequestMessage? request, Uri authUri, bool isProxyAuth, CancellationToken cancellationToken)
    {
        // Calculate SPN (Service Principal Name) using the host name of the request.
        // Use the request's 'Host' header if available. Otherwise, use the request uri.
        // Ignore the 'Host' header if this is proxy authentication since we need to use
        // the host name of the proxy itself for SPN calculation.
        if (!isProxyAuth && request?.Headers.Host is { } named)
        {
            // Use the host name without any normalization.
            return named;
        }

        // Need to use FQDN normalized host so that CNAME's are traversed.
        // Use DNS to do the forward lookup to an A (host) record.
        // But skip DNS lookup on IP literals. Otherwise, we would end up
        // doing an unintended reverse DNS lookup.
        var hostName = authUri.IdnHost;
        if (authUri.HostNameType is not (UriHostNameType.IPv6 or UriHostNameType.IPv4))
        {
            try
            {
                hostName = (await Dns.GetHostEntryAsync(hostName, cancellationToken).ConfigureAwait(false)).HostName;
            }
            catch (SocketException)
            {
                // A name that this machine cannot look up, as behind a proxy that does: then it is the service's own, or nothing would help. (.NET's
                // handler lets the exception out.)
            }
        }
        return !isProxyAuth && !authUri.IsDefaultPort && UsePortInSpn ? $"{hostName}:{authUri.Port}" : hostName;
    }

    /// <summary>
    /// What binds a token to the TLS connection it goes over, as <see cref="NegotiateAuthentication"/> takes it: Windows' SEC_CHANNEL_BINDINGS, whose application data is
    /// "tls-server-end-point:" and the hash of the server's certificate (RFC 5929 4). A server that asks for it refuses a token that somebody passes on over a connection of their own.
    /// </summary>
    private sealed class EndPointBinding : ChannelBinding
    {
        /// <summary>The structure's fixed part: eight numbers of four octets, all zero but the last two, the data's length and where it begins.</summary>
        private const int Header = 32;

        /// <summary>The data's prefix.</summary>
        private static ReadOnlySpan<byte> Prefix => "tls-server-end-point:"u8;

        /// <summary>A binding in memory of its own, freed with it.</summary>
        /// <param name="endPoint">The certificate's hash (<see cref="RequestHop.EndPoint"/>).</param>
        internal unsafe EndPointBinding(byte[] endPoint)
        {
            // (ChannelBinding's own constructor owns the handle set here)
            Size = Header + Prefix.Length + endPoint.Length;
            SetHandle(Marshal.AllocHGlobal(Size));
            var octets = new Span<byte>((void*)handle, Size);
            octets[..Header].Clear();
            var numbers = MemoryMarshal.Cast<byte, int>(octets[..Header]);
            numbers[6] = Size - Header;
            numbers[7] = Header;
            Prefix.CopyTo(octets[Header..]);
            endPoint.CopyTo(octets[(Header + Prefix.Length)..]);
        }

        /// <inheritdoc/>
        public override int Size { get; }

        /// <inheritdoc/>
        protected override bool ReleaseHandle()
        {
            Marshal.FreeHGlobal(handle);
            return true;
        }
    }
}
