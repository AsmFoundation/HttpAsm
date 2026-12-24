using System.Net;
using System.Net.Security;
using System.Net.Http;
using HttpAsm.Net.Http.Interop;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) A proxy's 407 to a CONNECT, answered: what <see cref="AuthenticationHelper"/>'s two loops do for a request, taken apart at each sending, for a tunnel is dialled by the engine, on its own thread and for several requests at once. It asks before each CONNECT
/// (<see cref="AnswerAsync"/>) and says when a dial is over (<see cref="Over"/>); what a dial needs from one CONNECT to the next - NTLM's state, the Digest session it answered in - waits here by the number of its last question.
/// </summary>
/// <param name="proxy">The proxy's URI, by which its credentials are looked up.</param>
/// <param name="credentials">The proxy's credentials.</param>
/// <param name="kept">What the proxy took before, shared with the requests it reads itself.</param>
/// <remarks>
/// <para>
/// Unlike .NET's handler, which has every tunnel refused once first and hashes "/" as Digest's uri, this one sends what the proxy took the last time with the first CONNECT, and names what the CONNECT names, its host and port (RFC 7616 3.4.6; curl does).
/// </para>
/// <para>
/// A dial may end while its answer is being worked out - its window passed, its requests were cancelled -, for a program's credentials may ask a person and Kerberos a server. <see cref="Over"/> then comes before the answer does, and even before the work on it began:
/// whichever of the two comes last puts the dial's things away.
/// </para>
/// </remarks>
internal sealed class TunnelAuthentication(Uri proxy, ICredentials credentials, PreAuthCredentialCache kept)
{
    /// <summary>What a dial's CONNECTs have in common.</summary>
    private sealed class Dial : IDisposable
    {
        /// <summary>The CONNECT's target, "www.example.org:443".</summary>
        public required string Origin { get; init; }

        /// <summary>What the proxy took before and went with the first CONNECT unasked; null: nothing did.</summary>
        public PreAuthCredential? Unasked { get; set; }

        /// <summary>The program's credentials that the last CONNECT carried in Basic or Digest; null for none, or for NTLM and Negotiate, which nobody keeps.</summary>
        public NetworkCredential? Credential { get; set; }

        /// <summary>Basic: whether they went in Unicode's form C.</summary>
        public bool Composed { get; set; }

        /// <summary>The Digest session the last CONNECT was answered in, held; null for another scheme.</summary>
        public DigestSession? Session { get; set; }

        /// <summary>The nonce count that CONNECT got, and its quality of protection.</summary>
        public (uint Count, uint Qop) Answered { get; set; }

        /// <summary>How many challenges were answered with Basic, and with Digest.</summary>
        public int Basics { get; set; }

        /// <inheritdoc cref="Basics"/>
        public int Digests { get; set; }

        /// <summary>NTLM's or Negotiate's conversation, from its first message on.</summary>
        public NegotiateAuthentication? Conversation { get; set; }

        /// <summary>Its scheme.</summary>
        public AuthenticationHelper.AuthenticationType Scheme { get; set; }

        /// <summary>What binds it to the TLS connection with the proxy: it must live as long as the conversation.</summary>
        public IDisposable? Binding { get; set; }

        /// <summary>An answer for this dial is being worked out: its end finds the dial over (<see cref="IsOver"/>) and puts it away. Both under the owner's lock.</summary>
        public bool IsBusy { get; set; }

        /// <summary>The dial ended while <see cref="IsBusy"/>.</summary>
        public bool IsOver { get; set; }

        /// <summary>Puts all of it away.</summary>
        public void Dispose()
        {
            Conversation?.Dispose();
            Conversation = null;
            Binding?.Dispose();
            Binding = null;
            Session?.Release();
            Session = null;
        }
    }

    /// <summary>The dials under way by the number of their last question; the lock too. Null: that dial is over, though nobody has begun on its last question yet - who begins finds this, and takes it away.</summary>
    private readonly Dictionary<ulong, Dial?> _dials = [];

    /// <summary>The dials that something is kept of: a test's look at whether all of them were let go.</summary>
    internal int Dials
    {
        get
        {
            lock (_dials)
                return _dials.Count;
        }
    }

    /// <summary>The Proxy-Authorization value for a CONNECT (<see cref="ProxyAuthentication.AnswerTunnelAsync"/>).</summary>
    /// <param name="question">The question. Footgun: every one must come here, those of a dial in their order, or <see cref="Over"/> waits for it for good.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    /// <returns>The value, the caller's to wipe; null for none. For a dial's first question it is there at once.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    /// <remarks>What a program's own <see cref="ICredentials"/> throws comes out here: it is the reason why there is no tunnel.</remarks>
    internal ValueTask<byte[]?> AnswerAsync(TunnelQuestion question, CancellationToken cancellationToken)
    {
        if (question.Refused != 0)
            return AnswerRefusalAsync(question, cancellationToken);
        // The first: what the proxy took the last time, if there is anything. On the engine's thread, so nobody is asked.
        var dial = new Dial { Origin = question.Origin };
        var value = SetUnasked(dial);
        lock (_dials)
            _dials[question.Number] = dial;
        return new(value);
    }

    /// <summary>What goes with a dial's first CONNECT.</summary>
    /// <param name="dial">The dial.</param>
    /// <returns>The value, or null.</returns>
    private byte[]? SetUnasked(Dial dial)
    {
        if (kept.GetCredential(null) is not { } known)
            return null;
        var value = known.Session is { } session ? SetDigest(dial, session) : AuthenticationHelper.GetBasicToken(known.Credential, known.Composed);
        if (value is not null)
            (dial.Unasked, dial.Credential, dial.Composed) = (known, known.Credential, known.Composed);
        return value;
    }

    /// <summary>Answers a CONNECT in a Digest session, and notes how, for the proof that may come back.</summary>
    /// <param name="dial">The dial; the session it was answered in before goes.</param>
    /// <param name="session">The session.</param>
    /// <returns>The value; null where the session was dropped meanwhile, or can answer nothing more.</returns>
    private static byte[]? SetDigest(Dial dial, DigestSession session)
    {
        if (!session.TryHold())
            return null;
        dial.Session?.Release();
        dial.Session = session;
        byte[]? content = null;
        if (session.WantsContent)
        {
            // (a CONNECT has none, which has a digest too)
            using var none = new DigestContentStream(session);
            content = none.Final();
        }
        var value = session.Answer("CONNECT", dial.Origin, content, out var count, out var qop);
        dial.Answered = (count, qop);
        return value;
    }

    /// <summary>The answer after a refusal.</summary>
    /// <param name="question">The question.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    /// <returns>The value, or null: the refusal stands.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async ValueTask<byte[]?> AnswerRefusalAsync(TunnelQuestion question, CancellationToken cancellationToken)
    {
        Dial? dial;
        lock (_dials)
        {
            _dials.Remove(question.Refused, out dial);
            if (_dials.Remove(question.Number))
            {
                // The dial was over before anybody began on this one (Over left the note): there is nothing to answer.
                dial?.Dispose();
                return null;
            }
            dial ??= new Dial { Origin = question.Origin };
            dial.IsBusy = true;
            _dials[question.Number] = dial;
        }
        try
        {
            return question.Status == (int)HttpStatusCode.ProxyAuthenticationRequired ? await ChooseAsync(question, dial, cancellationToken).ConfigureAwait(false) : null;
        }
        finally
        {
            bool over;
            lock (_dials)
            {
                dial.IsBusy = false;
                over = dial.IsOver;
            }
            if (over)
                dial.Dispose();
        }
    }

    /// <summary>Which challenge of a 407 is answered, and with what: by the same rules as a request's, one answer with Basic, one with Digest and one more where its nonce had grown old, and NTLM's or Negotiate's messages for as long as the proxy goes on with them.</summary>
    /// <param name="question">The question, whose refusal is a 407.</param>
    /// <param name="dial">The dial, this call's alone.</param>
    /// <param name="cancellationToken">Cancels the work.</param>
    /// <returns>The value, or null.</returns>
    /// <exception cref="HttpRequestException">The kernel gave no random octets for a Digest session.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private async ValueTask<byte[]?> ChooseAsync(TunnelQuestion question, Dial dial, CancellationToken cancellationToken)
    {
        if (dial.Conversation is { } conversation)
        {
            // The proxy's answer to the last message. Without one of its own it means no; and over another connection there is nothing to go on with.
            return question.SameConnection
                   && AuthenticationHelper.TryGetChallengeDataForScheme(dial.Scheme, question.Challenges, isProxyAuth: true, out var next) && next is { Length: > 0 }
                ? AuthenticationHelper.GetMessage(conversation, dial.Scheme, next, out _)
                : null;
        }

        var challenge = AuthenticationHelper.GetAuthenticationChallenge(question.Challenges, isProxyAuth: true, proxy, credentials, AuthenticationHelper.AuthenticationType.Any);
        switch (challenge.AuthenticationType)
        {
            case AuthenticationHelper.AuthenticationType.Negotiate or AuthenticationHelper.AuthenticationType.Ntlm:
                (dial.Scheme, dial.Credential) = (challenge.AuthenticationType, null);
                (dial.Conversation, dial.Binding) = await AuthenticationHelper.ConverseAsync(challenge, null, proxy, isProxyAuth: true, question.EndPoint is { Length: > 0 } endPoint ? endPoint : null, cancellationToken).ConfigureAwait(false);
                return AuthenticationHelper.GetMessage(dial.Conversation, dial.Scheme, challenge.ChallengeData, out _);

            case AuthenticationHelper.AuthenticationType.Digest:
                // (One that went unasked counts for nothing: a proxy that forgot its nonces cannot tell that it was its own.)
                if (dial.Digests >= 2 || (dial.Digests == 1 && !AuthenticationHelper.IsServerNonceStale(challenge)))
                    return null;
                dial.Digests++;
                if (DigestSession.Create(challenge, AuthenticationHelper.AsksForUtf8(challenge.ChallengeData)) is not { } session)
                    return null;
                dial.Credential = challenge.Credential;
                var value = SetDigest(dial, session);
                session.Release();                                          // (the dial holds it from here on)
                return value;

            case AuthenticationHelper.AuthenticationType.Basic:
                // The same credentials a second time: they are wrong.
                if (dial.Basics > 0 || (dial.Unasked is { Session: null } unasked && ReferenceEquals(unasked.Credential, challenge.Credential)))
                    return null;
                dial.Basics++;
                dial.Session?.Release();
                dial.Session = null;
                (dial.Credential, dial.Composed) = (challenge.Credential, AuthenticationHelper.AsksForUtf8(challenge.ChallengeData));
                return AuthenticationHelper.GetBasicToken(dial.Credential, dial.Composed);

            default:
                return null;
        }
    }

    /// <summary>A dial is over (<see cref="ProxyAuthentication.TunnelOver"/>): what let it in is kept for the next one, and the rest is let go.</summary>
    /// <param name="end">What became of it.</param>
    /// <returns>Whether the tunnel may be used: false where Negotiate's last message proves the proxy somebody else. A Digest proof that is wrong ends its session alone, as for a request.</returns>
    internal bool Over(TunnelEnd end)
    {
        Dial? dial;
        lock (_dials)
        {
            if (!_dials.Remove(end.Last, out dial))
            {
                // Nobody has begun on its last question yet, which still waits for a thread of the pool.
                _dials[end.Last] = null;
                return true;
            }
            if (dial is null or { IsBusy: true })
            {
                if (dial is not null)
                    dial.IsOver = true;
                return true;
            }
        }
        using (dial)
            return end.Status is < 200 or > 299 || Admitted(dial, end);
    }

    /// <summary>The proxy opened the tunnel.</summary>
    /// <param name="dial">The dial.</param>
    /// <param name="end">The proxy's answer.</param>
    /// <returns>Whether it may be used.</returns>
    private bool Admitted(Dial dial, in TunnelEnd end)
    {
        if (dial.Conversation is { } conversation)
        {
            if (conversation.IsAuthenticated || !AuthenticationHelper.TryGetChallengeDataForScheme(dial.Scheme, end.Challenges, isProxyAuth: true, out var last) || last is not { Length: > 0 })
                return true;
            _ = AuthenticationHelper.GetMessage(conversation, dial.Scheme, last, out var status);
            return status <= NegotiateAuthenticationStatusCode.ContinueNeeded;
        }
        if (dial.Credential is not { } credential)
            return true;                                                    // (it asked for nothing)
        var wentUnasked = dial.Unasked is not null && dial.Basics + dial.Digests == 0;
        if (dial.Session is { } session)
        {
            var after = session.After("CONNECT", dial.Origin, dial.Answered.Count, dial.Answered.Qop, end.Information);
            if (wentUnasked)
                kept.Learn(null, dial.Unasked!, after);
            else
                kept.Add(null, credential, after, instead: dial.Unasked);
        }
        else if (!wentUnasked)
        {
            kept.Add(null, credential, dial.Composed, instead: dial.Unasked);
        }
        return true;
    }
}
