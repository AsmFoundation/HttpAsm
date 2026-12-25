using System.Net;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) What a proxy that wants to know who asks is answered: one object for a proxy and its credentials, for as long as the handler lives, so
/// that what the proxy took once need not be found out again. <see cref="HttpConnectionHandler"/> asks it, for it knows which proxy a request
/// goes through; how a challenge is read and answered is one thing for proxies and origins, <c>AuthenticationHelper</c>'s.
/// </summary>
/// <remarks>
/// <para>
/// A proxy asks in two places. One that reads the requests (an http origin) answers a request with 407, an answer as any other:
/// <see cref="SendAsync"/>. One that is asked for a tunnel (an https origin) refuses the CONNECT, which no request ever sees, for the engine
/// dials by itself and for several requests at once: <see cref="AnswerTunnelAsync"/>.
/// </para>
/// </remarks>
internal sealed class ProxyAuthentication : IDisposable
{
    /// <summary>What the proxy took last, for every request and every CONNECT after it: whatever goes through a proxy is one space.</summary>
    private readonly PreAuthCredentialCache _kept;

    /// <summary>The CONNECTs' credentials.</summary>
    private readonly TunnelAuthentication _tunnels;

    /// <summary>A proxy's, for as long as the handler lives.</summary>
    /// <param name="proxy">The proxy's URI: what its credentials are looked up by, never the origin's.</param>
    /// <param name="credentials">The proxy's credentials: <see cref="IWebProxy.Credentials"/>, or the options' for the system's proxy.</param>
    internal ProxyAuthentication(Uri proxy, ICredentials credentials)
    {
        (Proxy, Credentials) = (proxy, credentials);
        _kept = new PreAuthCredentialCache(credentials, proxy);
        _tunnels = new TunnelAuthentication(proxy, credentials, _kept);
    }

    /// <summary>The handler is disposed: what the proxy took is wiped now rather than whenever the garbage collector finds it, for a Digest session is as good as the password. A request or a dial that is still on its way holds its own until it
    /// is over, and nothing is kept after this.</summary>
    public void Dispose() => _kept.Dispose();

    /// <summary>The dials through this proxy that something is kept of: a test's look at whether all of them were let go (<see cref="TunnelAuthentication.Dials"/>).</summary>
    internal int Dials => _tunnels.Dials;

    /// <summary>The proxy's URI.</summary>
    internal Uri Proxy { get; }

    /// <summary>Its credentials.</summary>
    internal ICredentials Credentials { get; }

    /// <summary>Sends a request through a proxy that reads it, and answers the proxy's 407 where the credentials can: .NET's
    /// SendWithProxyAuthAsync.</summary>
    /// <param name="request">The request.</param>
    /// <param name="hop">What the sendings of the request share: the credentials for the proxy, and the connection to it that waits for the next
    /// message. The credentials' stage's own where there is one; else made for this, and ended by whoever made it.</param>
    /// <param name="async">False for a caller that blocks its own thread until the answer.</param>
    /// <param name="exchange">One exchange over this proxy with that hop, whichever origin the request names: each repeat goes through it again.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The answer: the origin's, or the proxy's own 407 where nothing can be said to it.</returns>
    /// <exception cref="HttpRequestException">An exchange failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    internal ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, RequestHop hop, bool async, HttpMessageHandlerStage exchange, CancellationToken cancellationToken) =>
        AuthenticationHelper.SendWithProxyAuthAsync(request, hop, Proxy, async, Credentials, _kept, exchange, cancellationToken);

    /// <summary>
    /// The Proxy-Authorization value for the CONNECT that a dial is about to send: the answer to the engine's on_tunnel (httpasm.h).
    /// </summary>
    /// <param name="question">Which CONNECT, and what became of the one before it.</param>
    /// <param name="cancellationToken">Cancelled when the engine is disposed: nobody waits for the value then.</param>
    /// <returns>The value, for the caller to wipe once the engine has it; null: none, and a refusal stands.</returns>
    /// <remarks>
    /// For a dial's first CONNECT (<see cref="TunnelQuestion.Refused"/> 0) it answers at once and from what it knows, asking no
    /// <see cref="ICredentials"/>, and after a refusal other than 407 at once that there is nothing to say, so the engine's own thread may call it. After a 407 it may take its time - a program's
    /// credentials may ask a person, Kerberos a server -: call it from the pool. The dial's window runs on meanwhile
    /// (<see cref="HttpAsmClientOptions.ConnectTimeout"/>). Every question must come here, though its dial may be over by then: what is kept for the dial is let go by it. What the program's
    /// <see cref="ICredentials"/> throws comes out of the task.
    /// </remarks>
    internal ValueTask<byte[]?> AnswerTunnelAsync(TunnelQuestion question, CancellationToken cancellationToken) => _tunnels.AnswerAsync(question, cancellationToken);

    /// <summary>The way of a dial that asked (<see cref="AnswerTunnelAsync"/>) is over: its tunnel is open, or there will be none. Said once for each such dial, whatever
    /// ended it, so what was kept by its last question's number is let go here.</summary>
    /// <param name="end">What became of it.</param>
    /// <returns>Whether the tunnel may be used. False where the proxy's last word does not prove what its scheme says it proves: Negotiate's last message, which .NET's handler checks
    /// too, and drops the connection. Without meaning where there is no tunnel (<see cref="TunnelEnd.Status"/> 0).</returns>
    /// <remarks>Called on the engine's own thread, which waits: it computes, and asks nobody.</remarks>
    internal bool TunnelOver(TunnelEnd end) => _tunnels.Over(end);
}

/// <summary>
/// (C5) One CONNECT that waits for its Proxy-Authorization: the engine's on_tunnel with what its answer needs, copied, for the engine's own memory is
/// valid during its call alone.
/// </summary>
/// <param name="Origin">The CONNECT's request-target, the origin's host and port ("www.example.org:443"): what Digest hashes as its uri.</param>
/// <param name="Number">The question's number, unlike any other of the process.</param>
/// <param name="Refused">The number of the question before it, whose CONNECT the proxy refused; 0 for a dial's first. NTLM's and Negotiate's
/// second message is made from the state of the first, and two dials may be on their way at once: this says which of them it is. What is kept by
/// this number is let go when the dial is over (<see cref="ProxyAuthentication.TunnelOver"/>).</param>
/// <param name="Status">The refusal's status; 0 without one. Only a 407 asks for credentials. After any other the question is asked for its number alone, by which the dial's end will name what is kept: its answer is null, and nobody looks at it.</param>
/// <param name="Challenges">The refusal's Proxy-Authenticate values, each field's octets, in their order; empty without any.</param>
/// <param name="SameConnection">Whether the CONNECT goes over the connection that the refusal came by. What a scheme proves for a connection
/// (NTLM) is worth nothing on the next one.</param>
/// <param name="EndPoint">What binds a token to the TLS connection with the proxy (RFC 5929's tls-server-end-point: the hash of its
/// certificate); empty for a proxy that is spoken to in the clear.</param>
internal readonly record struct TunnelQuestion(string Origin, ulong Number, ulong Refused, int Status, byte[][] Challenges, bool SameConnection, byte[] EndPoint);

/// <summary>
/// (C5) The end of a dial's way through a proxy: the engine's last on_tunnel of that dial, copied as <see cref="TunnelQuestion"/> is.
/// </summary>
/// <param name="Last">The number of the dial's last question.</param>
/// <param name="Status">The status that opened the tunnel, a 2xx; 0 where none did: the dial was refused for good, failed, ran out of time, or nobody waits for it any more.</param>
/// <param name="Challenges">That answer's Proxy-Authenticate values, in their order: Negotiate's last message comes in one.</param>
/// <param name="Information">Its Proxy-Authentication-Info values: Digest's next nonce, and its proof that the proxy knows the password.</param>
internal readonly record struct TunnelEnd(ulong Last, int Status, byte[][] Challenges, byte[][] Information);
