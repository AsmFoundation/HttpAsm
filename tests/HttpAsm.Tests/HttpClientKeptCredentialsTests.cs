using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;
using Session = HttpAsm.Net.Http.Stages.DigestSession;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What the handler keeps of credentials, seen from inside: what a place took, for its next request (<see cref="PreAuthCredentialCache"/>), Digest's sessions (<see cref="Session"/>), a connection that waits (<see cref="KeptConnection"/>), a head with
/// credentials in it (<see cref="RequestScratch"/>). Which request gets what is <see cref="HttpClientAuthenticationTests"/>' matter; here is who lets go of what, and when, which from outside nobody sees until a process has run for weeks.
/// </summary>
public sealed class HttpClientKeptCredentialsTests
{
    /// <summary>The user of every session here.</summary>
    private static readonly NetworkCredential User = new("testusername", "testpassword");

    /// <summary>A Digest session of a made-up challenge.</summary>
    /// <param name="challenge">The challenge's parameters.</param>
    /// <returns>It, held by the caller.</returns>
    /// <exception cref="InvalidOperationException">The challenge is none.</exception>
    private static Session Digest(string challenge) =>
        Session.Create(new AuthenticationHelper.AuthenticationChallenge(AuthenticationHelper.AuthenticationType.Digest, User, Encoding.ASCII.GetBytes(challenge), 0), composed: false)
        ?? throw new InvalidOperationException("no session");

    /// <summary>A request to a place of one server's.</summary>
    /// <param name="path">Its path and query.</param>
    /// <returns>It.</returns>
    private static HttpRequestMessage To(string path) => new(HttpMethod.Get, $"http://a.example{path}");

    /// <summary>Whether somebody holds a session still.</summary>
    /// <param name="session">The session.</param>
    /// <returns>False where it is gone, wiped and freed.</returns>
    private static bool IsThere(Session session)
    {
        if (!session.TryHold())
            return false;
        session.Release();
        return true;
    }

    /// <summary>A session is there for as long as anybody holds it, and cannot be brought back after that: its memory is somebody else's.</summary>
    [Fact]
    public void HoldsNoSessionThatIsGone()
    {
        Platform.RequireLinuxX64();
        Session session = Digest("realm=\"r\", nonce=\"n\"");
        Assert.True(session.TryHold());
        session.Release();
        Assert.True(IsThere(session));
        session.Release();
        Assert.False(session.TryHold());
        Assert.False(session.TryHold());
    }

    /// <summary>Of many first requests at once each makes a session of its own; the last one to come is kept, and the others for the same space go. One for another space stays.</summary>
    [Fact]
    public void KeepsOneSessionForASpace()
    {
        Platform.RequireLinuxX64();
        using var cache = new PreAuthCredentialCache(User, proxy: null);
        using HttpRequestMessage request = To("/x"), elsewhere = To("/y/x");
        Session first = Digest("realm=\"r\", nonce=\"1\""), other = Digest("realm=\"r\", domain=\"/y/\", nonce=\"2\""), last = Digest("realm=\"r\", nonce=\"3\"");
        cache.Add(request, User, first, instead: null);
        cache.Add(elsewhere, User, other, instead: null);
        Assert.Same(first, cache.GetCredential(request)!.Session);
        cache.Add(request, User, last, instead: null);
        Assert.Same(last, cache.GetCredential(request)!.Session);
        Assert.Same(other, cache.GetCredential(elsewhere)!.Session);
        Assert.Equal((false, true, true), (IsThere(first), IsThere(other), IsThere(last)));
    }

    /// <summary>Two requests went with the same session, and each answer names a next nonce: the first one's counts, and the other's finds that somebody was quicker. Nothing is let go twice.</summary>
    [Fact]
    public void LeavesWhatWasPutInItsPlace()
    {
        Platform.RequireLinuxX64();
        using var cache = new PreAuthCredentialCache(User, proxy: null);
        using HttpRequestMessage request = To("/x");
        Session session = Digest("realm=\"r\", nonce=\"1\""), next = Digest("realm=\"r\", nonce=\"2\""), late = Digest("realm=\"r\", nonce=\"3\"");
        cache.Add(request, User, session, instead: null);
        PreAuthCredential kept = cache.GetCredential(request)!;
        Assert.True(session.TryHold());                                     // (as a third request that is still on its way holds it)
        cache.Learn(request, kept, next);
        cache.Learn(request, kept, late);
        Assert.Same(next, cache.GetCredential(request)!.Session);
        Assert.Equal((true, true, false), (IsThere(session), IsThere(next), IsThere(late)));
        // and where the late one says that the server's proof was wrong, it says so of the one before
        cache.Learn(request, kept, null);
        Assert.Same(next, cache.GetCredential(request)!.Session);
        session.Release();
        Assert.False(IsThere(session));
    }

    /// <summary>
    /// Two places of a server's, one inside the other, each with a session of its own: what lies in the inner one goes with the inner one's, the closer of the two. So it does once the server has named the nonce after the first, whose session is for the same place as the one before.
    /// </summary>
    [Fact]
    public void KeepsToTheCloserSpaceBehindANextNonce()
    {
        Platform.RequireLinuxX64();
        using var cache = new PreAuthCredentialCache(User, proxy: null);
        using HttpRequestMessage outer = To("/a/x"), inner = To("/a/b/x");
        Session around = Digest("realm=\"r\", domain=\"/a/\", nonce=\"1\""), within = Digest("realm=\"r\", domain=\"/a/b/\", nonce=\"2\"");
        cache.Add(inner, User, within, instead: null);
        cache.Add(outer, User, around, instead: null);
        PreAuthCredential kept = cache.GetCredential(inner)!;
        Assert.Same(within, kept.Session);
        using DigestValue value = DigestValue.For(within, "GET", "/a/b/x", null)!;
        Assert.NotNull(value.ToArray());
        Session next = value.ReadInformation(["nextnonce=\"3\""u8.ToArray()])!;
        Assert.NotSame(within, next);
        cache.Learn(inner, kept, next);
        Assert.Same(next, cache.GetCredential(inner)!.Session);
        Assert.Same(around, cache.GetCredential(outer)!.Session);
        Assert.Equal((within.Space, within.Depth), (next.Space, next.Depth));
    }

    /// <summary>A server whose every folder has credentials of its own fills no process: past sixty-four of them, those that were let in longest ago are asked for again.</summary>
    [Fact]
    public void KeepsSoMuchOfAServerAndNoMore()
    {
        Platform.RequireLinuxX64();
        using var cache = new PreAuthCredentialCache(User, proxy: null);
        HttpRequestMessage[] requests = [.. Enumerable.Range(0, 70).Select(i => To($"/{i}/x"))];
        foreach (HttpRequestMessage request in requests)
        {
            cache.Add(request, BasicValue.For(new NetworkCredential("u", "p"), composed: false)!, instead: null);
        }

        Assert.Equal(Enumerable.Range(0, 70).Select(i => i >= 6), requests.Select(request => cache.GetCredential(request) is not null));
    }

    /// <summary>
    /// A program that goes from server to server, each of which takes its password, fills no process either: a thousand of them are kept, and at the next one all are forgotten, their sessions wiped, and asked for again; and so at every thousandth. What else one of the thousand takes makes none of them go.
    /// </summary>
    [Fact]
    public void KeepsSoManyServersAndNoMore()
    {
        Platform.RequireLinuxX64();
        using var cache = new PreAuthCredentialCache(User, proxy: null);
        HttpRequestMessage[] requests = [.. Enumerable.Range(0, 2_003).Select(i => new HttpRequestMessage(HttpMethod.Get, $"http://{i}.example/x"))];
        void Keep(HttpRequestMessage request) => cache.Add(request, BasicValue.For(new NetworkCredential("u", "p"), composed: false)!, instead: null);
        Session session = Digest("realm=\"r\", nonce=\"1\"");
        cache.Add(requests[0], User, session, instead: null);
        foreach (HttpRequestMessage request in requests[1..1_000])
        {
            Keep(request);
        }

        Keep(requests[7]);
        Assert.All(requests[..1_000], request => Assert.NotNull(cache.GetCredential(request)));
        Assert.True(IsThere(session));
        foreach (HttpRequestMessage request in requests[1_000..])
        {
            Keep(request);
        }

        Assert.Equal(Enumerable.Range(0, 2_003).Select(i => i >= 2_000), requests.Select(request => cache.GetCredential(request) is not null));
        Assert.False(IsThere(session));
    }

    /// <summary>Once its handler is disposed nothing is kept: what was there goes, and what a request that was on its way still brings goes at once.</summary>
    [Fact]
    public void KeepsNothingOnceItsHandlerIsDisposed()
    {
        Platform.RequireLinuxX64();
        var cache = new PreAuthCredentialCache(User, proxy: null);
        using HttpRequestMessage request = To("/x");
        Session before = Digest("realm=\"r\", nonce=\"1\""), after = Digest("realm=\"r\", nonce=\"2\"");
        cache.Add(request, User, before, instead: null);
        cache.Dispose();
        cache.Add(request, User, after, instead: null);
        Assert.Null(cache.GetCredential(request));
        Assert.Equal((false, false), (IsThere(before), IsThere(after)));
    }

    /// <summary>
    /// A program may change its <see cref="CredentialCache"/> at any moment, though that class expects nobody to look into it meanwhile: a request that does goes without credentials then, and is asked for them, rather than fail with an exception of somebody else's.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesWithoutWhileTheProgramChangesItsCache()
    {
        Platform.RequireLinuxX64();
        CredentialCache credentials = [];
        // (so many that looking through them takes longer than the change of one)
        for (int i = 0; i < 1000; i++)
        {
            credentials.Add(new Uri($"http://{i}.example/"), "Basic", User);
        }

        credentials.Add(new Uri("http://a.example/"), "Basic", User);
        using var cache = new PreAuthCredentialCache(credentials, proxy: null);
        using HttpRequestMessage request = To("/x");
        cache.Add(request, BasicValue.For(User, composed: false)!, instead: null);
        Assert.NotNull(cache.GetCredential(request));
        using var ends = new CancellationTokenSource();
        Task changes = Task.Run(() =>
        {
            var place = new Uri("http://b.example/");
            while (!ends.IsCancellationRequested)
            {
                credentials.Add(place, "Basic", User);
                credentials.Remove(place, "Basic");
            }
        }, TestContext.Current.CancellationToken);
        try
        {
            Assert.True(SpinWait.SpinUntil(() => cache.GetCredential(request) is null, 20_000), "nobody looked while it changed");
        }
        finally
        {
            await ends.CancelAsync();
            await changes;
        }

        Assert.NotNull(cache.GetCredential(request));
    }

    /// <summary>A connection that waits, which counts what becomes of it.</summary>
    private sealed class Waiting() : KeptConnection(new Origin(IPAddress.Loopback, 80, "a.example"))
    {
        /// <summary>How often it was given back.</summary>
        public int Returned { get; private set; }

        /// <summary>How often it was closed.</summary>
        public int Closed { get; private set; }

        /// <inheritdoc/>
        protected override void GiveBack() => Returned++;

        /// <inheritdoc/>
        protected override void Drop() => Closed++;
    }

    /// <summary>A connection that waits is taken, given back or closed, whichever comes first, and only that: whoever comes after finds nothing to do, for by then it may be another request's.</summary>
    [Fact]
    public void WaitsForOneThingAlone()
    {
        var taken = new Waiting();
        Assert.True(taken.Waits);
        Assert.True(taken.Take());
        Assert.Equal((false, false), (taken.Take(), taken.Waits));
        taken.Release();
        taken.Close();
        Assert.Equal((0, 0), (taken.Returned, taken.Closed));

        var returned = new Waiting();
        returned.Release();
        returned.Release();
        returned.Close();
        Assert.Equal((false, 1, 0), (returned.Take(), returned.Returned, returned.Closed));

        var closed = new Waiting();
        closed.Close();
        closed.Close();
        closed.Release();
        Assert.Equal((false, 0, 1), (closed.Take(), closed.Returned, closed.Closed));
    }

    /// <summary>A proxy's address, by which its credentials are looked up. (A name that needs no server to be known, for the conversations ask for it.)</summary>
    private static readonly Uri Proxy = new("http://localhost:3128");

    /// <summary>A content that says whether somebody let go of it.</summary>
    private sealed class Refusal() : ByteArrayContent([1, 2, 3])
    {
        /// <summary>Whether it was disposed.</summary>
        public bool IsGone { get; private set; }

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            IsGone |= disposing;
            base.Dispose(disposing);
        }
    }

    /// <summary>
    /// What stands under the credentials' loops, by a script in place of an engine: it does what an engine does with a request's hop, and at each sending every answer before it must have been let go. With one connection to a server, one that was not would hold the
    /// next sending until the garbage collector found it, in a busy process soon and in an idle one never.
    /// </summary>
    /// <param name="hop">The request's hop.</param>
    /// <param name="answers">What answers each sending, in order.</param>
    private sealed class Script(RequestHop hop, params Func<HttpResponseMessage>[] answers) : HttpMessageHandlerStage
    {
        /// <summary>Every answer's content.</summary>
        public List<Refusal> Contents { get; } = [];

        /// <summary>Hears each sending's credentials, or null.</summary>
        public Action<string?>? Said { get; init; }

        /// <summary>What each sending carried: its credentials' scheme, "-" for none, "/1" behind it where the request goes over HTTP/1.1 alone.</summary>
        public List<string> Sent { get; } = [];

        /// <summary>Digest's part of them, whose sessions they hold: each has let go of its own by the time that another one is sent.</summary>
        private readonly List<DigestValue> digests = [];

        /// <inheritdoc/>
        internal override ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
        {
            Assert.All(Contents, content => Assert.True(content.IsGone, $"sending {Sent.Count + 1}: an answer before it was not let go"));
            // (a value whose session is gone writes nothing any more)
            Assert.All(digests, digest => Assert.True(digest.ToArray() is null, $"sending {Sent.Count + 1}: a session before it is held still"));
            if (hop.ProxyAuthorization is DigestValue now)
            {
                digests.Add(now);
            }

            byte[]? value = hop.ProxyAuthorization?.ToArray();
            string? text = value is null ? null : Encoding.ASCII.GetString(value);
            Said?.Invoke(text);
            Sent.Add((text?.Split(' ')[0] ?? "-") + (hop.Http11 ? "/1" : ""));
            if (hop.Begin() is { } over)
            {
                Assert.True(over.Take());
            }

            HttpResponseMessage response = answers[Sent.Count - 1]();
            var content = new Refusal();
            Contents.Add(content);
            response.Content = content;
            return new(response);
        }
    }

    /// <summary>An answer.</summary>
    /// <param name="status">Its status.</param>
    /// <param name="challenge">Its challenge, or null.</param>
    /// <param name="version">Its version.</param>
    /// <returns>What makes it.</returns>
    private static Func<HttpResponseMessage> Says(int status, string? challenge = null, string version = "1.1") => () =>
    {
        var response = new HttpResponseMessage((HttpStatusCode)status) { Version = new Version(version) };
        if (challenge is not null)
        {
            response.Headers.TryAddWithoutValidation("Proxy-Authenticate", challenge);
        }

        return response;
    };

    /// <summary>A content that cannot be read.</summary>
    private sealed class Unreadable : HttpContent
    {
        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw new FormatException("nothing to read");

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>Credentials by scheme, which may throw.</summary>
    /// <param name="of">The credentials for a scheme's name.</param>
    private sealed class Chosen(Func<string, NetworkCredential?> of) : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType) => of(authType);
    }

    /// <summary>Sends a request through the loops, over a script.</summary>
    /// <param name="credentials">The program's credentials.</param>
    /// <param name="hop">The request's hop.</param>
    /// <param name="script">What answers.</param>
    /// <param name="content">The request's content, or null.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The answer's status, or the exception's type.</returns>
    private static async Task<string> SendAsync(ICredentials credentials, RequestHop hop, Script script, HttpContent? content, CancellationToken cancellationToken)
    {
        using HttpRequestMessage request = To("/x");
        (request.Version, request.Content) = (HttpVersion.Version20, content);
        using var kept = new PreAuthCredentialCache(credentials, Proxy);
        try
        {
            using HttpResponseMessage response = await AuthenticationHelper.SendWithProxyAuthAsync(request, hop, Proxy, async: true, credentials, kept, script, cancellationToken);
            // (what the program gets is the program's to let go)
            Assert.False(script.Contents[^1].IsGone);
            return ((int)response.StatusCode).ToString(System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (Exception e) when (e is not Xunit.Sdk.IAssertionException)
        {
            // Nobody gets an answer: none may be left.
            Assert.All(script.Contents, answer => Assert.True(answer.IsGone));
            return e.GetType().Name;
        }
    }

    /// <summary>Every answer that is not the program's is let go before the request goes again, by whichever way it does; and where the program gets an exception, all of them are.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsGoOfEveryAnswerButTheLast()
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        const string Digest = "Digest realm=\"r\", nonce=\"n\", qop=\"auth\"";
        async Task CheckAsync(string ends, string sent, ICredentials credentials, params Func<HttpResponseMessage>[] answers)
        {
            using var hop = new RequestHop();
            var script = new Script(hop, answers);
            Assert.Equal((ends, sent), (await SendAsync(credentials, hop, script, new Unreadable(), TestContext.Current.CancellationToken), string.Join(' ', script.Sent)));
        }

        var throws = new Chosen(_ => throw new FormatException("no vault here"));
        await CheckAsync("200", "- Basic", User, Says(407, "Basic realm=\"r\""), Says(200));
        await CheckAsync("407", "- Basic", User, Says(407, "Basic realm=\"r\""), Says(407, "Basic realm=\"r\""));
        await CheckAsync("200", "- Digest Digest", User, Says(407, Digest), Says(407, Digest + ", stale=true"), Says(200));
        await CheckAsync("407", "- Digest Digest", User, Says(407, Digest), Says(407, Digest + ", stale=true"), Says(407, Digest + ", stale=true"));
        // the content fails when its digest is wanted: with the first challenge, and with the one that says that the nonce grew old
        await CheckAsync("FormatException", "-", User, Says(407, Digest.Replace("auth", "auth-int", StringComparison.Ordinal)));
        await CheckAsync("FormatException", "- Digest", User, Says(407, Digest), Says(407, Digest.Replace("auth", "auth-int", StringComparison.Ordinal) + ", stale=true"));
        // the program's credentials throw: at a scheme for one request, at one for a connection, and at the second question - of what is offered in a refused one's place, or over HTTP/1.1
        await CheckAsync("FormatException", "-", throws, Says(407, "Basic realm=\"r\""));
        await CheckAsync("FormatException", "-", throws, Says(407, "NTLM"));
        await CheckAsync("FormatException", "- Basic", new Chosen(Once(User)), Says(407, "Basic realm=\"r\""), Says(407, Digest));
        await CheckAsync("FormatException", "- NTLM", new Chosen(Once(User)), Says(407, "NTLM"), Says(407, "Basic realm=\"r\""));
        await CheckAsync("FormatException", "- -/1", new Chosen(Once(User)), Says(407, "NTLM", "2.0"), Says(407, "NTLM"));
        // over HTTP/2, where the request goes again over HTTP/1.1
        await CheckAsync("200", "- -/1", User, Says(407, "NTLM", "2.0"), Says(200));
        await CheckAsync("200", "- Basic -/1", User, Says(407, "Basic realm=\"r\""), Says(407, "NTLM", "2.0"), Says(200));
        // and NTLM, which another scheme takes the place of
        await CheckAsync("200", "- NTLM Basic", User, Says(407, "NTLM"), Says(407, "Basic realm=\"r\""), Says(200));
        await CheckAsync("407", "- NTLM", User, Says(407, "NTLM"), Says(407, "NTLM AAAA"));
        // one that lets the request in while its own word refuses (SPNEGO's answer with the state "reject", RFC 4178 4.2.2)
        await CheckAsync("HttpRequestException", "- Negotiate", User, Says(407, "Negotiate"), Says(200, "Negotiate oQcwBaADCgEC"));

        static Func<string, NetworkCredential?> Once(NetworkCredential credentials)
        {
            int asked = 0;
            return _ => ++asked == 1 ? credentials : throw new FormatException("no vault here");
        }
    }

    /// <summary>
    /// A proxy's loop runs once for each message that goes on to the origin, inside the origin's own loop, and is over long before that one is. So the connection that waits for the next message to the origin, and the credentials that are meant for it, are none of its business: if they went with
    /// it, a conversation with a server behind a proxy that asks who is there itself would break off at its second message.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesTheOriginsConversationAlone()
    {
        Platform.RequireLinuxX64();
        using var hop = new RequestHop();
        BasicValue origins = BasicValue.For(User, composed: false)!;
        hop.Authorize(proxy: false, origins);
        var waiting = new Waiting();
        var script = new Script(hop, Says(407, "Basic realm=\"r\""), () =>
        {
            hop.Kept = waiting;
            return Says(401)();
        });
        Assert.Equal("401", await SendAsync(User, hop, script, null, TestContext.Current.CancellationToken));
        Assert.Equal("- Basic", string.Join(' ', script.Sent));
        Assert.Same(waiting, hop.Kept);
        Assert.Same(origins, hop.Authorization);
        Assert.Null(hop.ProxyAuthorization);
        hop.Dispose();
        Assert.Equal((1, 0), (waiting.Returned, waiting.Closed));
    }

    /// <summary>
    /// A conversation with a server asks for a signature of what follows it, as .NET's handler has it; one with a proxy does not, for some proxies know nothing of that, and a proxy is the program's own choice.
    /// </summary>
    /// <param name="isProxyAuth">Whether a proxy asks.</param>
    /// <param name="signs">Whether what follows is to be signed.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task AsksForASignatureOfAServerAlone(bool isProxyAuth, bool signs)
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        var challenge = new AuthenticationHelper.AuthenticationChallenge(AuthenticationHelper.AuthenticationType.Ntlm, User, null, 0);
        (NegotiateAuthentication conversation, IDisposable? binding) = await AuthenticationHelper.ConverseAsync(challenge, null, Proxy, isProxyAuth, endPoint: null, TestContext.Current.CancellationToken);
        using (conversation)
        {
            Assert.Null(binding);
            Assert.Equal(signs, conversation.IsSigned);
        }
    }

    /// <summary>A request that is given up before the first message of its conversation is made, while the service's name is looked up.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsGoOfAnAnswerWhoseConversationNeverBegins()
    {
        Platform.RequireLinuxX64();
        using var cancel = new CancellationTokenSource();
        using var hop = new RequestHop();
        var waiting = new Waiting();
        var script = new Script(hop, () =>
        {
            hop.Kept = waiting;
            return Says(407, "NTLM")();
        });
        var credentials = new Chosen(_ =>
        {
            cancel.Cancel();
            return User;
        });
        Assert.Equal(nameof(TaskCanceledException), await SendAsync(credentials, hop, script, null, cancel.Token));
        // (the server has said the scheme's name and waits for nothing: its connection is as good as any)
        hop.Dispose();
        Assert.Equal((1, 0), (waiting.Returned, waiting.Closed));
    }

    /// <summary>
    /// A token that is cancelled as the answer comes: the request ends as cancelled, though its connection waits already for the next message, which nobody will send. That connection is closed: given back, it would be the next request's, a stranger in the middle of a
    /// conversation. The same where the sending failed otherwise.
    /// </summary>
    /// <param name="message">The message whose answer nobody hears: NTLM's first, or its last.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task ClosesAConnectionWhoseAnswerNobodyHears(int message)
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        using var hop = new RequestHop();
        var guard = new NtlmGuard("NTLM") { User = (User.UserName, "", User.Password), IsProxy = true };
        Waiting[] connections = [new(), new(), new()];
        int count = 0;
        string? said = null;
        HttpResponseMessage Answer()
        {
            int now = count++;
            hop.Kept = connections[now];
            if (now == message)
            {
                throw new OperationCanceledException();
            }

            string text = guard.Text(1, now + 1, now == 0 ? null : said, "/").Text;
            return Says(407, text.Split("\r\n")[1].Split(": ", 2)[1])();
        }

        var script = new Script(hop, Answer, Answer, Answer) { Said = value => said = value };
        Assert.Equal(nameof(OperationCanceledException), await SendAsync(User, hop, script, null, TestContext.Current.CancellationToken));
        hop.Dispose();
        Assert.Equal(string.Join(' ', Enumerable.Repeat("NTLM", message).Prepend("-")), string.Join(' ', script.Sent));
        // the ones before were taken by the messages that went over them; the last one waits for a message that will not come
        Assert.Equal(Enumerable.Range(0, message).Select(_ => (0, 0)).Append((0, 1)), connections.Take(message + 1).Select(connection => (connection.Returned, connection.Closed)));
        Assert.Empty(guard.Violations);
    }

    /// <summary>
    /// A head with two passwords in it, a server's and a proxy's, whose second one does not fit: the buffer that is given up for a larger one keeps nothing of the first, and the larger one nothing of either once it was sent.
    /// </summary>
    [Fact]
    public void LeavesNothingInAHeadThatGrew()
    {
        Platform.RequireLinuxX64();
        const string Password = "the first password";
        string longer = new('q', 3000);
        var scratch = new RequestScratch();
        byte[] before = scratch.Text;
        using var hop = new RequestHop();
        hop.Authorize(proxy: false, BasicValue.For(new NetworkCredential("u", Password), composed: false));
        hop.Authorize(proxy: true, BasicValue.For(new NetworkCredential("u", longer), composed: false));
        using HttpRequestMessage request = To("/x");
        scratch.Encode(request, new Origin(IPAddress.Loopback, 80, "a.example"), null, null, hop, null);
        bool Has(byte[] text, string password) => text.AsSpan().IndexOf(Encoding.ASCII.GetBytes(Convert.ToBase64String(Encoding.ASCII.GetBytes("u:" + password)))) >= 0;
        byte[] after = scratch.Text;
        Assert.NotSame(before, after);
        Assert.Equal((false, true, true), (Has(before, Password), Has(after, Password), Has(after, longer)));
        scratch.Wipe();
        Assert.Equal((false, false), (Has(after, Password), Has(after, longer)));
    }

    /// <summary>Where some memory is.</summary>
    /// <param name="octets">It.</param>
    /// <returns>Its address at this moment.</returns>
    /// <remarks>Never part of its caller: there the compiler takes the address of an object for a number like any other, computes it once, and finds it the same after the garbage collector moved the object.</remarks>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static unsafe nint Address(ReadOnlySpan<byte> octets) => (nint)Unsafe.AsPointer(ref MemoryMarshal.GetReference(octets));

    /// <summary>
    /// The garbage collector moves whatever it may, holes having been made for it: until it has moved an array as any other, which it does the first time or one of the next, by what else the process does meanwhile. (A stretch of memory of which nearly everything lives it leaves
    /// where it is. Until 2026-12-25 it was asked once, and one run found the array where it had been.)
    /// </summary>
    private static void MoveAll()
    {
        for (int i = 0; i < 200; i++)
        {
            for (int hole = 0; hole < 10_000; hole++)
            {
                _ = new byte[100];
            }

            byte[] any = new byte[5000];
            nint place = Address(any);
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            GC.Collect(2, GCCollectionMode.Forced, blocking: true, compacting: true);
            if (Address(any) != place)
            {
                return;
            }
        }

        Assert.Fail("the garbage collector moved nothing in 200 times");
    }

    /// <summary>What a password is written into stays where it is, however long it is: memory that the garbage collector moves would leave a copy behind that nobody wipes. An array as every other is moved meanwhile (<see cref="MoveAll"/>).</summary>
    [Fact]
    public void KeepsPasswordsWhereTheyAre()
    {
        Platform.RequireLinuxX64();
        using var secret = new SecretText(new string('p', 5000), composed: false, stackalloc byte[SecretText.OnStack]);
        using var composed = new SecretText(new string('é', 5000), composed: true, stackalloc byte[SecretText.OnStack]);
        byte[] value = BasicValue.For(new NetworkCredential("u", new string('p', 5000)), composed: false)!.ToArray()!;
        var scratch = new RequestScratch();
        nint small = Address(scratch.Text);
        using var hop = new RequestHop();
        hop.Authorize(proxy: false, BasicValue.For(new NetworkCredential("u", new string('p', 5000)), composed: false));
        using HttpRequestMessage request = To("/x");
        byte[] first = scratch.Text;
        scratch.Encode(request, new Origin(IPAddress.Loopback, 80, "a.example"), null, null, hop, null);
        nint[] places = [Address(secret.Octets), Address(composed.Octets), Address(value), Address(scratch.Text)];
        MoveAll();
        Assert.Equal(places, (nint[])[Address(secret.Octets), Address(composed.Octets), Address(value), Address(scratch.Text)]);
        Assert.Equal(small, Address(first));
        scratch.Wipe();
    }
}
