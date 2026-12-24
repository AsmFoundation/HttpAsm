using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What a proxy asks before it opens a tunnel (a CONNECT answered 407), and how the engine has it answered: by whom, on which thread, with what of the proxy's words, and what becomes of the answer. The answers here are the
/// tests' own (<see cref="ProxyServer.Answers"/>), in place of the credentials' that read the challenges; everything between them and the proxy is the handler's and the library's.
/// </summary>
public sealed class HttpClientProxyQuestionTests
{
    /// <summary>One question as a test's answers saw it.</summary>
    /// <param name="Question">The question.</param>
    /// <param name="OnPool">Whether it came on a thread of .NET's pool: a refusal's must, a dial's first comes on the worker's.</param>
    private sealed record Heard(TunnelQuestion Question, bool OnPool)
    {
        /// <summary>The challenges as texts.</summary>
        internal string[] Challenges => [.. Question.Challenges.Select(Encoding.Latin1.GetString)];
    }

    /// <summary>Answers of a test's own that keep each question.</summary>
    /// <param name="says">The value for a question; null: none.</param>
    private sealed class Answers(Func<TunnelQuestion, string?> says)
    {
        /// <summary>The questions, in order.</summary>
        internal ConcurrentQueue<Heard> Questions { get; } = new();

        /// <summary>Every value given, as the very array that was: wiped once the library has it.</summary>
        internal ConcurrentQueue<byte[]> Given { get; } = new();

        /// <summary>Waits until every value given is wiped. It is so soon after the library took it, but not at once: a request may have its answer, or its failure, before the thread that handed the value over has come back.</summary>
        /// <returns>When it is so; a failure after ten seconds.</returns>
        internal Task WipedAsync() => ProxyCases.UntilAsync(() => Given.All(value => value.All(octet => octet == 0)), "every value wiped");

        /// <summary>How each dial that asked ended.</summary>
        internal ConcurrentQueue<TunnelEnd> Ends { get; } = new();

        /// <summary>Keeps a dial's end.</summary>
        /// <param name="end">It.</param>
        /// <returns>True: the tunnel may be used.</returns>
        internal bool Over(TunnelEnd end)
        {
            Ends.Enqueue(end);
            return true;
        }

        /// <summary>The answer, there at once.</summary>
        /// <param name="question">The question.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>The value.</returns>
        internal ValueTask<byte[]?> Answer(TunnelQuestion question, CancellationToken cancellationToken)
        {
            Questions.Enqueue(new Heard(question, Thread.CurrentThread.IsThreadPoolThread));
            if (says(question) is not { } text)
            {
                return new((byte[]?)null);
            }

            byte[] value = Encoding.Latin1.GetBytes(text);
            Given.Enqueue(value);
            return new(value);
        }
    }

    /// <summary>A proxy that opens a tunnel to one origin for a CONNECT with the right value, and answers any other with a 407.</summary>
    /// <param name="origin">The origin's port.</param>
    /// <param name="right">Says whether a value is right for a CONNECT's target.</param>
    /// <param name="keeps">Whether its refusals keep the connection.</param>
    /// <param name="certificate">Its certificate, or null: in the clear.</param>
    /// <param name="status">What it refuses with.</param>
    /// <returns>It.</returns>
    private static ScriptedProxy Wants(int origin, Func<string, string, bool> right, bool keeps = true, X509Certificate2? certificate = null, int status = 407) => new(hop =>
    {
        while (hop.ReadHead() is { } head)
        {
            if (right(head.Split(' ')[1], ProxyCases.Field(head, "Proxy-Authorization")))
            {
                hop.Send("HTTP/1.1 200 OK\r\n\r\n");
                hop.Relay(origin);
                return;
            }

            hop.Send($"HTTP/1.1 {status} Who?\r\nProxy-Authenticate: Negotiate\r\nX: y\r\npROXY-aUTHENTICATE:  Basic realm=\"caf\u00e9\", Digest realm=\"b\", nonce=\"{hop.Number}\" \r\n{(keeps ? "" : "Connection: close\r\n")}Content-Length: 4\r\n\r\nwho?");
            if (!keeps)
            {
                return;
            }
        }
    }, certificate);

    /// <summary>An engine of its own.</summary>
    /// <param name="root">A root to trust, or null.</param>
    /// <param name="change">Changes its options.</param>
    /// <returns>It, for the caller to dispose.</returns>
    private static WorkersEngine Engine(X509Certificate2? root = null, Action<HttpAsmClientOptions>? change = null)
    {
        var options = new HttpAsmClientOptions { Workers = 1, Tls = root is null ? new HttpAsmTlsOptions() : new HttpAsmTlsOptions { TrustedRoots = [root] } };
        change?.Invoke(options);
        return new WorkersEngine(options.Clone());
    }

    /// <summary>A proxy as the engine knows it, with a test's answers.</summary>
    /// <param name="proxy">The proxy.</param>
    /// <param name="answers">The answers.</param>
    /// <param name="scheme">How it is spoken to.</param>
    /// <param name="over">What hears how a dial ended; null: nobody.</param>
    /// <returns>It.</returns>
    private static ProxyServer Server(ScriptedProxy proxy, Func<TunnelQuestion, CancellationToken, ValueTask<byte[]?>> answers, string scheme = "http", Func<TunnelEnd, bool>? over = null) =>
        new(new Uri($"{scheme}://127.0.0.1:{proxy.Port}"), null) { Answers = answers, Over = over };

    /// <summary>Sends a GET to an http origin through a tunnel of a proxy's.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="proxy">The proxy.</param>
    /// <param name="host">The origin's host; its port is 80.</param>
    /// <param name="cancel">Cancels it; null: the test's own token does.</param>
    /// <returns>Its answer's content.</returns>
    private static async Task<string> SendAsync(WorkersEngine engine, ProxyServer proxy, string host = "origin.test", CancellationTokenSource? cancel = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://{host}/");
        using HttpResponseMessage response = await engine.SendAsync(request, new Origin(IPAddress.Loopback, proxy.Port, host, Way: new ProxyWay(proxy, host, 80)), null, cancel?.Token ?? TestContext.Current.CancellationToken);
        return await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// A dial asks before its first CONNECT, with no refusal to show, and again after the proxy's 407, with that one's challenges octet for octet, what binds a token to the proxy's certificate, whether the next CONNECT goes over the same
    /// connection, and the number of the question it follows. The first comes on the worker, the second on .NET's pool, where a program's credentials may take their time. The tunnel is then every later request's, and nobody is asked again.
    /// </summary>
    /// <param name="keeps">Whether the proxy keeps the connection it refused on.</param>
    /// <param name="secure">Whether it is an https proxy.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true, false)]
    [InlineData(false, false)]
    [InlineData(true, true)]
    [InlineData(false, true)]
    public async Task AsksWhoIsThereAfterARefusal(bool keeps, bool secure)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (_, value) => value == "Basic bWU6c2VjcmV0", keeps, secure ? pki.Server : null);
        var answers = new Answers(question => question.Status == 0 ? null : "Basic bWU6c2VjcmV0");
        using WorkersEngine engine = Engine(pki.Root);
        ProxyServer proxy = Server(through, answers.Answer, secure ? "https" : "http");
        Assert.Equal("ok", await SendAsync(engine, proxy));
        Assert.Equal("ok", await SendAsync(engine, proxy));

        Heard[] asked = [.. answers.Questions];
        Assert.Equal(2, asked.Length);
        TunnelQuestion first = asked[0].Question, second = asked[1].Question;
        Assert.Equal(("origin.test:80", 0UL, 0, false, 0, 0), (first.Origin, first.Refused, first.Status, first.SameConnection, first.Challenges.Length, first.EndPoint.Length));
        Assert.Equal(("origin.test:80", first.Number, 407, keeps), (second.Origin, second.Refused, second.Status, second.SameConnection));
        Assert.True(first.Number != 0 && second.Number != 0 && first.Number != second.Number);
        Assert.Equal(["Negotiate", "Basic realm=\"caf\u00e9\", Digest realm=\"b\", nonce=\"1\""], asked[1].Challenges);
        Assert.Equal(secure ? pki.Server.GetCertHash(HashAlgorithmName.SHA256) : [], second.EndPoint);
        Assert.Equal((false, true), (asked[0].OnPool, asked[1].OnPool));

        Assert.Equal(["CONNECT origin.test:80 HTTP/1.1 | host: origin.test:80", "CONNECT origin.test:80 HTTP/1.1 | host: origin.test:80 | proxy-authorization: Basic bWU6c2VjcmV0"], through.Heads.Select(head => ProxyCases.Text(head)));
        Assert.Equal((keeps ? 1 : 2, 1), (through.Connections, origin.Connections));
        await answers.WipedAsync();
        through.AssertNoFailures();
    }

    /// <summary>
    /// Whoever answered a dial hears once how it ended, whatever ended it: with the number of its last question, under which something may have been kept for it, and with the answer that opened the tunnel, whose fields may prove that the proxy
    /// knows the credentials too, or say what to send next time.
    /// </summary>
    /// <param name="how">How it ends.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("opens")]
    [InlineData("opens at once")]
    [InlineData("is refused")]
    [InlineData("closes")]
    [InlineData("is given up")]
    [InlineData("runs out of time")]
    [InlineData("the handler goes")]
    public async Task HearsHowADialEnded(string how)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var waits = new SemaphoreSlim(0);
        using var through = new ScriptedProxy(hop =>
        {
            // (closed at a second CONNECT, the same one would come once more over a new connection: a proxy may close what it kept at any time)
            for (int asked = 1; hop.ReadHead() is not null; asked++)
            {
                if (asked == (how is "opens at once" or "closes" ? 1 : 2))
                {
                    switch (how)
                    {
                        case "opens" or "opens at once":
                            hop.Send("HTTP/1.1 200 OK\r\nProxy-Authentication-Info: nextnonce=\"n\"\r\nX: y\r\nproxy-authenticate: Negotiate b2s=\r\nProxy-Authentication-Info: rspauth=\"r\"\r\n\r\n");
                            hop.Relay(origin.Port);
                            return;
                        case "closes":
                            return;
                        case "is given up" or "runs out of time" or "the handler goes":
                            waits.Release();
                            hop.ReadToEnd();
                            return;
                    }
                }

                hop.Send("HTTP/1.1 407 Who?\r\nProxy-Authenticate: Negotiate\r\nContent-Length: 0\r\n\r\n");
            }
        });
        var answers = new Answers(question => question.Status == 0 ? null : through.Heads.Count >= 2 ? null : "Negotiate YQ==");
        WorkersEngine engine = Engine(change: options => options.ConnectTimeout = how == "runs out of time" ? TimeSpan.FromMilliseconds(500) : TimeSpan.FromSeconds(30));
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<string> sending = ProxyCases.OutcomeAsync(SendAsync(engine, Server(through, answers.Answer, over: answers.Over), cancel: cancel));
        Task disposing = Task.CompletedTask;
        if (how is "is given up" or "the handler goes")
        {
            Assert.True(await waits.WaitAsync(10_000, ct), "the second CONNECT never came");
            Assert.Empty(answers.Ends);
            if (how == "is given up")
            {
                await cancel.CancelAsync();
            }
            else
            {
                disposing = Task.Run(engine.Dispose, ct);
            }
        }

        Assert.Equal(how switch
        {
            "opens" or "opens at once" => "ok",
            "is refused" => "HttpRequestException: ProxyTunnelError, status 407",
            "closes" => "HttpRequestException: ResponseEnded",
            "is given up" => nameof(TaskCanceledException),
            "runs out of time" => "HttpRequestException: ConnectionError",
            _ => "HttpRequestException: Unknown",
        }, await sending.WaitAsync(TimeSpan.FromSeconds(20), ct));
        await ProxyCases.UntilAsync(() => !answers.Ends.IsEmpty, "the end told");
        await disposing.WaitAsync(TimeSpan.FromSeconds(20), ct);
        engine.Dispose();                                                   // (whatever was to be told is told by then)

        TunnelEnd end = Assert.Single(answers.Ends);
        Assert.Equal((answers.Questions.Last().Question.Number, how.StartsWith("opens", StringComparison.Ordinal) ? 200 : 0), (end.Last, end.Status));
        Assert.Equal(how.StartsWith("opens", StringComparison.Ordinal) ? ["Negotiate b2s="] : [], end.Challenges.Select(Encoding.Latin1.GetString));
        Assert.Equal(how.StartsWith("opens", StringComparison.Ordinal) ? ["nextnonce=\"n\"", "rspauth=\"r\""] : [], end.Information.Select(Encoding.Latin1.GetString));
        through.AssertNoFailures();
    }

    /// <summary>
    /// A tunnel that the proxy opened without proving that it knows the credentials is not used: not one octet goes into it, and its requests fail as .NET's handler fails them there (UserAuthenticationError with the status 401: its
    /// AuthenticationHelper.NtAuth.cs). So it is where the proof cannot be judged because the judge threw.
    /// </summary>
    /// <param name="throws">Whether the judge throws.</param>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">Never out of the test: it is what the judge throws.</exception>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task LeavesATunnelWhoseProxyProvedNothing(bool throws)
    {
        Platform.RequireLinuxX64();
        int came = -1;
        using var done = new SemaphoreSlim(0);
        using var through = new ScriptedProxy(hop =>
        {
            hop.ReadHead();
            hop.Send("HTTP/1.1 200 OK\r\nProxy-Authenticate: Negotiate d3Jvbmc=\r\n\r\n");
            came = hop.ReadToEnd();
            done.Release();
        });
        using WorkersEngine engine = Engine();
        ProxyServer proxy = Server(through, (_, _) => new("Negotiate YQ=="u8.ToArray()), over: _ => throws ? throw new InvalidOperationException("no such proof") : false);
        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(engine, proxy));
        Assert.Equal((HttpRequestError.UserAuthenticationError, HttpStatusCode.Unauthorized), (refused.HttpRequestError, refused.StatusCode));
        Assert.Contains($"through the proxy http://127.0.0.1:{through.Port}: it opened the tunnel and did not prove", refused.Message, StringComparison.Ordinal);
        Assert.True(await done.WaitAsync(10_000, TestContext.Current.CancellationToken), "the connection to the proxy stayed");
        Assert.Equal(0, came);
        through.AssertNoFailures();
    }

    /// <summary>What is known already goes with the first CONNECT and saves the refusal: for a server's first tunnel, and for every other server's.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SaysWhatItKnowsWithTheFirstConnect()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(request => UpstreamReply.Ok(request.Header("Host")!));
        using ScriptedProxy through = Wants(origin.Port, (target, value) => value == $"Digest {target}");
        var answers = new Answers(question => $"Digest {question.Origin}");
        using WorkersEngine engine = Engine();
        ProxyServer proxy = Server(through, answers.Answer);
        Assert.Equal("one.test", await SendAsync(engine, proxy, "one.test"));
        Assert.Equal("two.test", await SendAsync(engine, proxy, "two.test"));
        Assert.Equal(["one.test:80", "two.test:80"], answers.Questions.Select(heard => heard.Question.Origin));
        Assert.Equal(2, through.Heads.Count);
        Assert.Equal(2, answers.Given.Count);
        await answers.WipedAsync();
    }

    /// <summary>An answer that takes its time is waited for, though a rule asks a first one to be there at once; so is a refusal's, while other requests go on.</summary>
    /// <param name="first">Whether the first question is the slow one.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task WaitsForAnAnswer(bool first)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (target, value) => value == "right" || target == "open.test:80");
        using var asked = new SemaphoreSlim(0);
        var answer = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using WorkersEngine engine = Engine();
        ProxyServer proxy = Server(through, (question, _) =>
        {
            if (question.Origin == "open.test:80" || question.Status == 0 != first)
            {
                return new((byte[]?)null);
            }

            asked.Release();
            return new(answer.Task);
        });
        Task<string> sending = SendAsync(engine, proxy);
        Assert.True(await asked.WaitAsync(10_000, TestContext.Current.CancellationToken), "the question never came");
        Assert.Equal("ok", await SendAsync(engine, proxy, "open.test"));                       // (over the same one worker, which waits for nobody)
        Assert.False(sending.IsCompleted);
        byte[] value = "right"u8.ToArray();
        answer.SetResult(value);
        Assert.Equal("ok", await sending);
        await ProxyCases.UntilAsync(() => value.All(octet => octet == 0), "the value wiped");
        through.AssertNoFailures();
    }

    /// <summary>What .NET's handler makes of credentials that throw when a tunnel needs them: their own exception comes out of the request, as it is. <see cref="TellsWhyNobodyAnswered"/> holds ours to it.</summary>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">Never out of the test: it is what the credentials throw.</exception>
    [Fact]
    public async Task IsHeldToWhatNetsCredentialsThrow()
    {
        Platform.RequireLinuxX64();
        using ScriptedProxy through = Wants(0, (_, _) => false);
        var credentials = new AskedCredentials((_, _) => throw new InvalidOperationException("the vault is closed"));
        using HttpClient client = ProxyCases.Client(SideBySideHandler.DotNet, ProxyCases.At(through, credentials: credentials));
        Assert.Equal("the vault is closed", (await Assert.ThrowsAsync<InvalidOperationException>(() => client.GetStringAsync("https://origin.test/", TestContext.Current.CancellationToken))).Message);
    }

    /// <summary>What a request hears that gets no tunnel for want of an answer: the proxy's 407, or what the program's credentials threw - until they answer again.</summary>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">Never out of the test: it is what the credentials throw.</exception>
    [Fact]
    public async Task TellsWhyNobodyAnswered()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (_, value) => value == "right");
        string how = "";
        using WorkersEngine engine = Engine();
        ProxyServer proxy = Server(through, async (question, _) =>
        {
            if (question.Status == 0)
            {
                return null;
            }

            await Task.Yield();
            return how switch { "throws" => throw new InvalidOperationException("the vault is closed"), "right" => "right"u8.ToArray(), _ => null };
        });
        foreach (string next in new[] { "none", "throws", "none", "throws" })
        {
            how = next;
            if (next == "throws")
            {
                Assert.Equal("the vault is closed", (await Assert.ThrowsAsync<InvalidOperationException>(() => SendAsync(engine, proxy))).Message);
                continue;
            }

            var refused = await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(engine, proxy));
            Assert.Equal((HttpRequestError.ProxyTunnelError, HttpStatusCode.ProxyAuthenticationRequired), (refused.HttpRequestError, refused.StatusCode));
            Assert.Null(refused.InnerException);
        }

        how = "right";
        Assert.Equal("ok", await SendAsync(engine, proxy));
        through.AssertNoFailures();
    }

    /// <summary>A proxy that takes no answer cannot hold a dial for ever, whatever its credentials go on saying: after sixteen CONNECTs its refusal stands.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesUpOnAProxyThatTakesNoAnswer()
    {
        Platform.RequireLinuxX64();
        using ScriptedProxy through = Wants(0, (_, _) => false);
        var answers = new Answers(question => $"Basic {question.Number}");
        using WorkersEngine engine = Engine();
        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(engine, Server(through, answers.Answer)));
        Assert.Equal((HttpRequestError.ProxyTunnelError, HttpStatusCode.ProxyAuthenticationRequired), (refused.HttpRequestError, refused.StatusCode));
        Assert.Equal((16, 1), (through.Heads.Count, through.Connections));
        await answers.WipedAsync();
    }

    /// <summary>
    /// A value that no field may have is refused by the library, and the dial would wait for a better one to the end of its window: it is told that there is none, and its requests fail at once. The proxy never sees it, nor a second field that
    /// somebody hid in it.
    /// </summary>
    /// <param name="first">Whether it answers the first question.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SendsNoValueThatIsNone(bool first)
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (_, _) => false);
        var answers = new Answers(question => question.Status == 0 == first ? "Basic x\r\nX-Hidden: 1" : null);
        using WorkersEngine engine = Engine();
        long begun = Environment.TickCount64;
        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(engine, Server(through, answers.Answer)));
        Assert.Equal(HttpStatusCode.ProxyAuthenticationRequired, refused.StatusCode);
        Assert.InRange(Environment.TickCount64 - begun, 0, 5_000);
        Assert.Equal(["CONNECT origin.test:80 HTTP/1.1 | host: origin.test:80"], through.Heads.Select(head => ProxyCases.Text(head)));
        await answers.WipedAsync();
    }

    /// <summary>Credentials answer a 407 and nothing else: a proxy that refuses with another status is not told who asks, though its answer has a challenge.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AnswersNoOtherRefusal()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (_, _) => false, status: 403);
        var answers = new Answers(question => question.Status == 0 ? null : "Basic x");
        using WorkersEngine engine = Engine();
        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(engine, Server(through, answers.Answer)));
        Assert.Equal(HttpStatusCode.Forbidden, refused.StatusCode);
        Assert.Equal(0, Assert.Single(answers.Questions).Question.Status);
        Assert.Empty(answers.Given);
    }

    /// <summary>The dial's window runs while an answer is thought about: its requests fail when it is over, and the answer that comes later is taken by nobody and wiped.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesUpAtTheEndOfTheWindow()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (_, value) => value == "right");
        var late = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using WorkersEngine engine = Engine(change: options => options.ConnectTimeout = TimeSpan.FromMilliseconds(300));
        ProxyServer slow = Server(through, (question, _) => question.Status == 0 ? new((byte[]?)null) : new(late.Task));
        var refused = await Assert.ThrowsAsync<HttpRequestException>(() => SendAsync(engine, slow));
        Assert.Equal(HttpRequestError.ConnectionError, refused.HttpRequestError);
        Assert.Contains("timed out (ETIMEDOUT)", refused.Message, StringComparison.Ordinal);
        byte[] value = "right"u8.ToArray();
        late.SetResult(value);
        await ProxyCases.UntilAsync(() => value.All(octet => octet == 0), "the late value wiped");
        Assert.Equal("ok", await SendAsync(engine, Server(through, new Answers(_ => "right").Answer)));
    }

    /// <summary>A request that is cancelled while an answer is thought about ends at once; the answer finds nobody.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsARequestThatWaitsForAnAnswer()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (_, value) => value == "right");
        using var asked = new SemaphoreSlim(0);
        var late = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        using WorkersEngine engine = Engine();
        ProxyServer proxy = Server(through, (question, _) =>
        {
            if (question.Status == 0)
            {
                return new((byte[]?)null);
            }

            asked.Release();
            return new(late.Task);
        });
        using var cancel = new CancellationTokenSource();
        Task<string> sending = SendAsync(engine, proxy, cancel: cancel);
        Assert.True(await asked.WaitAsync(10_000, TestContext.Current.CancellationToken), "the question never came");
        long begun = Environment.TickCount64;
        await cancel.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
        Assert.InRange(Environment.TickCount64 - begun, 0, 2_000);
        late.SetResult("right"u8.ToArray());
        Assert.Equal("ok", await SendAsync(engine, Server(through, new Answers(_ => "right").Answer)));
    }

    /// <summary>Many dials at once, on several workers: each gets the answer to its own questions, and none another's.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepsDialsApart()
    {
        Platform.RequireLinuxX64();
        using var origin = new ScriptedUpstream(request => UpstreamReply.Ok(request.Header("Host")!));
        using ScriptedProxy through = Wants(origin.Port, (target, value) => value == $"for {target}");
        var asked = new ConcurrentQueue<TunnelQuestion>();
        using WorkersEngine engine = Engine(change: options => options.Workers = 4);
        ProxyServer proxy = Server(through, async (question, token) =>
        {
            asked.Enqueue(question);
            if (question.Status == 0)
            {
                return null;
            }

            await Task.Delay(Random.Shared.Next(20), token);
            return Encoding.ASCII.GetBytes($"for {question.Origin}");
        });
        string[] hosts = [.. Enumerable.Range(0, 40).Select(i => $"n{i % 10}.test")];
        Assert.Equal(hosts, await Task.WhenAll(hosts.Select(host => SendAsync(engine, proxy, host))));
        Assert.Equal(asked.Count, asked.Select(question => question.Number).Distinct().Count());
        TunnelQuestion[] first = [.. asked.Where(question => question.Status == 0)], second = [.. asked.Where(question => question.Status != 0)];
        Assert.Equal(first.Select(question => (question.Number, question.Origin)).Order(), second.Select(question => (question.Refused, question.Origin)).Order());
        through.AssertNoFailures();
    }

    /// <summary>
    /// An engine that is disposed lets the requests on their way finish for a few seconds, and so an answer still counts then. One that never comes is waited for no longer than that: the request fails, the credentials' token is cancelled, and what
    /// they say afterwards goes nowhere.
    /// </summary>
    /// <param name="answers">Whether the answer comes in time.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task AnswersUntilItsWorkersAreGone(bool answers)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using ScriptedProxy through = Wants(origin.Port, (_, value) => value == "right");
        using var asked = new SemaphoreSlim(0);
        var answer = new TaskCompletionSource<byte[]?>(TaskCreationOptions.RunContinuationsAsynchronously);
        CancellationToken given = default;
        WorkersEngine engine = Engine();
        Task<string> sending = SendAsync(engine, Server(through, (question, token) =>
        {
            if (question.Status == 0)
            {
                return new((byte[]?)null);
            }

            given = token;
            asked.Release();
            return new(answer.Task);
        }));
        Assert.True(await asked.WaitAsync(10_000, ct), "the question never came");
        Task disposing = Task.Run(engine.Dispose, ct);
        await Task.Delay(200, ct);
        Assert.False(disposing.IsCompleted || given.IsCancellationRequested);
        byte[] value = "right"u8.ToArray();
        if (answers)
        {
            answer.SetResult(value);
            Assert.Equal("ok", await sending);
            await disposing.WaitAsync(TimeSpan.FromSeconds(10), ct);
        }
        else
        {
            await disposing.WaitAsync(TimeSpan.FromSeconds(10), ct);
            await Assert.ThrowsAsync<HttpRequestException>(() => sending);
            answer.SetResult(value);
        }

        await ProxyCases.UntilAsync(() => given.IsCancellationRequested, "the credentials told that nobody waits");
        await ProxyCases.UntilAsync(() => value.All(octet => octet == 0), "the value wiped");
    }
}
