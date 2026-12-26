using System.Net;
using System.Runtime.CompilerServices;
using static HttpAsm.Tests.HttpClientConnectionsTests;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Requests that wait, for their program allows no more connections to a server over HTTP/1.1: they go in the order they came, one that is given up while it waits never goes, and whatever becomes of those that went - an answer read, left or broken, a content that
/// fails, a conversation of NTLM's, the handler's disposal - the next ones have their places. .NET's handler does the same in every case. That a limit is kept, and all of it used, is <see cref="HttpClientConnectionsTests"/>'; the count by itself <see cref="ConnectionLimitTests"/>'.
/// </summary>
[Collection(nameof(OneWorkerCollection))]
public sealed class HttpClientLimitTests
{
    /// <summary>NTLM's messages are .NET's own here, whichever class makes the first.</summary>
    static HttpClientLimitTests() => HttpClientNegotiateTests.UseManagedNtlm();

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>Who sends, and the limit: below the number of workers, no multiple of it, and above.</summary>
    /// <returns>They.</returns>
    public static TheoryData<Sender, int> Cases() => new()
    {
        { Sender.DotNet, 1 },
        { Sender.DotNet, 6 },
        { Sender.OneWorker, 1 },
        { Sender.OneWorker, 6 },
        { Sender.FourWorkers, 1 },
        { Sender.FourWorkers, 3 },
        { Sender.FourWorkers, 6 },
        { Sender.TwentyWorkers, 6 },
        { Sender.TwentyWorkers, 24 },
    };

    /// <summary>Each scheme that proves who a connection is, over some of those.</summary>
    /// <returns>They.</returns>
    public static TheoryData<string, Sender, int> Conversations()
    {
        var cases = new TheoryData<string, Sender, int>();
        foreach (string scheme in new[] { "NTLM", "Negotiate" })
        {
            foreach (Sender sender in new[] { Sender.DotNet, Sender.OneWorker, Sender.FourWorkers, Sender.TwentyWorkers })
            {
                cases.Add(scheme, sender, 1);
                cases.Add(scheme, sender, 6);
            }
        }

        return cases;
    }

    /// <summary>A program with a limit, and a server that holds what the test tells it to.</summary>
    private sealed class Place : IDisposable
    {
        /// <summary>The limit.</summary>
        private readonly int _limit;

        /// <summary>A pass for each held request that may go.</summary>
        private readonly SemaphoreSlim _go = new(0);

        /// <summary>The held requests that came.</summary>
        private int _held;

        /// <summary>The requests that came past those.</summary>
        private int _more;

        /// <summary>Starts it.</summary>
        /// <param name="sender">Who sends.</param>
        /// <param name="limit">The limit.</param>
        /// <param name="script">The server's answers but to "/held" and "/more"; null: each target's own name.</param>
        /// <param name="settings">More settings.</param>
        internal Place(Sender sender, int limit, Func<UpstreamRequest, UpstreamReply>? script = null, Action<SocketsHttpHandler>? settings = null)
        {
            _limit = limit;
            Origin = new ScriptedUpstream(request =>
            {
                switch (request.Target)
                {
                    case "/held":
                        Interlocked.Increment(ref _held);
                        return UpstreamReply.Ok(_go.Wait(30_000) ? "let go" : "forgotten");
                    case "/more":
                        Interlocked.Increment(ref _more);
                        return UpstreamReply.Ok("/more");
                    default:
                        return script?.Invoke(request) ?? UpstreamReply.Ok(request.Target);
                }
            });
            Handler = SideBySide.Handler(sender == Sender.DotNet ? SideBySideHandler.DotNet : SideBySideHandler.Workers, handler =>
            {
                (handler.UseProxy, handler.MaxConnectionsPerServer) = (false, limit);
                settings?.Invoke(handler);
            }, options => options.Workers = WorkersOf(sender));
            Client = new HttpClient(Handler, disposeHandler: false) { BaseAddress = new Uri($"http://127.0.0.1:{Origin.Port}") };
        }

        /// <summary>The server.</summary>
        internal ScriptedUpstream Origin { get; }

        /// <summary>The handler, apart from its client, whose own disposal gives every request up.</summary>
        internal HttpMessageHandler Handler { get; }

        /// <summary>The program's client.</summary>
        internal HttpClient Client { get; }

        /// <summary>What the server was asked for in this order, but for what was held.</summary>
        internal string[] Asked => [.. Origin.Requests.Select(request => request.Target).Where(target => target != "/held")];

        /// <inheritdoc/>
        public void Dispose()
        {
            Client.Dispose();
            Handler.Dispose();
            _go.Release(1_000);
            Origin.Dispose();
        }

        /// <summary>Takes every connection that the program may have.</summary>
        /// <returns>Their requests: each ends when it is let go (<see cref="LetGo"/>).</returns>
        internal async Task<Task<string>[]> HoldAsync()
        {
            int before = Volatile.Read(ref _held);
            Task<string>[] held = [.. Enumerable.Range(0, _limit).Select(_ => Client.GetStringAsync("/held", Ends))];
            await HasAsync(before + _limit);
            return held;
        }

        /// <summary>Waits until the server has so many requests to hold, those among them that it let go.</summary>
        /// <param name="count">How many.</param>
        /// <returns>The wait.</returns>
        internal Task HasAsync(int count) => ProxyCases.UntilAsync(() => Volatile.Read(ref _held) == count, $"{count} requests that the server holds");

        /// <summary>Lets held requests have their answers.</summary>
        /// <param name="count">How many, or none.</param>
        internal void LetGo(int count)
        {
            if (count != 0)
            {
                _go.Release(count);
            }
        }

        /// <summary>Whatever came before: as many requests as the program allows are there at once, so none of their places was lost, and one more waits, so none came too many.</summary>
        /// <returns>The look.</returns>
        internal async Task HasEveryPlaceAsync()
        {
            // The server may hold one still whose program is gone: until that one has taken its pass, the next one held could go by it.
            await ProxyCases.UntilAsync(() => _go.CurrentCount == 0, "nobody left whom the server was told to let go");
            int before = Volatile.Read(ref _more);
            Task<string>[] held = await HoldAsync();
            Task<string> more = Client.GetStringAsync("/more", Ends);
            await Task.Delay(100, Ends);
            Assert.Equal(before, Volatile.Read(ref _more));
            LetGo(_limit);
            Assert.All(await Task.WhenAll(held), answer => Assert.Equal("let go", answer));
            Assert.Equal("/more", await more);
        }

        /// <summary>Behind the last answer the handler is disposed, and its engine ends: no request that is over holds it still, whoever sent it, nor a connection that waited for one. (Of .NET's handler nobody can tell.)</summary>
        internal void IsOver()
        {
            Handler.Dispose();
            HttpClientDisposeTests.Until(() => HttpClientDisposeTests.HasEnded(Handler), "the engine did not end behind its last request");
        }
    }

    /// <summary>A content of unknown length, in three parts that go out as they are written. It may break, with an exception that neither handler puts into one of its own.</summary>
    /// <param name="breaks">Behind how many parts; 0 is before anything of it was sent. Without a number it does not.</param>
    private sealed class InThree(int breaks = -1) : HttpContent
    {
        /// <summary>Whether anybody asked for it.</summary>
        internal bool Began { get; private set; }

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            Began = true;
            for (int i = 0; i < 3; i++)
            {
                if (i == breaks)
                {
                    throw new NotSupportedException("the content broke");
                }

                await stream.WriteAsync("part"u8.ToArray());
                await stream.FlushAsync();
            }
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A request that nobody can send: a field's value has a letter that no field takes, which is found when its head is written.</summary>
    /// <returns>It.</returns>
    private static HttpRequestMessage Unsendable()
    {
        var request = new HttpRequestMessage(HttpMethod.Get, "/unsendable");
        Assert.True(request.Headers.TryAddWithoutValidation("X-Name", "\u00e9"));
        return request;
    }

    /// <summary>
    /// Twelve requests wait, every other one with a content, and four of them are given up: those end at once and by their own token, though every connection is taken, and the server never hears of them. The first connection that comes free takes the others, in the order they came.
    /// </summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task SendsThoseThatWaitInTheOrderTheyCame(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        using var place = new Place(sender, limit);
        Task<string>[] held = await place.HoldAsync();
        using var gone = new CancellationTokenSource();
        int[] given = [0, 3, 7, 11], others = [1, 2, 4, 5, 6, 8, 9, 10];
        async Task<string> AskAsync(int i, CancellationToken token)
        {
            using HttpResponseMessage response = i % 2 == 0 ? await place.Client.GetAsync($"/{i}", token) : await place.Client.PostAsync($"/{i}", new StringContent("some"), token);
            return await response.Content.ReadAsStringAsync(token);
        }

        Task<string>[] waiting = [.. Enumerable.Range(0, 12).Select(i => AskAsync(i, given.Contains(i) ? gone.Token : Ends))];
        await Task.Delay(100, Ends);
        Assert.Empty(place.Asked);
        gone.Cancel();
        foreach (int i in given)
        {
            OperationCanceledException e = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting[i].WaitAsync(TimeSpan.FromSeconds(5), Ends));
            Assert.Equal(gone.Token, e.CancellationToken);
        }

        place.LetGo(1);
        foreach (int i in others)
        {
            Assert.Equal($"/{i}", await waiting[i]);
        }

        Assert.Equal(others.Select(i => $"/{i}"), place.Asked);
        place.LetGo(limit - 1);
        await Task.WhenAll(held);
        await place.HasEveryPlaceAsync();
        Assert.Equal(limit, place.Origin.Connections);
    }

    /// <summary>One that waited and went is cancelled as any other: it ends at once and by its own token, though its server still thinks, and its place is the next one's.</summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task EndsOneThatWaitedAndWent(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        using var place = new Place(sender, limit);
        Task<string>[] held = await place.HoldAsync();
        using var gone = new CancellationTokenSource();
        Task<string> waits = place.Client.GetStringAsync("/held", gone.Token), next = place.Client.GetStringAsync("/next", Ends);
        place.LetGo(1);
        await place.HasAsync(limit + 1);
        Assert.Empty(place.Asked);
        gone.Cancel();
        OperationCanceledException e = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waits.WaitAsync(TimeSpan.FromSeconds(5), Ends));
        Assert.Equal(gone.Token, e.CancellationToken);
        Assert.Equal("/next", await next);
        place.LetGo(limit);                                             // (the server's thread for the one that is gone among them)
        await Task.WhenAll(held);
        await place.HasEveryPlaceAsync();
        place.IsOver();
    }

    /// <summary>
    /// A request whose head cannot be written fails when its turn comes, and the one behind it goes; and one that need not wait takes nothing along either, however often it is tried.
    /// </summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task PassesOnThePlaceOfOneThatCannotGo(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        using var place = new Place(sender, limit);
        Task<string>[] held = await place.HoldAsync();
        Task<string> first = place.Client.GetStringAsync("/first", Ends);
        Task<HttpResponseMessage>[] cannot = [.. Enumerable.Range(0, 3).Select(_ => place.Client.SendAsync(Unsendable(), Ends))];
        Task<string> second = place.Client.GetStringAsync("/second", Ends);
        place.LetGo(1);
        Assert.Equal(("/first", "/second"), (await first, await second));
        foreach (Task<HttpResponseMessage> one in cannot)
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => one);
        }

        place.LetGo(limit - 1);
        await Task.WhenAll(held);
        for (int i = 0; i <= limit; i++)
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => place.Client.SendAsync(Unsendable(), Ends));
        }

        await place.HasEveryPlaceAsync();
        Assert.Equal(["/first", "/second", "/more"], place.Asked);
    }

    /// <summary>
    /// Contents that stream wait as other requests do: nobody asks a content for its octets before there is a connection for them, so one that is given up meanwhile was never begun, and can be sent again. One that breaks leaves its place to the next.
    /// </summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task HasContentsWaitForTheirPlace(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        using var place = new Place(sender, limit, request => UpstreamReply.Ok($"{request.Body.Length}"));
        async Task<string> PutAsync(HttpContent content, CancellationToken token)
        {
            using HttpResponseMessage response = await place.Client.PutAsync("/content", content, token);
            return await response.Content.ReadAsStringAsync(token);
        }

        Task<string>[] held = await place.HoldAsync();
        using var gone = new CancellationTokenSource();
        InThree given = new(), waits = new();
        Task<string> first = PutAsync(given, gone.Token), broken = PutAsync(new InThree(breaks: 1), Ends), last = PutAsync(waits, Ends);
        await Task.Delay(100, Ends);
        gone.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(TimeSpan.FromSeconds(5), Ends));
        Assert.Equal((false, false), (given.Began, waits.Began));
        place.LetGo(1);
        Assert.Equal("the content broke", (await Assert.ThrowsAsync<NotSupportedException>(() => broken)).Message);
        Assert.Equal("12", await last);
        Assert.Equal("12", await PutAsync(given, Ends));
        place.LetGo(limit - 1);
        await Task.WhenAll(held);
        for (int i = 0; i <= 2 * limit; i++)
        {
            await Assert.ThrowsAsync<NotSupportedException>(() => PutAsync(new InThree(breaks: i % 2), Ends));
        }

        Assert.All(await Task.WhenAll(Enumerable.Range(0, (3 * limit) + 2).Select(_ => PutAsync(new InThree(), Ends))), length => Assert.Equal("12", length));
        await place.HasEveryPlaceAsync();
    }

    /// <summary>A handler that is disposed while requests wait answers them all the same: they were sent before, and .NET's handler leaves none of them either. A later one hears that it is too late.</summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task AnswersThoseThatWaitThoughItIsDisposed(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        using var place = new Place(sender, limit);
        Task<string>[] held = await place.HoldAsync();
        Task<string>[] waiting = [.. Enumerable.Range(0, (2 * limit) + 3).Select(i => place.Client.GetStringAsync($"/{i}", Ends))];
        place.Handler.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => place.Client.GetStringAsync("/late", Ends));
        Assert.Empty(place.Asked);
        place.LetGo(limit);
        Assert.All(await Task.WhenAll(held), answer => Assert.Equal("let go", answer));
        for (int i = 0; i < waiting.Length; i++)
        {
            Assert.Equal($"/{i}", await waiting[i]);
        }

        place.IsOver();
    }

    /// <summary>
    /// Whatever becomes of a request, its place is the next one's: answers read whole, in parts, left unread or cancelled at any moment, redirects, servers that close or hang up, contents that stream or break, heads that nobody can write, in crowds of four times the limit.
    /// Behind them all there are as many places as before.
    /// </summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    [Trait("Heap", "checked")]                                              // again under glibc's checked allocator (run_heap)
    public async Task LosesNoPlaceWhateverBecomesOfARequest(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        string large = new('x', 200_000);
        using var place = new Place(sender, limit, request => request.Target switch
        {
            "/large" => UpstreamReply.Ok(large),
            "/later" => UpstreamReply.Ok("later", delayMs: 2),
            "/moved" => UpstreamReply.Raw("HTTP/1.1 302 Found\r\nLocation: /there\r\nContent-Length: 4\r\n\r\nthis"),
            "/closes" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 4\r\n\r\nlast", close: true),
            "/breaks" => UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nnot so many", close: true),
            "/content" => UpstreamReply.Ok($"{request.Body.Length}"),
            _ => UpstreamReply.Ok(request.Target),
        });
        async Task<string> PutAsync(HttpContent content)
        {
            using HttpResponseMessage response = await place.Client.PutAsync("/content", content, Ends);
            return await response.Content.ReadAsStringAsync(Ends);
        }

        async Task AskAsync(Random random)
        {
            switch (random.Next(11))
            {
                case 0:
                    Assert.Equal("/there", await place.Client.GetStringAsync("/moved", Ends));
                    break;
                case 1:
                    Assert.Equal(large, await place.Client.GetStringAsync("/large", Ends));
                    break;
                case 2:
                case 3:
                    using (HttpResponseMessage response = await place.Client.GetAsync("/large", HttpCompletionOption.ResponseHeadersRead, Ends))
                    {
                        if (random.Next(2) == 0)
                        {
                            await (await response.Content.ReadAsStreamAsync(Ends)).ReadExactlyAsync(new byte[1_000], Ends);
                        }
                    }

                    break;
                case 4:
                case 5:
                    using (var gone = new CancellationTokenSource())
                    {
                        Task<string> asked = place.Client.GetStringAsync(random.Next(2) == 0 ? "/later" : "/large", gone.Token);
                        gone.CancelAfter(random.Next(5));
                        await Record.ExceptionAsync(() => asked);
                        Assert.True(asked.IsCompletedSuccessfully || asked.IsCanceled, $"neither answered nor cancelled: {asked.Exception}");
                    }

                    break;
                case 6:
                    Assert.Equal("last", await place.Client.GetStringAsync("/closes", Ends));
                    break;
                case 7:
                    await Assert.ThrowsAnyAsync<Exception>(() => place.Client.GetStringAsync("/breaks", Ends));
                    break;
                case 8:
                    Assert.Equal("12", await PutAsync(new InThree()));
                    break;
                case 9:
                    await Assert.ThrowsAsync<NotSupportedException>(() => PutAsync(new InThree(breaks: random.Next(3))));
                    break;
                default:
                    await Assert.ThrowsAsync<HttpRequestException>(() => place.Client.SendAsync(Unsendable(), Ends));
                    break;
            }
        }

        await Task.WhenAll(Enumerable.Range(0, 4 * limit).Select(seed => Task.Run(async () =>
        {
            var random = new Random(seed);
            for (int i = 0; i < 12; i++)
            {
                await AskAsync(random);
            }
        }, Ends)));
        await place.HasEveryPlaceAsync();
        place.IsOver();
    }

    /// <summary>
    /// Answers that a program dropped, neither read nor disposed, have their places until the garbage collector comes by, and no longer: the next requests go then, over either handler. (.NET's own test of it, GetAsync_DontDisposeResponse_EventuallyUnblocksWaiters, has answers that
    /// came whole; these are on their way still, and so are their connections.)
    /// </summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task HasThePlacesOfAnswersThatNobodyHolds(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        string large = new('x', 8_000_000);                             // (more than the sockets take between them, so the server is at it until somebody reads)
        using var place = new Place(sender, limit, _ => UpstreamReply.Ok(large));
        await DropAsync(place.Client, limit);
        Task<Task<string>[]> holds = place.HoldAsync();
        await ProxyCases.UntilAsync(() =>
        {
            GC.Collect();
            return holds.IsCompleted;
        }, "a place for each of the next requests");
        place.LetGo(limit);
        Assert.All(await Task.WhenAll(await holds), answer => Assert.Equal("let go", answer));
        await place.HasEveryPlaceAsync();
        place.IsOver();
    }

    /// <summary>Asks for answers that are too long to come whole, and lets them go once their heads came. Apart, so that nothing of them is reachable from the test.</summary>
    /// <param name="client">The client.</param>
    /// <param name="count">How many.</param>
    /// <returns>When every head has come.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task DropAsync(HttpClient client, int count)
    {
        HttpResponseMessage[] answers = await Task.WhenAll(Enumerable.Range(0, count).Select(_ => client.GetAsync("/large", HttpCompletionOption.ResponseHeadersRead, Ends)));
        Assert.All(answers, answer => Assert.Equal(HttpStatusCode.OK, answer.StatusCode));
    }

    /// <summary>
    /// A conversation of NTLM's or Negotiate's takes three requests over one connection, and between two of them the connection waits. Its next message goes over it at once, whoever else waits for a place: else as many conversations as the limit allows would wait for each other
    /// for ever. Six times as many requests as may be there at once all come in, every other one with a content that streams.
    /// </summary>
    /// <param name="scheme">Which.</param>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Conversations))]
    public async Task HasNoConversationWaitForAnother(string scheme, Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        var guard = new NtlmGuard(scheme);
        using var place = new Place(sender, limit, guard.Answer, handler => handler.Credentials = new NetworkCredential("rightusername", "rightpassword", "rightdomain"));
        async Task<string> PutAsync(int i)
        {
            using HttpResponseMessage response = await place.Client.PutAsync($"/{i}", new InThree(), Ends);
            return await response.Content.ReadAsStringAsync(Ends);
        }

        for (int round = 0; round < 3; round++)
        {
            string[] answers = await Task.WhenAll(Enumerable.Range(0, 6 * limit).Select(i => i % 2 == 0 ? place.Client.GetStringAsync($"/{i}", Ends) : PutAsync(i))).WaitAsync(TimeSpan.FromSeconds(30), Ends);
            Assert.All(answers, answer => Assert.Equal("in", answer));
        }

        Assert.Empty(guard.Violations);
        Assert.InRange(place.Origin.Connections, 1, limit);
        place.IsOver();
    }

    /// <summary>
    /// With Negotiate the server's last word may come with the answer itself, which the program reads for as long as it likes. Its connection waits for no message any more, and is taken all the same: the next request waits for an answer's end, and goes over that one's
    /// connection.
    /// </summary>
    /// <param name="sender">Who sends.</param>
    /// <param name="limit">The limit.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Cases))]
    public async Task CountsAnAnswerThatLastsBehindAConversation(Sender sender, int limit)
    {
        Platform.RequireLinuxX64();
        string large = new('x', 8_000_000);                             // (more than the sockets take between them, so the server is at it until somebody reads)
        var guard = new NtlmGuard("Negotiate");
        using var place = new Place(sender, limit, request =>
        {
            string answer = System.Text.Encoding.Latin1.GetString(guard.Answer(request).Bytes!);
            return UpstreamReply.Raw(request.Target == "/large" ? answer.Replace("Content-Length: 2\r\n\r\nin", $"Content-Length: {large.Length}\r\n\r\n{large}", StringComparison.Ordinal) : answer);
        }, handler => handler.Credentials = new NetworkCredential("rightusername", "rightpassword", "rightdomain"));
        HttpResponseMessage[] answers = await Task.WhenAll(Enumerable.Range(0, limit).Select(_ => place.Client.GetAsync("/large", HttpCompletionOption.ResponseHeadersRead, Ends)));
        Assert.All(answers, answer => Assert.Equal(HttpStatusCode.OK, answer.StatusCode));
        Task<string>[] more = [.. Enumerable.Range(0, 2).Select(_ => place.Client.GetStringAsync("/open", Ends))];
        await Task.Delay(100, Ends);
        Assert.DoesNotContain("/open", place.Asked);
        foreach (HttpResponseMessage answer in answers)
        {
            Assert.Equal(large.Length, (await answer.Content.ReadAsStringAsync(Ends)).Length);
            answer.Dispose();
        }

        Assert.All(await Task.WhenAll(more), answer => Assert.Equal("in", answer));
        Assert.Empty(guard.Violations);
        Assert.Equal(limit, place.Origin.Connections);
        place.IsOver();
    }
}
