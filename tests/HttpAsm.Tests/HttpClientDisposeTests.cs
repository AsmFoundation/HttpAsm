using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using HttpAsm.Net.Http.Stages;

namespace HttpAsm.Tests;

/// <summary>What carries the requests of a case of <see cref="HttpClientDisposeTests"/>: whose handler, and in which version of HTTP.</summary>
public enum DisposedCarrier
{
    /// <summary>.NET's handler, over HTTP/1.1.</summary>
    DotNetHttp1,

    /// <summary>The same over HTTP/2.</summary>
    DotNetHttp2,

    /// <summary>Ours over the workers, HTTP/1.1.</summary>
    WorkersHttp1,

    /// <summary>The same over HTTP/2.</summary>
    WorkersHttp2,

    /// <summary>The same over HTTP/3. (.NET's needs msquic for that, which few machines have.)</summary>
    WorkersHttp3,

    /// <summary>Ours over the blocking client.</summary>
    Blocking,
}

/// <summary>
/// (M5's client, C5) A handler that is disposed while requests are under way, beside .NET's own: the disposal returns at once, a new request is refused, and whatever was begun goes on to its end as if nothing had happened, however long that takes -
/// a send that waits for its answer, an answer that is read, an upload, both at once, and what one sending still leads to: a challenge answered, a redirect followed, a request sent once more. What idles closes at once, and each connection in use
/// behind its last request.
/// </summary>
/// <remarks>IHttpClientFactory is why it matters: it disposes a handler when the last <see cref="HttpClient"/> over it is garbage, and a program that kept the answer's stream alone reads on.</remarks>
[Collection(nameof(OneWorkerCollection))]
public sealed class HttpClientDisposeTests
{
    /// <summary>What a disposal may take, ms. It waits for nothing; until 2026-12-25 it took five seconds with a request under way. (A machine that runs many tests at once may keep a thread waiting for a while.)</summary>
    internal const int AtOnce = 1_500;

    /// <summary>NTLM's messages here are .NET's own, wherever these tests run first.</summary>
    static HttpClientDisposeTests() => HttpClientNegotiateTests.UseManagedNtlm();

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>All six carriers.</summary>
    public static TheoryData<DisposedCarrier> Every => [.. Enum.GetValues<DisposedCarrier>()];

    /// <summary>Those whose answers are read while they come: the blocking client reads each whole.</summary>
    public static TheoryData<DisposedCarrier> Streaming => [.. Enum.GetValues<DisposedCarrier>().Where(carrier => carrier != DisposedCarrier.Blocking)];

    /// <summary>
    /// Those that go on with whatever one sending leads to. .NET's handler does so over HTTP/1.1 for sure; over HTTP/2 a pool of its own that was disposed gives the connection it makes then to the request that waits for it, and shuts it down in the same moment
    /// (HttpConnectionPool.ReturnHttp2Connection), so that the request finds it closed, four times in a row as a rule, and fails: "The server shut down the connection". Nothing says that this is meant, and ours goes on over every version.
    /// </summary>
    public static TheoryData<DisposedCarrier> Leading => [.. Enum.GetValues<DisposedCarrier>().Where(carrier => carrier != DisposedCarrier.DotNetHttp2)];

    /// <summary>A signal that a test gives.</summary>
    /// <returns>It, not given yet.</returns>
    private static TaskCompletionSource Signal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Waits for something that comes soon.</summary>
    /// <param name="condition">It.</param>
    /// <param name="what">What it means that it did not come.</param>
    internal static void Until(Func<bool> condition, string what) => Assert.True(SpinWait.SpinUntil(condition, 20_000), what);

    /// <summary>Whether a handler's engine has ended.</summary>
    /// <param name="handler">The handler.</param>
    /// <returns>True when it has, or never began; and for .NET's handler, of which nobody can tell.</returns>
    internal static bool HasEnded(HttpMessageHandler handler)
    {
        if (handler is not HttpAsmHandler { Engine: { } engine } || !engine.Pools.TryHold())
        {
            return true;
        }

        engine.Pools.LetGo();
        return false;
    }

    /// <summary>A handler, and a server that follows a script.</summary>
    internal sealed class Run : IDisposable
    {
        /// <summary>The servers' certificates, for HTTP/3.</summary>
        private readonly TlsTestPki? pki;

        /// <summary>The servers.</summary>
        private readonly List<IDisposable> servers = [];

        /// <summary>The version of the requests.</summary>
        private readonly Version version;

        /// <summary>Makes the handler and its first server.</summary>
        /// <param name="carrier">What carries the requests.</param>
        /// <param name="plan">What the server does with each.</param>
        /// <param name="mayBegin">Whether an answer may begin now; null: always.</param>
        /// <param name="settings">The handler's settings; null: .NET's defaults.</param>
        /// <param name="ours">What only ours has.</param>
        public Run(DisposedCarrier carrier, Func<StreamRequest, StreamPlan> plan, Func<StreamRequest, bool>? mayBegin = null, Action<SocketsHttpHandler>? settings = null, Action<HttpAsmClientOptions>? ours = null)
        {
            version = carrier switch
            {
                DisposedCarrier.DotNetHttp2 or DisposedCarrier.WorkersHttp2 => HttpVersion.Version20,
                DisposedCarrier.WorkersHttp3 => HttpVersion.Version30,
                _ => HttpVersion.Version11,
            };
            pki = version.Major == 3 ? new TlsTestPki() : null;
            Handler = SideBySide.Handler(carrier switch
            {
                DisposedCarrier.DotNetHttp1 or DisposedCarrier.DotNetHttp2 => SideBySideHandler.DotNet,
                DisposedCarrier.Blocking => SideBySideHandler.Blocking,
                _ => SideBySideHandler.Workers,
            }, settings, ours, pki?.Root);
            Client = new HttpClient(Handler, disposeHandler: false)
            {
                DefaultRequestVersion = version,
                DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
                Timeout = TimeSpan.FromSeconds(40),
            };
            (Script, Uri at) = Serve(plan, mayBegin);
            Client.BaseAddress = at;
        }

        /// <summary>The handler.</summary>
        public HttpMessageHandler Handler { get; }

        /// <summary>A client over it, which leaves it to the test.</summary>
        public HttpClient Client { get; }

        /// <summary>What the first server was asked, and what became of it.</summary>
        public StreamScript Script { get; }

        /// <summary>Starts another server of the same version.</summary>
        /// <param name="plan">What it does with each request.</param>
        /// <param name="mayBegin">Whether an answer may begin now; null: always.</param>
        /// <returns>What it was asked, and its address.</returns>
        public (StreamScript Script, Uri At) Serve(Func<StreamRequest, StreamPlan> plan, Func<StreamRequest, bool>? mayBegin = null)
        {
            var script = new StreamScript(1, new StreamSettings(), plan, mayBegin);
            if (version.Major == 1)
            {
                var http1 = new ScriptedHttp1Origin(script);
                servers.Add(http1);
                return (script, new Uri($"http://127.0.0.1:{http1.Port}/"));
            }

            var origin = new ScriptedStreamOrigin(script, pki is null ? null : HttpClientHttp3Tests.CredentialOf(pki));
            servers.Add(origin);
            return (script, new Uri(pki is null ? $"http://127.0.0.1:{origin.Port}/" : $"https://localhost:{origin.Port}/"));
        }

        /// <summary>Waits until the first server has so many requests.</summary>
        /// <param name="count">How many.</param>
        /// <returns>They.</returns>
        public List<StreamRequest> Asked(int count)
        {
            Until(() => Script.Requests().Count >= count, $"the server has no request {count}");
            return Script.Requests();
        }

        /// <summary>Disposes the handler: at once, and from then on it takes no new request.</summary>
        /// <returns>The test.</returns>
        public async Task DisposeHandlerAsync()
        {
            var clock = Stopwatch.StartNew();
            Handler.Dispose();
            Assert.True(clock.ElapsedMilliseconds < AtOnce, $"the disposal took {clock.ElapsedMilliseconds} ms");
            await Assert.ThrowsAsync<ObjectDisposedException>(() => Client.GetAsync("/refused", Ends));
        }

        /// <summary>Whether an engine of ours has ended.</summary>
        /// <returns>As <see cref="HttpClientDisposeTests.HasEnded"/>.</returns>
        public bool HasEnded() => HttpClientDisposeTests.HasEnded(Handler);

        /// <summary>Whether the handler is .NET's.</summary>
        public bool IsDotNets => Handler is SocketsHttpHandler;

        /// <summary>Everything that was under way is over: each connection that the first server had is closed, though it might have carried more, and our engine has ended.</summary>
        /// <param name="connections">How many the server had. Footgun: a place that .NET's handler reaches first behind its disposal has a pool of its own there, which nobody disposes, and its connection idles on.</param>
        public void IsOver(int connections)
        {
            for (int number = 1; number <= connections; number++)
            {
                int connection = number;
                Until(() => Script.IsOver(connection), $"connection {connection} of a handler that was disposed is open behind its last request");
            }

            Until(HasEnded, "the engine did not end behind its last request");
            foreach (IDisposable server in servers)
            {
                (server as ScriptedHttp1Origin)?.AssertNoFailures();
                (server as ScriptedStreamOrigin)?.AssertNoFailures();
            }
        }

        /// <inheritdoc/>
        public void Dispose()
        {
            Client.Dispose();
            Handler.Dispose();
            foreach (IDisposable server in servers)
            {
                server.Dispose();
            }

            pki?.Dispose();
        }
    }

    // ------------------------------------------------------------------------------------------------- what is under way

    /// <summary>A send that waits for its answer's head gets it.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Every))]
    public async Task FinishesASendThatWaitsForItsAnswer(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, _ => new StreamPlan(200) { Content = "late"u8.ToArray() }, _ => goOn.Task.IsCompleted);
        Task<HttpResponseMessage> sending = run.Client.GetAsync("/", Ends);
        run.Asked(1);
        await run.DisposeHandlerAsync();
        Assert.False(run.HasEnded() && run.Handler is HttpAsmHandler, "the engine ended under a request");
        await Task.Delay(100, Ends);
        Assert.False(sending.IsCompleted);
        goOn.SetResult();
        using HttpResponseMessage response = await sending;
        Assert.Equal("late", await response.Content.ReadAsStringAsync(Ends));
        run.IsOver(1);
        Assert.Single(run.Script.Requests());
    }

    /// <summary>An answer whose head the program has is read to its end, in whichever way: the rest comes long after the disposal, and nobody holds the client any more.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Streaming))]
    public async Task ReadsAnAnswerToItsEnd(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(300_000);
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, _ => new StreamPlan(200) { Content = content, End = StreamEnd.Paused, At = 1_000, Until = goOn.Task, Trailers = [("x-end", "yes")] });
        HttpResponseMessage[] responses = await Task.WhenAll(Enumerable.Range(0, 5).Select(i => run.Client.GetAsync($"/{i}", HttpCompletionOption.ResponseHeadersRead, Ends)));

        // One is read already, by its stream; one waits in a read, one in a copy; one is asked for whole, before and one behind the disposal.
        Stream begun = await responses[0].Content.ReadAsStreamAsync(Ends);
        byte[] first = new byte[1_000];
        await begun.ReadExactlyAsync(first, Ends);
        Stream waiting = await responses[1].Content.ReadAsStreamAsync(Ends);
        await waiting.ReadExactlyAsync(new byte[1_000], Ends);
        byte[] some = new byte[64];
        Task<int> read = waiting.ReadAsync(some, Ends).AsTask();
        using var copied = new MemoryStream();
        Task copy = responses[2].Content.CopyToAsync(copied, Ends);
        Task<byte[]> whole = responses[3].Content.ReadAsByteArrayAsync(Ends);
        await Task.Delay(50, Ends);
        await run.DisposeHandlerAsync();
        await Task.Delay(100, Ends);
        Assert.False(read.IsCompleted || copy.IsCompleted || whole.IsCompleted, "a read ended before the server went on");
        goOn.SetResult();

        using var rest = new MemoryStream();
        await begun.CopyToAsync(rest, Ends);
        Assert.Equal(content, (byte[])[.. first, .. rest.ToArray()]);
        int n = await read;
        Assert.True(n > 0);
        using var last = new MemoryStream();
        await waiting.CopyToAsync(last, Ends);
        Assert.Equal(content[1_000..], (byte[])[.. some[..n], .. last.ToArray()]);
        await copy;
        Assert.Equal(content, copied.ToArray());
        Assert.Equal(content, await whole);
        Assert.Equal(content, await responses[4].Content.ReadAsByteArrayAsync(Ends));
        Assert.All(responses, response => Assert.Equal("yes", Assert.Single(response.TrailingHeaders.GetValues("x-end"))));
        run.IsOver(carrier is DisposedCarrier.DotNetHttp1 or DisposedCarrier.WorkersHttp1 ? 5 : 1);
    }

    /// <summary>A large answer that is read slowly: 8 MiB, which no window and no socket takes whole, most of them behind the disposal.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Streaming))]
    public async Task ReadsALargeAnswerSlowly(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        byte[] content = UpstreamH2Tests.Pattern(8 << 20);
        using var run = new Run(carrier, _ => new StreamPlan(200) { Content = content });
        using HttpResponseMessage response = await run.Client.GetAsync("/", HttpCompletionOption.ResponseHeadersRead, Ends);
        await run.DisposeHandlerAsync();
        using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[100_000];
        int total = 0;
        for (int i = 0; ; i++)
        {
            int n = await stream.ReadAsync(buffer, Ends);
            if (n == 0)
            {
                break;
            }

            hash.AppendData(buffer, 0, n);
            total += n;
            if (i % 8 == 0)
            {
                await Task.Delay(5, Ends);
            }
        }

        Assert.Equal((content.Length, Convert.ToHexString(SHA256.HashData(content))), (total, Convert.ToHexString(hash.GetHashAndReset())));
        run.IsOver(1);
    }

    /// <summary>A content of the program's own, which writes a part, tells of it, and writes the rest once it may.</summary>
    /// <param name="first">What it writes first.</param>
    /// <param name="until">When it goes on.</param>
    /// <param name="rest">What it writes then.</param>
    /// <param name="known">Whether it says how long it is.</param>
    /// <param name="meanwhile">What it does itself between the two; null: nothing.</param>
    internal sealed class InTwoParts(byte[] first, Task until, byte[] rest, bool known, Action? meanwhile = null) : HttpContent
    {
        /// <summary>Over once the first part is written.</summary>
        public TaskCompletionSource Begun { get; } = Signal();

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(first);
            await stream.FlushAsync();
            meanwhile?.Invoke();
            Begun.TrySetResult();
            await until;
            await stream.WriteAsync(rest);
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = first.Length + rest.Length;
            return known;
        }
    }

    /// <summary>An upload whose content is half written goes on to its end, and has its answer.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Every))]
    public async Task FinishesAnUpload(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        byte[] first = UpstreamH2Tests.Pattern(70_000), rest = UpstreamH2Tests.Pattern(400_000);
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, request => new StreamPlan(200) { Content = "taken"u8.ToArray() });
        InTwoParts[] contents = [new(first, goOn.Task, rest, known: true), new(first, goOn.Task, rest, known: false)];
        Task<HttpResponseMessage>[] sending = [.. contents.Select((content, i) => run.Client.PostAsync($"/{i}", content, Ends))];
        await Task.WhenAll(contents.Select(content => content.Begun.Task));
        await run.DisposeHandlerAsync();
        await Task.Delay(100, Ends);
        goOn.SetResult();
        foreach (Task<HttpResponseMessage> one in sending)
        {
            using HttpResponseMessage response = await one;
            Assert.Equal("taken", await response.Content.ReadAsStringAsync(Ends));
        }

        List<StreamRequest> requests = run.Script.Requests();
        Assert.Equal(["/0", "/1"], requests.Select(request => request.Target).Order(StringComparer.Ordinal));
        Assert.All(requests, request => Assert.Equal(Convert.ToHexString(SHA256.HashData([.. first, .. rest])), Convert.ToHexString(SHA256.HashData([.. request.Content]))));
        run.IsOver(carrier is DisposedCarrier.DotNetHttp1 or DisposedCarrier.WorkersHttp1 or DisposedCarrier.Blocking ? 2 : 1);
    }

    /// <summary>A request that is written while its answer is read, as gRPC's streams are, goes on in both directions.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.DotNetHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp3)]
    public async Task FinishesBothDirections(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource write = Signal(), answer = Signal();
        byte[] rest = UpstreamH2Tests.Pattern(200_000);
        using var run = new Run(carrier, _ => new StreamPlan(200) { Content = "to and fro"u8.ToArray(), After = 0, End = StreamEnd.Paused, At = 3, Until = answer.Task });
        var content = new InTwoParts("first"u8.ToArray(), write.Task, rest, known: false);
        using var request = new HttpRequestMessage(HttpMethod.Post, "/") { Content = content, Version = run.Client.DefaultRequestVersion, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using HttpResponseMessage response = await run.Client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, Ends);
        using Stream stream = await response.Content.ReadAsStreamAsync(Ends);
        byte[] some = new byte[3];
        await stream.ReadExactlyAsync(some, Ends);
        await content.Begun.Task;
        await run.DisposeHandlerAsync();
        await Task.Delay(50, Ends);
        write.SetResult();
        Until(() => run.Script.Requests()[0].Ended, "the content did not go on behind the disposal");
        answer.SetResult();
        using var reader = new StreamReader(stream);
        Assert.Equal("to and fro", Encoding.ASCII.GetString(some) + await reader.ReadToEndAsync(Ends));
        Assert.Equal("first"u8.Length + rest.Length, run.Script.Requests()[0].Content.Count);
        run.IsOver(1);
    }

    // ------------------------------------------------------------------------------------------------- what a sending leads to

    /// <summary>A challenge that comes behind the disposal is answered: the request goes again, with the credentials, which are asked for only then. So where redirects are followed as well, and where they are not.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Leading))]
    public async Task AnswersAChallengeBehindIt(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        await AnswersAChallengeAsync(carrier, follows: true);
        await AnswersAChallengeAsync(carrier, follows: false);
    }

    /// <summary>One of its two.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <param name="follows">Whether the handler follows redirects.</param>
    /// <returns>The test.</returns>
    private static async Task AnswersAChallengeAsync(DisposedCarrier carrier, bool follows)
    {
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, request => request.Field("authorization") is { } said
                ? new StreamPlan(200) { Content = Encoding.ASCII.GetBytes(said.Split(' ')[0]) }
                : new StreamPlan(401) { Fields = [("www-authenticate", request.Target == "/digest" ? "Digest realm=\"r\", nonce=\"n\", qop=\"auth\", algorithm=SHA-256" : "Basic realm=\"r\"")], Content = "no"u8.ToArray() },
            _ => goOn.Task.IsCompleted, handler => (handler.Credentials, handler.AllowAutoRedirect) = (new NetworkCredential("user", "password"), follows));
        Task<HttpResponseMessage> basic = run.Client.GetAsync("/basic", Ends), digest = run.Client.PostAsync("/digest", new StringContent("again"), Ends);
        run.Asked(2);
        await run.DisposeHandlerAsync();
        await Task.Delay(50, Ends);
        goOn.SetResult();
        using HttpResponseMessage first = await basic, second = await digest;
        Assert.Equal("Basic", await first.Content.ReadAsStringAsync(Ends));
        Assert.Equal("Digest", await second.Content.ReadAsStringAsync(Ends));
        List<StreamRequest> requests = run.Asked(4);
        Assert.Equal(["again", "again"], requests.Where(request => request.Target == "/digest").Select(request => Encoding.ASCII.GetString([.. request.Content])));
        run.IsOver(1);
    }

    /// <summary>A redirect that comes behind the disposal is followed: to the same place, and to another one, where nothing went before. And an answer there is read as slowly as any. So with credentials and without: with them each hop is a request of its
    /// own to the stage that follows it.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Leading))]
    public async Task FollowsARedirectBehindIt(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        foreach (bool credentials in (bool[])[false, true])
        {
            TaskCompletionSource goOn = Signal(), rest = Signal();
            Uri? there = null;
            using var run = new Run(carrier, request => request.Target switch
                {
                    "/from" => new StreamPlan(302) { Fields = [("location", "/then")] },
                    "/then" => new StreamPlan(307) { Fields = [("location", $"{there}to")] },
                    _ => new StreamPlan(404),
                }, _ => goOn.Task.IsCompleted, handler => handler.Credentials = credentials ? new CredentialCache() : null);
            (StreamScript other, there) = run.Serve(_ => new StreamPlan(200) { Content = "there"u8.ToArray(), End = StreamEnd.Paused, At = 2, Until = rest.Task });
            Task<HttpResponseMessage> sending = run.Client.GetAsync("/from", carrier == DisposedCarrier.Blocking ? HttpCompletionOption.ResponseContentRead : HttpCompletionOption.ResponseHeadersRead, Ends);
            run.Asked(1);
            await run.DisposeHandlerAsync();
            await Task.Delay(50, Ends);
            goOn.SetResult();
            Until(() => other.Requests().Count == 1, "the redirect was not followed");
            await Task.Delay(50, Ends);
            Assert.False(other.IsOver(1), "the connection of the last hop closed under its answer");
            rest.SetResult();
            using HttpResponseMessage response = await sending;
            Assert.Equal("there", await response.Content.ReadAsStringAsync(Ends));
            Assert.Equal(["/from", "/then"], run.Script.Requests().Select(request => request.Target));
            if (!run.IsDotNets)
            {
                Until(() => other.IsOver(1), "the connection of the last hop is open behind its answer");
            }

            run.IsOver(1);
        }
    }

    /// <summary>A request that its server turns away behind the disposal, without a look at it, goes again, whatever its method is: over connections that are made for it then. (Not .NET's handler: <see cref="Leading"/>.)</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.WorkersHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp3)]
    public async Task SendsARequestAgainThatWasTurnedAway(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, request => new StreamPlan(200) { Content = "at last"u8.ToArray(), End = request.Time < 2 ? StreamEnd.TurnedAway : StreamEnd.Whole }, _ => goOn.Task.IsCompleted);
        Task<HttpResponseMessage> sending = run.Client.PostAsync("/", new StringContent("again and again"), Ends);
        run.Asked(1);
        await run.DisposeHandlerAsync();
        goOn.SetResult();
        using HttpResponseMessage response = await sending;
        Assert.Equal("at last", await response.Content.ReadAsStringAsync(Ends));
        List<StreamRequest> requests = run.Script.Requests();
        Assert.Equal(3, requests.Count);
        Assert.Equal("again and again", Encoding.ASCII.GetString([.. requests[^1].Content]));
        run.IsOver(requests.Max(request => request.Connection));
    }

    /// <summary>A request whose connection breaks behind the disposal, before anything of an answer came, goes again where any handler sends one again: a GET on a connection that had answered before.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.DotNetHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp1)]
    [InlineData(DisposedCarrier.Blocking)]
    public async Task SendsARequestAgainWhoseConnectionBroke(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource goOn = Signal();
        using var origin = new ScriptedUpstream(request =>
        {
            if (request.Connection > 1 || request.Index == 1)
            {
                return UpstreamReply.Ok($"over {request.Connection}");
            }

            goOn.Task.Wait(20_000);
            return UpstreamReply.Hangup;
        });
        using var run = new Run(carrier, _ => new StreamPlan(200));
        var at = new Uri($"http://127.0.0.1:{origin.Port}/");
        Assert.Equal("over 1", await run.Client.GetStringAsync(at, Ends));
        Task<string> sending = run.Client.GetStringAsync(at, Ends);
        Until(() => origin.Requests.Count == 2, "the second request never came");
        Assert.Equal(1, origin.Connections);
        await run.DisposeHandlerAsync();
        goOn.SetResult();
        Assert.Equal("over 2", await sending);
        Until(() => origin.PeerCloses == 1 && run.HasEnded(), "the engine did not end behind its last request");
    }

    /// <summary>An answer that waits for a test's word, and tells when it does.</summary>
    /// <param name="answer">The answers.</param>
    /// <param name="held">Which request's answer waits, 1 for the first of all.</param>
    private sealed class Held(Func<UpstreamRequest, UpstreamReply> answer, int held)
    {
        /// <summary>How many requests came.</summary>
        private int count;

        /// <summary>Set once that request is there.</summary>
        public ManualResetEventSlim Asked { get; } = new();

        /// <summary>Its answer goes once this is set.</summary>
        public ManualResetEventSlim GoOn { get; } = new();

        /// <summary>Answers a request.</summary>
        /// <param name="request">It.</param>
        /// <returns>The answer.</returns>
        public UpstreamReply Answer(UpstreamRequest request)
        {
            if (Interlocked.Increment(ref count) == held)
            {
                Asked.Set();
                Assert.True(GoOn.Wait(20_000), "the test did not let the answer go");
            }

            return answer(request);
        }
    }

    /// <summary>
    /// A conversation of NTLM's goes on behind the disposal wherever it stands: before the server has said anything, between its first message and the server's challenge, between the challenge's answer and the server's word. All of it goes over the one
    /// connection that waits for it, and that one closes at the end.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="held">Which of the three answers comes behind the disposal.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, 1)]
    [InlineData(SideBySideHandler.DotNet, 2)]
    [InlineData(SideBySideHandler.DotNet, 3)]
    [InlineData(SideBySideHandler.Workers, 1)]
    [InlineData(SideBySideHandler.Workers, 2)]
    [InlineData(SideBySideHandler.Workers, 3)]
    [InlineData(SideBySideHandler.Blocking, 1)]
    [InlineData(SideBySideHandler.Blocking, 2)]
    [InlineData(SideBySideHandler.Blocking, 3)]
    public async Task GoesOnWithAConversation(SideBySideHandler which, int held)
    {
        Platform.RequireLinuxX64();
        var guard = new NtlmGuard("NTLM");
        var answers = new Held(guard.Answer, held);
        using var server = new ScriptedUpstream(answers.Answer);
        using HttpMessageHandler handler = SideBySide.Handler(which, set => set.Credentials = new NetworkCredential(guard.User.Name, guard.User.Password, guard.User.Domain));
        using var client = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(30) };
        var at = new Uri($"http://127.0.0.1:{server.Port}/");
        Task<HttpResponseMessage> sending = client.PostAsync(at, new StringContent("content"), Ends);
        Assert.True(answers.Asked.Wait(20_000, Ends), "the conversation did not come so far");
        var clock = Stopwatch.StartNew();
        handler.Dispose();
        Assert.True(clock.ElapsedMilliseconds < AtOnce, $"the disposal took {clock.ElapsedMilliseconds} ms");
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.GetAsync(at, Ends));
        await Task.Delay(50, Ends);
        answers.GoOn.Set();
        using HttpResponseMessage response = await sending;
        Assert.Equal("in", await response.Content.ReadAsStringAsync(Ends));
        Assert.Empty(guard.Violations);
        Assert.Equal((3, 1), (server.Requests.Count, server.Connections));
        Until(() => server.PeerCloses == 1, "the conversation's connection is open behind it");
        Until(() => HasEnded(handler), "the engine did not end behind the conversation");
    }

    /// <summary>A proxy that wants to know who asks behind the disposal hears it: for a request that it reads, and for a tunnel, whose dial nobody but the engine answers for.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="scheme">What the proxy asks in.</param>
    /// <param name="tunnel">Whether it is asked for a tunnel, to an https server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Proxies))]
    public async Task AnswersAProxyBehindIt(SideBySideHandler which, string scheme, bool tunnel)
    {
        Platform.RequireLinuxX64();
        ProxyCases.Guard guard = ProxyCases.Asks(scheme);
        for (int held = 1; held <= guard.Steps; held++)
        {
            guard = ProxyCases.Asks(scheme);
            using var pki = new TlsTestPki();
            using TlsOrigin origin = ProxyCases.Https(pki);
            var answers = new Held(guard.Answer, held);
            using ScriptedProxy proxy = ProxyCases.Guarded(answers.Answer, origin.Port);
            using HttpMessageHandler handler = SideBySide.Handler(which, set => (set.Proxy, set.UseProxy) = (ProxyCases.At(proxy, credentials: guard.Right), true), root: tunnel ? pki.Root : null);
            using var client = new HttpClient(handler, disposeHandler: false) { Timeout = TimeSpan.FromSeconds(30) };
            Task<string> sending = client.GetStringAsync(tunnel ? "https://localhost/" : "http://origin.test/", Ends);
            Assert.True(answers.Asked.Wait(20_000, Ends), "the proxy was not asked so often");
            handler.Dispose();
            await Task.Delay(30, Ends);
            answers.GoOn.Set();
            Assert.Equal((held, tunnel ? "GET / localhost " : "in"), (held, await sending));
            Assert.Empty(guard.Violations);
            Assert.Equal((held, guard.Steps), (held, proxy.Heads.Count));
            Until(() => HasEnded(handler), "the engine did not end behind its last request");
            proxy.AssertNoFailures();
        }
    }

    /// <summary>What a proxy asks in, and for what, with each handler that goes through one. (.NET's cannot answer Digest for a tunnel, disposed or not: it covers "/" there and not the CONNECT's own target.)</summary>
    public static TheoryData<SideBySideHandler, string, bool> Proxies
    {
        get
        {
            var cases = new TheoryData<SideBySideHandler, string, bool>();
            foreach (SideBySideHandler which in (SideBySideHandler[])[SideBySideHandler.DotNet, SideBySideHandler.Workers])
            {
                foreach (string scheme in (string[])["Basic", "Digest", "NTLM"])
                {
                    cases.Add(which, scheme, false);
                    if (which != SideBySideHandler.DotNet || scheme != "Digest")
                    {
                        cases.Add(which, scheme, true);
                    }
                }
            }

            return cases;
        }
    }

    /// <summary>
    /// A request that may go over HTTP/3 or over TCP when its handler is disposed, at any moment of the race between the two: the server says nothing over UDP, so TCP answers in the end, and what is left of the other dial keeps nobody.
    /// </summary>
    /// <param name="after">How long after the request the disposal comes, ms.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0)]
    [InlineData(10)]
    [InlineData(60)]
    [InlineData(250)]
    public async Task GoesOverTcpWhereHttp3SaysNothing(int after)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var goOn = new ManualResetEventSlim();
        using var origin = new TlsOrigin(pki.Server, connection =>
        {
            if (TlsOrigin.ReadHead(connection.Stream) is null)
            {
                return;
            }

            goOn.Wait(20_000);
            TlsOrigin.Answer(connection.Stream, "over TCP"u8.ToArray());
            _ = connection.Stream.ReadByte();                               // (until the other side closes)
        });
        using var silent = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        silent.Bind(new IPEndPoint(IPAddress.Loopback, origin.Port));
        using var handler = new HttpAsmHandler(new HttpAsmClientOptions { Workers = 2, Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] } });
        using var client = new HttpClient(handler, disposeHandler: false) { DefaultRequestVersion = HttpVersion.Version30, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
        Task<string> sending = client.GetStringAsync($"https://localhost:{origin.Port}/", Ends);
        await Task.Delay(after, Ends);
        handler.Dispose();
        await Task.Delay(100, Ends);
        Assert.False(HasEnded(handler), "the engine ended under a request");
        goOn.Set();
        Assert.Equal("over TCP", await sending);
        var clock = Stopwatch.StartNew();
        Until(() => HasEnded(handler), "the engine did not end behind its last request");
        Assert.True(clock.ElapsedMilliseconds < AtOnce, $"the engine ended {clock.ElapsedMilliseconds} ms behind its last request");
    }

    /// <summary>A request that asks its server whether its content may come waits for that behind the disposal, and sends it then.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.DotNetHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp3)]
    public async Task SendsAContentThatWaitedForItsServersWord(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        using var run = new Run(carrier, _ => new StreamPlan(200) { Content = "taken"u8.ToArray() }, settings: handler => handler.Expect100ContinueTimeout = TimeSpan.FromMilliseconds(700));
        using var request = new HttpRequestMessage(HttpMethod.Post, "/")
        {
            Content = new StringContent("asked for"),
            Version = run.Client.DefaultRequestVersion,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        request.Headers.ExpectContinue = true;
        Task<HttpResponseMessage> sending = run.Client.SendAsync(request, Ends);
        run.Asked(1);
        await run.DisposeHandlerAsync();
        using HttpResponseMessage response = await sending;                 // (no word comes, and the wait's end lets the content go)
        Assert.Equal("taken", await response.Content.ReadAsStringAsync(Ends));
        Assert.Equal("asked for", Encoding.ASCII.GetString([.. run.Script.Requests()[0].Content]));
        run.IsOver(1);
    }

    // ------------------------------------------------------------------------------------------------- what idles

    /// <summary>What idles when the handler is disposed closes at once, though a request to another place goes on; and that one's connection closes behind it.</summary>
    /// <param name="carrier">What carries them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Every))]
    public async Task ClosesWhatIdlesWhileARequestGoesOn(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, _ => new StreamPlan(200) { Content = "late"u8.ToArray() }, _ => goOn.Task.IsCompleted);
        (StreamScript Script, Uri At)[] others = [.. Enumerable.Range(0, 3).Select(_ => run.Serve(_ => new StreamPlan(200) { Content = "soon"u8.ToArray() }))];
        foreach ((_, Uri at) in others)
        {
            Assert.Equal("soon", await run.Client.GetStringAsync(at, Ends));
        }

        Task<string> sending = run.Client.GetStringAsync("/", Ends);
        run.Asked(1);
        await Task.Delay(100, Ends);
        Assert.DoesNotContain(others, other => other.Script.IsOver(1));
        await run.DisposeHandlerAsync();
        var clock = Stopwatch.StartNew();
        Until(() => others.All(other => other.Script.IsOver(1)), "a connection of a handler that was disposed idles on");
        Assert.True(clock.ElapsedMilliseconds < AtOnce, $"what idled closed {clock.ElapsedMilliseconds} ms behind the disposal");
        await Task.Delay(100, Ends);
        Assert.False(run.Script.IsOver(1), "a connection closed under its request");
        goOn.SetResult();
        Assert.Equal("late", await sending);
        run.IsOver(1);
    }

    /// <summary>So does what idles at the very place that requests are under way to, for over HTTP/1.1 a place has a connection for each request that was there at once; and each of theirs behind its own answer, though another one goes on: nothing is kept for a handler that takes no more.</summary>
    /// <param name="carrier">What carries them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.DotNetHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp1)]
    [InlineData(DisposedCarrier.Blocking)]
    public async Task ClosesWhatIdlesBesideARequest(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource goFirst = Signal(), goLast = Signal();
        int together = 0;
        using var run = new Run(carrier, request =>
        {
            together += request.Target == "/together" ? 1 : 0;              // (under the script's gate)
            return new StreamPlan(200) { Content = "late"u8.ToArray() };
        }, request => request.Target switch { "/together" => together == 3, "/first" => goFirst.Task.IsCompleted, _ => goLast.Task.IsCompleted });
        Assert.Equal(["late", "late", "late"], await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => run.Client.GetStringAsync("/together", Ends))));
        Task<string> first = run.Client.GetStringAsync("/first", Ends), last = run.Client.GetStringAsync("/last", Ends);
        List<StreamRequest> asked = run.Asked(5);
        int firsts = asked.Single(request => request.Target == "/first").Connection, lasts = asked.Single(request => request.Target == "/last").Connection, idle = 6 - firsts - lasts;
        await Task.Delay(100, Ends);
        Assert.False(run.Script.IsOver(idle));
        await run.DisposeHandlerAsync();
        Until(() => run.Script.IsOver(idle), "a connection of a handler that was disposed idles on beside requests");
        await Task.Delay(100, Ends);
        Assert.False(run.Script.IsOver(firsts), "a connection closed under its request");
        goFirst.SetResult();
        Assert.Equal("late", await first);
        Until(() => run.Script.IsOver(firsts), "a connection of a handler that was disposed is kept behind its request");
        Assert.False(run.Script.IsOver(lasts), "a connection closed under its request");
        goLast.SetResult();
        Assert.Equal("late", await last);
        run.IsOver(3);
    }

    // ------------------------------------------------------------------------------------------------- from where it is called

    /// <summary>Credentials that do something before they answer.</summary>
    /// <param name="act">What.</param>
    private sealed class Acting(Action act) : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential? GetCredential(Uri uri, string authType)
        {
            act();
            return new NetworkCredential("user", "password");
        }
    }

    /// <summary>A proxy that does something when it is asked, and is none.</summary>
    /// <param name="act">What.</param>
    private sealed class ActingProxy(Action act) : IWebProxy
    {
        /// <inheritdoc/>
        public ICredentials? Credentials { get; set; }

        /// <inheritdoc/>
        public Uri? GetProxy(Uri destination)
        {
            act();
            return null;
        }

        /// <inheritdoc/>
        public bool IsBypassed(Uri host) => false;
    }

    /// <summary>A program may dispose its handler from inside a request of its own - the content that is being sent, the credentials that are asked, a proxy that is -: it waits for nothing there, and that request goes on.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <param name="from">Where it is called.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Places))]
    public async Task MayBeCalledFromInsideARequest(DisposedCarrier carrier, string from)
    {
        Platform.RequireLinuxX64();
        HttpMessageHandler? handler = null;
        long took = -1;
        void End()
        {
            var clock = Stopwatch.StartNew();
            handler!.Dispose();
            took = clock.ElapsedMilliseconds;
        }

        using var run = new Run(carrier, request => from == "credentials" && request.Field("authorization") is null
                ? new StreamPlan(401) { Fields = [("www-authenticate", "Basic realm=\"r\"")] }
                : new StreamPlan(200) { Content = "through"u8.ToArray() }, settings: set =>
            {
                set.Credentials = from == "credentials" ? new Acting(End) : null;
                set.Proxy = from == "proxy" ? new ActingProxy(End) : null;
            });
        handler = run.Handler;
        using var request = new HttpRequestMessage(HttpMethod.Post, "/")
        {
            Content = from == "content" ? new InTwoParts("a"u8.ToArray(), Task.CompletedTask, "b"u8.ToArray(), known: true, End) : new StringContent("ab"),
            Version = run.Client.DefaultRequestVersion,
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using HttpResponseMessage response = await run.Client.SendAsync(request, Ends).WaitAsync(TimeSpan.FromSeconds(20), Ends);
        Assert.Equal("through", await response.Content.ReadAsStringAsync(Ends));
        Assert.InRange(took, 0, AtOnce);
        if (!run.IsDotNets || from != "proxy")
        {
            run.IsOver(1);                                                  // (.NET's asks its proxy before it has a pool: that one is made behind the disposal)
        }
    }

    /// <summary>The places a disposal is called from, for each carrier.</summary>
    public static TheoryData<DisposedCarrier, string> Places
    {
        get
        {
            var places = new TheoryData<DisposedCarrier, string>();
            foreach (DisposedCarrier carrier in Enum.GetValues<DisposedCarrier>())
            {
                foreach (string from in (string[])["content", "credentials", "proxy"])
                {
                    if (carrier != DisposedCarrier.DotNetHttp2 || from != "credentials")
                    {
                        places.Add(carrier, from);                          // (else as Leading has it)
                    }
                }
            }

            return places;
        }
    }

    /// <summary>Disposed again, and from several threads at once, with a request under way and without: each call returns at once, and the end comes once.</summary>
    /// <param name="carrier">What carries the request.</param>
    /// <param name="busy">Whether one is under way.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.WorkersHttp1, true)]
    [InlineData(DisposedCarrier.WorkersHttp1, false)]
    [InlineData(DisposedCarrier.Blocking, true)]
    [InlineData(DisposedCarrier.Blocking, false)]
    [InlineData(DisposedCarrier.DotNetHttp1, true)]
    public async Task MayBeCalledAgainAndAtOnce(DisposedCarrier carrier, bool busy)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, request => new StreamPlan(200) { Content = "ok"u8.ToArray() }, request => request.Target == "/first" || goOn.Task.IsCompleted);
        Assert.Equal("ok", await run.Client.GetStringAsync("/first", Ends));
        Task<string>? sending = busy ? run.Client.GetStringAsync("/second", Ends) : null;
        run.Asked(busy ? 2 : 1);
        using var barrier = new Barrier(4);
        Task<long>[] disposals = [.. Enumerable.Range(0, 4).Select(_ => Task.Factory.StartNew(() =>
        {
            barrier.SignalAndWait();
            var clock = Stopwatch.StartNew();
            run.Handler.Dispose();
            return clock.ElapsedMilliseconds;
        }, TaskCreationOptions.LongRunning))];
        Assert.All(await Task.WhenAll(disposals), ms => Assert.InRange(ms, 0, AtOnce));
        await run.DisposeHandlerAsync();
        if (busy)
        {
            goOn.SetResult();
            Assert.Equal("ok", await sending!);
        }

        run.IsOver(1);
    }

    /// <summary>It is the client's own disposal that cancels the sends it still waits for, with either handler; an answer that it has handed over is the program's, and read on.</summary>
    /// <param name="carrier">What carries them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Streaming))]
    public async Task LeavesItToTheClientToCancel(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        TaskCompletionSource goOn = Signal();
        using var run = new Run(carrier, request => request.Target == "/read" ? new StreamPlan(200) { Content = "read on"u8.ToArray(), End = StreamEnd.Paused, At = 4, Until = goOn.Task } : new StreamPlan(200) { End = StreamEnd.Silent });
        using var client = new HttpClient(run.Handler, disposeHandler: true)
        {
            BaseAddress = run.Client.BaseAddress,
            DefaultRequestVersion = run.Client.DefaultRequestVersion,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        using HttpResponseMessage response = await client.GetAsync("/read", HttpCompletionOption.ResponseHeadersRead, Ends);
        Task<HttpResponseMessage> waits = client.GetAsync("/waits", Ends);
        run.Asked(2);
        var clock = Stopwatch.StartNew();
        client.Dispose();
        Assert.True(clock.ElapsedMilliseconds < AtOnce, $"the disposal took {clock.ElapsedMilliseconds} ms");
        await Assert.ThrowsAsync<TaskCanceledException>(() => waits);
        goOn.SetResult();
        Assert.Equal("read on", await response.Content.ReadAsStringAsync(Ends));
        run.IsOver(1);
    }

    // ------------------------------------------------------------------------------------------------- before a request has a connection

    /// <summary>
    /// A request whose server's name is still looked up when the handler is disposed is under way as well: its engine is there when the address comes, and ends behind its answer. One that comes later finds none.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesOnOnceItsNameIsLookedUp()
    {
        var addresses = new TaskCompletionSource<IPAddress[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var engine = new Answering();
        using var stage = new HttpConnectionHandler(engine, new HostResolver((_, _) => addresses.Task), proxy: null, proxyCredentials: null);
        using var request = new HttpRequestMessage(HttpMethod.Get, "http://a.example/");
        Task<HttpResponseMessage> sending = stage.SendAsync(request, async: true, Ends).AsTask();
        engine.Dispose();
        Assert.False(engine.HasEnded, "the engine ended under a request");
        addresses.SetResult([IPAddress.Loopback]);
        using HttpResponseMessage response = await sending;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.True(engine.HasEnded);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stage.SendAsync(request, async: true, Ends).AsTask());
    }

    /// <summary>An engine that answers every request at once.</summary>
    private sealed class Answering : EngineOfATest
    {
        /// <inheritdoc/>
        public override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, Origin origin, OriginPool pool, RequestHop? hop, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { RequestMessage = request });
    }

    /// <summary>
    /// A handler whose requests were cancelled while they still connected: nobody waits for those connections any more, and neither does a disposal, nor the engine's end. (A server that takes the connection and says nothing, where a handshake
    /// is due; and a port whose queue is full, that does not even take it.)
    /// </summary>
    /// <param name="scheme">What the request asks for.</param>
    /// <param name="version">Its version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("http", "1.1")]
    [InlineData("http", "2.0")]
    [InlineData("https", "1.1")]
    [InlineData("https", "2.0")]
    [InlineData("https", "3.0")]
    public async Task WaitsForNoConnectionThatNobodyWantsAnyMore(string scheme, string version)
    {
        Platform.RequireLinuxX64();
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(1);
        int port = ((IPEndPoint)listener.LocalEndPoint!).Port;
        using var pki = new TlsTestPki();
        using var handler = new HttpAsmHandler(new HttpAsmClientOptions { Workers = 2, Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] } });
        using var client = new HttpClient(handler, disposeHandler: false)
        {
            DefaultRequestVersion = Version.Parse(version),
            DefaultVersionPolicy = version == "3.0" ? HttpVersionPolicy.RequestVersionOrLower : HttpVersionPolicy.RequestVersionExact,
        };
        using var gone = CancellationTokenSource.CreateLinkedTokenSource(Ends);
        Task[] sending = [.. Enumerable.Range(0, 8).Select(_ => client.GetAsync($"{scheme}://127.0.0.1:{port}/", gone.Token))];
        await Task.Delay(200, Ends);
        gone.Cancel();
        foreach (Task one in sending)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => one);
        }

        var clock = Stopwatch.StartNew();
        handler.Dispose();
        Until(() => HasEnded(handler), "the engine did not end");
        Assert.True(clock.ElapsedMilliseconds < AtOnce, $"the disposal and the engine's end took {clock.ElapsedMilliseconds} ms");
    }

    /// <summary>
    /// A content whose answer came before its end is with its server all the same, though its program disposes the client right behind the answer: it was sent, as far as the program knows. This server answers first, reads nothing more until the disposal has
    /// begun, and says WINDOW_UPDATE all the while it reads. (From .NET's handler, which closes the connection, it gets what it had read by then; from ours too until 2026-12-25.) A request before this one opened the windows, so the content goes at once,
    /// and most of it lies in the client's socket as the answer comes.
    /// </summary>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeliversAContentThatWasAnsweredEarly(bool ours)
    {
        Platform.RequireLinuxX64();
        byte[] octets = UpstreamH2Tests.Pattern(1_000_000), heard = [];
        using var disposes = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));                                // SETTINGS_INITIAL_WINDOW_SIZE
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
            peer.Respond(peer.Next().Stream, 200, "first"u8.ToArray());
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            Pause.AtLeast(200);                                             // (whichever client it is has given its socket everything by then)
            peer.SendHeaders(stream, endStream: true, (":status", "202"));
            Assert.True(disposes.Wait(20_000), "nobody disposed the client");
            Pause.AtLeast(100);
            heard = peer.Next().Body;                                       // (it throws where the connection ends before the content)
            peer.WaitForClose();
            over.Set();
        }, receiveBuffer: 65_536);
        using (HttpClient client = SideBySide.Client(ours ? SideBySideHandler.Workers : SideBySideHandler.DotNet))
        {
            using var first = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            using HttpResponseMessage opened = await client.SendAsync(first, Ends);
            Assert.Equal("first", await opened.Content.ReadAsStringAsync(Ends));
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/")
            {
                Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = new ByteArrayContent(octets),
            };
            using HttpResponseMessage response = await client.SendAsync(request, Ends);
            Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
            disposes.Set();
        }

        Until(() => over.IsSet || origin.Failed, "the server heard no end");
        if (!ours)
        {
            Assert.True(origin.Failed, "the server had all of it");
            return;
        }

        origin.AssertNoFailures();
        Assert.Equal(UpstreamH2Tests.Digest(octets), UpstreamH2Tests.Digest(heard));
    }

    /// <summary>
    /// Nobody waits for a content that was given up: a program cancels an upload to a server that has stopped reading, disposes its client, and goes on, whether some of the content or all of it had left. (Until 2026-12-26 ours stood still for
    /// five seconds over HTTP/2: it took what was left for a content that was answered.)
    /// </summary>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <param name="octets">How long the content is: the smaller one is with the client's socket whole, the larger one fills it and more.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false, 800_000)]
    [InlineData(false, 32_000_000)]
    [InlineData(true, 800_000)]
    [InlineData(true, 32_000_000)]
    public async Task IsOverAtOnceBehindAContentThatWasGivenUp(bool ours, int octets)
    {
        Platform.RequireLinuxX64();
        using var over = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));                                // SETTINGS_INITIAL_WINDOW_SIZE
            peer.AutoGrant = false;
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
            peer.Respond(peer.Next().Stream, 200, "first"u8.ToArray());     // (the client has the windows then)
            over.Wait(20_000);
        }, receiveBuffer: 65_536);
        HttpClient client = SideBySide.Client(ours ? SideBySideHandler.Workers : SideBySideHandler.DotNet);
        using var first = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using (HttpResponseMessage opened = await client.SendAsync(first, Ends))
        {
            Assert.Equal("first", await opened.Content.ReadAsStringAsync(Ends));
        }

        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/")
        {
            Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = new ByteArrayContent(new byte[octets]),
        };
        using var cancel = CancellationTokenSource.CreateLinkedTokenSource(Ends);
        Task<HttpResponseMessage> sending = client.SendAsync(request, cancel.Token);
        await Task.Delay(500, Ends);                                        // (whichever client it is has given its socket all that it takes by then)
        Assert.False(sending.IsCompleted);
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);

        var clock = Stopwatch.StartNew();
        client.Dispose();
        long took = clock.ElapsedMilliseconds;
        over.Set();
        Assert.True(took < AtOnce, $"the disposal took {took} ms");
        origin.AssertNoFailures();
    }

    // ------------------------------------------------------------------------------------------------- how often

    /// <summary>
    /// Requests of every kind that end at every moment around a disposal, many times over: each one that was begun ends as it would have, each one that came too late is refused in the same words, and every engine ends. (What this is after is the
    /// moment in which the last one lets go.)
    /// </summary>
    /// <param name="carrier">What carries them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.WorkersHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp3)]
    [InlineData(DisposedCarrier.Blocking)]
    public async Task EndsAtAnyMoment(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        for (int round = 0; round < 40; round++)
        {
            using var run = new Run(carrier, request => request.Target switch
            {
                "/moved" => new StreamPlan(302) { Fields = [("location", "/there")] },
                "/up" => new StreamPlan(200) { Content = Encoding.ASCII.GetBytes("up") },
                _ => new StreamPlan(200) { Content = UpstreamH2Tests.Pattern(3_000) },
            });
            Assert.Equal(3_000, (await run.Client.GetByteArrayAsync("/warm", Ends)).Length);
            using var ready = new CountdownEvent(3);
            Task<int>[] programs = [.. Enumerable.Range(0, 3).Select(program => Task.Factory.StartNew(() => Ask(program), TaskCreationOptions.LongRunning).Unwrap())];
            async Task<int> Ask(int program)
            {
                ready.Signal();
                int answered = 0;
                while (true)
                {
                    try
                    {
                        string got = ((program + answered) % 3) switch
                        {
                            0 => (await run.Client.GetByteArrayAsync("/moved", Ends)).Length.ToString(CultureInfo.InvariantCulture),
                            1 => await (await run.Client.PostAsync("/up", new InTwoParts("a"u8.ToArray(), Task.CompletedTask, "b"u8.ToArray(), known: false), Ends)).Content.ReadAsStringAsync(Ends),
                            _ => (await run.Client.GetByteArrayAsync("/there", Ends)).Length.ToString(CultureInfo.InvariantCulture),
                        };
                        Assert.True(got is "3000" or "up", got);
                        answered++;
                    }
                    catch (ObjectDisposedException)
                    {
                        return answered;
                    }
                }
            }

            Assert.True(ready.Wait(20_000, Ends));
            Pause.AtLeast(round % 7);
            var clock = Stopwatch.StartNew();
            run.Handler.Dispose();
            Assert.True(clock.ElapsedMilliseconds < AtOnce, $"the disposal took {clock.ElapsedMilliseconds} ms");
            await Task.WhenAll(programs).WaitAsync(TimeSpan.FromSeconds(30), Ends);
            Until(run.HasEnded, "the engine did not end behind its last request");
        }
    }
}
