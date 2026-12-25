using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What is left of a handler that was disposed, once its last request is over: nothing. No thread, no descriptor, nothing of a secret - and all of it is there until then, for whatever is still under way
/// (<see cref="HttpClientDisposeTests"/>). In the serial collection, for each of these is counted, or looked for, in the whole process.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientDisposeEndTests
{
    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>What a test calls its thread while a handler makes its workers there: a thread has the name of the one that made it (its comm, 15 octets at the most), so they are told by that from all others of the process.</summary>
    private const string OfAWorker = "disposed-worker";

    /// <summary>Asks for something on this thread, which has the workers' name meanwhile: the first request of a handler makes them.</summary>
    /// <typeparam name="T">What comes.</typeparam>
    /// <param name="ask">Asks, and waits for nothing.</param>
    /// <returns>What it returned.</returns>
    /// <remarks>Until 2026-12-25 these tests counted all threads of the process, before a handler and while it had its workers, and failed now and then on a machine with much else to do: .NET's pool grows and shrinks by itself, and what it lets go of
    /// meanwhile hides as many workers.</remarks>
    private static Task<T> AsAWorker<T>(Func<Task<T>> ask)
    {
        string comm = $"/proc/self/task/{Native.Gettid()}/comm", name = File.ReadAllText(comm).TrimEnd('\n');
        File.WriteAllText(comm, OfAWorker);
        try
        {
            return ask();
        }
        finally
        {
            File.WriteAllText(comm, name);
        }
    }

    /// <summary>The workers of the handlers whose first request went by <see cref="AsAWorker"/>.</summary>
    /// <returns>How many there are.</returns>
    private static int Workers() => Directory.GetDirectories("/proc/self/task").Count(thread =>
    {
        try
        {
            return File.ReadAllText($"{thread}/comm").TrimEnd('\n') == OfAWorker;
        }
        catch (IOException)
        {
            return false;                                                   // (it ended meanwhile)
        }
    });

    /// <summary>The process's open descriptors.</summary>
    /// <returns>How many there are, the one that this looks through among them.</returns>
    private static int Descriptors() => Directory.GetFileSystemEntries("/proc/self/fd").Length;

    /// <summary>An answer that is read while it comes, across the disposal: the workers are there as long as it lasts, and gone soon behind it, with every descriptor that the handler had - its connections', its workers' own.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.WorkersHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp3)]
    [InlineData(DisposedCarrier.Blocking)]
    public async Task LeavesNoThreadAndNoDescriptor(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        const int Most = 40;
        // (the first round makes what a process has once: the descriptors of .NET's loop for its sockets)
        for (int round = 0; round < 3; round++)
        {
            Assert.Equal(0, Workers());
            int descriptors = Descriptors();
            var goOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using (var run = new HttpClientDisposeTests.Run(carrier, _ => new StreamPlan(200) { Content = "read on"u8.ToArray(), End = StreamEnd.Paused, At = 4, Until = goOn.Task }, ours: options => options.Workers = Most))
            {
                Task<HttpResponseMessage> sending = AsAWorker(() => run.Client.GetAsync("/", carrier == DisposedCarrier.Blocking ? HttpCompletionOption.ResponseContentRead : HttpCompletionOption.ResponseHeadersRead, Ends));
                run.Asked(1);
                HttpResponseMessage? response = carrier == DisposedCarrier.Blocking ? null : await sending;
                run.Handler.Dispose();
                await Task.Delay(50, Ends);
                Assert.False(run.HasEnded(), "the engine ended under a request");
                Assert.Equal(carrier == DisposedCarrier.Blocking ? 0 : Most, Workers());

                goOn.SetResult();
                response ??= await sending;
                Assert.Equal("read on", await response.Content.ReadAsStringAsync(Ends));
                HttpClientDisposeTests.Until(() => Workers() == 0, "a handler's workers are there behind its last request");
                run.IsOver(1);
            }

            if (round > 0)
            {
                HttpClientDisposeTests.Until(() => Descriptors() <= descriptors, $"there were {descriptors} descriptors before the handler, and there are {Descriptors()} behind it");
            }
        }
    }

    /// <summary>
    /// With nothing under way a disposal is the end: when it returns there is no thread of the handler's any more, and no connection. A program may count on that, one that ends its process as well as one that takes the machine's last descriptors.
    /// </summary>
    /// <param name="carrier">What carried the requests before.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.WorkersHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp3)]
    [InlineData(DisposedCarrier.Blocking)]
    public async Task IsOverWhenItReturnsWithNothingUnderWay(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        const int Most = 40;
        for (int round = 0; round < 5; round++)
        {
            using var run = new HttpClientDisposeTests.Run(carrier, _ => new StreamPlan(200) { Content = "ok"u8.ToArray() }, ours: options => options.Workers = Most);
            for (int i = 0; i < 3; i++)
            {
                Assert.Equal("ok", await AsAWorker(() => run.Client.GetStringAsync("/", Ends)));
            }

            Assert.Equal(carrier == DisposedCarrier.Blocking ? 0 : Most, Workers());
            // (an answer that comes in two parts lets go of its place a moment behind its last octet)
            HttpClientDisposeTests.Until(() => IsIdle(run), "a request that was answered holds its place");
            var clock = Stopwatch.StartNew();
            run.Handler.Dispose();
            long took = clock.ElapsedMilliseconds;
            Assert.True(run.HasEnded(), "the engine did not end with the disposal");
            Assert.True(took < HttpClientDisposeTests.AtOnce, $"the disposal took {took} ms with nothing under way");
            // (who waited for a thread's end goes on a moment before the kernel takes it off its list)
            HttpClientDisposeTests.Until(() => Workers() == 0, "a handler's workers are there though its disposal was the end");
            run.IsOver(1);
        }
    }

    /// <summary>Whether no request holds a place of a handler's any more.</summary>
    /// <param name="run">The handler.</param>
    /// <returns>True when none does.</returns>
    private static bool IsIdle(HttpClientDisposeTests.Run run)
    {
        bool idle = true;
        ((HttpAsm.Net.Http.HttpAsmHandler)run.Handler).Engine!.Pools.ForEach(pool => idle &= pool.Holders == 2);        // (the engine, and whoever goes through them)
        return idle;
    }

    /// <summary>
    /// Engines by the hundred, each with a place of every sort that has memory of its own: TLS's options for a server's name and for an https proxy's, the way through a proxy, the context of one that asks who is there. None of it is left behind. (No request goes there and no
    /// server is needed: what .NET's runtime takes for those and gives back as it likes is a hundred times what is looked for here.)
    /// </summary>
    /// <param name="which">Whose.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public void LeavesNothingOfManyEngines(HttpAsmClientEngine which)
    {
        Platform.RequireLinuxX64();
        const int Engines = 800, Most = 50;
        using var pki = new TlsTestPki();
        HttpAsmClientOptions options = new HttpAsmClientOptions { Engine = which, Workers = 1, Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] } }.Clone();
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://a.example/");
        var proxy = new ProxyServer(new Uri("https://proxy.example:3128"), new NetworkCredential("user", "password"));
        var socks = new ProxyServer(new Uri("socks5://proxy.example"), null);
        List<Origin> places = [new Origin(IPAddress.Loopback, 80, "a.example"), new Origin(IPAddress.Loopback, 443, "a.example", true, "a.example"), new Origin(IPAddress.Loopback, 443, "127.0.0.1", true, "127.0.0.1", true)];
        if (which == HttpAsmClientEngine.Workers)
        {
            places.Add(places[1] with { Kind = ProtocolKind.Either });
            places.Add(places[1] with { Kind = ProtocolKind.Any });
            places.Add(places[1] with { Kind = ProtocolKind.Http3 });
            places.Add(places[1] with { Way = new ProxyWay(proxy, "a.example", 443) });
            places.Add(places[0] with { Way = new ProxyWay(proxy) });
            places.Add(places[0] with { Way = new ProxyWay(socks, "a.example", 80, "user", "password") });
        }

        void Round()
        {
            for (int i = 0; i < Engines; i++)
            {
                IClientEngine engine = which == HttpAsmClientEngine.Workers ? new WorkersEngine(options) : new BlockingEngine(options);
                foreach (Origin place in places)
                {
                    engine.Hold(place, request).LetGo();
                }

                Assert.Equal(places.Count, engine.Pools.Count);
                engine.Dispose();
                Assert.False(engine.Pools.TryHold());
            }

            GC.Collect();
            GC.WaitForPendingFinalizers();
        }

        // (The least that one of them could leave, TLS's options for one name, takes 112 octets of the heap: together more than twice what is borne. And that is more than .NET's runtime was seen to take from one round to the next for a while, up to thirty thousand octets.)
        HeapRounds.AssertNoGrowth(Engines * Most, Round);
    }

    /// <summary>Asks for an answer whose rest never comes, in a method that keeps nothing of it.</summary>
    /// <param name="run">The handler.</param>
    /// <returns>The answer, for whoever wants to hold it.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task<HttpResponseMessage[]> AskAsync(HttpClientDisposeTests.Run run) => [await run.Client.GetAsync("/", HttpCompletionOption.ResponseHeadersRead, Ends)];

    /// <summary>An answer that its program neither reads nor disposes keeps a disposed handler for as long as somebody could read it, and no longer: once the garbage collector finds it, its connection closes and the engine ends. .NET's handler, the reference, gives
    /// the connection up likewise.</summary>
    /// <param name="carrier">What carries it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(DisposedCarrier.DotNetHttp1)]
    [InlineData(DisposedCarrier.DotNetHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp1)]
    [InlineData(DisposedCarrier.WorkersHttp2)]
    [InlineData(DisposedCarrier.WorkersHttp3)]
    public async Task EndsBehindAnAnswerThatNobodyReads(DisposedCarrier carrier)
    {
        Platform.RequireLinuxX64();
        // (a body whose rest never comes, and that is too long for any handler to read it to its end by itself)
        using var run = new HttpClientDisposeTests.Run(carrier, _ => new StreamPlan(200) { Content = new byte[3_000_000], End = StreamEnd.Held, At = 20 });
        HttpResponseMessage[]? held = await AskAsync(run);
        run.Handler.Dispose();
        for (int i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(30, Ends);
        }

        Assert.False(run.Script.IsOver(1), "the connection closed under an answer that somebody holds");
        GC.KeepAlive(held);
        held = null;                                                        // (a field of this method's state: nobody holds it from here on)
        HttpClientDisposeTests.Until(() =>
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            Thread.Sleep(20);
            return run.Script.IsOver(1) && run.HasEnded();
        }, "an answer that nobody holds keeps its disposed handler");
    }

    /// <summary>
    /// What a server took of the credentials before is as good as the password there, and is kept for the requests to come. A disposed handler has it as long as a request is under way, for a challenge may ask for it still, and a redirect's next hop goes with it at
    /// once; and behind the last one it is wiped, not when the garbage collector comes by.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="last">What the last request is told behind the disposal: "/stale", that the server's word on the credentials is too old; or "/moved", that it is somewhere else.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.Workers, "/stale")]
    [InlineData(SideBySideHandler.Workers, "/moved")]
    [InlineData(SideBySideHandler.Blocking, "/stale")]
    [InlineData(SideBySideHandler.Blocking, "/moved")]
    public async Task WipesWhatServersTookBehindTheLastRequest(SideBySideHandler which, string last)
    {
        Platform.RequireLinuxX64();
        string user = $"user{Random.Shared.Next()}", password = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        using var forms = new HttpClientCredentialsMemoryTests.Forms(user, password, "r");
        using var asked = new ManualResetEventSlim();
        using var goOn = new ManualResetEventSlim();
        // (Digest tells a server nothing that is looked for here)
        using var server = new ScriptedUpstream(request =>
        {
            if (request.Header("Authorization") is not { } said || (request.Target == "/stale" && said.Contains("nonce=\"n\"", StringComparison.Ordinal)))
            {
                if (request.Target == "/stale")
                {
                    asked.Set();
                    Assert.True(goOn.Wait(20_000));
                    return UpstreamReply.Raw("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"m\", qop=\"auth\", stale=true\r\nContent-Length: 0\r\n\r\n");
                }

                return UpstreamReply.Raw("HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"r\", nonce=\"n\", qop=\"auth\"\r\nContent-Length: 0\r\n\r\n");
            }

            if (request.Target == "/moved")
            {
                asked.Set();
                Assert.True(goOn.Wait(20_000));
                return UpstreamReply.Raw("HTTP/1.1 302 Found\r\nLocation: /there\r\nContent-Length: 0\r\n\r\n");
            }

            return UpstreamReply.Ok("in");
        });
        // (in a cache, that names the server: credentials that a program gives for every server follow no redirect)
        var place = new Uri($"http://127.0.0.1:{server.Port}/");
        HttpMessageHandler handler = SideBySide.Handler(which, set => (set.Credentials, set.PreAuthenticate) = (new CredentialCache { { place, "Digest", new NetworkCredential(user, password) } }, true));
        using var client = new HttpClient(handler, disposeHandler: false) { BaseAddress = place };
        Assert.Equal("in", await client.GetStringAsync("/first", Ends));
        Task<string> under = client.GetStringAsync(last, Ends);
        Assert.True(asked.Wait(20_000, Ends));
        handler.Dispose();
        await Task.Delay(50, Ends);
        Assert.NotEmpty(forms.Search());                                    // (the session, for the request that is under way)
        goOn.Set();
        Assert.Equal("in", await under);
        Assert.Equal(["/first", "/first", last, last == "/moved" ? "/there" : last], server.Requests.Select(request => request.Target));
        string[] left = [];
        HttpClientDisposeTests.Until(() => (left = forms.Search()).Length == 0, $"behind the last request of a disposed handler there is still: {string.Join(", ", left)}");
    }
}
