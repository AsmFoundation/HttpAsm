using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) Responses and handlers that nobody disposed. A program should dispose both, and many do not: .NET's own handler gives a connection or a stream back once the garbage collector
/// finds that nobody can read its answer any more (the finalizers of its HttpConnection, Http2ReadWriteStream and Http3ReadStream), and lets go of itself when nobody holds it (its pools' timer holds them
/// weakly). So does <see cref="HttpAsmHandler"/>. And nothing goes too early: a body lives on in the stream taken from it, and in a read or a copy that nobody else holds; a handler in its requests.
/// In the serial collection: one test counts the process's threads.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientForgottenTests
{
    /// <summary>The octets of an answer that no window, and no socket, takes whole.</summary>
    private static readonly byte[] Large = UpstreamH2Tests.Pattern(16 << 20);

    /// <summary>Answers /large with <see cref="Large"/>, /body with its first 100,000 octets, which HTTP/2's near window does not take whole, and anything else with "ok".</summary>
    /// <param name="x">The request.</param>
    private static void Answer(Exchange x) =>
        x.Respond(200, x.Target == "/large" ? Large : x.Target == "/body" ? Large.AsSpan(0, 100_000).ToArray() : "ok"u8.ToArray());

    /// <summary>The library's own server, for requests of a version: in the clear for 1.1 and 2.0, of 100 streams a connection then, or with HTTP/3.</summary>
    /// <param name="version">The version.</param>
    /// <param name="pki">Whose certificate an HTTP/3 one shows.</param>
    /// <param name="streams">The streams an HTTP/3 connection has.</param>
    /// <param name="address">Its address.</param>
    /// <returns>The server.</returns>
    private static unsafe IDisposable Origin(string version, TlsTestPki pki, int streams, out string address)
    {
        if (version == "3.0")
        {
            var origin = new HttpClientHttp3Tests.Http3Origin(pki, Answer, configure: c => c->Params.InitialMaxStreamsBidi = (ulong)streams);
            address = $"https://localhost:{origin.Port}";
            return origin;
        }

        var server = new TestServer(Answer, workers: 1);
        address = $"http://127.0.0.1:{server.Port}";
        return server;
    }

    /// <summary>A client whose requests are of this version exactly, and wait for as long as it takes.</summary>
    /// <param name="address">The origin.</param>
    /// <param name="version">The version.</param>
    /// <param name="handler">Its handler, the client's own from here on.</param>
    /// <returns>The client.</returns>
    private static HttpClient Client(string address, string version, HttpMessageHandler handler) => new(handler)
    {
        BaseAddress = new Uri(address),
        DefaultRequestVersion = Version.Parse(version),
        DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        Timeout = Timeout.InfiniteTimeSpan,
    };

    /// <summary>Sees a task to its end, the garbage collector running meanwhile: what waits for a finalizer waits for this.</summary>
    /// <typeparam name="T">Its result.</typeparam>
    /// <param name="task">The task.</param>
    /// <param name="what">What it stands for, for the failure.</param>
    /// <returns>Its result.</returns>
    private static async Task<T> Collecting<T>(Task<T> task, string what)
    {
        var clock = Stopwatch.StartNew();
        while (!task.IsCompleted && clock.ElapsedMilliseconds < 10_000)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.WhenAny(task, Task.Delay(20, TestContext.Current.CancellationToken));
        }

        Assert.True(task.IsCompleted, $"{what}: not in 10 s of collections");
        return await task;
    }

    /// <summary>Asks for a path until its origin has no room for another answer, and reads none.</summary>
    /// <param name="client">The client.</param>
    /// <param name="path">The path.</param>
    /// <param name="count">How many.</param>
    /// <returns>The responses, their bodies on their way.</returns>
    private static async Task<HttpResponseMessage[]> Ask(HttpClient client, string path, int count)
    {
        var responses = new HttpResponseMessage[count];
        for (int i = 0; i < count; i++)
        {
            responses[i] = await client.GetAsync(path, HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken);
            Assert.Equal(HttpStatusCode.OK, responses[i].StatusCode);
        }

        return responses;
    }

    /// <summary>Responses that nobody disposed hold every place their origin has - its one connection, its connection's streams - until the collector finds them: the request that waited gets one then.
    /// While somebody holds them it waits. .NET's own handler, the reference, does the same.</summary>
    /// <param name="version">The requests' version.</param>
    /// <param name="room">How many answers the origin has room for.</param>
    /// <param name="reference">With .NET's handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1", 1, false)]
    [InlineData("2.0", 100, false)]
    [InlineData("3.0", 2, false)]
    [InlineData("1.1", 1, true)]
    [InlineData("2.0", 100, true)]
    public async Task GivesBackResponsesNobodyDisposed(string version, int room, bool reference)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        using IDisposable origin = Origin(version, pki, room, out string address);
        using HttpClient client = Client(address, version, reference ? new SocketsHttpHandler { MaxConnectionsPerServer = 1 } : new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            MaxConnectionsPerOrigin = 1,
            Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        }));
        HttpResponseMessage[]? held = await Ask(client, version == "2.0" ? "/body" : "/large", room);
        Task<string> next = client.GetStringAsync("/next", ct);
        await Task.Delay(100, ct);
        GC.Collect();
        GC.WaitForPendingFinalizers();
        await Task.Delay(100, ct);
        Assert.False(next.IsCompleted, "the origin had room for one more: this proves nothing");
        GC.KeepAlive(held);
        held = null;                                                // (a field of this method's state: nobody holds them from here on)
        Assert.Equal("ok", await Collecting(next, "a place given back"));
    }

    /// <summary>A body goes on in the stream taken from it, though its response is gone: every octet comes, through many collections.</summary>
    /// <param name="version">The request's version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("1.1")]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task ReadsOnInAStreamWhoseResponseIsGone(string version)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var pki = new TlsTestPki();
        using IDisposable origin = Origin(version, pki, 100, out string address);
        using HttpClient client = Client(address, version, new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] } }));
        await using Stream stream = await client.GetStreamAsync("/large", ct);
        byte[] read = new byte[Large.Length];
        int at = 0;
        for (int i = 0, n; (n = await stream.ReadAsync(read.AsMemory(at, Math.Min(300_000, read.Length - at)), ct)) > 0; at += n)
        {
            if (i++ % 8 == 0)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
            }
        }

        Assert.Equal(Large.Length, at);
        Assert.Equal(Large, read);
    }

    /// <summary>Begins to read an answer whose rest its origin holds back, in a method that keeps nothing of it: what comes of the read is all its caller gets.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">The URL.</param>
    /// <param name="how">The read.</param>
    /// <returns>The read under way: what it brings.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task<Task<byte[]>> Begin(HttpClient client, string url, string how)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        HttpResponseMessage response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
        var whole = new MemoryStream();
        if (how == "content")
        {
            return Whole(response.Content.CopyToAsync(whole, ct), whole);
        }

        Stream stream = await response.Content.ReadAsStreamAsync(ct);
        byte[] buffer = new byte[how == "large read" ? 300_000 : 1000];
        await stream.ReadExactlyAsync(buffer.AsMemory(0, 1000), ct);                       // (what came with the head: the next read waits)
        return how switch
        {
            "copy" => Whole(stream.CopyToAsync(whole, ct), whole),
            "blocking read" => Block(new StrongBox<Stream?>(stream), buffer),
            _ => Part(stream.ReadAsync(buffer, ct), buffer),
        };

        // (static: none names the stream, which would keep it)
        static async Task<byte[]> Whole(Task copy, MemoryStream to)
        {
            await copy;
            return to.ToArray();
        }

        static async Task<byte[]> Part(ValueTask<int> read, byte[] into) => into[..await read];

        static Task<byte[]> Block(StrongBox<Stream?> taken, byte[] into) =>
            Task.Factory.StartNew(() => ReadBlocking(taken, into), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
    }

    /// <summary>A read that blocks its thread, whose stream is nobody's once it has begun: not the box's, which the task holds to its end, and not this method's, compiled as .NET compiles what is
    /// warm - a local that is not used again is nobody's then.</summary>
    /// <param name="taken">The stream, taken out.</param>
    /// <param name="buffer">Where its octets go.</param>
    /// <returns>What the read brought.</returns>
    [MethodImpl(MethodImplOptions.AggressiveOptimization | MethodImplOptions.NoInlining)]
    private static byte[] ReadBlocking(StrongBox<Stream?> taken, byte[] buffer)
    {
        Stream stream = taken.Value!;
        taken.Value = null;
        return buffer[..stream.Read(buffer)];
    }

    /// <summary>A read or a copy that waits for its origin is all that is left of its response, and gets its octets all the same, however often the collector looks.</summary>
    /// <param name="how">The read: through the read-ahead buffer, into one larger than that, a copy of the stream, the content's own, one that blocks its thread.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("read")]
    [InlineData("large read")]
    [InlineData("copy")]
    [InlineData("content")]
    [InlineData("blocking read")]
    public async Task FinishesAReadThatNobodyElseHolds(string how)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] body = Large.AsSpan(0, 5_000).ToArray();
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n"), .. body.AsSpan(0, 1000)]);
            more.Pass();
            socket.Send(body.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        Task<byte[]> reading = await Begin(client, $"http://127.0.0.1:{origin.Port}/", how);
        for (int i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(30, ct);
        }

        Assert.False(reading.IsCompleted, "the read did not wait for its origin");
        more.Open();
        byte[] got = await reading.WaitAsync(TimeSpan.FromSeconds(10), ct);
        byte[] due = how switch { "content" => body, "copy" => body[1000..], _ => body[1000..(1000 + got.Length)] };
        Assert.True(got.Length > 0, "the read brought nothing");
        Assert.Equal(due, got);
    }

    /// <summary>
    /// The same reads in a process of their own, whose code is optimized from the start (DOTNET_TieredCompilation=0), as a warm program's is. .NET's first code for a method keeps all that the method had
    /// until it returns, and hides a read that lets go of its body too early: the blocking one that did (a mutant) passed above more often than not, and always failed here.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task FinishesThemInOptimizedCodeToo()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        string method = $"{typeof(HttpClientForgottenTests).FullName}.{nameof(FinishesAReadThatNobodyElseHolds)}";
        string host = Environment.ProcessPath!;
        string[] tests = Path.GetFileNameWithoutExtension(host) == "dotnet" ? [typeof(HttpClientForgottenTests).Assembly.Location] : [];       // (else the tests' own executable)
        using var child = Process.Start(new ProcessStartInfo(host, [.. tests, "-method", method])
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            Environment = { ["DOTNET_TieredCompilation"] = "0" },
        })!;
        Task<string> complaints = child.StandardError.ReadToEndAsync(ct);
        string said = await child.StandardOutput.ReadToEndAsync(ct);
        await child.WaitForExitAsync(ct);
        Assert.True(child.ExitCode == 0 && said.Contains("Total: 5, Errors: 0, Failed: 0, Skipped: 0", StringComparison.Ordinal), $"exit {child.ExitCode}\n{said}\n{await complaints}");
    }

    /// <summary>Sends one request with a client and a handler that nobody holds once it is on its way.</summary>
    /// <param name="engine">The handler's engine.</param>
    /// <param name="workers">Its workers.</param>
    /// <param name="url">The URL.</param>
    /// <returns>The request under way.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Task<string> Send(HttpAsmClientEngine engine, int workers, string url)
    {
        var handler = new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = workers });
        return new HttpClient(handler).GetStringAsync(url, TestContext.Current.CancellationToken);
    }

    /// <summary>A handler that nobody disposed and nobody holds lives until its request was answered, though the collector looks for it meanwhile; then it goes with its idle connection, and its
    /// workers' threads end.</summary>
    /// <param name="engine">Its engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task EndsAHandlerNobodyDisposed(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        string url = $"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/";
        int threads = Directory.GetDirectories("/proc/self/task").Length;
        Task<string> answer = Send(engine, 40, url);
        using Socket socket = await listener.AcceptSocketAsync(ct);
        byte[] buffer = new byte[4096];
        int asked = 0;
        while (!buffer.AsSpan(0, asked).EndsWith("\r\n\r\n"u8))
        {
            int n = await socket.ReceiveAsync(buffer.AsMemory(asked), ct);
            Assert.True(n > 0, "the handler ended before its request was answered");
            asked += n;
        }

        for (int i = 0; i < 3; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(30, ct);
        }

        await socket.SendAsync("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"u8.ToArray(), ct);
        Assert.Equal("done", await answer.WaitAsync(TimeSpan.FromSeconds(10), ct));
        Assert.Equal(0, await Collecting(socket.ReceiveAsync(buffer, SocketFlags.None, ct).AsTask(), "the idle connection closed"));
        var clock = Stopwatch.StartNew();
        int left;
        while ((left = Directory.GetDirectories("/proc/self/task").Length - threads) > 20 && clock.ElapsedMilliseconds < 5_000)
        {
            await Task.Delay(10, ct);
        }

        Assert.True(left <= 20, $"{left} threads more than before a handler of 40 workers");    // (.NET's pool may have grown by some)
    }

    /// <summary>Notes the thread that .NET runs finalizers on.</summary>
    /// <param name="threads">Gets its number.</param>
    private sealed class Finalized(ConcurrentQueue<int> threads)
    {
        /// <summary>Notes it.</summary>
        ~Finalized() => threads.Enqueue(Environment.CurrentManagedThreadId);
    }

    /// <summary>Makes an engine, and an object that says where finalizers run, both of which nobody holds afterwards.</summary>
    /// <param name="which">The engine.</param>
    /// <param name="throws">Its handler throws when it hears of the end.</param>
    /// <param name="told">Gets the thread on which the handler hears of it, each time that it does.</param>
    /// <param name="finalizer">Gets the thread that finalizers run on.</param>
    /// <returns>The engine, held weakly: alive until nothing of it is left, its end included.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static WeakReference Forget(HttpAsmClientEngine which, bool throws, ConcurrentQueue<int> told, ConcurrentQueue<int> finalizer)
    {
        var options = new HttpAsmClientOptions { Workers = 1 }.Clone();
        IClientEngine engine = which == HttpAsmClientEngine.Workers ? new WorkersEngine(options) : new BlockingEngine(options);
        engine.Ended = () =>
        {
            told.Enqueue(Environment.CurrentManagedThreadId);
            if (throws)
            {
                throw new InvalidOperationException("a handler that keeps its word throws nothing here");
            }
        };
        _ = new Finalized(finalizer);
        return new WeakReference(engine, trackResurrection: true);
    }

    /// <summary>
    /// The handler of an engine that nobody holds hears of the end on the finalizers' own thread, once, and not from the end itself, which waits for its turn on .NET's pool, for the workers' threads and for their connections: what holds the handler holds all that its program gave it.
    /// (Until 2026-12-26 it was the end. .NET's own HandlerDroppedWithoutDisposal_NotKeptAlive found that, on a busy machine and not often.)
    /// </summary>
    /// <param name="which">The engine.</param>
    /// <param name="throws">The handler throws, which it must not: the process lives all the same, and the engine ends.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, false)]
    [InlineData(HttpAsmClientEngine.Workers, true)]
    [InlineData(HttpAsmClientEngine.Blocking, false)]
    [InlineData(HttpAsmClientEngine.Blocking, true)]
    public void TellsTheHandlerBeforeTheEnd(HttpAsmClientEngine which, bool throws)
    {
        Platform.RequireLinuxX64();
        ConcurrentQueue<int> told = new(), finalizer = new();
        WeakReference engine = Forget(which, throws, told, finalizer);
        HttpClientDisposeTests.Until(() =>
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            return !engine.IsAlive && !finalizer.IsEmpty;
        }, "an engine that nobody holds never ended");
        Assert.Equal(finalizer, told);
    }

    /// <summary>A program's own proxy, which sends every request straight to its server.</summary>
    private sealed class NoDetour : IWebProxy
    {
        /// <inheritdoc/>
        public ICredentials? Credentials { get; set; }

        /// <inheritdoc/>
        public Uri? GetProxy(Uri destination) => null;

        /// <inheritdoc/>
        public bool IsBypassed(Uri host) => true;
    }

    /// <summary>Sends a content that its server answers before it has read it, with a client and a handler that nobody holds afterwards.</summary>
    /// <param name="proxy">The program's proxy.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="content">The content.</param>
    /// <returns>The handler and the proxy, held weakly; the proxy until nothing leads to it, no finalizer and no end that is still to come.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task<(WeakReference Handler, WeakReference Proxy)> AnsweredEarly(StrongBox<IWebProxy?> proxy, int port, byte[] content)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var handler = new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, Proxy = proxy.Value });
        HttpClient client = Client($"http://127.0.0.1:{port}", "2.0", handler);
        Assert.Equal("first", await client.GetStringAsync("/", ct));
        using HttpResponseMessage response = await client.PostAsync("/", new ByteArrayContent(content), ct);
        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        return (new WeakReference(handler), new WeakReference(proxy.Value, trackResurrection: true));
    }

    /// <summary>
    /// What a program gave a handler that it forgot is its own again as soon as the handler was found, though the engine has not ended: here a server that answered first has not read the content yet, and the end waits for it. Nobody wants the proxy meanwhile. And the content gets there.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsGoOfTheProxyBeforeTheEnd()
    {
        Platform.RequireLinuxX64();
        byte[] octets = UpstreamH2Tests.Pattern(400_000), heard = [];       // (more than the server's socket takes, and less than the client's output does: with the request's head, in one turn)
        using var reads = new ManualResetEventSlim();
        using var over = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0x7FFFFFFF));                                // SETTINGS_INITIAL_WINDOW_SIZE
            peer.SendU32(H2Peer.WindowUpdate, 0, 0x7FFFFFFFu - 65535);
            peer.Respond(peer.Next().Stream, 200, "first"u8.ToArray());
            peer.SendHeaders(peer.ExpectFrame(H2Peer.Headers).Stream, endStream: true, (":status", "202"));
            Assert.True(reads.Wait(20_000), "nobody lets the server read");
            heard = peer.Next().Body;                                       // (it throws where the connection ends before the content)
            peer.WaitForClose();
            over.Set();
        }, receiveBuffer: 65_536);
        var proxy = new StrongBox<IWebProxy?>(new NoDetour());
        (WeakReference handler, WeakReference held) = await AnsweredEarly(proxy, origin.Port, octets);
        // Off the stack of the method that has just ended: it runs this one from its last line, the handler still in its frame. (Not by a delay: one that is over by the time it is awaited goes on right here, as it did twice in 1,200 runs beside twelve busy loops.)
        await Task.Yield();
        HttpClientDisposeTests.Until(() =>
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            return !handler.IsAlive;
        }, "somebody holds the handler");
        // The proxy was held until here, as another handler of the program's may hold it: else the collection that finds the handler finds the proxy too, whatever the engine does.
        proxy.Value = null;
        for (int i = 0; i < 10 && held.IsAlive; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }

        bool isHeld = held.IsAlive;
        reads.Set();
        HttpClientDisposeTests.Until(() => over.IsSet || origin.Failed, "the connection of a handler that nobody holds never closed");
        origin.AssertNoFailures();
        Assert.Equal(octets, heard);                                        // (so the engine had not ended when the proxy was looked for: its end closes the connection)
        Assert.False(isHeld, "the engine's end holds its handler's proxy");
    }
}
