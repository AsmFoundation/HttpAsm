using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Text.RegularExpressions;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1) HttpAsmHandler's pool windows and its failures, against .NET's own handler's semantics, both
/// engines: an idle connection closes after <see cref="HttpAsmClientOptions.IdleTimeout"/>, a connection past its
/// <see cref="HttpAsmClientOptions.ConnectionLifetime"/> is not reused, a zero window reuses nothing; a refused connect
/// fails its request at once with its own error and the next request dials again (the workers engine's upstream rests
/// no member: HTTPASM_UPSTREAM_FAIL_FAST); the option setters' ranges; the io_uring backend.
/// </summary>
public sealed class HttpClientOptionsTests
{
    /// <summary>A client of one worker and the engine given, its options changed as asked.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="change">Sets the windows under test.</param>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Client(HttpAsmClientEngine engine, Action<HttpAsmClientOptions> change)
    {
        var options = new HttpAsmClientOptions { Engine = engine, Workers = 1, MaxConnectionsPerOrigin = 1 };
        change(options);
        return new HttpClient(new HttpAsmHandler(options));
    }

    /// <summary>An upstream answering every request on a connection with "ok", until the client closes it; each
    /// connection's close is signalled.</summary>
    /// <param name="closes">Released once per connection the client closed.</param>
    /// <param name="heads">Every request head, in order.</param>
    /// <returns>The upstream.</returns>
    private static RawUpstream KeepAlive(SemaphoreSlim closes, List<string> heads) => new((socket, _) =>
    {
        while (RawUpstream.TryReadHead(socket, out var head, out List<byte> _rest))
        {
            lock (heads)
                heads.Add(head);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
        }
        closes.Release();
    });

    /// <summary>A debugger shows of a handler what it does, and not its type's name: which engine carries its requests, and for how many places it keeps connections. What is asked is what a debugger asks: the expression of the
    /// attribute, whose method has to be there.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task TellsADebuggerWhatItDoes(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        var method = Regex.Match(typeof(HttpAsmHandler).GetCustomAttribute<DebuggerDisplayAttribute>()!.Value, @"^\{(\w+)\(\),nq\}$").Groups[1].Value;
        using var closes = new SemaphoreSlim(0);
        using RawUpstream one = KeepAlive(closes, []), other = KeepAlive(closes, []);
        var handler = new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 });
        string Shown() => (string)typeof(HttpAsmHandler).GetMethod(method, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(handler, null)!;
        using (var client = new HttpClient(handler))
        {
            Assert.Equal($"{engine}, no request yet", Shown());
            await client.GetStringAsync($"http://127.0.0.1:{one.Port}/", TestContext.Current.CancellationToken);
            Assert.Equal($"{engine}, 1 place", Shown());
            await client.GetStringAsync($"http://127.0.0.1:{other.Port}/", TestContext.Current.CancellationToken);
            Assert.Equal($"{engine}, 2 places", Shown());
        }
        Assert.Equal("disposed", Shown());
    }

    /// <summary>A connection idle past the idle timeout is closed by the client (the upstream reads its end), and the
    /// next request dials a new one.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ClosesAConnectionIdlePastTheIdleTimeout(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, o => o.IdleTimeout = TimeSpan.FromMilliseconds(300));

        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/a", TestContext.Current.CancellationToken));
        Assert.True(await closes.WaitAsync(5_000, TestContext.Current.CancellationToken), "the idle connection was never closed");
        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/b", TestContext.Current.CancellationToken));

        Assert.Equal(2, upstream.Connections);
    }

    /// <summary>With the default windows (a minute idle, no lifetime) one connection carries every request in turn.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task KeepsAConnectionWithinItsWindows(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, _ => { });

        for (var i = 0; i < 3; i++)
            Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/{i}", TestContext.Current.CancellationToken));

        Assert.Equal(1, upstream.Connections);
        lock (heads)
            Assert.DoesNotContain(heads, h => h.Contains("Connection: close", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>A finite lifetime that has not passed keeps the connection for the next requests, as no lifetime does.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task KeepsAConnectionWithinItsLifetime(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, o => o.ConnectionLifetime = TimeSpan.FromSeconds(30));

        for (var i = 0; i < 3; i++)
            Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/{i}", TestContext.Current.CancellationToken));

        Assert.Equal(1, upstream.Connections);
    }

    /// <summary>A zero idle timeout, or a zero lifetime, reuses nothing: each request asks the server to close and goes
    /// on a connection of its own.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="zeroIdle">True: the idle timeout is zero; false: the lifetime is.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, true)]
    [InlineData(HttpAsmClientEngine.Workers, false)]
    [InlineData(HttpAsmClientEngine.Blocking, true)]
    [InlineData(HttpAsmClientEngine.Blocking, false)]
    public async Task ReusesNothingWithAZeroWindow(HttpAsmClientEngine engine, bool zeroIdle)
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, o =>
        {
            if (zeroIdle)
                o.IdleTimeout = TimeSpan.Zero;
            else
                o.ConnectionLifetime = TimeSpan.Zero;
        });

        for (var i = 0; i < 2; i++)
            Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/{i}", TestContext.Current.CancellationToken));

        Assert.Equal(2, upstream.Connections);
        lock (heads)
            Assert.All(heads, h => Assert.Contains("Connection: close", h, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>(C5) A window of less than a millisecond is a short one, and not none: a connection that idled for longer, or lived for longer, carries no other request. (Until 2026-12-25 the blocking engine rounded it down to 0, which is its
    /// word for no end, and kept the connection for good.)</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="idle">True: it is the idle timeout; false: the lifetime.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, true)]
    [InlineData(HttpAsmClientEngine.Workers, false)]
    [InlineData(HttpAsmClientEngine.Blocking, true)]
    [InlineData(HttpAsmClientEngine.Blocking, false)]
    public async Task EndsAWindowOfLessThanAMillisecond(HttpAsmClientEngine engine, bool idle)
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, o =>
        {
            if (idle)
                o.IdleTimeout = TimeSpan.FromMicroseconds(500);
            else
                o.ConnectionLifetime = TimeSpan.FromMicroseconds(500);
        });

        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/a", TestContext.Current.CancellationToken));
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/b", TestContext.Current.CancellationToken));

        Assert.Equal(2, upstream.Connections);
    }

    /// <summary>A connection past its lifetime is not reused - though its idle timeout has not passed - and the next
    /// request dials; the old one is closed.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task RetiresAConnectionPastItsLifetime(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, o =>
        {
            o.IdleTimeout = Timeout.InfiniteTimeSpan;
            o.ConnectionLifetime = TimeSpan.FromMilliseconds(300);
        });

        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/a", TestContext.Current.CancellationToken));
        await Task.Delay(600, TestContext.Current.CancellationToken);
        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/b", TestContext.Current.CancellationToken));

        Assert.Equal(2, upstream.Connections);
        Assert.True(await closes.WaitAsync(5_000, TestContext.Current.CancellationToken), "the connection past its lifetime was never closed");
    }

    /// <summary>A connection whose lifetime ends while its request waits for the answer is closed after the answer,
    /// not kept: the next request dials.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ClosesAConnectionWhoseLifetimeEndsDuringItsRequest(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var closed = new SemaphoreSlim(0);
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out var head, out List<byte> _rest))
            {
                if (head.StartsWith("GET /slow", StringComparison.Ordinal))
                    Pause.AtLeast(600);                                     // past the connection's 300 ms
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            }
            closed.Release();
        });
        using var client = Client(engine, o =>
        {
            o.IdleTimeout = Timeout.InfiniteTimeSpan;
            o.ConnectionLifetime = TimeSpan.FromMilliseconds(300);
        });

        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/slow", TestContext.Current.CancellationToken));
        Assert.True(await closed.WaitAsync(5_000, TestContext.Current.CancellationToken), "the connection past its lifetime was kept");
        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/next", TestContext.Current.CancellationToken));

        Assert.Equal(2, upstream.Connections);
    }

    /// <summary>
    /// A refused connect fails its request at once with its own error (ECONNREFUSED), the next request too - each one
    /// dials, nothing waits for a member to rest - and once a server listens on the port, the next request is
    /// answered: .NET's handler's semantics. (Before C1 the workers engine rested the member for 30 s: every request
    /// then waited 5 s and failed without a dial, the listening server's included.)
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task FailsARefusedConnectAtOnceAndDialsAgain(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        // Bound, and not listening yet: the kernel refuses every connection. (It was a port let go of, which another test's listener could be given meanwhile.)
        using var listener = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var port = ((IPEndPoint)listener.LocalEndPoint!).Port;
        using var client = Client(engine, _ => { });

        for (var i = 0; i < 2; i++)
        {
            var clock = Stopwatch.StartNew();
            var e = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"http://127.0.0.1:{port}/", TestContext.Current.CancellationToken));
            Assert.Contains("ECONNREFUSED", e.Message);
            Assert.True(clock.ElapsedMilliseconds < 2_000, $"the refusal took {clock.ElapsedMilliseconds} ms");
        }

        listener.Listen();
        var serve = OwnThread.Run(() =>
        {
            using var socket = listener.Accept();
            RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nback"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        Assert.Equal("back", await client.GetStringAsync($"http://127.0.0.1:{port}/", TestContext.Current.CancellationToken));
        client.Dispose();
        await serve.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    /// <summary>
    /// An answer past the upstream's own 64 MiB bound (a proxy's) is read whole, as .NET's handler reads it: the
    /// handler's upstreams take answers up to the managed array's size. 70 MiB, its octets checked.
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ReadsAnAnswerPastTheUpstreamsOwnBound(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        const int size = 70 << 20;
        var body = new byte[size];
        for (var i = 0; i < size; i += 4096)
            body[i] = (byte)(i >> 12);
        using var upstream = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send(System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {size}\r\n\r\n"));
            socket.Send(body);
            RawUpstream.WaitForClose(socket);
        });
        using var client = Client(engine, _ => { });

        var answer = await client.GetByteArrayAsync($"http://127.0.0.1:{upstream.Port}/large", TestContext.Current.CancellationToken);

        Assert.Equal(size, answer.Length);
        Assert.True(answer.AsSpan().SequenceEqual(body), "the answer's octets differ");
    }

    /// <summary>
    /// A request whose own headers ask to close (HttpRequestHeaders.ConnectionClose) is sent with the writer's
    /// Connection: close - one line, the writer owning the field - and its connection is not kept: the next request
    /// dials. (Until 2026-12-16 the field was passed on, and the writer refused every such request: rule 24.)
    /// </summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task SendsTheRequestsOwnCloseAsTheWritersOwn(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, _ => { });
        using var closing = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{upstream.Port}/closing");
        closing.Headers.ConnectionClose = true;

        using (var response = await client.SendAsync(closing, TestContext.Current.CancellationToken))
            Assert.Equal("ok", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.True(await closes.WaitAsync(5_000, TestContext.Current.CancellationToken), "the connection was kept");
        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/next", TestContext.Current.CancellationToken));

        Assert.Equal(2, upstream.Connections);
        lock (heads)
            Assert.Single(heads[0].Split("\r\n"), l => l.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// (C5) A request whose headers ask for chunked framing (HttpRequestHeaders.TransferEncodingChunked) with a content that knows its length goes in chunks and without that length, as .NET's handler sends it, whether the content
    /// would be lent whole or streams, has octets or none, and expects a 100 or not. The blocking engine, which reads every content whole, frames it by its length. Until 2026-12-25 the workers' engine did so too.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="framing">Transfer-Encoding, then whether there is a Content-Length, as the server reads them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, "chunked, without a length")]
    [InlineData(SideBySideHandler.Workers, "chunked, without a length")]
    [InlineData(SideBySideHandler.Blocking, "with its length")]
    public async Task SendsInChunksWhatItsProgramAsksFor(SideBySideHandler which, string framing)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(request =>
            UpstreamReply.Ok($"{request.Header("Transfer-Encoding")}, {(request.Header("Content-Length") is null ? "without a length" : "with its length")}".TrimStart(',', ' ') + $" {request.Body.Length}"));
        using HttpClient client = SideBySide.Client(which, settings => settings.Expect100ContinueTimeout = TimeSpan.FromMilliseconds(20));
        foreach (int length in (int[])[0, 1, 1_000, 200_000, 3_000_000])
        {
            foreach (HttpContent content in (HttpContent[])[new ByteArrayContent(new byte[length]), new StreamContent(new MemoryStream(new byte[length])), new StringContent(new string('a', length))])
            {
                foreach (bool expects in (bool[])[false, true])
                {
                    using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{upstream.Port}/") { Content = content };
                    request.Headers.TransferEncodingChunked = true;
                    request.Headers.ExpectContinue = expects && length > 0;
                    using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
                    Assert.Equal($"{framing} {length}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
                    request.Content = null;
                }

                content.Dispose();
            }
        }
    }

    /// <summary>(C5) The same over HTTP/2 and HTTP/3, which have no chunks: the length is told to nobody.</summary>
    /// <param name="version">The version, exactly.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("2.0")]
    [InlineData("3.0")]
    public async Task TellsNoLengthWhereItsProgramAsksForChunks(string version)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, exchange => _ = exchange.Respond(200, $"{exchange.Body.Length}: " + string.Join(' ', exchange.Fields.Select(field => field.Name.ToLowerInvariant()).Where(name => name is not "host").Order())));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: pki.Root);
        foreach (bool asks in (bool[])[true, false])
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, $"https://localhost:{origin.Port}/")
            {
                Version = Version.Parse(version), VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = new ByteArrayContent(new byte[1000]),
            };
            request.Headers.TransferEncodingChunked = asks;
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            Assert.Equal(asks ? "1000: " : "1000: content-length", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>The workers engine on io_uring: a request answered, the connection kept for the next.</summary>
    [Fact]
    public async Task AnswersOnIoUring()
    {
        Platform.RequireLinuxX64();
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(HttpAsmClientEngine.Workers, o => o.IoBackend = HttpAsmIoBackend.IoUring);

        for (var i = 0; i < 2; i++)
            Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/{i}", TestContext.Current.CancellationToken));

        Assert.Equal(1, upstream.Connections);
    }

    /// <summary>The windows' setters take zero, positive spans and infinity, and refuse the rest; the backend's takes
    /// its two values.</summary>
    [Fact]
    public void ChecksTheWindowsAndTheBackend()
    {
        var options = new HttpAsmClientOptions();
        Assert.Equal(TimeSpan.FromMinutes(1), options.IdleTimeout);
        Assert.Equal(Timeout.InfiniteTimeSpan, options.ConnectionLifetime);
        Assert.Equal(TestServer.UringRun ? HttpAsmIoBackend.IoUring : HttpAsmIoBackend.Epoll, options.IoBackend);      // (HandlerBackend: epoll, in a program)

        options.IdleTimeout = TimeSpan.Zero;
        options.IdleTimeout = Timeout.InfiniteTimeSpan;
        options.ConnectionLifetime = TimeSpan.FromSeconds(5);
        options.IoBackend = HttpAsmIoBackend.IoUring;
        Assert.Throws<ArgumentOutOfRangeException>(() => options.IdleTimeout = TimeSpan.FromMilliseconds(-2));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ConnectionLifetime = TimeSpan.FromMilliseconds(-2));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.IoBackend = (HttpAsmIoBackend)7);
    }

    /// <summary>
    /// (C5) A window without an end that anybody would see, as programs write "never" with <see cref="TimeSpan.MaxValue"/>: the pool's two and the pings' two take it and tell it again, as .NET's handler does, and mean infinite by it from
    /// <see cref="int.MaxValue"/> milliseconds on; the other three refuse it, as .NET's do. (Until 2026-12-25 all of them refused it.)
    /// </summary>
    [Fact]
    public void TakesWindowsWithoutAnEnd()
    {
        using var dotnet = new SocketsHttpHandler();
        var options = new SocketsHttpHandlerOptions();
        foreach (TimeSpan never in new[] { TimeSpan.MaxValue, TimeSpan.FromDays(30) })
        {
            (dotnet.PooledConnectionIdleTimeout, dotnet.PooledConnectionLifetime, dotnet.KeepAlivePingDelay, dotnet.KeepAlivePingTimeout) = (never, never, never, never);
            (options.PooledConnectionIdleTimeout, options.PooledConnectionLifetime, options.KeepAlivePingDelay, options.KeepAlivePingTimeout) = (never, never, never, never);
            Assert.Equal((never, never, never, never), (options.PooledConnectionIdleTimeout, options.PooledConnectionLifetime, options.KeepAlivePingDelay, options.KeepAlivePingTimeout));
            foreach (Action refused in new Action[]
            {
                () => dotnet.ConnectTimeout = never, () => options.ConnectTimeout = never, () => dotnet.Expect100ContinueTimeout = never, () => options.Expect100ContinueTimeout = never,
                () => dotnet.ResponseDrainTimeout = never, () => options.ResponseDrainTimeout = never,
            })
            {
                Assert.Throws<ArgumentOutOfRangeException>(refused);
            }
        }

        Assert.Equal([true, true, true, false, false, false], new[]
        {
            Timeout.InfiniteTimeSpan, TimeSpan.MaxValue, TimeSpan.FromMilliseconds(int.MaxValue + 1L), TimeSpan.FromMilliseconds(int.MaxValue), TimeSpan.FromSeconds(1), TimeSpan.Zero,
        }.Select(HttpAsmClientOptions.IsEndless));
    }

    /// <summary>(C5) And a handler with such windows works, over either engine: its connection is kept, and used again. One of the two is 50 ms to whoever counts it in 32 bits, as the library's fields do.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="milliseconds">The window; 0 for <see cref="TimeSpan.MaxValue"/>.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, 0)]
    [InlineData(HttpAsmClientEngine.Workers, (1L << 32) + 50)]
    [InlineData(HttpAsmClientEngine.Blocking, 0)]
    [InlineData(HttpAsmClientEngine.Blocking, (1L << 32) + 50)]
    public async Task WorksWithWindowsWithoutAnEnd(HttpAsmClientEngine engine, long milliseconds)
    {
        Platform.RequireLinuxX64();
        TimeSpan never = milliseconds == 0 ? TimeSpan.MaxValue : TimeSpan.FromMilliseconds(milliseconds);
        using var closes = new SemaphoreSlim(0);
        var heads = new List<string>();
        using var upstream = KeepAlive(closes, heads);
        using var client = Client(engine, o => (o.IdleTimeout, o.ConnectionLifetime, o.KeepAlivePingDelay, o.KeepAlivePingTimeout) = (never, never, never, never));
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/{i}", TestContext.Current.CancellationToken));
            await Task.Delay(100, TestContext.Current.CancellationToken);
        }

        Assert.Equal(1, upstream.Connections);
    }

    /// <summary>(C2: the owner's pick of 2026-12-18, "Drain, then reuse") The drain's limits default to .NET's own
    /// handler's (1 MiB, 2 s); the size takes zero and up, the window what the other windows take.</summary>
    [Fact]
    public void ChecksTheDrainLimits()
    {
        var options = new HttpAsmClientOptions();
        Assert.Equal(1024 * 1024, options.MaxResponseDrainSize);
        Assert.Equal(TimeSpan.FromSeconds(2), options.ResponseDrainTimeout);

        options.MaxResponseDrainSize = 0;
        options.MaxResponseDrainSize = int.MaxValue;
        options.ResponseDrainTimeout = TimeSpan.Zero;
        options.ResponseDrainTimeout = Timeout.InfiniteTimeSpan;
        Assert.Throws<ArgumentOutOfRangeException>(() => options.MaxResponseDrainSize = -1);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ResponseDrainTimeout = TimeSpan.FromMilliseconds(-2));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.ResponseDrainTimeout = TimeSpan.FromDays(30));
    }

    /// <summary>(C2: the owner's pick of 2026-12-18, "The rest of C2") The expectation's window defaults to .NET's own
    /// handler's Expect100ContinueTimeout (1 s) and takes what the other windows take: zero, infinite, up to
    /// int.MaxValue milliseconds.</summary>
    [Fact]
    public void ChecksTheExpectationsWindow()
    {
        var options = new HttpAsmClientOptions();
        Assert.Equal(TimeSpan.FromSeconds(1), options.Expect100ContinueTimeout);

        options.Expect100ContinueTimeout = TimeSpan.Zero;
        options.Expect100ContinueTimeout = Timeout.InfiniteTimeSpan;
        options.Expect100ContinueTimeout = TimeSpan.FromMilliseconds(int.MaxValue);
        Assert.Throws<ArgumentOutOfRangeException>(() => options.Expect100ContinueTimeout = TimeSpan.FromMilliseconds(-2));
        Assert.Throws<ArgumentOutOfRangeException>(() => options.Expect100ContinueTimeout = TimeSpan.FromDays(30));
    }

    /// <summary>(C3c step 2) .NET's HTTP/2 options keep SocketsHttpHandler's own defaults - one connection past the
    /// server's stream limit, no pings, a 20 s ACK window, and the policy Always (C3c's design had assumed
    /// WithActiveRequests: this comparison found .NET's own) - and its checks: a ping window of a second or more, or
    /// infinite, a policy HttpKeepAlivePingPolicy defines.</summary>
    [Fact]
    public void ChecksTheHttp2Options()
    {
        var options = new HttpAsmClientOptions();
        using var dotnet = new SocketsHttpHandler();
        Assert.Equal((dotnet.EnableMultipleHttp2Connections, dotnet.KeepAlivePingDelay, dotnet.KeepAlivePingTimeout, dotnet.KeepAlivePingPolicy),
            (options.EnableMultipleHttp2Connections, options.KeepAlivePingDelay, options.KeepAlivePingTimeout, options.KeepAlivePingPolicy));
        Assert.Equal((false, Timeout.InfiniteTimeSpan, TimeSpan.FromSeconds(20), HttpKeepAlivePingPolicy.Always),
            (options.EnableMultipleHttp2Connections, options.KeepAlivePingDelay, options.KeepAlivePingTimeout, options.KeepAlivePingPolicy));

        options.EnableMultipleHttp2Connections = true;
        options.KeepAlivePingDelay = TimeSpan.FromSeconds(1);
        options.KeepAlivePingDelay = TimeSpan.FromMilliseconds(int.MaxValue);
        options.KeepAlivePingTimeout = Timeout.InfiniteTimeSpan;
        options.KeepAlivePingTimeout = TimeSpan.FromSeconds(1);
        options.KeepAlivePingPolicy = HttpKeepAlivePingPolicy.WithActiveRequests;
        foreach (TimeSpan wrong in new[] { TimeSpan.Zero, TimeSpan.FromMilliseconds(999), TimeSpan.FromMilliseconds(-2) })
        {
            Assert.Throws<ArgumentOutOfRangeException>(() => options.KeepAlivePingDelay = wrong);
            Assert.Throws<ArgumentOutOfRangeException>(() => options.KeepAlivePingTimeout = wrong);
            Assert.Throws<ArgumentOutOfRangeException>(() => dotnet.KeepAlivePingDelay = wrong);    // .NET's own alike
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => options.KeepAlivePingPolicy = (HttpKeepAlivePingPolicy)7);
    }

    /// <summary>(C4d) .NET's options of HTTP/3 keep SocketsHttpHandler's own defaults - one connection whatever the server's stream limit,
    /// (C4e) sessions resumed -, early data, for which it has no option, is off, and each rides into the handler's copy of the options, either
    /// way.</summary>
    [Fact]
    public void ChecksTheHttp3Options()
    {
        var options = new HttpAsmClientOptions();
        using var dotnet = new SocketsHttpHandler();
        Assert.Equal(dotnet.EnableMultipleHttp3Connections, options.EnableMultipleHttp3Connections);
        Assert.Equal(dotnet.SslOptions.AllowTlsResume, options.Tls.AllowTlsResume);
        Assert.False(options.EnableEarlyData);
        HttpAsmClientOptions copy = options.Clone();
        Assert.Equal((false, true, false), (copy.EnableMultipleHttp3Connections, copy.Tls.AllowTlsResume, copy.EnableEarlyData));
        options.EnableMultipleHttp3Connections = true;
        options.Tls.AllowTlsResume = false;
        options.EnableEarlyData = true;
        copy = options.Clone();
        Assert.Equal((true, false, true), (copy.EnableMultipleHttp3Connections, copy.Tls.AllowTlsResume, copy.EnableEarlyData));
    }

    /// <summary>
    /// (C3e, the owner's pick of 2026-12-19: "A public option") Http2ConnectionPerWorker is false by default - one HTTP/2
    /// connection per origin, the model C3e measured cheaper and SocketsHttpHandler's own -, may be set, and rides into
    /// the handler's own copy of the options (the copy the engine reads), either way. What it does is proven by
    /// OneWorkerTests.KeepsOneConnectionPerOriginByDefault: four connections where the default keeps one.
    /// </summary>
    [Fact]
    public void ChecksTheConnectionModelOption()
    {
        var options = new HttpAsmClientOptions();
        Assert.False(options.Http2ConnectionPerWorker);
        Assert.False(options.Clone().Http2ConnectionPerWorker);
        options.Http2ConnectionPerWorker = true;
        Assert.True(options.Clone().Http2ConnectionPerWorker);
    }
}
