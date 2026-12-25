using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1; the owner's pick of 2026-12-14, "Cancel in the worker, now") A cancelled request through
/// HttpAsmHandler's workers engine ends in the worker (httpasm_upstream_cancel): its task ends at once as
/// .NET's own handler's does (TaskCanceledException; HttpClient.Timeout's with a TimeoutException inside), its
/// connection is closed rather than held until an answer that may never come, and a lent body is the caller's again
/// as soon as the task ends. (C5) Through the blocking engine likewise (httpasm_client_cancel), which until 2026-12-24 heard of neither.
/// </summary>
public sealed class HttpClientCancelTests
{
    /// <summary>How soon a cancelled request's task must end: far under the response timeout (30 s) it would
    /// otherwise wait for.</summary>
    private const int Prompt = 3_000;

    /// <summary>
    /// A GET to an upstream that reads it and never answers, cancelled once the upstream has it: the task ends at once,
    /// the upstream reads the connection's end, and the next request - with one connection allowed, one the cancelled
    /// request would otherwise hold for 30 s - is answered on a new connection.
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task CancelsAGetAtOnceAndFreesItsConnection(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var arrived = new ManualResetEventSlim();
        using var closed = new ManualResetEventSlim();
        using var upstream = new RawUpstream((socket, connection) =>
        {
            RawUpstream.ReadHead(socket);
            if (connection == 1)
            {
                arrived.Set();
                RawUpstream.WaitForClose(socket);                               // never answers; reads the end
                closed.Set();
                return;
            }

            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1, MaxConnectionsPerOrigin = 1 }));
        using var cancel = new CancellationTokenSource();
        Task<HttpResponseMessage> quiet = client.GetAsync($"http://127.0.0.1:{upstream.Port}/quiet", cancel.Token);
        Assert.True(arrived.Wait(10_000, TestContext.Current.CancellationToken), "the request never reached the upstream");
        var clock = Stopwatch.StartNew();
        cancel.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => quiet);
        Assert.True(clock.ElapsedMilliseconds < Prompt, $"the task ended after {clock.ElapsedMilliseconds} ms");
        Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the upstream never read the connection's end");
        Assert.Equal("ok", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/ok", TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// HttpClient.Timeout on a 16 MiB upload (lent: from the content's own array) to an upstream that reads nothing,
    /// and on a GET to one that never answers: each ends at the timeout as .NET's own does - TaskCanceledException with
    /// a TimeoutException inside - not at the library's 30 s response timeout.
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task EndsAStuckUploadAndAQuietGetAtTheTimeout(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var held = new ManualResetEventSlim();
        using var deaf = new RawUpstream((socket, _) =>
        {
            held.Wait(10_000);                                                // reads nothing until the test ends
            RawUpstream.WaitForClose(socket);
        });
        using var quiet = new ScriptedUpstream(_ => UpstreamReply.Quiet);
        try
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }))
            {
                Timeout = TimeSpan.FromMilliseconds(300),
            };
            var clock = Stopwatch.StartNew();
            var upload = await Assert.ThrowsAsync<TaskCanceledException>(() =>
                client.PostAsync($"http://127.0.0.1:{deaf.Port}/deaf", new ByteArrayContent(new byte[16 * 1024 * 1024]), TestContext.Current.CancellationToken));
            Assert.IsType<TimeoutException>(upload.InnerException);
            Assert.True(clock.ElapsedMilliseconds < Prompt, $"the upload ended after {clock.ElapsedMilliseconds} ms");

            clock.Restart();
            var get = await Assert.ThrowsAsync<TaskCanceledException>(() =>
                client.GetAsync($"http://127.0.0.1:{quiet.Port}/quiet", TestContext.Current.CancellationToken));
            Assert.IsType<TimeoutException>(get.InnerException);
            Assert.True(clock.ElapsedMilliseconds < Prompt, $"the GET ended after {clock.ElapsedMilliseconds} ms");
        }
        finally
        {
            held.Set();
        }
    }

    /// <summary>
    /// (C5) A connect that nobody answers (the listener's queue is full, so the server's side drops the SYN), and a TLS handshake whose server says nothing, both without a window of their own: the token ends
    /// them, and the exception carries it.
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <param name="scheme">"http": the connect; "https": the handshake.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers, "http")]
    [InlineData(HttpAsmClientEngine.Workers, "https")]
    [InlineData(HttpAsmClientEngine.Blocking, "http")]
    [InlineData(HttpAsmClientEngine.Blocking, "https")]
    public async Task EndsAConnectionInTheMaking(HttpAsmClientEngine engine, string scheme)
    {
        Platform.RequireLinuxX64();
        using var full = new FullListener();
        using var mute = new RawUpstream((socket, _) => RawUpstream.WaitForClose(socket));
        int port = scheme == "http" ? full.Port : mute.Port;
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
        using var cancel = new CancellationTokenSource();
        Task<HttpResponseMessage> request = client.GetAsync($"{scheme}://127.0.0.1:{port}/", cancel.Token);
        await Task.Delay(200, TestContext.Current.CancellationToken);           // (long enough to be in the middle of it; where not, the same must hold)
        Assert.False(request.IsCompleted, "the connection was made, or refused, with nobody there");
        var clock = Stopwatch.StartNew();
        await cancel.CancelAsync();
        var ended = await Assert.ThrowsAsync<TaskCanceledException>(() => request);
        Assert.Equal(cancel.Token, ended.CancellationToken);
        Assert.True(clock.ElapsedMilliseconds < Prompt, $"the task ended after {clock.ElapsedMilliseconds} ms");
    }

    /// <summary>
    /// (C5) A cancel that comes as late as the head gives up the content behind it, so the request ends as a cancelled one and hands no answer on that nobody can read. An answer that came whole has nothing to give up: it is the program's, content and
    /// all. The cookie store's question to the program holds the moment, for the worker asks it while it reads the head: the cancel is given there. (.NET's stress program came upon the moment by itself, in one of some 260 requests that it cancelled.)
    /// </summary>
    /// <param name="uploads">Whether the request brings a content that streams, which has a way of its own through the engine.</param>
    /// <param name="limited">Whether the program limits its connections: another one.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false, false)]
    [InlineData(false, true)]
    [InlineData(true, false)]
    public async Task HandsNoAnswerOnThatTheCancelGaveUp(bool uploads, bool limited)
    {
        Platform.RequireLinuxX64();
        foreach (bool whole in new[] { false, true })
        {
            using var over = new CancellationTokenSource();
            int asked = 0;
            var cookies = new HttpAsmCookies
            {
                IsPublicSuffix = _ =>
                {
                    asked++;
                    over.Cancel();
                    return false;
                },
            };
            using var proxy = new ScriptedProxy(hop =>
            {
                TlsOrigin.ReadBody(hop.Stream, hop.ReadHead()!);
                hop.Send($"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Domain=site.test\r\nContent-Length: 4\r\n\r\n{(whole ? "abcd" : "ab")}");
                _ = hop.Stream.Read(new byte[1]);                               // (until the client goes)
            });
            using HttpClient client = ProxyCases.Client(SideBySideHandler.Workers, ProxyCases.At(proxy), settings: handler => handler.MaxConnectionsPerServer = limited ? 1 : int.MaxValue, ours: options => options.Cookies = cookies);
            using var request = new HttpRequestMessage(uploads ? HttpMethod.Post : HttpMethod.Get, "http://www.site.test/") { Content = uploads ? new StreamContent(new MemoryStream(new byte[300_000])) : null };
            Task<HttpResponseMessage> sending = client.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, over.Token);
            if (whole)
            {
                using HttpResponseMessage response = await sending;
                Assert.Equal("abcd", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            }
            else
            {
                TaskCanceledException cancelled = await Assert.ThrowsAsync<TaskCanceledException>(() => sending);
                Assert.Equal(over.Token, cancelled.CancellationToken);
            }

            Assert.Equal(1, asked);
        }
    }

    /// <summary>
    /// (C5) A cancel harms the request it is for and no other. The server cancels, from the thread that answers, at one of four moments: before its answer, at once behind it, some microseconds behind it, and
    /// behind it with a garbage collection in between. A request without a token follows each on the same handler and is answered every time: a connection whose cancel came behind its answer must not be
    /// given on.
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    /// <remarks>The collection holds a moment of the blocking engine's open that lasts a microsecond otherwise: the answer is whole, and its call is not back yet. The client's thread is done in the library and
    /// waits at the runtime's border until the collection is over; the thread that collected goes on at once, and its cancel comes before that one is awake. With an engine that kept such a client, 163 to 219 of the 500 rounds behind a collection failed on the lab, and 1 to 4 of 500 at the other moments.</remarks>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task HarmsNoOtherRequest(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        const int BeforeTheAnswer = 0, SomewhatBehind = 2, BehindACollection = 3, Moments = 4, Rounds = 2_000;
        byte[] answer = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray();
        CancellationTokenSource? due = null;
        int round = 0;
        using var cancels = new SemaphoreSlim(0);
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string _, out List<byte> _))
            {
                // None: the request behind a round's, which nobody cancels.
                CancellationTokenSource? cancel = Interlocked.Exchange(ref due, null);
                int moment = round % Moments;
                if (cancel is not null && moment == BeforeTheAnswer)
                {
                    cancel.Cancel();
                    cancels.Release();
                    cancel = null;
                    if (round / Moments % 2 == 0)
                    {
                        Thread.Sleep(1);                            // (a worker that wakes to both reads the answer first)
                    }
                }

                socket.Send(answer);
                if (cancel is null)
                {
                    continue;
                }

                if (moment == BehindACollection)
                {
                    GC.Collect(0);
                }
                else if (moment == SomewhatBehind)
                {
                    var wait = Stopwatch.StartNew();
                    while (wait.Elapsed.TotalMicroseconds < round / Moments % 100)
                    {
                        Thread.SpinWait(5);
                    }
                }

                cancel.Cancel();
                cancels.Release();
            }
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1, MaxConnectionsPerOrigin = 1 }));
        var origin = new Uri($"http://127.0.0.1:{upstream.Port}/");
        int cancelled = 0, answered = 0;
        for (; round < Rounds; round++)
        {
            using var cancel = new CancellationTokenSource();
            Volatile.Write(ref due, cancel);
            try
            {
                using HttpResponseMessage response = await client.GetAsync(origin, HttpCompletionOption.ResponseHeadersRead, cancel.Token);
                answered++;
            }
            catch (OperationCanceledException)
            {
                cancelled++;
            }

            Assert.True(await cancels.WaitAsync(10_000, TestContext.Current.CancellationToken), $"round {round} never reached the server");
            Assert.Equal("ok", await client.GetStringAsync(origin, TestContext.Current.CancellationToken));
        }

        // (A client of the blocking engine is cancelled before the answer is sent; the workers' engine tells a worker, which may read an answer first that comes at once: with none of them a millisecond later 343 to 500 of the 2,000 were cancelled on a quiet machine, and 19 on one whose host took most of
        // its processors.)
        int least = engine == HttpAsmClientEngine.Blocking ? Rounds / Moments : Rounds / Moments / 4;
        Assert.True(cancelled >= least && answered > 20, $"{cancelled} cancelled, {answered} answered: the cancels were not around the answers");
    }

    /// <summary>
    /// (C5) A request that its program gives up between a challenge and the sending with credentials does not go again: its server would carry out an order that nobody waits for. (The workers' engine posted it, and the
    /// cancel ended the wait for its answer alone: only the first sending of a request asked its token.)
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task SendsNothingMoreForARequestGivenUpAtItsChallenge(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Raw("HTTP/1.1 401 Who\r\nWWW-Authenticate: Basic realm=\"r\"\r\nContent-Length: 0\r\n\r\n"));
        using var given = new CancellationTokenSource();
        using HttpClient client = SideBySide.Client(which, handler => handler.Credentials = new GivesUp(given));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.PostAsync($"http://127.0.0.1:{upstream.Port}/", new StringContent("an order"), given.Token));
        await Task.Delay(200, TestContext.Current.CancellationToken);           // (a second one would be there by now)
        Assert.Single(upstream.Requests);
    }

    /// <summary>A program that gives its request up at the very moment it is asked for its password.</summary>
    /// <param name="request">The request's token.</param>
    private sealed class GivesUp(CancellationTokenSource request) : ICredentials
    {
        /// <inheritdoc/>
        public NetworkCredential GetCredential(Uri uri, string authType)
        {
            request.Cancel();
            return new NetworkCredential("a user", "a password");
        }
    }

    /// <summary>
    /// (C5) Whatever a token ends, ends with a <see cref="TaskCanceledException"/> that carries it, as under .NET's handler: a request given up before it was sent, one that waits for its turn or for its answer, a body
    /// that is read. Only a blocking Send with a token that is cancelled already throws the base class, under all three. Asked of the handlers themselves, for HttpClient puts an exception of its own around most.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task EndsWithTheExceptionOfDotNetsHandler(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(request => request.Target == "/body" ? UpstreamReply.Raw("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf") : UpstreamReply.Quiet);
        var options = new HttpAsmClientOptions { Engine = which == SideBySideHandler.Blocking ? HttpAsmClientEngine.Blocking : HttpAsmClientEngine.Workers, Workers = 1, MaxConnectionsPerOrigin = 1 };
        using var client = new HttpMessageInvoker(which == SideBySideHandler.DotNet ? new SocketsHttpHandler { MaxConnectionsPerServer = 1 } : new HttpAsmHandler(options));
        HttpRequestMessage To(string path) => new(HttpMethod.Get, $"http://127.0.0.1:{upstream.Port}{path}");
        async Task Ends(string where, CancellationToken token, Func<Task> what, Type? with = null)
        {
            Exception? end = await Record.ExceptionAsync(what);
            Assert.Equal((where, with ?? typeof(TaskCanceledException), true), (where, end?.GetType(), end is OperationCanceledException given && given.CancellationToken == token));
        }

        using var over = new CancellationTokenSource();
        over.Cancel();
        await Ends("before it was sent", over.Token, () => client.SendAsync(To("/quiet"), over.Token));
        await Ends("before it was sent, blocking", over.Token, () => Task.Run(() => client.Send(To("/quiet"), over.Token), TestContext.Current.CancellationToken), typeof(OperationCanceledException));

        using var first = new CancellationTokenSource();
        using var second = new CancellationTokenSource();
        Task<HttpResponseMessage> waiting = client.SendAsync(To("/quiet"), first.Token);
        while (upstream.Requests.IsEmpty)
        {
            await Task.Delay(1, TestContext.Current.CancellationToken);
        }

        Task<HttpResponseMessage> queued = client.SendAsync(To("/quiet"), second.Token);        // (one connection is all there may be)
        await Task.Delay(50, TestContext.Current.CancellationToken);
        second.Cancel();
        await Ends("in the queue", second.Token, () => queued);
        first.Cancel();
        await Ends("before its answer", first.Token, () => waiting);

        if (which != SideBySideHandler.Blocking)                    // (which has a body whole before it answers)
        {
            using var reading = new CancellationTokenSource();
            using HttpResponseMessage response = await client.SendAsync(To("/body"), TestContext.Current.CancellationToken);
            await using Stream body = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
            await body.ReadExactlyAsync(new byte[4], TestContext.Current.CancellationToken);
            ValueTask<int> read = body.ReadAsync(new byte[4], reading.Token);
            reading.Cancel();
            await Ends("in a read", reading.Token, async () => await read);
        }
    }
}

/// <summary>
/// A listener that takes no more connections: nobody accepts, and connections of its own fill its queue, so that the kernel drops the next one's SYN and its connect waits - for minutes, the SYN repeated.
/// </summary>
internal sealed class FullListener : IDisposable
{
    /// <summary>The listener.</summary>
    private readonly Socket listener = new(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);

    /// <summary>The connections that fill it.</summary>
    private readonly List<Socket> filling = [];

    /// <summary>Listens on 127.0.0.1 and fills the queue.</summary>
    /// <exception cref="InvalidOperationException">The queue took 64 connections and was not full.</exception>
    public FullListener()
    {
        listener.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        listener.Listen(0);
        Port = ((IPEndPoint)listener.LocalEndPoint!).Port;
        while (true)
        {
            var next = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { Blocking = false };
            filling.Add(next);
            try
            {
                next.Connect(IPAddress.Loopback, Port);
            }
            catch (SocketException e) when (e.SocketErrorCode is SocketError.WouldBlock or SocketError.InProgress)
            {
                // (as every connect without waiting)
            }

            // Over loopback a connect that is taken is done at once; the first one that is not has met a full queue.
            if (!next.Poll(TimeSpan.FromMilliseconds(200), SelectMode.SelectWrite))
            {
                return;
            }

            if (filling.Count == 64)
            {
                throw new InvalidOperationException("the listener's queue does not fill");
            }
        }
    }

    /// <summary>Its port.</summary>
    public int Port { get; }

    /// <summary>Closes all of them; a connect that waits is refused then, when its SYN is repeated.</summary>
    public void Dispose()
    {
        filling.ForEach(socket => socket.Dispose());
        listener.Dispose();
    }
}
