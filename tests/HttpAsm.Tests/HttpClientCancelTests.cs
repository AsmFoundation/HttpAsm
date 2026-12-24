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
    /// (C5) A cancel harms the request it is for and no other: tokens that are cancelled at any moment around their answer's, a request without one behind each on the same handler. That one is answered every
    /// time: a connection whose cancel came behind its answer must not be given on.
    /// </summary>
    /// <returns>The test.</returns>
    /// <remarks>The moment that matters lasts a microsecond: with an engine that kept such a connection, 1 or 2 of the 2,000 rounds failed on the lab.</remarks>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task HarmsNoOtherRequest(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(_ => UpstreamReply.Ok("ok"));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1, MaxConnectionsPerOrigin = 1 }));
        var origin = new Uri($"http://127.0.0.1:{upstream.Port}/");
        // How long an answer takes here, for cancels spread around it.
        var clock = Stopwatch.StartNew();
        for (int i = 0; i < 100; i++)
        {
            Assert.Equal("ok", await client.GetStringAsync(origin, TestContext.Current.CancellationToken));
        }

        double usual = clock.Elapsed.TotalMicroseconds / 100;
        int cancelled = 0, answered = 0;
        for (int i = 0; i < 2_000; i++)
        {
            using var cancel = new CancellationTokenSource();
            Task<HttpResponseMessage> request = client.GetAsync(origin, HttpCompletionOption.ResponseHeadersRead, cancel.Token);
            double until = usual * (i % 40) / 20;                               // from at once to twice the usual time
            var wait = Stopwatch.StartNew();
            while (wait.Elapsed.TotalMicroseconds < until)
            {
                Thread.SpinWait(10);
            }

            cancel.Cancel();
            try
            {
                using HttpResponseMessage response = await request;
                answered++;
            }
            catch (OperationCanceledException)
            {
                cancelled++;
            }

            Assert.Equal("ok", await client.GetStringAsync(origin, TestContext.Current.CancellationToken));
        }

        Assert.True(cancelled > 20 && answered > 20, $"{cancelled} cancelled, {answered} answered: the cancels were not around the answers");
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
