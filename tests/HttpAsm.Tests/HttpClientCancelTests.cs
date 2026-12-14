using System.Diagnostics;
using System.Net.Http;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1; the owner's pick of 2026-12-14, "Cancel in the worker, now") A cancelled request through
/// HttpAsmHandler's workers engine ends in the worker (httpasm_upstream_cancel): its task ends at once as
/// .NET's own handler's does (TaskCanceledException; HttpClient.Timeout's with a TimeoutException inside), its
/// connection is closed rather than held until an answer that may never come, and a lent body is the caller's again
/// as soon as the task ends.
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
    [Fact]
    public async Task CancelsAGetAtOnceAndFreesItsConnection()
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
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, MaxConnectionsPerOrigin = 1 }));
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
    [Fact]
    public async Task EndsAStuckUploadAndAQuietGetAtTheTimeout()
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
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }))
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
}
