using System.Net.Http;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1) Requests and answers ordinary .NET code meets, which the handler must serve as .NET's own
/// handler does - found by probing it on 2026-12-16: a POST asking for 100-continue (refused until then: the writer owns
/// Expect), a HEAD, an interim 103 before the final answer, a request's own Host header (dropped until then).
/// </summary>
public sealed class HttpClientParityTests
{
    /// <summary>A POST with Expect: 100-continue whose server sends 100 Continue, then 200: the final answer comes back.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task AnswersAnExpectContinuePost(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            var (head, rest) = RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 100 Continue\r\n\r\n"u8.ToArray());
            RawUpstream.Drain(socket, rest, RawUpstream.ContentLength(head));
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{upstream.Port}/expect") { Content = new ByteArrayContent(new byte[100]) };
        request.Headers.ExpectContinue = true;

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(200, (int)response.StatusCode);
        Assert.Equal("done", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>A HEAD request: the answer's Content-Length kept among the content's headers, no body read.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task AnswersAHead(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out var head, out List<byte> _rest))
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n"u8.ToArray());
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
        using var request = new HttpRequestMessage(HttpMethod.Head, $"http://127.0.0.1:{upstream.Port}/head");

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(200, (int)response.StatusCode);
        Assert.Equal(1234, response.Content.Headers.ContentLength);
        Assert.Empty(await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>An interim 103 Early Hints before the final answer: the final answer comes back.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task SkipsAnEarlyHint(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        using var upstream = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.Send("HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfinal"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));

        Assert.Equal("final", await client.GetStringAsync($"http://127.0.0.1:{upstream.Port}/hints", TestContext.Current.CancellationToken));
    }

    /// <summary>A request whose own Host header names another host (virtual hosting by address): sent as given, as
    /// .NET's handler sends it.</summary>
    /// <param name="engine">The engine.</param>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task SendsTheRequestsOwnHost(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        string? seen = null;
        using var upstream = new RawUpstream((socket, _) =>
        {
            var (head, _) = RawUpstream.ReadHead(socket);
            seen = head;
            socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray());
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
        using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{upstream.Port}/virtual");
        request.Headers.Host = "virtual.example";

        using var response = await client.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(200, (int)response.StatusCode);
        Assert.NotNull(seen);
        Assert.Contains("\r\nHost: virtual.example", "\r\n" + seen);
    }
}
