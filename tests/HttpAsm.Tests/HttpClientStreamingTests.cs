using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-17, "measure both") HttpAsmHandler's workers engine handing a
/// response over at its head and its body as it comes - pushed into a bounded queue the response's stream reads from,
/// pulled with each read's own buffer lent to the worker, or pulled through a 256 KiB read-ahead buffer - all behind
/// one <see cref="Stream"/> and one <see cref="HttpContent"/>, each test run in the three shapes (the internal
/// <c>HttpAsmClientOptions.Streaming</c> switch under measurement). Answers are played out by <see cref="StreamOrigin"/>
/// at the test's word, so a read lands while the body is still on its way.
/// </summary>
public sealed class HttpClientStreamingTests
{
    /// <summary>A client whose workers engine streams bodies the given way, one worker.</summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    /// <param name="tls">The TLS options, or null for the defaults.</param>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Client(int shape, HttpAsmTlsOptions? tls = null) =>
        new(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            Streaming = shape switch { 1 => HttpAsmBodyStreaming.Pull, 2 => HttpAsmBodyStreaming.PullAhead, _ => HttpAsmBodyStreaming.Push },
            Tls = tls ?? new HttpAsmTlsOptions(),
        }));

    /// <summary>
    /// The response comes at its head, while the origin still holds the rest of the body: its status and fields are
    /// there (Content-Length on the content's headers), the first read gets what came with the head, and the rest
    /// arrives once the origin sends it - every octet, in order, then the end.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task HandsTheResponseOverAtItsHead(int shape)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(300 * 1024, 1);
        var more = new Gate();
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(data.Length, "X-Seen: yes"), .. data.AsSpan(0, 1000)]);
            more.Pass();
            socket.Send(data.AsSpan(1000));
            return StreamOrigin.Next.Serve;
        });
        using var client = Client(shape);
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/a", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(data.Length, response.Content.Headers.ContentLength);
        Assert.Equal("yes", Assert.Single(response.Headers.GetValues("X-Seen")));
        await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var first = new byte[4096];
        int n = await stream.ReadAsync(first, TestContext.Current.CancellationToken);
        Assert.InRange(n, 1, 1000);
        more.Open();
        var rest = new MemoryStream();
        rest.Write(first, 0, n);
        await stream.CopyToAsync(rest, TestContext.Current.CancellationToken);
        Assert.Equal(data, rest.ToArray());
        Assert.Equal(0, await stream.ReadAsync(first, TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// The everyday ways of reading a body whole read a streamed one whole: GetByteArrayAsync, GetStringAsync, and
    /// GetAsync's buffering (then ReadAsByteArrayAsync) - a body far larger than what comes with its head, so it
    /// streams; one after another on the kept connection.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task ReadsAStreamedBodyWholeTheEverydayWays(int shape)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(1024 * 1024, 2);
        string text = new('t', 200 * 1024);
        using var origin = new StreamOrigin((socket, request) =>
        {
            byte[] body = request.Target == "/text" ? Encoding.ASCII.GetBytes(text) : data;
            socket.Send([.. Head(body.Length), .. body]);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client(shape);
        string url = $"http://127.0.0.1:{origin.Port}";
        Assert.Equal(data, await client.GetByteArrayAsync(url + "/bytes", TestContext.Current.CancellationToken));
        Assert.Equal(text, await client.GetStringAsync(url + "/text", TestContext.Current.CancellationToken));
        using (var response = await client.GetAsync(url + "/bytes", TestContext.Current.CancellationToken))
        {
            Assert.Equal(data, await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
            Assert.Equal(data, await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));     // buffered: again
        }

        Assert.Equal(1, origin.Connections);
    }

    /// <summary>
    /// Reads of every size take the body in order: one octet (ReadByte), a few, the synchronous Read and the
    /// asynchronous one - a pushed body's chunk taken in pieces, a pulled body's reads smaller than what came.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task ReadsTheBodyInPiecesOfEverySize(int shape)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(100 * 1024, 3);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(data.Length), .. data]);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client(shape);
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var got = new MemoryStream();
        got.WriteByte((byte)stream.ReadByte());
        var seven = new byte[7];
        got.Write(seven, 0, stream.Read(seven, 0, 7));
        got.Write(seven, 0, await stream.ReadAsync(seven.AsMemory(), TestContext.Current.CancellationToken));
        var piece = new byte[5000];
        int n;
        while ((n = stream.Read(piece)) > 0)
        {
            got.Write(piece, 0, n);
        }

        Assert.Equal(data, got.ToArray());
        Assert.Equal(-1, stream.ReadByte());
        Assert.False(stream.CanSeek);
        Assert.Throws<NotSupportedException>(() => stream.Length);
        Assert.Throws<NotSupportedException>(() => stream.Write([1], 0, 1));
    }

    /// <summary>
    /// A reader slower than the network: the body still comes whole - a pushed body's queue pausing the connection
    /// while it is full and resuming as the reader drains it, a pulled body reading only when the reader asks.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task KeepsUpWithASlowReader(int shape)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(4 * 1024 * 1024, 4);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(data.Length), .. data]);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client(shape);
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var got = new MemoryStream();
        var piece = new byte[64 * 1024];
        int n, reads = 0;
        while ((n = await stream.ReadAsync(piece, TestContext.Current.CancellationToken)) > 0)
        {
            got.Write(piece, 0, n);
            if (++reads <= 10)
            {
                await Task.Delay(30, TestContext.Current.CancellationToken);     // the first reads lag: the queue fills
            }
        }

        Assert.Equal(data, got.ToArray());
    }

    /// <summary>
    /// A body disposed before its end ends in its worker: its connection is closed (the origin sees the client's
    /// close), never kept holding the rest; the next request takes a new connection and is answered.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task EndsABodyDisposedBeforeItsEnd(int shape)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(4096, 5);
        var closed = new ManualResetEventSlim();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/again")
            {
                socket.Send([.. Head(data.Length), .. data]);
                return StreamOrigin.Next.Serve;
            }

            socket.Send([.. Head(10_000_000), .. data]);
            var probe = new byte[1];
            try
            {
                if (socket.Receive(probe) == 0)
                {
                    closed.Set();                                           // the client's FIN
                }
            }
            catch (SocketException)
            {
                closed.Set();                                               // or its reset
            }

            return StreamOrigin.Next.Close;
        });
        using var client = Client(shape);
        string url = $"http://127.0.0.1:{origin.Port}";
        using (var response = await client.GetAsync(url + "/", HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken))
        {
            await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
            Assert.True(await stream.ReadAsync(new byte[100], TestContext.Current.CancellationToken) > 0);
        }

        Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the connection of a disposed body stayed open");
        Assert.Equal(data, await client.GetByteArrayAsync(url + "/again", TestContext.Current.CancellationToken));
        Assert.Equal(2, origin.Connections);
    }

    /// <summary>
    /// A read waiting on an origin that holds the rest ends when its token is cancelled (OperationCanceledException),
    /// and the body with it: a later read throws (an IOException), and the response's disposal is quiet.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task CancelsAReadThatWaits(int shape)
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(100_000), .. Data(1000, 6)]);
            return StreamOrigin.Next.Hold;
        });
        using var client = Client(shape);
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var buffer = new byte[4096];
        int got = 0;
        while (got < 1000)
        {
            got += await stream.ReadAsync(buffer, TestContext.Current.CancellationToken);
        }

        using var cancel = new CancellationTokenSource(100);
        // (the reads' counts are not looked at: each must throw)
        await Assert.ThrowsAnyAsync<OperationCanceledException>(async () => _ = await stream.ReadAsync(buffer.AsMemory(), cancel.Token));
        await Assert.ThrowsAnyAsync<IOException>(async () => _ = await stream.ReadAsync(buffer.AsMemory(), TestContext.Current.CancellationToken));
    }

    /// <summary>A body the origin cuts short fails its read with an IOException (HttpIOException, ResponseEnded), as
    /// .NET's own handler reports it.</summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task FailsABodyTheOriginCuts(int shape)
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(100_000), .. Data(1000, 7)]);
            Pause.AtLeast(100);
            return StreamOrigin.Next.Close;
        });
        using var client = Client(shape);
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var failure = await Assert.ThrowsAsync<HttpIOException>(() => stream.CopyToAsync(Stream.Null, TestContext.Current.CancellationToken));
        Assert.Equal(HttpRequestError.ResponseEnded, failure.HttpRequestError);
        await Assert.ThrowsAnyAsync<HttpRequestException>(() =>
            client.GetByteArrayAsync($"http://127.0.0.1:{origin.Port}/", TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// A streamed body is read once: a second stream or serialization of its content is refused
    /// (InvalidOperationException), as .NET's handler refuses a network body read twice.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task ReadsAStreamedBodyOnce(int shape)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(200 * 1024, 8);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(data.Length), .. data]);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client(shape);
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        var first = new MemoryStream();
        await response.Content.CopyToAsync(first, TestContext.Current.CancellationToken);
        Assert.Equal(data, first.ToArray());
        await Assert.ThrowsAsync<InvalidOperationException>(() => response.Content.CopyToAsync(Stream.Null, TestContext.Current.CancellationToken));
    }

    /// <summary>A body over TLS streams the same way: its records opened into the worker's input, the plaintext pushed or
    /// read into the reader's buffers (never straight from the socket: the records must be opened first).</summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task StreamsABodyOverTls(int shape)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        byte[] data = RandomNumberGenerator.GetBytes(3 << 20);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            while (TlsOrigin.ReadHead(c.Stream) is { } head)
            {
                TlsOrigin.ReadBody(c.Stream, head);
                TlsOrigin.Answer(c.Stream, data);
            }
        }, alpn: [SslApplicationProtocol.Http11]);
        using var client = Client(shape, new HttpAsmTlsOptions { TrustedRoots = [pki.Root] });
        using var response = await client.GetAsync($"https://localhost:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var got = new MemoryStream();
        var piece = new byte[16 * 1024];
        int n;
        while ((n = await stream.ReadAsync(piece, TestContext.Current.CancellationToken)) > 0)
        {
            got.Write(piece, 0, n);
        }

        Assert.Equal(SHA256.HashData(data), SHA256.HashData(got.ToArray()));
    }

    /// <summary>
    /// The handler's disposal ends a body still on its way: the stop's grace passes, the body's read fails with an
    /// IOException, never hangs, and nothing crashes the process.
    /// </summary>
    /// <param name="shape">0 pushed chunks, 1 pulled reads, 2 pulled through a read-ahead buffer.</param>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(2)]
    public async Task EndsABodyWhenTheHandlerIsDisposed(int shape)
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(100_000), .. Data(1000, 9)]);
            return StreamOrigin.Next.Hold;
        });
        var client = Client(shape);
        var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var buffer = new byte[4096];
        int got = 0;
        while (got < 1000)
        {
            got += await stream.ReadAsync(buffer, TestContext.Current.CancellationToken);
        }

        Task<int> waiting = stream.ReadAsync(buffer, TestContext.Current.CancellationToken).AsTask();
        await Task.Run(client.Dispose, TestContext.Current.CancellationToken);                  // the stop's grace: about 5 s
        await Assert.ThrowsAnyAsync<IOException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken));
        response.Dispose();
    }

    /// <summary>Deterministic octets, different for every seed.</summary>
    /// <param name="length">How many.</param>
    /// <param name="seed">The seed.</param>
    /// <returns>The octets.</returns>
    private static byte[] Data(int length, int seed)
    {
        var data = new byte[length];
        new Random(seed).NextBytes(data);
        return data;
    }

    /// <summary>A 200's head with a Content-Length and optional extra field lines.</summary>
    /// <param name="length">The body's length.</param>
    /// <param name="fields">Extra field lines ("Name: value"), or empty.</param>
    /// <returns>Its octets.</returns>
    private static byte[] Head(int length, string fields = "") =>
        Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n{(fields.Length > 0 ? fields + "\r\n" : "")}\r\n");
}
