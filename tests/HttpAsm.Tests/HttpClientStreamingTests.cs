using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C2: the owner's pick of 2026-12-17, "measure both") HttpAsmHandler's workers engine handing a
/// response over at its head and its body as it comes, by default since the owner's pick of 2026-12-18 ("Read-ahead
/// + filled read"): the caller's reads through a 256 KiB read-ahead, HttpClient's buffering in fill reads of the
/// body's length - behind one <see cref="Stream"/> and one <see cref="HttpContent"/>. Answers are played out by
/// <see cref="StreamOrigin"/> at the test's word, so a read lands while the body is still on its way.
/// </summary>
public sealed class HttpClientStreamingTests
{
    /// <summary>A client of the default workers engine (bodies streamed, the owner's pick), one worker.</summary>
    /// <param name="tls">The TLS options, or null for the defaults.</param>
    /// <returns>The client (dispose it).</returns>
    private static HttpClient Client(HttpAsmTlsOptions? tls = null) =>
        new(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            Tls = tls ?? new HttpAsmTlsOptions(),
        }));

    /// <summary>
    /// The response comes at its head, while the origin still holds the rest of the body: its status and fields are
    /// there (Content-Length on the content's headers), the first read gets what came with the head, and the rest
    /// arrives once the origin sends it - every octet, in order, then the end.
    /// </summary>
    [Fact]
    public async Task HandsTheResponseOverAtItsHead()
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
        using var client = Client();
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
    [Fact]
    public async Task ReadsAStreamedBodyWholeTheEverydayWays()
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
        using var client = Client();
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
    [Fact]
    public async Task ReadsTheBodyInPiecesOfEverySize()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(100 * 1024, 3);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(data.Length), .. data]);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client();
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
    [Fact]
    public async Task KeepsUpWithASlowReader()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(4 * 1024 * 1024, 4);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(data.Length), .. data]);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client();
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
    /// A body disposed before its end with more left than the drain may drop (10 MB against the default
    /// MaxResponseDrainSize, 1 MiB) ends in its worker at once: its connection is closed (the origin sees the client's
    /// close), never kept holding the rest; the next request takes a new connection and is answered.
    /// </summary>
    [Fact]
    public async Task EndsABodyDisposedBeforeItsEnd()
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
        using var client = Client();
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
    /// A body disposed before its end with little left is drained (the owner's pick of 2026-12-18, "Drain, then
    /// reuse"): its worker reads the rest for nothing and keeps the connection, which the next request takes - one
    /// connection for both, within the default limits (1 MiB, 2 s). The pool holds one connection, so the next request
    /// waits for the drain rather than dialing beside it: a drain that closed would show as a second connection.
    /// </summary>
    [Fact]
    public async Task KeepsTheConnectionOfABodyDisposedNearItsEnd()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(300 * 1024, 10);
        using var origin = new StreamOrigin((socket, request) =>
        {
            byte[] body = request.Target == "/again" ? data.AsSpan(0, 4096).ToArray() : data;
            socket.Send([.. Head(body.Length), .. body]);
            return StreamOrigin.Next.Serve;
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, MaxConnectionsPerOrigin = 1 }));
        string url = $"http://127.0.0.1:{origin.Port}";
        using (var response = await client.GetAsync(url + "/", HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken))
        {
            await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
            Assert.True(await stream.ReadAsync(new byte[100], TestContext.Current.CancellationToken) > 0);
        }

        Assert.Equal(data.AsSpan(0, 4096).ToArray(), await client.GetByteArrayAsync(url + "/again", TestContext.Current.CancellationToken));
        Assert.Equal(1, origin.Connections);
    }

    /// <summary>
    /// A disposed body the drain cannot keep closes its connection - the origin sees the close - and the next request
    /// dials again: more left than MaxResponseDrainSize (64 KiB here), at once; a silent origin past
    /// ResponseDrainTimeout (300 ms here), only then; and with MaxResponseDrainSize 0 the drain is off: closed at once.
    /// </summary>
    /// <param name="limit">"size", "timeout" or "off".</param>
    [Theory]
    [InlineData("size")]
    [InlineData("timeout")]
    [InlineData("off")]
    public async Task ClosesWhatTheDrainCannotKeep(string limit)
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(4096, 11);
        var closed = new ManualResetEventSlim();
        using var origin = new StreamOrigin((socket, request) =>
        {
            if (request.Target == "/again")
            {
                socket.Send([.. Head(data.Length), .. data]);
                return StreamOrigin.Next.Serve;
            }

            socket.Send([.. Head(limit == "timeout" ? 100_000 : 300 * 1024), .. data]);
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
        var options = new HttpAsmClientOptions { Workers = 1, ResponseDrainTimeout = TimeSpan.FromSeconds(10) };
        switch (limit)
        {
            case "size":
                options.MaxResponseDrainSize = 64 * 1024;
                break;
            case "timeout":
                options.ResponseDrainTimeout = TimeSpan.FromMilliseconds(300);
                break;
            default:
                options.MaxResponseDrainSize = 0;
                break;
        }

        using var client = new HttpClient(new HttpAsmHandler(options));
        string url = $"http://127.0.0.1:{origin.Port}";
        using (var response = await client.GetAsync(url + "/", HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken))
        {
            await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
            Assert.True(await stream.ReadAsync(new byte[100], TestContext.Current.CancellationToken) > 0);
        }

        var clock = System.Diagnostics.Stopwatch.StartNew();
        Assert.True(closed.Wait(10_000, TestContext.Current.CancellationToken), "the connection of a disposed body stayed open");
        if (limit == "timeout")
        {
            Assert.InRange(clock.ElapsedMilliseconds, 200, 8000);                // the window, not at once
        }
        else
        {
            Assert.InRange(clock.ElapsedMilliseconds, 0, 5000);                  // at once, not the 10 s window
        }

        Assert.Equal(data, await client.GetByteArrayAsync(url + "/again", TestContext.Current.CancellationToken));
        Assert.Equal(2, origin.Connections);
    }

    /// <summary>
    /// A read waiting on an origin that holds the rest ends when its token is cancelled (OperationCanceledException),
    /// and the body with it: a later read throws (an IOException), and the response's disposal is quiet.
    /// </summary>
    [Fact]
    public async Task CancelsAReadThatWaits()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(100_000), .. Data(1000, 6)]);
            return StreamOrigin.Next.Hold;
        });
        using var client = Client();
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
    [Fact]
    public async Task FailsABodyTheOriginCuts()
    {
        Platform.RequireLinuxX64();
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(100_000), .. Data(1000, 7)]);
            Pause.AtLeast(100);
            return StreamOrigin.Next.Close;
        });
        using var client = Client();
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
    [Fact]
    public async Task ReadsAStreamedBodyOnce()
    {
        Platform.RequireLinuxX64();
        byte[] data = Data(200 * 1024, 8);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(data.Length), .. data]);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client();
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        var first = new MemoryStream();
        await response.Content.CopyToAsync(first, TestContext.Current.CancellationToken);
        Assert.Equal(data, first.ToArray());
        await Assert.ThrowsAsync<InvalidOperationException>(() => response.Content.CopyToAsync(Stream.Null, TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// (C5) One read at a time: whatever else asks for an answer's octets while a read waits for them is refused, and leaves the read what it has, its buffer above all. (A copy gave that buffer to the next answer first, and was refused then,
    /// until 2026-12-25: the worker filled it for both, and each read what the other's server had sent.)
    /// </summary>
    [Fact]
    public async Task RefusesWhateverComesBesideARead()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        (Gate ofA, Gate ofB) = (new Gate(), new Gate());
        using var origin = new StreamOrigin((socket, request) =>
        {
            bool isA = request.Target == "/a";
            socket.Send(Head(1000));
            (isA ? ofA : ofB).Pass();
            byte[] octets = new byte[1000];
            octets.AsSpan().Fill(isA ? (byte)'a' : (byte)'b');
            socket.Send(octets);
            return StreamOrigin.Next.Serve;
        });
        using var client = Client();
        using HttpResponseMessage a = await client.GetAsync($"http://127.0.0.1:{origin.Port}/a", HttpCompletionOption.ResponseHeadersRead, ct);
        Stream first = await a.Content.ReadAsStreamAsync(ct);
        byte[] some = new byte[100];
        Task<int> waits = first.ReadAsync(some, ct).AsTask();
        await Assert.ThrowsAsync<InvalidOperationException>(() => first.ReadAsync(new byte[10], ct).AsTask());
        Assert.Throws<InvalidOperationException>(() => first.Read(new byte[10]));
        await Assert.ThrowsAsync<InvalidOperationException>(() => first.CopyToAsync(Stream.Null, ct));
        Assert.False(waits.IsCompleted);

        // Another answer, of which one octet is read and the others lie in its own buffer when the first one's octets come.
        using HttpResponseMessage b = await client.GetAsync($"http://127.0.0.1:{origin.Port}/b", HttpCompletionOption.ResponseHeadersRead, ct);
        Stream second = await b.Content.ReadAsStreamAsync(ct);
        ofB.Open();
        byte[] whole = new byte[1000];
        Assert.Equal(1, await second.ReadAsync(whole.AsMemory(0, 1), ct));
        ofA.Open();
        Assert.Equal(100, await waits);
        await second.ReadExactlyAsync(whole.AsMemory(1), ct);
        Assert.Equal((new string('a', 100), new string('b', 1000)), (Encoding.ASCII.GetString(some), Encoding.ASCII.GetString(whole)));
        var rest = new MemoryStream();
        await first.CopyToAsync(rest, ct);
        Assert.Equal(new string('a', 900), Encoding.ASCII.GetString(rest.ToArray()));
    }

    /// <summary>A body over TLS streams the same way: its records opened into the worker's input, the plaintext pushed or
    /// read into the reader's buffers (never straight from the socket: the records must be opened first).</summary>
    [Fact]
    public async Task StreamsABodyOverTls()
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
        using var client = Client(new HttpAsmTlsOptions { TrustedRoots = [pki.Root] });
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

    /// <summary>A body over TLS disposed near its end is drained the same way - its records opened, the plaintext
    /// dropped - and the connection, with its handshake, is kept for the next request: one connection for both.</summary>
    [Fact]
    public async Task DrainsABodyOverTls()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        byte[] data = RandomNumberGenerator.GetBytes(300 * 1024);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            while (TlsOrigin.ReadHead(c.Stream) is { } head)
            {
                TlsOrigin.ReadBody(c.Stream, head);
                TlsOrigin.Answer(c.Stream, data);
            }
        }, alpn: [SslApplicationProtocol.Http11]);
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            MaxConnectionsPerOrigin = 1,                                     // the next request waits for the drain
            Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        }));
        string url = $"https://localhost:{origin.Port}/";
        using (var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken))
        {
            await using var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
            Assert.True(await stream.ReadAsync(new byte[100], TestContext.Current.CancellationToken) > 0);
        }

        Assert.Equal(SHA256.HashData(data), SHA256.HashData(await client.GetByteArrayAsync(url, TestContext.Current.CancellationToken)));
        Assert.Equal(1, origin.Connections);
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// The handler's disposal ends no body, not even one whose server says nothing more (C5; until 2026-12-25 it did, after five seconds): the read that waits goes on waiting, until the program gives it up. Then the connection closes at once, for nobody
    /// will ask again.
    /// </summary>
    [Fact]
    public async Task LeavesABodyToItsReaderWhenTheHandlerIsDisposed()
    {
        Platform.RequireLinuxX64();
        var closed = new TaskCompletionSource<int>(TaskCreationOptions.RunContinuationsAsynchronously);
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. Head(100_000), .. Data(1000, 9)]);
            int more = 0;
            try
            {
                more = socket.Receive(new byte[1]);
            }
            catch (SocketException)
            {
                // (reset: closed as well)
            }

            closed.TrySetResult(more);
            return StreamOrigin.Next.Hold;
        });
        var client = Client();
        using var response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead,
            TestContext.Current.CancellationToken);
        var stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var buffer = new byte[4096];
        int got = 0;
        while (got < 1000)
        {
            got += await stream.ReadAsync(buffer, TestContext.Current.CancellationToken);
        }

        using var given = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        Task<int> waiting = stream.ReadAsync(buffer, given.Token).AsTask();
        client.Dispose();
        await Task.Delay(300, TestContext.Current.CancellationToken);
        Assert.False(waiting.IsCompleted || closed.Task.IsCompleted);
        await given.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken));
        Assert.Equal(0, await closed.Task.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// (C5) A body that is disposed from another thread between two of its reads has no end for its reader: every read brings octets, or says that the body was disposed; only the last octet is followed by an
    /// end. (Until 2026-12-24 the end of the drain, which the disposal began, passed for the reader's: a body given up in its middle read like one that had come whole. The decoder of the content codings
    /// found it, to which it was a content that stops in the middle.)
    /// </summary>
    [Fact]
    public async Task ADisposalIsNoEnd()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] data = Data(200_000, 9);
        using var server = new ScriptedUpstream(_ => new UpstreamReply([.. Head(data.Length), .. data]));
        using var client = Client();
        int disposedInTime = 0;
        await Task.WhenAll(Enumerable.Range(0, 8).Select(async worker =>
        {
            var random = new Random(worker);
            byte[] buffer = new byte[300_000];
            for (int i = 0; i < 250; i++)
            {
                using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{server.Port}/", HttpCompletionOption.ResponseHeadersRead, ct);
                Stream stream = await response.Content.ReadAsStreamAsync(ct);
                int spins = random.Next(10_000), size = random.Next(1000, 20_000), read = 0;
                Task disposal = Task.Run(() =>
                {
                    Thread.SpinWait(spins);
                    stream.Dispose();
                }, ct);
                try
                {
                    // (through the read-ahead, or each lent to the worker itself)
                    int n;
                    while ((n = await stream.ReadAsync(i % 2 == 0 ? buffer.AsMemory(0, size) : buffer, ct)) > 0)
                    {
                        read += n;
                    }

                    Assert.True(read == data.Length, $"the end after {read} of {data.Length} octets");
                }
                catch (Exception e) when (e is ObjectDisposedException or HttpIOException { InnerException: ObjectDisposedException })
                {
                    // (a read that began behind the disposal, or one that was under way)
                    Interlocked.Increment(ref disposedInTime);
                }

                await disposal;
            }
        }));
        Assert.True(disposedInTime > 100, $"{disposedInTime} of 2,000 disposals came before the end: this proves nothing");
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
