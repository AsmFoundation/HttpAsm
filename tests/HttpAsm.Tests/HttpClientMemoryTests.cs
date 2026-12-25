using System.Net;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) What <see cref="HttpAsmHandler"/> gives back, measured as the C library's heap in use (glibc's mallinfo2: <see cref="Native.HeapInUse"/>). In the
/// serial collection, for that measure is the whole process's (<see cref="UpstreamH3MemoryTests"/> says what became of a test beside others).
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientMemoryTests
{
    /// <summary>
    /// Answers whose body nobody read leave nothing behind, though all of it had come: their streams wait in the library for a reader, on no connection, until the response's
    /// disposal gives them up - drained, or with <see cref="HttpAsmClientOptions.MaxResponseDrainSize"/> 0 cancelled. That cancel had found nothing to end, and kept 60,000 octets
    /// of every such answer for good, and the request's own objects with them.
    /// </summary>
    /// <param name="drain">The handler's MaxResponseDrainSize.</param>
    /// <param name="version">The requests' version, exactly: over HTTP/1.1 the connection is closed instead.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(0, "2.0")]
    [InlineData(1 << 20, "2.0")]
    [InlineData(0, "1.1")]
    public async Task KeepsNothingOfBodiesGivenUp(int drain, string version)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] body = UpstreamH2Tests.Pattern(60_000);
        using var server = new TestServer(x => x.Respond(200, x.Target == "/body" ? body : "ok"u8.ToArray()), workers: 1);
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, MaxResponseDrainSize = drain }))
        {
            BaseAddress = new Uri($"http://127.0.0.1:{server.Port}"),
            DefaultRequestVersion = Version.Parse(version),
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
        };
        async Task Round()
        {
            for (int i = 0; i < 50; i++)
            {
                using (HttpResponseMessage given = await client.GetAsync("/body", HttpCompletionOption.ResponseHeadersRead, ct))
                {
                    Assert.Equal(HttpStatusCode.OK, given.StatusCode);
                    Assert.Equal("ok", await client.GetStringAsync("/after", ct));          // (over HTTP/2 the body's end came before this answer, on the same connection)
                }

                Assert.Equal("ok", await client.GetStringAsync("/after", ct));              // (posted after the disposal's cancel or drain, taken after it)
            }
        }

        await HeapRounds.AssertNoGrowthAsync(100_000, Round);
    }

    /// <summary>
    /// (C5) An answer that .NET has no memory for fails its request, and takes its connection with it: the blocking engine's client holds all of that answer in native memory, and nobody else knows of it. (Until 2026-12-25 it stayed for as long as the process, socket and
    /// answer: with the one program that has no memory to lose.) In a process of its own, whose heap has a limit.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsAConnectionWhoseAnswerFindsNoMemory()
    {
        Platform.RequireLinuxX64();
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientMemoryTests), nameof(EndsAConnectionWhoseAnswerFindsNoMemory), runtime: "DOTNET_GCHeapHardLimit=C000000"))      // 192 MiB
        {
            return;
        }

        CancellationToken ct = TestContext.Current.CancellationToken;
        const int length = 130 << 20;                                       // (its array is one of 256 MiB: the pool rents powers of two)
        using var closed = new SemaphoreSlim(0);
        using var origin = new RawUpstream((socket, _) =>
        {
            byte[] piece = new byte[1 << 16];
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> _rest))
            {
                int octets = head.StartsWith("GET /small ", StringComparison.Ordinal) ? 2 : length;
                socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {octets}\r\n\r\n"));
                for (int left = octets; left > 0; left -= piece.Length)
                {
                    socket.Send(piece, Math.Min(left, piece.Length), SocketFlags.None);
                }
            }

            closed.Release();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Blocking, MaxConnectionsPerOrigin = 1 })) { BaseAddress = new Uri($"http://127.0.0.1:{origin.Port}") };
        Assert.Equal(2, (await client.GetByteArrayAsync("/small", ct)).Length);
        await Assert.ThrowsAsync<OutOfMemoryException>(() => client.GetAsync("/large", HttpCompletionOption.ResponseHeadersRead, ct));
        Assert.True(await closed.WaitAsync(10_000, ct), "its connection is open still, and the answer in the library's memory");

        // The place of that connection is free, and the handler goes on.
        Assert.Equal(2, (await client.GetByteArrayAsync("/small", ct)).Length);
        Assert.Equal(2, origin.Connections);
    }

    /// <summary>
    /// (C5) An answer that waits for its server holds no more of the heap than a few octets need, however it is read: 600 of them at once, each with the beginning of its content there and the rest still to come - event streams, a slow server's lists,
    /// a gateway in front of either. In a process whose heap has a limit, 128 MiB here, as .NET gives itself one in every container that has one (three quarters of its memory).
    /// </summary>
    /// <param name="how">How the program reads: "text" (GetStringAsync), "whole" (GetAsync, which takes the content into memory), "stream" (a little at a time), "copy" (into a stream of its own); "coded ..." a content in gzip.</param>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("text", SideBySideHandler.DotNet)]
    [InlineData("text", SideBySideHandler.Workers)]
    [InlineData("whole", SideBySideHandler.DotNet)]
    [InlineData("whole", SideBySideHandler.Workers)]
    [InlineData("stream", SideBySideHandler.DotNet)]
    [InlineData("stream", SideBySideHandler.Workers)]
    [InlineData("copy", SideBySideHandler.DotNet)]
    [InlineData("copy", SideBySideHandler.Workers)]
    [InlineData("coded text", SideBySideHandler.DotNet)]
    [InlineData("coded text", SideBySideHandler.Workers)]
    [InlineData("coded stream", SideBySideHandler.Workers)]
    [InlineData("coded copy", SideBySideHandler.Workers)]
    public async Task HoldsManyAnswersThatWait(string how, SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientMemoryTests), nameof(HoldsManyAnswersThatWait), $"{how} {which}", tests: 12, runtime: "DOTNET_GCHeapHardLimit=8000000") || ProxyChild.Case != $"{how} {which}")
        {
            return;
        }

        int count = how == "coded copy" ? 900 : 600;                        // (600 of 128 KiB, which such a copy kept once, are 75 MiB of the 128: they passed. .NET's handler ends at 900 coded texts)
        CancellationToken ct = TestContext.Current.CancellationToken;
        bool coded = how.StartsWith("coded ", StringComparison.Ordinal);
        string way = coded ? how[6..] : how;
        using var origin = new WaitingOrigin(count, coded, ct);
        using HttpClient client = SideBySide.Client(which, settings => settings.AutomaticDecompression = DecompressionMethods.GZip);
        client.Timeout = TimeSpan.FromSeconds(100);
        string address = $"http://127.0.0.1:{origin.Port}/";
        async Task<string> ReadAsync()
        {
            switch (way)
            {
                case "whole":
                    using (HttpResponseMessage response = await client.GetAsync(address, ct))
                    {
                        return await response.Content.ReadAsStringAsync(ct);
                    }

                case "stream" or "copy":
                    using (HttpResponseMessage response = await client.GetAsync(address, HttpCompletionOption.ResponseHeadersRead, ct))
                    {
                        await using Stream stream = await response.Content.ReadAsStreamAsync(ct);
                        if (way == "stream")
                        {
                            return await new StreamReader(stream).ReadToEndAsync(ct);
                        }

                        await using var pipe = new BufferedStream(new MemoryStream());
                        await stream.CopyToAsync(pipe, ct);
                        await pipe.FlushAsync(ct);
                        return $"{pipe.Length} octets";
                    }

                default:
                    return await client.GetStringAsync(address, ct);
            }
        }

        Task<string>[] all = [.. Enumerable.Range(0, count).Select(_ => ReadAsync())];
        await origin.Waiting.WaitAsync(TimeSpan.FromSeconds(60), ct);
        await Task.Delay(1000, ct);                                         // (time for each to ask for the rest: whoever finds no memory for that has heard it by then)
        origin.Go();
        string[] got = await Task.WhenAll(all);
        Assert.All(got, text => Assert.Equal(way == "copy" ? "12 octets" : "first, last.", text));
    }

    /// <summary>A server whose answers all wait in the middle of their content until every one of them does, and the test gives the word.</summary>
    private sealed class WaitingOrigin : IDisposable
    {
        /// <summary>Where it listens.</summary>
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);

        /// <summary>The test's word.</summary>
        private readonly TaskCompletionSource go = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>All answers have begun.</summary>
        private readonly TaskCompletionSource waiting = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>How many answers are still to begin.</summary>
        private int left;

        /// <summary>Starts it. It serves one request on each connection.</summary>
        /// <param name="count">How many requests come.</param>
        /// <param name="coded">Whether the contents are sent in gzip.</param>
        /// <param name="ct">Ends it.</param>
        public WaitingOrigin(int count, bool coded, CancellationToken ct)
        {
            left = count;
            listener.Start(count);
            byte[][] parts = coded ? HttpClientBodyStreamTests.Coded("first, ", "last.") : ["first, "u8.ToArray(), "last."u8.ToArray()];
            byte[] first = [.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\n{(coded ? "Content-Encoding: gzip\r\n" : "")}Transfer-Encoding: chunked\r\n\r\n"), .. Chunk(parts[0])], last = [.. Chunk(parts[1]), .. "0\r\n\r\n"u8];
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    Socket socket = await listener.AcceptSocketAsync(ct);
                    _ = ServeAsync(socket, first, last, ct);
                }
            }, ct);
        }

        /// <summary>The port it listens on.</summary>
        public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;

        /// <summary>Completes once every answer has begun.</summary>
        public Task Waiting => waiting.Task;

        /// <summary>Lets every answer end.</summary>
        public void Go() => go.TrySetResult();

        /// <summary>Stops listening.</summary>
        public void Dispose()
        {
            go.TrySetResult();
            listener.Dispose();
        }

        /// <summary>One chunk of a content (RFC 9112 7.1).</summary>
        /// <param name="octets">Its octets.</param>
        /// <returns>The chunk.</returns>
        private static byte[] Chunk(ReadOnlySpan<byte> octets) => [.. Encoding.ASCII.GetBytes($"{octets.Length:x}\r\n"), .. octets, .. "\r\n"u8];

        /// <summary>One connection, and its one request.</summary>
        /// <param name="socket">The connection.</param>
        /// <param name="first">The answer up to its content's middle.</param>
        /// <param name="last">The rest of it.</param>
        /// <param name="ct">Ends it.</param>
        /// <returns>The work.</returns>
        private async Task ServeAsync(Socket socket, byte[] first, byte[] last, CancellationToken ct)
        {
            using (socket)
            {
                byte[] head = new byte[2048];
                int length = 0;
                while (!head.AsSpan(0, length).EndsWith("\r\n\r\n"u8))
                {
                    int n = await socket.ReceiveAsync(head.AsMemory(length), ct);
                    if (n == 0)
                    {
                        return;
                    }

                    length += n;
                }

                await socket.SendAsync(first, ct);
                if (Interlocked.Decrement(ref left) == 0)
                {
                    waiting.TrySetResult();
                }

                await go.Task;
                await socket.SendAsync(last, ct);
                await socket.ReceiveAsync(head, ct);                        // (until the client closes)
            }
        }
    }
}
