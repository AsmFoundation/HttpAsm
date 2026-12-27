using System.Net;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http;
using HandlersPiece = HttpAsm.Net.Http.Internal.UploadPiece;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4h) What <see cref="HttpAsmHandler"/> gives back, counted at the library's own calls and the handler's (<see cref="OwnHeap"/>). In the serial collection, for that
/// count is the whole process's (<see cref="UpstreamH3MemoryTests"/> says what became of a test beside others).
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

        await HeapRounds.AssertNoGrowthAsync(1_000, Round);         // (malloc's smallest block has 24 octets: one of each request would be 3,600)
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

    /// <summary>
    /// (C5) A content that waits for its server holds no more of the heap than its way there needs: 50 of them at once, 16 MiB each, to a server that reads nothing for a while - many files to a slow store, a gateway in front of one. In a process whose
    /// heap has a limit, 128 MiB here, of which four pieces of 1 MiB for each would be 200. They all arrive.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    public async Task HoldsManyContentsThatWait(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientMemoryTests), nameof(HoldsManyContentsThatWait), $"{which}", tests: 2, runtime: "DOTNET_GCHeapHardLimit=8000000") || ProxyChild.Case != $"{which}")
        {
            return;
        }

        const int count = 50, length = 16 << 20;
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ReadingOrigin(count, waits: true, ct);
        using (HttpClient client = SideBySide.Client(which))
        {
            client.Timeout = TimeSpan.FromSeconds(100);
            Task<string>[] sent = [.. Enumerable.Range(0, count).Select(_ => origin.SendAsync(client, new StreamContent(new Zeros(length), 65_536), ct))];
            await origin.Begun.WaitAsync(TimeSpan.FromSeconds(60), ct);
            await Task.Delay(1000, ct);                                     // (time for each content to go as far as it may: whoever finds no memory for that has heard it by then)
            int most = HandlersPiece.LargeNow;
            Assert.True(most <= 16 && (which == SideBySideHandler.DotNet || most > 8), $"{most} large pieces");
            origin.Go();
            Assert.All(await Task.WhenAll(sent), said => Assert.Equal($"{length} octets", said));
        }

        Assert.True(SpinWait.SpinUntil(() => HandlersPiece.LargeNow == 0, 20_000), $"{HandlersPiece.LargeNow} large pieces behind the handler's end");
    }

    /// <summary>
    /// (C5) A content that writes a little at a time holds a little, however much it has written: a hundred of them at once, an octet every few milliseconds behind the first 200,000 - what a gateway passes on for as many slow clients. Each octet's way took a
    /// piece of 1 MiB. In a process of its own, whose pieces nobody else has.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HoldsLittleForContentsThatTrickle()
    {
        Platform.RequireLinuxX64();
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientMemoryTests), nameof(HoldsLittleForContentsThatTrickle)))
        {
            return;
        }

        const int count = 100, first = 200_001, little = 150, kept = 16;     // (the handler keeps so many large pieces for the next uploads)
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ReadingOrigin(count, waits: false, ct);
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        client.Timeout = TimeSpan.FromSeconds(100);
        int large = 0, still = count;
        var trickles = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<string>[] sent = [.. Enumerable.Range(0, count).Select(_ => origin.SendAsync(client, new Trickle(first, little, async () =>
        {
            if (Interlocked.Decrement(ref still) == 0)
            {
                while (HandlersPiece.LargeNow > kept)                       // (until the first octets are through, and what they took is back)
                {
                    await Task.Delay(5, ct);
                }

                trickles.TrySetResult();
            }

            await trickles.Task;
        }, () => InterlockedMost(ref large, HandlersPiece.LargeNow)), ct))];
        Assert.All(await Task.WhenAll(sent), said => Assert.Equal($"{first + little} octets", said));
        Assert.True(large <= kept, $"{large} large pieces while they trickled");
        Assert.True(HandlersPiece.LargeMost == 256 || GC.GetGCMemoryInfo().TotalAvailableMemoryBytes < 2L << 30, $"{HandlersPiece.LargeMost} large pieces at the most");
    }

    /// <summary>
    /// (C5) Uploads one after another go in the pieces of those before them: behind twenty of 5 MiB the handler has one window's worth of large ones, not the sixteen that it would keep. In a process of its own, whose pieces nobody else has.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesTheLargePiecesThatItHas()
    {
        Platform.RequireLinuxX64();
        if (await ProxyChild.RunsElsewhereAsync(typeof(HttpClientMemoryTests), nameof(TakesTheLargePiecesThatItHas)))
        {
            return;
        }

        const int count = 20, length = 5 << 20, window = 4;
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var origin = new ReadingOrigin(count, waits: false, ct);
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        for (int i = 0; i < count; i++)
        {
            Assert.Equal($"{length} octets", await origin.SendAsync(client, new StreamContent(new Zeros(length), 65_536), ct));
            Assert.InRange(HandlersPiece.LargeNow, 1, window);
        }
    }

    /// <summary>The larger of two numbers in the place of the first, whoever else does so.</summary>
    /// <param name="most">The place.</param>
    /// <param name="now">The number.</param>
    private static void InterlockedMost(ref int most, int now)
    {
        for (int old = Volatile.Read(ref most); now > old; old = Volatile.Read(ref most))
        {
            if (Interlocked.CompareExchange(ref most, now, old) == old)
            {
                return;
            }
        }
    }

    /// <summary>So many octets at once but for one, which goes behind them - the piece behind a large one is a large one still, for nobody knows better yet -, and then as many more one by one, some milliseconds apart.</summary>
    /// <param name="first">The first ones, the lone one among them.</param>
    /// <param name="little">The others.</param>
    /// <param name="between">Waited for between the two.</param>
    /// <param name="each">Called behind each of the others.</param>
    private sealed class Trickle(int first, int little, Func<Task> between, Action each) : HttpContent
    {
        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            byte[] some = new byte[10_000];
            for (int left = first - 1; left > 0; left -= some.Length)
            {
                await stream.WriteAsync(some);
            }

            await stream.FlushAsync();
            await stream.WriteAsync(some.AsMemory(0, 1));
            await stream.FlushAsync();
            await between();
            for (int i = 0; i < little; i++)
            {
                await stream.WriteAsync(some.AsMemory(0, 1));
                each();
                await Task.Delay(5);
            }
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = first + little;
            return true;
        }
    }

    /// <summary>A stream of so many zeros, which holds none of them.</summary>
    /// <param name="length">How many.</param>
    private sealed class Zeros(int length) : Stream
    {
        /// <summary>How many were read.</summary>
        private int at;

        /// <inheritdoc/>
        public override bool CanRead => true;

        /// <inheritdoc/>
        public override bool CanSeek => true;

        /// <inheritdoc/>
        public override bool CanWrite => false;

        /// <inheritdoc/>
        public override long Length => length;

        /// <inheritdoc/>
        public override long Position { get => at; set => at = (int)value; }

        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(count, length - at);
            buffer.AsSpan(offset, n).Clear();
            at += n;
            return n;
        }

        /// <inheritdoc/>
        public override void Flush()
        {
        }

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    /// <summary>A server that counts the octets of each request's content and says how many came, one request on a connection; it may wait behind every head for the test's word before it reads.</summary>
    private sealed class ReadingOrigin : IDisposable
    {
        /// <summary>Where it listens.</summary>
        private readonly TcpListener listener = new(IPAddress.Loopback, 0);

        /// <summary>The test's word.</summary>
        private readonly TaskCompletionSource go = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Every request has begun.</summary>
        private readonly TaskCompletionSource begun = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>How many requests are still to begin.</summary>
        private int left;

        /// <summary>Starts it.</summary>
        /// <param name="count">How many requests come.</param>
        /// <param name="waits">Whether it waits for the word.</param>
        /// <param name="ct">Ends it.</param>
        public ReadingOrigin(int count, bool waits, CancellationToken ct)
        {
            left = count;
            if (!waits)
            {
                go.SetResult();
            }

            listener.Start(count);
            _ = Task.Run(async () =>
            {
                while (true)
                {
                    Socket socket = await listener.AcceptSocketAsync(ct);
                    _ = ServeAsync(socket, ct);
                }
            }, ct);
        }

        /// <summary>Completes once every request has begun.</summary>
        public Task Begun => begun.Task;

        /// <summary>Lets it read.</summary>
        public void Go() => go.TrySetResult();

        /// <summary>Stops listening.</summary>
        public void Dispose()
        {
            go.TrySetResult();
            listener.Dispose();
        }

        /// <summary>Sends a content here.</summary>
        /// <param name="client">By whom.</param>
        /// <param name="content">The content, whose length is known.</param>
        /// <param name="ct">Gives it up.</param>
        /// <returns>What this server says.</returns>
        public async Task<string> SendAsync(HttpClient client, HttpContent content, CancellationToken ct)
        {
            using HttpContent its = content;
            using HttpResponseMessage response = await client.PostAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/", its, ct);
            return await response.Content.ReadAsStringAsync(ct);
        }

        /// <summary>One connection, and its one request.</summary>
        /// <param name="socket">The connection.</param>
        /// <param name="ct">Ends it.</param>
        /// <returns>The work.</returns>
        private async Task ServeAsync(Socket socket, CancellationToken ct)
        {
            using (socket)
            {
                byte[] some = new byte[4096];                               // (this server's own memory is of the same heap)
                int got = 0, end;
                while ((end = some.AsSpan(0, got).IndexOf("\r\n\r\n"u8)) < 0)
                {
                    int n = await socket.ReceiveAsync(some.AsMemory(got), ct);
                    if (n == 0)
                    {
                        return;
                    }

                    got += n;
                }

                long length = RawUpstream.ContentLength(Encoding.ASCII.GetString(some, 0, end + 4)), came = got - end - 4;
                if (Interlocked.Decrement(ref left) == 0)
                {
                    begun.TrySetResult();
                }

                await go.Task;
                while (came < length)
                {
                    int n = await socket.ReceiveAsync(some, ct);
                    if (n == 0)
                    {
                        return;
                    }

                    came += n;
                }

                string said = $"{came} octets";
                await socket.SendAsync(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {said.Length}\r\n\r\n{said}"), ct);
                _ = await socket.ReceiveAsync(some, ct);                    // (until the client closes)
            }
        }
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
