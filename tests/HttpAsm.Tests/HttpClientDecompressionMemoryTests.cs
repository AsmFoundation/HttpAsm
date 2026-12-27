using System.Net.Http;
using System.Runtime.CompilerServices;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using Library = HttpAsm.Net.Http.Interop.Native;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What <see cref="HttpAsmHandler"/>'s decoded contents leave behind: nothing, wherever they end and whoever ends them. A decoder lives in memory of the C library's, which no garbage
/// collector watches: a content that forgot it would leak it, and one that gave it back too early would let two contents write into one block. In the serial collection, for the memory counted is the whole
/// process's (<see cref="OwnHeap"/>), and so are the kept decoders.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientDecompressionMemoryTests
{
    /// <summary>A content of 300,000 octets.</summary>
    private static readonly byte[] Text = CodedContent.Text(300_000);

    /// <summary>A client over the handler, one worker.</summary>
    /// <param name="engine">What carries its requests.</param>
    /// <param name="drain">How much of an answer given up is read on for the sake of its connection; the default as it is.</param>
    /// <returns>The client.</returns>
    private static HttpClient Client(HttpAsmClientEngine engine = HttpAsmClientEngine.Workers, int drain = 1024 * 1024) =>
        new(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1, MaxResponseDrainSize = drain })) { Timeout = TimeSpan.FromSeconds(30) };

    /// <summary>
    /// A content may end at every point there is - its end, its middle, before its first octet, at a fault in it, at a token, at a disposal while it waits - and gives its decoder back there, not when a
    /// garbage collection finds it: a round of them takes no more of the heap than the one before.
    /// </summary>
    /// <param name="end">Where it ends.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("read whole")]
    [InlineData("buffered")]
    [InlineData("never read")]
    [InlineData("read by half")]
    [InlineData("broken")]
    [InlineData("cut")]
    [InlineData("a target that fails")]
    [InlineData("past the buffer's limit")]
    [InlineData("a token")]
    [InlineData("a disposal while it waits")]
    [InlineData("a window for nothing")]
    public async Task GivesItsDecoderBack(string end)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        // (a window of 4 MiB grows the decoder's block past what is kept: each such content takes one from the heap, and has to give it back there)
        byte[] large = CodedContent.Text(5_000_000);
        byte[] whole = BrotliTests.Encode(large, 1, 22);
        byte[] zstd = CodedContent.Code("zstd", Text);
        byte[][] halves = CodedContent.Flushed("br", Text[..150_000], Text[150_000..]);
        byte[] greedy = [.. new BrotliCraft(24).Meta(1 << 24).ToArray()];
        using var origin = new StreamOrigin((socket, request) =>
        {
            switch (request.Target)
            {
                case "/large":
                    socket.Send([.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {whole.Length}\r\nContent-Encoding: br\r\n\r\n"), .. whole]);
                    return StreamOrigin.Next.Serve;
                case "/broken" or "/cut":
                    byte[] broken = HttpClientDecompressionTests.Broken("zstd", Text, request.Target == "/cut" ? "cut" : "wrong check");
                    socket.Send([.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {broken.Length}\r\nContent-Encoding: zstd\r\n\r\n"), .. broken]);
                    return StreamOrigin.Next.Serve;
                case "/greedy":
                    socket.Send([.. CodedContent.Latin("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: br\r\n\r\n"), .. CodedContent.Chunked(greedy)]);
                    return StreamOrigin.Next.Serve;                 // (until the client closes: Next.Hold would keep this thread, which has memory of its own, to the test's end)
                case "/held":
                    socket.Send([.. CodedContent.Latin("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: br\r\n\r\n"), .. CodedContent.Chunked(halves[0])]);
                    return StreamOrigin.Next.Serve;
                default:
                    socket.Send([.. CodedContent.Latin($"HTTP/1.1 200 OK\r\nContent-Length: {zstd.Length}\r\nContent-Encoding: zstd\r\n\r\n"), .. zstd]);
                    return StreamOrigin.Next.Serve;
            }
        });
        // ("/greedy" never ends. A disposal that comes between two reads of its body has the worker read it on for two seconds, and its connection stays as long: on a fast machine with twice as much to do as it can,
        // where thirty rounds take no more than that, one or several of twenty did so in every round, 75,040 octets each, and it looked like growth: one run of twenty-four, 2026-12-27.)
        using HttpClient client = Client(drain: end == "a window for nothing" ? 0 : 1024 * 1024);
        using HttpClient narrow = Client();
        narrow.MaxResponseContentBufferSize = 200_000;
        string url = $"http://127.0.0.1:{origin.Port}";
        byte[] buffer = new byte[150_000];

        async Task<HttpResponseMessage> Begin(string path) => await client.GetAsync(url + path, HttpCompletionOption.ResponseHeadersRead, ct);

        async Task Once()
        {
            switch (end)
            {
                case "read whole":
                    using (HttpResponseMessage response = await Begin("/large"))
                    {
                        await response.Content.CopyToAsync(Stream.Null, ct);
                    }

                    break;
                case "buffered":
                    Assert.Equal(large.Length, (await client.GetByteArrayAsync(url + "/large", ct)).Length);
                    break;
                case "never read":
                    (await Begin("/large")).Dispose();
                    break;
                case "read by half":
                    using (HttpResponseMessage response = await Begin("/large"))
                    {
                        Stream stream = await response.Content.ReadAsStreamAsync(ct);
                        for (int i = 0; i < 16; i++)
                        {
                            await stream.ReadExactlyAsync(buffer, ct);
                        }
                    }

                    break;
                case "broken" or "cut":
                    await Assert.ThrowsAsync<HttpRequestException>(() => client.GetByteArrayAsync($"{url}/{end}", ct));
                    break;
                case "a target that fails":
                    using (HttpResponseMessage response = await Begin("/large"))
                    {
                        await Assert.ThrowsAsync<NotSupportedException>(() => response.Content.CopyToAsync(new MemoryStream(new byte[100_000]), ct));      // (it cannot grow)
                    }

                    break;
                case "past the buffer's limit":
                    await Assert.ThrowsAsync<HttpRequestException>(() => narrow.GetByteArrayAsync(url + "/large", ct));
                    break;
                case "a token" or "a disposal while it waits" or "a window for nothing":
                    using (HttpResponseMessage response = await Begin(end == "a window for nothing" ? "/greedy" : "/held"))
                    {
                        using var token = new CancellationTokenSource();
                        Stream stream = await response.Content.ReadAsStreamAsync(ct);
                        if (end != "a window for nothing")
                        {
                            await stream.ReadExactlyAsync(buffer, ct);
                        }

                        Task<int> waiting = stream.ReadAsync(buffer, token.Token).AsTask();
                        await Task.Delay(1, ct);
                        if (end == "a token")
                        {
                            token.Cancel();
                            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiting);
                        }
                        else
                        {
                            response.Dispose();
                            await Assert.ThrowsAsync<HttpIOException>(() => waiting);
                        }
                    }

                    break;
                default:
                    Assert.Fail($"no end {end}");
                    break;
            }
        }

        async Task Round()
        {
            for (int i = 0; i < 20; i++)
            {
                await Once();
            }
        }

        // (A decoder is 129,536 octets at the least: a round that left one of its twenty behind would show. What is kept for the next contents comes and goes with the collections.)
        await HeapRounds.AssertNoGrowthAsync(100_000, Round);
        long left = await LeftWithoutCollectionAsync(async () =>
        {
            for (int i = 0; i < 10; i++)
            {
                await Once();
            }
        });
        Assert.True(left < ContentDecoder.MostKept + 100_000, $"ten contents left {left} octets to the collector");        // (one decoder may be new, and is kept)
    }

    /// <summary>
    /// What some work leaves of the library's and the handler's memory before the garbage collector comes. A decoder that its content forgot goes with the next collection, which may come in the midst of any round, and the rounds say nothing: with a handler that forgot every decoder
    /// two of eleven of them did (2026-12-27).
    /// </summary>
    /// <param name="work">The work: some 150 MB of .NET's memory at the most, for a collection that comes after all ends the test.</param>
    /// <returns>The octets.</returns>
    private static async Task<long> LeftWithoutCollectionAsync(Func<Task> work)
    {
        using var heap = new OwnHeap();
        Assert.True(GC.TryStartNoGCRegion(200_000_000), "the collector does not wait");
        try
        {
            GC.WaitForPendingFinalizers();                          // (the region began with a collection: what that found goes before the count begins)
            long before = heap.InUse;
            await work();
            return heap.InUse - before;
        }
        finally
        {
            GC.EndNoGCRegion();                                     // (it throws where a collection came)
        }
    }

    /// <summary>Begins to read contents, and keeps nothing of them but what it returns.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">Their URL.</param>
    /// <param name="count">How many.</param>
    /// <returns>Their streams, each with a decoder and more to read.</returns>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task<Stream[]> Begin(HttpClient client, string url, int count)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var streams = new Stream[count];
        for (int i = 0; i < count; i++)
        {
            streams[i] = await client.GetStreamAsync(url, ct);
            await streams[i].ReadExactlyAsync(new byte[1000], ct);
        }

        return streams;
    }

    /// <summary>Contents that nobody read to the end and nobody disposed go when the garbage collector finds them, their decoders' memory and their connections with them, as with .NET's handler.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesBackWhatNobodyDisposed()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] first = CodedContent.Flushed("br", Text[..2000], Text[2000..])[0];
        using var origin = new StreamOrigin((socket, _) =>
        {
            socket.Send([.. CodedContent.Latin("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: br\r\n\r\n"), .. CodedContent.Chunked(first)]);
            return StreamOrigin.Next.Serve;
        });
        using HttpClient client = Client();
        using var heap = new OwnHeap();
        long before = heap.InUse;
        const int Count = 60;
        Stream[]? streams = await Begin(client, $"http://127.0.0.1:{origin.Port}/", Count);
        long held = heap.InUse - before;
        Assert.True(held > Count * 100_000L, $"{held} octets held by {Count} decoders: this measures nothing");
        GC.KeepAlive(streams);
        streams = null;                                             // (a field of this method's state: nobody holds them from here on)
        long left = held;
        for (int i = 0; i < 200 && left > 100_000; i++)             // (less than one decoder)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(20, ct);
            left = heap.InUse - before;
        }

        Assert.True(left <= 100_000, $"{left} of {held} octets are still held");
    }

    /// <summary>
    /// The kept decoders: as many as there are processors at the most, each of <see cref="ContentDecoder.MostKept"/> octets at the most; a kept one is found from any processor and serves any coding; one that
    /// nobody needed between two full collections is freed, and one that somebody did is not.
    /// </summary>
    [Fact]
    public void KeepsAFewDecoders()
    {
        Platform.RequireLinuxX64();
        ContentDecoder[] many = [.. Enumerable.Range(0, Environment.ProcessorCount + 5).Select(i => ContentDecoder.Rent((uint)(1 + (i % 4))))];
        foreach (ContentDecoder decoder in many)
        {
            decoder.Return();
        }

        (int count, long octets) = ContentDecoder.Kept();
        Assert.Equal(Environment.ProcessorCount, count);
        Assert.InRange(octets, count * 129_536L, count * (long)ContentDecoder.MostKept);

        // Each is found, whichever processor this thread is on: no new one is made while one is kept.
        for (int i = 0; i < count; i++)
        {
            many[i] = ContentDecoder.Rent(Library.CodingGzip);
            Assert.Equal(count - i - 1, ContentDecoder.Kept().Count);
        }

        foreach (ContentDecoder decoder in many.AsSpan(0, count))
        {
            decoder.Return();
        }

        Assert.Equal(count, ContentDecoder.Kept().Count);

        // Every one of them decodes whatever comes, after whatever it decoded before.
        byte[] room = new byte[Text.Length + 1];
        for (int i = 0; i < 8 * count; i++)
        {
            string coding = CodedContent.Every[i % CodedContent.Every.Length];
            ContentDecoder decoder = ContentDecoder.Rent(coding switch { "gzip" or "x-gzip" => Library.CodingGzip, "br" => Library.CodingBr, "zstd" => Library.CodingZstd, _ => Library.CodingDeflate });
            byte[] coded = CodedContent.Code(coding, Text);
            Assert.Equal(Library.DecoderDone, decoder.Decode(coded, room, out int used, out int made));
            Assert.Equal((coded.Length, Text.Length), (used, made));
            Assert.True(Text.AsSpan().SequenceEqual(room.AsSpan(0, made)), coding);
            decoder.Return();
        }

        // The runtime trims them too, after its own full collections: from here on nothing is allocated that could bring one about.
        byte[] large = BrotliTests.Encode(CodedContent.Text(3_000_000), 1, 22);
        for (int i = 0; i < 100 && ContentDecoder.Kept().Count > 0; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
        }

        Assert.Equal(0, ContentDecoder.Kept().Count);

        // One whose window grew past the limit is not kept.
        ContentDecoder grown = ContentDecoder.Rent(Library.CodingBr), small = ContentDecoder.Rent(Library.CodingBr);
        Assert.Equal(Library.DecoderOutput, grown.Decode(large, room, out int taken, out _));
        while (grown.Decode(large.AsSpan(taken), room, out int more, out _) == Library.DecoderOutput)
        {
            taken += more;
        }

        grown.Return();
        Assert.Equal(0, ContentDecoder.Kept().Count);
        small.Return();
        Assert.Equal(1, ContentDecoder.Kept().Count);

        ContentDecoder.Trim();
        Assert.Equal(1, ContentDecoder.Kept().Count);                                           // (kept since the last look at least)
        ContentDecoder.Rent(Library.CodingGzip).Return();
        ContentDecoder.Trim();
        Assert.Equal(1, ContentDecoder.Kept().Count);                                           // (used since)
        ContentDecoder.Trim();
        Assert.Equal(0, ContentDecoder.Kept().Count);
    }

    /// <summary>The runtime calls <see cref="ContentDecoder.Trim"/> by itself: after a few full collections without an answer nothing is kept.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsGoOfItsDecodersAfterCollections()
    {
        Platform.RequireLinuxX64();
        ContentDecoder.Rent(Library.CodingZstd).Return();
        Assert.True(ContentDecoder.Kept().Count > 0);
        for (int i = 0; i < 100 && ContentDecoder.Kept().Count > 0; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(5, TestContext.Current.CancellationToken);
        }

        Assert.Equal(0, ContentDecoder.Kept().Count);
    }

    /// <summary>
    /// Contents disposed from another thread at any moment - before a read, while it waits, while it decodes, at its end - beside contents that are read whole: neither a decoder's memory nor the pooled array a
    /// whole body lies in is given to a second content while the first one's read still uses it. So everything that is read is what was sent, up to the disposal in the ones and to the end in the others, and
    /// in the end nothing is left.
    /// </summary>
    /// <param name="engine">What carries the requests: the blocking one hands over whole bodies, in pooled arrays from 85,000 octets on.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task ADisposalAtAnyMomentHarmsNobody(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        // Texts, whose coded octets are few, and octets that nobody can compress, whose are as many as they.
        (byte[] Content, byte[] Coded, string Coding)[] pages =
        [
            .. from i in Enumerable.Range(0, 2 * CodedContent.Every.Length)
               let coding = CodedContent.Every[i % CodedContent.Every.Length]
               let content = i < CodedContent.Every.Length ? CodedContent.Text(100_000 + (i * 50_000), i) : Noise(100_000 + (i * 30_000), i)
               select (content, CodedContent.Code(coding, content), coding),
        ];
        using var server = new ScriptedUpstream(request =>
        {
            (_, byte[] coded, string coding) = pages[int.Parse(request.Target[1..], null)];
            return CodedContent.Answer(coded, $"Content-Encoding: {CodedContent.Name(coding)}");
        });
        using HttpClient client = Client(engine);
        string url = $"http://127.0.0.1:{server.Port}/";
        int disposedInTime = 0;

        static byte[] Noise(int length, int seed)
        {
            byte[] noise = new byte[length];
            new Random(seed).NextBytes(noise);
            return noise;
        }

        async Task Read(int worker)
        {
            var random = new Random(worker);
            for (int i = 0; i < 60; i++)
            {
                int page = random.Next(pages.Length);
                byte[] read = await client.GetByteArrayAsync(url + page, ct);
                Assert.True(pages[page].Content.AsSpan().SequenceEqual(read), $"{pages[page].Coding}: other octets");
            }
        }

        async Task Disturb(int worker, int times = 200)
        {
            var random = new Random(worker);
            byte[] buffer = new byte[20_000];
            for (int i = 0; i < times; i++)
            {
                int page = random.Next(pages.Length), at = 0;
                HttpResponseMessage response = await client.GetAsync(url + page, HttpCompletionOption.ResponseHeadersRead, ct);
                Stream stream = await response.Content.ReadAsStreamAsync(ct);
                IDisposable victim = random.Next(2) == 0 ? response : stream;
                int spins = random.Next(i % 2 == 0 ? 1000 : 20_000);                        // (a content that came whole is read in less than a millisecond)
                bool begun = false;
                Task disposal = Task.Run(() =>
                {
                    Volatile.Write(ref begun, true);
                    Thread.SpinWait(spins);
                    victim.Dispose();
                }, ct);
                while (!Volatile.Read(ref begun))
                {
                    await Task.Yield();                             // (a content that came whole is read without a wait: it would be over before a busy pool came to the disposal)
                }

                try
                {
                    int n;
                    while ((n = await stream.ReadAsync(buffer, ct)) > 0)
                    {
                        Assert.True(pages[page].Content.AsSpan(at, n).SequenceEqual(buffer.AsSpan(0, n)), $"{pages[page].Coding}: other octets at {at}, before or under the disposal");
                        at += n;
                    }

                    Assert.Equal(pages[page].Content.Length, at);
                }
                catch (Exception e) when (e is ObjectDisposedException or HttpIOException { InnerException: ObjectDisposedException })
                {
                    // (a read that began behind the disposal, or one that was under way)
                    Interlocked.Increment(ref disposedInTime);
                }

                await disposal;
                response.Dispose();
            }
        }

        await Task.WhenAll([.. Enumerable.Range(0, 4).Select(i => Read(i)), .. Enumerable.Range(10, 4).Select(i => Disturb(i))]);
        Assert.InRange(disposedInTime, 10, 800);                                            // (else the disposals came too late to disturb anybody)
        // (Four hundred a round. A decoder is 129,536 octets at the least, so a round that left one of them behind would show. What is kept for the next contents, a block a processor, comes and goes with the collections.)
        await HeapRounds.AssertNoGrowthAsync(100_000, () => Task.WhenAll(Enumerable.Range(20, 4).Select(i => Disturb(i, 100))));
        long left = await LeftWithoutCollectionAsync(() => Task.WhenAll(Enumerable.Range(20, 4).Select(i => Disturb(i, 50))));
        Assert.True(left < 12_000_000, $"two hundred contents left {left} octets to the collector");      // (some eight decoders are kept, of a MiB at the most; a handler that forgot them all left 24 and 43 MB)
    }
}
