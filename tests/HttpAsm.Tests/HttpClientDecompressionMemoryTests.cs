using System.Net.Http;
using System.Runtime.CompilerServices;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;
using Library = HttpAsm.Net.Http.Interop.Native;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What <see cref="HttpAsmHandler"/>'s decoded contents leave behind: nothing, wherever they end and whoever ends them. A decoder lives in memory of the C library's, which no garbage
/// collector watches: a content that forgot it would leak it, and one that gave it back too early would let two contents write into one block. In the serial collection, for the heap measured is the whole
/// process's (<see cref="Native.HeapInUse"/>), and so are the kept decoders.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class HttpClientDecompressionMemoryTests
{
    /// <summary>A content of 300,000 octets.</summary>
    private static readonly byte[] Text = CodedContent.Text(300_000);

    /// <summary>A client over the handler, one worker.</summary>
    /// <param name="engine">What carries its requests.</param>
    /// <returns>The client.</returns>
    private static HttpClient Client(HttpAsmClientEngine engine = HttpAsmClientEngine.Workers) =>
        new(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 })) { Timeout = TimeSpan.FromSeconds(30) };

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
        using HttpClient client = Client();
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
                            await Assert.ThrowsAsync<ObjectDisposedException>(() => waiting);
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

        await Round();
        long smallest = long.MaxValue;
        for (int i = 0; i < 5; i++)
        {
            ulong before = Native.HeapInUse();
            await Round();
            smallest = Math.Min(smallest, (long)Native.HeapInUse() - (long)before);
        }

        // (A decoder is 129,536 octets at the least, so a round that kept its twenty is 2.6 MB. What .NET itself holds until a collection - the origin's threads and sockets, one of each a connection - was
        // some 120,000 octets a round, measured with contents that were not coded as well.)
        Assert.True(smallest < 1_000_000, $"the heap grew by {smallest} octets at least in each round of 20 contents");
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
        ulong before = Native.HeapInUse();
        const int Count = 60;
        Stream[]? streams = await Begin(client, $"http://127.0.0.1:{origin.Port}/", Count);
        long held = (long)Native.HeapInUse() - (long)before;
        Assert.True(held > Count * 100_000L, $"{held} octets held by {Count} decoders: this measures nothing");
        GC.KeepAlive(streams);
        streams = null;                                             // (a field of this method's state: nobody holds them from here on)
        long left = held;
        for (int i = 0; i < 200 && left > Count * 20_000L; i++)
        {
            GC.Collect();
            GC.WaitForPendingFinalizers();
            await Task.Delay(20, ct);
            left = (long)Native.HeapInUse() - (long)before;
        }

        Assert.True(left <= Count * 20_000L, $"{left} of {held} octets are still held");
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

        async Task Disturb(int worker)
        {
            var random = new Random(worker);
            byte[] buffer = new byte[20_000];
            for (int i = 0; i < 200; i++)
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
                catch (ObjectDisposedException)
                {
                    Interlocked.Increment(ref disposedInTime);
                }

                await disposal;
                response.Dispose();
            }
        }

        await Task.WhenAll([.. Enumerable.Range(0, 4).Select(i => Read(i)), .. Enumerable.Range(10, 4).Select(i => Disturb(i))]);
        Assert.InRange(disposedInTime, 10, 800);                                            // (else the disposals came too late to disturb anybody)
        ulong before = Native.HeapInUse();
        await Task.WhenAll(Enumerable.Range(20, 4).Select(i => Disturb(i)));
        long grown = (long)Native.HeapInUse() - (long)before;
        Assert.True(grown < Environment.ProcessorCount * (long)ContentDecoder.MostKept, $"{grown} octets more after 800 contents that were disposed under their readers");
    }
}
