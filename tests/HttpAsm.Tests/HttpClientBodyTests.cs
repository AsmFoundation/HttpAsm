using System.Net.Http;
using HttpAsm.Net.Http;
using PooledBodyContent = HttpAsm.Net.Http.Internal.PooledBodyContent;
using ResponseBuilder = HttpAsm.Net.Http.Internal.ResponseBuilder;
using SmallBodyContent = HttpAsm.Net.Http.Internal.SmallBodyContent;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1's buffer study, 2026-12-14) How HttpAsmHandler hands a response's body to .NET: a body of
/// <see cref="ResponseBuilder.PoolThreshold"/> octets or more goes into an array rented from the shared pool, read
/// once and given back when its stream or its content is disposed (.NET's GetByteArrayAsync, GetStringAsync and
/// GetStreamAsync dispose the stream but never the response); a smaller one into a plain array that reads as often as
/// a caller likes. The content's own rules first, then whole answers through both engines, the upstream client's kept
/// input carrying one answer after another.
/// </summary>
public sealed class HttpClientBodyTests
{
    /// <summary>A body of n octets that tells one place from another: octet i is i mod 251 (a prime, so no power of
    /// two lines it up).</summary>
    /// <param name="n">Its length.</param>
    /// <returns>The octets.</returns>
    private static byte[] Pattern(int n)
    {
        var body = new byte[n];
        for (int i = 0; i < n; i++)
        {
            body[i] = (byte)(i % 251);
        }

        return body;
    }

    /// <summary>
    /// A body one octet below the threshold is a plain array's content: it reads again after its stream was read
    /// and disposed, as ByteArrayContent always has. Without a Content-Length of the server's it names none, as .NET's handler does - where ByteArrayContent would name its array's.
    /// </summary>
    [Fact]
    public async Task KeepsSmallBodiesInPlainArraysThatReadAgain()
    {
        byte[] body = Pattern(ResponseBuilder.PoolThreshold - 1);
        using HttpContent content = ResponseBuilder.Content(body);
        Assert.IsType<SmallBodyContent>(content);
        Assert.Null(content.Headers.ContentLength);
        await using (Stream stream = await content.ReadAsStreamAsync(TestContext.Current.CancellationToken))
        {
            var copy = new MemoryStream();
            await stream.CopyToAsync(copy, TestContext.Current.CancellationToken);
            Assert.Equal(body, copy.ToArray());
        }

        Assert.Equal(body, await content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>
    /// A body at the threshold is pooled and reads once: its stream gives the whole body, and once that stream is
    /// disposed - the array back in the pool - every read refuses with ObjectDisposedException (HttpContent wraps it
    /// in HttpRequestException on its buffering path) rather than return octets a later answer may own.
    /// </summary>
    [Fact]
    public async Task PoolsLargeBodiesThatReadOnce()
    {
        byte[] body = Pattern(ResponseBuilder.PoolThreshold);
        using HttpContent content = ResponseBuilder.Content(body);
        Assert.IsType<PooledBodyContent>(content);
        Assert.Null(content.Headers.ContentLength);                 // (the server's field says it, where the answer has one)
        Stream stream = await content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        var copy = new MemoryStream();
        await stream.CopyToAsync(copy, TestContext.Current.CancellationToken);
        Assert.Equal(body, copy.ToArray());
        await stream.DisposeAsync();

        Assert.Throws<ObjectDisposedException>(() => stream.ReadByte());
        Exception refused = await Assert.ThrowsAnyAsync<Exception>(() => content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.True(refused is ObjectDisposedException || refused.InnerException is ObjectDisposedException,
            $"a read after the array went back: {refused}");
    }

    /// <summary>
    /// The pooled body's stream: CopyTo writes the rest in one go and leaves the position at the end, so a second
    /// copy writes nothing; reads and seeks move the position as a MemoryStream's would; writing and resizing are
    /// refused; the synchronous serializer and the content's disposal (twice: the second finds the array gone) work
    /// too.
    /// </summary>
    [Fact]
    public async Task ReadsSeeksAndCopiesThePooledBody()
    {
        byte[] body = Pattern(100_000);
        HttpContent content = ResponseBuilder.Content(body);
        Stream stream = await content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        Assert.True(stream.CanRead && stream.CanSeek && !stream.CanWrite);
        Assert.Equal(body.Length, stream.Length);

        stream.Position = 10;
        var ten = new byte[10];
        Assert.Equal(10, await stream.ReadAsync(ten, TestContext.Current.CancellationToken));
        Assert.Equal(body.AsSpan(10, 10).ToArray(), ten);
        Assert.Equal(body.Length - 5, stream.Seek(-5, SeekOrigin.End));
        Assert.Equal(body.Length - 3, stream.Seek(2, SeekOrigin.Current));
        Assert.Equal(body[^3], (byte)stream.ReadByte());
        Assert.Throws<ArgumentOutOfRangeException>(() => stream.Position = -1);
        Assert.Throws<NotSupportedException>(() => stream.Write(ten, 0, 1));
        Assert.Throws<NotSupportedException>(() => stream.SetLength(1));
        stream.Flush();

        stream.Seek(0, SeekOrigin.Begin);
        var whole = new MemoryStream();
        stream.CopyTo(whole);
        Assert.Equal(body, whole.ToArray());
        var none = new MemoryStream();
        await stream.CopyToAsync(none, TestContext.Current.CancellationToken);
        Assert.Equal(0, none.Length);
        Assert.Equal(0, await stream.ReadAsync(ten, TestContext.Current.CancellationToken));

        var serialized = new MemoryStream();
        content.CopyTo(serialized, null, TestContext.Current.CancellationToken);
        Assert.Equal(body, serialized.ToArray());

        content.Dispose();
        content.Dispose();
        Assert.Throws<ObjectDisposedException>(() => stream.ReadByte());
    }

    /// <summary>
    /// A read cancelled before it starts ends at once with the token, octets untouched; the content's disposal alone
    /// (no stream ever made) gives the array back too.
    /// </summary>
    [Fact]
    public async Task HonoursACancelledReadAndADisposalWithoutAStream()
    {
        HttpContent content = ResponseBuilder.Content(Pattern(90_000));
        Stream stream = await content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.ReadAsync(new byte[16], cancelled.Token).AsTask());
        Assert.Equal(0, stream.Position);

        HttpContent unread = ResponseBuilder.Content(Pattern(90_000));
        unread.Dispose();
        Exception refused = await Assert.ThrowsAnyAsync<Exception>(() => unread.ReadAsByteArrayAsync(TestContext.Current.CancellationToken));
        Assert.True(refused is ObjectDisposedException || refused.InnerException is ObjectDisposedException
                    || refused is InvalidOperationException, $"a disposed content: {refused}");
        content.Dispose();
    }

    /// <summary>
    /// A copy to a target that takes its time, and the response disposed meanwhile, by a program that has waited long enough: whatever becomes of that copy, the target gets no octet of another answer. The array it is written from
    /// must not go back to the pool under it, where the next answer takes it. (.NET's handler writes from its connection's own buffer, which goes to nobody else.)
    /// </summary>
    /// <param name="way">What copies: the content or its stream, by a task or on a thread that blocks.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("content")]
    [InlineData("stream")]
    [InlineData("content, blocking")]
    [InlineData("stream, blocking")]
    public async Task KeepsItsArrayWhileACopyReadsIt(string way)
    {
        CancellationToken ends = TestContext.Current.CancellationToken;
        byte[] body = Pattern(100_000);
        HttpContent content = ResponseBuilder.Content(body);
        Stream stream = await content.ReadAsStreamAsync(ends);
        using var target = new SlowTarget();
        Task copy = way switch
        {
            "content" => content.CopyToAsync(target, ends),
            "stream" => stream.CopyToAsync(target, ends),
            "content, blocking" => Task.Run(() => content.CopyTo(target, null, ends), ends),
            _ => Task.Run(() => stream.CopyTo(target), ends),
        };
        Assert.True(target.Began.Wait(TimeSpan.FromSeconds(10), ends), "the copy never began");
        content.Dispose();

        // Whoever asks the pool next on this thread gets the array that came back last on it: the next answer of about this size, say.
        byte[] another = System.Buffers.ArrayPool<byte>.Shared.Rent(body.Length);
        another.AsSpan().Fill(0xEE);
        target.Go.Set();
        await copy.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing | ConfigureAwaitOptions.ContinueOnCapturedContext);
        System.Buffers.ArrayPool<byte>.Shared.Return(another);
        Assert.Equal(body, target.Taken);
        await Assert.ThrowsAnyAsync<Exception>(() => content.ReadAsByteArrayAsync(ends));
    }

    /// <summary>A stream that looks at what it is given only once a test says so, as one that is slow to send does.</summary>
    private sealed class SlowTarget : MemoryStream
    {
        /// <summary>Set once a write came.</summary>
        public ManualResetEventSlim Began { get; } = new();

        /// <summary>Set by the test: the write may look at its octets.</summary>
        public ManualResetEventSlim Go { get; } = new();

        /// <summary>What it was given, as that was when it looked.</summary>
        public byte[] Taken { get; private set; } = [];

        /// <summary>Takes a write's octets once it may, on another thread.</summary>
        /// <param name="buffer">They.</param>
        /// <param name="cancellationToken">Unused.</param>
        /// <returns>When it took them.</returns>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) => new(Task.Run(() => Write(buffer.Span), CancellationToken.None));

        /// <summary>Takes a write's octets once it may.</summary>
        /// <param name="buffer">They.</param>
        public override void Write(ReadOnlySpan<byte> buffer)
        {
            Began.Set();
            Go.Wait(TimeSpan.FromSeconds(10));
            Taken = buffer.ToArray();
        }
    }

    /// <summary>
    /// Whole answers through HttpAsmHandler, both engines, from an upstream that answers each target with its size
    /// in octets: small ones, either side of the pooling threshold, 1 MiB and 2 MiB - three times over, so the
    /// workers engine's kept input carries answers of every size one after another on its connections, and the pool
    /// hands arrays back and out again. Every octet is checked, through GetByteArrayAsync (which never disposes the
    /// response) and through GetStreamAsync's stream.
    /// </summary>
    [Fact]
    public async Task CarriesWholeAnswersOfEverySizeThroughBothEngines()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
        {
            int n = int.Parse(r.Target.AsSpan(1), System.Globalization.CultureInfo.InvariantCulture);
            byte[] body = Pattern(n);
            byte[] head = System.Text.Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {n}\r\n\r\n");
            return new UpstreamReply([.. head, .. body]);
        });
        int[] sizes = [128, ResponseBuilder.PoolThreshold - 1, ResponseBuilder.PoolThreshold, 1 << 20, (2 << 20) + 7];
        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
            for (int pass = 0; pass < 3; pass++)
            {
                foreach (int n in sizes)
                {
                    var uri = new Uri($"http://127.0.0.1:{upstream.Port}/{n}");
                    Assert.Equal(Pattern(n), await client.GetByteArrayAsync(uri, TestContext.Current.CancellationToken));
                    await using Stream stream = await client.GetStreamAsync(uri, TestContext.Current.CancellationToken);
                    var copy = new MemoryStream();
                    await stream.CopyToAsync(copy, TestContext.Current.CancellationToken);
                    Assert.Equal(Pattern(n), copy.ToArray());
                }
            }
        }
    }
}
