using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using HttpAsm.Net.Http;
using OneWriter = HttpAsm.Net.Http.Internal.OneWriter;
using RequestBody = HttpAsm.Net.Http.Internal.RequestBody;
using UploadBody = HttpAsm.Net.Http.Internal.UploadBody;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C1's write side, 2026-12-14; C2's streamed uploads, 2026-12-18) How HttpAsmHandler sends a request's
/// body: the content's own memory, lent whole, for the four types that serialize an immutable buffer of their own
/// (ByteArrayContent, StringContent, FormUrlEncodedContent, ReadOnlyMemoryContent); any other content, through the
/// workers engine, streamed as it writes itself (the owner's pick of 2026-12-18, "The rest of C2": pooled pieces lent
/// to the worker, four out at most, 64 KiB at first and 1 MiB once the body outgrows that - a write of 1 MiB or more
/// lent as it is, and the whole declared body in one first write posted whole - framed by the content's length or
/// chunked without one), and through
/// the blocking engine copied whole into an array from .NET's shared pool. A content that writes other than its
/// declared length is refused, as SocketsHttpHandler refuses it. Every body is checked octet for octet at the upstream
/// (its length and SHA-256), through both engines.
/// </summary>
public sealed class HttpClientUploadTests
{
    /// <summary>A body of n octets that tells one place from another: octet i is i mod 251.</summary>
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

    /// <summary>What the upstream answers for a body: its length and SHA-256, so a test compares a short line rather
    /// than a body.</summary>
    /// <param name="body">The body.</param>
    /// <returns>"length hash".</returns>
    private static string Digest(ReadOnlySpan<byte> body) => $"{body.Length} {Convert.ToHexString(SHA256.HashData(body))}";

    /// <summary>
    /// Every shape of content, through both engines, twice over (the pool hands its arrays and pieces back and out
    /// again): ByteArrayContent from empty to 3 MiB and 7 octets, StringContent, FormUrlEncodedContent and
    /// ReadOnlyMemoryContent over a slice (their own memory, kept), and StreamContent over a stream that gives at most
    /// 997 octets a read - of unknown length and with its length declared - by POST and by PUT. The upstream sees each
    /// body whole, framed by its Content-Length - but for an unknown length through the workers engine, which streams
    /// it chunked (no Content-Length then); the blocking engine reads it whole first and frames it by its length.
    /// </summary>
    [Fact]
    public async Task SendsEveryShapeOfContentThroughBothEngines()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Ok(r.Header("Content-Length") == r.Body.Length.ToString(System.Globalization.CultureInfo.InvariantCulture)
                             || (r.Header("Content-Length") is null && r.Header("Transfer-Encoding") == "chunked"
                                 && r.Target == "/sink/chunked")
                ? Digest(r.Body)
                : $"Content-Length {r.Header("Content-Length")}, Transfer-Encoding {r.Header("Transfer-Encoding")} for {r.Body.Length} octets"));
        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
            var uri = new Uri($"http://127.0.0.1:{upstream.Port}/sink");
            for (int pass = 0; pass < 2; pass++)
            {
                foreach (int n in new[] { 0, 1, 1024, 85_000, 1 << 20, (3 << 20) + 7 })
                {
                    byte[] body = Pattern(n);
                    await Expect(client.PostAsync(uri, new ByteArrayContent(body), TestContext.Current.CancellationToken), body, engine, $"ByteArrayContent {n}");
                }

                byte[] text = Encoding.UTF8.GetBytes("héllo wörld");
                await Expect(client.PostAsync(uri, new StringContent("héllo wörld", Encoding.UTF8), TestContext.Current.CancellationToken), text, engine, "StringContent");

                var form = new FormUrlEncodedContent([new("a", "1 2"), new("b", "ü")]);
                byte[] formed = await form.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
                await Expect(client.PostAsync(uri, new FormUrlEncodedContent([new("a", "1 2"), new("b", "ü")]), TestContext.Current.CancellationToken), formed, engine, "FormUrlEncodedContent");

                byte[] whole = Pattern(300_000);
                await Expect(client.PostAsync(uri, new ReadOnlyMemoryContent(whole.AsMemory(5, 200_000)), TestContext.Current.CancellationToken),
                    whole.AsSpan(5, 200_000).ToArray(), engine, "ReadOnlyMemoryContent");

                // (C2) Unknown length: chunked through the workers engine (its own target says it may be), framed by its
                // length through the blocking engine.
                var unknownAt = engine == HttpAsmClientEngine.Workers ? new Uri(uri, "/sink/chunked") : uri;
                await Expect(client.PostAsync(unknownAt, new StreamContent(new TrickleStream(whole, 997)), TestContext.Current.CancellationToken), whole, engine, "StreamContent, length unknown");

                var declared = new StreamContent(new TrickleStream(whole, 997));
                declared.Headers.ContentLength = whole.Length;
                await Expect(client.PutAsync(uri, declared, TestContext.Current.CancellationToken), whole, engine, "StreamContent, length declared, PUT");
            }
        }
    }

    /// <summary>
    /// Contents that break their declared length, through both engines - one that writes its declared 100 octets and
    /// then one more, one that writes 50 of 100, one that writes 101 of 100 in one write: each refused with an
    /// HttpRequestException before its body leaves (the workers engine's head may have gone: its connection is closed),
    /// and the next request, a content that keeps its word, goes.
    /// </summary>
    [Fact]
    public async Task RefusesAContentThatBreaksItsDeclaredLength()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(Digest(r.Body)));
        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
            var uri = new Uri($"http://127.0.0.1:{upstream.Port}/sink");
            byte[] hundred = Pattern(100);
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.PostAsync(uri, new ScriptContent(100, hundred, [1]), TestContext.Current.CancellationToken));
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.PostAsync(uri, new ScriptContent(100, hundred.AsSpan(0, 50).ToArray()), TestContext.Current.CancellationToken));
            await Assert.ThrowsAsync<HttpRequestException>(() =>
                client.PostAsync(uri, new ScriptContent(100, Pattern(101)), TestContext.Current.CancellationToken));
            await Expect(client.PostAsync(uri, new ScriptContent(100, hundred), TestContext.Current.CancellationToken), hundred, engine, "a content that keeps its word");
        }
    }

    /// <summary>
    /// The body the engines lend is the content's own memory for exactly the four types that serialize an immutable
    /// buffer of their own - the same array, at the same offset and length, nothing copied - and a copy for anything
    /// else: a ByteArrayContent subclass (which may override its serialization), a StreamContent (even over a
    /// MemoryStream, which writes its buffer in one go). The octets are the content's either way.
    /// </summary>
    [Fact]
    public async Task KeepsTheContentsOwnMemoryOnlyForTheTypesThatOwnIt()
    {
        byte[] data = Pattern(100_000);
        CancellationToken token = TestContext.Current.CancellationToken;
        using (RequestBody body = await RequestBody.ReadAsync(new ByteArrayContent(data, 7, 50_000), token))
        {
            Assert.True(MemoryMarshal.TryGetArray(body.Memory, out ArraySegment<byte> kept));
            Assert.Same(data, kept.Array);
            Assert.Equal((7, 50_000), (kept.Offset, kept.Count));
        }

        using (RequestBody body = await RequestBody.ReadAsync(new ReadOnlyMemoryContent(data.AsMemory(3, 1000)), token))
        {
            Assert.True(MemoryMarshal.TryGetArray(body.Memory, out ArraySegment<byte> kept));
            Assert.Same(data, kept.Array);
            Assert.Equal((3, 1000), (kept.Offset, kept.Count));
        }

        foreach (HttpContent other in new HttpContent[] { new DerivedContent(data), new StreamContent(new MemoryStream(data)) })
        {
            using RequestBody body = await RequestBody.ReadAsync(other, token);
            Assert.True(MemoryMarshal.TryGetArray(body.Memory, out ArraySegment<byte> copied));
            Assert.NotSame(data, copied.Array);
            Assert.True(body.Memory.Span.SequenceEqual(data), $"{other.GetType().Name}: the copy differs");
        }
    }

    /// <summary>
    /// (C2) A body streams as its content writes it: a content that writes 100 KiB, flushes - which lends its partial
    /// piece - and then waits, has those 100 KiB at the upstream before it writes the rest; then the rest follows, and
    /// the answer is the whole body's digest.
    /// </summary>
    [Fact]
    public async Task StreamsABodyAsItsContentWritesIt()
    {
        Platform.RequireLinuxX64();
        byte[] body = Pattern(200 * 1024);
        var first = new ManualResetEventSlim();
        using var upstream = new RawUpstream((socket, _) =>
        {
            var (_, rest) = RawUpstream.ReadHead(socket);
            var buffer = new byte[65536];
            if (!StreamOrigin.Fill(socket, rest, buffer, 100 * 1024))
                return;
            first.Set();                                                    // the first 100 KiB came before the rest was written
            if (!StreamOrigin.Fill(socket, rest, buffer, body.Length))
                return;
            byte[] answer = Encoding.ASCII.GetBytes(Digest(rest.GetRange(0, body.Length).ToArray()));
            socket.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {answer.Length}\r\n\r\n"), .. answer]);
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        var content = new GatedContent(body, 100 * 1024);
        var sending = client.PostAsync($"http://127.0.0.1:{upstream.Port}/up", content, TestContext.Current.CancellationToken);
        Assert.True(first.Wait(20_000, TestContext.Current.CancellationToken), "the first part never reached the upstream");
        content.Go();
        await Expect(sending, body, HttpAsmClientEngine.Workers, "a content that flushes, then waits");
    }

    /// <summary>
    /// (C5) What a content has written goes to the server though the content waits for more and never flushes, and its request's head goes though it has written nothing yet: a recording that is sent while it is made, an upload that a program
    /// passes on as it comes, each a <see cref="StreamContent"/>, which has no way to say that nothing more is there for now. The source waits twice, each time until the server has all that was read before. Until 2026-12-25 ours kept up to 1 MiB
    /// back, and the head with it, until the content was through. (.NET's handler, whose rows wait once, keeps back what fits its buffer: 4 KiB over HTTP/1.1, 32 KiB over HTTP/2, where the rest goes with the next frame that will not wait, its
    /// acknowledgment of the server's SETTINGS perhaps. Where those had come first nothing took it along (CI, 2026-12-25), so its row there asks for what does not fit.)
    /// </summary>
    /// <param name="version">The version: 11, 20 or 30.</param>
    /// <param name="which">Whose handler.</param>
    /// <param name="first">How many octets the source gives before it waits; 5,000 more, and ours has it wait again.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(11, SideBySideHandler.DotNet, 10_000)]
    [InlineData(11, SideBySideHandler.Workers, 0)]
    [InlineData(11, SideBySideHandler.Workers, 10_000)]
    [InlineData(20, SideBySideHandler.DotNet, 40_000)]
    [InlineData(20, SideBySideHandler.Workers, 0)]
    [InlineData(20, SideBySideHandler.Workers, 10_000)]
    [InlineData(30, SideBySideHandler.Workers, 0)]
    [InlineData(30, SideBySideHandler.Workers, 10_000)]
    public async Task SendsWhatAContentThatWaitsHasWritten(int version, SideBySideHandler which, int first)
    {
        Platform.RequireLinuxX64();
        byte[] octets = Pattern(first + 10_000);
        using var pki = new TlsTestPki();
        using var came = new SemaphoreSlim(0);
        using var http1 = new RawUpstream((socket, _) =>
        {
            var (_, input) = RawUpstream.ReadHead(socket);
            byte[] buffer = new byte[65536];
            foreach (int wanted in (int[])[first, first + 5_000])
            {
                while (input.Count < wanted)
                {
                    int n = socket.Receive(buffer);
                    if (n == 0)
                    {
                        return;
                    }

                    input.AddRange(buffer.AsSpan(0, n));
                }

                came.Release();
            }

            string got = Digest(StreamOrigin.ReadChunked(socket, input, buffer, []) ?? []);
            socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {got.Length}\r\n\r\n{got}"));
            RawUpstream.WaitForClose(socket);
        });
        var script = new StreamScript(version, new StreamSettings(), _ => new StreamPlan(200) { Content = Encoding.ASCII.GetBytes(Digest(octets)) });
        using ScriptedStreamOrigin? streams = version == 11 ? null : new ScriptedStreamOrigin(script, version == 30 ? HttpClientHttp3Tests.CredentialOf(pki) : null);
        using HttpClient client = SideBySide.Client(which, root: version == 30 ? pki.Root : null);
        using var over = new CancellationTokenSource();
        Task looking = Task.Run(async () =>
        {
            for (int wanted = which == SideBySideHandler.DotNet ? first - 32_768 : first; streams is not null && wanted <= first + 5_000 && !over.IsCancellationRequested;)
            {
                bool there;
                lock (script.Gate)
                {
                    there = script.Requests() is [var request, ..] && request.Content.Count >= wanted;
                }

                if (there)
                {
                    came.Release();
                    wanted += 5_000;
                }

                await Task.Delay(5, CancellationToken.None);
            }
        }, TestContext.Current.CancellationToken);
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, version switch { 11 => $"http://127.0.0.1:{http1.Port}/", 20 => $"http://127.0.0.1:{streams!.Port}/", _ => $"https://localhost:{streams!.Port}/" })
            {
                Version = new Version(version / 10, version % 10), VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = new StreamContent(new Halting(octets, first, twice: which != SideBySideHandler.DotNet, came)),
            };
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            Assert.Equal(Digest(octets), await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
            Assert.All(script.Requests(), sent => Assert.Equal(Digest(octets), Digest([.. sent.Content])));
        }
        finally
        {
            await over.CancelAsync();
            await looking;
        }
    }

    /// <summary>A stream that gives its first octets, 5,000 more at a word, and the others at another.</summary>
    /// <param name="octets">Its octets.</param>
    /// <param name="first">How many it gives before it waits.</param>
    /// <param name="twice">Whether it waits a second time; else all the others come at the first word.</param>
    /// <param name="word">The words; none in 10 s: the read fails.</param>
    private sealed class Halting(byte[] octets, int first, bool twice, SemaphoreSlim word) : MemoryStream(octets)
    {
        /// <summary>Where it waits next; -1: nowhere.</summary>
        private int halt = first;

        /// <summary>Where it waits behind that; -1: nowhere.</summary>
        private int then = twice ? first + 5_000 : -1;

        /// <summary>False, so that a content made of it does not know its length, as one that is still being made does not.</summary>
        public override bool CanSeek => false;

        /// <summary>Reads what there is, and waits at the place where it halts.</summary>
        /// <param name="buffer">Where the octets go.</param>
        /// <param name="cancellationToken">Ends the wait.</param>
        /// <returns>How many.</returns>
        /// <exception cref="TimeoutException">No word came: the server has not got what was read so far.</exception>
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Position == halt)
            {
                if (!await word.WaitAsync(TimeSpan.FromSeconds(10), cancellationToken))
                {
                    throw new TimeoutException($"the server has not heard of the first {halt} octets, or of the request");
                }

                (halt, then) = (then, -1);
            }

            return Read(buffer.Span[..(int)Math.Min(buffer.Length, halt < 0 ? Length : halt - Position)]);
        }

        /// <summary>Copies what it gives as it gives it, for a <see cref="MemoryStream"/> copies itself in one.</summary>
        /// <param name="destination">Where it goes.</param>
        /// <param name="bufferSize">How much is read at once.</param>
        /// <param name="cancellationToken">Ends the copy.</param>
        /// <returns>When its end was read.</returns>
        /// <exception cref="TimeoutException">No word came.</exception>
        public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
        {
            byte[] piece = new byte[bufferSize];
            int read;
            while ((read = await ReadAsync(piece, cancellationToken)) > 0)
            {
                await destination.WriteAsync(piece.AsMemory(0, read), cancellationToken);
            }
        }
    }

    /// <summary>
    /// (C5) A content that waits for something of its own hears by the token it was given that its request is over: no server is there, or the program gave the request up. Nobody else tells it before it writes again, which it may never do. (Over
    /// HTTP/2 and HTTP/3, by an answer too: <see cref="HttpClientConversationTests.TellAContentThatWaitsThatItsRequestIsOver"/>. Over HTTP/1.1 nobody looks for one before the content's end.)
    /// </summary>
    /// <param name="how">How the request ends: "refused", "cancelled", or "at once": cancelled before anything was sent.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("refused")]
    [InlineData("cancelled")]
    [InlineData("at once")]
    public async Task TellsAContentThatWaitsThatItsRequestIsOver(string how)
    {
        Platform.RequireLinuxX64();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using var origin = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            stop.Cancel();
            RawUpstream.WaitForClose(socket);
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        var content = new ListeningContent();
        int port = how == "refused" ? OriginPorts.Free() : origin.Port;     // (one that nobody listens at)
        Task<HttpResponseMessage> sending = client.PostAsync($"http://127.0.0.1:{port}/", content, stop.Token);
        if (how == "at once")
        {
            await stop.CancelAsync();
        }

        Exception failure = await Assert.ThrowsAnyAsync<Exception>(() => sending);
        Assert.True(how == "refused" ? failure is HttpRequestException : failure is OperationCanceledException, failure.ToString());
        await content.Told.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
    }

    /// <summary>A content that writes an octet and then waits for something that never comes, with the token it was given.</summary>
    private sealed class ListeningContent : HttpContent
    {
        /// <summary>Completed once the token was cancelled.</summary>
        private readonly TaskCompletionSource told = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completed once the content heard that it waits for nothing.</summary>
        public Task Told => told.Task;

        /// <summary>Writes, and waits.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <param name="cancellationToken">What it hears by.</param>
        /// <returns>The wait.</returns>
        /// <exception cref="OperationCanceledException">It heard.</exception>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            try
            {
                await stream.WriteAsync(new byte[1], cancellationToken);    // (inside: the request can be over before this is, which then is what hears of it)
                await Task.Delay(Timeout.Infinite, cancellationToken);
            }
            finally
            {
                told.TrySetResult();
            }
        }

        /// <summary>Never called: a handler has a token to give.</summary>
        /// <param name="stream">Unused.</param>
        /// <param name="context">Unused.</param>
        /// <returns>Never.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw new NotSupportedException("without a token");

        /// <summary>Nobody knows its length.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>
    /// (C5) A content that knows no token - .NET's older way to write one has none, and most contents of programs' own are written so - is told by its next write that its request was cancelled, and the request ends with that, however long the content
    /// would have gone on. Under the blocking engine, which has a content whole before it dials, none was told until 2026-12-25: .NET's own test of it (PostAsync_CancelDuringRequestContentSend_TaskCanceledQuickly) waited for two thousand million octets.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="awaited">By WriteAsync; else by Write.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet, true)]
    [InlineData(SideBySideHandler.Workers, true)]
    [InlineData(SideBySideHandler.Blocking, true)]
    [InlineData(SideBySideHandler.DotNet, false)]
    [InlineData(SideBySideHandler.Workers, false)]
    [InlineData(SideBySideHandler.Blocking, false)]
    public async Task EndsAContentThatKnowsNoToken(SideBySideHandler which, bool awaited)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, _) => RawUpstream.WaitForClose(socket));
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        using HttpClient client = SideBySide.Client(which);
        var content = new TalkingContent(awaited);
        Task<HttpResponseMessage> sending = client.PostAsync($"http://127.0.0.1:{origin.Port}/", content, stop.Token);
        await content.Begun.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
        await stop.CancelAsync();
        var clock = Stopwatch.StartNew();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
        Assert.InRange(clock.ElapsedMilliseconds, 0, 5_000);
        Assert.NotNull(await content.Ended.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));
    }

    /// <summary>A content that writes an octet every millisecond for twenty seconds, or until a write fails.</summary>
    /// <param name="awaited">By WriteAsync; else by Write.</param>
    private sealed class TalkingContent(bool awaited) : HttpContent
    {
        /// <summary>Completed with the first write.</summary>
        private readonly TaskCompletionSource begun = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completed with what a write failed with, or null after the twenty seconds.</summary>
        private readonly TaskCompletionSource<Exception?> ended = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The first octet was written.</summary>
        public Task Begun => begun.Task;

        /// <summary>It writes no more: what a write failed with; null: none did.</summary>
        public Task<Exception?> Ended => ended.Task;

        /// <summary>Writes.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>The writing.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            byte[] octet = new byte[1];
            try
            {
                for (var clock = Stopwatch.StartNew(); clock.ElapsedMilliseconds < 20_000;)
                {
                    if (awaited)
                    {
                        await stream.WriteAsync(octet);
                        await stream.FlushAsync();
                    }
                    else
                    {
                        stream.Write(octet.AsSpan());
                        stream.Flush();
                    }

                    begun.TrySetResult();
                    await Task.Delay(1);
                }

                ended.TrySetResult(null);
            }
            catch (Exception e)
            {
                ended.TrySetResult(e);
                throw;
            }
        }

        /// <summary>Nobody knows its length.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>
    /// (C5) A content that completes its serialization and goes on writing all the same, from a task of its own that nobody waited for, is refused with .NET's exception, whatever it writes and however large, and its request is what it was before.
    /// Until 2026-12-25 the workers' engine lent such a write to a worker behind the content's last piece, though it had let go of the request's handle, by which the worker gives a piece back; and the blocking engine, where the octets found no room,
    /// gave the array that it was sending from back to the pool.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(SideBySideHandler.DotNet)]
    [InlineData(SideBySideHandler.Workers)]
    [InlineData(SideBySideHandler.Blocking)]
    public async Task RefusesWhatAContentWritesBehindItsEnd(SideBySideHandler which)
    {
        Platform.RequireLinuxX64();
        byte[] octets = Pattern(20_000);
        var came = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var may = new SemaphoreSlim(0);
        using var upstream = new RawUpstream((socket, _) =>
        {
            byte[] got = ReadWhole(socket);
            came.TrySetResult();
            may.Wait(TimeSpan.FromSeconds(20));                             // (the request is under way until then)
            string said = Digest(got);
            socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {said.Length}\r\n\r\n{said}"));
            RawUpstream.WaitForClose(socket);
        });
        using HttpClient client = SideBySide.Client(which);
        var content = new KeepingContent(octets);
        Task<HttpResponseMessage> sending = client.PostAsync($"http://127.0.0.1:{upstream.Port}/", content, TestContext.Current.CancellationToken);
        await came.Task.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        Stream stream = content.Target!;
        foreach (int size in new[] { 1, 20_000, 3 * UploadBody.PieceSize })
        {
            byte[] more = new byte[size];
            await Assert.ThrowsAsync<ObjectDisposedException>(async () => await stream.WriteAsync(more, TestContext.Current.CancellationToken));
            Assert.Throws<ObjectDisposedException>(() => stream.Write(more, 0, size));
        }

        may.Release();
        using HttpResponseMessage response = await sending;
        Assert.Equal(Digest(octets), await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>A request's head and its body, which comes in chunks or with its length.</summary>
    /// <param name="socket">The connection.</param>
    /// <param name="head">Called between the two.</param>
    /// <returns>The body's octets.</returns>
    private static byte[] ReadWhole(Socket socket, Action? head = null)
    {
        (string text, List<byte> rest) = RawUpstream.ReadHead(socket);
        head?.Invoke();
        byte[] buffer = new byte[65536];
        if (text.Contains("\r\nTransfer-Encoding: chunked", StringComparison.OrdinalIgnoreCase))
        {
            return StreamOrigin.ReadChunked(socket, rest, buffer, []) ?? [];
        }

        Assert.True(StreamOrigin.Fill(socket, rest, buffer, (int)RawUpstream.ContentLength(text)));
        return [.. rest];
    }

    /// <summary>
    /// (C5) A content that writes from two tasks at once, which no stream allows, gets a word for it and harms nobody: a write beside one that goes on is refused, and of those that were taken each block goes out whole, in its writer's order, none twice and
    /// none lost, whoever flushes meanwhile. Until 2026-12-25 both filled one piece of pooled memory, or lent it to a worker twice, and on the lab the process ended with "free(): double free detected".
    /// </summary>
    /// <param name="engine">The engine.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(HttpAsmClientEngine.Workers)]
    [InlineData(HttpAsmClientEngine.Blocking)]
    public async Task TakesOneWriterAtATime(HttpAsmClientEngine engine)
    {
        Platform.RequireLinuxX64();
        byte[] got = [];
        using var upstream = new RawUpstream((socket, _) =>
        {
            for (; ; )
            {
                Volatile.Write(ref got, ReadWhole(socket));
                socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"u8);
            }
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1, Engine = engine }));
        int refused = 0;
        var clock = Stopwatch.StartNew();
        for (int round = 0; refused == 0 || round < 4; round++)             // (two writes met in the first round of each run on the lab, hundreds of times; on CI's runner fifty rounds went by once, in no time)
        {
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(30), "no two writes ever met");
            var content = new CrossingContent(150, round);
            using (HttpResponseMessage response = await client.PostAsync($"http://127.0.0.1:{upstream.Port}/", content, TestContext.Current.CancellationToken))
            {
                Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            }

            refused += content.Refused;
            List<int>[] came = [[], []];
            byte[] octets = Volatile.Read(ref got);
            for (int at = 0; at < octets.Length;)
            {
                int writer = octets[at] - 0xA0;
                Assert.InRange(writer, 0, 1);
                came[writer].Add(BinaryPrimitives.ReadInt32LittleEndian(octets.AsSpan(at + 1)));
                int length = BinaryPrimitives.ReadInt32LittleEndian(octets.AsSpan(at + 5));
                Assert.InRange(length, 9, octets.Length - at);
                Assert.Equal(-1, octets.AsSpan(at + 9, length - 9).IndexOfAnyExcept((byte)(0xA0 + writer)));
                at += length;
            }

            Assert.Equal(content.Taken[0], came[0]);
            Assert.Equal(content.Taken[1], came[1]);
        }
    }

    /// <summary>A content of two tasks that write blocks at once, and a third that flushes all the while. A block is its writer, its number, its length, and then its writer over and over.</summary>
    /// <param name="blocks">How many each writes.</param>
    /// <param name="seed">What their lengths come from.</param>
    private sealed class CrossingContent(int blocks, int seed) : HttpContent
    {
        /// <summary>How many were refused.</summary>
        private int refused;

        /// <summary>The numbers of the blocks that were taken, by writer.</summary>
        public List<int>[] Taken { get; } = [[], []];

        /// <summary>How many were refused, for the other's write went on.</summary>
        public int Refused => refused;

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            using var over = new CancellationTokenSource();
            Task flushing = Task.Run(async () =>
            {
                while (!over.IsCancellationRequested)
                {
                    await stream.FlushAsync(CancellationToken.None);
                    await Task.Yield();
                }
            });
            await Task.WhenAll(Task.Run(() => WriteBlocksAsync(stream, 0)), Task.Run(() => WriteBlocksAsync(stream, 1)));
            await over.CancelAsync();
            await flushing;
        }

        /// <summary>Writes one writer's blocks: most of a few KB, which share a piece with others, some of up to 3 MB, whose memory is lent as it is.</summary>
        /// <param name="stream">Where to.</param>
        /// <param name="writer">0 or 1.</param>
        /// <returns>When each was taken or refused.</returns>
        private async Task WriteBlocksAsync(Stream stream, int writer)
        {
            var random = new Random((seed * 2) + writer);
            for (int number = 0; number < blocks; number++)
            {
                byte[] block = new byte[9 + random.Next(random.Next(20) == 0 ? 3_000_000 : 20_000)];
                block.AsSpan().Fill((byte)(0xA0 + writer));
                BinaryPrimitives.WriteInt32LittleEndian(block.AsSpan(1), number);
                BinaryPrimitives.WriteInt32LittleEndian(block.AsSpan(5), block.Length);
                try
                {
                    await stream.WriteAsync(block);
                    Taken[writer].Add(number);
                }
                catch (InvalidOperationException)
                {
                    Interlocked.Increment(ref refused);
                }
            }
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>
    /// (C5) A flush that is asked for while somebody is at a content's stream is done by that one as it leaves, be it a write or another flush, however often it was asked for. Beside another flush too: that one may have looked for room a moment before a worker made some,
    /// which is why the worker asks, and what it had left would lie there. Nobody is owed anything behind the content's end.
    /// </summary>
    [Fact]
    public void LeavesAFlushToWhoeverIsAtTheStream()
    {
        var at = default(OneWriter);
        Assert.True(at.TryEnterFlush());
        Assert.False(at.TryEnterFlush());
        Assert.False(at.TryEnterFlush());
        Assert.False(at.TryEnd());
        Assert.True(at.LeaveFlush());
        Assert.False(at.TryEnterFlush());
        Assert.True(at.LeaveFlush());
        Assert.False(at.LeaveFlush());
        at.EnterWrite();
        Assert.Throws<InvalidOperationException>(() => at.EnterWrite());
        Assert.False(at.TryEnterFlush());
        Assert.False(at.TryEnterFlush());
        Assert.False(at.TryEnd());
        Assert.True(at.LeaveWrite());
        Assert.False(at.TryEnterFlush());
        Assert.True(at.LeaveWrite());
        Assert.False(at.LeaveWrite());
        Assert.True(at.TryEnterFlush());
        Assert.False(at.LeaveFlush());
        Assert.True(at.TryEnd());
        Assert.False(at.TryEnterFlush());
        Assert.True(at.TryEnd());
    }

    /// <summary>
    /// (C5) Beside a write that waits for room, for its server reads nothing yet, a second one is refused at once, and a flush is no writer: it returns, and whoever writes does it when that write is through. The request goes on as if neither had come.
    /// </summary>
    /// <param name="large">The write that waits is one of 32 MiB, lent as it is; else a small one that finds every piece lent.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RefusesAWriteBesideOneThatWaits(bool large)
    {
        Platform.RequireLinuxX64();
        using var may = new ManualResetEventSlim();
        using var upstream = new RawUpstream((socket, _) =>
        {
            string said = Digest(ReadWhole(socket, () => may.Wait(TimeSpan.FromSeconds(20))));
            socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {said.Length}\r\n\r\n{said}"));
            RawUpstream.WaitForClose(socket);
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        byte[] octets = Pattern(32 << 20);
        var content = new WaitingContent(octets, large ? octets.Length : 10_000, may);
        using HttpResponseMessage response = await client.PostAsync($"http://127.0.0.1:{upstream.Port}/", content, TestContext.Current.CancellationToken);
        Assert.Equal(Digest(octets.AsSpan(0, content.Written)), await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    /// <summary>A content that writes until a write waits, tries another one and a flush beside it, has the server read on, and ends.</summary>
    /// <param name="octets">What it writes, as much of it as goes before one waits.</param>
    /// <param name="each">The octets of a write.</param>
    /// <param name="may">Set when the server is to read on.</param>
    private sealed class WaitingContent(byte[] octets, int each, ManualResetEventSlim may) : HttpContent
    {
        /// <summary>How many octets were written.</summary>
        public int Written { get; private set; }

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            Task writing;
            do
            {
                writing = stream.WriteAsync(octets.AsMemory(Written, each)).AsTask();
                Written += each;
            }
            while (await Task.WhenAny(writing, Task.Delay(500)) == writing);
            Assert.Contains("one writer at a time", (await Assert.ThrowsAsync<InvalidOperationException>(async () => await stream.WriteAsync(new byte[1]))).Message, StringComparison.Ordinal);
            Assert.Throws<InvalidOperationException>(() => stream.Write([1], 0, 1));
            await stream.FlushAsync();
            stream.Flush();
            Assert.False(writing.IsCompleted);
            may.Set();
            await writing;
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A content that writes its octets, flushes, and keeps the stream when it is done.</summary>
    /// <param name="octets">The octets.</param>
    private sealed class KeepingContent(byte[] octets) : HttpContent
    {
        /// <summary>What it was written to.</summary>
        public Stream? Target { get; private set; }

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            Target = stream;
            await stream.WriteAsync(octets);
            await stream.FlushAsync();
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>
    /// (C2) A content that fails while it writes - after its first 200 KiB - fails its request with the exception it
    /// threw (HttpClientErrorTests.TellsWhatAContentThrew has the kinds); the connection the upload was on is closed, and
    /// the next request goes.
    /// </summary>
    [Fact]
    public async Task FailsARequestWhoseContentFails()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(Digest(r.Body)));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        var uri = new Uri($"http://127.0.0.1:{upstream.Port}/sink");
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            client.PostAsync(uri, new FailingContent(Pattern(200 * 1024)), TestContext.Current.CancellationToken));
        byte[] next = Pattern(1000);
        await Expect(client.PostAsync(uri, new StreamContent(new MemoryStream(next)), TestContext.Current.CancellationToken),
            next, HttpAsmClientEngine.Workers, "the next request");
    }

    /// <summary>
    /// (C2) A request canceled while its content waits halfway - its first 64 KiB lent, the rest never written - ends
    /// at once with a cancellation, its connection closed (the upstream sees it), and the content's wait ends with it.
    /// </summary>
    /// <remarks>It is canceled as the upstream has its head. (Until 2026-12-25 300 ms after it began: on a busy machine a process that sent its first request then had not dialled yet, and nothing could be seen to close.)</remarks>
    [Fact]
    public async Task CancelsAnUploadMidway()
    {
        Platform.RequireLinuxX64();
        var closed = new ManualResetEventSlim();
        using var cancel = new CancellationTokenSource();
        using var upstream = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            cancel.Cancel();
            RawUpstream.WaitForClose(socket);
            closed.Set();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        var content = new GatedContent(Pattern(200 * 1024), 64 * 1024);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.PostAsync($"http://127.0.0.1:{upstream.Port}/up", content, cancel.Token));
        Assert.True(closed.Wait(20_000, TestContext.Current.CancellationToken), "the upload's connection stayed open");
        content.Go();                                                       // (its wait ends; its writes are refused)
    }

    /// <summary>
    /// (C2) A body far larger than the window - 32 MiB, four 64 KiB pieces out at most - streams whole, with its length
    /// declared (Content-Length) and without (chunked), and over TLS: the upstream's digest matches.
    /// </summary>
    /// <param name="declared">The length declared, or not.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task StreamsALargeBodyThroughItsWindow(bool declared)
    {
        Platform.RequireLinuxX64();
        byte[] body = RandomNumberGenerator.GetBytes(32 << 20);
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(Digest(r.Body)));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        var content = new StreamContent(new TrickleStream(body, 81920));
        if (declared)
            content.Headers.ContentLength = body.Length;
        await Expect(client.PostAsync($"http://127.0.0.1:{upstream.Port}/sink", content, TestContext.Current.CancellationToken),
            body, HttpAsmClientEngine.Workers, declared ? "32 MiB declared" : "32 MiB chunked");
    }

    /// <summary>(C2) A streamed body over TLS: the pieces sealed into records, chunked without a length - the origin's
    /// digest of the decoded body matches.</summary>
    [Fact]
    public async Task StreamsABodyOverTls()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        byte[] body = RandomNumberGenerator.GetBytes(3 << 20);
        using var origin = new TlsOrigin(pki.Server, c =>
        {
            while (TlsOrigin.ReadHead(c.Stream) is { } head)
                TlsOrigin.Answer(c.Stream, Encoding.ASCII.GetBytes(Digest(TlsOrigin.ReadBody(c.Stream, head))));
        }, alpn: [SslApplicationProtocol.Http11]);
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions
        {
            Workers = 1,
            Tls = new HttpAsmTlsOptions { TrustedRoots = [pki.Root] },
        }));
        await Expect(client.PostAsync($"https://localhost:{origin.Port}/up", new StreamContent(new TrickleStream(body, 81920)),
            TestContext.Current.CancellationToken), body, HttpAsmClientEngine.Workers, "3 MiB over TLS, chunked");
        Assert.Empty(origin.Failures);
    }

    /// <summary>
    /// (C2, the lazy post) A content that ends inside its first piece goes as one request with its body lent whole,
    /// framed by the length it wrote - Content-Length even for a content that declared none: a body that never streamed
    /// needs no chunked framing - one hand-off to the worker, as a kept content's. (C5: a content that waits on its way, as this one does for .NET's pool with
    /// each read, has <see cref="UploadBody.Patience"/> ms for that, which a machine with much to do may miss: once of fifty times it does not.)
    /// </summary>
    [Fact]
    public async Task SendsASmallBodyWholeEvenWithoutALength()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Ok($"{r.Header("Content-Length")}|{r.Header("Transfer-Encoding")}|{Digest(r.Body)}"));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        byte[] body = Pattern(1000);
        string got = "";
        for (int i = 0; i < 50 && !got.StartsWith("1000|", StringComparison.Ordinal); i++)
        {
            using var response = await client.PostAsync($"http://127.0.0.1:{upstream.Port}/sink",
                new StreamContent(new TrickleStream(body, 97)), TestContext.Current.CancellationToken);
            got = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
            Assert.EndsWith(Digest(body), got, StringComparison.Ordinal);
        }

        Assert.Equal($"1000||{Digest(body)}", got);
    }

    /// <summary>
    /// (C2, the lazy post) Before its first piece fills nothing is posted: a content that fails there fails its request
    /// with its own exception, and a request canceled there ends at once - the upstream sees neither, not even a
    /// connection. (C5: one that waits longer than <see cref="UploadBody.Patience"/> ms has its head and what it wrote sent.)
    /// </summary>
    [Fact]
    public async Task EndsARequestBeforeItsPost()
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(Digest(r.Body)));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        var uri = new Uri($"http://127.0.0.1:{upstream.Port}/sink");
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            client.PostAsync(uri, new FailingContent(Pattern(1000)), TestContext.Current.CancellationToken));
        var waiting = new GatedContent(Pattern(1000), 500, flush: false);
        using var cancel = new CancellationTokenSource();
        long began = Environment.TickCount64;
        Task<HttpResponseMessage> sending = client.PostAsync(uri, waiting, cancel.Token);
        await cancel.CancelAsync();
        bool intime = Environment.TickCount64 - began < UploadBody.Patience - 1;
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
        waiting.Go();                                                       // (its writes are refused now)
        Pause.AtLeast(100);
        Assert.Empty(upstream.Requests);
        Assert.True(!intime || upstream.Connections == 0, "a connection was made for a request that was given up before it was posted");       // (a machine that stood still meanwhile proves nothing)
    }

    /// <summary>
    /// (C2, large writes lent as they are) A write of a piece (1 MiB) or more is lent from the writer's own memory, and
    /// completes only once the worker is done with it: a content that writes from ONE buffer - 100 octets, 3 MiB, 50
    /// octets, 2 MiB - and scribbles over it the moment each write returns has its body arrive octet for octet. Its
    /// shapes: a partial piece topped up before a large write goes, a small write after one, and a last write that
    /// completes the declared length (the body's last piece itself) - with the length declared (Content-Length) and
    /// without (chunked).
    /// </summary>
    /// <param name="declared">The length declared, or not.</param>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task LendsALargeWriteAsItIs(bool declared)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Ok($"{r.Header("Content-Length")}|{r.Header("Transfer-Encoding")}|{Digest(r.Body)}"));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        int[] writes = [100, 3 << 20, 50, 2 << 20];
        byte[] body = Pattern(writes.Sum());
        for (int pass = 0; pass < 2; pass++)
        {
            using var response = await client.PostAsync($"http://127.0.0.1:{upstream.Port}/sink",
                new ReusingContent(body, writes, declared), TestContext.Current.CancellationToken);
            string framing = declared ? $"{body.Length}|" : "|chunked";
            Assert.Equal($"{framing}|{Digest(body)}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>
    /// (C2, large writes lent as they are) The whole declared body in one first write - 1 MiB (a piece, the smallest
    /// write lent) and 3 MiB - goes as one post with the write's memory lent until the answer's head, a kept content's
    /// single hand-off: the write returns only then, so a content that scribbles over its buffer the moment it returns
    /// has its body arrive octet for octet, framed by its Content-Length; twice over, as the pool's pieces are reused
    /// around it.
    /// </summary>
    /// <param name="size">The body's octets, written at once.</param>
    [Theory]
    [InlineData(1 << 20)]
    [InlineData(3 << 20)]
    public async Task PostsAWholeBodyWrittenAtOnce(int size)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r =>
            UpstreamReply.Ok($"{r.Header("Content-Length")}|{r.Header("Transfer-Encoding")}|{Digest(r.Body)}"));
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        byte[] body = Pattern(size);
        for (int pass = 0; pass < 2; pass++)
        {
            using var response = await client.PostAsync($"http://127.0.0.1:{upstream.Port}/sink",
                new ReusingContent(body, [size], declared: true), TestContext.Current.CancellationToken);
            Assert.Equal($"{size}||{Digest(body)}", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        }
    }

    /// <summary>
    /// (C2, large writes lent as they are) A request canceled while its content's one 32 MiB write is lent - the
    /// upstream reads its head and none of its body until the cancel was seen, so the socket's buffers fill and the
    /// worker holds the write's memory - ends with a cancellation, and so does the write itself then, not
    /// sent: the worker gave the memory back with the upload's end. The connection is closed.
    /// </summary>
    [Fact]
    public async Task CancelsAnUploadWhileItsWriteIsLent()
    {
        Platform.RequireLinuxX64();
        var canceled = new ManualResetEventSlim();
        var closed = new ManualResetEventSlim();
        using var cancel = new CancellationTokenSource();
        using var upstream = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            cancel.Cancel();
            canceled.Wait(30_000);                                          // (no body read until the cancel was seen)
            RawUpstream.WaitForClose(socket);
            closed.Set();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 }));
        var content = new OneWriteContent(Pattern(32 << 20));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.PostAsync($"http://127.0.0.1:{upstream.Port}/up", content, cancel.Token));
        Exception? outcome = await content.Outcome.WaitAsync(TimeSpan.FromSeconds(20), TestContext.Current.CancellationToken);
        canceled.Set();
        Assert.IsAssignableFrom<OperationCanceledException>(outcome);
        Assert.True(closed.Wait(20_000, TestContext.Current.CancellationToken), "the upload's connection stayed open");
    }

    /// <summary>
    /// A content that disposes the stream it writes to, as one does whose StreamWriter or GZipStream closes what it writes into: its request goes out whole, through both engines, chunked or with its length. (.NET's handler fails such a request; none may
    /// send it with less than its content wrote.)
    /// </summary>
    /// <param name="declared">Whether the content's length is declared.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendsAContentThatDisposesItsStreamWhole(bool declared)
    {
        Platform.RequireLinuxX64();
        using var upstream = new ScriptedUpstream(r => UpstreamReply.Ok(Digest(r.Body)));
        foreach (HttpAsmClientEngine engine in new[] { HttpAsmClientEngine.Workers, HttpAsmClientEngine.Blocking })
        {
            using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Engine = engine, Workers = 1 }));
            foreach (int n in new[] { 1, 1000, 200_000 })
            {
                byte[] body = Pattern(n);
                await Expect(client.PostAsync($"http://127.0.0.1:{upstream.Port}/sink", new ClosingContent(body, declared), TestContext.Current.CancellationToken), body, engine, $"{n} octets and the stream disposed");
            }
        }
    }

    /// <summary>A content that disposes the handler's stream once it wrote its body.</summary>
    /// <param name="body">The body.</param>
    /// <param name="declared">Whether its length is declared.</param>
    private sealed class ClosingContent(byte[] body, bool declared) : HttpContent
    {
        /// <summary>Writes the body, and disposes the stream.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>When both are done.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await using (stream)
            {
                await stream.WriteAsync(body);
            }
        }

        /// <summary>The body's length, when declared.</summary>
        /// <param name="length">The length, or 0.</param>
        /// <returns>Whether it is declared.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = declared ? body.Length : 0;
            return declared;
        }
    }

    /// <summary>A ByteArrayContent subclass: not one of the four exact types, so its body is copied.</summary>
    /// <param name="data">Its octets.</param>
    private sealed class DerivedContent(byte[] data) : ByteArrayContent(data);

    /// <summary>Awaits a request and checks its answer is the body's digest.</summary>
    /// <param name="sending">The request on its way.</param>
    /// <param name="body">The body sent.</param>
    /// <param name="engine">The engine (for the message).</param>
    /// <param name="what">The content's shape (for the message).</param>
    /// <returns>A task that completes once checked.</returns>
    private static async Task Expect(Task<HttpResponseMessage> sending, byte[] body, HttpAsmClientEngine engine, string what)
    {
        using HttpResponseMessage response = await sending;
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        string answer = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.True(answer == Digest(body), $"{engine}, {what}: the upstream saw {answer}, not {Digest(body)}");
    }

    /// <summary>(C2) A content of a declared length (so the upstream reads its octets plain, Content-Length framed) that
    /// writes its first part, flushes, waits for the test's word, then writes the rest.</summary>
    private sealed class GatedContent : HttpContent
    {
        /// <summary>The whole body.</summary>
        private readonly byte[] body;

        /// <summary>The first part's octets.</summary>
        private readonly int first;

        /// <summary>The test's word: the rest may go.</summary>
        private readonly TaskCompletionSource go = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Whether it flushes after its first part (sending it), or only waits.</summary>
        private readonly bool flush;

        /// <summary>A content of <paramref name="body"/> that pauses after <paramref name="first"/> octets.</summary>
        /// <param name="body">The body.</param>
        /// <param name="first">The first part's octets.</param>
        /// <param name="flush">Flush after the first part (it leaves then), or only wait.</param>
        public GatedContent(byte[] body, int first, bool flush = true)
        {
            this.body = body;
            this.first = first;
            this.flush = flush;
        }

        /// <summary>Lets the rest go.</summary>
        public void Go() => go.TrySetResult();

        /// <summary>Writes the first part, flushes, waits, writes the rest.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that completes once all is written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(body.AsMemory(0, first));
            if (flush)
                await stream.FlushAsync();
            await go.Task;
            await stream.WriteAsync(body.AsMemory(first));
        }

        /// <summary>The body's length, declared.</summary>
        /// <param name="length">The body's length.</param>
        /// <returns>True.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = body.Length;
            return true;
        }
    }

    /// <summary>(C2) A content of unknown length that writes its body, then fails with an InvalidDataException.</summary>
    /// <param name="body">What it writes before failing.</param>
    private sealed class FailingContent(byte[] body) : HttpContent
    {
        /// <summary>Writes the body, then throws.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>Never completes successfully.</returns>
        /// <exception cref="InvalidDataException">Always, after the body.</exception>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(body);
            throw new InvalidDataException("the content failed halfway");
        }

        /// <summary>The length is not known.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>(C2) A content that writes its body in writes of the given sizes from ONE buffer, refilled before each
    /// write and scribbled over (0xEE) the moment each write returns: the body arrives whole only if no write returned
    /// while the handler still read its memory.</summary>
    /// <param name="body">The body.</param>
    /// <param name="writes">Each write's octets, in order (their sum is the body's length).</param>
    /// <param name="declared">Whether its length is declared (Content-Length) or unknown (chunked).</param>
    private sealed class ReusingContent(byte[] body, int[] writes, bool declared) : HttpContent
    {
        /// <summary>Writes each part from the one buffer, scribbling over it after each.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that completes once every part is written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            byte[] buffer = new byte[writes.Max()];
            int at = 0;
            foreach (int n in writes)
            {
                body.AsSpan(at, n).CopyTo(buffer);
                await stream.WriteAsync(buffer.AsMemory(0, n));
                buffer.AsSpan().Fill(0xEE);                                 // the write returned: its memory is ours again
                at += n;
            }
        }

        /// <summary>The body's length, when declared.</summary>
        /// <param name="length">The length, or 0.</param>
        /// <returns>Whether it is declared.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = declared ? body.Length : 0;
            return declared;
        }
    }

    /// <summary>(C2) A content of unknown length that writes its body in one write and keeps that write's outcome - null
    /// when it returned, else what it threw.</summary>
    /// <param name="body">The body.</param>
    private sealed class OneWriteContent(byte[] body) : HttpContent
    {
        /// <summary>The write's outcome.</summary>
        private readonly TaskCompletionSource<Exception?> outcome = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The write's outcome: null, or its exception.</summary>
        public Task<Exception?> Outcome => outcome.Task;

        /// <summary>Writes the body in one write, keeping its outcome.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that completes once written, or faults with the write's exception.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            try
            {
                await stream.WriteAsync(body);
                outcome.TrySetResult(null);
            }
            catch (Exception e)
            {
                outcome.TrySetResult(e);
                throw;
            }
        }

        /// <summary>The length is not known.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A content of a declared length that writes the pieces it is given, each in a write of its own - one
    /// that keeps its word, or one that breaks it.</summary>
    private sealed class ScriptContent : HttpContent
    {
        /// <summary>The length it declares (Content-Length).</summary>
        private readonly long declared;

        /// <summary>The pieces it writes, in order.</summary>
        private readonly byte[][] pieces;

        /// <summary>A content declaring <paramref name="declared"/> octets that writes <paramref name="pieces"/>.</summary>
        /// <param name="declared">The declared length.</param>
        /// <param name="pieces">What it writes, a write each.</param>
        public ScriptContent(long declared, params byte[][] pieces)
        {
            this.declared = declared;
            this.pieces = pieces;
        }

        /// <summary>Writes every piece, one write each.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that completes once every piece is written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            foreach (byte[] piece in pieces)
            {
                await stream.WriteAsync(piece);
            }
        }

        /// <summary>The declared length.</summary>
        /// <param name="length">Set to it.</param>
        /// <returns>True: the length is known.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = declared;
            return true;
        }
    }

    /// <summary>A read-only, unseekable stream over an array that gives at most a few octets a read: a content of
    /// unknown length, written in many pieces.</summary>
    /// <param name="data">The octets.</param>
    /// <param name="most">The most one read gives.</param>
    private sealed class TrickleStream(byte[] data, int most) : Stream
    {
        /// <summary>Octets given so far.</summary>
        private int at;

        /// <summary>True.</summary>
        public override bool CanRead => true;

        /// <summary>False: its length is unknown to the content.</summary>
        public override bool CanSeek => false;

        /// <summary>False.</summary>
        public override bool CanWrite => false;

        /// <summary>Not supported.</summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Length => throw new NotSupportedException();

        /// <summary>Not supported.</summary>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <summary>Gives the next octets, at most <paramref name="most"/>.</summary>
        /// <param name="buffer">Where they go.</param>
        /// <param name="offset">The first index.</param>
        /// <param name="count">The room.</param>
        /// <returns>The octets given (0 at the end).</returns>
        public override int Read(byte[] buffer, int offset, int count)
        {
            int n = Math.Min(Math.Min(count, most), data.Length - at);
            data.AsSpan(at, n).CopyTo(buffer.AsSpan(offset));
            at += n;
            return n;
        }

        /// <summary>Nothing to flush.</summary>
        public override void Flush()
        {
        }

        /// <summary>Not supported.</summary>
        /// <param name="offset">Unused.</param>
        /// <param name="origin">Unused.</param>
        /// <returns>Never.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <summary>Not supported.</summary>
        /// <param name="value">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <summary>Not supported.</summary>
        /// <param name="buffer">Unused.</param>
        /// <param name="offset">Unused.</param>
        /// <param name="count">Unused.</param>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
