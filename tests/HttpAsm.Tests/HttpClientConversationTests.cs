using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Net.Sockets;
using System.Text;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using UploadBody = HttpAsm.Net.Http.Internal.UploadBody;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A request's content and its answer on their way at the same time, over HTTP/2 and HTTP/3: a server may answer while it still reads, and a program may go on writing while it reads the answer. gRPC's conversations are
/// that (<see cref="HttpClientGrpcTests"/>), and so is every server that sends back what it reads. Until 2026-12-25 the answer's head ended the content, and such a server waited for the rest of it for good.
/// </summary>
/// <remarks>.NET's handler goes through every case too, by the same assertions. Its HTTP/3 needs libmsquic, and so does Kestrel's: without one the server over HTTP/3 is a scripted one (<see cref="RawH3Origin"/>), and ours its only guest.</remarks>
[Collection(nameof(OneWorkerCollection))]          // (the handler's upstreams for streams are ONE_WORKER ones by default)
public sealed class HttpClientConversationTests
{
    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>The versions whose requests and answers may cross, and whose handler carries them.</summary>
    public static TheoryData<int, bool> Ways => new() { { 20, false }, { 20, true }, { 30, false }, { 30, true } };

    /// <summary>The server speaks first, to a request that has said nothing yet; then a hundred times something is said, and its echo heard before the next: of 1 octet to 21,000, so of less than a frame and of more. Once the program has said
    /// all, the server says so and ends.</summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task TalkInTurns(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        var said = new Spoken();
        using HttpResponseMessage response = await client.SendAsync(origin.Post("/echo", said), HttpCompletionOption.ResponseHeadersRead, Ends);
        await using Stream answer = await response.Content.ReadAsStreamAsync(Ends);
        Assert.Equal("welcome", await HearAsync(answer, 7));
        for (int i = 0; i < 100; i++)
        {
            byte[] words = UpstreamH2Tests.Pattern(1 + (i * 212));
            await said.SayAsync(words);
            byte[] echo = new byte[words.Length];
            await answer.ReadExactlyAsync(echo, Ends);
            Assert.True(words.AsSpan().SequenceEqual(echo), $"the echo of what was said {i} times is another");
        }

        said.End();
        Assert.Equal("bye", await new StreamReader(answer).ReadToEndAsync(Ends));
        await said.Outcome.WaitAsync(TimeSpan.FromSeconds(10), Ends);
    }

    /// <summary>A read into an empty buffer waits for the server's next word and takes nothing of it, where the words come in frames too (over HTTP/1.1: <see cref="HttpClientBodyStreamTests.WaitsWithAnEmptyBuffer"/>).</summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task WaitWithAnEmptyBuffer(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        var said = new Spoken();
        using HttpResponseMessage response = await client.SendAsync(origin.Post("/echo", said), HttpCompletionOption.ResponseHeadersRead, Ends);
        await using Stream answer = await response.Content.ReadAsStreamAsync(Ends);
        Assert.Equal("welcome", await HearAsync(answer, 7));
        Task<int> waits = answer.ReadAsync(Memory<byte>.Empty, Ends).AsTask();
        await Task.Delay(100, Ends);
        Assert.False(waits.IsCompleted, "the server said nothing more, and the read was answered");
        await said.SayAsync("hello"u8.ToArray());
        Assert.Equal(0, await waits.WaitAsync(TimeSpan.FromSeconds(10), Ends));
        Assert.Equal("h", await HearAsync(answer, 1));
        Assert.Equal(0, await answer.ReadAsync(Memory<byte>.Empty, Ends).AsTask().WaitAsync(TimeSpan.FromSeconds(10), Ends));       // (four more octets are here)
        Assert.Equal("ello", await HearAsync(answer, 4));
        said.End();
        Assert.Equal("bye", await new StreamReader(answer).ReadToEndAsync(Ends));
        Assert.Equal(0, await answer.ReadAsync(Memory<byte>.Empty, Ends).AsTask().WaitAsync(TimeSpan.FromSeconds(10), Ends));
    }

    /// <summary>
    /// The token of a send is over once the program has the answer: whoever cancels it then - or the timeout it had for the answer's head, which runs out while the two still talk - ends neither the content nor the answer. Until 2026-12-25 it
    /// ended the content.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task GoOnThoughTheSendIsCancelledLate(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using var invoker = new HttpMessageInvoker(origin.Handler(ours));
        using var sent = new CancellationTokenSource();
        var said = new Spoken(listens: true);
        using HttpResponseMessage response = await invoker.SendAsync(origin.Post("/echo", said), sent.Token);
        await sent.CancelAsync();
        await using Stream answer = await response.Content.ReadAsStreamAsync(Ends);
        Assert.Equal("welcome", await HearAsync(answer, 7));
        await said.SayAsync("still here"u8.ToArray());
        Assert.Equal("still here", await HearAsync(answer, 10));
        said.End();
        Assert.Equal("bye", await new StreamReader(answer).ReadToEndAsync(Ends));
        await said.Outcome.WaitAsync(TimeSpan.FromSeconds(10), Ends);
    }

    /// <summary>A content that waits for something of its own - its source, a message to come - hears by the token it was given that its request is over, answered to its end or given up. It would write into nothing next, and until then nobody else would
    /// tell it: until 2026-12-25 ours let it wait. (Not so with .NET's handler over HTTP/3, whose content waits on.)</summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task TellAContentThatWaitsThatItsRequestIsOver(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        foreach (bool whole in (bool[])[true, false])
        {
            var waiting = new Waiting();
            using (HttpResponseMessage response = await client.SendAsync(origin.Post(whole ? "/enough" : "/wait", waiting), HttpCompletionOption.ResponseHeadersRead, Ends))
            {
                await using Stream answer = await response.Content.ReadAsStreamAsync(Ends);
                Assert.Equal(whole ? "enough" : "welcome", whole ? await new StreamReader(answer).ReadToEndAsync(Ends) : await HearAsync(answer, 7));
            }

            if (!ours && version == 30)
            {
                await Task.Delay(1000, Ends);
                Assert.False(waiting.Told.IsCompleted);
                continue;
            }

            await waiting.Told.WaitAsync(TimeSpan.FromSeconds(10), Ends);
        }
    }

    /// <summary>A server that has heard enough answers whole and ends, with the content still open: the answer is as good as any, what is said after it goes nowhere and says so, and the connection carries the next request.</summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task HearAnAnswerThatEndsFirst(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        var said = new Spoken();
        using (HttpResponseMessage response = await client.SendAsync(origin.Post("/enough", said), HttpCompletionOption.ResponseHeadersRead, Ends))
        {
            Assert.Equal("enough", await response.Content.ReadAsStringAsync(Ends));
        }

        await AssertNobodyListensAsync(said, ours);
        var next = new Spoken();
        using HttpResponseMessage another = await client.SendAsync(origin.Post("/enough", next), Ends);
        Assert.Equal("enough", await another.Content.ReadAsStringAsync(Ends));
        next.End();
        Assert.Equal(1, origin.Connections);
    }

    /// <summary>
    /// The same server, and a content of .NET's own kinds, which is sent before the program has the answer: that the server wants no more of it takes nothing from the answer, which came whole and which a client MUST NOT discard for it (RFC 9113 8.1,
    /// RFC 9114 4.1). It is no failure of the content's, though the content hears of it - by the exception that every HttpContent makes of its stream's.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task HearAnAnswerThatEndsBeforeDotNetsOwnContents(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        byte[] octets = UpstreamH2Tests.Pattern(20 * 5000);
        foreach (HttpCompletionOption option in Enum.GetValues<HttpCompletionOption>())
        {
            foreach (bool parts in (bool[])[false, true])
            {
                using var slow = new Slow(octets, int.MaxValue);
                HttpContent content = new StreamContent(slow);
                using HttpResponseMessage response = await client.SendAsync(origin.Post("/enough", parts ? new MultipartContent { content } : content), option, Ends);
                Assert.Equal("enough", await response.Content.ReadAsStringAsync(Ends));
            }
        }

        Assert.Equal(1, origin.Connections);
    }

    /// <summary>A content that fails while its answer is read ends both: whoever reads the answer hears of it, and so does the server. (Not so with .NET's handler over HTTP/3, where the reader waits on.)</summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task EndWithAContentThatFails(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        var said = new Spoken();
        using HttpResponseMessage response = await client.SendAsync(origin.Post("/wait", said), HttpCompletionOption.ResponseHeadersRead, Ends);
        await using Stream answer = await response.Content.ReadAsStreamAsync(Ends);
        Assert.Equal("welcome", await HearAsync(answer, 7));
        Task<int> waits = answer.ReadAsync(new byte[100], Ends).AsTask();
        said.Fail(new InvalidDataException("the content has nothing more to say"));
        if (!ours && version == 30)
        {
            await Task.Delay(1000, Ends);
            Assert.False(waits.IsCompleted);
            return;
        }

        Exception heard = await Assert.ThrowsAnyAsync<Exception>(() => waits.WaitAsync(TimeSpan.FromSeconds(10), Ends));
        Assert.True(heard is IOException or HttpRequestException or OperationCanceledException, heard.ToString());
        await origin.GivenUp.WaitAsync(TimeSpan.FromSeconds(10), Ends);
    }

    /// <summary>
    /// An answer disposed in the middle ends the content beside it, which hears so at its next word, and the server hears of it too: at once from our handler, from .NET's once the content has heard. The connection carries the next request.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task EndWithAnAnswerDisposed(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        var said = new Spoken();
        using (HttpResponseMessage response = await client.SendAsync(origin.Post("/wait", said), HttpCompletionOption.ResponseHeadersRead, Ends))
        {
            Assert.Equal("welcome", await HearAsync(await response.Content.ReadAsStreamAsync(Ends), 7));
        }

        if (ours)
        {
            await origin.GivenUp.WaitAsync(TimeSpan.FromSeconds(10), Ends);
        }

        await AssertNobodyListensAsync(said, ours);
        await origin.GivenUp.WaitAsync(TimeSpan.FromSeconds(10), Ends);
        using HttpResponseMessage another = await client.SendAsync(origin.Post("/enough", new ByteArrayContent([1])), Ends);
        Assert.Equal("enough", await another.Content.ReadAsStringAsync(Ends));
        Assert.Equal(1, origin.Connections);
    }

    /// <summary>
    /// A content of .NET's own kinds is sent to its end before the program has the answer, though the server answers sooner: the program may dispose what it was made of then, and reads an answer that is whole. One that fails under way fails the
    /// request, answered or not, and a cancel meanwhile is one of the request.
    /// </summary>
    /// <param name="version">The version.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Ways))]
    public async Task SendDotNetsOwnContentsFirst(int version, bool ours)
    {
        await using Origin origin = await Origin.StartAsync(version, ours);
        using HttpClient client = origin.Client(ours);
        byte[] octets = UpstreamH2Tests.Pattern(20 * 5000);
        HttpResponseMessage response;
        using (var slow = new Slow(octets, int.MaxValue))
        {
            response = await client.SendAsync(origin.Post("/echo", new StreamContent(slow)), HttpCompletionOption.ResponseHeadersRead, Ends);
            Assert.True(slow.WasReadToItsEnd, "the program had the answer, and its content was still being read");
        }

        using (response)
        {
            byte[] answer = await response.Content.ReadAsByteArrayAsync(Ends);
            Assert.True(answer.AsSpan().SequenceEqual((byte[])[.. "welcome"u8, .. octets, .. "bye"u8]), $"{answer.Length} octets came back, or others");
        }

        // One whose octets are at hand goes in one piece, and to its end though the answer's head is there long before; more of it than a server lets come at once, with ours. (.NET's awaits its end too, and this server
        // reads no more of it once nobody reads what it sent back: 3 MiB would wait for each other for good.)
        byte[] large = UpstreamH2Tests.Pattern(ours && version == 20 ? 3 << 20 : 300_000);
        using (HttpResponseMessage whole = await client.SendAsync(origin.Post("/echo", new ByteArrayContent(large)), HttpCompletionOption.ResponseHeadersRead, Ends))
        {
            byte[] answer = await whole.Content.ReadAsByteArrayAsync(Ends);
            Assert.True(answer.AsSpan().SequenceEqual((byte[])[.. "welcome"u8, .. large, .. "bye"u8]), $"{answer.Length} octets came back of {large.Length}, or others");
        }

        using var broken = new Slow(octets, 40_000);
        var failed = await Assert.ThrowsAsync<HttpRequestException>(() =>
            client.SendAsync(origin.Post("/echo", new MultipartContent { new StreamContent(broken) }), HttpCompletionOption.ResponseHeadersRead, Ends));
        Assert.IsType<IOException>(failed.InnerException);

        using var patience = CancellationTokenSource.CreateLinkedTokenSource(Ends);
        patience.CancelAfter(100);                                      // (the server answered long ago; the content takes 200 ms at least)
        using var cancelled = new Slow(octets, int.MaxValue);
        await Assert.ThrowsAsync<TaskCanceledException>(() => client.SendAsync(origin.Post("/echo", new StreamContent(cancelled)), HttpCompletionOption.ResponseHeadersRead, patience.Token));
    }

    /// <summary>
    /// Over HTTP/1.1, where no answer comes before the content's end, a flush before the first octet sends the request's head all the same: a server that is slow to be ready may begin with it, and a program may wait for its server's sign - one
    /// that comes another way - before it says anything.
    /// </summary>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task SendTheHeadWithAFlushBeforeTheFirstOctet(bool ours)
    {
        Platform.RequireLinuxX64();
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var head = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<string> server = Task.Run(async () =>
        {
            using Socket socket = await listener.AcceptSocketAsync(Ends);
            var heard = new StringBuilder();
            byte[] room = new byte[4096];
            while (!heard.ToString().EndsWith("0\r\n\r\n", StringComparison.Ordinal))
            {
                int came = await socket.ReceiveAsync(room, Ends);
                Assert.NotEqual(0, came);
                heard.Append(Encoding.Latin1.GetString(room, 0, came));
                if (heard.ToString().Contains("\r\n\r\n", StringComparison.Ordinal))
                {
                    head.TrySetResult(heard.ToString());
                }
            }

            await socket.SendAsync("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"u8.ToArray(), Ends);
            return heard.ToString();
        }, Ends);

        using HttpClient client = SideBySide.Client(ours ? SideBySideHandler.Workers : SideBySideHandler.DotNet);
        var said = new Spoken();
        Task<HttpResponseMessage> sending = client.PostAsync($"http://127.0.0.1:{((IPEndPoint)listener.LocalEndpoint).Port}/slow", said, Ends);
        string first = await head.Task.WaitAsync(TimeSpan.FromSeconds(10), Ends);
        Assert.StartsWith("POST /slow HTTP/1.1\r\n", first, StringComparison.Ordinal);
        Assert.Contains("\r\nTransfer-Encoding: chunked\r\n", first, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith("\r\n\r\n", first, StringComparison.Ordinal);
        await said.SayAsync("hello"u8.ToArray());
        said.End();
        using HttpResponseMessage response = await sending;
        Assert.Equal("ok", await response.Content.ReadAsStringAsync(Ends));
        Assert.EndsWith("\r\n\r\n5\r\nhello\r\n0\r\n\r\n", await server, StringComparison.Ordinal);
    }

    /// <summary>What ends a request, what waits for room in it then, and over which handler: ours, or .NET's.</summary>
    public static TheoryData<string, string, bool> Endings
    {
        get
        {
            var rows = new TheoryData<string, string, bool>();
            foreach (string end in (string[])["cancelled", "reset", "closed"])
            {
                foreach (string waiting in (string[])["nothing", "nothing, with the content's token", "a large write", "one of many"])
                {
                    rows.Add(end, waiting, true);
                    rows.Add(end, waiting, false);
                }
            }

            return rows;
        }
    }

    /// <summary>
    /// What a write hears whose request ends under it, over HTTP/2: a cancel's exception where the request was cancelled, the server's code where that reset it, an I/O failure's where the connection closed. By a write that comes after it and by one that waits, the server
    /// giving no room for more; and as .NET's handler has it, which gRPC's client goes by. A write with the token that the content was given hears the same, although that token is cancelled at the request's end whatever that was.
    /// </summary>
    /// <param name="end">What ends the request.</param>
    /// <param name="waiting">What waits already: nothing (and whose token the writes after the end have), one large write, or one of many small ones.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Endings))]
    public async Task TellAWriteWhatBecameOfItsRequest(string end, string waiting, bool ours)
    {
        Platform.RequireLinuxX64();
        using var goes = new ManualResetEventSlim();
        using var server = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.AutoGrant = false;
            int stream = peer.ExpectFrame(H2Peer.Headers).Stream;
            Assert.True(goes.Wait(20_000));
            if (end == "reset")
            {
                peer.SendU32(H2Peer.RstStream, stream, H2Peer.InternalError);
            }

            if (end != "closed")
            {
                peer.WaitForClose();
            }
        });
        using HttpClient client = SideBySide.Client(ours ? SideBySideHandler.Workers : SideBySideHandler.DotNet);
        using var stop = new CancellationTokenSource();
        var said = new Spoken();
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{server.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = said };
        Task<HttpResponseMessage> sending = client.SendAsync(request, stop.Token);
        await said.SayAsync([]);
        async Task SayOnAsync()
        {
            while (true)
            {
                await said.SayAsync(new byte[10_000]);
            }
        }

        Task writes = waiting switch { "a large write" => said.SayAsync(new byte[4_000_000]), "one of many" => SayOnAsync(), _ => Task.CompletedTask };
        bool itsToken = waiting.EndsWith("token", StringComparison.Ordinal);
        if (waiting is "a large write" or "one of many")
        {
            await Task.Delay(200, Ends);                                    // (the windows are 65,535 octets, and stay so)
            Assert.False(writes.IsCompleted);
        }

        goes.Set();
        if (end == "cancelled")
        {
            await stop.CancelAsync();
        }

        Exception ended = await Assert.ThrowsAnyAsync<Exception>(() => sending.WaitAsync(TimeSpan.FromSeconds(10), Ends));
        Assert.True(end == "cancelled" ? ended is OperationCanceledException : ended is HttpRequestException, ended.ToString());
        Exception? told = null;
        for (int i = 0; told is null; i++)
        {
            Assert.True(i < 2000, "two thousand times something was said into a request that is over");
            told = await Record.ExceptionAsync(() => writes.WaitAsync(TimeSpan.FromSeconds(10), Ends));
            writes = said.SayAsync([1], itsToken ? said.Given : null);
        }

        Assert.True(end switch
        {
            "cancelled" => told is OperationCanceledException,
            "reset" => told is HttpProtocolException { ErrorCode: H2Peer.InternalError },
            _ => told is IOException and not HttpProtocolException,
        }, told.ToString());
        await Record.ExceptionAsync(() => writes);
        if (ours)
        {
            // A write whose own token is cancelled as well: that is its end where nothing failed, and the failure is where something did.
            var gone = new CancellationToken(canceled: true);
            told = await Assert.ThrowsAnyAsync<Exception>(() => said.SayAsync([1], gone));
            Assert.True(end == "cancelled" ? told is OperationCanceledException { CancellationToken: var its } && its == gone : told is IOException, told.ToString());
        }

        said.End();
        server.AssertNoFailures();
    }

    /// <summary>What a content writes waits a moment for more to go with it (<see cref="UploadBody.Patience"/>), and then the handler's own timer sends it. Where the request ends within that moment, and its content holds on without a word, the timer goes off into a request that
    /// is over. That is nobody's to hear, least of all as an exception on a thread of the pool, which ends the program.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LetsItsTimerFindARequestThatIsOver()
    {
        Platform.RequireLinuxX64();
        using var server = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.WaitForClose();
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        for (int i = 0; i < 10; i++)
        {
            using var stop = new CancellationTokenSource();
            var said = new Spoken();
            using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{server.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = said };
            Task<HttpResponseMessage> sending = client.SendAsync(request, stop.Token);
            await said.SayAsync([1], flushes: false);
            await stop.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending.WaitAsync(TimeSpan.FromSeconds(10), Ends));
            await Task.Delay(3 * UploadBody.Patience, Ends);
            said.End();
            await said.Outcome.WaitAsync(TimeSpan.FromSeconds(10), Ends);
        }

        server.AssertNoFailures();
    }

    /// <summary>A flush with nothing to send hears that its request failed, as a write does: a content that waits for something of its own, and only says from time to time that it is there, has nothing else to hear it by.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HearAFailureByAFlush()
    {
        Platform.RequireLinuxX64();
        using var server = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            peer.SendU32(H2Peer.RstStream, peer.ExpectFrame(H2Peer.Headers).Stream, H2Peer.InternalError);
            peer.WaitForClose();
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        var said = new Spoken();
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{server.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = said };
        await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
        for (int i = 0; ; i++)
        {
            Assert.True(i < 2000, "two thousand flushes into a request that failed, and none of them was told");
            try
            {
                await said.SayAsync([]);
                await Task.Delay(1, Ends);
            }
            catch (IOException told)
            {
                Assert.Equal(H2Peer.InternalError, Assert.IsType<HttpProtocolException>(told).ErrorCode);
                break;
            }
        }

        said.End();
        server.AssertNoFailures();
    }

    /// <summary>
    /// Whoever flushes does not wait for the server to take what was flushed: what cannot leave yet stays, and goes with what is written after it. So a content of 20,000 octets that flushes each of them is through before its server gives room for the first one, and then
    /// they come in a few frames, each in its place. (Until 2026-12-26 every flush handed over a piece of its own, of which there are four, and the fifth octet waited until the first one had left.)
    /// </summary>
    /// <param name="awaited">The content awaits each write and each flush; else it does both as older ones do, without.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task FlushWithoutWaitingForRoom(bool awaited)
    {
        Platform.RequireLinuxX64();
        using var said = new ManualResetEventSlim();
        byte[] came = [];
        int frames = 0;
        using var server = new RawH2Origin((peer, _) =>
        {
            int stream = SecondWithoutRoom(peer);
            Assert.True(said.Wait(20_000), "the content waits for room");
            peer.SendU32(H2Peer.WindowUpdate, stream, 1 << 20);
            using var all = new MemoryStream();
            for (bool ends = false; !ends; frames++)
            {
                H2Frame frame = peer.ExpectFrame(H2Peer.Data);
                all.Write(frame.Payload);
                ends = (frame.Flags & H2Peer.EndStream) != 0;
            }

            came = all.ToArray();
            peer.Respond(stream, 200, []);
            peer.WaitForClose();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 })) { DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };
        string address = $"http://127.0.0.1:{server.Port}/";
        (await client.GetAsync(address, Ends)).Dispose();
        byte[] octets = new byte[20_000];
        new Random(1226).NextBytes(octets);
        (await client.PostAsync(address, new Flushing(octets, awaited, said), Ends)).Dispose();
        Assert.Equal(octets, came);
        Assert.InRange(frames, 1, 8);
        server.AssertNoFailures();
    }

    /// <summary>What a flush left, for nothing could leave, goes as soon as something does, though the content says nothing more: it waits for its server, which waits for everything that was flushed.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendWhatAFlushLeftAsSoonAsThereIsRoom()
    {
        Platform.RequireLinuxX64();
        using var said = new ManualResetEventSlim();
        byte[] came = [];
        using var server = new RawH2Origin((peer, _) =>
        {
            int stream = SecondWithoutRoom(peer);
            Assert.True(said.Wait(20_000), "the content waits for room");
            Assert.True(peer.NoDataFor(10 * UploadBody.Patience));          // (by now the handler's timer has gone off, and found no room either: it is not what sends the rest below)
            peer.SendU32(H2Peer.WindowUpdate, stream, 1 << 20);
            using var all = new MemoryStream();
            while (all.Length < 100)
            {
                all.Write(peer.ExpectFrame(H2Peer.Data).Payload);
            }

            came = all.ToArray();
            peer.Respond(stream, 200, []);
            peer.WaitForClose();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 })) { DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };
        string address = $"http://127.0.0.1:{server.Port}/";
        (await client.GetAsync(address, Ends)).Dispose();
        var content = new Spoken();
        Task<HttpResponseMessage> sending = client.PostAsync(address, content, Ends);
        byte[] octets = [.. Enumerable.Range(0, 100).Select(i => (byte)i)];
        foreach (byte octet in octets)
        {
            await content.SayAsync([octet]).WaitAsync(TimeSpan.FromSeconds(10), Ends);
        }

        said.Set();
        (await sending).Dispose();
        content.End();
        Assert.Equal(octets, came);
        server.AssertNoFailures();
    }

    /// <summary>
    /// What a content did not flush waits for more to go with it, though the pieces before it come back: only what was flushed, and had to stay, goes with one of those. (Whoever writes much without a flush would have it leave in as many small pieces as the worker has
    /// turns.) Three octets leave in pieces of their own here, a fourth one stays and has its piece filled up behind it, and the seven after that are nobody's to send while the four come back. The content is through when its method comes back, so the handler's timer
    /// does not run beside it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task KeepWhatNobodyFlushed()
    {
        Platform.RequireLinuxX64();
        const int must = 3 + UploadBody.PieceSize, rest = 7;
        using var said = new ManualResetEventSlim();
        using var heard = new ManualResetEventSlim();
        int came = 0;
        bool early = true;
        using var server = new RawH2Origin((peer, _) =>
        {
            int stream = SecondWithoutRoom(peer);
            Assert.True(said.Wait(20_000), "the content waits for room");
            peer.SendU32(H2Peer.WindowUpdate, stream, 1 << 30);
            peer.SendU32(H2Peer.WindowUpdate, 0, 1 << 30);
            while (came < must)
            {
                came += peer.ExpectFrame(H2Peer.Data).Payload.Length;
            }

            early = came != must || !peer.NoDataFor(10 * UploadBody.Patience);
            heard.Set();
            for (bool ends = false; !ends;)
            {
                H2Frame frame = peer.ExpectFrame(H2Peer.Data);
                came += frame.Payload.Length;
                ends = (frame.Flags & H2Peer.EndStream) != 0;
            }

            peer.Respond(stream, 200, []);
            peer.WaitForClose();
        });
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 })) { DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact };
        string address = $"http://127.0.0.1:{server.Port}/";
        (await client.GetAsync(address, Ends)).Dispose();
        var content = new Blocking(stream =>
        {
            for (int i = 0; i < 4; i++)
            {
                stream.WriteByte(1);
                stream.Flush();
            }

            stream.Write(new byte[UploadBody.PieceSize - 1]);
            said.Set();
            stream.Write(new byte[rest]);                                   // (it waits for the first of the four to come back)
            Assert.True(heard.Wait(20_000), "the server never had all that was sent");
        });
        (await Task.Run(() => client.PostAsync(address, content, Ends), Ends)).Dispose();
        Assert.False(early, "what nobody flushed came");
        Assert.Equal(must + rest, came);
        server.AssertNoFailures();
    }

    /// <summary>A content that writes on its caller's thread, and is through when that comes back.</summary>
    /// <param name="writes">What it does with the request's stream.</param>
    private sealed class Blocking(Action<Stream> writes) : HttpContent
    {
        /// <summary>Writes.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>A task that is through.</returns>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            writes(stream);
            return Task.CompletedTask;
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

    /// <summary>Answers a connection's first request, and hears the second one's head: by then the client knows that its server gives a new stream no room at all.</summary>
    /// <param name="peer">The connection.</param>
    /// <returns>The second request's stream.</returns>
    private static int SecondWithoutRoom(H2Peer peer)
    {
        peer.Handshake((4, 0));                                             // SETTINGS_INITIAL_WINDOW_SIZE
        peer.Respond(peer.Next().Stream, 200, []);
        peer.AutoGrant = false;
        return peer.ExpectFrame(H2Peer.Headers).Stream;
    }

    /// <summary>A content that flushes behind each octet it writes, and before the first one.</summary>
    /// <param name="octets">Them.</param>
    /// <param name="awaited">It awaits each write and flush.</param>
    /// <param name="said">Set once the last one was flushed.</param>
    private sealed class Flushing(byte[] octets, bool awaited, ManualResetEventSlim said) : HttpContent
    {
        /// <summary>Writes and flushes.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <returns>When it is through.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.FlushAsync(Ends);
            for (int i = 0; i < octets.Length; i++)
            {
                if (awaited)
                {
                    await stream.WriteAsync(octets.AsMemory(i, 1), Ends);
                    await stream.FlushAsync(Ends);
                }
                else
                {
                    stream.Write(octets, i, 1);
                    stream.Flush();
                }
            }

            said.Set();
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

    /// <summary>Reads some octets of an answer.</summary>
    /// <param name="answer">The answer's stream.</param>
    /// <param name="count">How many.</param>
    /// <returns>They, as a text.</returns>
    private static async Task<string> HearAsync(Stream answer, int count)
    {
        byte[] octets = new byte[count];
        await answer.ReadExactlyAsync(octets, Ends);
        return Encoding.ASCII.GetString(octets);
    }

    /// <summary>Says something into a request that is over until it is told so: at once, or as soon as the handler knows. By ours with the exception of a cancel, answered or given up as the request is; whoever writes on beside an answer, gRPC's client for one, takes that
    /// for the request's end. (.NET's handler has that one, a disposed stream's or an I/O failure's, as it happens.)</summary>
    /// <param name="said">The request's content.</param>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>When it was told.</returns>
    private static async Task AssertNobodyListensAsync(Spoken said, bool ours)
    {
        for (int i = 0; ; i++)
        {
            Assert.True(i < 2000, "two thousand times something was said into a request that is over");
            try
            {
                await said.SayAsync(new byte[1000]);
                await Task.Delay(1, Ends);
            }
            catch (Exception e) when (e is IOException or OperationCanceledException or ObjectDisposedException)
            {
                Assert.True(!ours || e is OperationCanceledException { CancellationToken.CanBeCanceled: true }, e.ToString());
                break;
            }
        }

        said.End();
    }

    /// <summary>A stream that is read 5,000 octets at a time, one piece every 10 ms: what is made of it is on its way for long after a server answered.</summary>
    /// <param name="octets">Its octets.</param>
    /// <param name="breaks">Where it breaks.</param>
    private sealed class Slow(byte[] octets, int breaks) : MemoryStream(octets)
    {
        /// <summary>Whoever read it was told its end.</summary>
        public bool WasReadToItsEnd { get; private set; }

        /// <summary>Without a length, or a content would tell it.</summary>
        public override bool CanSeek => false;

        /// <summary>Reads the next piece.</summary>
        /// <param name="buffer">Where it goes.</param>
        /// <param name="cancellationToken">Ends the wait.</param>
        /// <returns>Its octets.</returns>
        /// <exception cref="IOException">It broke.</exception>
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(10, cancellationToken);
            if (Position >= breaks)
            {
                throw new IOException("the file is gone");
            }

            int read = base.Read(buffer.Span[..Math.Min(buffer.Length, 5000)]);
            WasReadToItsEnd |= read == 0;
            return read;
        }

        /// <summary>Copies it piece by piece, for a MemoryStream copies itself in one.</summary>
        /// <param name="destination">Where it goes.</param>
        /// <param name="bufferSize">Unused.</param>
        /// <param name="cancellationToken">Ends the copy.</param>
        /// <returns>When its end was read.</returns>
        /// <exception cref="IOException">It broke.</exception>
        public override async Task CopyToAsync(Stream destination, int bufferSize, CancellationToken cancellationToken)
        {
            byte[] piece = new byte[5000];
            int read;
            while ((read = await ReadAsync(piece, cancellationToken)) > 0)
            {
                await destination.WriteAsync(piece.AsMemory(0, read), cancellationToken);
                await destination.FlushAsync(cancellationToken);
            }
        }
    }

    /// <summary>A content that a test says as it goes: it flushes, so that the server hears of the request, and then stays open until the test ends it.</summary>
    /// <param name="listens">Whether it ends by the token that it was given, too.</param>
    private sealed class Spoken(bool listens = false) : HttpContent
    {
        /// <summary>The request's stream, once the handler gave it.</summary>
        private readonly TaskCompletionSource<Stream> began = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The test's last word.</summary>
        private readonly TaskCompletionSource over = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completed as the content's writing ended, without its failure if it had one.</summary>
        private readonly TaskCompletionSource outcome = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>The token that the handler gave the content with its stream.</summary>
        public CancellationToken Given { get; private set; }

        /// <summary>Completed once the content was written to its end, or failed.</summary>
        public Task Outcome => outcome.Task;

        /// <summary>Writes octets into the request, and sends them on.</summary>
        /// <param name="octets">They.</param>
        /// <param name="token">The write's token: <see cref="Given"/>, as contents do that copy a stream, or one of its own; the test's where there is none.</param>
        /// <param name="flushes">Whether it sends them on, or leaves that to the handler.</param>
        /// <returns>When the handler took them.</returns>
        public async Task SayAsync(byte[] octets, CancellationToken? token = null, bool flushes = true)
        {
            Stream stream = await began.Task.WaitAsync(TimeSpan.FromSeconds(10), Ends);
            await stream.WriteAsync(octets, token ?? Ends);
            if (flushes)
            {
                await stream.FlushAsync(Ends);
            }
        }

        /// <summary>Everything was said.</summary>
        public void End() => over.TrySetResult();

        /// <summary>The content breaks.</summary>
        /// <param name="failure">By this.</param>
        public void Fail(Exception failure) => over.TrySetException(failure);

        /// <summary>Never called: a handler has a token to give.</summary>
        /// <param name="stream">Unused.</param>
        /// <param name="context">Unused.</param>
        /// <returns>Never.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => throw new NotSupportedException("without a token");

        /// <summary>Hands the request's stream to the test, and waits for its last word.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <param name="cancellationToken">Ends the wait, of a content that listens.</param>
        /// <returns>When the test ended it.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            try
            {
                Given = cancellationToken;
                await stream.FlushAsync(Ends);
                began.TrySetResult(stream);
                await over.Task.WaitAsync(listens ? cancellationToken : CancellationToken.None);
            }
            finally
            {
                outcome.TrySetResult();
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

    /// <summary>A content that lets the server hear of its request and then waits for something that never comes, with the token it was given.</summary>
    private sealed class Waiting : HttpContent
    {
        /// <summary>Completed once the token was cancelled.</summary>
        private readonly TaskCompletionSource told = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Completed once the content heard that it waits for nothing.</summary>
        public Task Told => told.Task;

        /// <summary>Waits.</summary>
        /// <param name="stream">The handler's stream.</param>
        /// <param name="context">Unused.</param>
        /// <param name="cancellationToken">What it hears by.</param>
        /// <returns>The wait.</returns>
        /// <exception cref="OperationCanceledException">It heard.</exception>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            await stream.FlushAsync(cancellationToken);
            try
            {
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
    /// A server that answers before it has read: POST /echo says "welcome", gives back what it reads as it comes, and says "bye" at the content's end; /enough says "enough" and ends, whatever still comes; /wait says "welcome", and nothing more until the
    /// request is given up. Kestrel over HTTP/2, in the clear, and over HTTP/3 where .NET finds a libmsquic; else the scripted one.
    /// </summary>
    private sealed class Origin : IAsyncDisposable
    {
        /// <summary>The version it speaks.</summary>
        private readonly int version;

        /// <summary>Kestrel, or null.</summary>
        private WebApplication? app;

        /// <summary>The scripted server, or null.</summary>
        private RawH3Origin? scripted;

        /// <summary>HTTP/3's certificates; null in the clear.</summary>
        private readonly TlsTestPki? pki;

        /// <summary>Its port.</summary>
        private int port;

        /// <summary>The connections that requests came over.</summary>
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> connections = new();

        /// <summary>The scripted server's conversations.</summary>
        private readonly System.Collections.Concurrent.ConcurrentBag<Task> conversations = [];

        /// <summary>Ends them: one whose request was reset waits for more of it for good, and none may look at a connection that is gone.</summary>
        private readonly CancellationTokenSource over = CancellationTokenSource.CreateLinkedTokenSource(Ends);

        /// <summary>Completed by /wait once its request was given up.</summary>
        private readonly TaskCompletionSource givenUp = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Takes a version.</summary>
        /// <param name="version">It.</param>
        private Origin(int version)
        {
            this.version = version;
            pki = version == 30 ? new TlsTestPki() : null;
        }

        /// <summary>Completed once the server heard that a request it waits with was given up.</summary>
        public Task GivenUp => givenUp.Task;

        /// <summary>How many connections requests came over.</summary>
        public int Connections => scripted?.Peers().Count ?? connections.Count;

        /// <summary>Starts it.</summary>
        /// <param name="version">20 or 30.</param>
        /// <param name="ours">Our handler is its guest, which any server will do for; .NET's over HTTP/3 needs libmsquic for itself, and is skipped without.</param>
        /// <returns>The server, listening.</returns>
        public static async Task<Origin> StartAsync(int version, bool ours)
        {
            Platform.RequireLinuxX64();
            bool quic = OperatingSystem.IsLinux() && QuicListener.IsSupported;
            Assert.SkipUnless(version == 20 || ours || quic, ".NET finds no libmsquic here, which its handler needs for HTTP/3: tests/interop/run.sh runs this where there is one");
            var origin = new Origin(version);
            if (version == 30 && !quic)
            {
                origin.scripted = new RawH3Origin((peer, request) => origin.conversations.Add(Task.Run(() => origin.ConverseAsync(peer.Number, request.Stream, request.Path), Ends)), settings: RawH3Origin.NoSettings, early: true,
                    credential: HttpClientHttp3Tests.CredentialOf(origin.pki!));
                origin.port = origin.scripted.Port;
                return origin;
            }

            origin.port = OriginPorts.Free();
            WebApplicationBuilder builder = WebApplication.CreateBuilder();
            builder.Logging.ClearProviders();
            builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(origin.port, listen =>
            {
                listen.Protocols = version == 30 ? HttpProtocols.Http3 : HttpProtocols.Http2;
                if (version == 30)
                {
                    listen.UseHttps(origin.pki!.Server);
                }
            }));
            origin.app = builder.Build();
            origin.app.MapPost("/{what}", origin.AnswerAsync);
            await origin.app.StartAsync(Ends);
            return origin;
        }

        /// <summary>A client over one of the handlers.</summary>
        /// <param name="ours">Ours, or .NET's.</param>
        /// <returns>The client, for the caller to dispose.</returns>
        public HttpClient Client(bool ours) => SideBySide.Client(ours ? SideBySideHandler.Workers : SideBySideHandler.DotNet, root: pki?.Root);

        /// <summary>One of the handlers alone.</summary>
        /// <param name="ours">Ours, or .NET's.</param>
        /// <returns>The handler, for the caller to dispose.</returns>
        public HttpMessageHandler Handler(bool ours) => SideBySide.Handler(ours ? SideBySideHandler.Workers : SideBySideHandler.DotNet, root: pki?.Root);

        /// <summary>A request to it, in its version alone.</summary>
        /// <param name="path">What it is to do.</param>
        /// <param name="content">The content.</param>
        /// <returns>The request.</returns>
        public HttpRequestMessage Post(string path, HttpContent content) => new(HttpMethod.Post, $"{(version == 30 ? "https" : "http")}://localhost:{port}{path}")
        {
            Version = new Version(version / 10, 0),
            VersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Content = content,
        };

        /// <summary>Kestrel's answer.</summary>
        /// <param name="context">The request.</param>
        /// <param name="what">Its path.</param>
        /// <returns>The work.</returns>
        private async Task AnswerAsync(HttpContext context, string what)
        {
            connections[context.Connection.Id] = true;
            await context.Response.Body.WriteAsync(what == "enough" ? "enough"u8.ToArray() : "welcome"u8.ToArray());
            await context.Response.Body.FlushAsync();
            if (what == "wait")
            {
                context.RequestAborted.Register(() => givenUp.TrySetResult());
                await givenUp.Task;
            }
            else if (what == "echo")
            {
                byte[] room = new byte[65536];
                int read;
                while ((read = await context.Request.Body.ReadAsync(room)) > 0)
                {
                    await context.Response.Body.WriteAsync(room.AsMemory(0, read));
                    await context.Response.Body.FlushAsync();
                }

                await context.Response.Body.WriteAsync("bye"u8.ToArray());
            }
        }

        /// <summary>The scripted server's answer: it looks every millisecond at what came.</summary>
        /// <param name="peer">The connection's number.</param>
        /// <param name="stream">The request's stream.</param>
        /// <param name="path">Its path.</param>
        /// <returns>The work.</returns>
        private async Task ConverseAsync(int peer, ulong stream, string path)
        {
            void Write(ReadOnlySpan<byte> said, bool end, bool head = false)
            {
                byte[] octets = said.ToArray();
                scripted!.Do(p => p.Write(stream, [.. head ? p.Head(stream, (":status", "200")) : [], .. H3Peer.Data(octets)], end), peer);
            }

            Write(path == "/enough" ? "enough"u8 : "welcome"u8, path == "/enough", head: true);
            if (path == "/wait")
            {
                while (scripted!.CancelCodes().Count == 0)
                {
                    await Task.Delay(1, over.Token);
                }

                givenUp.TrySetResult();
            }
            else if (path == "/echo")
            {
                H3Peer connection = scripted!.Peers()[peer - 1];
                for (int back = 0; ;)
                {
                    bool ended = connection.Ended(stream);                  // (asked first: what came before it is read then)
                    byte[] came = connection.Request(stream).Body;
                    if (came.Length > back)
                    {
                        Write(came.AsSpan(back), end: false);
                        back = came.Length;
                    }
                    else if (ended)
                    {
                        break;
                    }

                    await Task.Delay(1, over.Token);
                }

                Write("bye"u8, end: true);
            }
        }

        /// <summary>Stops it.</summary>
        /// <returns>The work.</returns>
        public async ValueTask DisposeAsync()
        {
            givenUp.TrySetResult();
            await over.CancelAsync();
            await Task.WhenAll(conversations).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);     // (what one of them met, its test has seen from the other side)
            over.Dispose();
            scripted?.Dispose();
            if (app is not null)
            {
                await app.StopAsync();
                await app.DisposeAsync();
            }

            pki?.Dispose();
        }
    }
}
