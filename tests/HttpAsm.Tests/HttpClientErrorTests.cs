using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using HttpAsm.Net.Http;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What a program hears when a request fails, and what it does not hear about one it gave up: held to .NET's handler, case by case (<see cref="SideBySide"/>), since programs decide by
/// <see cref="HttpRequestException.HttpRequestError"/> whether to try again. Until 2026-12-24 ours was <see cref="HttpRequestError.Unknown"/> in all of these.
/// </summary>
public sealed class HttpClientErrorTests
{
    /// <summary>An answer that breaks off or does not read is the same kind of failure over the three handlers, whoever reads its content.</summary>
    /// <param name="answer">What the server sends before it closes.</param>
    /// <param name="error">The kind.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Le", nameof(HttpRequestError.ResponseEnded))]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", nameof(HttpRequestError.ResponseEnded))]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel", nameof(HttpRequestError.ResponseEnded))]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nno size\r\n", nameof(HttpRequestError.InvalidResponse))]
    [InlineData("HTTP/1.1 20x OK\r\nContent-Length: 0\r\n\r\n", nameof(HttpRequestError.InvalidResponse))]
    [InlineData("HTTP/1.1 200 OK\r\nContent Length: 0\r\n\r\n", nameof(HttpRequestError.InvalidResponse))]
    [InlineData("SSH-2.0-OpenSSH_9.9\r\n\r\n", nameof(HttpRequestError.InvalidResponse))]
    public async Task TellsWhatWasWrongWithAnAnswer(string answer, string error)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Raw(answer, close: true), SideBySide.Get("/"));
        Assert.Equal($"HttpRequestException: {error}", run.Program);
    }

    /// <summary>What was wrong with an answer that broke a rule stands in the exception's message, in words beside the library's number. (Until 2026-12-25 it was the number alone, which httpasm.h explains and nothing that a program's
    /// owner has at hand.)</summary>
    /// <param name="answer">What the server sends before it closes.</param>
    /// <param name="why">The words.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("HTTP/1.1 200 OK\nContent-Length: 0\n\n", "a line of the head ended with LF alone (HTTPASM_ERROR 1)")]
    [InlineData("HTTP/1.1 200 OK\r\n: x\r\n\r\n", "a field's name is empty, or has an octet that none may have (HTTPASM_ERROR 10)")]
    [InlineData("HTTP/1.1 200 OK\r\nX-Own : x\r\n\r\n", "there is whitespace before a field's colon (HTTPASM_ERROR 11)")]
    [InlineData("HTTP/1.1 200 OK\r\nX-Own: a\u0001b\r\n\r\n", "a field's value has a control character (HTTPASM_ERROR 12)")]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n", "Content-Length is no number, was given twice with two values, or is not what came (HTTPASM_ERROR 18)")]
    [InlineData("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", "there is a Transfer-Encoding in HTTP/1.0 (HTTPASM_ERROR 20)")]
    [InlineData("SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n\r\n", "the answer does not begin with HTTP/1.x (HTTPASM_ERROR 7)")]
    [InlineData("HTTP/1.1 20x OK\r\nContent-Length: 0\r\n\r\n", "there is no valid status line, or its status is not from 100 to 599 (HTTPASM_ERROR 25)")]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nno size\r\n", "the content's chunks are malformed (HTTPASM_ERROR 26)")]
    public async Task SaysWhichRuleAnAnswerBroke(string answer, string why)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            using var origin = new ScriptedUpstream(_ => UpstreamReply.Raw(answer, close: true));
            using HttpClient client = SideBySide.Client(which);
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"http://127.0.0.1:{origin.Port}/", TestContext.Current.CancellationToken));
            Assert.True(failure.ToString().Contains($"an HTTP rule was broken: {why}", StringComparison.Ordinal), $"{which}: {failure}");
        }
    }

    /// <summary>A server that takes a new connection and closes it without a word: .NET's handler asks it three times more, ours not again - a connection that carried nothing before says by its close what
    /// the server thinks of the request, where one that stood idle may have been closed for its age, and there both ask again (RFC 9112 9.3.1). The failure is the same.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AsksOnceWhereANewConnectionIsClosed()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            SideBySideRun run = await SideBySide.RunAsync(which, () => _ => UpstreamReply.Hangup, SideBySide.Get("/"));
            Assert.Equal("HttpRequestException: ResponseEnded", run.Program);
            Assert.Equal(which == SideBySideHandler.DotNet ? 4 : 1, run.Requests.Count);
        }
    }

    /// <summary>
    /// An answer whose head says that it is larger than any array fails at once, with nothing of it read, over each of the three handlers. Whoever buffers it says so: HttpClient for the two that hand a content over as it comes, and for the blocking engine its
    /// library, which reads an answer whole before anybody sees it. (Until 2026-12-25 that one had no bound: it read on, into native memory, for as long as the server sent.)
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task RefusesAnAnswerThatNoArrayHolds()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using var origin = new RawUpstream((socket, _) =>
            {
                while (RawUpstream.TryReadHead(socket, out string _head, out List<byte> _rest))
                {
                    socket.Send("HTTP/1.1 200 OK\r\nContent-Length: 2147483648\r\n\r\nits beginning"u8.ToArray());
                }
            });
            using HttpClient client = SideBySide.Client(which);
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetAsync($"http://127.0.0.1:{origin.Port}/", TestContext.Current.CancellationToken));
            Assert.Equal((which, HttpRequestError.ConfigurationLimitExceeded), (which, failure.HttpRequestError));
        }
    }

    /// <summary>
    /// A server closes connections that idled for too long by its own clock, and says nothing: Apache after five seconds, as it is installed. The pool holds several then whose ends nobody has met, and a
    /// request passes over them all - one that may not be repeated too, for nothing of it was sent over any. (Until 2026-12-25 the blocking engine failed a POST at the first such connection, and a GET at
    /// the second.)
    /// </summary>
    /// <param name="reset">The server resets them, else it closes them.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PassesOverConnectionsThatTheServerClosed(bool reset)
    {
        Platform.RequireLinuxX64();
        const int idle = 4;
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using var over = new ManualResetEventSlim();
            using RawUpstream origin = IdleAtOnce(idle, (socket, _) =>
            {
                over.Wait(10_000);
                socket.LingerState = new LingerOption(reset, 0);
            });
            using HttpClient client = SideBySide.Client(which);
            Uri uri = await FillAsync(client, origin, idle);
            over.Set();
            await Task.Delay(300, TestContext.Current.CancellationToken);       // (every end has arrived)
            using HttpResponseMessage ordered = await client.PostAsync(uri, new StringContent("an order"), TestContext.Current.CancellationToken);
            Assert.Equal((which, "connection 5"), (which, await ordered.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)));
            Assert.Equal((which, "connection 5"), (which, await client.GetStringAsync(uri, TestContext.Current.CancellationToken)));
        }
    }

    /// <summary>
    /// The same server a moment earlier: it closes each of them as the next request comes over it. That request may have been acted on, so one that may be repeated goes again, and finds a connection that
    /// lives; an order is not placed twice. The blocking engine goes over a new connection at once; .NET's handler and the workers try what idles first.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task AsksAgainWhereAnIdleConnectionClosesUnderTheRequest()
    {
        Platform.RequireLinuxX64();
        const int idle = 2;
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            foreach (bool order in new[] { false, true })
            {
                var heard = new ConcurrentQueue<string>();
                using RawUpstream origin = IdleAtOnce(idle, (socket, connection) =>
                {
                    if (RawUpstream.TryReadHead(socket, out string head, out List<byte> rest))
                    {
                        heard.Enqueue(head[..head.IndexOf(' ', StringComparison.Ordinal)]);
                        RawUpstream.Drain(socket, rest, RawUpstream.ContentLength(head));   // (octets nobody read would make a reset of the close)
                    }
                });
                using HttpClient client = SideBySide.Client(which);
                Uri uri = await FillAsync(client, origin, idle);
                if (order)
                {
                    var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.PostAsync(uri, new StringContent("an order"), TestContext.Current.CancellationToken));
                    Assert.Equal((which, HttpRequestError.ResponseEnded, "POST"), (which, failure.HttpRequestError, string.Join(" ", heard)));
                }
                else
                {
                    Assert.Equal((which, "connection 3"), (which, await client.GetStringAsync(uri, TestContext.Current.CancellationToken)));
                    Assert.Equal((which, which == SideBySideHandler.Blocking ? 1 : idle), (which, heard.Count));
                }
            }
        }
    }

    /// <summary>A server for <see cref="FillAsync"/>: its first connections each answer one request, all of them once every one has its own, and are then the test's to end; later ones answer whatever comes. Every
    /// answer names its connection.</summary>
    /// <param name="idle">How many first ones.</param>
    /// <param name="then">What becomes of each behind its answer: the socket, which closes as this returns, and its number.</param>
    /// <returns>The server.</returns>
    private static RawUpstream IdleAtOnce(int idle, Action<Socket, int> then)
    {
        var together = new Barrier(idle);
        return new RawUpstream((socket, connection) =>
        {
            while (RawUpstream.TryReadHead(socket, out string head, out List<byte> rest))
            {
                RawUpstream.Drain(socket, rest, RawUpstream.ContentLength(head));
                if (connection <= idle)
                {
                    together.SignalAndWait(10_000);
                }

                string body = $"connection {connection}";
                socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
                if (connection <= idle)
                {
                    then(socket, connection);
                    return;
                }
            }
        });
    }

    /// <summary>Has a client's pool hold the first connections of an <see cref="IdleAtOnce"/> server, all idle.</summary>
    /// <param name="client">The client.</param>
    /// <param name="origin">The server.</param>
    /// <param name="idle">How many.</param>
    /// <returns>The server's address.</returns>
    private static async Task<Uri> FillAsync(HttpClient client, RawUpstream origin, int idle)
    {
        var uri = new Uri($"http://127.0.0.1:{origin.Port}/");
        await Task.WhenAll(Enumerable.Range(0, idle).Select(_ => client.GetStringAsync(uri, TestContext.Current.CancellationToken)));
        Assert.Equal(idle, origin.Connections);
        return uri;
    }

    /// <summary>
    /// What a content throws while it writes itself, a program that knows its content catches around its request: it comes out as under .NET's handler, whether the content had written something before or not. An I/O
    /// failure, and a content that is in no state to be read, stand inside an HttpRequestException; anything else comes as it was thrown, a cancellation of the content's own too. (Until 2026-12-25 the workers' engine
    /// put all of them into one.)
    /// </summary>
    /// <param name="type">What the content throws.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(typeof(IOException))]
    [InlineData(typeof(InvalidOperationException))]
    [InlineData(typeof(ObjectDisposedException))]
    [InlineData(typeof(HttpRequestException))]
    [InlineData(typeof(InvalidDataException))]
    [InlineData(typeof(ArgumentException))]
    [InlineData(typeof(TimeoutException))]
    [InlineData(typeof(OperationCanceledException))]
    public async Task TellsWhatAContentThrew(Type type)
    {
        Platform.RequireLinuxX64();
        foreach (int before in new[] { 0, 10, 300_000 })
        {
            var told = new List<string>();
            foreach (SideBySideHandler which in SideBySide.Every)
            {
                using RawUpstream server = new((socket, _) =>
                {
                    if (RawUpstream.TryReadHead(socket, out string _, out List<byte> _))
                    {
                        RawUpstream.WaitForClose(socket);                       // (a request that fails has no answer)
                    }
                });
                using HttpClient client = SideBySide.Client(which);
                Exception? failure = await Record.ExceptionAsync(() => client.PostAsync($"http://127.0.0.1:{server.Port}/", new Throwing(type, before), TestContext.Current.CancellationToken));
                told.Add(failure is null ? "nothing" : $"{SideBySide.Describe(failure)}, inside {failure.InnerException?.GetType().Name ?? "nothing"}");
            }

            Assert.Equal((before, told[0], told[0]), (before, told[1], told[2]));
        }
    }

    /// <summary>A content that writes some octets and then throws.</summary>
    /// <param name="type">What: an exception with a constructor that takes a text.</param>
    /// <param name="before">How many octets come before it.</param>
    private sealed class Throwing(Type type, int before) : HttpContent
    {
        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            if (before > 0)
            {
                await stream.WriteAsync(new byte[before], TestContext.Current.CancellationToken);
            }

            throw (Exception)Activator.CreateInstance(type, "the content's own words")!;
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A server that says of a request each time that it did not process it (HTTP/2's REFUSED_STREAM, or a GOAWAY that takes no stream) is asked three times more, by .NET's handler and by
    /// ours; then the request fails, with the same kind. The code inside is REFUSED_STREAM's in ours whichever way the server said it, for that is what a program needs to know: nothing was done, and it may ask again. .NET's has the last
    /// GOAWAY's there, which says why the server closed its connection, NO_ERROR as a rule.</summary>
    /// <param name="goAway">The server answers with GOAWAY rather than with RST_STREAM.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GivesUpOnAServerThatProcessesNothing(bool goAway)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })     // (the blocking engine speaks HTTP/1.1 alone)
        {
            int asked = 0;
            using var origin = new RawH2Origin((peer, _) =>
            {
                peer.Handshake();
                while (peer.ReadRequest() is { } request)
                {
                    Interlocked.Increment(ref asked);
                    if (goAway)
                    {
                        peer.SendGoAway(0, H2Peer.NoError);
                        peer.WaitForClose();
                        return;
                    }

                    peer.SendU32(H2Peer.RstStream, request.Stream, H2Peer.RefusedStream);
                }
            });
            using HttpClient client = SideBySide.Client(which);
            using var request = new HttpRequestMessage(HttpMethod.Get, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, TestContext.Current.CancellationToken));
            long code = goAway && which == SideBySideHandler.DotNet ? H2Peer.NoError : H2Peer.RefusedStream;
            Assert.True(failure is { HttpRequestError: HttpRequestError.HttpProtocolError, InnerException: HttpProtocolException told } && told.ErrorCode == code, $"{which}: {failure}");
            Assert.True(Volatile.Read(ref asked) == 4, $"{which} asked {asked} times");
        }
    }

    /// <summary>
    /// How old a request is says nothing against another connection for it, where no server processed it: .NET's handler counts how often it went, not how long it waited, and so does ours. (Until 2026-12-25 ours failed such a request once five seconds
    /// had passed since it was sent.)
    /// </summary>
    /// <remarks>What happens to it after six seconds, each way at a server of its own, all of them at once. "waits": it waited for a stream, its server allowing one at a time, and the connection ends with a GOAWAY, as nginx's do after a thousand requests. "passed over": it was a stream itself, behind the
    /// last one that the GOAWAY says was taken. "refused": its stream hears REFUSED_STREAM. "closed": over HTTP/1.1 it waited for the one connection it may have, and the server closes that as the request comes over it.</remarks>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendsAgainWhatNobodyProcessedHoweverOldItIs()
    {
        Platform.RequireLinuxX64();
        string[] hows = ["waits", "passed over", "refused", "closed"];
        SideBySideHandler[] handlers = [SideBySideHandler.DotNet, SideBySideHandler.Workers];                    // (the blocking engine speaks HTTP/1.1 alone, and looks at its own)
        string[] told = await Task.WhenAll(hows.SelectMany(how => handlers.Select(which => Task.Run(() => AskAsync(how, which)))));
        Assert.Equal(hows.SelectMany(how => handlers.Select(which => $"{how}, {which}: /held over 1, /late over {(how == "refused" ? 1 : 2)}")), told);
    }

    /// <summary>One way of <see cref="SendsAgainWhatNobodyProcessedHoweverOldItIs"/>, with one handler.</summary>
    /// <param name="how">What happens to the request.</param>
    /// <param name="which">The handler.</param>
    /// <returns>What came of the request that was under way, and of the one that is asked again.</returns>
    private static async Task<string> AskAsync(string how, SideBySideHandler which)
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        var arrived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using RawH2Origin? streams = how == "closed" ? null : new RawH2Origin((peer, number) => ServeStreams(peer, number, arrived));
        using RawUpstream? lines = how == "closed" ? new RawUpstream((socket, number) => ServeLines(socket, number, arrived)) : null;
        using HttpClient client = SideBySide.Client(which, settings => settings.MaxConnectionsPerServer = how == "closed" ? 1 : int.MaxValue);
        client.BaseAddress = new Uri($"http://127.0.0.1:{streams?.Port ?? lines!.Port}");
        client.DefaultRequestVersion = how == "closed" ? HttpVersion.Version11 : HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        Assert.Equal("/first over 1", await client.GetStringAsync("/first", ct));
        Task<string> held = client.GetStringAsync("/held", ct);
        await arrived.Task.WaitAsync(TimeSpan.FromSeconds(10), ct);
        string late;
        try
        {
            late = await client.GetStringAsync("/late", ct);
        }
        catch (HttpRequestException e)
        {
            late = e.Message;
        }

        return $"{how}, {which}: {await held}, {late}";

        void ServeStreams(H2Peer peer, int number, TaskCompletionSource arrived)
        {
            peer.Handshake(how == "waits" ? [(3, 1)] : []);                 // SETTINGS_MAX_CONCURRENT_STREAMS
            if (number == 1)
            {
                Answer(peer.Next());
                H2Request held = peer.Next();
                arrived.SetResult();
                H2Request? late = how == "waits" ? null : peer.Next();
                Pause.AtLeast(6_000);
                if (how == "refused")
                {
                    peer.SendU32(H2Peer.RstStream, late!.Stream, H2Peer.RefusedStream);
                }
                else
                {
                    peer.SendGoAway(held.Stream, H2Peer.NoError);
                }

                Answer(held);
            }

            while (peer.ReadRequest() is { } request)
            {
                Answer(request);
            }

            void Answer(H2Request request) => peer.Respond(request.Stream, 200, Encoding.Latin1.GetBytes($"{request.Pseudo(":path")} over {number}"));
        }

        static void ServeLines(Socket socket, int number, TaskCompletionSource arrived)
        {
            while (RawUpstream.TryReadHead(socket, out string head, out _))
            {
                string path = head.Split(' ')[1];
                if (path == "/held")
                {
                    arrived.SetResult();
                    Pause.AtLeast(6_000);
                }
                else if (path == "/late" && number == 1)
                {
                    return;                                                 // (closed without a word)
                }

                string body = $"{path} over {number}";
                socket.Send(Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {body.Length}\r\n\r\n{body}"));
            }
        }
    }

    /// <summary>A server that sends interim answers and no other: every handler gives it up once they come to more than a head may, 64 KiB, and says which limit it was.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GivesUpOnAServerThatNeverComesToItsAnswer()
    {
        Platform.RequireLinuxX64();
        byte[] many = Encoding.Latin1.GetBytes(string.Concat(Enumerable.Repeat("HTTP/1.1 102 Processing\r\n\r\n", 1_000)));
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using var origin = new RawUpstream((socket, _) =>
            {
                RawUpstream.ReadHead(socket);
                while (true)
                {
                    socket.Send(many);                                      // (until the client closes: the socket's error ends this thread)
                }
            });
            using HttpClient client = SideBySide.Client(which);
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"http://127.0.0.1:{origin.Port}/", TestContext.Current.CancellationToken));
            Assert.True(failure.HttpRequestError == HttpRequestError.ConfigurationLimitExceeded, $"{which}: {failure}");
        }
    }

    /// <summary>A content that breaks off while a program reads its stream fails that read, with the kind on the exception; so does one whose framing does not read.</summary>
    /// <param name="first">The answer's head and the good beginning of its content.</param>
    /// <param name="rest">What the server sends once the program has the head; then it closes.</param>
    /// <param name="error">The kind.</param>
    /// <returns>The test.</returns>
    /// <remarks>The blocking engine reads an answer whole before the program sees it, so there the request fails. The workers' engine too fails the request where what is wrong came in one piece with the
    /// head: .NET's hands the head out first even then. So the server waits here until the program has it.</remarks>
    [Theory]
    [InlineData("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", "", HttpRequestError.ResponseEnded)]
    [InlineData("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", "no size\r\n", HttpRequestError.InvalidResponse)]
    public async Task TellsAReaderWhatWasWrongWithItsContent(string first, string rest, HttpRequestError error)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using var headed = new ManualResetEventSlim();
            using var origin = new RawUpstream((socket, _) =>
            {
                RawUpstream.ReadHead(socket);
                socket.Send(Encoding.Latin1.GetBytes(first));
                headed.Wait(TimeSpan.FromSeconds(10));                      // (past that the program has no head, and the test fails by itself)
                if (rest.Length > 0)
                {
                    socket.Send(Encoding.Latin1.GetBytes(rest));
                }
            });
            using HttpClient client = SideBySide.Client(which);
            using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/", HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken);
            headed.Set();
            await using Stream stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
            var failure = await Assert.ThrowsAsync<HttpIOException>(() => stream.CopyToAsync(new MemoryStream(), TestContext.Current.CancellationToken));
            Assert.True(failure.HttpRequestError == error, $"{which}: {failure}");
        }
    }

    /// <summary>A server that is not there: the kind, and inside it the socket's own word, which programs look for.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsThatNobodyListens()
    {
        Platform.RequireLinuxX64();
        int port = ScriptedUpstream.ClosedPort();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using HttpClient client = SideBySide.Client(which);
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"http://127.0.0.1:{port}/", TestContext.Current.CancellationToken));
            Assert.True(failure is { HttpRequestError: HttpRequestError.ConnectionError, InnerException: SocketException { SocketErrorCode: SocketError.ConnectionRefused } }, $"{which}: {failure}");
        }
    }

    /// <summary>
    /// The same of a request with a content, whatever that is made of: nobody listened, and that is what its program hears. The content's next write is refused then, which HttpContent calls an "Error while copying content to a stream", as if it were
    /// the content's own; until 2026-12-25 the workers' engine told the program that one as often as it was heard first. So each is asked often.
    /// </summary>
    /// <param name="shape">The content (<see cref="Shaped"/>).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("a small stream")]
    [InlineData("a stream written at once")]
    [InlineData("a stream written in pieces")]
    [InlineData("parts")]
    [InlineData("a program's own")]
    public async Task TellsThatNobodyListensToAContent(string shape)
    {
        Platform.RequireLinuxX64();
        int port = ScriptedUpstream.ClosedPort();
        byte[] octets = new byte[3 << 20];
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using HttpClient client = SideBySide.Client(which);
            for (int i = 1; i <= 20; i++)
            {
                using HttpContent content = Shaped(shape, octets);
                var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.PostAsync($"http://127.0.0.1:{port}/", content, TestContext.Current.CancellationToken));
                Assert.True(failure is { HttpRequestError: HttpRequestError.ConnectionError, InnerException: SocketException { SocketErrorCode: SocketError.ConnectionRefused } }, $"{which}, time {i}: {failure}");
            }
        }
    }

    /// <summary>A server that resets the connection while the content is on its way: the request's own failure is what is told here too, every time and by both engines, and not that of the write which met it. (.NET's handler tells the write's: an
    /// HttpRequestException without a kind, the socket's word two levels inside.)</summary>
    /// <param name="shape">The content (<see cref="Shaped"/>).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("a small stream")]
    [InlineData("a stream written at once")]
    [InlineData("a stream written in pieces")]
    [InlineData("parts")]
    [InlineData("a program's own")]
    public async Task TellsThatTheConnectionBrokeUnderAContent(string shape)
    {
        Platform.RequireLinuxX64();
        using var server = new RawUpstream((socket, _) =>
        {
            RawUpstream.ReadHead(socket);
            socket.LingerState = new LingerOption(true, 0);                 // (closed with a reset, most of the content still on its way: more than two sockets hold)
        });
        byte[] octets = new byte[32 << 20];
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            using HttpClient client = SideBySide.Client(which);
            for (int i = 1; i <= 10; i++)
            {
                using HttpContent content = Shaped(shape, octets);
                var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.PostAsync($"http://127.0.0.1:{server.Port}/", content, TestContext.Current.CancellationToken));
                Assert.True(failure is { HttpRequestError: HttpRequestError.ResponseEnded, InnerException: HttpIOException }, $"{which}, time {i}: {failure}");
            }
        }
    }

    /// <summary>A content of one of the shapes that the workers' engine sends each in its own way: a small one in one post with a piece of the engine's, a large one with its own memory lent for the one write that it is, any other piece by piece.</summary>
    /// <param name="shape">The shape.</param>
    /// <param name="octets">What a large one holds.</param>
    /// <returns>The content.</returns>
    private static HttpContent Shaped(string shape, byte[] octets) => shape switch
    {
        "a small stream" => new StreamContent(new MemoryStream(octets, 0, 1000)),
        "a stream written at once" => new StreamContent(new MemoryStream(octets)),
        "a stream written in pieces" => new StreamContent(new InPieces(octets)),
        "parts" => new MultipartFormDataContent { { new StringContent("a name"), "name" }, { new StreamContent(new InPieces(octets)), "file", "a.bin" } },
        _ => new Flushing(octets),
    };

    /// <summary>A memory stream that is copied by reads, as a file's stream is: <see cref="MemoryStream"/> itself is copied in one write, and what derives from it is not.</summary>
    /// <param name="octets">Its octets.</param>
    private sealed class InPieces(byte[] octets) : MemoryStream(octets);

    /// <summary>A content that sends its request on its way with a flush before its first octet, and then writes piece by piece, whatever its writes throw going on to its caller.</summary>
    /// <param name="octets">Its octets.</param>
    private sealed class Flushing(byte[] octets) : HttpContent
    {
        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.FlushAsync(TestContext.Current.CancellationToken);
            for (int at = 0; at < octets.Length; at += 50_000)
            {
                await stream.WriteAsync(octets.AsMemory(at, Math.Min(50_000, octets.Length - at)), TestContext.Current.CancellationToken);
            }
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A name that nobody has: the kind, and inside it the resolver's own word. (RFC 6761 6.4: "invalid" never resolves.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsThatANameHasNoAddress()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using HttpClient client = SideBySide.Client(which);
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync("http://nobody.invalid/", TestContext.Current.CancellationToken));
            Assert.True(failure is { HttpRequestError: HttpRequestError.NameResolutionError, InnerException: SocketException }, $"{which}: {failure}");
        }
    }

    /// <summary>A name longer than the 255 characters that a resolver takes: a failed request, not the resolver's complaint about an argument. (What is inside differs: that complaint in ours, a socket's
    /// error without a name in .NET's.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsThatANameIsTooLong()
    {
        Platform.RequireLinuxX64();
        string host = string.Join('.', Enumerable.Repeat(new string('a', 60), 5));
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using HttpClient client = SideBySide.Client(which);
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"http://{host}/", TestContext.Current.CancellationToken));
            Assert.True(failure is { HttpRequestError: HttpRequestError.ConnectionError, InnerException: not null }, $"{which}: {failure}");
        }
    }

    /// <summary>A server that takes the connection and says nothing in the TLS handshake: once the program's ConnectTimeout passed the request ends as one that was cancelled, with a
    /// <see cref="TimeoutException"/> inside by which programs tell it from a token of their own.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsThatAConnectTookTooLong()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, _) => RawUpstream.WaitForClose(socket));
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using HttpClient client = SideBySide.Client(which, dotnet => dotnet.ConnectTimeout = TimeSpan.FromMilliseconds(300));
            var failure = await Assert.ThrowsAsync<TaskCanceledException>(() => client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));
            Assert.True(failure.InnerException is TimeoutException && !TestContext.Current.CancellationToken.IsCancellationRequested, $"{which}: {failure}");
        }
    }

    /// <summary>
    /// Without a ConnectTimeout it is the kernel that gives up on a server that never answers a connect, after some two minutes: too long for a test over the network, so what the engines ask is asked here directly. No time of the
    /// program's passed, so nothing was cancelled: the connect failed, with the socket's own word inside. The same code under a ConnectTimeout is that time's end (<see cref="TellsThatAConnectTookTooLong"/>).
    /// </summary>
    [Fact]
    public void TellsTheKernelsOwnTimeLimitAsAFailedConnect()
    {
        int timedOut = DialError.Of(-110);                                  // (ETIMEDOUT)
        Exception failure = Errors.Failure(timedOut, "a connect", timed: false);
        Assert.True(failure is HttpRequestException { HttpRequestError: HttpRequestError.ConnectionError, InnerException: SocketException { SocketErrorCode: SocketError.TimedOut } }, failure.ToString());
        Assert.IsType<TaskCanceledException>(Errors.Failure(timedOut, "a connect", timed: true));
    }

    /// <summary>A server that closes the connection, or resets it, inside the TLS handshake: no answer broke off there, there was no connection to carry one.</summary>
    /// <param name="reset">It resets rather than closes.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TellsThatAServerClosedInsideTheHandshake(bool reset)
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, _) =>
        {
            socket.Receive(new byte[4096]);                                 // the ClientHello
            if (reset)
            {
                socket.LingerState = new LingerOption(true, 0);
            }
        });
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using HttpClient client = SideBySide.Client(which);
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{origin.Port}/", TestContext.Current.CancellationToken));
            Assert.True(failure.HttpRequestError == HttpRequestError.SecureConnectionError, $"{which}: {failure}");
        }
    }

    /// <summary>ConnectTimeout bounds the connect, not the answer: one that comes after three times as long is read, by the engine too whose client keeps one bound for both.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WaitsForAnAnswerLongerThanForAConnect()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ =>
        {
            Pause.AtLeast(900);
            return UpstreamReply.Ok("late");
        }, SideBySide.Get("/"), dotnet => dotnet.ConnectTimeout = TimeSpan.FromMilliseconds(300));
        Assert.Contains("\"late\"", run.Program, StringComparison.Ordinal);
    }

    /// <summary>A server whose certificate nobody vouches for: the kind, and inside it the exception by which programs tell a certificate from a cable.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsThatACertificateIsNotTrusted()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var server = new TlsOrigin(pki.Server, connection => TlsOrigin.ReadHead(connection.Stream));
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            using HttpClient client = SideBySide.Client(which);             // (no root of the test's is given, so the system's judge)
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.GetStringAsync($"https://localhost:{server.Port}/", TestContext.Current.CancellationToken));
            Assert.True(failure is { HttpRequestError: HttpRequestError.SecureConnectionError, InnerException: AuthenticationException }, $"{which}: {failure}");
        }
    }

    /// <summary>A request that its program has given up already goes nowhere, by either way of sending: a server would carry it out for nobody.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendsNothingForARequestGivenUp()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Ok("done"), async (client, origin) =>
        {
            Assert.Equal("done", await client.GetStringAsync(origin, TestContext.Current.CancellationToken));      // (so that a connection stands ready)
            var over = new CancellationToken(canceled: true);
            var waited = await Assert.ThrowsAsync<TaskCanceledException>(() => client.PostAsync(origin, new StringContent("an order"), over));
            Assert.Equal(over, waited.CancellationToken);
            Assert.ThrowsAny<OperationCanceledException>(() => client.Send(new HttpRequestMessage(HttpMethod.Get, origin), over));
            return await client.GetStringAsync(new Uri(origin, "/after"), TestContext.Current.CancellationToken);
        });
        Assert.Equal(["/", "/after"], run.Requests.Select(request => request.Target));
    }
}

/// <summary>
/// (M5's client, C5) A copy of an answer's content hands on what came: a program that passes an event stream on to a client of its own, or shows a download's progress, waits for nothing that is not there
/// yet. Found by the content codings' part on 2026-12-24: until then a copy waited until a megabyte had come, or the answer's end.
/// </summary>
public sealed class HttpClientCopyTests
{
    /// <summary>A program's own stream: what it was given, and a signal at each time.</summary>
    private sealed class Taker : Stream
    {
        /// <summary>What came, all of it.</summary>
        private readonly MemoryStream _taken = new();

        /// <summary>Released once for each write.</summary>
        internal SemaphoreSlim Came { get; } = new(0);

        /// <summary>What came so far.</summary>
        internal byte[] Taken => _taken.ToArray();

        /// <inheritdoc/>
        public override bool CanRead => false;

        /// <inheritdoc/>
        public override bool CanSeek => false;

        /// <inheritdoc/>
        public override bool CanWrite => true;

        /// <inheritdoc/>
        public override long Length => throw new NotSupportedException();

        /// <inheritdoc/>
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }

        /// <inheritdoc/>
        public override void Flush()
        {
        }

        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count)
        {
            _taken.Write(buffer, offset, count);
            Came.Release();
        }

        /// <inheritdoc/>
        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _taken.Write(buffer.Span);
            Came.Release();
            return ValueTask.CompletedTask;
        }
    }

    /// <summary>
    /// The server sends one event and the next one only after the program has the first: a copy that waits for more than came never ends (the server gives up after 10 s, and the copy then fails). With
    /// and without a length known from the head; copied by the content and by its stream; .NET's handler beside ours.
    /// </summary>
    /// <param name="chunked">Whether the head names no length.</param>
    /// <param name="byStream">Whether the program copies the content's stream, not the content.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true, false)]
    [InlineData(true, true)]
    [InlineData(false, false)]
    [InlineData(false, true)]
    public async Task HandsOnWhatCame(bool chunked, bool byStream)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            var taker = new Taker();
            using var origin = new RawUpstream((socket, _) =>
            {
                RawUpstream.ReadHead(socket);
                socket.Send(chunked ? "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n7\r\nfirst.\n\r\n"u8 : "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\nfirst.\n"u8);
                if (!taker.Came.Wait(TimeSpan.FromSeconds(10)))
                {
                    return;                                                 // the program has nothing yet: the connection closes, and its copy fails
                }

                socket.Send(chunked ? "8\r\nsecond.\n\r\n0\r\n\r\n"u8 : "second.\n"u8);
                RawUpstream.WaitForClose(socket);
            });
            using HttpClient client = SideBySide.Client(which);
            using HttpResponseMessage response = await client.GetAsync($"http://127.0.0.1:{origin.Port}/events", HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken);
            if (byStream)
            {
                await using Stream stream = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
                await stream.CopyToAsync(taker, TestContext.Current.CancellationToken);
            }
            else
            {
                await response.Content.CopyToAsync(taker, TestContext.Current.CancellationToken);
            }

            Assert.True("first.\nsecond.\n"u8.SequenceEqual(taker.Taken), $"{which}");
        }
    }

    /// <summary>The same where the program passes the answer on to another server, as the content of a request over .NET's handler: that one's streams are of the assembly that HttpClient's buffers are of, and hand on what they are given. (More comes at a time
    /// here, and not the last of it is waited for: over HTTP/1.1 that handler keeps what is less than its own buffer of 4 KB until more comes, whoever reads the answer.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HandsOnWhatCameToARequestOfDotNetsHandler()
    {
        Platform.RequireLinuxX64();
        CancellationToken ct = TestContext.Current.CancellationToken;
        byte[] octets = UpstreamH2Tests.Pattern(100_000);
        const int Kept = 8_192;
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            using var came = new SemaphoreSlim(0);
            using var origin = new RawUpstream((socket, _) =>
            {
                RawUpstream.ReadHead(socket);
                socket.Send([.. Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{octets.Length:x}\r\n"), .. octets, .. "\r\n"u8]);
                if (!came.Wait(TimeSpan.FromSeconds(10)))
                {
                    return;                                                 // the other server has nothing yet: the connection closes, and the request there fails
                }

                socket.Send("4\r\nlast\r\n0\r\n\r\n"u8);
                RawUpstream.WaitForClose(socket);
            });
            using var next = new RawUpstream((socket, _) =>
            {
                var (_, input) = RawUpstream.ReadHead(socket);
                byte[] buffer = new byte[65536];
                while (input.Count < octets.Length - Kept)
                {
                    int n = socket.Receive(buffer);
                    if (n == 0)
                    {
                        return;
                    }

                    input.AddRange(buffer.AsSpan(0, n));
                }

                came.Release();
                string got = $"{StreamOrigin.ReadChunked(socket, input, buffer, [])?.Length}";
                socket.Send(Encoding.ASCII.GetBytes($"HTTP/1.1 200 OK\r\nContent-Length: {got.Length}\r\n\r\n{got}"));
                RawUpstream.WaitForClose(socket);
            });
            using HttpClient from = SideBySide.Client(which), to = SideBySide.Client(SideBySideHandler.DotNet);
            using HttpResponseMessage response = await from.GetAsync($"http://127.0.0.1:{origin.Port}/events", HttpCompletionOption.ResponseHeadersRead, ct);
            using var content = new StreamContent(await response.Content.ReadAsStreamAsync(ct));
            using HttpResponseMessage answer = await to.PostAsync($"http://127.0.0.1:{next.Port}/", content, ct);
            Assert.Equal((which, "100004"), (which, await answer.Content.ReadAsStringAsync(ct)));
        }
    }
}
