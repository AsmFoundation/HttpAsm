using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Text;
using Grpc.Core;
using Grpc.Net.Client;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) A server over HTTP/2 or HTTP/3 that takes the beginning of a request's content and says then that it did nothing with the request: a refusal of its stream (REFUSED_STREAM, H3_REQUEST_REJECTED), or a GOAWAY that leaves it
/// out, as every server sends that retires a connection. What a content wrote is gone by then, so the handler asks it for the same once more, as .NET's handler does; and what cannot say it again is not sent as if it had.
/// </summary>
/// <remarks>
/// <para>What the library sends again by itself, because it has the whole content still, is told by <see cref="HttpClientErrorTests.GivesUpOnAServerThatProcessesNothing"/> and <see cref="UpstreamH2UploadTests.SendsARefusedUploadAgainOnlyWhileNoPieceWentBack"/>.</para>
/// <para>.NET's handler over HTTP/3 is not asked here, for few machines have the library it needs: <see cref="HttpClientStreamScenarioTests"/> holds both beside each other there.</para>
/// </remarks>
public sealed class HttpClientRefusedContentTests
{
    /// <summary>What <see cref="Slow"/> writes before it waits.</summary>
    private const string First = "the first part, ";

    /// <summary>What it writes then.</summary>
    private const string Second = "and the second";

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>The kinds of handler that speak HTTP/2: the blocking engine does not.</summary>
    private static readonly SideBySideHandler[] Both = [SideBySideHandler.DotNet, SideBySideHandler.Workers];

    /// <summary>A content of a program's own, whose code is the test's.</summary>
    /// <param name="writes">Writes it: which time it is asked, 1 the first; the request's stream; the token that ends it.</param>
    private sealed class Told(Func<int, Stream, CancellationToken, Task> writes) : HttpContent
    {
        /// <summary>How often it was asked.</summary>
        private int asked;

        /// <summary>How often it was asked.</summary>
        public int Asked => Volatile.Read(ref asked);

        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => SerializeToStreamAsync(stream, context, CancellationToken.None);

        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken) => writes(Interlocked.Increment(ref asked), stream, cancellationToken);

        /// <summary>It does not know its length, so it is sent as it comes.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A content in two parts with a wait between them, in which the refusal of the first comes: it says both each time.</summary>
    /// <param name="hears">It waits by its token, which ends the wait with the request.</param>
    /// <returns>The content.</returns>
    private static Told Slow(bool hears) => new(async (_, stream, token) =>
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes(First), token);
        await stream.FlushAsync(token);
        await Task.Delay(60, hears ? token : CancellationToken.None);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(Second), token);
    });

    /// <summary>
    /// A server over HTTP/2, in the clear, that reads a request's content up to its first octets, or whole, and says that it did nothing with it; so often, and answers the next with what it heard: "heard: " and the content.
    /// </summary>
    private sealed class Refuser : IDisposable
    {
        /// <summary>The server.</summary>
        private readonly RawH2Origin origin;

        /// <summary>How many requests are refused still.</summary>
        private int refusals;

        /// <summary>How many requests began.</summary>
        private int began;

        /// <summary>The server's clock.</summary>
        private readonly Stopwatch clock = Stopwatch.StartNew();

        /// <summary>A server that listens.</summary>
        /// <param name="refusals">How many requests it refuses.</param>
        /// <param name="leavesOut">It says so by a GOAWAY that leaves the stream out, and takes the next request over another connection.</param>
        /// <param name="whole">It reads each to its end first.</param>
        /// <param name="answers">What it answers a content with, over a stream; null: "heard: " and the content.</param>
        public Refuser(int refusals, bool leavesOut = false, bool whole = false, Action<H2Peer, int, byte[]>? answers = null)
        {
            this.refusals = refusals;
            answers ??= (peer, stream, heard) => peer.Respond(stream, 200, [.. "heard: "u8, .. heard]);
            origin = new RawH2Origin((peer, _) =>
            {
                peer.Handshake();
                while (Next(peer) is { } stream)
                {
                    BeganAt.Enqueue(Now);
                    Interlocked.Increment(ref began);
                    bool refuses = Interlocked.Decrement(ref this.refusals) >= 0;
                    if (Read(peer, stream, refuses && !whole) is not { } heard)
                    {
                        Cut.Enqueue(stream);
                        continue;
                    }

                    if (!refuses)
                    {
                        answers(peer, stream, heard);
                    }
                    else if (leavesOut)
                    {
                        peer.SendGoAway(Math.Max(0, stream - 2), H2Peer.NoError);
                        Refused.Release();
                        peer.WaitForClose();
                        return;
                    }
                    else
                    {
                        peer.SendU32(H2Peer.RstStream, stream, H2Peer.RefusedStream);
                        Refused.Release();
                    }
                }
            });
        }

        /// <summary>How many requests began, the refused ones with them.</summary>
        public int Began => Volatile.Read(ref began);

        /// <summary>When each of them began, ms of <see cref="Now"/>.</summary>
        public ConcurrentQueue<double> BeganAt { get; } = new();

        /// <summary>What the server's clock says, ms.</summary>
        public double Now => clock.Elapsed.TotalMilliseconds;

        /// <summary>The streams that the client itself broke off.</summary>
        public ConcurrentQueue<int> Cut { get; } = new();

        /// <summary>Released once for each refusal that was sent.</summary>
        public SemaphoreSlim Refused { get; } = new(0);

        /// <summary>A POST to it over HTTP/2.</summary>
        /// <param name="content">The content.</param>
        /// <returns>The request.</returns>
        public HttpRequestMessage Post(HttpContent content) =>
            new(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = content };

        /// <summary>The address, for a client that makes its own requests.</summary>
        public string Address => $"http://127.0.0.1:{origin.Port}";

        /// <summary>Fails the test for whatever the server met that it did not expect.</summary>
        public void AssertNoFailures() => origin.AssertNoFailures();

        /// <summary>Ends the server.</summary>
        public void Dispose()
        {
            origin.Dispose();
            Refused.Dispose();
        }

        /// <summary>The next request's stream, its head read.</summary>
        /// <param name="peer">The connection.</param>
        /// <returns>The stream; null where the client closed.</returns>
        private static int? Next(H2Peer peer)
        {
            while (peer.ReadFrame() is { } frame)
            {
                if (frame.Type == H2Peer.Headers)
                {
                    return frame.Stream;
                }
            }

            return null;
        }

        /// <summary>A stream's content. (What still comes over an earlier one, which was refused, is passed over.)</summary>
        /// <param name="peer">The connection.</param>
        /// <param name="stream">The stream.</param>
        /// <param name="begun">Its first octets are enough.</param>
        /// <returns>The octets; null where the client broke the stream off, or closed.</returns>
        private static byte[]? Read(H2Peer peer, int stream, bool begun)
        {
            var heard = new List<byte>();
            while (peer.ReadFrame() is { } frame)
            {
                if (frame.Stream != stream)
                {
                    continue;
                }

                if (frame.Type == H2Peer.RstStream)
                {
                    return null;
                }

                if (frame.Type == H2Peer.Data)
                {
                    heard.AddRange(frame.Payload);
                    if ((frame.Flags & H2Peer.EndStream) != 0 || (begun && heard.Count > 0))
                    {
                        return [.. heard];
                    }
                }
            }

            return null;
        }
    }

    /// <summary>
    /// A content whose beginning a server took and did nothing with is asked for the same once more, by .NET's handler and by ours, up to three times, and arrives whole: after a refusal of its stream, and after a GOAWAY over the next connection.
    /// One that waits by the token it was given is told by it that this sending is over, and is asked once more all the same. (.NET's handler asks it, or takes its end for the program's own cancel, whichever it hears of first: it is not tried here.)
    /// </summary>
    /// <param name="leavesOut">The server says it by a GOAWAY.</param>
    /// <param name="times">How often.</param>
    /// <param name="hears">The content waits by its token.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false, 1, false)]
    [InlineData(false, 3, false)]
    [InlineData(true, 1, false)]
    [InlineData(true, 3, false)]
    [InlineData(false, 3, true)]
    [InlineData(true, 3, true)]
    public async Task AsksAContentAgainThatItsServerDidNothingWith(bool leavesOut, int times, bool hears)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in hears ? [SideBySideHandler.Workers] : Both)
        {
            await RoundAsync(which, async () =>
            {
                using var server = new Refuser(times, leavesOut);
                using HttpClient client = SideBySide.Client(which);
                Told content = Slow(hears);
                using HttpRequestMessage request = server.Post(content);
                using HttpResponseMessage response = await client.SendAsync(request, Ends);
                Assert.Equal((which, $"heard: {First}{Second}"), (which, await response.Content.ReadAsStringAsync(Ends)));
                Assert.Equal((which, times + 1, times + 1), (which, content.Asked, server.Began));
                server.AssertNoFailures();
            });
        }
    }

    /// <summary>A server that takes the beginning each time and never does anything with it is asked four times in all; then the request fails, with the code that says it may safely be sent again.</summary>
    /// <param name="leavesOut">The server says it by a GOAWAY, whose own code (NO_ERROR) .NET's handler has there.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task GivesUpAContentThatItsServerNeverTakes(bool leavesOut)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in Both)
        {
            await RoundAsync(which, async () =>
            {
                using var server = new Refuser(int.MaxValue, leavesOut);
                using HttpClient client = SideBySide.Client(which);
                Told content = Slow(hears: false);
                using HttpRequestMessage request = server.Post(content);
                long code = leavesOut && which == SideBySideHandler.DotNet ? H2Peer.NoError : H2Peer.RefusedStream;
                await IsToldAsync(client.SendAsync(request, Ends), code, which.ToString());
                Assert.Equal((which, 4, 4), (which, content.Asked, server.Began));
                server.AssertNoFailures();
            });
        }
    }

    /// <summary>A content that says all it has at once, though not in one piece: its request is under way before the second.</summary>
    /// <returns>The content.</returns>
    private static Told Quick() => new(async (_, stream, token) =>
    {
        await stream.WriteAsync(Encoding.ASCII.GetBytes(First), token);
        await stream.FlushAsync(token);
        await stream.WriteAsync(Encoding.ASCII.GetBytes(Second), token);
    });

    /// <summary>
    /// Ours asks later each time: at once behind the first refusal, 40 ms behind the second and 160 behind the third, for a server that is asked four times within a moment says the same four times. .NET's handler asks them all at once. (What the library
    /// sends again by itself it spaces in the same way: <see cref="UpstreamRefusalTests"/>.)
    /// </summary>
    /// <returns>The test.</returns>
    /// <remarks>A busy machine makes a time longer: what must not take longer is judged by the least of five rounds. It makes one shorter too, where the server sees the first of two requests late: what must take its time is judged by the middle one.</remarks>
    [Fact]
    public async Task AsksLaterEachTime()
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in Both)
        {
            var rounds = new List<double[]>();
            for (int round = 0; round < 5; round++)
            {
                await RoundAsync(which, async () =>
                {
                    using var server = new Refuser(int.MaxValue);
                    using HttpClient client = SideBySide.Client(which);
                    using HttpRequestMessage request = server.Post(Quick());
                    await IsToldAsync(client.SendAsync(request, Ends), H2Peer.RefusedStream, which.ToString());
                    double[] at = [.. server.BeganAt];
                    Assert.Equal((which, 4), (which, at.Length));
                    rounds.Add([.. at.Zip(at.Skip(1), (a, b) => b - a)]);
                    server.AssertNoFailures();
                });
            }

            double[] Each(int place) => [.. Enumerable.Range(0, 3).Select(i => rounds.Select(r => r[i]).Order().ElementAt(place))];
            (double[] least, double[] middle) = (Each(0), Each(2));
            bool asItShould = which == SideBySideHandler.DotNet ? least is [< 35, < 35, < 35] : least is [< 35, < 120, < 240] && middle is [_, >= 35, >= 155];
            Assert.True(asItShould, $"{which} asked again after {string.Join(", ", least)} ms at the least, and {string.Join(", ", middle)} in the middle");
        }
    }

    /// <summary>A program's token ends the pause before a content is asked once more: its request is cancelled then, and the server hears of no other.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsThePauseWithItsToken()
    {
        Platform.RequireLinuxX64();
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        bool sure = false;
        for (int round = 0; round < 20 && !sure; round++)
        {
            using var server = new Refuser(int.MaxValue);
            using var gives = CancellationTokenSource.CreateLinkedTokenSource(Ends);
            Told content = Quick();
            using HttpRequestMessage request = server.Post(content);
            Task<HttpResponseMessage> sending = client.SendAsync(request, gives.Token);
            for (int i = 0; i < 3; i++)
            {
                await server.Refused.WaitAsync(Ends);
            }

            double refused = server.Now;
            await Task.Delay(20, Ends);
            await gives.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);
            sure = server.Now - refused < 155;                              // (else the machine was away for that long, and the round says nothing)
            if (sure)
            {
                await Task.Delay(200, Ends);
                Assert.Equal((3, 3), (content.Asked, server.Began));
            }

            server.AssertNoFailures();
        }

        Assert.True(sure, "no token ended a request before its time to ask again had come");
    }

    /// <summary>
    /// A server that took a content's beginning and ends the request for any other reason may have acted on what it had: the content is asked for once, nothing goes again, and the program hears of the end, as with .NET's handler. (A GOAWAY that counts
    /// the request in says that the server may have begun with it; the connection's end behind it, or without a word, says nothing at all.)
    /// </summary>
    /// <param name="how">How the server ends it: by a reset with that code, or by the connection's end.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("INTERNAL_ERROR")]
    [InlineData("CANCEL")]
    [InlineData("a GOAWAY that counts it in")]
    [InlineData("no word")]
    public async Task AsksNoContentAgainThatItsServerMayHaveActedOn(string how)
    {
        Platform.RequireLinuxX64();
        uint? code = how switch { "INTERNAL_ERROR" => H2Peer.InternalError, "CANCEL" => H2Peer.Cancel, _ => null };
        foreach (SideBySideHandler which in Both)
        {
            await RoundAsync(which, async () =>
            {
                int began = 0;
                using var origin = new RawH2Origin((peer, _) =>
                {
                    peer.Handshake();
                    int ended = 0;
                    while (peer.ReadFrame() is { } frame)
                    {
                        if (frame.Type == H2Peer.Headers)
                        {
                            Interlocked.Increment(ref began);
                        }

                        if (frame.Type != H2Peer.Data || frame.Stream == ended)
                        {
                            continue;
                        }

                        ended = frame.Stream;
                        if (code is { } told)
                        {
                            peer.SendU32(H2Peer.RstStream, frame.Stream, told);
                            continue;
                        }

                        if (how != "no word")
                        {
                            peer.SendGoAway(frame.Stream, H2Peer.NoError);
                        }

                        return;                                                 // (the connection closes)
                    }
                });
                using HttpClient client = SideBySide.Client(which);
                Told content = Slow(hears: false);
                using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = content };
                if (code is { } hears)
                {
                    await IsToldAsync(client.SendAsync(request, Ends), hears, $"{which}: {how}");
                }
                else
                {
                    await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
                }

                await Task.Delay(100, Ends);                                    // (a second sending would have begun by then)
                Assert.Equal((which, how, 1, 1), (which, how, content.Asked, Volatile.Read(ref began)));
                origin.AssertNoFailures();
            });
        }
    }

    /// <summary>
    /// A content that can be read once, and was: the request does not go again, and the program hears the refusal, by which it may open its source anew and ask again. Whether the content says so - .NET's own over a stream that does not seek, which
    /// .NET's handler passes on - or writes nothing the second time, or less: the server never gets such a request whole. (What it has got of one that wrote less is broken off.)
    /// </summary>
    /// <param name="how">What the content does when it is asked again.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("says so")]
    [InlineData("throws")]
    [InlineData("writes nothing")]
    [InlineData("writes less")]
    [InlineData("writes less than its length")]
    public async Task TellsTheRefusalOfAContentThatCanBeReadOnce(string how)
    {
        Platform.RequireLinuxX64();
        using var server = new Refuser(1);
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        async Task Writes(int time, Stream stream, CancellationToken token)
        {
            if (time == 1 || how.StartsWith("writes less", StringComparison.Ordinal))
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(time == 1 ? First : First[..^1]), token);
                await stream.FlushAsync(token);
                await Task.Delay(time == 1 ? Timeout.Infinite : 60, token);     // (the first time until the refusal is here, which ends the token; the second until it left)
            }

            if (time == 1)
            {
                await stream.WriteAsync(Encoding.ASCII.GetBytes(Second), token);
            }

            ObjectDisposedException.ThrowIf(time == 2 && how == "throws", typeof(Once));
        }

        // (Its second read waits until the refusal is here, which ends the token. It had waited 60 ms: on a busy machine the content was through by then, before anything of it had left, and the library sent it again by itself.)
        using HttpContent content = how == "says so" ? new StreamContent(new Once(static token => Task.Delay(Timeout.Infinite, token))) : new Told(Writes);
        content.Headers.ContentLength = how == "writes less than its length" ? First.Length + Second.Length : null;
        using HttpRequestMessage request = server.Post(content);
        await IsToldAsync(client.SendAsync(request, Ends), H2Peer.RefusedStream, how);

        // The connection is as good as it was, and nothing but the refused beginning ever came over it for that content.
        using HttpRequestMessage next = server.Post(new StringContent("the next"));
        using HttpResponseMessage response = await client.SendAsync(next, Ends);
        Assert.Equal("heard: the next", await response.Content.ReadAsStringAsync(Ends));
        Assert.Equal((how, how.StartsWith("writes less", StringComparison.Ordinal) ? 1 : 0), (how, server.Cut.Count));
        server.AssertNoFailures();
    }

    /// <summary>
    /// A content that fails by itself, at the same octet each time that it is asked: the program hears of that failure from both handlers, though the server had refused the request first and the content failed behind the refusal. (Ours told the
    /// refusal until 2026-12-27, for the content had come no further than before: by that the program may ask again, and hears of its content then.)
    /// </summary>
    /// <param name="leavesOut">The server refuses it by a GOAWAY.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task TellsAContentsOwnFailureBehindARefusal(bool leavesOut)
    {
        Platform.RequireLinuxX64();
        foreach (SideBySideHandler which in Both)
        {
            await RoundAsync(which, async () =>
            {
                using var server = new Refuser(1, leavesOut);
                using HttpClient client = SideBySide.Client(which);
                var content = new Told(async (time, stream, token) =>
                {
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(First), CancellationToken.None);
                    await stream.FlushAsync(CancellationToken.None);
                    if (time == 1)
                    {
                        await Task.Delay(Timeout.Infinite, token).ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);    // until the refusal is here, which ends the token
                    }

                    throw new FormatException("The content's own.");
                });
                using HttpRequestMessage request = server.Post(content);
                var failure = await Assert.ThrowsAsync<FormatException>(() => client.SendAsync(request, Ends));
                Assert.Equal("The content's own.", failure.Message);

                // (.NET's handler has two ways to it: the failure of the first sending, where it hears of that before the refusal, else the second's.)
                Assert.True(content.Asked == 2 || (which == SideBySideHandler.DotNet && content.Asked == 1), $"{which} asked it {content.Asked} times");
                server.AssertNoFailures();
            });
        }
    }

    /// <summary>
    /// A content that turned out empty and can be read once: refused at its end, it says when it is asked again that it was read, and has written as much as before, which is nothing. The program hears the refusal there too, by which it may open its
    /// source anew.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsTheRefusalOfAnEmptyContentThatCanBeReadOnce()
    {
        Platform.RequireLinuxX64();
        using var server = new Refuser(1, whole: true);
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        var content = new Told(async (time, _, _) =>
        {
            if (time > 1)
            {
                throw new InvalidOperationException("It was read already.");
            }

            while (server.Began == 0)
            {
                await Task.Delay(5, Ends);                                  // (until the server has the head: a content that ends sooner goes as a whole, and the library sends it again by itself)
            }
        });
        using HttpRequestMessage request = server.Post(content);
        await IsToldAsync(client.SendAsync(request, Ends), H2Peer.RefusedStream, "an empty content");
        Assert.Equal(2, content.Asked);
        Assert.True(await server.Refused.WaitAsync(20_000, Ends), "nothing was refused");       // (it counts behind its refusal's octets: the client may hear of it first)
        Assert.Equal(0, server.Refused.CurrentCount);
        server.AssertNoFailures();
    }

    /// <summary>.NET's handler in the same place, for the guide's table: a content that says that it was read already fails the request with that, and one that writes nothing the second time arrives so, whole and empty, and is answered.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task SendsWhatIsLeftOverDotNetsHandler()
    {
        Platform.RequireLinuxX64();
        using HttpClient client = SideBySide.Client(SideBySideHandler.DotNet);
        using (var server = new Refuser(1))
        {
            using HttpRequestMessage request = server.Post(new StreamContent(new Once(static _ => Task.Delay(60, CancellationToken.None))));
            var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
            Assert.IsType<InvalidOperationException>(failure.InnerException);
        }

        using (var server = new Refuser(1))
        {
            using HttpRequestMessage request = server.Post(new Told(async (time, stream, token) =>
            {
                if (time == 1)
                {
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(First), token);
                    await stream.FlushAsync(CancellationToken.None);        // (the refusal may be here already, and cancels the content's token: a flush with that would fail the request)
                    await Task.Delay(60, CancellationToken.None);
                }
            }));
            using HttpResponseMessage response = await client.SendAsync(request, Ends);
            Assert.Equal("heard: ", await response.Content.ReadAsStringAsync(Ends));
        }
    }

    /// <summary>A content that goes on behind the refusal, for it waits for its program and not for a token, cannot be asked from its beginning: the program hears the refusal, and the content is asked once.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsTheRefusalOfAContentThatGoesOn()
    {
        Platform.RequireLinuxX64();
        using var server = new Refuser(1);
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        var done = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var content = new Told(async (_, stream, _) =>
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(First), CancellationToken.None);
            await stream.FlushAsync(CancellationToken.None);
            await done.Task;
        });
        using HttpRequestMessage request = server.Post(content);
        await IsToldAsync(client.SendAsync(request, Ends), H2Peer.RefusedStream, "a content that goes on");
        done.SetResult();
        Assert.Equal((1, 1), (content.Asked, server.Began));
    }

    /// <summary>A content none of whose octets left - its server's window is shut - goes again by itself, three times: the library has it whole still, and it is asked once. Refused a fourth time the request fails, and nobody begins to count anew.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesWhatNeverLeftToTheLibrary()
    {
        Platform.RequireLinuxX64();
        int began = 0;
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake((4, 0));                                         // SETTINGS_INITIAL_WINDOW_SIZE
            peer.Respond(peer.Next().Stream, 200, "open"u8.ToArray());      // (whoever has this answer has the setting)
            while (peer.ReadFrame() is { } frame)
            {
                if (frame.Type == H2Peer.Headers)
                {
                    began++;
                    peer.SendU32(H2Peer.RstStream, frame.Stream, H2Peer.RefusedStream);
                }
            }
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers);
        client.DefaultRequestVersion = HttpVersion.Version20;
        client.DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact;
        Assert.Equal("open", await client.GetStringAsync($"http://127.0.0.1:{origin.Port}/", Ends));
        Told content = Slow(hears: true);
        using var request = new HttpRequestMessage(HttpMethod.Post, $"http://127.0.0.1:{origin.Port}/") { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = content };
        await IsToldAsync(client.SendAsync(request, Ends), H2Peer.RefusedStream, "what never left");
        Assert.Equal((1, 4), (content.Asked, began));
        origin.AssertNoFailures();
    }

    /// <summary>One of .NET's own contents is waited for behind the refusal as long as the program lets it, whose token ends the request there too: its source may be a socket that is silent.</summary>
    /// <remarks>Asked without an <see cref="HttpClient"/>, which tells of every failure behind a cancelled token as a cancel.</remarks>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EndsWithItsTokenBehindARefusal()
    {
        Platform.RequireLinuxX64();
        using var server = new Refuser(1);
        using var client = new HttpMessageInvoker(SideBySide.Handler(SideBySideHandler.Workers));
        using var cancels = CancellationTokenSource.CreateLinkedTokenSource(Ends);
        var goes = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using HttpRequestMessage request = server.Post(new StreamContent(new Once(_ => goes.Task)));
        Task<HttpResponseMessage> sending = client.SendAsync(request, cancels.Token);
        Assert.True(await server.Refused.WaitAsync(20_000, Ends), "nothing was refused");
        await Task.Delay(1_300, Ends);                                      // (longer than a content of the program's own would have)
        Assert.False(sending.IsCompleted, "nobody waited for the content");
        await cancels.CancelAsync();
        await Assert.ThrowsAsync<TaskCanceledException>(() => sending);
        goes.SetResult();
        Assert.Equal(1, server.Began);
    }

    /// <summary>The same over HTTP/3: a rejection of the stream, and a GOAWAY that leaves it out. The content arrives whole, over the same connection or the next.</summary>
    /// <param name="leavesOut">The server says it by a GOAWAY.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task AsksAContentAgainOverHttp3(bool leavesOut)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var origin = new RawH3Origin((peer, request) => peer.Answer(request.Stream, [.. "heard: "u8, .. request.Body]), settings: RawH3Origin.NoSettings, credential: HttpClientHttp3Tests.CredentialOf(pki));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: pki.Root);
        var refused = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var content = new Told(async (_, stream, token) =>
        {
            await stream.WriteAsync(Encoding.ASCII.GetBytes(First), token);
            await stream.FlushAsync(token);
            await refused.Task.WaitAsync(token);
            await stream.WriteAsync(Encoding.ASCII.GetBytes(Second), token);
        });
        using var request = new HttpRequestMessage(HttpMethod.Post, $"https://localhost:{origin.Port}/") { Version = HttpVersion.Version30, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = content };
        Task<HttpResponseMessage> sending = client.SendAsync(request, Ends);
        HttpClientDisposeTests.Until(() => origin.Peers() is [var peer, ..] && Encoding.ASCII.GetString(peer.Raw(0)).Contains(First, StringComparison.Ordinal), "the first part never came");
        origin.Do(peer =>
        {
            if (leavesOut)
            {
                peer.Write(peer.Control!.Value, H3Wire.Value(H3.Goaway, 0), fin: false);
                return;
            }

            peer.Connection.ResetStream(0, H3Codes.RequestRejected);
            peer.Connection.StopStream(0, H3Codes.RequestRejected);
        });
        HttpClientDisposeTests.Until(() => content.Asked == 2, "the content was never asked again");
        refused.SetResult();
        using HttpResponseMessage response = await sending;
        Assert.Equal($"heard: {First}{Second}", await response.Content.ReadAsStringAsync(Ends));
        Assert.Equal(leavesOut ? 2 : 1, origin.Peers().Count);
        origin.AssertNoFailure();
    }

    /// <summary>
    /// A gRPC call that says a stream of messages, all of them said and refused: grpc-dotnet's content has given them away, and asked once more it writes none. Our handler tells the call that its server was not available, by which it may be made again. Over
    /// .NET's the service gets a call without a message, whole in its eyes, and the program an answer to that.
    /// </summary>
    /// <param name="ours">Our handler, or .NET's.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task NeverMakesAGrpcCallWithoutItsMessages(bool ours)
    {
        Platform.RequireLinuxX64();
        using var server = new Refuser(1, whole: true, answers: (peer, stream, heard) =>
        {
            int messages = 0;
            for (int at = 0; at < heard.Length; messages++)
            {
                at += 5 + BinaryPrimitives.ReadInt32BigEndian(heard.AsSpan(at + 1));
            }

            byte[] says = Encoding.ASCII.GetBytes($"{messages} messages");
            peer.SendHeaders(stream, false, (":status", "200"), ("content-type", "application/grpc"));
            peer.SendData(stream, [0, 0, 0, 0, (byte)says.Length, .. says], endStream: false);
            peer.SendHeaders(stream, true, ("grpc-status", "0"));
        });
        using HttpMessageHandler handler = SideBySide.Handler(ours ? SideBySideHandler.Workers : SideBySideHandler.DotNet);
        using GrpcChannel channel = GrpcChannel.ForAddress(server.Address, new GrpcChannelOptions { HttpHandler = handler });
        Marshaller<byte[]> octets = Marshallers.Create(static message => message, static sent => sent);
        var method = new Method<byte[], byte[]>(MethodType.ClientStreaming, "test.Calls", "Sum", octets, octets);
        using AsyncClientStreamingCall<byte[], byte[]> call = channel.CreateCallInvoker().AsyncClientStreamingCall(method, null, new CallOptions(cancellationToken: Ends));
        for (int i = 0; i < 3; i++)
        {
            await call.RequestStream.WriteAsync(Encoding.ASCII.GetBytes($"message {i}"), Ends);
        }

        await call.RequestStream.CompleteAsync();
        if (ours)
        {
            var failure = await Assert.ThrowsAsync<RpcException>(() => call.ResponseAsync);
            Assert.Equal(StatusCode.Unavailable, failure.StatusCode);
            return;
        }

        Assert.Equal("0 messages", Encoding.ASCII.GetString(await call.ResponseAsync));
    }

    /// <summary>
    /// One round of a test with one handler, and another one where .NET's lost a race of its own: as a reset comes it cancels what the content writes next, and it waits for the content and for the answer at once. Whichever it sees end first is what
    /// its program hears: nearly always of the server's reset, but once in some dozens of runs of all tests of a cancellation that nobody asked for, and then it sends nothing again either. Ours has one round.
    /// </summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="round">The round, with a server, a client and a content of its own.</param>
    /// <returns>The round that counts.</returns>
    private static async Task RoundAsync(SideBySideHandler which, Func<Task> round)
    {
        for (int lost = 0; ; lost++)
        {
            try
            {
                await round();
                return;
            }
            catch (Exception e) when (which == SideBySideHandler.DotNet && lost < 10 && !Ends.IsCancellationRequested && (e as TaskCanceledException ?? e.InnerException) is TaskCanceledException)
            {
                // (the exception itself, or inside that of an Assert.Throws that waited for another)
            }
        }
    }

    /// <summary>Holds that a request failed because its server did nothing with it.</summary>
    /// <param name="sending">The request under way.</param>
    /// <param name="code">The code that the program hears.</param>
    /// <param name="who">What this is about, for a failure's text.</param>
    /// <returns>The check.</returns>
    private static async Task IsToldAsync(Task<HttpResponseMessage> sending, long code, string who)
    {
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => sending);
        Assert.True(failure is { HttpRequestError: HttpRequestError.HttpProtocolError, InnerException: HttpProtocolException told } && told.ErrorCode == code, $"{who}: {failure}");
    }

    /// <summary>A stream that can be read once and does not seek, as a socket's: <see cref="First"/>, a wait, and <see cref="Second"/>.</summary>
    /// <param name="waits">The wait, by the read's token.</param>
    private sealed class Once(Func<CancellationToken, Task> waits) : Stream
    {
        /// <summary>How many reads there were.</summary>
        private int reads;

        /// <inheritdoc/>
        public override bool CanRead => true;

        /// <inheritdoc/>
        public override bool CanSeek => false;

        /// <inheritdoc/>
        public override bool CanWrite => false;

        /// <inheritdoc/>
        public override long Length => throw new NotSupportedException();

        /// <inheritdoc/>
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <inheritdoc/>
        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            int read = ++reads;
            if (read == 2)
            {
                await waits(cancellationToken);
            }

            return read > 2 ? 0 : Encoding.ASCII.GetBytes(read == 1 ? First : Second, buffer.Span);
        }

        /// <inheritdoc/>
        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) => ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        /// <summary>Not asked: every handler reads asynchronously.</summary>
        /// <param name="buffer">Unused.</param>
        /// <param name="offset">Unused.</param>
        /// <param name="count">Unused.</param>
        /// <returns>Never.</returns>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override void Flush()
        {
        }

        /// <inheritdoc/>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
