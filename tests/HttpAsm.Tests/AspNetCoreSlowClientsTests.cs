using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipelines;
using System.Net;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// Apps that are faster than their clients, beside Kestrel: what an app writes waits with the server up to a limit, and from there on the app waits with it, and goes on as its client takes some of it. So a client that reads slowly, or not at all, costs so much memory and no more, and every way to end such a
/// wait leaves the app, the client and the next request in order.
/// </summary>
/// <remarks>
/// <para>A client here has a small receive buffer, or a small window, and reads only when it is asked to (<see cref="PartsClient"/>). What the kernels hold by themselves comes on top of the limit, a few MiB: so an answer has <see cref="Large"/> octets where it is to wait.</para>
/// <para>What an answer's pieces are, and when they come, has <see cref="AspNetCoreStreamingTests"/>. Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificate of the endpoints that have HTTPS.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreSlowClientsTests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>More than the kernels at both ends and the server hold together.</summary>
    private const int Large = 24 << 20;

    /// <summary>What an app writes at a time.</summary>
    private const int Piece = 32 << 10;

    /// <summary>A client's receive buffer.</summary>
    private const int Narrow = 16 << 10;

    /// <summary>Its window over HTTP/2 and HTTP/3.</summary>
    private const uint Window = 64 << 10;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Kestrel and this server as it is by itself, over every version.</summary>
    public static TheoryData<string, LentOver> Everywhere => Of(["kestrel", "httpasm"]);

    /// <summary>Kestrel, and every way this server runs an app, over every version.</summary>
    public static TheoryData<string, LentOver> EveryModel => Of(["kestrel", "inlined", "ring", "ringpool"]);

    /// <summary>The same without the model that runs an app on the worker itself: for apps that block their thread.</summary>
    public static TheoryData<string, LentOver> WhereAnAppMayBlock => Of(["kestrel", "ring", "ringpool"]);

    /// <summary>Some servers over every version.</summary>
    /// <param name="servers">Their names, as <see cref="AspNetCoreApp.Build"/> has them.</param>
    /// <returns>Each with each.</returns>
    private static TheoryData<string, LentOver> Of(string[] servers)
    {
        var all = new TheoryData<string, LentOver>();
        foreach (string server in servers)
            foreach (LentOver over in Enum.GetValues<LentOver>())
                all.Add(server, over);
        return all;
    }

    // ---- the app and its client ----------------------------------------------------------------------------------

    /// <summary>An app at one endpoint.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Over">What the endpoint speaks.</param>
    /// <param name="IsKestrel">Whether it is on Kestrel.</param>
    private sealed record Served(AspNetCoreApp App, LentOver Over, bool IsKestrel) : IAsyncDisposable
    {
        /// <summary>Its port.</summary>
        private int Port { get; } = new Uri(App.Addresses.Single()).Port;

        /// <summary>A client that takes little by itself.</summary>
        /// <returns>It, connected.</returns>
        public PartsClient Slow() => Judging(new(Over, Port, Narrow, Window));

        /// <summary>A client as others are.</summary>
        /// <returns>It, connected.</returns>
        public PartsClient Client() => Judging(new(Over, Port));

        /// <summary>Has a client judge the server's framing as strictly as it can: Kestrel now and then resets a stream twice that its client has reset.</summary>
        /// <param name="client">The client.</param>
        /// <returns>It.</returns>
        private PartsClient Judging(PartsClient client)
        {
            if (client.Two is { } two && IsKestrel)
                two.MayResetTwice = true;
            return client;
        }

        /// <summary>What was logged as an error.</summary>
        public string[] Errors => [.. App.Journal.Lines.Where(static line => line.Level >= LogLevel.Error).Select(static line => $"{line.Text} {line.Error?.GetType().Name}")];

        /// <inheritdoc/>
        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    /// <summary>Starts an app at one endpoint. Skips the test where its server does not speak that version on this machine.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <param name="over">What the endpoint speaks.</param>
    /// <param name="run">The app.</param>
    /// <param name="build">What it says to its builder besides; null: nothing.</param>
    /// <returns>It, started.</returns>
    private async Task<Served> StartAsync(string server, LentOver over, RequestDelegate run, Action<WebApplicationBuilder>? build = null)
    {
        if (over == LentOver.Http3)
            AspNetCoreApp.RequireHttp3Of(server);
        Platform.RequireLinuxX64();
        return new Served(await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, 0, listen => AspNetCoreApp.Speaks(listen, over, certificates.All.Own));
                options.Limits.MinResponseDataRate = null;          // (a client that takes nothing is what the tests are about)
            });
            build?.Invoke(builder);
        }, app => app.Run(run)), over, server == "kestrel");
    }

    /// <summary>The octets of an answer: each says where it stands, so that one which is missing, or comes twice, shows.</summary>
    /// <param name="into">Where to.</param>
    /// <param name="at">Where the first of them stands.</param>
    /// <param name="seed">Another answer's are others.</param>
    private static void Fill(Span<byte> into, long at, int seed = 0)
    {
        for (int i = 0; i < into.Length; i++)
        {
            long where = at + i + seed * 7919L;
            into[i] = (byte)(where ^ (where >> 8) ^ (where >> 16));
        }
    }

    /// <summary>Holds that a client has all of an answer, each octet in its place.</summary>
    /// <param name="answer">The answer.</param>
    /// <param name="length">How long it is.</param>
    /// <param name="seed">As <see cref="Fill"/> has it.</param>
    private static void AssertIs(PartsAnswer answer, long length, int seed = 0)
    {
        Assert.Equal((200, length, PartsEnd.Whole), (answer.Status, answer.Length, answer.End));
        var expected = new byte[length];
        Fill(expected, 0, seed);
        int same = answer.Content.GetBuffer().AsSpan(0, answer.Length).CommonPrefixLength(expected);
        Assert.True(same == length, $"octet {same} of {length} is another one");
    }

    /// <summary>Writes that many octets, piece by piece, and counts them: those that the server has taken, and the piece that waits.</summary>
    /// <param name="context">The request.</param>
    /// <param name="length">How many.</param>
    /// <param name="written">Counts them.</param>
    /// <param name="waits">Whether the app waits for something behind each piece, as one does that reads them from somewhere.</param>
    /// <returns>Over once all are.</returns>
    private static async Task WriteAll(HttpContext context, long length, StrongCount written, bool waits = false)
    {
        var piece = new byte[Piece];
        for (long at = 0; at < length; at += Piece)
        {
            Fill(piece, at);
            written.Add(Math.Min(Piece, length - at));
            await context.Response.Body.WriteAsync(piece.AsMemory(0, (int)Math.Min(Piece, length - at)));
            if (waits)
                await Task.Yield();
        }
    }

    /// <summary>A count that an app keeps and a test reads.</summary>
    private sealed class StrongCount
    {
        /// <summary>It.</summary>
        private long _value;

        /// <summary>It, as it is now.</summary>
        public long Value => Volatile.Read(ref _value);

        /// <summary>Counts more.</summary>
        /// <param name="more">How much.</param>
        public void Add(long more) => Interlocked.Add(ref _value, more);

        /// <summary>Waits until nobody has counted anything for a while, having begun.</summary>
        /// <returns>What it is then.</returns>
        /// <exception cref="TimeoutException">That did not come within half a minute.</exception>
        public async Task<long> StandsStill()
        {
            var clock = Stopwatch.StartNew();
            long before = -1;
            for (int quiet = 0; quiet < 10; before = Value)
            {
                await Task.Delay(30, Ct);
                quiet = Value != 0 && Value == before ? quiet + 1 : 0;
                if (clock.Elapsed > TimeSpan.FromSeconds(30))
                    throw new TimeoutException($"it is {Value}, and goes on");
            }
            return before;
        }
    }

    // ---- the wait -----------------------------------------------------------------------------------------------

    /// <summary>
    /// An app writes more than its client takes: its write waits, whether the app has waited for anything before or not, and also where it waits for something else behind each piece. Once the client reads, the app goes on, and the client gets all of it. (Until 2027-01-02 this server took all that an app wrote,
    /// whoever read it.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAppIsHeldUpByItsClient(string server, LentOver over)
    {
        foreach ((bool waitsFirst, bool waitsEach) in new[] { (false, false), (true, false), (true, true) })
        {
            var written = new StrongCount();
            await using Served served = await StartAsync(server, over, async context =>
            {
                if (waitsFirst)
                    await Task.Yield();
                await WriteAll(context, Large, written, waitsEach);
            });
            using PartsClient client = served.Slow();
            PartsAnswer answer = client.Ask("/");
            long waits = await written.StandsStill();
            Assert.InRange(waits, 1, Large * 3L / 4);
            client.UntilOver(answer);
            AssertIs(answer, Large);
            Assert.Equal(Large, written.Value);
            Assert.Empty(served.Errors);
        }
    }

    /// <summary>
    /// As much of an answer waits as the app says, by either of Kestrel's two settings: with no limit an app is done while its client has not read anything, and with a smaller one it waits sooner. (On Kestrel the limit of the answers counts for nothing, and the one of the sockets for HTTP/1.1 alone, for HTTP/2 and HTTP/3 have
    /// small ones of their own. So that server is asked for what it does.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Everywhere))]
    public async Task AsMuchMayWaitAsTheAppSays(string server, LentOver over)
    {
        if (server == "kestrel" && over is not (LentOver.Http1 or LentOver.Http1Tls))
            Assert.Skip("Kestrel has no setting for this version");
        foreach (bool byTransport in server == "kestrel" ? [true] : new[] { true, false })
        {
            long least = await Waits(null);
            Assert.Equal(Large, least);
            if (byTransport)
                Assert.Equal(Large, await Waits(0));
            long some = await Waits(Large / 2), few = await Waits(1);
            Assert.InRange(few, Piece, Large / 2);
            Assert.InRange(some, Large / 2, Large * 31L / 32);

            // How much an app gets rid of whose client reads nothing.
            async Task<long> Waits(long? limit)
            {
                var written = new StrongCount();
                await using Served served = await StartAsync(server, over, context => WriteAll(context, Large, written), builder =>
                {
                    if (!byTransport)
                        builder.WebHost.ConfigureKestrel(options => options.Limits.MaxResponseBufferSize = limit);
                    else if (over == LentOver.Http3)
#pragma warning disable CA2252 // (Marked as a preview since .NET 6, as all of QUIC was then.)
                        builder.WebHost.UseQuic(quic => quic.MaxWriteBufferSize = limit);
#pragma warning restore CA2252
                    else
                        builder.WebHost.UseSockets(sockets => sockets.MaxWriteBufferSize = limit);
                });
                using PartsClient client = served.Slow();
                PartsAnswer answer = client.Ask("/");
                long waits = await written.StandsStill();
                client.UntilOver(answer);
                AssertIs(answer, Large);
                return waits;
            }
        }
    }

    /// <summary>Of Kestrel's two settings that one counts which an app has changed, and the smaller one where it has changed both; no limit in the words of each.</summary>
    /// <param name="ofAnswers">MaxResponseBufferSize; -1 stands for null.</param>
    /// <param name="ofTransport">MaxWriteBufferSize; -1 stands for null.</param>
    /// <param name="waits">How much may wait; -1 stands for all.</param>
    [Theory]
    [InlineData(65_536, 65_536, 65_536)]
    [InlineData(1_000, 65_536, 1_000)]
    [InlineData(1_000_000, 65_536, 1_000_000)]
    [InlineData(65_536, 1_000, 1_000)]
    [InlineData(65_536, 1_000_000, 1_000_000)]
    [InlineData(1_000, 2_000, 1_000)]
    [InlineData(2_000, 1_000, 1_000)]
    [InlineData(0, 65_536, 0)]
    [InlineData(65_536, 0, -1)]
    [InlineData(-1, 65_536, -1)]
    [InlineData(65_536, -1, -1)]
    [InlineData(-1, -1, -1)]
    [InlineData(-1, 1_000, 1_000)]
    [InlineData(1_000, -1, 1_000)]
    [InlineData(1_000, 0, 1_000)]
    [InlineData(0, 0, 0)]
    public void EitherSettingCounts(long ofAnswers, long ofTransport, long waits) =>
        Assert.Equal(waits < 0 ? long.MaxValue : waits, NativeServer.MostWaiting(ofAnswers < 0 ? null : ofAnswers, ofTransport < 0 ? null : ofTransport));

    /// <summary>A client that takes nothing holds up nobody but itself: with more such answers under way than the server has threads, others get theirs, on connections of their own and, over HTTP/2 and HTTP/3, on the very same.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task ASlowClientHoldsUpNobodyElse(string server, LentOver over)
    {
        var written = new StrongCount();
        await using Served served = await StartAsync(server, over, context => context.Request.Path == "/large" ? WriteAll(context, Large, written) : context.Response.WriteAsync("small"));
        PartsClient[] slow = [.. Enumerable.Range(0, 6).Select(_ => served.Slow())];
        try
        {
            PartsAnswer[] large = [.. slow.Select(static client => client.Ask("/large"))];
            await written.StandsStill();
            for (int i = 0; i < 6; i++)
            {
                using PartsClient other = served.Client();
                Assert.Equal("small", other.UntilOver(other.Ask("/")).Text);
            }
            // (A small answer fits into what a window of its own stream has room for. Kestrel sends one stream's octets behind another's, and has none of a stream's whose window is full.)
            if (over is not (LentOver.Http1 or LentOver.Http1Tls))
                Assert.Equal("small", slow[0].UntilOver(slow[0].Ask("/")).Text);
            foreach ((PartsClient client, PartsAnswer answer) in slow.Zip(large).Take(2))
                AssertIs(client.UntilOver(answer), Large);
        }
        finally
        {
            foreach (PartsClient client in slow)
                client.Dispose();
        }
    }

    // ---- how a wait ends -----------------------------------------------------------------------------------------

    /// <summary>Writes until a write waits, through the answer's writer, whose flushes say how they ended.</summary>
    /// <param name="context">The request.</param>
    /// <param name="written">Counts what was written, the piece that waits among it.</param>
    /// <param name="token">Ends the wait.</param>
    /// <returns>The flush that waits.</returns>
    private static async Task<ValueTask<FlushResult>> FillUp(HttpContext context, StrongCount written, CancellationToken token = default)
    {
        PipeWriter writer = context.Response.BodyWriter;
        while (true)
        {
            Fill(writer.GetSpan(Piece)[..Piece], written.Value);
            writer.Advance(Piece);
            written.Add(Piece);
            ValueTask<FlushResult> flush = writer.FlushAsync(token);
            if (!flush.IsCompleted)
            {
                // (The client's kernel takes some more for a moment.)
                Task<FlushResult> waits = flush.AsTask();
                if (await Task.WhenAny(waits, Task.Delay(300, CancellationToken.None)) != waits)
                    return new(waits);
                await waits;
            }
            Assert.InRange(written.Value, 0, Large);
        }
    }

    /// <summary>
    /// An app ends its wait for the client with a token: its write fails as cancelled, and the client gets no more of the answer and is told so, for nobody knows how much of it there is. What the app writes behind that goes nowhere, and of its request's content it gets no more.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AWaitEndsWithItsToken(string server, LentOver over)
    {
        var told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served served = await StartAsync(server, over, async context =>
        {
            if (context.Request.Path != "/")
            {
                await context.Response.WriteAsync("the next");
                return;
            }
            try
            {
                using var ends = new CancellationTokenSource();
                ValueTask<FlushResult> flush = await FillUp(context, new StrongCount(), ends.Token);
                await ends.CancelAsync();
                string first = await Outcome(flush.AsTask());
                string next = await Outcome(context.Response.Body.WriteAsync(new byte[10], Ct).AsTask());
                string read = await Outcome(context.Request.Body.ReadAsync(new byte[10], Ct).AsTask(), isExact: true);
                told.SetResult($"{first}, {next}, {read}");
            }
            catch (Exception e)
            {
                told.TrySetResult(e.ToString());
            }
        });
        using PartsClient client = served.Slow();
        PartsAnswer answer = client.Ask("/", "POST", content: new string('x', 5000));
        string outcome = await told.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        client.UntilOver(answer);
        Assert.Equal("OperationCanceled, taken, ConnectionAborted: The connection or stream was aborted because a write operation was aborted with a CancellationToken.", outcome);
        Assert.NotEqual(PartsEnd.Whole, answer.End);
        if (over is not (LentOver.Http1 or LentOver.Http1Tls))
        {
            Assert.Equal((PartsEnd.Reset, over == LentOver.Http3 ? 0x102ul : 2), (answer.End, answer.Code));
            Assert.Equal("the next", client.UntilOver(client.Ask("/next")).Text);
        }
        using PartsClient other = served.Client();
        Assert.Equal("the next", other.UntilOver(other.Ask("/next")).Text);
    }

    /// <summary>What became of something.</summary>
    /// <param name="what">It.</param>
    /// <param name="isExact">Whether its message matters, and which of the exceptions that say "cancelled" it is.</param>
    /// <returns>The exception's name, without its end; or "taken".</returns>
    private static async Task<string> Outcome(Task what, bool isExact = false)
    {
        try
        {
            await what.WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
            return "taken";
        }
        catch (Exception e)
        {
            string name = e.GetType().Name.Replace("Exception", "", StringComparison.Ordinal);
            return isExact ? $"{name}: {e.Message}" : e is OperationCanceledException ? "OperationCanceled" : name;
        }
    }

    /// <summary>
    /// The app takes the flush back that waits: it is over at once, what it flushed stays flushed, and the app goes on writing; its client gets all of it. (Here that flush says that it was cancelled, and no other, as its documentation has it; Kestrel 10 has that word get lost, and over HTTP/1.1 and TLS what its
    /// client gets is no TLS any more.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AWaitIsTakenBack(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel" && over == LentOver.Http1Tls, "Kestrel's answer is broken by it");
        var written = new StrongCount();
        var told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        var toldNext = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served served = await StartAsync(server, over, async context =>
        {
            try
            {
                ValueTask<FlushResult> flush = await FillUp(context, written);
                context.Response.BodyWriter.CancelPendingFlush();
                FlushResult result = await flush.AsTask().WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
                told.SetResult($"{(result.IsCanceled ? "cancelled" : "flushed")}{(result.IsCompleted ? ", completed" : "")}");
            }
            catch (Exception e)
            {
                told.TrySetResult(e.ToString());
                throw;
            }
            var last = new byte[Piece];
            Fill(last, written.Value);
            written.Add(Piece);
            toldNext.SetResult((await context.Response.BodyWriter.WriteAsync(last)).IsCanceled);
        });
        using PartsClient client = served.Slow();
        PartsAnswer answer = client.Ask("/");
        string outcome = await told.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        client.UntilOver(answer);
        Assert.Equal(server == "kestrel" ? "flushed" : "cancelled", outcome);
        Assert.False(await toldNext.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct), "the flush behind it was cancelled as well");
        AssertIs(answer, written.Value);
    }

    /// <summary>
    /// A client leaves in the middle of an answer whose app waits for it: the wait is over, and the flush says that nobody reads any more; what the app writes behind that is taken, and goes nowhere, and no memory is kept for it. Nothing of it is an error, and nothing of the request is left behind. (Kestrel's flush
    /// that waited does not say so, and over HTTP/1.1 no other does.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AWaitEndsWithItsClient(string server, LentOver over)
    {
        bool isOne = over is LentOver.Http1 or LentOver.Http1Tls;
        foreach (bool whole in isOne ? [true] : new[] { true, false })
        {
            var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
            await using Served served = await StartAsync(server, over, async context =>
            {
                if (context.Request.Path != "/")
                {
                    await context.Response.WriteAsync("the next");
                    return;
                }
                try
                {
                    ValueTask<FlushResult> flush = await FillUp(context, new StrongCount());
                    waiting.SetResult();
                    FlushResult result = await flush.AsTask().WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
                    FlushResult next = await context.Response.BodyWriter.WriteAsync(new byte[10]);
                    var piece = new byte[Piece];
                    long before = GC.GetTotalAllocatedBytes(precise: true);
                    for (int i = 0; i < (64 << 20) / Piece; i++)
                        await context.Response.Body.WriteAsync(piece);
                    long kept = GC.GetTotalAllocatedBytes(precise: true) - before;
                    told.SetResult($"{result.IsCompleted}, {next.IsCompleted}{(kept < 16 << 20 ? "" : $", {kept} octets of memory for what nobody gets")}");
                }
                catch (Exception e)
                {
                    told.TrySetResult(e.ToString());
                }
            });
            using (PartsClient client = served.Slow())
            {
                PartsAnswer answer = client.Ask("/");
                await waiting.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
                if (whole)
                    client.Abort();                     // (the connection goes)
                else
                {
                    client.Cancel(answer);              // (this answer is not wanted, and the connection stays)
                    Assert.Equal("the next", client.UntilOver(client.Ask("/next")).Text);
                }
                string outcome = await told.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
                Assert.Contains(outcome, server != "kestrel" ? ["True, True"] : isOne ? ["False, False"] : new[] { "False, True", "False, False" });
            }
            using PartsClient other = served.Client();
            Assert.Equal("the next", other.UntilOver(other.Ask("/next")).Text);
            Assert.Empty(served.Errors);
        }
    }

    /// <summary>
    /// An app that never has to wait for its client, for it says little at a time, hears all the same that it is gone: a flush says so. And as the app ends for that, in the way that apps do, with an <see cref="OperationCanceledException"/> or an <see cref="IOException"/>, that is no error, and no log calls it one.
    /// </summary>
    /// <param name="server">The server. (On Kestrel the app hears it of its RequestAborted.)</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    /// <exception cref="OperationCanceledException">The app's own, which its server catches: it never reaches the test.</exception>
    /// <exception cref="IOException">The same.</exception>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AnAppThatNeverWaitsHearsThatItsClientIsGone(string server, LentOver over)
    {
        TaskCompletionSource<string> told = null!;
        bool isCancelled = false;
        await using Served served = await StartAsync(server, over, async context =>
        {
            var clock = Stopwatch.StartNew();
            while (clock.Elapsed < TimeSpan.FromSeconds(20))
            {
                FlushResult result = await context.Response.BodyWriter.WriteAsync("tick"u8.ToArray(), CancellationToken.None);
                if (result.IsCompleted || (server == "kestrel" && context.RequestAborted.IsCancellationRequested))
                {
                    told.SetResult("gone");
                    throw isCancelled ? new OperationCanceledException() : new IOException("nobody is there");
                }
                await Task.Delay(1, CancellationToken.None);
            }
            told.SetResult("never heard");
        });
        int ended = 0;
        foreach (bool cancelled in new[] { true, false })
            foreach (bool whole in over is LentOver.Http1 or LentOver.Http1Tls ? [true] : new[] { true, false })
            {
                isCancelled = cancelled;
                told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
                using PartsClient client = served.Client();
                PartsAnswer answer = client.Ask("/");
                client.UntilHas(answer, 4);
                if (whole)
                    client.Abort();
                else
                    client.Cancel(answer);
                Assert.Equal("gone", await told.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct));
                ended++;
                Assert.True(SpinWait.SpinUntil(() => served.App.Journal.Lines.Count(static line => line.Text.StartsWith("Request finished", StringComparison.Ordinal)) == ended, 20_000), "the request never ended");
            }
        Assert.Empty(served.Errors);
    }

    /// <summary>
    /// An app that blocks its thread until its client has taken enough, as one does that writes synchronously, or waits for a task with Wait(): it is held up, by its first write already where that one is large, and goes on, though on this server the thread may be the one that takes the worker's events. But a synchronous write
    /// does not wait on that very thread, which others wait for. (Nor where the app runs on the worker itself: that one sends, and would wait for itself.)
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(WhereAnAppMayBlock))]
    public async Task AnAppMayBlockItsThread(string server, LentOver over)
    {
        StrongCount written = null!;
        await using Served served = await StartAsync(server, over, context =>
        {
            context.Features.GetRequiredFeature<IHttpBodyControlFeature>().AllowSynchronousIO = true;
            string way = context.Request.Path.Value!;
            var piece = new byte[way.EndsWith("large", StringComparison.Ordinal) ? Large / 4 : Piece];
            for (long at = 0; at < Large; at += piece.Length)
            {
                Fill(piece, at);
                written.Add(piece.Length);
                if (way.StartsWith("/synchronously", StringComparison.Ordinal))
                    context.Response.Body.Write(piece);
                else
                    context.Response.Body.WriteAsync(piece).AsTask().Wait(CancellationToken.None);
            }
            return Task.CompletedTask;
        });
        foreach (string way in new[] { "/synchronously", "/waiting", "/synchronously-large", "/waiting-large" })
        {
            written = new StrongCount();
            using PartsClient client = served.Slow();
            PartsAnswer answer = client.Ask(way);
            bool waits = server != "ring" || way.StartsWith("/waiting", StringComparison.Ordinal);
            Assert.InRange(await written.StandsStill(), waits ? 1 : Large, waits ? Large * 3L / 4 : Large);
            client.UntilOver(answer);
            AssertIs(answer, Large);
        }
        Assert.Empty(served.Errors);
    }

    /// <summary>The same app under the model that runs it on the worker: its synchronous writes are taken without a wait, and all of it leaves once it is done.</summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public async Task ASynchronousWriteNeverWaitsOnTheWorker(LentOver over)
    {
        var written = new StrongCount();
        await using Served served = await StartAsync("inlined", over, context =>
        {
            var piece = new byte[Piece];
            for (long at = 0; at < Large; at += Piece)
            {
                Fill(piece, at);
                context.Response.Body.Write(piece);
                written.Add(Piece);
            }
            return Task.CompletedTask;
        }, static builder => builder.WebHost.ConfigureKestrel(static options => options.AllowSynchronousIO = true));
        using PartsClient client = served.Slow();
        PartsAnswer answer = client.Ask("/");
        Assert.Equal(Large, await written.StandsStill());
        client.UntilOver(answer);
        AssertIs(answer, Large);
    }

    /// <summary>
    /// An app completes its answer while a flush of it still waits for the client: that one is over with it, for nobody would tell it anything any more, and the client gets all of it.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AWaitEndsWithTheAnswer(string server, LentOver over)
    {
        var written = new StrongCount();
        var told = new TaskCompletionSource<string>(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served served = await StartAsync(server, over, async context =>
        {
            try
            {
                ValueTask<FlushResult> flush = await FillUp(context, written);
                // (Kestrel's completion may itself wait for the client.)
                Task completes = context.Response.CompleteAsync();
                if (server != "kestrel")
                    await completes.WaitAsync(TimeSpan.FromSeconds(20), CancellationToken.None);
                told.SetResult(server == "kestrel" ? "taken" : await Outcome(flush.AsTask()));
                await completes;
            }
            catch (Exception e)
            {
                told.TrySetResult(e.ToString());
            }
        });
        using PartsClient client = served.Slow();
        PartsAnswer answer = client.Ask("/");
        Assert.Equal("taken", await told.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct));
        client.UntilOver(answer);
        AssertIs(answer, written.Value);
    }

    /// <summary>Several writes of one app's wait at once, and end together as its client reads: none is forgotten.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task SeveralWaitAtOnce(string server, LentOver over)
    {
        var written = new StrongCount();
        var waiting = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served served = await StartAsync(server, over, async context =>
        {
            ValueTask<FlushResult> first = await FillUp(context, written);
            // (A second flush beside the first, which a pipe's writer allows as long as they come one behind the other.)
            Task<FlushResult>[] more = server == "kestrel" ? [] : [context.Response.BodyWriter.FlushAsync().AsTask(), context.Response.BodyWriter.FlushAsync().AsTask()];
            waiting.SetResult();
            await Task.WhenAll([first.AsTask(), .. more]);
        });
        using PartsClient client = served.Slow();
        PartsAnswer answer = client.Ask("/");
        await waiting.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        client.UntilOver(answer);
        AssertIs(answer, written.Value);
    }

    // ---- a stop --------------------------------------------------------------------------------------------------

    /// <summary>An app stops while an answer is under way, whose client reads: the stop waits for it, and the client gets all of it.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task AStopWaitsForAnswersThatAreUnderWay(string server, LentOver over)
    {
        var goOn = new SemaphoreSlim(0);
        await using Served served = await StartAsync(server, over, async context =>
        {
            await context.Response.WriteAsync("one");
            await goOn.WaitAsync(CancellationToken.None);
            await context.Response.WriteAsync("two");
            await goOn.WaitAsync(CancellationToken.None);
            await context.Response.WriteAsync("three");
        });
        using PartsClient client = served.Client();
        PartsAnswer answer = client.Ask("/");
        client.UntilHas(answer, 3);
        Task stop = served.App.StopAsync();
        client.Rest(300);
        Assert.False(stop.IsCompleted, "the stop did not wait for the answer");
        goOn.Release();
        client.UntilHas(answer, 6);
        goOn.Release();
        client.UntilOver(answer);
        Assert.Equal(("onetwothree", PartsEnd.Whole), (answer.Text, answer.End));
        client.Abort();                                         // (it has what it came for. Kestrel's stop waits for the client's own end over HTTP/3)
        await stop.WaitAsync(TimeSpan.FromSeconds(20), Ct);
        Assert.Empty(served.Errors);
    }

    // ---- many ----------------------------------------------------------------------------------------------------

    /// <summary>
    /// Many clients with many requests each, whose answers come in pieces of any length, as fast as their apps write or with waits between, while some of the clients leave in the middle and some read slowly: each gets what is its own, every octet in its place, and its connection goes on.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(EveryModel))]
    public async Task ManyGetWhatIsTheirs(string server, LentOver over)
    {
        Assert.SkipWhen(server == "kestrel" && over == LentOver.Http3, ".NET's QUIC lets one of so many answers stand still now and then");
        const int clients = 12, rounds = 25;
        int seed = Random.Shared.Next();
        var failed = new ConcurrentQueue<string>();
        long answered = 0;
        await using Served served = await StartAsync(server, over, async context =>
        {
            // "/length/seed": that many octets, in pieces that the seed says.
            string[] parts = context.Request.Path.Value!.Split('/');
            int length = int.Parse(parts[1], CultureInfo.InvariantCulture), own = int.Parse(parts[2], CultureInfo.InvariantCulture);
            var random = new Random(own);
            if (random.Next(3) == 0)
                context.Response.ContentLength = length;
            bool rents = random.Next(2) == 0;
            for (int at = 0; at < length;)
            {
                // (A last piece that is counted and not flushed leaves with the app's end here. On Kestrel that is not so everywhere: over HTTP/3 it is lost, and over HTTP/1.1 a client that was told the length waits for it.)
                int count = Math.Min(length - at, random.Next(4) switch { 0 => random.Next(1, 20), 1 => random.Next(1, 3000), 2 => random.Next(1, 20_000), _ => random.Next(1, 100_000) });
                if (rents)
                {
                    PipeWriter writer = context.Response.BodyWriter;
                    Fill(writer.GetSpan(count)[..count], at, own);
                    writer.Advance(count);
                    if (random.Next(3) != 0 || (server == "kestrel" && at + count == length))
                        await writer.FlushAsync(context.RequestAborted);
                }
                else
                {
                    var piece = new byte[count];
                    Fill(piece, at, own);
                    await context.Response.Body.WriteAsync(piece);
                }
                at += count;
                if (random.Next(6) == 0)
                    await Task.Yield();
                if (random.Next(40) == 0)
                    await Task.Delay(1);
            }
        });
        await Task.WhenAll(Enumerable.Range(0, clients).Select(number => OwnThread.Run(() =>
        {
            var random = new Random(seed + number);
            PartsClient? client = null;
            try
            {
                for (int round = 0; round < rounds; round++)
                {
                    client ??= random.Next(3) == 0 ? served.Slow() : served.Client();
                    int together = over is LentOver.Http1 or LentOver.Http1Tls ? 1 : random.Next(1, 6);
                    (int Length, int Own, PartsAnswer Answer)[] asked = [.. Enumerable.Range(0, together).Select(_ =>
                    {
                        int length = random.Next(5) switch { 0 => 0, 1 => random.Next(1, 100), 2 => random.Next(1, 20_000), 3 => random.Next(1, 200_000), _ => random.Next(1, 1_000_000) }, own = random.Next(1, 1_000_000);
                        return (length, own, client.Ask($"/{length}/{own}"));
                    })];
                    if (random.Next(8) == 0)
                    {
                        // (In the middle of them, and without a word.)
                        client.UntilBegun(asked[0].Answer);
                        client.Abort();
                        client = null;
                        continue;
                    }
                    foreach ((int length, int own, PartsAnswer answer) in asked)
                    {
                        client.UntilOver(answer);
                        AssertIs(answer, length, own);
                        Interlocked.Increment(ref answered);
                    }
                }
            }
            catch (Exception e)
            {
                failed.Enqueue($"client {number}: {e}");
            }
            finally
            {
                client?.Dispose();
            }
        })));
        Assert.True(failed.IsEmpty, $"seed {seed}:\n{string.Join("\n", failed)}");
        Assert.InRange(Interlocked.Read(ref answered), clients * rounds / 2, long.MaxValue);
        Assert.Empty(served.Errors);
    }
}
