using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Quic;
using System.Net.Sockets;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Internal;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace HttpAsm.Tests;

/// <summary>
/// How long an app's clients are waited for, by Kestrel's own settings: HandshakeTimeout, KeepAliveTimeout, RequestHeadersTimeout, MinRequestBodyDataRate, MinResponseDataRate, and the PINGs of HTTP/2. The same app on both servers, and the same client
/// at both, which does everything up to the one thing that it owes: what becomes of it is the same, or said here where it is not.
/// </summary>
/// <remarks>
/// <para>Until 2027-01-01 the server refused to start where an app had changed one of these, and waited a minute for everything.</para>
/// <para>Kestrel looks at its connections once a second and gives each limit a second more; this server is late by a sixteenth of one at the most. What is held here of both is that nobody is cut before the time that the app has given. How exact the library is
/// has <see cref="TimeLimitsTests"/> and <see cref="Http2AliveTests"/>. Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// <para>Footgun: where an app says <see cref="Timeout.InfiniteTimeSpan"/>, Kestrel 10 ends the connection at its next look, within a second (its deadline overflows: dotnet/aspnetcore 69692, mended for .NET 12), and fails every handshake
/// (CancelAfter takes no such time). So an hour stands for "no limit" where both servers are asked the same; <see cref="NoLimit"/>.</para>
/// <para>Kestrel's HTTP/3 needs a msquic: where the machine has none, this server alone is held to what is said here of that version.</para>
/// </remarks>
/// <param name="certificates">The certificate of the endpoint that has HTTPS.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreTimesTests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>What "/large" is answered with: over HTTP/3 with the first of it, as long as that has to be.</summary>
    private static readonly byte[] s_large = Lent.Octets(Debtor.Large, 7);

    /// <summary>That much of it.</summary>
    /// <param name="over">The version.</param>
    /// <returns>The content.</returns>
    private static ReadOnlyMemory<byte> LargeOver(LentOver over) => s_large.AsMemory(0, Debtor.LargeOver(over));

    /// <summary>A time that no test lives to see: for a limit that is not to count.</summary>
    private static readonly TimeSpan s_anHour = TimeSpan.FromHours(1);

    /// <summary>"No limit", in the words that a server understands.</summary>
    /// <param name="server">The server.</param>
    /// <returns>What the documentation has for it; for Kestrel, which takes that for "now", an hour.</returns>
    private static TimeSpan NoLimit(string server) => server == "kestrel" ? s_anHour : Timeout.InfiniteTimeSpan;

    /// <summary>An app at one endpoint.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Port">The endpoint's port.</param>
    private sealed record Served(AspNetCoreApp App, int Port) : IAsyncDisposable
    {
        /// <inheritdoc/>
        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    /// <summary>Starts an app whose endpoint speaks one version, in the clear or over HTTPS, and which answers as a <see cref="Debtor"/>'s server does.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <param name="over">The version.</param>
    /// <param name="limits">What the app says of its limits.</param>
    /// <param name="handshake">Its time for a handshake; null: it says nothing of that.</param>
    /// <param name="run">The app; null: one that answers as above.</param>
    /// <returns>It, started.</returns>
    private async Task<Served> StartAsync(string server, LentOver over, Action<KestrelServerLimits> limits, TimeSpan? handshake = null, RequestDelegate? run = null)
    {
        AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(options =>
        {
            options.Listen(IPAddress.Loopback, 0, listen =>
            {
                listen.Protocols = over is LentOver.Http1 or LentOver.Http1Tls ? HttpProtocols.Http1 : over is LentOver.Http3 ? HttpProtocols.Http3 : HttpProtocols.Http2;
                if (over is LentOver.Http1Tls or LentOver.Http2Tls or LentOver.Http3)
                    listen.UseHttps(certificates.All.Own, https => https.HandshakeTimeout = handshake ?? https.HandshakeTimeout);
            });
            limits(options.Limits);
        }), app => app.Run(run ?? Answer));
        return new Served(app, new Uri(Assert.Single(app.Addresses)).Port);

        async Task Answer(HttpContext context)
        {
            ReadOnlyMemory<byte> answer = LargeOver(over);
            if (context.Request.Path != "/large")
            {
                using var content = new MemoryStream();
                await context.Request.Body.CopyToAsync(content, Ct);
                answer = Encoding.ASCII.GetBytes(content.Length.ToString(CultureInfo.InvariantCulture));
            }
            context.Response.ContentLength = answer.Length;
            await context.Response.Body.WriteAsync(answer, Ct);
        }
    }

    /// <summary>An app's limits: one time for what is owed, and another for everything else.</summary>
    /// <param name="limits">The limits.</param>
    /// <param name="owed">What is owed.</param>
    /// <param name="its">Its time; <see cref="NoLimit"/>: none. Where a pace is asked for, it is one that nobody keeps, so that this is its grace.</param>
    /// <param name="others">The others'.</param>
    private static void Limit(KestrelServerLimits limits, Owed owed, TimeSpan its, TimeSpan others)
    {
        TimeSpan For(params Owed[] any) => any.Contains(owed) ? its : others;
        static MinDataRate? Rate(TimeSpan grace) => grace == Timeout.InfiniteTimeSpan || grace == s_anHour ? null : new MinDataRate(1_000_000_000, grace);
        limits.KeepAliveTimeout = For(Owed.FirstRequest, Owed.NextRequest);
        limits.RequestHeadersTimeout = For(Owed.Head);
        limits.MinRequestBodyDataRate = Rate(For(Owed.Content));
        limits.MinResponseDataRate = Rate(For(Owed.Answer, Owed.Window, Owed.ConnectionWindow));
    }

    /// <summary>Runs something at both servers, for each thing that a client of a version may owe, all at once, for most of it is waiting. (Over HTTP/3 at Kestrel only where there is a msquic.)</summary>
    /// <param name="over">The version.</param>
    /// <param name="one">What is done: it gives what went wrong, or null.</param>
    /// <returns>The end of all of them. It fails with everything that went wrong.</returns>
    private static async Task ForEach(LentOver over, Func<string, Owed, Task<string?>> one)
    {
        string[] servers = over != LentOver.Http3 || QuicListener.IsSupported ? ["kestrel", "httpasm"] : ["httpasm"];
        string?[] wrong = await Task.WhenAll(servers.SelectMany(server => Debtor.MayOwe(over).Select(owed => OwnThread.Run(() => Told(server, owed, one).GetAwaiter().GetResult()))));
        if (wrong.Any(static what => what is not null))
            Assert.Fail(string.Join("\n", wrong.OfType<string>()));

        // (What is thrown says neither which server it was nor what was owed.)
        static async Task<string?> Told(string server, Owed owed, Func<string, Owed, Task<string?>> one)
        {
            try
            {
                return await one(server, owed) is { } what ? $"{server}, {owed}: {what}" : null;
            }
            catch (Exception e)
            {
                return $"{server}, {owed}: {e}";
            }
        }
    }

    // ---- each limit by itself --------------------------------------------------------------------------------

    /// <summary>How Kestrel ends a connection over HTTP/2 whose client is too slow for it, in <see cref="Comes"/>' words.</summary>
    private const string KestrelsEnd = "GOAWAY 2, closed|GOAWAY 2, reset|reset";

    /// <summary>What a client meets whose time is over.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    /// <param name="owed">What it owed.</param>
    /// <returns>In <see cref="Debtor.End"/>'s words; with a "|" between where it is now one thing and then the other.</returns>
    private static string Comes(string server, LentOver over, Owed owed) => over == LentOver.Http3 ? ComesOverHttp3(server, owed) : (server, over is LentOver.Http1 or LentOver.Http1Tls, owed) switch
    {
        (_, _, Owed.Handshake) => "closed",
        (_, true, Owed.FirstRequest or Owed.NextRequest) => "closed",
        (_, true, Owed.Head or Owed.Content) => "408, closed",
        (_, _, Owed.Answer) => "reset",
        (_, _, Owed.FirstRequest or Owed.NextRequest) => "GOAWAY 0, closed",
        // Kestrel's GOAWAY is lost as a rule, for the reset that it sends behind it overtakes it at the client.
        ("kestrel", _, Owed.Head) => KestrelsEnd,
        (_, _, Owed.Head) => "GOAWAY 2, closed",
        // One request's content is too slow: until 10.0.15 Kestrel ended its connection, and every other request on it; now it resets that one. This server tells its client why as well.
        ("kestrel", _, Owed.Content) => $"RST_STREAM 2, goes on|{KestrelsEnd}",
        (_, _, Owed.Content) => "408, RST_STREAM 0, goes on",
        // And for an answer that nobody takes Kestrel does end the connection, where this server resets the one.
        ("kestrel", _, _) => KestrelsEnd,
        _ => "RST_STREAM 8, goes on",
    };

    /// <summary><see cref="Comes"/> over HTTP/3, where both tell an idle client the same.</summary>
    /// <param name="server">The server.</param>
    /// <param name="owed">What was owed.</param>
    /// <returns>As there, "|" and all.</returns>
    private static string ComesOverHttp3(string server, Owed owed) => (server, owed) switch
    {
        // (Kestrel hands a connection to HTTP once its handshake is over, and HandshakeTimeout is nothing to it here: .NET's QUIC ends it behind ten seconds, whatever the app says.)
        ("kestrel", Owed.Handshake) => "closed 0xb",
        (_, Owed.Handshake) => "closed 0x0",
        // (Kestrel's GOAWAY may be lost, or come where there is none as a rule: msquic sends nothing more of a stream once its connection is closed.)
        ("kestrel", Owed.FirstRequest) => "GOAWAY 0, closed 0x100|closed 0x100",
        ("kestrel", Owed.NextRequest) => "GOAWAY 4, closed 0x100|closed 0x100",
        (_, Owed.FirstRequest) => "GOAWAY 0, closed 0x100",
        (_, Owed.NextRequest) => "GOAWAY 4, closed 0x100",
        // Kestrel resets a request that gets no further. This server tells its client why, as it does over the other versions.
        ("kestrel", Owed.Head) => "STOP_SENDING 0x10b, RESET_STREAM 0x10b, goes on",
        // (Of a content it asks for no more in two places, and whichever is first has the word: H3_REQUEST_CANCELLED, or H3_NO_ERROR in about every second run.)
        ("kestrel", Owed.Content) => "STOP_SENDING 0x10c, RESET_STREAM 0x10c, goes on|STOP_SENDING 0x100, RESET_STREAM 0x10c, goes on",
        (_, Owed.Head or Owed.Content) => "408, STOP_SENDING 0x100, goes on",
        // And for an answer that nobody takes Kestrel ends the connection, with every other request on it.
        ("kestrel", _) => "closed 0x102|GOAWAY 4, closed 0x102",
        _ => "RESET_STREAM 0x10c, goes on",
    };

    /// <summary>
    /// With a limit for one thing and for nothing else, whoever owes that one is cut, once its time is over and not before, and hears the same from both servers.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public async Task EachLimitIsForWhatItSays(LentOver over)
    {
        Platform.RequireLinuxX64();
        TimeSpan limit = TimeSpan.FromMilliseconds(1_500);
        await ForEach(over, async (server, owed) =>
        {
            await using Served app = await StartAsync(server, over, limits => Limit(limits, owed, limit, NoLimit(server)), owed == Owed.Handshake ? limit : NoLimit(server));
            using var client = new Debtor(over, app.Port, owed);
            if (owed == Owed.Answer)
                Pause.AtLeast(6_000);                                      // (who reads to see the end takes the answer: both have cut it by then)
            string end;
            try
            {
                end = client.End();
            }
            catch (TimeoutException) when (server == "kestrel" && over == LentOver.Http3 && owed == Owed.Handshake)
            {
                return null;                                               // (.NET's QUIC gives such a client up now and then without a word: in four runs of fourteen beside a busy machine, on 2027-01-01)
            }
            long took = client.Took;
            return Comes(server, over, owed).Split('|').Contains(end) && took >= limit.TotalMilliseconds ? null : $"{end}, after {took} ms";
        });
    }

    /// <summary>
    /// And with no limit for one thing and little time for all the others, whoever owes that one is waited for, and served in the end, by both.
    /// </summary>
    /// <param name="over">The version.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(LentOver.Http1)]
    [InlineData(LentOver.Http1Tls)]
    [InlineData(LentOver.Http2)]
    [InlineData(LentOver.Http2Tls)]
    [InlineData(LentOver.Http3)]
    public async Task WhatHasNoLimitIsWaitedFor(LentOver over)
    {
        Platform.RequireLinuxX64();
        TimeSpan others = TimeSpan.FromSeconds(2);
        await ForEach(over, async (server, owed) =>
        {
            for (int attempt = 0; attempt < 5; attempt++)
            {
                await using Served app = await StartAsync(server, over, limits => Limit(limits, owed, NoLimit(server), others), owed == Owed.Handshake ? NoLimit(server) : TimeSpan.FromSeconds(10));
                Debtor client;
                try
                {
                    client = new Debtor(over, app.Port, owed);
                }
                catch (Exception e) when (e is IOException or SocketException)
                {
                    continue;                                              // (cut on the way there, by a machine that held it up)
                }
                using (client)
                {
                    bool waits = client.Waits(5_000);
                    if (client.Began > others.TotalMilliseconds / 2)
                        continue;
                    if (!waits)
                        return "cut";
                    if (owed == Owed.Handshake && over != LentOver.Http3)
                        return null;                                       // (it was none)
                    int status;
                    byte[] content;
                    try
                    {
                        (status, content) = client.Pays();
                    }
                    catch (TimeoutException) when (server == "kestrel" && over == LentOver.Http3)
                    {
                        continue;                                          // (and an answer of .NET's QUIC stands still now and then, behind some 800 of its 1,700 packets, with a client that has acknowledged them all: in one of those runs)
                    }
                    return status == 200 && (Debtor.Served(owed) is { } text ? Encoding.ASCII.GetString(content) == text : content.AsSpan().SequenceEqual(LargeOver(over).Span)) ? null : $"{status}, {content.Length} octets";
                }
            }
            return "the machine held it up, each time";
        });
    }

    // ---- HTTP/2's PINGs --------------------------------------------------------------------------------------

    /// <summary>
    /// A client that says nothing while its request is with the app is asked for a sign of life where the app wants that (KeepAlivePingDelay); one that gives it gets its answer, and one that does not is given up (KeepAlivePingTimeout).
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="answers">Whether it gives one.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", true)]
    [InlineData("kestrel", false)]
    [InlineData("inlined", true)]
    [InlineData("inlined", false)]
    [InlineData("ring", true)]
    [InlineData("ring", false)]
    public async Task ASilentClientIsAskedWhetherItIsThere(string server, bool answers)
    {
        Platform.RequireLinuxX64();
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served app = await StartAsync(server, LentOver.Http2, static limits => (limits.Http2.KeepAlivePingDelay, limits.Http2.KeepAlivePingTimeout) = (TimeSpan.FromSeconds(1), TimeSpan.FromSeconds(1)), run: async context =>
        {
            await release.Task.WaitAsync(Ct);
            context.Response.ContentLength = 4;
            await context.Response.WriteAsync("late", Ct);
        });
        try
        {
            using var client = new H2Connection(app.Port) { AnswerPings = answers };
            long began = Environment.TickCount64;
            client.SendRequest(1);
            H2Frame question = client.Expect(H2Connection.Ping);
            Assert.Equal((0, 8), (question.Flags, question.Payload.Length));
            Assert.True(Environment.TickCount64 - began >= 1_000);
            if (!answers)
            {
                Assert.Equal(H2Connection.InternalError, client.ExpectGoAway());
                Assert.True(Environment.TickCount64 - began >= 2_000);
                return;
            }
            client.Expect(H2Connection.Ping);
            client.Expect(H2Connection.Ping);
            release.SetResult();
            Assert.Equal("late", Encoding.ASCII.GetString(client.ReadResponse(1).Body));
        }
        finally
        {
            release.TrySetResult();
        }
    }

    /// <summary>
    /// A client's own PINGs keep its connection while it has no request, past KeepAliveTimeout: that is what gRPC's clients send them for. One that sends none loses it.
    /// </summary>
    /// <returns>The test.</returns>
    /// <remarks>.NET's client looks once a second whether a PING is due, so with a delay of one second it sends one every two at the worst. (Until 2027-01-01 the servers closed after two seconds here, and on a busy machine Kestrel was sooner now and then.)</remarks>
    [Fact]
    public async Task AClientsPingsKeepItsConnection()
    {
        Platform.RequireLinuxX64();
        (string Server, bool Pings)[] cases = [("kestrel", true), ("kestrel", false), ("httpasm", true), ("httpasm", false)];
        int[] connections = await Task.WhenAll(cases.Select(one => ConnectionsOfAnIdleClientAsync(one.Server, one.Pings)));
        Assert.Equal([1, 2, 1, 2], connections);
    }

    /// <summary>A client of .NET's asks for something, has nothing to ask for in two and a half times KeepAliveTimeout, and asks again.</summary>
    /// <param name="server">The server.</param>
    /// <param name="pings">Whether it sends PINGs meanwhile.</param>
    /// <returns>How many connections it needed.</returns>
    private async Task<int> ConnectionsOfAnIdleClientAsync(string server, bool pings)
    {
        await using Served app = await StartAsync(server, LentOver.Http2, static limits => limits.KeepAliveTimeout = TimeSpan.FromSeconds(4));
        int connections = 0;
        using var client = new HttpClient(new SocketsHttpHandler
        {
            UseProxy = false,
            KeepAlivePingPolicy = HttpKeepAlivePingPolicy.Always, KeepAlivePingDelay = pings ? TimeSpan.FromSeconds(1) : Timeout.InfiniteTimeSpan, KeepAlivePingTimeout = TimeSpan.FromSeconds(20),
            ConnectCallback = async (context, token) =>
            {
                Interlocked.Increment(ref connections);
                var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                try
                {
                    await socket.ConnectAsync(context.DnsEndPoint, token);
                    return new NetworkStream(socket, ownsSocket: true);
                }
                catch
                {
                    socket.Dispose();
                    throw;
                }
            },
        })
        {
            DefaultRequestVersion = HttpVersion.Version20, DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact, Timeout = TimeSpan.FromSeconds(60),
        };
        var address = new Uri($"http://127.0.0.1:{app.Port}/");
        Assert.Equal("0", await client.GetStringAsync(address, Ct));
        await Task.Delay(10_000, Ct);
        Assert.Equal("0", await client.GetStringAsync(address, Ct));
        return connections;
    }

    // ---- what the library is told ----------------------------------------------------------------------------

    /// <summary>Kestrel's limits in the library's words, each the default as well: nothing is left to the library's own, which are others.</summary>
    [Fact]
    public void TheLibraryIsToldAllOfIt()
    {
        HttpAsmServerTimes own = NativeServer.TimesOf(new KestrelServerLimits());
        Assert.Equal((0u, 130_000u, 30_000u, 240u, 5_000u, 240u, 5_000u, 0u), (own.HandshakeMs, own.KeepAliveMs, own.HeadMs, own.BodyRate, own.BodyGraceMs, own.AnswerRate, own.AnswerGraceMs, own.Reserved));
        HttpAsmServerTimes none = NativeServer.TimesOf(new KestrelServerLimits
        {
            KeepAliveTimeout = Timeout.InfiniteTimeSpan, RequestHeadersTimeout = TimeSpan.MaxValue, MinRequestBodyDataRate = null, MinResponseDataRate = null,
        });
        Assert.Equal((ServerTimes.NoLimit, ServerTimes.NoLimit, ServerTimes.NoLimit, 0u, ServerTimes.NoLimit, 0u), (none.KeepAliveMs, none.HeadMs, none.BodyRate, none.BodyGraceMs, none.AnswerRate, none.AnswerGraceMs));
        // (Kestrel's setters make TimeSpan.MaxValue of an infinite time themselves. Should one of them hand it on as it is, that is no limit either, and not a moment.)
        Assert.Equal(ServerTimes.NoLimit, NativeServer.Milliseconds(Timeout.InfiniteTimeSpan));
        // A time is never shorter than the app said, and never nothing, which would be the library's default. A rate is never more than it said.
        HttpAsmServerTimes odd = NativeServer.TimesOf(new KestrelServerLimits
        {
            KeepAliveTimeout = TimeSpan.FromTicks(1), RequestHeadersTimeout = TimeSpan.FromMilliseconds(1_000.1),
            MinRequestBodyDataRate = new MinDataRate(1.9, TimeSpan.FromSeconds(1.5)), MinResponseDataRate = new MinDataRate(double.MaxValue, TimeSpan.FromDays(100)),
        });
        Assert.Equal((1u, 1_001u, 1u, 1_500u, ServerTimes.NoLimit - 1, ServerTimes.NoLimit), (odd.KeepAliveMs, odd.HeadMs, odd.BodyRate, odd.BodyGraceMs, odd.AnswerRate, odd.AnswerGraceMs));
        // With a debugger nobody is cut for being slow, whatever the app says: as on Kestrel.
        HttpAsmServerTimes watched = NativeServer.TimesOf(new KestrelServerLimits { KeepAliveTimeout = TimeSpan.FromSeconds(1) }, isDebugged: true);
        Assert.Equal((none.KeepAliveMs, none.HeadMs, none.BodyRate, none.BodyGraceMs, none.AnswerRate, none.AnswerGraceMs), (watched.KeepAliveMs, watched.HeadMs, watched.BodyRate, watched.BodyGraceMs, watched.AnswerRate, watched.AnswerGraceMs));
        // And its pings: seconds of Kestrel's are milliseconds here, and a timeout without a delay is nobody's.
        var options = new KestrelServerOptions();
        (options.Limits.Http2.KeepAlivePingDelay, options.Limits.Http2.KeepAlivePingTimeout) = (TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(7));
        HttpAsmH2Limits pings = NativeServer.LimitsOfHttp2(options);
        Assert.Equal((30_000u, 7_000u), (pings.PingDelayMs, pings.PingTimeoutMs));
        options.Limits.Http2.KeepAlivePingTimeout = Timeout.InfiniteTimeSpan;
        Assert.Equal(ServerTimes.NoLimit, NativeServer.LimitsOfHttp2(options).PingTimeoutMs);
        options.Limits.Http2.KeepAlivePingDelay = Timeout.InfiniteTimeSpan;
        pings = NativeServer.LimitsOfHttp2(options);
        Assert.Equal((0u, 0u), (pings.PingDelayMs, pings.PingTimeoutMs));
    }
}
