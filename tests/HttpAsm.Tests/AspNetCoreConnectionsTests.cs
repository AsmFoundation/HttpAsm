using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace HttpAsm.Tests;

/// <summary>
/// How many clients an app has at once, by Kestrel's own setting (<c>Limits.MaxConcurrentConnections</c>): who gets in, who is sent away, when there is a place again, and what the log says of it, beside Kestrel. And the two settings of Kestrel's sockets
/// that count here as well: how many clients may wait to be accepted (<c>UseSockets</c>: <c>Backlog</c>), and Nagle's algorithm (<c>NoDelay</c>).
/// </summary>
/// <remarks>
/// <para>Until 2027-01-01 the server refused to start where an app had changed one of these.</para>
/// <para>How the library counts, over many workers at once and whatever the client does, has <see cref="ServerPlacesTests"/>. Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificate of the endpoints that have HTTPS.</param>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreConnectionsTests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>The name under which Kestrel logs what becomes of connections.</summary>
    private const string Category = "Microsoft.AspNetCore.Server.Kestrel.Connections";

    /// <summary>What it says there of one that came too late.</summary>
    private const string Words = " rejected because the maximum number of concurrent connections has been reached";

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>An app at one endpoint.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Port">The endpoint's port.</param>
    private sealed record Served(AspNetCoreApp App, int Port) : IAsyncDisposable
    {
        /// <summary>What Kestrel's log has of clients that came too late.</summary>
        public Journal.Line[] Rejected => [.. App.Journal.Lines.Where(static line => line.Category == Category && line.Text.Contains(Words, StringComparison.Ordinal))];

        /// <inheritdoc/>
        public ValueTask DisposeAsync() => App.DisposeAsync();
    }

    /// <summary>Says "hello" to whoever asks, and how long that is: the clients here read no chunks, and Kestrel sends an answer in these that does not say its length.</summary>
    /// <param name="context">The request.</param>
    /// <returns>The answer's end.</returns>
    private static Task Hello(HttpContext context)
    {
        context.Response.ContentLength = 5;
        return context.Response.WriteAsync("hello", CancellationToken.None);
    }

    /// <summary>Gives an endpoint one version of HTTP, over HTTPS where that needs it.</summary>
    /// <param name="listen">The endpoint.</param>
    /// <param name="over">The version.</param>
    private void Speak(ListenOptions listen, LentOver over)
    {
        listen.Protocols = over is LentOver.Http1 or LentOver.Http1Tls ? HttpProtocols.Http1 : over is LentOver.Http3 ? HttpProtocols.Http3 : HttpProtocols.Http2;
        if (over is LentOver.Http1Tls or LentOver.Http2Tls or LentOver.Http3)
            listen.UseHttps(certificates.All.Own);
    }

    /// <summary>Starts an app at one endpoint, which speaks one version.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <param name="over">The version.</param>
    /// <param name="most">How many clients there may be; null: the app says nothing of that.</param>
    /// <param name="sockets">What it says of Kestrel's sockets; null: nothing.</param>
    /// <param name="run">The app; null: one that says "hello" to everybody.</param>
    /// <param name="log">A log besides the journal; null: none.</param>
    /// <returns>It, started.</returns>
    private async Task<Served> StartAsync(string server, LentOver over, long? most, Action<SocketTransportOptions>? sockets = null, RequestDelegate? run = null, ILoggerProvider? log = null)
    {
        AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.WebHost.ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, 0, listen => Speak(listen, over));
                options.Limits.MaxConcurrentConnections = most ?? options.Limits.MaxConcurrentConnections;
            });
            if (sockets is not null)
                builder.WebHost.UseSockets(sockets);
            if (log is not null)
                builder.Logging.AddProvider(log);
        }, app => app.Run(run ?? Hello));
        return new Served(app, new Uri(Assert.Single(app.Addresses)).Port);
    }

    /// <summary>Every server, in every model, with each version of HTTP.</summary>
    public static TheoryData<string, LentOver> Everywhere
    {
        get
        {
            var rows = new TheoryData<string, LentOver>();
            foreach (string server in new[] { "kestrel", "inlined", "ring", "ringpool" })
                foreach (LentOver over in Enum.GetValues<LentOver>())
                    rows.Add(server, over);
            return rows;
        }
    }

    /// <summary>Skips a test that the machine cannot do: HTTP/3 on Kestrel needs a msquic.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">The version.</param>
    private static void Require(string server, LentOver over)
    {
        Platform.RequireLinuxX64();
        if (over == LentOver.Http3)
            AspNetCoreApp.RequireHttp3Of(server);
    }

    /// <summary>
    /// As many clients as the app says are served, and one more is sent away, before anybody has read a word of it: over TCP its connection closes, whether it speaks TLS or not. The others notice nothing. Once one of them leaves, there is a place again, for one.
    /// </summary>
    /// <remarks>Over QUIC Kestrel lets a client come in and then closes the connection, for its counting lies behind .NET's QUIC; this server refuses the handshake, which costs the client a round trip less and the server no keys.</remarks>
    /// <param name="server">The server.</param>
    /// <param name="over">What the clients speak.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Everywhere))]
    public async Task AsManyAsTheAppSaysAndNoMore(string server, LentOver over)
    {
        Require(server, over);
        const int most = 2;
        await using Served app = await StartAsync(server, over, most);
        List<Guest> inside = [];
        try
        {
            for (int i = 0; i < most; i++)
                inside.Add(Assert.IsType<Guest>(Guest.Of(over, app.Port)));
            Assert.Null(Guest.Of(over, app.Port, out string goodbye));
            Assert.Equal(over != LentOver.Http3 ? "closed" : server == "kestrel" ? "closed 0x100" : "refused", goodbye);
            Assert.All(inside, static guest => Assert.True(guest.Asks()));
            inside[0].Dispose();
            inside[0] = Guest.Waits(over, app.Port);
            Assert.Null(Guest.Of(over, app.Port));
            Assert.All(inside, static guest => Assert.True(guest.Asks()));
        }
        finally
        {
            inside.ForEach(static guest => guest.Dispose());
        }
    }

    /// <summary>The app's number is for each endpoint, and there for TCP and for QUIC each: with a place for one, four clients are in who came by four ways, and the next by any of them is sent away.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task EachEndpointCountsForItselfAndEachTransport(string server)
    {
        Require(server, LentOver.Http3);
        int port = AspNetCoreApp.FreePorts(3);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxConcurrentConnections = 1;
            options.Listen(IPAddress.Loopback, port, static listen => listen.Protocols = HttpProtocols.Http1);
            options.Listen(IPAddress.Loopback, port + 1, static listen => listen.Protocols = HttpProtocols.Http2);
            options.Listen(IPAddress.Loopback, port + 2, listen => listen.UseHttps(certificates.All.Own).Protocols = HttpProtocols.Http1AndHttp2AndHttp3);
        }), static app => app.Run(Hello));
        (LentOver Over, int Port)[] ways = [(LentOver.Http1, port), (LentOver.Http2, port + 1), (LentOver.Http2Tls, port + 2), (LentOver.Http3, port + 2)];
        List<Guest> inside = [];
        try
        {
            foreach ((LentOver over, int at) in ways)
                inside.Add(Assert.IsType<Guest>(Guest.Of(over, at)));
            Assert.All(ways, static way => Assert.Null(Guest.Of(way.Over, way.Port)));
            Assert.All(inside, static guest => Assert.True(guest.Asks()));
        }
        finally
        {
            inside.ForEach(static guest => guest.Dispose());
        }
    }

    /// <summary>"localhost" is one endpoint here, with as many places for both of its addresses together as the app says. On Kestrel it is two, each with so many.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task LocalhostIsOneEndpoint(string server)
    {
        Platform.RequireLinuxX64();
        Assert.SkipUnless(AspNetCoreApp.HasIPv6, "this machine has no ::1");
        int port = AspNetCoreApp.FreePorts(1);
        await using AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder => builder.WebHost.ConfigureKestrel(options =>
        {
            options.Limits.MaxConcurrentConnections = 1;
            options.ListenLocalhost(port);
        }), static app => app.Run(Hello));
        using Guest four = Assert.IsType<Guest>(Guest.Of(LentOver.Http1, port));
        using var six = new RawConnection(port, remote: IPAddress.IPv6Loopback);
        if (server != "kestrel")
        {
            Assert.True(six.ServerClosed(20_000));
            return;
        }
        six.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, six.ReadResponse().Status);
    }

    /// <summary>A client that leaves while the app works on its request has its place until that is over: so an app never has more requests to work on than it has places for clients, times what one may ask at once.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">What the clients speak.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", LentOver.Http1)]
    [InlineData("kestrel", LentOver.Http2)]
    [InlineData("kestrel", LentOver.Http3)]
    [InlineData("inlined", LentOver.Http1)]
    [InlineData("ring", LentOver.Http1)]
    [InlineData("ring", LentOver.Http1Tls)]
    [InlineData("ring", LentOver.Http2)]
    [InlineData("ring", LentOver.Http3)]
    public async Task WhoseRequestTheAppWorksOnKeepsItsPlace(string server, LentOver over)
    {
        Require(server, over);
        var began = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var goesOn = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Served app = await StartAsync(server, over, 1, run: async context =>
        {
            if (context.Request.Path == "/slow")
            {
                began.TrySetResult();
                await goesOn.Task;
            }
            await Hello(context);
        });
        try
        {
            using (Guest first = Assert.IsType<Guest>(Guest.Of(over, app.Port)))
            {
                first.Sends("/slow");
                await began.Task.WaitAsync(TimeSpan.FromSeconds(20), Ct);
            }
            for (long end = Environment.TickCount64 + 300; Environment.TickCount64 < end; Pause.AtLeast(20))
                Assert.Null(Guest.Of(over, app.Port));
        }
        finally
        {
            goesOn.TrySetResult();
        }
        Guest.Waits(over, app.Port).Dispose();
    }

    /// <summary>
    /// A client that has its last answer, and was told that the connection ends with it, keeps nobody out, though its own side is open still: the next one has the only place. So is each that comes over HTTP/1.0, or from a tool that asks once for each connection.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <param name="over">What the clients speak.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", LentOver.Http1)]
    [InlineData("kestrel", LentOver.Http1Tls)]
    [InlineData("inlined", LentOver.Http1)]
    [InlineData("ring", LentOver.Http1)]
    [InlineData("ring", LentOver.Http1Tls)]
    public async Task WhoseLastAnswerIsOutLeavesItsPlace(string server, LentOver over)
    {
        Platform.RequireLinuxX64();
        await using Served app = await StartAsync(server, over, 1);
        using RawConnection last = Asks(over, app.Port);
        using Guest next = Assert.IsType<Guest>(Guest.Of(over, app.Port));
        Assert.True(next.Asks());
    }

    /// <summary>A client with a connection for each request (<c>ab</c>, an old health check) is never sent away for its own last one, though there is a place for one alone: it comes again once it has read the end of that, and meets any worker.</summary>
    /// <param name="server">The server.</param>
    /// <param name="over">What the client speaks.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", LentOver.Http1)]
    [InlineData("inlined", LentOver.Http1)]
    [InlineData("ring", LentOver.Http1)]
    [InlineData("ring", LentOver.Http1Tls)]
    public async Task WhoAsksOnceForEachConnectionIsNotInItsOwnWay(string server, LentOver over)
    {
        Platform.RequireLinuxX64();
        await using Served app = await StartAsync(server, over, 1);
        for (int i = 0; i < 200; i++)
            Asks(over, app.Port).Dispose();
        Assert.Empty(app.Rejected);
    }

    /// <summary>A client that asks once over HTTP/1.1, says that it will have no more of its connection, and reads that to its end.</summary>
    /// <param name="over">Whether it has TLS.</param>
    /// <param name="port">The server's port.</param>
    /// <returns>The client, its own side open still.</returns>
    /// <exception cref="IOException">It was sent away.</exception>
    private static RawConnection Asks(LentOver over, int port)
    {
        RawConnection client = over == LentOver.Http1Tls ? TlsVisitor.Connect(port, protocols: "http/1.1").Http1() : new RawConnection(port);
        client.Send("GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
        Assert.Equal("hello", client.ReadResponse().Text);
        Assert.True(client.ServerClosed(20_000), "its connection stays");
        return client;
    }

    /// <summary>
    /// The log says that clients were sent away, under Kestrel's name, as its event and in its words, by the time that the app has stopped: on Kestrel once for each, here with their number, and with the endpoint that they came to.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task TheLogSaysThatClientsWereSentAway(string server)
    {
        Platform.RequireLinuxX64();
        const int late = 3;
        await using Served app = await StartAsync(server, LentOver.Http1, 1);
        using (Assert.IsType<Guest>(Guest.Of(LentOver.Http1, app.Port)))
        {
            for (int i = 0; i < late; i++)
                Assert.Null(Guest.Of(LentOver.Http1, app.Port));
        }
        await app.App.StopAsync();
        Journal.Line[] lines = app.Rejected;
        Assert.All(lines, static line => Assert.Equal((LogLevel.Warning, 24, "ConnectionRejected"), (line.Level, line.Id.Id, line.Id.Name)));
        if (server == "kestrel")
        {
            Assert.Equal(late, lines.Length);
            Assert.All(lines, static line => Assert.Matches($"^Connection id \"[0-9A-V]+\"{Words}\\.$", line.Text));
            return;
        }
        Assert.InRange(lines.Length, 1, 2);                                 // (the second where the first look at the count came between two of them)
        Assert.Equal(late, lines.Sum(line => CountOf(line, app.Port)));
    }

    /// <summary>How many clients a line of this server's is about, which has to be as such a line is.</summary>
    /// <param name="line">The line.</param>
    /// <param name="port">The endpoint's port.</param>
    /// <returns>The number.</returns>
    private static int CountOf(Journal.Line line, int port)
    {
        string before = $"Connections to http://127.0.0.1:{port}{Words}: ";
        Assert.StartsWith(before, line.Text);
        Assert.EndsWith(".", line.Text);
        return int.Parse(line.Text[before.Length..^1], CultureInfo.InvariantCulture);
    }

    /// <summary>However many clients are sent away, the log has one line a second of them at the most, while the app runs, and each of them is counted in one.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TheLogHasALineASecondAtTheMost()
    {
        Platform.RequireLinuxX64();
        long began = Environment.TickCount64;
        await using Served app = await StartAsync("httpasm", LentOver.Http1, 1);
        int late = 0;
        using (Assert.IsType<Guest>(Guest.Of(LentOver.Http1, app.Port)))
        {
            for (long end = began + 30_000; app.Rejected.Length < 2 && Environment.TickCount64 < end; late++)
                Assert.Null(Guest.Of(LentOver.Http1, app.Port));
            Assert.InRange(app.Rejected.Length, 2, (Environment.TickCount64 - began) / 1_000);
        }
        await app.App.StopAsync();
        Journal.Line[] lines = app.Rejected;
        Assert.Equal(late, lines.Sum(line => CountOf(line, app.Port)));
        Assert.All(lines, line => Assert.NotEqual(0, CountOf(line, app.Port)));
    }

    /// <summary>A log of an app's own, which does something for each line that is written under Kestrel's name for connections, and keeps none.</summary>
    /// <param name="does">What. It may throw, as a log does whose disk is full.</param>
    private sealed class Onlooker(Action does) : ILoggerProvider
    {
        /// <inheritdoc/>
        public ILogger CreateLogger(string categoryName) => categoryName == Category ? new Writer(does) : NullLogger.Instance;

        /// <summary>Nothing to let go of.</summary>
        public void Dispose() { }

        /// <summary>Hears of the lines.</summary>
        /// <param name="does">As above.</param>
        private sealed class Writer(Action does) : ILogger
        {
            /// <inheritdoc/>
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            /// <inheritdoc/>
            public bool IsEnabled(LogLevel logLevel) => true;

            /// <inheritdoc/>
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) => does();
        }
    }

    /// <summary>
    /// A log of the app's that fails costs nothing but its own line: the other log has each of them, the next one comes as well, and nobody who is there notices. A timer writes them, and what is thrown in one ends the process, with every client of the app.
    /// </summary>
    /// <remarks>Of this server alone: on Kestrel (10.0.16) the clients notice nothing either, and then the app's stop fails with what the log threw.</remarks>
    /// <returns>The test.</returns>
    /// <exception cref="IOException">Never out of the test: it is what the log fails with.</exception>
    [Fact]
    public async Task ALogThatFailsCostsItsLineAndNothingElse()
    {
        Platform.RequireLinuxX64();
        int failed = 0;
        await using Served app = await StartAsync("httpasm", LentOver.Http1, 1, log: new Onlooker(() =>
        {
            Interlocked.Increment(ref failed);
            throw new IOException("no space left on device");
        }));
        using Guest inside = Assert.IsType<Guest>(Guest.Of(LentOver.Http1, app.Port));
        for (int lines = 1; lines <= 2; lines++)
        {
            Assert.Null(Guest.Of(LentOver.Http1, app.Port));
            Assert.True(SpinWait.SpinUntil(() => app.Rejected.Length >= lines && Volatile.Read(ref failed) >= lines, 20_000), $"{app.Rejected.Length} lines, and {failed} that failed, for {lines}");
            Assert.True(inside.Asks());
        }
    }

    /// <summary>The line is in nobody's flow, least of all in that of whoever started the app, which would go on for as long as the app runs: not on Kestrel, where the client's connection says it, nor here, where a timer does.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(AspNetCoreApp.Both), MemberType = typeof(AspNetCoreApp))]
    public async Task TheLineIsInNobodysFlow(string server)
    {
        Platform.RequireLinuxX64();
        var flow = new AsyncLocal<string?> { Value = "the starter's" };
        var found = new ConcurrentQueue<string?>();
        await using Served app = await StartAsync(server, LentOver.Http1, 1, log: new Onlooker(() => found.Enqueue(flow.Value)));
        using Guest inside = Assert.IsType<Guest>(Guest.Of(LentOver.Http1, app.Port));
        Assert.Null(Guest.Of(LentOver.Http1, app.Port));
        Assert.True(SpinWait.SpinUntil(() => !found.IsEmpty, 20_000), "no line came");
        Assert.All(found, static value => Assert.Null(value));
        Assert.Equal("the starter's", flow.Value);
    }

    /// <summary>A limit beyond 32 bits, whose lower half is 1.</summary>
    private const long OneAndMore = 4_294_967_297;

    /// <summary>A limit that no machine reaches is none, however large the number, and so is none at all: nobody is sent away, and the log has nothing of it. The library counts in 32 bits.</summary>
    /// <param name="server">The server.</param>
    /// <param name="most">The app's number; null: it says nothing.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", OneAndMore)]
    [InlineData("httpasm", OneAndMore)]
    [InlineData("httpasm", long.MaxValue)]
    [InlineData("httpasm", null)]
    public async Task ALimitThatNobodyReachesIsNone(string server, long? most)
    {
        Platform.RequireLinuxX64();
        await using Served app = await StartAsync(server, LentOver.Http1, most);
        List<Guest> inside = [];
        try
        {
            for (int i = 0; i < 5; i++)
                inside.Add(Assert.IsType<Guest>(Guest.Of(LentOver.Http1, app.Port)));
        }
        finally
        {
            inside.ForEach(static guest => guest.Dispose());
        }
        await app.App.StopAsync();
        Assert.Empty(app.Rejected);
    }

    /// <summary>
    /// As many clients may wait to be accepted as the app says, and never more than the kernel allows (net.core.somaxconn), which is asked here what it was told. Kestrel has one socket for them all, and this server one for each of its workers. Kestrel's
    /// default is this server's own, 4,096, and where an app wants nobody to wait, one may.
    /// </summary>
    /// <param name="backlog">The app's number; null: it says nothing.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(null)]
    [InlineData(512)]
    [InlineData(77)]
    [InlineData(1)]
    [InlineData(0)]
    [InlineData(-1)]
    public async Task AsManyMayWaitAsTheAppSays(int? backlog)
    {
        Platform.RequireLinuxX64();
        int allowed = int.Parse(await File.ReadAllTextAsync("/proc/sys/net/core/somaxconn", Ct), CultureInfo.InvariantCulture);
        foreach (string server in new[] { "kestrel", "httpasm" })
        {
            await using Served app = await StartAsync(server, LentOver.Http1, null, sockets => sockets.Backlog = backlog ?? sockets.Backlog);
            uint asked = (uint)(backlog ?? 512);
            if (server != "kestrel")
                asked = asked switch { 512 => 4_096, 0 => 1, _ => asked };
            Assert.Equal(Enumerable.Repeat((int)Math.Min(asked, (uint)allowed), server == "kestrel" ? 1 : 2), OwnSocket.Listeners(app.Port).Select(OwnSocket.Backlog));
        }
    }

    /// <summary>An answer's octets leave as soon as they are written, unless the app wants Nagle's algorithm (NoDelay = false): asked of the kernel, for the server's end of a connection.</summary>
    /// <param name="server">The server.</param>
    /// <param name="noDelay">What the app says; null: nothing.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("kestrel", null)]
    [InlineData("kestrel", false)]
    [InlineData("httpasm", null)]
    [InlineData("httpasm", true)]
    [InlineData("httpasm", false)]
    public async Task AnswersWaitWhereTheAppWantsNaglesAlgorithm(string server, bool? noDelay)
    {
        Platform.RequireLinuxX64();
        await using Served app = await StartAsync(server, LentOver.Http1, null, sockets => sockets.NoDelay = noDelay ?? sockets.NoDelay);
        using var client = new RawConnection(app.Port);
        client.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
        Assert.Equal(200, client.ReadResponse().Status);
        Assert.Equal(noDelay ?? true, OwnSocket.SendsAtOnce(OwnSocket.To(client.LocalPort, app.Port)));
    }

    /// <summary>What an app says of its sockets over TCP is nothing to an endpoint that has HTTP/3 alone, which starts all the same. (The library takes neither for such a server.)</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HttpThreeAloneHasNoneOfTheseSockets()
    {
        Platform.RequireLinuxX64();
        await using Served app = await StartAsync("httpasm", LentOver.Http3, 1, static sockets => (sockets.Backlog, sockets.NoDelay) = (77, false));
        using Guest inside = Assert.IsType<Guest>(Guest.Of(LentOver.Http3, app.Port));
        Assert.Null(Guest.Of(LentOver.Http3, app.Port));
    }
}
