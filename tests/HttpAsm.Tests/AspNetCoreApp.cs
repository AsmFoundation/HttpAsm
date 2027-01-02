using System.Collections.Concurrent;
using System.Net;
using System.Net.Quic;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// An ASP.NET Core app of a test's, on Kestrel or on HttpAsm's server: the same lines for both, but for the one that puts HttpAsm's server in Kestrel's place. So what the two do with the same settings can be
/// compared.
/// </summary>
internal sealed class AspNetCoreApp : IAsyncDisposable
{
    /// <summary>The app.</summary>
    private readonly WebApplication _app;

    /// <summary>A started app.</summary>
    /// <param name="app">The app.</param>
    /// <param name="journal">Its log.</param>
    private AspNetCoreApp(WebApplication app, Journal journal)
    {
        _app = app;
        Journal = journal;
    }

    /// <summary>Kestrel, and every way this server runs an app (<see cref="AspNetCoreServerTests.Models"/>).</summary>
    public static TheoryData<string> Servers => new("kestrel", "inlined", "ring", "ringpool");

    /// <summary>Kestrel, and this server as it is by itself: for what does not hang on where the app's code runs.</summary>
    public static TheoryData<string> Both => new("kestrel", "httpasm");

    /// <summary>Whether this machine has ::1. A container has none as a rule, though its kernel knows IPv6: what an app does there Kestrel shows, and the tests that need a client at ::1 are skipped.</summary>
    public static bool HasIPv6 { get; } = LooksForIPv6();

    /// <summary>Skips a test that has a server speak HTTP/3 which cannot on this machine: Kestrel's stands on Microsoft's msquic, which few have. This server's needs nothing.</summary>
    /// <param name="server">The server, as in <see cref="Build"/>.</param>
    public static void RequireHttp3Of(string server)
    {
        Platform.RequireLinuxX64();
        Assert.SkipUnless(HasHttp3(server), ".NET finds no libmsquic here, which Kestrel needs for HTTP/3: tests/interop/run.sh runs this where there is one");
    }

    /// <summary>Whether a server can speak HTTP/3 on this machine: this one can, and Kestrel where there is a msquic.</summary>
    /// <param name="server">The server, as in <see cref="Build"/>.</param>
    /// <returns>Whether it can.</returns>
    public static bool HasHttp3(string server) => server != "kestrel" || (OperatingSystem.IsLinux() && QuicListener.IsSupported);

    /// <summary>Has an endpoint speak one version alone, in the clear or over HTTPS, as a <see cref="LentOver"/> says it.</summary>
    /// <param name="listen">The endpoint.</param>
    /// <param name="over">The version.</param>
    /// <param name="certificate">The endpoint's certificate, where it has HTTPS.</param>
    public static void Speaks(ListenOptions listen, LentOver over, X509Certificate2 certificate)
    {
        listen.Protocols = over is LentOver.Http1 or LentOver.Http1Tls ? HttpProtocols.Http1 : over is LentOver.Http3 ? HttpProtocols.Http3 : HttpProtocols.Http2;
        if (over is LentOver.Http1Tls or LentOver.Http2Tls or LentOver.Http3)
            listen.UseHttps(certificate);
    }

    /// <summary>
    /// Has nobody look after an app that goes on behind a flush without waiting for anything, which HttpAsm's server does every 10 ms. For a test that holds in how many pieces an answer comes, for on a busy machine the app's thread may rest for so long in the middle of it; or that what leaves
    /// does so without that look. Kestrel has no such thing, and passes this over.
    /// </summary>
    /// <param name="builder">The app's builder.</param>
    public static void NobodyLooks(WebApplicationBuilder builder) => NobodyLooks(builder.Services);

    /// <summary>The same for a test that has the app's services in its hands, and not its builder.</summary>
    /// <param name="services">The app's services.</param>
    public static void NobodyLooks(IServiceCollection services) => services.Configure<HttpAsmServerOptions>(static options => options.LooksAfterApps = false);

    /// <summary>What the app logged.</summary>
    public Journal Journal { get; }

    /// <summary>The app's services.</summary>
    public IServiceProvider Services => _app.Services;

    /// <summary>Where the server says that it listens, in its order.</summary>
    public string[] Addresses => AddressesOf(_app);

    /// <summary>Where an app's server says that it listens.</summary>
    /// <param name="app">The app.</param>
    /// <returns>The addresses.</returns>
    public static string[] AddressesOf(WebApplication app) => [.. app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses];

    /// <summary>Builds an app, not started.</summary>
    /// <param name="server">"kestrel"; "httpasm", this server as it is by itself; or one of <see cref="AspNetCoreServerTests.Models"/>.</param>
    /// <param name="build">What the app says to its builder: its endpoints and settings, by Kestrel's own calls.</param>
    /// <param name="map">Adds the app's endpoints or middleware.</param>
    /// <param name="journal">Gets what the app logs.</param>
    /// <returns>The app.</returns>
    /// <remarks>HttpAsm's server gets two workers for each endpoint and not one for each processor: a test has many servers.</remarks>
    public static WebApplication Build(string server, Action<WebApplicationBuilder>? build, Action<WebApplication>? map, Journal journal)
    {
        WebApplicationBuilder builder = WebApplication.CreateBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory, EnvironmentName = "Production" });
        builder.Logging.ClearProviders().AddProvider(journal).SetMinimumLevel(LogLevel.Debug);
        build?.Invoke(builder);
        if (server != "kestrel")
            builder.WebHost.UseHttpAsm(options =>
            {
                options.Workers = 2;
                if (server == "inlined")
                    options.ExecutionModel = HttpAsmExecutionModel.Inlined;
                options.OffloadToThreadPool = server == "ringpool";
            });
        WebApplication app = builder.Build();
        map?.Invoke(app);
        return app;
    }

    /// <summary>Builds an app and starts it.</summary>
    /// <param name="server">The server, as in <see cref="Build"/>.</param>
    /// <param name="build">What the app says to its builder.</param>
    /// <param name="map">Adds the app's endpoints or middleware.</param>
    /// <returns>The started app.</returns>
    /// <exception cref="Exception">Whatever the start throws.</exception>
    public static async Task<AspNetCoreApp> StartAsync(string server, Action<WebApplicationBuilder>? build, Action<WebApplication>? map = null)
    {
        var journal = new Journal();
        WebApplication app = Build(server, build, map, journal);
        try
        {
            await app.StartAsync(TestContext.Current.CancellationToken);
        }
        catch
        {
            await app.DisposeAsync();
            throw;
        }
        return new AspNetCoreApp(app, journal);
    }

    /// <summary>Asks the kernel for a port at ::1.</summary>
    /// <returns>Whether it gave one.</returns>
    private static bool LooksForIPv6()
    {
        try
        {
            using var socket = new Socket(AddressFamily.InterNetworkV6, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
            return true;
        }
        catch (SocketException)
        {
            return false;
        }
    }

    /// <summary>Ports in a row that nobody has, over TCP or UDP and whatever the family, for tests that have to name one ("localhost" takes no 0) or need the same for two servers one after the other.</summary>
    /// <param name="count">How many.</param>
    /// <returns>The first of them.</returns>
    /// <exception cref="InvalidOperationException">There are none.</exception>
    /// <remarks>They lie below the ports that the kernel gives to whoever asks for any (32768 to 60999, by itself), so they stay free of all but those who name one, too.</remarks>
    public static int FreePorts(int count)
    {
        for (int tried = 0; tried < 200; tried++)
        {
            int first = Random.Shared.Next(20_000, 32_000 - count);
            if (Enumerable.Range(first, count).All(static port => IsFree(IPAddress.Any, port, ProtocolType.Tcp) && IsFree(IPAddress.IPv6Any, port, ProtocolType.Tcp)
                && IsFree(IPAddress.Any, port, ProtocolType.Udp) && IsFree(IPAddress.IPv6Any, port, ProtocolType.Udp)))
                return first;
        }
        throw new InvalidOperationException($"No {count} free ports in a row between 20000 and 32000.");

        static bool IsFree(IPAddress address, int port, ProtocolType transport)
        {
            using var socket = new Socket(address.AddressFamily, transport == ProtocolType.Tcp ? SocketType.Stream : SocketType.Dgram, transport);
            if (address.AddressFamily == AddressFamily.InterNetworkV6)
                socket.DualMode = false;
            try
            {
                socket.Bind(new IPEndPoint(address, port));
                return true;
            }
            catch (SocketException)
            {
                return false;
            }
        }
    }

    /// <summary>Stops the app, as somebody does who presses Ctrl+C: the requests that it has may end.</summary>
    /// <returns>The stop. (<see cref="DisposeAsync"/> stops it as well, and once is enough.)</returns>
    public Task StopAsync() => _app.StopAsync(TestContext.Current.CancellationToken);

    /// <summary>Stops the app and frees its server, which has to be possible: HttpAsm's leaves itself allocated where its counts say that a request is not over, and says so in its log alone.</summary>
    /// <returns>The stop.</returns>
    public async ValueTask DisposeAsync()
    {
        await _app.StopAsync();
        await _app.DisposeAsync();
        Assert.Equal([], Journal.Lines.Where(line => line.Text.Contains("left allocated")).Select(line => line.Text));
    }
}

/// <summary>What an app logs, all of it.</summary>
internal sealed class Journal : ILoggerProvider
{
    /// <summary>One thing that was logged.</summary>
    /// <param name="Category">Who said it.</param>
    /// <param name="Level">How grave it is.</param>
    /// <param name="Text">What was said.</param>
    /// <param name="Error">What failed, or null.</param>
    /// <param name="Id">Which of its messages it is, by number and by name: what an app's filters and alerts go by.</param>
    internal sealed record Line(string Category, LogLevel Level, string Text, Exception? Error, EventId Id);

    /// <summary>The lines, in the order in which they came.</summary>
    public ConcurrentQueue<Line> Lines { get; } = new();

    /// <summary>What was said under a name, each with its level before it.</summary>
    /// <param name="category">The name, the whole of it.</param>
    /// <param name="least">The least level that counts.</param>
    /// <returns>The texts.</returns>
    public string[] Of(string category, LogLevel least = LogLevel.Debug) =>
        [.. Lines.Where(line => line.Category == category && line.Level >= least).Select(line => $"{line.Level}: {line.Text}")];

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new Writer(this, categoryName);

    /// <summary>Nothing to let go of.</summary>
    public void Dispose() { }

    /// <summary>Writes under one name.</summary>
    /// <param name="journal">Where to.</param>
    /// <param name="category">The name.</param>
    private sealed class Writer(Journal journal, string category) : ILogger
    {
        /// <inheritdoc/>
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        /// <inheritdoc/>
        public bool IsEnabled(LogLevel logLevel) => true;

        /// <inheritdoc/>
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            journal.Lines.Enqueue(new(category, logLevel, formatter(state, exception), exception, eventId));
    }
}
