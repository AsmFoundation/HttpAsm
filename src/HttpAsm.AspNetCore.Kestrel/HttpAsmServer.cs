using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HttpAsm.AspNetCore.Kestrel.Internal;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Quic;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace HttpAsm.AspNetCore.Kestrel;

/// <summary>
/// An ASP.NET Core server that replaces Kestrel: libhttpasm.so's assembly workers own the
/// connections (TLS and QUIC, HTTP/1.1, HTTP/2 and HTTP/3 parsing and framing, refusals), and the app runs where
/// <see cref="HttpAsmServerOptions.ExecutionModel"/> says. Registered by <c>UseHttpAsm()</c>.
/// </summary>
/// <remarks>
/// <para>Linux x64 only: elsewhere <see cref="StartAsync{TContext}"/> refuses to start, naming the fix
/// (the owner's "refuse everywhere", 2026-12-05).</para>
/// <para>Where to listen Kestrel says, by its own rules: there is one of its servers behind this, which reads the options, the configuration and the URLs as ever, and gets its listeners here (<see
/// cref="HttpAsmTransport"/>). It never sees a connection.</para>
/// <para>What there is so far: endpoints with HTTPS and without, over IPv4 and IPv6, in HTTP/1.1, HTTP/2 and HTTP/3; request bodies read whole before the app
/// runs (up to Kestrel's <c>Limits.MaxRequestBodySize</c>), whole answers. Streaming comes next, then upgrades (docs/DESIGN.md, section 7).</para>
/// </remarks>
public sealed class HttpAsmServer : IServer
{
    /// <summary>The server's settings.</summary>
    private readonly HttpAsmServerOptions _options;
    /// <summary>The app's services, where Kestrel's sockets have their settings.</summary>
    private readonly IServiceProvider _services;
    /// <summary>Where the server logs.</summary>
    private readonly ILogger _logger;
    /// <summary>Starts the library's servers for <see cref="_kestrel"/>.</summary>
    private readonly HttpAsmTransport _transport;
    /// <summary>Kestrel's own server, which decides where to listen.</summary>
    private readonly IServer _kestrel;
    /// <summary>Whether the server was started, or tried to: it is not started twice, as Kestrel's is not.</summary>
    private bool _started;

    /// <summary>A server with these settings, not started. (<c>UseHttpAsm</c> has hosting make it.)</summary>
    /// <param name="options">The settings.</param>
    /// <param name="services">The app's services.</param>
    /// <param name="loggerFactory">Where the server logs.</param>
    /// <param name="kestrel">Makes Kestrel's own server over a transport, for TCP's listeners and for QUIC's.</param>
    internal HttpAsmServer(HttpAsmServerOptions options, IServiceProvider services, ILoggerFactory loggerFactory, Func<HttpAsmTransport, IServer> kestrel)
    {
        _options = options;
        _services = services;
        _logger = loggerFactory.CreateLogger("HttpAsm.AspNetCore.Kestrel");
        _transport = new HttpAsmTransport(options, _logger, loggerFactory.CreateLogger(RefusedConnections.Category));
        _kestrel = kestrel(_transport);
    }

    /// <summary>The server's features: its addresses (<see cref="IServerAddressesFeature"/>), which hosting sets before the start and reads behind it.</summary>
    public IFeatureCollection Features => _kestrel.Features;

    /// <summary>How many buffers of larger answers are out, lent to the library (<see cref="Dispatcher.LentBuffers"/>). For tests.</summary>
    internal int LentBuffers => _transport.LentBuffers;

    /// <summary>The library's servers, each with workers of its own: one for each endpoint, "localhost" with its two addresses too. For tests.</summary>
    internal NativeServer[] Servers => _transport.Servers;

    /// <summary>
    /// Starts serving the app: checks the platform and the library, and that nothing is asked for that it cannot do, and has the workers listen wherever Kestrel would.
    /// </summary>
    /// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
    /// <param name="application">The app, wrapped by hosting.</param>
    /// <param name="cancellationToken">Looked at before the server listens anywhere, and not behind that.</param>
    /// <returns>Over once the workers listen; what fails behind the first checks fails the task.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="application"/> is null.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="InvalidOperationException">The server was started already; or what Kestrel refuses of the app's settings, a limit that is larger than its buffer say.</exception>
    /// <exception cref="BadImageFormatException">libhttpasm.so is another ABI version.</exception>
    /// <exception cref="NotSupportedException">The app asks for what the server cannot do yet: the message names each setting and each endpoint, with what helps.</exception>
    /// <exception cref="IOException">It could not listen on an address: the port is taken, or it is this machine's own ("localhost") and there is none.</exception>
    /// <exception cref="System.Net.Sockets.SocketException">It could not listen otherwise: no such address, or no right to the port.</exception>
    public Task StartAsync<TContext>(IHttpApplication<TContext> application, CancellationToken cancellationToken)
        where TContext : notnull
    {
        ArgumentNullException.ThrowIfNull(application);
        if (_started)
            throw new InvalidOperationException("The server has already started.");
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException(
                $"HttpAsm.AspNetCore.Kestrel runs on Linux x64 only; this process is {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture}. " +
                "Run the app on Linux x64 (WSL, a container), or serve it with Kestrel here (UseKestrel).");
        _started = true;
        return Start(application, cancellationToken);
    }

    /// <summary>The start itself, on a platform that the library is for.</summary>
    /// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
    /// <param name="application">The app, wrapped by hosting.</param>
    /// <param name="cancellationToken">Looked at before the server listens anywhere, and not behind that.</param>
    /// <returns>Over once the workers listen.</returns>
    /// <exception cref="Exception">As <see cref="StartAsync{TContext}"/>'s.</exception>
    /// <remarks>Apart from the check of the platform, and never inlined into it: .NET binds a native call without a GC transition
    /// (<see cref="Native.ServerPort"/>) while it compiles the method that makes it. In one method with the check the library was looked for before
    /// the check could run, and an application started on Windows heard of a missing DLL instead of where it runs
    /// (tests/packages/elsewhere.sh).</remarks>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private async Task Start<TContext>(IHttpApplication<TContext> application, CancellationToken cancellationToken)
        where TContext : notnull
    {
        Native.CheckAbi();
        ThrowIfUnserved();
        var unanswered = new StrongBox<int>();      // (the limit on requests is the server's, whichever endpoint they come to)
        _transport.Dispatchers = () => new Dispatcher<TContext>(application, _options, _logger, unanswered);
        try
        {
            await _kestrel.StartAsync(application, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception) when (_transport.Refusal is not null)
        {
            throw _transport.Refusal;               // (which Kestrel may have made a failure to listen of)
        }
        (string version, string level) = Native.Describe();
        _logger.LogInformation("Served by HttpAsm {Version} (x86-64-{Level}): {Model}, {Workers} workers for each endpoint", version, level, _options.ExecutionModel, _options.Workers > 0 ? _options.Workers : Environment.ProcessorCount);
    }

    /// <summary>Refuses to start where the app has set something that would not count.</summary>
    /// <remarks>The configuration is loaded here, right before Kestrel would do it, and by its own way: its endpoints are looked at with the others.</remarks>
    /// <exception cref="NotSupportedException">There is such a setting, or several: the message names them all.</exception>
    /// <exception cref="Exception">What Kestrel throws for a configuration that it cannot read.</exception>
    private void ThrowIfUnserved()
    {
        _options.Watch.Settle();                    // (behind the last of the app's callbacks, one of UseHttpAsm's)
        _options.ConfigurationLoader?.Load();
        var addresses = Features.Get<IServerAddressesFeature>()!;
        IEnumerable<string> problems = [.. KestrelSettings.Unserved(_options), .. KestrelSettings.Unserved(_options.Watch, addresses.Addresses, addresses.PreferHostingUrls),
            .. KestrelSettings.Unserved(_services.GetServices<IConnectionListenerFactory>()), .. KestrelSettings.Unserved(_services.GetServices<IMultiplexedConnectionListenerFactory>()), .. KestrelSettings.UnservedSwitches()];
        if (_services.GetService<IOptions<SocketTransportOptions>>() is { } sockets)
            problems = problems.Concat(KestrelSettings.Unserved(_transport.Sockets = sockets.Value));
        if (_services.GetService<IOptions<QuicTransportOptions>>() is { } quic)
            problems = problems.Concat(KestrelSettings.Unserved(_transport.Quic = quic.Value));
        if (!ReferenceEquals(_services.GetService<IOptions<KestrelServerOptions>>()?.Value, _options))
            problems = problems.Append("IOptions<KestrelServerOptions> is registered by the application itself, and the server does not go by that object. Say what it says in ConfigureKestrel or in UseHttpAsm");
        if (KestrelSettings.Refusal(problems) is { } refusal)
            throw refusal;
        _options.Watch.Forget();
    }

    /// <summary>
    /// Stops accepting, waits until every request is over, and frees the library's servers (<see cref="NativeServer.StopAsync"/>, <see cref="NativeServer.FreeAsync"/>).
    /// </summary>
    /// <param name="cancellationToken">Ends the waiting for requests that go on behind their answers; hosting cancels it once its ShutdownTimeout is over.</param>
    /// <returns>The stop.</returns>
    public Task StopAsync(CancellationToken cancellationToken) => _kestrel.StopAsync(cancellationToken);

    /// <summary>
    /// Stops the server if it runs, and frees it: with five seconds for the requests in flight, twice at the most. Nothing is left to do behind <see cref="StopAsync"/>.
    /// </summary>
    public void Dispose() => _kestrel.Dispose();
}
