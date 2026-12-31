using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using HttpAsm.AspNetCore.Kestrel.Interop;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace HttpAsm.AspNetCore.Kestrel;

/// <summary>
/// An ASP.NET Core server that replaces Kestrel: libhttpasm.so's assembly workers own the
/// connections (TLS, HTTP/1.1 and HTTP/2 parsing and framing, refusals), and the app runs where
/// <see cref="HttpAsmServerOptions.ExecutionModel"/> says. Registered by <c>UseHttpAsm()</c>.
/// </summary>
/// <remarks>
/// <para>Linux x64 only: elsewhere <see cref="StartAsync{TContext}"/> refuses to start, naming the fix
/// (the owner's "refuse everywhere", 2026-12-05).</para>
/// <para>P0's scope: one IPv4 cleartext endpoint per server, request bodies read whole before the app
/// runs (up to <see cref="HttpAsmServerOptions.MaxRequestBodySize"/>), whole answers. P1 brings
/// several listeners, IPv6 and HTTPS; P2 streaming; P3 upgrades (docs/DESIGN.md, section 7).</para>
/// </remarks>
public class HttpAsmServer : IServer
{
    /// <summary>The server's settings.</summary>
    private readonly HttpAsmServerOptions _options;
    /// <summary>Where the server logs.</summary>
    private readonly ILogger _logger;
    /// <summary>The addresses hosting asked for (--urls), replaced by the bound one once started.</summary>
    private readonly ServerAddressesFeature _addresses = new();
    /// <summary>The native server; 0 before start and after dispose.</summary>
    private nint _server;
    /// <summary>The dispatcher the native handler reaches through <see cref="_handle"/>.</summary>
    private Dispatcher? _dispatcher;
    /// <summary>Keeps the dispatcher alive and addressable from assembly while the server lives.</summary>
    private GCHandle _handle;

    /// <summary>A server with these settings, not started (hosting makes it).</summary>
    /// <param name="options">The settings.</param>
    /// <param name="loggerFactory">Where the server logs.</param>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    public HttpAsmServer(IOptions<HttpAsmServerOptions> options, ILoggerFactory loggerFactory)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(loggerFactory);
        _options = options.Value;
        _logger = loggerFactory.CreateLogger("HttpAsm.AspNetCore.Kestrel");
        Features.Set<IServerAddressesFeature>(_addresses);
    }

    /// <summary>The server's features: its addresses (<see cref="IServerAddressesFeature"/>).</summary>
    public IFeatureCollection Features { get; } = new FeatureCollection();

    /// <summary>How many buffers of larger answers are out, lent to the library (<see cref="Dispatcher.LentBuffers"/>). For tests.</summary>
    internal int LentBuffers => _dispatcher?.LentBuffers ?? 0;

    /// <summary>
    /// Starts serving the app: checks the platform and the library, binds the endpoint, starts the
    /// workers, and reports the bound address to hosting.
    /// </summary>
    /// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
    /// <param name="application">The app, wrapped by hosting.</param>
    /// <param name="cancellationToken">Unused: starting does not wait on anything cancellable.</param>
    /// <returns>A completed task once the workers listen.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="application"/> is null.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="BadImageFormatException">libhttpasm.so is another ABI version.</exception>
    /// <exception cref="NotSupportedException">An endpoint or setting P0 cannot serve yet (the message names it).</exception>
    /// <exception cref="IOException">The native server could not be made or bound (the errno's text: an address in use, ...).</exception>
    /// <exception cref="InvalidOperationException">The server was started already.</exception>
    public Task StartAsync<TContext>(IHttpApplication<TContext> application, CancellationToken cancellationToken)
        where TContext : notnull
    {
        ArgumentNullException.ThrowIfNull(application);
        if (_server != 0)
            throw new InvalidOperationException("The server has already started.");
        if (!OperatingSystem.IsLinux() || RuntimeInformation.ProcessArchitecture != Architecture.X64)
            throw new PlatformNotSupportedException(
                $"HttpAsm.AspNetCore.Kestrel runs on Linux x64 only; this process is {RuntimeInformation.OSDescription} {RuntimeInformation.ProcessArchitecture}. " +
                "Run the app on Linux x64 (WSL, a container), or serve it with Kestrel here (UseKestrel).");
        return Start(application);
    }

    /// <summary>The start itself, on a platform that the library is for.</summary>
    /// <typeparam name="TContext">Hosting's per-request context type.</typeparam>
    /// <param name="application">The app, wrapped by hosting.</param>
    /// <returns>A completed task once the workers listen.</returns>
    /// <exception cref="NotSupportedException">As <see cref="StartAsync{TContext}"/>'s.</exception>
    /// <exception cref="BadImageFormatException">As <see cref="StartAsync{TContext}"/>'s.</exception>
    /// <exception cref="IOException">As <see cref="StartAsync{TContext}"/>'s.</exception>
    /// <remarks>Apart from the check of the platform, and never inlined into it: .NET binds a native call without a GC transition
    /// (<see cref="Native.ServerPort"/>) while it compiles the method that makes it. In one method with the check the library was looked for before
    /// the check could run, and an application started on Windows heard of a missing DLL instead of where it runs
    /// (tests/packages/elsewhere.sh).</remarks>
    [MethodImpl(MethodImplOptions.NoInlining)]
    private unsafe Task Start<TContext>(IHttpApplication<TContext> application)
        where TContext : notnull
    {
        Native.CheckAbi();
        IPEndPoint endpoint = ResolveEndpoint();
        if (_options.MaxRequestBodySize <= 0)
            throw new NotSupportedException("HttpAsmServerOptions.MaxRequestBodySize must be positive: request bodies are read whole until streaming comes (P2).");

        var dispatcher = new Dispatcher<TContext>(application, _options, _logger);
        _handle = GCHandle.Alloc(dispatcher);
        _dispatcher = dispatcher;
        NativeServerOptions settings = default;
        // How the library hands requests over: a handler (Inlined) or the rings (SinglethreadDecoupled);
        // the library refuses a server with neither or both.
        switch (dispatcher.Delivery)
        {
            case NativeDelivery.Ring:
                settings.RingSlots = (uint)_options.RingSlots;
                // A full ring is refused by the worker itself, with the admission's answer.
                settings.RefusalStatus = (ushort)dispatcher.RefusalStatus;
                settings.RefusalRetryAfter = dispatcher.RefusalRetryAfterSeconds;
                break;
            default:
                settings.Handler = &OnRequest;
                break;
        }
        settings.Context = (void*)GCHandle.ToIntPtr(_handle);
        settings.MaxBody = (ulong)_options.MaxRequestBodySize;
        settings.Workers = (uint)Math.Max(0, _options.Workers);
        // The library takes the IPv4 address in network order: the octets as they are in memory. The
        // endpoint is IPv4 (P1 adds IPv6): IPv4 alone listens, 0.0.0.0 included, as Kestrel's IPAddress.Any.
        settings.Address4 = BitConverter.ToUInt32(endpoint.Address.GetAddressBytes());
        settings.Flags = Native.ServerIpv4;
        // Browsers send characters that no URI may hold (fetch("/search?tags=a|b")), and Kestrel answers such a request: an application that moves over
        // from it finds the same. (The library's own default is 400, for its other callers put a target into a URI or a page as it is.)
        settings.Limits.Flags = Native.H1RawTargets;
        settings.Port = (ushort)endpoint.Port;

        int error = 0;
        nint server = Native.ServerCreate(&settings, &error);
        if (server == 0)
        {
            _handle.Free();
            throw new IOException($"HttpAsm could not make its server: {Errno(-error)}");
        }
        dispatcher.ListensOn(server, endpoint);
        int started = Native.ServerStart(server);
        if (started < 0)
        {
            Native.ServerDestroy(server);
            _handle.Free();
            throw new IOException($"Failed to bind to address http://{endpoint}: {Errno(-started)}");
        }
        _server = server;
        // Ring delivery: the requests wait in the rings until their takers run (after the start, so
        // that a restarted ring is open before its taker looks).
        if (dispatcher.Delivery == NativeDelivery.Ring)
            dispatcher.StartTakers(server);
        ushort port = Native.ServerPort(server);
        _addresses.Addresses.Clear();
        _addresses.Addresses.Add($"http://{endpoint.Address}:{port}");
        _logger.LogInformation("Now listening on: http://{Address}:{Port} ({Model}, {Workers} workers)",
            endpoint.Address, port, _options.ExecutionModel, _options.Workers > 0 ? _options.Workers : Environment.ProcessorCount);
        return Task.CompletedTask;
    }

    /// <summary>
    /// Stops accepting and waits until every request is over: until its answer has left, for which the library waits up to 5 seconds, and until what goes on behind that is done, the app's OnCompleted callbacks
    /// and hosting's end of the request. Hosting takes the app's services down next, which those still use. Kestrel's stop is so, for its connections close behind their last request. (Until 2026-12-29 this
    /// one was over with the last answer: an audit that an app wrote behind it met services that were gone, or the end of the process.)
    /// </summary>
    /// <param name="cancellationToken">Ends the waiting for what goes on behind the answers; hosting cancels it once its ShutdownTimeout is over, and a request that never ends holds the stop for so long. The
    /// library's own 5 seconds do not heed it yet (P4).</param>
    /// <returns>The stop. It never fails.</returns>
    public async Task StopAsync(CancellationToken cancellationToken)
    {
        nint server = _server;
        if (server == 0)
            return;
        Dispatcher dispatcher = _dispatcher!;
        await Task.Run(() =>
        {
            Native.ServerStop(server);          // (blocks until every worker has exited, so on a thread of the pool)
            // A taker goes on until its ring is empty, and only behind that does the count below have every request.
            while (!dispatcher.JoinTakers(TimeSpan.FromMilliseconds(20)) && !cancellationToken.IsCancellationRequested) { }
        }, CancellationToken.None).ConfigureAwait(false);
        // (Asked again and again: a request that told of its end would do so for all that ever ended, for this one moment in a server's life.)
        while (dispatcher.InFlight > 0 && !cancellationToken.IsCancellationRequested)
            await Task.Delay(2, CancellationToken.None).ConfigureAwait(false);
    }

    /// <summary>
    /// Stops the server if it runs and frees it - once every request in flight was answered. An
    /// answer after the free would write freed memory, so a server whose app never finishes a
    /// request within 5 seconds is left allocated (and logged) instead. Under ring delivery the
    /// takers end first (the stop closed their rings; they take what was left): a taker waiting in
    /// the library reads its ring, which the free releases.
    /// </summary>
    public void Dispose()
    {
        nint server = _server;
        if (server == 0)
            return;
        _server = 0;
        Native.ServerStop(server);
        if (!_dispatcher!.JoinTakers(TimeSpan.FromSeconds(5)))
        {
            _logger.LogError("A ring's taker was still running 5 seconds after the stop: the native server is left allocated so it cannot read freed memory.");
            return;
        }
        var clock = Stopwatch.StartNew();
        while (_dispatcher.InFlight > 0 && clock.Elapsed < TimeSpan.FromSeconds(5))
            Thread.Sleep(10);
        if (_dispatcher.InFlight > 0)
        {
            _logger.LogError("{Count} requests were still running 5 seconds after the stop: the native server is left allocated so their answers cannot write freed memory.",
                _dispatcher.InFlight);
            return;
        }
        Native.ServerDestroy(server);
        _dispatcher.ServerIsGone();
        _handle.Free();
        GC.SuppressFinalize(this);
    }

    /// <summary>
    /// The endpoint to serve: the one set in code (Listen), else the one hosting asked for (--urls,
    /// ASPNETCORE_URLS), else Kestrel's default, http://localhost:5000. P0 serves exactly one IPv4
    /// cleartext endpoint.
    /// </summary>
    /// <returns>The endpoint.</returns>
    /// <exception cref="NotSupportedException">Several endpoints, HTTPS, IPv6 or a Unix socket (P1).</exception>
    private IPEndPoint ResolveEndpoint()
    {
        IReadOnlyList<IPEndPoint> code = _options.ListenEndpoints;
        if (code.Count > 0)
        {
            if (_addresses.Addresses.Count > 0 && !_addresses.PreferHostingUrls)
                _logger.LogWarning("Overriding address(es) '{Addresses}'. Binding to endpoints defined via Listen instead.",
                    string.Join(", ", _addresses.Addresses));
            if (code.Count > 1)
                throw new NotSupportedException($"HttpAsm serves one endpoint per server so far ({code.Count} were set): several listeners come with P1.");
            return code[0];
        }
        string url = _addresses.Addresses.Count switch
        {
            0 => "http://localhost:5000",
            1 => _addresses.Addresses.First(),
            _ => throw new NotSupportedException($"HttpAsm serves one endpoint per server so far ({string.Join(", ", _addresses.Addresses)}): several listeners come with P1."),
        };
        BindingAddress address = BindingAddress.Parse(url);
        if (address.IsUnixPipe)
            throw new NotSupportedException($"HttpAsm does not listen on Unix sockets yet ({url}): they come with P4.");
        if (!string.Equals(address.Scheme, "http", StringComparison.OrdinalIgnoreCase))
            throw new NotSupportedException($"HttpAsm serves cleartext HTTP so far ({url}): HTTPS endpoints come with P1.");
        IPAddress ip = address.Host switch
        {
            "localhost" => IPAddress.Loopback,
            "*" or "+" => IPAddress.Any,
            _ when IPAddress.TryParse(address.Host, out IPAddress? parsed) => parsed,
            _ => throw new NotSupportedException($"HttpAsm binds IP addresses, not host names ({url})."),
        };
        if (ip.AddressFamily != AddressFamily.InterNetwork)
            throw new NotSupportedException($"HttpAsm serves IPv4 endpoints so far ({url}): IPv6 comes with P1.");
        return new IPEndPoint(ip, address.Port);
    }

    /// <summary>An errno's name for a message.</summary>
    /// <param name="errno">The positive errno.</param>
    /// <returns>Its text (Marshal's), with the number.</returns>
    private static string Errno(int errno) => $"{Marshal.GetPInvokeErrorMessage(errno)} (errno {errno})";

    /// <summary>
    /// The native handler: libhttpasm.so calls it on a worker for each complete request, with the
    /// dispatcher's handle as its context. No exception may cross back into assembly, so anything
    /// thrown here answers 500 (harmless if the request was answered already: the library refuses a
    /// second answer).
    /// </summary>
    /// <param name="context">The dispatcher's <see cref="GCHandle"/>.</param>
    /// <param name="exchange">The request's exchange.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static unsafe void OnRequest(void* context, nint exchange)
    {
        try
        {
            Unsafe.As<Dispatcher>(GCHandle.FromIntPtr((nint)context).Target!).OnRequest(exchange);
        }
        catch
        {
            Failed(exchange);
        }

        // (By itself: a method that calls the library pays for the call's frame as it begins, this one with each request.)
        [MethodImpl(MethodImplOptions.NoInlining)]
        static void Failed(nint exchange) => Native.ExchangeRespond(exchange, 500, null, 0, null, 0);
    }
}
