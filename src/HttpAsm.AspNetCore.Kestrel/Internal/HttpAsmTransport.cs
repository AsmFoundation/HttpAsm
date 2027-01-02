using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Quic;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;
using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What Kestrel's own server asks for its listeners, as it asks its socket transport and its QUIC on another day: each endpoint becomes a server of the library's, whose workers accept, read and answer. Kestrel decides by all
/// of its rules where the app listens - in code, in the configuration, by its URLs, by default -, and never gets a connection.
/// </summary>
/// <remarks>
/// <para>The way in is a public one, which other transports use to carry connections to Kestrel. What Kestrel decides that way nobody has to decide again here: which endpoints count where several places name some, what
/// "localhost" and "*" are, that a taken port is an error and a missing IPv6 is none, and what to stop and to start when the configuration changes.</para>
/// <para>An endpoint with HTTP/3 beside the others is one server, for its workers read both transports. Kestrel asks for TCP's listener first and for QUIC's behind it: the first question starts the server, and the second
/// finds it.</para>
/// </remarks>
/// <param name="options">The app's options.</param>
/// <param name="logger">Where the server logs.</param>
/// <param name="connections">The same log under the name that Kestrel has for what becomes of connections (<see cref="RefusedConnections.Category"/>).</param>
internal sealed class HttpAsmTransport(HttpAsmServerOptions options, ILogger logger, ILogger connections) : IConnectionListenerFactory, IMultiplexedConnectionListenerFactory, IConnectionListenerFactorySelector
{
    /// <summary>The servers that were started and are not freed yet. Under its own lock: Kestrel stops several at once.</summary>
    private readonly List<NativeServer> _servers = [];

    /// <summary>Makes a dispatcher to the app, one for each server.</summary>
    internal Func<Dispatcher>? Dispatchers { get; set; }

    /// <summary>The app's settings for QUIC (<c>UseQuic</c>), all of which the server can do; Kestrel's defaults until they are set.</summary>
    internal QuicTransportOptions Quic { get; set; } = new();

    /// <summary>The app's settings for Kestrel's sockets (<c>UseSockets</c>), likewise.</summary>
    internal SocketTransportOptions Sockets { get; set; } = new();

    /// <summary>What the server refused last as Kestrel asked for a listener (null: nothing). Kestrel lets go of it where it was for one of the two addresses of "localhost", and says that it could not listen there.</summary>
    internal NotSupportedException? Refusal { get; private set; }

    /// <summary>How many buffers of larger answers are lent to the library (<see cref="Dispatcher.LentBuffers"/>), over all servers.</summary>
    internal int LentBuffers
    {
        get
        {
            lock (_servers)
                return _servers.Sum(server => server.Dispatcher.LentBuffers);
        }
    }

    /// <summary>The library's servers that there are now.</summary>
    internal NativeServer[] Servers
    {
        get
        {
            lock (_servers)
                return [.. _servers];
        }
    }

    /// <summary>Every endpoint is for this transport, those that it cannot serve too: they are refused here, by name.</summary>
    /// <param name="endpoint">The endpoint.</param>
    /// <returns>True.</returns>
    public bool CanBind(EndPoint endpoint) => true;

    /// <summary>Starts a server for an endpoint of the app's: it listens over TCP, and over QUIC where the endpoint has HTTP/3, and answers, once this returns.</summary>
    /// <param name="endpoint">Where to listen.</param>
    /// <param name="cancellationToken">Not looked at: nothing here waits.</param>
    /// <returns>TCP's listener, by which Kestrel stops the server again.</returns>
    /// <exception cref="NotSupportedException">The server cannot serve the endpoint, or never saw it being made.</exception>
    /// <exception cref="AddressInUseException">The port is taken, TCP's or UDP's.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise.</exception>
    /// <exception cref="IOException">There is no memory for a server, or no descriptor.</exception>
    public ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default)
    {
        WatchedEndpoint watched = Servable(options.Watch.TakeNext(), endpoint);
        var address = (IPEndPoint)endpoint;
        // Where the kernel is to choose the port it does so for TCP, and may have given UDP's of that number to somebody else. Kestrel does not try: it writes into its log that such an endpoint goes without HTTP/3, and does not ask
        // for that listener.
        bool hasHttp3 = watched.HasHttp3 && address.Port != 0;
        NativeServer server = Serve(watched, address, hasHttp3 ? watched.Protocols : watched.Protocols & ~HttpProtocols.Http3);
        watched.ForHttp3 = hasHttp3 ? server : null;
        return new(new Listener(this, server, address));
    }

    /// <summary>The same over QUIC: the server that TCP's question has started, or a new one for an endpoint that has HTTP/3 alone.</summary>
    /// <param name="endpoint">Where to listen.</param>
    /// <param name="features">Not looked at: it is Kestrel's word for the TLS of its own QUIC, and the endpoint's settings say more.</param>
    /// <param name="cancellationToken">Not looked at: nothing here waits.</param>
    /// <returns>QUIC's listener. Kestrel stops both together, and the first of them that is asked stops the server.</returns>
    /// <exception cref="NotSupportedException">The server cannot serve the endpoint, or never saw it being made.</exception>
    /// <exception cref="AddressInUseException">The port is taken.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise.</exception>
    /// <exception cref="IOException">There is no memory for a server, or no descriptor.</exception>
    public ValueTask<IMultiplexedConnectionListener> BindAsync(EndPoint endpoint, IFeatureCollection? features = null, CancellationToken cancellationToken = default)
    {
        WatchedEndpoint watched = Servable(options.Watch.TakeNextOverQuic(), endpoint);
        var address = (IPEndPoint)endpoint;
        NativeServer server = watched.ForHttp3 ?? Serve(watched, address, watched.Protocols);
        watched.ForHttp3 = null;
        return new(new Listener(this, server, address));
    }

    /// <summary>The endpoint that Kestrel asks a listener for, if the server can serve it.</summary>
    /// <param name="watched">The endpoint as the watch has it; null: it never saw it.</param>
    /// <param name="endpoint">Its address.</param>
    /// <returns>The endpoint.</returns>
    /// <exception cref="NotSupportedException">The server cannot serve it, or never saw it being made.</exception>
    private WatchedEndpoint Servable(WatchedEndpoint? watched, EndPoint endpoint)
    {
        if (watched is null)
            throw Refuse($"{endpoint}: ConfigureKestrel adds this endpoint behind a call of ConfigureEndpointDefaults, where the server cannot see what is set for it. Set the defaults in a callback of their own before that "
                + "one (ConfigureKestrel may be called again), or hand the callback to UseHttpAsm(options => ...), where the same lines work");
        // (Asked for all of them as the server starts. What comes here for the first time is a URL's, or the changed configuration's.)
        if (KestrelSettings.Refusal(watched.Problems()) is { } refusal)
            throw Refusal = refusal;
        return watched;
    }

    /// <summary>Starts a server for an address that Kestrel names, or finds the one that listens there already.</summary>
    /// <param name="watched">The endpoint.</param>
    /// <param name="address">The address.</param>
    /// <param name="protocols">The versions of HTTP that the server is to speak.</param>
    /// <returns>The server.</returns>
    /// <exception cref="Exception">As <see cref="Start"/>.</exception>
    private NativeServer Serve(WatchedEndpoint watched, IPEndPoint address, HttpProtocols protocols) =>
        watched.IsLocalhost ? StartLocalhost(watched, address, protocols)
        : address.Address.Equals(IPAddress.IPv6Any) ? Start(watched, IPAddress.Any, address.Address, address.Port, protocols)       // (Kestrel's listener on [::] takes IPv4 clients too)
        : address.AddressFamily == AddressFamily.InterNetworkV6 ? Start(watched, null, address.Address, address.Port, protocols)
        : Start(watched, address.Address, null, address.Port, protocols);

    /// <summary>
    /// "localhost": Kestrel asks for 127.0.0.1 and then for ::1, and is content with one of them. One server listens on both, with one set of workers, where the machine has both.
    /// </summary>
    /// <param name="watched">The endpoint, which keeps the server for the second question.</param>
    /// <param name="address">The address that is asked for.</param>
    /// <param name="protocols">The versions of HTTP.</param>
    /// <returns>The server that listens there.</returns>
    /// <exception cref="AddressInUseException">The port is taken.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise: the machine has no such address.</exception>
    /// <exception cref="IOException">There is no memory for a server, or no descriptor.</exception>
    private NativeServer StartLocalhost(WatchedEndpoint watched, IPEndPoint address, HttpProtocols protocols)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            NativeServer? both = watched.Loopbacks;
            watched.Loopbacks = null;
            return both ?? Start(watched, null, address.Address, address.Port, protocols);
        }
        try
        {
            return watched.Loopbacks = Start(watched, address.Address, IPAddress.IPv6Loopback, address.Port, protocols);
        }
        catch (Exception e) when (e is SocketException or AddressInUseException)
        {
            // (One of the two is missing or taken. Whichever it is, each is asked for by itself then, and Kestrel hears of the one that fails, and says which.)
            return Start(watched, address.Address, null, address.Port, protocols);
        }
    }

    /// <summary>Starts a server, with a dispatcher of its own, and TLS of its own.</summary>
    /// <param name="watched">The endpoint.</param>
    /// <param name="four">The IPv4 address, or null.</param>
    /// <param name="six">The IPv6 address, or null.</param>
    /// <param name="port">The port.</param>
    /// <param name="protocols">The versions of HTTP.</param>
    /// <returns>The server.</returns>
    /// <exception cref="AddressInUseException">The port is taken.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise.</exception>
    /// <exception cref="IOException">There is no memory for a server, or no descriptor.</exception>
    /// <exception cref="NotSupportedException">The library does not sign with the key of a certificate, or cannot have it.</exception>
    private NativeServer Start(WatchedEndpoint watched, IPAddress? four, IPAddress? six, int port, HttpProtocols protocols)
    {
        TlsEndpoint? tls = null;
        try
        {
            if (watched.IsHttps)
                tls = new TlsEndpoint(watched.Name, watched.Https!, protocols, watched.HidesHttp3, Quic, logger);
            // Clients are sent away where the app has a limit, and over QUIC where a worker's own is reached (QuicConfiguration.Connections). Nobody need look at the count of any other.
            RefusedConnections? refused = options.Limits.MaxConcurrentConnections is null && (protocols & HttpProtocols.Http3) == 0 ? null : new RefusedConnections(() => watched.Name, connections);
            Dispatcher dispatcher = Dispatchers!();
#pragma warning disable CA2252 // (Marked as a preview since .NET 6, as all of QUIC was then: KestrelSettings.)
            dispatcher.LetsWait(NativeServer.MostWaiting(options.Limits.MaxResponseBufferSize, Sockets.MaxWriteBufferSize), NativeServer.MostWaiting(options.Limits.MaxResponseBufferSize, Quic.MaxWriteBufferSize));
#pragma warning restore CA2252
            NativeServer server = NativeServer.Start(dispatcher, options, Sockets, protocols, tls, four, six, port, refused, logger);
            lock (_servers)
                _servers.Add(server);
            return server;
        }
        catch (NotSupportedException e)
        {
            tls?.Dispose();
            throw Refusal = KestrelSettings.Refusal([$"{watched.Name}: {e.Message.TrimEnd('.')}"], e)!;
        }
        catch
        {
            tls?.Dispose();
            throw;
        }
    }

    /// <summary>Refuses an endpoint.</summary>
    /// <param name="problem">What is missing.</param>
    /// <returns>The exception, for the caller to throw.</returns>
    private NotSupportedException Refuse(string problem) => Refusal = KestrelSettings.Refusal([problem])!;

    /// <summary>A server of the library's, as Kestrel sees it: a listener whose connections never come, over TCP or over QUIC.</summary>
    /// <param name="transport">The transport that keeps the server.</param>
    /// <param name="server">The server. "localhost" has two listeners for one, and HTTP/3 one of its own beside TCP's: the first that is asked to stop stops it for all, and Kestrel asks them together.</param>
    /// <param name="address">Where it was to listen; the port that it got may be another.</param>
    private sealed class Listener(HttpAsmTransport transport, NativeServer server, IPEndPoint address) : IConnectionListener, IMultiplexedConnectionListener
    {
        /// <summary>Over once the server has stopped: Kestrel waits for a connection until then.</summary>
        private readonly TaskCompletionSource _over = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>Where the server listens, with the port that it got. Kestrel asks for HTTP/3 behind TCP only where this is what it had asked for.</summary>
        public EndPoint EndPoint { get; } = new IPEndPoint(address.Address, server.Port);

        /// <summary>The next connection, for Kestrel to serve: there is none, for the workers have them all.</summary>
        /// <param name="cancellationToken">Not looked at: Kestrel gives none, and stops the listener.</param>
        /// <returns>Null, once the server has stopped.</returns>
        public async ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default)
        {
            await _over.Task.ConfigureAwait(false);
            return null;
        }

        /// <summary>The same over QUIC.</summary>
        /// <param name="features">Not looked at.</param>
        /// <param name="cancellationToken">Likewise.</param>
        /// <returns>Null, once the server has stopped.</returns>
        public async ValueTask<MultiplexedConnectionContext?> AcceptAsync(IFeatureCollection? features = null, CancellationToken cancellationToken = default)
        {
            await _over.Task.ConfigureAwait(false);
            return null;
        }

        /// <summary>Stops the server: nobody can connect any more, and every request that came is over behind this.</summary>
        /// <param name="cancellationToken">Ends the waiting for requests that are not over (<see cref="NativeServer.StopAsync"/>).</param>
        /// <returns>The stop.</returns>
        public async ValueTask UnbindAsync(CancellationToken cancellationToken = default)
        {
            await server.StopAsync(cancellationToken).ConfigureAwait(false);
            _over.TrySetResult();
        }

        /// <summary>Frees the server, once no request can touch it any more (<see cref="NativeServer.FreeAsync"/>).</summary>
        /// <returns>The end.</returns>
        public async ValueTask DisposeAsync()
        {
            await server.FreeAsync().ConfigureAwait(false);
            _over.TrySetResult();
            lock (transport._servers)
                transport._servers.Remove(server);
        }
    }
}
