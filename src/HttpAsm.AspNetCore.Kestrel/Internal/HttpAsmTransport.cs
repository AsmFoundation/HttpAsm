using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Connections;
using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What Kestrel's own server asks for its listeners, as it asks its socket transport on another day: each becomes a server of the library's, whose workers accept, read and answer. Kestrel decides by all of its rules
/// where the app listens - in code, in the configuration, by its URLs, by default -, and never gets a connection.
/// </summary>
/// <remarks>
/// The way in is a public one, which other transports use to carry connections to Kestrel. What Kestrel decides that way nobody has to decide again here: which endpoints count where several places name some, what
/// "localhost" and "*" are, that a taken port is an error and a missing IPv6 is none, and what to stop and to start when the configuration changes.
/// </remarks>
/// <param name="options">The app's options.</param>
/// <param name="logger">Where the server logs.</param>
internal sealed class HttpAsmTransport(HttpAsmServerOptions options, ILogger logger) : IConnectionListenerFactory, IConnectionListenerFactorySelector
{
    /// <summary>The servers that were started and are not freed yet. Under its own lock: Kestrel stops several at once.</summary>
    private readonly List<NativeServer> _servers = [];

    /// <summary>Makes a dispatcher to the app, one for each server.</summary>
    internal Func<Dispatcher>? Dispatchers { get; set; }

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

    /// <summary>Starts a server for an endpoint of the app's: it listens, and answers, once this returns.</summary>
    /// <param name="endpoint">Where to listen.</param>
    /// <param name="cancellationToken">Not looked at: nothing here waits.</param>
    /// <returns>The listener, by which Kestrel stops the server again.</returns>
    /// <exception cref="NotSupportedException">The server cannot serve the endpoint, or never saw it being made.</exception>
    /// <exception cref="AddressInUseException">The port is taken.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise.</exception>
    /// <exception cref="IOException">There is no memory for a server, or no descriptor.</exception>
    public ValueTask<IConnectionListener> BindAsync(EndPoint endpoint, CancellationToken cancellationToken = default)
    {
        WatchedEndpoint? watched = options.Watch.TakeNext();
        if (watched is null)
            throw Refuse($"{endpoint}: ConfigureKestrel adds this endpoint behind a call of ConfigureEndpointDefaults, where the server cannot see what is set for it. Set the defaults in a callback of their own before that "
                + "one (ConfigureKestrel may be called again), or hand the callback to UseHttpAsm(options => ...), where the same lines work");
        // (Asked for all of them as the server starts. What comes here for the first time is a URL's, or the changed configuration's.)
        if (KestrelSettings.Refusal(watched.Problems()) is { } refusal)
            throw Refusal = refusal;
        var address = (IPEndPoint)endpoint;
        NativeServer server = watched.IsLocalhost ? StartLocalhost(watched, address)
            : address.Address.Equals(IPAddress.IPv6Any) ? Start(watched, IPAddress.Any, address.Address, address.Port)      // (Kestrel's listener on [::] takes IPv4 clients too)
            : address.AddressFamily == AddressFamily.InterNetworkV6 ? Start(watched, null, address.Address, address.Port)
            : Start(watched, address.Address, null, address.Port);
        return new(new Listener(this, server, new IPEndPoint(address.Address, server.Port)));
    }

    /// <summary>
    /// "localhost": Kestrel asks for 127.0.0.1 and then for ::1, and is content with one of them. One server listens on both, with one set of workers, where the machine has both.
    /// </summary>
    /// <param name="watched">The endpoint, which keeps the server for the second question.</param>
    /// <param name="address">The address that is asked for.</param>
    /// <returns>The server that listens there.</returns>
    /// <exception cref="AddressInUseException">The port is taken.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise: the machine has no such address.</exception>
    /// <exception cref="IOException">There is no memory for a server, or no descriptor.</exception>
    private NativeServer StartLocalhost(WatchedEndpoint watched, IPEndPoint address)
    {
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
        {
            NativeServer? both = watched.Loopbacks;
            watched.Loopbacks = null;
            return both ?? Start(watched, null, address.Address, address.Port);
        }
        try
        {
            return watched.Loopbacks = Start(watched, address.Address, IPAddress.IPv6Loopback, address.Port);
        }
        catch (Exception e) when (e is SocketException or AddressInUseException)
        {
            // (One of the two is missing or taken. Whichever it is, each is asked for by itself then, and Kestrel hears of the one that fails, and says which.)
            return Start(watched, address.Address, null, address.Port);
        }
    }

    /// <summary>Starts a server, with a dispatcher of its own, and TLS of its own.</summary>
    /// <param name="watched">The endpoint.</param>
    /// <param name="four">The IPv4 address, or null.</param>
    /// <param name="six">The IPv6 address, or null.</param>
    /// <param name="port">The port.</param>
    /// <returns>The server.</returns>
    /// <exception cref="AddressInUseException">The port is taken.</exception>
    /// <exception cref="SocketException">It cannot listen there otherwise.</exception>
    /// <exception cref="IOException">There is no memory for a server, or no descriptor.</exception>
    /// <exception cref="NotSupportedException">The library does not sign with the key of a certificate, or cannot have it.</exception>
    private NativeServer Start(WatchedEndpoint watched, IPAddress? four, IPAddress? six, int port)
    {
        TlsEndpoint? tls = null;
        try
        {
            if (watched.IsHttps)
                tls = new TlsEndpoint(watched.Name, watched.Https!, watched.Protocols, logger);
            NativeServer server = NativeServer.Start(Dispatchers!(), options, watched.Protocols, tls, four, six, port, logger);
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

    /// <summary>A server of the library's, as Kestrel sees it: a listener whose connections never come.</summary>
    /// <param name="transport">The transport that keeps the server.</param>
    /// <param name="server">The server. "localhost" has two listeners for one: the first that is asked to stop stops it for both, and Kestrel asks both together.</param>
    /// <param name="endpoint">Where it listens, with the port that it got.</param>
    private sealed class Listener(HttpAsmTransport transport, NativeServer server, IPEndPoint endpoint) : IConnectionListener
    {
        /// <summary>Over once the server has stopped: Kestrel waits for a connection until then.</summary>
        private readonly TaskCompletionSource<ConnectionContext?> _over = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <inheritdoc/>
        public EndPoint EndPoint => endpoint;

        /// <summary>The next connection, for Kestrel to serve: there is none, for the workers have them all.</summary>
        /// <param name="cancellationToken">Not looked at: Kestrel gives none, and stops the listener.</param>
        /// <returns>Null, once the server has stopped.</returns>
        public ValueTask<ConnectionContext?> AcceptAsync(CancellationToken cancellationToken = default) => new(_over.Task);

        /// <summary>Stops the server: nobody can connect any more, and every request that came is over behind this.</summary>
        /// <param name="cancellationToken">Ends the waiting for requests that are not over (<see cref="NativeServer.StopAsync"/>).</param>
        /// <returns>The stop.</returns>
        public async ValueTask UnbindAsync(CancellationToken cancellationToken = default)
        {
            await server.StopAsync(cancellationToken).ConfigureAwait(false);
            _over.TrySetResult(null);
        }

        /// <summary>Frees the server, once no request can touch it any more (<see cref="NativeServer.FreeAsync"/>).</summary>
        /// <returns>The end.</returns>
        public async ValueTask DisposeAsync()
        {
            await server.FreeAsync().ConfigureAwait(false);
            _over.TrySetResult(null);
            lock (transport._servers)
                transport._servers.Remove(server);
        }
    }
}
