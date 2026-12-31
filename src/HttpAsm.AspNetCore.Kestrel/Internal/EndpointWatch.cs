using System.Net;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Server.Kestrel;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Configuration;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Sees every endpoint that Kestrel's options are given, in code, in the configuration or by a URL, and says which one it is that Kestrel wants to listen on now.
/// </summary>
/// <remarks>
/// <para>Kestrel keeps its list of endpoints to itself. Open to everybody are the callback that it runs over each endpoint as that is made (<see cref="KestrelServerOptions.ConfigureEndpointDefaults"/>),
/// and an endpoint's connection middleware, which it puts together right before it listens. The watch has the first place in both. What an app has for defaults of its own runs behind it (<see
/// cref="Defaults"/>).</para>
/// <para>There is one place for that callback. An app that calls ConfigureEndpointDefaults on Kestrel's own class, as in <c>ConfigureKestrel</c>, puts its own there, and nobody is told. So the server looks behind
/// each callback of the app's whether the watch is still in its place (<see cref="Settle"/>). Where it is not, two endpoints that are made to look at them alone show what the app's callback does to one; the
/// watch goes back to its place, and does the same to every endpoint from then on.</para>
/// <para>Footgun: endpoints that one callback of the app's adds behind such a call the watch never sees. Kestrel asks for them all the same (<see cref="TakeNext"/> has nothing then), and the start is refused.</para>
/// </remarks>
internal sealed class EndpointWatch
{
    /// <summary>The address of an endpoint that is made to be looked at. It never comes into Kestrel's list.</summary>
    private sealed class Nowhere : EndPoint;

    /// <summary>Ends the making of such an endpoint before Kestrel has it in its list: the only way to have none there afterwards, for nobody can take one out.</summary>
    private sealed class OnlyLooking : Exception;

    /// <summary>All three protocols: what an endpoint has of <see cref="HttpProtocols"/> at the most.</summary>
    private const HttpProtocols Every = HttpProtocols.Http1AndHttp2AndHttp3;

    /// <summary>Kestrel's options: the server's own, as the class that they inherit, whose methods of the same name are Kestrel's.</summary>
    private readonly KestrelServerOptions _kestrel;
    /// <summary>The endpoints seen, in their order.</summary>
    private readonly List<WatchedEndpoint> _endpoints = [];
    /// <summary>Whether the endpoints were looked at (<see cref="Forget"/>), and new ones are not kept.</summary>
    private bool _forgets;
    /// <summary>Whether an endpoint is being made only to be looked at.</summary>
    private bool _looking;
    /// <summary>Whether the watch was asked over that one: it is in its place then.</summary>
    private bool _isInPlace;
    /// <summary>The endpoint whose middleware was put together last (null: none, or it was taken).</summary>
    private WatchedEndpoint? _next;
    /// <summary>What Kestrel itself puts behind an endpoint that it listens on, by its class: the first one's says it, on which the app had put nothing (null: it listens on none yet).</summary>
    private Type? _kestrels;

    /// <summary>Puts the watch in its place.</summary>
    /// <param name="kestrel">The options, new: an endpoint that they have already is one that the watch has not seen.</param>
    internal EndpointWatch(KestrelServerOptions kestrel)
    {
        _kestrel = kestrel;
        _kestrel.ConfigureEndpointDefaults(OnEndpoint);
    }

    /// <summary>The app's own callback over each endpoint that is made; the last one counts.</summary>
    internal Action<ListenOptions> Defaults { get; set; } = static _ => { };

    /// <summary>What the app's defaults, set through Kestrel's own class, do to an endpoint that the watch cannot do again (null: nothing).</summary>
    internal string? Problem { get; private set; }

    /// <summary>The endpoints seen until the server listens. Kestrel's configuration is not among them until it is loaded, and a URL's is made as the server listens.</summary>
    internal IReadOnlyList<WatchedEndpoint> Endpoints => _endpoints;

    /// <summary>Lets go of the endpoints: they were looked at. From here on an endpoint is only told of as Kestrel listens on it (<see cref="TakeNext"/>).</summary>
    /// <remarks>Kestrel makes all of a configuration's endpoints again each time that it changes, and an app may live through many changes.</remarks>
    internal void Forget()
    {
        _endpoints.Clear();
        _forgets = true;
    }

    /// <summary>The endpoint that Kestrel is about to listen on: it has put the endpoint's middleware together, and asks for a listener next.</summary>
    /// <returns>The endpoint, once; null where the watch never saw it.</returns>
    internal WatchedEndpoint? TakeNext()
    {
        if (_next is not { } next)
            return null;
        _next = null;
        // (Nobody has looked behind the callback that an app has for an endpoint of the configuration by its name, where that comes with a change of the configuration.)
        Type? behind = next.Behind?.Target?.GetType();
        _kestrels ??= behind;
        next.HasMiddleware |= behind != _kestrels;
        return next;
    }

    /// <summary>Kestrel's callback over a new endpoint.</summary>
    /// <param name="listen">The endpoint, as the configuration's defaults left it. What the app does to it comes behind this.</param>
    private void OnEndpoint(ListenOptions listen)
    {
        if (_looking)
        {
            _isInPlace = true;
            return;
        }
        var endpoint = new WatchedEndpoint(listen);
        if (!_forgets)
            _endpoints.Add(endpoint);
        // The first of its middleware is asked last, and whenever it is, Kestrel is about to listen on this very endpoint, or on a copy of it: "localhost" is two, one for each family.
        listen.Use(next =>
        {
            if (!endpoint.IsAsked)
            {
                endpoint.Behind = next;
                _next = endpoint;
            }
            return next;
        });
        Defaults(listen);
        endpoint.LookForMiddleware();           // (now, for a URL's endpoint: Kestrel listens next, and puts its own there first)
    }

    /// <summary>
    /// Behind a callback of the app's: puts the watch back in its place where the app has set defaults of its own through Kestrel's class, and does from then on what those do.
    /// </summary>
    /// <remarks>
    /// They are asked over two endpoints, one that has no protocol yet and one that has all: so it is known for each protocol whether they add it, take it away or leave it as it is, whatever the
    /// configuration's "EndpointDefaults" says. What else they do they do to both.
    /// Defaults that fail stay where they are: they fail again as an endpoint is made, as on Kestrel, and where none is made nobody minds.
    /// </remarks>
    internal void Settle()
    {
        _isInPlace = false;
        ListenOptions none, all;
        try
        {
            Look(null);
            if (_isInPlace)
                return;
            none = Look(HttpProtocols.None);
            all = Look(Every);
        }
        catch (Exception)
        {
            return;
        }
        HttpProtocols added = none.Protocols, left = all.Protocols;
        bool isPlain = added == HttpProtocols.None && left == Every;
        bool hidesHttp3 = none.DisableAltSvcHeader;
        var looked = new WatchedEndpoint(none);
        looked.LookForMiddleware();
        Problem = looked.IsHttps ? "ConfigureEndpointDefaults, called in ConfigureKestrel, uses UseHttps"
            : looked.HasMiddleware ? "ConfigureEndpointDefaults, called in ConfigureKestrel, adds connection middleware (Use, UseConnectionLogging, UseConnectionHandler)" : null;
        Defaults = listen =>
        {
            if (!isPlain)                       // (a protocol that is set counts as the app's word, which one that is only there does not)
                listen.Protocols = (listen.Protocols & left) | (~listen.Protocols & added);
            if (hidesHttp3)
                listen.DisableAltSvcHeader = true;
        };
        _kestrel.ConfigureEndpointDefaults(OnEndpoint);
    }

    /// <summary>Makes an endpoint to look at, which whatever stands in the watch's place has been over, and nothing else.</summary>
    /// <param name="protocols">The protocols that it has at first; null: Kestrel's own default.</param>
    /// <returns>The endpoint. Kestrel does not know it.</returns>
    /// <exception cref="Exception">What the app's defaults throw.</exception>
    private ListenOptions Look(HttpProtocols? protocols)
    {
        ListenOptions? made = null;
        KestrelConfigurationLoader? loader = _kestrel.ConfigurationLoader;
        _looking = true;
        try
        {
            // (Never with the app's configuration: defaults that use HTTPS would load it, sooner than Kestrel does, and what the app says behind this would come too late for its endpoints. One of
            // the watch's own is the only way to have an endpoint begin with other protocols.)
            _kestrel.ConfigurationLoader = null;
            if (protocols is { } first)
                _kestrel.Configure(new ConfigurationBuilder().AddInMemoryCollection([new("EndpointDefaults:Protocols", first.ToString())]).Build());
            _kestrel.Listen(new Nowhere(), listen =>
            {
                made = listen;
                throw new OnlyLooking();
            });
        }
        catch (OnlyLooking)
        {
        }
        finally
        {
            _looking = false;
            _kestrel.ConfigurationLoader = loader;
        }
        return made!;
    }
}

/// <summary>An endpoint that an app gave Kestrel's options.</summary>
/// <param name="listen">The endpoint as Kestrel made it. The app may change it until the server starts.</param>
internal sealed class WatchedEndpoint(ListenOptions listen)
{
    /// <summary>Where the middleware of an endpoint ends that is only put together to see what there is of it.</summary>
    private static readonly ConnectionDelegate s_end = static _ => Task.CompletedTask;

    /// <summary>The endpoint's name as Kestrel says it: "http://localhost:5000", "https://[::]:443", "http://unix:/run/app.sock".</summary>
    internal string Name => listen.ToString()!;

    /// <summary>Whether it is HTTPS. (Kestrel says so in the name alone.)</summary>
    internal bool IsHttps => Name.StartsWith("https:", StringComparison.Ordinal);

    /// <summary>Whether it is this machine's name for itself, "localhost" or one that ends so: two addresses then, 127.0.0.1 and ::1, for each of which Kestrel wants a listener.</summary>
    internal bool IsLocalhost
    {
        get
        {
            string name = Name;
            return listen.IPEndPoint is not null && name.AsSpan(0, name.LastIndexOf(':')).EndsWith("localhost", StringComparison.OrdinalIgnoreCase);
        }
    }

    /// <summary>"localhost": the server that listens on both addresses already, between Kestrel's first question and its second (null: none).</summary>
    internal NativeServer? Loopbacks { get; set; }

    /// <summary>Whether the endpoint's middleware is being put together to be looked at (<see cref="LookForMiddleware"/>), and not for Kestrel to listen.</summary>
    internal bool IsAsked { get; private set; }

    /// <summary>What stood behind the watch's own middleware when Kestrel put it together to listen: its own, or the app's in front of that (null: it has not yet).</summary>
    internal ConnectionDelegate? Behind { get; set; }

    /// <summary>
    /// Whether the app was seen to put connection middleware on the endpoint, which runs over a connection's octets before HTTP does, or in its place: the library's workers have those, and no .NET code sees them.
    /// </summary>
    internal bool HasMiddleware { get; set; }

    /// <summary>Looks whether the app has put connection middleware on the endpoint by now.</summary>
    /// <remarks>Kestrel has a way to put the middleware together, and none to list it. What is added here ends it, and comes out as it is where nothing stands before it; at any other time it lets
    /// what comes behind it through. An endpoint with HTTPS has Kestrel's own there, which counts.</remarks>
    internal void LookForMiddleware()
    {
        bool isEnd = true;
        listen.Use(next => isEnd ? s_end : next);
        IsAsked = true;
        try
        {
            HasMiddleware |= !ReferenceEquals(listen.Build(), s_end);
        }
        catch (Exception)
        {
            HasMiddleware = true;               // (somebody's failed to be made: so there is some)
        }
        finally
        {
            IsAsked = isEnd = false;
        }
    }

    /// <summary>What the server cannot do yet of what the endpoint asks for.</summary>
    /// <returns>It in words, with what helps; null: nothing is missing.</returns>
    internal string? Problem()
    {
        if (listen.SocketPath is not null)
            return $"{Name}: Unix sockets are not served yet. Listen on an address, or serve the application with Kestrel";
        if (listen.PipeName is not null)
            return $"{Name}: named pipes are Windows' own. Listen on an address";
        if (listen.IPEndPoint is null)
            return $"{Name}: sockets that are open already (ListenHandle, UseSystemd) are not taken over yet. Listen on an address, or serve the application with Kestrel";
        if (IsHttps)
            return $"{Name}: HTTPS is not served yet. End it in front of the application (a proxy) and listen on http there, or serve the application with Kestrel";
        // (Without HTTPS there is no HTTP/3 on Kestrel either, which goes on where HTTP/1.1 is there to fall back on. With no protocol at all it listens, and closes each connection without a word.)
        if (listen.Protocols is not (HttpProtocols.Http1AndHttp2 or HttpProtocols.Http1AndHttp2AndHttp3))
            return $"{Name}: Protocols = {listen.Protocols}. An endpoint without HTTPS serves HTTP/1.1 and HTTP/2 both, and cannot be held to one of them yet. Leave Protocols as it is";
        if (HasMiddleware)
            return $"{Name}: connection middleware (Use, UseConnectionLogging, UseConnectionHandler) sees a connection's octets, which HttpAsm's workers read themselves. Take it out, or serve the application with Kestrel";
        return null;
    }
}
