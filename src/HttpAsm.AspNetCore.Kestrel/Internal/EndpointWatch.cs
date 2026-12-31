using System.Net;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Server.Kestrel;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Sees every endpoint that Kestrel's options are given, in code, in the configuration or by a URL, and says which one it is that Kestrel wants to listen on now.
/// </summary>
/// <remarks>
/// <para>Kestrel keeps its list of endpoints to itself. Open to everybody are the callback that it runs over each endpoint as that is made (<see cref="KestrelServerOptions.ConfigureEndpointDefaults"/>),
/// and an endpoint's connection middleware, which it puts together right before it listens: twice where the endpoint has HTTP/3 beside the others, for what stands before HTTP/3 is another list. The watch has the first place in
/// all of them. What an app has for defaults of its own runs behind it (<see cref="Defaults"/>).</para>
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
    /// <summary>Whether the watch was asked over that one: it is in its place then.</summary>
    private bool _isInPlace;
    /// <summary>The endpoint whose middleware was put together last (null: none, or it was taken).</summary>
    private WatchedEndpoint? _next;
    /// <summary>What stood behind the watch's own middleware on the first endpoint without HTTPS that Kestrel listened on and the app had put nothing on: Kestrel's server (null: there was none yet).</summary>
    private ConnectionDelegate? _kestrels;
    /// <summary>The same with HTTPS in front of it (null: no endpoint with HTTPS came yet).</summary>
    private ConnectionDelegate? _kestrelsWithHttps;
    /// <summary>The endpoint whose middleware for HTTP/3 was put together last (null: none, or it was taken).</summary>
    private WatchedEndpoint? _nextOverQuic;
    /// <summary>The class of what <c>UseConnectionLogging</c> puts before HTTP/3 (null: the server has not started). It is one of Kestrel's assembly, as Kestrel's server for HTTP/3 is.</summary>
    private Type? _logging;

    /// <summary>Puts the watch in its place, and the one over the HTTPS settings.</summary>
    /// <param name="kestrel">The options, new: an endpoint that they have already is one that the watch has not seen.</param>
    internal EndpointWatch(KestrelServerOptions kestrel)
    {
        _kestrel = kestrel;
        _kestrel.ConfigureEndpointDefaults(OnEndpoint);
        Https = new HttpsWatch(kestrel, this);
        Https.Begin();
    }

    /// <summary>What finds the HTTPS settings that an endpoint goes by.</summary>
    internal HttpsWatch Https { get; }

    /// <summary>Whether an endpoint is being made only to be looked at (<see cref="Look"/>).</summary>
    internal bool IsLooking { get; private set; }

    /// <summary>Whether the endpoints were looked at, and Kestrel begins to listen (<see cref="Forget"/>): new ones are not kept.</summary>
    internal bool HasStarted { get; private set; }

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
        // (Here, for Kestrel reads its options from now on whenever the configuration changes, and a look changes them for a moment.)
        Look(configuration: null, listen => _logging = ((IMultiplexedConnectionBuilder)listen.UseConnectionLogging()).Build().Target?.GetType());
        _endpoints.Clear();
        HasStarted = true;
    }

    /// <summary>The endpoint that Kestrel is about to listen on over TCP: it has put the endpoint's middleware together, and asks for a listener next.</summary>
    /// <returns>The endpoint, once; null where the watch never saw it.</returns>
    internal WatchedEndpoint? TakeNext()
    {
        if (_next is not { } next)
            return null;
        _next = null;
        next.LookForMiddlewareOverQuic();       // (while there is nothing of Kestrel's among it: that comes behind this, right before Kestrel asks for HTTP/3's listener)
        // Nobody has looked behind the callback that an app has for an endpoint of the configuration by its name, where that comes with a change of the configuration. The very first endpoint was looked at, whichever way it
        // came, and so says what Kestrel puts behind each: with HTTPS or without, for the first of the other kind may be one that comes with such a change.
        ConnectionDelegate behind = next.Behind!;
        if (next.IsHttps)
        {
            _kestrelsWithHttps ??= _kestrels is null ? behind : Https.WithHttps(_kestrels);
            next.HasMiddleware |= !HttpsWatch.IsSameWay(behind, _kestrelsWithHttps);
            next.Https ??= Https.Find(next);
            return next;
        }
        if (_kestrels is null && (_kestrelsWithHttps is null || HttpsWatch.IsSameWay(Https.WithHttps(behind), _kestrelsWithHttps)))
            _kestrels = behind;
        next.HasMiddleware |= behind.Target?.GetType() != _kestrels?.Target?.GetType();     // (by its class: so the one that goes on and does nothing else is seen here)
        return next;
    }

    /// <summary>The same over QUIC, for HTTP/3. Kestrel asks for that behind TCP's listener of the same endpoint; or alone, where the endpoint has HTTP/3 alone.</summary>
    /// <returns>The endpoint, once; null where the watch never saw it.</returns>
    internal WatchedEndpoint? TakeNextOverQuic()
    {
        if (_nextOverQuic is not { } next)
            return null;
        _nextOverQuic = null;
        // (HTTPS is no middleware here, for QUIC has its TLS within. So there is Kestrel's server for HTTP/3, and before it what the app has put there: whatever stands first tells. This is for an endpoint with HTTP/3 alone that comes with
        // a change of the configuration, which nobody has looked at before. The app's callback for it may use HTTPS by itself, and add what it likes behind that.)
        Type? first = next.BehindOverQuic!.Target?.GetType();
        next.HasMiddlewareOverQuic |= first is null || first == _logging || first.Assembly != typeof(KestrelServerOptions).Assembly;
        next.Https ??= Https.Find(next);
        return next;
    }

    /// <summary>Looks at an endpoint behind the last of the app's callbacks: what HTTPS settings it goes by, and whether there is connection middleware on it.</summary>
    /// <param name="endpoint">The endpoint.</param>
    /// <exception cref="Exception">What Kestrel throws for names of the configuration ("Sni") that it cannot read.</exception>
    internal void LookAt(WatchedEndpoint endpoint)
    {
        endpoint.LookForMiddlewareOverQuic();
        if (!endpoint.IsHttps)
        {
            endpoint.LookForMiddleware();
            return;
        }
        endpoint.Https = Https.Find(endpoint);
        endpoint.HasMiddleware |= Https.HasMiddleware(endpoint, endpoint.Https);
    }

    /// <summary>Kestrel's callback over a new endpoint.</summary>
    /// <param name="listen">The endpoint, as the configuration's defaults left it. What the app does to it comes behind this.</param>
    private void OnEndpoint(ListenOptions listen)
    {
        if (IsLooking)
        {
            _isInPlace = true;
            return;
        }
        var endpoint = new WatchedEndpoint(listen);
        if (!HasStarted)
            _endpoints.Add(endpoint);
        Https.OnEndpoint(endpoint);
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
        ((IMultiplexedConnectionBuilder)listen).Use(next =>
        {
            if (!endpoint.IsAsked)
            {
                endpoint.BehindOverQuic = next;
                _nextOverQuic = endpoint;
            }
            return next;
        });
        Defaults(listen);
        if (!endpoint.IsHttps)                  // (one that uses HTTPS by these defaults is looked at with its settings: TakeNext, LookAt)
            endpoint.LookForMiddleware();       // (now, for a URL's endpoint: Kestrel listens next, and puts its own there first)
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
        if (_kestrel.ApplicationServices is { } services)
            _kestrel.ApplicationServices = Https.Services(services);        // (Kestrel's own setup puts the app's there, once or twice)
        Https.Settle();
        _isInPlace = false;
        ListenOptions none, all;
        try
        {
            MakeOne(protocols: null);
            if (_isInPlace)
                return;
            none = MakeOne(HttpProtocols.None);
            all = MakeOne(Every);
        }
        catch (Exception)
        {
            return;
        }
        HttpProtocols added = none.Protocols, left = all.Protocols;
        bool isPlain = added == HttpProtocols.None && left == Every;
        bool hidesHttp3 = none.DisableAltSvcHeader;
        var looked = new WatchedEndpoint(none);
        if (!looked.IsHttps)
            looked.LookForMiddleware();
        looked.LookForMiddlewareOverQuic();
        Problem = looked.IsHttps ? "ConfigureEndpointDefaults, called in ConfigureKestrel, uses UseHttps"
            : looked.HasMiddleware || looked.HasMiddlewareOverQuic ? "ConfigureEndpointDefaults, called in ConfigureKestrel, adds connection middleware (Use, UseConnectionLogging, UseConnectionHandler)" : null;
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
    private ListenOptions MakeOne(HttpProtocols? protocols)
    {
        ListenOptions? made = null;
        Look(protocols is { } first ? new Dictionary<string, string?> { ["EndpointDefaults:Protocols"] = first.ToString() } : null, listen => made = listen);
        return made!;
    }

    /// <summary>Has Kestrel make an endpoint that is never in its list, and does something with it there.</summary>
    /// <param name="configuration">What Kestrel's configuration says meanwhile; null: it has none.</param>
    /// <param name="look">What is done. The app's defaults were over the endpoint, or the watch, whichever is in that place.</param>
    /// <exception cref="Exception">What the app's defaults throw, or <paramref name="look"/>.</exception>
    internal void Look(IEnumerable<KeyValuePair<string, string?>>? configuration, Action<ListenOptions> look)
    {
        KestrelConfigurationLoader? loader = _kestrel.ConfigurationLoader;
        IsLooking = true;
        try
        {
            // (Never with the app's configuration: UseHttps would load it, sooner than Kestrel does, and what the app says behind this would come too late for its endpoints. One of
            // the watch's own is the only way to have an endpoint begin with other protocols, or HTTPS settings with other versions.)
            _kestrel.ConfigurationLoader = null;
            if (configuration is not null)
                _kestrel.Configure(new ConfigurationBuilder().AddInMemoryCollection(configuration).Build());
            _kestrel.Listen(new Nowhere(), listen =>
            {
                look(listen);
                throw new OnlyLooking();
            });
        }
        catch (OnlyLooking)
        {
        }
        finally
        {
            IsLooking = false;
            _kestrel.ConfigurationLoader = loader;
        }
    }

    /// <summary>Ends a <see cref="Look"/> from within something that Kestrel would go on with.</summary>
    /// <exception cref="OnlyLooking">Always.</exception>
    internal static void EndLook() => throw new OnlyLooking();
}

/// <summary>An endpoint that an app gave Kestrel's options.</summary>
/// <param name="listen">The endpoint as Kestrel made it. The app may change it until the server starts.</param>
internal sealed class WatchedEndpoint(ListenOptions listen)
{
    /// <summary>Where the middleware of an endpoint ends that is only put together to see what there is of it.</summary>
    private static readonly ConnectionDelegate s_end = static _ => Task.CompletedTask;
    /// <summary>The same before HTTP/3.</summary>
    private static readonly MultiplexedConnectionDelegate s_endOverQuic = static _ => Task.CompletedTask;

    /// <summary>The endpoint's name as Kestrel says it: "http://localhost:5000", "https://[::]:443", "http://unix:/run/app.sock".</summary>
    internal string Name => listen.ToString()!;

    /// <summary>Whether it is HTTPS. (Kestrel says so in the name alone.)</summary>
    internal bool IsHttps => Name.StartsWith("https:", StringComparison.Ordinal);

    /// <summary>The HTTPS settings that Kestrel made since the endpoint, up to the next one, in their order: its own are among them, as a rule (<see cref="HttpsWatch.Find"/>).</summary>
    internal List<HttpsConnectionAdapterOptions> Settings { get; } = [];

    /// <summary>What it goes by with HTTPS, once somebody has looked; null: nobody has, or nobody can say.</summary>
    internal HttpsChoice? Https { get; set; }

    /// <summary>The versions of HTTP that it speaks, as the app has them now.</summary>
    internal HttpProtocols Protocols => listen.Protocols;

    /// <summary>Whether it has HTTP/3: with HTTPS alone. Kestrel leaves HTTP/3 out of an endpoint in the clear that has HTTP/1.1 too, and says so in its log, and refuses to start for any other.</summary>
    internal bool HasHttp3 => IsHttps && (listen.Protocols & HttpProtocols.Http3) != 0;

    /// <summary>Whether clients in the other versions are not told of HTTP/3.</summary>
    internal bool HidesHttp3 => listen.DisableAltSvcHeader;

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

    /// <summary>The server that listens over TCP and over QUIC already, between Kestrel's question for the one and that for the other (null: none).</summary>
    internal NativeServer? ForHttp3 { get; set; }

    /// <summary>Whether the endpoint's middleware is being put together to be looked at (<see cref="LookForMiddleware"/>), and not for Kestrel to listen.</summary>
    internal bool IsAsked { get; private set; }

    /// <summary>What stood behind the watch's own middleware when Kestrel put it together to listen: its own, or the app's in front of that (null: it has not yet).</summary>
    internal ConnectionDelegate? Behind { get; set; }

    /// <summary>
    /// Whether the app was seen to put connection middleware on the endpoint, which runs over a connection's octets before HTTP does, or in its place: the library's workers have those, and no .NET code sees them.
    /// </summary>
    internal bool HasMiddleware { get; set; }

    /// <summary>What stood behind the watch's own middleware for HTTP/3 when Kestrel put that together to listen (null: it has not yet).</summary>
    internal MultiplexedConnectionDelegate? BehindOverQuic { get; set; }

    /// <summary>Whether the app was seen to put middleware before HTTP/3, which is another list: <c>UseConnectionLogging</c> has a place in both, <c>Use</c> in the first alone.</summary>
    internal bool HasMiddlewareOverQuic { get; set; }

    /// <summary>Looks whether the app has put middleware before HTTP/3 by now.</summary>
    /// <remarks>For any endpoint, with HTTPS or without: there is none of Kestrel's among it before Kestrel listens, for QUIC has its TLS within. Footgun: behind that there is, and this would take it for the app's.</remarks>
    internal void LookForMiddlewareOverQuic()
    {
        MultiplexedConnectionDelegate? stop = s_endOverQuic;
        IMultiplexedConnectionBuilder builder = listen;
        builder.Use(next => stop ?? next);      // (as in BuildUpTo)
        IsAsked = true;
        try
        {
            HasMiddlewareOverQuic |= !ReferenceEquals(builder.Build(), s_endOverQuic);
        }
        catch (Exception)
        {
            HasMiddlewareOverQuic = true;       // (somebody's failed to be made: so there is some)
        }
        finally
        {
            stop = null;
            IsAsked = false;
        }
    }

    /// <summary>Looks whether the app has put connection middleware on the endpoint by now.</summary>
    /// <remarks>For an endpoint without HTTPS, which is Kestrel's own middleware (<see cref="HttpsWatch.HasMiddleware"/>).</remarks>
    internal void LookForMiddleware()
    {
        try
        {
            HasMiddleware |= !ReferenceEquals(BuildUpTo(s_end), s_end);
        }
        catch (Exception)
        {
            HasMiddleware = true;               // (somebody's failed to be made: so there is some)
        }
    }

    /// <summary>Puts the endpoint's middleware together to be looked at.</summary>
    /// <returns>It.</returns>
    /// <exception cref="Exception">Some of it fails to be made.</exception>
    internal ConnectionDelegate Build()
    {
        IsAsked = true;
        try
        {
            return listen.Build();
        }
        finally
        {
            IsAsked = false;
        }
    }

    /// <summary>Puts the endpoint's middleware together to be looked at, with an end of one's own.</summary>
    /// <remarks>Kestrel has a way to put the middleware together, and none to list it. What is added here ends it, and comes out as it is where nothing stands before it; at any other time it lets what comes behind it
    /// through.</remarks>
    /// <param name="end">What stands behind all that is there.</param>
    /// <returns>The middleware, or <paramref name="end"/> itself where there is none.</returns>
    /// <exception cref="Exception">Some of it fails to be made.</exception>
    internal ConnectionDelegate BuildUpTo(ConnectionDelegate end)
    {
        ConnectionDelegate? stop = end;
        listen.Use(next => stop ?? next);
        try
        {
            return Build();
        }
        finally
        {
            stop = null;
        }
    }

    /// <summary>What the server cannot do yet of what the endpoint asks for.</summary>
    /// <returns>Each thing in words, with what helps; none: nothing is missing.</returns>
    internal IEnumerable<string> Problems()
    {
        if (listen.SocketPath is not null)
            return [$"{Name}: Unix sockets are not served yet. Listen on an address, or serve the application with Kestrel"];
        if (listen.PipeName is not null)
            return [$"{Name}: named pipes are Windows' own. Listen on an address"];
        if (listen.IPEndPoint is null)
            return [$"{Name}: sockets that are open already (ListenHandle, UseSystemd) are not taken over yet. Listen on an address, or serve the application with Kestrel"];
        List<string> problems = [];
        if (listen.Protocols == HttpProtocols.None)
            problems.Add("Protocols = None. An endpoint that speaks no version of HTTP closes each connection without a word. Say which it speaks, or leave Protocols as it is");
        // (What stands before a version that the endpoint does not have is asked by nobody, on Kestrel either.)
        if ((HasMiddleware && listen.Protocols != HttpProtocols.Http3) || (HasMiddlewareOverQuic && HasHttp3))
            problems.Add("connection middleware (Use, UseConnectionLogging, UseConnectionHandler" + (IsHttps ? ", UseHttps a second time" : null) + ") sees a connection's octets, which HttpAsm's workers read themselves. Take it out, or serve the application with Kestrel");
        if (IsHttps)
            problems.AddRange(KestrelSettings.Unserved(Https));
        return problems.Select(problem => $"{Name}: {problem}");
    }
}
