using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.IO.Pipelines;
using System.Runtime.CompilerServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Finds the HTTPS settings that an endpoint of the app's goes by, whichever way the app gave them: <c>UseHttps</c> in code, an https URL, the configuration with its certificates and its names ("Sni").
/// </summary>
/// <remarks>
/// <para>Kestrel tells nobody which settings an endpoint has. Open to everybody are the callback that it runs over each object with such settings as it makes one (<see
/// cref="KestrelServerOptions.ConfigureHttpsDefaults"/>), where the watch has its place, and an endpoint's connection middleware, which cannot be put together where the settings that it goes by have no
/// certificate: so each object that was seen is asked whether it is the one (<see cref="Find"/>). Nothing but the settings themselves is touched for that, for a moment, before the server listens there.</para>
/// <para>As with the endpoints there is one place for that callback, and an app that calls ConfigureHttpsDefaults on Kestrel's own class takes it without a word. Here the watch has it back before any endpoint uses
/// it, even within the same callback of the app's: <c>UseHttps</c> begins by asking the options for a service, and those come from the watch (<see cref="Services"/>).</para>
/// <para>Not found are settings that Kestrel did not make: an object of the app's own, handed to UseHttps, and callbacks that answer each handshake (TlsHandshakeCallbackOptions, ServerOptionsSelectionCallback).
/// Such an endpoint is refused by name.</para>
/// </remarks>
/// <param name="kestrel">The options, whose watch over the endpoints this one belongs to.</param>
/// <param name="endpoints">That watch.</param>
internal sealed class HttpsWatch(KestrelServerOptions kestrel, EndpointWatch endpoints)
{
    /// <summary>What stands in for a certificate where only the middleware's making matters: Kestrel checks a certificate, builds its chain and may go to the network for it, and asks nothing of a callback.</summary>
    private static readonly Func<ConnectionContext?, string?, X509Certificate2?> s_nobodys = static (_, _) => null;

    /// <summary>The endpoint that was made last: the settings that Kestrel makes next are likely its own.</summary>
    private WatchedEndpoint? _endpoint;
    /// <summary>The settings that were made last, of all.</summary>
    private HttpsConnectionAdapterOptions? _latest;
    /// <summary>Whether the watch was asked over settings that were made only for that question: it is in its place then.</summary>
    private bool _isInPlace;
    /// <summary>The middleware of an endpoint with HTTPS and nothing of the app's, which others are held against (null: nobody has asked yet).</summary>
    private ConnectionDelegate? _clear;

    /// <summary>The app's own callback over each object with HTTPS settings that Kestrel makes; the last one counts.</summary>
    internal Action<HttpsConnectionAdapterOptions> Defaults { get; set; } = static _ => { };

    /// <summary>Puts the watch in its place.</summary>
    internal void Begin() => kestrel.ConfigureHttpsDefaults(OnSettings);

    /// <summary>Tells the watch of an endpoint that is being made.</summary>
    /// <param name="endpoint">The endpoint, before the app's own callbacks ran over it.</param>
    internal void OnEndpoint(WatchedEndpoint endpoint) => _endpoint = endpoint;

    /// <summary>The app's services as Kestrel's options hand them on: the same, with the watch looking after its place each time that somebody asks for one that has to be there.</summary>
    /// <param name="services">The app's services, or what this returned for them.</param>
    /// <returns>Them, watched.</returns>
    internal IServiceProvider Services(IServiceProvider services) => services as WatchedServices ?? new WatchedServices(services, this);

    /// <summary>Kestrel's callback over new HTTPS settings.</summary>
    /// <param name="settings">The settings, with what the configuration's "EndpointDefaults" says of them. What the app says of the endpoint's own comes behind this.</param>
    private void OnSettings(HttpsConnectionAdapterOptions settings)
    {
        if (endpoints.IsLooking)
        {
            _isInPlace = true;
            return;
        }
        // (Kept with the endpoint that was made last, and not in a list of the watch's own: Kestrel makes all of a configuration's anew with each change, and what nobody goes by goes with its endpoint.)
        _endpoint?.Settings.Add(settings);
        _latest = settings;
        Defaults(settings);
    }

    /// <summary>
    /// Puts the watch back in its place where the app has set HTTPS defaults of its own through Kestrel's class, and does from then on what those do.
    /// </summary>
    /// <remarks>
    /// They are asked over settings that nobody goes by, once for each mode of client certificates that they may find there and with no TLS version set and with all, for these two the configuration may have set before
    /// them. Everything else they find as Kestrel makes it, so what they leave there is what they set. Defaults that fail stay where they are: they fail again with the next endpoint, as on Kestrel.
    /// </remarks>
    internal void Settle()
    {
        // (Not once the server has begun to listen: nobody has a place to set defaults from then on, and a look takes the configuration out of Kestrel's options for a moment, which Kestrel may be reading again.)
        if (endpoints.IsLooking || endpoints.HasStarted || kestrel.ApplicationServices is null)
            return;
        const SslProtocols every = (SslProtocols)~0;
        var modes = Enum.GetValues<ClientCertificateMode>();
        var looked = new HttpsConnectionAdapterOptions[modes.Length];
        try
        {
            _isInPlace = false;
            Look(null);
            if (_isInPlace)
                return;
            for (int i = 0; i < modes.Length; i++)
                looked[i] = Look(new Dictionary<string, string?>
                {
                    ["EndpointDefaults:ClientCertificateMode"] = modes[i].ToString(),
                    // (Any number is taken for the versions whose bits it has.)
                    ["EndpointDefaults:SslProtocols:0"] = ((int)(i % 2 == 0 ? SslProtocols.None : every)).ToString(System.Globalization.CultureInfo.InvariantCulture),
                });
        }
        catch (Exception)
        {
            return;
        }
        HttpsConnectionAdapterOptions found = looked[0];
        SslProtocols added = looked[0].SslProtocols, left = looked[1].SslProtocols;
        Defaults = settings =>
        {
            settings.ServerCertificate = found.ServerCertificate;
            settings.ServerCertificateChain = found.ServerCertificateChain;
            settings.ServerCertificateSelector = found.ServerCertificateSelector;
            settings.ClientCertificateValidation = found.ClientCertificateValidation;
            settings.CheckCertificateRevocation = found.CheckCertificateRevocation;
            settings.OnAuthenticate = found.OnAuthenticate;
            settings.TlsClientHelloBytesCallback = found.TlsClientHelloBytesCallback;
            settings.HandshakeTimeout = found.HandshakeTimeout;
            settings.SslProtocols = (settings.SslProtocols & left) | (~settings.SslProtocols & added);
            if (Array.IndexOf(modes, settings.ClientCertificateMode) is >= 0 and int mode)
                settings.ClientCertificateMode = looked[mode].ClientCertificateMode;
        };
        Begin();
    }

    /// <summary>Has Kestrel make HTTPS settings that no endpoint goes by, and that whatever stands in the watch's place has been over.</summary>
    /// <param name="configuration">What the configuration says; null: there is none.</param>
    /// <returns>The settings.</returns>
    /// <exception cref="Exception">What the app's defaults throw.</exception>
    private HttpsConnectionAdapterOptions Look(IReadOnlyDictionary<string, string?>? configuration)
    {
        HttpsConnectionAdapterOptions? made = null;
        endpoints.Look(configuration, listen => listen.UseHttps(settings =>
        {
            made = settings;
            EndpointWatch.EndLook();            // (behind this Kestrel would look for a certificate)
        }));
        return made!;
    }

    /// <summary>The settings that an https URL's endpoint will have, which Kestrel makes only as it listens there.</summary>
    /// <returns>The settings, without the development certificate that Kestrel falls back to.</returns>
    /// <exception cref="Exception">What the app's defaults throw.</exception>
    internal HttpsConnectionAdapterOptions OfUrls()
    {
        HttpsConnectionAdapterOptions settings = Look(kestrel.ConfigurationLoader?.Configuration.GetSection("EndpointDefaults").AsEnumerable(makePathsRelative: true)
            .ToDictionary(static pair => "EndpointDefaults:" + pair.Key, static pair => pair.Value));
        Defaults(settings);
        return settings;
    }

    /// <summary>Finds what an endpoint with HTTPS goes by.</summary>
    /// <param name="endpoint">The endpoint.</param>
    /// <returns>Its settings; null: they are none that Kestrel made, and nobody can read them.</returns>
    internal HttpsChoice? Find(WatchedEndpoint endpoint)
    {
        // Its own first, in the order in which they were made: of two that an endpoint uses the first counts on Kestrel. Then those of the others, for the configuration may have been loaded in between, in the middle of UseHttps.
        HttpsConnectionAdapterOptions[] seen = [.. endpoint.Settings.Concat(_latest is { } latest ? [latest] : []).Concat(endpoints.Endpoints.SelectMany(static other => other.Settings)).Distinct()];
        var kept = Array.ConvertAll(seen, static settings => (settings.ServerCertificate, settings.ServerCertificateSelector));
        int used = -1;
        try
        {
            SetAll(null);
            if (IsWithoutCertificate())
            {
                SetAll(s_nobodys);
                for (used = 0; used < seen.Length; used++)
                {
                    seen[used].ServerCertificateSelector = null;
                    if (IsWithoutCertificate())
                        break;
                    seen[used].ServerCertificateSelector = s_nobodys;
                }
            }
        }
        finally
        {
            for (int i = 0; i < seen.Length; i++)
                (seen[i].ServerCertificate, seen[i].ServerCertificateSelector) = kept[i];
        }
        if (used >= 0 && used < seen.Length)
            return new HttpsChoice(seen[used], null);
        // The configuration's endpoints with names have a callback of Kestrel's own in the middleware, and settings for what a name leaves open: those that were made right behind the endpoint.
        return endpoint.Settings.Count != 0 && NamesOf(endpoint) is { } names ? new HttpsChoice(endpoint.Settings[0], Load(names, endpoint)) : null;

        void SetAll(Func<ConnectionContext?, string?, X509Certificate2?>? selector)
        {
            foreach (HttpsConnectionAdapterOptions settings in seen)
                (settings.ServerCertificate, settings.ServerCertificateSelector) = (null, selector);
        }

        // Kestrel's middleware says so of the settings that it is made of.
        bool IsWithoutCertificate()
        {
            try
            {
                endpoint.Build();
                return false;
            }
            catch (ArgumentException e) when (e.ParamName == "options")
            {
                return true;
            }
            catch (Exception)
            {
                return false;                   // (somebody else's failed: it does so again as Kestrel listens, and the start with it)
            }
        }
    }

    /// <summary>The names that the configuration has for an endpoint.</summary>
    /// <param name="endpoint">The endpoint, whose settings are none of those seen.</param>
    /// <returns>The "Sni" section; null: there is none, or several endpoints of the configuration go by this one's name, and nobody can say which it is.</returns>
    private IConfigurationSection? NamesOf(WatchedEndpoint endpoint)
    {
        IConfigurationSection[] sections = [.. kestrel.ConfigurationLoader?.Configuration.GetSection("Endpoints").GetChildren() ?? []];
        if (sections.Length == 0)
            return null;
        // (An endpoint's name is not its URL: Kestrel makes both of these, so that it says how one becomes the other.)
        IReadOnlyList<(ListenOptions Listen, HttpsConnectionAdapterOptions? Settings)> made = Make(sections.Select((section, at) => KeyValuePair.Create($"Endpoints:{at}:Url", section["Url"])));
        int[] same = [.. Enumerable.Range(0, sections.Length).Where(at => made[at].Listen.ToString() == endpoint.Name)];
        return same.Length == 1 && sections[same[0]].GetSection("Sni") is { } names && names.GetChildren().Any() ? names : null;
    }

    /// <summary>Reads what the configuration says of each name, by Kestrel's own reader: certificates from files and from stores, protocols, versions.</summary>
    /// <param name="names">The "Sni" section.</param>
    /// <param name="endpoint">The endpoint, whose settings stand for what a name leaves open.</param>
    /// <returns>The names, in their order.</returns>
    /// <exception cref="Exception">What Kestrel throws for a certificate that it cannot read. (It has read it before.)</exception>
    private IReadOnlyList<(string Name, HttpProtocols Protocols, HttpsConnectionAdapterOptions Settings)> Load(IConfigurationSection names, WatchedEndpoint endpoint)
    {
        HttpsConnectionAdapterOptions open = endpoint.Settings[0];
        IConfigurationSection[] sections = [.. names.GetChildren()];
        List<KeyValuePair<string, string?>> pairs =
        [
            new("EndpointDefaults:Protocols", endpoint.Protocols.ToString()),
            new("EndpointDefaults:SslProtocols:0", ((int)open.SslProtocols).ToString(System.Globalization.CultureInfo.InvariantCulture)),
            new("EndpointDefaults:ClientCertificateMode", open.ClientCertificateMode.ToString()),
        ];
        for (int at = 0; at < sections.Length; at++)
        {
            pairs.Add(new($"Endpoints:{at}:Url", "https://127.0.0.1:0"));
            foreach (KeyValuePair<string, string?> pair in sections[at].AsEnumerable(makePathsRelative: true))
                if (pair.Value is not null)
                    pairs.Add(new($"Endpoints:{at}:{pair.Key}", pair.Value));
        }
        return [.. Make(pairs).Select((made, at) => (sections[at].Key, made.Listen.Protocols, made.Settings!))];
    }

    /// <summary>Has Kestrel make the endpoints of a configuration that is nobody's, in options that are nobody's.</summary>
    /// <param name="configuration">The configuration.</param>
    /// <returns>Its endpoints in their order, with the HTTPS settings that Kestrel made for each (null: it has no HTTPS). A certificate is there where the configuration has one. Footgun: each has a callback for certificates as
    /// well, which knows none, and is nobody's.</returns>
    /// <exception cref="Exception">What Kestrel throws for a configuration that it cannot read.</exception>
    private List<(ListenOptions Listen, HttpsConnectionAdapterOptions? Settings)> Make(IEnumerable<KeyValuePair<string, string?>> configuration)
    {
        List<(ListenOptions Listen, HttpsConnectionAdapterOptions? Settings)> made = [];
        var options = new KestrelServerOptions { ApplicationServices = kestrel.ApplicationServices };
        options.ConfigureEndpointDefaults(listen => made.Add((listen, null)));
        options.ConfigureHttpsDefaults(settings =>
        {
            settings.ServerCertificateSelector = s_nobodys;     // (or Kestrel would look for a default certificate, and refuse where there is none)
            made[^1] = (made[^1].Listen, settings);
        });
        options.Configure(new ConfigurationBuilder().AddInMemoryCollection(configuration).Build()).Load();
        return made;
    }

    /// <summary>Whether the app has put connection middleware on an endpoint with HTTPS: before Kestrel's own, where it would see TLS' records, or behind, where it would see what they carry.</summary>
    /// <remarks>Kestrel has a way to put the middleware together, and none to list it: so an endpoint is held against one that has none (<see cref="IsSameWay"/>).</remarks>
    /// <param name="endpoint">The endpoint, before Kestrel has put its server behind the rest.</param>
    /// <param name="choice">What it goes by; null: nobody knows.</param>
    /// <returns>True: there is some, or something that fails to be made.</returns>
    internal bool HasMiddleware(WatchedEndpoint endpoint, HttpsChoice? choice)
    {
        _clear ??= WithHttps(Stranger.End);
        HttpsConnectionAdapterOptions? settings = choice is { Names: null } ? choice.Settings : null;
        (X509Certificate2?, Func<ConnectionContext?, string?, X509Certificate2?>?) kept = (settings?.ServerCertificate, settings?.ServerCertificateSelector);
        settings?.ServerCertificateSelector = s_nobodys;
        try
        {
            return !IsSameWay(endpoint.BuildUpTo(Stranger.End), _clear);
        }
        catch (Exception)
        {
            return true;
        }
        finally
        {
            if (settings is not null)
                (settings.ServerCertificate, settings.ServerCertificateSelector) = kept;
        }
    }

    /// <summary>Puts Kestrel's HTTPS in front of something, and nothing else.</summary>
    /// <param name="end">What stands behind it.</param>
    /// <returns>Both, put together. No connection may come there: HTTPS has no certificate.</returns>
    internal ConnectionDelegate WithHttps(ConnectionDelegate end)
    {
        ConnectionDelegate? made = null;
        // (In options that are nobody's: whoever listens by the app's meanwhile finds nothing changed in them.)
        new KestrelServerOptions { ApplicationServices = kestrel.ApplicationServices }.Listen(System.Net.IPAddress.Loopback, 0, listen =>
        {
            listen.UseHttps(new HttpsConnectionAdapterOptions { ServerCertificateSelector = s_nobodys });
            listen.Use(_ => end);
            made = listen.Build();
        });
        return made!;
    }

    /// <summary>Whether a connection meets on its way through an endpoint with HTTPS what it meets on one that is known to have nothing of the app's.</summary>
    /// <remarks>
    /// <para>What stands first is known by its class. For what stands behind, a connection that is none is let through: Kestrel's HTTPS goes on with one that has TLS already. Middleware that comes to see that connection finds
    /// nothing there, for everything that it asks for throws. Footgun: one that asks for nothing, awaits nothing and adds nothing to the stack is not seen: <c>next => context => next(context)</c>, once the compiler has made
    /// a jump of it.</para>
    /// <para>How deep a call goes says something in one moment only. .NET compiles again what runs often, and a call may be gone then. So the known way is gone before the other and behind it, until it was the same both
    /// times. (Until 2026-12-31 it was gone once, for as long as the server ran. No .NET until 10.0.16 was seen to change it.)</para>
    /// </remarks>
    /// <param name="way">The endpoint's middleware.</param>
    /// <param name="clear">The other's, with the same end.</param>
    /// <returns>True: it does.</returns>
    internal static bool IsSameWay(ConnectionDelegate way, ConnectionDelegate clear)
    {
        for (Passage before = Pass(clear); ;)
        {
            Passage met = Pass(way), after = Pass(clear);
            if (before == after)
                return met == after;
            before = after;
        }
    }

    /// <summary>What a connection that is none meets on its way through an endpoint's middleware.</summary>
    /// <param name="First">What stands first.</param>
    /// <param name="Asked">What was asked of the connection first, behind the question whether it has TLS.</param>
    /// <param name="Depth">How deep the call was that ended the way.</param>
    internal sealed record Passage(Type? First, string? Asked, int Depth);

    /// <summary>Sends such a connection through.</summary>
    /// <param name="middleware">The middleware, put together.</param>
    /// <returns>What it met.</returns>
    internal static Passage Pass(ConnectionDelegate middleware)
    {
        var connection = new Stranger();
        Exception? end;
        try
        {
            Task way = middleware(connection);
            end = way.Exception?.InnerException;            // (looked at, so that nobody hears of it later)
            if (!way.IsCompleted)
                way.ContinueWith(static late => late.Exception, CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously | TaskContinuationOptions.OnlyOnFaulted, TaskScheduler.Default);
        }
        catch (Exception thrown)
        {
            end = thrown;
        }
        return new Passage(middleware.Target?.GetType(), connection.Asked, end is Stranger.Ended ? new StackTrace(end).FrameCount : 0);
    }

    /// <summary>A connection that is none: Kestrel's HTTPS takes it for one that has TLS already, and whoever asks it for anything else gets an exception.</summary>
    private sealed class Stranger : ConnectionContext, IFeatureCollection, ITlsConnectionFeature
    {
        /// <summary>Ends the connection's way.</summary>
        internal sealed class Ended : Exception;

        /// <summary>Stands behind an endpoint's middleware, and ends the way there.</summary>
        internal static readonly ConnectionDelegate End = Stop;

        /// <summary>Whether somebody has asked whether the connection has TLS: whoever asks again is not Kestrel's HTTPS.</summary>
        private bool _isKnown;

        /// <summary>What was asked for first that it does not have (null: nothing).</summary>
        internal string? Asked { get; private set; }

        /// <summary>The end behind the middleware. Never inlined: how deep the call was tells whether somebody stood between.</summary>
        /// <param name="context">Not looked at.</param>
        /// <returns>Nothing.</returns>
        /// <exception cref="Ended">Always.</exception>
        [MethodImpl(MethodImplOptions.NoInlining)]
        private static Task Stop(ConnectionContext context) => throw new Ended();

        /// <summary>Remembers what was asked for, and ends the way.</summary>
        /// <param name="what">What it was.</param>
        /// <returns>Nothing.</returns>
        /// <exception cref="Ended">Always.</exception>
        [DoesNotReturn]
        private object Refuse([CallerMemberName] string what = "")
        {
            Asked ??= what;
            throw new Ended();
        }

        /// <inheritdoc/>
        public override IFeatureCollection Features => this;

        /// <inheritdoc/>
        public override string ConnectionId { get => (string)Refuse(); set => Refuse(); }

        /// <inheritdoc/>
        public override IDictionary<object, object?> Items { get => (IDictionary<object, object?>)Refuse(); set => Refuse(); }

        /// <inheritdoc/>
        public override IDuplexPipe Transport { get => (IDuplexPipe)Refuse(); set => Refuse(); }

        /// <inheritdoc/>
        public override System.Net.EndPoint? LocalEndPoint { get => (System.Net.EndPoint)Refuse(); set => Refuse(); }

        /// <inheritdoc/>
        public override System.Net.EndPoint? RemoteEndPoint { get => (System.Net.EndPoint)Refuse(); set => Refuse(); }

        /// <inheritdoc/>
        public override CancellationToken ConnectionClosed { get => (CancellationToken)Refuse(); set => Refuse(); }

        /// <inheritdoc/>
        public override void Abort(ConnectionAbortedException abortReason) => Refuse();

        /// <summary>This as a connection with TLS, once; any other feature ends the way.</summary>
        /// <typeparam name="TFeature">The feature.</typeparam>
        /// <returns>This.</returns>
        /// <exception cref="Ended">It is another feature, or somebody asked before.</exception>
        TFeature? IFeatureCollection.Get<TFeature>() where TFeature : default
        {
            if (typeof(TFeature) != typeof(ITlsConnectionFeature) || _isKnown)
                Refuse(typeof(TFeature).ToString());
            _isKnown = true;
            return (TFeature)(object)this;
        }

        /// <inheritdoc/>
        void IFeatureCollection.Set<TFeature>(TFeature? instance) where TFeature : default => Refuse("Set " + typeof(TFeature));

        /// <inheritdoc/>
        object? IFeatureCollection.this[Type key] { get => Refuse(key.ToString()); set => Refuse("Set " + key); }

        /// <inheritdoc/>
        bool IFeatureCollection.IsReadOnly => (bool)Refuse();

        /// <inheritdoc/>
        int IFeatureCollection.Revision => (int)Refuse();

        /// <inheritdoc/>
        IEnumerator<KeyValuePair<Type, object>> IEnumerable<KeyValuePair<Type, object>>.GetEnumerator() => (IEnumerator<KeyValuePair<Type, object>>)Refuse();

        /// <inheritdoc/>
        System.Collections.IEnumerator System.Collections.IEnumerable.GetEnumerator() => (System.Collections.IEnumerator)Refuse();

        /// <inheritdoc/>
        X509Certificate2? ITlsConnectionFeature.ClientCertificate { get => (X509Certificate2)Refuse(); set => Refuse(); }

        /// <inheritdoc/>
        Task<X509Certificate2?> ITlsConnectionFeature.GetClientCertificateAsync(CancellationToken cancellationToken) => (Task<X509Certificate2?>)Refuse();
    }

    /// <summary>The app's services, as <see cref="KestrelServerOptions.ApplicationServices"/> has them: what is asked for comes from the app's, and before one that has to be there the watch sees to its place.</summary>
    /// <param name="services">The app's services.</param>
    /// <param name="watch">The watch.</param>
    private sealed class WatchedServices(IServiceProvider services, HttpsWatch watch) : IKeyedServiceProvider, ISupportRequiredService
    {
        /// <inheritdoc/>
        public object? GetService(Type serviceType) => services.GetService(serviceType);

        /// <summary>A service that has to be there: what <c>UseHttps</c> begins with, so the watch is in its place before Kestrel makes any settings.</summary>
        /// <param name="serviceType">Its type.</param>
        /// <returns>The service.</returns>
        /// <exception cref="InvalidOperationException">The app has none.</exception>
        public object GetRequiredService(Type serviceType)
        {
            watch.Settle();
            return services.GetRequiredService(serviceType);
        }

        /// <inheritdoc/>
        /// <exception cref="InvalidOperationException">The app's services know no keys.</exception>
        public object? GetKeyedService(Type serviceType, object? serviceKey) => Keyed.GetKeyedService(serviceType, serviceKey);

        /// <inheritdoc/>
        /// <exception cref="InvalidOperationException">The app's services know no keys, or not this one.</exception>
        public object GetRequiredKeyedService(Type serviceType, object? serviceKey) => Keyed.GetRequiredKeyedService(serviceType, serviceKey);

        /// <summary>The app's services as those that know keys.</summary>
        /// <exception cref="InvalidOperationException">They do not.</exception>
        private IKeyedServiceProvider Keyed => services as IKeyedServiceProvider ?? throw new InvalidOperationException("This service provider doesn't support keyed services.");
    }
}

/// <summary>What an endpoint with HTTPS goes by.</summary>
/// <param name="Settings">Its settings, Kestrel's own object. With names, what a name leaves open.</param>
/// <param name="Names">What the configuration's "Sni" says of each name, in its order, with the settings above where it says nothing: "a.example.org", "*.example.org", "*". A name without a certificate of its own has none
/// here. Null: one certificate, or one callback, for every name.</param>
internal sealed record HttpsChoice(HttpsConnectionAdapterOptions Settings, IReadOnlyList<(string Name, HttpProtocols Protocols, HttpsConnectionAdapterOptions Settings)>? Names);
