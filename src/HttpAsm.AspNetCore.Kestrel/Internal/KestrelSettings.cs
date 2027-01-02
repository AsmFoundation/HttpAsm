using System.Globalization;
using System.Security.Authentication;
using System.Text;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Quic;
using Microsoft.AspNetCore.Server.Kestrel.Transport.Sockets;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What the server cannot do yet of what Kestrel has a setting for. It asks here before it listens, and does not start where an app has changed one of these: an app is better off with an error that names
/// the setting than with a limit that does not count (the owner's "refuse everywhere", 2026-12-05).
/// </summary>
/// <remarks>
/// A setting counts as changed where its value is not Kestrel's default: more nobody can tell from the outside. One that is served leaves the list with the change that serves it, and
/// <c>AspNetCoreSettingsTests</c> holds the list against Kestrel's public members: each of them is refused here when it is changed, or a test says what it does.
/// </remarks>
internal static class KestrelSettings
{
    /// <summary>One setting of Kestrel's.</summary>
    /// <typeparam name="TOptions">The class that has it.</typeparam>
    /// <param name="Name">What it is called, from the class on.</param>
    /// <param name="Read">Reads it: something that can be compared, and that says what it is.</param>
    /// <param name="Why">What the server does instead, and what helps.</param>
    private sealed record Setting<TOptions>(string Name, Func<TOptions, object?> Read, string Why);

    /// <summary>What is not served of the server's options and limits.</summary>
    private static readonly Setting<KestrelServerOptions>[] s_options =
    [
        new("Limits.MaxConcurrentUpgradedConnections", o => o.Limits.MaxConcurrentUpgradedConnections, "no connection is upgraded yet"),
        new("Limits.MaxRequestBufferSize", o => o.Limits.MaxRequestBufferSize, "a request's body is read whole, up to MaxRequestBodySize"),
    ];

    /// <summary>What is not served of the options of Kestrel's sockets (<c>UseSockets</c>): the library has sockets of its own.</summary>
    private static readonly Setting<SocketTransportOptions>[] s_sockets =
    [
        new("CreateBoundListenSocket", o => new Callback(o.CreateBoundListenSocket), "the library opens its sockets itself"),
        new("IOQueueCount", o => o.IOQueueCount, "HttpAsmServerOptions.Workers says how many threads read and write"),
        new("MaxReadBufferSize", o => o.MaxReadBufferSize, "a request's body is read whole, up to MaxRequestBodySize"),
        new("UnsafePreferInlineScheduling", o => o.UnsafePreferInlineScheduling, "HttpAsmServerOptions.ExecutionModel = Inlined runs the application on the thread that reads"),
        new("WaitForDataBeforeAllocatingBuffer", o => o.WaitForDataBeforeAllocatingBuffer, "a connection has a buffer while there is something in it"),
    ];

    /// <summary>What is not served of the options of Kestrel's QUIC (<c>UseQuic</c>), but for how many streams a client may have (<see cref="Unserved(QuicTransportOptions)"/>): the library has a QUIC of its own.</summary>
    private static readonly Setting<QuicTransportOptions>[] s_quic =
    [
        new("Backlog", o => o.Backlog, "a connection waits for nobody: the workers take each as it comes"),
        // (Kestrel's own UseKestrel sets these two to the codes that RFC 9114 has for them, which are the library's as well.)
        new("DefaultCloseErrorCode", o => o.DefaultCloseErrorCode is 0x100 ? 0 : o.DefaultCloseErrorCode, "a connection is closed with the code that RFC 9114 has for the reason"),
        new("DefaultStreamErrorCode", o => o.DefaultStreamErrorCode is 0x10c ? 0 : o.DefaultStreamErrorCode, "a request is reset with the code that RFC 9114 has for the reason"),
#pragma warning disable CA2252 // (Marked as a preview since .NET 6, as all of QUIC was then. An app that sets one is told all the same.)
        new("MaxReadBufferSize", o => o.MaxReadBufferSize, "a request's body is read whole, up to MaxRequestBodySize"),
#pragma warning restore CA2252
    ];

    /// <summary>What is not served of an endpoint's HTTPS settings, but for its TLS versions (<see cref="Unserved(HttpsChoice?)"/>). Of ClientCertificateMode one value is not, and the others read as nothing here.</summary>
    private static readonly Setting<HttpsConnectionAdapterOptions>[] s_https =
    [
        new("ClientCertificateMode", o => o.ClientCertificateMode is ClientCertificateMode.DelayCertificate ? ClientCertificateMode.DelayCertificate : null,
            "a client is asked for its certificate in its handshake (AllowCertificate, RequireCertificate), and never later"),
        new("OnAuthenticate", o => new Callback(o.OnAuthenticate), "the library makes its handshakes itself, and has no SslServerAuthenticationOptions"),
#pragma warning disable CS0618 // (.NET 11 has another way for it, and refuses this one no more than Kestrel does.)
        new("TlsClientHelloBytesCallback", o => new Callback(o.TlsClientHelloBytesCallback), "HttpAsm's workers read a client's first octets themselves"),
#pragma warning restore CS0618
    ];

    /// <summary>What the name of each of Kestrel's switches begins with.</summary>
    internal const string SwitchPrefix = "Microsoft.AspNetCore.Server.Kestrel.";

    /// <summary>
    /// What can be changed of Kestrel without a member for it: switches and numbers of the process (<see cref="AppContext"/>), which an app has in its project (<c>RuntimeHostConfigurationOption</c>), in its runtimeconfig.json or in its code. Each with
    /// its name behind <see cref="SwitchPrefix"/>, the value that is as this server does it, and what it does. Refused for any other value.
    /// </summary>
    /// <remarks>
    /// <para>Three that Kestrel has are not here, for there is nothing to refuse. <c>DisableCertificateFileWatching</c> is obeyed, for the configuration's certificates are Kestrel's to load here as well. <c>EnableWindows81Http2</c> asks for something on
    /// Windows alone. And <c>Http2.MaxConnectionFlowControlQueueSize</c> is a limit on how many answers wait for a client's window, never less than the client may have requests: here a request that is reset waits no more, so there are never more than that.</para>
    /// <para>Read as Kestrel reads them, but for the time: Kestrel reads some of them only with the first request that they are about.</para>
    /// </remarks>
    private static readonly (string Name, object Served, string Why)[] s_switches =
    [
        ("AllowFragmentInRequestTarget", false, "a request with a '#' in its target is refused (400)"),
        ("AllowKeepAliveAfterCLTE", false, "a request with both a Content-Length and a Transfer-Encoding is refused (400)"),
        ("DisableHttp1LineFeedTerminators", true, "a request's lines have to end with CR LF, and it is refused where they do not (400)"),
        ("EnableInsecureChunkedRequestParsing", false, "a content in chunks is read to the letter of RFC 9112, and refused where it is not written so (400)"),
        ("Experimental.WebTransportAndH3Datagrams", false, "there is no WebTransport, and no HTTP/3 datagrams"),
        ("FinOnError", false, "a connection that is given up in the middle of an answer is reset, so that its client does not take what it has for all of it"),
        ("Http2.MaxEnhanceYourCalmCount", 20, "a client that resets its requests by the hundreds loses its connection by the library's own count"),
    ];

    /// <summary>A callback, as something that can be compared and shown.</summary>
    /// <param name="Set">The callback.</param>
    private sealed record Callback(Delegate? Set)
    {
        /// <summary>In words: a callback has no value to show.</summary>
        /// <returns>"a callback".</returns>
        public override string ToString() => "a callback";
    }

    /// <summary>The settings that an app has changed and that would not count.</summary>
    /// <typeparam name="TOptions">The class that has them.</typeparam>
    /// <param name="settings">The settings to look at.</param>
    /// <param name="options">The app's options.</param>
    /// <param name="defaults">The same as Kestrel makes them.</param>
    /// <param name="from">What stands before a setting's name.</param>
    /// <returns>A line for each.</returns>
    private static IEnumerable<string> Changed<TOptions>(Setting<TOptions>[] settings, TOptions options, TOptions defaults, string from)
    {
        foreach (Setting<TOptions> setting in settings)
        {
            object? value = setting.Read(options);
            if (!Equals(value, setting.Read(defaults)))
                yield return $"{from}{setting.Name} = {(value is null ? "null" : Convert.ToString(value, CultureInfo.InvariantCulture))}: it does not count yet; {setting.Why}";
        }
    }

    /// <summary>What an app's options ask for and the server cannot do, but for its endpoints.</summary>
    /// <param name="options">The options.</param>
    /// <returns>A line for each; none: everything counts.</returns>
    internal static IEnumerable<string> Unserved(HttpAsmServerOptions options)
    {
        IEnumerable<string> changed = Changed(s_options, options, new KestrelServerOptions(), string.Empty);
        if (NativeServer.HeadLimits(options.Limits).MaxFields > Native.MostFields)
            changed = changed.Append(string.Create(CultureInfo.InvariantCulture,
                $"Limits.MaxRequestHeaderCount = {options.Limits.MaxRequestHeaderCount}: a request may have {Native.MostFields:N0} headers at the most. Say so many, or that they have no more octets than that, all of them together (MaxRequestHeadersTotalSize)"));
        if (options.Limits.Http2.HeaderTableSize > Native.MostTable)
            changed = changed.Append(string.Create(CultureInfo.InvariantCulture, $"Limits.Http2.HeaderTableSize = {options.Limits.Http2.HeaderTableSize}: the table may have {Native.MostTable:N0} octets at the most"));
        foreach ((string name, MinDataRate? rate) in new[] { (nameof(KestrelServerLimits.MinRequestBodyDataRate), options.Limits.MinRequestBodyDataRate), (nameof(KestrelServerLimits.MinResponseDataRate), options.Limits.MinResponseDataRate) })
            if (rate is { BytesPerSecond: < 1 })
                changed = changed.Append(string.Create(CultureInfo.InvariantCulture, $"Limits.{name} = {rate.BytesPerSecond} bytes a second: the workers count whole bytes. Say 1 or more, or null for no limit"));
        return options.ExecutionModel is HttpAsmExecutionModel.Inlined or HttpAsmExecutionModel.SinglethreadDecoupled
            ? changed
            : changed.Prepend($"ExecutionModel = {options.ExecutionModel}: it needs the workers to run what an application posts to them, which the library cannot do yet. Choose Inlined or SinglethreadDecoupled");
    }

    /// <summary>The same of the process' switches for Kestrel.</summary>
    /// <returns>A line for each that is set to something that the server does not do.</returns>
    internal static IEnumerable<string> UnservedSwitches()
    {
        foreach ((string name, object served, string why) in s_switches)
            if (Read(SwitchPrefix + name, served) is { } value && !value.Equals(served))
                yield return string.Create(CultureInfo.InvariantCulture, $"the switch {SwitchPrefix}{name} = {value}: it does not count; {why}");

        // (A number comes as one from an app's code, and as text from its project. Kestrel takes what is neither for nothing, and so for its default.)
        static object? Read(string name, object like) =>
            like is bool ? AppContext.TryGetSwitch(name, out bool isOn) ? isOn : null
            : AppContext.GetData(name) switch
            {
                int number => number,
                string text when int.TryParse(text, out int number) => number,
                _ => null,
            };
    }

    /// <summary>The same of an endpoint's HTTPS settings.</summary>
    /// <param name="https">What the endpoint goes by; null: nobody can say.</param>
    /// <returns>A line for each, without the endpoint's name.</returns>
    internal static IEnumerable<string> Unserved(HttpsChoice? https)
    {
        if (https is null)
            return ["its HTTPS settings are an object of the application's own (UseHttps(HttpsConnectionAdapterOptions)), or a callback that answers each handshake (TlsHandshakeCallbackOptions, ServerOptionsSelectionCallback), "
                + "which the server cannot read. Set them in a callback, UseHttps(https => ...), and choose a certificate by name in ServerCertificateSelector or in the configuration's \"Sni\""];
        IEnumerable<string> problems = Of(https.Settings, "UseHttps: ");
        return https.Names is null ? problems : problems.Concat(https.Names.SelectMany(name => Of(name.Settings, $"Sni:{name.Name}: ")));

        static IEnumerable<string> Of(HttpsConnectionAdapterOptions settings, string from)
        {
            const SslProtocols served = SslProtocols.Tls12 | SslProtocols.Tls13;
            IEnumerable<string> changed = Changed(s_https, settings, new HttpsConnectionAdapterOptions(), from);
            return (settings.SslProtocols & ~served) == 0 ? changed
                : changed.Append($"{from}SslProtocols = {settings.SslProtocols}: TLS 1.2 and 1.3 are spoken, and no older version, which RFC 8996 has taken out of use. Name those two, or leave SslProtocols as it is");
        }
    }

    /// <summary>The same of the options of Kestrel's sockets.</summary>
    /// <param name="options">The options.</param>
    /// <returns>A line for each.</returns>
    internal static IEnumerable<string> Unserved(SocketTransportOptions options) => Changed(s_sockets, options, new SocketTransportOptions(), "UseSockets: ").Concat(Below0("UseSockets", options.MaxWriteBufferSize));

    /// <summary>A transport's MaxWriteBufferSize that no transport takes: Kestrel's own fail with it as they start to listen.</summary>
    /// <param name="from">The call that sets it.</param>
    /// <param name="size">Its value.</param>
    /// <returns>A line, or none.</returns>
    private static IEnumerable<string> Below0(string from, long? size) =>
        size < 0 ? [string.Create(CultureInfo.InvariantCulture, $"{from}: MaxWriteBufferSize = {size}: say how many bytes of an answer may wait for its client, or null for as many as the application writes")] : [];

    /// <summary>The same of the options of Kestrel's QUIC.</summary>
    /// <param name="options">The options.</param>
    /// <returns>A line for each.</returns>
    internal static IEnumerable<string> Unserved(QuicTransportOptions options)
    {
#pragma warning disable CA2252 // (as above)
        IEnumerable<string> changed = Changed(s_quic, options, new QuicTransportOptions(), "UseQuic: ").Concat(Below0("UseQuic", options.MaxWriteBufferSize));
        int requests = options.MaxBidirectionalStreamCount, streams = options.MaxUnidirectionalStreamCount;
#pragma warning restore CA2252
        // (.NET's QUIC takes neither a negative number nor more than 65,535 of either kind, and says so to each client that comes.)
        if (requests is < 1 or > QuicConfiguration.Requests)
            changed = changed.Append(string.Create(CultureInfo.InvariantCulture, $"UseQuic: MaxBidirectionalStreamCount = {requests}: a client may have 1 to {QuicConfiguration.Requests:N0} requests at once over HTTP/3"));
        if (streams is < 0 or > QuicConfiguration.Others)
            changed = changed.Append(string.Create(CultureInfo.InvariantCulture, $"UseQuic: MaxUnidirectionalStreamCount = {streams}: a client may have 0 to {QuicConfiguration.Others:N0} such streams at once, and three where that is fewer, for HTTP/3 begins with these"));
        return changed;
    }

    /// <summary>The same of the transports that an app has registered for Kestrel: one of its own carries connections in a way that the library does not.</summary>
    /// <param name="transports">The transports, for TCP's connections and for QUIC's.</param>
    /// <returns>A line for each that is not Kestrel's.</returns>
    internal static IEnumerable<string> Unserved(IEnumerable<object> transports)
    {
        foreach (object transport in transports)
            // (Kestrel's own three, sockets, Windows' named pipes and QUIC, come from Kestrel's assemblies.)
            if (!transport.GetType().Assembly.GetName().Name!.StartsWith("Microsoft.AspNetCore.Server.Kestrel.", StringComparison.Ordinal))
                yield return $"the transport {transport.GetType()}: HttpAsm's workers open and read their sockets themselves, and it would carry nothing";
    }

    /// <summary>The endpoints that the server cannot serve: those that the app has given the options, or the URLs, whichever Kestrel goes by.</summary>
    /// <param name="watch">The watch over the options, the configuration being loaded.</param>
    /// <param name="urls">The host's URLs.</param>
    /// <param name="prefersUrls">Whether the host has them come before the options.</param>
    /// <returns>A line for each.</returns>
    internal static IEnumerable<string> Unserved(EndpointWatch watch, ICollection<string> urls, bool prefersUrls)
    {
        if (watch.Problem is { } defaults)
            yield return $"{defaults}: hand that callback to UseHttpAsm, or say it for each endpoint";
        if (urls.Count == 0 || (watch.Endpoints.Count != 0 && !prefersUrls))
        {
            foreach (WatchedEndpoint endpoint in watch.Endpoints)
            {
                watch.LookAt(endpoint);         // (behind the endpoint's own callback, which the watch does not see)
                foreach (string problem in endpoint.Problems())
                    yield return problem;
            }
            yield break;
        }
        // (These become endpoints once Kestrel listens, and are looked at then. What their HTTPS will go by is known before, but for the certificate, so that all is said at once and before the first of them listens.)
        IReadOnlyList<string>? unserved = null;
        foreach (string url in urls)
            if (IsHttps(url))
                foreach (string problem in unserved ??= [.. Unserved(new HttpsChoice(watch.Https.OfUrls(), null))])
                    yield return $"{url}: {problem}";

        // What is no URL at all Kestrel says better.
        static bool IsHttps(string url)
        {
            try
            {
                return BindingAddress.Parse(url).Scheme.Equals("https", StringComparison.OrdinalIgnoreCase);
            }
            catch (FormatException)
            {
                return false;
            }
        }
    }

    /// <summary>The refusal: all that is missing at once, for an app that is told of one thing at a time starts as many times.</summary>
    /// <param name="problems">A line for each.</param>
    /// <param name="cause">What said so, where it was an exception; null: none.</param>
    /// <returns>The exception; null: nothing is missing.</returns>
    internal static NotSupportedException? Refusal(IEnumerable<string> problems, Exception? cause = null)
    {
        StringBuilder? text = null;
        foreach (string problem in problems)
            (text ??= new StringBuilder("HttpAsm does not start: the application asks for what the server cannot do yet, and nothing is left out without a word.")).Append(Environment.NewLine).Append("- ").Append(problem).Append('.');
        return text is null ? null : new NotSupportedException(text.ToString(), cause);
    }
}
