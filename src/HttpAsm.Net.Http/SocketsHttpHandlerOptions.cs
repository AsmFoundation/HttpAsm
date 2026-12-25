using System.Net;

namespace HttpAsm.Net.Http;

/// <summary>
/// <see cref="HttpAsmClientOptions"/> under the names .NET gives the same settings on <see cref="SocketsHttpHandler"/>, with .NET's defaults:
/// for an application that moves over, whose settings copy line for line. It converts to <see cref="HttpAsmClientOptions"/> by itself, so it goes
/// wherever those go: <c>new HttpAsmHandler(new SocketsHttpHandlerOptions { AllowAutoRedirect = false })</c>.
/// </summary>
/// <remarks>
/// <para>
/// The owner's word of 2026-12-24, beside the pick of short names: "a second class acceptable with .NET's names that converts to the
/// httpasm's options with short ones". A new program is better served by <see cref="HttpAsmClientOptions"/>: it has more settings, and none of
/// its settings can contradict another, where here, as in .NET, a switch stands beside its value and wins over it -
/// <see cref="AllowAutoRedirect"/>, <see cref="UseCookies"/>, <see cref="UseProxy"/>.
/// </para>
/// <para>
/// The defaults are .NET's, not HttpAsm's, and differ in one place: <see cref="AutomaticDecompression"/> is
/// <see cref="DecompressionMethods.None"/> here, where <see cref="HttpAsmClientOptions.Decompression"/> is on.
/// </para>
/// <para>
/// What <see cref="SocketsHttpHandler"/> has and this class does not - its callbacks, its TLS options, its metrics - HttpAsm does not have yet
/// either: a program that uses one does not compile, rather than run without it.
/// </para>
/// </remarks>
public sealed class SocketsHttpHandlerOptions
{
    /// <summary>The settings themselves, under HttpAsm's names: every property here reads and writes one of them, so each is checked where it
    /// is defined and nothing is translated twice. What .NET splits in two is kept beside it.</summary>
    private readonly HttpAsmClientOptions _options = new() { Decompression = DecompressionMethods.None };

    /// <summary>The store <see cref="CookieContainer"/> was given or made, kept while <see cref="UseCookies"/> is false.</summary>
    private HttpAsmCookies _cookies = new();

    /// <summary>What <see cref="MaxAutomaticRedirections"/> says, kept while <see cref="AllowAutoRedirect"/> is false.</summary>
    private int _maxAutomaticRedirections = 50;

    /// <summary>Whether redirects are followed; true by default. False hands a 3xx answer back as it came
    /// (<see cref="HttpAsmClientOptions.MaxRedirects"/> 0), whatever <see cref="MaxAutomaticRedirections"/> says.</summary>
    public bool AllowAutoRedirect { get; set; } = true;

    /// <summary>How many redirects are followed one after another; 50 by default
    /// (<see cref="HttpAsmClientOptions.MaxRedirects"/>). Without effect while <see cref="AllowAutoRedirect"/> is false.</summary>
    /// <exception cref="ArgumentOutOfRangeException">Set below 1: as in .NET, <see cref="AllowAutoRedirect"/> turns redirects off.</exception>
    public int MaxAutomaticRedirections
    {
        get => _maxAutomaticRedirections;
        set => _maxAutomaticRedirections = value >= 1
            ? value
            : throw new ArgumentOutOfRangeException(nameof(value), value, "at least 1; AllowAutoRedirect = false follows none");
    }

    /// <summary>The content codings undone for the caller; none by default, as in .NET, so that an application's content comes as it always
    /// did (<see cref="HttpAsmClientOptions.Decompression"/>, set: a request's own Accept-Encoding changes nothing).</summary>
    public DecompressionMethods AutomaticDecompression
    {
        get => _options.Decompression;
        set => _options.Decompression = value;
    }

    /// <summary>Whether cookies are kept and sent; true by default. False is <see cref="HttpAsmClientOptions.Cookies"/> null, whatever
    /// <see cref="CookieContainer"/> holds.</summary>
    public bool UseCookies { get; set; } = true;

    /// <summary>The cookies: HttpAsm's store under .NET's name. Without effect while <see cref="UseCookies"/> is false.</summary>
    /// <remarks>The one setting whose type is not .NET's: a <see cref="System.Net.CookieContainer"/> does not compile here, because nothing would
    /// ever be put into it or read from it.</remarks>
    /// <exception cref="ArgumentNullException">Set to null; <see cref="UseCookies"/> turns cookies off.</exception>
    public HttpAsmCookies CookieContainer
    {
        get => _cookies;
        set => _cookies = value ?? throw new ArgumentNullException(nameof(value));
    }

    /// <summary><see cref="HttpAsmClientOptions.Credentials"/>.</summary>
    /// <remarks>Footgun: a <see cref="NetworkCredential"/> given here directly is for any server that asks.</remarks>
    public ICredentials? Credentials
    {
        get => _options.Credentials;
        set => _options.Credentials = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.PreAuthenticate"/>; false by default.</summary>
    public bool PreAuthenticate
    {
        get => _options.PreAuthenticate;
        set => _options.PreAuthenticate = value;
    }

    /// <summary>Whether a proxy is used at all; true by default. False goes straight to every server
    /// (<see cref="HttpAsmClientOptions.Proxy"/> null), whatever <see cref="Proxy"/> says.</summary>
    public bool UseProxy { get; set; } = true;

    /// <summary>The proxy; null, the default, is the system's (<see cref="HttpClient.DefaultProxy"/>), not none:
    /// <see cref="UseProxy"/> says none. Without effect while that is false.</summary>
    /// <remarks>Footgun of having both classes: in <see cref="HttpAsmClientOptions"/> null means no proxy.</remarks>
    public IWebProxy? Proxy { get; set; }

    /// <summary><see cref="HttpAsmClientOptions.DefaultProxyCredentials"/>: for a proxy that has none of its own.</summary>
    public ICredentials? DefaultProxyCredentials
    {
        get => _options.DefaultProxyCredentials;
        set => _options.DefaultProxyCredentials = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.ConnectTimeout"/>; infinite by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public TimeSpan ConnectTimeout
    {
        get => _options.ConnectTimeout;
        set => _options.ConnectTimeout = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.MaxConnectionsPerOrigin"/>; no limit by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public int MaxConnectionsPerServer
    {
        get => _options.MaxConnectionsPerOrigin;
        set => _options.MaxConnectionsPerOrigin = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.IdleTimeout"/>; one minute by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public TimeSpan PooledConnectionIdleTimeout
    {
        get => _options.IdleTimeout;
        set => _options.IdleTimeout = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.ConnectionLifetime"/>; infinite by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public TimeSpan PooledConnectionLifetime
    {
        get => _options.ConnectionLifetime;
        set => _options.ConnectionLifetime = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.MaxResponseDrainSize"/>; 1 MiB by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public int MaxResponseDrainSize
    {
        get => _options.MaxResponseDrainSize;
        set => _options.MaxResponseDrainSize = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.ResponseDrainTimeout"/>; two seconds by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public TimeSpan ResponseDrainTimeout
    {
        get => _options.ResponseDrainTimeout;
        set => _options.ResponseDrainTimeout = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.Expect100ContinueTimeout"/>; one second by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public TimeSpan Expect100ContinueTimeout
    {
        get => _options.Expect100ContinueTimeout;
        set => _options.Expect100ContinueTimeout = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.EnableMultipleHttp2Connections"/>; false by default.</summary>
    public bool EnableMultipleHttp2Connections
    {
        get => _options.EnableMultipleHttp2Connections;
        set => _options.EnableMultipleHttp2Connections = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.EnableMultipleHttp3Connections"/>; false by default.</summary>
    public bool EnableMultipleHttp3Connections
    {
        get => _options.EnableMultipleHttp3Connections;
        set => _options.EnableMultipleHttp3Connections = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.KeepAlivePingDelay"/>; infinite, no pings, by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public TimeSpan KeepAlivePingDelay
    {
        get => _options.KeepAlivePingDelay;
        set => _options.KeepAlivePingDelay = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.KeepAlivePingTimeout"/>; 20 seconds by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public TimeSpan KeepAlivePingTimeout
    {
        get => _options.KeepAlivePingTimeout;
        set => _options.KeepAlivePingTimeout = value;
    }

    /// <summary><see cref="HttpAsmClientOptions.KeepAlivePingPolicy"/>; <see cref="HttpKeepAlivePingPolicy.Always"/> by default.</summary>
    /// <exception cref="ArgumentOutOfRangeException">As there.</exception>
    public HttpKeepAlivePingPolicy KeepAlivePingPolicy
    {
        get => _options.KeepAlivePingPolicy;
        set => _options.KeepAlivePingPolicy = value;
    }

    /// <summary>The same settings under HttpAsm's names, to go on from: what HttpAsm alone has (<see cref="HttpAsmClientOptions.Workers"/>,
    /// <see cref="HttpAsmClientOptions.Tls"/>, early data ...) is set there.</summary>
    /// <returns>New options; later changes here do not reach them. The cookies are the same store.</returns>
    public HttpAsmClientOptions ToHttpAsmClientOptions()
    {
        var options = _options.Clone();
        options.MaxRedirects = AllowAutoRedirect ? _maxAutomaticRedirections : 0;
        options.Cookies = UseCookies ? _cookies : null;
        // .NET's null is the system's proxy, which HttpAsm's options mean while nobody set theirs; .NET's switch is HttpAsm's null.
        if (!UseProxy)
            options.Proxy = null;
        else if (Proxy is { } proxy)
            options.Proxy = proxy;
        return options;
    }

    /// <summary><see cref="ToHttpAsmClientOptions"/>, wherever <see cref="HttpAsmClientOptions"/> are asked for.</summary>
    /// <param name="options">The settings under .NET's names.</param>
    /// <returns>The same under HttpAsm's.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    public static implicit operator HttpAsmClientOptions(SocketsHttpHandlerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        return options.ToHttpAsmClientOptions();
    }
}
