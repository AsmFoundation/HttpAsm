using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http;

/// <summary>
/// An <see cref="HttpMessageHandler"/> whose connections and protocol work are HttpAsm's (libhttpasm.so, x86-64
/// assembly): give it to an <see cref="HttpClient"/>, or to IHttpClientFactory, in place of .NET's own
/// <see cref="SocketsHttpHandler"/>.
/// </summary>
/// <remarks>
/// <para>
/// Phase C0 (docs/DESIGN.md, section 7, "M5's client"): plain HTTP/1.1 to an IPv4 address or a name that resolves to
/// one, whole bodies both ways, connections pooled per origin; C1 adds https - HTTP/1.1 over TLS 1.3 or 1.2, the
/// handshake and every record HttpAsm's, each server's chain validated against the system's trust anchors or
/// <see cref="HttpAsmClientOptions.Tls"/>'s roots. Everything else - IPv6, HTTP/2 and HTTP/3, streaming, redirects,
/// cookies, decompression, credentials, proxies - comes with the later phases and is refused until then with an
/// exception naming the phase, never served some other way (the owner's rule for the server, kept for the client).
/// </para>
/// <para>
/// Two engines carry the requests (<see cref="HttpAsmClientOptions.Engine"/>): HttpAsm's own event loops by default,
/// or the library's blocking client on the thread pool for a process that sends one request at a time.
/// </para>
/// <para>
/// Linux x64 only, like the library: on any other OS or CPU the first request throws
/// <see cref="PlatformNotSupportedException"/>, naming the fix. Building the handler never fails for that reason, so
/// a configuration that only creates handlers runs everywhere.
/// </para>
/// <para>
/// Like .NET's own handler, one instance is meant to be shared for the application's life: its pools are its own,
/// so a handler per request opens a connection per request.
/// </para>
/// </remarks>
public sealed class HttpAsmHandler : HttpMessageHandler
{
    /// <summary>The options, copied at construction.</summary>
    private readonly HttpAsmClientOptions _options;

    /// <summary>The engine, made at the first request (after the platform and the library are checked).</summary>
    private IClientEngine? _engine;

    /// <summary>Guards the engine's creation and <see cref="_disposed"/>.</summary>
    private readonly Lock _gate = new();

    private bool _disposed;

    /// <summary>A handler with the default options.</summary>
    public HttpAsmHandler() : this(new HttpAsmClientOptions())
    {
    }

    /// <summary>A handler with these options, copied: later changes to <paramref name="options"/> change nothing here.</summary>
    /// <param name="options">The options.</param>
    /// <exception cref="ArgumentNullException"><paramref name="options"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="options"/>' trusted roots (<see cref="HttpAsmClientOptions.Tls"/>)
    /// are an empty collection: nothing could be trusted.</exception>
    /// <exception cref="ObjectDisposedException">A certificate among the trusted roots was disposed.</exception>
    public HttpAsmHandler(HttpAsmClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options.Clone();
    }

    /// <summary>Whether this process can use the handler at all: Linux on x64, the only build of libhttpasm.so.</summary>
    public static bool IsSupported => Native.IsSupported;

    /// <summary>Sends a request asynchronously.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response, its body read whole.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="NotSupportedException">The request needs what phase C0 does not do yet (the message names the
    /// phase that brings it).</exception>
    /// <exception cref="InvalidOperationException">The loaded libhttpasm.so is not the one this assembly was built
    /// for, or the request's URI is not absolute.</exception>
    /// <exception cref="HttpRequestException">The connect or the exchange failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        var engine = Engine();
        return SendCoreAsync(engine, request, cancellationToken);
    }

    /// <summary>Sends a request, blocking the calling thread until its response is whole.</summary>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels the request.</param>
    /// <returns>The response.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="request"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="NotSupportedException">The request needs a later phase.</exception>
    /// <exception cref="InvalidOperationException">The library does not match, or the URI is not absolute.</exception>
    /// <exception cref="HttpRequestException">The connect or the exchange failed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        // C0's engines are asynchronous at heart (the blocking one too: its exchange runs on the pool); a synchronous
        // send waits for that. Footgun, as for any sync-over-async: never call it on a thread the response needs.
        return SendCoreAsync(Engine(), request, cancellationToken).GetAwaiter().GetResult();
    }

    /// <summary>Validates a request against what the handler serves so far, resolves its origin and hands it to the
    /// engine.</summary>
    /// <param name="engine">The engine.</param>
    /// <param name="request">The request.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <returns>The response.</returns>
    /// <exception cref="InvalidOperationException">The request has no URI, or a relative one; or (an https request)
    /// a trusted root of the options is no anchor the library can use.</exception>
    /// <exception cref="NotSupportedException">A scheme other than http and https, a version above 1.1 that the
    /// policy does not let go lower, or a host with no IPv4 address: each names the phase that brings it.</exception>
    /// <exception cref="HttpRequestException">The name did not resolve, the system's trust anchors did not load (an
    /// https request), or the engine's exchange failed - a TLS failure with its alert named.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
    private static async Task<HttpResponseMessage> SendCoreAsync(IClientEngine engine, HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var uri = request.RequestUri ?? throw new InvalidOperationException("The request has no URI: set RequestUri, or the HttpClient's BaseAddress.");
        if (!uri.IsAbsoluteUri)
            throw new InvalidOperationException($"The request's URI '{uri}' is not absolute: set an absolute RequestUri, or the HttpClient's BaseAddress.");
        // (C1) https: HTTP/1.1 over TLS 1.3 or 1.2, by HttpAsm's engine in either of the handler's engines.
        if (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
            throw new NotSupportedException($"HttpAsmHandler serves http:// and https://; '{uri.Scheme}' is not a scheme it speaks.");
        // HTTP/1.1 is all C0 speaks: a request for a later version only when its policy allows going lower.
        if (request.Version.Major > 1 && request.VersionPolicy != HttpVersionPolicy.RequestVersionOrLower)
            throw new NotSupportedException($"HttpAsmHandler speaks HTTP/1.1 in phase C0; HTTP/{request.Version} with {request.VersionPolicy} comes with C3 (HTTP/2) and C4 (HTTP/3).");
        var origin = await ResolveAsync(uri, cancellationToken).ConfigureAwait(false);
        return await engine.SendAsync(request, origin, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The request's origin: its host's IPv4 address (an address literal, or the first IPv4 address its name
    /// resolves to), its port, its Host field's value, and (C1) for https the host the server's certificate must name -
    /// the name as resolved (its A-labels), or the address literal itself.</summary>
    /// <param name="uri">The absolute URI.</param>
    /// <param name="cancellationToken">Cancels the lookup.</param>
    /// <returns>The origin.</returns>
    /// <exception cref="NotSupportedException">The host is an IPv6 literal, or resolves to no IPv4 address (IPv6 comes
    /// with C1).</exception>
    /// <exception cref="HttpRequestException">The name did not resolve.</exception>
    private static async ValueTask<Origin> ResolveAsync(Uri uri, CancellationToken cancellationToken)
    {
        IPAddress? address;
        if (uri.HostNameType == UriHostNameType.IPv4)
            address = IPAddress.Parse(uri.Host);
        else if (uri.HostNameType == UriHostNameType.IPv6)
            throw new NotSupportedException($"HttpAsmHandler connects over IPv4 in phase C0; IPv6 ({uri.Host}) comes with C1.");
        else
        {
            IPAddress[] addresses;
            try
            {
                addresses = await Dns.GetHostAddressesAsync(uri.IdnHost, AddressFamily.InterNetwork, cancellationToken).ConfigureAwait(false);
            }
            catch (SocketException e)
            {
                throw new HttpRequestException($"The name '{uri.IdnHost}' did not resolve: {e.Message}", e);
            }
            address = addresses.FirstOrDefault()
                      ?? throw new NotSupportedException($"'{uri.IdnHost}' has no IPv4 address; IPv6 comes with C1.");
        }
        // The address in network byte order as the library takes it: the four octets in memory order.
        Span<byte> octets = stackalloc byte[4];
        address.TryWriteBytes(octets, out _);
        var network = MemoryMarshal.Read<uint>(octets);
        var authority = uri.IsDefaultPort ? uri.IdnHost : $"{uri.IdnHost}:{uri.Port}";
        // (C1) The TLS identity rides in the origin, so connections to two hosts at one address never share: each
        // connection's certificate was judged for its own host.
        return new Origin(network, (ushort)uri.Port, authority, uri.Scheme == Uri.UriSchemeHttps, uri.IdnHost,
                          uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6);
    }

    /// <summary>The engine, made at the first request once the platform and the library are known good.</summary>
    /// <returns>The engine.</returns>
    /// <exception cref="ObjectDisposedException">The handler was disposed.</exception>
    /// <exception cref="PlatformNotSupportedException">Not Linux x64.</exception>
    /// <exception cref="InvalidOperationException">The library is not the one this assembly mirrors.</exception>
    private IClientEngine Engine()
    {
        if (Volatile.Read(ref _engine) is { } ready && !_disposed)
            return ready;
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_engine is not null)
                return _engine;
            if (!Native.IsSupported)
                throw new PlatformNotSupportedException(
                    $"HttpAsmHandler runs on Linux x64 only (libhttpasm.so); this is {RuntimeInformation.OSDescription} on {RuntimeInformation.ProcessArchitecture}: use SocketsHttpHandler here.");
            Native.CheckLayouts();
            // The options' setter admits only the enum's two values, so the last arm never runs.
            IClientEngine engine = _options.Engine switch
            {
                HttpAsmClientEngine.Workers => new WorkersEngine(_options),
                HttpAsmClientEngine.Blocking => new BlockingEngine(_options),
                _ => throw new System.Diagnostics.UnreachableException($"engine {_options.Engine}"),
            };
            Volatile.Write(ref _engine, engine);
            return engine;
        }
    }

    /// <summary>Closes the idle connections and refuses later requests; requests in flight finish.</summary>
    /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            IClientEngine? engine;
            lock (_gate)
            {
                if (_disposed)
                    return;
                _disposed = true;
                engine = _engine;
            }
            engine?.Dispose();
        }
        base.Dispose(disposing);
    }
}
