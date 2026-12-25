using HttpAsm.Extensions.Http;
using HttpAsm.Net.Http;
using Microsoft.Extensions.DependencyInjection.Extensions;

// The namespace of AddHttpClient and every IHttpClientBuilder extension of .NET's own (and of gRPC's, Refit's and
// Polly's): an application that configures its clients already imports it, so UseHttpAsm needs no using of its own.
namespace Microsoft.Extensions.DependencyInjection;

/// <summary>
/// <c>UseHttpAsm</c>: IHttpClientFactory's named and typed clients carried by <see cref="HttpAsmHandler"/>, whose
/// connections, TLS, QUIC, HTTP/1.1, HTTP/2 and HTTP/3 are HttpAsm's (libhttpasm.so, x86-64 assembly), in place of the
/// factory's default handler.
/// </summary>
/// <remarks>
/// <para>
/// Each call makes <see cref="HttpAsmHandler"/>, built from a fresh <see cref="HttpAsmClientOptions"/> as the caller's
/// delegate sets it, the client's primary handler (the factory's own handlers - logging, the caller's delegating
/// handlers - stay in front of it), and sets the client's handler lifetime to <see cref="Timeout.InfiniteTimeSpan"/>:
/// one handler, with its own worker threads and connection pools, for the client's whole life. The factory's default
/// two-minute lifetime exists to pick up DNS changes by building a new handler; with HttpAsm that would start a new set
/// of workers every two minutes, for nothing: the handler looks each host name up again once a minute, and sends the requests behind that to where
/// it leads by then, whether connections are open at the address of before or not. So they follow a name that moves without a
/// <see cref="HttpAsmClientOptions.ConnectionLifetime"/>, where .NET advises its <c>PooledConnectionLifetime</c> for that. It is
/// for several servers behind one name or one address, that the client may come to each.
/// </para>
/// <para>
/// The handlers end with the service provider: IHttpClientFactory never disposes a handler it holds active, not even when
/// its provider is disposed (.NET 10's factory, checked by HttpAsm's tests), so the first call registers one singleton
/// in the provider that disposes every <see cref="HttpAsmHandler"/> built for it when the provider is disposed - their
/// workers stop and their connections close, (C5) behind whatever is still under way there, where they would otherwise run until the process exits.
/// </para>
/// <para>
/// Footgun: the handler's cookies live as long as it does, and go with every request of the client's name, whoever it asks for; .NET's own handler loses them
/// with the factory's rotation, every two minutes. An application that serves many users sets <see cref="HttpAsmClientOptions.Cookies"/> to null.
/// </para>
/// <para>
/// Footguns: an <see cref="System.Net.Http.HttpClient"/> kept past its provider's disposal fails every later request
/// with <see cref="ObjectDisposedException"/>, where a factory client on .NET's own handler would go on working. Every
/// client name that uses it gets a handler of its own, so two names with the default
/// <see cref="HttpAsmClientOptions.Workers"/> run two sets of one worker per CPU - give a client that sends little
/// fewer workers, or share one name. A <c>SetHandlerLifetime</c> after this call wins, and then each new handler starts
/// new workers; (C5) the factory disposes the old one once no client of it is left, and an answer that is still read then is read to its end. The factory builds the handler when the name's first client or handler is created, so an invalid option
/// (an empty <see cref="HttpAsmTlsOptions.TrustedRoots"/>) throws there, not here; on another OS or CPU than Linux x64
/// the handler builds and its first request throws <see cref="PlatformNotSupportedException"/>, naming the fix.
/// </para>
/// </remarks>
public static class HttpAsmHttpClientBuilderExtensions
{
    /// <summary>Carries the client's requests with an <see cref="HttpAsmHandler"/> of the default options, one handler
    /// for the client's life.</summary>
    /// <param name="builder">The client's builder (<c>AddHttpClient</c>'s).</param>
    /// <returns><paramref name="builder"/>, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> is null.</exception>
    public static IHttpClientBuilder UseHttpAsm(this IHttpClientBuilder builder)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return Use(builder, null);
    }

    /// <summary>Carries the client's requests with an <see cref="HttpAsmHandler"/> of the options
    /// <paramref name="configure"/> sets, one handler for the client's life.</summary>
    /// <param name="builder">The client's builder (<c>AddHttpClient</c>'s).</param>
    /// <param name="configure">Sets the options of the handler, once, when the factory builds it (at the name's first
    /// client or handler): an exception it throws comes out of that <c>CreateClient</c>.</param>
    /// <returns><paramref name="builder"/>, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> or <paramref name="configure"/> is null.</exception>
    public static IHttpClientBuilder UseHttpAsm(this IHttpClientBuilder builder, Action<HttpAsmClientOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);
        return Use(builder, (options, _) => configure(options));
    }

    /// <summary>Carries the client's requests with an <see cref="HttpAsmHandler"/> of the options
    /// <paramref name="configure"/> sets from the application's services (its configuration, a trust store it holds),
    /// one handler for the client's life.</summary>
    /// <param name="builder">The client's builder (<c>AddHttpClient</c>'s).</param>
    /// <param name="configure">Sets the options of the handler from the services, once, when the factory builds it. The
    /// provider is that of a scope which the factory makes for each handler, so a scoped service resolved here is this handler's
    /// alone and lives as long as it does. Footgun: with the infinite lifetime the factory never ends that scope, not even with
    /// the application's provider, so nobody disposes such a service.</param>
    /// <returns><paramref name="builder"/>, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> or <paramref name="configure"/> is null.</exception>
    public static IHttpClientBuilder UseHttpAsm(this IHttpClientBuilder builder,
        Action<HttpAsmClientOptions, IServiceProvider> configure)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(configure);
        return Use(builder, configure);
    }

    /// <summary>Carries the client's requests with an <see cref="HttpAsmHandler"/> of options made before, one handler for the client's
    /// life: <see cref="HttpAsmClientOptions"/>, or <see cref="SocketsHttpHandlerOptions"/>, .NET's names for the same, which convert to
    /// them.</summary>
    /// <param name="builder">The client's builder (<c>AddHttpClient</c>'s).</param>
    /// <param name="options">The options; every handler the factory builds copies them then, so a change made before its first client still
    /// counts. Footgun: their <see cref="HttpAsmClientOptions.Cookies"/> is one store, shared by every client name that is given the same
    /// options.</param>
    /// <returns><paramref name="builder"/>, for chaining.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="builder"/> or <paramref name="options"/> is null.</exception>
    public static IHttpClientBuilder UseHttpAsm(this IHttpClientBuilder builder, HttpAsmClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(options);
        return Use(builder, null, options);
    }

    /// <summary>The overloads' work: the primary handler built from the options, and the infinite handler
    /// lifetime.</summary>
    /// <param name="builder">The client's builder, checked by the caller.</param>
    /// <param name="configure">The caller's options delegate, or null for the defaults.</param>
    /// <param name="ready">(C5) The caller's own options, or null for fresh ones each time.</param>
    /// <returns><paramref name="builder"/>.</returns>
    private static IHttpClientBuilder Use(IHttpClientBuilder builder, Action<HttpAsmClientOptions, IServiceProvider>? configure,
        HttpAsmClientOptions? ready = null)
    {
        // One registry per service provider, however many names use HttpAsm: the provider disposes it, and it the
        // handlers (HttpAsmHandlers' remarks: the factory itself never disposes an active handler).
        builder.Services.TryAddSingleton<HttpAsmHandlers>();
        builder.ConfigurePrimaryHttpMessageHandler(services =>
        {
            // Fresh options for every handler the factory builds (with an infinite lifetime, one per client name, unless
            // a later SetHandlerLifetime rotates them): a handler copies its options, so nothing is shared between two.
            var options = ready ?? new HttpAsmClientOptions();
            configure?.Invoke(options, services);
            var handler = new HttpAsmHandler(options);
            // Recorded before the factory sees it: a provider disposed meanwhile disposes the handler and throws here.
            services.GetRequiredService<HttpAsmHandlers>().Add(handler);
            return handler;
        });
        // The factory's two-minute rotation would build a new handler - new worker threads and pools - every two minutes
        // (the class's remarks); HttpAsmHandler re-resolves host names itself.
        return builder.SetHandlerLifetime(Timeout.InfiniteTimeSpan);
    }
}
