using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Connections;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Microsoft.AspNetCore.Hosting;

/// <summary>
/// Puts HttpAsm's server in Kestrel's place, as <c>UseKestrel()</c> puts Kestrel (the extensions live in
/// Kestrel's namespace, so the call reads the same in Program.cs).
/// </summary>
public static class WebHostBuilderHttpAsmExtensions
{
    /// <summary>
    /// Serves the app with HttpAsm's server, with the settings that the app has for Kestrel: what <c>ConfigureKestrel</c> says, and the "Kestrel" section of its configuration. The last server registered
    /// wins, so this replaces the Kestrel that WebApplication's builder registers.
    /// </summary>
    /// <param name="hostBuilder">The web host builder (<c>builder.WebHost</c>).</param>
    /// <returns>The same builder.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="hostBuilder"/> is null.</exception>
    public static IWebHostBuilder UseHttpAsm(this IWebHostBuilder hostBuilder) => hostBuilder.UseHttpAsm(static _ => { });

    /// <summary>
    /// Serves the app with HttpAsm's server and configures it. Kestrel's settings work here as in <c>ConfigureKestrel</c>, whose callbacks run before this one, wherever they stand.
    /// </summary>
    /// <param name="hostBuilder">The web host builder (<c>builder.WebHost</c>).</param>
    /// <param name="configure">Sets the server's options: Kestrel's endpoints and limits, HttpAsm's execution model and admission.</param>
    /// <returns>The same builder.</returns>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    public static IWebHostBuilder UseHttpAsm(this IWebHostBuilder hostBuilder, Action<HttpAsmServerOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(hostBuilder);
        ArgumentNullException.ThrowIfNull(configure);
        // Kestrel's own services: its server says where to listen, and its options and their HTTPS need them. (They are there already where WebApplication's builder made them, and may be there twice.)
        return hostBuilder.UseKestrelCore().UseKestrelHttpsConfiguration().ConfigureServices(services =>
        {
            // Kestrel's server, as it was registered a line above: the class has no name that anybody else could write.
            ServiceDescriptor kestrel = services.Last(static service => service.ServiceType == typeof(IServer));
            services.AddSingleton<IServer>(provider =>
            {
                HttpAsmServerOptions options = provider.GetRequiredService<IOptions<HttpAsmServerOptions>>().Value;
                return new HttpAsmServer(options, provider, provider.GetRequiredService<ILoggerFactory>(), transport => (IServer)ActivatorUtilities.CreateInstance(provider, kestrel.ImplementationType!,
                    Options.Create<KestrelServerOptions>(options), new IConnectionListenerFactory[] { transport }, new IMultiplexedConnectionListenerFactory[] { transport },
                    new KestrelLog(provider.GetRequiredService<ILoggerFactory>())));
            });
            // Who asks for Kestrel's options gets those that the server goes by, as with Kestrel: apps read a limit there, or set AllowSynchronousIO once they are built. (An app that has put an object of its own there
            // keeps it, and the start is refused: Kestrel would go by that object.)
            services.TryAdd(ServiceDescriptor.Singleton<IOptions<KestrelServerOptions>>(static provider =>
                Options.Create<KestrelServerOptions>(provider.GetRequiredService<IOptions<HttpAsmServerOptions>>().Value)));
            // (Once, and before any callback of the app's for the server's options.)
            services.TryAddEnumerable(ServiceDescriptor.Transient<IConfigureOptions<HttpAsmServerOptions>, HttpAsmServerOptionsSetup>());
            // The server's requests come with an HttpContext of their own (AppHttpContext). An app's own factory stays, whichever of the two calls comes first.
            if (services.All(service => service.ServiceType != typeof(IHttpContextFactory) || service.ImplementationType == typeof(DefaultHttpContextFactory)))
                services.AddSingleton<IHttpContextFactory, ServerHttpContextFactory>();
            services.Configure<HttpAsmServerOptions>(options =>
            {
                configure(options);
                options.Watch.Settle();         // (it may have set defaults for endpoints by Kestrel's class, and the next one adds an endpoint)
            });
        });
    }
}
