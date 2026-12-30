using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Microsoft.AspNetCore.Hosting;

/// <summary>
/// Puts HttpAsm's server in Kestrel's place, as <c>UseKestrel()</c> puts Kestrel (the extensions live in
/// Kestrel's namespace, so the call reads the same in Program.cs).
/// </summary>
public static class WebHostBuilderHttpAsmExtensions
{
    /// <summary>
    /// Serves the app with HttpAsm's server, with its default settings. The last server registered
    /// wins, so this replaces the Kestrel that WebApplication's builder registers.
    /// </summary>
    /// <param name="hostBuilder">The web host builder (<c>builder.WebHost</c>).</param>
    /// <returns>The same builder.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="hostBuilder"/> is null.</exception>
    public static IWebHostBuilder UseHttpAsm(this IWebHostBuilder hostBuilder) => hostBuilder.UseHttpAsm(static _ => { });

    /// <summary>
    /// Serves the app with HttpAsm's server and configures it.
    /// </summary>
    /// <param name="hostBuilder">The web host builder (<c>builder.WebHost</c>).</param>
    /// <param name="configure">Sets the server's options (endpoints, execution model, admission).</param>
    /// <returns>The same builder.</returns>
    /// <exception cref="ArgumentNullException">An argument is null.</exception>
    public static IWebHostBuilder UseHttpAsm(this IWebHostBuilder hostBuilder, Action<HttpAsmServerOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(hostBuilder);
        ArgumentNullException.ThrowIfNull(configure);
        return hostBuilder.ConfigureServices(services =>
        {
            services.AddSingleton<IServer, HttpAsmServer>();
            // The server's requests come with an HttpContext of their own (AppHttpContext). An app's own factory stays, whichever of the two calls comes first.
            if (services.All(service => service.ServiceType != typeof(IHttpContextFactory) || service.ImplementationType == typeof(DefaultHttpContextFactory)))
                services.AddSingleton<IHttpContextFactory, ServerHttpContextFactory>();
            services.Configure(configure);
        });
    }
}
