using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Gives hosting the HttpContext that this server made with a request, in the place of one of .NET's own over its features: a third of the memory, no way through the
/// feature collection for each property, and nothing of it that another request would have again. <c>UseHttpAsm()</c> registers it where .NET's own stands;
/// an app's own factory stays, and gets the request's features as on any server.
/// </summary>
/// <remarks>Requests of another server, a test's that runs in the same process say, get what .NET's factory makes.</remarks>
internal sealed class ServerHttpContextFactory : IHttpContextFactory
{
    /// <summary>.NET's own factory, for features that are no request of this server's.</summary>
    private readonly DefaultHttpContextFactory _others;

    /// <summary>Where the app finds the HttpContext that its code runs for (null: it did not ask for that).</summary>
    private readonly IHttpContextAccessor? _accessor;

    /// <summary>What opens a scope of services for a request.</summary>
    internal readonly IServiceScopeFactory Scopes;

    /// <summary>How forms are read.</summary>
    internal readonly FormOptions Forms;

    /// <summary>The factory, with what .NET's own takes from the app's services.</summary>
    /// <param name="services">The app's services.</param>
    /// <exception cref="ArgumentNullException"><paramref name="services"/> is null.</exception>
    /// <exception cref="InvalidOperationException">A service is missing that every web host has.</exception>
    public ServerHttpContextFactory(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        _others = new DefaultHttpContextFactory(services);
        _accessor = services.GetService<IHttpContextAccessor>();
        Scopes = services.GetRequiredService<IServiceScopeFactory>();
        Forms = services.GetRequiredService<IOptions<FormOptions>>().Value;
    }

    /// <summary>A request's HttpContext.</summary>
    /// <param name="featureCollection">The request's features, as the server handed them to hosting.</param>
    /// <returns>The server's own for a request of this server's, .NET's for any other.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="featureCollection"/> is null.</exception>
    public HttpContext Create(IFeatureCollection featureCollection)
    {
        if (featureCollection is not IServedRequest served)
            return _others.Create(featureCollection);
        HttpContext context = served.Open(this);
        if (_accessor is not null)
            _accessor.HttpContext = context;
        return context;
    }

    /// <summary>The request is over for the app: who asks for "the" HttpContext gets none any more.</summary>
    /// <param name="httpContext">Its HttpContext.</param>
    public void Dispose(HttpContext httpContext)
    {
        if (_accessor is not null)
            _accessor.HttpContext = null;       // (all that .NET's does for one that is not its own class)
    }
}
