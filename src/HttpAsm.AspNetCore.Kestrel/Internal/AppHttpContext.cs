using System.Collections;
using System.ComponentModel;
using System.Diagnostics.CodeAnalysis;
using System.Net;
using System.Runtime.CompilerServices;
using System.Security.Claims;
using Microsoft.AspNetCore.Connections.Features;
using Microsoft.AspNetCore.Hosting.Server.Abstractions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Features.Authentication;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Server.Kestrel.Core.Features;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What hosting is handed as a request's features, for whoever knows that this server made them: the server's own factory finds the HttpContext in
/// it, and a test the object that later requests have too.
/// </summary>
internal interface IServedRequest
{
    /// <summary>Gives the request to its app as an HttpContext of the server's own, which it is already.</summary>
    /// <param name="factory">The factory that hosting asked, with what .NET's gives its own HttpContext.</param>
    /// <returns>The request's HttpContext.</returns>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    HttpContext Open(ServerHttpContextFactory factory);

    /// <summary>What lies behind the request and is used again for others, by which a test knows that two requests had the same.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    object Behind { get; }
}

/// <summary>What everything says that an app kept of a request which is over.</summary>
internal static class RequestOver
{
    /// <summary>Refuses a call that comes behind its request, in the words of .NET's own HttpContext. Apart from its callers, so that the look whether
    /// the request is over can be compiled into each of them.</summary>
    /// <exception cref="ObjectDisposedException">Always.</exception>
    [DoesNotReturn]
    internal static void Throw() => throw new ObjectDisposedException(nameof(HttpContext), "Request has finished and HttpContext disposed.");
}

/// <summary>
/// The HttpContext of one request, its feature collection, and the features that are neither the request's nor the answer's: with <see
/// cref="AppHttpRequest{TContext}"/> and <see cref="AppHttpResponse{TContext}"/> all that an app is given of a request at first.
/// </summary>
/// <typeparam name="TContext">Hosting's context type.</typeparam>
/// <remarks>
/// <para>The three are small objects in front of the context that does the work. They are one request's alone and are cut off as it ends (<see cref="End"/>), while the context
/// behind them goes on to the thread's next request, whosever that is. So whoever kept an HttpContext, its request, its response, its features or one of them gets an
/// ObjectDisposedException behind the request, and never another client's.</para>
/// <para>.NET's own HttpContext does the same at 296 octets a request, with 72 of hosting's beside it, and finds everything through the feature collection. These are 96,
/// know the context, and read its fields.</para>
/// <para>What an app replaces is asked instead, as in .NET's: each property goes by the feature that is in force. What few apps use, forms, sessions, web sockets and
/// certificates, .NET's own HttpContext answers, made over these features when somebody asks (<see cref="DotNets"/>).</para>
/// <para>Footgun: this is no DefaultHttpContext. Nothing in ASP.NET Core minds; an app that casts to that class would.</para>
/// </remarks>
internal sealed class AppHttpContext<TContext> : HttpContext, IFeatureCollection, IServedRequest, IHostContextContainer<TContext>, IEndpointFeature,
    IRouteValuesFeature, IHttpRequestLifetimeFeature, IHttpConnectionFeature, IHttpBodyControlFeature, IHttpResetFeature
    where TContext : notnull
{
    /// <summary>The features of the server's own, for who goes through all of them. (Those of the connection's TLS are left out, as on Kestrel: there they are the connection's, and a request has them where somebody asks for one.)</summary>
    private static readonly Type[] s_own =
    [
        typeof(IHttpRequestFeature), typeof(IHttpResponseFeature), typeof(IHttpResponseBodyFeature),
        typeof(IHttpRequestBodyDetectionFeature), typeof(IHttpBodyControlFeature), typeof(IHttpRequestLifetimeFeature),
        typeof(IHttpConnectionFeature), typeof(IEndpointFeature), typeof(IRouteValuesFeature),
    ];

    /// <summary>The context that serves the request; null once it is over.</summary>
    private RequestContext<TContext>? _state;
    /// <summary>The request, as the app reads it.</summary>
    private readonly AppHttpRequest<TContext> _request;
    /// <summary>The answer, as the app writes it.</summary>
    private readonly AppHttpResponse<TContext> _response;

    /// <summary>One request's.</summary>
    /// <param name="state">The context that serves it.</param>
    internal AppHttpContext(RequestContext<TContext> state)
    {
        _state = state;
        _request = new AppHttpRequest<TContext>(this);
        _response = new AppHttpResponse<TContext>(this);
    }

    /// <summary>The request is over: whatever was kept of it finds nothing from here on.</summary>
    internal void End() => _state = null;

    /// <summary>The context that serves the request, for every call.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    internal RequestContext<TContext> State
    {
        get
        {
            RequestContext<TContext>? state = _state;
            if (state is null)
                RequestOver.Throw();
            return state;
        }
    }

    /// <summary>.NET's own HttpContext over these features: what it makes, it puts among them, so both find the same.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    internal DefaultHttpContext DotNets
    {
        get
        {
            RequestContext<TContext> state = State;
            return state.DotNets ??= new DefaultHttpContext(this) { FormOptions = state.Factory!.Forms, ServiceScopeFactory = state.Factory.Scopes };
        }
    }

    /// <inheritdoc/>
    /// <remarks>OpenTelemetry and others find the HttpContext in what hosting tells its listeners by the name of a property (<see cref="HttpContext"/>), which no code asks for: a
    /// trimmed app would lose it.</remarks>
    [DynamicDependency(nameof(HttpContext), typeof(AppHttpContext<>))]
    HttpContext IServedRequest.Open(ServerHttpContextFactory factory)
    {
        State.Factory = factory;
        return this;
    }

    /// <inheritdoc/>
    object IServedRequest.Behind => State;

    /// <summary>Hosting's own object for the request, which it finds here again with the next one, unless the app had a part of it (<see
    /// cref="RequestContext{TContext}.HostContext"/>).</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    TContext? IHostContextContainer<TContext>.HostContext { get => State.HostContext; set => State.HostContext = value; }

    // ---- HttpContext -------------------------------------------------------------------------------------

    /// <summary>The request's features: this object.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override IFeatureCollection Features
    {
        get
        {
            _ = State;
            return this;
        }
    }

    /// <inheritdoc/>
    public override HttpRequest Request => _request;

    /// <inheritdoc/>
    public override HttpResponse Response => _response;

    /// <summary>The request's connection, as far as the server tells it.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override ConnectionInfo Connection => State.Connection ??= new AppConnection<TContext>(this);

    /// <inheritdoc/>
    public override WebSocketManager WebSockets => DotNets.WebSockets;

    /// <summary>A feature that the app or its middleware added, or that is made as somebody asks for what it has.</summary>
    /// <typeparam name="TFeature">Its interface: none of the server's own.</typeparam>
    /// <returns>The feature; null where there is none.</returns>
    /// <exception cref="InvalidCastException">What was put there by its type is none.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    internal TFeature? Added<TFeature>() where TFeature : class => (TFeature?)State.Added(typeof(TFeature));

    /// <summary>Adds a feature that was just made because somebody asked, as .NET's HttpContext does: the next one finds it, whichever way it asks.</summary>
    /// <typeparam name="TFeature">Its interface.</typeparam>
    /// <param name="feature">The feature.</param>
    /// <returns>The same.</returns>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    internal TFeature Made<TFeature>(TFeature feature) where TFeature : class
    {
        this[typeof(TFeature)] = feature;
        return feature;
    }

    /// <summary>Who the client is.</summary>
    private IHttpAuthenticationFeature Authentication =>
        Added<IHttpAuthenticationFeature>() ?? Made<IHttpAuthenticationFeature>(new HttpAuthenticationFeature());

    /// <summary>Where the app's own things of the request are.</summary>
    private IItemsFeature ItemsFeature => Added<IItemsFeature>() ?? Made<IItemsFeature>(new ItemsFeature());

    /// <summary>The request's services: a scope is opened as the first is asked for, and closed behind the answer.</summary>
    private IServiceProvidersFeature Services =>
        Added<IServiceProvidersFeature>() ?? Made<IServiceProvidersFeature>(new RequestServicesFeature(this, State.Factory!.Scopes));

    /// <summary>The request's name in a log.</summary>
    private IHttpRequestIdentifierFeature Identifier =>
        Added<IHttpRequestIdentifierFeature>() ?? Made<IHttpRequestIdentifierFeature>(new HttpRequestIdentifierFeature());

    /// <summary>The request's end: the app's own feature where it put one.</summary>
    private IHttpRequestLifetimeFeature Lifetime => State.OwnReplaced ? Get<IHttpRequestLifetimeFeature>()! : this;

    /// <summary>Who the client is; somebody without a name where nobody said it.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override ClaimsPrincipal User
    {
        get
        {
            IHttpAuthenticationFeature authentication = Authentication;
            return authentication.User ??= new ClaimsPrincipal(new ClaimsIdentity());
        }
        set => Authentication.User = value;
    }

    /// <inheritdoc/>
    public override IDictionary<object, object?> Items { get => ItemsFeature.Items; set => ItemsFeature.Items = value; }

    /// <inheritdoc/>
    public override IServiceProvider RequestServices { get => Services.RequestServices; set => Services.RequestServices = value; }

    /// <inheritdoc/>
    public override CancellationToken RequestAborted { get => Lifetime.RequestAborted; set => Lifetime.RequestAborted = value; }

    /// <inheritdoc/>
    public override string TraceIdentifier { get => Identifier.TraceIdentifier; set => Identifier.TraceIdentifier = value; }

    /// <inheritdoc/>
    /// <exception cref="InvalidOperationException">The app has no sessions.</exception>
    public override ISession Session { get => DotNets.Session; set => DotNets.Session = value; }

    /// <inheritdoc/>
    public override void Abort() => Lifetime.Abort();

    /// <summary>This object, for who asks what hosting tells its listeners for an HttpContext, as .NET's own has it.</summary>
    [EditorBrowsable(EditorBrowsableState.Never)]
    public HttpContext HttpContext => this;

    // ---- IFeatureCollection ------------------------------------------------------------------------------

    /// <inheritdoc/>
    public bool IsReadOnly => false;

    /// <summary>Changes with every feature that is set, so that who remembers one knows when to ask again.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public int Revision => State.Revision;

    /// <summary>
    /// The feature registered for <paramref name="key"/>: one that the app or middleware set first (it replaces the server's own, as response
    /// compression replaces the body feature), then the server's own, else null. Setting null removes an added one.
    /// </summary>
    /// <param name="key">The feature's interface type.</param>
    /// <exception cref="ArgumentNullException"><paramref name="key"/> is null.</exception>
    /// <exception cref="InvalidCastException">The request's or the answer's feature is to be replaced by something that is none.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public object? this[Type key]
    {
        get
        {
            ArgumentNullException.ThrowIfNull(key);
            return State.Added(key) ?? Own(key);
        }
        set
        {
            ArgumentNullException.ThrowIfNull(key);
            State.Add(key, value, isOwn: Own(key) is not null);
        }
    }

    /// <summary>The server's own feature of a type. Asked some ten times a request, so it is a few comparisons of a pointer and not a search through a
    /// list, those first that every request asks for. Footgun: a feature that joins one of the three classes joins this, <see cref="s_own"/> and
    /// <see cref="Get{TFeature}"/>, or the app never finds it.</summary>
    /// <param name="key">A feature's interface type.</param>
    /// <returns>The object of the three that has it, or what is told of the connection's TLS; null where there is none.</returns>
    private object? Own(Type key)
    {
        if (key == typeof(IEndpointFeature) || key == typeof(IRouteValuesFeature) || key == typeof(IHttpRequestLifetimeFeature)
            || key == typeof(IHttpConnectionFeature) || key == typeof(IHttpBodyControlFeature))
            return this;
        if (key == typeof(IHttpResponseFeature) || key == typeof(IHttpResponseBodyFeature))
            return _response;
        if (key == typeof(IHttpRequestFeature) || key == typeof(IHttpRequestBodyDetectionFeature))
            return _request;
        if (key == typeof(IHttpResponseTrailersFeature))
            return State.IsMultiplexed ? _response : null;
        if (key == typeof(IHttpResetFeature))
            return State.IsMultiplexed ? this : null;
        if (key == typeof(ITlsConnectionFeature) || key == typeof(ITlsHandshakeFeature) || key == typeof(ITlsApplicationProtocolFeature))
            return State.Tls;
        return null;
    }

    /// <summary>The feature <typeparamref name="TFeature"/>, as the indexer finds it.</summary>
    /// <typeparam name="TFeature">The feature's interface.</typeparam>
    /// <returns>The feature, or null.</returns>
    /// <exception cref="InvalidOperationException"><typeparamref name="TFeature"/> is a struct and there is none.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public TFeature? Get<TFeature>()
    {
        if (!State.OwnReplaced)
        {
            // None of the server's own was replaced, as for most requests: the same comparisons, of type handles, which the JIT makes without a Type
            // object. And no cast: in code that all reference types share it is a call that looks the interface up, and the comparison has said
            // what the object is.
            if (typeof(TFeature) == typeof(IEndpointFeature) || typeof(TFeature) == typeof(IRouteValuesFeature) || typeof(TFeature) == typeof(IHttpRequestLifetimeFeature)
                || typeof(TFeature) == typeof(IHttpConnectionFeature) || typeof(TFeature) == typeof(IHttpBodyControlFeature))
            {
                AppHttpContext<TContext> self = this;
                return Unsafe.As<AppHttpContext<TContext>, TFeature>(ref self);
            }
            if (typeof(TFeature) == typeof(IHttpResponseFeature) || typeof(TFeature) == typeof(IHttpResponseBodyFeature))
            {
                AppHttpResponse<TContext> response = _response;
                return Unsafe.As<AppHttpResponse<TContext>, TFeature>(ref response);
            }
            if (typeof(TFeature) == typeof(IHttpRequestFeature) || typeof(TFeature) == typeof(IHttpRequestBodyDetectionFeature))
            {
                AppHttpRequest<TContext> request = _request;
                return Unsafe.As<AppHttpRequest<TContext>, TFeature>(ref request);
            }
        }
        object? found = this[typeof(TFeature)];
        if (typeof(TFeature).IsValueType && found is null && Nullable.GetUnderlyingType(typeof(TFeature)) is null)
            throw new InvalidOperationException($"{typeof(TFeature).FullName} does not exist in the feature collection and because it is a struct the method can't return null. Use 'featureCollection[typeof({typeof(TFeature).FullName})] is not null' to check if the feature exists.");
        return (TFeature?)found;
    }

    /// <summary>Puts a feature in the place of the one that is there, or takes it away again.</summary>
    /// <typeparam name="TFeature">The feature's interface.</typeparam>
    /// <param name="instance">The feature; null takes an added one away.</param>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public void Set<TFeature>(TFeature? instance) => this[typeof(TFeature)] = instance;

    /// <summary>Every feature present: the added ones, then the server's own that were not replaced.</summary>
    /// <returns>The features as (type, instance) pairs, as they are now: an app may change them while it goes through.</returns>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public IEnumerator<KeyValuePair<Type, object>> GetEnumerator()
    {
        List<KeyValuePair<Type, object>> all = State.AllAdded();
        foreach (Type own in s_own)
            if (State.Added(own) is null)
                all.Add(new KeyValuePair<Type, object>(own, Own(own)!));
        if (State.IsMultiplexed)
            foreach (Type own in (ReadOnlySpan<Type>)[typeof(IHttpResponseTrailersFeature), typeof(IHttpResetFeature)])
                if (State.Added(own) is null)
                    all.Add(new KeyValuePair<Type, object>(own, Own(own)!));
        return all.GetEnumerator();
    }

    /// <summary>The same for who does not ask for types.</summary>
    /// <returns>The features' enumerator.</returns>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    // ---- the features that this object has -----------------------------------------------------------------

    /// <inheritdoc/>
    Endpoint? IEndpointFeature.Endpoint { get => State.Endpoint; set => State.Endpoint = value; }

    /// <inheritdoc/>
    RouteValueDictionary IRouteValuesFeature.RouteValues { get => State.RouteValues; set => State.RouteValues = value; }

    /// <inheritdoc/>
    CancellationToken IHttpRequestLifetimeFeature.RequestAborted { get => State.RequestAborted; set => State.RequestAborted = value; }

    /// <inheritdoc/>
    void IHttpRequestLifetimeFeature.Abort() => State.Abort();

    /// <summary>Resets the request's stream with a code of the app's own. Over HTTP/2 and HTTP/3: an app over HTTP/1.1 finds no such feature.</summary>
    /// <param name="errorCode">The code, RFC 9113 7's or RFC 9114 8.1's: they are not the same, so look at the request's version.</param>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    void IHttpResetFeature.Reset(int errorCode) => State.ResetStream(errorCode);

    /// <inheritdoc/>
    string IHttpConnectionFeature.ConnectionId { get => State.ConnectionId; set => State.ConnectionId = value; }

    /// <inheritdoc/>
    IPAddress? IHttpConnectionFeature.RemoteIpAddress { get => State.RemoteIpAddress; set => State.RemoteIpAddress = value; }

    /// <inheritdoc/>
    int IHttpConnectionFeature.RemotePort { get => State.RemotePort; set => State.RemotePort = value; }

    /// <inheritdoc/>
    IPAddress? IHttpConnectionFeature.LocalIpAddress { get => State.LocalIpAddress; set => State.LocalIpAddress = value; }

    /// <inheritdoc/>
    int IHttpConnectionFeature.LocalPort { get => State.LocalPort; set => State.LocalPort = value; }

    /// <inheritdoc/>
    bool IHttpBodyControlFeature.AllowSynchronousIO { get => State.AllowSynchronousIO; set => State.AllowSynchronousIO = value; }
}
