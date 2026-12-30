using System.IO.Pipelines;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Routing;
using Microsoft.Net.Http.Headers;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>The request of one <see cref="AppHttpContext{TContext}"/>, and the two features that are the request's.</summary>
/// <typeparam name="TContext">Hosting's context type.</typeparam>
/// <param name="context">Its HttpContext, which knows whether the request is over: every call but <see cref="HttpContext"/> throws an
/// ObjectDisposedException then.</param>
/// <remarks>Each property is what .NET's own request makes of the feature that is in force. The headers that it reads by itself (Host, Content-Type, Content-Length) it
/// reads without the collection becoming the app's, for one that an app has is a new object with the next request.</remarks>
internal sealed class AppHttpRequest<TContext>(AppHttpContext<TContext> context) : HttpRequest, IHttpRequestFeature, IHttpRequestBodyDetectionFeature
    where TContext : notnull
{
    /// <summary>The feature that has the request: the app's own where it put one, else this.</summary>
    private IHttpRequestFeature Feature => context.State.OtherRequest ?? this;

    /// <inheritdoc/>
    public override HttpContext HttpContext => context;

    /// <inheritdoc/>
    public override string Method { get => Feature.Method; set => Feature.Method = value; }

    /// <inheritdoc/>
    public override string Scheme { get => Feature.Scheme; set => Feature.Scheme = value; }

    /// <inheritdoc/>
    public override bool IsHttps
    {
        get => string.Equals("https", Scheme, StringComparison.OrdinalIgnoreCase);
        set => Scheme = value ? "https" : "http";
    }

    /// <inheritdoc/>
    public override HostString Host
    {
        get => HostString.FromUriComponent(context.State.RequestField(HeaderNames.Host).ToString());
        set => Headers.Host = value.ToUriComponent();
    }

    /// <inheritdoc/>
    public override PathString PathBase { get => new(Feature.PathBase); set => Feature.PathBase = value.Value ?? string.Empty; }

    /// <inheritdoc/>
    public override PathString Path { get => new(Feature.Path); set => Feature.Path = value.Value ?? string.Empty; }

    /// <inheritdoc/>
    public override QueryString QueryString { get => new(Feature.QueryString); set => Feature.QueryString = value.Value ?? string.Empty; }

    /// <summary>The query, taken apart when somebody asks.</summary>
    private IQueryFeature QueryFeature => context.Added<IQueryFeature>() ?? context.Made<IQueryFeature>(new QueryFeature(context));

    /// <inheritdoc/>
    public override IQueryCollection Query { get => QueryFeature.Query; set => QueryFeature.Query = value; }

    /// <inheritdoc/>
    public override string Protocol { get => Feature.Protocol; set => Feature.Protocol = value; }

    /// <inheritdoc/>
    public override IHeaderDictionary Headers => Feature.Headers;

    /// <summary>The cookies, taken apart when somebody asks.</summary>
    private IRequestCookiesFeature CookiesFeature =>
        context.Added<IRequestCookiesFeature>() ?? context.Made<IRequestCookiesFeature>(new RequestCookiesFeature(context));

    /// <inheritdoc/>
    public override IRequestCookieCollection Cookies { get => CookiesFeature.Cookies; set => CookiesFeature.Cookies = value; }

    /// <inheritdoc/>
    public override long? ContentLength { get => context.State.RequestContentLength; set => Headers.ContentLength = value; }

    /// <inheritdoc/>
    public override string? ContentType { get => context.State.RequestField(HeaderNames.ContentType); set => Headers.ContentType = value; }

    /// <inheritdoc/>
    public override Stream Body { get => Feature.Body; set => Feature.Body = value; }

    /// <summary>The content as a pipe, over whatever stream is the body.</summary>
    private IRequestBodyPipeFeature Pipe =>
        context.Added<IRequestBodyPipeFeature>() ?? context.Made<IRequestBodyPipeFeature>(new RequestBodyPipeFeature(context));

    /// <inheritdoc/>
    public override PipeReader BodyReader => Pipe.Reader;

    /// <inheritdoc/>
    public override bool HasFormContentType => context.DotNets.Request.HasFormContentType;

    /// <inheritdoc/>
    public override IFormCollection Form { get => context.DotNets.Request.Form; set => context.DotNets.Request.Form = value; }

    /// <summary>Reads the form, by .NET's own request over the same features: it alone knows what the endpoint asks of its forms.</summary>
    /// <param name="cancellationToken">Ends the reading.</param>
    /// <returns>The form.</returns>
    /// <exception cref="InvalidOperationException">The content is no form, or its fields are more or longer than the app allows.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override Task<IFormCollection> ReadFormAsync(CancellationToken cancellationToken = default) => context.DotNets.Request.ReadFormAsync(cancellationToken);

    /// <summary>Where the route's values are: the app's own feature where it put one.</summary>
    private IRouteValuesFeature Routed => context.State.OwnReplaced ? context.Get<IRouteValuesFeature>()! : context;

    /// <inheritdoc/>
    public override RouteValueDictionary RouteValues { get => Routed.RouteValues; set => Routed.RouteValues = value; }

    // ---- IHttpRequestFeature, IHttpRequestBodyDetectionFeature ---------------------------------------------------

    /// <inheritdoc/>
    string IHttpRequestFeature.Protocol { get => context.State.Protocol; set => context.State.Protocol = value; }
    /// <inheritdoc/>
    string IHttpRequestFeature.Scheme { get => context.State.Scheme; set => context.State.Scheme = value; }
    /// <inheritdoc/>
    string IHttpRequestFeature.Method { get => context.State.Method; set => context.State.Method = value; }
    /// <inheritdoc/>
    string IHttpRequestFeature.PathBase { get => context.State.PathBase; set => context.State.PathBase = value; }
    /// <inheritdoc/>
    string IHttpRequestFeature.Path { get => context.State.Path; set => context.State.Path = value; }
    /// <inheritdoc/>
    string IHttpRequestFeature.QueryString { get => context.State.QueryString; set => context.State.QueryString = value; }
    /// <inheritdoc/>
    string IHttpRequestFeature.RawTarget { get => context.State.RawTarget; set => context.State.RawTarget = value; }
    /// <inheritdoc/>
    IHeaderDictionary IHttpRequestFeature.Headers { get => context.State.GivenRequestHeaders; set => context.State.GivenRequestHeaders = value; }
    /// <inheritdoc/>
    Stream IHttpRequestFeature.Body { get => context.State.RequestContent; set => context.State.RequestContent = value; }
    /// <inheritdoc/>
    bool IHttpRequestBodyDetectionFeature.CanHaveBody => context.State.CanHaveBody;
}
