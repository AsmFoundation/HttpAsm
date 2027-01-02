using System.Diagnostics.CodeAnalysis;
using System.IO.Pipelines;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Primitives;
using Microsoft.Net.Http.Headers;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>The answer of one <see cref="AppHttpContext{TContext}"/>, and the three features that are the answer's.</summary>
/// <typeparam name="TContext">Hosting's context type.</typeparam>
/// <param name="context">Its HttpContext, which knows whether the request is over: every call but <see cref="HttpContext"/> throws an
/// ObjectDisposedException then.</param>
/// <remarks>As the request (<see cref="AppHttpRequest{TContext}"/>): each property is what .NET's own answer makes of the feature that is in force, and the headers
/// that it sets by itself (Content-Type, Content-Length, Location) it sets without the collection becoming the app's.</remarks>
internal sealed class AppHttpResponse<TContext>(AppHttpContext<TContext> context) : HttpResponse, IHttpResponseFeature, IHttpResponseBodyFeature, IHttpResponseTrailersFeature
    where TContext : notnull
{
    /// <summary>The feature that has the answer: the app's own where it put one, else this.</summary>
    private IHttpResponseFeature Feature => context.State.OtherResponse ?? this;

    /// <summary>The feature that takes the answer's content: a middleware's that compresses it, say, else this.</summary>
    private IHttpResponseBodyFeature BodyFeature => context.State.OtherBody ?? this;

    /// <inheritdoc/>
    public override HttpContext HttpContext => context;

    /// <inheritdoc/>
    public override int StatusCode { get => Feature.StatusCode; set => Feature.StatusCode = value; }

    /// <inheritdoc/>
    public override IHeaderDictionary Headers => Feature.Headers;

    /// <summary>The answer's content as a stream. Setting one has what the app writes go there, and to the client what that stream passes on.</summary>
    /// <exception cref="ArgumentNullException">Set to null.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override Stream Body
    {
        get => BodyFeature.Stream;
        set
        {
            IHttpResponseBodyFeature inForce = BodyFeature;
            // Who puts the stream back that was there before gets the feature back that was there before, as in .NET's own.
            context.Set<IHttpResponseBodyFeature>(inForce is StreamResponseBodyFeature { PriorFeature: { } prior } && ReferenceEquals(value, prior.Stream)
                ? prior : new StreamResponseBodyFeature(value, inForce));
        }
    }

    /// <inheritdoc/>
    public override long? ContentLength
    {
        get => context.State.ResponseFields.ContentLength;
        set => context.State.ResponseFields.ContentLength = value;
    }

    /// <summary>The content's type; an empty one or null takes the header away.</summary>
    /// <exception cref="InvalidOperationException">Set once the answer has started, or to something that nobody could send.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override string? ContentType
    {
        get => context.State.ResponseFields[HeaderNames.ContentType];
        set => context.State.ResponseFields[HeaderNames.ContentType] = string.IsNullOrEmpty(value) ? default : new StringValues(value);
    }

    /// <summary>The cookies that the answer sets.</summary>
    private IResponseCookiesFeature CookiesFeature =>
        context.Added<IResponseCookiesFeature>() ?? context.Made<IResponseCookiesFeature>(new ResponseCookiesFeature(context));

    /// <inheritdoc/>
    public override IResponseCookies Cookies => CookiesFeature.Cookies;

    /// <inheritdoc/>
    public override bool HasStarted => Feature.HasStarted;

    /// <inheritdoc/>
    public override PipeWriter BodyWriter => BodyFeature.Writer;

    /// <summary>Registers a callback run just before the answer starts (last registered, first run).</summary>
    /// <param name="callback">The callback.</param>
    /// <param name="state">Its argument.</param>
    /// <exception cref="ArgumentNullException"><paramref name="callback"/> is null.</exception>
    /// <exception cref="InvalidOperationException">The answer has already started.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override void OnStarting(Func<object, Task> callback, object state)
    {
        ArgumentNullException.ThrowIfNull(callback);
        Feature.OnStarting(callback, state);
    }

    /// <summary>Registers a callback run behind the answer (last registered, first run).</summary>
    /// <param name="callback">The callback.</param>
    /// <param name="state">Its argument.</param>
    /// <exception cref="ArgumentNullException"><paramref name="callback"/> is null.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override void OnCompleted(Func<object, Task> callback, object state)
    {
        ArgumentNullException.ThrowIfNull(callback);
        Feature.OnCompleted(callback, state);
    }

    /// <summary>Sends the client elsewhere, with 301 or 302.</summary>
    /// <param name="location">Where to: as a header has it, so characters beyond ASCII escaped.</param>
    /// <param name="permanent">Whether for good (301).</param>
    /// <exception cref="InvalidOperationException">The answer has already started, or <paramref name="location"/> cannot be sent.</exception>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override void Redirect([StringSyntax(StringSyntaxAttribute.Uri)] string location, bool permanent)
    {
        Feature.StatusCode = permanent ? StatusCodes.Status301MovedPermanently : StatusCodes.Status302Found;
        context.State.ResponseFields[HeaderNames.Location] = location;
    }

    /// <summary>Starts the answer, unless it has started.</summary>
    /// <param name="cancellationToken">For the body feature in force.</param>
    /// <returns>Done once it has.</returns>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override Task StartAsync(CancellationToken cancellationToken = default) =>
        HasStarted ? Task.CompletedTask : BodyFeature.StartAsync(cancellationToken);

    /// <summary>The app says that its answer is whole (<see cref="RequestContext{TContext}.CompleteAsync"/>).</summary>
    /// <returns>Done once the body feature in force has taken note.</returns>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override Task CompleteAsync() => BodyFeature.CompleteAsync();

    // ---- IHttpResponseFeature, IHttpResponseBodyFeature, IHttpResponseTrailersFeature ---------------------------------

    /// <inheritdoc/>
    int IHttpResponseFeature.StatusCode { get => context.State.StatusCode; set => context.State.StatusCode = value; }
    /// <inheritdoc/>
    string? IHttpResponseFeature.ReasonPhrase { get => context.State.ReasonPhrase; set => context.State.ReasonPhrase = value; }
    /// <inheritdoc/>
    IHeaderDictionary IHttpResponseFeature.Headers
    {
        get => context.State.GivenResponseHeaders;
        set => throw new NotSupportedException("the answer's headers cannot be replaced");
    }
    /// <inheritdoc/>
    Stream IHttpResponseFeature.Body { get => context.State.Stream; set => throw new NotSupportedException("replace IHttpResponseBodyFeature instead"); }
    /// <inheritdoc/>
    bool IHttpResponseFeature.HasStarted => context.State.HasStarted;
    /// <inheritdoc/>
    void IHttpResponseFeature.OnStarting(Func<object, Task> callback, object state) => context.State.OnStarting(callback, state);
    /// <inheritdoc/>
    void IHttpResponseFeature.OnCompleted(Func<object, Task> callback, object state) => context.State.OnCompleted(callback, state);

    /// <inheritdoc/>
    Stream IHttpResponseBodyFeature.Stream => context.State.Stream;
    /// <inheritdoc/>
    PipeWriter IHttpResponseBodyFeature.Writer => context.State.Writer;
    /// <inheritdoc/>
    void IHttpResponseBodyFeature.DisableBuffering() => context.State.DisableBuffering();
    /// <inheritdoc/>
    Task IHttpResponseBodyFeature.StartAsync(CancellationToken cancellationToken) => context.State.StartAsync(cancellationToken);
    /// <inheritdoc/>
    Task IHttpResponseBodyFeature.SendFileAsync(string path, long offset, long? count, CancellationToken cancellationToken) =>
        context.State.SendFileAsync(path, offset, count, cancellationToken);
    /// <inheritdoc/>
    Task IHttpResponseBodyFeature.CompleteAsync() => context.State.CompleteAsync();

    /// <summary>The fields behind the answer's content. An app finds the feature over HTTP/2 and HTTP/3 alone (<see cref="AppHttpContext{TContext}"/>).</summary>
    IHeaderDictionary IHttpResponseTrailersFeature.Trailers { get => context.State.Trailers; set => context.State.Trailers = value; }
}
