using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// What the app of one <see cref="AppHttpContext{TContext}"/> is told of its connection, made as it asks: UseForwardedHeaders reads and sets the client's address here with each
/// request, and rate limiters and logs go by it.
/// </summary>
/// <typeparam name="TContext">Hosting's context type.</typeparam>
/// <param name="context">The HttpContext, which knows whether the request is over: every call throws an ObjectDisposedException then.</param>
internal sealed class AppConnection<TContext>(AppHttpContext<TContext> context) : ConnectionInfo
    where TContext : notnull
{
    /// <summary>The feature that knows the connection: the app's own where it put one, else the server's.</summary>
    private IHttpConnectionFeature Feature => context.State.OwnReplaced ? context.Get<IHttpConnectionFeature>()! : context;

    /// <inheritdoc/>
    public override string Id { get => Feature.ConnectionId; set => Feature.ConnectionId = value; }

    /// <inheritdoc/>
    public override IPAddress? RemoteIpAddress { get => Feature.RemoteIpAddress; set => Feature.RemoteIpAddress = value; }

    /// <inheritdoc/>
    public override int RemotePort { get => Feature.RemotePort; set => Feature.RemotePort = value; }

    /// <inheritdoc/>
    public override IPAddress? LocalIpAddress { get => Feature.LocalIpAddress; set => Feature.LocalIpAddress = value; }

    /// <inheritdoc/>
    public override int LocalPort { get => Feature.LocalPort; set => Feature.LocalPort = value; }

    /// <summary>
    /// The feature that knows the client's certificate: the app's own where it put one, one that a header of a proxy's was read into say, else the server's. Without TLS there is none, and one is made that knows nobody: from the
    /// first question on, as .NET's own class has it, the request's features tell of it.
    /// </summary>
    private ITlsConnectionFeature Tls => context.Get<ITlsConnectionFeature>() ?? context.Made<ITlsConnectionFeature>(new TlsConnectionFeature());

    /// <summary>The certificate that the client showed, or that the app put in its place for this request; null: none. Without TLS an app may set one as well.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override X509Certificate2? ClientCertificate { get => Tls.ClientCertificate; set => Tls.ClientCertificate = value; }

    /// <summary>The client's certificate, by the same feature.</summary>
    /// <param name="cancellationToken">For an app's own feature. The server's has nothing to wait for.</param>
    /// <returns>The certificate; null: none.</returns>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override Task<X509Certificate2?> GetClientCertificateAsync(CancellationToken cancellationToken = default) =>
        Tls.GetClientCertificateAsync(cancellationToken);

    // (A close that the app asks for is .NET's own to say, until the server has streams.)

    /// <summary>Asks for the connection to close behind this answer, by .NET's own way: a Connection header in the answer, which the library leaves out as yet.</summary>
    /// <exception cref="ObjectDisposedException">The request is over.</exception>
    public override void RequestClose() => context.DotNets.Connection.RequestClose();
}
