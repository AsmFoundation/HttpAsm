using System.Globalization;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Server.Kestrel.Core;

namespace HttpAsm.Benchmarks.AspNetCore;

/// <summary>
/// Kestrel over HTTP/3 alone, the C# side of benchmarks/h3.sh's pair "kestrel": it answers what the assembly side,
/// httpasm-serve, answers, so that a difference between the two is the servers'. Its QUIC and the TLS in it are msquic's,
/// for .NET has none of its own; HTTP/3, QPACK and the rest are Kestrel's C#.
/// </summary>
/// <remarks>
/// Not HttpAsm's ASP.NET Core server, which speaks HTTP/1.1 and HTTP/2 so far: this measures the library's own server
/// beside what .NET brings, no application on either side but a handler that writes octets.
/// </remarks>
internal static class Http3Server
{
    /// <summary>What the answers are made of: httpasm-serve's 'x', as many as the largest scenario asks for (1 MiB). An
    /// answer is written from here at once, so nothing is allocated for it and no copy of the app's is measured.</summary>
    private static readonly byte[] s_octets = Filled(1024 * 1024);

    /// <summary>
    /// Serves until SIGTERM: GET /bytes/N gets N octets with their length named, anything else 404.
    /// </summary>
    /// <param name="port">The UDP port, on 127.0.0.1.</param>
    /// <param name="certificate">The certificate's PEM file; of a chain the first one is served, as the pair's load
    /// verifies nothing.</param>
    /// <param name="key">Its key's PEM file.</param>
    /// <returns>0 once it was stopped.</returns>
    /// <exception cref="System.Security.Cryptography.CryptographicException">The certificate or the key does not read,
    /// or they do not belong together.</exception>
    /// <exception cref="InvalidOperationException">.NET finds no libmsquic.so.2 (LD_LIBRARY_PATH names a folder that has
    /// it), and Kestrel then refuses an endpoint of HTTP/3 alone.</exception>
    /// <exception cref="IOException">The port is taken.</exception>
    public static async Task<int> RunAsync(int port, string certificate, string key)
    {
        using X509Certificate2 served = X509Certificate2.CreateFromPemFile(certificate, key);
        // The slim builder of the other modes has neither TLS nor QUIC until it is told: the two calls bring what
        // CreateBuilder has by itself, and nothing that a request would pass through.
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration();
        builder.WebHost.UseQuic();
        builder.WebHost.ConfigureKestrel(o => o.Listen(IPAddress.Loopback, port, l =>
        {
            l.Protocols = HttpProtocols.Http3;
            l.UseHttps(served);
        }));
        WebApplication app = builder.Build();
        // One middleware and no routing, the thinnest app that ASP.NET Core runs: the other side has none at all.
        app.Run(static context =>
        {
            HttpResponse response = context.Response;
            ReadOnlySpan<char> path = context.Request.Path.Value;
            if (!path.StartsWith("/bytes/", StringComparison.Ordinal)
                || !int.TryParse(path["/bytes/".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out int length)
                || length > s_octets.Length)
            {
                response.StatusCode = StatusCodes.Status404NotFound;
                return Task.CompletedTask;
            }
            response.ContentLength = length;
            return response.Body.WriteAsync(s_octets, 0, length);
        });
        await app.RunAsync();
        return 0;
    }

    /// <summary>An array of 'x'.</summary>
    /// <param name="length">How many.</param>
    /// <returns>The array.</returns>
    private static byte[] Filled(int length)
    {
        var octets = new byte[length];
        octets.AsSpan().Fill((byte)'x');
        return octets;
    }
}
