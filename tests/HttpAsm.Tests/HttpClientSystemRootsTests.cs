using System.Net;
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Which roots the handler trusts on a machine as somebody set it up: those that .NET's handler trusts there, whatever SSL_CERT_FILE and SSL_CERT_DIR say. tests/interop/roots/run.sh lays a bundle and a folder with
/// roots of its own over the machine's and runs this class once for each setting of the variables; everywhere else it skips.
/// </summary>
/// <remarks>A run is a process of its own, for .NET's handler reads the variables once; ours reads them, and the files, with each handler's first https request.</remarks>
public sealed class HttpClientSystemRootsTests
{
    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>
    /// A server whose certificate one of the script's roots signed: .NET's handler, ours over the workers and ours over the blocking engine all answer alike, and as the script says. Where the root is not trusted the request
    /// fails as an https request that finds no trust does (<see cref="HttpRequestError.SecureConnectionError"/>), and so it does where the machine has no root at all.
    /// </summary>
    /// <param name="root">The root: in the system's bundle, beside it as a file of its own, in the file that SSL_CERT_FILE names, or in a folder for SSL_CERT_DIR.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("bundled")]
    [InlineData("beside")]
    [InlineData("named")]
    [InlineData("own")]
    public async Task AreThoseOfDotNetsHandler(string root)
    {
        Platform.RequireLinuxX64();
        string? folder = Environment.GetEnvironmentVariable("HTTPASM_ROOTS");
        Assert.SkipWhen(folder is null, "no roots: tests/interop/roots/run.sh runs this class");
        bool trusted = (Environment.GetEnvironmentVariable("HTTPASM_ROOTS_TRUSTED") ?? "").Split(' ').Contains(root);
        using X509Certificate2 certificate = X509CertificateLoader.LoadPkcs12FromFile(Path.Combine(folder!, root + ".pfx"), "roots");
        int port = OriginPorts.Free();
        WebApplicationBuilder builder = WebApplication.CreateBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.ListenLocalhost(port, listen => listen.UseHttps(certificate)));
        await using WebApplication origin = builder.Build();
        origin.MapGet("/", () => "ok");
        await origin.StartAsync(Ends);

        foreach ((string which, HttpMessageHandler handler) in new (string, HttpMessageHandler)[]
        {
            (".NET's handler", new SocketsHttpHandler()),
            ("ours", new HttpAsmHandler(new HttpAsmClientOptions { Workers = 1 })),
            ("ours, blocking", new HttpAsmHandler(new HttpAsmClientOptions { Engine = HttpAsmClientEngine.Blocking })),
        })
        {
            using var client = new HttpClient(handler);
            string said;
            try
            {
                said = await client.GetStringAsync($"https://localhost:{port}/", Ends);
            }
            catch (HttpRequestException refused)
            {
                Assert.True(refused.HttpRequestError == HttpRequestError.SecureConnectionError, $"{which}: {refused}");
                said = "not trusted";
            }

            Assert.True(said == (trusted ? "ok" : "not trusted"), $"{which}, a server under the root that is \"{root}\": {said}");
        }
    }
}
