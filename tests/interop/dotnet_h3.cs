// =============================================================================
// dotnet_h3.cs - .NET's own HTTP/3 as an interop peer (docs/DESIGN.md, M5's client, C4g): HttpClient over
// SocketsHttpHandler against httpasm-serve, and Kestrel against httpasm-upget. Both speak QUIC through System.Net.Quic, which is
// Microsoft's msquic: the implementation HttpAsm's .NET users meet at the other end more than any other.
// tests/interop/run.sh's peer "dotnet_h3" builds it once and runs it, each case one process.
//
// Modes:
//   client PORT CA GET|POST OCTETS FLIGHT TOTAL SECONDS
//       TOTAL requests to https://localhost:PORT over HTTP/3 alone (version 3.0, RequestVersionExact), FLIGHT of them at once,
//       the chain validated against CA's anchor alone: GET /bytes/OCTETS, whose answer must have that many octets, or POST
//       /sink with OCTETS octets, whose answer must be the count (httpasm-serve's targets). SECONDS for all of them: a
//       request still open then has failed. Prints "answered=A of=TOTAL version=3.0" - the versions seen - and the first
//       failures.
//   server PORT CERT KEY
//       Kestrel on 127.0.0.1:PORT, HTTP/3 alone, with CERT (the PEM chain, leaf first) and KEY: /size/N (N octets of
//       the pattern: octet i is (i x 31 + 7) mod 256, as h3serve.py's), /echo (the request's body, streamed back as it
//       comes), /sink (the body's length in decimal). Prints "ready PORT" once it listens, then serves until it is killed.
//   supported
//       Exit status 0 where .NET finds a msquic it can use (libmsquic.so.2: LD_LIBRARY_PATH, or the system's), else 3.
//
// The URLs name localhost: .NET 10.0.3 over msquic 2.6.5 completes no handshake with a server named by its IP address,
// whichever server it is (seen 2026-12-23 with aioquic's too). And it dials the first address a name has, alone: where
// localhost is ::1 before 127.0.0.1, the client's server must listen on ::1 (run.sh asks getent which it is). Kestrel stays on
// 127.0.0.1, where httpasm-upget dials.
//
// Usage: dotnet build tests/interop/dotnet_h3.cs -o DIR && dotnet DIR/dotnet_h3.dll client|server|supported ...
// Exit status: 0 when every request was answered as it should be; 1 when one was not; 2 for a usage error; 3 without msquic.
// =============================================================================
#:sdk Microsoft.NET.Sdk.Web
#:property PublishAot=false
#:property TargetFramework=net10.0
using System.Globalization;
using System.Net;
using System.Net.Quic;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Microsoft.AspNetCore.Server.Kestrel.Core;

return await DotnetPeer.RunAsync(args);

/// <summary>The program's modes; every outcome a line for tests/interop/run.sh to check.</summary>
internal static class DotnetPeer
{
    /// <summary>Runs the mode the arguments name.</summary>
    /// <param name="args">The program's arguments (the file's header).</param>
    /// <returns>The exit status.</returns>
    internal static async Task<int> RunAsync(string[] args)
    {
        if (args is ["supported"])
        {
            return Supported() ? 0 : 3;
        }

        if (!Supported())
        {
            Console.WriteLine("error=.NET finds no msquic it can use (libmsquic.so.2)");
            return 3;
        }

        switch (args)
        {
            case ["client", var port, var ca, "GET" or "POST", var octets, var flight, var total, var seconds]:
                return await ClientAsync(Number(port), ca, args[3] == "POST", Number(octets), Number(flight), Number(total), Number(seconds));
            case ["server", var port, var cert, var key]:
                await ServerAsync(Number(port), cert, key);
                return 0;
            default:
                Console.Error.WriteLine("usage: dotnet_h3 client PORT CA GET|POST OCTETS FLIGHT TOTAL SECONDS | server PORT CERT KEY | supported");
                return 2;
        }
    }

    /// <summary>Whether .NET has QUIC here.</summary>
    /// <returns>True when it does.</returns>
    private static bool Supported() => OperatingSystem.IsLinux() && QuicConnection.IsSupported;

    /// <summary>A decimal argument.</summary>
    /// <param name="text">It.</param>
    /// <returns>Its value.</returns>
    /// <exception cref="FormatException">It is none.</exception>
    private static int Number(string text) => int.Parse(text, CultureInfo.InvariantCulture);

    /// <summary>The first octets of the pattern every peer's bodies have: octet i is (i x 31 + 7) mod 256.</summary>
    /// <param name="length">How many.</param>
    /// <returns>They.</returns>
    private static byte[] Pattern(int length)
    {
        byte[] octets = new byte[length];
        for (int i = 0; i < length; i++)
        {
            octets[i] = (byte)((i * 31) + 7);
        }

        return octets;
    }

    /// <summary>The client's mode.</summary>
    /// <param name="port">httpasm-serve's port, or a relay's to it.</param>
    /// <param name="ca">The anchor's PEM file.</param>
    /// <param name="post">Uploads, else downloads.</param>
    /// <param name="octets">Each body's.</param>
    /// <param name="flight">Requests at once.</param>
    /// <param name="total">Requests in all.</param>
    /// <param name="seconds">For all of them.</param>
    /// <returns>The exit status.</returns>
    private static async Task<int> ClientAsync(int port, string ca, bool post, int octets, int flight, int total, int seconds)
    {
        using X509Certificate2 anchor = X509CertificateLoader.LoadCertificateFromFile(ca);
        using var client = new HttpClient(new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions
            {
                CertificateChainPolicy = new X509ChainPolicy
                {
                    TrustMode = X509ChainTrustMode.CustomRootTrust,
                    CustomTrustStore = { anchor },
                    RevocationMode = X509RevocationMode.NoCheck,
                },
            },
        })
        {
            DefaultRequestVersion = HttpVersion.Version30,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Timeout = Timeout.InfiniteTimeSpan,
        };
        using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(seconds));
        string url = $"https://localhost:{port}{(post ? "/sink" : $"/bytes/{octets}")}";
        byte[] body = post ? Pattern(octets) : [];
        string count = octets.ToString(CultureInfo.InvariantCulture);
        int next = 0, answered = 0, told = 0;
        var versions = new System.Collections.Concurrent.ConcurrentDictionary<Version, bool>();
        await Task.WhenAll(Enumerable.Range(0, flight).Select(_ => Task.Run(async () =>
        {
            while (Interlocked.Increment(ref next) <= total)
            {
                try
                {
                    using HttpResponseMessage answer = post
                        ? await client.PostAsync(url, new ByteArrayContent(body), limit.Token)
                        : await client.GetAsync(url, limit.Token);
                    byte[] came = await answer.Content.ReadAsByteArrayAsync(limit.Token);
                    versions.TryAdd(answer.Version, true);
                    if (answer.StatusCode == HttpStatusCode.OK && (post ? Encoding.ASCII.GetString(came) == count : came.Length == octets))
                    {
                        Interlocked.Increment(ref answered);
                    }
                    else if (Interlocked.Increment(ref told) <= 3)
                    {
                        Console.WriteLine($"wrong={(int)answer.StatusCode} length={came.Length}");
                    }
                }
                catch (Exception e)
                {
                    if (Interlocked.Increment(ref told) <= 3)
                    {
                        Console.WriteLine($"failed={(limit.IsCancellationRequested ? "still open at the end" : e.GetBaseException().Message.ReplaceLineEndings(" "))}");
                    }
                }
            }
        })));
        Console.WriteLine($"answered={answered} of={total} version={string.Join(",", versions.Keys.Order())}");
        return answered == total ? 0 : 1;
    }

    /// <summary>The server's mode; returns when the process is told to end.</summary>
    /// <param name="port">Its UDP port on 127.0.0.1.</param>
    /// <param name="cert">Its chain's PEM file.</param>
    /// <param name="key">Its key's.</param>
    /// <returns>The server's end.</returns>
    private static async Task ServerAsync(int port, string cert, string key)
    {
        // (its own folder for a root: ASP.NET Core watches all of it for a changed configuration, and the default is the working
        // directory - this repository, in run.sh's cases)
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelHttpsConfiguration().UseQuic();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.Limits.MaxRequestBodySize = null;
            kestrel.Listen(IPAddress.Loopback, port, listen =>
            {
                listen.Protocols = HttpProtocols.Http3;
                listen.UseHttps(X509Certificate2.CreateFromPemFile(cert, key));
            });
        });
        WebApplication app = builder.Build();
        app.MapGet("/size/{n:int}", async (int n, HttpResponse response) =>
        {
            response.ContentLength = n;
            await response.Body.WriteAsync(Pattern(n));
        });
        app.MapPost("/echo", async (HttpRequest request, HttpResponse response) =>
        {
            response.ContentLength = request.ContentLength;
            await request.Body.CopyToAsync(response.Body);
        });
        app.MapPost("/sink", async (HttpRequest request, HttpResponse response) =>
        {
            long came = 0;
            byte[] room = new byte[65_536];
            for (int n; (n = await request.Body.ReadAsync(room)) > 0; came += n)
            {
            }

            await response.WriteAsync(came.ToString(CultureInfo.InvariantCulture));
        });
        await app.StartAsync();
        Console.WriteLine($"ready {port}");
        await app.WaitForShutdownAsync();
    }
}
