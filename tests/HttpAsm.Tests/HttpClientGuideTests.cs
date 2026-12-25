using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.RegularExpressions;
using Grpc.Net.Client;
using HttpAsm.Net.Http;
using Microsoft.Extensions.DependencyInjection;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The examples of the guide's pages on the <c>HttpClient</c> handler: each one stands here too, between two marks that name its page and its number there, so that a page cannot show a program that does not compile.
/// Those that need no server of a stranger's run as well, and do what the page says of them.
/// </summary>
/// <remarks>
/// Whoever changes an example changes both, and <see cref="ThePagesShowWhatCompilesHere"/> says where they differ. The pages and this file are copied beside the tests, for a run may have nothing else of the repository.
/// </remarks>
public sealed partial class HttpClientGuideTests
{
    /// <summary>The pages, under docs/guide.</summary>
    private static readonly string[] s_pages = ["httpclient.md", "httpclient-moving.md", "httpclient-credentials.md", "httpclient-proxies.md"];

    /// <summary>Where the pages and this file lie beside the tests.</summary>
    private static string Folder => Path.Combine(AppContext.BaseDirectory, "docs", "guide");

    /// <summary>An example's marks: "// [page number]" before it and "// [/]" behind it, each on a line of its own.</summary>
    /// <returns>The expression; its groups are the name and the lines.</returns>
    [GeneratedRegex(@"^ *// \[(?<name>[a-z-]+\.md [0-9]+)\]\n(?<lines>.*?)^ *// \[/\]\n", RegexOptions.Multiline | RegexOptions.Singleline)]
    private static partial Regex Marked();

    /// <summary>A page's C# blocks.</summary>
    /// <returns>The expression; its group is the lines.</returns>
    [GeneratedRegex(@"^```csharp\n(?<lines>.*?)^```\n", RegexOptions.Multiline | RegexOptions.Singleline)]
    private static partial Regex Block();

    /// <summary>Files as the examples write and read them, in memory: a test leaves none behind, and two at once do not meet.</summary>
    private static class File
    {
        /// <summary>The files' texts by their names, this thread's alone: an example runs on one.</summary>
        [ThreadStatic]
        private static Dictionary<string, string>? s_texts;

        /// <summary>Keeps a text.</summary>
        /// <param name="path">Its name.</param>
        /// <param name="text">It.</param>
        public static void WriteAllText(string path, string text) => (s_texts ??= [])[path] = text;

        /// <summary>A text that was kept.</summary>
        /// <param name="path">Its name.</param>
        /// <returns>It.</returns>
        /// <exception cref="KeyNotFoundException">None has that name.</exception>
        public static string ReadAllText(string path) => (s_texts ??= [])[path];
    }

    /// <summary>What the example of the factory calls "builder": an application's.</summary>
    /// <param name="Services">Its services.</param>
    private sealed record Application(ServiceCollection Services);

    /// <summary>Every C# block of the pages stands in this file, word for word and in its place, and nothing stands here that no page shows.</summary>
    [Fact]
    public void ThePagesShowWhatCompilesHere()
    {
        string source = Text("HttpClientGuideTests.cs");
        var compiled = Marked().Matches(source).ToDictionary(m => m.Groups["name"].Value, m => Undented(m.Groups["lines"].Value));
        var shown = new Dictionary<string, string>();
        foreach (string page in s_pages)
        {
            int number = 0;
            foreach (Match block in Block().Matches(Text(page)))
            {
                shown.Add($"{page} {++number}", Undented(block.Groups["lines"].Value));
            }
        }

        Assert.Equal(shown.Keys.Order(StringComparer.Ordinal), compiled.Keys.Order(StringComparer.Ordinal));
        Assert.All(shown, example => Assert.Equal(example.Value, compiled[example.Key]));
    }

    /// <summary>A page, or this file, as it lies beside the tests.</summary>
    /// <param name="name">Its name.</param>
    /// <returns>Its text, each line ended by one LF: a checkout may have them otherwise.</returns>
    /// <exception cref="FileNotFoundException">The project no longer copies it.</exception>
    private static string Text(string name) => System.IO.File.ReadAllText(Path.Combine(Folder, name)).ReplaceLineEndings("\n");

    /// <summary>Lines without the blanks that all of them begin with: an example stands deeper here than on its page.</summary>
    /// <param name="lines">The lines, one at least that is not empty.</param>
    /// <returns>The lines, without the last one's end.</returns>
    private static string Undented(string lines)
    {
        string[] all = lines.TrimEnd('\n').Split('\n');
        int most = all.Where(l => l.Length > 0).Min(l => l.Length - l.TrimStart(' ').Length);
        return string.Join('\n', all.Select(l => l.Length == 0 ? l : l[most..]));
    }

    /// <summary>A redirect that the program judges itself: nobody follows it, and its Location reads as the page reads it.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task LeavesARedirectToTheProgram()
    {
        Platform.RequireLinuxX64();
        using var origin = new RawUpstream((socket, _) =>
        {
            while (RawUpstream.TryReadHead(socket, out string _head, out List<byte> _rest))
            {
                socket.Send("HTTP/1.1 302 Found\r\nLocation: ../next?q=1\r\nContent-Length: 0\r\n\r\n"u8.ToArray());
            }
        });
        Assert.Equal($"http://127.0.0.1:{origin.Port}/next?q=1", (await Judge(new Uri($"http://127.0.0.1:{origin.Port}/a/b"))).AbsoluteUri);
    }

    /// <summary>The indexer reads a session's cookie, and the loop that logs a user out takes one site's cookies and no other's.</summary>
    [Fact]
    public void KeepsAndDropsCookies()
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies();
        cookies.SetCookie("https://shop.example/", "sid=1; Path=/");
        cookies.SetCookie("https://other.example/", "sid=2; Path=/");
        Assert.Equal("1", cookies["https://shop.example/", "sid"]);
        LogOutOf(cookies);
        Assert.Null(cookies["https://shop.example/", "sid"]);
        Assert.Equal("2", cookies["https://other.example/", "sid"]);
    }

    /// <summary>A session saved and loaded again is the same session: each cookie for the same servers, until the same time.</summary>
    [Fact]
    public void CarriesASessionAcrossRuns()
    {
        Platform.RequireLinuxX64();
        var cookies = new HttpAsmCookies();
        cookies.SetCookie("https://shop.example/a", "sid=1; Secure; HttpOnly");
        cookies.SetCookie("https://shop.example/", "seen=yes; Max-Age=3600; Domain=shop.example; Path=/");
        HttpAsmCookies kept = SaveAndLoad(cookies);
        Assert.Equal(cookies.Select(JsonOf), kept.Select(JsonOf));
        Assert.Equal("sid=1; seen=yes", kept.GetCookieHeader("https://shop.example/a"));
        Assert.Equal("seen=yes", kept.GetCookieHeader("https://www.shop.example/a"));

        static string JsonOf(HttpAsmCookie cookie) => JsonSerializer.Serialize(cookie);
    }

    /// <summary>The handlers of the other examples can be built, and hold what the page sets.</summary>
    [Fact]
    public void BuildsEachHandler()
    {
        Platform.RequireLinuxX64();
        using HttpAsmHandler moved = Assert.IsType<HttpAsmHandler>(Moved());
        Assert.Equal((0, 8, DecompressionMethods.None), (moved.Options.MaxRedirects, moved.Options.MaxConnectionsPerOrigin, moved.Options.Decompression));
        AskingForCredentials("secret");
        ThroughAProxy();
        ForGrpc();
        OverHttp3();
        var application = new Application(new ServiceCollection());
        Register(application);
        using ServiceProvider provider = application.Services.BuildServiceProvider();
        using HttpClient client = provider.GetRequiredService<IHttpClientFactory>().CreateClient("api");
        Assert.Equal("https://api.example.com/", client.BaseAddress!.AbsoluteUri);
    }

    // What follows is what the pages show: each example a method, whose parameters are what the page says before it.
#pragma warning disable IDE0059 // (a page shows what a value is, and leaves out what a program does with it)

    /// <summary>The first example of all. It asks a stranger's server, so it compiles and no more.</summary>
    /// <returns>The request.</returns>
    internal static async Task Ask()
    {
        // [httpclient.md 1]
        using var client = new HttpClient(new HttpAsmHandler());
        string page = await client.GetStringAsync("https://example.com/");
        // [/]
    }

    /// <summary>A client of the factory's.</summary>
    /// <param name="builder">The application's builder.</param>
    private static void Register(Application builder)
    {
        // [httpclient.md 2]
        builder.Services.AddHttpClient("api", c => c.BaseAddress = new Uri("https://api.example.com/"))
            .UseHttpAsm(o => o.ConnectionLifetime = TimeSpan.FromMinutes(5));
        // [/]
    }

    /// <summary>A redirect judged by the program.</summary>
    /// <param name="uri">Where it asks first.</param>
    /// <returns>Where the answer leads.</returns>
    private static async Task<Uri> Judge(Uri uri)
    {
        // [httpclient.md 3]
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { MaxRedirects = 0 }));
        using HttpResponseMessage response = await client.GetAsync(uri);
        if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
        {
            uri = new Uri(uri, location);       // may this program go there?
        }
        // [/]
        return uri;
    }

    /// <summary>What a store of the program's own is good for.</summary>
    internal static void UseAStore()
    {
        // [httpclient.md 4]
        var cookies = new HttpAsmCookies();
        using var client = new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Cookies = cookies }));

        string? session = cookies["https://shop.example/", "sid"];                       // what a request there would send
        cookies.Add(new HttpAsmCookie("lang", "en", "shop.example") { Secure = true });  // one of your own
        // [/]
    }

    /// <summary>A user logged out of one site.</summary>
    /// <param name="cookies">The store.</param>
    private static void LogOutOf(HttpAsmCookies cookies)
    {
        // [httpclient.md 5]
        foreach (HttpAsmCookie cookie in cookies.GetCookies("https://shop.example/"))
        {
            cookies.Remove(cookie);
        }
        // [/]
    }

    /// <summary>A session across runs.</summary>
    /// <param name="cookies">The store at the end of one.</param>
    /// <returns>The store at the start of the next.</returns>
    private static HttpAsmCookies SaveAndLoad(HttpAsmCookies cookies)
    {
        // [httpclient.md 6]
        File.WriteAllText("cookies.json", JsonSerializer.Serialize(cookies));                                         // at the end of one run
        HttpAsmCookies kept = [.. JsonSerializer.Deserialize<HttpAsmCookie[]>(File.ReadAllText("cookies.json"))!];    // at the start of the next
        // [/]
        return kept;
    }

    /// <summary>A client that asks in HTTP/3 where the server has it.</summary>
    private static void OverHttp3()
    {
        // [httpclient.md 8]
        using var client = new HttpClient(new HttpAsmHandler())
        {
            DefaultRequestVersion = HttpVersion.Version30,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
        };
        // [/]
    }

    /// <summary>A root of the program's own. It reads a file that the test does not have, so it compiles and no more.</summary>
    internal static void TrustARoot()
    {
        // [httpclient.md 9]
        var options = new HttpAsmClientOptions
        {
            Tls = new HttpAsmTlsOptions { TrustedRoots = [X509CertificateLoader.LoadCertificateFromFile("internal-root.cer")] },
        };
        using var client = new HttpClient(new HttpAsmHandler(options));
        // [/]
    }

    /// <summary>The settings of .NET's handler, copied, and that handler itself where HttpAsm does not run.</summary>
    /// <returns>The handler.</returns>
    private static HttpMessageHandler Moved()
    {
        // [httpclient-moving.md 1]
        HttpMessageHandler handler = HttpAsmHandler.IsSupported
            ? new HttpAsmHandler(new SocketsHttpHandlerOptions { AllowAutoRedirect = false, MaxConnectionsPerServer = 8 })
            : new SocketsHttpHandler { AllowAutoRedirect = false, MaxConnectionsPerServer = 8 };
        // [/]
        return handler;
    }

    /// <summary>Credentials for two servers.</summary>
    /// <param name="password">One's password.</param>
    private static void AskingForCredentials(string password)
    {
        // [httpclient-credentials.md 1]
        var options = new HttpAsmClientOptions
        {
            Credentials = new CredentialCache
            {
                { new Uri("https://reports.example.com/"), "Digest", new NetworkCredential("ada", password) },
                { new Uri("https://intranet.example.com/"), "Negotiate", CredentialCache.DefaultNetworkCredentials },
            },
            PreAuthenticate = true,
        };
        using var client = new HttpClient(new HttpAsmHandler(options));
        // [/]
    }

    /// <summary>A gRPC channel over the handler, which dials with the first call.</summary>
    private static void ForGrpc()
    {
        // [httpclient.md 7]
        using var channel = GrpcChannel.ForAddress("https://api.example.com",
            new GrpcChannelOptions { HttpHandler = new HttpAsmHandler(), DisposeHttpClient = true });
        // [/]
    }

    /// <summary>A SOCKS proxy that wants a name.</summary>
    private static void ThroughAProxy()
    {
        // [httpclient-proxies.md 1]
        var options = new HttpAsmClientOptions
        {
            Proxy = new WebProxy("socks5://proxy.example.com:1080") { Credentials = new NetworkCredential("user", "password") },
        };
        using var client = new HttpClient(new HttpAsmHandler(options));
        // [/]
    }
}
