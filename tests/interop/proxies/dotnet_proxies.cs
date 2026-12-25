// =============================================================================
// dotnet_proxies.cs - (M5's client, C5) HttpAsmHandler, and .NET's own SocketsHttpHandler beside it, through one proxy that somebody else
// wrote: the answers' octets against the files they came from, contents given back, many requests at once, refusals by their names.
// run.sh, beside this file, starts the proxies and the servers behind them, and runs this once for each.
//
// Usage: dotnet_proxies PROXY USER:PASSWORD|- HOST H1 H2 TLS ECHO NONE CA ROOT [session|refused STATUS|refused socks]
//   PROXY    the proxy's URI: http://127.0.0.1:3128, socks5://127.0.0.1:1080 ...; after it who asks, - for nobody
//   HOST     how the servers are named to the proxy
//   H1 H2 TLS  nginx's ports: HTTP/1.1 and HTTP/2 in the clear, and either over TLS; ECHO: httpasm-serve's (/echo gives a content back); NONE: nothing listens there
//   CA       the anchor of the servers' chains, PEM
//   ROOT     the folder nginx serves
//   session  the proxy asks in NTLM or Negotiate, whose messages all go over one connection
//   refused  every request must fail as a tunnel that the proxy refuses, with this status or as SOCKS does
// One line for each case and handler: "PASS|FAIL handler case - what". Exit status 0 when none of HttpAsm's failed: .NET's handler is there for comparison.
// HTTPASM_MANAGED_NTLM in the environment: both handlers' NTLM is .NET's own. CASES: only the cases whose name has this in it.
// =============================================================================
#:property PublishAot=false
#:property TargetFramework=net10.0
#:property InvariantGlobalization=true
#:project ../../../src/HttpAsm.Net.Http/HttpAsm.Net.Http.csproj
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.Net.Http;

return await Proxies.RunAsync(args);

/// <summary>The program's cases.</summary>
internal static class Proxies
{
    /// <summary>How many of HttpAsm's cases failed.</summary>
    private static int s_failed;

    /// <summary>What a case's name must have in it to be run: for a look at one of them. Null: every case is.</summary>
    private static readonly string? s_cases = Environment.GetEnvironmentVariable("CASES");

    /// <summary>A client over one of the two handlers, its proxy and its anchor set.</summary>
    /// <param name="ours">HttpAsmHandler, or .NET's.</param>
    /// <param name="proxy">The proxy.</param>
    /// <param name="root">The anchor.</param>
    /// <param name="workers">Our workers.</param>
    /// <returns>The client.</returns>
    private static HttpClient Client(bool ours, IWebProxy proxy, X509Certificate2 root, int workers)
    {
        if (ours)
        {
            return new HttpClient(new HttpAsmHandler(new HttpAsmClientOptions { Proxy = proxy, Workers = workers, Tls = new HttpAsmTlsOptions { TrustedRoots = [root] } })) { Timeout = TimeSpan.FromSeconds(30) };
        }

        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
        policy.CustomTrustStore.Add(root);
        return new HttpClient(new SocketsHttpHandler { Proxy = proxy, UseProxy = true, SslOptions = { CertificateChainPolicy = policy } }) { Timeout = TimeSpan.FromSeconds(30) };
    }

    /// <summary>Runs one case and says what became of it.</summary>
    /// <param name="handler">Whose handler.</param>
    /// <param name="name">The case.</param>
    /// <param name="run">It: a text for the line, or an exception for a failure.</param>
    /// <returns>When it is done.</returns>
    private static async Task CaseAsync(string handler, string name, Func<Task<string>> run)
    {
        if (s_cases is not null && !name.Contains(s_cases, StringComparison.Ordinal))
        {
            return;
        }

        long begun = Stopwatch.GetTimestamp();
        string said;
        bool passed;
        try
        {
            (said, passed) = (await run(), true);
        }
        catch (Exception e)
        {
            (said, passed) = ($"{e.GetType().Name}: {e.Message}{(e.InnerException is { } inner ? $" <- {inner.GetType().Name}: {inner.Message}" : "")}", false);
        }

        s_failed += passed || handler == ".NET" ? 0 : 1;
        Console.WriteLine($"{(passed ? "PASS" : "FAIL")} {handler} {name} - {said} ({Stopwatch.GetElapsedTime(begun).TotalMilliseconds:0} ms)");
    }

    /// <summary>One request.</summary>
    /// <param name="client">The client.</param>
    /// <param name="method">Its method.</param>
    /// <param name="url">Its URL.</param>
    /// <param name="version">Its version, exactly.</param>
    /// <param name="content">Its content.</param>
    /// <returns>The answer's version, status and content.</returns>
    /// <exception cref="HttpRequestException">It failed, or its status is not 200.</exception>
    private static async Task<(Version Version, byte[] Content)> SendAsync(HttpClient client, HttpMethod method, string url, Version version, HttpContent? content = null)
    {
        using var request = new HttpRequestMessage(method, url) { Version = version, VersionPolicy = HttpVersionPolicy.RequestVersionExact, Content = content };
        using HttpResponseMessage response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        return (response.Version, await response.Content.ReadAsByteArrayAsync());
    }

    /// <summary>Asks for files of several sizes and compares every octet; HEAD too.</summary>
    /// <param name="client">The client.</param>
    /// <param name="at">The server's address.</param>
    /// <param name="version">The version.</param>
    /// <param name="root">The files' folder.</param>
    /// <returns>What was read.</returns>
    /// <exception cref="InvalidDataException">An answer is not its file, or of another version.</exception>
    private static async Task<string> FilesAsync(HttpClient client, string at, Version version, string root)
    {
        long total = 0;
        foreach (string name in new[] { "s0", "s1", "s16384", "s16385", "s1048576" })
        {
            byte[] file = await File.ReadAllBytesAsync(Path.Combine(root, name));
            (Version answered, byte[] content) = await SendAsync(client, HttpMethod.Get, $"{at}/{name}", version);
            if (answered != version || !content.AsSpan().SequenceEqual(file))
            {
                throw new InvalidDataException($"{name}: {content.Length} octets over {answered} are not the file");
            }

            total += content.Length;
        }

        (_, byte[] none) = await SendAsync(client, HttpMethod.Head, $"{at}/s16384", version);
        return none.Length == 0 ? $"five files, {total} octets, and a HEAD" : throw new InvalidDataException("a HEAD had a content");
    }

    /// <summary>Many requests at once, each answer compared.</summary>
    /// <param name="client">The client.</param>
    /// <param name="at">The server's address.</param>
    /// <param name="version">The version.</param>
    /// <param name="root">The files' folder.</param>
    /// <returns>What was read.</returns>
    /// <exception cref="InvalidDataException">An answer is not its file.</exception>
    private static async Task<string> ManyAsync(HttpClient client, string at, Version version, string root)
    {
        byte[] small = await File.ReadAllBytesAsync(Path.Combine(root, "s1")), large = await File.ReadAllBytesAsync(Path.Combine(root, "s16385"));
        await Task.WhenAll(Enumerable.Range(0, 32).Select(async lane =>
        {
            for (int i = 0; i < 20; i++)
            {
                bool one = (lane + i) % 2 == 0;
                (_, byte[] content) = await SendAsync(client, HttpMethod.Get, $"{at}/{(one ? "s1" : "s16385")}", version);
                if (!content.AsSpan().SequenceEqual(one ? small : large))
                {
                    throw new InvalidDataException($"lane {lane}, request {i}: {content.Length} octets are not its file");
                }
            }
        }));
        return "640 requests, 32 at once";
    }

    /// <summary>Contents of a known and of an unknown length, given back by the server.</summary>
    /// <param name="client">The client.</param>
    /// <param name="at">The server's address.</param>
    /// <param name="version">The version.</param>
    /// <returns>What was sent.</returns>
    /// <exception cref="InvalidDataException">What came back is not what went.</exception>
    private static async Task<string> EchoAsync(HttpClient client, string at, Version version)
    {
        foreach (int length in new[] { 0, 1, 70_000, 3_000_000 })
        {
            byte[] octets = RandomNumberGenerator.GetBytes(length);
            foreach (HttpContent content in new HttpContent[] { new ByteArrayContent(octets), new StreamContent(new MemoryStream(octets)), new Untold(octets) })
            {
                (_, byte[] back) = await SendAsync(client, HttpMethod.Post, $"{at}/echo", version, content);
                if (!back.AsSpan().SequenceEqual(octets))
                {
                    throw new InvalidDataException($"{content.GetType().Name} of {length}: {back.Length} octets came back, not those that went");
                }
            }
        }

        return "twelve contents of 0 to 3,000,000 octets";
    }

    /// <summary>A content with the first request of a handler: whoever stands before the server has said nothing yet, and may refuse it.</summary>
    /// <param name="ours">HttpAsmHandler, or .NET's.</param>
    /// <param name="proxy">The proxy.</param>
    /// <param name="root">The anchor.</param>
    /// <param name="url">The server's /echo.</param>
    /// <param name="length">The content's octets.</param>
    /// <param name="expect">Whether the content waits for a word (Expect: 100-continue).</param>
    /// <returns>What was sent.</returns>
    /// <exception cref="InvalidDataException">What came back is not what went.</exception>
    private static async Task<string> FirstAsync(bool ours, IWebProxy proxy, X509Certificate2 root, string url, int length, bool expect)
    {
        using HttpClient client = Client(ours, proxy, root, workers: 1);
        client.Timeout = TimeSpan.FromSeconds(10);
        byte[] octets = RandomNumberGenerator.GetBytes(length);
        using var request = new HttpRequestMessage(HttpMethod.Post, url) { Content = new ByteArrayContent(octets), Headers = { ExpectContinue = expect } };
        using HttpResponseMessage response = await client.SendAsync(request);
        response.EnsureSuccessStatusCode();
        byte[] back = await response.Content.ReadAsByteArrayAsync();
        return back.AsSpan().SequenceEqual(octets) ? $"{length:N0} octets" : throw new InvalidDataException($"{back.Length} octets came back, not those that went");
    }

    /// <summary>A content that does not say how long it is.</summary>
    /// <param name="octets">It.</param>
    private sealed class Untold(byte[] octets) : HttpContent
    {
        /// <summary>Writes it in two pieces.</summary>
        /// <param name="stream">Where to.</param>
        /// <param name="context">Unused.</param>
        /// <returns>When written.</returns>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(octets.AsMemory(0, octets.Length / 3));
            await stream.WriteAsync(octets.AsMemory(octets.Length / 3));
        }

        /// <summary>It does not say.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>A request that must fail in one way.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">The URL.</param>
    /// <param name="error">Its error.</param>
    /// <param name="status">Its status, or null.</param>
    /// <returns>The exception's text.</returns>
    /// <exception cref="InvalidDataException">It was answered, or failed otherwise.</exception>
    private static async Task<string> FailsAsync(HttpClient client, string url, HttpRequestError error, int? status)
    {
        try
        {
            using HttpResponseMessage response = await client.GetAsync(url);
            throw new InvalidDataException($"answered: {(int)response.StatusCode}");
        }
        catch (HttpRequestException e) when (e.HttpRequestError == error && (int?)e.StatusCode == status)
        {
            return e.Message;
        }
    }

    /// <summary>A request to a server that is not there, whose proxy says so: with a 5xx of its own choice, as the answer of a request that it reads, and as the refusal of a tunnel.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">The URL.</param>
    /// <returns>What it said.</returns>
    /// <exception cref="InvalidDataException">It said something else.</exception>
    /// <exception cref="HttpRequestException">The request failed otherwise.</exception>
    private static async Task<string> NobodyAsync(HttpClient client, string url)
    {
        bool tunnel = url.StartsWith("https:", StringComparison.Ordinal);
        try
        {
            using HttpResponseMessage response = await client.GetAsync(url);
            return !tunnel && (int)response.StatusCode >= 500 ? $"{(int)response.StatusCode}, the proxy's own" : throw new InvalidDataException($"answered: {(int)response.StatusCode}");
        }
        catch (HttpRequestException e) when (tunnel && e.HttpRequestError == HttpRequestError.ProxyTunnelError && (int?)e.StatusCode >= 500)
        {
            return $"{(int)e.StatusCode!}: {e.Message}";
        }
    }

    /// <summary>Runs the program.</summary>
    /// <param name="args">Its arguments (the file's header).</param>
    /// <returns>The exit status.</returns>
    internal static async Task<int> RunAsync(string[] args)
    {
        if (Environment.GetEnvironmentVariable("HTTPASM_MANAGED_NTLM") is { Length: > 0 })
        {
            AppContext.SetSwitch("System.Net.Security.UseManagedNtlm", true);           // (.NET looks once, at its first conversation)
        }

        var uri = new Uri(args[0]);
        string host = args[2], root = args[9];
        string h1 = $"http://{host}:{args[3]}", h2 = $"http://{host}:{args[4]}", tls = $"https://{host}:{args[5]}", echo = $"http://{host}:{args[6]}", none = $"http://{host}:{args[7]}";
        using X509Certificate2 anchor = X509CertificateLoader.LoadCertificateFromFile(args[8]);
        string[] user = args[1].Split(':', 2);
        var proxy = new WebProxy(uri) { Credentials = args[1] == "-" ? null : new NetworkCredential(user[0], user[1]) };
        bool socks = uri.Scheme.StartsWith("socks", StringComparison.Ordinal);
        foreach (bool ours in new[] { false, true })
        {
            string handler = ours ? "HttpAsm" : ".NET";
            using HttpClient client = Client(ours, proxy, anchor, workers: 2);
            if (args.Length > 11)
            {
                int? status = args[11] == "socks" ? null : int.Parse(args[11]);
                await CaseAsync(handler, $"refused, an https server", () => FailsAsync(client, $"{tls}/s1", HttpRequestError.ProxyTunnelError, status));
                if (socks)
                {
                    await CaseAsync(handler, "refused, an http server", () => FailsAsync(client, $"{h1}/s1", HttpRequestError.ProxyTunnelError, status));
                }

                continue;
            }

            if (args[1] != "-" && !socks)
            {
                // The first request of all brings a content, and the proxy refuses it before it has read that. Squid reads 65,535 octets of such a content and no more, though it says that it keeps the connection, and never
                // answers the next request there (squid 6.13): neither handler gets a larger one through, but where it waits for the proxy's word (Expect: 100-continue) and the next request may take another connection.
                await CaseAsync(handler, "a content before the proxy ever asked", () => FirstAsync(ours, proxy, anchor, $"{echo}/echo", 60_000, expect: false));
                if (args.Length == 10)
                {
                    await CaseAsync(handler, "a large content that waits for the proxy's word", () => FirstAsync(ours, proxy, anchor, $"{echo}/echo", 3_000_000, expect: true));
                }
            }

            await CaseAsync(handler, "HTTP/1.1 in the clear, files", () => FilesAsync(client, h1, HttpVersion.Version11, root));
            await CaseAsync(handler, "HTTP/1.1 in the clear, many", () => ManyAsync(client, h1, HttpVersion.Version11, root));
            await CaseAsync(handler, "HTTP/1.1 in the clear, contents", () => EchoAsync(client, echo, HttpVersion.Version11));
            await CaseAsync(handler, "HTTP/1.1 over TLS, files", () => FilesAsync(client, tls, HttpVersion.Version11, root));
            await CaseAsync(handler, "HTTP/1.1 over TLS, many", () => ManyAsync(client, tls, HttpVersion.Version11, root));
            await CaseAsync(handler, "HTTP/2 over TLS, files", () => FilesAsync(client, tls, HttpVersion.Version20, root));
            await CaseAsync(handler, "HTTP/2 over TLS, many", () => ManyAsync(client, tls, HttpVersion.Version20, root));
            if (ours || socks)
            {
                await CaseAsync(handler, "HTTP/2 in the clear, files", () => FilesAsync(client, h2, HttpVersion.Version20, root));
                await CaseAsync(handler, "HTTP/2 in the clear, many", () => ManyAsync(client, h2, HttpVersion.Version20, root));
                await CaseAsync(handler, "HTTP/2 in the clear, contents", () => EchoAsync(client, echo, HttpVersion.Version20));
            }

            if (socks)
            {
                await CaseAsync(handler, "nobody there, in the clear", () => FailsAsync(client, $"{none}/s1", HttpRequestError.ProxyTunnelError, null));
            }
            else
            {
                await CaseAsync(handler, "nobody there, a tunnel", () => NobodyAsync(client, $"{none.Replace("http:", "https:", StringComparison.Ordinal)}/s1"));
                await CaseAsync(handler, "nobody there, read by the proxy", () => NobodyAsync(client, $"{none}/s1"));
            }
        }

        return s_failed == 0 ? 0 : 1;
    }
}
