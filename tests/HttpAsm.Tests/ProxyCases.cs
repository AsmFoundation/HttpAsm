using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) What the tests of the handler behind a proxy share: a client of either handler - .NET's, which ours is held to, or ours over the workers, the one engine that goes through proxies -, proxies and origins
/// that say what a test wants, and what they read as a text that is the same for both handlers.
/// </summary>
internal static class ProxyCases
{
    /// <summary>A client of one of the handlers whose every request asks this proxy.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="proxy">What stands between; null: nothing does.</param>
    /// <param name="root">The root that signed the origins' certificates: ours trusts it, .NET's takes any certificate then. Null: in the clear, or a test about trust, which uses <see cref="Trusting"/>.</param>
    /// <param name="settings">More settings, on .NET's handler; ours gets the same ones.</param>
    /// <param name="ours">What only ours has.</param>
    /// <returns>The client, for the caller to dispose.</returns>
    internal static HttpClient Client(SideBySideHandler which, IWebProxy? proxy, X509Certificate2? root = null, Action<SocketsHttpHandler>? settings = null, Action<HttpAsmClientOptions>? ours = null) =>
        SideBySide.Client(which, handler =>
        {
            (handler.Proxy, handler.UseProxy) = (proxy, proxy is not null);
            settings?.Invoke(handler);
        }, ours, root);

    /// <summary>A client that judges every certificate by one root, whichever handler it has: for the tests of whom a handler trusts, where .NET's must refuse what ours refuses.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="proxy">What stands between.</param>
    /// <param name="root">The one root.</param>
    /// <returns>The client.</returns>
    internal static HttpClient Trusting(SideBySideHandler which, IWebProxy proxy, X509Certificate2 root) => Client(which, proxy, root: null, handler =>
    {
        var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
        policy.CustomTrustStore.Add(root);
        handler.SslOptions.CertificateChainPolicy = policy;
    }, options => options.Tls = new HttpAsmTlsOptions { TrustedRoots = [root] });

    /// <summary>A scripted proxy as a program names it.</summary>
    /// <param name="proxy">It.</param>
    /// <param name="scheme">How it is spoken to.</param>
    /// <param name="credentials">Its credentials.</param>
    /// <param name="host">Its host: 127.0.0.1, where it listens, or a name for that.</param>
    /// <returns>The proxy, which bypasses nothing.</returns>
    internal static WebProxy At(ScriptedProxy proxy, string scheme = "http", ICredentials? credentials = null, string host = "127.0.0.1") => At(proxy.Port, scheme, credentials, host);

    /// <summary>A proxy at a port as a program names it.</summary>
    /// <param name="port">The port.</param>
    /// <param name="scheme">How it is spoken to.</param>
    /// <param name="credentials">Its credentials.</param>
    /// <param name="host">Its host.</param>
    /// <returns>The proxy, which bypasses nothing.</returns>
    internal static WebProxy At(int port, string scheme = "http", ICredentials? credentials = null, string host = "127.0.0.1") =>
        new(new Uri($"{scheme}://{host}:{port.ToString(CultureInfo.InvariantCulture)}")) { Credentials = credentials };

    /// <summary>Serves a connection of a proxy that reads the requests, or of an origin: each request read whole, and answered.</summary>
    /// <param name="answer">Says what to answer to a request's head and content; null: the connection ends without an answer.</param>
    /// <returns>The code for a connection.</returns>
    internal static Action<ProxyHop> Reading(Func<string, byte[], string?> answer) => hop =>
    {
        while (hop.ReadHead() is { } head)
        {
            byte[] content = TlsOrigin.ReadBody(hop.Stream, head);
            if (answer(head, content) is not { } said)
            {
                return;
            }

            hop.Send(said);
        }
    };

    /// <summary>The value that Basic gives the user name and the password that <see cref="Asks"/> takes.</summary>
    internal const string Basic = "Basic dGVzdHVzZXJuYW1lOnRlc3RwYXNzd29yZA==";

    /// <summary>What a proxy, or a server, lets in: whoever answers its challenge right.</summary>
    /// <param name="Answer">Judges a request: 200 and "in", or a refusal and "no".</param>
    /// <param name="Right">The credentials that it takes.</param>
    /// <param name="Violations">What a client did that none may, a sentence each: a test asserts it empty.</param>
    internal sealed record Guard(Func<UpstreamRequest, UpstreamReply> Answer, NetworkCredential Right, IEnumerable<string> Violations)
    {
        /// <summary>How many requests it takes to get in where the client knows nothing of it yet.</summary>
        internal int Steps { get; init; } = 2;
    }

    /// <summary>A guard that asks in one scheme.</summary>
    /// <param name="scheme">The scheme: "Basic", "Digest", "NTLM" or "Negotiate". For the last two a test's class sets .NET's own NTLM first (<see cref="HttpClientNegotiateTests.UseManagedNtlm"/>).</param>
    /// <param name="isProxy">Whether it is a proxy's.</param>
    /// <returns>It.</returns>
    internal static Guard Asks(string scheme, bool isProxy = true)
    {
        switch (scheme)
        {
            case "Basic":
                (string field, string refusal) = isProxy ? ("Proxy-Authorization", "407 Proxy Authentication Required\r\nProxy") : ("Authorization", "401 Unauthorized\r\nWWW");
                return new(r => r.Header(field) == Basic ? UpstreamReply.Ok("in") : UpstreamReply.Raw($"HTTP/1.1 {refusal}-Authenticate: Basic realm=\"guarded\"\r\nContent-Length: 2\r\n\r\nno"), new("testusername", "testpassword"), []);
            case "Digest":
                var digest = new DigestGuard { IsProxy = isProxy };
                return new(digest.Answer, new(digest.User, digest.Password), digest.Violations);
            default:
                var ntlm = new NtlmGuard(scheme) { IsProxy = isProxy };
                return new(ntlm.Answer, new(ntlm.User.Name, ntlm.User.Password, ntlm.User.Domain), ntlm.Violations) { Steps = 3 };
        }
    }

    /// <summary>
    /// A proxy that wants to know who asks, for the requests that it reads and for its tunnels alike.
    /// </summary>
    /// <param name="guard">Judges a request's credentials. A 407 of its goes to the client as it is, and ends the connection where it says so; anything else lets the request in. It sees the path as the target of a request that names a whole URI, for
    /// that is what a client's Digest covers there, whichever client it is; and a CONNECT's host and port.</param>
    /// <param name="tunnels">The port on 127.0.0.1 that every tunnel leads to; 0 where none is asked for.</param>
    /// <param name="server">Answers a request that the proxy reads and lets in, in the place of the server behind it, with what the guard says for the proxy added; null: the guard's own answer does.</param>
    /// <param name="certificate">The proxy's certificate; null: in the clear.</param>
    /// <returns>It.</returns>
    internal static ScriptedProxy Guarded(Func<UpstreamRequest, UpstreamReply> guard, int tunnels = 0, Func<UpstreamRequest, UpstreamReply>? server = null, X509Certificate2? certificate = null) => new(hop =>
    {
        for (int index = 1; hop.ReadHead() is { } head; index++)
        {
            UpstreamRequest request = Request(head, hop.Number, index, TlsOrigin.ReadBody(hop.Stream, head));
            if (request.Target.StartsWith("http://", StringComparison.Ordinal))
            {
                request = request with { Target = new Uri(request.Target).PathAndQuery };
            }

            UpstreamReply said = guard(request);
            string[] lines = Encoding.Latin1.GetString(said.Bytes!).Split("\r\n\r\n", 2)[0].Split("\r\n");
            bool refused = lines[0].StartsWith("HTTP/1.1 407", StringComparison.Ordinal);
            if (!refused && request.Method == "CONNECT")
            {
                // (a 2xx to CONNECT has no content and says nothing of any: what follows its head is the tunnel's)
                hop.Send(string.Join("\r\n", lines.Where(line => !line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase))) + "\r\n\r\n");
                hop.Relay(tunnels);
                return;
            }

            if (!refused && server is not null)
            {
                string itself = string.Concat(lines.Where(line => line.StartsWith("Proxy-", StringComparison.OrdinalIgnoreCase)).Select(line => line + "\r\n"));
                said = server(request);
                string text = Encoding.Latin1.GetString(said.Bytes!);
                int fields = text.IndexOf("\r\n", StringComparison.Ordinal) + 2;
                said = said with { Bytes = Encoding.Latin1.GetBytes(text[..fields] + itself + text[fields..]) };
            }

            hop.Send(said.Bytes!);
            if (said.Close)
            {
                return;
            }
        }
    }, certificate);

    /// <summary>A request as the scripts and the guards take it, from its head.</summary>
    /// <param name="head">The head.</param>
    /// <param name="connection">The connection it came by, 1 for the first.</param>
    /// <param name="index">Its place on that connection, 1 for the first.</param>
    /// <param name="content">Its content.</param>
    /// <returns>It.</returns>
    internal static UpstreamRequest Request(string head, int connection, int index, byte[] content)
    {
        string[] lines = head.Split("\r\n"), line = lines[0].Split(' ');
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string[] field in lines.Skip(1).Select(text => text.Split(':', 2)))
        {
            fields[field[0]] = field[^1].Trim();
        }

        return new UpstreamRequest(connection, index, line[0], line[1], fields, content, head);
    }

    /// <summary>An answer with one field more.</summary>
    /// <param name="reply">The answer, with a Content-Length.</param>
    /// <param name="field">The field's line, without its end.</param>
    /// <returns>It.</returns>
    internal static UpstreamReply With(UpstreamReply reply, string field) =>
        reply with { Bytes = Encoding.Latin1.GetBytes(Encoding.Latin1.GetString(reply.Bytes!).Replace("Content-Length:", $"{field}\r\nContent-Length:", StringComparison.Ordinal)) };

    /// <summary>An answer that says that its connection closes, and closes it.</summary>
    /// <param name="reply">The answer, with a Content-Length.</param>
    /// <returns>It.</returns>
    internal static UpstreamReply Closing(UpstreamReply reply) => With(reply, "Connection: close") with { Close = true };

    /// <summary>A 200 with a text.</summary>
    /// <param name="text">It, Latin-1.</param>
    /// <returns>The answer's octets as a text.</returns>
    internal static string Ok(string text) => $"HTTP/1.1 200 OK\r\nContent-Length: {text.Length.ToString(CultureInfo.InvariantCulture)}\r\n\r\n{text}";

    /// <summary>An https origin on 127.0.0.1 that says back what it was asked: "method target host content".</summary>
    /// <param name="pki">Whose certificate it shows.</param>
    /// <returns>It.</returns>
    internal static TlsOrigin Https(TlsTestPki pki) => new(pki.Server, connection =>
    {
        while (TlsOrigin.ReadHead(connection.Stream) is { } head)
        {
            string[] line = head.Split("\r\n")[0].Split(' ');
            byte[] content = TlsOrigin.ReadBody(connection.Stream, head);
            TlsOrigin.Answer(connection.Stream, Encoding.Latin1.GetBytes($"{line[0]} {line[1]} {Field(head, "Host")} {Encoding.Latin1.GetString(content)}"));
        }
    });

    /// <summary>An https origin on 127.0.0.1 that a script answers for, or a guard of the server's own.</summary>
    /// <param name="pki">Whose certificate it shows.</param>
    /// <param name="answer">The script.</param>
    /// <returns>It.</returns>
    internal static TlsOrigin Https(TlsTestPki pki, Func<UpstreamRequest, UpstreamReply> answer) => new(pki.Server, connection =>
    {
        for (int index = 1; TlsOrigin.ReadHead(connection.Stream) is { } head; index++)
        {
            UpstreamReply said = answer(Request(head, connection.Number, index, TlsOrigin.ReadBody(connection.Stream, head)));
            connection.Stream.Write(said.Bytes!);
            if (said.Close)
            {
                return;
            }
        }
    });

    /// <summary>A request's head as a text that two handlers can be compared by: its line, then its fields by name, on one line.</summary>
    /// <param name="head">The head.</param>
    /// <param name="port">A port that is another one each time, and reads PORT; 0 for none.</param>
    /// <returns>The text: "CONNECT origin.test:443 HTTP/1.1 | host: origin.test:443".</returns>
    internal static string Text(string head, int port = 0)
    {
        string[] lines = head.Split("\r\n");
        IEnumerable<string> fields = lines.Skip(1).Select(line => line.Split(':', 2)).OrderBy(field => field[0], StringComparer.OrdinalIgnoreCase)
            .Select(field => $"{field[0].ToLowerInvariant()}: {field[^1].Trim()}");
        string text = string.Join(" | ", fields.Prepend(lines[0]));
        return port == 0 ? text : text.Replace($":{port.ToString(CultureInfo.InvariantCulture)}", ":PORT", StringComparison.Ordinal);
    }

    /// <summary>A field's value in a head.</summary>
    /// <param name="head">The head.</param>
    /// <param name="name">The field's name.</param>
    /// <returns>Its value, or "" where there is none.</returns>
    internal static string Field(string head, string name) =>
        head.Split("\r\n").Skip(1).FirstOrDefault(line => line.StartsWith(name + ":", StringComparison.OrdinalIgnoreCase))?[(name.Length + 1)..].Trim() ?? "";

    /// <summary>What becomes of a request, as a text.</summary>
    /// <param name="sending">The request under way: what its answer said.</param>
    /// <returns>Its text, or what its exception says a program may decide by (<see cref="SideBySide.Describe(Exception)"/>).</returns>
    internal static async Task<string> OutcomeAsync(Task<string> sending)
    {
        try
        {
            return await sending;
        }
        catch (Exception e) when (e is not Xunit.Sdk.IAssertionException)
        {
            return SideBySide.Describe(e);
        }
    }

    /// <summary>What is inside an exception, as a program may look for it: each inner one's type, of those a program can name, with what it says a program may decide by.</summary>
    /// <param name="e">The exception.</param>
    /// <returns>"SocketException(ConnectionRefused)", or "" for nothing.</returns>
    internal static string Inside(Exception e)
    {
        var inside = new List<string>();
        for (Exception? inner = e.InnerException; inner is not null; inner = inner.InnerException)
        {
            Type type = inner.GetType();
            while (!type.IsPublic)
            {
                type = type.BaseType!;                                      // (.NET's SocksException, which is its own alone)
            }

            inside.Add(inner switch
            {
                System.Net.Sockets.SocketException socket => $"{type.Name}({socket.SocketErrorCode})",
                HttpIOException http => $"{type.Name}({http.HttpRequestError})",
                _ => type.Name,
            });
        }

        return string.Join(", ", inside);
    }

    /// <summary>Sends a request of a version and policy, and tells the answer's version, status and content.</summary>
    /// <param name="client">The client.</param>
    /// <param name="url">The URL.</param>
    /// <param name="version">The version.</param>
    /// <param name="policy">The policy.</param>
    /// <param name="content">The content; null for a GET.</param>
    /// <returns>"2.0 200 text", or the exception.</returns>
    internal static Task<string> AskAsync(HttpClient client, string url, string version = "1.1", HttpVersionPolicy policy = HttpVersionPolicy.RequestVersionOrLower, HttpContent? content = null)
    {
        return OutcomeAsync(Send());

        async Task<string> Send()
        {
            using var request = new HttpRequestMessage(content is null ? HttpMethod.Get : HttpMethod.Post, url) { Version = Version.Parse(version), VersionPolicy = policy, Content = content };
            using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
            return $"{response.Version} {(int)response.StatusCode} {await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)}";
        }
    }

    /// <summary>Waits until something is so, or fails after ten seconds.</summary>
    /// <param name="so">Whether it is.</param>
    /// <param name="what">What was waited for, for the failure.</param>
    /// <returns>When it is so.</returns>
    internal static async Task UntilAsync(Func<bool> so, string what)
    {
        long end = Environment.TickCount64 + 10_000;
        while (!so())
        {
            Assert.True(Environment.TickCount64 < end, $"never within ten seconds: {what}");
            await Task.Delay(5, TestContext.Current.CancellationToken);
        }
    }
}

/// <summary>
/// (M5's client, C5) A program's own <see cref="IWebProxy"/>: it says what a test tells it to, and keeps what it was asked.
/// </summary>
/// <param name="proxy">Says a place's proxy; null: none.</param>
/// <param name="bypassed">Says whether a place is reached directly; null: none is.</param>
internal sealed class AskedProxy(Func<Uri, Uri?> proxy, Func<Uri, bool>? bypassed = null) : IWebProxy, IDisposable
{
    /// <summary>Every question so far, "member(uri)", in order.</summary>
    internal ConcurrentQueue<string> Questions { get; } = new();

    /// <summary>Whether somebody disposed it.</summary>
    internal bool Disposed { get; private set; }

    /// <summary>Its credentials; each look at them is a question too.</summary>
    public ICredentials? Credentials
    {
        get
        {
            Questions.Enqueue("Credentials");
            return Own;
        }

        set => Own = value;
    }

    /// <summary>What <see cref="Credentials"/> says, for a test to set without a question.</summary>
    internal ICredentials? Own { get; set; }

    /// <summary>A place's proxy.</summary>
    /// <param name="destination">The place.</param>
    /// <returns>As the test says.</returns>
    public Uri? GetProxy(Uri destination)
    {
        Questions.Enqueue($"GetProxy({destination})");
        return proxy(destination);
    }

    /// <summary>Whether a place is reached directly.</summary>
    /// <param name="host">The place.</param>
    /// <returns>As the test says.</returns>
    public bool IsBypassed(Uri host)
    {
        Questions.Enqueue($"IsBypassed({host})");
        return bypassed?.Invoke(host) ?? false;
    }

    /// <summary>Notes it.</summary>
    public void Dispose() => Disposed = true;
}

/// <summary>(M5's client, C5) A program's own <see cref="ICredentials"/>: it says what a test tells it to, and keeps what it was asked.</summary>
/// <param name="says">The credential for a place and a scheme; null: none.</param>
internal sealed class AskedCredentials(Func<Uri, string, NetworkCredential?> says) : ICredentials
{
    /// <summary>Every question so far, "scheme uri", in order.</summary>
    internal ConcurrentQueue<string> Questions { get; } = new();

    /// <summary>A place's credential.</summary>
    /// <param name="uri">The place.</param>
    /// <param name="authType">The scheme.</param>
    /// <returns>As the test says.</returns>
    public NetworkCredential? GetCredential(Uri uri, string authType)
    {
        Questions.Enqueue($"{authType} {uri}");
        return says(uri, authType);
    }
}
