using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using HttpAsm.Net.Http;

namespace HttpAsm.Tests;

/// <summary>Whose handler runs a case of <see cref="SideBySide"/>.</summary>
public enum SideBySideHandler
{
    /// <summary>.NET's own, <see cref="SocketsHttpHandler"/>: what the other two are held to.</summary>
    DotNet,

    /// <summary><see cref="HttpAsmHandler"/> over the workers, its default engine.</summary>
    Workers,

    /// <summary><see cref="HttpAsmHandler"/> over the blocking client.</summary>
    Blocking,
}

/// <summary>What became of a case: what the server was sent, and what the program got.</summary>
/// <param name="Requests">Each request the server read, in the order they came, for a test that asks more than the texts tell: on which connection, how often.</param>
/// <param name="Server">The same as a text two handlers can be compared by: each request's line, its fields by name, its content. The server's port, which is another one each time, reads PORT.</param>
/// <param name="Program">What the program's side returned, or the exception it ended with (<see cref="SideBySide.Describe(Exception)"/>).</param>
internal sealed record SideBySideRun(IReadOnlyList<UpstreamRequest> Requests, string Server, string Program)
{
    /// <summary>Both texts, one after the other: what <see cref="SideBySide.AgreeAsync(Func{Func{UpstreamRequest, UpstreamReply}}, Func{HttpClient, Uri, Task{string}}, Action{SocketsHttpHandler}?, Action{HttpAsmClientOptions}?)"/> compares.</summary>
    /// <returns>The text.</returns>
    public override string ToString() => $"THE SERVER READ\n{Server}\nTHE PROGRAM GOT\n{Program}\n";
}

/// <summary>
/// (M5's client, C5) One case, run by .NET's handler and by ours, each against a server of its own that follows the same script: what lies above the connection behaves as .NET's does
/// wherever nobody decided otherwise, and a test that runs both says so better than one that repeats what somebody believes of .NET's.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="AgreeAsync(Func{Func{UpstreamRequest, UpstreamReply}}, Func{HttpClient, Uri, Task{string}}, Action{SocketsHttpHandler}?, Action{HttpAsmClientOptions}?)"/> is for a case where all three must do the same. Where ours
/// departs from .NET's on purpose, a test runs each handler (<see cref="RunAsync"/>) and holds each to its own text: so the departure is written down, and .NET's side of it is checked too.
/// </para>
/// <para>
/// Footgun: the server's script is made anew for each handler, but whatever else a case shares between its runs - a content that can be read once, a counter outside the script - is used
/// three times.
/// </para>
/// </remarks>
internal static class SideBySide
{
    /// <summary>The three handlers, .NET's first.</summary>
    internal static readonly SideBySideHandler[] Every = [SideBySideHandler.DotNet, SideBySideHandler.Workers, SideBySideHandler.Blocking];

    /// <summary>A client over one of the handlers.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="settings">The settings, on .NET's handler; ours gets the same ones (<see cref="Like"/>). Null: the defaults of .NET's.</param>
    /// <param name="ours">What only ours has, or what a test wants otherwise there; run after the settings were taken over, and never for .NET's.</param>
    /// <param name="root">The root that signed the server's certificate, for a case over https: ours trusts it, .NET's takes any certificate (these tests are not about trust). Null: in the clear.</param>
    /// <returns>The client, for the caller to dispose, and its handler with it. It gives up after 30 s, so that a hang is a failure with a name.</returns>
    internal static HttpClient Client(SideBySideHandler which, Action<SocketsHttpHandler>? settings = null, Action<HttpAsmClientOptions>? ours = null, X509Certificate2? root = null) =>
        new(Handler(which, settings, ours, root)) { Timeout = TimeSpan.FromSeconds(30) };

    /// <summary>One of the handlers, for a test that disposes it by itself, or sends without <see cref="HttpClient"/>, which gives a handler a token of its own (<see cref="HttpMessageInvoker"/> hands on the caller's, as gRPC's client does).</summary>
    /// <param name="which">Whose.</param>
    /// <param name="settings">As <see cref="Client"/>'s.</param>
    /// <param name="ours">As <see cref="Client"/>'s.</param>
    /// <param name="root">As <see cref="Client"/>'s.</param>
    /// <returns>The handler, for the caller to dispose.</returns>
    internal static HttpMessageHandler Handler(SideBySideHandler which, Action<SocketsHttpHandler>? settings = null, Action<HttpAsmClientOptions>? ours = null, X509Certificate2? root = null)
    {
        var dotnet = new SocketsHttpHandler();
        settings?.Invoke(dotnet);
        HttpMessageHandler handler = dotnet;
        if (which == SideBySideHandler.DotNet)
        {
            if (root is not null)
            {
                dotnet.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
            }
        }
        else
        {
            HttpAsmClientOptions options = Like(dotnet);
            options.Engine = which == SideBySideHandler.Workers ? HttpAsmClientEngine.Workers : HttpAsmClientEngine.Blocking;
            options.Workers = 1;
            if (root is not null)
            {
                options.Tls = new HttpAsmTlsOptions { TrustedRoots = [root] };
            }

            ours?.Invoke(options);
            handler = new HttpAsmHandler(options);
            dotnet.Dispose();                                               // (it only held the settings: nothing was sent with it)
        }

        return handler;
    }

    /// <summary>Our options with the settings a .NET handler has: every property of <see cref="SocketsHttpHandlerOptions"/>, whose names and types are .NET's, copied from it.</summary>
    /// <param name="dotnet">The handler whose settings are read.</param>
    /// <returns>The options. Only the cookies are not taken over: ours are kept in a store of another type, so each handler begins with an empty one.</returns>
    internal static HttpAsmClientOptions Like(SocketsHttpHandler dotnet)
    {
        var options = new SocketsHttpHandlerOptions();
        foreach (PropertyInfo ours in typeof(SocketsHttpHandlerOptions).GetProperties(BindingFlags.Public | BindingFlags.Instance))
        {
            // (HttpClientSettingsTests holds each name and type to .NET's; the one type that differs is CookieContainer's)
            if (typeof(SocketsHttpHandler).GetProperty(ours.Name) is { } theirs && theirs.PropertyType == ours.PropertyType)
            {
                ours.SetValue(options, theirs.GetValue(dotnet));
            }
        }

        return options;
    }

    /// <summary>Runs a case with one handler, against an HTTP/1.1 server of its own.</summary>
    /// <param name="which">Whose handler.</param>
    /// <param name="server">Makes the server's script: what it answers each request with. Called once a run, so that what a script remembers begins anew.</param>
    /// <param name="program">What the program does with the client and the server's address; its text is compared. An exception it ends with becomes a text too.</param>
    /// <param name="settings">The settings, on .NET's handler; null for its defaults.</param>
    /// <param name="ours">What only ours has.</param>
    /// <returns>What the server read and the program got.</returns>
    internal static async Task<SideBySideRun> RunAsync(SideBySideHandler which, Func<Func<UpstreamRequest, UpstreamReply>> server, Func<HttpClient, Uri, Task<string>> program,
        Action<SocketsHttpHandler>? settings = null, Action<HttpAsmClientOptions>? ours = null)
    {
        using var upstream = new ScriptedUpstream(server());
        string got;
        using (HttpClient client = Client(which, settings, ours))
        {
            try
            {
                got = await program(client, new Uri($"http://127.0.0.1:{upstream.Port}/"));
            }
            catch (Exception e) when (e is not Xunit.Sdk.IAssertionException)       // (an assertion inside a program is the test's own failure)
            {
                got = Describe(e);
            }
        }

        UpstreamRequest[] requests = [.. upstream.Requests];
        // As a port alone: the whole number, and no JSON member's value. ({"id":338938 met a server on port 33893 once in 1,500 random scenarios, and one handler's text of the three read "id":PORT8.)
        var port = new Regex($"(?<!\"):{upstream.Port.ToString(CultureInfo.InvariantCulture)}(?![0-9])", RegexOptions.CultureInvariant);
        string Portless(string text) => port.Replace(text, ":PORT");
        return new SideBySideRun(requests, Portless(string.Join("\n", requests.Select(Describe))), Portless(got));
    }

    /// <summary>Runs a case with all three handlers, and holds ours to what .NET's did: the same requests with the same fields and content, the same text for the program.</summary>
    /// <param name="server">Makes the server's script, once for each handler.</param>
    /// <param name="program">What the program does.</param>
    /// <param name="settings">The settings, on .NET's handler; null for its defaults.</param>
    /// <param name="ours">What only ours has.</param>
    /// <returns>.NET's run, for a test that checks besides that the case did what it is there for.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">One of ours did something else; the message shows both.</exception>
    internal static async Task<SideBySideRun> AgreeAsync(Func<Func<UpstreamRequest, UpstreamReply>> server, Func<HttpClient, Uri, Task<string>> program,
        Action<SocketsHttpHandler>? settings = null, Action<HttpAsmClientOptions>? ours = null)
    {
        SideBySideRun expected = await RunAsync(SideBySideHandler.DotNet, server, program, settings, ours);
        foreach (SideBySideHandler which in new[] { SideBySideHandler.Workers, SideBySideHandler.Blocking })
        {
            SideBySideRun run = await RunAsync(which, server, program, settings, ours);
            Assert.True(expected.ToString() == run.ToString(), $"{which} did not do as .NET's handler.\n--- .NET's\n{expected}--- {which}\n{run}");
        }

        return expected;
    }

    /// <summary><see cref="AgreeAsync(Func{Func{UpstreamRequest, UpstreamReply}}, Func{HttpClient, Uri, Task{string}}, Action{SocketsHttpHandler}?, Action{HttpAsmClientOptions}?)"/> for a server that
    /// remembers nothing: one script for all three runs.</summary>
    /// <param name="server">The script.</param>
    /// <param name="program">What the program does.</param>
    /// <param name="settings">The settings, on .NET's handler; null for its defaults.</param>
    /// <param name="ours">What only ours has.</param>
    /// <returns>.NET's run.</returns>
    /// <exception cref="Xunit.Sdk.XunitException">One of ours did something else.</exception>
    internal static Task<SideBySideRun> AgreeAsync(Func<UpstreamRequest, UpstreamReply> server, Func<HttpClient, Uri, Task<string>> program,
        Action<SocketsHttpHandler>? settings = null, Action<HttpAsmClientOptions>? ours = null) => AgreeAsync(() => server, program, settings, ours);

    /// <summary>A program that sends one request, reads its answer whole and describes it (<see cref="DescribeAsync"/>).</summary>
    /// <param name="make">Makes the request from the server's address: called for each run, since a request is sent once.</param>
    /// <returns>The program.</returns>
    internal static Func<HttpClient, Uri, Task<string>> Send(Func<Uri, HttpRequestMessage> make) => async (client, origin) =>
    {
        using HttpRequestMessage request = make(origin);
        using HttpResponseMessage response = await client.SendAsync(request, TestContext.Current.CancellationToken);
        return await DescribeAsync(response);
    };

    /// <summary>A program that sends one GET.</summary>
    /// <param name="path">The path and query, beginning with "/".</param>
    /// <returns>The program.</returns>
    internal static Func<HttpClient, Uri, Task<string>> Get(string path) => Send(origin => new HttpRequestMessage(HttpMethod.Get, new Uri(origin, path)));

    /// <summary>All that a program sees of an answer, as a text: its version and status, the request that <see cref="HttpResponseMessage.RequestMessage"/> says it answers - after a redirect not the one that was
    /// sent -, its fields, its content's fields, its content.</summary>
    /// <param name="response">The answer; its content is read to the end, unless it is given.</param>
    /// <param name="read">The content, where the program has read it in a way of its own, or none of it: then the answer's is left alone.</param>
    /// <returns>The text; fields by name, so that the order they are kept in does not count.</returns>
    internal static async Task<string> DescribeAsync(HttpResponseMessage response, byte[]? read = null)
    {
        byte[] content = read ?? await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
        HttpRequestMessage? request = response.RequestMessage;
        return $"""
            HTTP/{response.Version} {(int)response.StatusCode} {response.ReasonPhrase} to {request?.Method} {request?.RequestUri} ({(request?.Content is null ? "no content" : "with content")})
            {Fields(response.Headers)}
            its content's fields:
            {Fields(response.Content.Headers)}
            its content: {Describe(content)}
            """;
    }

    /// <summary>An exception as a text: its type, and of an <see cref="HttpRequestException"/> what a program may decide by - its error and its status. Not its message: ours says what to do, in its own words.</summary>
    /// <param name="e">The exception.</param>
    /// <returns>The text.</returns>
    internal static string Describe(Exception e) => e is HttpRequestException failure
        ? $"{e.GetType().Name}: {failure.HttpRequestError}{(failure.StatusCode is { } status ? $", status {(int)status}" : "")}"
        : e.GetType().Name;

    /// <summary>A request as a text: its line, its fields by name, its content.</summary>
    /// <param name="request">The request as the server read it.</param>
    /// <returns>The text.</returns>
    private static string Describe(UpstreamRequest request)
    {
        string[] lines = request.Head.Split("\r\n");
        // (stable: two fields of one name keep their order, which means something)
        IEnumerable<string> fields = lines.Skip(1).Select(line => line.Split(':', 2)).OrderBy(field => field[0], StringComparer.OrdinalIgnoreCase)
            .Select(field => $"  {field[0].ToLowerInvariant()}: {field[^1].Trim()}");
        return $"{lines[0]}\n{string.Join("\n", fields)}\n  content: {Describe(request.Body)}";
    }

    /// <summary>Fields as a text, one a line, by name.</summary>
    /// <param name="headers">The collection.</param>
    /// <returns>The text; each value on its own line, in its order.</returns>
    internal static string Fields(System.Net.Http.Headers.HttpHeaders headers) =>
        string.Join("\n", headers.NonValidated.OrderBy(field => field.Key, StringComparer.OrdinalIgnoreCase).SelectMany(field => field.Value.Select(value => $"  {field.Key}: {value}")));

    /// <summary>Octets as a text: as they are where they are few and printable, else their number and their hash.</summary>
    /// <param name="content">The octets.</param>
    /// <returns>The text.</returns>
    private static string Describe(byte[] content) => content.Length == 0
        ? "none"
        : content.Length <= 200 && content.All(octet => octet is >= 0x20 and < 0x7F)
            ? $"\"{Encoding.ASCII.GetString(content)}\""
            : $"{content.Length} octets, SHA-256 {Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(content))}";
}

/// <summary>
/// (M5's client, C5) <see cref="SideBySide"/> itself: that it sees what the server read and what the program got, that it holds ours to .NET's, and that it says so when they differ - a tool that
/// never disagrees would pass every test it is used in.
/// </summary>
public sealed class HttpClientSideBySideTests
{
    /// <summary>Requests that need nothing above the connection: the three handlers send the same octets' worth of fields and content, and give the program the same answers.</summary>
    /// <param name="method">The method.</param>
    /// <param name="content">The request's content; null for none.</param>
    /// <param name="answer">The answer's octets.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("GET", null, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-One: 1\r\nX-Two: a\r\nX-Two: b\r\nContent-Type: text/plain\r\n\r\nok")]
    [InlineData("HEAD", null, "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n")]
    [InlineData("POST", "a=1&b=2", "HTTP/1.1 201 Created\r\nLocation: /new\r\nContent-Length: 0\r\n\r\n")]
    [InlineData("PUT", "", "HTTP/1.1 204 No Content\r\n\r\n")]
    [InlineData("DELETE", null, "HTTP/1.1 404 Nothing here\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n")]
    [InlineData("GET", null, "HTTP/1.1 200 \r\nContent-Length: 2\r\n\r\nok")]
    [InlineData("GET", null, "HTTP/1.1 200\r\nContent-Length: 2\r\n\r\nok")]
    [InlineData("GET", null, "HTTP/1.0 599 \r\nContent-Length: 0\r\n\r\n")]
    public async Task ThreeHandlersAgree(string method, string? content, string answer)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(_ => UpstreamReply.Raw(answer), SideBySide.Send(origin =>
        {
            var request = new HttpRequestMessage(new HttpMethod(method), new Uri(origin, "/a?b=c")) { Content = content is null ? null : new StringContent(content) };
            request.Headers.Add("X-Mine", ["one", "two"]);
            return request;
        }));

        UpstreamRequest request = Assert.Single(run.Requests);
        Assert.Equal(method, request.Method);
        Assert.StartsWith($"{method} /a?b=c HTTP/1.1\n", run.Server, StringComparison.Ordinal);
        Assert.Contains("  x-mine: one", run.Server, StringComparison.Ordinal);
        Assert.Contains("  host: 127.0.0.1:PORT", run.Server, StringComparison.Ordinal);
        Assert.StartsWith(answer[..12], run.Program, StringComparison.Ordinal);
    }

    /// <summary>
    /// What nobody is to send any more, and servers do: a length, a coding or a trailer over two lines (RFC 9112 5.2), a chunk's size with blanks behind it or zeros before it. The three handlers read the same of each. They agree on where it
    /// ended, too: its connection carries the next request.
    /// </summary>
    /// <param name="fields">The answer's fields behind the one that says over which connection it came, and its content.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Content-Length:\r\n 2\r\n\r\nok")]
    [InlineData("Content-Length: 2\r\n\t\r\nX-One: 1\r\n\r\nok")]
    [InlineData("Transfer-Encoding:\r\n\tchunked\r\n\r\n2\r\nok\r\n0\r\n\r\n")]
    [InlineData("Transfer-Encoding: chunked\r\n\r\n2  \r\nok\r\n0 \r\n\r\n")]
    [InlineData("Transfer-Encoding: chunked\r\n\r\n00000002\r\nok\r\n000\r\n\r\n")]
    [InlineData("Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Last: a\r\n  b\r\nX-Other:\r\n\tc\r\n\r\n")]
    public async Task ReadWhatServersFoldAndPadAlike(string fields)
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(request => UpstreamReply.Raw($"HTTP/1.1 200 OK\r\nX-Over: {request.Connection}\r\n{fields}"), async (client, origin) =>
        {
            var got = new StringBuilder();
            for (int i = 0; i < 2; i++)
            {
                using HttpResponseMessage response = await client.GetAsync(new Uri(origin, $"/{i}"), TestContext.Current.CancellationToken);
                got.Append(await SideBySide.DescribeAsync(response)).Append("\nits trailers:\n").Append(SideBySide.Fields(response.TrailingHeaders)).Append('\n');
            }

            return got.ToString();
        });
        Assert.Equal([1, 1], run.Requests.Select(request => request.Connection));
        Assert.Contains("its content: \"ok\"", run.Program, StringComparison.Ordinal);
        Assert.Equal(fields.Contains("X-Last", StringComparison.Ordinal), run.Program.Contains("  X-Last: a", StringComparison.Ordinal));
    }

    /// <summary>
    /// A server that says how long it keeps an idle connection (Keep-Alive: timeout=N) is believed by all three, less a second: which connection the next request comes over goes by that. What it said last holds behind an answer that says
    /// nothing of it. A second or none at all ends the connection behind that answer, and so does max=0.
    /// </summary>
    /// <param name="said">The field of each answer, one request after the other: "-" is none. One more request comes behind those.</param>
    /// <param name="idles">How long the program waits before that one, ms.</param>
    /// <param name="connections">Over which connection each request came.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("timeout=60, max=100", 0, "1 1")]
    [InlineData("timeout=60", 1_500, "1 1")]
    [InlineData("timeout=2", 1_500, "1 2")]
    [InlineData("timeout=3|-", 2_500, "1 1 2")]
    [InlineData("timeout=1", 0, "1 2")]
    [InlineData("timeout=0", 0, "1 2")]
    [InlineData("timeout=60, max=0", 0, "1 2")]
    public async Task BelieveAServersKeepAliveAlike(string said, int idles, string connections)
    {
        Platform.RequireLinuxX64();
        string[] words = said.Split('|');
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            string became = "";
            for (int attempt = 0; attempt < 3; attempt++)
            {
                SideBySideRun run = await SideBySide.RunAsync(which, () => request =>
                {
                    int number = int.Parse(request.Target.AsSpan(1), CultureInfo.InvariantCulture);
                    return UpstreamReply.Ok("ok", number == words.Length || words[number] == "-" ? "" : $"Keep-Alive: {words[number]}");
                }, async (client, origin) =>
                {
                    double most = 0;
                    long answered = Stopwatch.GetTimestamp();
                    for (int i = 0; i <= words.Length; i++)
                    {
                        if (i == words.Length)
                        {
                            await Task.Delay(idles, TestContext.Current.CancellationToken);
                        }
                        else
                        {
                            most = Math.Max(most, Stopwatch.GetElapsedTime(answered).TotalMilliseconds);
                        }

                        Assert.Equal("ok", await client.GetStringAsync(new Uri(origin, $"/{i}"), TestContext.Current.CancellationToken));
                        answered = Stopwatch.GetTimestamp();
                    }

                    return most < 1_000 ? "in time" : "late";
                });
                became = $"{string.Join(' ', run.Requests.Select(request => request.Connection))}, {run.Program}";
                if (run.Program != "late")
                {
                    break;                                                  // (else the machine stood still for a second between two requests that were to follow each other: once more)
                }
            }

            Assert.Equal((which, $"{connections}, in time"), (which, became));
        }
    }

    /// <summary>The server's port reads PORT wherever something names the server, and a number in a content that is the same, or begins as it does, stays what it is.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HidesThePortAlone()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.RunAsync(SideBySideHandler.DotNet, () => request =>
        {
            string host = request.Header("Host")!, port = host[(host.IndexOf(':', StringComparison.Ordinal) + 1)..];
            return UpstreamReply.Ok($"{{\"id\":{port}8,\"n\":{port},\"at\":\"http://{host}/a\",\"far\":\"http://{host}0/\"}}");
        }, (client, origin) => client.GetStringAsync(new Uri(origin, "/?at=:" + origin.Port), TestContext.Current.CancellationToken));
        string port = Assert.Single(run.Requests).Header("Host")!["127.0.0.1:".Length..];
        Assert.Equal($"{{\"id\":{port}8,\"n\":{port},\"at\":\"http://127.0.0.1:PORT/a\",\"far\":\"http://127.0.0.1:{port}0/\"}}", run.Program);
        Assert.StartsWith("GET /?at=:PORT HTTP/1.1\n", run.Server, StringComparison.Ordinal);
    }

    /// <summary>A program's exception is its text, and the same for the three; a server that remembers begins anew for each; and settings made on .NET's handler reach ours.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesExceptionsStateAndSettings()
    {
        Platform.RequireLinuxX64();
        SideBySideRun run = await SideBySide.AgreeAsync(
            () =>
            {
                int count = 0;
                return _ => ++count == 1 ? UpstreamReply.Ok("first") : UpstreamReply.Ok("a second one");
            },
            async (client, origin) =>
            {
                string first = await client.GetStringAsync(origin, TestContext.Current.CancellationToken);
                string second = await client.GetStringAsync(origin, TestContext.Current.CancellationToken);
                Assert.Equal(("first", "a second one"), (first, second));
                return await client.GetStringAsync(origin, new CancellationToken(canceled: true));
            });
        Assert.Equal("TaskCanceledException", run.Program);
        Assert.Equal(2, run.Requests.Count);

        var credentials = new CredentialCache();
        HttpAsmClientOptions options = SideBySide.Like(new SocketsHttpHandler { AllowAutoRedirect = false, Credentials = credentials, ConnectTimeout = TimeSpan.FromSeconds(7), UseCookies = false });
        Assert.Equal((0, TimeSpan.FromSeconds(7), true), (options.MaxRedirects, options.ConnectTimeout, options.Cookies is null));
        Assert.Same(credentials, options.Credentials);
    }

    /// <summary>A difference is told, on either side: in what a program got, and in what a server read.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TellsADifference()
    {
        Platform.RequireLinuxX64();
        int run = 0;
        var program = await Assert.ThrowsAnyAsync<Xunit.Sdk.XunitException>(() => SideBySide.AgreeAsync(_ => UpstreamReply.Ok("ok"),
            async (client, origin) => $"{await client.GetStringAsync(origin, TestContext.Current.CancellationToken)} {++run}"));
        Assert.Contains("Workers did not do as .NET's handler", program.Message, StringComparison.Ordinal);

        run = 0;
        var server = await Assert.ThrowsAnyAsync<Xunit.Sdk.XunitException>(() => SideBySide.AgreeAsync(_ => UpstreamReply.Ok("ok"),
            (client, origin) => SideBySide.Get($"/{(++run == 3 ? "other" : "same")}")(client, origin)));
        Assert.Contains("Blocking did not do as .NET's handler", server.Message, StringComparison.Ordinal);
    }
}
