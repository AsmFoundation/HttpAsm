using System.Collections.Concurrent;
using System.Net;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;

namespace HttpAsm.Tests;

/// <summary>
/// What an ASP.NET Core app is told of a request that is not all plain ASCII: a path's escapes, a header's letters; and which of them no app is told of, for
/// they are no text.
/// </summary>
/// <remarks>
/// <para>Until 2026-12-28 a header's value was read as Latin-1, so that a name with an accent came out as two other letters for each such one; one escape that is
/// no UTF-8 had the whole path read so; and "%00" reached the app as a zero. The file that decodes paths had said since the server exists that a
/// test beside Kestrel would hold it to Kestrel's rules, and there was none.</para>
/// <para>Until 2026-12-30 a target with a character that no URI may hold got 400, though browsers send some of them (fetch("/search?tags=a|b")) and Kestrel answers.</para>
/// <para>What can run on Kestrel does, with the same expectations. Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreRequestsTests
{
    /// <summary>Kestrel, and every way this server runs an app (<see cref="AspNetCoreServerTests.Models"/>).</summary>
    public static TheoryData<string> Servers => new("kestrel", "inlined", "ring", "ringpool");

    /// <summary>Every way this server runs an app.</summary>
    public static TheoryData<string> Models => AspNetCoreServerTests.Models;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>Values that are text: letters of two, three and four octets, alone and amid ASCII, the first and the last of each length, one that is long.</summary>
    private static readonly string[] s_text =
    [
        "plain", "Zo\u00eb", "\u00e9", "\u6771\u4eac", "a \ud83d\ude00 b", "\u0080 \u07ff", "\u0800 \ud7ff \ue000 \uffff", "\ud800\udc00 \udbff\udfff", "\ufeffa", string.Concat(Enumerable.Repeat("caf\u00e9 ", 100)) + "x",
    ];

    /// <summary>Values that are none, as the Latin-1 letters of their octets: Latin-1 itself, a letter that is cut off, one whose second octet is none, half a
    /// pair of surrogates, letters written longer than they are, and beyond the last one.</summary>
    private static readonly string[] s_noText =
        ["\u00e9", "Zo\u00eb", "a\u00c3", "\u00c3(", "\u00f0\u009f\u0098", "\u00ed\u00a0\u0080", "\u00c0\u00af", "\u00e0\u0080\u00af", "\u00f4\u0090\u0080\u0080", "\u00c3\u00a9 \u00e9", "\u00ff", "\u0080"];

    /// <summary>
    /// An app reads a header's value as UTF-8: asked for by its name, out of all of them, and several under one name, over HTTP/1.1 and HTTP/2; and the
    /// next request of the same connection, which is all ASCII, as what it is.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task AValueBeyondAsciiIsUtf8(string server)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(server, context =>
        {
            if (context.Request.Path == "/all")
                _ = context.Request.Headers.Count;          // (from here on a dictionary of the framework's has them)
            return $"{context.Request.Headers["X-Name"]}|{string.Join(";", context.Request.Headers["X-Two"].ToArray())}|{context.Request.Headers.Cookie}|{context.Request.Headers.UserAgent}";
        });
        using var client = new RawConnection(host.Port);
        using var multiplexed = new H2Connection(host.PortOfHttp2);
        int stream = 1;
        foreach (string path in new[] { "/", "/all" })
            foreach (string text in s_text)
            {
                string sent = Octets(text);
                (string, string)[] fields = [("x-name", sent), ("x-two", "a"), ("x-two", sent), ("cookie", $"a=b; who={sent}"), ("user-agent", "test")];
                string expected = $"{text}|a;{text}|a=b; who={text}|test";
                Assert.Equal((200, expected), Ask(client, path, fields));
                Assert.Equal((200, "|||test"), Ask(client, path, [("user-agent", "test")]));
                Assert.Equal((200, expected), Ask(multiplexed, stream, path, fields));
                stream += 2;
            }
    }

    /// <summary>
    /// A request with a value that is no UTF-8, whether anybody would have asked for it or not, or with a zero in its path, is answered with 400 and reaches no app: on
    /// this server its connection goes on, and so do the other streams of it; Kestrel ends the connection.
    /// </summary>
    /// <param name="server">The server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task WhatIsNoTextReachesNoApp(string server)
    {
        Platform.RequireLinuxX64();
        var seen = new ConcurrentQueue<string>();
        await using Host host = await StartAsync(server, context =>
        {
            seen.Enqueue(context.Request.Path);
            return "seen";
        });
        (string Path, (string, string)[] Fields)[] requests =
        [
            .. s_noText.Select(value => ("/value", new[] { ("x-a", "a"), ("x-name", value), ("x-b", "b") })),
            ("/cut", [("x-a", "a\u00c3"), ("x-b", "\u00a9b")]),                 // (the two halves of one letter, in two values)
            .. new[] { "/%00", "/a%00b", "/a/%00", "/%C3%A9%00", "/%C3%00", "/a%00/../b", "/%00?a" }.Select(path => (path, Array.Empty<(string, string)>())),
        ];
        int answered = 0;
        foreach ((string path, (string, string)[] fields) in requests)
        {
            using var client = new RawConnection(host.Port);
            Assert.Equal((200, "seen"), Ask(client, "/before", []));
            Assert.Equal(400, Ask(client, path, fields).Status);
            using var multiplexed = new H2Connection(host.PortOfHttp2);
            Assert.Equal((200, "seen"), Ask(multiplexed, 1, "/before", []));
            answered += 2;
            if (server == "kestrel")
            {
                Assert.ThrowsAny<IOException>(() => Ask(multiplexed, 3, path, fields));
                continue;
            }
            Assert.Equal(400, Ask(multiplexed, 3, path, fields).Status);
            Assert.Equal((200, "seen"), Ask(multiplexed, 5, "/behind", []));
            Assert.Equal((200, "seen"), Ask(client, "/behind", []));
            answered += 2;
        }
        // (A zero in the query is the client's own business: nothing decodes it but the app.)
        using var last = new RawConnection(host.Port);
        Assert.Equal((200, "seen"), Ask(last, "/last?%00", []));
        Assert.Equal(answered + 1, seen.Count);
        Assert.All(seen, path => Assert.Contains(path, new[] { "/before", "/behind", "/last" }));
    }

    /// <summary>
    /// A refused request is over: where one request may be under way at a time, the next one has its place, and the server's end, which waits for every
    /// request, comes.
    /// </summary>
    /// <param name="model">The model.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task ARefusedRequestLeavesItsPlace(string model)
    {
        Platform.RequireLinuxX64();
        await using Host host = await StartAsync(model, context => context.Request.Path, mostRequests: 1);
        using var client = new RawConnection(host.Port);
        for (int i = 0; i < 5; i++)
        {
            // (Each twice in a row: a context remembers its last target, and a refused one must not be let in for that.)
            for (int twice = 0; twice < 2; twice++)
                Assert.Equal(400, Ask(client, "/%00", []).Status);
            for (int twice = 0; twice < 2; twice++)
                Assert.Equal(400, Ask(client, "/", [("x-name", "\u00e9")]).Status);
            Assert.Equal((200, "/ok"), Ask(client, "/ok", []));
        }
    }

    /// <summary>
    /// What browsers send though no URI may hold it, an app finds here as on Kestrel, on every model, over HTTP/1.1 and HTTP/2: the path, the query and what it holds by name, the target as it came, and the URLs that the
    /// framework makes of them. A '#' gets 400 on both: what stands behind one goes to no server.
    /// </summary>
    /// <param name="model">The model.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task WhatBrowsersSendReadsAsOnKestrel(string model)
    {
        Platform.RequireLinuxX64();
        static string Told(HttpContext context)
        {
            var request = context.Request;
            return string.Join('\n', request.Path.Value, request.QueryString.Value, context.Features.Get<IHttpRequestFeature>()!.RawTarget,
                string.Join('&', request.Query.Select(pair => $"{pair.Key}={pair.Value}")), request.GetDisplayUrl(), request.GetEncodedUrl());
        }
        string[] targets =
        [
            "/search?tags=a|b", "/list?filter={%22size%22:%22L%22}", "/calc?q=x^2", "/open?path=C:\\temp", "/sale?discount=100%", "/a|b/50%/c", "/quoted?q=\"a\"&r=<b>&s=`c`", "/%", "/%%", "/%%41", "/100%/..%2f/x",
            "/a%4/%zz/%41%", "/a\\..\\b", "/a\\../b", "/..\\a", "/{id}/../^", "/%7Ba|b%7D", "/caf%C3%A9|%C3%", "/|%C3%A9|", "/%5c|\\", "/a|b?", "/?|", "/a?b=%zz&c=%41|", "/a%2|%2F", "/<script>?<script>",
        ];
        await using Host kestrel = await StartAsync("kestrel", Told), ours = await StartAsync(model, Told);
        using RawConnection one = new(kestrel.Port), other = new(ours.Port);
        using H2Connection oneOfHttp2 = new(kestrel.PortOfHttp2), otherOfHttp2 = new(ours.PortOfHttp2);
        int stream = 1;
        foreach (string target in targets)
        {
            (int Status, string Text) expected = Ask(one, target, []), expectedOfHttp2 = Ask(oneOfHttp2, stream, target, []);
            Assert.Equal((target, 200, 200), (target, expected.Status, expectedOfHttp2.Status));
            // (The connections' ports differ, and with them the HTTP/2 client's authority, which the two URLs name.)
            Assert.Equal(expected, Ask(other, target, []));
            Assert.Equal((expectedOfHttp2.Status, expectedOfHttp2.Text), Ask(otherOfHttp2, stream, target, []));
            stream += 2;
        }
        Assert.Equal((400, 400), (Ask(one, "/a#b", []).Status, Ask(other, "/a#b", []).Status));
    }

    /// <summary>
    /// A path reads as on Kestrel, whatever escapes, dots and slashes it is made of, and what no URI may hold among them, and so do the query and the raw target beside it. A target that names the
    /// server as well ("http://localhost/...") reads as the same one without.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task APathReadsAsOnKestrel()
    {
        Platform.RequireLinuxX64();
        const char Between = '\u0001';          // (which no target of these holds, written or escaped)
        static string Told(HttpContext context) =>
            string.Join(Between, context.Request.PathBase.Value, context.Request.Path.Value, context.Request.QueryString.Value, context.Features.Get<IHttpRequestFeature>()!.RawTarget);
        await using Host kestrel = await StartAsync("kestrel", Told), ours = await StartAsync("ring", Told);
        string[] pieces =
        [
            "/", "/", "/", "/", ".", ".", "..", "a", "caf", "%2e", "%2E", "%2f", "%2F", "%5c", "%25", "%20", "%41", "%7f", "%0a", "%C3%A9", "%c3%a9", "%C3", "%A9", "%C3%28", "%E2%82%AC", "%E2%82", "%F0%9F%98%80",
            "%F0%9F%98", "%ED%A0%80", "%C0%AF", "%F4%90%80%80", "%F4%8F%BF%BF", "%E0%80%AF", "%80", "%FF", "+", ";", "=", "@", ":", "~",
            "%", "%", "%4", "%zz", "%C", "4", "1", "|", "{", "}", "^", "`", "\\", "\"", "<", ">",
        ];
        var random = new Random(1);
        RawConnection one = new(kestrel.Port), other = new(ours.Port);
        int refused = 0, unread = 0, climbed = 0, raw = 0;
        for (int i = 0; i < 9000; i++)
        {
            string path = "/" + string.Concat(Enumerable.Range(0, random.Next(1, 9)).Select(_ => random.Next(200) == 0 ? "%00" : pieces[random.Next(pieces.Length)]));
            string target = path + (random.Next(4) == 0 ? "?" + pieces[random.Next(pieces.Length)] : "");
            (int status, string told) = Ask(one, target, []);
            (int Status, string Text) said = Ask(other, target, []);
            Assert.Equal((target, status), (target, said.Status));
            if (status == 400)
            {
                refused++;
                one.Dispose();                      // (which Kestrel has closed)
                one = new RawConnection(kestrel.Port);
                continue;
            }
            Assert.Equal(told, said.Text);
            Assert.Equal(said.Text[..said.Text.LastIndexOf(Between)], Ask(other, "http://localhost" + target, []) is (200, string whole) ? whole[..whole.LastIndexOf(Between)] : "not answered");
            unread += told.Split(Between)[1].Contains('%') ? 1 : 0;
            climbed += path.Contains("/..", StringComparison.Ordinal) || path.Contains("/%2e%2e", StringComparison.OrdinalIgnoreCase) ? 1 : 0;
            raw += path.AsSpan().ContainsAny("|{}^`\\\"<>") ? 1 : 0;
        }
        // (And the ones that name the server alone, whose path is "/" all the same.)
        foreach (string target in new[] { "http://localhost", "http://localhost?x=1", "http://localhost/", "http://localhost/?x", "http://localhost/%2e%2e?x" })
            Assert.Equal((target, Ask(one, target, [])), (target, Ask(other, target, [])));
        one.Dispose();
        other.Dispose();
        Assert.True(refused > 50 && unread > 1000 && climbed > 200 && raw > 2000,
            $"{refused} paths had a zero in them, {unread} an escape that stays, {climbed} led up, {raw} held what no URI may");
    }

    // ---- the clients ---------------------------------------------------------------------------------------

    /// <summary>A text's UTF-8 octets, each as the Latin-1 letter that the tests' clients send for it.</summary>
    /// <param name="text">The text.</param>
    /// <returns>The octets.</returns>
    private static string Octets(string text) => Encoding.Latin1.GetString(Encoding.UTF8.GetBytes(text));

    /// <summary>One request over HTTP/1.1.</summary>
    /// <param name="client">The connection, which stays open.</param>
    /// <param name="target">The target.</param>
    /// <param name="lines">Its field lines beside Host, a Latin-1 letter for each octet.</param>
    /// <returns>The answer's status, and its content read as UTF-8.</returns>
    private static (int Status, string Text) Ask(RawConnection client, string target, (string Name, string Value)[] lines)
    {
        client.Send(Encoding.Latin1.GetBytes($"GET {target} HTTP/1.1\r\nHost: localhost\r\n{string.Concat(lines.Select(line => $"{line.Name}: {line.Value}\r\n"))}\r\n"));
        RawResponse response = client.ReadResponse();
        return (response.Status, Encoding.UTF8.GetString(response.Body));
    }

    /// <summary>One request over HTTP/2.</summary>
    /// <param name="client">The connection, which stays open.</param>
    /// <param name="stream">The request's stream: 1, 3 and so on.</param>
    /// <param name="path">The path.</param>
    /// <param name="fields">Its fields beside the pseudo-headers, a Latin-1 letter for each octet.</param>
    /// <returns>The answer's status, and its content read as UTF-8.</returns>
    private static (int Status, string Text) Ask(H2Connection client, int stream, string path, (string Name, string Value)[] fields)
    {
        client.SendRequest(stream, true, "GET", path, fields);
        H2Response response = client.ReadResponse(stream);
        return (response.Status, Encoding.UTF8.GetString(response.Body));
    }

    // ---- the servers ---------------------------------------------------------------------------------------

    /// <summary>An app that runs.</summary>
    /// <param name="App">The app.</param>
    /// <param name="Log">What its server said of errors.</param>
    /// <param name="Port">Its port for HTTP/1.1.</param>
    /// <param name="PortOfHttp2">Its port for HTTP/2 without TLS: HttpAsm's is the same one, Kestrel wants one for itself.</param>
    private sealed record Host(WebApplication App, Errors Log, int Port, int PortOfHttp2) : IAsyncDisposable
    {
        /// <summary>Stops the app and frees its server, which has to be possible: HttpAsm's leaves itself allocated where its counts say that a request is not
        /// over, and says so in its log alone.</summary>
        /// <returns>The stop.</returns>
        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
            Assert.Empty(Log.Said);
        }
    }

    /// <summary>Starts an app on one of the servers, this one with one worker: so a request has the context that the one before it left.</summary>
    /// <param name="server">"kestrel", or this server's model.</param>
    /// <param name="tell">What the app answers with, from the request.</param>
    /// <param name="mostRequests">How many requests may be under way at once; null: any number.</param>
    /// <returns>The app, started.</returns>
    /// <exception cref="Exception">Whatever starting it throws.</exception>
    private static async Task<Host> StartAsync(string server, Func<HttpContext, string> tell, int? mostRequests = null)
    {
        var log = new Errors();
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.Logging.AddProvider(log);
        if (server == "kestrel")
            builder.WebHost.UseKestrelCore().ConfigureKestrel(options =>
            {
                options.Listen(IPAddress.Loopback, 0);
                options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
            });
        else
            builder.WebHost.UseHttpAsm(options =>
            {
                options.Listen(IPAddress.Loopback, 0);
                options.Workers = 1;
                options.ExecutionModel = server == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
                options.OffloadToThreadPool = server == "ringpool";
                options.Admission.MaxRequestsInFlight = mostRequests;
            });
        WebApplication app = builder.Build();
        app.Run(async context =>
        {
            byte[] octets = Encoding.UTF8.GetBytes(tell(context));
            context.Response.ContentLength = octets.Length;     // (the tests' client reads no chunks, which Kestrel would send)
            await context.Response.Body.WriteAsync(octets, Ct);
        });
        await app.StartAsync(Ct);
        int[] ports = [.. app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Select(address => new Uri(address).Port)];
        return new Host(app, log, ports[0], ports[^1]);
    }

    /// <summary>A log that keeps its errors and warnings.</summary>
    private sealed class Errors : ILoggerProvider, ILogger
    {
        /// <summary>Their texts.</summary>
        public ConcurrentQueue<string> Said { get; } = new();

        /// <summary>One log for every category.</summary>
        /// <param name="categoryName">Not looked at.</param>
        /// <returns>This one.</returns>
        public ILogger CreateLogger(string categoryName) => this;

        /// <summary>No scopes.</summary>
        /// <typeparam name="TState">The scope's type.</typeparam>
        /// <param name="state">Not looked at.</param>
        /// <returns>Null.</returns>
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        /// <summary>Errors and warnings alone.</summary>
        /// <param name="logLevel">The level.</param>
        /// <returns>True for them.</returns>
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;

        /// <summary>Keeps the text of one.</summary>
        /// <typeparam name="TState">What it is made of.</typeparam>
        /// <param name="logLevel">The level.</param>
        /// <param name="eventId">Not looked at.</param>
        /// <param name="state">What it is made of.</param>
        /// <param name="exception">What failed, or null.</param>
        /// <param name="formatter">Makes the text.</param>
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
                Said.Enqueue($"{formatter(state, exception)} {exception}");
        }

        /// <summary>Nothing to let go of.</summary>
        public void Dispose() { }
    }
}
