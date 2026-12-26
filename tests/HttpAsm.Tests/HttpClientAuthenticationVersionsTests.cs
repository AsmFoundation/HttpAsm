using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.Net.Http;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Credentials over HTTP/2 and HTTP/3: Basic and Digest as over HTTP/1.1, beside .NET's handler against ASP.NET Core's server; and what only ours does with the schemes that need a connection for one client - another scheme is answered where the server
/// offers one beside, else the request goes over HTTP/1.1, if its version policy leaves that open.
/// </summary>
/// <remarks>In <see cref="OneWorkerCollection"/>, for the handler's upstreams for streams are ONE_WORKER ones.</remarks>
[Collection(nameof(OneWorkerCollection))]
public sealed class HttpClientAuthenticationVersionsTests
{
    /// <summary>The user every server here knows.</summary>
    private const string User = "testusername", Password = "testpassword";

    /// <summary>The user <see cref="NtlmGuard"/> knows, with whom Basic is spoken here too.</summary>
    /// <returns>The credentials.</returns>
    private static NetworkCredential Right() => new(User, Password);

    /// <summary>The cancellation of the test itself.</summary>
    private static CancellationToken Ends => TestContext.Current.CancellationToken;

    /// <summary>ASP.NET Core's server on 127.0.0.1, over TLS, with HTTP/1.1 and HTTP/2 to choose from.</summary>
    /// <param name="App">The application.</param>
    /// <param name="Port">Its port.</param>
    /// <param name="Seen">Each request in short, in the order they came.</param>
    private sealed record Origin(WebApplication App, int Port, ConcurrentQueue<string> Seen) : IAsyncDisposable
    {
        /// <summary>Its address.</summary>
        public Uri Uri => new($"https://localhost:{Port}/");

        /// <summary>Stops it.</summary>
        /// <returns>The work.</returns>
        public async ValueTask DisposeAsync()
        {
            await App.StopAsync();
            await App.DisposeAsync();
        }
    }

    /// <summary>Starts one.</summary>
    /// <param name="certificate">Its certificate.</param>
    /// <param name="serve">Serves each request.</param>
    /// <returns>It, running.</returns>
    private static async Task<Origin> StartAsync(X509Certificate2 certificate, RequestDelegate serve)
    {
        var seen = new ConcurrentQueue<string>();
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, OriginPorts.Free(), listen =>
        {
            listen.Protocols = HttpProtocols.Http1AndHttp2;
            listen.UseHttps(certificate);
        }));
        builder.Logging.ClearProviders();
        WebApplication app = builder.Build();
        app.Run(context =>
        {
            seen.Enqueue($"{context.Request.Protocol} {((string?)context.Request.Headers.Authorization)?.Split(' ')[0] ?? "-"}");
            return serve(context);
        });
        await app.StartAsync(Ends);
        int port = new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First()).Port;
        return new Origin(app, port, seen);
    }

    /// <summary>A refusal.</summary>
    /// <param name="context">The request.</param>
    /// <param name="challenges">The challenges, a field each.</param>
    /// <returns>The work.</returns>
    private static Task RefuseAsync(HttpContext context, params string[] challenges)
    {
        context.Response.StatusCode = 401;
        context.Response.Headers.WWWAuthenticate = challenges;
        return context.Response.WriteAsync("no", context.RequestAborted);
    }

    /// <summary>Serves a request as a guard of connections has it: over HTTP/2 no credentials of its kind come, for the client knows better.</summary>
    /// <param name="guard">The guard.</param>
    /// <returns>What serves.</returns>
    private static RequestDelegate Guarded(NtlmGuard guard)
    {
        var connections = new ConcurrentDictionary<string, (int Number, int[] Count)>();
        return async context =>
        {
            // (the content is read, for Kestrel closes a connection whose request was not read to its end)
            await context.Request.Body.CopyToAsync(Stream.Null, context.RequestAborted);
            (int number, int[] count) = connections.GetOrAdd(context.Connection.Id, _ => (connections.Count + 1, new int[1]));
            (int status, (string, string)[] fields, string body) = Parts(guard.Text(number, Interlocked.Increment(ref count[0]), context.Request.Headers.Authorization, context.Request.Path).Text);
            context.Response.StatusCode = status;
            foreach ((string name, string value) in fields)
            {
                context.Response.Headers.Append(name, value);
            }

            await context.Response.WriteAsync(body, context.RequestAborted);
        };
    }

    /// <summary>A guard's answer in its parts, for a server that writes its own framing.</summary>
    /// <param name="text">The answer's octets.</param>
    /// <returns>Its status, its fields without the content's length, its content.</returns>
    private static (int Status, (string Name, string Value)[] Fields, string Body) Parts(string text)
    {
        string[] parts = text.Split("\r\n\r\n", 2), lines = parts[0].Split("\r\n");
        return (int.Parse(lines[0].Split(' ')[1], System.Globalization.CultureInfo.InvariantCulture),
            [.. lines.Skip(1).Select(line => line.Split(": ", 2)).Where(field => field[0] != "Content-Length").Select(field => (field[0], field[1]))], parts[1]);
    }

    /// <summary>One request.</summary>
    /// <param name="client">The client.</param>
    /// <param name="uri">Where to.</param>
    /// <param name="version">Its version.</param>
    /// <param name="policy">What else is allowed.</param>
    /// <param name="content">Its content, or null for a GET.</param>
    /// <returns>The answer's version, status and content; or the exception's type.</returns>
    private static async Task<string> AskAsync(HttpClient client, Uri uri, string version, HttpVersionPolicy policy = HttpVersionPolicy.RequestVersionOrLower, HttpContent? content = null)
    {
        using var request = new HttpRequestMessage(content is null ? HttpMethod.Get : HttpMethod.Post, uri) { Version = new Version(version), VersionPolicy = policy, Content = content };
        try
        {
            using HttpResponseMessage response = await client.SendAsync(request, Ends);
            return $"{response.Version} {(int)response.StatusCode} {await response.Content.ReadAsStringAsync(Ends)}";
        }
        catch (Exception e) when (e is HttpRequestException || (e is TaskCanceledException && !Ends.IsCancellationRequested))
        {
            return e.GetType().Name;
        }
    }

    /// <summary>Basic and Digest over HTTP/2, the content with each sending: the three handlers do the same, ours over the blocking client in HTTP/1.1.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic")]
    [InlineData("Digest")]
    public async Task AnswersOverHttp2(string scheme)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        const string Digest = "realm=\"r\", nonce=\"n\", algorithm=SHA-256, qop=\"auth\"";
        await using Origin origin = await StartAsync(pki.Server, async context =>
        {
            using var copy = new MemoryStream();
            await context.Request.Body.CopyToAsync(copy, context.RequestAborted);
            string? authorization = context.Request.Headers.Authorization;
            if (authorization is null || CredentialCheck.Wrong(authorization, Digest, User, Password, context.Request.Method, context.Request.Path, copy.ToArray()) is not null)
            {
                await RefuseAsync(context, scheme == "Basic" ? "Basic realm=\"r\"" : $"Digest {Digest}");
                return;
            }

            await context.Response.WriteAsync($"in with {copy.Length}", context.RequestAborted);
        });
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            origin.Seen.Clear();
            using HttpClient client = SideBySide.Client(which, h => h.Credentials = Right(), root: pki.Root);
            string version = which == SideBySideHandler.Blocking ? "1.1" : "2.0", protocol = which == SideBySideHandler.Blocking ? "HTTP/1.1" : "HTTP/2";
            Assert.Equal($"{version} 200 in with 0", await AskAsync(client, new Uri(origin.Uri, "/a"), "2.0"));
            Assert.Equal($"{version} 200 in with 100000", await AskAsync(client, new Uri(origin.Uri, "/b"), "2.0", content: new ByteArrayContent(new byte[100_000])));
            Assert.Equal((string[])[$"{protocol} -", $"{protocol} {scheme}", $"{protocol} -", $"{protocol} {scheme}"], origin.Seen);
        }
    }

    /// <summary>
    /// Negotiate or NTLM offered over HTTP/2. Beside it Basic: ours answers that one, .NET's handler nothing at all, for it chose the strongest and has no way to say it. Alone: ours asks again over HTTP/1.1, whose connection is the user's from then on.
    /// </summary>
    /// <param name="scheme">The scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("NTLM")]
    [InlineData("Negotiate")]
    public async Task FindsAnotherWayForWhatHttp2CannotCarry(string scheme)
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        using var pki = new TlsTestPki();
        foreach (SideBySideHandler which in SideBySide.Every)
        {
            // beside Basic
            var guard = new NtlmGuard(scheme) { User = (User, "", Password) };
            RequestDelegate alone = Guarded(guard);
            await using (Origin origin = await StartAsync(pki.Server, context => context.Request.Headers.Authorization == "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes($"{User}:{Password}"))
                                                              ? context.Response.WriteAsync("in", context.RequestAborted)
                                                              : context.Request.Protocol == "HTTP/2" ? RefuseAsync(context, scheme, "Basic realm=\"r\"") : alone(context)))
            {
                using HttpClient client = SideBySide.Client(which, h => h.Credentials = Right(), root: pki.Root);
                Assert.Equal((which, which switch { SideBySideHandler.DotNet => "2.0 401 no", SideBySideHandler.Workers => "2.0 200 in", _ => "1.1 200 in" }), (which, await AskAsync(client, origin.Uri, "2.0")));
                Assert.Equal(which switch { SideBySideHandler.DotNet => ["HTTP/2 -"], SideBySideHandler.Workers => ["HTTP/2 -", "HTTP/2 Basic"], _ => (string[])["HTTP/1.1 -", $"HTTP/1.1 {scheme}", $"HTTP/1.1 {scheme}"] }, origin.Seen);
            }

            // alone
            guard = new NtlmGuard(scheme) { User = (User, "", Password) };
            await using (Origin origin = await StartAsync(pki.Server, Guarded(guard)))
            {
                using HttpClient client = SideBySide.Client(which, h => h.Credentials = Right(), root: pki.Root);
                string[] down = ["HTTP/1.1 -", $"HTTP/1.1 {scheme}", $"HTTP/1.1 {scheme}"];
                for (int i = 0; i < 2; i++)
                {
                    using var content = new StringContent("some content");
                    Assert.Equal((which, which == SideBySideHandler.DotNet ? "2.0 401 no" : "1.1 200 in"), (which, await AskAsync(client, origin.Uri, "2.0", content: content)));
                }

                Assert.Equal(which switch
                {
                    SideBySideHandler.DotNet => ["HTTP/2 -", "HTTP/2 -"],
                    SideBySideHandler.Workers => ["HTTP/2 -", .. down, "HTTP/2 -", "HTTP/1.1 -"],
                    _ => (string[])[.. down, "HTTP/1.1 -"],
                }, origin.Seen);
                Assert.Empty(guard.Violations);

                // a request that allows nothing lower: the 401 is the program's
                if (which != SideBySideHandler.Blocking)
                {
                    Assert.Equal("2.0 401 no", await AskAsync(client, origin.Uri, "2.0", HttpVersionPolicy.RequestVersionExact));
                }
            }
        }
    }

    /// <summary>
    /// What a request leaves behind over HTTP/2 when it is asked again over HTTP/1.1: the credentials that went unasked and were refused, a password that the next question may not be about; and the refusal itself, whose stream is closed though its content had no end.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task TakesNothingAlongFromHttp2()
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        using var pki = new TlsTestPki();
        var guard = new NtlmGuard("NTLM") { User = (User, "", Password) };
        RequestDelegate alone = Guarded(guard);
        string basic = "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes($"{User}:{Password}"));
        bool changed = false;                                               // the server's mind: Basic at first, then NTLM alone
        var closed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Origin origin = await StartAsync(pki.Server, async context =>
        {
            if (!changed)
            {
                await (context.Request.Headers.Authorization == basic ? context.Response.WriteAsync("in", context.RequestAborted) : RefuseAsync(context, "Basic realm=\"r\""));
                return;
            }

            if (context.Request.Protocol != "HTTP/2")
            {
                await alone(context);
                return;
            }

            context.RequestAborted.Register(() => closed.TrySetResult());
            context.Response.StatusCode = 401;
            context.Response.Headers.WWWAuthenticate = "NTLM";
            byte[] piece = new byte[16384];
            try
            {
                while (true)
                {
                    await context.Response.Body.WriteAsync(piece, context.RequestAborted);
                }
            }
            catch (OperationCanceledException)
            {
                // (the client wants no more of it)
            }
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, h => (h.Credentials, h.PreAuthenticate) = (Right(), true), root: pki.Root);
        Assert.Equal("2.0 200 in", await AskAsync(client, origin.Uri, "2.0"));
        changed = true;
        Assert.Equal("1.1 200 in", await AskAsync(client, origin.Uri, "2.0"));
        Assert.Equal((string[])["HTTP/2 -", "HTTP/2 Basic", "HTTP/2 Basic", "HTTP/1.1 -", "HTTP/1.1 NTLM", "HTTP/1.1 NTLM"], origin.Seen);
        Assert.Empty(guard.Violations);
        await closed.Task.WaitAsync(TimeSpan.FromSeconds(20), Ends);
    }

    /// <summary>
    /// A server that takes a request over HTTP/1.1 alone, and says so by resetting its stream (HTTP_1_1_REQUIRED, RFC 9113 7), as Windows' servers do for these schemes: ours sends it again over HTTP/1.1, .NET's handler fails it.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesLowerWhereTheServerRequiresIt()
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        using var pki = new TlsTestPki();
        foreach (SideBySideHandler which in new[] { SideBySideHandler.DotNet, SideBySideHandler.Workers })
        {
            var guard = new NtlmGuard("Negotiate") { User = (User, "", Password) };
            RequestDelegate alone = Guarded(guard);
            await using Origin origin = await StartAsync(pki.Server, context =>
            {
                if (context.Request.Protocol == "HTTP/2")
                {
                    context.Features.Get<IHttpResetFeature>()!.Reset(0xD);
                    return Task.CompletedTask;
                }

                return alone(context);
            });
            using HttpClient client = SideBySide.Client(which, h => h.Credentials = Right(), root: pki.Root);
            // (.NET's handler tells the content of the reset by a cancelled token. Where the content's own copy sees that first, between two writes, the request ends with what the copy threw, though nobody cancelled it: seen now and then on a busy machine.)
            string What(string became) => which == SideBySideHandler.DotNet && became == "TaskCanceledException" ? "HttpRequestException" : became;
            for (int i = 0; i < 2; i++)
            {
                using var content = new StreamContent(new MemoryStream(new byte[200_000]));
                Assert.Equal((which, which == SideBySideHandler.DotNet ? "HttpRequestException" : "1.1 200 in"), (which, What(await AskAsync(client, origin.Uri, "2.0", content: content))));
            }

            // A content that has not ended when the reset comes hears of it at its next write, and that is no failure of its own: it goes again as well, be it one write or many.
            for (int i = 0; i < 10; i++)
            {
                using HttpContent content = i % 2 == 0 ? new StreamContent(new MemoryStream(new byte[3 << 20])) : new Watched(new byte[3 << 20]);
                Assert.Equal((which, i, which == SideBySideHandler.DotNet ? "HttpRequestException" : "1.1 200 in"), (which, i, What(await AskAsync(client, origin.Uri, "2.0", content: content))));
            }

            Assert.Empty(guard.Violations);
            Assert.Equal((which, "HttpRequestException"), (which, await AskAsync(client, origin.Uri, "2.0", HttpVersionPolicy.RequestVersionExact)));
        }
    }

    /// <summary>
    /// A program that allows one connection has that limit too where its server takes the requests over HTTP/1.1 alone. Two are refused over HTTP/2; below, the second one waits, and goes once the first is answered, over the connection of
    /// that one. And their place comes home behind each, for the next two do the same. (.NET's handler fails such a request, so it says nothing here.)
    /// </summary>
    /// <param name="workers">The handler's workers: as many as the limit, or more.</param>
    /// <param name="withContent">Each request has a content, which is written anew for the second sending; else they are GETs, which take their place elsewhere in the handler.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(1, true)]
    [InlineData(1, false)]
    [InlineData(4, true)]
    [InlineData(4, false)]
    public async Task KeepsTheProgramsLimitWhereItGoesLower(int workers, bool withContent)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        using var go = new SemaphoreSlim(0);
        var below = new ConcurrentQueue<(string Path, string Connection, long Octets)>();
        int refused = 0;
        await using Origin origin = await StartAsync(pki.Server, async context =>
        {
            if (context.Request.Protocol == "HTTP/2")
            {
                Interlocked.Increment(ref refused);
                context.Features.Get<IHttpResetFeature>()!.Reset(0xD);
                return;
            }

            using var content = new MemoryStream();
            await context.Request.Body.CopyToAsync(content, context.RequestAborted);
            below.Enqueue((context.Request.Path, context.Connection.Id, content.Length));
            await go.WaitAsync(context.RequestAborted);
            await context.Response.WriteAsync("in", context.RequestAborted);
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, h => h.MaxConnectionsPerServer = 1, options => options.Workers = workers, pki.Root);
        Task<string> SendAsync(string path) => AskAsync(client, new Uri(origin.Uri, path), "2.0", content: withContent ? new StreamContent(new MemoryStream(new byte[200_000])) : null);
        const int Rounds = 3;
        for (int before = 0; before < 2 * Rounds; before += 2)
        {
            Task<string> first = SendAsync($"/{before}");
            await ProxyCases.UntilAsync(() => below.Count == before + 1, "the first of two over HTTP/1.1");
            Task<string> second = SendAsync($"/{before + 1}");
            await ProxyCases.UntilAsync(() => Volatile.Read(ref refused) == before + 2, "the second one's refusal over HTTP/2");
            await Task.Delay(100, Ends);
            Assert.Equal((before + 1, false, false), (below.Count, first.IsCompleted, second.IsCompleted));
            go.Release();
            Assert.Equal("1.1 200 in", await first);
            await ProxyCases.UntilAsync(() => below.Count == before + 2, "the second of two over HTTP/1.1, once the first was answered");
            go.Release();
            Assert.Equal("1.1 200 in", await second);
        }

        Assert.Equal(Enumerable.Range(0, 2 * Rounds).Select(i => ($"/{i}", withContent ? 200_000L : 0L)), below.Select(request => (request.Path, request.Octets)));
        Assert.Single(below.Select(request => request.Connection).Distinct());
    }

    /// <summary>The server says so of a request whose content can be read once, and was: nothing of it goes over HTTP/1.1, and the program hears what the server said (13, HTTP_1_1_REQUIRED), by which it may ask that way itself.</summary>
    /// <param name="throws">The content says that it was read; or it writes nothing the second time.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task SendsNoContentLowerThatCanBeReadOnce(bool throws)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        await using Origin origin = await StartAsync(pki.Server, context =>
        {
            if (context.Request.Protocol == "HTTP/2")
            {
                context.Features.Get<IHttpResetFeature>()!.Reset(0xD);
            }

            return Task.CompletedTask;
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, root: pki.Root);
        using HttpContent content = throws ? new StreamContent(new OneWay("the content"u8.ToArray())) : new Spent("the content"u8.ToArray());
        using var request = new HttpRequestMessage(HttpMethod.Post, origin.Uri) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower, Content = content };
        var failure = await Assert.ThrowsAsync<HttpRequestException>(() => client.SendAsync(request, Ends));
        Assert.True(failure is { HttpRequestError: HttpRequestError.HttpProtocolError, InnerException: HttpProtocolException { ErrorCode: 0xd } }, failure.ToString());
        Assert.Equal((string[])["HTTP/2 -"], origin.Seen);
    }

    /// <summary>A stream that can be read once: it does not seek.</summary>
    /// <param name="octets">What it gives.</param>
    private sealed class OneWay(byte[] octets) : MemoryStream(octets)
    {
        /// <inheritdoc/>
        public override bool CanSeek => false;
    }

    /// <summary>A content that writes its octets the first time it is asked, and nothing from then on.</summary>
    /// <param name="octets">The octets.</param>
    private sealed class Spent(byte[] octets) : HttpContent
    {
        /// <summary>What it has still.</summary>
        private byte[] left = octets;

        /// <inheritdoc/>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            byte[] now = left;
            left = [];
            return stream.WriteAsync(now, Ends).AsTask();
        }

        /// <summary>It does not know its length.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }

    /// <summary>The server says so to a handler that was disposed meanwhile: the request goes over HTTP/1.1 all the same, on a connection that is made for it then, and the engine ends behind that.</summary>
    /// <param name="kind">Its content: none, one that is sent from its own memory, or one that writes itself.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("none")]
    [InlineData("kept")]
    [InlineData("streamed")]
    public async Task GoesLowerThoughItsHandlerWasDisposed(string kind)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        TaskCompletionSource asked = new(TaskCreationOptions.RunContinuationsAsynchronously), goOn = new(TaskCreationOptions.RunContinuationsAsynchronously);
        await using Origin origin = await StartAsync(pki.Server, async context =>
        {
            if (context.Request.Protocol == "HTTP/2")
            {
                asked.TrySetResult();
                await goOn.Task;
                context.Features.Get<IHttpResetFeature>()!.Reset(0xD);
                return;
            }

            using var reader = new StreamReader(context.Request.Body);
            await context.Response.WriteAsync($"in {(await reader.ReadToEndAsync(context.RequestAborted)).Length}", context.RequestAborted);
        });
        using HttpMessageHandler handler = SideBySide.Handler(SideBySideHandler.Workers, root: pki.Root);
        using var client = new HttpClient(handler, disposeHandler: false);
        using HttpContent? content = kind switch { "none" => null, "kept" => new ByteArrayContent(new byte[100_000]), _ => new StreamContent(new MemoryStream(new byte[100_000])) };
        Task<string> sending = AskAsync(client, origin.Uri, "2.0", content: content);
        await asked.Task.WaitAsync(TimeSpan.FromSeconds(20), Ends);
        handler.Dispose();
        await Task.Delay(30, Ends);
        goOn.SetResult();
        Assert.Equal(kind == "none" ? "1.1 200 in 0" : "1.1 200 in 100000", await sending);
        Assert.Equal((string[])["HTTP/2 -", "HTTP/1.1 -"], origin.Seen);
        HttpClientDisposeTests.Until(() => HttpClientDisposeTests.HasEnded(handler), "the engine did not end behind its last request");
    }

    /// <summary>A content that watches itself: it writes its octets a piece at a time, and tells when two serializations of it run at once.</summary>
    /// <param name="octets">What it writes.</param>
    private sealed class Watched(byte[] octets) : HttpContent
    {
        /// <summary>Serializations under way.</summary>
        private int running;

        /// <summary>How often it was serialized.</summary>
        public int Times { get; private set; }

        /// <summary>Two ran at once: a content with one stream inside would have mixed its octets.</summary>
        public bool Overlapped { get; private set; }

        /// <inheritdoc/>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            Times++;
            Overlapped |= Interlocked.Increment(ref running) != 1;
            try
            {
                for (int at = 0; at < octets.Length; at += 60_000)
                {
                    await stream.WriteAsync(octets.AsMemory(at, Math.Min(60_000, octets.Length - at)));
                    await Task.Yield();
                }
            }
            finally
            {
                await Task.Delay(5);                                       // (its owner puts things away: the next one must wait for that too)
                Interlocked.Decrement(ref running);
            }
        }

        /// <inheritdoc/>
        protected override bool TryComputeLength(out long length)
        {
            length = octets.Length;
            return false;
        }
    }

    /// <summary>A 401 that comes while the content is still on its way, as a server may answer over HTTP/2 from the head alone: the content is sent again only once its first serialization has ended, and arrives whole.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WaitsForAnUploadThatWasRefusedEarly()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        byte[] octets = RandomNumberGenerator.GetBytes(5_000_000);
        string basic = "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes($"{User}:{Password}"));
        await using Origin origin = await StartAsync(pki.Server, async context =>
        {
            if (context.Request.Headers.Authorization != basic)
            {
                await RefuseAsync(context, "Basic realm=\"r\"");           // (nothing of the content was read)
                return;
            }

            context.Features.Get<IHttpMaxRequestBodySizeFeature>()!.MaxRequestBodySize = null;
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] piece = new byte[65536];
            for (int n; (n = await context.Request.Body.ReadAsync(piece, context.RequestAborted)) > 0;)
            {
                hash.AppendData(piece, 0, n);
            }

            await context.Response.WriteAsync(Convert.ToHexString(hash.GetHashAndReset()), context.RequestAborted);
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, h => h.Credentials = Right(), root: pki.Root);
        for (int i = 0; i < 5; i++)
        {
            using var content = new Watched(octets);
            Assert.Equal($"2.0 200 {Convert.ToHexString(SHA256.HashData(octets))}", await AskAsync(client, origin.Uri, "2.0", content: content));
            Assert.Equal((2, false), (content.Times, content.Overlapped));
        }
    }

    /// <summary>The same over HTTP/3, by an origin that answers every request at its head: what became of the content nobody asks here, only that it was never written twice at once.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task WaitsForAnUploadThatWasRefusedEarlyOverHttp3()
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        string basic = "Basic " + Convert.ToBase64String(Encoding.ASCII.GetBytes($"{User}:{Password}"));
        using var origin = new RawH3Origin((peer, request) =>
        {
            if (request.Field("authorization") == basic)
            {
                peer.Answer(request.Stream, "in"u8.ToArray());
            }
            else
            {
                peer.Answer(request.Stream, "no"u8.ToArray(), 401, ("www-authenticate", "Basic realm=\"r\""));
            }
        }, RawH3Origin.NoSettings, early: true, credential: HttpClientHttp3Tests.CredentialOf(pki));
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, h => h.Credentials = Right(), root: pki.Root);
        for (int i = 0; i < 5; i++)
        {
            using var content = new Watched(new byte[5_000_000]);
            Assert.Equal("3.0 200 in", await AskAsync(client, new Uri($"https://localhost:{origin.Port}/"), "3.0", HttpVersionPolicy.RequestVersionExact, content));
            Assert.Equal((2, false), (content.Times, content.Overlapped));
        }

        origin.AssertNoFailure();
    }

    /// <summary>Basic and Digest over HTTP/3, against the library's own server: refused and answered on one connection, a session kept.</summary>
    /// <param name="scheme">The scheme.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("Basic")]
    [InlineData("Digest")]
    public async Task AnswersOverHttp3(string scheme)
    {
        Platform.RequireLinuxX64();
        using var pki = new TlsTestPki();
        const string Digest = "realm=\"r\", nonce=\"n\", algorithm=SHA-256, qop=\"auth\"";
        var seen = new ConcurrentQueue<string>();
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, x =>
        {
            string? authorization = x.Fields.FirstOrDefault(f => f.Name == "authorization")?.Value;
            seen.Enqueue($"{x.Version} {authorization?.Split(' ')[0] ?? "-"}");
            if (authorization is null || CredentialCheck.Wrong(authorization, Digest, User, Password, x.Method, x.Target, x.Body) is not null)
            {
                x.Respond(401, "no", ("www-authenticate", scheme == "Basic" ? "Basic realm=\"r\"" : $"Digest {Digest}"));
            }
            else
            {
                x.Respond(200, "in");
            }
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, h => (h.Credentials, h.PreAuthenticate) = (Right(), true), root: pki.Root);
        var uri = new Uri($"https://localhost:{origin.Port}/a?b");
        for (int i = 0; i < 3; i++)
        {
            Assert.Equal("3.0 200 in", await AskAsync(client, uri, "3.0", HttpVersionPolicy.RequestVersionExact, i == 1 ? new StringContent("content") : null));
        }

        Assert.Equal((string[])["30 -", $"30 {scheme}", $"30 {scheme}", $"30 {scheme}"], seen);
    }

    /// <summary>A session scheme over HTTP/3: the request goes to HTTP/1.1, where its version policy allows it.</summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task GoesDownFromHttp3()
    {
        Platform.RequireLinuxX64();
        HttpClientNegotiateTests.UseManagedNtlm();
        using var pki = new TlsTestPki();
        var guard = new NtlmGuard("Negotiate") { User = (User, "", Password) };
        int count = 0;
        using var origin = new HttpClientHttp3Tests.Http3Origin(pki, x =>
        {
            // (one request at a time: over HTTP/1.1 all of them come by one connection, the first there; over HTTP/3 nobody says who they are)
            string? authorization = x.Fields.FirstOrDefault(f => string.Equals(f.Name, "authorization", StringComparison.OrdinalIgnoreCase))?.Value;
            (int status, (string, string)[] fields, string body) = Parts((x.Version == 11 ? guard.Text(1, Interlocked.Increment(ref count), authorization, x.Target) : guard.Text(2, 1, authorization, x.Target)).Text);
            x.Respond(status, body, fields);
        });
        using HttpClient client = SideBySide.Client(SideBySideHandler.Workers, h => h.Credentials = Right(), root: pki.Root);
        var uri = new Uri($"https://localhost:{origin.Port}/");
        Assert.Equal("3.0 401 no", await AskAsync(client, uri, "3.0", HttpVersionPolicy.RequestVersionExact));
        Assert.Equal("1.1 200 in", await AskAsync(client, uri, "3.0"));
        Assert.Equal("1.1 200 in", await AskAsync(client, uri, "3.0", content: new StringContent("content")));
        Assert.Empty(guard.Violations);
        Assert.Single(guard.Admitted);
    }
}
