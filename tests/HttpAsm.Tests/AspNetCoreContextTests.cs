using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using HttpAsm.AspNetCore.Kestrel.Internal;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Abstractions;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Http.Features.Authentication;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using AppRequest = Microsoft.AspNetCore.Http.HttpRequest;
using AppResponse = Microsoft.AspNetCore.Http.HttpResponse;

namespace HttpAsm.Tests;

/// <summary>
/// The HttpContext that the ASP.NET Core server gives an app in the place of .NET's own: every call on it does what .NET's does, it is there where .NET's would be and gives way to an app's
/// own, and a request costs next to no memory with it.
/// </summary>
/// <remarks>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason. What an app keeps of it behind its request is <see cref="AspNetCoreAnswersTests"/>' own.</remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreContextTests
{
    /// <summary>Every way the server runs an app, as in <see cref="AspNetCoreServerTests.Models"/>.</summary>
    public static TheoryData<string> Models => AspNetCoreServerTests.Models;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    // ---- every call, beside .NET's own ---------------------------------------------------------------------

    /// <summary>
    /// Forty calls chosen by chance out of all that an app can do with an HttpContext, its request, its response and its features, once on the server's HttpContext and once on one of
    /// .NET's own over the features of another request like it: each call has the same outcome, and behind each everything that can be read says the same. Six hundred requests of either.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task EveryCallDoesWhatDotNetsOwnDoes()
    {
        Platform.RequireLinuxX64();
        const int Requests = 600, Calls = 40;
        var told = new ConcurrentDictionary<(int Seed, bool Ours), string>();
        var made = new ConcurrentDictionary<string, int>();
        (int seed, bool ours) = (0, true);              // (which request it is: there is one at a time)
        using var over = new SemaphoreSlim(0);          // (an app that has completed its answer goes on, and its client has it by then)
        // (The app has a limit of its own for forms, and every other form is over it. Some of its answers are flushed and then end short of the length that they said: those come whole, with a 500, as long as
        // nothing has left before, and a busy machine may take longer over such an app than its server waits.)
        await using WebApplication app = await StartAsync("ring", services =>
        {
            services.Configure<FormOptions>(options => options.ValueCountLimit = 3);
            AspNetCoreApp.NobodyLooks(services);
        }, app => app.Run(async context =>
        {
            HttpContext under = ours ? context : new DefaultHttpContext(context.Features)
            {
                ServiceScopeFactory = context.RequestServices.GetRequiredService<IServiceScopeFactory>(),
                FormOptions = context.RequestServices.GetRequiredService<IOptions<FormOptions>>().Value,
            };
            Assert.Equal(ours, under is IServedRequest);
            _ = context.RequestServices;                // (which .NET's has asked for above)
            var log = new StringBuilder();
            var random = new Random(seed * 7919);
            var use = new Use(under, random, log);
            use.Tell();
            for (int i = 0; i < Calls; i++)
            {
                (string name, Func<Use, object?> call) = s_calls[random.Next(s_calls.Length)];
                string outcome = await Outcome(() => call(use));
                made.AddOrUpdate($"{name} {(outcome.StartsWith("! ", StringComparison.Ordinal) ? "refused" : "done")}", 1, (_, before) => before + 1);
                log.Append($"\n{i} {name}: {outcome}\n");
                use.Tell();
            }
            told[(seed, ours)] = log.ToString();
            over.Release();
            // (Whatever is left of that, replaced features among it, is nothing that the next request finds: that one is served by the same thread with the same context, and tells all it has at first.)
        }));
        for (seed = 1; seed <= Requests; seed++)
        {
            string request = Written(new Random(seed));
            foreach (bool which in new[] { true, false })
            {
                ours = which;
                using var connection = new RawConnection(PortOf(app));
                connection.Send(request);
                bool isAnswered = IsAnswered(connection);
                Assert.True(await over.WaitAsync(10_000, Ct), $"request {seed}: the app did not end");
                Assert.True(isAnswered || told[(seed, which)].Contains(" Abort: null\n", StringComparison.Ordinal), $"request {seed} has no answer, and its app never aborted it");
            }
            Assert.Equal(told[(seed, false)], told[(seed, true)]);
        }
        // Each call was made, and those that can fail failed as well: a judge that heard nothing would have said the same.
        string[] never = [.. s_calls.Select(call => call.Name + " done").Where(name => !made.ContainsKey(name))];
        Assert.Empty(never);
        string[] refused = [.. made.Keys.Where(name => name.EndsWith(" refused", StringComparison.Ordinal)).Order(StringComparer.Ordinal)];
        Assert.True(refused.Length >= 20, $"only {refused.Length} were ever refused: {string.Join(", ", refused)}");
    }

    /// <summary>Reads the answer.</summary>
    /// <param name="connection">The client's connection.</param>
    /// <returns>Whether there was one. False: the connection was reset before it was whole.</returns>
    private static bool IsAnswered(RawConnection connection)
    {
        try
        {
            connection.ReadResponse();
            return true;
        }
        catch (System.Net.Sockets.SocketException e) when (e.SocketErrorCode == System.Net.Sockets.SocketError.ConnectionReset)
        {
            return false;
        }
    }

    /// <summary>One request, as the calls use it.</summary>
    /// <param name="context">The HttpContext under test, or .NET's.</param>
    /// <param name="random">Chooses what a call is given: the same for both.</param>
    /// <param name="log">Takes what callbacks say.</param>
    private sealed class Use(HttpContext context, Random random, StringBuilder log)
    {
        /// <summary>The streams that the answer had before others took their place.</summary>
        private readonly Stack<Stream> _bodies = new();

        /// <summary>The HttpContext.</summary>
        public HttpContext Context => context;
        /// <summary>Its request.</summary>
        public AppRequest Request => context.Request;
        /// <summary>Its response.</summary>
        public AppResponse Response => context.Response;
        /// <summary>Its features.</summary>
        public IFeatureCollection Features => context.Features;
        /// <summary>What callbacks say goes there.</summary>
        public StringBuilder Log => log;

        /// <summary>One of some things.</summary>
        /// <typeparam name="T">What they are.</typeparam>
        /// <param name="from">The things.</param>
        /// <returns>The one.</returns>
        public T Pick<T>(params T[] from) => from[random.Next(from.Length)];

        /// <summary>Puts a stream of the app's own in the place of the answer's.</summary>
        /// <param name="stream">The stream.</param>
        /// <returns>Nothing to tell.</returns>
        public object? Over(Stream stream)
        {
            Stream before = Response.Body;
            Response.Body = stream;
            _bodies.Push(before);
            return null;
        }

        /// <summary>Puts the stream back that was there before.</summary>
        /// <returns>Whether the feature came back as well that was there before.</returns>
        public object? Back()
        {
            if (!_bodies.TryPop(out Stream? before))
                return "nothing to put back";
            Response.Body = before;
            return Features.Get<IHttpResponseBodyFeature>()!.GetType().Name;
        }

        /// <summary>Everything that can be read of the request, its answer and its features, each value or how it is refused.</summary>
        public void Tell()
        {
            Say("method", () => Request.Method);
            Say("scheme", () => $"{Request.Scheme} {Request.IsHttps}");
            Say("host", () => $"{Request.Host.Value} {Request.Host.Port}");
            Say("path", () => $"{Request.PathBase}|{Request.Path}|{Request.QueryString}|{Request.Protocol}");
            Say("query", () => string.Join("&", Request.Query.Select(pair => $"{pair.Key}={pair.Value}")));
            Say("fields", () => Fields(Request.Headers));
            Say("cookies", () => string.Join("; ", Request.Cookies.Select(pair => $"{pair.Key}={pair.Value}")));
            Say("length", () => Request.ContentLength);
            Say("type", () => Request.ContentType);
            Say("form", () => Request.HasFormContentType);
            Say("content", () => Request.Body?.GetType().Name);
            Say("route", () => string.Join("&", Request.RouteValues.Select(pair => $"{pair.Key}={pair.Value}")));
            Say("endpoint", () => Context.GetEndpoint()?.DisplayName);
            Say("status", () => $"{Response.StatusCode} {Response.HasStarted}");
            Say("answer's fields", () => Fields(Response.Headers));
            Say("answer's length", () => Response.ContentLength);
            Say("answer's type", () => Response.ContentType);
            Say("answer's content", () => $"{Response.Body?.GetType().Name} {(Response.Body as MemoryStream)?.Length}");
            Say("answer's writer", () => Response.BodyWriter?.GetType().Name);
            Say("user", () => $"{Context.User.Identity?.AuthenticationType} {Context.User.Identity?.IsAuthenticated} {Context.User.Identities.Count()}");
            Say("items", () => string.Join("&", Context.Items.Select(pair => $"{pair.Key}={pair.Value}")));
            Say("services", () => Context.RequestServices?.GetType().Name);
            Say("aborted", () => $"{Context.RequestAborted.CanBeCanceled} {Context.RequestAborted.IsCancellationRequested}");
            Say("name", () => Context.TraceIdentifier is { Length: 13 } ? "one of its own" : Context.TraceIdentifier);
            Say("session", () => Context.Session.Id);
            Say("ends", () => $"{Context.Connection.RemoteIpAddress} {Context.Connection.RemotePort != 0} {Context.Connection.LocalIpAddress} {Context.Connection.LocalPort != 0} "
                + $"{(Context.Connection.Id is "changed" ? "changed" : Context.Connection.Id?.Length > 0)} {Context.Connection.ClientCertificate}");
            Say("web socket", () => $"{Context.WebSockets.IsWebSocketRequest} {Context.WebSockets.WebSocketRequestedProtocols.Count}");
            Say("whose", () => $"{ReferenceEquals(Context, Request.HttpContext)} {ReferenceEquals(Context, Response.HttpContext)}");
            Say("features", () => string.Join(", ", Features.Select(pair => $"{pair.Key.Name}={pair.Value.GetType().Name}").Order(StringComparer.Ordinal)));
        }

        /// <summary>One thing that can be read.</summary>
        /// <param name="what">Its name.</param>
        /// <param name="read">Reads it.</param>
        private void Say(string what, Func<object?> read)
        {
            object? said;
            try
            {
                said = read();
            }
            catch (Exception e)
            {
                said = Refusal(e);
            }
            log.Append($"  {what}: {said}\n");
        }

        /// <summary>All of some headers.</summary>
        /// <param name="headers">The headers.</param>
        /// <returns>Each name with its values, in the order of the names.</returns>
        private static string Fields(IHeaderDictionary headers) =>
            string.Join("; ", headers.Select(pair => $"{pair.Key}={pair.Value}").Order(StringComparer.Ordinal));
    }

    /// <summary>A client's certificate, as a middleware may set one that a proxy passed on.</summary>
    private static readonly X509Certificate2 s_certificate =
        new CertificateRequest("CN=client", ECDsa.Create(ECCurve.NamedCurves.nistP256), HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

    /// <summary>Everything that an app can do with an HttpContext and what hangs on it, by a name for a failure's text.</summary>
    private static readonly (string Name, Func<Use, object?> Call)[] s_calls =
    [
        // The request.
        ("Request.Method", use => use.Request.Method = use.Pick("PUT", "BREW", "GET")),
        ("Request.Scheme", use => use.Request.Scheme = use.Pick("http", "https", "HTTPS", "ws")),
        ("Request.IsHttps", use => use.Request.IsHttps = use.Pick(true, false)),
        ("Request.Host", use => use.Request.Host = use.Pick(new HostString("example.org", 81), new HostString("caf\u00e9"), new HostString("a"), default)),
        ("Request.PathBase", use => use.Request.PathBase = use.Pick(new PathString("/base"), default, new PathString("/b c"))),
        ("Request.Path", use => use.Request.Path = use.Pick(new PathString("/other"), default, new PathString("/caf\u00e9"))),
        ("Request.QueryString", use => use.Request.QueryString = use.Pick(new QueryString("?a=1&b=2&a=3"), default, new QueryString("?%20=x"))),
        ("Request.Query", use => use.Request.Query = use.Pick<IQueryCollection>(new QueryCollection(new Dictionary<string, StringValues> { ["q"] = "own" }), new QueryCollection())),
        ("Request.Protocol", use => use.Request.Protocol = use.Pick("HTTP/3", "HTTP/1.0")),
        ("Request.Cookies", use => use.Request.Cookies = CookiesOf(use.Pick("z=9", "y=8; x=7"))),
        ("Request.ContentLength", use => use.Request.ContentLength = use.Pick<long?>(5, null, 0, -1)),
        ("Request.ContentType", use => use.Request.ContentType = use.Pick("application/x-www-form-urlencoded", "text/plain", "", null)),
        ("Request.Headers[]", use => use.Request.Headers[use.Pick("X-A", "Host", "Cookie", "Content-Length", "Content-Type")] = use.Pick<StringValues>("7", "a=1", default)),
        ("Request.Headers.Clear", use => { use.Request.Headers.Clear(); return null; }),
        ("Request.Body", use => use.Request.Body = use.Pick(new MemoryStream("f=1&g=2"u8.ToArray()), Stream.Null)),
        ("Request.Body.ReadAsync", use => use.Request.Body.ReadAsync(new byte[3], 0, 3)),
        ("Request.BodyReader", Awaited(async use =>
        {
            System.IO.Pipelines.ReadResult read = await use.Request.BodyReader.ReadAsync();
            string text = Encoding.UTF8.GetString(read.Buffer);
            use.Request.BodyReader.AdvanceTo(read.Buffer.End);
            return $"{text} {ReferenceEquals(use.Request.BodyReader, use.Features.Get<IRequestBodyPipeFeature>()?.Reader)}";
        })),
        ("Request.EnableBuffering", use => { use.Request.EnableBuffering(); return null; }),
        ("Request.Form", use => Said(use.Request.Form)),
        ("Request.Form=", use => use.Request.Form = use.Pick<IFormCollection>(new FormCollection(new Dictionary<string, StringValues> { ["f"] = "own" }), FormCollection.Empty)),
        ("Request.ReadFormAsync", Awaited(async use => Said(await use.Request.ReadFormAsync()))),
        ("Request.ReadFormAsync, cancelled", Awaited(async use => Said(await use.Request.ReadFormAsync(new CancellationToken(use.Pick(true, false)))))),
        ("Request.RouteValues", use => use.Request.RouteValues = use.Pick(new RouteValueDictionary { ["id"] = 5 }, new RouteValueDictionary())),
        ("Request.RouteValues[]", use => use.Request.RouteValues[use.Pick("id", "name")] = use.Pick("one", "two")),
        // The answer.
        ("Response.StatusCode", use => use.Response.StatusCode = use.Pick(200, 404, 204, 299)),
        ("Response.ContentLength", use => use.Response.ContentLength = use.Pick<long?>(5, 0, null, 100_000, -1)),
        ("Response.ContentType", use => use.Response.ContentType = use.Pick("text/plain", "", null, "caf\u00e9")),
        ("Response.Headers[]", use => use.Response.Headers[use.Pick("X-A", "Location", "Content-Type", "Content-Length")] = use.Pick<StringValues>("7", default, "8")),
        ("Response.Headers.Append", use => { use.Response.Headers.Append(use.Pick("X-A", "Vary"), use.Pick("b", "c")); return null; }),
        ("Response.Cookies.Append", use => { use.Response.Cookies.Append(use.Pick("c", "d"), use.Pick("1", "a b"), new CookieOptions { Path = "/", HttpOnly = use.Pick(true, false) }); return null; }),
        ("Response.Cookies.Delete", use => { use.Response.Cookies.Delete(use.Pick("c", "d")); return null; }),
        ("Response.Redirect", use => { use.Response.Redirect(use.Pick("/to", "https://example.org/", "/caf\u00e9"), use.Pick(true, false)); return null; }),
        ("Response.OnStarting", use =>
        {
            int number = use.Pick(1, 2, 3);
            use.Response.OnStarting(() => { use.Log.Append($"  starting {number}\n"); return Task.CompletedTask; });
            return null;
        }),
        ("Response.OnStarting(null)", use => { use.Response.OnStarting(use.Pick<Func<object, Task>?>(null, _ => Task.CompletedTask)!, "state"); return null; }),
        ("Response.OnCompleted(null)", use => { use.Response.OnCompleted(use.Pick<Func<object, Task>?>(null, _ => Task.CompletedTask)!, "state"); return null; }),
        ("Response.RegisterForDispose", use => { use.Response.RegisterForDispose(new MemoryStream()); return null; }),
        ("Response.RegisterForDisposeAsync", use => { use.Response.RegisterForDisposeAsync(new MemoryStream()); return null; }),
        ("Response.Body=", use => use.Over(use.Pick<Stream>(new MemoryStream(), new BufferedStream(new MemoryStream())))),
        ("Response.Body=null", use => use.Pick(true, false) ? use.Over(null!) : null),
        ("Response.Body put back", use => use.Back()),
        ("Response.Body.WriteAsync", use => use.Response.Body.WriteAsync("body"u8.ToArray(), 0, 4)),
        ("Response.Body.FlushAsync", use => use.Response.Body.FlushAsync()),
        ("Response.BodyWriter", Awaited(async use => { await use.Response.BodyWriter.WriteAsync("writer"u8.ToArray()); return null; })),
        ("Response.WriteAsync", use => use.Response.WriteAsync("text")),
        ("Response.StartAsync", use => use.Response.StartAsync()),
        ("Response.CompleteAsync", use => use.Pick(true, false, false, false) ? use.Response.CompleteAsync() : null),
        // The context.
        ("User", use => use.Context.User = use.Pick(new ClaimsPrincipal(new ClaimsIdentity("test")), null)!),
        ("User.AddIdentity", use => { use.Context.User.AddIdentity(new ClaimsIdentity("added")); return null; }),
        ("Items[]", use => use.Context.Items[use.Pick("i", "j")] = use.Pick(1, 2)),
        ("Items", use => use.Context.Items = new Dictionary<object, object?> { ["own"] = 3 }),
        ("RequestServices", use => use.Context.RequestServices = use.Pick(new ServiceCollection().BuildServiceProvider(), null)!),
        ("RequestAborted", use => use.Context.RequestAborted = use.Pick(new CancellationToken(true), default)),
        ("Abort", use =>
        {
            CancellationToken token = use.Context.RequestAborted;
            use.Context.Abort();
            // (It fires on a thread of the pool, in a moment: whoever reads it right behind this may find either.)
            if (token.CanBeCanceled)
                token.WaitHandle.WaitOne(5_000);
            return null;
        }),
        ("TraceIdentifier", use => use.Context.TraceIdentifier = use.Pick("changed", "")),
        ("Session", use => use.Context.Session = use.Pick<ISession>(new Visit("one"), new Visit("two"))),
        ("Connection", use =>
        {
            (use.Context.Connection.Id, use.Context.Connection.RemoteIpAddress, use.Context.Connection.LocalPort) = ("changed", use.Pick(IPAddress.Loopback, null), use.Pick(0, 1));
            return null;
        }),
        ("Connection.ClientCertificate", use => use.Context.Connection.ClientCertificate = use.Pick(s_certificate, null)),
        ("Connection.GetClientCertificateAsync", Awaited(async use => (await use.Context.Connection.GetClientCertificateAsync())?.Subject)),
        ("Connection.RequestClose", use => { use.Context.Connection.RequestClose(); return null; }),
        ("SetEndpoint", use => { use.Context.SetEndpoint(use.Pick(new Endpoint(null, null, "chosen"), null)); return null; }),
        // The features: each of the server's own and of those that an HttpContext makes, replaced by .NET's or the test's own, and put back.
        ("IHttpRequestFeature", use => Set<IHttpRequestFeature>(use, new HttpRequestFeature
        {
            Method = "REPLACED", Path = "/replaced", QueryString = "?r=1", Body = new MemoryStream("r=1"u8.ToArray()),
            Headers = new HeaderDictionary { ["Host"] = "replaced", ["Content-Type"] = "application/x-www-form-urlencoded", ["Content-Length"] = "3" },
        })),
        ("IHttpRequestFeature.Headers", use => use.Features.Get<IHttpRequestFeature>()!.Headers = new HeaderDictionary { ["Host"] = "other", ["Content-Length"] = "9" }),
        ("IHttpResponseFeature", use => Set<IHttpResponseFeature>(use, new HttpResponseFeature { StatusCode = 299 })),
        ("IHttpResponseBodyFeature", use => Set<IHttpResponseBodyFeature>(use, new Telling(use.Log))),
        ("IHttpRequestLifetimeFeature", use => Set<IHttpRequestLifetimeFeature>(use, new Ending(use.Log))),
        ("IRouteValuesFeature", use => Set<IRouteValuesFeature>(use, new RouteValuesFeature { RouteValues = new RouteValueDictionary { ["replaced"] = 1 } })),
        ("IHttpConnectionFeature", use => Set<IHttpConnectionFeature>(use, new HttpConnectionFeature { ConnectionId = "changed" })),
        ("IHttpAuthenticationFeature", use => Set<IHttpAuthenticationFeature>(use, new HttpAuthenticationFeature { User = new ClaimsPrincipal(new ClaimsIdentity("feature")) })),
        ("IItemsFeature", use => Set<IItemsFeature>(use, new ItemsFeature())),
        ("IQueryFeature", use => Set<IQueryFeature>(use, new QueryFeature(new QueryCollection(new Dictionary<string, StringValues> { ["feature"] = "1" })))),
        ("IFormFeature", use => Set<IFormFeature>(use, new FormFeature(new FormCollection(new Dictionary<string, StringValues> { ["feature"] = "1" })))),
        ("IRequestCookiesFeature", use => Set<IRequestCookiesFeature>(use, new RequestCookiesFeature(CookiesOf("feature=1")))),
        ("IResponseCookiesFeature", use => Set<IResponseCookiesFeature>(use, new ResponseCookiesFeature(use.Features))),
        ("IRequestBodyPipeFeature", use => Set<IRequestBodyPipeFeature>(use, new RequestBodyPipeFeature(use.Context))),
        ("IServiceProvidersFeature", use => Set<IServiceProvidersFeature>(use, new RequestServicesFeature(use.Context, null))),
        ("IHttpRequestIdentifierFeature", use => Set<IHttpRequestIdentifierFeature>(use, new HttpRequestIdentifierFeature { TraceIdentifier = "feature" })),
        ("ISessionFeature", use => Set<ISessionFeature>(use, new DefaultSessionFeature { Session = new Visit("feature") })),
    ];

    /// <summary>A call that takes its time, as one of the calls above.</summary>
    /// <param name="call">The call.</param>
    /// <returns>The same, whose task <see cref="Outcome"/> waits for.</returns>
    private static Func<Use, object?> Awaited(Func<Use, Task<object?>> call) => use => call(use);

    /// <summary>Puts a feature in its place, or takes it away again.</summary>
    /// <typeparam name="TFeature">Its interface.</typeparam>
    /// <param name="use">The request.</param>
    /// <param name="feature">The feature.</param>
    /// <returns>What is there now.</returns>
    private static object? Set<TFeature>(Use use, TFeature feature)
        where TFeature : class
    {
        use.Features.Set(use.Pick(feature, feature, null));
        return use.Features.Get<TFeature>()?.GetType().Name;
    }

    /// <summary>A request's cookies, as .NET reads them.</summary>
    /// <param name="line">The header.</param>
    /// <returns>The cookies.</returns>
    private static IRequestCookieCollection CookiesOf(string line)
    {
        var context = new DefaultHttpContext();
        context.Request.Headers.Cookie = line;
        return context.Request.Cookies;
    }

    /// <summary>A form as text.</summary>
    /// <param name="form">The form.</param>
    /// <returns>Its fields.</returns>
    private static string Said(IFormCollection form) => string.Join("&", form.Select(pair => $"{pair.Key}={pair.Value}"));

    /// <summary>What becomes of a call.</summary>
    /// <param name="call">The call; what it gives may be a task.</param>
    /// <returns>What it gave, or "! " and how it was refused.</returns>
    private static async Task<string> Outcome(Func<object?> call)
    {
        try
        {
            object? given = call();
            if (given is Task task)
            {
                await task;
                given = task is Task<object?> { Result: string text } ? text : "over";
            }
            return given switch { null => "null", string text => text, ValueType or StringValues => $"{given}", _ => given.GetType().Name };
        }
        catch (Exception e)
        {
            return "! " + Refusal(e);
        }
    }

    /// <summary>An exception as text: its type and its words.</summary>
    /// <param name="e">The exception.</param>
    /// <returns>The text.</returns>
    private static string Refusal(Exception e) => $"{e.GetType().Name}: {e.Message.ReplaceLineEndings(" ")}";

    /// <summary>One request, with a query, cookies and a form now and then.</summary>
    /// <param name="random">Chooses.</param>
    /// <returns>Its text.</returns>
    private static string Written(Random random)
    {
        string content = random.Next(3) == 0 ? "f=1&g=2&g=3" + (random.Next(2) == 0 ? "&h=4" : "") : "";
        return $"{(content.Length != 0 ? "POST" : "GET")} /some/path{(random.Next(2) == 0 ? "?a=1&b=2" : "")} HTTP/1.1\r\nHost: localhost:80\r\nConnection: close\r\nX-A: a\r\n"
            + (random.Next(2) == 0 ? "Cookie: k=v; l=w\r\n" : "")
            + (content.Length != 0 ? $"Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {content.Length}\r\n" : "") + "\r\n" + content;
    }

    /// <summary>A content feature as a middleware has one, which tells when the answer is started or completed by it.</summary>
    /// <param name="log">Takes that.</param>
    private sealed class Telling(StringBuilder log) : StreamResponseBodyFeature(new MemoryStream())
    {
        /// <inheritdoc/>
        public override Task StartAsync(CancellationToken cancellationToken = default)
        {
            log.Append("  content started\n");
            return base.StartAsync(cancellationToken);
        }

        /// <inheritdoc/>
        public override Task CompleteAsync()
        {
            log.Append("  content completed\n");
            return base.CompleteAsync();
        }
    }

    /// <summary>A request's end as an app may put one in the place of the server's: it tells when somebody asks for it.</summary>
    /// <param name="log">Takes that.</param>
    private sealed class Ending(StringBuilder log) : IHttpRequestLifetimeFeature
    {
        /// <inheritdoc/>
        public CancellationToken RequestAborted { get; set; }

        /// <inheritdoc/>
        public void Abort() => log.Append("  aborted\n");
    }

    /// <summary>A session, as far as it has a name.</summary>
    /// <param name="id">The name.</param>
    private sealed class Visit(string id) : ISession
    {
        /// <inheritdoc/>
        public bool IsAvailable => true;
        /// <inheritdoc/>
        public string Id => id;
        /// <inheritdoc/>
        public IEnumerable<string> Keys => [];
        /// <inheritdoc/>
        public void Clear() { }
        /// <inheritdoc/>
        public Task CommitAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        /// <inheritdoc/>
        public Task LoadAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        /// <inheritdoc/>
        public void Remove(string key) { }
        /// <inheritdoc/>
        public void Set(string key, byte[] value) { }
        /// <inheritdoc/>
        public bool TryGetValue(string key, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out byte[]? value)
        {
            value = null;
            return false;
        }
    }

    // ---- where it comes from ----------------------------------------------------------------------------------

    /// <summary>
    /// The server's HttpContext is there without a word of the app's, IHttpContextAccessor finds it as long as the request goes on and no longer, and a factory that an app
    /// brings stays, whichever of the two is registered first: its HttpContext works over the server's features, and is not used again for another request, not even where it is .NET's
    /// own factory, for which hosting would do so.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <param name="factory">"none"; or the app's own, registered "before" the server or "after" it; or ".NET's", asked for by the app behind the server.</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("inlined", "none"), InlineData("ring", "none"), InlineData("ringpool", "none"), InlineData("inlined", "before"), InlineData("ring", "after"), InlineData("inlined", ".NET's"),
        InlineData("ring", ".NET's")]
    public async Task TheAppsOwnFactoryStays(string model, string factory)
    {
        Platform.RequireLinuxX64();
        var contexts = new ConcurrentQueue<HttpContext>();
        var strays = new ConcurrentQueue<Task<HttpContext?>>();
        using var over = new SemaphoreSlim(0);
        await using WebApplication app = await StartAsync(model, services =>
        {
            services.AddHttpContextAccessor();
            if (factory == ".NET's")
                services.AddSingleton<IHttpContextFactory, DefaultHttpContextFactory>();
            else if (factory != "none")
                services.AddSingleton<IHttpContextFactory, Plain>();
        }, app =>
        {
            var accessor = app.Services.GetRequiredService<IHttpContextAccessor>();
            app.Run(async context =>
            {
                contexts.Enqueue(context);
                Assert.Same(context, accessor.HttpContext);
                await Task.Yield();
                Assert.Same(context, accessor.HttpContext);
                strays.Enqueue(Task.Run(async () =>
                {
                    await over.WaitAsync();
                    return accessor.HttpContext;
                }));
                context.Response.Headers["X-Services"] = context.RequestServices.GetRequiredService<IServer>().GetType().Name;
                await context.Response.WriteAsync($"{context.Request.Method} {context.Request.Path}");
            });
        }, before: factory == "before");
        using var connection = new RawConnection(PortOf(app));
        for (int i = 0; i < 20; i++)
        {
            connection.Send($"GET /{i} HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse answer = connection.ReadResponse();
            Assert.Equal((200, $"GET /{i}", nameof(HttpAsmServer)), (answer.Status, answer.Text, answer.Field("X-Services")));
        }
        Assert.Equal(20, contexts.Distinct(ReferenceEqualityComparer.Instance).Count());
        Assert.All(contexts, context => Assert.Equal(factory == "none", context is IServedRequest));
        Assert.Equal(factory is "before" or "after" ? 20 : 0, (app.Services.GetRequiredService<IHttpContextFactory>() as Plain)?.Made ?? 0);
        await app.StopAsync(Ct);
        over.Release(20);
        Assert.All(await Task.WhenAll(strays), Assert.Null);
    }

    /// <summary>A factory of an app's own, as they are: .NET's HttpContext over the features.</summary>
    /// <param name="services">The app's services.</param>
    private sealed class Plain(IServiceProvider services) : IHttpContextFactory
    {
        /// <summary>.NET's own.</summary>
        private readonly DefaultHttpContextFactory _inner = new(services);

        /// <summary>How many it made.</summary>
        public int Made;

        /// <inheritdoc/>
        public HttpContext Create(IFeatureCollection featureCollection)
        {
            Interlocked.Increment(ref Made);
            return _inner.Create(featureCollection);
        }

        /// <inheritdoc/>
        public void Dispose(HttpContext httpContext) => _inner.Dispose(httpContext);
    }

    /// <summary>The server's factory gives features that are no request of the server's to .NET's own: an app that a test runs in memory, with another server in this
    /// one's place, finds what it always found.</summary>
    [Fact]
    public void AnotherServersRequestsGetDotNetsOwn()
    {
        ServiceProvider services = new ServiceCollection().AddOptions().AddHttpContextAccessor().BuildServiceProvider();
        var accessor = services.GetRequiredService<IHttpContextAccessor>();
        var factory = new ServerHttpContextFactory(services);
        var features = new FeatureCollection();
        HttpContext context = factory.Create(features);
        Assert.Same(features, Assert.IsType<DefaultHttpContext>(context).Features);
        Assert.Same(services.GetRequiredService<IServiceScopeFactory>(), ((DefaultHttpContext)context).ServiceScopeFactory);
        Assert.Same(context, accessor.HttpContext);
        factory.Dispose(context);
        Assert.Null(accessor.HttpContext);
        Assert.Throws<ArgumentNullException>(() => factory.Create(null!));
        Assert.Throws<ArgumentNullException>(() => new ServerHttpContextFactory(null!));
    }

    // ---- what a request costs, and what hosting lends -----------------------------------------------------------

    /// <summary>
    /// A small answer takes next to no memory: the HttpContext, its request, its response and its writer, 128 octets in all, and nothing of hosting's. With a new one of .NET's own a
    /// request took some 550, and over HTTP/2 a twelfth more processor time for it. Counted by the thread that runs the requests, once everything is warm.
    /// </summary>
    /// <param name="model">The model: "inlined" or "ring" (one thread runs all requests in either).</param>
    /// <returns>The test.</returns>
    [Theory]
    [InlineData("inlined"), InlineData("ring")]
    public async Task ASmallAnswerTakesNextToNoMemory(string model)
    {
        Platform.RequireLinuxX64();
        long before = 0;
        int thread = 0;
        var taken = new List<long>();
        await using WebApplication app = await StartAsync(model, services => { }, app => app.Run(context =>
        {
            long now = GC.GetAllocatedBytesForCurrentThread();
            if (Environment.CurrentManagedThreadId == thread)
                taken.Add(now - before);
            thread = Environment.CurrentManagedThreadId;
            before = GC.GetAllocatedBytesForCurrentThread();
            context.Response.ContentType = "text/plain";
            context.Response.ContentLength = 2;
            return context.Response.WriteAsync(context.Request.Host.HasValue && context.Request.Path.HasValue ? "ok" : "no");
        }));
        using var connection = new RawConnection(PortOf(app));
        for (int i = 0; i < 400; i++)
        {
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\nAccept: */*\r\n\r\n");
            Assert.Equal("ok", connection.ReadResponse().Text);
        }
        // (The list's own growth is in some of them, and whatever .NET does for itself while it compiles: the one in the middle has none of it.)
        Assert.InRange(taken.Order().ElementAt(taken.Count / 2), 96, 160);
    }

    /// <summary>
    /// Hosting finds its own object for a request again with the next one where it had taken it down whole, and nowhere else: not where setting it up or taking it down threw, not where the
    /// app was lent a part of it, and not where another factory made the HttpContext, which hangs on it. A stand-in for hosting goes through all of these in an order by chance and
    /// notes whenever it finds another object than it should.
    /// </summary>
    /// <returns>The test.</returns>
    [Fact]
    public async Task HostingFindsItsObjectAgainWhereItIsWhole()
    {
        Platform.RequireLinuxX64();
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        builder.WebHost.UseHttpAsm(options =>
        {
            options.Listen(IPAddress.Loopback, 0);
            options.Workers = 1;
            options.ExecutionModel = HttpAsmExecutionModel.Inlined;             // (so a request is over before the next one of its connection begins)
        });
        builder.Services.Configure<FormOptions>(options => options.ValueCountLimit = 77);
        await using WebApplication app = builder.Build();
        var hosting = new Hosting(Assert.IsType<ServerHttpContextFactory>(app.Services.GetRequiredService<IHttpContextFactory>()));
        await app.Services.GetRequiredService<IServer>().StartAsync(hosting, Ct);
        using (var connection = new RawConnection(PortOf(app)))
            for (int i = 0; i < 700; i++)
            {
                connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
                int status = connection.ReadResponse().Status;
                Assert.True(status == (hosting.Ends is How.IsNotSetUp or How.Fails ? 500 : 200), $"request {i + 1}, one that {hosting.Ends}, got {status}: {hosting.Failed}");
            }
        await app.Services.GetRequiredService<IServer>().StopAsync(Ct);
        Assert.Empty(hosting.Wrong);
        // (Each way came many times, and the object did go on in between.)
        Assert.All(Enum.GetValues<How>(), how => Assert.InRange(hosting.Came.Count(came => came == how), 50, 700));
        Assert.InRange(hosting.FoundAgain, 50, 400);
    }

    /// <summary>How a request goes for the stand-in for hosting.</summary>
    private enum How
    {
        /// <summary>All goes well.</summary>
        IsWhole,
        /// <summary>The app fails, which hosting hears of as it takes its object down, and does so.</summary>
        Fails,
        /// <summary>Setting hosting's object up throws, with half of the request in it.</summary>
        IsNotSetUp,
        /// <summary>Taking it down throws, with the request still in it.</summary>
        IsNotTakenDown,
        /// <summary>The app is lent hosting's activity.</summary>
        LendsTheActivity,
        /// <summary>The app is lent the metrics' tags.</summary>
        LendsTheTags,
        /// <summary>Another factory makes the HttpContext, which hosting would use again.</summary>
        HasAnothersContext,
    }

    /// <summary>A stand-in for hosting, which keeps its object for a request where the server offers a place for it, as ASP.NET Core's own does.</summary>
    /// <param name="factory">Makes the HttpContexts.</param>
    private sealed class Hosting(ServerHttpContextFactory factory) : IHttpApplication<Hosting.Own>
    {
        /// <summary>Hosting's object for a request.</summary>
        internal sealed class Own
        {
            /// <summary>The request's HttpContext.</summary>
            public HttpContext Http = null!;
        }

        /// <summary>Chooses how the next request goes.</summary>
        private readonly Random _random = new(5);
        /// <summary>What the next request should find with each of the server's contexts: an object that was taken down whole, or nothing.</summary>
        private readonly Dictionary<object, Own?> _whole = new(ReferenceEqualityComparer.Instance);
        /// <summary>What serves the request.</summary>
        private object _behind = null!;

        /// <summary>How the request that is under way goes, or the last one went.</summary>
        public How Ends { get; private set; }
        /// <summary>How each request went.</summary>
        public List<How> Came { get; } = [];
        /// <summary>How often an object was found again.</summary>
        public int FoundAgain { get; private set; }
        /// <summary>What was not as it should be.</summary>
        public List<string> Wrong { get; } = [];
        /// <summary>What the last request failed with, as hosting hears of it (null: it did not).</summary>
        public Exception? Failed { get; private set; }

        /// <summary>Sets a request up.</summary>
        /// <param name="contextFeatures">Its features.</param>
        /// <returns>The object.</returns>
        /// <exception cref="InvalidOperationException">The request is one of those that cannot be set up.</exception>
        public Own CreateContext(IFeatureCollection contextFeatures)
        {
            How before = Ends;
            Came.Add(Ends = (How)_random.Next(7));
            _behind = ((IServedRequest)contextFeatures).Behind;
            var place = (IHostContextContainer<Own>)contextFeatures;
            if (!ReferenceEquals(_whole.GetValueOrDefault(_behind), place.HostContext))
                Wrong.Add($"request {Came.Count}, behind one that {before}: {(place.HostContext is null ? "nothing where an object should be" : "an object that is not whole")}");
            _whole[_behind] = null;
            if (place.HostContext is not null)
                FoundAgain++;
            Own own = place.HostContext ??= new Own();
            own.Http = Ends == How.HasAnothersContext ? new DefaultHttpContext(contextFeatures) : factory.Create(contextFeatures);
            if (Ends == How.LendsTheActivity)
                contextFeatures.Set<IHttpActivityFeature>(new Lent());
            if (Ends == How.LendsTheTags)
                contextFeatures.Set<IHttpMetricsTagsFeature>(new Lent());
            return Ends == How.IsNotSetUp ? throw new InvalidOperationException("a listener threw") : own;
        }

        /// <summary>Runs the app: it answers, or fails. And whatever .NET's own HttpContext makes for the server's is what that one finds, whichever is asked first.</summary>
        /// <param name="context">The request.</param>
        /// <returns>The app's task.</returns>
        /// <exception cref="InvalidOperationException">The app fails.</exception>
        public Task ProcessRequestAsync(Own context)
        {
            if (context.Http is AppHttpContext<Own> ours
                && !(ours.DotNets.FormOptions.ValueCountLimit == 77 && ours.DotNets.RequestServices is { } services && ReferenceEquals(services, ours.RequestServices)
                    && ReferenceEquals(ours.DotNets.Items, ours.Items) && ReferenceEquals(ours.DotNets.User, ours.User) && ReferenceEquals(ours.DotNets.Request.Query, ours.Request.Query)))
                Wrong.Add($"request {Came.Count}: .NET's own HttpContext finds something else");
            return Ends == How.Fails ? throw new InvalidOperationException("the app fails") : context.Http.Response.WriteAsync("ok");
        }

        /// <summary>Takes a request down.</summary>
        /// <param name="context">The request.</param>
        /// <param name="exception">What the app failed with.</param>
        /// <exception cref="InvalidOperationException">The request is one of those that cannot be taken down.</exception>
        public void DisposeContext(Own context, Exception? exception)
        {
            Failed = exception;
            if (Ends == How.IsNotTakenDown)
                throw new InvalidOperationException("a listener threw");
            factory.Dispose(context.Http);
            if (Ends is How.IsWhole or How.Fails)
                _whole[_behind] = context;
        }

        /// <summary>What an app is lent.</summary>
        private sealed class Lent : IHttpActivityFeature, IHttpMetricsTagsFeature
        {
            /// <inheritdoc/>
            public Activity Activity { get; set; } = null!;
            /// <inheritdoc/>
            public ICollection<KeyValuePair<string, object?>> Tags { get; } = [];
            /// <inheritdoc/>
            public bool MetricsDisabled { get; set; }
        }
    }

    /// <summary>
    /// What hosting lends an app of its own object for a request, the activity and the metrics' tags, is that request's alone, though hosting's object is used again where nothing
    /// was lent: who keeps such a feature finds nothing of the next request's there.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task WhatHostingLendsIsOneRequestsAlone(string model)
    {
        Platform.RequireLinuxX64();
        using var activities = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "Microsoft.AspNetCore",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
        };
        using var meters = new MeterListener { InstrumentPublished = (instrument, listener) => { if (instrument.Meter.Name == "Microsoft.AspNetCore.Hosting") listener.EnableMeasurementEvents(instrument); } };
        var kept = new List<(IHttpActivityFeature Activity, IHttpMetricsTagsFeature Tags)>();
        var behind = new List<object>();
        bool listens = false;
        await using WebApplication app = await StartAsync(model, services => { }, app => app.Run(context =>
        {
            behind.Add(((IServedRequest)context).Behind);
            if (listens)
            {
                kept.Add((context.Features.GetRequiredFeature<IHttpActivityFeature>(), context.Features.GetRequiredFeature<IHttpMetricsTagsFeature>()));
                kept[^1].Tags.Tags.Add(new KeyValuePair<string, object?>("number", kept.Count));
            }
            return context.Response.WriteAsync("ok");
        }));
        using var connection = new RawConnection(PortOf(app));
        for (int i = 0; i < 40; i++)
        {
            if (i == 10)
            {
                ActivitySource.AddActivityListener(activities);
                meters.Start();
                listens = true;
            }
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("ok", connection.ReadResponse().Text);
        }
        Assert.Equal(30, kept.Count);
        Assert.True(behind.Skip(10).Distinct(ReferenceEqualityComparer.Instance).Count() < 20, "hardly two requests had the same context, so this proved nothing");
        Assert.Equal(30, kept.Select(each => each.Activity).Distinct(ReferenceEqualityComparer.Instance).Count());
        Assert.Equal(30, kept.Select(each => each.Tags).Distinct(ReferenceEqualityComparer.Instance).Count());
        Assert.All(kept, each => Assert.True(each.Tags.Tags.Count <= 1, "another request's tags"));
    }

    /// <summary>
    /// A listener of the app's that throws while hosting sets a request up spoils that request alone: it is answered 500, and what hosting had noted of it by then, its activity among
    /// that, is not the next request's, whose end would close it.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AListenerThatThrowsSpoilsItsOwnRequestAlone(string model)
    {
        Platform.RequireLinuxX64();
        var stopped = new ConcurrentQueue<Activity>();
        var kept = new List<Activity?>();
        using var activities = new ActivityListener
        {
            ShouldListenTo = source => source.Name == "Microsoft.AspNetCore",
            Sample = (ref ActivityCreationOptions<ActivityContext> _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = stopped.Enqueue,
        };
        ActivitySource.AddActivityListener(activities);
        await using WebApplication app = await StartAsync(model, services => { }, app => app.Run(context =>
        {
            kept.Add(context.Features.Get<IHttpActivityFeature>()?.Activity);
            return context.Response.WriteAsync("ok");
        }));
        using var thrower = new Thrower();
        using IDisposable listens = app.Services.GetRequiredService<DiagnosticListener>().Subscribe(thrower);
        using var connection = new RawConnection(PortOf(app));
        for (int round = 1; round <= 10; round++)
        {
            thrower.Throws = true;
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            RawResponse spoiled = connection.ReadResponse();
            Assert.Equal((500, ""), (spoiled.Status, spoiled.Text));
            Activity? unfinished = thrower.Seen;
            Assert.NotNull(unfinished);
            connection.Send("GET / HTTP/1.1\r\nHost: t\r\n\r\n");
            Assert.Equal("ok", connection.ReadResponse().Text);
            Assert.True(SpinWait.SpinUntil(() => stopped.Count >= round, 5000), "the request that was answered did not end");
            Assert.DoesNotContain(unfinished, stopped);
            Assert.DoesNotContain(unfinished, kept);
        }
        Assert.Equal(10, stopped.Count);
    }

    /// <summary>A listener that throws as a request begins, once each time that it is told to.</summary>
    private sealed class Thrower : IObserver<KeyValuePair<string, object?>>, IDisposable
    {
        /// <summary>Whether the next request is spoiled.</summary>
        public volatile bool Throws;

        /// <summary>The activity of the last request that was.</summary>
        public Activity? Seen;

        /// <summary>Hosting tells what happens.</summary>
        /// <param name="value">What, and the HttpContext.</param>
        /// <exception cref="InvalidOperationException">A request begins, and is to be spoiled.</exception>
        public void OnNext(KeyValuePair<string, object?> value)
        {
            if (!Throws || value.Key != "Microsoft.AspNetCore.Hosting.BeginRequest")
                return;
            Throws = false;
            Seen = Activity.Current;
            throw new InvalidOperationException("the listener's own failure");
        }

        /// <inheritdoc/>
        public void OnError(Exception error) { }

        /// <inheritdoc/>
        public void OnCompleted() { }

        /// <inheritdoc/>
        public void Dispose() => Throws = false;
    }

    // ---- the server -------------------------------------------------------------------------------------------

    /// <summary>An app on this server, started.</summary>
    /// <param name="model">The model.</param>
    /// <param name="register">Adds to its services.</param>
    /// <param name="map">Makes the app.</param>
    /// <param name="before">Whether the services come before the server.</param>
    /// <returns>The app.</returns>
    /// <exception cref="Exception">Whatever starting it throws.</exception>
    private static async Task<WebApplication> StartAsync(string model, Action<IServiceCollection> register, Action<WebApplication> map, bool before = false)
    {
        WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
        if (before)
            register(builder.Services);
        builder.WebHost.UseHttpAsm(options =>
        {
            options.Listen(IPAddress.Loopback, 0);
            options.Workers = 1;
            options.ExecutionModel = model == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
            options.OffloadToThreadPool = model == "ringpool";
        });
        if (!before)
            register(builder.Services);
        WebApplication app = builder.Build();
        map(app);
        await app.StartAsync(Ct);
        return app;
    }

    /// <summary>The port that an app listens on.</summary>
    /// <param name="app">The app, started.</param>
    /// <returns>The port.</returns>
    private static int PortOf(WebApplication app) =>
        new Uri(app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single()).Port;
}
