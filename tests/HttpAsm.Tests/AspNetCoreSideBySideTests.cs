using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using HttpAsm.AspNetCore.Kestrel;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using AppRequest = Microsoft.AspNetCore.Http.HttpRequest;
using AppResponse = Microsoft.AspNetCore.Http.HttpResponse;

namespace HttpAsm.Tests;

/// <summary>
/// The ASP.NET Core server beside Kestrel: one app on both, the same octets sent to both, and everything compared that the app
/// saw, answered, and found behind its answer. The app tells all it can ask of a request and bends most of it - its path, its
/// headers, its body, its features, its answer's fields - so whatever a server leaves over from one request stands in what the
/// app tells of the next: the server uses its contexts again, as Kestrel does its own.
/// </summary>
/// <remarks>
/// <para>Where the two may differ is said in one place each: <see cref="Compared"/> for the answers' fields, and <see
/// cref="Tell"/> for the letters' case of names, which Kestrel writes its own way.</para>
/// <para>Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason: ASP.NET Core apps started beside other
/// tests starve those that look at the clock.</para>
/// </remarks>
[Collection(nameof(SerialCollection))]
public sealed class AspNetCoreSideBySideTests
{
    /// <summary>Every way the server runs an app, as in <see cref="AspNetCoreServerTests.Models"/>.</summary>
    public static TheoryData<string> Models => AspNetCoreServerTests.Models;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>What a request sets for the code it calls, and no other request may find.</summary>
    private static readonly AsyncLocal<string?> s_ambient = new();

    /// <summary>
    /// Over HTTP/1.1, one request after the other on a few connections: the app sees and answers the same on both servers, for
    /// every request behind every other.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AnswersAsKestrelDoes(string model)
    {
        Platform.RequireLinuxX64();
        await using var kestrel = await Served.StartAsync(null);
        await using var ours = await Served.StartAsync(model);
        Random random = Chooser(0, 1);
        int contradicting = 0;
        var connections = new Dictionary<(Served, int), RawConnection>();
        try
        {
            for (int number = 1; number <= 700; number++)
            {
                (byte[] request, bool head) = Written(Chooser(number, 0));
                int which = random.Next(3);
                contradicting += request.AsSpan().IndexOf("http://localhost/"u8) >= 0 && request.AsSpan().IndexOf("Host: example.org"u8) >= 0 ? 1 : 0;
                RawResponse Asked(Served server)
                {
                    if (!connections.TryGetValue((server, which), out RawConnection? connection))
                        connections[(server, which)] = connection = new RawConnection(server.Port, local: IPAddress.Parse($"127.0.0.{which + 2}"));
                    server.Number = number;             // (which request it is: not in the request, for asking it would read its headers)
                    connection.Send(request);
                    RawResponse response = connection.ReadResponse(head);
                    if (string.Equals(response.Field("Connection"), "close", StringComparison.OrdinalIgnoreCase))
                    {
                        connection.Dispose();
                        connections.Remove((server, which));
                    }
                    return response;
                }
                RawResponse expected = Asked(kestrel), said = Asked(ours);
                string at = $"request {number}: {Encoding.Latin1.GetString(request).Split("\r\n\r\n")[0]}\n";
                Assert.Equal(at + Compared(expected.Status, expected.Fields, expected.Text), at + Compared(said.Status, said.Fields, said.Text));
            }
            Assert.True(contradicting > 3, $"{contradicting} requests named one host in their target and another in their Host");
        }
        finally
        {
            foreach (RawConnection connection in connections.Values)
                connection.Dispose();
        }
        await SameBehind(kestrel, ours);
    }

    /// <summary>
    /// Over HTTP/2, eight requests at a time on one connection, some of which wait before they answer: the same, with contexts
    /// that are in use beside each other and end on other threads than they began on.
    /// </summary>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AnswersAsKestrelDoesOverHttp2(string model)
    {
        Platform.RequireLinuxX64();
        await using var kestrel = await Served.StartAsync(null);
        await using var ours = await Served.StartAsync(model);
        const int Rounds = 60, AtOnce = 8;
        var answers = new Dictionary<Served, List<string>> { [kestrel] = [], [ours] = [] };
        foreach (Served server in new[] { kestrel, ours })
        {
            using var c = H2Connection.From(IPAddress.Parse("127.0.0.9"), server.PortOfHttp2);
            c.SendU32(H2Connection.WindowUpdate, 0, 1 << 30);       // (the client reads on, and says so once for all)
            for (int round = 0; round < Rounds; round++)
            {
                for (int i = 0; i < AtOnce; i++)
                {
                    int number = 10_000 + round * AtOnce + i, stream = 1 + 2 * (round * AtOnce + i);
                    Random random = Chooser(number, 0);
                    byte[] body = random.Next(3) == 0 ? Content(random) : [];
                    (string, string)[] fields = [("x-number", number.ToString()), .. Lines(random).Select(line => (line.Name.ToLowerInvariant(), line.Value))];
                    c.SendRequest(stream, body.Length == 0, body.Length == 0 ? "GET" : "POST", Pick(random, s_targets), fields);
                    if (body.Length != 0)
                        c.SendFrame(H2Connection.Data, H2Connection.EndStream, stream, body);
                }
                for (int i = 0; i < AtOnce; i++)
                {
                    int number = round * AtOnce + i;
                    H2Response response = c.ReadResponse(1 + 2 * number);
                    answers[server].Add($"request {10_000 + number}\n" + Compared(response.Status, response.Fields.Select(field => (field.Name, field.Value)), Encoding.UTF8.GetString(response.Body)));
                }
            }
        }
        for (int i = 0; i < Rounds * AtOnce; i++)
            Assert.Equal(answers[kestrel][i], answers[ours][i]);
        await SameBehind(kestrel, ours);
    }

    /// <summary>
    /// Over HTTP/3 the same, eight requests at a time on one connection: with TLS below it, another framing and another compression of the headers, an app sees and answers what it does on Kestrel.
    /// </summary>
    /// <remarks>Kestrel's HTTP/3 needs Microsoft's msquic: tests/interop/run.sh runs this where there is one.</remarks>
    /// <param name="model">The model: "inlined", "ring" (the taker runs it) or "ringpool" (the thread pool does).</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Models))]
    public async Task AnswersAsKestrelDoesOverHttp3(string model)
    {
        AspNetCoreApp.RequireHttp3Of("kestrel");
        await using var kestrel = await Served.StartAsync(null, http3: true);
        await using var ours = await Served.StartAsync(model, http3: true);
        const int Rounds = 60, AtOnce = 8;
        var answers = new Dictionary<Served, List<string>> { [kestrel] = [], [ours] = [] };
        foreach (Served server in new[] { kestrel, ours })
        {
            using Http3Visitor visitor = Http3Visitor.Connect(server.PortOfHttp3);
            for (int round = 0; round < Rounds; round++)
            {
                var asked = new List<(int Number, ulong Stream)>();
                for (int i = 0; i < AtOnce; i++)
                {
                    int number = 20_000 + round * AtOnce + i;
                    Random random = Chooser(number, 0);
                    byte[] body = random.Next(3) == 0 ? Content(random) : [];
                    (string, string)[] fields = [("x-number", number.ToString()), .. Lines(random).Select(line => (line.Name.ToLowerInvariant(), line.Value))];
                    asked.Add((number, visitor.Wire.Send(H3Client.Request(body.Length == 0 ? "GET" : "POST", Pick(random, s_targets), fields), body)));
                }
                foreach ((int number, ulong stream) in asked)
                {
                    H3Answer answer = visitor.Wire.Await(stream, 10_000);
                    answers[server].Add($"request {number}\n" + (answer.Reset is { } code ? $"reset 0x{code:x}" : Compared(answer.Code, answer.Head!.Select(static field => (field.Name, field.Value)), answer.Text)));
                }
            }
        }
        for (int i = 0; i < Rounds * AtOnce; i++)
            Assert.Equal(answers[kestrel][i], answers[ours][i]);
        await SameBehind(kestrel, ours);
    }

    // ---- the app -------------------------------------------------------------------------------------------

    /// <summary>
    /// The app: tells what it finds, by its request's number in one of many ways, then bends what it can and answers in one of
    /// many ways. All that it does hangs on the number alone, so both servers' apps do the same.
    /// </summary>
    /// <param name="context">The request.</param>
    /// <param name="server">The server it came to.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="InvalidOperationException">For some requests: an app that fails.</exception>
    private static async Task Tell(HttpContext context, Served server)
    {
        AppRequest request = context.Request;
        AppResponse response = context.Response;
        int number = server.IsMultiplexed(context) ? int.Parse(request.Headers["X-Number"]!) : server.Number;
        Random random = Chooser(number, 1);
        var told = new StringBuilder();

        // What must be new with each request.
        told.Append($"{response.StatusCode} {response.HasStarted} {response.Headers.Count} {response.ContentType} {response.ContentLength} {context.Items.Count} {context.GetEndpoint()} {request.RouteValues.Count} ")
            .Append($"{context.Features.Get<Marker>()} {context.Items["ambient"]} {context.Features.Get<IHttpResponseFeature>()!.ReasonPhrase}\n");
        context.Items["marker"] = number;
        context.Features.Set(new Marker(number));

        // Who asks, or not before the answer has left.
        if (random.Next(2) == 0)
            told.Append(Client(context, server));

        // The request line.
        told.Append($"{request.Method} {request.PathBase}|{request.Path}|{request.QueryString} {context.Features.Get<IHttpRequestFeature>()!.RawTarget} {request.Protocol} {request.Scheme} {request.IsHttps}\n");

        // The headers: names asked for, all of them, changed or replaced, or not touched before the answer has left.
        int way = random.Next(6);
        if (way != 0)
            Ask(request, told);
        if (way == 1)
            All(request, told);
        if (way == 2)
        {
            request.Headers["X-A"] = "changed";
            request.Headers.Remove("Accept");
            request.Headers.Append("X-Test", "more");
            All(request, told);
        }
        if (way == 3)
        {
            context.Features.Get<IHttpRequestFeature>()!.Headers = new HeaderDictionary { ["X-A"] = "another's" };
            Ask(request, told);
        }

        // The content: read in one way or another, or not asked for before the answer has left.
        // (Over HTTP/3 Kestrel says that every request may have some, a GET without any too, for it is asked before it knows: AspNetCoreHttp3Tests.ARequestWithoutContentSaysSo.)
        if (server.PortOf(context) != server.PortOfHttp3)
            told.Append($"{context.Features.Get<IHttpRequestBodyDetectionFeature>()!.CanHaveBody} ");
        int reads = random.Next(4);
        if (reads != 0)
            told.Append($"{request.Body.CanSeek} ");
        if (random.Next(5) == 0)
        {
            told.Append(Refused(() => request.Body.ReadByte()));
            request.Body.Dispose();                     // (what a StreamReader over it does; it stays readable)
        }
        if (random.Next(5) == 0)
        {
            context.Features.Get<IHttpBodyControlFeature>()!.AllowSynchronousIO = true;
            told.Append($"{request.Body.Read(new byte[1], 0, 1)} ");
        }
        if (reads == 1)
            request.EnableBuffering();
        if (reads != 0)
        {
            using var content = new MemoryStream();
            byte[] piece = new byte[random.Next(1, 700)];
            for (int n; (n = await request.Body.ReadAsync(piece)) > 0;)
            {
                content.Write(piece, 0, n);
                if (reads == 2 && content.Length > 500)
                    break;                              // (the rest is not read)
            }
            if (reads != 2)                             // (how much a read gives is the server's own business)
                told.Append($"{content.Length} octets, {Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(content.ToArray()))[..12]}\n");
        }

        // The answer's status and fields.
        int status = random.Next(12) switch { 0 => 404, 1 => 204, 2 => 304, 3 => 201, 4 => 500, 5 => 299, _ => 200 };
        response.StatusCode = status;
        for (int i = random.Next(5); i > 0; i--)
        {
            string name = Pick(random, s_answers);
            switch (random.Next(5))
            {
                case 0: response.Headers.Append(name, "appended"); break;
                case 1: response.Headers.Remove(name); break;
                case 2: response.Headers[name] = new StringValues(["one", "two"]); break;
                case 3: response.Headers[name] = ""; break;
                default: response.Headers[name] = "of " + number; break;
            }
        }
        if (random.Next(15) == 0)
            for (int i = 0; i < 25; i++)
                response.Headers[$"X-Many-{i}"] = i.ToString();
        if (random.Next(3) == 0)
            response.ContentType = Pick(random, ["text/plain", "application/json; charset=utf-8", "text/html"]);
        if (random.Next(4) == 0)
            told.Append($"{response.Headers.Count} {string.Join(",", response.Headers.Select(pair => pair.Key.ToLowerInvariant()).Order(StringComparer.Ordinal))}\n");
        if (random.Next(4) == 0)
            response.OnStarting(() =>
            {
                response.Headers["X-Starting"] = $"{response.Headers.Count}";
                return Task.CompletedTask;
            });
        if (random.Next(2) == 0)
        {
            Interlocked.Increment(ref server.Owed);
            response.OnCompleted(() => Behind(context, server, number, reads));
        }

        // What the next request must not find changed.
        if (random.Next(3) == 0)
        {
            request.Path = "/changed";
            request.PathBase = "/base";
            request.QueryString = new QueryString("?changed");
            request.Method = "CHANGED";
            request.Scheme = "changed";
            request.Protocol = "HTTP/0.9";
            context.Features.Get<IHttpRequestFeature>()!.RawTarget = "changed";
            request.RouteValues["changed"] = "yes";
            context.SetEndpoint(new Endpoint(null, null, "changed"));
        }
        if (random.Next(3) == 0)
        {
            context.Connection.RemoteIpAddress = random.Next(2) == 0 ? null : IPAddress.Parse("203.0.113.7");
            context.Connection.RemotePort = 0;
            context.Connection.LocalIpAddress = null;
            context.Connection.LocalPort = 1;
            context.Connection.Id = "changed";
        }
        if (random.Next(10) == 0)
            context.Features.Get<IHttpResponseFeature>()!.ReasonPhrase = "Changed";
        if (server.IsMultiplexed(context) && random.Next(3) == 0)
            await Task.Delay(random.Next(1, 4));
        if (random.Next(20) == 0)
            throw new InvalidOperationException("the app's own failure");

        // The answer's content, by one of the ways there are.
        if (status is 204 or 304)
            return;
        string refused = "";
        byte[] text = Encoding.UTF8.GetBytes(told.ToString() + (random.Next(8) == 0 ? new string('+', 9000) : ""));
        response.ContentLength = text.Length;           // (or Kestrel sends chunks, which the tests' client does not read)
        switch (random.Next(5))
        {
            case 0:
                await response.WriteAsync(Encoding.UTF8.GetString(text));
                break;
            case 4:
                refused = Refused(() => response.Body.Write(text, 0, text.Length));     // (allowed for one request in five)
                if (!response.HasStarted)
                    await response.Body.WriteAsync(text);
                break;
            case 1:
                await response.Body.WriteAsync(text.AsMemory(0, text.Length / 2));
                await response.Body.FlushAsync();
                await response.Body.WriteAsync(text.AsMemory(text.Length / 2));
                break;
            case 2:
                text.CopyTo(response.BodyWriter.GetSpan(text.Length));
                response.BodyWriter.Advance(text.Length);
                await response.BodyWriter.FlushAsync();
                break;
            default:
                await response.StartAsync();
                for (int at = 0; at < text.Length; at += 1000)
                    await response.BodyWriter.WriteAsync(text.AsMemory(at, Math.Min(1000, text.Length - at)));
                break;
        }
        // Once it has started, its headers are what they were.
        refused += Refused(() => response.Headers["X-Late"] = "late") + Refused(() => response.StatusCode = 299) + Refused(() => response.OnStarting(() => Task.CompletedTask));
        server.Late[number] = refused;
    }

    /// <summary>
    /// Behind the answer, when the client has its next request on the way and the worker's memory may be that one's: the request
    /// says what it said, whether it was asked before or not, and its content is closed.
    /// </summary>
    /// <param name="context">The request.</param>
    /// <param name="server">The server it came to.</param>
    /// <param name="number">Its number.</param>
    /// <param name="reads">How the app read its content.</param>
    /// <returns>The callback.</returns>
    private static async Task Behind(HttpContext context, Served server, int number, int reads)
    {
        if (number % 3 != 0)
            await Task.Delay(number % 3);
        var told = new StringBuilder($"{context.Request.Method} {context.Request.Path} {context.Response.StatusCode} {context.Response.HasStarted} {context.Items["marker"]} {reads} ");
        Ask(context.Request, told);
        told.Append(Client(context, server));
        if (number % 2 == 0)
            All(context.Request, told);
        try
        {
            told.Append($"{await context.Request.Body.ReadAsync(new byte[1])} octets read");
        }
        catch (Exception e)
        {
            told.Append(e.GetType().Name);
        }
        server.Behind[number] = told.ToString();
    }

    /// <summary>What a request's connection says of its two ends, as far as it is the same on both servers: the client's port, the
    /// server's and the connection's id are not, so it is said whether they are what the server has there by itself.</summary>
    /// <param name="context">The request.</param>
    /// <param name="server">The server it came to.</param>
    /// <returns>The text.</returns>
    private static string Client(HttpContext context, Served server)
    {
        ConnectionInfo connection = context.Connection;
        return $"{connection.RemoteIpAddress} {connection.RemotePort != 0} {connection.LocalIpAddress} {connection.LocalPort == server.PortOf(context)} {(connection.Id == "changed" ? "changed" : connection.Id.Length != 0)}\n";
    }

    /// <summary>Asks a request for some names, and says what it answers.</summary>
    /// <param name="request">The request.</param>
    /// <param name="told">Takes what it says.</param>
    private static void Ask(AppRequest request, StringBuilder told) =>
        told.Append($"{request.Host.Value} {request.ContentType} {request.ContentLength} {request.Headers.Accept.Count} {Said(request.Headers["x-a"])} {Said(request.Headers.UserAgent)} ")
            .Append($"{Said(request.Headers["X-Empty"])} {Said(request.Headers["X-Name"])} {request.Headers.ContainsKey("X-Test")} {request.Headers.TryGetValue("Cookie", out StringValues cookies)} {Said(cookies)}\n");

    /// <summary>Goes through all of a request's headers.</summary>
    /// <param name="request">The request.</param>
    /// <param name="told">Takes what they are, in the order of their names, whose letters Kestrel writes as they are registered.</param>
    private static void All(AppRequest request, StringBuilder told) =>
        told.Append($"{request.Headers.Count}: {string.Join("; ", request.Headers.Select(pair => $"{pair.Key.ToLowerInvariant()}={Said(pair.Value)}").Order(StringComparer.Ordinal))}\n");

    /// <summary>Values as text: how many, and each.</summary>
    /// <param name="values">The values.</param>
    /// <returns>The text.</returns>
    private static string Said(StringValues values) => $"[{values.Count}: {string.Join("|", values.ToArray())}]";

    /// <summary>What becomes of a change behind the answer's start.</summary>
    /// <param name="change">The change.</param>
    /// <returns>The exception's name, or that there was none.</returns>
    private static string Refused(Action change)
    {
        try
        {
            change();
            return "taken ";
        }
        catch (Exception e)
        {
            return e.GetType().Name + " ";
        }
    }

    /// <summary>A feature of the app's own.</summary>
    /// <param name="Number">The request that set it.</param>
    private sealed record Marker(int Number);

    // ---- the requests --------------------------------------------------------------------------------------

    /// <summary>
    /// What chooses for one request. The seed is mixed first: the first numbers that Random gives for seeds that follow each other
    /// hang together, so that of 700 requests none had one of two choices beside the other, each of which many had.
    /// </summary>
    /// <param name="number">The request's number.</param>
    /// <param name="side">0: what the client sends; 1: what the app does.</param>
    /// <returns>The same numbers each time.</returns>
    private static Random Chooser(int number, int side)
    {
        uint seed = ((uint)number * 2 + (uint)side + 1) * 0x9E3779B9;
        seed = (seed ^ (seed >> 16)) * 0x85EBCA6B;
        return new Random((int)((seed ^ (seed >> 13)) & int.MaxValue));
    }

    /// <summary>Targets, some of them often: what one request leaves over of its own is used by the next that has the same.</summary>
    private static readonly string[] s_targets =
        [
            "/", "/", "/", "/plain", "/plain", "/plain/path", "/a%20b", "/a%2Fb", "/x/./y/../z", "/caf%C3%A9", "/caf%E9/%C3%A9", "/plain?x=1", "/?q=%20&r", "/?token=secret", "/" + new string('l', 400),
            "/a|b/100%?tags=c|d", "/?q=x^2&p=C:\\temp",       // (what browsers send, though no URI may hold it)
        ];

    /// <summary>The names of the fields that the app sets.</summary>
    private static readonly string[] s_answers = ["X-One", "x-one", "X-Two", "Cache-Control", "ETag", "Vary", "X-Three"];

    /// <summary>A request's field lines, beside Host and those of its content.</summary>
    /// <param name="random">Chooses.</param>
    /// <returns>The lines.</returns>
    private static List<(string Name, string Value)> Lines(Random random)
    {
        (string, string)[] lines =
        [
            ("Accept", "text/html"), ("accept", "*/*"), ("X-A", "a"), ("X-A", "b"), ("x-a", ""), ("X-Empty", ""), ("Cookie", "a=b"), ("User-Agent", "test/1"),
            ("X-Test", new string('t', 300)), ("Authorization", "Basic dGVzdA=="), ("X-B", "a, b"),
            ("X-Name", "Zo\u00c3\u00ab \u00e6\u009d\u00b1"),          // (two letters beyond ASCII, in UTF-8: a Latin-1 letter for each octet, as the clients send them)
        ];
        return [.. lines.Where(_ => random.Next(3) == 0)];
    }

    /// <summary>A content of some hundred to some thousand octets.</summary>
    /// <param name="random">Chooses.</param>
    /// <returns>The octets.</returns>
    private static byte[] Content(Random random)
    {
        byte[] content = new byte[random.Next(1, 4000)];
        random.NextBytes(content);
        return content;
    }

    /// <summary>One request over HTTP/1.1 as its octets.</summary>
    /// <param name="random">Chooses.</param>
    /// <returns>The octets, and whether its answer has no content for it is a HEAD.</returns>
    private static (byte[] Octets, bool Head) Written(Random random)
    {
        string method = Pick(random, ["GET", "GET", "GET", "GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "BREW"]);
        string target = method == "OPTIONS" && random.Next(2) == 0 ? "*" : random.Next(12) == 0 ? "http://localhost/absolute?x" : Pick(random, s_targets);
        var head = new StringBuilder($"{method} {target} HTTP/1.1\r\n");
        head.Append(random.Next(4) == 0 ? "Host: example.org\r\n" : "Host: localhost\r\n");   // (beside a target that names the other)
        foreach ((string name, string value) in Lines(random))
            head.Append($"{name}: {value}\r\n");
        byte[] content = method is "POST" or "PUT" && random.Next(4) != 0 ? Content(random) : [];
        if (content.Length == 0)
        {
            string none = method is not ("POST" or "PUT") ? "\r\n" : random.Next(2) == 0 ? "Content-Length: 0\r\n\r\n" : "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
            return (Encoding.Latin1.GetBytes(head + none), method == "HEAD");
        }
        head.Append(random.Next(2) == 0 ? "Content-Type: application/octet-stream\r\n" : "");
        if (random.Next(2) == 0)
            return ([.. Encoding.Latin1.GetBytes($"{head}Content-Length: {content.Length}\r\n\r\n"), .. content], false);
        int first = random.Next(1, content.Length + 1);
        return ([
            .. Encoding.Latin1.GetBytes($"{head}Transfer-Encoding: chunked\r\n\r\n{first:x}\r\n"), .. content[..first], .. "\r\n"u8,
            .. first < content.Length ? [.. Encoding.Latin1.GetBytes($"{content.Length - first:x}\r\n"), .. content[first..], .. "\r\n"u8] : Array.Empty<byte>(), .. "0\r\n\r\n"u8,
        ], false);
    }

    /// <summary>One of some things.</summary>
    /// <typeparam name="T">What they are.</typeparam>
    /// <param name="random">Chooses.</param>
    /// <param name="from">The things.</param>
    /// <returns>The one.</returns>
    private static T Pick<T>(Random random, T[] from) => from[random.Next(from.Length)];

    // ---- the comparison ------------------------------------------------------------------------------------

    /// <summary>
    /// An answer as far as both servers must agree: its status, the app's fields in the order of their names (several of one name
    /// in their own), its content. Not the fields that each writes for itself: Date, Server, Connection, Alt-Svc, which Kestrel repeats over HTTP/3, and Content-Length, which HttpAsm
    /// sends where Kestrel leaves it out.
    /// </summary>
    /// <param name="status">The status.</param>
    /// <param name="fields">The fields as they came.</param>
    /// <param name="content">The content.</param>
    /// <returns>All of it as text.</returns>
    private static string Compared(int status, IEnumerable<(string Name, string Value)> fields, string content)
    {
        string[] own = ["date", "server", "connection", "content-length", "alt-svc", ":status"];         // (the last a field of HTTP/3's client, and said before)
        return $"{status}\n{string.Join("\n", fields.Select(field => (Name: field.Name.ToLowerInvariant(), field.Value)).Where(field => !own.Contains(field.Name)).OrderBy(field => field.Name, StringComparer.Ordinal).Select(field => $"{field.Name}: {field.Value}"))}\n\n{content}";
    }

    /// <summary>Waits until both servers' apps have told as much behind their answers, and compares it.</summary>
    /// <param name="kestrel">The one.</param>
    /// <param name="ours">The other.</param>
    /// <returns>The comparison.</returns>
    private static async Task SameBehind(Served kestrel, Served ours)
    {
        foreach (Served server in new[] { kestrel, ours })
            for (int i = 0; i < 2000 && server.Behind.Count < Volatile.Read(ref server.Owed); i++)
                await Task.Delay(10, Ct);
        Assert.True(kestrel.Behind.Count > 100, $"{kestrel.Behind.Count} requests were asked behind their answers");
        foreach ((ConcurrentDictionary<int, string> expected, ConcurrentDictionary<int, string> said) in new[] { (kestrel.Behind, ours.Behind), (kestrel.Late, ours.Late) })
            Assert.Equal(expected.OrderBy(pair => pair.Key).Select(pair => $"{pair.Key}: {pair.Value}"), said.OrderBy(pair => pair.Key).Select(pair => $"{pair.Key}: {pair.Value}"));
    }

    // ---- the servers ---------------------------------------------------------------------------------------

    /// <summary>The app on one of the two servers.</summary>
    private sealed class Served : IAsyncDisposable
    {
        /// <summary>The running app.</summary>
        private WebApplication _app = null!;

        /// <summary>What the server had to say of errors.</summary>
        private readonly Errors _errors = new();

        /// <summary>The port for HTTP/1.1.</summary>
        public int Port { get; private set; }

        /// <summary>The port for HTTP/2 without TLS: HttpAsm's is the same one, Kestrel wants one for itself.</summary>
        public int PortOfHttp2 { get; private set; }

        /// <summary>The port for HTTP/3, where there is one: 0 else.</summary>
        public int PortOfHttp3 { get; private set; }

        /// <summary>The number of the request over HTTP/1.1 that is under way: there is one at a time.</summary>
        public volatile int Number;

        /// <summary>How many requests are to be asked behind their answers (<see cref="Behind"/> has those that were).</summary>
        public int Owed;

        /// <summary>What the app found behind its answers, by request.</summary>
        public ConcurrentDictionary<int, string> Behind { get; } = new();

        /// <summary>What became of changes that came too late, by request.</summary>
        public ConcurrentDictionary<int, string> Late { get; } = new();

        /// <summary>Whether a request came over HTTP/2 or HTTP/3, asked in a way that a request cannot have changed.</summary>
        /// <param name="context">The request.</param>
        /// <returns>True when it did.</returns>
        public bool IsMultiplexed(HttpContext context) => context.Items["protocol"] is "HTTP/2" or "HTTP/3";

        /// <summary>The port that a request came to, by the same.</summary>
        /// <param name="context">The request.</param>
        /// <returns>The port.</returns>
        public int PortOf(HttpContext context) => context.Items["protocol"] switch { "HTTP/2" => PortOfHttp2, "HTTP/3" => PortOfHttp3, _ => Port };

        /// <summary>Starts the app.</summary>
        /// <param name="model">HttpAsm's model, or null for Kestrel.</param>
        /// <param name="http3">Whether it has an endpoint for HTTP/3 as well.</param>
        /// <returns>The app, started.</returns>
        /// <exception cref="Exception">Whatever starting the app throws.</exception>
        public static async Task<Served> StartAsync(string? model, bool http3 = false)
        {
            var served = new Served();
            X509Certificate2? certificate = http3 ? HttpsCertificates.Alone("own", ECDsa.Create(ECCurve.NamedCurves.nistP256)) : null;
            // (HTTP/3 alone, for the kernel is to choose the port.)
            void Three(KestrelServerOptions options)
            {
                if (http3)
                    options.Listen(IPAddress.Loopback, 0, listen => listen.UseHttps(certificate!).Protocols = HttpProtocols.Http3);
            }
            // (A host with nothing in it: the middleware that the others bring asks every request for its Host, and none would come
            // whose headers nobody has asked for.)
            WebApplicationBuilder builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions());
            builder.Logging.AddProvider(served._errors);
            if (model is null)
                builder.WebHost.UseKestrelCore().UseKestrelHttpsConfiguration().UseQuic().ConfigureKestrel(options =>
                {
                    options.AllowHostHeaderOverride = true;     // (the target's host counts: RFC 9112 3.2.2. By itself it answers 400)
                    options.Listen(IPAddress.Loopback, 0);
                    options.Listen(IPAddress.Loopback, 0, listen => listen.Protocols = HttpProtocols.Http2);
                    Three(options);
                });
            else
                builder.WebHost.UseHttpAsm(options =>
                {
                    options.AllowHostHeaderOverride = true;     // (as above)
                    options.Listen(IPAddress.Loopback, 0);
                    Three(options);
                    options.Workers = 2;
                    options.ExecutionModel = model == "inlined" ? HttpAsmExecutionModel.Inlined : HttpAsmExecutionModel.SinglethreadDecoupled;
                    options.OffloadToThreadPool = model == "ringpool";
                });
            served._app = builder.Build();
            served._app.Use((context, next) =>
            {
                context.Items["protocol"] = context.Request.Protocol;
                // (Here and not in the app, which is an async method: what one of those sets is gone when it returns, whatever
                // the server does.)
                context.Items["ambient"] = s_ambient.Value;
                s_ambient.Value = "set by " + context.Request.Path;
                return next(context);
            });
            served._app.Run(context => Tell(context, served));
            await served._app.StartAsync(Ct);
            int[] ports = [.. served._app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Select(address => new Uri(address).Port)];
            if (http3)
                (served.PortOfHttp3, ports) = (ports[^1], ports[..^1]);
            (served.Port, served.PortOfHttp2) = (ports[0], ports[^1]);
            return served;
        }

        /// <summary>Stops the app and frees its server, which has to be possible: HttpAsm's leaves itself allocated where its
        /// counts say that a request is not over, and says so in its log alone.</summary>
        /// <returns>The stop.</returns>
        public async ValueTask DisposeAsync()
        {
            await _app.StopAsync();
            await _app.DisposeAsync();
            Assert.DoesNotContain(_errors.Said, said => said.Contains("left allocated"));
        }
    }

    /// <summary>A log that keeps its errors.</summary>
    private sealed class Errors : ILoggerProvider, ILogger
    {
        /// <summary>The errors' texts.</summary>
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

        /// <summary>Errors alone.</summary>
        /// <param name="logLevel">The level.</param>
        /// <returns>True for errors.</returns>
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Error;

        /// <summary>Keeps an error's text.</summary>
        /// <typeparam name="TState">What it is made of.</typeparam>
        /// <param name="logLevel">The level.</param>
        /// <param name="eventId">Not looked at.</param>
        /// <param name="state">What it is made of.</param>
        /// <param name="exception">What failed, or null.</param>
        /// <param name="formatter">Makes the text.</param>
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            if (IsEnabled(logLevel))
                Said.Enqueue(formatter(state, exception));
        }

        /// <summary>Nothing to let go of.</summary>
        public void Dispose() { }
    }
}
